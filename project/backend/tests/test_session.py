"""门户会话保持：Cookie 加密持久化、通用会话复核、保活路径。"""

from __future__ import annotations

import time
from http.cookiejar import Cookie, CookieJar

import pytest

from campusnet import monitor as monitor_mod
from campusnet import portal as portal_mod
from campusnet import session as session_mod
from campusnet.monitor import Monitor
from campusnet.storage import STATE_UNKNOWN


def _jar(host: str = "10.0.0.1", name: str = "JSESSIONID", value: str = "abc") -> CookieJar:
    jar = CookieJar()
    jar.set_cookie(Cookie(
        version=0, name=name, value=value, port=None, port_specified=False,
        domain=host, domain_specified=True, domain_initial_dot=False,
        path="/", path_specified=True, secure=False, expires=None, discard=True,
        comment=None, comment_url=None, rest={}, rfc2109=False,
    ))
    return jar


def test_session_key_is_stable_and_scoped() -> None:
    a = session_mod.session_key("http://10.0.0.1/eportal", "20240001")
    assert a == session_mod.session_key("http://10.0.0.1/eportal", "20240001")
    assert a != session_mod.session_key("http://10.0.0.1/eportal", "20240002")
    assert len(a) == 24


def test_dump_load_roundtrip_and_bad_payloads() -> None:
    blob = session_mod.dump(_jar())
    loaded = session_mod.load_jar(blob)
    cookies = list(loaded)
    assert len(cookies) == 1 and cookies[0].name == "JSESSIONID" and cookies[0].value == "abc"
    assert len(session_mod.load_jar("")) == 0
    assert len(session_mod.load_jar("not-json")) == 0
    assert len(session_mod.load_jar('{"a": 1}')) == 0
    assert len(session_mod.load_jar('[{"name": "x"}, 1]')) == 0


def test_store_save_load_clear(store) -> None:  # noqa: ANN001
    assert session_mod.save(store, "http://10.0.0.1", "u", _jar()) is True
    loaded = session_mod.load(store, "http://10.0.0.1", "u")
    assert [c.value for c in loaded] == ["abc"]
    key = session_mod.session_key("http://10.0.0.1", "u")
    stored = store.get_portal_session(key)
    assert stored and not stored.startswith("JSESSIONID"), "库里应是密文"
    assert session_mod.clear(store, "http://10.0.0.1", "u") is True
    assert session_mod.clear(store, "http://10.0.0.1", "u") is False
    assert store.get_portal_session(key) == ""


def test_session_helpers_without_store_or_with_failure() -> None:
    assert len(session_mod.load(None, "http://x", "u")) == 0
    assert session_mod.save(None, "http://x", "u", _jar()) is False
    assert session_mod.save(object(), "http://x", "u", CookieJar()) is False
    assert session_mod.clear(None, "http://x", "u") is False

    class _Boom:
        def get_portal_session(self, _key):  # noqa: ANN001
            raise RuntimeError("db down")

        def save_portal_session(self, _key, _blob):  # noqa: ANN001
            raise RuntimeError("db down")

        def delete_portal_session(self, _key):  # noqa: ANN001
            raise RuntimeError("db down")

    boom = _Boom()
    assert len(session_mod.load(boom, "http://x", "u")) == 0
    assert session_mod.save(boom, "http://x", "u", _jar()) is False
    assert session_mod.clear(boom, "http://x", "u") is False


def _patch_fetch(monkeypatch: pytest.MonkeyPatch, result) -> None:  # noqa: ANN001
    monkeypatch.setattr(portal_mod, "_fetch", lambda *a, **k: result)


def test_session_state_login_form_means_not_authenticated(
    monkeypatch: pytest.MonkeyPatch, account
) -> None:  # noqa: ANN001
    html = ('<html><form action="/eportal/portal/login" method="post">'
            '<input name="username"><input type="password" name="password"></form></html>')
    _patch_fetch(monkeypatch, (200, html, "http://10.0.0.1/eportal/index.jsp", {}))
    ok, detail = portal_mod.session_state(account)
    assert ok is False and "登录表单" in detail


def test_session_state_success_markers_and_url(monkeypatch: pytest.MonkeyPatch, account) -> None:  # noqa: ANN001
    _patch_fetch(monkeypatch, (200, "<html>登录成功</html>", "http://10.0.0.1/eportal/x", {}))
    assert portal_mod.session_state(account)[0] is True
    _patch_fetch(monkeypatch, (200, "<html>hello</html>", "http://10.0.0.1/portal_success", {}))
    assert portal_mod.session_state(account)[0] is True
    _patch_fetch(monkeypatch, (200, "<html>nothing</html>", "http://10.0.0.1/eportal/x", {}))
    assert portal_mod.session_state(account)[0] is None


def test_session_state_network_and_http_errors(monkeypatch: pytest.MonkeyPatch, account) -> None:  # noqa: ANN001
    _patch_fetch(monkeypatch, (0, "", "http://10.0.0.1", {"error": "timeout"}))
    ok, detail = portal_mod.session_state(account)
    assert ok is None and "连不上门户" in detail
    _patch_fetch(monkeypatch, (500, "", "http://10.0.0.1", {}))
    ok, detail = portal_mod.session_state(account)
    assert ok is None and "HTTP 500" in detail

    def boom(*_a, **_k):
        raise OSError("net down")

    monkeypatch.setattr(portal_mod, "_fetch", boom)
    assert portal_mod.session_state(account)[0] is None
    assert portal_mod.session_state(type("A", (), {"portal_url": ""})())[0] is None


def test_login_passes_store_to_http_login(monkeypatch: pytest.MonkeyPatch, account) -> None:  # noqa: ANN001
    seen = {}

    def fake_http(acc, on_progress=None, store=None):  # noqa: ANN001
        seen["store"] = store
        return portal_mod.LoginResult("success", "ok", "")

    monkeypatch.setattr(portal_mod, "http_login", fake_http)
    sentinel = object()
    result = portal_mod.login(account, store=sentinel)
    assert result.ok and seen["store"] is sentinel


def test_http_login_reuses_and_saves_cookies(store, account, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    """登录前装回 Cookie，成功后写回。"""
    session_mod.save(store, account.portal_url, account.username, _jar(value="old"))
    seen = {}

    class _FakeResponse:
        status = 200
        headers = {"Content-Type": "text/html"}
        def __init__(self, body: bytes): self._body = body
        def read(self, _n=None): return self._body
        def geturl(self): return account.portal_url

    html = ('<html><form action="/eportal/portal/login" method="post">'
            '<input name="username"><input type="password" name="password"></form></html>').encode()

    class _FakeOpener:
        def __init__(self, jar): self.jar = jar

    def fake_opener(cookies, insecure=False):  # noqa: ANN001
        seen["cookies"] = [c.value for c in cookies]
        return _FakeOpener(cookies)

    monkeypatch.setattr(portal_mod, "_opener", fake_opener)
    monkeypatch.setattr(portal_mod, "classify_response", lambda *a, **k: portal_mod.LoginResult("success", "ok", ""))
    monkeypatch.setattr(portal_mod.probe_mod, "probe", lambda *a, **k: portal_mod.probe_mod.ProbeResult(True, "online", "ok", ""))
    monkeypatch.setattr(portal_mod, "_fetch", lambda opener, url, **k: (200, html.decode(), account.portal_url, {}))
    result = portal_mod.http_login(account, store=store)
    assert result.ok
    assert "old" in seen["cookies"], "登录前应装回持久化 Cookie"
    loaded = session_mod.load(store, account.portal_url, account.username)
    assert len(loaded) >= 1


def test_portal_recheck_generic_uses_session_state(monkeypatch: pytest.MonkeyPatch, store, account) -> None:  # noqa: ANN001
    calls = {}

    def fake_state(acc, store=None, timeout=1.5, stop=None):  # noqa: ANN001
        calls["store"] = store
        calls["stop"] = stop
        return True, "门户页面显示已认证"

    monkeypatch.setattr(portal_mod, "session_state", fake_state)
    mon = Monitor(store, interval=10)
    ok, detail = mon._portal_recheck(account)
    assert ok is True and "已认证" in detail and calls["store"] is store


def test_session_keepalive_respects_switch_and_interval(monkeypatch: pytest.MonkeyPatch, store, account) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    acc = store.get_account(acc_id)
    mon = Monitor(store, interval=10)
    calls = {"n": 0}

    def fake_recheck(_acc):  # noqa: ANN001
        calls["n"] += 1
        return True, "ok"

    monkeypatch.setattr(mon, "_portal_recheck", fake_recheck)
    store.set_setting("session_keepalive", False)
    assert mon._session_keepalive(acc) is None and calls["n"] == 0
    store.set_setting("session_keepalive", True)
    store.set_setting("session_keepalive_interval", 300)
    assert mon._session_keepalive(acc) is True and calls["n"] == 1
    assert mon._session_keepalive(acc) is None and calls["n"] == 1, "间隔内不重复请求"
    mon._last_session_check[acc_id] = time.monotonic() - 1000
    assert mon._session_keepalive(acc) is True and calls["n"] == 2


def test_session_keepalive_false_only_logs(monkeypatch: pytest.MonkeyPatch, store, account) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    acc = store.get_account(acc_id)
    mon = Monitor(store, interval=10)
    monkeypatch.setattr(mon, "_portal_recheck", lambda _a: (False, "门户仍返回登录表单"))
    assert mon._session_keepalive(acc) is False
    events = store.list_events(limit=20)
    hit = [e for e in events if "会话保活复核" in e["message"]]
    assert hit and hit[0]["level"] == "warning"
    assert acc.last_state == STATE_UNKNOWN, "仅记录告警，不改写账号状态"


def test_load_missing_session_returns_empty(store) -> None:  # noqa: ANN001
    jar = session_mod.load(store, "http://10.0.0.1", "nobody")
    assert len(jar) == 0


# ---------- 审查 review5 login-protocols-6：session_state 感知 stop 与总预算 ----------


def test_session_state_stop_preset_skips_fetch(monkeypatch, account) -> None:  # noqa: ANN001
    import threading

    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(
        portal_mod, "_fetch", lambda *a, **k: pytest.fail("stop 已置位不该发请求")
    )
    ok, detail = portal_mod.session_state(account, stop=stop)
    assert ok is None and "停止指令" in detail


def test_session_state_stop_set_during_redirect_stops_following(
    monkeypatch, account
) -> None:  # noqa: ANN001
    import threading

    stop = threading.Event()
    calls: list[str] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001
        calls.append(url)
        stop.set()
        return 302, "", "http://10.0.0.1/eportal/next", {
            "location": "http://10.0.0.1/eportal/next"
        }

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    ok, detail = portal_mod.session_state(account, stop=stop)
    assert ok is None and "停止指令" in detail
    assert len(calls) == 1


def test_fetch_follow_deadline_stops_further_hops(monkeypatch) -> None:  # noqa: ANN001
    """deadline 到了就不再发下一跳（审查 login-protocols-6）。"""
    calls: list[str] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001
        calls.append(url)
        nxt = f"http://10.0.0.1/hop{len(calls)}"
        return 302, "", nxt, {"location": nxt}

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    status, _body, final_url, _hdrs = portal_mod._fetch_follow(
        object(), "http://10.0.0.1/start", deadline=time.monotonic() - 1
    )
    assert status == 302 and len(calls) == 1
    assert final_url == "http://10.0.0.1/hop1"


def test_fetch_follow_caps_hop_timeout_by_deadline(monkeypatch) -> None:  # noqa: ANN001
    seen: list[float] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001
        seen.append(kw.get("timeout"))
        return 200, "ok", url, {}

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    deadline = time.monotonic() + 0.5
    portal_mod._fetch_follow(object(), "http://10.0.0.1/start", timeout=10.0, deadline=deadline)
    assert seen and 0.0 < seen[0] <= 0.6


def test_session_state_retries_https_after_tls_verify_error(
    monkeypatch, account
) -> None:  # noqa: ANN001
    """审查 review5 login-protocols-10：http 门户 302 到 https 自签时按 https 跳过校验重抓。"""
    calls: list[str] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001
        calls.append(url)
        if len(calls) == 1:
            return 0, "", "https://10.0.0.1/login", {
                "error": "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate"
            }
        return 200, "<html>登录成功</html>", "https://10.0.0.1/login", {}

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    ok, _detail = portal_mod.session_state(account)
    assert ok is True
    assert len(calls) == 2
