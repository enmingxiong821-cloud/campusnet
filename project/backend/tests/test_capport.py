"""RFC 8908 Captive Portal API 客户端测试：本地假 API 服务器 + 监控接线。"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import capport, cli
from campusnet import monitor as monitor_mod
from campusnet.capport import CapportResult
from campusnet.portal import LoginResult
from campusnet.storage import STATE_ONLINE, Account


class _ApiHandler(BaseHTTPRequestHandler):
    status = 200
    body = '{"captive": true, "user-portal-url": "https://portal.example/login"}'
    content_type = "application/captive+json"
    redirect_to = ""
    seen_accept = ""
    requests = 0

    def do_GET(self):  # noqa: N802
        cls = type(self)
        cls.requests += 1
        cls.seen_accept = self.headers.get("Accept", "")
        if cls.redirect_to:
            target = cls.redirect_to
            cls.redirect_to = ""
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = cls.body.encode("utf-8")
        self.send_response(cls.status)
        self.send_header("Content-Type", cls.content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def api_server():
    handler = type(
        "H",
        (_ApiHandler,),
        {
            "status": 200,
            "body": '{"captive": true, "user-portal-url": "https://portal.example/login"}',
            "content_type": "application/captive+json",
            "redirect_to": "",
            "seen_accept": "",
            "requests": 0,
        },
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", handler
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


# ---------- parse ----------


def test_parse_captive_true_and_false() -> None:
    r = capport.parse(
        '{"captive": true, "user-portal-url": "https://p.example/login", "venue-info-url": "https://v.example"}'
    )
    assert r.ok and r.captive is True
    assert r.user_portal_url == "https://p.example/login"
    assert r.venue_info_url == "https://v.example"
    off = capport.parse('{"captive": false}')
    assert off.ok and off.captive is False and off.user_portal_url == ""


@pytest.mark.parametrize(
    "body,why",
    [
        ("", "JSON"),
        ("not json", "JSON"),
        ("[]", "JSON 对象"),
        ('{"user-portal-url": "https://p"}', "captive"),
        ('{"captive": "true"}', "captive"),
    ],
)
def test_parse_rejects_bad_payload(body: str, why: str) -> None:
    r = capport.parse(body)
    assert r.ok is False and why in r.detail


def test_parse_drops_non_http_urls() -> None:
    r = capport.parse('{"captive": true, "user-portal-url": "javascript:alert(1)", "venue-info-url": "/rel"}')
    assert r.ok and r.user_portal_url == "" and r.venue_info_url == ""


# ---------- fetch ----------


def test_fetch_sends_accept_and_parses(api_server) -> None:  # noqa: ANN001
    base, handler = api_server
    result = capport.fetch(f"{base}/api/captive", timeout=5)
    assert result.ok and result.captive is True
    assert result.user_portal_url == "https://portal.example/login"
    assert "captive+json" in handler.seen_accept
    assert "HTTP 200" in result.detail


def test_fetch_captive_false(api_server) -> None:  # noqa: ANN001
    base, handler = api_server
    handler.body = '{"captive": false}'
    result = capport.fetch(f"{base}/api", timeout=5)
    assert result.ok and result.captive is False


def test_fetch_follows_redirect(api_server) -> None:  # noqa: ANN001
    base, handler = api_server
    handler.redirect_to = f"{base}/api"
    result = capport.fetch(f"{base}/old", timeout=5)
    assert result.ok and result.captive is True
    assert handler.requests == 2


def test_fetch_http_error_and_unreachable(api_server, monkeypatch) -> None:  # noqa: ANN001
    base, handler = api_server
    handler.status = 404
    result = capport.fetch(f"{base}/api", timeout=5)
    assert result.ok is False and "404" in result.detail

    import urllib.error

    class _RefusedOpener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN201
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

    # 不真连 127.0.0.1:1：Windows 连死端口被拒要 ~1s，只验 URLError 的映射。
    monkeypatch.setattr(
        capport.probe_mod, "_build_follow_opener", lambda insecure=False: _RefusedOpener()
    )
    unreachable = capport.fetch("http://127.0.0.1:1/api", timeout=1)
    assert unreachable.ok is False and "连不上" in unreachable.detail

    bad = capport.fetch("ftp://x/api")
    assert bad.ok is False and "http" in bad.detail


def test_fetch_invalid_json(api_server) -> None:  # noqa: ANN001
    base, handler = api_server
    handler.body = "<html>nope</html>"
    result = capport.fetch(f"{base}/api", timeout=5)
    assert result.ok is False and "JSON" in result.detail


def test_from_extra_and_truthy() -> None:
    assert capport.from_extra({"captive_api": " https://x/api "}) == "https://x/api"
    assert capport.from_extra({}) == ""
    assert capport.truthy("1") and capport.truthy("TRUE") and not capport.truthy("0")


# ---------- CLI ----------


def test_cli_capport_prints_state(api_server, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    base, _handler = api_server
    assert cli.main(["capport", "--url", f"{base}/api", "--timeout", "5"]) == 0
    out = capsys.readouterr().out
    assert "captive=true" in out and "user-portal-url: https://portal.example/login" in out


def test_cli_capport_json_and_failure(api_server, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    base, handler = api_server
    handler.body = '{"captive": false}'
    assert cli.main(["capport", "--url", f"{base}/api", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["captive"] is False and data["ok"] is True
    assert cli.main(["capport", "--url", "ftp://bad"]) == 1
    assert "不可用" in capsys.readouterr().out


# ---------- 监控接线 ----------


def _monkey_api(monkeypatch: pytest.MonkeyPatch, result: CapportResult) -> list[dict]:
    calls: list[dict] = []

    def fake_fetch(url, timeout=6.0, insecure=False):  # noqa: ANN001
        calls.append({"url": url, "timeout": timeout, "insecure": insecure})
        return result

    monkeypatch.setattr(monitor_mod.capport_mod, "fetch", fake_fetch)
    return calls


def test_monitor_capport_false_is_online_without_probe(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"captive_api": "https://api.example/capport"}
    acc_id = store.add_account(account)
    calls = _monkey_api(monkeypatch, CapportResult(True, False, detail="HTTP 200"))
    monkeypatch.setattr(
        monitor_mod.probe_mod, "probe", lambda *a, **k: pytest.fail("captive=false 不应再探活")
    )

    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert outcome.online is True and outcome.state == STATE_ONLINE
    assert "Captive Portal API" in outcome.message and outcome.attempts == 0
    assert calls and calls[0]["url"] == "https://api.example/capport"
    messages = [item["message"] for item in store.list_events(limit=10)]
    assert any("captive=false" in m for m in messages)


def test_monitor_capport_true_logs_in_with_user_portal_url(
    store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    acc = Account(
        name="空门户",
        portal_url="",
        probe_url="http://probe.invalid/x",
        username="u",
        password="p",
        extra_fields={"captive_api": "https://api.example/capport"},
    )
    acc_id = store.add_account(acc)
    _monkey_api(
        monkeypatch,
        CapportResult(True, True, "http://10.9.9.9/eportal/", detail="HTTP 200"),
    )
    seen: dict = {}

    def fake_login(account, **kwargs):  # noqa: ANN001, ARG001
        seen["portal_url"] = account.portal_url
        return LoginResult("success", "登录成功且网络已放行")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe_configured",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )

    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert outcome.online is True
    assert seen["portal_url"] == "http://10.9.9.9/eportal/"


def test_monitor_capport_true_keeps_configured_portal(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"captive_api": "https://api.example/capport"}
    acc_id = store.add_account(account)
    _monkey_api(
        monkeypatch,
        CapportResult(True, True, "http://10.9.9.9/eportal/", detail="HTTP 200"),
    )
    seen: dict = {}

    def fake_login(acc, **kwargs):  # noqa: ANN001, ARG001
        seen["portal_url"] = acc.portal_url
        return LoginResult("success", "ok")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe_configured",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )

    monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert seen["portal_url"] == account.portal_url


def test_monitor_capport_unavailable_falls_back_to_probe(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"captive_api": "https://api.example/capport"}
    acc_id = store.add_account(account)
    _monkey_api(monkeypatch, CapportResult(False, detail="连不上 captive API：timeout"))
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.online is True and outcome.state == STATE_ONLINE
    assert "网络已放行" in outcome.message


def test_monitor_force_login_skips_capport(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"captive_api": "https://api.example/capport"}
    acc_id = store.add_account(account)
    monkeypatch.setattr(
        monitor_mod.capport_mod, "fetch", lambda *a, **k: pytest.fail("force 不应查 capport")
    )
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("success", "ok")
    )
    outcome = monitor_mod.Monitor(store, interval=10).check_account(
        store.get_account(acc_id), force_login=True
    )
    assert outcome.online is True


def test_monitor_capport_captive_true_skips_portal_recheck(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"captive_api": "https://api.example/capport"}
    acc_id = store.add_account(account)
    _monkey_api(monkeypatch, CapportResult(True, True, "", detail="HTTP 200"))
    monkeypatch.setattr(
        monitor_mod.portal,
        "session_state",
        lambda *a, **k: pytest.fail("captive=true 不需要再向门户复核会话"),
    )
    login_calls: list[int] = []

    def fake_login(*a, **k):
        login_calls.append(1)
        return LoginResult("failed", "密码错误", "", terminal=True)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.online is False
    assert login_calls == [1], "terminal 失败不应重试"


# ---------- 评审发现的边界 ----------


def test_fetch_malformed_ipv6_url_returns_error() -> None:
    result = capport.fetch("http://[::1/api", timeout=1)
    assert result.ok is False and "非法" in result.detail


def test_parse_drops_malformed_url_values() -> None:
    r = capport.parse(
        '{"captive": true, "user-portal-url": "http://[::1/x", "venue-info-url": "http://ok/x"}'
    )
    assert r.ok and r.user_portal_url == "" and r.venue_info_url == "http://ok/x"


def test_parse_optional_fields() -> None:
    r = capport.parse('{"captive": true, "can-extend-session": true, "seconds-remaining": 120}')
    assert r.can_extend_session is True and r.seconds_remaining == 120.0
    r2 = capport.parse('{"captive": false, "can-extend-session": "yes", "seconds-remaining": "x"}')
    assert r2.can_extend_session is None and r2.seconds_remaining is None


def test_monitor_capport_false_runs_session_keepalive(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"captive_api": "https://api.example/capport"}
    acc_id = store.add_account(account)
    _monkey_api(monkeypatch, CapportResult(True, False, detail="HTTP 200"))
    mon = monitor_mod.Monitor(store, interval=10)
    mon.running_loop = True
    called: list[int] = []
    monkeypatch.setattr(mon, "_session_keepalive", lambda acc: called.append(acc.id) or True)
    outcome = mon.check_account(store.get_account(acc_id))
    assert outcome.online is True and called == [acc_id]


def test_monitor_capport_true_records_user_portal_hints(
    store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    from campusnet import portal as portal_mod

    portal_mod._PAGE_HINTS.clear()
    try:
        acc = Account(
            name="e",
            portal_url="http://10.0.0.1/eportal/",
            probe_url="http://probe.invalid/x",
            username="u",
            password="p",
            extra_fields={"captive_api": "https://api.example/capport"},
        )
        acc_id = store.add_account(acc)
        _monkey_api(
            monkeypatch,
            CapportResult(
                True,
                True,
                "http://10.9.9.9/eportal/index.jsp?wlanuserip=10.9.9.9&wlanacname=AC-API",
                detail="HTTP 200",
            ),
        )
        monkeypatch.setattr(
            monitor_mod.portal, "login", lambda *a, **k: LoginResult("success", "ok")
        )
        monkeypatch.setattr(
            monitor_mod.probe_mod,
            "probe_configured",
            lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
        )
        monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
        hints = portal_mod._page_hints("http://10.9.9.9/eportal/")
        assert hints["wlanuserip"] == "10.9.9.9" and hints["wlanacname"] == "AC-API"
    finally:
        portal_mod._PAGE_HINTS.clear()


def test_safe_url_rejects_overlong() -> None:
    assert capport._safe_url("http://" + "a" * 3000) == ""


def test_safe_url_rejects_control_characters() -> None:
    """含控制字符的 URL 在解析入口就丢掉，不留给 http.client 以 InvalidURL 拒绝（login-protocols-4）。"""
    assert capport._safe_url("http://10.0.0.1/login\r\nX: y") == ""
    assert capport._safe_url("http://10.0.0.1/\tlogin") == ""
    assert capport._safe_url("http://10.0.0.1/\x00login") == ""
    assert capport._safe_url("http://10.0.0.1/login") == "http://10.0.0.1/login"


def test_fetch_unexpected_exception_returns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(insecure=False):  # noqa: ANN001, ARG001
        raise RuntimeError("opener boom")

    monkeypatch.setattr(capport.probe_mod, "_build_follow_opener", boom)
    result = capport.fetch("http://127.0.0.1:9/api", timeout=1)
    assert result.ok is False and "RuntimeError" in result.detail

def test_monitor_capport_foreign_user_portal_url_is_ignored(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 P1（security-surface-2）：账号已配门户时，captive API 返回的 user-portal-url
    只有同 host:port 才采用；换了主机就忽略并提示（否则改 extra_fields 就能把密码送走）。"""
    account.extra_fields = {
        "captive_api": "https://api.example/capport",
        "capport_prefer_user_url": "1",
    }
    acc_id = store.add_account(account)
    _monkey_api(
        monkeypatch,
        CapportResult(True, True, "http://10.9.9.9/eportal/", detail="HTTP 200"),
    )
    seen: dict = {}

    def fake_login(acc, **kwargs):  # noqa: ANN001, ARG001
        seen["portal_url"] = acc.portal_url
        return LoginResult("success", "ok")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe_configured",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    msgs: list[dict] = []
    m = monitor_mod.Monitor(store, interval=10, on_progress=msgs.append)
    m.check_account(store.get_account(acc_id))
    assert seen["portal_url"] == account.portal_url
    assert any("不同主机" in (x.get("message") or "") for x in msgs)


def test_monitor_capport_same_host_user_portal_url_is_adopted(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """同 host:port 的 user-portal-url 仍按 capport_prefer_user_url 采用。"""
    account.extra_fields = {
        "captive_api": "https://api.example/capport",
        "capport_prefer_user_url": "1",
    }
    acc_id = store.add_account(account)
    target = "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4"
    _monkey_api(monkeypatch, CapportResult(True, True, target, detail="HTTP 200"))
    seen: dict = {}

    def fake_login(acc, **kwargs):  # noqa: ANN001, ARG001
        seen["portal_url"] = acc.portal_url
        return LoginResult("success", "ok")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe_configured",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert seen["portal_url"] == target



# ---------- 审查 review5 security-surface-3：capport 不能跟随到 ftp:// ----------


def test_capport_fetch_rejects_ftp_redirect_without_connecting() -> None:
    import socket

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.5)
    ftp_port = listener.getsockname()[1]

    class _Redirect(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"ftp://127.0.0.1:{ftp_port}/evil.txt")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args) -> None:  # noqa: ANN002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Redirect)
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        result = capport.fetch(
            f"http://127.0.0.1:{httpd.server_address[1]}/api", timeout=3
        )
        assert result.ok is False
        assert "302" in result.detail
        with pytest.raises(socket.timeout):
            listener.accept()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        listener.close()


def test_parse_bytes_remaining_field() -> None:
    """RFC 8908 §3 的 bytes-remaining 与 seconds-remaining 同语义（字节限额会话）。"""
    r = capport.parse('{"captive": false, "bytes-remaining": 1048576, "can-extend-session": false}')
    assert r.ok and r.bytes_remaining == 1048576.0 and r.seconds_remaining is None
    assert r.as_dict()["bytes_remaining"] == 1048576.0
    bad = capport.parse('{"captive": false, "bytes-remaining": "many"}')
    assert bad.ok and bad.bytes_remaining is None
    flag = capport.parse('{"captive": false, "bytes-remaining": true}')
    assert flag.bytes_remaining is None
