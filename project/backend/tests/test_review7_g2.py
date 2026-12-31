"""review7 G2_login_portal 回归测试。

覆盖 security-surface-1 / login-protocols-1..10 / fix-regressions-7 / storage-config-4。
"""

from __future__ import annotations

import json
import ssl
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import capture as capture_mod
from campusnet import discovery, drcom, portal, probe, profiles, ruijie
from campusnet.storage import Account

# ---------------------------------------------------------------- helpers


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return


def _serve(handler_cls):  # noqa: ANN001, ANN202
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread


def _stop(httpd, thread) -> None:  # noqa: ANN001
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def _start_https(handler_cls, cert_file: Path, key_file: Path):  # noqa: ANN001, ANN202
    httpsd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    httpsd.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert_file), str(key_file))
    httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
    thread = threading.Thread(
        target=httpsd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpsd, thread


def _make_redirect_handler(https_port: int):
    class RedirectHandler(_Quiet):
        def _redirect(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{https_port}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            self._redirect()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self._redirect()

    return RedirectHandler


def _account(**overrides: object) -> Account:
    fields: dict[str, object] = {
        "name": "g2",
        "portal_url": "http://10.0.0.1/login",
        "probe_url": "http://probe.invalid/ok",
        "username": "u",
        "password": "p",
    }
    fields.update(overrides)
    return Account(**fields)  # type: ignore[arg-type]


def _stub_probe_online(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: probe.ProbeResult(True, "online", "ok", ""),
    )


class _DeadLocator:
    def count(self) -> int:
        return 0


class _FakePage:
    """最小 Playwright Page 替身：可定制落地 URL 与 goto 行为。"""

    def __init__(self, landed_url: str, goto_error: BaseException | None = None) -> None:
        self.url = landed_url
        self._goto_error = goto_error
        self.filled: list[tuple[str, str]] = []

    def goto(self, url, wait_until=None, timeout=None):  # noqa: ANN001
        if self._goto_error is not None:
            raise self._goto_error
        return None

    def locator(self, selector):  # noqa: ANN001
        return _DeadLocator()

    def wait_for_timeout(self, ms):  # noqa: ANN001
        time.sleep(min(ms / 1000.0, 0.02))

    def fill(self, selector, value, timeout=None):  # noqa: ANN001
        self.filled.append((selector, value))

    def click(self, *args, **kwargs):  # noqa: ANN002, ANN003
        return None


def _install_playwright(monkeypatch: pytest.MonkeyPatch, page: _FakePage) -> dict:
    state: dict = {"closed": False, "browser_closed": False, "context_kwargs": {}}

    class _Context:
        def add_init_script(self, script):  # noqa: ANN001
            return None

        def new_page(self):  # noqa: ANN001
            return page

        def close(self):  # noqa: ANN001
            state["closed"] = True

    class _Browser:
        def new_context(self, **kwargs):  # noqa: ANN003
            state["context_kwargs"] = dict(kwargs)
            return _Context()

        def close(self):  # noqa: ANN001
            state["browser_closed"] = True

    class _Chromium:
        def launch(self, channel=None, headless=True):  # noqa: ANN001
            return _Browser()

    class _PW:
        chromium = _Chromium()

        def __enter__(self):  # noqa: ANN001
            return self

        def __exit__(self, *_exc):  # noqa: ANN001
            return False

    module = types.ModuleType("playwright.sync_api")
    module.sync_playwright = lambda: _PW()  # type: ignore[attr-defined]
    package = types.ModuleType("playwright")
    package.sync_api = module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", package)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", module)
    return state


_FORM_HTML = (
    '<form action="/do" method="post">'
    '<input type="text" name="username">'
    '<input type="password" name="password">'
    "</form>"
)

# ================================================================ security-surface-1


def test_ss1_sanitize_exception_replaces_urls_without_query() -> None:
    raw = (
        "Page.goto: net::ERR_UNSAFE_PORT at http://127.0.0.1:1/login?token=abc\n"
        'Call log: - navigating to "https://h.example/p?x=1" ...'
    )
    cleaned = portal._sanitize_exception(RuntimeError(raw))
    assert "http://127.0.0.1:1/login" in cleaned
    assert "https://h.example/p" in cleaned
    assert "?" not in cleaned
    assert "token" not in cleaned and "x=1" not in cleaned
    assert "Page.goto" in cleaned and "Call log" in cleaned


def test_ss1_browser_login_exception_text_and_progress_hide_query(monkeypatch) -> None:  # noqa: ANN001
    portal_url = "http://10.0.0.1/login?user=20231234567&foo=SECRETXYZ&x=1"
    err = RuntimeError(
        f"Page.goto: net::ERR_CONNECTION_REFUSED at {portal_url}\n"
        f'Call log: - navigating to "{portal_url}" ...'
    )
    page = _FakePage(landed_url=portal_url, goto_error=err)
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, username="20231234567", login_mode="browser")
    events: list[tuple[str, str]] = []
    result = portal.browser_login(
        acc, timeout=1.0, on_progress=lambda stage, msg: events.append((stage, msg))
    )
    assert result.state == "error"
    assert result.detail == "url=http://10.0.0.1/login"
    blob = "\n".join(
        [result.message, result.detail, *(msg for _, msg in events)]
    )
    for needle in ("?", "user=", "foo=", "SECRETXYZ", "20231234567", "x=1"):
        assert needle not in blob, needle
    assert "Page.goto" in result.message
    assert any(stage == "fail" and "浏览器打开门户失败" in msg for stage, msg in events)
    assert state["browser_closed"] is True


def test_ss1_http_login_progress_never_echoes_raw_portal_query(monkeypatch) -> None:  # noqa: ANN001
    acc = _account(portal_url="http://10.0.0.1/login?user=20231234567&foo=SECRETXYZ")
    shell = "<html><body>portal shell</body></html>"
    form = portal.parse_forms(_FORM_HTML)[0].classify()
    nested_url = "http://10.0.0.1/nested/login?ticket=ST-9&wlanuserip=1.2.3.4"
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (
            200,
            shell,
            "http://10.0.0.1/login?user=20231234567&foo=SECRETXYZ",
            {},
        ),
    )
    monkeypatch.setattr(
        portal,
        "_nested_login_page",
        lambda *a, **k: (nested_url, _FORM_HTML, [form], form, None),
    )
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: (200, '{"result":1}', "http://10.0.0.1/ok", {})
    )
    _stub_probe_online(monkeypatch)
    events: list[tuple[str, str]] = []
    result = portal.http_login(
        acc, timeout=1.0, on_progress=lambda stage, msg: events.append((stage, msg))
    )
    assert result.ok, result
    joined = "\n".join(msg for _, msg in events)
    assert "?" not in joined
    assert "SECRETXYZ" not in joined and "20231234567" not in joined
    assert "ticket" not in joined and "wlanuserip" not in joined
    assert any(stage == "connect" and "10.0.0.1/login" in msg for stage, msg in events)
    assert any(stage == "parse" and "nested/login" in msg for stage, msg in events)


# ================================================================ login-protocols-1


def test_lp1_landing_host_ignores_scheme_port_and_userinfo() -> None:
    assert portal._landing_host("http://10.0.0.1/login") == "10.0.0.1"
    assert portal._landing_host("https://10.0.0.1/login") == "10.0.0.1"
    assert portal._landing_host("https://10.0.0.1:8443/login") == "10.0.0.1"
    assert portal._landing_host("https://alice:pw@10.0.0.1/login") == "10.0.0.1"
    assert portal._landing_host("https://CAS.School.Edu.CN/cas/login") == "cas.school.edu.cn"
    assert portal._landing_host("http://10.0.0.1\\@evil.example/login") == ""
    assert portal._landing_host("http://[bad]/login") == ""
    assert portal._landing_host("") == ""


def test_lp1_browser_login_allows_same_host_http_to_https_landing(monkeypatch) -> None:  # noqa: ANN001
    page = _FakePage(landed_url="https://10.0.0.1/login?wlanuserip=1.2.3.4")
    _install_playwright(monkeypatch, page)
    acc = _account(portal_url="http://10.0.0.1/login")
    result = portal.browser_login(acc, timeout=0.2)
    # 同主机 http→https 不该再被「主机不一致」拦下；流程进入等表单阶段
    assert "主机不一致" not in result.message
    assert result.state == "error"
    assert "登录表单" in result.message
    assert result.detail == "url=https://10.0.0.1/login"
    assert page.filled == []


def test_lp1_browser_login_rejects_same_host_different_port_landing(monkeypatch) -> None:  # noqa: ANN001
    """审查 review8 security-surface-3：同主机换端口也是另一个服务，必须拒绝。"""
    page = _FakePage(landed_url="https://10.0.0.1:9443/srun_portal_success")
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url="http://10.0.0.1:8080/login", login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert "10.0.0.1:9443" in result.message and "10.0.0.1:8080" in result.message
    assert page.filled == []
    assert state["closed"] is True


def test_lp1_browser_login_rejects_cross_host_cas_landing(monkeypatch) -> None:  # noqa: ANN001
    landed = "https://cas.school.edu.cn/cas/login?service=http%3A%2F%2F10.0.0.1%2F"
    page = _FakePage(landed_url=landed)
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url="http://10.0.0.1/login")
    result = portal.browser_login(acc, timeout=1.0)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert page.filled == []
    assert state["closed"] is True
    # 落点 URL 的查询串也不能进 detail
    assert "?" not in result.detail and "service" not in result.detail


# ================================================================ login-protocols-2


def test_lp2_script_credential_error_with_visible_login_page_is_terminal() -> None:
    body = '<html><body>用户名 密码 登录<script>alert("密码错误");</script></body></html>'
    result = portal.classify_response(body, 200, "http://10.0.0.1/login")
    assert result.state == "failed"
    assert result.terminal is True
    assert _is_credential(result)

    body2 = '<html><body><div>用户名 密码 登录</div><script>alert("密码不正确");</script></body></html>'
    result2 = portal.classify_response(body2, 200, "http://10.0.0.1/eportal/index.jsp")
    assert result2.state == "failed" and result2.terminal is True

    body3 = '<html><body>用户名 密码 登录<script>var r="userDeny";</script></body></html>'
    result3 = portal.classify_response(body3, 200, "http://10.0.0.1/login")
    assert result3.state == "failed" and result3.terminal is True


def _is_credential(result) -> bool:  # noqa: ANN001
    low = f"{result.message} {result.detail}"
    return any(token in low for token in ("密码", "userdeny", "凭据"))


def test_lp2_success_page_with_script_error_map_is_not_credential_failure() -> None:
    body = (
        '<html><script>var msgMap={1:"密码错误",2:"登录成功"};</script>'
        "<div>登录成功</div></html>"
    )
    result = portal.classify_response(body, 200, "http://10.0.0.1/srun_portal_success?ac_id=1")
    assert result.state == "success" and result.terminal is False


# ================================================================ login-protocols-3


class _ConnectOkHandler(_Quiet):
    def do_GET(self) -> None:  # noqa: N802
        body = b"Microsoft Connect Test"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_lp3_custom_probe_url_with_portal_tokens_stays_online() -> None:
    httpd, thread = _serve(_ConnectOkHandler)
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        for path in ("/portal/connecttest.txt", "/auth/connecttest.txt", "/login/check", "/eportal/ok"):
            result = probe.probe(base + path, timeout=10.0)
            assert result.online, (path, result)
            assert result.status == "online", (path, result)
    finally:
        _stop(httpd, thread)


# ================================================================ login-protocols-4


def test_lp4_capture_login_json_preserves_scalar_types(monkeypatch) -> None:  # noqa: ANN001
    captured: dict = {}

    def fake_fetch(opener, url, **kwargs):  # noqa: ANN001
        captured["url"] = url
        captured["data"] = kwargs.get("data")
        captured["method"] = kwargs.get("method")
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    acc = _account(portal_url="http://10.0.0.1/", username="u1", password="p1")
    capture_def = {
        "url": "http://10.0.0.1/api/login",
        "method": "POST",
        "content_type": "application/json",
        "json": {
            "username": capture_mod.PH_USER,
            "password": capture_mod.PH_PW,
            "login_type": 1,
            "remember": True,
            "nested": {
                "count": 2,
                "ok": False,
                "user": capture_mod.PH_USER,
                "list": [1, capture_mod.PH_PW, True, None],
            },
            "none": None,
        },
    }
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, "", acc.portal_url, {})
    )
    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    _stub_probe_online(monkeypatch)
    result = portal.capture_login(acc, capture_def, timeout=5.0)
    assert result.ok, result
    raw = captured["data"].decode("utf-8")
    payload = json.loads(raw)
    assert payload["username"] == "u1"
    assert payload["password"] == "p1"
    assert payload["login_type"] == 1 and isinstance(payload["login_type"], int)
    assert payload["remember"] is True
    assert payload["nested"] == {
        "count": 2,
        "ok": False,
        "user": "u1",
        "list": [1, "p1", True, None],
    }
    assert payload["none"] is None
    assert '"login_type": 1' in raw
    assert '"remember": true' in raw
    assert '"True"' not in raw and '"1"' not in raw


# ================================================================ login-protocols-5


def test_lp5_http_login_status_errors_hide_final_url_query(monkeypatch) -> None:  # noqa: ANN001
    acc = _account(portal_url="http://10.0.0.1/login")
    final_with_query = "http://10.0.0.1/login?user=20231234567&ticket=ST-9"
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (0, "", final_with_query, {"error": "refused"}),
    )
    events: list[tuple[str, str]] = []
    r0 = portal.http_login(
        acc, timeout=1.0, on_progress=lambda stage, msg: events.append((stage, msg))
    )
    assert r0.state == "error"
    assert r0.detail == "url=http://10.0.0.1/login"
    assert "?" not in r0.detail and "ticket" not in r0.detail
    assert all("?" not in msg for _, msg in events)

    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (503, "", final_with_query, {})
    )
    r1 = portal.http_login(acc, timeout=1.0)
    assert r1.state == "error" and "503" in r1.message
    assert r1.detail == "url=http://10.0.0.1/login"
    assert "?" not in r1.detail and "user=" not in r1.detail


def test_lp5_capture_login_landing_failure_detail_hides_query(monkeypatch) -> None:  # noqa: ANN001
    landing = "http://10.0.0.1/login?wlanuserip=1.2.3.4&ticket=ST-9"
    acc = _account(portal_url=landing)
    capture_def = {
        "url": "http://10.0.0.1/api/login",
        "method": "POST",
        "fields": {"user": capture_mod.PH_USER},
    }
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (0, "", landing, {"error": "refused"})
    )
    result = portal.capture_login(acc, capture_def, timeout=1.0)
    assert result.state == "error"
    assert result.detail == "url=http://10.0.0.1/login"
    assert "?" not in result.detail
    assert "ticket" not in result.detail and "wlanuserip" not in result.detail


def test_lp5_browser_login_already_online_detail_hides_query(monkeypatch) -> None:  # noqa: ANN001
    page = _FakePage(
        landed_url="https://10.0.0.1/srun_portal_success?wlanuserip=1.2.3.4&ticket=ST-9"
    )
    _install_playwright(monkeypatch, page)
    acc = _account(portal_url="http://10.0.0.1/login?user=u&foo=SECRET")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "already_online"
    assert result.detail == "url=https://10.0.0.1/srun_portal_success"
    assert "?" not in result.detail and "ticket" not in result.detail
    assert "user=" not in result.detail and "SECRET" not in result.detail


# ================================================================ login-protocols-6


def test_lp6_fetch_follow_referer_is_previous_hop(monkeypatch) -> None:  # noqa: ANN001
    calls: list[tuple[str, str]] = []

    def fake_fetch(opener, url, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        calls.append((url, referer))
        if url == "http://h/a":
            return 302, "", "http://h/next1", {"location": "/next1"}
        if url == "http://h/next1":
            return 302, "", "http://h/next2", {"location": "/next2"}
        return 200, "ok", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    status, body, final_url, _hdrs = portal._fetch_follow(
        object(), "http://h/a", referer="", timeout=5.0, max_redirects=5
    )
    assert (status, body, final_url) == (200, "ok", "http://h/next2")
    assert calls == [
        ("http://h/a", ""),
        ("http://h/next1", "http://h/a"),
        ("http://h/next2", "http://h/next1"),
    ]


# ================================================================ login-protocols-7


_HINT_PAGE = (
    "<html><head><script>"
    'var CONFIG = { page:"account", ip:"10.110.3.4", ac_id:"8", enc:"srun_bx1" };'
    "</script></head><body>portal</body></html>"
).encode("utf-8")


def _make_portal_page_servers(cert_file: Path, key_file: Path):
    class HttpsHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/srun_portal_pc":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(_HINT_PAGE)))
                self.end_headers()
                self.wfile.write(_HINT_PAGE)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

    httpsd, https_thread = _start_https(HttpsHandler, cert_file, key_file)
    httpd, thread = _serve(_make_redirect_handler(httpsd.server_address[1]))
    return httpd, thread, httpsd, https_thread


def test_lp7_fetch_portal_page_retries_self_signed_https_after_http_redirect(
    shared_self_signed_cert: tuple[Path, Path],
) -> None:
    httpd, thread, httpsd, https_thread = _make_portal_page_servers(*shared_self_signed_cert)
    hp = httpd.server_address[1]
    try:
        url = f"http://127.0.0.1:{hp}/srun_portal_pc?ac_id=8"
        body = portal._fetch_portal_page(url, timeout=15.0)
        assert "CONFIG" in body, body
        assert portal._parse_portal_page_hints(body) == {
            "ip": "10.110.3.4",
            "ac_id": "8",
            "enc": "srun_bx1",
        }
        assert portal._ip_from_portal_page(url, timeout=15.0) == "10.110.3.4"
    finally:
        _stop(httpd, thread)
        _stop(httpsd, https_thread)


# ================================================================ login-protocols-8


@pytest.mark.parametrize(
    "host",
    ["10.0.0.1", "192.168.1.1", "172.16.5.4", "127.0.0.1", "localhost", "::1", "8.8.8.8"],
)
def test_lp8_detect_dns_hijack_skips_ip_literals(host: str) -> None:
    assert discovery.detect_dns_hijack(host) is None


def test_lp8_domain_hijack_detection_still_works(monkeypatch) -> None:  # noqa: ANN001
    calls: list[str] = []

    def fake_getaddrinfo(host, port):  # noqa: ANN001
        calls.append(host)
        return [(2, 1, 6, "", ("10.110.168.53", 0))]

    monkeypatch.setattr(discovery.socket, "getaddrinfo", fake_getaddrinfo)
    assert discovery.detect_dns_hijack("portal.school.edu.cn") == "10.110.168.53"
    calls.clear()
    assert discovery.detect_dns_hijack("10.0.0.1") is None
    assert calls == []


# ================================================================ login-protocols-9


def test_lp9_ruijie_login_coerces_non_string_query_string(monkeypatch) -> None:  # noqa: ANN001
    calls: list[dict] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001
        calls.append({"url": url, "form": kwargs.get("form")})
        if "pageInfo" in url:
            return 200, '{"publicKeyExponent":"","publicKeyModulus":""}', {}
        return 200, '{"result":"fail","message":"bad"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, _message, _detail = ruijie.login(
        "http://10.0.0.1/eportal/index.jsp",
        "u",
        "p",
        query_string=123,
        insecure=True,
        timeout=1.0,
    )
    assert state == "failed"
    assert calls and calls[0]["form"]["queryString"] == "123"
    assert all(isinstance(item["form"].get("queryString", ""), str) for item in calls)


def test_lp9_portal_ruijie_login_coerces_querystring_and_catches_type_error(
    monkeypatch,  # noqa: ANN001
) -> None:
    seen: dict = {}

    def fake_login(base, username, password, **kwargs):  # noqa: ANN001
        seen.update(kwargs)
        raise ruijie.RuijieError("stop-here")

    monkeypatch.setattr(ruijie, "login", fake_login)
    acc = _account(
        portal_url="http://10.0.0.1/eportal/index.jsp",
        extra_fields={"queryString": 123},
    )
    result = portal.ruijie_login(acc)
    assert result.state == "error"
    assert seen["query_string"] == "123"

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise TypeError("bad query_string")

    monkeypatch.setattr(ruijie, "login", boom)
    result2 = portal.ruijie_login(acc)
    assert result2.state == "error"
    assert "TypeError" in result2.message


# ================================================================ login-protocols-10


def _make_logout_servers(cert_file: Path, key_file: Path):
    class HttpsHandler(_Quiet):
        def _send(self, code: int, body: bytes = b"") -> None:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _route(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/eportal/portal/logout":
                self._send(200, b'{"result":1,"ret_code":1,"msg":"logout ok"}')
            elif path == "/eportal/InterFace.do":
                self._send(200, b'{"result":"success","message":"logout ok"}')
            else:
                self._send(404, b"")

        def do_GET(self) -> None:  # noqa: N802
            self._route()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self._route()

    httpsd, https_thread = _start_https(HttpsHandler, cert_file, key_file)
    httpd, thread = _serve(_make_redirect_handler(httpsd.server_address[1]))
    return httpd, thread, httpsd, https_thread


def test_lp10_logout_retries_self_signed_https_after_http_redirect(
    shared_self_signed_cert: tuple[Path, Path],
) -> None:
    httpd, thread, httpsd, https_thread = _make_logout_servers(*shared_self_signed_cert)
    hp = httpd.server_address[1]
    try:
        state, message, _detail = drcom.logout(
            f"http://127.0.0.1:{hp}/eportal/portal/login",
            username="u",
            ip="1.2.3.4",
            mac="aabbccddeeff",
            timeout=15.0,
        )
        assert state == "success", message

        state, message, _detail = ruijie.logout(
            f"http://127.0.0.1:{hp}/eportal/index.jsp?wlanuserip=1.2.3.4",
            query_string="wlanuserip=1.2.3.4",
            timeout=15.0,
        )
        assert state == "success", message
    finally:
        _stop(httpd, thread)
        _stop(httpsd, https_thread)


def test_lp10_logout_honors_stop_event() -> None:
    stop = threading.Event()
    stop.set()
    state, message, _detail = drcom.logout(
        "http://127.0.0.1:9/eportal/portal/login", stop=stop
    )
    assert state == "error" and "停止" in message

    state, message, _detail = ruijie.logout(
        "http://127.0.0.1:9/eportal/index.jsp", stop=stop
    )
    assert state == "error" and "停止" in message


# ================================================================ fix-regressions-7


def test_fr7_detail_url_malformed_strips_userinfo_before_query() -> None:
    malformed = "http://alice:pw@10.0.0.5:99999/login?token=abc#frag"
    detail = portal._detail_url(malformed)
    assert detail == "http://10.0.0.5:99999/login"
    assert "alice" not in detail and "pw" not in detail and "@" not in detail
    assert "?" not in detail and "token" not in detail and "#" not in detail

    malformed_bracket = "http://alice:pw@[bad]/login?x=1"
    detail2 = portal._detail_url(malformed_bracket)
    assert "alice" not in detail2 and "pw" not in detail2 and "@" not in detail2
    assert "?" not in detail2 and "x=1" not in detail2


# ================================================================ storage-config-4


def _good_rule(identifier: str, name: str) -> dict:
    return {
        "id": identifier,
        "name": name,
        "match_url": ["srun_portal"],
        "login_mode": "srun",
        "password_mode": "plain",
    }


def _cli_profiles_validate() -> int:
    from campusnet import cli as cli_mod

    return cli_mod.main(["profiles", "--validate"])


def test_sc4_env_dir_missing_is_reported(tmp_path: Path, monkeypatch, capsys) -> None:  # noqa: ANN001
    missing = tmp_path / "no-such-profiles"
    monkeypatch.setenv(profiles.USER_DIR_ENV, str(missing))
    items, errors = profiles.validate_all()
    assert items, "内置规则仍应加载"
    assert any(str(missing) in err and "不存在" in err for err in errors), errors
    assert _cli_profiles_validate() == 1
    captured = capsys.readouterr()
    assert "[FAIL]" in captured.err and str(missing) in captured.err

    not_dir = tmp_path / "not-a-dir.txt"
    not_dir.write_text("x", encoding="utf-8")
    monkeypatch.setenv(profiles.USER_DIR_ENV, str(not_dir))
    _items2, errors2 = profiles.validate_all()
    assert any(str(not_dir) in err and "不是目录" in err for err in errors2), errors2


def test_sc4_duplicate_ids_inside_user_dir_are_reported(
    tmp_path: Path, monkeypatch, capsys  # noqa: ANN001
) -> None:
    custom = tmp_path / "profiles"
    custom.mkdir()
    (custom / "a.json").write_text(
        json.dumps(_good_rule("dup-x", "A"), ensure_ascii=False), encoding="utf-8"
    )
    (custom / "b.json").write_text(
        json.dumps(_good_rule("dup-x", "B"), ensure_ascii=False), encoding="utf-8"
    )
    # 用户规则覆盖内置 id 仍属合法，不该被当作目录内重复
    (custom / "c.json").write_text(
        json.dumps(_good_rule("srun", "Override"), ensure_ascii=False), encoding="utf-8"
    )
    monkeypatch.setenv(profiles.USER_DIR_ENV, str(custom))
    items, errors = profiles.validate_all()
    assert any("规则 id 重复" in err and "dup-x" in err for err in errors), errors
    assert not any("srun" in err and "重复" in err for err in errors), errors
    assert any(item.id == "dup-x" for item in items)
    assert _cli_profiles_validate() == 1
    captured = capsys.readouterr()
    assert "dup-x" in captured.err
