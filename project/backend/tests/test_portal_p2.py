"""portal.py 审查 P2 回归：页面提示、探活统一、会话复核、嵌套登录、302、802.1X 等。"""

from __future__ import annotations

import threading
import urllib.parse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import portal
from campusnet.probe import ProbeResult
from campusnet.storage import Account


@contextmanager
def _server(handler_cls):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------- P2-10：畸形 URL 不能让解析抛异常 ----------


def test_usable_portal_url_malformed_url_returns_empty() -> None:
    assert portal._usable_portal_url("http://[::1", "http://10.0.0.1/") == ""
    assert portal._usable_portal_url("http://[bad]/x", "http://10.0.0.1/") == ""
    html = '<iframe src="http://[::1"></iframe>'
    assert portal.portal_frame_urls(html, "http://10.0.0.1/") == []


# ---------- tests-quality-4：_usable_portal_url 直接单测（含 3.10 方括号分支） ----------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("http://[2001:db8::1]/x", "http://[2001:db8::1]/x"),
        ("https://[2001:db8::1]:8443/login", "https://[2001:db8::1]:8443/login"),
        ("http://[bad]/x", ""),
        ("http://[::1]:70000/x", ""),
        ("", ""),
        ("javascript:alert(1)", ""),
        ("ftp://10.0.0.1/x", ""),
    ],
)
def test_usable_portal_url_direct_cases(raw: str, expected: str) -> None:
    assert portal._usable_portal_url(raw, "http://10.0.0.1/") == expected


def test_usable_portal_url_validates_bracketed_host_without_split_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """模拟 3.10 的 urlsplit（不校验方括号主机）走通显式 IPv6 校验分支。"""

    class _LegacyParts:
        def __init__(self, netloc: str) -> None:
            self.scheme = "http"
            self.netloc = netloc
            self.path = "/x"
            self.query = ""
            self.fragment = ""

        @property
        def hostname(self) -> str:
            host = self.netloc.rsplit("@", 1)[-1]
            if host.startswith("[") and "]" in host:
                return host[1 : host.index("]")]
            return host.split(":", 1)[0]

        @property
        def port(self) -> int | None:
            return None

        def _replace(self, **kwargs: object) -> "_LegacyParts":
            return self

    current: dict[str, _LegacyParts] = {}
    monkeypatch.setattr(
        portal.urllib.parse, "urljoin", lambda base, raw: raw
    )
    monkeypatch.setattr(
        portal.urllib.parse, "urlsplit", lambda url: current["parts"]
    )
    monkeypatch.setattr(
        portal.urllib.parse,
        "urlunsplit",
        lambda parts: f"{parts.scheme}://{parts.netloc}{parts.path}",
    )
    current["parts"] = _LegacyParts("[bad]")
    assert portal._usable_portal_url("http://[bad]/x", "") == ""
    current["parts"] = _LegacyParts("[2001:db8::1]")
    assert (
        portal._usable_portal_url("http://[2001:db8::1]/x", "")
        == "http://[2001:db8::1]/x"
    )


# ---------- P2-12：Dr.COM 旧式表单回退判定 ----------


def test_drcom_form_portal_detection() -> None:
    assert portal._drcom_led_to_form_portal("<html><body>login</body></html>") is True
    assert portal._drcom_led_to_form_portal("HTTP 404: not found") is True
    assert portal._drcom_led_to_form_portal("账号或密码错误") is False
    assert portal._drcom_led_to_form_portal('dr1003({"result":0})') is False


# ---------- P2-13：SRUN 页面提示抓取跟 302 / 绑卡也抓提示 ----------


class _Portal302Handler(BaseHTTPRequestHandler):
    hits: list = []

    def do_GET(self):  # noqa: N802
        type(self).hits.append(self.path)
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/srun_portal_pc?ac_id=8")
            self.end_headers()
            return
        body = (
            '<html><script>var CONFIG = { ip:"10.110.3.4", ac_id:"8", '
            "enc:'srun_bx1' };</script></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: ANN002
        return


def test_ip_from_portal_page_follows_302_entry() -> None:
    portal._PAGE_HINTS.clear()
    try:
        handler = type("H", (_Portal302Handler,), {"hits": []})
        with _server(handler) as base:
            ip = portal._ip_from_portal_page(base + "/")
            assert ip == "10.110.3.4"
            assert "/srun_portal_pc?ac_id=8" in handler.hits
            hints = portal._page_hints(base + "/")
            assert hints.get("ac_id") == "8" and hints.get("enc") == "srun_bx1"
    finally:
        portal._PAGE_HINTS.clear()


def test_bound_interface_still_collects_page_hints(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import bind as bind_mod

    portal._PAGE_HINTS.clear()
    try:
        body = '<html>var CONFIG = { ip:"10.110.3.4", ac_id:"8", enc:"srun_bx1" };</html>'
        monkeypatch.setattr(portal, "_fetch_portal_page", lambda url, timeout=6.0: body)
        url = "http://10.0.0.1/srun_portal_pc"
        with bind_mod.using("10.7.8.9"):
            assert portal._local_ip_for_portal(url) == "10.7.8.9"
            hints = portal._page_hints(url)
            assert hints["ac_id"] == "8" and hints["enc"] == "srun_bx1"
    finally:
        portal._PAGE_HINTS.clear()


# ---------- P2-17：dot1x_login 触发不等于成功 ----------


def _dot1x_account() -> Account:
    return Account(
        name="802.1X",
        portal_url="",
        probe_url="http://p",
        username="学号",
        password="pw",
        login_mode="dot1x",
        extra_fields={"dot1x_interface": "以太网"},
    )


def test_dot1x_login_offline_after_trigger_is_not_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import dot1x

    monkeypatch.setattr(portal, "DOT1X_RECHECK_WAIT", 0.0)
    monkeypatch.setattr(portal.time, "sleep", lambda *_a: pytest.fail("等待为 0 不应 sleep"))
    monkeypatch.setattr(dot1x, "connect_lan", lambda interface, **kw: (True, "ok"))
    monkeypatch.setattr(
        portal.probe_mod,
        "probe",
        lambda url, **_k: ProbeResult(False, "redirected", "portal", url),
    )
    result = portal.dot1x_login(_dot1x_account())
    assert result.ok is False
    assert result.state == "error"
    assert "复检未放行" in result.message


def test_dot1x_login_success_only_after_probe_released(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import dot1x

    monkeypatch.setattr(portal, "DOT1X_RECHECK_WAIT", 0.0)
    monkeypatch.setattr(dot1x, "connect_lan", lambda interface, **kw: (True, "ok"))
    monkeypatch.setattr(
        portal.probe_mod,
        "probe",
        lambda url, **_k: ProbeResult(True, "online", "ok", url),
    )
    result = portal.dot1x_login(_dot1x_account())
    assert result.ok and result.state == "success"


def test_dot1x_login_polls_until_released(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import dot1x

    monkeypatch.setattr(portal, "DOT1X_RECHECK_WAIT", 1.0)
    monkeypatch.setattr(portal.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(dot1x, "connect_lan", lambda interface, **kw: (True, "ok"))
    calls = {"n": 0}

    def fake_probe(url, **_k):  # noqa: ANN001, ANN202
        calls["n"] += 1
        online = calls["n"] >= 2
        return ProbeResult(online, "online" if online else "redirected", "d", url)

    monkeypatch.setattr(portal.probe_mod, "probe", fake_probe)
    result = portal.dot1x_login(_dot1x_account())
    assert result.ok and calls["n"] == 2


def test_dot1x_login_credential_failure_is_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import dot1x

    monkeypatch.setattr(
        dot1x, "connect_lan", lambda interface, **kw: (False, "EAP authentication failed")
    )
    result = portal.dot1x_login(_dot1x_account())
    assert result.state == "failed" and result.terminal is True


# ---------- P2-20：session_state 不被脚本文案误判 ----------


def _patch_fetch(monkeypatch: pytest.MonkeyPatch, result) -> None:  # noqa: ANN001
    monkeypatch.setattr(portal, "_fetch", lambda *a, **k: result)


def test_session_state_ignores_success_marker_inside_script(
    monkeypatch: pytest.MonkeyPatch, account: Account
) -> None:
    html = "<html><script>var tips = '登录成功';</script><div>请登录</div></html>"
    _patch_fetch(monkeypatch, (200, html, "http://10.0.0.1/eportal/x", {}))
    ok, _detail = portal.session_state(account)
    assert ok is None


def test_session_state_visible_marker_with_password_input_not_authenticated(
    monkeypatch: pytest.MonkeyPatch, account: Account
) -> None:
    html = (
        '<html><body><div>登录成功</div>'
        '<input type="password" name="pwd"></body></html>'
    )
    _patch_fetch(monkeypatch, (200, html, "http://10.0.0.1/eportal/x", {}))
    assert portal.session_state(account)[0] is None


# ---------- P2-21 / P2-51：嵌套 iframe + 302 跟随 + 302 登录响应 ----------


class _FlowHandler(BaseHTTPRequestHandler):
    seen: list = []
    posted: dict = {}

    def _send(self, status: int, body: str, location: str = "") -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        type(self).seen.append(("GET", parsed.path))
        if parsed.path == "/shell":
            self._send(200, '<html><body><iframe src="/frame"></iframe></body></html>')
        elif parsed.path == "/frame":
            self._send(302, "", "/login?from=frame")
        elif parsed.path == "/login":
            self._send(
                200,
                '<html><body><form action="/submit" method="post">'
                '<input name="username" type="text">'
                '<input type="password" name="password">'
                '<button type="submit">go</button></form></body></html>',
            )
        else:
            self._send(404, "not found")

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        type(self).seen.append(("POST", parsed.path))
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8")
        type(self).posted.update(
            {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
        )
        if parsed.path == "/submit":
            # 提交后 302 跳成功页：登录响应本身的 302+Location 判定（审查 P2-51）
            self._send(302, "", "/portal_success")
        else:
            self._send(404, "not found")

    def log_message(self, *args):  # noqa: ANN002
        return


def test_http_login_nested_iframe_follows_302_and_302_login_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = type("H", (_FlowHandler,), {"seen": [], "posted": {}})
    with _server(handler) as base:
        acc = Account(
            name="nested",
            portal_url=base + "/shell",
            probe_url="http://probe.invalid/x",
            username="u1",
            password="pw1",
            login_mode="http",
        )
        monkeypatch.setattr(
            portal.probe_mod,
            "probe",
            lambda url, **_k: ProbeResult(True, "online", "ok", url),
        )
        result = portal.http_login(acc, timeout=15.0)
    assert result.ok, result
    assert handler.posted["username"] == "u1" and handler.posted["password"] == "pw1"
    assert ("GET", "/frame") in handler.seen
    assert ("GET", "/login") in handler.seen
    assert ("POST", "/submit") in handler.seen


# ---------- P2-22：登录后复检统一走 probe_configured ----------


def test_manual_mode_uses_probe_configured_for_multiple_urls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    acc = Account(
        name="手动",
        portal_url="http://x",
        probe_url="http://p1.example/ok http://p2.example/ok",
        username="u",
        password="p",
        login_mode="manual",
    )

    def fake_probe(url, timeout=5.0, insecure=False):  # noqa: ANN001, ANN202
        online = url == "http://p2.example/ok"
        return ProbeResult(online, "online" if online else "unreachable", "d", url)

    monkeypatch.setattr(portal.probe_mod, "probe", fake_probe)
    result = portal._login_by_mode("manual", acc)
    assert result.state == "already_online"


def test_http_login_probe_uses_insecure_scheme_for_https_portal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    form = (
        '<form action="/do" method="post">'
        '<input name="username" type="text">'
        '<input type="password" name="password"></form>'
    )
    acc = Account(
        name="https",
        portal_url="https://10.0.0.1/login",
        probe_url="http://probe.example/ok",
        username="u",
        password="p",
        login_mode="http",
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, form, acc.portal_url, {})
    )
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: (200, '{"result":1}', "https://10.0.0.1/ok", {})
    )
    captured: dict = {}

    def fake_probe_configured(raw, timeout=5.0, insecure=False):  # noqa: ANN001, ANN202
        captured.update(raw=raw, timeout=timeout, insecure=insecure)
        return ProbeResult(True, "online", "ok", raw)

    monkeypatch.setattr(portal.probe_mod, "probe_configured", fake_probe_configured)
    result = portal.http_login(acc, timeout=15.0, insecure=False)
    assert result.ok
    assert captured["raw"] == "http://probe.example/ok"
    assert captured["insecure"] is True


# ---------- P2-23：默认 802.1X 接口不依赖 IPv4 ----------


def test_default_dot1x_interface_falls_back_to_netsh_lan_without_ipv4(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import access as access_mod
    from campusnet import dot1x

    monkeypatch.setattr(access_mod, "physical_ipv4_addresses", lambda: [])
    monkeypatch.setattr(
        dot1x,
        "lan_interfaces",
        lambda: (
            True,
            "There is 1 interface on the system:\n\n"
            "    Name                   : Ethernet\n"
            "    Description            : Intel(R) Ethernet\n"
            "    Type                   : Dedicated",
        ),
    )
    assert portal._default_dot1x_interface() == "Ethernet"


def test_default_dot1x_interface_parses_localized_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import access as access_mod
    from campusnet import dot1x

    monkeypatch.setattr(access_mod, "physical_ipv4_addresses", lambda: [])
    monkeypatch.setattr(
        dot1x,
        "lan_interfaces",
        lambda: (True, "系统上有 1 个接口:\n\n    名称                   : 以太网\n    描述 : Intel"),
    )
    assert portal._default_dot1x_interface() == "以太网"


# ---------- P1（v2.15.0 审查）：http_login / capture_login 探活优先 ----------


def test_http_login_probe_overrides_nonterminal_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 P1（login-protocols-1）：classify 判 failed 但非终态时先探活，放行即 success。

    通用「登录成功」200 页没有成功标记，classify_response 会落到「仍停留在登录页」；
    上轮只改了 browser_login 探活优先，http_login / capture_login 仍直接判失败。
    """
    form = (
        '<form action="/do" method="post">'
        '<input name="username" type="text">'
        '<input name="password" name="password"></form>'
    )
    acc = Account(
        name="ok-page",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.example/ok",
        username="u",
        password="p",
        login_mode="http",
    )
    monkeypatch.setattr(portal, "_fetch_follow", lambda *a, **k: (200, form, acc.portal_url, {}))
    monkeypatch.setattr(
        portal,
        "_fetch",
        lambda *a, **k: (200, "<html><body>登录成功</body></html>", "http://10.0.0.1/login.do", {}),
    )
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", "x"),
    )
    result = portal.http_login(acc, timeout=15.0)
    assert result.state == "success" and "探活通过" in result.message


def test_http_login_credential_failure_does_not_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """明确的凭据错误（terminal）仍以门户答复为准，不因探活通过而判成功。"""
    form = (
        '<form action="/do" method="post">'
        '<input name="username" type="text">'
        '<input name="password" name="password"></form>'
    )
    acc = Account(
        name="bad-pw",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.example/ok",
        username="u",
        password="p",
        login_mode="http",
    )
    monkeypatch.setattr(portal, "_fetch_follow", lambda *a, **k: (200, form, acc.portal_url, {}))
    monkeypatch.setattr(
        portal,
        "_fetch",
        lambda *a, **k: (200, "<html>密码错误</html>", "http://10.0.0.1/login.do", {}),
    )

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("凭据错误不应再探活")

    monkeypatch.setattr(portal.probe_mod, "probe_configured", boom)
    result = portal.http_login(acc, timeout=15.0)
    assert result.state == "failed" and result.terminal


# ---------- tests-quality-13：http_login 主流程分支覆盖 ----------

_HTTP_FORM = (
    '<form action="/do" method="post">'
    '<input name="username" type="text">'
    '<input name="password" name="password"></form>'
)


def _http_acc(**kwargs) -> Account:  # noqa: ANN003
    base = dict(
        name="http-branches",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.example/ok",
        username="u",
        password="p",
        login_mode="http",
    )
    base.update(kwargs)
    return Account(**base)


def test_http_login_empty_portal_url_returns_error() -> None:
    result = portal.http_login(_http_acc(portal_url="   "))
    assert result.state == "error" and "未配置门户地址" in result.message


def test_http_login_unreachable_portal_returns_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (0, "", "http://10.0.0.1/login", {"error": "timed out"}),
    )
    result = portal.http_login(_http_acc())
    assert result.state == "error" and "连不上门户" in result.message


def test_http_login_http_error_status_returns_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (500, "boom", "http://10.0.0.1/login", {})
    )
    result = portal.http_login(_http_acc())
    assert result.state == "error" and "HTTP 500" in result.message


def test_http_login_no_form_returns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, "<html><body>no form</body></html>", "http://10.0.0.1/login", {}),
    )
    monkeypatch.setattr(portal, "_nested_login_page", lambda *a, **k: None)
    result = portal.http_login(_http_acc())
    assert result.state == "error" and "没找到登录表单" in result.message
    assert result.detail == "forms=0"


def test_http_login_unrecognized_fields_returns_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 审查 login-protocols-3：带密码框的表单才算登录表单；这里密码框认得、
    # 账号框字段名毫无规律，应报「未能识别账号/密码字段」。
    page = (
        '<form action="/do" method="post">'
        '<input name="foo" value="1">'
        '<input type="password" name="p">'
        "</form>"
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, "http://10.0.0.1/login", {})
    )
    result = portal.http_login(_http_acc())
    assert result.state == "error" and "未能识别账号/密码字段" in result.message


def test_http_login_get_merges_action_query(monkeypatch: pytest.MonkeyPatch) -> None:
    """method=get 且 action 自带查询串时按组件合并，不能拼出 ?x=1?user=。"""
    page = (
        '<form action="/login?x=1" method="get">'
        '<input name="username" type="text">'
        '<input name="password" name="password"></form>'
    )
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, page, "http://10.0.0.1/index", {}),
    )
    seen: dict = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        seen.update(url=url, data=data)
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal.http_login(_http_acc())
    assert result.ok, result
    assert seen["data"] is None
    assert "?x=1?" not in seen["url"]
    parts = urllib.parse.urlsplit(seen["url"])
    assert parts.path == "/login"
    assert parts.query == "x=1&username=u&password=p"


def test_http_login_extra_fields_override_form_fields(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    page = (
        '<form action="/do" method="post">'
        '<input type="hidden" name="tenant" value="default">'
        '<input name="username" type="text">'
        '<input name="password" name="password"></form>'
    )
    acc = _http_acc(extra_fields={"tenant": "custom", "extra": "1"})
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, "http://10.0.0.1/login", {})
    )
    posted: dict[str, list[str]] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        posted.update(
            urllib.parse.parse_qs((data or b"").decode("utf-8"), keep_blank_values=True)
        )
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal.http_login(acc)
    assert result.ok, result
    assert posted == {
        "tenant": ["custom"],
        "extra": ["1"],
        "username": ["u"],
        "password": ["p"],
    }


def test_http_login_success_without_probe_saves_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """门户返回 success 但复检未放行：仍算受理成功并保存会话。"""
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, _HTTP_FORM, "http://10.0.0.1/login", {})
    )
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: (200, '{"result":1}', "http://10.0.0.1/ok", {})
    )
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(False, "redirected", "portal", "x"),
    )
    saves: list[tuple] = []
    monkeypatch.setattr(
        portal.session_mod, "save", lambda *a, **k: saves.append(a) or True
    )
    store = object()
    result = portal.http_login(_http_acc(), timeout=15.0, store=store)
    assert result.state == "success" and "探活未放行" in result.message
    assert saves and saves[0][0] is store


def test_fetch_preserves_explicit_method_on_the_wire() -> None:
    """_fetch 把 method 透传到 Request：PUT 发 PUT，空正文 POST 也发 POST。"""
    from http.cookiejar import CookieJar

    from campusnet import portal as portal_mod

    methods: list[str] = []

    class _VerbHandler(BaseHTTPRequestHandler):
        def _record(self):  # noqa: ANN202
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            methods.append(self.command)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_PUT = _record  # noqa: N815
        do_POST = _record  # noqa: N815

        def log_message(self, *args):  # noqa: ANN002
            return

    with _server(_VerbHandler) as base:
        opener = portal_mod._opener(CookieJar())
        status, *_ = portal_mod._fetch(
            opener, base + "/put", data=b"x=1", method="PUT", timeout=15.0
        )
        assert status == 200
        status, *_ = portal_mod._fetch(
            opener, base + "/post", data=b"", method="POST", timeout=15.0
        )
        assert status == 200
    assert methods == ["PUT", "POST"]


def test_capture_login_probe_overrides_nonterminal_failed(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 P1（login-protocols-1）：capture_login 同口径，failed 非终态先探活。"""
    acc = Account(
        name="cap-ok",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.example/ok",
        username="u",
        password="p",
        login_mode="http",
    )
    capture = {
        "url": "http://10.0.0.1/login.do",
        "method": "POST",
        "fields": {"user": "[[USER]]", "pass": "[[PW]]"},
    }
    monkeypatch.setattr(portal, "_fetch_follow", lambda *a, **k: (200, "html", acc.portal_url, {}))
    monkeypatch.setattr(
        portal,
        "_fetch",
        lambda *a, **k: (200, "<html><body>登录成功</body></html>", "http://10.0.0.1/login.do", {}),
    )
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", "x"),
    )
    result = portal.capture_login(acc, capture, timeout=15.0)
    assert result.state == "success" and "探活通过" in result.message


# ---------- 审查 review4 login-protocols-1/2：相对多段 Location 与 scheme 白名单 ----------


class _RedirectHandler(BaseHTTPRequestHandler):
    seen: list = []

    def do_GET(self):  # noqa: N802
        type(self).seen.append(self.path)
        targets = {
            "/multi": "login/index.jsp",
            "/sub": "sub/",
            "/query": "?q=1",
            "/abs": "/login/index.jsp",
        }
        if self.path in targets:
            self.send_response(302)
            self.send_header("Location", targets[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path in ("/login/index.jsp", "/sub/", "/query?q=1"):
            body = f"<html>page {self.path}</html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = f"not found {self.path}".encode("utf-8")
        self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.mark.parametrize(
    ("start", "expect_path"),
    [
        ("/multi", "/login/index.jsp"),
        ("/sub", "/sub/"),
        ("/query", "/query"),
        ("/abs", "/login/index.jsp"),
    ],
)
def test_fetch_follow_relative_multisegment_location(start: str, expect_path: str) -> None:
    """审查 login-protocols-1：相对多段 Location 只能叠加一次目录。"""
    from http.cookiejar import CookieJar

    handler = type("H", (_RedirectHandler,), {"seen": []})
    with _server(handler) as base:
        status, body, final_url, _hdrs = portal._fetch_follow(
            portal._opener(CookieJar()), base + start, timeout=15.0
        )
    parts = urllib.parse.urlsplit(final_url)
    assert status == 200, (status, body, final_url)
    assert parts.path == expect_path, final_url
    assert f"page {parts.path}" in body
    assert "/login/login/" not in final_url
    if start == "/query":
        assert parts.query == "q=1"


def test_fetch_rejects_non_http_scheme(tmp_path) -> None:
    """审查 login-protocols-2：file:// 不能交给 FileHandler 读出本地文件。"""
    from http.cookiejar import CookieJar

    secret = tmp_path / "local.txt"
    secret.write_text("<html>local file content</html>", encoding="utf-8")
    url = secret.as_uri()
    status, body, final_url, hdrs = portal._fetch(
        portal._opener(CookieJar()), url, timeout=15.0
    )
    assert status == 0 and body == "" and final_url == url
    assert hdrs.get("error") == "unsupported scheme"
    assert "local file content" not in body


def test_fetch_follow_does_not_follow_file_location(tmp_path) -> None:
    """审查 login-protocols-2：302 Location: file:// 不能读出本地文件。"""
    from http.cookiejar import CookieJar

    secret = tmp_path / "local.txt"
    secret.write_text("<html>local file content</html>", encoding="utf-8")
    file_url = secret.as_uri()

    class _ToFileHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", file_url)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):  # noqa: ANN002
            return

    with _server(_ToFileHandler) as base:
        status, body, final_url, hdrs = portal._fetch_follow(
            portal._opener(CookieJar()), base + "/", timeout=15.0
        )
    assert "local file content" not in body
    assert final_url == base + "/"
    assert status == 302 and "location" not in hdrs


def test_http_login_file_location_does_not_raise_typeerror(tmp_path) -> None:
    """审查 login-protocols-2：file:// 响应不能变成 status=None 让 status>=400 抛 TypeError。"""
    secret = tmp_path / "local.txt"
    secret.write_text("<html>local file content</html>", encoding="utf-8")
    file_url = secret.as_uri()

    class _ToFileHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(302)
            self.send_header("Location", file_url)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):  # noqa: ANN002
            return

    with _server(_ToFileHandler) as base:
        acc = Account(
            name="fileloc",
            portal_url=base + "/",
            probe_url="http://probe.invalid/ok",
            username="u",
            password="p",
            login_mode="http",
        )
        result = portal.http_login(acc, timeout=15.0)
    assert result.state == "error"
    assert "local file content" not in result.detail


def test_http_login_rejects_file_scheme_form_action(tmp_path, monkeypatch) -> None:
    """审查 login-protocols-2：<form action=file://...> 不发请求也不读本地文件。"""
    secret = tmp_path / "local.txt"
    secret.write_text("<html>local file content</html>", encoding="utf-8")
    page = (
        f'<form action="{secret.as_uri()}" method="post">'
        '<input name="username" type="text">'
        '<input type="password" name="password"></form>'
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, "http://10.0.0.1/login", {})
    )
    called: list[int] = []
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: called.append(1) or (200, "", "", {})
    )
    result = portal.http_login(_http_acc(), timeout=15.0)
    assert result.state == "error" and "http/https" in result.message
    assert called == []


# ---------- 审查 review4 login-protocols-3：无密码框表单不是登录表单 ----------


def test_pick_login_form_prefers_password_form_over_search_form() -> None:
    page = (
        '<form action="/search" method="get">'
        '<input type="text" name="q"><input name="a"><input name="b"></form>'
        '<form action="/login" method="post">'
        '<input type="text" name="user"><input type="password" name="pwd"></form>'
    )
    form = portal.pick_login_form(portal.parse_forms(page))
    assert form is not None and form.action == "/login"


class _SearchShellHandler(BaseHTTPRequestHandler):
    seen: list = []
    posted: dict = {}

    def _send(self, status: int, body: str, location: str = "") -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        type(self).seen.append(("GET", parsed.path))
        if parsed.path == "/":
            self._send(
                200,
                '<html><body><form action="/search"><input type="text" name="q">'
                "<button>搜索</button></form><iframe src=\"/login\"></iframe></body></html>",
            )
        elif parsed.path == "/login":
            self._send(
                200,
                '<html><body><form action="/do" method="post">'
                '<input name="username" type="text">'
                '<input type="password" name="password"></form></body></html>',
            )
        else:
            self._send(404, "not found")

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        type(self).seen.append(("POST", parsed.path))
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8")
        type(self).posted.update(
            {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
        )
        self._send(302, "", "/portal_success")

    def log_message(self, *args):  # noqa: ANN002
        return


def test_http_login_search_form_falls_through_to_nested_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 login-protocols-3：页面同时有搜索表单与 iframe 登录框时要进嵌套页登录。"""
    handler = type("H", (_SearchShellHandler,), {"seen": [], "posted": {}})
    with _server(handler) as base:
        acc = Account(
            name="search-shell",
            portal_url=base + "/",
            probe_url="http://probe.invalid/x",
            username="u1",
            password="pw1",
            login_mode="http",
        )
        monkeypatch.setattr(
            portal.probe_mod,
            "probe",
            lambda url, **_k: ProbeResult(True, "online", "ok", url),
        )
        result = portal.http_login(acc, timeout=15.0)
    assert result.ok, result
    assert handler.posted["username"] == "u1" and handler.posted["password"] == "pw1"
    assert ("GET", "/login") in handler.seen
    assert ("POST", "/do") in handler.seen


def test_session_state_ignores_search_form_on_authenticated_page(
    monkeypatch: pytest.MonkeyPatch, account: Account
) -> None:
    """审查 login-protocols-3：已登录页上的普通表单不能判成「仍返回登录表单」。"""
    html = '<html><form action="/search"><input name="q"></form><div>登录成功</div></html>'
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: (200, html, "http://10.0.0.1/eportal/index.jsp", {})
    )
    ok, detail = portal.session_state(account)
    assert ok is True and "已认证" in detail


# ---------- 审查 review4 login-protocols-5：https 自签 probe_url 复检跳过证书校验 ----------


@pytest.mark.parametrize(
    ("probe_url", "expect_insecure"),
    [
        ("https://10.0.0.1/success.html", True),
        ("http://10.0.0.1/success.html", False),
    ],
)
def test_probe_login_passes_insecure_for_https_probe_url(
    probe_url: str, expect_insecure: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict = {}

    def fake_probe_configured(raw, **kwargs):  # noqa: ANN001, ANN202
        captured.update(kwargs)
        return ProbeResult(True, "online", "ok", raw)

    acc = Account(name="p", portal_url="", probe_url=probe_url, username="u", password="p")
    monkeypatch.setattr(portal.probe_mod, "probe_configured", fake_probe_configured)
    portal._probe_login(acc, 5.0)
    assert bool(captured.get("insecure")) is expect_insecure


def test_manual_mode_https_probe_url_skips_cert_verify(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_probe(url, timeout=5.0, insecure=False):  # noqa: ANN001, ANN202
        seen.update(url=url, insecure=insecure)
        return ProbeResult(False, "redirected", "d", url)

    acc = Account(
        name="手动",
        portal_url="http://x",
        probe_url="https://10.0.0.1/success.html",
        username="u",
        password="p",
        login_mode="manual",
    )
    monkeypatch.setattr(portal.probe_mod, "probe", fake_probe)
    portal._login_by_mode("manual", acc)
    assert seen["insecure"] is True


# ---------- 审查 review4 login-protocols-9：stop 贯通嵌套抓取 / 重定向链 / 协议模式 ----------


def test_fetch_follow_honors_stop_between_hops(monkeypatch: pytest.MonkeyPatch) -> None:
    stop = threading.Event()
    calls: list[str] = []

    def fake_fetch(opener, url, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        if len(calls) == 1:
            stop.set()
            return 302, "", "http://10.0.0.1/two", {"location": "/two"}
        return 200, "never", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    status, _body, final_url, _hdrs = portal._fetch_follow(
        object(), "http://10.0.0.1/one", timeout=1.0, stop=stop
    )
    assert calls == ["http://10.0.0.1/one"]
    assert status == 302 and final_url == "http://10.0.0.1/two"


def test_nested_login_page_returns_none_when_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    stop = threading.Event()
    stop.set()
    calls: list[str] = []

    def fake_fetch(opener, url, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        return 200, "<html>login</html>", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    got = portal._nested_login_page(
        object(), '<iframe src="/login"></iframe>', "http://10.0.0.1/", timeout=1.0, stop=stop
    )
    assert got is None and calls == []


def test_nested_login_page_stops_after_current_target(monkeypatch: pytest.MonkeyPatch) -> None:
    stop = threading.Event()
    calls: list[str] = []

    def fake_fetch(opener, url, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        stop.set()
        return 200, "<html>shell</html>", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    page = '<iframe src="/a"></iframe><iframe src="/b"></iframe>'
    got = portal._nested_login_page(
        object(), page, "http://10.0.0.1/", timeout=1.0, stop=stop
    )
    assert got is None and calls == ["http://10.0.0.1/a"]


def test_nested_login_page_respects_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    calls: list[str] = []

    def fake_fetch(opener, url, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        return 200, "<html>empty</html>", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    page = '<iframe src="/a"></iframe><iframe src="/b"></iframe>'
    got = portal._nested_login_page(
        object(),
        page,
        "http://10.0.0.1/",
        timeout=1.0,
        deadline=time.monotonic() - 1.0,
    )
    assert got is None and calls == []


@pytest.mark.parametrize(
    "mode", ["srun", "drcom", "eportal", "ruijie", "pppoe", "dot1x", "manual", "http"]
)
def test_login_by_mode_stops_before_protocol_call(mode: str) -> None:
    stop = threading.Event()
    stop.set()
    acc = Account(
        name="m",
        portal_url="http://10.0.0.1/eportal/",
        probe_url="http://p/x",
        username="u",
        password="p",
        login_mode=mode,
    )
    result = portal._login_by_mode(mode, acc, stop=stop)
    assert result.state == "error" and "中断" in result.message


def test_protocol_wrappers_accept_stop_and_interrupt() -> None:
    stop = threading.Event()
    stop.set()
    acc = Account(
        name="m",
        portal_url="http://10.0.0.1/eportal/",
        probe_url="http://p/x",
        username="u",
        password="p",
    )
    for fn in (
        portal.srun_login,
        portal.drcom_login,
        portal.eportal_login,
        portal.ruijie_login,
        portal.pppoe_login,
        portal.dot1x_login,
    ):
        result = fn(acc, stop=stop)
        assert result.state == "error" and "中断" in result.message, fn.__name__


def test_srun_login_stop_after_submit_skips_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    from types import SimpleNamespace

    from campusnet import srun as srun_mod

    stop = threading.Event()

    def fake_srun(config, on_progress=None, stop=None):  # noqa: ANN001, ANN202
        stop_event.set()
        return True, "登录成功"

    stop_event = stop
    monkeypatch.setattr(srun_mod, "srun_login", fake_srun)
    monkeypatch.setattr(portal, "srun_config_for", lambda *a, **k: SimpleNamespace(ip="10.0.0.9"))
    monkeypatch.setattr(
        portal.probe_mod, "probe", lambda *a, **k: pytest.fail("停止后不应探活")
    )
    acc = Account(
        name="s",
        portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8",
        username="u",
        password="p",
    )
    result = portal.srun_login(acc, stop=stop)
    assert result.state == "error" and "中断" in result.message


# ---------- 审查 review5 login-protocols-9：for 循环内复查 NESTED_PAGE_LIMIT ----------


def test_nested_login_page_never_exceeds_page_limit_with_many_iframes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """首页 2 个 iframe、每个子页 6 个 iframe：抓取次数必须停在 NESTED_PAGE_LIMIT（以前 8 次）。"""
    calls: list[str] = []

    def fake_fetch(opener, url, **kwargs):  # noqa: ANN001, ANN202
        calls.append(url)
        if url.endswith("/a") or url.endswith("/b"):
            kids = "".join(f'<iframe src="{url}/{i}"></iframe>' for i in range(6))
            return 200, f"<html>{kids}</html>", url, {}
        return 200, "<html>empty</html>", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    page = '<iframe src="/a"></iframe><iframe src="/b"></iframe>'
    got = portal._nested_login_page(object(), page, "http://10.0.0.1/", timeout=1.0)
    assert got is None
    assert len(calls) == portal.NESTED_PAGE_LIMIT
