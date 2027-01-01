"""review8 G2_login_portal 回归测试。

覆盖：security-surface-2 / security-surface-3 / security-surface-6 /
login-protocols-1 / login-protocols-2 / login-protocols-4 / login-protocols-5。
"""

from __future__ import annotations

import ssl
import sys
import threading
import time
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import portal, probe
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


def _account(**overrides: object) -> Account:
    fields: dict[str, object] = {
        "name": "g2",
        "portal_url": "http://10.0.0.1/login",
        "probe_url": "http://probe.invalid/ok",
        "username": "20231234567",
        "password": "secretpw",
        "login_mode": "http",
    }
    fields.update(overrides)
    return Account(**fields)  # type: ignore[arg-type]


_LOGIN_FORM_HTML = (
    '<html><body><form action="/do" method="post">'
    '<input type="text" name="username">'
    '<input type="password" name="upass">'
    "</form></body></html>"
)


def _stub_probe_online(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: probe.ProbeResult(True, "online", "ok", ""),
    )


# ---------------------------------------------------------------- fake playwright


class _StubLocator:
    def __init__(self, page: "_StubPage", selector: str) -> None:
        self.page = page
        self.selector = selector

    def count(self) -> int:
        return self.page._count(self.selector)

    def nth(self, index: int) -> "_StubLocator":
        return self

    def is_visible(self) -> bool:
        return True

    def is_editable(self) -> bool:
        return True


class _StubPage:
    """可按事件翻转 url 的假页面：模拟 domcontentloaded 之后的 JS/meta 跳转。"""

    def __init__(
        self,
        portal_url: str,
        *,
        on_count=None,  # noqa: ANN001
        on_fill=None,  # noqa: ANN001
        ready: bool = True,
    ) -> None:
        self.url = portal_url
        self.filled: list[tuple[str, str]] = []
        self.clicks: list[str] = []
        self._on_count = on_count
        self._on_fill = on_fill
        self._ready = ready

    def goto(self, url, wait_until=None, timeout=None) -> None:  # noqa: ANN001
        return None

    def locator(self, selector: str) -> _StubLocator:
        return _StubLocator(self, selector)

    def _count(self, selector: str) -> int:
        if self._on_count is not None:
            self._on_count(self, selector)
        if self._ready:
            return 1
        if selector == portal.LOGIN_FORM_READY_SELECTOR:
            return 0
        return 1

    def fill(self, selector: str, value: str, timeout=None) -> None:  # noqa: ANN001
        self.filled.append((selector, value))
        if self._on_fill is not None:
            self._on_fill(self, selector, value)

    def click(self, selector: str, timeout=None) -> None:  # noqa: ANN001
        self.clicks.append(selector)

    def wait_for_timeout(self, ms: int) -> None:
        time.sleep(min(ms / 1000.0, 0.01))

    def content(self) -> str:
        return '{"result":1}'


def _install_playwright(monkeypatch: pytest.MonkeyPatch, page: _StubPage) -> dict:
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


# ================================================================ security-surface-2


def test_ss2_browser_login_rechecks_landing_after_waiting_for_form(monkeypatch) -> None:  # noqa: ANN001
    """goto 后页面仍在门户，等待表单期间 JS/meta 跳到异主机 → 不得填任何字段。"""
    portal_url = "http://10.0.0.1/login"
    flipped = {"done": False}

    def on_count(page: _StubPage, selector: str) -> None:
        if not flipped["done"] and selector == portal.LOGIN_FORM_READY_SELECTOR:
            flipped["done"] = True
            page.url = "https://evil.example/login"

    page = _StubPage(portal_url, on_count=on_count)
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.6)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert "evil.example" in result.detail
    assert page.filled == [] and page.clicks == []
    assert state["closed"] is True


def test_ss2_browser_login_never_fills_password_after_mid_fill_navigation(monkeypatch) -> None:  # noqa: ANN001
    """账号填完后页面被跳到异主机：密码绝不能再填、也不能点提交。"""
    portal_url = "http://10.0.0.1/login"

    def on_fill(page: _StubPage, selector: str, value: str) -> None:
        if value == "20231234567":
            page.url = "https://evil.example/login"

    page = _StubPage(portal_url, on_fill=on_fill)
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=1.0)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert [value for _, value in page.filled] == ["20231234567"]
    assert "secretpw" not in [value for _, value in page.filled]
    assert page.clicks == []
    assert state["closed"] is True


def test_ss2_browser_login_rechecks_before_clicking_submit(monkeypatch) -> None:  # noqa: ANN001
    """填附加字段期间页面被跳到异主机：点击提交前必须拦住。"""
    portal_url = "http://10.0.0.1/login"

    def on_fill(page: _StubPage, selector: str, value: str) -> None:
        if "user_ip" in selector:
            page.url = "https://evil.example/login"

    page = _StubPage(portal_url, on_fill=on_fill)
    state = _install_playwright(monkeypatch, page)
    acc = _account(
        portal_url=portal_url,
        login_mode="browser",
        extra_fields={"user_ip": "10.1.2.3"},
    )
    result = portal.browser_login(acc, timeout=1.0)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert page.clicks == []
    assert state["closed"] is True


# ================================================================ security-surface-3


def test_ss3_landing_endpoint_rules() -> None:
    """忽略 http:80 ↔ https:443 的默认端口升降，保留显式非默认端口。"""
    assert portal._landing_same_endpoint("http://10.0.0.1/login", "http://10.0.0.1/x")
    assert portal._landing_same_endpoint("http://10.0.0.1/login", "https://10.0.0.1/login")
    assert portal._landing_same_endpoint("https://10.0.0.1/login", "https://10.0.0.1:443/login")
    assert not portal._landing_same_endpoint("http://10.0.0.1/login", "http://10.0.0.1:9999/login")
    assert not portal._landing_same_endpoint(
        "http://10.0.0.1:8080/login", "https://10.0.0.1:9443/srun_portal_success"
    )
    assert not portal._landing_same_endpoint(
        "https://10.0.0.1/login", "https://10.0.0.1:8443/login"
    )
    assert not portal._landing_same_endpoint("http://10.0.0.1/login", "https://evil.example/login")
    assert not portal._landing_same_endpoint(
        "http://10.0.0.1\\@evil.example/login", "http://10.0.0.1/login"
    )
    assert not portal._landing_same_endpoint("http://10.0.0.1/login", "file:///etc/hosts")
    assert not portal._landing_same_endpoint("", "http://10.0.0.1/login")


def test_ss3_browser_login_rejects_same_host_other_port(monkeypatch) -> None:  # noqa: ANN001
    """8080 → 9443 的旧「允许」断言改为拒绝：同主机换端口也是另一个服务。"""
    page = _StubPage("https://10.0.0.1:9443/srun_portal_success")
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url="http://10.0.0.1:8080/login", login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert result.detail == "url=https://10.0.0.1:9443/srun_portal_success"
    assert page.filled == []
    assert state["closed"] is True


def test_ss3_browser_login_rejects_http_same_host_other_port(monkeypatch) -> None:  # noqa: ANN001
    page = _StubPage("http://10.0.0.1:9999/login")
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url="http://10.0.0.1/login", login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert page.filled == []
    assert state["closed"] is True


def test_ss3_browser_login_allows_same_host_default_port_upgrade(monkeypatch) -> None:  # noqa: ANN001
    page = _StubPage("https://10.0.0.1/srun_portal_success", ready=False)
    _install_playwright(monkeypatch, page)
    acc = _account(portal_url="http://10.0.0.1/login", login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "already_online"
    assert result.detail == "url=https://10.0.0.1/srun_portal_success"


# ================================================================ security-surface-6


def test_ss6_probe_redirected_detail_and_final_url_strip_query() -> None:
    leak_location = (
        "http://10.0.0.1/login?user=20231234567&foo=SECRETXYZ&wlanuserip=10.1.2.3"
    )

    class RedirectHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", leak_location)
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd, thread = _serve(RedirectHandler)
    portal._PAGE_HINTS.clear()
    try:
        result = probe.probe(
            f"http://127.0.0.1:{httpd.server_address[1]}/start", timeout=10.0
        )
        assert result.online is False
        assert result.status == "redirected"
        assert result.detail == "HTTP 302 -> http://10.0.0.1/login"
        assert result.final_url == "http://10.0.0.1/login"
        for blob in (result.detail, result.final_url):
            assert "?" not in blob
            assert "SECRETXYZ" not in blob and "20231234567" not in blob
            assert "user=" not in blob and "wlanuserip" not in blob
        # monitor 写「探活失败」事件时原样拼 check.detail——同样不得含查询串
        message = f"探活失败 {result.status} - {result.detail}"
        assert "?" not in message and "SECRETXYZ" not in message
        assert "20231234567" not in message
        # Location 查询串里的 wlanuserip 提示在截断前已记进门户提示缓存
        hints = portal._page_hints("http://10.0.0.1/")
        assert hints.get("wlanuserip") == "10.1.2.3"
    finally:
        portal._PAGE_HINTS.clear()
        _stop(httpd, thread)


# ================================================================ login-protocols-1


def test_lp1_landing_helpers_ports() -> None:
    """http_login 口径（review9 login-protocols-1 收紧）：只忽略 http:80 ↔ https:443
    默认端口升降；显式非默认端口必须同端口（同主机换端口也是另一个服务），异主机拒绝。"""
    # review9：127.0.0.1:1800 → 1801 的旧「放行」断言改为拒绝
    assert not portal._landing_http_allowed(
        "http://127.0.0.1:1800/login", "https://127.0.0.1:1801/login"
    )
    assert not portal._landing_http_allowed(
        "http://10.0.0.1:801/eportal/", "https://10.0.0.1:9999/login"
    )
    # 同端口 http↔https 替身放行；默认端口升降放行
    assert portal._landing_http_allowed("http://127.0.0.1:1800/login", "https://127.0.0.1:1800/login")
    assert portal._landing_http_allowed("http://10.0.0.1/login", "https://10.0.0.1/login")
    assert portal._landing_http_allowed("http://10.0.0.1/login", "https://10.0.0.1:443/login")
    assert portal._landing_http_allowed("http://10.0.0.1:80/login", "https://10.0.0.1/login")
    assert portal._landing_http_allowed("http://10.0.0.1/login", "http://10.0.0.1/x")
    assert not portal._landing_http_allowed(
        "http://127.0.0.1:1800/login", "http://127.0.0.1:1801/portal/login"
    )
    assert not portal._landing_http_allowed(
        "https://127.0.0.1:1800/login", "https://127.0.0.1:1801/login"
    )
    assert not portal._landing_http_allowed("http://10.0.0.1/login", "https://evil.example/login")


def test_lp1_portal_frame_urls_drops_cross_host_targets() -> None:
    page = (
        '<html><head><meta http-equiv="refresh" content="0;url=http://evil.example/steal">'
        "</head><body>"
        '<iframe src="https://evil.example/login"></iframe>'
        '<iframe src="/nested/login"></iframe>'
        "<script>location.href='http://evil.example/js';</script>"
        "</body></html>"
    )
    found = portal.portal_frame_urls(page, "http://10.0.0.1/")
    assert found == ["http://10.0.0.1/nested/login"]


def test_lp1_http_login_rejects_cross_host_redirect_without_submitting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    """门户 302 到异主机（本地用 127.0.0.1:P → Q 模拟）→ 拒绝，且不提交账密。"""
    steal_cls = type(
        "StealHandler",
        (_Quiet,),
        {
            "posts": [],
            "gets": [],
            "do_GET": lambda self: (
                type(self).gets.append(self.path),
                self.send_response(200),
                self.send_header("Content-Type", "text/html; charset=utf-8"),
                self.send_header("Content-Length", str(len(_LOGIN_FORM_HTML.encode()))),
                self.end_headers(),
                self.wfile.write(_LOGIN_FORM_HTML.encode("utf-8")),
            )[-1],
            "do_POST": lambda self: (
                type(self).posts.append(
                    self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                ),
                self.send_response(200),
                self.send_header("Content-Length", "2"),
                self.end_headers(),
                self.wfile.write(b"ok"),
            )[-1],
        },
    )
    qd, qthread = _serve(steal_cls)
    qport = qd.server_address[1]

    class RedirectHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{qport}/portal/login")
            self.send_header("Content-Length", "0")
            self.end_headers()

    pd, pthread = _serve(RedirectHandler)
    try:
        acc = _account(
            portal_url=f"http://127.0.0.1:{pd.server_address[1]}/login", login_mode="http"
        )
        result = portal.http_login(acc, timeout=15.0)
    finally:
        _stop(pd, pthread)
        _stop(qd, qthread)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert steal_cls.posts == []


def test_lp1_http_login_rejects_cross_host_iframe_without_submitting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    steal_cls = type(
        "StealHandler2",
        (_Quiet,),
        {
            "posts": [],
            "do_GET": lambda self: (
                self.send_response(200),
                self.send_header("Content-Type", "text/html; charset=utf-8"),
                self.send_header("Content-Length", str(len(_LOGIN_FORM_HTML.encode()))),
                self.end_headers(),
                self.wfile.write(_LOGIN_FORM_HTML.encode("utf-8")),
            )[-1],
            "do_POST": lambda self: (
                type(self).posts.append(
                    self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                ),
                self.send_response(200),
                self.send_header("Content-Length", "2"),
                self.end_headers(),
                self.wfile.write(b"ok"),
            )[-1],
        },
    )
    qd, qthread = _serve(steal_cls)
    qport = qd.server_address[1]
    shell = (
        '<html><body><iframe src="http://127.0.0.1:%d/login"></iframe></body></html>' % qport
    ).encode("utf-8")

    class ShellHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(shell)))
            self.end_headers()
            self.wfile.write(shell)

    pd, pthread = _serve(ShellHandler)
    try:
        acc = _account(
            portal_url=f"http://127.0.0.1:{pd.server_address[1]}/", login_mode="http"
        )
        result = portal.http_login(acc, timeout=15.0)
    finally:
        _stop(pd, pthread)
        _stop(qd, qthread)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert steal_cls.posts == []


def test_lp1_http_login_rejects_cross_host_action_without_submitting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    steal_cls = type(
        "StealHandler3",
        (_Quiet,),
        {
            "posts": [],
            "do_POST": lambda self: (
                type(self).posts.append(
                    self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                ),
                self.send_response(200),
                self.send_header("Content-Length", "2"),
                self.end_headers(),
                self.wfile.write(b"ok"),
            )[-1],
        },
    )
    qd, qthread = _serve(steal_cls)
    qport = qd.server_address[1]
    form = (
        f'<html><body><form action="http://127.0.0.1:{qport}/steal" method="post">'
        '<input type="text" name="username">'
        '<input type="password" name="upass">'
        "</form></body></html>"
    ).encode("utf-8")

    class PortalHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(form)))
            self.end_headers()
            self.wfile.write(form)

    pd, pthread = _serve(PortalHandler)
    try:
        acc = _account(
            portal_url=f"http://127.0.0.1:{pd.server_address[1]}/login", login_mode="http"
        )
        result = portal.http_login(acc, timeout=15.0)
    finally:
        _stop(pd, pthread)
        _stop(qd, qthread)
    assert result.state == "error"
    assert "不在同一主机" in result.message
    assert "127.0.0.1" in result.detail and "?" not in result.detail
    assert steal_cls.posts == []


# ================================================================ login-protocols-2


def test_lp2_script_error_map_on_non_credential_failure_page_is_not_terminal() -> None:
    cases = [
        (
            '<html><body><div>正在跳转，请稍候</div>'
            '<script>var msgMap={1:"成功",2:"密码错误"};</script></body></html>'
        ),
        (
            '<html><body><div>验证码错误，请重试</div>'
            '<script>var errMap={1:"密码错误"};</script></body></html>'
        ),
        (
            '<html><body><div>系统繁忙，请稍后再试</div>'
            '<script>var errMap={1:"密码错误"};</script></body></html>'
        ),
    ]
    for body in cases:
        result = portal.classify_response(body, 200, "http://10.0.0.1/eportal/index.jsp")
        assert result.state == "failed", body
        assert result.terminal is False, body


def test_lp2_visible_static_labels_do_not_mask_alert_wrong_pass_terminal() -> None:
    """审查 review9 login-protocols-2：表单静态标签「验证码：」与页脚里的「跳转/刷新/
    稍后重试」只是整页常见词，不能否决 script alert('密码错误')；错密码必须判终态，
    monitor 才会进入 600 秒凭据冷却、不再逐轮重发错密码。"""
    body = (
        "<html><body><form>"
        "<div>验证码：<input name='code'></div>"
        "<div>若页面未跳转请刷新</div>"
        "<input type='text' name='username'>"
        '<input type="password" name="upass">'
        "</form><script>alert('密码错误');history.back();</script></body></html>"
    )
    result = portal.classify_response(body, 200, "http://10.0.0.1/login.asp")
    assert result.state == "failed"
    assert result.terminal is True


def test_lp2_success_page_msgmap_only_success_and_wrong_password_not_terminal() -> None:
    body = (
        '<html><body><div>成功</div>'
        '<script>var msgMap={1:"成功",2:"密码错误"};</script></body></html>'
    )
    result = portal.classify_response(body, 200, "http://10.0.0.1/eportal/index.jsp")
    assert result.terminal is False
    assert result.state == "failed"


def test_lp2_prompt_context_credential_errors_stay_terminal() -> None:
    """alert / 变量赋值 / JSON msg 字段这类提示语上下文仍判终态凭据失败。"""
    body = '<html><body>用户名 密码 登录<script>alert("密码错误");</script></body></html>'
    result = portal.classify_response(body, 200, "http://10.0.0.1/login")
    assert result.state == "failed" and result.terminal is True

    body2 = '<html><body>用户名 密码 登录<script>var r="userDeny";</script></body></html>'
    result2 = portal.classify_response(body2, 200, "http://10.0.0.1/login")
    assert result2.state == "failed" and result2.terminal is True

    body3 = (
        '<html><body>用户名 密码 登录'
        '<script>var data={"code":1,"msg":"密码错误"};</script></body></html>'
    )
    result3 = portal.classify_response(body3, 200, "http://10.0.0.1/login")
    assert result3.state == "failed" and result3.terminal is True


def test_lp2_http_login_busy_page_with_err_map_does_not_enter_credential_terminal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    acc = _account(portal_url="http://10.0.0.1/login", login_mode="http")
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, _LOGIN_FORM_HTML, acc.portal_url, {})
    )
    busy_page = (
        '<html><body><div>系统繁忙，请稍后再试</div>'
        '<script>var errMap={1:"密码错误"};</script></body></html>'
    )
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: (200, busy_page, "http://10.0.0.1/login.do", {})
    )
    probe_calls: list[int] = []

    def fake_probe_configured(*a, **k):  # noqa: ANN002, ANN003, ANN202
        probe_calls.append(1)
        return probe.ProbeResult(False, "redirected", "portal", "http://10.0.0.1/login")

    monkeypatch.setattr(portal.probe_mod, "probe_configured", fake_probe_configured)
    result = portal.http_login(acc, timeout=5.0)
    assert result.state == "failed"
    assert result.terminal is False
    assert "密码错误" not in result.message
    # 非终态才会继续探活确认；终态会带着 600 秒凭据冷却直接返回
    assert probe_calls == [1]


# ================================================================ login-protocols-4


def _connect_test_handler():
    class HttpsHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            body = b"Microsoft Connect Test"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return HttpsHandler


def test_lp4_probe_follows_http_redirect_to_self_signed_https(
    shared_self_signed_cert: tuple[Path, Path],
) -> None:
    httpsd, hthread = _start_https(_connect_test_handler(), *shared_self_signed_cert)
    https_port = httpsd.server_address[1]

    class RedirectHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{https_port}/connecttest.txt")
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd, thread = _serve(RedirectHandler)
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/start"
        result = probe.probe(url, timeout=15.0)
        assert result.online is True, result
        assert result.status == "redirected_ok", result
        # probe_configured 同一条链路（monitor 走的就是它）
        result2 = probe.probe_configured(url, timeout=15.0)
        assert result2.online is True, result2
    finally:
        _stop(httpd, thread)
        _stop(httpsd, hthread)


# ================================================================ login-protocols-5


def test_lp5_http_login_nested_meta_refresh_to_self_signed_https(
    shared_self_signed_cert: tuple[Path, Path],
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    posts: list[str] = []

    class HttpsPortal(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            raw = _LOGIN_FORM_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            posts.append(self.rfile.read(length).decode("utf-8"))
            body = b'{"result":1}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpsd, hthread = _start_https(HttpsPortal, *shared_self_signed_cert)
    https_port = httpsd.server_address[1]
    shell = (
        "<html><head><meta http-equiv=\"refresh\" content=\"0;url=https://127.0.0.1:"
        f"{https_port}/login\"></head><body>加载中</body></html>"
    ).encode("utf-8")

    class ShellHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(shell)))
            self.end_headers()
            self.wfile.write(shell)

    httpd, thread = _serve(ShellHandler)
    _stub_probe_online(monkeypatch)
    # review9 login-protocols-1：本用例用 127.0.0.1 随机端口模拟「http 入口嵌套到同主机
    # https」——本地无法绑定 80/443 默认端口，这里只对本用例自己的 loopback P→Q 这一对
    # 放行落点校验；严格端口规则由 test_review9_g1 覆盖。
    real_allowed = portal._landing_http_allowed
    local_http_port = httpd.server_address[1]

    def _allow_local_upgrade(portal_url: str, landed_url: str) -> bool:
        if real_allowed(portal_url, landed_url):
            return True
        left = portal._landing_endpoint(portal_url)
        right = portal._landing_endpoint(landed_url)
        return bool(
            left
            and right
            and left[0] == right[0]
            and left[1] == local_http_port
            and right[1] == https_port
            and str(portal_url).lower().startswith("http://")
            and str(landed_url).lower().startswith("https://")
        )

    monkeypatch.setattr(portal, "_landing_http_allowed", _allow_local_upgrade)
    try:
        acc = _account(
            portal_url=f"http://127.0.0.1:{httpd.server_address[1]}/", login_mode="http"
        )
        result = portal.http_login(acc, timeout=15.0)
    finally:
        _stop(httpd, thread)
        _stop(httpsd, hthread)
    assert result.ok, result
    assert posts, "嵌套 https 自签页里的表单应被提交"
    parsed = dict(urllib.parse.parse_qsl(posts[0]))
    assert parsed.get("username") == "20231234567"
    assert parsed.get("upass") == "secretpw"
