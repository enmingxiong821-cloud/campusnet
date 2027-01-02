"""review9 G1_portal 回归测试。

覆盖：
- login-protocols-1：_landing_http_allowed 收紧（http→https 仅默认端口升降放行，
  显式非默认端口必须同端口），http_login 不得把账密提交给同主机另一端口。
- login-protocols-2：可见文案「非凭据失败」只认完整结论短语，表单静态标签
  「验证码：」/页脚「跳转/刷新」不再否决 script alert('密码错误') 的终态判定。
- security-surface-1：browser_login 在填写前与点击提交前校验表单 action /
  formaction 落点，异主机/同主机异端口时关上下文、不填不点。
"""

from __future__ import annotations

import sys
import time
import types

from campusnet import portal, probe
from campusnet.storage import Account

# ---------------------------------------------------------------- helpers


def _account(**overrides: object) -> Account:
    fields: dict[str, object] = {
        "name": "g1",
        "portal_url": "http://10.0.0.1:801/eportal/",
        "probe_url": "http://probe.invalid/ok",
        "username": "20231234567",
        "password": "secretpw",
        "login_mode": "http",
    }
    fields.update(overrides)
    return Account(**fields)  # type: ignore[arg-type]


def _stub_probe_online(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: probe.ProbeResult(True, "online", "ok", ""),
    )


_LOGIN_FORM_HTML = (
    '<html><body><form action="/do" method="post">'
    '<input type="text" name="username">'
    '<input type="password" name="upass">'
    "</form></body></html>"
)


# ---------------------------------------------------------------- login-protocols-1


def test_lp1_landing_http_allowed_rejects_http_upgrade_to_other_port() -> None:
    """评审样例：门户 http://10.0.0.1:801/eportal/ 不得放行 https://10.0.0.1:9999/。"""
    assert not portal._landing_http_allowed(
        "http://10.0.0.1:801/eportal/", "https://10.0.0.1:9999/login"
    )
    assert not portal._landing_http_allowed(
        "http://127.0.0.1:1800/login", "https://127.0.0.1:1801/login"
    )
    # 默认端口升降与同端口 http↔https 替身仍放行
    assert portal._landing_http_allowed("http://10.0.0.1/login", "https://10.0.0.1:443/login")
    assert portal._landing_http_allowed("http://10.0.0.1:801/login", "https://10.0.0.1:801/login")


def test_lp1_http_login_rejects_https_other_port_redirect_without_submitting(
    monkeypatch,
) -> None:  # noqa: ANN001
    """final_url 被 302 到同主机 https 非默认端口 → error，且不提交账密。"""
    submitted: list[object] = []

    def fake_fetch(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        submitted.append(args)
        return 200, '{"result":1}', "https://10.0.0.1:9999/do_login", {}

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, _LOGIN_FORM_HTML, "https://10.0.0.1:9999/login", {}),
    )
    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    acc = _account(portal_url="http://10.0.0.1:801/eportal/", login_mode="http")
    result = portal.http_login(acc, timeout=1.0)
    assert result.state == "error"
    assert "主机不一致" in result.message
    assert "9999" in result.message and "801" in result.message
    assert submitted == []


def test_lp1_http_login_rejects_form_action_https_other_port_without_submitting(
    monkeypatch,
) -> None:  # noqa: ANN001
    """落点仍是门户端点，但表单 action 指向同主机 https 非默认端口 → error，不提交。"""
    form = (
        '<html><body><form action="https://10.0.0.1:9999/do_login" method="post">'
        '<input type="text" name="username">'
        '<input type="password" name="upass">'
        "</form></body></html>"
    )
    submitted: list[object] = []

    def fake_fetch(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        submitted.append(args)
        return 200, '{"result":1}', "https://10.0.0.1:9999/do_login", {}

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, form, "http://10.0.0.1:801/eportal/", {}),
    )
    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    acc = _account(portal_url="http://10.0.0.1:801/eportal/", login_mode="http")
    result = portal.http_login(acc, timeout=1.0)
    assert result.state == "error"
    assert "登录表单提交地址与门户不在同一主机" in result.message
    assert "9999" in result.detail and "801" not in result.detail.split("target=")[-1]
    assert submitted == []


# ---------------------------------------------------------------- login-protocols-2


def test_lp2_captcha_label_with_alert_wrong_pass_is_terminal() -> None:
    """可见静态标签「验证码：」+ 页脚「跳转/刷新」不得否决 alert('密码错误') 终态。"""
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


def test_lp2_prompt_msg_wrong_pass_with_captcha_label_stays_terminal() -> None:
    body = (
        "<html><body><div>验证码：<input name='code'></div>"
        '用户名 密码 登录<script>var data={"code":1,"msg":"密码错误"};</script>'
        "</body></html>"
    )
    result = portal.classify_response(body, 200, "http://10.0.0.1/login")
    assert result.state == "failed" and result.terminal is True


def test_lp2_visible_conclusion_phrase_still_blocks_raw_prompt_message() -> None:
    """完整结论短语（验证码错误）仍否决原文 prompt 上下文里的「密码错误」。"""
    body = (
        "<html><body><div>验证码错误，请重试</div>"
        '<script>var msg="密码错误";</script></body></html>'
    )
    result = portal.classify_response(body, 200, "http://10.0.0.1/eportal/index.jsp")
    assert result.state == "failed"
    assert result.terminal is False


def test_lp2_busy_page_err_map_stays_non_terminal() -> None:
    body = (
        "<html><body><div>系统繁忙，请稍后再试</div>"
        '<script>var errMap={1:"密码错误"};</script></body></html>'
    )
    result = portal.classify_response(body, 200, "http://10.0.0.1/eportal/index.jsp")
    assert result.state == "failed"
    assert result.terminal is False


# ---------------------------------------------------------------- fake playwright


class _StubLocator:
    def __init__(self, page: "_StubPage", selector: str) -> None:
        self.page = page
        self.selector = selector

    def count(self) -> int:
        return 1

    def nth(self, index: int) -> "_StubLocator":
        return self

    def is_visible(self) -> bool:
        return True

    def is_editable(self) -> bool:
        return True


class _StubPage:
    """假页面：evaluate 按调用次序返回表单 action 列表（模拟页面脚本改 action）。"""

    def __init__(self, portal_url: str, actions) -> None:  # noqa: ANN001
        self.url = portal_url
        self._actions = actions
        self.filled: list[tuple[str, str]] = []
        self.clicks: list[str] = []
        self.evaluate_calls = 0

    def goto(self, url, wait_until=None, timeout=None) -> None:  # noqa: ANN001
        return None

    def locator(self, selector: str) -> _StubLocator:
        return _StubLocator(self, selector)

    def evaluate(self, script: str):  # noqa: ANN201
        self.evaluate_calls += 1
        if callable(self._actions):
            return self._actions(self.evaluate_calls)
        return list(self._actions)

    def fill(self, selector: str, value: str, timeout=None) -> None:  # noqa: ANN001
        self.filled.append((selector, value))

    def click(self, selector: str, timeout=None) -> None:  # noqa: ANN001
        self.clicks.append(selector)

    def wait_for_timeout(self, ms: int) -> None:
        time.sleep(min(ms / 1000.0, 0.01))

    def content(self) -> str:
        return '{"result":1}'


def _install_playwright(monkeypatch, page: _StubPage) -> dict:  # noqa: ANN001
    state: dict = {"closed": False, "browser_closed": False}

    class _Context:
        def add_init_script(self, script):  # noqa: ANN001
            return None

        def new_page(self):  # noqa: ANN001
            return page

        def close(self):  # noqa: ANN001
            state["closed"] = True

    class _Browser:
        def new_context(self, **kwargs):  # noqa: ANN003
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


# ---------------------------------------------------------------- security-surface-1


def test_ss1_browser_login_rejects_foreign_action_before_fill(monkeypatch) -> None:  # noqa: ANN001
    """表单 action 指向同主机异端口 → 不 fill、不 click，关上下文返回 error。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _StubPage(portal_url, ["https://10.0.0.1:9999/collect"])
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "登录表单提交地址与门户不在同一主机" in result.message
    assert "9999" in result.detail
    assert page.filled == [] and page.clicks == []
    assert state["closed"] is True


def test_ss1_browser_login_rejects_cross_host_action_before_click(monkeypatch) -> None:  # noqa: ANN001
    """第一次读数同端点（照常填表），点击前脚本把 action 改到异主机 → 不点击。"""
    portal_url = "http://10.0.0.1/eportal/"
    page = _StubPage(
        portal_url,
        lambda n: ["http://10.0.0.1/eportal/do_login"]
        if n == 1
        else ["https://evil.example/collect"],
    )
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "登录表单提交地址与门户不在同一主机" in result.message
    assert "evil.example" in result.detail
    assert [value for _, value in page.filled] == ["20231234567", "secretpw"]
    assert page.clicks == []
    assert state["closed"] is True


def test_ss1_browser_login_allows_same_endpoint_action(monkeypatch) -> None:  # noqa: ANN001
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _StubPage(portal_url, ["http://10.0.0.1:801/eportal/do_login"])
    _install_playwright(monkeypatch, page)
    _stub_probe_online(monkeypatch)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "success", result
    assert page.filled and page.clicks


# ---------------------------------------------------------------- review10 G1


class _RaisingEvalPage(_StubPage):
    """evaluate 永远抛错（模拟页面跳转中 DOM 不可读）。"""

    def evaluate(self, script: str):  # noqa: ANN201
        self.evaluate_calls += 1
        raise RuntimeError("Execution context was destroyed, most likely because of a navigation")


def test_r10_evaluate_error_does_not_abort_and_landing_check_holds(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-1：evaluate 抛错 → 不抛异常、继续落点复核并正常登录。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _RaisingEvalPage(portal_url, [])
    _install_playwright(monkeypatch, page)
    _stub_probe_online(monkeypatch)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "success", result
    assert page.filled and page.clicks
    assert portal._browser_form_action_targets(page, "") == []


def test_r10_evaluate_error_still_rejects_foreign_landing(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-1：evaluate 抛错时落点复核仍兜底——page.url 异主机照样拒绝。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _RaisingEvalPage("http://evil.example/login", [])
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "浏览器落点与门户主机不一致" in result.message
    assert page.filled == [] and page.clicks == []
    assert state["closed"] is True


def test_r10_javascript_action_is_allowed(monkeypatch) -> None:  # noqa: ANN001
    """fix-regressions-5：action=javascript:; / void(0) 不再当硬错误拒绝。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    for action in ("javascript:;", "javascript:void(0)", "about:blank"):
        page = _StubPage(portal_url, [action])
        _install_playwright(monkeypatch, page)
        _stub_probe_online(monkeypatch)
        acc = _account(portal_url=portal_url, login_mode="browser")
        result = portal.browser_login(acc, timeout=0.2)
        assert result.state == "success", (action, result)
        assert page.filled and page.clicks


def test_r10_mailto_and_ftp_actions_rejected_before_fill(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-1：mailto: / ftp: 等非 http(s) scheme 仍拒绝，且不 fill/click。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    for action in ("mailto:a@b", "ftp://10.0.0.1/x", "data:text/html,x"):
        page = _StubPage(portal_url, [action])
        state = _install_playwright(monkeypatch, page)
        acc = _account(portal_url=portal_url, login_mode="browser")
        result = portal.browser_login(acc, timeout=0.2)
        assert result.state == "error", (action, result)
        assert "登录表单提交地址只支持 http/https" in result.message
        assert page.filled == [] and page.clicks == []
        assert state["closed"] is True


def test_r10_malformed_action_url_is_format_error(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-1：非法 URL（https://[bad）报「格式不合法」，不 fill/click。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _StubPage(portal_url, ["https://[bad"])
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "登录表单提交地址格式不合法" in result.message
    assert page.filled == [] and page.clicks == []
    assert state["closed"] is True


def test_r10_browser_form_action_targets_shapes() -> None:  # noqa: ANN001
    """tests-quality-1：_browser_form_action_targets 覆盖 str/None/JSON/空白/非字符串/无 evaluate/抛错。"""

    class _Page:
        def __init__(self, result) -> None:  # noqa: ANN001
            self.result = result

        def evaluate(self, script):  # noqa: ANN001, ANN202
            if isinstance(self.result, Exception):
                raise self.result
            return self.result

    assert portal._browser_form_action_targets(object(), "") == []
    assert portal._browser_form_action_targets(_Page(RuntimeError("navigating")), "") == []
    assert portal._browser_form_action_targets(_Page(None), "") == []
    assert portal._browser_form_action_targets(_Page("   "), "") == []
    assert portal._browser_form_action_targets(_Page(123), "") == ["123"]
    assert portal._browser_form_action_targets(_Page("https://a.example/x"), "") == [
        "https://a.example/x"
    ]
    assert portal._browser_form_action_targets(
        _Page('["https://a.example/x", "/y"]'), ""
    ) == ["https://a.example/x", "/y"]
    assert portal._browser_form_action_targets(
        _Page(["   ", None, " https://a.example/x ", 7]), ""
    ) == ["https://a.example/x", "7"]
    assert portal._browser_form_action_targets(_Page(("https://a.example/x",)), "") == [
        "https://a.example/x"
    ]


def test_r10_browser_form_action_abort_direct_absolute() -> None:  # noqa: ANN001
    """security-surface-1：abort 直接消费绝对地址，相对地址不再按 page.url 补全放行。"""

    class _Ctx:
        closed = 0

        def close(self) -> None:
            type(self).closed += 1

    class _Page:
        url = "http://10.0.0.1:801/eportal/"

        def __init__(self, actions) -> None:  # noqa: ANN001
            self.actions = actions

        def evaluate(self, script):  # noqa: ANN001, ANN202
            return list(self.actions)

    portal_url = "http://10.0.0.1:801/eportal/"
    _Ctx.closed = 0
    assert portal._browser_form_action_abort(
        _Page(["http://10.0.0.1:801/eportal/do_login"]), portal_url, "", _Ctx()
    ) is None
    result = portal._browser_form_action_abort(
        _Page(["/do_login"]), portal_url, "", _Ctx()
    )
    assert result is not None and result.state == "error"
    result = portal._browser_form_action_abort(
        _Page(["https://evil.example/x"]), portal_url, "", _Ctx()
    )
    assert result is not None and "不在同一主机" in result.message
    assert _Ctx.closed == 2
