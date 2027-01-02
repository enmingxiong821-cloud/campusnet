"""review10 G1_portal 回归测试。

覆盖：
- security-surface-1：_BROWSER_FORM_ACTION_JS 按 document.baseURI 解析绝对 action、
  枚举 document 级提交控件并过滤 c.form === form；_browser_form_action_abort 直接
  消费绝对地址（<base href> 异主机、外置 button[formaction] 异主机必须拒）。
- login-protocols-2：密码框不再用逗号选择器列表；_browser_selectors 返回单个
  pass + pass_fallback，browser_login 按序逐个尝试。
- login-protocols-3：LoginForm.classify 密码框回退排除 hidden（最后才兜底）、
  0mkkey 移出密码提示词；隐藏 0MKKey + 文本 pwd 时密码框必须是 pwd。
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
        "name": "g1r10",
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


class _Locator:
    def __init__(self, page: "_StubPage", selector: str) -> None:
        self.page = page
        self.selector = selector

    def count(self) -> int:
        if self.selector == portal.LOGIN_FORM_READY_SELECTOR:
            return 1
        return 1 if self.selector in self.page.present else 0

    def nth(self, index: int) -> "_Locator":
        return self

    def is_visible(self) -> bool:
        return self.selector in self.page.fillable

    def is_editable(self) -> bool:
        return self.selector in self.page.fillable


class _Keyboard:
    def __init__(self, page: "_StubPage") -> None:
        self.page = page

    def type(self, value: str) -> None:
        self.page.typed.append(value)


class _StubPage:
    """按选择器集合回答存在/可填的假页面；evaluate 按调用次序返回 action 列表。"""

    def __init__(
        self,
        portal_url: str,
        actions=(),
        present: tuple[str, ...] = (),
        fillable: tuple[str, ...] = (),
        fail_fill: tuple[str, ...] = (),
    ) -> None:  # noqa: ANN001
        self.url = portal_url
        self._actions = actions
        self.present = set(present)
        self.fillable = set(fillable if fillable else present)
        self.fail_fill = set(fail_fill)
        self.filled: list[tuple[str, str]] = []
        self.clicks: list[str] = []
        self.typed: list[str] = []
        self.keyboard = _Keyboard(self)

    def goto(self, url, wait_until=None, timeout=None) -> None:  # noqa: ANN001
        return None

    def locator(self, selector: str) -> _Locator:
        return _Locator(self, selector)

    def evaluate(self, script: str):  # noqa: ANN201
        if callable(self._actions):
            return self._actions(script)
        return list(self._actions)

    def fill(self, selector: str, value: str, timeout=None) -> None:  # noqa: ANN001
        if selector in self.fail_fill:
            raise RuntimeError(f"cannot fill {selector}")
        self.filled.append((selector, value))

    def click(self, selector: str, timeout=None) -> None:  # noqa: ANN001
        if selector in self.fail_fill:
            raise RuntimeError(f"cannot click {selector}")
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


def test_ss1_js_resolves_absolute_action_against_document_base_uri() -> None:
    """security-surface-1：JS 必须按 document.baseURI 解析（<base href> 生效）。"""
    js = portal._BROWSER_FORM_ACTION_JS
    assert "new URL(action, document.baseURI).href" in js
    # 控件必须从 document 级枚举并按 c.form 归属过滤，才能覆盖 form= 外置的按钮
    assert "document.querySelectorAll(" in js
    assert "c.form !== form" in js
    assert "formaction" in js


def test_ss1_base_href_foreign_host_aborts_before_fill(monkeypatch) -> None:  # noqa: ANN001
    """<base href='http://evil.example/'> 时浏览器解析出异主机绝对 action → 拒绝。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _StubPage(portal_url, ["http://evil.example/login.php"])
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "登录表单提交地址与门户不在同一主机" in result.message
    assert "evil.example" in result.detail
    assert page.filled == [] and page.clicks == []
    assert state["closed"] is True


def test_ss1_external_button_formaction_foreign_host_aborts(monkeypatch) -> None:  # noqa: ANN001
    """表单外 <button form=f formaction=evil> 被纳入检测并以绝对地址拒绝。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _StubPage(
        portal_url,
        ["http://10.0.0.1:801/eportal/login", "http://evil2.example/steal"],
    )
    state = _install_playwright(monkeypatch, page)
    acc = _account(portal_url=portal_url, login_mode="browser")
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "error"
    assert "登录表单提交地址与门户不在同一主机" in result.message
    assert "evil2.example" in result.detail
    assert page.filled == [] and page.clicks == []
    assert state["closed"] is True


# ---------------------------------------------------------------- login-protocols-2


def test_lp2_browser_selectors_returns_single_pass_and_fallback() -> None:
    """密码选择器不能再是逗号列表：pass 单个 + pass_fallback 兜底。"""
    page = _StubPage(
        "",
        present=('input[name="DDDDD"]', 'input[name="upass"]'),
    )
    got = portal._browser_selectors(page, "DDDDD", "upass")
    assert got["user"] == 'input[name="DDDDD"]'
    assert got["pass"] == 'input[name="upass"]'
    assert "," not in got["pass"]
    assert got["pass_fallback"] == 'input[type="password"]'
    # 没猜出字段名时 pass 直接用 type 兜底、不再重复 fallback
    got2 = portal._browser_selectors(_StubPage(""), "", "")
    assert got2["pass"] == 'input[type="password"]'
    assert got2["pass_fallback"] == ""


def test_lp2_browser_login_falls_back_to_type_pwd_when_primary_fails(monkeypatch) -> None:  # noqa: ANN001
    """首选密码框填不进去时，browser_login 换 pass_fallback 单选择器重试。"""
    portal_url = "http://10.0.0.1:801/eportal/"
    page = _StubPage(
        portal_url,
        actions=["http://10.0.0.1:801/eportal/do_login"],
        present=(
            'input[name="DDDDD"]',
            'input[name="upass"]',
            'input[type="password"]',
            "#login-account",
        ),
        fillable=(
            'input[name="DDDDD"]',
            'input[name="upass"]',
            'input[type="password"]',
        ),
        fail_fill=('input[name="upass"]',),
    )
    _install_playwright(monkeypatch, page)
    _stub_probe_online(monkeypatch)
    acc = _account(
        portal_url=portal_url, login_mode="browser", username_field="DDDDD"
    )
    result = portal.browser_login(acc, timeout=0.2)
    assert result.state == "success", result
    assert page.filled == [
        ('input[name="DDDDD"]', "20231234567"),
        ('input[type="password"]', "secretpw"),
    ]
    assert page.clicks


# ---------------------------------------------------------------- login-protocols-3


_0MK_FORM = (
    '<html><body><form action="/do_login" method="post">'
    '<input type="hidden" name="0MKKey" value="123456">'
    '<input type="text" name="user">'
    '<input type="text" name="pwd">'
    "</form></body></html>"
)


def test_lp3_classify_skips_hidden_0mkkey_and_picks_visible_pwd() -> None:
    """hidden 0MKKey 在前 + text pwd 在后：密码框必须是 pwd（不能填进隐藏域）。"""
    form = portal.parse_forms(_0MK_FORM)[0].classify()
    assert form.username_field == "user"
    assert form.password_field == "pwd"


def test_lp3_0mkkey_removed_from_password_hints() -> None:
    assert "0mkkey" not in portal.PASSWORD_HINTS
    # 但常见密码提示词一个不少
    for hint in ("pass", "pwd", "upass", "upwd"):
        assert hint in portal.PASSWORD_HINTS


def test_lp3_classify_prefers_visible_over_hidden_oldpwd() -> None:
    page = (
        '<html><body><form action="/do_login" method="post">'
        '<input type="hidden" name="oldpwd" value="">'
        '<input type="text" name="user">'
        '<input type="text" name="upass">'
        "</form></body></html>"
    )
    form = portal.parse_forms(page)[0].classify()
    assert form.password_field == "upass"


def test_lp3_classify_pwd_type_preferred_over_hidden() -> None:
    page = (
        '<html><body><form action="/do_login" method="post">'
        '<input type="hidden" name="oldpwd" value="">'
        '<input type="password" name="realpass">'
        "</form></body></html>"
    )
    form = portal.parse_forms(page)[0].classify()
    assert form.password_field == "realpass"


def test_lp3_classify_hidden_only_is_last_resort() -> None:
    page = (
        '<html><body><form action="/do_login" method="post">'
        '<input type="hidden" name="oldpwd" value="">'
        '<input type="text" name="user">'
        "</form></body></html>"
    )
    form = portal.parse_forms(page)[0].classify()
    assert form.password_field == "oldpwd"


def test_lp3_classify_ignores_non_fillable_button_like_pass_hint() -> None:
    page = (
        '<html><body><form action="/do_login" method="post">'
        '<input type="text" name="user">'
        '<input type="checkbox" name="passremember" value="1">'
        '<input type="text" name="upass">'
        "</form></body></html>"
    )
    form = portal.parse_forms(page)[0].classify()
    assert form.password_field == "upass"


def test_lp3_http_login_posts_password_to_pwd_not_hidden_0mkkey(monkeypatch) -> None:  # noqa: ANN001
    """证据复现：提交体 0MKKey=123456&user=...&pwd=secret（密码不再写进 0MKKey）。"""
    captured: dict[str, object] = {}

    def fake_fetch_follow(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        return 200, _0MK_FORM, "http://10.0.0.1:801/portal", {}

    def fake_fetch(opener, url, data=None, **kwargs):  # noqa: ANN001, ANN003, ANN202
        captured["url"] = url
        captured["data"] = data
        return 200, '{"result":1}', url, {}

    monkeypatch.setattr(portal, "_fetch_follow", fake_fetch_follow)
    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal, "_probe_login", lambda *a, **k: probe.ProbeResult(True, "online", "ok", "")
    )
    monkeypatch.setattr(portal.session_mod, "save", lambda *a, **k: None)
    acc = _account(portal_url="http://10.0.0.1:801/portal", login_mode="http")
    result = portal.http_login(acc, timeout=1.0)
    assert result.state == "success", result
    body = str(captured["data"])
    assert "0MKKey=123456" in body
    assert "pwd=secretpw" in body
    assert "0MKKey=secretpw" not in body
    assert "user=20231234567" in body
