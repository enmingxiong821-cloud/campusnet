"""门户登录逻辑单元测试：表单解析、字段识别、响应分类。"""

from __future__ import annotations

import urllib.parse

import pytest
from campusnet.portal import (
    LoginResult,
    classify_response,
    parse_forms,
    pick_login_form,
)

DRCOM_PAGE = """
<html><body>
<form name="loginForm" action="/eportal/portal/login" method="post">
  <input type="hidden" name="user_ip" value="10.0.0.5">
  <input type="hidden" name="hiddenPwd" value="">
  <input type="text" name="DDDDD" value="">
  <input type="password" name="upass" value="">
  <input type="hidden" name="0MKKey" value="">
  <input type="submit" name="submitBtn" value="登录">
</form>
</body></html>
"""

CAS_PAGE = """
<html><body>
<form action="/cas/login" method="GET">
  <input name="username" type="text">
  <input name="password" type="password">
  <button type="submit">Sign in</button>
</form>
</body></html>
"""

NO_FORM_PAGE = "<html><body><div>请使用手机客户端认证</div></body></html>"


def test_parse_forms_reads_action_method_and_fields() -> None:
    forms = parse_forms(DRCOM_PAGE)
    assert len(forms) == 1
    form = forms[0]
    assert form.action == "/eportal/portal/login"
    assert form.method == "POST"
    assert form.fields["DDDDD"] == ""
    assert form.fields["upass"] == ""
    assert form.fields["user_ip"] == "10.0.0.5"
    assert form.submit_field == "submitBtn"


def test_submit_input_not_in_payload() -> None:
    form = parse_forms(DRCOM_PAGE)[0]
    assert "submitBtn" not in form.fields


def test_button_submitted_field_ignored_but_kept_as_reference() -> None:
    form = parse_forms(CAS_PAGE)[0]
    assert form.method == "GET"
    assert set(form.fields) == {"username", "password"}


def test_classify_detects_username_and_password_fields() -> None:
    form = pick_login_form(parse_forms(DRCOM_PAGE))
    assert form is not None
    assert form.username_field == "DDDDD"
    assert form.password_field == "upass"


def test_classify_handles_generic_cas_fields() -> None:
    form = pick_login_form(parse_forms(CAS_PAGE))
    assert form is not None
    assert form.username_field == "username"
    assert form.password_field == "password"


def test_classify_picks_form_with_password_when_several() -> None:
    page = """
    <form action="/search" method="get"><input name="q" type="text"></form>
    <form action="/login" method="post">
      <input name="user" type="text"><input name="pwd" type="password">
    </form>
    """
    form = pick_login_form(parse_forms(page))
    assert form is not None
    assert form.action == "/login"


def test_no_form_returns_none() -> None:
    assert pick_login_form(parse_forms(NO_FORM_PAGE)) is None


def test_unquoted_attributes_are_parsed() -> None:
    page = "<form action=/login method=post><input name=user type=text><input name=pwd type=password>"
    form = pick_login_form(parse_forms(page))
    assert form is not None
    assert form.action == "/login"
    assert form.password_field == "pwd"


def test_html_entities_in_values_are_decoded() -> None:
    page = '<form action="/l"><input name="u" value="a&amp;b" type="text"><input name="p" type="password">'
    form = pick_login_form(parse_forms(page))
    assert form is not None
    assert form.fields["u"] == "a&b"


# ---------- 响应分类 ----------


def test_classify_result_1_is_success() -> None:
    r = classify_response('{"result":1}', 200, "http://10.0.0.1/ok")
    assert r.state == "success" and r.ok


def test_classify_result_eq_1_is_success() -> None:
    """等号写法（有的门户回 result=1 而不是 JSON）也要认。"""
    r = classify_response("result=1&msg=ok", 200, "http://10.0.0.1/ok")
    assert r.state == "success" and r.ok


@pytest.mark.parametrize(
    "body",
    [
        '{"result":10}',
        '{"result":12}',
        "result=10",
        "result=12",
        "result=-1",
        "result=0",
        "result = 10",
    ],
)
def test_classify_result_not_one_is_failed(body: str) -> None:
    """result 不是 1 一律算失败。

    两种写法都要卡边界。不卡的时候 `result=10` 既命中不了成功判定，也不带任何
    失败标记，会掉进末尾那条宽松兜底分支被判成功——那次误判会让「根本没连上」
    显示成「已连接」。
    """
    r = classify_response(body, 200, "http://10.0.0.1/ok")
    assert r.state == "failed" and not r.ok


def test_classify_result_boundary_rejects_prefixed_field() -> None:
    """`myresult=1` 不是 result 字段，不能靠裸子串命中。

    用门户地址，让末尾的宽松兜底不介入，从而看出它确实没被当成 result=1。
    """
    r = classify_response("myresult=1", 200, "http://10.0.0.1/eportal/portal/login")
    assert r.state == "failed"


def test_classify_success_true_flag() -> None:
    r = classify_response('{"success": true}', 200, "http://x/")
    assert r.state == "success"


def test_classify_result_0_is_failed() -> None:
    r = classify_response('{"result":0}', 200, "http://x/")
    assert r.state == "failed" and not r.ok


def test_classify_password_error() -> None:
    r = classify_response("<p>密码错误</p>", 200, "http://x/")
    assert r.state == "failed"
    assert "密码错误" in r.message
    assert r.terminal is True


def test_classify_password_error_is_terminal_but_login_page_is_not() -> None:
    """凭据被拒是终态（重试无用），停留在登录页是瞬态（可重试）。"""
    cred = classify_response("passworderror", 200, "http://x/")
    assert cred.terminal is True
    still = classify_response("<html>login</html>", 200, "http://10.0.0.1/eportal/portal/login")
    assert still.state == "failed"
    assert still.terminal is False


def test_classify_userdeny_is_terminal() -> None:
    r = classify_response('{"result":0,"userdeny":"1"}', 200, "http://x/")
    assert r.terminal is True


@pytest.mark.parametrize(
    "body",
    [
        "<div>您已经在线</div>",
        "<div>您已在线</div>",
        "<div>该账号已在线，请勿重复登录</div>",
        "<div>You are already online</div>",
    ],
)
def test_classify_already_online(body: str) -> None:
    """几种真实措辞都要认出来。

    「您已经在线」里没有连续的「已在线」三个字——原来那条裸的「在线」子串
    恰好蒙对了，换掉裸子串时必须把「已经在线」补上。
    """
    r = classify_response(body, 200, "http://x/")

    assert r.state == "already_online" and r.ok


def test_classify_credential_failure_wins_over_already_online() -> None:
    """明确的密码错误不能被「已在线」盖掉。

    `already_online` 的 `ok` 为真，且不带 terminal——被盖住的那次不触发
    600 秒冷却，程序就拿着错密码一轮轮重登（有锁号风险）。
    """
    r = classify_response(
        "<html>密码错误，请重试；如需帮助请点击在线客服</html>", 200, "http://x/"
    )

    assert r.state == "failed"
    assert r.terminal is True


def test_classify_bare_online_substring_is_not_already_online() -> None:
    """正文里带「在线」不等于「账号已在线」。

    门户页脚常写「在线客服」「当前在线人数」，登录页也可能带「在线时长」。
    原来这一条收的是裸的「在线」子串，这些页面全会被判成已在线。
    """
    for body in ("<div>当前在线人数：37</div>", "<a>在线客服</a>", "<span>在线时长 2:03</span>"):
        r = classify_response(body, 200, "http://10.0.0.1/eportal/portal/login")

        assert r.state == "failed", body


def test_classify_still_on_login_page_is_failure() -> None:
    r = classify_response("<html>login</html>", 200, "http://10.0.0.1/eportal/portal/login")
    assert r.state == "failed"
    assert "登录页" in r.message


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.1/srun_portal_success?ac_id=1",
        "http://10.0.0.1/login/success.html",
        "http://10.0.0.1/portal_success",
    ],
)
def test_classify_success_page_url_is_success(url: str) -> None:
    """成功页 URL 含 portal/login 字样也不能被判成「仍停留在登录页」（P1-5）。"""
    r = classify_response("<html>ok</html>", 200, url)
    assert r.state == "success"


def test_classify_unknown_status_is_error() -> None:
    r = classify_response("<html>boom</html>", 500, "http://10.0.0.1/x")
    assert r.state == "error"


def test_login_result_ok_flag() -> None:
    assert LoginResult("success", "").ok
    assert LoginResult("already_online", "").ok
    assert not LoginResult("failed", "").ok
    assert not LoginResult("error", "").ok
    assert not LoginResult("unknown", "").ok


def test_local_ip_for_portal_prefers_bound_interface(monkeypatch) -> None:  # noqa: ANN001
    """绑定了网卡时 SRUN 的 ip 用绑定地址，但页面仍要抓一次拿 ac_id/enc 提示。"""
    from campusnet import bind as bind_mod
    from campusnet import portal as portal_mod

    seen: list[str] = []

    def fake_page(url: str) -> str:
        seen.append(url)
        return "10.7.8.10"

    monkeypatch.setattr(portal_mod, "_ip_from_portal_page", fake_page)
    with bind_mod.using("10.7.8.9"):
        assert portal_mod._local_ip_for_portal("http://portal.invalid/") == "10.7.8.9"
    assert seen == ["http://portal.invalid/"]


def test_local_ip_for_portal_falls_back_to_page(monkeypatch) -> None:  # noqa: ANN001
    from campusnet import portal as portal_mod

    monkeypatch.setattr(portal_mod, "_ip_from_portal_page", lambda url: "10.7.8.10")
    assert portal_mod._local_ip_for_portal("http://portal.invalid/") == "10.7.8.10"
    assert not LoginResult("unknown", "").ok


def test_browser_failure_shot_saves_png(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    from pathlib import Path

    from campusnet import portal as portal_mod

    logs = tmp_path / "logs"
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(logs))

    class FakePage:
        def screenshot(self, path, full_page=False):  # noqa: ANN001, ARG002
            Path(path).write_bytes(b"\x89PNG")

    shot = portal_mod._browser_failure_shot(FakePage(), "selftest")
    assert shot and Path(shot).exists()
    assert Path(shot).name.startswith("selftest-fail-") and shot.endswith(".png")
    assert Path(shot).parent == logs


def test_browser_failure_shot_swallows_errors() -> None:
    from campusnet import portal as portal_mod

    class BadPage:
        def screenshot(self, **kwargs):  # noqa: ANN003, ARG002
            raise RuntimeError("boom")

    assert portal_mod._browser_failure_shot(BadPage()) == ""

# ---------- 302 跳转地址里的 ePortal 连接参数 ----------


def test_parse_redirect_hints_extracts_known_keys() -> None:
    from campusnet import portal as portal_mod

    hints = portal_mod.parse_redirect_hints(
        "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.1.1.1&wlanacip=10.1.0.1"
        "&wlanacname=AC%201&mac=aa:bb:cc:dd:ee:ff&foo=bar"
    )
    assert hints == {
        "wlanuserip": "10.1.1.1",
        "wlanacip": "10.1.0.1",
        "wlanacname": "AC 1",
        "mac": "aa:bb:cc:dd:ee:ff",
    }


def test_parse_redirect_hints_alias_and_invalid_url() -> None:
    from campusnet import portal as portal_mod

    assert portal_mod.parse_redirect_hints("http://h/p?userip=1.2.3.4") == {
        "wlanuserip": "1.2.3.4"
    }
    assert portal_mod.parse_redirect_hints("ftp://h/p?ip=1.2.3.4") == {}
    assert portal_mod.parse_redirect_hints("") == {}


def test_remember_redirect_hints_lookup_by_origin_and_merge() -> None:
    from campusnet import portal as portal_mod

    portal_mod._PAGE_HINTS.clear()
    try:
        portal_mod._remember_page_hints("http://10.0.0.1/eportal/", {"ac_id": "8"})
        portal_mod.remember_redirect_hints(
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4&wlanacip=10.0.0.1"
        )
        hints = portal_mod._page_hints("http://10.0.0.1/eportal/")
        assert hints["wlanuserip"] == "1.2.3.4" and hints["ac_id"] == "8"
        # 同 origin 不同路径也能取到（账号门户写死 /eportal/，跳转落到 index.jsp）
        assert "wlanuserip" in portal_mod._page_hints("http://10.0.0.1/other/path")
    finally:
        portal_mod._PAGE_HINTS.clear()


def test_page_hints_expired_origin_not_returned() -> None:
    import time

    from campusnet import portal as portal_mod

    portal_mod._PAGE_HINTS.clear()
    try:
        portal_mod._PAGE_HINTS["http://10.0.0.2"] = (
            time.monotonic() - portal_mod._PAGE_HINT_TTL - 1,
            {"ac_id": "1"},
        )
        assert portal_mod._page_hints("http://10.0.0.2/x") == {}
    finally:
        portal_mod._PAGE_HINTS.clear()


def test_redirect_hints_are_scoped_by_bound_ip() -> None:
    from campusnet import bind as bind_mod
    from campusnet import portal as portal_mod

    portal_mod._PAGE_HINTS.clear()
    try:
        with bind_mod.using("10.1.1.1"):
            portal_mod.remember_redirect_hints(
                "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.1.1.1"
            )
            assert portal_mod._page_hints("http://10.0.0.1/eportal/")["wlanuserip"] == "10.1.1.1"
        # 解绑后（默认路由账号）看不到绑定网卡抓到的提示
        assert portal_mod._page_hints("http://10.0.0.1/eportal/") == {}
        with bind_mod.using("10.2.2.2"):
            assert portal_mod._page_hints("http://10.0.0.1/eportal/") == {}
            portal_mod.remember_redirect_hints(
                "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.2.2.2"
            )
            assert portal_mod._page_hints("http://10.0.0.1/eportal/")["wlanuserip"] == "10.2.2.2"
        assert portal_mod._page_hints("http://10.0.0.1/eportal/") == {}
    finally:
        portal_mod._PAGE_HINTS.clear()


def test_remember_page_hints_empty_clears_derived_keys() -> None:
    from campusnet import portal as portal_mod

    portal_mod._PAGE_HINTS.clear()
    try:
        portal_mod.remember_redirect_hints(
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4"
        )
        assert portal_mod._page_hints("http://10.0.0.1/eportal/")
        portal_mod._remember_page_hints("http://10.0.0.1/eportal/index.jsp", {})
        assert portal_mod._page_hints("http://10.0.0.1/eportal/") == {}
    finally:
        portal_mod._PAGE_HINTS.clear()


# ---------- 响应分类：规则标记优先级（审查 P2-19 / P2-51） ----------


def test_classify_profile_credential_failure_beats_success_marker_echo() -> None:
    """失败后回显登录页：同页有「登录成功」指导文案与「密码错误」时必须判失败且终态。"""
    body = "<html><p>登录成功后请关闭此页面</p><p>密码错误，请重试</p></html>"
    r = classify_response(body, 200, "http://10.0.0.1/eportal/portal/login")
    assert r.state == "failed" and r.ok is False
    assert r.terminal is True


def test_classify_profile_failure_marker_beats_success_marker() -> None:
    """规则层 failure_markers 先于 success_markers。"""
    r = classify_response(
        "<html>login_ok sign_error</html>", 200, "http://10.0.0.1/srun_portal_pc?ac_id=1"
    )
    assert r.state == "failed"


@pytest.mark.parametrize(
    "body,url",
    [
        ("login_ok", "http://10.0.0.1/srun_portal_pc?ac_id=1"),
        ("<html>登录成功</html>", "http://10.0.0.1/eportal/portal/login"),
        ("<script>Msg=00;time=0;msga=''</script>", "http://10.0.0.1/eportal/?c=ACSetting&a=Login"),
        ("<html>登录成功</html>", "http://10.0.0.1/webauth/login"),
    ],
)
def test_classify_profile_success_markers(body: str, url: str) -> None:
    """命中内置规则 success_markers 的路径（审查 P2-51）。"""
    r = classify_response(body, 200, url)
    assert r.state == "success" and r.ok


# ---------- 审查 login-protocols-6：隐藏域不参与账号框猜测，profile 优先 ----------


def test_classify_skips_empty_hidden_username_like_fields() -> None:
    page = (
        '<form action="/eportal/portal/login" method="post">'
        '<input type="hidden" name="user_ip" value="">'
        '<input type="hidden" name="user_mac" value="">'
        '<input type="text" name="DDDDD" value="">'
        '<input type="password" name="upass" value="">'
        "</form>"
    )
    form = pick_login_form(parse_forms(page))
    assert form is not None
    assert form.username_field == "DDDDD"


def test_http_login_prefers_profile_username_field(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import portal as portal_mod
    from campusnet.probe import ProbeResult
    from campusnet.storage import Account

    page = (
        '<form action="/eportal/portal/login" method="post">'
        '<input type="text" name="user_alias" value="">'
        '<input type="text" name="DDDDD" value="">'
        '<input type="password" name="upass" value="">'
        "</form>"
    )
    acc = Account(
        name="profile-priority",
        portal_url="http://10.0.0.1/eportal/portal/login",
        probe_url="http://probe.invalid/ok",
        username="u",
        password="pw",
        login_mode="http",
    )
    monkeypatch.setattr(portal_mod, "_fetch_follow", lambda *a, **k: (200, page, acc.portal_url, {}))
    posted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        body = (data or b"").decode("utf-8")
        posted.update(
            {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}
        )
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal_mod.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal_mod.http_login(acc, timeout=2.0)
    assert result.ok, result
    assert posted.get("DDDDD") == "u"
    assert posted.get("user_alias") == ""


# ---------- 审查 login-protocols-7：账号不存在类凭据失败是终态 ----------


@pytest.mark.parametrize(
    "text",
    ["用户名不存在", "账号不存在", "账号不存在或运营商后缀不对", "账号或密码错误", "AC认证失败"],
)
def test_credential_failure_hints_cover_missing_account(text: str) -> None:
    from campusnet import portal as portal_mod

    assert portal_mod._is_credential_failure(text) is True


def test_classify_profile_missing_username_is_terminal() -> None:
    r = classify_response("<div>用户名不存在</div>", 200, "http://10.0.0.1/eportal/portal/login")
    assert r.state == "failed" and r.terminal is True


# ---------- 审查 login-protocols-4：非 HTTP 响应 / 畸形 URL 折成错误状态 ----------


def test_fetch_non_http_response_returns_error() -> None:
    import threading
    from http.cookiejar import CookieJar
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    from campusnet import portal as portal_mod

    class _BannerHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.wfile.write(b"SSH-2.0-OpenSSH_9.0\r\n")
            self.wfile.flush()

        def log_message(self, *args):  # noqa: ANN002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _BannerHandler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/"
        status, body, final_url, hdrs = portal_mod._fetch(
            portal_mod._opener(CookieJar()), url, timeout=2.0
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
    assert status == 0 and body == "" and final_url == url
    assert "error" in hdrs


def test_fetch_malformed_url_returns_error() -> None:
    from http.cookiejar import CookieJar

    from campusnet import portal as portal_mod

    url = "http://10.0.0.1/x\r\nX-Test: 1"
    status, body, final_url, hdrs = portal_mod._fetch(
        portal_mod._opener(CookieJar()), url, timeout=1.0
    )
    assert status == 0 and body == ""
    assert final_url == url
    assert "error" in hdrs


def test_drcom_and_ruijie_login_convert_http_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    import http.client

    from campusnet import drcom as drcom_mod
    from campusnet import portal as portal_mod
    from campusnet import ruijie as ruijie_mod
    from campusnet.storage import Account

    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise http.client.BadStatusLine("SSH-2.0-OpenSSH")

    monkeypatch.setattr(drcom_mod, "login", boom)
    monkeypatch.setattr(ruijie_mod, "login", boom)
    base = dict(
        name="bad-response",
        portal_url="http://10.0.0.1/eportal/portal/login",
        probe_url="http://probe.invalid/ok",
        username="u",
        password="pw",
    )
    drcom_result = portal_mod.drcom_login(Account(**base, login_mode="drcom"))
    ruijie_result = portal_mod.ruijie_login(Account(**base, login_mode="ruijie"))
    assert drcom_result.state == "error"
    assert ruijie_result.state == "error"


# ---------- 审查 review5 login-protocols-1：失败/成功标记统一口径（都查可见文本与原文） ----------


def test_classify_script_only_failure_text_is_terminal_failure() -> None:
    """SPA 失败页的提示只在 <script> i18n 文案里：必须判 failed 且终态。

    review4 把失败标记改成只匹配可见文本后，可见 DOM 还是空壳的失败响应会掉进
    raw 成功标记被判 success——不落 terminal、不进凭据冷却，monitor 拿着错密码
    一轮轮重登（与 P2-19 同型）。成功/失败标记统一为都查可见文本与原文、失败优先。
    """
    body = (
        '<html><script>var i18n={ok:"登录成功",err:"密码错误"};</script>'
        '<body><div id="app"></div></body></html>'
    )
    r = classify_response(body, 200, "http://10.0.0.1/drcom/")
    assert r.state == "failed" and r.ok is False
    assert r.terminal is True


def test_classify_script_only_generic_failure_word_is_failed() -> None:
    """通用失败词（登录失败）只在脚本里时同样算失败，不再退到末尾兜底判成功。"""
    body = '<html><script>var i18n={err:"登录失败"};</script><body></body></html>'
    r = classify_response(body, 200, "http://10.0.0.1/eportal/")
    assert r.state == "failed" and r.ok is False


@pytest.mark.parametrize(
    "body",
    [
        "<div>当前已在线设备数：2</div>",
        "<div>已在线时长 02:13:45</div>",
        "<div>当前已在线用户：3</div>",
    ],
)
def test_classify_online_device_count_is_not_already_online(body: str) -> None:
    """「已在线」必须按短语匹配，不能命中「已在线设备数 / 已在线时长」。"""
    r = classify_response(body, 200, "http://10.0.0.1/eportal/portal/login")
    assert r.state == "failed"


# ---------- 审查 review5 login-protocols-2：账号显式字段名算登录表单 ----------


def test_http_login_accepts_account_configured_field_names(monkeypatch) -> None:
    """账号手动配 username_field / password_field 时，启发式猜不到的表单也要提交。"""
    from campusnet import portal as portal_mod
    from campusnet.probe import ProbeResult
    from campusnet.storage import Account

    page = (
        '<form action="/do" method="post">'
        '<input type="text" name="user">'
        '<input type="text" name="pw">'
        "</form>"
    )
    acc = Account(
        name="custom-fields",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.invalid/ok",
        username="u",
        password="pw1",
        username_field="user",
        password_field="pw",
        login_mode="http",
    )
    monkeypatch.setattr(portal_mod, "_fetch_follow", lambda *a, **k: (200, page, acc.portal_url, {}))
    posted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        body = (data or b"").decode("utf-8")
        posted.update(
            {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}
        )
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal_mod.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal_mod.http_login(acc, timeout=2.0)
    assert result.ok, result
    assert posted.get("user") == "u" and posted.get("pw") == "pw1"


def test_nested_login_page_accepts_account_configured_fields(monkeypatch) -> None:
    """iframe 嵌套页里的自定义字段表单，账号配了字段名也算登录表单。"""
    from campusnet import portal as portal_mod
    from campusnet.storage import Account

    shell = '<html><body><iframe src="/frame"></iframe></body></html>'
    frame = (
        '<form action="/do">'
        '<input type="text" name="user"><input type="text" name="pw">'
        "</form>"
    )
    acc = Account(
        name="nested-custom",
        portal_url="http://10.0.0.1/login",
        probe_url="",
        username="u",
        password="p",
        username_field="user",
        password_field="pw",
    )
    seen: list[str] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001
        seen.append(url)
        body = frame if url.endswith("/frame") else shell
        return 200, body, url, {}

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    found = portal_mod._nested_login_page(
        object(), shell, "http://10.0.0.1/login", timeout=1.0, account=acc
    )
    assert found is not None
    assert seen == ["http://10.0.0.1/frame"]


# ---------- 审查 review5 login-protocols-8：密码框优先级与账号框一致 ----------


def test_http_login_profile_field_beats_earlier_hint_field(monkeypatch) -> None:
    """表单靠前的干扰域（oldpwd，命中 pwd 提示）不能抢走密码：规则写明的 upass 优先。"""
    from campusnet import portal as portal_mod
    from campusnet.probe import ProbeResult
    from campusnet.storage import Account

    page = (
        '<form action="/eportal/portal/login" method="post">'
        '<input type="text" name="DDDDD">'
        '<input type="hidden" name="oldpwd" value="x">'
        '<input type="text" name="upass">'
        "</form>"
    )
    acc = Account(
        name="drcom-hint",
        portal_url="http://10.0.0.1/eportal/portal/login",
        probe_url="http://probe.invalid/ok",
        username="u",
        password="pw1",
        login_mode="http",
    )
    monkeypatch.setattr(portal_mod, "_fetch_follow", lambda *a, **k: (200, page, acc.portal_url, {}))
    posted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        body = (data or b"").decode("utf-8")
        posted.update(
            {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}
        )
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal_mod, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal_mod.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal_mod.http_login(acc, timeout=2.0)
    assert result.ok, result
    assert posted.get("DDDDD") == "u"
    assert posted.get("upass") == acc.password_encoded
    assert posted.get("oldpwd") == "x"
