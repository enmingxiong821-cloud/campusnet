"""portal.py / profiles 审查 P3 回归（P3-11 / P3-13 / P3-14 / P3-15 / P3-16）。"""

from __future__ import annotations

import urllib.parse

import pytest
from campusnet import portal
from campusnet import profiles as profiles_mod
from campusnet.probe import ProbeResult
from campusnet.storage import Account


def _acc(**kwargs) -> Account:  # noqa: ANN003
    base = dict(
        name="p3",
        portal_url="http://10.0.0.1/eportal/index.jsp",
        username="u",
        password="p",
        login_mode="auto",
    )
    base.update(kwargs)
    return Account(**base)


# ---------- P3-11：wlanuserip 不再当 ePortal 厂商指纹，锐捷优先 ----------


RUIJIE_URL = "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.1.1.1&wlanacip=10.1.0.1"


def test_p3_11_ruijie_interface_page_identified_as_ruijie_not_eportal() -> None:
    profile, _token = profiles_mod.identify(
        "<script>InterFace.do?method=pageInfo</script>", RUIJIE_URL
    )
    assert profile is not None and profile.id == "ruijie"


def test_p3_11_wlanuserip_alone_is_not_vendor_fingerprint() -> None:
    """URL 只带通用查询参数 wlanuserip、正文无特征时不能判成 eportal 规则。"""
    profile, token = profiles_mod.identify("<html>loading...</html>", RUIJIE_URL)
    assert profile is None and token == ""


def test_p3_11_auto_candidates_try_ruijie_before_eportal() -> None:
    acc = _acc(portal_url=RUIJIE_URL)
    page = "<script>InterFace.do?method=pageInfo</script>"
    modes = portal._auto_mode_candidates(acc, page, acc.portal_url)
    assert modes[0] == "ruijie"
    assert "eportal" in modes
    assert modes.index("ruijie") < modes.index("eportal")


def test_p3_11_classic_acsetting_still_prefers_eportal() -> None:
    acc = _acc(portal_url="http://10.0.0.1/eportal/?c=ACSetting&a=Login")
    page = "<input name='DDDDD'><input name='upass'><script>Msg=00</script>"
    assert portal._auto_mode_candidates(acc, page, acc.portal_url) == ["eportal", "http"]


def test_auto_login_modes_order_matches_candidate_append_order() -> None:
    """审查 docs-consistency-5：_AUTO_LOGIN_MODES 的顺序与实际候选追加顺序一致。"""
    assert portal._AUTO_LOGIN_MODES == ("srun", "ruijie", "eportal", "drcom", "http")
    acc = _acc(portal_url="http://10.0.0.1/x?wlanuserip=1.2.3.4")
    modes = portal._auto_mode_candidates(
        acc, "<html>srun_portal querystring loadconfig</html>", acc.portal_url
    )
    assert modes == ["srun", "ruijie", "eportal"]
    only_ep = portal._auto_mode_candidates(acc, "<html>loadconfig</html>", acc.portal_url)
    assert only_ep == ["eportal", "drcom", "http"]


# ---------- P3-13：auto_login 保留最具体失败原因，不拿最后一个候选覆盖 ----------


def _patch_srun_page(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (
            200,
            "srun_portal get_challenge",
            "http://10.0.0.1/srun_portal_pc?ac_id=8",
            {},
        ),
    )


def test_p3_13_auto_login_keeps_earlier_failed_over_later_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """srun 明确 failed（签名校验）不能被后面 http 的 error（没找到表单）盖掉。"""
    acc = _acc(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8")
    _patch_srun_page(monkeypatch)
    calls: list[str] = []

    def fake(mode, account, **_kw):  # noqa: ANN001
        calls.append(mode)
        if mode == "srun":
            return portal.LoginResult(
                "failed", "签名校验失败（ac_id 或加密算法不匹配）", "ip=10.0.0.5"
            )
        return portal.LoginResult(
            "error", "门户页面里没找到登录表单，可能需要浏览器模式", "forms=0"
        )

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)

    assert calls == ["srun", "http"]
    assert result.state == "failed"
    assert "签名校验失败" in result.message
    # detail 里保留全部候选原因，排查时不会丢信息
    assert "srun: 签名校验失败" in result.detail
    assert "http: 门户页面里没找到登录表单" in result.detail
    assert result.detail.startswith("auto=srun")


def test_p3_13_auto_login_prefers_failed_even_if_it_comes_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    acc = _acc(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8")
    _patch_srun_page(monkeypatch)

    def fake(mode, account, **_kw):  # noqa: ANN001
        if mode == "srun":
            return portal.LoginResult("error", "不是深澜门户", "")
        return portal.LoginResult("failed", "提交后仍停留在登录页", "status=200")

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)

    assert result.state == "failed"
    assert "提交后仍停留在登录页" in result.message
    assert "srun: 不是深澜门户" in result.detail
    assert "http: 提交后仍停留在登录页" in result.detail


def test_p3_13_auto_login_keeps_terminal_and_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _acc(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8")
    _patch_srun_page(monkeypatch)
    calls: list[str] = []

    def fake(mode, account, **_kw):  # noqa: ANN001
        calls.append(mode)
        return portal.LoginResult("failed", "密码错误", "", terminal=True)

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)

    assert calls == ["srun"]
    assert result.terminal is True
    assert result.state == "failed"
    assert "密码错误" in result.message


# ---------- P3-14：301/307/308 跳转码纳入成功 / 门户页判定 ----------


@pytest.mark.parametrize("status", [301, 307, 308])
def test_p3_14_redirect_status_to_success_page_is_success(status: int) -> None:
    r = portal.classify_response("<html>ok</html>", status, "http://10.0.0.1/ok")
    assert r.state == "success" and r.ok


@pytest.mark.parametrize("status", [301, 307, 308])
def test_p3_14_redirect_status_back_to_portal_page_is_failed(status: int) -> None:
    r = portal.classify_response(
        "<html>login</html>", status, "http://10.0.0.1/eportal/portal/login"
    )
    assert r.state == "failed" and not r.ok


# ---------- P3-15：parse_forms 解析 <select>，无 type 的 <button> 默认 submit ----------


def test_p3_15_parse_forms_reads_selected_select_option() -> None:
    page = (
        '<form action="/login" method="post">'
        '<input name="username" type="text">'
        '<input name="pwd" type="password">'
        '<select name="service"><option value="cmcc">移动</option>'
        '<option value="cu" selected>联通</option></select>'
        "</form>"
    )
    form = portal.parse_forms(page)[0]
    assert form.fields["service"] == "cu"


def test_p3_15_parse_forms_select_defaults_to_first_option() -> None:
    page = (
        '<form action="/l"><select name="domain">'
        '<option value="1">一</option><option value="2">二</option>'
        "</select></form>"
    )
    form = portal.parse_forms(page)[0]
    assert form.fields["domain"] == "1"


def test_p3_15_parse_forms_select_option_without_value_uses_text() -> None:
    page = (
        '<form action="/l"><select name="isp">'
        "<option selected>电信</option><option value='2'>联通</option>"
        "</select></form>"
    )
    form = portal.parse_forms(page)[0]
    assert form.fields["isp"] == "电信"


def test_p3_15_button_without_type_defaults_to_submit() -> None:
    page = (
        '<form action="/l" method="post">'
        '<input name="user" type="text">'
        '<input name="pwd" type="password">'
        '<button name="go" value="1">登录</button>'
        "</form>"
    )
    form = portal.parse_forms(page)[0]
    assert form.submit_field == "go" and form.submit_value == "1"
    assert "go" not in form.fields


def test_p3_15_button_explicit_type_button_is_not_submit() -> None:
    page = (
        '<form action="/l"><input name="user">'
        '<input name="pwd" type="password">'
        '<button type="button" name="cancel" value="0">取消</button></form>'
    )
    form = portal.parse_forms(page)[0]
    assert form.submit_field == ""
    assert "cancel" not in form.fields


def test_p3_15_http_login_posts_select_value(monkeypatch: pytest.MonkeyPatch) -> None:
    page = (
        '<form action="/login" method="post">'
        '<input name="username" type="text">'
        '<input name="password" type="password">'
        '<select name="service"><option value="cmcc">移动</option>'
        '<option value="cu" selected>联通</option></select>'
        "</form>"
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, "http://10.0.0.1/", {})
    )
    posted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        body = (data or b"").decode("utf-8")
        posted.update({k: v[0] for k, v in urllib.parse.parse_qs(body).items()})
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal.http_login(_acc(login_mode="http"), timeout=3.0)
    assert result.ok, result
    assert posted["service"] == "cu"
    assert posted["username"] == "u"


# ---------- P3-16：user_ip / user_mac 隐藏字段别名映射到各协议 ----------


def test_p3_16_login_ip_mac_alias_precedence() -> None:
    assert portal._login_ip_mac(
        {"ip": "1.1.1.1", "user_ip": "2.2.2.2", "mac": "aa", "user_mac": "bb"}
    ) == ("1.1.1.1", "aa")
    assert portal._login_ip_mac({"user_ip": "2.2.2.2", "user_mac": "bb"}) == (
        "2.2.2.2",
        "bb",
    )
    assert portal._login_ip_mac({"wlanuserip": "3.3.3.3"}) == ("3.3.3.3", "")
    assert portal._login_ip_mac({}) == ("", "")


def _alias_account(mode: str) -> Account:
    return _acc(
        login_mode=mode,
        extra_fields={"user_ip": "10.8.8.8", "user_mac": "aa:bb:cc:dd:ee:ff"},
    )


def test_p3_16_drcom_login_reads_user_ip_user_mac(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import drcom as drcom_mod

    seen: dict[str, str] = {}

    def fake(base, user, pw, **kw):  # noqa: ANN001
        seen.update(kw)
        return "failed", "密码错误", ""

    monkeypatch.setattr(drcom_mod, "login", fake)
    portal.drcom_login(_alias_account("drcom"))
    assert seen["ip"] == "10.8.8.8"
    assert seen["mac"] == "aa:bb:cc:dd:ee:ff"


def test_p3_16_eportal_login_reads_user_mac_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import eportal as eportal_mod

    portal._PAGE_HINTS.clear()
    seen: dict[str, object] = {}

    def fake(base, user, pw, **kw):  # noqa: ANN001
        seen.update(kw)
        return "failed", "密码错误", ""

    monkeypatch.setattr(eportal_mod, "login", fake)
    portal.eportal_login(_alias_account("eportal"))
    assert seen["ip"] == "10.8.8.8"
    assert seen["mac"] == "aa:bb:cc:dd:ee:ff"
    options = seen["options"]
    assert isinstance(options, dict) and options.get("mac") == "aa:bb:cc:dd:ee:ff"


def test_p3_16_ruijie_login_reads_user_ip_user_mac(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import ruijie as ruijie_mod

    seen: dict[str, object] = {}

    def fake(base, user, pw, **kw):  # noqa: ANN001
        seen.update(kw)
        return "failed", "密码错误", ""

    monkeypatch.setattr(ruijie_mod, "login", fake)
    portal.ruijie_login(_alias_account("ruijie"))
    assert seen["ip"] == "10.8.8.8"
    assert seen["mac"] == "aa:bb:cc:dd:ee:ff"


def test_p3_16_srun_config_reads_user_ip_alias(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _acc(
        portal_url="http://10.0.0.1/srun_portal_pc",
        extra_fields={"user_ip": "10.9.9.9"},
    )
    monkeypatch.setattr(
        portal, "_local_ip_for_portal", lambda url: pytest.fail("已有 user_ip 不应再猜 IP")
    )
    cfg = portal.srun_config_for(acc, guess_ip=True)
    assert cfg.ip == "10.9.9.9"


def test_p3_16_discovery_hidden_fields_map_to_login(monkeypatch: pytest.MonkeyPatch) -> None:
    """discovery 把隐藏域原名写回 extra_fields，切到 drcom 后 ip/mac 要真的用上。"""
    from campusnet import discovery
    from campusnet import drcom as drcom_mod

    html = (
        '<form action="/eportal/portal/login" method="post">'
        '<input type="hidden" name="user_ip" value="10.7.7.7">'
        '<input type="hidden" name="user_mac" value="AA-BB-CC-DD-EE-FF">'
        '<input type="text" name="DDDDD">'
        '<input type="password" name="upass">'
        "</form>"
    )
    candidate = discovery.analyze_portal("http://10.0.0.1/eportal/portal/login", html)
    assert candidate.extra_fields["user_ip"] == "10.7.7.7"
    assert candidate.extra_fields["user_mac"] == "AA-BB-CC-DD-EE-FF"

    acc = _acc(
        portal_url="http://10.0.0.1/eportal/portal/login",
        login_mode="drcom",
        extra_fields=dict(candidate.extra_fields),
    )
    seen: dict[str, object] = {}

    def fake(base, user, pw, **kw):  # noqa: ANN001
        seen.update(kw)
        return "failed", "密码错误", ""

    monkeypatch.setattr(drcom_mod, "login", fake)
    portal.drcom_login(acc)
    assert seen["ip"] == "10.7.7.7"
    assert seen["mac"] == "AA-BB-CC-DD-EE-FF"


# ---------- 审查 login-protocols-5：含 0MKKey 的 ACSetting 不再被 02-drcom 抢匹配 ----------

ACSETTING_0MKKEY_PAGE = (
    "<html><body><form action='/eportal/?c=ACSetting&a=Login' method='post'>"
    "<input type='text' name='DDDDD'>"
    "<input type='password' name='upass'>"
    "<input type='hidden' name='0MKKey' value='123456'>"
    "</form></body></html>"
)
ACSETTING_URL = "http://10.0.0.1/eportal/?c=ACSetting&a=Login"


def test_p3_11_acsetting_with_0mkkey_prefers_eportal() -> None:
    profile, _token = profiles_mod.identify(ACSETTING_0MKKEY_PAGE, ACSETTING_URL)
    assert profile is not None and profile.id == "eportal-acsetting"
    acc = _acc(portal_url=ACSETTING_URL)
    assert portal._auto_mode_candidates(acc, ACSETTING_0MKKEY_PAGE, ACSETTING_URL) == [
        "eportal",
        "http",
    ]


def test_p3_11_auto_login_acsetting_with_0mkkey_does_not_use_base64(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    acc = _acc(portal_url=ACSETTING_URL, password_mode="plain")
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, ACSETTING_0MKKEY_PAGE, ACSETTING_URL, {}),
    )
    calls: list[tuple[str, str]] = []

    def fake(mode, account, **_kw):  # noqa: ANN001
        calls.append((mode, account.password_mode))
        if mode == "eportal":
            return portal.LoginResult("success", "ok")
        return portal.LoginResult("failed", "密码错误", "", terminal=True)

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)
    assert calls == [("eportal", "plain")]
    assert result.ok


# ---------- 审查 login-protocols-12：parse_forms 嵌套 / script / 二次 unescape ----------


def test_lp12_unclosed_form_stops_at_next_form() -> None:
    page = (
        '<form action="/a"><input name="user">'
        '<form action="/b"><input name="q"></form>'
    )
    forms = portal.parse_forms(page)
    assert len(forms) == 2
    assert forms[0].action == "/a" and set(forms[0].fields) == {"user"}
    assert forms[1].action == "/b" and set(forms[1].fields) == {"q"}


def test_lp12_parse_forms_ignores_forms_in_script_style_and_comments() -> None:
    page = (
        "<script>var t = '<form action=\"/evil\"><input name=\"username\">"
        '<input name="password"></form>\';</script>'
        '<style>/* <form action="/style"><input name="username"></form> */</style>'
        '<!-- <form action="/comment"><input name="username"></form> -->'
        '<form action="/login" method="post">'
        '<input name="username" type="text">'
        '<input name="password" type="password"></form>'
    )
    forms = portal.parse_forms(page)
    assert [f.action for f in forms] == ["/login"]
    chosen = portal.pick_login_form(forms)
    assert chosen is not None and chosen.action == "/login"


def test_lp12_parse_forms_does_not_double_unescape_values() -> None:
    page = (
        '<form action="/l">'
        '<input type="hidden" name="token" value="&amp;lt;x&amp;gt;">'
        '<select name="svc"><option value="&amp;lt;y&amp;gt;" selected>z</option></select>'
        '<textarea name="note">&amp;lt;n&amp;gt;</textarea>'
        "</form>"
    )
    form = portal.parse_forms(page)[0]
    assert form.fields["token"] == "&lt;x&gt;"
    assert form.fields["svc"] == "&lt;y&gt;"
    assert form.fields["note"] == "&lt;n&gt;"


# ---------- 审查 login-protocols-13：提交按钮 name/value 进 http_login 负载 ----------

SUBMIT_BUTTON_PAGE = (
    '<form action="/do" method="post">'
    '<input name="username" type="text">'
    '<input name="password" type="password">'
    '<button type="submit" name="go" value="1">登录</button>'
    "</form>"
)


def _login_with_submit_page(monkeypatch, account):  # noqa: ANN001, ANN202
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, SUBMIT_BUTTON_PAGE, "http://10.0.0.1/", {}),
    )
    posted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        body = (data or b"").decode("utf-8")
        posted.update(
            {k: v[0] for k, v in urllib.parse.parse_qs(body, keep_blank_values=True).items()}
        )
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal.http_login(account, timeout=3.0)
    return result, posted


def test_lp13_http_login_sends_submit_button_name_and_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, posted = _login_with_submit_page(monkeypatch, _acc(login_mode="http"))
    assert result.ok, result
    assert posted["go"] == "1"
    assert posted["username"] == "u"


def test_lp13_account_submit_button_overrides_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    result, posted = _login_with_submit_page(
        monkeypatch, _acc(login_mode="http", submit_button="login")
    )
    assert result.ok, result
    assert posted["go"] == "login"


# ---------- 审查 login-protocols-16：capture_login 保留模板 method ----------


def test_lp16_capture_login_preserves_put_method(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _acc(login_mode="http")
    capture = {
        "url": "http://10.0.0.1/api/login",
        "method": "put",
        "fields": {"user": "[[USER]]"},
    }
    monkeypatch.setattr(portal, "_fetch_follow", lambda *a, **k: (200, "ok", acc.portal_url, {}))
    seen: dict[str, object] = {}

    def fake_fetch(
        opener, url, data=None, referer="", timeout=10.0, extra_headers=None, method=None
    ):  # noqa: ANN001
        seen.update(method=method, data=data, url=url)
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal.capture_login(acc, capture, timeout=2.0)
    assert result.ok, result
    assert seen["method"] == "PUT"
    assert seen["data"] == b"user=u"


@pytest.mark.parametrize(
    "method,expected_data",
    [("POST", b""), ("GET", None), ("DELETE", b""), ("PATCH", b"")],
)
def test_lp16_capture_login_keeps_explicit_method_without_body(
    monkeypatch: pytest.MonkeyPatch, method: str, expected_data: bytes | None
) -> None:
    acc = _acc(login_mode="http")
    capture = {"url": "http://10.0.0.1/api/login", "method": method}
    monkeypatch.setattr(portal, "_fetch_follow", lambda *a, **k: (200, "ok", acc.portal_url, {}))
    seen: dict[str, object] = {}

    def fake_fetch(
        opener, url, data=None, referer="", timeout=10.0, extra_headers=None, method=None
    ):  # noqa: ANN001
        seen.update(method=method, data=data)
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: ProbeResult(True, "online", "ok", ""),
    )
    result = portal.capture_login(acc, capture, timeout=2.0)
    assert result.ok, result
    assert seen["method"] == method
    assert seen["data"] == expected_data


def test_lp16_capture_login_rejects_unknown_method(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    acc = _acc(login_mode="http")
    result = portal.capture_login(
        acc, {"url": "http://10.0.0.1/api/login", "method": "TRACE"}, timeout=1.0
    )
    assert result.state == "error" and "方法" in result.message


# ---------- 审查 review5 login-protocols-10：http→https 自签重定向 / action 为 https ----------


class _HttpsPortalHandler:
    pass


def _https_portal_handler():
    from http.server import BaseHTTPRequestHandler

    class _Handler(BaseHTTPRequestHandler):
        form_action = "/do"
        seen_post: list = []

        def _send(self, status: int, body: str, location: str = "") -> None:
            raw = body.encode("utf-8")
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            form = (
                f'<form action="{type(self).form_action}" method="post">'
                '<input name="DDDDD" type="text">'
                '<input type="password" name="upass"></form>'
            )
            self._send(200, form)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            type(self).seen_post.append(self.path)
            self._send(200, '{"result":1}')

        def log_message(self, *args) -> None:  # noqa: ANN002
            return

    return _Handler


@pytest.fixture(scope="module")
def shared_https_cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    """整个模块共享一份 2048 位自签证书，免去每条用例重跑 RSA 生成（tests-quality-5）。"""
    from campusnet import selfcert

    cert_pem, key_pem = selfcert.generate_self_signed(bits=2048)
    folder = tmp_path_factory.mktemp("campusnet_tls_shared")
    cert = folder / "cert.pem"
    key = folder / "key.pem"
    cert.write_text(cert_pem, encoding="ascii")
    key.write_text(key_pem, encoding="ascii")
    return str(cert), str(key)


def _start_https_server(handler_cls, cert_file=None, key_file=None):
    """起 https 假门户；传 cert_file/key_file 就复用共享证书，不再现场生成 RSA。"""
    import shutil
    import ssl
    import tempfile
    import threading
    from http.server import ThreadingHTTPServer
    from pathlib import Path

    tmp = None
    if cert_file is None or key_file is None:
        from campusnet import selfcert

        cert_pem, key_pem = selfcert.generate_self_signed(bits=2048)
        tmp = tempfile.mkdtemp(prefix="campusnet_tls_")
        cert = Path(tmp) / "cert.pem"
        key = Path(tmp) / "key.pem"
        cert.write_text(cert_pem, encoding="ascii")
        key.write_text(key_pem, encoding="ascii")
        cert_file, key_file = str(cert), str(key)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert_file, key_file)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, tmp, shutil


def test_http_login_follows_https_self_signed_redirect(
    monkeypatch: pytest.MonkeyPatch, shared_https_cert: tuple[str, str]
) -> None:
    """http 门户 302 到 https 自签：登录不能卡在 CERTIFICATE_VERIFY_FAILED。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    https_cls = _https_portal_handler()
    httpsd, thread, tmp, shutil = _start_https_server(https_cls, *shared_https_cert)
    httpd = None
    rthread = None
    try:
        target = f"https://127.0.0.1:{httpsd.server_address[1]}/login"

        class _Redirect(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args) -> None:  # noqa: ANN002
                return

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Redirect)
        rthread = threading.Thread(
            target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        rthread.start()
        # review9 login-protocols-1：本用例用 loopback 随机端口模拟「http 302→同主机 https 自签」；
        # 新口径要求端口一致/默认端口升降，本地绑不了 80/443，故只对本用例的 P→Q 这一对放行。
        real_allowed = portal._landing_http_allowed
        _lp = httpd.server_address[1]
        _tp = httpsd.server_address[1]

        def _allow_local_upgrade(portal_url: str, landed_url: str) -> bool:
            if real_allowed(portal_url, landed_url):
                return True
            left = portal._landing_endpoint(portal_url)
            right = portal._landing_endpoint(landed_url)
            return bool(
                left and right and left[0] == right[0] == "127.0.0.1"
                and left[1] == _lp and right[1] == _tp
                and str(portal_url).lower().startswith("http://")
                and str(landed_url).lower().startswith("https://")
            )

        monkeypatch.setattr(portal, "_landing_http_allowed", _allow_local_upgrade)
        acc = _acc(
            portal_url=f"http://127.0.0.1:{httpd.server_address[1]}/",
            probe_url="http://probe.invalid/ok",
            login_mode="http",
        )
        monkeypatch.setattr(
            portal.probe_mod,
            "probe_configured",
            lambda *a, **k: ProbeResult(True, "online", "ok", ""),
        )
        result = portal.http_login(acc, timeout=5.0)
    finally:
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if rthread is not None:
            rthread.join(timeout=5)
        httpsd.shutdown()
        httpsd.server_close()
        thread.join(timeout=5)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    assert result.ok, result
    assert https_cls.seen_post == ["/do"]


def test_http_login_submits_to_https_action_without_cert_check(
    monkeypatch: pytest.MonkeyPatch, shared_https_cert: tuple[str, str]
) -> None:
    """http 门户页里的表单 action 是 https 自签：提交同样要跳过证书校验。"""
    https_cls = _https_portal_handler()
    httpsd, thread, tmp, shutil = _start_https_server(https_cls, *shared_https_cert)
    try:
        port = httpsd.server_address[1]
        # review9 login-protocols-1：门户默认端口 80 → https 随机端口，本地绑不了 80/443；
        # 只对本用例这一对放行（新口径的严格端口规则由 test_review9_g1 覆盖）。
        real_allowed = portal._landing_http_allowed

        def _allow_local_upgrade(portal_url: str, landed_url: str) -> bool:
            if real_allowed(portal_url, landed_url):
                return True
            left = portal._landing_endpoint(portal_url)
            right = portal._landing_endpoint(landed_url)
            return bool(
                left and right and left[0] == right[0] == "127.0.0.1"
                and left[1] == 80 and right[1] == port
                and str(portal_url).lower().startswith("http://")
                and str(landed_url).lower().startswith("https://")
            )

        monkeypatch.setattr(portal, "_landing_http_allowed", _allow_local_upgrade)
        page = (
            f'<form action="https://127.0.0.1:{port}/do" method="post">'
            '<input name="DDDDD" type="text">'
            '<input name="password" name="upass"></form>'
        )
        acc = _acc(
            portal_url="http://127.0.0.1/login",
            probe_url="http://probe.invalid/ok",
            login_mode="http",
        )
        monkeypatch.setattr(portal, "_fetch_follow", lambda *a, **k: (200, page, acc.portal_url, {}))
        monkeypatch.setattr(
            portal.probe_mod,
            "probe_configured",
            lambda *a, **k: ProbeResult(True, "online", "ok", ""),
        )
        result = portal.http_login(acc, timeout=5.0)
    finally:
        httpsd.shutdown()
        httpsd.server_close()
        thread.join(timeout=5)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    assert result.ok, result
    assert https_cls.seen_post == ["/do"]


# ---------- 审查 review5 login-protocols-10：http→https 自签重试覆盖 capture/auto/session_state ----------


def _https_ok_handler():
    """https 门户：GET 回一页带「登录成功」文案的已认证页面（session_state 用）。"""
    from http.server import BaseHTTPRequestHandler

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            raw = "<html><body>登录成功</body></html>".encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args) -> None:  # noqa: ANN002
            return

    return _Handler


def _start_http_redirect_server(target: str):
    """http 门户只回 302 → target；POST 回 {"result":1}（抓包提交用）。"""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class _Handler(BaseHTTPRequestHandler):
        posts: list = []

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            type(self).posts.append(self.path)
            raw = b'{"result":1}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args) -> None:  # noqa: ANN002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, _Handler


class _RedirectPair:
    """同时起 https 假门户和 302 到它的 http 门户，退出时一起关。"""

    def __init__(self, shared_cert: tuple[str, str], https_handler_cls) -> None:
        self._httpsd, self._hthread, tmp, self._shutil = _start_https_server(
            https_handler_cls, *shared_cert
        )
        self._tmp = tmp
        target = f"https://127.0.0.1:{self._httpsd.server_address[1]}/login"
        self._httpd, self._rthread, self.post_handler = _start_http_redirect_server(target)

    @property
    def http_base(self) -> str:
        return f"http://127.0.0.1:{self._httpd.server_address[1]}"

    def close(self) -> None:
        import contextlib

        # 关服务时个别客户端已断开，shutdown 偶发异常不影响清理
        with contextlib.suppress(Exception):
            self._httpd.shutdown()
            self._httpd.server_close()
            self._rthread.join(timeout=5)
        with contextlib.suppress(Exception):
            self._httpsd.shutdown()
            self._httpsd.server_close()
            self._hthread.join(timeout=5)
        if self._tmp:
            self._shutil.rmtree(self._tmp, ignore_errors=True)


def _record_opener_insecure(monkeypatch) -> list[bool]:  # noqa: ANN001
    """记录每次 portal._opener(insecure=...) 的实参，同时返回真 opener。"""
    real_opener = portal._opener
    seen: list[bool] = []

    def recording(cookies, insecure=False):  # noqa: ANN001, ANN202
        seen.append(bool(insecure))
        return real_opener(cookies, insecure=insecure)

    monkeypatch.setattr(portal, "_opener", recording)
    return seen


def test_capture_login_follows_https_self_signed_redirect(
    monkeypatch: pytest.MonkeyPatch, shared_https_cert: tuple[str, str]
) -> None:
    """抓包回放：落地页 http 302 到 https 自签时换 insecure opener 重抓再提交。"""
    pair = _RedirectPair(shared_https_cert, _https_portal_handler())
    try:
        acc = _acc(
            portal_url=f"{pair.http_base}/",
            probe_url="http://probe.invalid/ok",
            login_mode="http",
        )
        monkeypatch.setattr(
            portal.probe_mod,
            "probe_configured",
            lambda *a, **k: ProbeResult(True, "online", "ok", ""),
        )
        seen_insecure = _record_opener_insecure(monkeypatch)
        result = portal.capture_login(
            acc,
            {
                "url": f"{pair.http_base}/login",
                "method": "POST",
                "fields": {"user": "u", "pwd": "p"},
            },
            timeout=5.0,
        )
        posts = list(pair.post_handler.posts)
    finally:
        pair.close()
    assert result.ok, result
    assert seen_insecure == [False, True]
    assert posts == ["/login"]


def test_auto_login_follows_https_self_signed_redirect(
    monkeypatch: pytest.MonkeyPatch, shared_https_cert: tuple[str, str]
) -> None:
    """自动识别：门户页 302 到 https 自签时重抓成功后才进入候选登录。"""
    pair = _RedirectPair(shared_https_cert, _https_portal_handler())
    modes: list[str] = []
    try:
        acc = _acc(
            portal_url=f"{pair.http_base}/",
            probe_url="http://probe.invalid/ok",
            login_mode="auto",
        )
        seen_insecure = _record_opener_insecure(monkeypatch)

        def fake_by_mode(mode, account, **kw):  # noqa: ANN001, ANN202
            modes.append(mode)
            return portal.LoginResult("success", "ok", "fake")

        monkeypatch.setattr(portal, "_login_by_mode", fake_by_mode)
        result = portal.auto_login(acc)
    finally:
        portal._PAGE_HINTS.clear()
        pair.close()
    assert result.ok, result
    assert seen_insecure == [False, True]
    assert modes, "重抓后应进入候选登录"


def test_session_state_follows_https_self_signed_redirect(
    monkeypatch: pytest.MonkeyPatch, shared_https_cert: tuple[str, str]
) -> None:
    """会话复核：门户 302 到 https 自签时按跳过校验重抓并判定已认证。"""
    pair = _RedirectPair(shared_https_cert, _https_ok_handler())
    try:
        acc = _acc(portal_url=f"{pair.http_base}/", probe_url="http://probe.invalid/ok")
        seen_insecure = _record_opener_insecure(monkeypatch)
        ok, detail = portal.session_state(acc, timeout=5.0)
    finally:
        pair.close()
    assert ok is True, detail
    assert seen_insecure == [False, True]


def test_https_retry_not_triggered_by_non_tls_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """非 TLS 错误（超时）不触发 insecure 重试：capture / auto / session_state 各只抓一次。"""
    calls: list[str] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001, ANN202
        calls.append(url)
        return 0, "", "https://10.0.0.9/login", {"error": "TimeoutError: timed out"}

    monkeypatch.setattr(portal, "_fetch_follow", fake_fetch)
    seen_insecure = _record_opener_insecure(monkeypatch)
    acc = _acc(portal_url="http://10.0.0.9/", probe_url="http://probe.invalid/ok")

    cap = portal.capture_login(
        acc, {"url": "http://10.0.0.9/login", "method": "POST", "fields": {"u": "x"}}
    )
    assert cap.state == "error" and "连不上门户" in cap.message
    assert len(calls) == 1 and seen_insecure == [False]

    calls.clear()
    seen_insecure.clear()
    auto = portal.auto_login(acc)
    assert auto.state == "error" and "连不上门户" in auto.message
    assert len(calls) == 1 and seen_insecure == [False]

    calls.clear()
    seen_insecure.clear()
    ok, detail = portal.session_state(acc)
    assert ok is None and "连不上门户" in detail
    assert len(calls) == 1 and seen_insecure == [False]


# ---------- 审查 review5 login-protocols-3：包装函数把 stop 传进协议实现 ----------


@pytest.mark.parametrize("mode", ["drcom", "eportal", "ruijie"])
def test_protocol_wrappers_forward_stop(monkeypatch, mode: str) -> None:
    import threading

    from campusnet import drcom as drcom_mod
    from campusnet import eportal as eportal_mod
    from campusnet import ruijie as ruijie_mod

    seen: dict = {}

    def fake(*a, **k):  # noqa: ANN002, ANN003
        seen.update(k)
        return "failed", "密码错误", ""

    module = {"drcom": drcom_mod, "eportal": eportal_mod, "ruijie": ruijie_mod}[mode]
    monkeypatch.setattr(module, "login", fake)
    stop = threading.Event()
    acc = _acc(login_mode=mode, portal_url="http://10.0.0.1/eportal/portal/login")
    try:
        getattr(portal, f"{mode}_login")(acc, stop=stop)
    finally:
        portal._PAGE_HINTS.clear()
    assert seen.get("stop") is stop
