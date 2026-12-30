"""自动登录模式：门户类型识别、候选协议回退、SRUN 页面提示嗅探。"""

from __future__ import annotations

import time

import pytest

from campusnet import portal
from campusnet.portal import LoginResult
from campusnet.storage import Account


@pytest.fixture(autouse=True)
def _clean_page_hints():
    portal._PAGE_HINTS.clear()
    yield
    portal._PAGE_HINTS.clear()


def _account(**kwargs) -> Account:
    base = dict(
        name="自动",
        portal_url="http://10.0.0.1/",
        username="20240001",
        password="pw",
        login_mode="auto",
    )
    base.update(kwargs)
    return Account(**base)


# ---------- 候选推断 ----------


def test_candidates_srun_page() -> None:
    acc = _account(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8")
    page = "<html><script>var CONFIG={ip:'10.0.0.5'};</script>srun_portal</html>"
    assert portal._auto_mode_candidates(acc, page, acc.portal_url) == ["srun", "http"]


def test_candidates_ruijie_page() -> None:
    acc = _account(portal_url="http://10.0.0.1/eportal_ruijie/")
    page = "<script>InterFace.do?method=pageInfo</script>"
    assert portal._auto_mode_candidates(acc, page, acc.portal_url) == ["ruijie", "http"]


def test_candidates_drcom_page() -> None:
    acc = _account(portal_url="http://10.0.0.1/eportal/portal/login?dr1003")
    page = "<html>loadConfig rcn</html>"
    assert portal._auto_mode_candidates(acc, page, acc.portal_url) == ["drcom", "http"]


def test_candidates_unknown_page_falls_back_to_http() -> None:
    acc = _account(portal_url="http://10.0.0.1/login")
    assert portal._auto_mode_candidates(acc, "<html>plain form</html>", acc.portal_url) == ["http"]


def test_candidates_capped_at_three() -> None:
    acc = _account(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8&eportal")
    page = "srun_portal get_challenge InterFace.do loadConfig"
    modes = portal._auto_mode_candidates(acc, page, acc.portal_url)
    assert len(modes) == 3
    assert modes[0] == "srun" and "http" not in modes


# ---------- auto_login 流程 ----------


def _patch_page(monkeypatch: pytest.MonkeyPatch, body: str, final_url: str = "http://10.0.0.1/x", status: int = 200) -> None:
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (status, body, final_url, {} if status else {"error": "refused"}),
    )


def test_auto_login_first_candidate_success(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _account(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8")
    _patch_page(monkeypatch, "srun_portal get_challenge")
    calls: list[str] = []

    def fake(mode, account, **_kw):  # noqa: ANN001
        calls.append(mode)
        return LoginResult("success", "登录成功且网络已放行", "detail")

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)
    assert result.ok and calls == ["srun"]
    assert result.message == "srun：登录成功且网络已放行"
    assert result.detail.startswith("auto=srun")


def test_auto_login_falls_back_to_next_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _account(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8")
    _patch_page(monkeypatch, "srun_portal get_challenge")
    calls: list[str] = []

    def fake(mode, account, **_kw):  # noqa: ANN001
        calls.append(mode)
        if mode == "http":
            return LoginResult("success", "表单登录成功", "")
        return LoginResult("error", "不是深澜门户", "")

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)
    assert result.ok and calls == ["srun", "http"]
    assert result.message == "表单登录成功"
    assert result.detail.startswith("auto=http")


def test_auto_login_stops_on_credential_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _account(portal_url="http://10.0.0.1/srun_portal_pc?ac_id=8")
    _patch_page(monkeypatch, "srun_portal get_challenge")
    calls: list[str] = []

    def fake(mode, account, **_kw):  # noqa: ANN001
        calls.append(mode)
        return LoginResult("failed", "密码错误", "", terminal=True)

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)
    assert not result.ok and result.terminal is True
    assert calls == ["srun"]
    assert "自动模式未成功" in result.message


def test_auto_login_already_authenticated_skips_login(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _account()
    _patch_page(monkeypatch, "<html>ok</html>", final_url="http://10.0.0.1/srun_portal_success")
    monkeypatch.setattr(
        portal, "_login_by_mode", lambda *a, **k: pytest.fail("已认证不应再登录")
    )
    result = portal.auto_login(acc)
    assert result.state == "already_online" and result.ok


def test_auto_login_portal_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _account()
    _patch_page(monkeypatch, "", status=0)
    result = portal.auto_login(acc)
    assert result.state == "error" and "连不上门户" in result.message


def test_auto_login_follows_profile_password_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import profiles as profiles_mod

    acc = _account(portal_url="http://10.0.0.1/huawei-eportal")
    _patch_page(monkeypatch, "<html>华为 eportal</html>")
    profile = profiles_mod.Profile(id="fake", name="假门户", login_mode="http", password_mode="base64")
    monkeypatch.setattr(profiles_mod, "identify", lambda *a, **k: (profile, "token"))
    captured: dict[str, str] = {}

    def fake(mode, account, **_kw):  # noqa: ANN001
        captured["mode"] = mode
        captured["password_mode"] = account.password_mode
        return LoginResult("success", "ok", "")

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)
    assert result.ok
    assert captured == {"mode": "http", "password_mode": "base64"}
    # 只改副本，不能把账号对象本身改脏
    assert acc.password_mode == "plain"


def test_login_dispatches_auto_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = _account()
    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(portal, "auto_login", lambda account, **kw: LoginResult("success", "auto", ""))
    assert portal.login(acc).state == "success"


# ---------- SRUN 页面提示嗅探 ----------


def test_parse_portal_page_hints_config_block() -> None:
    body = (
        "var CONFIG = { page:'account', ip:\"10.110.3.4\", ac_id:\"8\", "
        "enc:'srun_bx1' };"
    )
    hints = portal._parse_portal_page_hints(body)
    assert hints == {"ip": "10.110.3.4", "ac_id": "8", "enc": "srun_bx1"}


def test_parse_portal_page_hints_input_and_double_quotes() -> None:
    body = (
        "<input name=\"ac_id\" value=\"7\">"
        '<script>var enc_ver = "srun_bx2";</script>'
    )
    hints = portal._parse_portal_page_hints(body)
    assert hints["ac_id"] == "7"
    assert hints["enc"] == "srun_bx2"
    assert "ip" not in hints


def test_parse_portal_page_hints_empty() -> None:
    assert portal._parse_portal_page_hints("<html>nothing</html>") == {}
    assert portal._parse_portal_page_hints("") == {}


def test_page_hints_feed_srun_config(monkeypatch: pytest.MonkeyPatch) -> None:
    body = (
        '<html><script>var CONFIG = { ip:"10.110.3.4", ac_id:"8", enc:"srun_bx1" };</script></html>'
    )

    monkeypatch.setattr(
        portal, "_fetch_portal_page", lambda url, timeout=6.0: body
    )
    acc = _account(portal_url="http://10.0.0.1/srun_portal_pc")

    ip = portal._local_ip_for_portal(acc.portal_url)
    assert ip == "10.110.3.4"
    cfg = portal.srun_config_for(acc, guess_ip=True)
    assert cfg.ip == "10.110.3.4"
    assert cfg.ac_id == "8"
    assert cfg.enc_ver == "srun_bx1"


def test_page_hints_respect_explicit_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    body = '<html>var CONFIG = { ip:"10.110.3.4", ac_id:"8", enc:"srun_bx1" };</html>'

    monkeypatch.setattr(
        portal, "_fetch_portal_page", lambda url, timeout=6.0: body
    )
    acc = _account(
        portal_url="http://10.0.0.2/srun_portal_pc",
        extra_fields={"ac_id": "3", "enc": "srun_custom"},
    )
    portal._local_ip_for_portal(acc.portal_url)
    cfg = portal.srun_config_for(acc, guess_ip=True)
    assert cfg.ac_id == "3" and cfg.enc_ver == "srun_custom"


def test_page_hints_expire() -> None:
    url = "http://10.0.0.9/srun_portal_pc"
    portal._PAGE_HINTS[url] = (time.monotonic() - portal._PAGE_HINT_TTL - 1, {"ac_id": "8"})
    assert portal._page_hints(url) == {}
    assert url not in portal._PAGE_HINTS


def test_auto_login_capture_template_keeps_plain_password_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """带抓包模板时不能按 profile 改写 pw_mode：[[PW]] 要按抓包原编码渲染（复核补充）。"""
    import json

    from campusnet import profiles as profiles_mod

    acc = _account(
        portal_url="http://10.0.0.1/eportal/portal/login",
        extra_fields={
            "capture": json.dumps(
                {
                    "url": "http://10.0.0.1/eportal/portal/login",
                    "fields": {"DDDDD": "[[USER]]", "upass": "[[PW]]"},
                }
            )
        },
    )
    _patch_page(monkeypatch, "<html>drcom eportal loadConfig</html>")
    profile = profiles_mod.Profile(
        id="fake", name="假门户", login_mode="drcom", password_mode="base64"
    )
    monkeypatch.setattr(profiles_mod, "identify", lambda *a, **k: (profile, "token"))
    captured: dict[str, str] = {}

    def fake(mode, account, **_kw):  # noqa: ANN001
        captured["mode"] = mode
        captured["password_mode"] = account.password_mode
        return LoginResult("success", "ok", "")

    monkeypatch.setattr(portal, "_login_by_mode", fake)
    result = portal.auto_login(acc)
    assert result.ok
    assert captured == {"mode": "http", "password_mode": "plain"}


# ---------- 审查 review5 login-protocols-7：enc 只取 enc/enc_ver 字段上下文 ----------


def test_parse_portal_page_hints_ignores_earlier_quoted_srun_string() -> None:
    """页面里先出现的 "srun_portal_pc" 不能抢走 enc；enc:"srun_bx1" 才是真值。"""
    body = (
        '<script>var p="srun_portal_pc";'
        ' var CONFIG={ip:"10.1.1.1", enc:"srun_bx1"};</script>'
    )
    hints = portal._parse_portal_page_hints(body)
    assert hints.get("ip") == "10.1.1.1"
    assert hints.get("enc") == "srun_bx1"


def test_parse_portal_page_hints_without_enc_context_leaves_enc_empty() -> None:
    """只有带引号的 srun_* 串、没有 enc / enc_ver 字段时不该写 hints['enc']。"""
    body = '<script>var route="srun_portal_pc"; var ok="srun_portal_success";</script>'
    hints = portal._parse_portal_page_hints(body)
    assert "enc" not in hints
