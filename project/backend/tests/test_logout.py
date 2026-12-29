"""主动注销（logout）测试：各门户分派、暂停表、监控跳过。"""

from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from campusnet import dot1x, drcom, logout, portal, probe, ruijie, srun
from campusnet.monitor import Monitor
from campusnet.storage import STATE_PAUSED, Account, Store


def _make_account(store: Store, **overrides) -> Account:
    fields = dict(
        name="注销测试",
        portal_url="http://10.0.0.1/eportal/portal/login",
        probe_url="http://probe.invalid/check",
        username="u",
        password="p",
        login_mode="http",
    )
    fields.update(overrides)
    account = Account(**fields)
    account.id = store.add_account(account)
    got = store.get_account(account.id)
    assert got is not None
    return got


def _probe(online: bool, detail: str = "探活结果") -> SimpleNamespace:
    return SimpleNamespace(online=online, detail=detail, status="ok" if online else "fail")


# ---------------------------------------------------------------- 暂停表


def test_pause_roundtrip_and_clear(store: Store) -> None:
    until = logout.set_pause(store, 7, 60)
    assert until > time.time()
    assert logout.paused_until(store, 7) == until
    assert logout.pause_remaining(store, 7) > 0

    assert logout.clear_pause(store, 7) is True
    assert logout.paused_until(store, 7) == 0.0
    assert logout.clear_pause(store, 7) is False


def test_pause_zero_removes_and_prunes_expired(store: Store) -> None:
    logout.set_pause(store, 1, 60)
    logout.set_pause(store, 2, 60)
    store.set_setting(logout.PAUSE_SETTING_KEY, {"1": time.time() - 1, "2": time.time() + 60})
    assert logout.set_pause(store, 2, 0) == 0.0
    raw = store.get_setting(logout.PAUSE_SETTING_KEY, {})
    assert raw == {}


def test_pause_reads_tolerate_dirty_settings(store: Store) -> None:
    store.set_setting(logout.PAUSE_SETTING_KEY, "not-json")
    assert logout.paused_until(store, 1) == 0.0
    store.set_setting(logout.PAUSE_SETTING_KEY, [1, 2, 3])
    assert logout.paused_until(store, 1) == 0.0
    store.set_setting(logout.PAUSE_SETTING_KEY, {"1": "abc", "2": "123.5"})
    assert logout.paused_until(store, 1) == 0.0
    assert logout.paused_until(store, 2) == 123.5


def test_pause_clamps_to_max(store: Store) -> None:
    until = logout.set_pause(store, 3, logout.MAX_PAUSE_SECONDS * 10)
    assert until <= time.time() + logout.MAX_PAUSE_SECONDS + 5


# ---------------------------------------------------------------- 注销分派


def test_logout_srun_success_and_verified(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="srun", portal_url="http://p/srun_portal_pc?ac_id=8")
    monkeypatch.setattr(
        portal, "srun_config_for", lambda *a, **k: SimpleNamespace(ac_id="8", ip="10.0.0.9")
    )
    monkeypatch.setattr(srun, "srun_logout", lambda cfg, on_progress=None: (True, "已注销"))
    monkeypatch.setattr(srun, "auth_state", lambda cfg: (False, "门户在线表中无本机会话"))
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))

    result = logout.logout_account(account, store=store, pause_seconds=60)
    assert result["ok"] is True
    assert result["state"] == logout.STATE_SUCCESS
    assert result["verified"] is True
    assert result["online"] is False
    assert logout.pause_remaining(store, account.id) > 0
    assert store.get_account(account.id).last_state == "offline"


def test_logout_srun_still_online_warns(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="srun")
    monkeypatch.setattr(
        portal, "srun_config_for", lambda *a, **k: SimpleNamespace(ac_id="1", ip="10.0.0.9")
    )
    monkeypatch.setattr(srun, "srun_logout", lambda cfg, on_progress=None: (True, "已注销"))
    monkeypatch.setattr(srun, "auth_state", lambda cfg: (True, "仍有会话"))
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))

    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert result["verified"] is False
    assert "探活仍放行" in result["message"]
    assert result["pause_until"] == 0.0


def test_logout_drcom_and_ruijie_dispatch(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    drcom_account = _make_account(store, login_mode="drcom", portal_url="http://10.0.0.1/eportal/portal/login")
    ruijie_account = _make_account(store, login_mode="ruijie", portal_url="http://10.0.0.2/eportal/index.jsp")
    seen: list[str] = []

    def fake_drcom(base, username, **kwargs):
        seen.append("drcom")
        return "success", "注销成功", "detail"

    def fake_ruijie(base, **kwargs):
        seen.append("ruijie")
        return "success", "注销成功", "detail"

    monkeypatch.setattr(drcom, "logout", fake_drcom)
    monkeypatch.setattr(ruijie, "logout", fake_ruijie)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))

    assert logout.logout_account(drcom_account, store=store, pause_seconds=0)["ok"]
    assert logout.logout_account(ruijie_account, store=store, pause_seconds=0)["ok"]
    assert seen == ["drcom", "ruijie"]


def test_logout_pppoe_disconnect(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(
        store, login_mode="pppoe", extra_fields={"pppoe_name": "campus"}
    )
    calls: list[str] = []

    def fake_disconnect(name: str) -> tuple[bool, str]:
        calls.append(name)
        return True, "命令已完成"

    monkeypatch.setattr("campusnet.logout.pppoe_mod.disconnect", fake_disconnect)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] and calls == ["campus"]


def test_logout_dot1x_wlan_and_lan(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    wlan = _make_account(
        store,
        login_mode="dot1x",
        extra_fields={"dot1x_kind": "wlan", "dot1x_ssid": "CAMPUS"},
    )
    lan = _make_account(store, login_mode="dot1x", extra_fields={"dot1x_kind": "lan"})
    monkeypatch.setattr("campusnet.logout.wifi_mod.current_ssid", lambda: "CAMPUS")
    monkeypatch.setattr("campusnet.logout.dot1x_mod.disconnect_wlan", lambda: (True, ""))
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))

    ok = logout.logout_account(wlan, store=store, pause_seconds=0)
    assert ok["ok"] is True
    bad = logout.logout_account(lan, store=store, pause_seconds=0)
    # 有线不可软注销，但探活已离线，按成功处理
    assert bad["ok"] is True
    assert bad["state"] == logout.STATE_OFFLINE_ALREADY


def test_logout_dot1x_other_ssid_unsupported(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(
        store, login_mode="dot1x", extra_fields={"dot1x_kind": "wlan", "dot1x_ssid": "CAMPUS"}
    )
    monkeypatch.setattr("campusnet.logout.wifi_mod.current_ssid", lambda: "HOTSPOT")
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is False
    assert result["state"] == logout.STATE_UNSUPPORTED


def test_logout_unsupported_mode(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="browser")
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    result = logout.logout_account(account, store=store, pause_seconds=30)
    assert result["ok"] is False
    assert result["state"] == logout.STATE_UNSUPPORTED
    # 明确要求暂停时，即使没有自动注销接口也要暂停——用户可能就是要在浏览器里手点
    assert logout.pause_remaining(store, account.id) > 0


def test_logout_failed_but_probe_offline_is_success(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="http")
    monkeypatch.setattr(portal, "_opener", lambda cookies, insecure=False: object())
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda opener, url, timeout=8.0: (200, "没有注销入口", url, {})
    )
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert result["state"] == logout.STATE_OFFLINE_ALREADY
    assert "探活显示已离线" in result["message"]


def test_logout_exception_becomes_error(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="srun")

    def boom(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(portal, "srun_config_for", boom)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_ERROR
    assert "boom" in result["message"]


# ---------------------------------------------------------------- 通用表单注销


def test_find_logout_targets_links_and_forms() -> None:
    page = """
    <a href="/logout?x=1">注销</a>
    <a href="/help">帮助</a>
    <form action="/portal/logout" method="post">
      <input type="hidden" name="action" value="logout">
      <input type="hidden" name="user" value="u">
    </form>
    <form action="/search" method="get"><input name="q"></form>
    """
    targets = logout._find_logout_targets(page, "http://10.0.0.1/index")
    urls = [t[0] for t in targets]
    methods = [t[1] for t in targets]
    assert "http://10.0.0.1/logout?x=1" in urls
    assert "http://10.0.0.1/portal/logout" in urls
    assert methods[urls.index("http://10.0.0.1/portal/logout")] == "POST"
    assert all("help" not in u and "search" not in u for u in urls)


def test_logout_generic_finds_and_submits(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="http")
    monkeypatch.setattr(portal, "_opener", lambda cookies, insecure=False: object())
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda opener, url, timeout=8.0: (
            200,
            '<html><a href="/bye">退出登录</a></html>',
            "http://10.0.0.1/index",
            {},
        ),
    )
    seen: list[str] = []

    def fake_fetch(opener, url, data=None, referer="", timeout=8.0):
        seen.append(url)
        return 200, "您已注销，请重新登录", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert result["state"] == logout.STATE_SUCCESS
    assert seen == ["http://10.0.0.1/bye"]


def test_logout_generic_no_entry_unsupported(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="http")
    monkeypatch.setattr(portal, "_opener", lambda cookies, insecure=False: object())
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda opener, url, timeout=8.0: (200, "<html>hi</html>", url, {})
    )
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_UNSUPPORTED


# ---------------------------------------------------------------- drcom / ruijie 纯函数


def test_drcom_interpret_logout_states() -> None:
    assert drcom.interpret_logout({"result": 1})[0] == "success"
    assert drcom.interpret_logout({"result": "1"})[0] == "success"
    assert drcom.interpret_logout({"result": 0, "msg": "未登录"})[0] == "offline"
    assert drcom.interpret_logout({"result": 0, "msg": "权限不足"})[0] == "failed"
    assert drcom.interpret_logout({}, "注销成功")[0] == "success"


def test_logout_drcom_reads_user_ip_user_mac_alias(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 login-protocols-9：discovery 写回的 user_ip/user_mac 注销时也要用上。"""
    account = _make_account(
        store,
        login_mode="drcom",
        portal_url="http://10.0.0.1/eportal/portal/login",
        extra_fields={"user_ip": "10.8.8.8", "user_mac": "aa:bb:cc:dd:ee:ff"},
    )
    seen: dict[str, object] = {}

    def fake_drcom(base, username, **kwargs):  # noqa: ANN001, ANN201
        seen.update(kwargs)
        return "success", "注销成功", "detail"

    monkeypatch.setattr(drcom, "logout", fake_drcom)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert seen["ip"] == "10.8.8.8"
    assert seen["mac"] == "aa:bb:cc:dd:ee:ff"


def test_drcom_logout_posts_expected_params(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []

    def fake_request(opener, url, **kwargs):
        calls.append((url, kwargs.get("method", "GET")))
        return 200, 'dr1003({"result":1,"msg":"注销成功"})'

    monkeypatch.setattr(drcom, "_request", fake_request)
    state, message, detail = drcom.logout(
        "http://10.0.0.1/eportal/portal/login",
        "20240001",
        ip="10.0.0.9",
        mac="aa:bb:cc:dd:ee:ff",
    )
    assert state == "success" and message == "注销成功"
    assert "attempts=1" in detail
    assert calls and calls[0][1] == "POST"
    assert "/eportal/portal/logout" in calls[0][0]
    assert "user_account=20240001" in calls[0][0]
    assert "ac_logout=1" in calls[0][0]
    assert "wlan_user_mac=AABBCCDDEEFF" in calls[0][0]


def test_drcom_logout_fallback_params(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_request(opener, url, **kwargs):
        calls.append(url)
        if len(calls) == 1:
            return 200, 'dr1003({"result":0,"msg":"失败"})'
        return 200, 'dr1003({"result":1,"msg":"注销成功"})'

    monkeypatch.setattr(drcom, "_request", fake_request)
    state, _, detail = drcom.logout("http://10.0.0.1/eportal", "u")
    assert state == "success"
    assert "attempts=2" in detail
    assert "user_account=drcom" in calls[1]
    assert "user_password=123" in calls[1]


def test_ruijie_interpret_logout_states() -> None:
    assert ruijie.interpret_logout({"result": "success"})[0] == "success"
    assert ruijie.interpret_logout({"result": "fail", "message": "未登录"})[0] == "offline"
    assert ruijie.interpret_logout({"result": "fail", "message": "接口错误"})[0] == "failed"


def test_ruijie_logout_posts_interfaces(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, dict]] = []

    def fake_request(opener, url, **kwargs):
        calls.append((url, kwargs.get("form") or {}))
        return 200, '{"result":"success","message":"注销成功"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, message, detail = ruijie.logout(
        "http://10.0.0.2/eportal/index.jsp?wlanuserip=1", query_string="wlanuserip=1"
    )
    assert state == "success" and "qs=yes" in detail
    assert calls[0][0].endswith("/eportal/InterFace.do?method=logout")
    assert calls[0][1] == {"queryString": "wlanuserip=1"}


def test_ruijie_logout_falls_back_to_get(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_request(opener, url, **kwargs):
        calls.append(kwargs.get("method", "GET"))
        if len(calls) == 1:
            return 200, '{"result":"fail","message":"参数错误"}', {}
        return 200, '{"result":"success","message":"注销成功"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, _, _ = ruijie.logout("http://10.0.0.2/eportal", query_string="a=1")
    assert state == "success"
    assert calls == ["POST", "GET"]


def test_dot1x_disconnect_wlan_builds_netsh(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(dot1x, "_run_netsh", lambda args, timeout=15.0: (calls.append(args), (True, ""))[1])
    assert dot1x.disconnect_wlan("CAMPUS") == (True, "")
    assert calls == [["netsh", "wlan", "disconnect", "ssid=CAMPUS"]]


# ---------------------------------------------------------------- 监控跳过


def test_monitor_skips_paused_account(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store)
    monkeypatch.setattr(logout, "pause_remaining", lambda s, aid: 120)
    monitor = Monitor(store)
    monkeypatch.setattr(
        monitor, "_check_account", lambda *a, **k: pytest.fail("暂停中不该探活")
    )
    outcome = monitor.check_account(account)
    assert outcome.state == STATE_PAUSED
    assert outcome.online is False


def test_monitor_force_login_bypasses_and_clears_pause(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = _make_account(store)
    logout.set_pause(store, account.id, 120)
    monitor = Monitor(store)
    called: list[bool] = []

    def fake_check(acc, force_login=False):
        called.append(force_login)
        return SimpleNamespace(
            account_id=acc.id,
            account_name=acc.name,
            online=True,
            state="online",
            message="ok",
            probe_detail="",
            attempts=1,
            elapsed=0.1,
        )

    monkeypatch.setattr(monitor, "_check_account", fake_check)
    monkeypatch.setattr(monitor, "_notify", lambda acc, out: None)
    outcome = monitor.check_account(account, force_login=True)
    assert outcome.online is True
    assert called == [True]
    # 强制登录后暂停解除，下一轮监控才会真的重连
    assert logout.paused_until(store, account.id) == 0.0


# ---------------------------------------------------------------- 错误路径


def test_pause_helpers_handle_none_store_and_bad_ids(store: Store) -> None:
    assert logout.paused_until(None, 1) == 0.0
    assert logout.set_pause(None, 1, 60) == 0.0
    assert logout.clear_pause(None, 1) is False
    assert logout.paused_until(store, "bad") == 0.0  # type: ignore[arg-type]
    assert logout.set_pause(store, "bad", 60) == 0.0  # type: ignore[arg-type]
    assert logout.clear_pause(store, "bad") is False  # type: ignore[arg-type]


def test_read_pauses_survives_store_error() -> None:
    class BadStore:
        def get_setting(self, key, default=None):  # noqa: ANN001, ANN202
            raise RuntimeError("boom")

        def set_setting(self, key, value):  # noqa: ANN001, ANN202
            raise RuntimeError("boom")

    assert logout.paused_until(BadStore(), 1) == 0.0
    assert logout.set_pause(BadStore(), 1, 60) == 0.0


def test_logout_srun_rejected_and_auth_state_error(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = _make_account(store, login_mode="srun")
    monkeypatch.setattr(
        portal, "srun_config_for", lambda *a, **k: SimpleNamespace(ac_id="1", ip="10.0.0.9")
    )
    monkeypatch.setattr(srun, "srun_logout", lambda cfg, on_progress=None: (False, "门户拒绝"))
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_FAILED and result["ok"] is False

    monkeypatch.setattr(srun, "srun_logout", lambda cfg, on_progress=None: (True, "已注销"))

    def boom(cfg):
        raise RuntimeError("复核炸了")

    monkeypatch.setattr(srun, "auth_state", boom)
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_SUCCESS
    assert "会话复核失败" in result["detail"]


def test_logout_missing_portal_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    for mode in ("drcom", "ruijie", "http"):
        account = Account(name=mode, portal_url="", username="u", login_mode=mode)
        result = logout.logout_account(account, store=None, pause_seconds=0)
        assert result["state"] in (logout.STATE_ERROR, logout.STATE_OFFLINE_ALREADY)
        assert result["ok"]


def test_logout_pppoe_failure_and_dot1x_windows_error(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    pppoe = _make_account(store, login_mode="pppoe", extra_fields={"pppoe_name": "campus"})
    monkeypatch.setattr("campusnet.logout.pppoe_mod.disconnect", lambda name: (False, "rasdial 失败"))
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    result = logout.logout_account(pppoe, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_FAILED

    dot1x_acc = _make_account(
        store, login_mode="dot1x", extra_fields={"dot1x_kind": "wlan", "dot1x_ssid": "CAMPUS"}
    )
    monkeypatch.setattr("campusnet.logout.wifi_mod.current_ssid", lambda: "CAMPUS")
    monkeypatch.setattr("campusnet.logout.dot1x_mod.disconnect_wlan", lambda: (False, "仅 Windows"))
    result = logout.logout_account(dot1x_acc, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_FAILED


def test_find_logout_targets_skips_javascript_and_builds_get_form() -> None:
    page = """
    <a href="javascript:void(0)">注销</a>
    <a href="#logout">退出登录</a>
    <form action="/leave" method="get">
      <input type="hidden" name="action" value="logout">
    </form>
    """
    targets = logout._find_logout_targets(page, "http://10.0.0.1/")
    assert targets
    url, method, body, _label = targets[0]
    assert url.startswith("http://10.0.0.1/leave?")
    assert method == "GET" and body is None
    assert "action=logout" in url


def test_looks_logged_out_detects_login_page() -> None:
    page = '<form action="/login"><input name="user"><input type="password" name="p"></form>'
    assert logout._looks_logged_out(200, page, "http://10.0.0.1/login") is True
    assert logout._looks_logged_out(200, "<html>还在</html>", "http://10.0.0.1/home") is False


def test_logout_generic_network_and_no_success(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = _make_account(store, login_mode="http")
    monkeypatch.setattr(portal, "_opener", lambda cookies, insecure=False: object())
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda opener, url, timeout=8.0: (0, "", url, {"error": "拒绝"})
    )
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_ERROR
    assert "连不上门户" in result["message"]

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda opener, url, timeout=8.0: (200, '<a href="/bye">注销</a>', url, {}),
    )
    monkeypatch.setattr(
        portal, "_fetch", lambda opener, url, **kw: (0, "", url, {"error": "超时"})
    )
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["state"] == logout.STATE_FAILED


def test_logout_account_unknown_mode_and_verify_error(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = _make_account(store, login_mode="telepathy")
    result = logout.logout_account(account, store=store, pause_seconds=0, verify=False)
    assert result["state"] == logout.STATE_UNSUPPORTED
    assert result["verified"] is None

    monkeypatch.setattr(probe, "probe_configured", lambda url: (_ for _ in ()).throw(RuntimeError("x")))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["verified"] is None


def test_drcom_logout_get_fallback_and_all_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fallback(opener, url, **kwargs):
        calls.append(kwargs.get("method", "GET"))
        if len(calls) == 1:
            return 405, "no"
        return 200, 'dr1003({"result":0,"msg":"未登录"})'

    monkeypatch.setattr(drcom, "_request", fallback)
    state, message, _ = drcom.logout("http://10.0.0.1/eportal", "u", ip="1.2.3.4")
    assert state == "offline" and calls[1] == "GET"

    calls.clear()

    def fail(opener, url, **kwargs):
        calls.append(kwargs.get("method", "GET"))
        return 200, 'dr1003({"result":0,"msg":"失败"})'

    monkeypatch.setattr(drcom, "_request", fail)
    state, message, _ = drcom.logout("http://10.0.0.1/eportal", "u", ip="1.2.3.4")
    assert state == "failed" and len(calls) == 2


def test_ruijie_logout_without_qs_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ruijie, "query_string_from_portal", lambda url: "")
    monkeypatch.setattr(ruijie, "probe_query_string", lambda url, timeout=6.0: "")
    monkeypatch.setattr(
        ruijie, "_request", lambda opener, url, **kw: (200, '{"result":"fail","message":"未登录"}', {})
    )
    state, message, detail = ruijie.logout("http://10.0.0.2/eportal")
    assert state == "offline" and "qs=no" in detail


def test_logout_auto_prefers_matching_protocol(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(store, login_mode="auto", portal_url="http://p/srun_portal_pc?ac_id=8")
    calls: list[str] = []

    def fake_srun(acc, st, emit):  # noqa: ANN001
        calls.append("srun")
        return logout.STATE_SUCCESS, "已注销", "ok"

    monkeypatch.setattr(logout, "_logout_srun", fake_srun)
    monkeypatch.setattr(
        logout, "_logout_generic", lambda *a, **k: pytest.fail("已成功不应走通用注销")
    )
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert calls == ["srun"]
    assert "auto=srun" in result["detail"]


def test_logout_auto_ruijie_url_skips_drcom(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(
        store, login_mode="auto", portal_url="http://10.0.0.1/eportal_ruijie/InterFace.do"
    )
    calls: list[str] = []

    def fake_ruijie(acc, st, emit):  # noqa: ANN001
        calls.append("ruijie")
        return logout.STATE_SUCCESS, "锐捷已注销", "ok"

    monkeypatch.setattr(
        logout, "_logout_drcom", lambda *a, **k: calls.append("drcom") or (logout.STATE_FAILED, "x", "")
    )
    monkeypatch.setattr(logout, "_logout_ruijie", fake_ruijie)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert calls == ["ruijie"]


def test_logout_auto_falls_back_to_generic(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(
        store, login_mode="auto", portal_url="http://10.0.0.1/eportal/portal/login"
    )
    calls: list[str] = []

    def fake_drcom(acc, st, emit):  # noqa: ANN001
        calls.append("drcom")
        return logout.STATE_FAILED, "drcom 没成功", ""

    def fake_generic(acc, st, emit):  # noqa: ANN001
        calls.append("http")
        return logout.STATE_SUCCESS, "通用注销成功", "g"

    monkeypatch.setattr(logout, "_logout_drcom", fake_drcom)
    monkeypatch.setattr(logout, "_logout_generic", fake_generic)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert calls == ["drcom", "http"]
    assert "auto=http" in result["detail"]


def test_logout_eportal_uses_generic(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    account = _make_account(
        store, login_mode="eportal", portal_url="http://10.0.0.1/eportal/?c=ACSetting&a=Login"
    )
    called: list[str] = []

    def fake_generic(acc, st, emit):  # noqa: ANN001
        called.append("generic")
        return logout.STATE_SUCCESS, "已注销", "g"

    monkeypatch.setattr(logout, "_logout_generic", fake_generic)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(False))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True and result["mode"] == "eportal"
    assert called == ["generic"]


def test_find_logout_targets_rejects_external_host() -> None:
    page = """
    <a href="http://192.168.1.1/reboot">注销</a>
    <a href="/logout">退出登录</a>
    <form action="http://evil.example/bye" method="post">
      <input name="action" value="logout">
    </form>
    """
    targets = logout._find_logout_targets(page, "http://10.0.0.1/")
    urls = [t[0] for t in targets]
    assert urls == ["http://10.0.0.1/logout"]


# ---------- 审查 review4 login-protocols-7：302 回登录页算注销成功 ----------


def test_looks_logged_out_accepts_302_to_login() -> None:
    assert logout._looks_logged_out(302, "", "http://10.0.0.1/login?from=logout") is True
    assert logout._looks_logged_out(302, "", "http://10.0.0.1/logout/done") is True
    assert logout._looks_logged_out(302, "", "http://10.0.0.1/home") is False
    assert logout._looks_logged_out(200, "", "http://10.0.0.1/login") is False


def test_logout_generic_302_to_login_is_success(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    account = _make_account(store, login_mode="http")
    monkeypatch.setattr(portal, "_opener", lambda cookies, insecure=False: object())
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda opener, url, timeout=8.0: (
            200,
            '<html><a href="/logout">注销</a></html>',
            "http://10.0.0.1/index",
            {},
        ),
    )

    def fake_fetch(opener, url, data=None, referer="", timeout=8.0):  # noqa: ANN001
        return 302, "", "http://10.0.0.1/login", {"location": "login"}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(probe, "probe_configured", lambda url: _probe(True))
    result = logout.logout_account(account, store=store, pause_seconds=0)
    assert result["ok"] is True
    assert result["state"] == logout.STATE_SUCCESS


# ---------- 审查 review4 login-protocols-10：注销入口同主机也要同端口 ----------


def test_same_host_compares_endpoint_with_default_ports() -> None:
    assert logout._same_host("http://10.0.0.1:80/logout", "http://10.0.0.1/") is True
    assert logout._same_host("http://10.0.0.1:8080/logout", "http://10.0.0.1/") is False
    assert logout._same_host("https://10.0.0.1/logout", "http://10.0.0.1/") is False


def test_find_logout_targets_rejects_same_host_other_port() -> None:
    page = """
    <a href="http://10.0.0.1:8080/reboot">注销</a>
    <a href="http://10.0.0.1/logout">退出登录</a>
    <form action="http://10.0.0.1:8443/bye" method="post">
      <input name="action" value="logout">
    </form>
    """
    targets = logout._find_logout_targets(page, "http://10.0.0.1/")
    urls = [t[0] for t in targets]
    assert urls == ["http://10.0.0.1/logout"]
