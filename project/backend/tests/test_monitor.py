"""监控调度单元测试：用 monkeypatch 替换探活与登录。"""

from __future__ import annotations

import threading
import time

import pytest
from campusnet import monitor as monitor_mod
from campusnet import srun as srun_mod
from campusnet.monitor import CheckOutcome, Monitor, MonitorManager
from campusnet.portal import LoginResult
from campusnet.storage import (
    STATE_FAILED,
    STATE_LOGGED_IN,
    STATE_OFFLINE,
    STATE_ONLINE,
    STATE_PAUSED,
    STATE_UNKNOWN,
    Account,
    Store,
)


def _online(_url: str, **_: object):
    return monitor_mod.probe_mod.probe.__globals__["ProbeResult"](
        True, "online", "OK", ""
    )


@pytest.fixture()
def online_probe(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        calls.append(url)
        return monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    return calls


@pytest.fixture()
def offline_probe(monkeypatch: pytest.MonkeyPatch):
    state = {"online": False}

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(
            state["online"], "redirected", "portal", url
        )

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    return state


def test_wifi_auto_connect_reconnects_when_configured(
    store, account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    """配了 wifi_auto_connect：不在校园网 SSID 上时调自动连回。"""
    from campusnet import wifi as wifi_mod

    calls = {"connect": 0}

    def fake_ensure(wanted):  # noqa: ANN001
        return wifi_mod.WifiCheck(False, "当前连接的是「MyPhone」", "MyPhone")

    def fake_connect(wanted, connect_wait=30.0):  # noqa: ANN001
        calls["connect"] += 1
        return wifi_mod.WifiCheck(True, "已连接校园网（CAMPUS）", "CAMPUS")

    monkeypatch.setattr(wifi_mod, "ensure_campus_wifi", fake_ensure)
    monkeypatch.setattr(wifi_mod, "connect_campus_wifi", fake_connect)
    account.extra_fields = {"wifi_ssid": "CAMPUS", "wifi_auto_connect": "1"}
    acc_id = store.add_account(account)

    Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert calls["connect"] == 1


def test_wifi_auto_connect_is_off_by_default(
    store, account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    """没配 wifi_auto_connect：只告警，绝不发 netsh connect。"""
    from campusnet import wifi as wifi_mod

    calls = {"connect": 0}

    def fake_connect(*_a, **_k):  # noqa: ANN001
        calls["connect"] += 1
        return wifi_mod.WifiCheck(False, "", "")

    monkeypatch.setattr(
        wifi_mod,
        "ensure_campus_wifi",
        lambda wanted: wifi_mod.WifiCheck(False, "当前连接的是「MyPhone」", "MyPhone"),
    )
    monkeypatch.setattr(wifi_mod, "connect_campus_wifi", fake_connect)
    account.extra_fields = {"wifi_ssid": "CAMPUS"}
    acc_id = store.add_account(account)

    Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert calls["connect"] == 0


def test_online_account_skips_login(store, account, online_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    called = {"login": 0}

    def fake_login(*_a, **_k):
        called["login"] += 1
        return LoginResult("success", "")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.online and result.state == STATE_ONLINE
    assert result.attempts == 0
    assert called["login"] == 0
    assert store.get_account(acc_id).last_state == STATE_ONLINE


def test_offline_then_login_success(store, account, monkeypatch) -> None:  # noqa: ANN001
    """登录后探活放行，应只尝试一次并记为已登录。"""
    acc_id = store.add_account(account)
    state = {"online": False}

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(
            state["online"], "online" if state["online"] else "redirected", "", url
        )

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)

    def fake_login(*_a, **_k):
        state["online"] = True
        return LoginResult("success", "门户放行")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.online and result.state == STATE_LOGGED_IN
    assert result.attempts == 1
    assert store.get_account(acc_id).last_state == STATE_LOGGED_IN


def test_portal_ok_but_probe_still_blocked_retries(store, account, monkeypatch) -> None:  # noqa: ANN001
    """门户报成功但探活一直不通时，必须重试满次数而不是当成已上线。"""
    acc_id = store.add_account(account)

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(False, "redirected", "", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    monkeypatch.setattr(
        monitor_mod.portal,
        "login",
        lambda *a, **k: LoginResult("success", "门户说成功"),
    )
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.attempts == account.max_retries
    assert result.state == STATE_OFFLINE
    assert result.online is False


def test_offline_login_failure_marks_failed(
    store, account, offline_probe, monkeypatch
) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("failed", "密码错误")
    )
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert not result.online
    assert result.state == STATE_FAILED
    assert result.attempts == account.max_retries
    assert store.get_account(acc_id).last_state == STATE_FAILED


def test_login_error_state_maps_to_offline(
    store, account, offline_probe, monkeypatch
) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("error", "没有表单")
    )
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert result.state == STATE_OFFLINE


def test_terminal_credential_failure_stops_retrying(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """凭据被门户拒绝（terminal）时，一轮内就该收手，不再灌 max_retries 次请求。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    calls = {"count": 0}

    def fake_login(*a, **k):
        calls["count"] += 1
        return LoginResult("failed", "密码错误", terminal=True)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    mon = Monitor(store, interval=10)
    result = mon.check_account(store.get_account(acc_id))

    assert calls["count"] == 1
    assert result.attempts == 1
    assert not result.online


def test_terminal_failure_sets_cooldown_and_skips_next_login(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """冷却写入后，紧接着的下一轮跳过登录，只保留探活。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    calls = {"count": 0}

    def fake_login(*a, **k):
        calls["count"] += 1
        return LoginResult("failed", "密码错误", terminal=True)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    mon = Monitor(store, interval=10)
    acc = store.get_account(acc_id)
    first = mon.check_account(acc)
    second = mon.check_account(acc)

    assert first.attempts == 1 and first.state == STATE_FAILED
    assert calls["count"] == 1, "冷却期内不该再发起登录"
    assert second.attempts == 0
    assert "冷却" in second.message


def test_clear_credential_cooldown_allows_immediate_retry(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """改对密码后清掉冷却，账号应当立刻重新尝试登录。

    冷却本来只能等时间自然走完，而界面提示写的是「改对密码请更新账号」——
    清冷却这一步就是让那句话兑现的地方。
    """
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    calls = {"count": 0}

    def fake_login(*a, **k):
        calls["count"] += 1
        return LoginResult("failed", "密码错误", terminal=True)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(
        monitor_mod.portal, "session_state", lambda *a, **k: (False, "无会话")
    )
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    mon = Monitor(store, interval=10)
    acc = store.get_account(acc_id)
    mon.check_account(acc)
    mon.check_account(acc)
    assert calls["count"] == 1, "第二次应当被冷却拦下"

    assert mon.clear_credential_cooldown(acc_id) is True
    mon.check_account(acc)
    assert calls["count"] == 2, "冷却被清掉后应当立刻重试登录"
    # 密码还是错的，这一轮重试又会被门户拒一次，冷却随之重新写入。
    assert mon.clear_credential_cooldown(acc_id) is True, "失败后冷却被重新写入"
    assert mon.clear_credential_cooldown(acc_id) is False, "清过一次后不再有冷却"


def test_manager_clear_cooldown_does_not_start_monitor(store) -> None:  # noqa: ANN001
    """管理器清冷却不该顺手把监控线程拉起来——改个账号不该有这种副作用。"""
    mgr = MonitorManager()
    assert mgr.clear_credential_cooldown(1) is False
    assert mgr.monitor is None


def test_loop_keeps_exception_from_escaping_when_logging_fails(store, monkeypatch) -> None:  # noqa: ANN001
    """check 抛异常、且写事件也失败时，_loop 必须自己收住。

    _loop 是线程体：异常穿出去就是线程静默死亡，此后不再检测，而界面上只会
    显示「一直离线」，看不出线程已经没了。而写事件失败（磁盘满 / 数据库被锁）
    偏偏就是异常最容易发生的时候——两层失败叠在一起才是真正致命的组合。
    """
    mon = Monitor(store, interval=1)

    def boom(*_a, **_k):
        mon._stop.set()  # 置位后本轮不再进入等待，跑完一轮即退出
        raise RuntimeError("check 失败")

    def dead_event(*_a, **_k):
        raise OSError("database is locked")

    monkeypatch.setattr(mon, "check_all", boom)
    monkeypatch.setattr(mon.store, "add_event", dead_event)

    mon._loop()  # 不该抛出

    assert mon.running_loop is False


def test_success_confirmed_by_probe(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """登录返回成功但探活仍不通时，不应误报在线。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("success", "ok")
    )
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert result.state == STATE_OFFLINE
    assert result.online is False
    assert "复检仍未放行" in result.message
    assert store.get_account(acc_id).last_state == STATE_OFFLINE


def test_check_all_only_enabled_accounts(store, account, online_probe) -> None:  # noqa: ANN001
    store.add_account(account)
    disabled = Account(
        name="停用", portal_url="http://b", username="u", password="p", enabled=False
    )
    store.add_account(disabled)

    results = Monitor(store, interval=10).check_all()
    assert len(results) == 1
    assert results[0]["account_name"] == "宿舍"
    assert results[0]["online"] is True


def test_check_all_without_accounts_returns_empty(store) -> None:  # noqa: ANN001
    assert Monitor(store, interval=10).check_all() == []


def test_check_all_is_reentrant_guard(
    store, account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    store.add_account(account)
    mon = Monitor(store, interval=10)
    reentered = {"count": 0}

    original = mon.check_account

    def slow(account_obj):  # noqa: ANN001
        reentered["count"] += 1
        if reentered["count"] == 1:
            assert mon.check_all() == []  # 持锁期间应直接返回上次结果
        return original(account_obj)

    monkeypatch.setattr(mon, "check_account", slow)
    mon.check_all()
    assert reentered["count"] == 1


def test_interval_is_clamped() -> None:
    assert Monitor._clamp(1) == 10
    assert Monitor._clamp(99999) == 3600
    assert Monitor._clamp(120) == 120


def test_start_and_stop_thread(store, account, online_probe) -> None:  # noqa: ANN001
    store.add_account(account)
    mon = Monitor(store, interval=10)
    assert mon.start() is True
    assert mon.is_alive() is True
    assert mon.start() is False  # 已在运行
    assert mon.stop() is True
    assert mon.is_alive() is False


def test_status_payload(store) -> None:  # noqa: ANN001
    status = Monitor(store, interval=45).status()
    assert status["alive"] is False
    assert status["interval"] == 45
    assert status["last_results"] == []


def test_loop_survives_exception(store, account, monkeypatch) -> None:  # noqa: ANN001
    """单轮 check_all 抛异常时，异常要落进事件表而不是静默丢失。"""
    store.add_account(account)
    mon = Monitor(store, interval=10)
    boom = {"n": 0}

    def exploding_check_all():
        boom["n"] += 1
        raise RuntimeError("boom")

    monkeypatch.setattr(mon, "check_all", exploding_check_all)

    for _ in range(2):
        try:
            mon.check_all()
        except RuntimeError:
            mon.store.add_event("监控循环异常: boom", level="error", stage="monitor")

    assert boom["n"] == 2
    assert any("监控循环异常" in e["message"] for e in store.list_events(limit=50))


def test_loop_catches_exception_from_iteration(store, account, monkeypatch) -> None:  # noqa: ANN001
    """直接驱动 _loop，验证它自己吞掉异常后继续下一轮。"""
    store.add_account(account)
    # 热身间隔默认 15 秒，而这轮只想看到「异常被吞掉、第二轮照样跑」，
    # 不必真等满：关掉热身窗口、把重试压到 1 秒，走的是同一个分支。
    mon = Monitor(store, interval=10, warmup_seconds=0, retry_interval=1)
    calls = {"n": 0}

    def check_all_then_stop():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        mon._stop.set()  # 第二轮跑完就收工
        return []

    monkeypatch.setattr(mon, "check_all", check_all_then_stop)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    # tests-quality-7：首轮异常后 _next_delay 返回 retry_interval（构造时被 max(1) 夹成 1 秒，
    # 且 stealth.jitter_delay 还有 max(1.0) 下限），把等待事件打桩成立即返回，
    # 与同文件相邻用例的写法一致，不再真睡 ~1s。
    waits: list[float] = []
    monkeypatch.setattr(mon._wake, "wait", lambda delay: waits.append(delay))
    mon._loop()

    assert calls["n"] == 2
    assert len(waits) == 1 and waits[0] >= 1.0
    assert any("监控循环异常" in e["message"] for e in store.list_events(limit=50))


def test_loop_skips_wait_when_stop_set_during_check(store, monkeypatch) -> None:  # noqa: ANN001
    """check_all 里调用 stop() 后本轮不再进入等待，直接退出循环。

    回归防护：_loop 改等 _wake.wait(delay) 后，若不做 _stop.is_set() 判断，
    检测途中叫停仍会白等满一个周期（3600 秒的配置下就是线程挂住）。
    """
    mon = Monitor(store, interval=3600)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)

    def check_then_stop():
        mon._stop.set()
        return []

    def fail_wait(_delay):
        raise AssertionError("已叫停后仍进入等待")

    monkeypatch.setattr(mon, "check_all", check_then_stop)
    monkeypatch.setattr(mon._wake, "wait", fail_wait)
    mon._loop()

    assert mon.running_loop is False


def test_manager_restart_applies_interval(store) -> None:  # noqa: ANN001
    mgr = MonitorManager()
    mon = mgr.start(store)
    assert mon.is_alive()
    mgr.restart(store, interval=200)
    current = mgr.monitor
    assert current is not None
    assert current.interval == 200
    assert store.get_setting("interval") == 200
    mgr.stop()


def test_manager_ensure_is_idempotent(store) -> None:  # noqa: ANN001
    mgr = MonitorManager()
    first = mgr.ensure(store)
    assert mgr.ensure(store) is first
    mgr.stop()


@pytest.mark.parametrize("poison", ["abc", None, [1], {"a": 1}])
def test_manager_survives_poisoned_settings(store, poison) -> None:  # noqa: ANN001
    """库里存着脏值也要能建出 Monitor，退回默认间隔。

    旧版 /api/settings 不校验类型，{"interval": "abc"} 能直接落库；此后
    `int(get_setting("interval"))` 每次都抛异常，服务再也起不来——而且坏值在
    库里，重启、重装程序都没用。校验已在 API 边界补上，这条兜的是存量数据。
    """
    store.set_setting("interval", poison)
    mon = MonitorManager().ensure(store)
    assert mon.interval == monitor_mod.DEFAULT_INTERVAL


def test_prune_stats_survives_poisoned_max_events(store) -> None:  # noqa: ANN001
    """同一类脏值：max_events 被写成非整数时，统计接口不该 500。"""
    store.set_setting("max_events", "abc")
    mon = Monitor(store, interval=60, warmup_seconds=0)
    assert mon.prune_stats()["keep"] == 2000


def test_check_outcome_as_dict_shape() -> None:
    out = CheckOutcome(1, "宿舍", True, "online", "ok", "d", 2, 1.2345).as_dict()
    assert out["elapsed"] == 1.234 or out["elapsed"] == 1.235
    assert out["attempts"] == 2
    assert set(out) == {
        "account_id",
        "account_name",
        "online",
        "state",
        "message",
        "probe_detail",
        "attempts",
        "elapsed",
        "skipped",
        "reason",
        # 审查 monitor-concurrency-3：冷却/每日上限的 deferred 标记
        "deferred",
        "defer_seconds",
    }


# ---------- 门户会话复核（srun auth_state 接入） ----------


@pytest.fixture()
def srun_account(account):  # noqa: ANN001
    acc = account
    acc.portal_url = "http://10.10.10.10"
    acc.login_mode = "srun"
    return acc


def _patch_auth_state(monkeypatch: pytest.MonkeyPatch, result) -> list:  # noqa: ANN001
    """替换 srun.auth_state，记录每次调用的 config。"""
    calls: list = []

    def fake_auth_state(config):  # noqa: ANN001
        calls.append(config)
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(srun_mod, "auth_state", fake_auth_state)
    return calls


def _patch_probe_offline(monkeypatch: pytest.MonkeyPatch, detail: str = "") -> None:  # noqa: ANN001
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: monitor_mod.probe_mod.ProbeResult(
            False, "redirected", detail, url
        ),
    )


def test_portal_recheck_short_circuits_non_srun(store, account, monkeypatch) -> None:  # noqa: ANN001
    """非 SRUN 门户走通用会话复核，绝不能为它白打一次 rad_user_info。"""
    account.portal_url = "http://10.0.0.1/eportal/portal/login"  # Dr.COM 风格
    account.login_mode = "http"
    calls = _patch_auth_state(monkeypatch, (True, "x"))
    monkeypatch.setattr(
        monitor_mod.portal, "session_state", lambda *_a, **_k: (None, "非 SRUN 门户：通用会话复核未确认")
    )

    got, detail = Monitor(store, interval=10)._portal_recheck(account)

    assert got is None
    assert "非 SRUN" in detail
    assert calls == []


def test_portal_recheck_returns_none_on_empty_url(store, account) -> None:  # noqa: ANN001
    account.portal_url = "   "
    got, detail = Monitor(store, interval=10)._portal_recheck(account)
    assert got is None
    assert "未配置门户地址" in detail


def test_portal_recheck_propagates_auth_state(store, srun_account, monkeypatch) -> None:  # noqa: ANN001
    """SRUN 门户才发请求，且三态原样透传。"""
    calls = _patch_auth_state(monkeypatch, (True, "门户已认证（20240001）"))

    got, detail = Monitor(store, interval=10)._portal_recheck(srun_account)

    assert got is True
    assert "门户已认证" in detail
    assert len(calls) == 1
    assert calls[0].base_url == "http://10.10.10.10"
    assert calls[0].timeout == monitor_mod.AUTH_STATE_TIMEOUT


def test_portal_recheck_swallows_exception(store, srun_account, monkeypatch) -> None:  # noqa: ANN001
    """auth_state 抛异常不能打断检测，必须降级成 None。"""
    _patch_auth_state(monkeypatch, RuntimeError("boom"))

    got, detail = Monitor(store, interval=10)._portal_recheck(srun_account)

    assert got is None
    assert "RuntimeError" in detail


def test_portal_recheck_skips_when_stop_requested(
    store, srun_account, monkeypatch
) -> None:  # noqa: ANN001
    """后台循环已被要求停止时，不再发起 5 秒的网络请求。"""
    calls = _patch_auth_state(monkeypatch, (True, "门户已认证"))

    mon = Monitor(store, interval=10)
    mon.running_loop = True
    mon._stop.set()

    got, detail = mon._portal_recheck(srun_account)

    assert got is None
    assert "停止指令" in detail
    assert calls == []


def test_probe_offline_but_portal_online_skips_login(
    store, srun_account, monkeypatch
) -> None:  # noqa: ANN001
    """假掉线：canary 挂了但门户说有会话 —— 不许重登。"""
    acc_id = store.add_account(srun_account)
    _patch_auth_state(monkeypatch, (True, "门户已认证（20240001）"))
    _patch_probe_offline(monkeypatch, "探测超时")

    login_calls = {"n": 0}

    def fake_login(*_a, **_k):
        login_calls["n"] += 1
        return LoginResult("success", "不该被调用")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.online is False
    assert result.state == monitor_mod.STATE_UNKNOWN
    assert result.attempts == 0
    assert login_calls["n"] == 0
    assert store.get_account(acc_id).last_state == monitor_mod.STATE_UNKNOWN


def test_unknown_session_uses_regular_interval(store, monkeypatch):
    mon = Monitor(store, interval=300)
    monkeypatch.setattr(
        mon,
        "check_all",
        lambda: [{"online": False, "state": monitor_mod.STATE_UNKNOWN}],
    )
    delays = []

    def wait(delay):
        delays.append(delay)
        mon._stop.set()

    # 循环等待走 _wake 事件（netwatch/stop 叫醒），不是 _stop.wait
    monkeypatch.setattr(mon._wake, "wait", wait)
    mon._loop()
    # 固定节奏会叠加 ±15% 抖动（stealth.jitter_delay），落在 300 ± 45 之内
    assert len(delays) == 1
    assert 255.0 <= delays[0] <= 345.0


def test_probe_offline_and_portal_offline_logs_in(
    store, srun_account, monkeypatch
) -> None:  # noqa: ANN001
    """真掉线：门户也说没会话 —— 必须照常走登录。"""
    acc_id = store.add_account(srun_account)
    _patch_auth_state(monkeypatch, (False, "门户在线表中无本机会话"))

    state = {"online": False}

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(state["online"], "online", "", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)

    def fake_login(*_a, **_k):
        state["online"] = True
        return LoginResult("success", "门户放行")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.state == STATE_LOGGED_IN
    assert result.attempts == 1


def test_portal_unknown_falls_back_to_probe(store, srun_account, monkeypatch) -> None:  # noqa: ANN001
    """问不出状态时必须按探活结论走，不能当在线也不能当掉线之外的第三种。"""
    acc_id = store.add_account(srun_account)
    _patch_auth_state(monkeypatch, (None, "门户响应无法判读（无 res/error 字段）"))
    _patch_probe_offline(monkeypatch)

    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("failed", "密码错误")
    )
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.online is False
    assert result.state == STATE_FAILED


def test_online_probe_never_queries_portal(
    store, srun_account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    """在线时不得发门户查询：那是纯多余的一次网络往返。"""
    acc_id = store.add_account(srun_account)
    calls = _patch_auth_state(monkeypatch, (False, "门户在线表中无本机会话"))

    Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert calls == []


def test_stop_during_retry_reports_interrupted_not_failed(
    store, srun_account, monkeypatch
) -> None:  # noqa: ANN001
    """后台循环里收到停止指令，必须报「已中断」，不能报成「重连未成功」。

    回归防护：中断曾经落在 failed 分支上，于是
      1. 事件日志多一条 error 级「重连未成功 - 未执行登录」的假错误，
      2. 状态置成 failed，前端把 offline/failed 一起算进「需要关注」，
         用户主动停一次监控，账号就凭空多一个红标。
    探活已失败后的中断沿用 offline 状态，但不计入连续失败通知计数
    （monitor-concurrency-1）。
    """
    acc_id = store.add_account(srun_account)
    _patch_probe_offline(monkeypatch)
    _patch_auth_state(monkeypatch, (False, "门户在线表中无本机会话"))

    mon = Monitor(store, interval=10)
    mon.running_loop = True

    def fake_login(*_a, **_k):  # noqa: ANN002, ANN003
        mon._stop.set()  # 登录重试途中叫停
        return LoginResult("failed", "密码错误")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)

    result = mon.check_account(store.get_account(acc_id))

    assert result.state == STATE_OFFLINE
    assert result.online is False
    assert result.skipped is True
    assert result.attempts == 1
    assert "中断" in result.message
    assert mon.notifier._failures.get(acc_id, 0) == 0, "中断不计入连续失败计数"

    events = store.list_events(limit=50)
    assert not [e for e in events if e["level"] == "error"], "中断不应产生 error 级事件"
    assert any("中断" in e["message"] for e in events)
    assert not any("重连未成功" in e["message"] for e in events), "中断不该报成重连失败"
    assert store.get_account(acc_id).last_state == STATE_OFFLINE


def test_abort_stops_further_retries(store, srun_account, monkeypatch) -> None:  # noqa: ANN001
    """中断发生在重试途中同样不能报成 failed，也不该继续重试。"""
    srun_account.max_retries = 3
    acc_id = store.add_account(srun_account)
    _patch_probe_offline(monkeypatch)
    _patch_auth_state(monkeypatch, (False, "门户在线表中无本机会话"))

    mon = Monitor(store, interval=10)
    mon.running_loop = True

    calls = {"n": 0}

    def fake_login(*_a, **_k):
        calls["n"] += 1
        mon._stop.set()  # 第一次登录后即叫停
        return LoginResult("failed", "密码错误")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    result = mon.check_account(store.get_account(acc_id))

    assert calls["n"] == 1, "叫停后不该继续重试"
    assert result.state == STATE_OFFLINE
    assert result.attempts == 1
    assert not [e for e in store.list_events(limit=50) if e["level"] == "error"]


def test_manual_check_survives_stale_stop_flag(
    store, srun_account, monkeypatch
) -> None:  # noqa: ANN001
    """手动「立即检测」时监控线程没在跑，残留的 _stop 不能中断它。

    这是 running_loop 存在的原因：手动与后台共用同一条路径，
    若不看这个标志，用户点一次检测就可能被自己的 stop 打断成假失败。
    """
    acc_id = store.add_account(srun_account)
    _patch_auth_state(monkeypatch, (False, "门户在线表中无本机会话"))

    state = {"online": False}

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(state["online"], "online", "", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)

    def fake_login(*_a, **_k):
        state["online"] = True
        return LoginResult("success", "门户放行")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)

    mon = Monitor(store, interval=10)
    mon._stop.set()  # 之前停过一次，标志还留着
    mon.running_loop = False

    result = mon.check_account(store.get_account(acc_id))

    assert result.state == STATE_LOGGED_IN
    assert result.attempts == 1


def _bare_monitor(**kwargs) -> Monitor:  # noqa: ANN003
    """只装 _next_delay 用得到的字段，不连库不建线程。"""
    mon = Monitor.__new__(Monitor)
    mon.warmup_seconds = kwargs.get("warmup", 180.0)
    mon.warmup_interval = kwargs.get("warmup_gap", 15)
    mon.retry_interval = kwargs.get("retry_gap", 60)
    mon.interval = kwargs.get("interval", 300)
    return mon


def test_next_delay_all_four_combinations() -> None:
    """热身窗口内失败走密集重试，成功立刻退回常规；窗口外失败走快速重试。"""
    mon = _bare_monitor()
    hot = time.monotonic() - 5  # 刚启动
    cold = time.monotonic() - 9999  # 早已过窗口

    assert mon._next_delay(hot, False) == 15.0
    assert mon._next_delay(hot, True) == 300.0
    assert mon._next_delay(cold, False) == 60.0
    assert mon._next_delay(cold, True) == 300.0


def test_loop_reads_the_key_as_dict_actually_emits() -> None:
    """_loop 必须读 online，不能读不存在的 ok。

    这个键名错配过一次：all(r.get("ok")) 在真实 as_dict() 上恒为 False，
    于是「一轮成功即转常规」永远不成立——interval 配 300 秒也只能每
    15 秒跑一轮，而且 30 条 monitor 用例没一条能抓到它。
    """
    online = CheckOutcome(1, "x", True, STATE_ONLINE, "放行", "d", 0, 0.1).as_dict()
    offline = CheckOutcome(2, "y", False, STATE_OFFLINE, "掉线", "d", 1, 0.2).as_dict()

    assert "ok" not in online, "as_dict 若真产出 ok，此用例需同步改断言"
    assert online["online"] is True
    assert offline["online"] is False

    mon = _bare_monitor()
    hot = time.monotonic() - 5
    # 用 as_dict 的真实键走一遍 loop 的判断表达式
    assert mon._next_delay(hot, all(r.get("online") for r in [online])) == 300.0
    assert mon._next_delay(hot, all(r.get("online") for r in [online, offline])) == 15.0


def test_monitor_thread_is_named(store) -> None:  # noqa: ANN001
    mon = Monitor(store, interval=10)
    mon.start()
    try:
        names = [t.name for t in threading.enumerate() if t.name == "campusnet-monitor"]
        assert names
    finally:
        mon.stop()


def test_restart_does_not_start_second_thread_after_stop_timeout(
    store, monkeypatch
) -> None:  # noqa: ANN001
    """旧监控线程未退出时，重启必须拒绝创建第二条监控线程。"""
    manager = MonitorManager()
    monitor = manager.ensure(store)
    monkeypatch.setattr(monitor, "stop", lambda timeout=5.0: False)

    with pytest.raises(RuntimeError, match="拒绝启动第二个监控线程"):
        manager.restart(store)

    assert manager.monitor is monitor


def test_multi_target_probe_reaches_second_target(store, account, monkeypatch) -> None:  # noqa: ANN001
    """第一个探测地址被拦时，第二个放行仍算在线，避免单 canary 误判掉线。"""
    account.probe_url = "http://127.0.0.1:1/blocked http://127.0.0.1:2/ok"
    acc_id = store.add_account(account)
    seen: list[str] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        seen.append(url)
        online = url.endswith("/ok")
        return monitor_mod.probe_mod.ProbeResult(
            online, "online" if online else "unreachable", "", url
        )

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.online is True
    assert result.state == STATE_ONLINE
    assert seen == ["http://127.0.0.1:1/blocked", "http://127.0.0.1:2/ok"]


def test_check_account_feeds_notifier(store, account, online_probe, monkeypatch) -> None:  # noqa: ANN001
    """检测结果要喂给通知出口，并留下一条可审计的事件。"""
    from campusnet import notify as notify_mod

    acc_id = store.add_account(account)
    seen: list[tuple] = []

    class FakeNotifier:
        url = "http://fake"
        after_failures = 3

        def observe(self, *args: object) -> str:
            seen.append(args)
            return "recovered"

    monkeypatch.setattr(
        notify_mod.Notifier, "from_store", classmethod(lambda cls, _store: FakeNotifier())
    )

    outcome = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert outcome.online is True
    assert seen and seen[0][1] == account.name
    events = [item["message"] for item in store.list_events(limit=10)]
    assert any("已发送恢复通知" in item for item in events)


def test_notifier_exception_does_not_break_check(store, account, online_probe, monkeypatch) -> None:  # noqa: ANN001
    """通知实现抛异常时，检测结果必须照常返回，只留一条告警事件。"""
    from campusnet import notify as notify_mod

    acc_id = store.add_account(account)

    class BoomNotifier:
        url = "http://fake"
        after_failures = 3

        def observe(self, *args: object) -> str:
            raise RuntimeError("webhook 炸了")

    monkeypatch.setattr(
        notify_mod.Notifier, "from_store", classmethod(lambda cls, _store: BoomNotifier())
    )

    outcome = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert outcome.online is True
    events = [item["message"] for item in store.list_events(limit=10)]
    assert any("通知发送异常" in item for item in events)


def test_dispatch_wake_plans_fires_due(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    """到点的计划发一次 WOL 并记录，当天不再重复发。"""
    from campusnet import wakeplan
    from campusnet.storage import WakePlan

    store.add_wake_plan(
        WakePlan(name="每天开机", mac="AA:BB:CC:DD:EE:FF", schedule="00:00")
    )
    sent: list[str] = []
    monkeypatch.setattr(
        wakeplan, "send_wol", lambda mac, broadcast, port: sent.append(mac) or "ok"
    )

    Monitor(store, interval=10)._dispatch_wake_plans()

    assert sent == ["AA:BB:CC:DD:EE:FF"]
    assert store.list_wake_plans()[0].last_run_at is not None

    sent.clear()
    Monitor(store, interval=10)._dispatch_wake_plans()
    assert sent == []


def test_dispatch_wake_plans_skips_disabled(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import wakeplan
    from campusnet.storage import WakePlan

    store.add_wake_plan(
        WakePlan(name="停用计划", mac="AA:BB:CC:DD:EE:FF", schedule="00:00", enabled=False)
    )
    sent: list[str] = []
    monkeypatch.setattr(
        wakeplan, "send_wol", lambda mac, broadcast, port: sent.append(mac) or "ok"
    )

    Monitor(store, interval=10)._dispatch_wake_plans()

    assert sent == []


# ---------- 逐账号隔离 / STATE_UNKNOWN 口径 / 退避可中断 / ensure 加锁 ----------


def test_check_all_isolates_account_failure(
    store, account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    """一个账号配置坏掉时，不能带走这一轮剩下的账号。

    回归防护：原来 check_all 没有逐账号 try，第一个账号抛异常会穿到 _loop，
    那一轮剩下的账号一个都不检测——用户看到「其它账号一起掉线」，而真相只是
    其中一个炸了。这条用例让第一个账号必抛，断言第二个仍被检测到。
    """
    good_id = store.add_account(account)
    bad = Account(name="坏账号", portal_url="http://bad", username="u", password="p")
    bad_id = store.add_account(bad)

    mon = Monitor(store, interval=10)
    original = mon.check_account

    def fake_check_account(acc):  # noqa: ANN001
        if acc.name == "坏账号":
            raise ValueError("门户地址畸形")
        return original(acc)

    monkeypatch.setattr(mon, "check_account", fake_check_account)

    results = mon.check_all()

    # 两个账号都要出现在结果里：坏的那个不检测，好的那个照常检测
    assert len(results) == 2
    by_name = {r["account_name"]: r for r in results}
    assert set(by_name) == {"宿舍", "坏账号"}
    assert by_name["宿舍"]["online"] is True

    bad_outcome = by_name["坏账号"]
    assert bad_outcome["online"] is False
    assert bad_outcome["state"] == STATE_UNKNOWN
    assert "检测异常" in bad_outcome["message"]
    assert "ValueError" in bad_outcome["message"]

    # 该账号要留下一条 error 级的 monitor 事件，且状态记为「本轮未知」
    events = store.list_events(limit=50)
    assert any(
        e["level"] == "error"
        and e["stage"] == "monitor"
        and e["state"] == STATE_UNKNOWN
        and e["account_id"] == bad_id
        for e in events
    )
    assert good_id != bad_id


def test_unknown_round_leaves_failure_counter_untouched(
    store, account, monkeypatch
) -> None:  # noqa: ANN001
    """STATE_UNKNOWN 的一轮既不算失败也不清零计数。

    回归防护：_notify 里 STATE_UNKNOWN 必须直接早退。少了这句，outcome.online
    为 False 会落进失败分支、把计数又加一次；而若被当成在线，则会把刚攒起来的
    连续失败次数清零——两种都会让「连续 N 次未连上」这条通知的计数错乱。
    """
    from campusnet import notify as notify_mod

    # 让 refresh 建出一个真正启用的 Notifier（url 非空），计数才有地方累积。
    store.set_setting("notify_url", "http://hook/x")
    store.set_setting("notify_after_failures", 3)
    sent: list[dict] = []
    monkeypatch.setattr(
        notify_mod, "_post", lambda url, payload: sent.append(payload) or True
    )

    acc_id = store.add_account(account)
    acc = store.get_account(acc_id)
    mon = Monitor(store, interval=10)

    offline = CheckOutcome(acc_id, acc.name, False, STATE_OFFLINE, "掉线")
    for _ in range(3):
        mon._notify(acc, offline)

    notifier = mon.notifier
    assert notifier._failures[acc_id] == 3
    assert acc_id in notifier._notified
    assert len(sent) == 1  # 达阈值时发了一条掉线通知

    # 插入一轮 STATE_UNKNOWN：不清零、不增加、不重复发
    unknown = CheckOutcome(
        acc_id, acc.name, False, STATE_UNKNOWN, "门户会话存在，但网络连通未确认"
    )
    mon._notify(acc, unknown)

    assert notifier._failures[acc_id] == 3, "UNKNOWN 那轮不该增减计数"
    assert acc_id in notifier._notified
    assert len(sent) == 1

    # 紧接着的真实失败按原计数推进（从 3 到 4，而不是被 UNKNOWN 搅成别的值）
    mon._notify(acc, offline)
    assert notifier._failures[acc_id] == 4
    assert len(sent) == 1  # 已在 _notified，不重复轰炸


def test_retry_backoff_wait_honors_stop(
    store, account, offline_probe, monkeypatch
) -> None:  # noqa: ANN001
    """重试退避等待必须能被 stop 打断，而不是裸 sleep 干等。

    回归防护：旧实现 sleep(min(3*attempt, 8))，第一次退避就要等满 3 秒；
    改用 self._stop.wait 后，stop 一置位就立刻返回。这里不替换 time.sleep——
    若实现退回裸 sleep，这条用例会真的睡满 3 秒而超时。
    """
    account.max_retries = 3
    acc_id = store.add_account(account)
    offline_probe["online"] = False

    mon = Monitor(store, interval=10)
    mon.running_loop = True

    calls = {"n": 0}

    def fake_login(*_a, **_k):
        calls["n"] += 1
        # 第一次登录后即叫停：随后进入退避等待，等待应立即被这个标志打断
        mon._stop.set()
        return LoginResult("failed", "密码错误")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(monitor_mod.portal, "session_state", lambda *_a, **_k: (None, "离线"))

    def no_sleep(seconds: float) -> None:
        raise AssertionError(f"退避走了 time.sleep({seconds})，而不是 self._stop.wait")

    # 不靠墙钟断言：慢机器上 <1s 可能假红（Windows 3.10 CI 实测偶有 5s 调度毛刺），
    # 这里直接钉死「不许调 time.sleep」——真退回裸 sleep 时 no_sleep 会抛。
    monkeypatch.setattr(monitor_mod.time, "sleep", no_sleep)
    mon.check_account(store.get_account(acc_id))

    assert calls["n"] == 1, "叫停后不该继续重试"


def test_manager_ensure_creates_single_monitor_under_concurrency(
    store, monkeypatch
) -> None:  # noqa: ANN001
    """并发调 ensure 只能建出一个 Monitor。

    回归防护：HTTP 服务是多线程的，两个请求同时进来都可能看到 monitor is None，
    于是各建一个并各自 start()——两个循环线程轮流检测，事件与通知都翻倍。
    ensure 必须在锁里判断并创建。
    """
    created: list[int] = []
    real_init = Monitor.__init__

    def slow_init(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        created.append(1)
        time.sleep(0.05)  # 放大竞态窗口，让无锁实现更容易露出第二个实例
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(monitor_mod.Monitor, "__init__", slow_init)

    manager = MonitorManager()
    barrier = threading.Barrier(8)
    results: list[Monitor] = []

    def worker() -> None:
        barrier.wait(timeout=5)
        results.append(manager.ensure(store))

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert len(results) == 8
    assert len(created) == 1, "并发调用 ensure 只应创建一个 Monitor"
    assert all(item is results[0] for item in results)


def test_unknown_escalates_after_consecutive_rounds(store, monkeypatch):
    """连续 3 轮 STATE_UNKNOWN 后切到 retry_interval，不再按常规间隔干等。"""
    mon = Monitor(store, interval=300, retry_interval=20, warmup_seconds=0)
    monkeypatch.setattr(
        mon,
        "check_all",
        lambda: [{"online": False, "state": monitor_mod.STATE_UNKNOWN}],
    )
    delays = []

    def wait(delay):
        delays.append(delay)
        if len(delays) >= 4:
            mon._stop.set()

    monkeypatch.setattr(mon._wake, "wait", wait)
    mon._loop()
    assert 255.0 <= delays[0] <= 345.0
    assert 255.0 <= delays[1] <= 345.0
    assert 17.0 <= delays[2] <= 23.0


def test_prune_aux_tables_trims_quality_and_speed_tables(store) -> None:  # noqa: ANN001
    """三张只增表的裁剪：质量样本 / 测速历史按设置条数剪，且每小时节流一次。"""
    for i in range(6):
        store.add_quality_sample({"score": 80, "grade": "A"})
    for i in range(6):
        store.add_speed_test({"kind": "download", "mbps": 10.0 + i, "url": "u"})
    store.set_setting("max_quality_samples", 2)
    store.set_setting("max_speed_tests", 3)

    mon = Monitor(store, interval=60, warmup_seconds=0)
    mon._prune_aux_tables()
    assert len(store.list_quality_samples(limit=100)) == 2
    assert len(store.list_speed_tests(limit=100)) == 3

    # 节流窗口内再调一次不重跑：新插入的行暂时保留
    store.add_speed_test({"kind": "download", "mbps": 99.0, "url": "u"})
    mon._prune_aux_tables()
    assert len(store.list_speed_tests(limit=100)) == 4


def test_prune_aux_tables_swallows_errors_and_keeps_going(store, monkeypatch) -> None:  # noqa: ANN001
    called: list[tuple] = []

    def boom(keep):  # noqa: ANN001, ANN202
        called.append(("quality", keep))
        raise RuntimeError("database is locked")

    def record(name):  # noqa: ANN001, ANN202
        def fn(keep):  # noqa: ANN001, ANN202
            called.append((name, keep))
            return 0

        return fn

    monkeypatch.setattr(store, "prune_quality_samples", boom)
    monkeypatch.setattr(store, "prune_speed_tests", record("speed"))
    monkeypatch.setattr(store, "prune_login_attempts", record("login"))

    mon = Monitor(store, interval=60, warmup_seconds=0)
    mon._prune_aux_tables()  # 第一张表炸了也不能抛
    assert called == [("quality", 2000), ("speed", 2000), ("login", 7)]


def test_check_all_calls_prune_aux_tables(store, monkeypatch) -> None:  # noqa: ANN001
    mon = Monitor(store, interval=60, warmup_seconds=0, warmup_interval=1)
    calls: list[int] = []
    monkeypatch.setattr(mon, "_prune_events", lambda: calls.append(1))
    monkeypatch.setattr(mon, "_prune_aux_tables", lambda: calls.append(2))
    mon.check_all()
    assert calls == [1, 2]


def test_check_all_samples_usage_only_when_online(store, account, monkeypatch) -> None:  # noqa: ANN001
    """整轮全掉线时不采样：门户多半也连不上，别把超时叠进 5 秒重试节奏。"""
    from campusnet import usage as usage_mod

    store.add_account(account)
    calls: list[int] = []
    monkeypatch.setattr(
        usage_mod,
        "maybe_sample",
        lambda store, timeout=6.0: calls.append(1) or {"ok": True, "items": []},
    )

    mon = Monitor(store, interval=10)
    monkeypatch.setattr(
        mon,
        "check_account",
        lambda acc: CheckOutcome(acc.id, acc.name, False, STATE_OFFLINE, "down"),
    )
    mon.check_all()
    assert calls == []

    monkeypatch.setattr(
        mon,
        "check_account",
        lambda acc: CheckOutcome(acc.id, acc.name, True, STATE_ONLINE, "ok"),
    )
    mon.check_all()
    assert calls == [1]


def test_bound_account_probes_from_interface(store, account, monkeypatch) -> None:  # noqa: ANN001
    """绑定网卡的账号，探活请求必须带着该网卡的源地址。"""
    account.interface = "以太网 2"
    acc_id = store.add_account(account)
    seen: list[str] = []

    monkeypatch.setattr(
        monitor_mod.bind_mod,
        "resolve",
        lambda interface, platform=None: ("10.1.2.3", f"interface:{interface}"),
    )

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        seen.append(monitor_mod.bind_mod.current())
        return monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    outcome = Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.online is True
    assert seen == ["10.1.2.3"]
    # 检测结束后上下文必须复位，不能泄漏给下一个账号。
    assert monitor_mod.bind_mod.current() == ""


def test_bind_failure_skips_probe_and_login(store, account, monkeypatch) -> None:  # noqa: ANN001
    """网卡解析失败时不退回默认路由，直接报失败，避免登错账号。"""
    account.interface = "不存在的网卡"
    acc_id = store.add_account(account)

    def boom(interface, platform=None):  # noqa: ANN001
        raise monitor_mod.bind_mod.BindError(f"找不到网卡 {interface!r}")

    monkeypatch.setattr(monitor_mod.bind_mod, "resolve", boom)
    monkeypatch.setattr(
        monitor_mod.probe_mod, "probe", lambda *a, **k: pytest.fail("不应探活")
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: pytest.fail("不应登录")
    )

    outcome = Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.online is False
    assert outcome.state == STATE_FAILED
    assert "网卡绑定失败" in outcome.message
    assert store.get_account(acc_id).last_state == STATE_FAILED
    messages = [item["message"] for item in store.list_events(limit=10)]
    assert any("网卡绑定失败" in item for item in messages)


def test_quiet_hours_skip_login_and_dedupe_event(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """暂停时段内掉线不自动登录，状态记 unknown，事件一天只写一条。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    store.set_setting("quiet_hours", "23:30-07:00")
    monkeypatch.setattr(monitor_mod.quiet_mod, "in_window", lambda spec, now=None: True)
    monkeypatch.setattr(monitor_mod.quiet_mod, "remaining_seconds", lambda spec, now=None: 600)
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: pytest.fail("暂停时段不应登录")
    )

    mon = Monitor(store, interval=10)
    first = mon.check_account(store.get_account(acc_id))
    second = mon.check_account(store.get_account(acc_id))

    assert first.state == STATE_UNKNOWN and "暂停时段" in first.message
    assert first.attempts == 0 and second.state == STATE_UNKNOWN
    messages = [item["message"] for item in store.list_events(limit=50)]
    assert sum("暂停时段" in item for item in messages) == 1
    assert store.get_account(acc_id).last_state == STATE_UNKNOWN


def test_quiet_hours_force_login_bypasses(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """--force-login 是显式人工动作，不受暂停时段限制。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    store.set_setting("quiet_hours", "23:30-07:00")
    monkeypatch.setattr(monitor_mod.quiet_mod, "in_window", lambda spec, now=None: True)
    calls: list[int] = []

    def fake_login(*a, **k):  # noqa: ANN002
        calls.append(1)
        offline_probe["online"] = True
        return LoginResult("success", "登录成功且网络已放行")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    result = Monitor(store, interval=10).check_account(
        store.get_account(acc_id), force_login=True
    )
    assert calls == [1]
    assert result.online is True


def test_quiet_hours_not_configured_allows_login(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    calls: list[int] = []

    def fake_login(*a, **k):  # noqa: ANN002
        calls.append(1)
        offline_probe["online"] = True
        return LoginResult("success", "登录成功且网络已放行")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert calls == [1] and result.online is True


def test_probe_redirect_url_hints_reach_eportal(store, account, monkeypatch) -> None:  # noqa: ANN001
    """探活拿到 302 门户地址后，wlanuserip 等参数记进提示缓存供 ePortal 用。"""
    from campusnet import portal as portal_mod

    portal_mod._PAGE_HINTS.clear()
    try:
        acc_id = store.add_account(account)
        monkeypatch.setattr(
            monitor_mod.probe_mod,
            "probe_configured",
            lambda url, **k: monitor_mod.probe_mod.ProbeResult(
                False,
                "redirected",
                "HTTP 302",
                "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.3.3.3&wlanacname=AC",
            ),
        )
        monkeypatch.setattr(monitor_mod.portal, "session_state", lambda *a, **k: (None, "test"))
        store.set_setting("quiet_hours", "23:30-07:00")
        monkeypatch.setattr(monitor_mod.quiet_mod, "in_window", lambda spec, now=None: True)
        monkeypatch.setattr(monitor_mod.quiet_mod, "remaining_seconds", lambda spec, now=None: 60)
        Monitor(store, interval=10).check_account(store.get_account(acc_id))
        hints = portal_mod._page_hints("http://10.0.0.1/eportal/")
        assert hints["wlanuserip"] == "10.3.3.3" and hints["wlanacname"] == "AC"
    finally:
        portal_mod._PAGE_HINTS.clear()

# ---------- 审查 P2-25 / P2-26 / P2-28 回归 ----------


def test_all_unknown_only_counts_portal_session_unknowns() -> None:
    """升级判定只认门户会话导致的 UNKNOWN（审查 P2-25）。"""
    portal = {"online": False, "state": STATE_UNKNOWN, "reason": "portal_session"}
    skipped = {
        "online": False,
        "state": STATE_UNKNOWN,
        "skipped": True,
        "reason": "match_skip",
    }
    quiet = {"online": False, "state": STATE_UNKNOWN, "reason": "quiet_hours"}
    broken = {"online": False, "state": STATE_UNKNOWN, "reason": "check_error"}
    offline = {"online": False, "state": STATE_OFFLINE}

    assert monitor_mod._all_unknown([portal]) is True
    # 跳过行不参与统计，也不能一票否决其它真正的 UNKNOWN
    assert monitor_mod._all_unknown([portal, skipped]) is True
    assert monitor_mod._all_unknown([skipped]) is False
    # 静默时段 / 检测异常不是连通未确认
    assert monitor_mod._all_unknown([quiet]) is False
    assert monitor_mod._all_unknown([broken]) is False
    assert monitor_mod._all_unknown([quiet, portal]) is True
    assert monitor_mod._all_unknown([portal, offline]) is False
    assert monitor_mod._all_unknown([]) is False


def test_quiet_hours_skips_portal_recheck_and_probe_warning(
    store, account, offline_probe, monkeypatch
) -> None:  # noqa: ANN001
    """静默时段探活失败直接返回 UNKNOWN：不查门户、不刷探活失败告警（审查 P2-25）。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    store.set_setting("quiet_hours", "23:30-07:00")
    monkeypatch.setattr(monitor_mod.quiet_mod, "in_window", lambda spec, now=None: True)
    monkeypatch.setattr(
        monitor_mod.quiet_mod, "remaining_seconds", lambda spec, now=None: 600
    )
    portal_calls: list[int] = []

    def fake_session_state(*_a, **_k):  # noqa: ANN002
        portal_calls.append(1)
        return (None, "不该被调用")

    monkeypatch.setattr(monitor_mod.portal, "session_state", fake_session_state)
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: pytest.fail("暂停时段不应登录")
    )

    mon = Monitor(store, interval=10)
    first = mon.check_account(store.get_account(acc_id))
    second = mon.check_account(store.get_account(acc_id))

    assert first.state == STATE_UNKNOWN and first.reason == "quiet_hours"
    assert second.state == STATE_UNKNOWN and second.reason == "quiet_hours"
    assert portal_calls == [], "静默时段不应再向门户复核会话"
    messages = [item["message"] for item in store.list_events(limit=100)]
    assert sum("暂停时段" in item for item in messages) == 1
    assert not any("探活失败" in item for item in messages), "窗口内不应刷探活失败告警"


def test_quiet_hours_rounds_stay_on_regular_interval(store, monkeypatch) -> None:  # noqa: ANN001
    """静默时段的 UNKNOWN 不触发 ~5 秒重试升级（审查 P2-25）。"""
    mon = Monitor(store, interval=300, retry_interval=5, warmup_seconds=0)
    monkeypatch.setattr(
        mon,
        "check_all",
        lambda: [
            {
                "online": False,
                "state": monitor_mod.STATE_UNKNOWN,
                "reason": "quiet_hours",
            }
        ],
    )
    delays: list[float] = []

    def wait(delay: float) -> None:
        delays.append(delay)
        if len(delays) >= 4:
            mon._stop.set()

    monkeypatch.setattr(mon._wake, "wait", wait)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    mon._loop()

    assert len(delays) == 4
    assert all(255.0 <= delay <= 345.0 for delay in delays)
    assert not any("连通未确认" in e["message"] for e in store.list_events(limit=50))


def test_stop_racing_wake_clear_does_not_start_another_round(
    store, monkeypatch
) -> None:  # noqa: ANN001
    """stop() 恰好落在 while 判断与 _wake.clear() 之间时不能白跑一轮（审查 P2-26）。"""
    mon = Monitor(store, interval=10, warmup_seconds=0)
    called: list[int] = []
    monkeypatch.setattr(mon, "check_all", lambda: called.append(1) or [])
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    real_clear = mon._wake.clear

    def clear_races_with_stop() -> None:
        mon._stop.set()  # 模拟 stop() 刚置位，随后 clear 把叫醒标志一起清掉
        real_clear()

    monkeypatch.setattr(mon._wake, "clear", clear_races_with_stop)
    mon._loop()

    assert called == []
    assert mon.running_loop is False


def test_stop_before_round_skips_probe_and_login(store, account, monkeypatch) -> None:  # noqa: ANN001
    """已叫停的后台轮次不再发起探活/登录，直接报中断（审查 P2-26）。

    提前中断是「跳过」而不是「掉线」：不改库里的状态、不写 warning 事件、
    不推进失败通知计数（monitor-concurrency-1）。
    """
    acc_id = store.add_account(account)
    store.set_state(acc_id, STATE_ONLINE)
    monkeypatch.setattr(
        monitor_mod.probe_mod, "probe", lambda *a, **k: pytest.fail("不应探活")
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: pytest.fail("不应登录")
    )
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    mon._stop.set()

    result = mon.check_account(store.get_account(acc_id))

    assert result.skipped is True
    assert result.state == STATE_UNKNOWN and result.online is False
    assert "中断" in result.message and result.attempts == 0
    assert store.get_account(acc_id).last_state == STATE_ONLINE
    assert store.list_events(limit=50) == []
    assert mon.notifier._failures.get(acc_id, 0) == 0


def test_stop_mid_round_keeps_pending_online_account(store, monkeypatch) -> None:  # noqa: ANN001
    """停止落在一轮中间时，还没轮到的在线账号不被改判 offline、不计失败。"""
    from campusnet import ddns as ddns_mod

    first = Account(
        name="A",
        portal_url="http://10.0.0.1/eportal/",
        probe_url="http://127.0.0.1:1/a",
        username="ua",
        password="pa",
    )
    second = Account(
        name="B",
        portal_url="http://10.0.0.1/eportal/",
        probe_url="http://127.0.0.1:1/b",
        username="ub",
        password="pb",
    )
    acc_a = store.add_account(first)
    acc_b = store.add_account(second)
    store.set_state(acc_a, STATE_ONLINE)
    store.set_state(acc_b, STATE_ONLINE)

    mon = Monitor(store, interval=10)
    mon.running_loop = True  # 模拟由 _loop 线程驱动
    probes: list[str] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        probes.append(url)
        mon._stop.set()  # 第一个账号探活后用户点停止
        return monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    ddns_calls: list[int] = []
    monkeypatch.setattr(
        ddns_mod, "maybe_update", lambda *a, **k: ddns_calls.append(1) or None
    )

    results = mon.check_all()

    assert len(results) == 2
    assert results[0]["online"] is True and results[0]["state"] == STATE_ONLINE
    assert results[1]["skipped"] is True and results[1]["state"] != STATE_OFFLINE
    assert probes == ["http://127.0.0.1:1/a"], "叫停后不应再探活后面的账号"
    assert store.get_account(acc_b).last_state == STATE_ONLINE
    assert mon.notifier._failures.get(acc_b, 0) == 0
    assert not [
        e
        for e in store.list_events(limit=50)
        if e.get("account_id") == acc_b or "B:" in e.get("message", "")
    ]
    assert ddns_calls == [], "停止后不应继续跑 DDNS/用量收尾"


def test_manual_check_not_interrupted_by_background_stop(
    store, account, monkeypatch
) -> None:  # noqa: ANN001
    """后台线程活着时，HTTP 线程的手动检测不能被 _stop 打断（monitor-concurrency-1）。"""
    acc_id = store.add_account(account)
    mon = Monitor(store, interval=10)
    dummy = threading.Thread(target=lambda: None, name="campusnet-dummy")
    dummy.start()
    dummy.join(timeout=2)
    mon._thread = dummy
    mon.running_loop = True
    mon._stop.set()

    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: monitor_mod.probe_mod.ProbeResult(
            True, "online", "ok", url
        ),
    )

    result = mon.check_account(store.get_account(acc_id))

    assert result.online is True and result.state == STATE_ONLINE
    assert result.skipped is False


def test_check_account_lock_wait_interrupted_by_stop(
    store, account, monkeypatch
) -> None:  # noqa: ANN001
    """手动登录长持账号锁时，后台检测等待可被 stop() 打断（monitor-concurrency-3）。"""
    acc_id = store.add_account(account)
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    lock = mon.account_lock(acc_id)
    lock.acquire()
    monkeypatch.setattr(
        mon, "_check_account", lambda *a, **k: pytest.fail("叫停后不应进入检测")
    )
    holder: dict[str, object] = {}

    def run_check() -> None:
        started = time.monotonic()
        holder["outcome"] = mon.check_account(store.get_account(acc_id))
        holder["elapsed"] = time.monotonic() - started

    checker = threading.Thread(target=run_check)
    checker.start()
    try:
        time.sleep(0.15)
        assert checker.is_alive(), "持有账号锁时检测应还在等待"
        mon._stop.set()
        checker.join(timeout=3)
    finally:
        lock.release()
        checker.join(timeout=2)

    assert not checker.is_alive()
    assert holder["elapsed"] < 2.0, "等待账号锁应响应停止指令，不能等到超时"
    result = holder["outcome"]
    assert isinstance(result, CheckOutcome)
    assert result.skipped is True and result.state == STATE_UNKNOWN
    assert "中断" in result.message
    assert store.get_account(acc_id).last_state == STATE_UNKNOWN


def test_run_stoppable_returns_promptly_when_stop_set(store) -> None:  # noqa: ANN001
    """收尾任务在守护线程里跑，stop 置位后监控线程不再等它（monitor-concurrency-2）。"""
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    started = threading.Event()
    release = threading.Event()

    def slow_task() -> str:
        started.set()
        release.wait(5)
        return "late"

    holder: dict[str, object] = {}

    def caller() -> None:
        holder["value"] = mon._run_stoppable(slow_task)

    thread = threading.Thread(target=caller)
    thread.start()
    try:
        assert started.wait(2)
        mon._stop.set()
        thread.join(timeout=2)
        assert not thread.is_alive()
        assert holder.get("value") is None
    finally:
        release.set()


def test_stop_timeout_covers_blocking_steps() -> None:
    """stop() 默认等待上限要覆盖最慢单步（ipconfig 10s 等，审查 P2-26）。"""
    assert monitor_mod.DEFAULT_STOP_TIMEOUT >= 10.0


def test_account_lock_serializes_manual_operation_and_check(
    store, account, monkeypatch
) -> None:  # noqa: ANN001
    """同一账号的手动操作与自动检测共用互斥锁（审查 P2-28）。"""
    acc_id = store.add_account(account)
    mon = Monitor(store, interval=10)
    entered = threading.Event()

    def fake_check(acc, force_login=False):  # noqa: ANN001, ANN202
        entered.set()
        return CheckOutcome(acc.id, acc.name, True, STATE_ONLINE, "ok")

    monkeypatch.setattr(mon, "_check_account", fake_check)
    lock = mon.account_lock(acc_id)
    lock.acquire()
    thread = threading.Thread(target=lambda: mon.check_account(store.get_account(acc_id)))
    try:
        thread.start()
        time.sleep(0.1)
        assert not entered.is_set(), "持有账号锁时检测不应开始"
    finally:
        lock.release()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert entered.is_set()
    # 同一账号拿到的是同一把可重入锁
    assert mon.account_lock(acc_id) is lock


def test_pause_written_mid_check_aborts_before_login(
    store, account, offline_probe, monkeypatch
) -> None:  # noqa: ANN001
    """检测途中被手动下线写入暂停：登录前复查命中并放弃登录（审查 P2-28）。"""
    from campusnet import logout as logout_mod

    acc_id = store.add_account(account)
    offline_probe["online"] = False
    login_calls: list[int] = []
    monkeypatch.setattr(
        monitor_mod.portal,
        "login",
        lambda *a, **k: login_calls.append(1) or LoginResult("success", "不该登录"),
    )

    def fake_session_state(*_a, **_k):  # noqa: ANN002
        # 模拟用户在这轮检测途中点了「下线」：暂停在门户复核期间写入
        logout_mod.set_pause(store, acc_id, 600)
        return (False, "门户在线表中无本机会话")

    monkeypatch.setattr(monitor_mod.portal, "session_state", fake_session_state)

    result = Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert result.state == STATE_PAUSED
    assert "手动下线暂停" in result.message
    assert login_calls == []


# ---------- 审查 S3 组：monitor-concurrency-5/6/10 ----------


def test_loop_ignores_stale_results_when_lock_busy(store, monkeypatch) -> None:  # noqa: ANN001
    """锁被占用时拿到的是旧 last_results，不能推进 UNKNOWN 升级（monitor-concurrency-5）。"""
    mon = Monitor(store, interval=300, retry_interval=5, warmup_seconds=0)
    stale = CheckOutcome(
        1,
        "宿舍",
        False,
        STATE_UNKNOWN,
        "门户会话存在，但网络连通未确认",
        reason=monitor_mod.UNKNOWN_REASON_PORTAL_SESSION,
    ).as_dict()
    mon.last_results = [stale]
    mon.last_results_at = 1.0
    side: list[str] = []
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: side.append("wake"))
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: side.append("quality"))
    delays: list[float] = []

    def wait(delay: float) -> None:
        delays.append(delay)
        if len(delays) >= 3:
            mon._stop.set()

    monkeypatch.setattr(mon._wake, "wait", wait)
    mon._lock.acquire()
    try:
        mon._loop()
    finally:
        mon._lock.release()

    assert len(delays) == 3
    assert all(delay < 5.0 for delay in delays), "陈旧轮次应短等重试，不该按 interval 干等"
    assert mon._unknown_rounds == 0
    assert side == [], "陈旧轮次不应触发唤醒计划或质量采样"
    assert mon.last_results_at == 1.0
    assert not any("连通未确认" in e["message"] for e in store.list_events(limit=50))


def test_session_keepalive_event_failure_keeps_online_result(
    store, account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    """会话保活写事件失败时，在线结果不能被改判成 check_error（monitor-concurrency-6）。"""
    acc_id = store.add_account(account)
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    monkeypatch.setattr(mon, "_portal_recheck", lambda *_a, **_k: (False, "无会话"))
    real_add = mon.store.add_event

    def flaky_add_event(message, **kwargs):  # noqa: ANN001, ANN003
        if kwargs.get("stage") == "session":
            raise RuntimeError("database is locked")
        return real_add(message, **kwargs)

    monkeypatch.setattr(mon.store, "add_event", flaky_add_event)
    result = mon.check_account(store.get_account(acc_id))

    assert result.online is True and result.state == STATE_ONLINE
    assert result.reason == ""
    assert store.get_account(acc_id).last_state == STATE_ONLINE


def test_quiet_hours_event_failure_keeps_unknown_outcome(
    store, account, offline_probe, monkeypatch
) -> None:  # noqa: ANN001
    """静默时段写事件失败时，仍返回 quiet_hours 的 UNKNOWN（monitor-concurrency-6）。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    store.set_setting("quiet_hours", "23:30-07:00")
    monkeypatch.setattr(monitor_mod.quiet_mod, "in_window", lambda spec, now=None: True)
    monkeypatch.setattr(monitor_mod.quiet_mod, "remaining_seconds", lambda spec, now=None: 600)
    mon = Monitor(store, interval=10)
    real_add = mon.store.add_event

    def flaky_add_event(message, **kwargs):  # noqa: ANN001, ANN003
        if kwargs.get("stage") == "quiet_hours":
            raise RuntimeError("database is locked")
        return real_add(message, **kwargs)

    monkeypatch.setattr(mon.store, "add_event", flaky_add_event)
    result = mon.check_account(store.get_account(acc_id))

    assert result.state == STATE_UNKNOWN
    assert result.reason == monitor_mod.UNKNOWN_REASON_QUIET_HOURS


def test_abort_event_failure_keeps_interrupted_outcome(
    store, srun_account, monkeypatch
) -> None:  # noqa: ANN001
    """停止中断写事件失败时，仍返回已中断而非异常（monitor-concurrency-6）。"""
    acc_id = store.add_account(srun_account)
    _patch_probe_offline(monkeypatch)
    _patch_auth_state(monkeypatch, (False, "门户在线表中无本机会话"))
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    real_add = mon.store.add_event

    def flaky_add_event(message, **kwargs):  # noqa: ANN001, ANN003
        if kwargs.get("stage") == "login" and "中断" in message:
            raise RuntimeError("database is locked")
        return real_add(message, **kwargs)

    monkeypatch.setattr(mon.store, "add_event", flaky_add_event)

    def fake_login(*_a, **_k):  # noqa: ANN002, ANN003
        mon._stop.set()
        return LoginResult("failed", "密码错误")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    result = mon.check_account(store.get_account(acc_id))

    assert result.skipped is True and result.state == STATE_OFFLINE
    assert "中断" in result.message


def test_portal_recheck_swallows_srun_config_error(
    store, srun_account, monkeypatch
) -> None:  # noqa: ANN001
    """srun_config_for 抛错也要降级成 None，不能穿出检测（monitor-concurrency-6）。"""
    def boom(*_a, **_k):  # noqa: ANN002, ANN003
        raise RuntimeError("bad portal url")

    monkeypatch.setattr(monitor_mod.portal, "srun_config_for", boom)
    got, detail = Monitor(store, interval=10)._portal_recheck(srun_account)
    assert got is None and "RuntimeError" in detail


def test_wifi_mismatch_warning_deduped_until_state_changes(
    store, account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    """同一 Wi-Fi 失配状态只写一条 warning，回到校园网再失配才重新写（monitor-concurrency-10）。"""
    from campusnet import wifi as wifi_mod

    state = {"ok": False}

    def fake_ensure(wanted):  # noqa: ANN001
        if state["ok"]:
            return wifi_mod.WifiCheck(True, "已连接校园网（CAMPUS）", "CAMPUS")
        return wifi_mod.WifiCheck(False, "当前连接的是「MyPhone」", "MyPhone")

    monkeypatch.setattr(wifi_mod, "ensure_campus_wifi", fake_ensure)
    account.extra_fields = {"wifi_ssid": "CAMPUS"}
    acc_id = store.add_account(account)
    mon = Monitor(store, interval=10)
    for _ in range(3):
        mon.check_account(store.get_account(acc_id))
    warnings = [e for e in store.list_events(limit=100) if "MyPhone" in e["message"]]
    assert len(warnings) == 1

    state["ok"] = True
    mon.check_account(store.get_account(acc_id))
    state["ok"] = False
    mon.check_account(store.get_account(acc_id))
    warnings = [e for e in store.list_events(limit=100) if "MyPhone" in e["message"]]
    assert len(warnings) == 2


def test_wifi_auto_connect_failure_warning_deduped(
    store, account, online_probe, monkeypatch
) -> None:  # noqa: ANN001
    """无线自动连回失败的 warning 同样按状态去重（monitor-concurrency-10）。"""
    from campusnet import wifi as wifi_mod

    monkeypatch.setattr(
        wifi_mod,
        "ensure_campus_wifi",
        lambda wanted: wifi_mod.WifiCheck(False, "当前连接的是「MyPhone」", "MyPhone"),
    )
    monkeypatch.setattr(
        wifi_mod,
        "connect_campus_wifi",
        lambda wanted, connect_wait=30.0: wifi_mod.WifiCheck(False, "连接失败", ""),
    )
    account.extra_fields = {"wifi_ssid": "CAMPUS", "wifi_auto_connect": "1"}
    acc_id = store.add_account(account)
    mon = Monitor(store, interval=10)
    mon.check_account(store.get_account(acc_id))
    mon.check_account(store.get_account(acc_id))
    warnings = [e for e in store.list_events(limit=100) if "无线自动连回失败" in e["message"]]
    assert len(warnings) == 1


# ---------- review4 G3_monitor：并发与时钟 ----------


def test_start_replaces_stop_event_so_old_worker_stays_stopped(store) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-1：start() 不能 clear 掉在途 worker 持有的旧 stop Event。"""
    mon = Monitor(store, interval=10)
    entered = threading.Event()
    release = threading.Event()
    worker_done = threading.Event()
    saw_stop: list[bool | None] = []
    old_stop = mon._stop
    holder: dict[str, object] = {}

    def old_worker(stop=None):  # noqa: ANN001
        entered.set()
        release.wait(5)
        saw_stop.append(stop.is_set() if stop is not None else None)
        worker_done.set()
        return "late"

    def caller() -> None:
        holder["value"] = mon._run_stoppable(old_worker, stop=mon._stop)

    mon.running_loop = True
    caller_thread = threading.Thread(target=caller)
    caller_thread.start()
    started_thread = None
    try:
        assert entered.wait(2)
        mon._stop.set()
        caller_thread.join(timeout=2)
        assert not caller_thread.is_alive()
        assert holder.get("value") is None

        loop_ready = threading.Event()

        def fake_loop() -> None:
            loop_ready.set()
            mon._stop.wait(5)

        mon._thread = None
        mon.running_loop = False
        mon._loop = fake_loop  # type: ignore[method-assign]
        assert mon.start() is True
        started_thread = mon._thread
        assert loop_ready.wait(2)
        assert mon._stop is not old_stop and not mon._stop.is_set()

        release.set()
        assert worker_done.wait(2)
        assert saw_stop == [True], "旧 worker 的停止标志不能被新 start() 抹掉"
    finally:
        release.set()
        mon._stop.set()
        caller_thread.join(timeout=1)
        if started_thread is not None:
            started_thread.join(timeout=2)


def test_maybe_sample_quality_stop_does_not_advance_throttle(store, monkeypatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-2：质量采样被 stop 打断时不推进 _quality_last_at。"""
    store.add_account(
        Account(
            name="甲",
            portal_url="http://10.0.0.1/x",
            username="u",
            password="p",
        )
    )
    mon = Monitor(store, interval=15)
    calls: list[int] = []

    def interrupted(stop=None):  # noqa: ANN001
        calls.append(1)
        mon._stop.set()
        return None

    monkeypatch.setattr(mon, "sample_quality", interrupted)
    mon._maybe_sample_quality()
    assert calls == [1]
    assert mon._quality_last_at == 0.0

    mon._stop.clear()

    def ok_sample(stop=None):  # noqa: ANN001
        calls.append(2)
        return {"score": 90}

    monkeypatch.setattr(mon, "sample_quality", ok_sample)
    mon._maybe_sample_quality()
    assert calls == [1, 2], "stop 打断后下一轮应立刻能采，不能被节流挡住"


def test_prune_aux_tables_uses_monotonic_clock(store, monkeypatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-5：墙钟回拨不再让辅助表裁剪停摆。"""

    class _Clock:
        def __init__(self) -> None:
            self.mono = 1000.0
            self.wall = 1_000_000.0

        def monotonic(self) -> float:
            return self.mono

        def time(self) -> float:
            return self.wall

    mon = Monitor(store, interval=60)
    clock = _Clock()
    calls: list[str] = []
    monkeypatch.setattr(monitor_mod, "time", clock)
    monkeypatch.setattr(store, "prune_quality_samples", lambda keep: calls.append("q") or 0)
    monkeypatch.setattr(store, "prune_speed_tests", lambda keep: 0)
    monkeypatch.setattr(store, "prune_usage_samples", lambda keep: 0)
    monkeypatch.setattr(store, "prune_login_attempts", lambda keep: 0)
    monkeypatch.setattr(store, "prune_portal_sessions", lambda days: 0)

    mon._prune_aux_tables()
    assert calls == ["q"]

    clock.mono += 3600.0
    clock.wall -= 86400 * 365  # 模拟系统墙钟回拨一年
    mon._prune_aux_tables()
    assert calls == ["q", "q"], "单调时钟已到期就应裁剪，不受墙钟回拨影响"


# ---------- review5 G3_monitor：质量采样互斥与存量越界设置值 ----------


def _fake_quality(score: int = 10, grade: str = "差"):  # noqa: ANN201
    from campusnet import quality as quality_mod

    return quality_mod.QualitySample(
        score=score,
        grade=grade,
        latency_ms=100.0,
        jitter_ms=1.0,
        loss_pct=0.0,
        dns_ms=8.0,
        portal_ms=5.0,
        canary_ms=20.0,
        online=True,
        detail="online=True",
    )


def test_sample_quality_is_mutually_exclusive(store, monkeypatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-2：并发采样只采一次，streak 与样本都不双计。"""
    from campusnet import quality as quality_mod

    store.add_account(
        Account(
            name="甲",
            portal_url="http://10.0.0.1/x",
            username="u",
            password="p",
        )
    )
    store.set_setting("quality_alert_after", 2)
    mon = Monitor(store, interval=15)
    entered = threading.Event()
    release = threading.Event()
    calls: list[int] = []

    def slow_sample(portal_url="", canary_url="", stop=None):  # noqa: ANN001
        calls.append(1)
        entered.set()
        release.wait(5)
        return _fake_quality(10, "差")

    monkeypatch.setattr(quality_mod, "sample", slow_sample)
    holder: dict[str, object] = {}

    def run() -> None:
        holder["first"] = mon.sample_quality()

    thread = threading.Thread(target=run)
    thread.start()
    try:
        assert entered.wait(2)
        # 后到者（另一路手动/后台采样）不并行执行，直接 skipped=busy。
        busy = mon.sample_quality()
        assert busy is not None and busy.get("skipped") == "busy"
        assert calls == [1]
    finally:
        release.set()
        thread.join(timeout=5)

    first = holder["first"]
    assert isinstance(first, dict) and first["score"] == 10
    assert len(calls) == 1
    assert len(store.list_quality_samples(limit=10)) == 1
    assert mon._quality_low_streak == 1  # noqa: SLF001
    assert [
        e for e in store.list_events(limit=20) if e.get("stage") == "quality"
    ] == []


def test_maybe_sample_quality_busy_does_not_double_count(store, monkeypatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-2：手动采样在途时后台那一轮得 busy、不推进 streak。"""
    store.add_account(
        Account(
            name="甲",
            portal_url="http://10.0.0.1/x",
            username="u",
            password="p",
        )
    )
    mon = Monitor(store, interval=15)
    monkeypatch.setattr(mon, "sample_quality", lambda stop=None: {"ok": True, "skipped": "busy"})
    mon._maybe_sample_quality()  # noqa: SLF001
    assert mon._quality_low_streak == 0  # noqa: SLF001
    assert store.list_quality_samples(limit=10) == []


def test_int_setting_clamps_sqlite_overflow_value(store) -> None:  # noqa: ANN001
    """审查 storage-config-1：1e19 这类存量值不能带进 prune_* 抛 OverflowError。"""
    assert monitor_mod._int_setting(store, "x", 7) == 7  # noqa: SLF001
    store.set_setting("x", 2**63 - 1)
    assert monitor_mod._int_setting(store, "x", 7) == 2**63 - 1  # noqa: SLF001
    store.set_setting("x", 2**63)
    assert monitor_mod._int_setting(store, "x", 7) == 7  # noqa: SLF001
    store.set_setting("x", 1e19)
    assert monitor_mod._int_setting(store, "x", 7) == 7  # noqa: SLF001

    store.set_setting("max_events", 1e19)
    assert (
        monitor_mod._keep_setting(store, "max_events", monitor_mod.DEFAULT_MAX_EVENTS)  # noqa: SLF001
        == monitor_mod.DEFAULT_MAX_EVENTS
    )
    mon = Monitor(store, interval=60)
    for _ in range(3):
        store.add_event("旧事件", level="info", stage="test")
    mon._prune_events()  # noqa: SLF001
    assert [
        e for e in store.list_events(limit=20) if "事件裁剪失败" in e["message"]
    ] == []

    # 正常范围内的值仍然生效。
    store.set_setting("max_events", 2)
    assert monitor_mod._keep_setting(store, "max_events", monitor_mod.DEFAULT_MAX_EVENTS) == 2  # noqa: SLF001


# ---------------------------------------------------------------- review11 开机故障退避

def test_local_ipv4_not_ready_does_not_consume_daily_budget(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """开机没拿到 IPv4 时登录返回的 error 不计登录尝试、轮内不再重试。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    calls = {"count": 0}

    def fake_login(*a, **k):
        calls["count"] += 1
        return LoginResult("error", "无法确定本机 IPv4，SRUN 认证必须带上 ip 参数", "可在附加字段里手动填")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    mon = Monitor(store, interval=10, warmup_seconds=0, warmup_interval=1, retry_interval=1)
    result = mon.check_account(store.get_account(acc_id))

    assert calls["count"] == 1, "本地未就绪时轮内不应重试"
    assert result.attempts == 0
    assert result.reason == monitor_mod.OFFLINE_REASON_LINK_NOT_READY
    assert store.count_login_attempts_today(acc_id) == 0, "本地没 IPv4 不该烧每日登录预算"
    assert "尚未获得可用的 IPv4" in result.message


def test_portal_side_failure_enters_backoff_and_skips_next_login(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    """门户侧非终止失败（E2901）→ 指数退避；退避期内跳过登录只探活。"""
    acc_id = store.add_account(account)
    offline_probe["online"] = False
    calls = {"count": 0}

    def fake_login(*a, **k):
        calls["count"] += 1
        return LoginResult("failed", "E2901: (Third party 1)ldap_first_entry error")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    mon = Monitor(store, interval=10, warmup_seconds=0, warmup_interval=1, retry_interval=1)
    acc = store.get_account(acc_id)
    first = mon.check_account(acc)
    assert first.state == STATE_FAILED
    assert first.reason == monitor_mod.OFFLINE_REASON_PORTAL_BACKOFF
    assert acc_id in mon._portal_backoff
    used = store.count_login_attempts_today(acc_id)
    assert used == calls["count"]

    second = mon.check_account(acc)
    assert calls["count"] == used, "退避期内不该再发起登录"
    assert second.attempts == 0 and second.deferred
    assert "退避" in second.message


def test_portal_backoff_grows_and_clears_on_online(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    offline_probe["online"] = False

    def fake_login(*a, **k):
        return LoginResult("failed", "E2901: (Third party 1)ldap_first_entry error")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    mon = Monitor(store, interval=10, warmup_seconds=0, warmup_interval=1, retry_interval=1)
    acc = store.get_account(acc_id)
    mon.check_account(acc)
    count1, until1 = mon._portal_backoff[acc_id]
    assert count1 == 1 and until1 > time.monotonic()

    # 让退避到期，再失败一次 → 连续次数 +1、退避翻倍
    mon._portal_backoff[acc_id] = (count1, time.monotonic() - 1)
    mon.check_account(acc)
    count2, until2 = mon._portal_backoff[acc_id]
    assert count2 == 2 and (until2 - time.monotonic()) > 15

    offline_probe["online"] = True
    res = mon.check_account(acc)
    assert res.online is True
    assert acc_id not in mon._portal_backoff


def test_portal_backoff_delay_has_jitter_and_caps(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(monitor_mod.random, "random", lambda: 0.0)
    assert monitor_mod.portal_backoff_delay(1) == pytest.approx(12.0)   # 15 × 0.8
    assert monitor_mod.portal_backoff_delay(2) == pytest.approx(24.0)   # 30 × 0.8
    assert monitor_mod.portal_backoff_delay(99) == pytest.approx(240.0)  # 300 × 0.8

    monkeypatch.setattr(monitor_mod.random, "random", lambda: 1.0)
    assert monitor_mod.portal_backoff_delay(1) == pytest.approx(18.0)   # 15 × 1.2
    assert monitor_mod.portal_backoff_delay(2) == pytest.approx(36.0)
    # 已到封顶：+20% 也不超过 MAX
    assert monitor_mod.portal_backoff_delay(99) == pytest.approx(monitor_mod.PORTAL_BACKOFF_MAX_SECONDS)

    monkeypatch.setattr(monitor_mod.random, "random", lambda: 0.5)
    assert monitor_mod.portal_backoff_delay(1) == pytest.approx(15.0)   # 中位 = 标称
    assert monitor_mod.portal_backoff_delay(0) == pytest.approx(15.0)   # 非法计数按第 1 次


def test_portal_backoff_applies_jittered_delay(store, account, offline_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    offline_probe["online"] = False

    def fake_login(*a, **k):
        return LoginResult("failed", "E2901: (Third party 1)ldap_first_entry error")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)
    monkeypatch.setattr(monitor_mod.random, "random", lambda: 1.0)
    mon = Monitor(store, interval=10, warmup_seconds=0, warmup_interval=1, retry_interval=1)
    mon.check_account(store.get_account(acc_id))
    count, until = mon._portal_backoff[acc_id]
    assert count == 1
    # 标称 15 秒，random=1.0 → 上限 15×1.2=18 秒
    assert 17.0 <= until - time.monotonic() <= 18.2
