"""每日登录尝试硬上限：存储计数、监控拦截、设置白名单。"""

from __future__ import annotations

import time

import pytest

from campusnet import monitor as monitor_mod
from campusnet.monitor import Monitor
from campusnet.portal import LoginResult
from campusnet.storage import STATE_FAILED, STATE_OFFLINE


def test_login_attempt_counter_and_prune(store, account) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    other_id = store.add_account(type(account)(
        name="other", portal_url=account.portal_url, username="20240002", password="x"
    ))
    for _ in range(3):
        assert store.record_login_attempt(acc_id) > 0
    assert store.count_login_attempts_today(acc_id) == 3
    assert store.count_login_attempts_today(other_id) == 0
    with store._connection() as conn:  # noqa: SLF001 - 测试直接造一条过期记录
        conn.execute(
            "INSERT INTO login_attempts (account_id, ts) "
            "VALUES (?, datetime('now','localtime','-10 days'))",
            (acc_id,),
        )
    assert store.prune_login_attempts(keep_days=7) == 1
    assert store.count_login_attempts_today(acc_id) == 3


def test_daily_limit_blocks_login(store, account, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    store.set_setting("daily_login_limit", 2)

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(False, "redirected", "portal", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    calls = {"count": 0}

    def fake_login(*_a, **_k):
        calls["count"] += 1
        return LoginResult("failed", "服务器繁忙", terminal=False)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    mon = Monitor(store, interval=10)
    acc = store.get_account(acc_id)
    first = mon.check_account(acc)
    # 上限是硬的：limit=2 时本轮只允许 2 次，不会因为 max_retries=3 就多打一次
    assert first.attempts == 2
    assert calls["count"] == 2
    assert store.count_login_attempts_today(acc_id) == 2

    second = mon.check_account(acc)
    assert second.attempts == 0
    assert "今日登录尝试已达上限" in second.message
    assert calls["count"] == 2, "达到上限后不再调用登录"
    assert second.state == STATE_OFFLINE


def test_daily_limit_stops_mid_retry_loop(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """used==limit-1 时本轮只能再打一次，剩下的重试必须停下。"""
    acc_id = store.add_account(account)
    store.set_setting("daily_login_limit", 2)
    store.record_login_attempt(acc_id)  # 今天已经用掉 1 次

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(False, "redirected", "portal", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    calls = {"count": 0}

    def fake_login(*_a, **_k):
        calls["count"] += 1
        return LoginResult("failed", "服务器繁忙", terminal=False)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(time, "sleep", lambda *_a: None)

    outcome = Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.attempts == 1
    assert calls["count"] == 1
    assert store.count_login_attempts_today(acc_id) == 2


def test_force_login_bypasses_daily_limit(store, account, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    store.set_setting("daily_login_limit", 1)
    for _ in range(2):
        store.record_login_attempt(acc_id)

    state = {"online": False}

    def fake_probe(url: str, **_k):
        return monitor_mod.probe_mod.ProbeResult(
            state["online"], "online" if state["online"] else "redirected", "portal", url
        )

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)
    calls = {"count": 0}

    def fake_login(*_a, **_k):
        calls["count"] += 1
        state["online"] = True
        return LoginResult("success", "ok", "")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(monitor_mod.time, "sleep", lambda *_a: None)
    mon = Monitor(store, interval=10)
    acc = store.get_account(acc_id)
    result = mon.check_account(acc, force_login=True)
    assert calls["count"] == 1
    assert result.online


def test_server_setting_whitelist_includes_daily_limit() -> None:
    from campusnet import server

    assert server._SETTING_KINDS["daily_login_limit"] is int  # noqa: SLF001
