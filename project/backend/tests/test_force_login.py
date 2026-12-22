"""--force-login：探活已放行时仍强制走真实登录。

缺口背景：真实门户按 IP 判定会话，人在线时 check 必然短路成「已在线」，
登录代码一次都执行不到，于是「门户登录到底通不通」从未被验证。
这组用例锁住三件事：强制分支可达、门户复核不再抢占、冷却不拦人工验证。
"""

from __future__ import annotations

import argparse
import time

import pytest

from campusnet import cli as cli_mod
from campusnet import monitor as monitor_mod
from campusnet.cli import net as net_mod
from campusnet.monitor import Monitor
from campusnet.portal import LoginResult
from campusnet.storage import STATE_LOGGED_IN


@pytest.fixture()
def online_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)


def _fake_login(calls: dict, state: str = "success"):
    def login(*_a, **_k):
        calls["login"] = calls.get("login", 0) + 1
        return LoginResult(state, "门户受理")

    return login


def test_force_login_reaches_login_when_online(store, account, online_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    calls: dict = {}
    monkeypatch.setattr(monitor_mod.portal, "login", _fake_login(calls))

    result = Monitor(store, interval=10).check_account(
        store.get_account(acc_id), force_login=True
    )

    assert calls["login"] == 1, "探活已放行时强制分支必须走到 portal.login"
    assert result.online and result.state == STATE_LOGGED_IN
    texts = [e["message"] for e in store.list_events(limit=20)]
    assert any("force-login" in t for t in texts)


def test_without_force_online_still_short_circuits(store, account, online_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    calls: dict = {}
    monkeypatch.setattr(monitor_mod.portal, "login", _fake_login(calls))

    Monitor(store, interval=10).check_account(store.get_account(acc_id))

    assert calls.get("login", 0) == 0


def test_force_login_skips_portal_recheck(store, account, online_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    calls: dict = {}
    monkeypatch.setattr(monitor_mod.portal, "login", _fake_login(calls))
    monitor = Monitor(store, interval=10)
    rechecks: list[int] = []

    def fake_recheck(_account):  # noqa: ANN001
        rechecks.append(1)
        return True, "门户已认证"

    monkeypatch.setattr(monitor, "_portal_recheck", fake_recheck)

    monitor.check_account(store.get_account(acc_id), force_login=True)

    assert not rechecks, "强制验证必须跳过门户复核，否则会被截成 UNKNOWN，登录不可达"
    assert calls["login"] == 1


def test_force_login_bypasses_credential_cooldown(store, account, online_probe, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    calls: dict = {}
    monkeypatch.setattr(monitor_mod.portal, "login", _fake_login(calls))
    monitor = Monitor(store, interval=10)
    monitor._credential_cooldown[acc_id] = time.monotonic() + 600  # noqa: SLF001

    monitor.check_account(store.get_account(acc_id), force_login=True)

    assert calls["login"] == 1, "刚改对密码后应当能立刻验证，冷却不拦人工强制"


def test_cli_force_login_requires_account() -> None:
    args = argparse.Namespace(account=0, force_login=True, headful=False)

    class _Boom:
        def __init__(self) -> None:  # noqa: D401
            raise AssertionError("缺 --account 时不该创建监控")

    original = net_mod.MonitorManager
    net_mod.MonitorManager = _Boom  # type: ignore[assignment]
    try:
        assert net_mod.cmd_check(args) == 2
    finally:
        net_mod.MonitorManager = original  # type: ignore[assignment]


def test_cli_passes_force_flag_to_monitor(store, account, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    seen: dict = {}

    class _Result:
        online = True
        state = STATE_LOGGED_IN
        message = "重连成功"
        elapsed = 0.1
        account_name = account.name

    class _Monitor:
        headless = True

        def check_account(self, acc, force_login: bool = False):  # noqa: ANN001
            seen["force"] = force_login
            return _Result()

    class _Manager:
        def ensure(self, _store):  # noqa: ANN001
            return _Monitor()

    monkeypatch.setattr(net_mod, "MonitorManager", _Manager)
    args = argparse.Namespace(account=acc_id, force_login=True, headful=False)

    assert net_mod.cmd_check(args) == 0
    assert seen["force"] is True


def test_parser_registers_force_login() -> None:
    args = cli_mod.build_parser().parse_args(["check", "--force-login", "--account", "3"])
    assert args.force_login is True
