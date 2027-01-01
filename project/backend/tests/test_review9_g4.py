"""review9 G4_monitor 回归：会话保活节流不被 stop 白挡 / 静态 DNS 门禁不留永久标记 / capport 跳数上限文案。"""

from __future__ import annotations

import threading

import pytest
from campusnet import capport as capport_mod
from campusnet import speedup as sp
from campusnet.monitor import Monitor
from campusnet.storage import Account, Store


# ---------- monitor-concurrency-1：stop 置位不能推进会话保活节流 ----------


def test_session_keepalive_stop_does_not_advance_throttle(
    monkeypatch: pytest.MonkeyPatch, store: Store, account: Account
) -> None:
    """审查 monitor-concurrency-1：stop 置位时 _session_keepalive 直接返回、不写
    _last_session_check；清 stop（模拟 start() 复用同一 Monitor 实例）后再调能真正
    发起门户复核，不被被跳过的那次白挡一个 session_keepalive_interval。"""
    acc_id = store.add_account(account)
    acc = store.get_account(acc_id)
    mon = Monitor(store, interval=10)
    # _thread 为 None 时 _is_loop_thread() 退回 running_loop，模拟后台循环线程。
    mon.running_loop = True
    calls = {"n": 0}

    def fake_recheck(_acc):  # noqa: ANN001, ANN202
        calls["n"] += 1
        return True, "ok"

    monkeypatch.setattr(mon, "_portal_recheck", fake_recheck)
    store.set_setting("session_keepalive", True)
    store.set_setting("session_keepalive_interval", 300)

    mon._stop.set()
    assert mon._session_keepalive(acc) is None
    assert calls["n"] == 0, "停止指令置位时不应发起门户复核"
    assert acc_id not in mon._last_session_check, "被停止跳过的调用不应推进节流时间戳"

    # 模拟 stop() 之后再次 start()：Monitor 实例被复用，_last_session_check 保留。
    mon._stop = threading.Event()
    assert mon._session_keepalive(acc) is True
    assert calls["n"] == 1, "清 stop 后应真正发起复核，不能吃 300 秒的节流白挡"
    assert acc_id in mon._last_session_check
    # 真正发起过之后节流照常生效。
    assert mon._session_keepalive(acc) is None and calls["n"] == 1


def test_session_keepalive_inflight_stop_skip_does_not_advance_throttle(
    monkeypatch: pytest.MonkeyPatch, store: Store, account: Account
) -> None:
    """在途复核被 stop 中断（返回「收到停止指令…」）同样不写节流时间戳。"""
    acc_id = store.add_account(account)
    acc = store.get_account(acc_id)
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    store.set_setting("session_keepalive", True)
    store.set_setting("session_keepalive_interval", 300)

    def stop_in_flight(_acc):  # noqa: ANN001, ANN202
        mon._stop.set()
        return None, "收到停止指令，已中断门户复核"

    monkeypatch.setattr(mon, "_portal_recheck", stop_in_flight)
    assert mon._session_keepalive(acc) is None
    assert acc_id not in mon._last_session_check

    calls = {"n": 0}

    def fake_recheck(_acc):  # noqa: ANN001, ANN202
        calls["n"] += 1
        return True, "ok"

    monkeypatch.setattr(mon, "_portal_recheck", fake_recheck)
    mon._stop = threading.Event()
    assert mon._session_keepalive(acc) is True and calls["n"] == 1


# ---------- fix-regressions-1：静态 DNS 门禁拦下时不落 tune_dns_managed / 空备份表 ----------

_IFACE = "以太网"


def _speedup_stubs(
    monkeypatch: pytest.MonkeyPatch,
    cmds: list[list[str]],
    *,
    auto: bool,
) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        sp, "_run", lambda args, timeout=20.0: cmds.append(list(args)) or (0, "ok")
    )
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    servers = [] if auto else ["8.8.8.8"]
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": _IFACE, "servers": servers}])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: _IFACE)
    monkeypatch.setattr(
        sp, "_dns_snapshot", lambda alias: {"auto": auto, "servers": list(servers)}
    )


def test_static_dns_gate_keeps_legacy_restore_fallback(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 fix-regressions-1：旧版存量（只有 tune_dns_interface）+ 静态 DNS 快照 +
    allow_static_dns_overwrite=False 的 apply_fixes 被门禁拦下、一条 DNS 命令都不发，
    _dns_managed_recorded()/_dns_backup_recorded() 仍为 False，restore 仍发 source=dhcp。"""
    cmds: list[list[str]] = []
    _speedup_stubs(monkeypatch, cmds, auto=False)
    Store().set_setting("tune_dns_interface", _IFACE)

    results = sp.apply_fixes(
        include_dns=True,
        dns_servers_to_set=["223.5.5.5"],
        allow_static_dns_overwrite=False,
    )
    dns_results = [r for r in results if r.key == "dns"]
    assert len(dns_results) == 1 and dns_results[0].ok is False
    assert "静态 DNS" in dns_results[0].detail and "未修改" in dns_results[0].detail
    assert not any("223.5.5.5" in c for c in cmds), "静态 DNS 门禁拦下后不应发 DNS 修改命令"
    assert sp._dns_managed_recorded() is False, "没改 DNS 不应落 tune_dns_managed"
    assert sp._dns_backup_recorded() is False, "没改 DNS 不应落空备份表"
    assert Store().get_setting("tune_dns_interface", "") == _IFACE

    cmds.clear()
    restored = sp.restore_defaults(dns_interface=_IFACE)
    assert all(r.ok for r in restored)
    assert [
        ["netsh", "interface", "ipv4", "set", "dnsservers", "name=" + _IFACE, "source=dhcp"]
    ] == [c for c in cmds if c[:3] == ["netsh", "interface", "ipv4"]]
    assert Store().get_setting("tune_dns_interface", "") == ""


def test_auto_dns_change_still_marks_managed_and_records_backup(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    """门禁通过、真正发 netsh 改 DNS 时，tune_dns_managed 与备份表照常落盘。"""
    cmds: list[list[str]] = []
    _speedup_stubs(monkeypatch, cmds, auto=True)

    results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    dns_results = [r for r in results if r.key == "dns"]
    assert dns_results and all(r.ok for r in dns_results), dns_results
    assert sp._dns_managed_recorded() is True
    assert sp._dns_backup_recorded() is True
    assert Store().get_setting("tune_dns_interface", "") == _IFACE
    assert any(
        c[:6] == ["netsh", "interface", "ipv4", "set", "dnsservers", "name=" + _IFACE]
        and "223.5.5.5" in c
        for c in cmds
    )


# ---------- tests-quality-2：capport 跳数用尽走「跳转超过上限」分支 ----------


class _AlwaysRedirect:
    """不联网的 opener 桩：每次 open 都抛 302 逐跳信号。"""

    def __init__(self) -> None:
        self.targets: list[str] = []

    def open(self, request, timeout=6.0):  # noqa: ANN001, ANN201
        target = getattr(request, "full_url", str(request))
        self.targets.append(str(target))
        raise capport_mod._RedirectHop(302, f"/hop?n={len(self.targets) + 1}")


def test_capport_fetch_hop_cap_reports_redirect_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 tests-quality-2：最后一轮 hop == MAX_REDIRECTS 仍收到 302 时落到
    「跳转超过上限」分支（不再是永远执行不到的 return）。"""
    opener = _AlwaysRedirect()
    monkeypatch.setattr(
        capport_mod.probe_mod, "_build_follow_opener", lambda insecure=False: opener
    )
    result = capport_mod.fetch("http://captive.invalid/api", timeout=3.0)
    assert result.ok is False and "跳转超过上限" in result.detail
    assert len(opener.targets) == capport_mod.MAX_REDIRECTS + 1
