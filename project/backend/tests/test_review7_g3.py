"""review7 G3_monitor 回归测试：speedup / failover / usage / monitor 的并发与告警修复。"""

from __future__ import annotations

import threading
import time

import pytest
from campusnet import failover as failover_mod
from campusnet import monitor as monitor_mod
from campusnet import quality as quality_mod
from campusnet import speedup as sp
from campusnet import usage
from campusnet.lockfile import SingleInstance
from campusnet.monitor import OFFLINE_REASON_COOLDOWN, Monitor
from campusnet.probe import ProbeResult
from campusnet.storage import (
    STATE_OFFLINE,
    STATE_PAUSED,
    STATE_UNKNOWN,
    Account,
    Store,
)


def _new_account(store: Store, name: str = "甲") -> int:
    return store.add_account(
        Account(
            name=name,
            portal_url="http://10.0.0.1/x",
            username="u",
            password="p",
        )
    )


def _win(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")


# ---------- monitor-concurrency-1：外部 stop 不被 _speedtest_targets 置位，候选回退 ----------


class _OkResp:
    """一次 read 返回数据、随后 EOF 的最小响应对象。"""

    def __init__(self, payload: bytes = b"x" * 64) -> None:
        self._payload = payload
        self._done = False

    def read(self, size: int = -1) -> bytes:
        if self._done:
            return b""
        self._done = True
        return self._payload

    def __enter__(self) -> _OkResp:
        return self

    def __exit__(self, *exc: object) -> bool:
        return False


class _Opener:
    """u1 源抛 OSError（模拟 Cloudflare 403 / 被校园网拦），其余源正常返回数据。"""

    def __init__(self, seen: list[str]) -> None:
        self.seen = seen

    def open(self, target: str, timeout: float = 15.0) -> _OkResp:
        self.seen.append(str(target))
        if "u1" in str(target):
            raise OSError("HTTP 403 blocked")
        return _OkResp()


def _fast_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sp, "_wait_speedtest_seconds", lambda seconds, threads, counts=None: time.sleep(0.05)
    )


def test_speedtest_targets_does_not_mutate_caller_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    monkeypatch.setattr(sp, "_opener", lambda *a, **k: _Opener(seen))
    _fast_wait(monkeypatch)
    stop = threading.Event()
    out = sp._speedtest_targets(
        ["http://u2.invalid/x"], streams=1, seconds=1.0, timeout=2.0, stop=stop
    )
    assert out["ok"] is True and out["bytes"] > 0
    assert stop.is_set() is False, "计时结束只能置内部 read_stop，不能改写调用方的 stop"


def test_speedtest_auto_with_external_stop_tries_next_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    """review6 回归：带外部 stop 的 speedtest_auto 首源失败后仍要试第二个源。"""
    seen: list[str] = []
    monkeypatch.setattr(sp, "_opener", lambda *a, **k: _Opener(seen))
    _fast_wait(monkeypatch)
    stop = threading.Event()
    out = sp.speedtest_auto(
        urls=["http://u1.invalid/x", "http://u2.invalid/x"],
        streams=1,
        seconds=1.0,
        stop=stop,
    )
    assert out["ok"] is True, out
    assert out["tried"] == ["http://u1.invalid/x", "http://u2.invalid/x"]
    assert out["mbps"] > 0
    assert stop.is_set() is False, "外部 stop 不能被首候选的计时结束置位"
    assert any("u1" in u for u in seen) and any("u2" in u for u in seen)


def test_bufferbloat_download_falls_back_to_second_source(monkeypatch: pytest.MonkeyPatch) -> None:
    """bufferbloat 把自己的 stop 传给 speedtest_auto，首源失败后仍应回退试用次源。"""
    seen: list[str] = []
    monkeypatch.setattr(sp, "_opener", lambda *a, **k: _Opener(seen))
    _fast_wait(monkeypatch)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(
        quality_mod,
        "ping_stats",
        lambda host, count=4, timeout_ms=1000: {"avg_ms": 2.0},
    )
    out = sp.bufferbloat(
        urls=["http://u1.invalid/x", "http://u2.invalid/x"], streams=1, seconds=1.0
    )
    assert out["ok"] is True, out
    assert out["speed_mbps"] > 0
    assert any("u2" in u for u in seen)


# ---------- monitor-concurrency-2：锁忙 / 不可用 / 停止时也不落进 source=dhcp ----------


def _dns_stubs(monkeypatch: pytest.MonkeyPatch, cmds: list[list[str]]) -> None:
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: cmds.append(args) or (0, "ok"))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(
        sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["10.1.1.1", "10.1.1.2"]}]
    )
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")


def test_tune_busy_does_not_mark_dns_managed(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 fix-regressions-1：锁忙提前返回没改 DNS，不落 tune_dns_managed 标记。"""
    _win(monkeypatch)
    path = sp._tune_lock_path()
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    cmds: list[list[str]] = []
    _dns_stubs(monkeypatch, cmds)
    monkeypatch.setattr(sp, "CROSS_PROCESS_LOCK_TIMEOUT", 0.2)
    try:
        results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    finally:
        holder.release()
    assert len(results) == 1 and results[0].ok is False
    assert "另一个 tune" in results[0].detail
    assert sp._dns_backup_recorded() is False
    assert sp._dns_managed_recorded() is False
    assert Store().get_setting("tune_dns_interface", "") == ""
    assert not any("223.5.5.5" in c for c in cmds)


def test_tune_unavailable_does_not_mark_dns_managed(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    _win(monkeypatch)
    path = sp._tune_lock_path()
    assert path is not None
    path.mkdir(parents=True, exist_ok=True)
    cmds: list[list[str]] = []
    _dns_stubs(monkeypatch, cmds)
    try:
        results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
        assert len(results) == 1 and results[0].ok is False
        assert "锁路径不可用" in results[0].detail
        assert sp._dns_managed_recorded() is False
        assert sp._dns_backup_recorded() is False
    finally:
        path.rmdir()
    assert Store().get_setting("tune_dns_interface", "") == ""
    assert not any("223.5.5.5" in c for c in cmds)


def test_tune_stopped_does_not_mark_dns_managed(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    _win(monkeypatch)
    cmds: list[list[str]] = []
    _dns_stubs(monkeypatch, cmds)
    stop = threading.Event()
    stop.set()
    results = sp.apply_fixes(
        include_dns=True, dns_servers_to_set=["223.5.5.5"], stop=stop
    )
    assert len(results) == 1 and results[0].ok is False
    assert "收到停止指令" in results[0].detail
    assert sp._dns_managed_recorded() is False
    assert sp._dns_backup_recorded() is False
    assert Store().get_setting("tune_dns_interface", "") == ""
    assert not any("223.5.5.5" in c for c in cmds)


def test_legacy_tune_dns_interface_still_restores_after_busy_apply_fixes(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 fix-regressions-1：旧版存量（只有 tune_dns_interface、无备份表）在一次
    锁忙失败的 apply_fixes 之后，restore 仍走 source=dhcp 迁移兜底并清掉接口名。"""
    _win(monkeypatch)
    path = sp._tune_lock_path()
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    cmds: list[list[str]] = []
    _dns_stubs(monkeypatch, cmds)
    monkeypatch.setattr(sp, "CROSS_PROCESS_LOCK_TIMEOUT", 0.2)
    Store().set_setting("tune_dns_interface", "以太网")
    try:
        results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
        assert len(results) == 1 and results[0].ok is False
        assert sp._dns_managed_recorded() is False
        assert sp._dns_backup_recorded() is False
    finally:
        holder.release()
    cmds.clear()
    restored = sp.restore_defaults(dns_interface="以太网")
    assert all(r.ok for r in restored)
    assert [
        ["netsh", "interface", "ipv4", "set", "dnsservers", "name=以太网", "source=dhcp"]
    ] == [c for c in cmds if c[:3] == ["netsh", "interface", "ipv4"]]
    assert Store().get_setting("tune_dns_interface", "") == ""


# ---------- monitor-concurrency-3：portal_session 告警去重，不先写探活失败 ----------


def test_portal_session_unknown_warning_is_deduped(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    acc_id = _new_account(store)
    modes = {"online": False}

    def fake_probe(url, timeout=5.0, insecure=False, stop=None):  # noqa: ANN001, ANN201
        if modes["online"]:
            return ProbeResult(True, "online", "OK", url)
        return ProbeResult(False, "redirected", "HTTP 302 -> http://10.0.0.1/x", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe_configured", fake_probe)
    mon = Monitor(store, interval=15)
    monkeypatch.setattr(mon, "_portal_recheck", lambda account: (True, "会话在线"))
    acc = store.get_account(acc_id)

    outcomes = [mon.check_account(acc) for _ in range(5)]
    assert all(o.state == STATE_UNKNOWN for o in outcomes)
    assert all(o.reason == monitor_mod.UNKNOWN_REASON_PORTAL_SESSION for o in outcomes)
    msgs = [e["message"] for e in store.list_events(limit=500)]
    probe_warnings = [
        e["message"]
        for e in store.list_events(limit=500)
        if e.get("stage") == "probe" and "探活失败" in e["message"]
    ]
    assert probe_warnings == [], "portal_session 分支不应先写探活失败 warning"
    assert sum("门户会话存在" in m for m in msgs) == 1, "同一状态连续多轮只写一条"

    # 状态指纹变化（门户复核说明变了）→ 再写一条
    monkeypatch.setattr(mon, "_portal_recheck", lambda account: (True, "会话在线-2"))
    assert mon.check_account(acc).state == STATE_UNKNOWN
    msgs = [e["message"] for e in store.list_events(limit=500)]
    assert sum("门户会话存在" in m for m in msgs) == 2

    # 恢复在线后清掉指纹；再次故障重新告警一次
    modes["online"] = True
    assert mon.check_account(acc).online is True
    modes["online"] = False
    monkeypatch.setattr(mon, "_portal_recheck", lambda account: (True, "会话在线"))
    assert mon.check_account(acc).state == STATE_UNKNOWN
    msgs = [e["message"] for e in store.list_events(limit=500)]
    assert sum("门户会话存在" in m for m in msgs) == 3


# ---------- monitor-concurrency-4：混合轮（deferred + offline）按 retry_interval ----------


def test_next_delay_mixed_deferred_and_offline_returns_retry_interval(store: Store) -> None:
    mon = Monitor(store, interval=60, retry_interval=5, warmup_seconds=0)
    cold = time.monotonic() - 9999
    assert mon._next_delay(cold, False, 590.0) == 5.0
    assert mon._next_delay(cold, False, 3.0) == 3.0
    assert mon._next_delay(cold, True, 590.0) == 60.0
    assert mon._next_delay(cold, True, 20.0) == 20.0

    hot_mon = Monitor(
        store, interval=60, retry_interval=5, warmup_seconds=180, warmup_interval=15
    )
    assert hot_mon._next_delay(time.monotonic() - 5, False, 590.0) == 15.0


def test_loop_mixed_deferred_and_offline_result_takes_retry_interval(store: Store) -> None:
    deferred = monitor_mod.CheckOutcome(
        1, "A", False, STATE_OFFLINE, "冷却中", deferred=True, defer_seconds=590.0,
        reason=OFFLINE_REASON_COOLDOWN,
    ).as_dict()
    offline = monitor_mod.CheckOutcome(
        2, "B", False, STATE_OFFLINE, "掉线", attempts=1
    ).as_dict()
    results = [deferred, offline]
    ok = all(
        r.get("online") or r.get("deferred") or r.get("state") in (STATE_UNKNOWN, STATE_PAUSED)
        for r in results
    )
    assert ok is False, "混合轮的 all_ok 必须是 False（B 掉线）"
    deferred_wait = min(
        (
            float(r.get("defer_seconds") or 0.0)
            for r in results
            if r.get("deferred") and float(r.get("defer_seconds") or 0.0) > 0
        ),
        default=0.0,
    )
    assert deferred_wait == 590.0
    mon = Monitor(store, interval=60, retry_interval=5, warmup_seconds=0)
    assert mon._next_delay(time.monotonic() - 9999, ok, deferred_wait) == 5.0


# ---------- monitor-concurrency-5：离线 NULL 样本夹在中间不吞掉跨阈值告警 ----------


def test_offline_sample_between_high_and_low_still_triggers_alerts(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    aid = _new_account(store, "A")
    store.set_setting("usage_alert_balance", 50)
    store.set_setting("usage_alert_used_gb", 1)
    payloads: list[dict] = [
        {"online": True, "user_balance": 100, "sum_bytes": 10},
        {"online": False},
        {"online": True, "user_balance": 10, "sum_bytes": int(1.5 * 1024**3)},
        {"online": True, "user_balance": 9, "sum_bytes": int(1.5 * 1024**3) + 5},
    ]
    state = {"i": 0}

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        payload = payloads[state["i"]]
        state["i"] += 1
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
            **payload,
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    first = usage.sample(store)
    assert first["alerts"] == []
    second = usage.sample(store)
    assert second["alerts"] == []
    assert store.latest_usage_sample(aid)["user_balance"] is None

    third = usage.sample(store)
    assert sorted(a["kind"] for a in third["alerts"]) == ["balance", "used"]

    fourth = usage.sample(store)
    assert fourth["alerts"] == [], "低值之后的下一轮前值已是低值，不重复告警"
    events = [e["message"] for e in store.list_events(limit=100)]
    assert sum("用量告警" in m for m in events) == 2


# ---------- monitor-concurrency-7：等跨进程锁后复查节流，不双采/双计 streak ----------


def test_maybe_sample_rechecks_throttle_after_lock_wait(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _new_account(store, "A")
    store.set_setting("usage_sample_interval", 900)
    calls: list[int] = []

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        calls.append(account.id)
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
            "online": True,
            "sum_bytes": 1,
            "sum_seconds": 1,
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    path = usage._sample_lock_path(store)
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    out: dict = {}

    def run() -> None:
        out["r"] = usage.maybe_sample(store)

    thread = threading.Thread(target=run)
    thread.start()
    try:
        time.sleep(0.25)
        stamp = time.time()
        # 模拟另一进程在等待期间刚采完并写下节流键
        store.set_setting(usage.SAMPLE_LAST_KEY, stamp)
    finally:
        holder.release()
    thread.join(timeout=5)
    assert not thread.is_alive()
    result = out.get("r") or {}
    assert result.get("skipped") == "throttled"
    assert calls == []
    assert store.list_usage_samples(limit=10) == []
    assert store.get_setting(usage.SAMPLE_LAST_KEY) == stamp


def test_maybe_sample_quality_rechecks_shared_throttle_after_lock_wait(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _new_account(store)
    store.set_setting("quality_interval", 60)
    calls: list[int] = []

    def fake_quality_sample(**kwargs):  # noqa: ANN003, ANN201
        calls.append(1)
        return quality_mod.QualitySample(
            score=10, grade="差", latency_ms=100.0, online=True, detail="online=True"
        )

    monkeypatch.setattr(quality_mod, "sample", fake_quality_sample)
    mon = Monitor(store, interval=15)
    path = monitor_mod._quality_lock_path(store)
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    out: dict = {}

    def run() -> None:
        out["r"] = mon._maybe_sample_quality()

    thread = threading.Thread(target=run)
    thread.start()
    try:
        time.sleep(0.25)
        stamp = time.time()
        store.set_setting(monitor_mod.QUALITY_LAST_KEY, stamp)
    finally:
        holder.release()
    thread.join(timeout=5)
    assert not thread.is_alive()
    result = out.get("r") or {}
    assert result.get("skipped") == "throttled"
    assert calls == []
    assert store.list_quality_samples(limit=10) == []
    assert mon._quality_low_streak == 0
    # 直接走 throttle=True 路径也返回 skipped=throttled
    assert mon.sample_quality(throttle=True) == {"ok": True, "skipped": "throttled"}


# ---------- monitor-concurrency-8：第二个调用方等锁时不再持进程内 RLock，stop 可打断 ----------


def test_speedup_second_caller_with_stop_returns_without_blocking_on_rlock(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = sp._tune_lock_path()
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    monkeypatch.setattr(sp, "CROSS_PROCESS_LOCK_TIMEOUT", 2.5)
    monkeypatch.setattr(sp, "is_windows", lambda: False)
    out: dict = {}

    def first() -> None:
        try:
            out["first"] = sp.apply_fixes()
        except Exception as exc:  # noqa: BLE001
            out["first_error"] = exc

    thread = threading.Thread(target=first)
    thread.start()
    try:
        time.sleep(0.25)
        stop = threading.Event()
        stop.set()
        started = time.monotonic()
        second = sp.apply_fixes(stop=stop)
        elapsed = time.monotonic() - started
        assert elapsed < 1.2, f"第二个调用应被已置位的 stop 立刻打断，实际等了 {elapsed:.2f}s"
        assert len(second) == 1 and second[0].ok is False
        assert "收到停止指令" in second[0].detail
    finally:
        holder.release()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert "first_error" not in out
    assert out["first"] and out["first"][0].ok is False


def test_failover_second_caller_with_stop_returns_without_blocking_on_rlock(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = failover_mod._process_lock_path(store)
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    monkeypatch.setattr(failover_mod, "CROSS_PROCESS_LOCK_TIMEOUT", 2.5)
    out: dict = {}

    def first() -> None:
        try:
            out["first"] = failover_mod.restore(store)
        except Exception as exc:  # noqa: BLE001
            out["first_error"] = exc

    thread = threading.Thread(target=first)
    thread.start()
    try:
        time.sleep(0.25)
        stop = threading.Event()
        stop.set()
        started = time.monotonic()
        with pytest.raises(failover_mod.FailoverError) as excinfo:
            failover_mod.restore(store, stop=stop)
        elapsed = time.monotonic() - started
        assert elapsed < 1.2, f"第二个调用应被已置位的 stop 立刻打断，实际等了 {elapsed:.2f}s"
        assert "停止指令" in str(excinfo.value)
    finally:
        holder.release()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert "first_error" not in out
    assert out["first"]["ok"] is True


# ---------- fix-regressions-6：默认停止事件接线入口（生产调用方由整合组传入） ----------


def test_speedup_default_stop_used_when_caller_omits_stop(
    tmp_db, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = sp._tune_lock_path()
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    monkeypatch.setattr(sp, "CROSS_PROCESS_LOCK_TIMEOUT", 2.5)
    stop = threading.Event()
    stop.set()
    try:
        sp.set_default_stop(stop)
        started = time.monotonic()
        results = sp.apply_fixes()
        elapsed = time.monotonic() - started
        assert elapsed < 1.2, f"未显式传 stop 时应使用进程级停止事件，实际等了 {elapsed:.2f}s"
        assert len(results) == 1 and results[0].ok is False
        assert "收到停止指令" in results[0].detail
    finally:
        sp.set_default_stop(None)
        holder.release()
    assert sp._effective_stop(None) is None


def test_failover_default_stop_used_when_caller_omits_stop(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = failover_mod._process_lock_path(store)
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    monkeypatch.setattr(failover_mod, "CROSS_PROCESS_LOCK_TIMEOUT", 2.5)
    stop = threading.Event()
    stop.set()
    try:
        failover_mod.set_default_stop(stop)
        started = time.monotonic()
        with pytest.raises(failover_mod.FailoverError) as excinfo:
            failover_mod.restore(store)
        elapsed = time.monotonic() - started
        assert elapsed < 1.2, f"未显式传 stop 时应使用进程级停止事件，实际等了 {elapsed:.2f}s"
        assert "停止指令" in str(excinfo.value)
    finally:
        failover_mod.set_default_stop(None)
        holder.release()
    assert failover_mod._effective_stop(None) is None
