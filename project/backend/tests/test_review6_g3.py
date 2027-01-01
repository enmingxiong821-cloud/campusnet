"""review6 G3_monitor 回归测试：monitor/quality/speedup/usage 的并发与边界修复。"""

from __future__ import annotations

import threading
import time

from campusnet import monitor as monitor_mod
from campusnet import quality as quality_mod
from campusnet import speedup as sp
from campusnet import usage
from campusnet.lockfile import SingleInstance
from campusnet.monitor import Monitor
from campusnet.portal import LoginResult
from campusnet.probe import ProbeResult
from campusnet.storage import STATE_FAILED, STATE_OFFLINE, Account, Store

# ---------- monitor-concurrency-1/5：DNS 接口记录与回滚清理 ----------


def _win(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")


def test_blocked_static_dns_does_not_record_interface_or_restore_dhcp(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    """静态 DNS 被门禁拦下后不写 tune_dns_interface；restore 不再兜底 source=dhcp。"""
    _win(monkeypatch)
    cmds: list[list[str]] = []

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN201
        cmds.append(args)
        if "show" in args:
            return (0, "静态配置的 DNS 服务器: 10.1.1.1\n 10.1.1.2")
        return (0, "ok")

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["10.1.1.1", "10.1.1.2"]}])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")

    results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    dns_results = [r for r in results if r.key == "dns"]
    assert len(dns_results) == 1 and dns_results[0].ok is False
    assert "静态 DNS" in dns_results[0].detail
    assert sp._load_dns_backup() == {}
    assert Store().get_setting("tune_dns_interface", "") == ""
    assert not any("223.5.5.5" in c for c in cmds)

    # 审查 review9 fix-regressions-1：静态 DNS 门禁拦下时不再写 tune_dns_managed / 空备份表
    # 标记——旧版只留 tune_dns_interface 的存量仍走 restore 的 source=dhcp 迁移兜底。
    Store().set_setting("tune_dns_interface", "以太网")
    assert sp._load_dns_backup() == {}
    assert sp._dns_managed_recorded() is False
    cmds.clear()
    restored = sp.restore_defaults(dns_interface="以太网")
    assert all(r.ok for r in restored)
    ipv4 = [c for c in cmds if c[:3] == ["netsh", "interface", "ipv4"]]
    assert ["netsh", "interface", "ipv4", "set", "dnsservers", "name=以太网", "source=dhcp"] in ipv4


def test_apply_records_interface_only_on_dns_success_and_dry_run_skips(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    _win(monkeypatch)

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN201
        if "show" in args:
            return (0, "通过 DHCP 配置的 DNS 服务器: 10.0.0.2")
        return (0, "ok")

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["10.0.0.2"]}])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")

    sp.apply_fixes(include_dns=True, dry_run=True, dns_servers_to_set=["223.5.5.5"])
    assert Store().get_setting("tune_dns_interface", "") == ""

    results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5", "119.29.29.29"])
    assert all(r.ok for r in results)
    assert Store().get_setting("tune_dns_interface", "") == "以太网"
    assert sp._load_dns_backup() == {"以太网": {"auto": True, "servers": []}}


def test_restore_clears_backup_and_interface_so_second_restore_is_noop(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    """restore 成功后清掉备份条目与 tune_dns_interface；再 restore 不重复改 DNS。"""
    _win(monkeypatch)
    cmds: list[list[str]] = []

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN201
        cmds.append(args)
        if "show" in args:
            return (0, "通过 DHCP 配置的 DNS 服务器: 10.0.0.2")
        return (0, "ok")

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["10.0.0.2"]}])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")

    sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    assert sp._load_dns_backup() == {"以太网": {"auto": True, "servers": []}}
    saved = Store().get_setting("tune_dns_interface", "")
    assert saved == "以太网"

    cmds.clear()
    first = sp.restore_defaults(dns_interface=saved)
    assert all(r.ok for r in first)
    assert any(c[-1] == "source=dhcp" for c in cmds)
    assert sp._load_dns_backup() == {}
    assert Store().get_setting("tune_dns_interface", "") == ""

    cmds.clear()
    second = sp.restore_defaults(dns_interface=saved)
    assert all(r.ok for r in second)
    assert not any(c[:3] == ["netsh", "interface", "ipv4"] for c in cmds)


def test_restore_legacy_interface_only_resets_dhcp_once(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    """旧版本只记了 tune_dns_interface 没有备份表：迁移兜底仍可用，但只生效一次。"""
    _win(monkeypatch)
    cmds: list[list[str]] = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: cmds.append(args) or (0, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))

    sp.restore_defaults(dns_interface="以太网")
    dns_cmds = [c for c in cmds if c[:3] == ["netsh", "interface", "ipv4"]]
    assert dns_cmds == [
        ["netsh", "interface", "ipv4", "set", "dnsservers", "name=以太网", "source=dhcp"]
    ]
    assert Store().get_setting("tune_dns_interface", "") == ""

    cmds.clear()
    sp.restore_defaults(dns_interface="以太网")
    assert [c for c in cmds if c[:3] == ["netsh", "interface", "ipv4"]] == []


def test_restore_failure_keeps_backup_entry_for_retry(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    _win(monkeypatch)

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN201
        if "dnsservers" in args and "show" not in args:
            return (1, "需要管理员权限")
        return (0, "ok")

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    assert sp._save_dns_backup({"以太网": {"auto": True, "servers": []}})
    sp._save_dns_interface("以太网")

    results = sp.restore_defaults(dns_interface="以太网")
    assert any(r.key == "dns" and not r.ok for r in results)
    assert sp._load_dns_backup() == {"以太网": {"auto": True, "servers": []}}
    assert Store().get_setting("tune_dns_interface", "") == "以太网"


# ---------- monitor-concurrency-2：网关不回 ICMP 不把在线判成 0 分「断」 ----------


def _ping_all_lost(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        quality_mod,
        "ping_stats",
        lambda *a, **k: {
            "sent": 4, "received": 0, "loss_pct": 100.0, "avg_ms": None,
            "jitter_ms": None, "min_ms": None, "max_ms": None,
        },
    )


def test_quality_sample_canary_online_despite_ping_all_lost(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    _ping_all_lost(monkeypatch)
    monkeypatch.setattr(quality_mod, "dns_lookup_ms", lambda *a, **k: None)
    monkeypatch.setattr(
        quality_mod.probe_mod,
        "probe_configured",
        lambda url, timeout=2.0, stop=None: ProbeResult(True, "online", "OK", url),
    )

    s = quality_mod.sample(portal_url="")
    assert s.online is True
    assert s.latency_ms is None
    assert s.loss_pct is None, "ping 一个回包都没收到时不是实测丢包"
    assert s.canary_ms is not None
    assert (s.score, s.grade) == quality_mod.score_of(canary_ms=s.canary_ms)
    assert s.score > 0 and s.grade != "断"


def test_quality_sample_offline_with_ping_all_lost_still_zero(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    _ping_all_lost(monkeypatch)
    monkeypatch.setattr(quality_mod, "dns_lookup_ms", lambda *a, **k: None)
    monkeypatch.setattr(
        quality_mod.probe_mod,
        "probe_configured",
        lambda url, timeout=2.0, stop=None: ProbeResult(False, "redirected", "portal", url),
    )
    s = quality_mod.sample(portal_url="")
    assert s.online is False and s.latency_ms is None
    assert s.score == 0 and s.grade == "差"


# ---------- monitor-concurrency-3/4：冷却/每日上限的等待节奏、事件去重与中断文案 ----------


def _offline_probe(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe_configured",
        lambda url, timeout=5.0, insecure=False, stop=None: ProbeResult(
            False, "redirected", "portal", url
        ),
    )


def _new_account(store, name: str = "甲") -> int:  # noqa: ANN001
    return store.add_account(
        Account(name=name, portal_url="http://10.0.0.1/x", username="u", password="p")
    )


def _event_count(store, needle: str) -> int:  # noqa: ANN001
    return sum(needle in e["message"] for e in store.list_events(limit=500))


def test_cooldown_defers_loop_and_dedupes_events(store, monkeypatch) -> None:  # noqa: ANN001
    acc_id = _new_account(store)
    _offline_probe(monkeypatch)
    calls = {"login": 0}

    def fake_login(*a, **k):  # noqa: ANN002, ANN003, ANN201
        calls["login"] += 1
        return LoginResult("failed", "密码错误", terminal=True)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    mon = Monitor(store, interval=30, warmup_seconds=0)
    acc = store.get_account(acc_id)

    first = mon.check_account(acc)
    assert first.state == STATE_FAILED and calls["login"] == 1
    assert _event_count(store, "探活失败") == 1

    second = mon.check_account(acc)
    assert second.deferred is True
    assert second.reason == monitor_mod.OFFLINE_REASON_COOLDOWN
    assert second.state == STATE_OFFLINE and second.attempts == 0
    assert second.defer_seconds > 0
    assert calls["login"] == 1
    cd_events = _event_count(store, "凭据失败冷却中")
    assert cd_events == 1
    assert _event_count(store, "探活失败") == 1, "冷却轮不再每轮刷探活失败"

    third = mon.check_account(acc)
    assert third.deferred is True
    assert _event_count(store, "凭据失败冷却中") == cd_events, "同一档位不重复写冷却事件"
    assert _event_count(store, "探活失败") == 1

    # _loop 把 deferred 当 ok：按常规间隔等待，剩余时间更短时提前醒来
    cold = time.monotonic() - 9999
    assert mon._next_delay(cold, True, second.defer_seconds) == 30.0
    assert mon._next_delay(cold, True, 5.0) == 5.0
    rows = [second.as_dict()]
    assert all(
        r.get("online") or r.get("deferred") or r.get("state") in (monitor_mod.STATE_UNKNOWN, monitor_mod.STATE_PAUSED)
        for r in rows
    )


def test_daily_limit_entry_branch_defers_and_dedupes(store, monkeypatch) -> None:  # noqa: ANN001
    acc_id = _new_account(store)
    store.set_setting("daily_login_limit", 1)
    store.record_login_attempt(acc_id)
    _offline_probe(monkeypatch)
    login_calls: list[int] = []
    monkeypatch.setattr(
        monitor_mod.portal,
        "login",
        lambda *a, **k: login_calls.append(1) or LoginResult("failed", "x"),
    )
    mon = Monitor(store, interval=30, warmup_seconds=0)
    acc = store.get_account(acc_id)

    first = mon.check_account(acc)
    assert first.deferred is True
    assert first.reason == monitor_mod.OFFLINE_REASON_DAILY_LIMIT
    assert first.state == STATE_OFFLINE and first.attempts == 0
    assert "今日登录尝试已达上限" in first.message
    assert login_calls == []
    assert _event_count(store, "探活失败") == 0, "每日上限轮不再每轮刷探活失败"
    assert _event_count(store, "今日登录尝试已达上限") == 1

    second = mon.check_account(acc)
    assert second.deferred is True
    assert _event_count(store, "今日登录尝试已达上限") == 1, "同一档位不重复写上限事件"
    assert mon._next_delay(time.monotonic() - 9999, True, second.defer_seconds) == 30.0


def test_daily_limit_mid_retry_does_not_report_interrupt(store, monkeypatch) -> None:  # noqa: ANN001
    acc_id = _new_account(store)
    store.set_setting("daily_login_limit", 2)
    store.record_login_attempt(acc_id)
    _offline_probe(monkeypatch)
    calls = {"login": 0}

    def fake_login(*a, **k):  # noqa: ANN002, ANN003, ANN201
        calls["login"] += 1
        return LoginResult("failed", "服务器繁忙", terminal=False)

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    monkeypatch.setattr(monitor_mod.time, "sleep", lambda *_a: None)
    mon = Monitor(store, interval=30, warmup_seconds=0)

    outcome = mon.check_account(store.get_account(acc_id))
    assert calls["login"] == 1
    assert outcome.attempts == 1
    assert outcome.state == STATE_OFFLINE
    assert outcome.skipped is False
    assert outcome.deferred is True
    assert outcome.reason == monitor_mod.OFFLINE_REASON_DAILY_LIMIT
    assert "今日登录尝试已达上限" in outcome.message
    assert "停止指令" not in outcome.message

    msgs = [e["message"] for e in store.list_events(limit=100)]
    assert not any("收到停止指令" in m for m in msgs)
    assert not any("未执行登录" in m for m in msgs)
    assert any("今日登录尝试已达上限" in m for m in msgs)


def test_abort_interrupted_event_mentions_attempts_when_login_ran(store) -> None:  # noqa: ANN001
    acc_id = _new_account(store)
    mon = Monitor(store, interval=30)
    acc = store.get_account(acc_id)
    mon._abort_interrupted(acc, time.perf_counter(), attempts=2)  # noqa: SLF001
    msgs = [e["message"] for e in store.list_events(limit=50)]
    assert any("已尝试登录 2 次" in m for m in msgs)
    assert not any("未执行登录" in m for m in msgs)

    mon._abort_interrupted(acc, time.perf_counter(), attempts=0)  # noqa: SLF001
    msgs = [e["message"] for e in store.list_events(limit=50)]
    assert any("未执行登录" in m for m in msgs)


# ---------- monitor-concurrency-6：质量采样跨进程锁与共享 streak ----------


def _low_sample() -> quality_mod.QualitySample:
    return quality_mod.QualitySample(
        score=10, grade="差", latency_ms=100.0, jitter_ms=1.0, loss_pct=0.0,
        dns_ms=8.0, portal_ms=5.0, canary_ms=20.0, online=True, detail="online=True",
    )


def test_quality_sample_uses_cross_process_lock(store, monkeypatch) -> None:  # noqa: ANN001
    _new_account(store)
    monkeypatch.setattr(quality_mod, "sample", lambda **k: _low_sample())
    path = monitor_mod._quality_lock_path(store)  # noqa: SLF001
    assert path is not None and path.name.endswith(".quality.lock")
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        monkeypatch.setattr(monitor_mod, "QUALITY_LOCK_TIMEOUT", 0.1)
        mon = Monitor(store, interval=15)
        out = mon.sample_quality()
        assert out == {"ok": True, "skipped": "busy"}
        assert store.list_quality_samples(limit=10) == []

        stop = threading.Event()
        stop.set()
        started = time.monotonic()
        assert mon.sample_quality(stop=stop) is None
        assert time.monotonic() - started < 1.0
    finally:
        holder.release()
    out = mon.sample_quality()
    assert out is not None and out["score"] == 10


def test_quality_streak_shared_across_monitor_instances(store, monkeypatch) -> None:  # noqa: ANN001
    _new_account(store)
    store.set_setting("quality_alert_after", 2)
    monkeypatch.setattr(quality_mod, "sample", lambda **k: _low_sample())
    mon1 = Monitor(store, interval=15)
    mon2 = Monitor(store, interval=15)

    first = mon1.sample_quality()
    assert first is not None and mon1._quality_low_streak == 1  # noqa: SLF001
    assert [e for e in store.list_events(limit=50) if e.get("stage") == "quality"] == []

    second = mon2.sample_quality()
    assert second is not None
    assert mon2._quality_low_streak == 2  # noqa: SLF001
    alerts = [e for e in store.list_events(limit=50) if e.get("stage") == "quality"]
    assert len(alerts) == 1 and alerts[0]["state"] == "degraded"
    assert alerts[0]["level"] == "warning"

    # 已告警后另一个实例继续低分：不重复告警（共享已告警标志）
    mon1.sample_quality()
    assert len([e for e in store.list_events(limit=50) if e.get("stage") == "quality"]) == 1


# ---------- monitor-concurrency-7：stop 之后读完的块不再计入测速分子 ----------


def test_speedtest_does_not_count_chunk_read_after_stop(monkeypatch) -> None:  # noqa: ANN001
    first_chunk = threading.Event()
    gate = threading.Event()
    clock = {"t": 0.0}
    monkeypatch.setattr(sp.time, "perf_counter", lambda: clock["t"])

    class _Resp:
        def __init__(self) -> None:
            self.n = 0

        def read(self, size: int) -> bytes:
            self.n += 1
            if self.n == 1:
                first_chunk.set()
                return b"x" * sp.SPEEDTEST_CHUNK
            gate.wait(10.0)
            return b"x" * sp.SPEEDTEST_CHUNK

        def __enter__(self):  # noqa: ANN204
            return self

        def __exit__(self, *a):  # noqa: ANN002, ANN204
            return False

    class _Opener:
        def open(self, target, timeout=15.0):  # noqa: ANN001, ANN201
            return _Resp()

    monkeypatch.setattr(sp, "_opener", lambda *a, **k: _Opener())

    def fake_wait(seconds, threads, counts=None):  # noqa: ANN001, ANN201
        assert first_chunk.wait(10.0)
        clock["t"] = 0.5

    monkeypatch.setattr(sp, "_wait_speedtest_seconds", fake_wait)

    def release_gate() -> None:
        time.sleep(0.2)
        gate.set()

    threading.Thread(target=release_gate, daemon=True).start()
    result = sp.speedtest(url="http://x/y", streams=1, seconds=1.0, timeout=2.0)
    assert result["bytes"] == sp.SPEEDTEST_CHUNK
    assert result["seconds"] == 0.5
    assert result["mbps"] == round(sp.SPEEDTEST_CHUNK * 8 / 0.5 / 1_000_000, 2)


def test_upload_stream_does_not_count_chunk_sent_after_stop() -> None:
    stop = threading.Event()
    counts = [0]

    class _Conn:
        def putrequest(self, *a, **k):  # noqa: ANN002, ANN003
            return None

        def putheader(self, *a, **k):  # noqa: ANN002, ANN003
            return None

        def endheaders(self) -> None:
            return None

        def send(self, data: bytes) -> None:
            stop.set()  # 阻塞在 send 期间收到停止：这一块还没入账

        def close(self) -> None:
            return None

    import campusnet.speedup as sp_mod

    original = sp_mod._upload_connection
    sp_mod._upload_connection = lambda url, timeout, source_ip="": (_Conn(), "/__up")  # type: ignore[assignment]
    try:
        sp_mod._upload_stream("https://x/__up", stop, 2.0, counts, 0)
    finally:
        sp_mod._upload_connection = original  # type: ignore[assignment]
    assert counts == [0]


# ---------- monitor-concurrency-8/9：bufferbloat 候选超时、stop 传播与 ping 次数 ----------


def test_speedtest_auto_checks_stop_between_candidates(monkeypatch) -> None:  # noqa: ANN001
    ev = threading.Event()
    calls: list[str] = []

    def fake_speedtest(url="", streams=4, seconds=6.0, timeout=15.0, stop=None):  # noqa: ANN001, ANN201
        calls.append(url)
        if stop is not None:
            stop.set()
        return {"ok": False, "mbps": 0.0, "errors": ["blocked"]}

    monkeypatch.setattr(sp, "speedtest", fake_speedtest)
    out = sp.speedtest_auto(urls=["u1", "u2", "u3"], streams=1, seconds=1.0, stop=ev)
    assert calls == ["u1"]
    assert ev.is_set()
    assert out.get("skipped") == "stopped"
    assert out["tried"] == ["u1"]


def test_bufferbloat_stops_background_download_on_join_timeout(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(
        quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": 1.0}
    )
    monkeypatch.setattr(sp, "DEFAULT_SPEEDTEST_TIMEOUT", 0.05)
    monkeypatch.setattr(sp, "BLOAT_JOIN_GRACE", 0.05)
    saw_stop = threading.Event()

    def fake_auto(urls=None, streams=4, seconds=6.0, stop=None):  # noqa: ANN001, ANN201
        if stop is not None:
            stop.wait(3.0)
            if stop.is_set():
                saw_stop.set()
        return {"ok": False, "mbps": 0.0, "errors": ["blocked"]}

    monkeypatch.setattr(sp, "speedtest_auto", fake_auto)
    started = time.monotonic()
    out = sp.bufferbloat(urls=["u1"], streams=1, seconds=0.1)
    assert out["ok"] is False and "超时" in out["error"]
    # tests-quality-1：等待与壁钟上限统一乘 3+，慢机/回环停滞下不再随机红
    assert saw_stop.wait(10.0), "join 超时返回前必须给 worker 发 stop，不留后台下载"
    assert time.monotonic() - started < 6.0
    # worker 收到 stop 后还要退出 _speed_guard 才会释放全局测速锁；不等它收尾，
    # 下一个用例的 worker 会撞上 skipped=busy（CI Linux 3.10 实测偶发 ok=False）。
    assert sp._SPEED_LOCK.acquire(timeout=10.0), "后台 worker 收到 stop 后没有释放测速锁"  # noqa: SLF001
    sp._SPEED_LOCK.release()  # noqa: SLF001


def test_bufferbloat_join_timeout_scales_with_candidates(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(
        quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": 1.0}
    )
    # 时间预算按比例放大，给 CI 慢机留足调度余量（review7 tests-quality-1 再放宽）：
    # 3 候选 × 0.85s = 2.55s（worker 在 bufferbloat 预等 0.2s 后还剩 ~2.35s）；
    # 缩放后的 join = 0.1 + 2.0×3 + 0.1 = 6.2s（余 ~3.8s，原 1.65s 会被 ~3s 回环停滞打穿）；
    # 若退回不按候选数缩放的 seconds + 2.0 + 0.1 = 2.2s，~2.35s 的 worker 仍会被判超时。
    monkeypatch.setattr(sp, "DEFAULT_SPEEDTEST_TIMEOUT", 2.0)
    monkeypatch.setattr(sp, "BLOAT_JOIN_GRACE", 0.1)
    calls: list[int] = []

    def fake_auto(urls=None, streams=4, seconds=6.0, stop=None):  # noqa: ANN001, ANN201
        for i in range(3):
            calls.append(1)
            time.sleep(0.85)
            if i < 2:
                continue
            return {"ok": True, "mbps": 50.0}
        return {"ok": False, "mbps": 0.0, "errors": ["timeout"]}

    monkeypatch.setattr(sp, "speedtest_auto", fake_auto)
    out = sp.bufferbloat(urls=["u1", "u2", "u3"], streams=1, seconds=0.1)
    assert out["ok"] is True and out["speed_mbps"] == 50.0
    assert len(calls) == 3


def test_bufferbloat_loaded_ping_count_fits_download_window(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    counts: list[int] = []

    def fake_ping(host, count=4, timeout_ms=1000):  # noqa: ANN001, ANN201
        counts.append(count)
        return {"avg_ms": 2.0 if len(counts) == 1 else 42.0}

    monkeypatch.setattr(quality_mod, "ping_stats", fake_ping)
    monkeypatch.setattr(
        sp,
        "speedtest_auto",
        lambda urls=None, streams=4, seconds=6.0, stop=None: {"ok": True, "mbps": 100.0},
    )
    out = sp.bufferbloat(seconds=5.0)
    assert out["ok"] is True and out["bloat_ms"] == 40.0
    assert counts == [4, 4], "满载 ping 次数应为 max(2, min(10, int(seconds)-1))"

    counts.clear()
    sp.bufferbloat(seconds=1.0)
    assert counts == [4, 2]


# ---------- monitor-concurrency-11：锁等待感知 stop 与锁路径不可用快速失败 ----------


def test_usage_lock_path_unavailable_fails_fast(store) -> None:  # noqa: ANN001
    path = usage._sample_lock_path(store)  # noqa: SLF001
    assert path is not None
    path.mkdir(parents=True, exist_ok=True)
    try:
        started = time.monotonic()
        out = usage.sample(store)
        assert time.monotonic() - started < 2.0
        assert out.get("ok") is False and out.get("skipped") == "unavailable"
        assert "锁路径不可用" in out.get("error", "")

        started = time.monotonic()
        out2 = usage.sample_enabled(store)
        assert time.monotonic() - started < 2.0
        assert out2.get("skipped") == "unavailable"
    finally:
        path.rmdir()


def test_usage_sample_enabled_aborts_lock_wait_on_stop(store) -> None:  # noqa: ANN001
    path = usage._sample_lock_path(store)  # noqa: SLF001
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        stop = threading.Event()
        stop.set()
        started = time.monotonic()
        out = usage.sample_enabled(store, stop=stop)
        assert time.monotonic() - started < 1.0
        assert out.get("skipped") == "stopped"

        started = time.monotonic()
        out2 = usage.sample(store, stop=stop)
        assert time.monotonic() - started < 1.0
        assert out2.get("skipped") == "stopped"
    finally:
        holder.release()


def test_tune_lock_path_unavailable_fails_fast(tmp_db) -> None:  # noqa: ANN001
    path = sp._tune_lock_path()  # noqa: SLF001
    assert path is not None
    path.mkdir(parents=True, exist_ok=True)
    try:
        started = time.monotonic()
        res = sp.apply_fixes()
        assert time.monotonic() - started < 1.0
        assert len(res) == 1 and res[0].ok is False and "锁路径不可用" in res[0].detail

        started = time.monotonic()
        res2 = sp.restore_defaults()
        assert time.monotonic() - started < 1.0
        assert len(res2) == 1 and res2[0].ok is False and "锁路径不可用" in res2[0].detail
    finally:
        path.rmdir()


def test_tune_lock_wait_aborts_on_stop(tmp_db) -> None:  # noqa: ANN001
    path = sp._tune_lock_path()  # noqa: SLF001
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        stop = threading.Event()
        stop.set()
        started = time.monotonic()
        res = sp.apply_fixes(stop=stop)
        assert time.monotonic() - started < 1.0
        assert len(res) == 1 and res[0].ok is False and "停止指令" in res[0].detail

        res2 = sp.restore_defaults(stop=stop)
        assert len(res2) == 1 and "停止指令" in res2[0].detail
    finally:
        holder.release()


# ---------- monitor-concurrency-12：测速并发互斥（进程内 + 跨进程） ----------


def test_speedtest_rejects_concurrent_calls_as_busy(tmp_db) -> None:  # noqa: ANN001
    assert sp._SPEED_LOCK.acquire(blocking=False)  # noqa: SLF001
    try:
        cases = [
            (sp.speedtest, {"url": "http://127.0.0.1:1/x", "seconds": 1.0}),
            (sp.speedtest_multi, {"urls": ["http://127.0.0.1:1/x"], "seconds": 1.0}),
            (sp.speedtest_upload, {"urls": ["http://127.0.0.1:1/__up"], "seconds": 1.0}),
            (sp.speedtest_squeeze, {"urls": ["http://127.0.0.1:1/x"], "seconds": 1.0}),
        ]
        for fn, kwargs in cases:
            out = fn(**kwargs)
            assert out["ok"] is False and out.get("skipped") == "busy", (fn, out)
            assert sp.speed_records(out) == []
    finally:
        sp._SPEED_LOCK.release()  # noqa: SLF001


def test_bufferbloat_reports_busy_when_speedtest_in_progress(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(
        quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": 1.0}
    )
    assert sp._SPEED_LOCK.acquire(blocking=False)  # noqa: SLF001
    try:
        out = sp.bufferbloat(urls=["http://127.0.0.1:1/x"], seconds=1.0)
    finally:
        sp._SPEED_LOCK.release()  # noqa: SLF001
    assert out["ok"] is False and out.get("skipped") == "busy"


def test_speedtest_uses_cross_process_lock(tmp_db) -> None:  # noqa: ANN001
    path = sp._speed_lock_path()  # noqa: SLF001
    assert path is not None and path.name.endswith(".speed.lock")
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        out = sp.speedtest_multi(urls=["http://127.0.0.1:1/x"], seconds=1.0)
        assert out["ok"] is False and out.get("skipped") == "busy"
    finally:
        holder.release()


# ---------- storage-config-9：bool 脏值退回默认值而不是被换算成 1 ----------


def test_bool_settings_fall_back_to_default(store) -> None:  # noqa: ANN001
    store.set_setting("max_events", True)
    store.set_setting("daily_login_limit", True)
    store.set_setting("quality_alert_after", True)
    assert monitor_mod._keep_setting(store, "max_events", 2000) == 2000  # noqa: SLF001
    assert monitor_mod._int_setting(store, "daily_login_limit", 60) == 60  # noqa: SLF001
    assert monitor_mod._int_setting(store, "quality_alert_after", 3) == 3  # noqa: SLF001
    store.set_setting("daily_login_limit", False)
    assert monitor_mod._int_setting(store, "daily_login_limit", 60) == 60  # noqa: SLF001

    for _ in range(5):
        store.add_event("旧事件", level="info", stage="test")
    mon = Monitor(store, interval=60)
    mon._prune_events()  # noqa: SLF001
    assert len(store.list_events(limit=50)) == 5, "max_events=true 不能把事件裁到只剩 1 条"

    store.set_setting("usage_alert_balance", True)
    store.set_setting("usage_alert_used_gb", True)
    store.set_setting("usage_sample_interval", True)
    assert usage._int_setting(store, "usage_alert_balance", 0) == 0  # noqa: SLF001
    assert usage._int_setting(store, "usage_sample_interval", 1800) == 1800  # noqa: SLF001
    assert usage._float_setting(store, "usage_alert_used_gb", 0.0) == 0.0  # noqa: SLF001
    assert usage.thresholds(store) == {"balance": 0, "used_bytes": 0}
