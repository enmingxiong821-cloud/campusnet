"""网络质量采样：解析、打分、回退、汇总与存储。"""

from __future__ import annotations

import subprocess
from datetime import datetime, timedelta

import pytest
from campusnet import quality as quality_mod
from campusnet.monitor import Monitor
from campusnet.probe import ProbeResult
from campusnet.storage import Account


class _Proc:
    def __init__(self, stdout: bytes = b"", stderr: bytes = b"", returncode: int = 0) -> None:
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


# ---------------------------------------------------------------- ping 解析


def test_ping_command_windows_vs_posix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Windows")
    assert quality_mod.ping_command("1.2.3.4", 2, 500) == [
        "ping", "-n", "2", "-w", "500", "1.2.3.4"
    ]
    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Linux")
    cmd = quality_mod.ping_command("1.2.3.4", 2, 500)
    assert cmd[0] == "ping" and "-c" in cmd and cmd[cmd.index("-c") + 1] == "2"
    assert "-W" in cmd and cmd[cmd.index("-W") + 1] == "1"
    # macOS 的 -W 是毫秒：500ms 必须传 500，不能按秒折算成 1
    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Darwin")
    cmd = quality_mod.ping_command("1.2.3.4", 2, 500)
    assert cmd[cmd.index("-W") + 1] == "500"


def test_ping_stats_parses_chinese_windows_output(monkeypatch: pytest.MonkeyPatch) -> None:
    text = (
        "正在 Ping 192.168.1.1 具有 32 字节的数据:\r\n"
        "来自 192.168.1.1 的回复: 字节=32 时间=10ms TTL=64\r\n"
        "来自 192.168.1.1 的回复: 字节=32 时间<1ms TTL=64\r\n"
        "来自 192.168.1.1 的回复: 字节=32 时间=14ms TTL=64\r\n"
        "来自 192.168.1.1 的回复: 字节=32 时间=12ms TTL=64\r\n"
    ).encode("gbk")
    monkeypatch.setattr(quality_mod.subprocess, "run", lambda *a, **k: _Proc(text))
    stats = quality_mod.ping_stats("192.168.1.1", count=4)
    assert stats is not None
    assert stats["sent"] == 4 and stats["received"] == 4 and stats["loss_pct"] == 0.0
    # <1ms 按 0.5 计：(10+0.5+14+12)/4 = 9.125 → 9.12 左右
    assert stats["avg_ms"] == pytest.approx(9.13, abs=0.02)
    assert stats["min_ms"] == 0.5 and stats["max_ms"] == 14.0
    assert stats["jitter_ms"] is not None and stats["jitter_ms"] > 0


def test_ping_stats_parses_english_output(monkeypatch: pytest.MonkeyPatch) -> None:
    text = b"64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=21.5 ms\n"
    monkeypatch.setattr(quality_mod.subprocess, "run", lambda *a, **k: _Proc(text))
    stats = quality_mod.ping_stats("8.8.8.8", count=2)
    assert stats is not None
    assert stats["sent"] == 2 and stats["received"] == 1 and stats["loss_pct"] == 50.0
    assert stats["avg_ms"] == 21.5


def test_ping_stats_all_lost(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        quality_mod.subprocess, "run", lambda *a, **k: _Proc(b"Request timed out.\n")
    )
    stats = quality_mod.ping_stats("10.0.0.1", count=3)
    assert stats == {
        "sent": 3,
        "received": 0,
        "loss_pct": 100.0,
        "avg_ms": None,
        "jitter_ms": None,
        "min_ms": None,
        "max_ms": None,
    }


def test_ping_stats_command_failure_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise OSError("no ping")

    monkeypatch.setattr(quality_mod.subprocess, "run", boom)
    assert quality_mod.ping_stats("10.0.0.1") is None
    assert quality_mod.ping_stats("") is None


def test_decode_falls_back_to_gb18030() -> None:
    raw = "时间=12ms".encode("gb18030")
    assert "时间" in quality_mod._decode(raw)


# ---------------------------------------------------------------- TCP / DNS / 网关


def test_tcp_connect_ms_average_and_jitter(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Conn:
        def __enter__(self):  # noqa: ANN204
            return self

        def __exit__(self, *a):  # noqa: ANN002, ANN204
            return False

    times = iter([0.0, 0.010, 1.0, 1.030])
    monkeypatch.setattr(quality_mod.time, "perf_counter", lambda: next(times))
    monkeypatch.setattr(quality_mod.socket, "create_connection", lambda *a, **k: _Conn())
    out = quality_mod.tcp_connect_ms("10.0.0.1", 80, attempts=2)
    assert out is not None
    assert out["loss_pct"] == 0.0
    assert out["avg_ms"] == 20.0
    assert out["jitter_ms"] == 20.0
    assert quality_mod.tcp_connect_ms("", 80) is None


def test_tcp_connect_ms_all_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*a, **k):  # noqa: ANN002, ANN003
        raise OSError("refused")

    monkeypatch.setattr(quality_mod.socket, "create_connection", fail)
    out = quality_mod.tcp_connect_ms("10.0.0.1", 80, attempts=3)
    assert out == {"sent": 3, "loss_pct": 100.0, "avg_ms": None, "jitter_ms": None}


def test_dns_lookup_ms_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quality_mod.socket, "getaddrinfo", lambda *a, **k: [])
    ticks = iter([0.0, 0.012])
    monkeypatch.setattr(quality_mod.time, "perf_counter", lambda: next(ticks))
    assert quality_mod.dns_lookup_ms() == pytest.approx(12.0, abs=0.5)

    def fail(*a, **k):  # noqa: ANN002, ANN003
        raise OSError("dns down")

    monkeypatch.setattr(quality_mod.socket, "getaddrinfo", fail)
    monkeypatch.setattr(quality_mod.time, "perf_counter", lambda: 0.0)
    assert quality_mod.dns_lookup_ms() is None
    assert quality_mod.dns_lookup_ms("") is None


def test_default_gateway_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    text = (
        "以太网适配器 以太网:\r\n"
        "   默认网关. . . . . . . . . . . . . : 192.168.1.1\r\n"
    ).encode("gbk")
    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(quality_mod.subprocess, "run", lambda *a, **k: _Proc(text))
    assert quality_mod.default_gateway() == "192.168.1.1"


def test_default_gateway_skips_tun_fake_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    # ipconfig 里 FlClash TUN 排在物理网卡前面：不能把 198.18.0.2 当默认网关
    text = (
        "未知适配器 FlClash:\r\n"
        "   IPv4 地址 . . . . . . . . . . . . : 198.18.0.1\r\n"
        "   默认网关. . . . . . . . . . . . . : 198.18.0.2\r\n"
        "以太网适配器 以太网:\r\n"
        "   IPv4 地址 . . . . . . . . . . . . : 10.128.228.108\r\n"
        "   默认网关. . . . . . . . . . . . . : 10.128.0.1\r\n"
    ).encode("gbk")
    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(quality_mod.subprocess, "run", lambda *a, **k: _Proc(text))
    assert quality_mod.default_gateway() == "10.128.0.1"


def test_default_gateway_skips_virtual_adapter_then_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    text = (
        "以太网适配器 vEthernet (Default Switch):\r\n"
        "   默认网关. . . . . . . . . . . . . : 172.19.96.1\r\n"
        "无线局域网适配器 WLAN:\r\n"
        "   默认网关. . . . . . . . . . . . . : 10.110.0.1\r\n"
    ).encode("gbk")
    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(quality_mod.subprocess, "run", lambda *a, **k: _Proc(text))
    assert quality_mod.default_gateway() == "10.110.0.1"

    # 只有 TUN 一块虚拟网卡：退回第一个匹配（旧行为），返回非空而不是空串
    only_tun = (
        "未知适配器 FlClash:\r\n"
        "   默认网关. . . . . . . . . . . . . : 198.18.0.2\r\n"
    ).encode("gbk")
    monkeypatch.setattr(quality_mod.subprocess, "run", lambda *a, **k: _Proc(only_tun))
    assert quality_mod.default_gateway() == "198.18.0.2"


def test_default_gateway_darwin_and_linux(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(
        quality_mod.subprocess, "run", lambda *a, **k: _Proc(b"gateway: 10.1.1.1\n")
    )
    assert quality_mod.default_gateway() == "10.1.1.1"

    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        quality_mod.subprocess, "run",
        lambda *a, **k: _Proc(b"default via 172.16.0.1 dev eth0 proto dhcp\n"),
    )
    assert quality_mod.default_gateway() == "172.16.0.1"


def test_default_gateway_error_returns_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise subprocess.TimeoutExpired("ipconfig", 10)

    monkeypatch.setattr(quality_mod.platform, "system", lambda: "Windows")
    monkeypatch.setattr(quality_mod.subprocess, "run", boom)
    assert quality_mod.default_gateway() == ""


def test_ping_stats_passes_creationflags(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 ops-platform-3：ping 子进程要带 CREATE_NO_WINDOW（仅 Windows）。"""
    import os

    seen: dict = {}

    def fake(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen.update(kwargs)
        return _Proc(b"")

    monkeypatch.setattr(quality_mod.subprocess, "run", fake)

    quality_mod.ping_stats("192.168.1.1", count=1)
    expected = 0x08000000 if os.name == "nt" else 0
    assert seen.get("creationflags") == expected


def test_default_gateway_passes_creationflags(monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    expected = 0x08000000 if os.name == "nt" else 0
    for system in ("Windows", "Darwin", "Linux"):
        seen: dict = {}

        def fake(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
            seen.update(kwargs)
            return _Proc(b"")

        monkeypatch.setattr(quality_mod.platform, "system", lambda s=system: s)
        monkeypatch.setattr(quality_mod.subprocess, "run", fake)
        quality_mod.default_gateway()
        assert seen.get("creationflags") == expected, system


@pytest.mark.parametrize(
    "url,expected",
    [
        ("http://10.0.0.1/eportal", 80),
        ("https://portal.example.edu/login", 443),
        ("http://10.0.0.1:8080/", 8080),
        ("", 80),
    ],
)
def test_portal_port(url: str, expected: int) -> None:
    assert quality_mod.portal_port(url) == expected


# ---------------------------------------------------------------- 打分与汇总


def test_score_of_perfect_and_grade_boundaries() -> None:
    assert quality_mod.score_of() == (100, "优")
    assert quality_mod.score_of(latency_ms=10, jitter_ms=3, loss_pct=0, dns_ms=20, portal_ms=30) == (100, "优")
    # 延迟 20ms：扣 (20-10)*1.5 = 15 → 85 仍是优
    assert quality_mod.score_of(latency_ms=20) == (85, "优")
    # 延迟 30ms：扣 30 → 70 良
    assert quality_mod.score_of(latency_ms=30) == (70, "良")
    # 延迟 150ms：扣到上限 30 → 70
    assert quality_mod.score_of(latency_ms=150) == (70, "良")


def test_score_of_loss_and_caps() -> None:
    assert quality_mod.score_of(loss_pct=100) == (0, "断")
    assert quality_mod.score_of(loss_pct=10) == (94, "优")
    assert quality_mod.score_of(loss_pct=50) == (70, "良")
    # 丢包 99%：扣 min(60, 59.4) → 40.6 → 41 差
    assert quality_mod.score_of(loss_pct=99) == (41, "差")
    # 抖动 10ms：扣 min(15, (10-3)*3) = 15 → 85 优；再大也封顶 15
    assert quality_mod.score_of(jitter_ms=10) == (85, "优")
    assert quality_mod.score_of(jitter_ms=100) == (85, "优")
    # DNS 100ms：扣上限 10 → 90
    assert quality_mod.score_of(dns_ms=100) == (90, "优")
    # 门户 100ms：扣上限 10 → 90
    assert quality_mod.score_of(portal_ms=100) == (90, "优")


def test_score_of_never_below_zero() -> None:
    score, grade = quality_mod.score_of(
        latency_ms=500, jitter_ms=100, loss_pct=99, dns_ms=500, portal_ms=500
    )
    assert score == 0 and grade == "差"


def test_summarize_empty() -> None:
    out = quality_mod.summarize([])
    assert out["count"] == 0 and out["avg_score"] is None and out["worst_grade"] is None


def test_summarize_mixed_samples() -> None:
    samples = [
        {"score": 90, "grade": "优", "latency_ms": 10.0, "loss_pct": 0.0, "dns_ms": 10.0, "online": True},
        {"score": 40, "grade": "差", "latency_ms": 30.0, "loss_pct": 20.0, "dns_ms": None, "online": False},
        {"score": 70, "grade": "良", "latency_ms": None, "loss_pct": None, "dns_ms": 30.0, "online": None},
    ]
    out = quality_mod.summarize(samples)
    assert out["count"] == 3
    assert out["avg_score"] == pytest.approx(66.7, abs=0.05)
    assert out["min_score"] == 40
    assert out["worst_grade"] == "差"
    assert out["avg_latency_ms"] == 20.0
    assert out["avg_loss_pct"] == 10.0
    assert out["avg_dns_ms"] == 20.0
    assert out["online_pct"] == 50.0


# ---------------------------------------------------------------- sample 回退链


def _patch_ping(monkeypatch: pytest.MonkeyPatch, stats: dict | None) -> None:
    monkeypatch.setattr(quality_mod, "ping_stats", lambda *a, **k: stats)


def test_sample_uses_gateway_ping(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "192.168.1.1")
    _patch_ping(monkeypatch, {"sent": 4, "received": 4, "loss_pct": 0.0, "avg_ms": 8.0,
                              "jitter_ms": 1.0, "min_ms": 7.0, "max_ms": 9.0})
    monkeypatch.setattr(quality_mod, "tcp_connect_ms", lambda *a, **k: {"avg_ms": 5.0, "loss_pct": 0.0})
    monkeypatch.setattr(quality_mod, "dns_lookup_ms", lambda *a, **k: 12.0)
    monkeypatch.setattr(
        quality_mod.probe_mod, "probe",
        lambda url, timeout=2.0, insecure=False: ProbeResult(True, "online", "OK", url),
    )
    s = quality_mod.sample(portal_url="http://10.0.0.1/eportal")
    assert s.online is True
    assert s.latency_ms == 8.0 and s.loss_pct == 0.0
    assert s.portal_ms == 5.0 and s.dns_ms == 12.0
    assert "gateway=192.168.1.1" in s.detail and "online=True" in s.detail
    assert s.score >= 90 and s.grade == "优"


def test_sample_falls_back_to_portal_tcp_then_canary(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_ping(monkeypatch, None)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "")
    monkeypatch.setattr(quality_mod, "tcp_connect_ms", lambda *a, **k: {"avg_ms": 25.0, "loss_pct": 0.0})
    monkeypatch.setattr(quality_mod, "dns_lookup_ms", lambda *a, **k: None)
    monkeypatch.setattr(
        quality_mod.probe_mod, "probe",
        lambda url, timeout=2.0, insecure=False: ProbeResult(False, "redirected", "", url),
    )
    s = quality_mod.sample(portal_url="http://10.0.0.1/")
    assert s.latency_ms == 25.0 and s.jitter_ms is None and s.loss_pct == 0.0
    assert s.detail.startswith("online=False")

    # 没有网关、没有门户：拿不到延迟，但外网探针通 → 用探针耗时顶上
    monkeypatch.setattr(quality_mod, "tcp_connect_ms", lambda *a, **k: None)
    monkeypatch.setattr(
        quality_mod.probe_mod, "probe",
        lambda url, timeout=2.0, insecure=False: ProbeResult(True, "online", "OK", url),
    )
    s2 = quality_mod.sample(portal_url="")
    assert s2.online is True and s2.latency_ms is None and s2.canary_ms is not None
    # 只有 HTTP 探针样本时，分数按 canary 曲线算，不按 ICMP 曲线扣
    only_canary_score, _ = quality_mod.score_of(canary_ms=s2.canary_ms)
    assert s2.score == only_canary_score


def test_sample_skips_all_steps_when_stop_already_set(monkeypatch: pytest.MonkeyPatch) -> None:
    """stop 已置位时不再发起 ping / DNS / HTTP 探针：后台停止不该被采样拖住。"""
    import threading

    stop = threading.Event()
    stop.set()
    called: list[str] = []
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: called.append("gw") or "10.0.0.1")
    monkeypatch.setattr(quality_mod, "dns_lookup_ms", lambda: called.append("dns") or 1.0)
    monkeypatch.setattr(quality_mod, "ping_stats", lambda *a, **k: called.append("ping"))
    monkeypatch.setattr(quality_mod.probe_mod, "probe", lambda *a, **k: called.append("probe"))

    s = quality_mod.sample(stop=stop)

    assert called == []
    assert s.online is False and s.canary_ms is None
    assert "probe=stopped" in s.detail


def test_monitor_skips_storing_stopped_sample(store, monkeypatch: pytest.MonkeyPatch) -> None:
    """stop 已置位时打断的采样不能入库 / 推进告警计数（审查 P2）。"""
    import threading

    stop = threading.Event()
    stop.set()
    mon = Monitor(store, interval=10)

    result = mon.sample_quality(stop=stop)

    assert result is None
    assert store.list_quality_samples(limit=10) == []
    assert mon.last_quality is None


def test_sample_probe_exception_is_contained(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "")
    _patch_ping(monkeypatch, None)
    monkeypatch.setattr(quality_mod, "tcp_connect_ms", lambda *a, **k: None)
    monkeypatch.setattr(quality_mod, "dns_lookup_ms", lambda *a, **k: None)

    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise RuntimeError("probe crashed")

    monkeypatch.setattr(quality_mod.probe_mod, "probe", boom)
    s = quality_mod.sample()
    assert s.online is False and s.latency_ms is None
    assert s.score == 0 and s.grade == "差"
    assert "error:RuntimeError" in s.detail


# ---------------------------------------------------------------- 存储


def _row(score: int = 80, grade: str = "良", online: bool | None = True, **extra) -> dict:
    base = {
        "score": score, "grade": grade, "latency_ms": 12.0, "jitter_ms": 1.0,
        "loss_pct": 0.0, "dns_ms": 10.0, "portal_ms": 8.0, "canary_ms": 30.0,
        "online": online, "detail": "d",
    }
    base.update(extra)
    return base


def test_storage_quality_roundtrip(store, tmp_db) -> None:  # noqa: ANN001
    first = store.add_quality_sample(_row(60, "一般", online=False))
    second = store.add_quality_sample(_row(95, "优", online=True))
    assert second > first > 0
    rows = store.list_quality_samples(limit=10)
    assert [r["id"] for r in rows] == [second, first]
    assert rows[0]["online"] is True and rows[1]["online"] is False
    assert store.list_quality_samples(limit=1)[0]["id"] == second

    none_online = store.add_quality_sample(_row(85, "优", online=None))
    latest = store.list_quality_samples(limit=1)[0]
    assert latest["id"] == none_online and latest["online"] is None

    summary = store.quality_summary(minutes=60)
    assert summary["count"] == 3 and summary["min_score"] == 60

    # 把一条改成很久以前：minutes 窗口把它筛掉
    old_ts = (datetime.now() - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M:%S")
    with store._connection() as conn:  # noqa: SLF001
        conn.execute("UPDATE quality_samples SET ts = ? WHERE id = ?", (old_ts, first))
    recent = store.list_quality_samples(minutes=60)
    assert first not in [r["id"] for r in recent]
    assert len(recent) == 2


def test_storage_prune_quality_samples(store) -> None:  # noqa: ANN001
    ids = [store.add_quality_sample(_row(70 + i, "良")) for i in range(5)]
    removed = store.prune_quality_samples(keep=2)
    assert removed == 3
    left = [r["id"] for r in store.list_quality_samples(limit=10)]
    assert left == [ids[4], ids[3]]


# ---------------------------------------------------------------- Monitor 接入


def _fake_quality_sample(score: int = 90, grade: str = "优") -> quality_mod.QualitySample:
    return quality_mod.QualitySample(
        score=score, grade=grade, latency_ms=10.0, jitter_ms=1.0, loss_pct=0.0,
        dns_ms=8.0, portal_ms=5.0, canary_ms=20.0, online=True, detail="online=True",
    )


def test_maybe_sample_quality_throttles_and_respects_switch(store, monkeypatch) -> None:  # noqa: ANN001
    # 审查 P3-22：后台质量采样要求至少有一个启用账号（空配置不采样）。
    store.add_account(
        Account(name="甲", portal_url="http://10.0.0.1/x", username="u", password="p")
    )
    mon = Monitor(store, interval=15)
    calls: list[int] = []
    monkeypatch.setattr(mon, "sample_quality", lambda stop=None: calls.append(1) or None)

    now = [1000.0]
    monkeypatch.setattr(monitor_mod_time(), "monotonic", lambda: now[0])
    mon._maybe_sample_quality()  # noqa: SLF001 - 首轮立即采
    assert len(calls) == 1
    now[0] += 30
    mon._maybe_sample_quality()  # noqa: SLF001 - 默认间隔 60 秒，未到
    assert len(calls) == 1
    now[0] += 31
    mon._maybe_sample_quality()  # noqa: SLF001
    assert len(calls) == 2

    store.set_setting("quality_enabled", False)
    now[0] += 1000
    mon._maybe_sample_quality()  # noqa: SLF001
    assert len(calls) == 2


def test_maybe_sample_quality_skipped_without_enabled_accounts(store, monkeypatch) -> None:  # noqa: ANN001
    """审查 P3-22：没有启用账号时后台不再定时采样（手动 sample_quality 不受限）。"""
    mon = Monitor(store, interval=15)
    calls: list[int] = []
    monkeypatch.setattr(mon, "sample_quality", lambda stop=None: calls.append(1) or None)

    mon._maybe_sample_quality()  # noqa: SLF001
    assert calls == []

    store.add_account(
        Account(
            name="停用",
            portal_url="http://10.0.0.1/x",
            username="u",
            password="p",
            enabled=False,
        )
    )
    mon._maybe_sample_quality()  # noqa: SLF001
    assert calls == []


def monitor_mod_time():
    from campusnet import monitor as monitor_mod

    return monitor_mod.time


def test_sample_quality_stores_and_alerts(store, account, monkeypatch) -> None:  # noqa: ANN001
    from campusnet import notify as notify_mod
    from campusnet import quality as quality_mod

    store.add_account(account)
    mon = Monitor(store, interval=15)
    events: list[tuple[str, str]] = []

    class _Notifier:
        def send_event(self, category, text, state=""):  # noqa: ANN001, ANN201
            events.append((category, state))
            return True

    monkeypatch.setattr(notify_mod, "refresh", lambda notifier, st: _Notifier())
    monkeypatch.setattr(mon, "_send_quality_notify", lambda text, state: events.append(("quality", state)))

    score = [30]
    seen: list[dict] = []

    def fake_sample(portal_url="", canary_url="", **k):  # noqa: ANN001, ANN003, ANN201
        seen.append({"portal_url": portal_url, "canary_url": canary_url})
        return _fake_quality_sample(score[0], "差" if score[0] < 50 else "优")

    monkeypatch.setattr(quality_mod, "sample", fake_sample)

    first = mon.sample_quality()
    assert first is not None and first["score"] == 30
    assert seen[-1]["portal_url"] == account.portal_url
    assert seen[-1]["canary_url"] == account.probe_url
    assert mon.last_quality == first
    assert len(store.list_quality_samples()) == 1

    # 连续低于阈值 3 次才告警
    mon.sample_quality()
    assert not [e for e in store.list_events(limit=50) if e.get("stage") == "quality"]
    mon.sample_quality()
    alerts = [e for e in store.list_events(limit=50) if e.get("stage") == "quality"]
    assert len(alerts) == 1 and alerts[0]["state"] == "degraded"
    assert alerts[0]["level"] == "warning"
    assert ("quality", "degraded") in events

    # 第 4 次仍然低分：不重复告警
    mon.sample_quality()
    alerts = [e for e in store.list_events(limit=50) if e.get("stage") == "quality"]
    assert len(alerts) == 1

    # 恢复：写一条 info 事件并通知
    score[0] = 92
    mon.sample_quality()
    quality_events = [e for e in store.list_events(limit=50) if e.get("stage") == "quality"]
    assert len(quality_events) == 2
    recovered = [e for e in quality_events if e["state"] == "online"]
    assert recovered and recovered[0]["level"] == "info"
    assert ("quality", "online") in events

    # 恢复后再掉到低分：重新计数，满 3 次再告警
    score[0] = 10
    mon.sample_quality()
    mon.sample_quality()
    assert len([e for e in store.list_events(limit=50) if e.get("stage") == "quality"]) == 2
    mon.sample_quality()
    assert len([e for e in store.list_events(limit=50) if e.get("stage") == "quality"]) == 3


def test_sample_quality_multi_target_probe_reaches_second_target(
    store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """多目标 probe_url 的质量采样不能再落到单 URL 的 probe()（monitor-concurrency-4）。"""
    from campusnet import quality as quality_mod

    account = Account(
        name="多目标",
        portal_url="http://10.0.0.1/eportal/",
        probe_url="http://127.0.0.1:1/blocked http://127.0.0.1:2/ok",
        username="u",
        password="p",
    )
    store.add_account(account)
    mon = Monitor(store, interval=15)
    seen: list[str] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        seen.append(url)
        online = url.endswith("/ok")
        return ProbeResult(online, "online" if online else "unreachable", "", url)

    monkeypatch.setattr(quality_mod.probe_mod, "probe", fake_probe)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "")
    monkeypatch.setattr(quality_mod, "tcp_connect_ms", lambda *a, **k: None)
    monkeypatch.setattr(quality_mod, "ping_stats", lambda *a, **k: None)
    monkeypatch.setattr(quality_mod, "dns_lookup_ms", lambda *a, **k: None)

    out = mon.sample_quality()

    assert out is not None
    assert out["online"] is True
    assert "probe=online" in out["detail"]
    assert seen == ["http://127.0.0.1:1/blocked", "http://127.0.0.1:2/ok"]


def test_sample_quality_without_accounts_uses_default_canary(store, monkeypatch) -> None:  # noqa: ANN001
    from campusnet import quality as quality_mod

    mon = Monitor(store, interval=15)
    seen: list[dict] = []

    def fake_sample(**kwargs):  # noqa: ANN003, ANN201
        seen.append(kwargs)
        return _fake_quality_sample()

    monkeypatch.setattr(quality_mod, "sample", fake_sample)
    out = mon.sample_quality()
    assert out is not None and out["score"] == 90
    assert seen[-1]["portal_url"] == ""
    assert seen[-1]["canary_url"] == quality_mod.DEFAULT_CANARY


def test_sample_quality_exception_writes_event(store, monkeypatch) -> None:  # noqa: ANN001
    from campusnet import quality as quality_mod

    mon = Monitor(store, interval=15)

    def boom(**kwargs):  # noqa: ANN003
        raise RuntimeError("sample exploded")

    monkeypatch.setattr(quality_mod, "sample", boom)
    assert mon.sample_quality() is None
    errs = [e for e in store.list_events(limit=20) if e.get("stage") == "quality"]
    assert len(errs) == 1 and errs[0]["level"] == "error"
    assert "sample exploded" in errs[0]["message"]


def test_status_exposes_last_quality(store) -> None:  # noqa: ANN001
    mon = Monitor(store, interval=15)
    assert mon.status()["last_quality"] is None
    mon.last_quality = _fake_quality_sample().as_dict()
    assert mon.status()["last_quality"]["score"] == 90
