"""review9 W1_tests_quality 修复回归：真实 wifi._run_netsh 的 stop / 超时 / 异常兜底。

覆盖 tests-quality-1：review8 的 stop 分支（wifi.py:_run_netsh 的 Popen 分片轮询、
stop kill、超时 kill、Popen 异常兜底与返回码判断，以及 probe_ssid /
ensure_campus_wifi 的 stop 提前返回）此前从未被带 stop 的真实实现执行过——
旧用例（test_review8_g3.py）把 _run_netsh 整体 monkeypatch 掉了。

这里直接驱动真实实现，用 [sys.executable, "-c", ...] 当被测子进程：跨平台、
不需要 netsh、不依赖网络与固定端口。
"""

from __future__ import annotations

import subprocess
import sys
import threading
import time
from typing import Any

import pytest
from campusnet import wifi as wifi_mod

_SLEEP = [sys.executable, "-c", "import time; time.sleep(30)"]
_ECHO = [sys.executable, "-c", "print('netsh-ok')"]
_FAIL = [sys.executable, "-c", "import sys; print('boom', file=sys.stderr); sys.exit(3)"]


# ================================================================ tests-quality-1


def test_run_netsh_with_stop_already_set_skips_command() -> None:
    """(a) stop 预先置位：不启动子进程，直接返回「未执行命令」。"""
    stop = threading.Event()
    stop.set()
    started = time.monotonic()
    ok, out = wifi_mod._run_netsh(_SLEEP, timeout=30.0, stop=stop)
    elapsed = time.monotonic() - started
    assert ok is False
    assert out == "收到停止指令，未执行命令"
    assert elapsed < 5.0, f"stop 已置位时不应真的启动命令，实际耗时 {elapsed:.2f}s"


def test_run_netsh_with_stop_kills_running_command_quickly() -> None:
    """(b) 运行中置位 stop：杀掉子进程并返回「已终止命令」，耗时远小于 timeout。"""
    stop = threading.Event()
    timer = threading.Timer(0.2, stop.set)
    timer.daemon = True
    timer.start()
    started = time.monotonic()
    try:
        ok, out = wifi_mod._run_netsh(_SLEEP, timeout=30.0, stop=stop)
    finally:
        timer.cancel()
    elapsed = time.monotonic() - started
    assert ok is False
    assert out == "收到停止指令，已终止命令"
    assert elapsed < 10.0, f"stop 置位后应立即终止子进程，实际耗时 {elapsed:.2f}s（timeout=30）"


def test_run_netsh_with_stop_times_out_and_kills() -> None:
    """(c) timeout 到点：杀掉子进程并返回 TimeoutExpired 说明，不挂住调用方。"""
    stop = threading.Event()
    started = time.monotonic()
    ok, out = wifi_mod._run_netsh(_SLEEP, timeout=0.6, stop=stop)
    elapsed = time.monotonic() - started
    assert ok is False
    assert out.startswith("TimeoutExpired: 命令超过"), out
    assert "0.6" in out, out
    assert elapsed < 12.0, f"超时后应立即收尾，实际耗时 {elapsed:.2f}s"


def test_run_netsh_with_stop_handles_popen_oserror(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """(d) Popen 抛 OSError（命令不存在/权限不足）时被兜底成 (False, 说明)。"""

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("popen failed")

    monkeypatch.setattr(subprocess, "Popen", boom)
    ok, out = wifi_mod._run_netsh(_SLEEP, timeout=5.0, stop=threading.Event())
    assert ok is False
    assert out == "OSError: popen failed"


def test_run_netsh_with_stop_returns_exit_status_and_output() -> None:
    """带 stop 的正常结束路径：返回码决定成功与否，stdout/stderr 合并返回。"""
    ok, out = wifi_mod._run_netsh(_ECHO, timeout=20.0, stop=threading.Event())
    assert ok is True and "netsh-ok" in out
    ok, out = wifi_mod._run_netsh(_FAIL, timeout=20.0, stop=threading.Event())
    assert ok is False and "boom" in out


def test_run_netsh_stop_wrapper_forwards_stop() -> None:
    """_run_netsh_stop 在真实实现接受 stop 时把 stop 透传下去。"""
    stop = threading.Event()
    stop.set()
    assert wifi_mod._run_netsh_stop(_SLEEP, timeout=5.0, stop=stop) == (
        False,
        "收到停止指令，未执行命令",
    )
    assert wifi_mod.connect_to("CAMPUS", stop=stop) == (False, "收到停止指令，未执行命令")


def test_probe_ssid_with_stop_already_set_skips_platform_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """probe_ssid(stop=已置位) 在查平台前就返回，不再发任何系统查询。"""

    def fail_platform() -> str:
        raise AssertionError("stop 已置位时不应再探测平台")

    monkeypatch.setattr(wifi_mod, "_platform", fail_platform)
    stop = threading.Event()
    stop.set()
    probe = wifi_mod.probe_ssid(stop=stop)
    assert probe.status == wifi_mod.SSID_ERROR
    assert probe.ssid == ""
    assert "停止" in probe.detail


def test_ensure_campus_wifi_with_stop_already_set_skips_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ensure_campus_wifi(stop=已置位) 直接放弃身份检查，不再探测 SSID。"""

    def fail_probe(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("stop 已置位时不应再探测 SSID")

    monkeypatch.setattr(wifi_mod, "probe_ssid", fail_probe)
    stop = threading.Event()
    stop.set()
    check = wifi_mod.ensure_campus_wifi(["CAMPUS"], stop=stop)
    assert check.ok is False
    assert check.ssid == ""
    assert "停止" in check.detail


def test_connect_campus_wifi_with_stop_already_set_returns_immediately(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """connect_campus_wifi(stop=已置位) 在发任何 netsh 前就返回。"""

    def fail_probe(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("stop 已置位时不应再探测 SSID")

    monkeypatch.setattr(wifi_mod, "current_ssid", fail_probe)
    stop = threading.Event()
    stop.set()
    check = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=5.0, stop=stop)
    assert check.ok is False
    assert "停止" in check.detail


@pytest.mark.parametrize("stage", ["saved_profiles", "_best_saved_ssid", "connect_to"])
def test_connect_campus_wifi_stops_after_each_system_step(
    stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """connect_campus_wifi 在每一步系统查询/连接后置位 stop 都要立即放弃。"""
    stop = threading.Event()
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda *a, **k: "OtherNet")

    def saved_profiles(*args: Any, **kwargs: Any) -> list[str]:
        if stage == "saved_profiles":
            stop.set()
        return ["CAMPUS"]

    def best(*args: Any, **kwargs: Any) -> str:
        if stage == "_best_saved_ssid":
            stop.set()
        return "CAMPUS"

    def connect(*args: Any, **kwargs: Any) -> tuple[bool, str]:
        if stage == "connect_to":
            stop.set()
        return True, ""

    monkeypatch.setattr(wifi_mod, "saved_profiles", saved_profiles)
    monkeypatch.setattr(wifi_mod, "_best_saved_ssid", best)
    monkeypatch.setattr(wifi_mod, "connect_to", connect)

    check = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=5.0, stop=stop)
    assert check.ok is False
    assert "停止" in check.detail
    assert check.ssid == "OtherNet"
