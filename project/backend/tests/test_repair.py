"""网络修复（repair.py）单元测试：假 runner，不真跑 ipconfig/netsh。"""

from __future__ import annotations

import pytest
from campusnet import repair


@pytest.fixture(autouse=True)
def _pretend_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """测试在 Linux CI 上也跑：repair.run 的平台判断钉成 Windows。"""
    monkeypatch.setattr(repair.os, "name", "nt")


def test_plan_steps_defaults_and_flags() -> None:
    default = repair.plan_steps()
    assert [s["key"] for s in default] == ["flush_dns", "arp_cache"]
    assert default[0]["args"] == ["ipconfig", "/flushdns"]
    assert default[0]["command"] == "ipconfig /flushdns"
    assert all(s["needs_admin"] for s in default)
    assert all(s["reboot"] is False for s in default)

    with_renew = repair.plan_steps(renew=True)
    assert [s["key"] for s in with_renew] == ["flush_dns", "arp_cache", "renew_dhcp"]
    assert repair.plan_steps(all_=True) == with_renew

    with_reset = repair.plan_steps(reset=True)
    assert [s["key"] for s in with_reset] == ["flush_dns", "arp_cache", "winsock_reset", "tcpip_reset"]
    reboots = {s["key"]: s["reboot"] for s in with_reset}
    assert reboots == {"flush_dns": False, "arp_cache": False, "winsock_reset": True, "tcpip_reset": True}
    assert with_reset[-2]["args"] == ["netsh", "winsock", "reset"]
    assert with_reset[-1]["args"] == ["netsh", "int", "ip", "reset"]

    assert [s["key"] for s in repair.plan_steps(all_=True, reset=True)] == [
        "flush_dns", "arp_cache", "renew_dhcp", "winsock_reset", "tcpip_reset",
    ]


def test_run_invokes_runner_per_step_and_truncates_detail() -> None:
    calls: list[list[str]] = []

    def fake_runner(args):  # noqa: ANN001, ANN201
        calls.append(args)
        if args[0] == "ipconfig":
            return True, "已成功刷新 DNS 解析缓存。"
        return False, "x" * 500

    results = repair.run(all_=True, runner=fake_runner)
    assert calls == [["ipconfig", "/flushdns"], ["netsh", "interface", "ip", "delete", "arpcache"], ["ipconfig", "/renew"]]
    assert [r["ok"] for r in results] == [True, False, True]
    assert results[0]["detail"] == "已成功刷新 DNS 解析缓存。"
    assert len(results[1]["detail"]) == 300 and results[1]["command"] == "netsh interface ip delete arpcache"
    assert all(r["key"] and r["name"] for r in results)


def test_run_dry_run_does_not_call_runner() -> None:
    def boom(args):  # noqa: ANN001, ANN202
        raise AssertionError("dry_run 不该真执行命令")

    results = repair.run(reset=True, dry_run=True, runner=boom)
    assert [r["key"] for r in results] == ["flush_dns", "arp_cache", "winsock_reset", "tcpip_reset"]
    assert all(r["ok"] and r["detail"] == "dry-run" for r in results)


def test_run_non_windows_returns_platform_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(repair.os, "name", "posix")
    results = repair.run()
    assert len(results) == 1 and results[0]["key"] == "platform" and results[0]["ok"] is False
    assert "Windows" in results[0]["detail"]

    # dry-run 在非 Windows 上照样能列出计划
    planned = repair.run(dry_run=True)
    assert [r["key"] for r in planned] == ["flush_dns", "arp_cache"] and all(r["ok"] for r in planned)


def test_run_real_runner_reports_command_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(args, timeout=repair.STEP_TIMEOUT):  # noqa: ANN001, ANN201
        seen.append(args)
        return False, "请求的操作需要提升。"

    monkeypatch.setattr(repair, "_run", fake_run)
    results = repair.run()
    assert seen == [["ipconfig", "/flushdns"], ["netsh", "interface", "ip", "delete", "arpcache"]]
    assert all(r["ok"] is False and "需要提升" in r["detail"] for r in results)
