"""网络修复：清 DNS/ARP 缓存、重取 DHCP 租约，必要时重置 Winsock 与 TCP/IP 栈。

校园网「连不上」常常不是账号的问题，而是本机网络栈状态脏了：DNS 缓存过期、
ARP 里留着换网前的旧表项、DHCP 租约卡住、装过 VPN/LSP 之后 Winsock 被改坏。
这里把常见修复动作按「由轻到重」排成几步，每步独立、可单跑：

- `flush_dns`（`ipconfig /flushdns`）                 清空 DNS 缓存
- `arp_cache`（`netsh interface ip delete arpcache`） 清空 ARP 缓存
- `renew_dhcp`（`ipconfig /renew`）                   重新获取 DHCP 租约（会短暂断网）
- `winsock_reset`（`netsh winsock reset`）            重置 Winsock 目录（重启后生效）
- `tcpip_reset`（`netsh int ip reset`）               重置 TCP/IP 栈（重启后生效）

实测 Windows 11 上这几条都要管理员权限（非管理员 `ipconfig /flushdns` 也回
「请求的操作需要提升」），所以 CLI 侧非管理员会自动弹 UAC 重跑（`--no-elevate` 可关）。
"""

from __future__ import annotations

import os
import subprocess
from typing import Any, Callable

from .charset import decode_bytes

CREATE_NO_WINDOW = 0x08000000
STEP_TIMEOUT = 30.0
# 每次 CLI 进程内只读一次：Windows 上这几条命令对管理员的要求是系统定的，不随参数变。

# (key, 显示名, 命令, 需要管理员, 需要重启)
_STEPS: tuple[tuple[str, str, tuple[str, ...], bool, bool], ...] = (
    ("flush_dns", "清空 DNS 缓存（ipconfig /flushdns）", ("ipconfig", "/flushdns"), True, False),
    (
        "arp_cache",
        "清空 ARP 缓存（netsh interface ip delete arpcache）",
        ("netsh", "interface", "ip", "delete", "arpcache"),
        True,
        False,
    ),
    ("renew_dhcp", "重新获取 DHCP 租约（ipconfig /renew）", ("ipconfig", "/renew"), True, False),
    ("winsock_reset", "重置 Winsock 目录（netsh winsock reset）", ("netsh", "winsock", "reset"), True, True),
    ("tcpip_reset", "重置 TCP/IP 栈（netsh int ip reset）", ("netsh", "int", "ip", "reset"), True, True),
)


def _run(args: list[str], timeout: float = STEP_TIMEOUT) -> tuple[bool, str]:
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    out = decode_bytes(proc.stdout or b"")
    err = decode_bytes(proc.stderr or b"")
    return proc.returncode == 0, (out + err).strip()


def plan_steps(*, renew: bool = False, reset: bool = False, all_: bool = False) -> list[dict[str, Any]]:
    """按开关挑步骤：默认清 DNS + ARP 缓存；--all 加 DHCP 续租；--reset 加重置。"""
    out: list[dict[str, Any]] = []
    for key, name, args, needs_admin, reboot in _STEPS:
        if key in ("flush_dns", "arp_cache"):
            take = True
        elif key == "renew_dhcp":
            take = bool(renew or all_)
        else:
            take = bool(reset)
        if take:
            out.append(
                {
                    "key": key,
                    "name": name,
                    "args": list(args),
                    "command": " ".join(args),
                    "needs_admin": needs_admin,
                    "reboot": reboot,
                }
            )
    return out


def run(
    *,
    renew: bool = False,
    reset: bool = False,
    all_: bool = False,
    dry_run: bool = False,
    runner: Callable[[list[str]], tuple[bool, str]] | None = None,
) -> list[dict[str, Any]]:
    """执行修复步骤，逐项返回 {key, name, command, ok, detail, needs_admin, reboot}。

    非 Windows 返回一条失败结果（这些命令是 ipconfig/netsh，别的平台没有）。
    dry_run 只列出要跑的命令，不执行。
    """
    if os.name != "nt" and not dry_run:
        return [
            {
                "key": "platform",
                "name": "平台",
                "args": [],
                "command": "",
                "ok": False,
                "detail": "网络修复通过 ipconfig/netsh 执行，仅支持 Windows",
                "needs_admin": False,
                "reboot": False,
            }
        ]
    run_cmd = runner or _run
    results: list[dict[str, Any]] = []
    for step in plan_steps(renew=renew, reset=reset, all_=all_):
        if dry_run:
            results.append({**step, "ok": True, "detail": "dry-run"})
            continue
        ok, detail = run_cmd(step["args"])
        results.append({**step, "ok": ok, "detail": detail[-300:]})
    return results
