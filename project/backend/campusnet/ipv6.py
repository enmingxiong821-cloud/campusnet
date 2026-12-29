"""IPv6 体检：有没有拿到 IPv6、出口是哪条、能不能连出去。

很多校园网（CERNET2 等）的 IPv6 走独立出口、不计流量、比 IPv4 快得多，
用户却不知道自己到底有没有 IPv6。本模块只读不写：

- `local_ipv6_addresses()`：枚举本机可用的 IPv6 地址（Windows 走 Get-NetIPAddress）
- `exit_ipv6()`：对 IPv6 字面量做 UDP connect（不发包），让路由表挑出口源地址
- `tcp_probe(host, port)`：对 IPv6 字面量做 TCP 握手计时，看 IPv6 能不能出网
- `status()`：上面三样汇总成一份报告；测速走 `speedup.speedtest_ipv6()`
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import time
from typing import Any

from .charset import decode_bytes

CREATE_NO_WINDOW = 0x08000000
PS_TIMEOUT = 10.0
PROBE_TIMEOUT = 1.5
# 用 IPv6 字面量探测，绕开 DNS：能连上说明本机 IPv6 出口真的通
IPV6_PROBE_TARGETS: tuple[tuple[str, str, int], ...] = (
    ("Cloudflare DNS", "2606:4700:4700::1111", 443),
    ("Google DNS", "2001:4860:4860::8888", 443),
    ("Quad9 DNS", "2620:fe::fe", 443),
)

_PS_LIST_ADDRESSES = (
    "Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue | "
    "Where-Object { $_.AddressState -eq 'Preferred' } | "
    "ForEach-Object { '{0}|{1}|{2}' -f $_.InterfaceAlias, $_.IPAddress, $_.PrefixOrigin }"
)
# POSIX：Linux `ip -o -6 addr show`，macOS/BSD 回退 `ifconfig -a`
_POSIX_IP6_RE = re.compile(r"^\s*\d+:\s+(\S+)\s+inet6\s+([0-9a-fA-F:]+)", re.M)
_POSIX_IFCONFIG_NAME_RE = re.compile(r"^(\S+?):\s")
_POSIX_IFCONFIG_INET6_RE = re.compile(r"^\s+inet6\s+([0-9a-fA-F:]+)")


def _powershell_exe() -> str:
    """审查 ops-platform-8：统一走 bootstart 的 powershell → pwsh 回退探测。"""
    from .bootstart import powershell_exe

    return powershell_exe() or "powershell"


def _run(args: list[str], timeout: float = PS_TIMEOUT) -> tuple[bool, str]:
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    if args:
        from .bootstart import is_powershell_command, powershell_env

        if is_powershell_command(args[0]):
            # 审查 ops-platform-8：补回 PowerShell 自带模块目录，避免 PSModulePath
            # 被改坏时 Get-NetIPAddress 加载失败、体检误报没有 IPv6 地址。
            kwargs["env"] = powershell_env()
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    out = decode_bytes(proc.stdout or b"")
    err = decode_bytes(proc.stderr or b"")
    return proc.returncode == 0, (out + err).strip()


def is_usable_ipv6(address: str) -> bool:
    """能用来出网的 IPv6：排除回环、链路本地（fe80::）、组播、未指定、IPv4 映射。"""
    raw = (address or "").split("%", 1)[0].strip()
    try:
        ip = ipaddress.IPv6Address(raw)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    return not ip.ipv4_mapped


def parse_addresses(output: str) -> list[dict[str, str]]:
    """解析 `InterfaceAlias|IPAddress|PrefixOrigin` 行；不可用的地址丢掉。"""
    rows: list[dict[str, str]] = []
    for line in (output or "").splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            continue
        alias, address, origin = parts[0], parts[1], parts[2]
        if not is_usable_ipv6(address):
            continue
        rows.append({"interface": alias, "address": address, "origin": origin})
    return rows


def _posix_ipv6_addresses() -> list[dict[str, str]]:
    """Linux `ip -o -6 addr show`；没有 ip 或没结果时回退 `ifconfig -a`。"""
    ok, text = _run(["ip", "-o", "-6", "addr", "show"])
    if ok:
        rows = [
            {"interface": match.group(1), "address": match.group(2), "origin": "ip"}
            for match in _POSIX_IP6_RE.finditer(text)
            if is_usable_ipv6(match.group(2))
        ]
        if rows:
            return rows
    ok, text = _run(["ifconfig", "-a"])
    if not ok:
        return []
    rows = []
    name = ""
    for line in text.splitlines():
        header = _POSIX_IFCONFIG_NAME_RE.match(line)
        if header:
            name = header.group(1)
            continue
        match = _POSIX_IFCONFIG_INET6_RE.match(line)
        if match and name and is_usable_ipv6(match.group(1)):
            rows.append(
                {"interface": name, "address": match.group(1), "origin": "ifconfig"}
            )
    return rows


def local_ipv6_addresses() -> list[dict[str, str]]:
    """本机可用的 IPv6 地址；Windows 走 Get-NetIPAddress，POSIX 走 ip/ifconfig。"""
    if os.name != "nt":
        return _posix_ipv6_addresses()
    ok, out = _run([_powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", _PS_LIST_ADDRESSES])
    return parse_addresses(out) if ok else []


def exit_ipv6(host: str = "2606:4700:4700::1111", port: int = 53, timeout: float = 0.5) -> str:
    """IPv6 默认出口的本机源地址；没有 IPv6 路由返回空串。UDP connect 不发包。"""
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError:
        return ""
    try:
        sock.settimeout(timeout)
        sock.connect((host, port))
        return str(sock.getsockname()[0])
    except OSError:
        return ""
    finally:
        sock.close()


def tcp_probe(host: str, port: int = 443, timeout: float = PROBE_TIMEOUT) -> float | None:
    """对 IPv6 字面量做一次 TCP 握手，返回耗时 ms；不通 / 不支持 IPv6 返回 None。"""
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        sock.connect((host, port))
        return round((time.perf_counter() - t0) * 1000, 2)
    except OSError:
        return None
    finally:
        sock.close()


def status(
    targets: tuple[tuple[str, str, int], ...] | list[tuple[str, str, int]] = IPV6_PROBE_TARGETS,
    timeout: float = PROBE_TIMEOUT,
) -> dict[str, Any]:
    """汇总 IPv6 体检：本地地址、默认出口、对各探测目标的 TCP 延迟与最佳目标。"""
    addresses = local_ipv6_addresses()
    exit_ip = exit_ipv6()
    probes: list[dict[str, Any]] = []
    for name, host, port in targets:
        ms = tcp_probe(host, port, timeout=timeout)
        probes.append(
            {"name": name, "host": host, "port": port, "latency_ms": ms, "ok": ms is not None}
        )
    reachable = [p for p in probes if p["ok"]]
    best = min(reachable, key=lambda p: p["latency_ms"]) if reachable else None
    return {
        "ok": bool(reachable),
        "addresses": addresses,
        "exit_ip": exit_ip,
        "has_route": bool(exit_ip),
        "probes": probes,
        "best": best,
    }
