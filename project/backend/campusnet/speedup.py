"""网速体检、系统调优与多线程测速。

三件事分开做，每一步都可单独跑、可回退：

- `diagnose()`：只读体检。链路协商速率、无线信号/协商速率、TCP 全局参数
  （自动调谐 / RSS / ECN / 启发式）、Windows 网络限流与保留带宽注册表、
  无线网卡节能模式、当前 DNS 与各候选 DNS 的响应延迟。
- `apply_fixes(include_dns=False)`：逐项应用可逆的提速设置；`restore_defaults()`
  把它们恢复成 Windows 默认值（DNS 会按改前记录的原始配置回滚，见审查 P2-57）。
- `speedtest()`：多线程并发下载测峰值吞吐（Mbps）。

能改的是本机协议栈与系统策略；账号在校园网侧被限速多少，软件改不了，
`diagnose()` 的 `link` 项会在链路只有 100 Mbps 或无线协商速率过低时点出来。
"""

from __future__ import annotations

import http.client
import inspect
import ipaddress
import os
import platform
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

from . import probe as probe_mod
from . import stealth
from . import tls as tls_mod
from .quality import _decode as _decode_text
from .urlsafe import safe_urlsplit

DEFAULT_SPEEDTEST_URL = "https://speed.cloudflare.com/__down?bytes=20000000"
# 没显式给 URL 时按顺序试：一个地址被 WAF/限流挡了（实测 Cloudflare 对
# 100MB 的单次请求会回 403）就换下一个，别让测速因为一个源挂掉而没结果。
SPEEDTEST_CANDIDATES = (
    "https://speed.cloudflare.com/__down?bytes=20000000",
    "https://proof.ovh.net/files/10Mb.dat",
    "http://speedtest.tele2.net/10MB.zip",
)
# IPv6 强制测速：只解析 AAAA 再连，两个源都支持双栈
IPV6_SPEEDTEST_CANDIDATES = (
    "https://speed.cloudflare.com/__down?bytes=20000000",
    "https://proof.ovh.net/files/10Mb.dat",
)
# 上传测速：Cloudflare 的 __up 端点收任意 POST 体并回 200（响应头 cf-meta-upload-bytes 回显收到的字节数）。
# 每条流按块往一条长连接里灌，Content-Length 报一个很大的值，到点直接关连接即可。
UPLOAD_SPEEDTEST_CANDIDATES = ("https://speed.cloudflare.com/__up",)
UPLOAD_CHUNK = 65536
# 每个 POST 请求的体大小：实测 Cloudflare __up 收 16–64 MB 的整包（512 MB 会被 RST），
# 发完一包读掉 200 响应后 keep-alive 复用同一连接发下一包，避免频繁重握手。
UPLOAD_REQUEST_BYTES = 16 * 1024 * 1024
DEFAULT_SPEEDTEST_SECONDS = 8.0
DEFAULT_STREAMS = 4
SPEEDTEST_CHUNK = 65536
# 榨干模式：并发流逐档加码，直到吞吐增幅 < SQUEEZE_GAIN 或到 16 流上限。
# 单连接常被对端按连接限速，加流才能摸到本机链路天花板，但一直加只会
# 白耗流量与 CPU，所以增幅一旦摊平就停。
SQUEEZE_SCHEDULE = (4, 8, 16)
SQUEEZE_GAIN = 0.05
SQUEEZE_SECONDS = 4.0

DNS_CANDIDATES = (
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    "114.114.114.114",
    "180.76.76.76",
    "1.1.1.1",
    "8.8.8.8",
)
DNS_TEST_DOMAIN = "www.msftconnecttest.com"

# powercfg：无线适配器设置 → 节能模式（0=最高性能）
WIFI_SUB_GUID = "19cbb8fa-5279-450e-9fac-8a3d5fedd0c1"
WIFI_SET_GUID = "12bbebe6-58d6-4636-95bb-3217ef867c1a"
SYS_PROFILE_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile"
PSCHED_KEY = r"SOFTWARE\Policies\Microsoft\Windows\Psched"
NET_THROTTLING_OFF = 0xFFFFFFFF
# 激进档（--max）：关闭每接口的延迟 ACK / Nagle，并让网卡不参与节能。
# 这些值挂在每个接口 GUID 下，只动当前有 IPv4 地址的接口。
TCPIP_IFACE_KEY = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
TCP_LOW_LATENCY = (("TcpAckFrequency", 1), ("TCPNoDelay", 1), ("TcpDelAckTicks", 0))


@dataclass
class TuneItem:
    key: str
    name: str
    status: str  # ok / warn / unknown / skip
    value: str
    hint: str = ""
    fixable: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FixResult:
    key: str
    name: str
    command: str
    ok: bool
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


# 审查 monitor-concurrency-9：apply_fixes / restore_defaults 无互斥时，HTTP
# （ThreadingHTTPServer）与 CLI 两个进程可能交错执行 netsh/注册表命令，DNS
# 备份的整表读-改-写也会互相覆盖。照 failover.py：进程内 RLock + 基于数据库
# 路径的跨进程文件锁。拿不到跨进程锁不抛异常，按本模块惯例返回一条失败结果。
_TUNE_LOCK = threading.RLock()
CROSS_PROCESS_LOCK_TIMEOUT = 30.0
# 审查 fix-regressions-6：等 tune 锁的 stop 参数 review6 加了，但生产入口（server /
# CLI）没人传，停止信号接不到等锁循环。调用方未显式给 stop 时可用
# set_default_stop() 登记一个进程级停止事件（server 关闭流程 / 信号处理用）。
_DEFAULT_STOP: Any = None


def set_default_stop(event: Any) -> None:
    """登记（传 None 清除）进程级停止事件；未显式传 stop 的调用使用它。"""
    global _DEFAULT_STOP
    _DEFAULT_STOP = event


def _effective_stop(stop: Any) -> Any:
    return stop if stop is not None else _DEFAULT_STOP


def _tune_lock_path() -> Path | None:
    """跨进程锁文件路径：与数据库同目录（CAMPUSNET_DB 对其生效）。"""
    try:
        from .paths import db_path

        db = Path(str(db_path()))
    except Exception:  # noqa: BLE001 - 路径解析失败时只做进程内互斥
        return None
    if not str(db):
        return None
    return db.with_name(db.name + ".tune.lock")


@contextmanager
def _tune_process_lock(stop: Any = None):
    """跨进程文件锁；yield (状态, 原因)：ok / busy / stopped / unavailable。

    审查 monitor-concurrency-11：照 ddns._ddns_lock 重写——先建/检查锁路径
    （路径是目录/父目录建不起来时立刻按不可用返回），等锁循环感知 stop，
    不再把 SingleInstance 的 False 一律当成「另一个进程持锁」白等满 30 秒。
    """
    path = _tune_lock_path()
    if path is None:
        yield ("ok", "")
        return
    from .lockfile import SingleInstance

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        yield ("unavailable", f"tune 锁路径不可用：{exc}")
        return
    if path.is_dir():
        yield ("unavailable", f"tune 锁路径不可用：{path} 是一个目录")
        return
    lock = SingleInstance(path)
    deadline = time.monotonic() + max(0.0, float(CROSS_PROCESS_LOCK_TIMEOUT))
    missing = 0
    acquired = lock.acquire()
    while not acquired:
        if stop is not None and stop.is_set():
            yield ("stopped", "")
            return
        if path.exists():
            missing = 0
        else:
            # 真正的持锁者一定已经把锁文件建出来了；始终看不到文件说明
            # acquire 失败在 open 一步（目录不可写/ACL/只读盘），不是有人在用。
            missing += 1
            if missing >= 4:
                yield ("unavailable", f"tune 锁路径不可用：无法创建锁文件 {path}")
                return
        if time.monotonic() >= deadline:
            yield ("busy", "")
            return
        time.sleep(0.05)
        acquired = lock.acquire()
    if stop is not None and stop.is_set():
        lock.release()
        yield ("stopped", "")
        return
    try:
        yield ("ok", "")
    finally:
        lock.release()


def _tune_busy_result(key: str) -> FixResult:
    return FixResult(key, "网速调优", "", False, "另一个 tune 正在执行，请稍后重试")


def _tune_unavailable_result(key: str, detail: str) -> FixResult:
    return FixResult(key, "网速调优", "", False, detail or "tune 锁路径不可用")


def _tune_stopped_result(key: str) -> FixResult:
    return FixResult(key, "网速调优", "", False, "收到停止指令，已放弃等待 tune 锁")


# 审查 monitor-concurrency-12：测速入口原先没有任何并发互斥，两个
# /api/speed/test 请求（或 HTTP 与 CLI 同时）各起最多 16 条流互相抢带宽，
# 结果双双失真并写入历史。进程内非阻塞锁 + 基于数据库路径的跨进程文件锁；
# 拿不到时返回 skipped=busy（不写历史），同线程重入直接放行。
_SPEED_LOCK = threading.Lock()
_SPEED_LOCK_STATE = threading.local()


def _speed_lock_path() -> Path | None:
    """跨进程测速锁文件路径：与数据库同目录；路径解析失败时只做进程内互斥。"""
    try:
        from .paths import db_path

        db = Path(str(db_path()))
    except Exception:  # noqa: BLE001 - 路径解析失败时只做进程内互斥
        return None
    if not str(db):
        return None
    return db.with_name(db.name + ".speed.lock")


def _speed_busy_result(kind: str = "") -> dict[str, Any]:
    """拿不到测速锁时的结果：ok=False + skipped=busy，不写历史（skip-records）。"""
    out: dict[str, Any] = {
        "ok": False,
        "skipped": "busy",
        "error": "另一个测速正在进行，请稍后重试",
        "mbps": 0.0,
    }
    if kind == "upload":
        out["upload"] = True
    if kind == "ipv6":
        out["ipv6"] = True
    if kind == "interfaces":
        out["interfaces"] = []
    if kind == "bufferbloat":
        out["grade"] = ""
    return out


@contextmanager
def _speed_guard():
    """测速互斥：同线程重入放行；其它线程/进程持锁时 yield False。

    进程内用非阻塞 Lock；跨进程用 SingleInstance 锁文件（db.speed.lock）。
    锁路径不可用（目录/只读盘）时降级为仅进程内互斥，不阻塞测速。
    """
    depth = getattr(_SPEED_LOCK_STATE, "depth", 0)
    if depth:
        _SPEED_LOCK_STATE.depth = depth + 1
        try:
            yield True
        finally:
            _SPEED_LOCK_STATE.depth = depth
        return
    if not _SPEED_LOCK.acquire(blocking=False):
        yield False
        return
    lock = None
    try:
        path = _speed_lock_path()
        if path is not None:
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
            except OSError:
                path = None
            if path is not None and path.is_dir():
                path = None
            if path is not None:
                from .lockfile import SingleInstance

                candidate = SingleInstance(path)
                acquired = candidate.acquire()
                if not acquired:
                    # 审查 review10 monitor-concurrency-3：照 usage._sample_guard
                    # 同形轮询重试——持锁者 release 会先 unlink 再解锁（POSIX）/
                    # 解锁后 unlink（Windows），单次 path.exists() 为假不等于锁路径
                    # 不可用。path 存在就继续等到 CROSS_PROCESS_LOCK_TIMEOUT 再
                    # 返回 busy；连续 4 次不存在才判锁路径不可用、降级为仅进程内互斥。
                    deadline = time.monotonic() + max(
                        0.0, float(CROSS_PROCESS_LOCK_TIMEOUT)
                    )
                    missing = 0
                    while not acquired:
                        if path.exists():
                            missing = 0
                        else:
                            missing += 1
                            if missing >= 4:
                                break
                        if time.monotonic() >= deadline:
                            yield False
                            return
                        time.sleep(0.05)
                        acquired = candidate.acquire()
                if acquired:
                    lock = candidate
        _SPEED_LOCK_STATE.depth = 1
        try:
            yield True
        finally:
            _SPEED_LOCK_STATE.depth = 0
            if lock is not None:
                lock.release()
    finally:
        _SPEED_LOCK.release()


def _accepts_kwarg(fn: Any, name: str) -> bool:
    """fn 是否接受关键字参数 name（含 **kwargs）；注入的旧测试桩常没新参数。"""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.name == name or p.kind is inspect.Parameter.VAR_KEYWORD for p in params
    )


def is_windows() -> bool:
    return platform.system().lower() == "windows"


def _no_window_flags() -> int:
    """审查 P2-61：pythonw 宿主没有控制台，子进程不传 CREATE_NO_WINDOW 会弹黑窗。"""
    return 0x08000000 if os.name == "nt" else 0


def _run(args: list[str], timeout: float = 20.0) -> tuple[int, str]:
    """跑一条系统命令；非 0 返回码也把输出带回来（netsh 失败原因在输出里）。

    审查 P3-92：PowerShell 命令（powershell/pwsh）统一补回 PSModulePath，
    避免打包运行时或终端改坏环境变量后 NetAdapter 等模块加载失败。
    """
    env = None
    if args:
        from .bootstart import is_powershell_command, powershell_env

        if is_powershell_command(args[0]):
            env = powershell_env()
    try:
        proc = subprocess.run(
            args, capture_output=True, timeout=timeout,
            creationflags=_no_window_flags(), env=env,
        )
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return -1, f"{type(exc).__name__}: {exc}"
    text = _decode_text(proc.stdout or b"") + _decode_text(proc.stderr or b"")
    return proc.returncode, text.strip()


def _kv(text: str, sep: str = ":") -> list[tuple[str, str]]:
    """把「键 : 值」形式的命令输出拆成二元组列表。"""
    out: list[tuple[str, str]] = []
    for line in (text or "").splitlines():
        if sep not in line:
            continue
        key, value = line.split(sep, 1)
        key = key.strip()
        value = value.strip()
        if key and value:
            out.append((key, value))
    return out


def _find_value(pairs: list[tuple[str, str]], *needles: str) -> str:
    """按子串找第一个命中的值（标签中英文都写）。"""
    for key, value in pairs:
        low = key.lower()
        if any(n.lower() in low for n in needles):
            return value
    return ""


def _looks_enabled(value: str) -> bool:
    low = (value or "").lower()
    return "enabled" in low or "已启用" in low or "开启" in low or "允许" in low or "allowed" in low


def _looks_disabled(value: str) -> bool:
    low = (value or "").lower()
    return "disabled" in low or "已禁用" in low or "禁用" in low


# ---------------------------------------------------------------- 采集：Windows 系统项


def net_adapters() -> list[dict[str, str]]:
    """已连接的物理网卡：name / description / link_speed / media。非 Windows 返回 []。"""
    if not is_windows():
        return []
    rc, out = _run([
        _powershell_exe(), "-NoProfile", "-NonInteractive", "-Command",
        "Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object "
        "{ $_.Name + '|' + $_.InterfaceDescription + '|' + $_.LinkSpeed + '|' + $_.MediaType }",
    ])
    if rc != 0:
        return []
    items = []
    for line in out.splitlines():
        parts = line.split("|")
        if len(parts) == 4:
            items.append(
                {"name": parts[0], "description": parts[1], "link_speed": parts[2], "media": parts[3]}
            )
    return items


def _speed_mbps(text: str) -> float | None:
    """'1 Gbps' / '100 Mbps' / '866.7 Mbps' / '1.2 Gbps' → Mbps。"""
    m = re.search(r"([\d.]+)\s*(gbps|mbps|kbps)", (text or "").lower())
    if not m:
        return None
    value = float(m.group(1))
    unit = m.group(2)
    return value * 1000 if unit == "gbps" else value / 1000 if unit == "kbps" else value


def wifi_status() -> dict[str, Any] | None:
    """当前无线接口的 SSID / 信号 / 协商速率。没在 Wi-Fi 上或查询失败返回 None。"""
    if not is_windows():
        return None
    rc, out = _run(["netsh", "wlan", "show", "interfaces"])
    if rc != 0:
        return None
    pairs = _kv(out)
    state = _find_value(pairs, "状态", "State")
    if not state or not any(x in state for x in ("已连接", "connected")):
        return None
    signal = _find_value(pairs, "信号", "Signal")
    recv = _find_value(pairs, "接收速率", "Receive rate")
    tx = _find_value(pairs, "传输速率", "Transmit rate")
    # 审查 P3-93：'BSSID' 也含 'SSID'，_kv 又丢掉空值行，SSID 为空（隐藏 SSID /
    # 刚关联）时会误取 BSSID 的 MAC；先过滤掉 BSSID 行（与 wifi.current_ssid 一致）。
    ssid = _find_value(
        [(key, value) for key, value in pairs if "bssid" not in key.lower()], "SSID"
    )
    return {
        "ssid": ssid,
        "signal_pct": int(m.group(1)) if (m := re.search(r"(\d+)\s*%", signal or "")) else None,
        "rx_mbps": _speed_mbps(recv),
        "tx_mbps": _speed_mbps(tx),
    }


def tcp_global() -> dict[str, str]:
    """netsh int tcp show global 的原始键值对。"""
    if not is_windows():
        return {}
    rc, out = _run(["netsh", "int", "tcp", "show", "global"])
    if rc != 0:
        return {}
    return dict(_kv(out, ":"))


def tcp_supplemental() -> dict[str, str]:
    """netsh int tcp show supplemental 的键值对（拥塞控制提供程序等）。"""
    if not is_windows():
        return {}
    rc, out = _run(["netsh", "int", "tcp", "show", "supplemental"])
    if rc != 0:
        return {}
    return dict(_kv(out, ":"))


def _tcp_setting(tcp: dict[str, str], *needles: str) -> str:
    for key, value in tcp.items():
        low = key.lower()
        if any(n.lower() in low for n in needles):
            return value
    return ""


def wifi_power_ac() -> int | None:
    """当前电源计划下无线网卡节能模式的交流值：0 最高性能，1/2/3 为各级节能。"""
    if not is_windows():
        return None
    rc, out = _run([
        "powercfg", "/query", "SCHEME_CURRENT", WIFI_SUB_GUID, WIFI_SET_GUID
    ])
    if rc != 0:
        return None
    m = re.search(r"(?:当前交流电源设置索引|Current AC Power Setting Index)\s*:\s*(0x[0-9a-fA-F]+|\d+)", out)
    if not m:
        return None
    raw = m.group(1)
    return int(raw, 16) if raw.lower().startswith("0x") else int(raw)


def _reg_get(path: str, name: str) -> int | None:
    if not is_windows():
        return None
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            value, _ = winreg.QueryValueEx(key, name)
        return int(value)
    except (OSError, ImportError, ValueError):
        return None


def _reg_set(path: str, name: str, value: int) -> tuple[bool, str]:
    if not is_windows():
        return False, "仅 Windows"
    try:
        import winreg

        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))
        return True, f"{name}={value}"
    except (OSError, ImportError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def _reg_delete(path: str, name: str) -> tuple[bool, str]:
    if not is_windows():
        return False, "仅 Windows"
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
        return True, "已恢复默认"
    except FileNotFoundError:
        return True, "本来就不存在"
    except (OSError, ImportError) as exc:
        return False, f"{type(exc).__name__}: {exc}"


def dns_servers() -> list[dict[str, Any]]:
    """各接口当前配置的 DNS：interface / servers。"""
    if not is_windows():
        return []
    rc, out = _run([
        _powershell_exe(), "-NoProfile", "-NonInteractive", "-Command",
        "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object {$_.ServerAddresses} "
        "| ForEach-Object { $_.InterfaceAlias + '|' + ($_.ServerAddresses -join ',') }",
    ])
    if rc != 0:
        return []
    items = []
    for line in out.splitlines():
        if "|" in line:
            alias, servers = line.split("|", 1)
            items.append({"interface": alias.strip(), "servers": [s.strip() for s in servers.split(",") if s.strip()]})
    return items


_VIRTUAL_ADAPTER_HINTS = (
    "virtual", "vethernet", "hyper-v", "loopback", "tun", "tap", "wintun",
    "clash", "meta", "vpn", "tailscale", "wireguard", "npcap",
)


def dns_target_interface() -> str:
    """apply_fixes 改 DNS 时会选的那张网卡：带默认网关、已启用的物理网卡。

    原来取「最后一个非 loopback 接口」，同时存在断开的 WLAN / 虚拟网卡时
    会选到没在用的那张（实测选中了未连接的 WLAN），DNS 改了也不生效。
    优先默认路由上的物理网卡，其次任一非 loopback 的默认路由接口，最后才
    退回旧行为。
    """
    if is_windows():
        rc, out = _run([
            _powershell_exe(), "-NoProfile", "-NonInteractive", "-Command",
            "Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -ne $null } "
            "| ForEach-Object { $_.InterfaceAlias + '|' + $_.InterfaceDescription }",
        ])
        if rc == 0:
            candidates: list[tuple[str, str]] = []
            for line in out.splitlines():
                if "|" in line:
                    alias, desc = line.split("|", 1)
                    candidates.append((alias.strip(), desc.strip().lower()))
            for alias, desc in candidates:
                if alias and "loopback" not in alias.lower() and not any(
                    hint in desc for hint in _VIRTUAL_ADAPTER_HINTS
                ):
                    return alias
            for alias, _desc in candidates:
                if alias and "loopback" not in alias.lower():
                    return alias
    for item in reversed(dns_servers()):
        if item["interface"] and "loopback" not in item["interface"].lower():
            return item["interface"]
    return ""


def _dns_is_auto(alias: str) -> bool:
    """该接口的 DNS 是否已经是自动获取；读不到时按「是」处理，别乱改。"""
    rc, out = _run(["netsh", "interface", "ipv4", "show", "dnsservers", "name=" + alias])
    if rc != 0:
        return True
    return "DHCP" in out.upper() or "自动" in out


#: 审查 P2-57：tune --dns 改前记录的原始 DNS 配置（按接口名索引）。
DNS_BACKUP_SETTING = "tune_dns_backup"
#: 审查 monitor-concurrency-1：改过 DNS 的接口名，只在 DNS 修改成功时写入。
DNS_INTERFACE_SETTING = "tune_dns_interface"
#: 审查 monitor-concurrency-2 / fix-regressions-1：新版本 apply_fixes 只有在
#: _apply_fixes_locked 的 include_dns 分支真正准备改 DNS 之前才写这个标记（与空
#: 备份表一起落）；锁忙 / 锁路径不可用 / 被停止 / 没有 DNS 候选等提前返回路径不改
#: DNS，也不留标记。restore 据此不再走旧版「只记了接口名就恢复自动获取」的
#: source=dhcp 迁移兜底：旧版存量（升级前就写了 tune_dns_interface）没有这个标记，
#: 迁移兜底仍可用一次。
DNS_MANAGED_SETTING = "tune_dns_managed"
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _save_dns_interface(alias: str) -> bool:
    """记录 tune --dns 改过的接口（"" 表示清掉）。

    审查 monitor-concurrency-1：改由 apply_fixes 在锁内、DNS 命令成功后才写，
    不再依赖 server.speed_fix / cmd_tune 无条件 set_setting。
    """
    try:
        from .storage import Store

        Store().set_setting(DNS_INTERFACE_SETTING, str(alias or ""))
        return True
    except Exception:  # noqa: BLE001 - 记不住接口名不影响本次调优
        return False


def _dns_backup_recorded() -> bool:
    """tune_dns_backup 这个设置是否曾经写入过（含空表）。

    审查 monitor-concurrency-1：旧版本只记 tune_dns_interface、完全没有备份表，
    那类存量记录才允许沿用「恢复自动获取」的迁移兜底；新版本留下的备份表存在
    （哪怕是 {}），就不会再对没有备份的接口执行 source=dhcp。
    """
    try:
        from .storage import Store

        raw = Store().get_setting(DNS_BACKUP_SETTING, None)
    except Exception:  # noqa: BLE001 - 读不到按从未写过处理
        return False
    return isinstance(raw, dict)


def _mark_dns_managed() -> None:
    """审查 monitor-concurrency-2 / fix-regressions-1：新版本真正准备改 DNS 时
    （_apply_fixes_locked 的 include_dns 分支：_prepare_dns_change 已备份并通过门禁、
    即将发 netsh 之前）落标记；锁忙 / 锁路径不可用 / 被停止 / rank_dns 拿不到候选 /
    静态 DNS 门禁拦下 / 读不到快照 / 备份保存失败等不改 DNS 的路径都不落这个标记，
    旧版只留 tune_dns_interface 的存量仍能走 restore 的 source=dhcp 迁移兜底。
    写失败不影响主流程。"""
    try:
        from .storage import Store

        Store().set_setting(DNS_MANAGED_SETTING, True)
    except Exception:  # noqa: BLE001 - 标记写不下也不拦调优
        pass


def _dns_managed_recorded() -> bool:
    """tune_dns_managed 标记是否存在（新版本接管过 DNS 回滚）。"""
    try:
        from .storage import Store

        raw = Store().get_setting(DNS_MANAGED_SETTING, None)
    except Exception:  # noqa: BLE001 - 读不到按旧版（未接管）处理
        return False
    return bool(raw)


def _dns_snapshot(alias: str) -> dict[str, Any] | None:
    """读接口当前 IPv4 DNS 配置：自动获取，还是静态服务器列表。

    读不到（命令失败）返回 None，调用方按「无法保证可回滚」处理。
    """
    rc, out = _run(["netsh", "interface", "ipv4", "show", "dnsservers", "name=" + alias])
    if rc != 0:
        return None
    auto = "DHCP" in out.upper() or "自动" in out
    servers: list[str] = []
    if not auto:
        for item in dns_servers():
            if item.get("interface") == alias:
                servers = [str(s).strip() for s in item.get("servers") or [] if str(s).strip()]
                break
        if not servers:
            servers = _IPV4_RE.findall(out)
    return {"auto": auto, "servers": servers}


def _load_dns_backup() -> dict[str, dict[str, Any]]:
    """读回 tune --dns 前记录的原 DNS 配置；读不到或格式不对按空处理。"""
    try:
        from .storage import Store

        raw = Store().get_setting(DNS_BACKUP_SETTING, {})
    except Exception:  # noqa: BLE001 - 设置读不到时按没有备份处理
        return {}
    if not isinstance(raw, dict):
        return {}
    return {str(key): value for key, value in raw.items() if isinstance(value, dict)}


def _save_dns_backup(backup: dict[str, dict[str, Any]]) -> bool:
    try:
        from .storage import Store

        Store().set_setting(DNS_BACKUP_SETTING, backup)
        return True
    except Exception:  # noqa: BLE001 - 存不下就别改 DNS，交给调用方报错
        return False


def _prepare_dns_change(alias: str, allow_static: bool) -> FixResult | None:
    """审查 P2-57：改 DNS 前备份原配置；静态 DNS 未经确认拒绝覆盖。

    返回 None 表示可以继续改；返回 FixResult 表示这次 DNS 修改被拦下（ok=False）。
    """
    snapshot = _dns_snapshot(alias)
    if snapshot is None:
        return FixResult(
            "dns",
            f"切换 DNS（{alias}）",
            "",
            False,
            "读不到接口当前 DNS 配置，无法记录回滚信息，未修改",
        )
    if not snapshot["auto"] and not allow_static:
        current = "、".join(snapshot["servers"]) or "未读取到地址"
        return FixResult(
            "dns",
            f"切换 DNS（{alias}）",
            "",
            False,
            f"检测到接口当前是静态 DNS（{current}）：覆盖后校内域名解析可能异常，"
            "需要显式确认（allow_static_dns_overwrite=True）后才覆盖；未修改",
        )
    backup = _load_dns_backup()
    # 同一接口多次 --dns 只保留第一次的原配置，否则第二次会把公网 DNS 当成「原始值」。
    if alias not in backup:
        backup[alias] = snapshot
        if not _save_dns_backup(backup):
            return FixResult(
                "dns",
                f"记录原 DNS 配置（{alias}）",
                "",
                False,
                "回滚信息保存失败，为避免无法恢复未修改 DNS",
            )
    return None


def _reg_get_text(path: str, name: str) -> str:
    if not is_windows():
        return ""
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            value, _ = winreg.QueryValueEx(key, name)
        if isinstance(value, (list, tuple)):
            return ",".join(str(v) for v in value)
        return str(value or "")
    except (OSError, ImportError, ValueError):
        return ""


def _physical_up_guids() -> set[str]:
    """当前物理且 Up 的网卡 GUID（去掉花括号大写）；查不到返回空集合。"""
    rc, out = _run([
        _powershell_exe(), "-NoProfile", "-NonInteractive", "-Command",
        "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.InterfaceGuid }",
    ])
    if rc != 0:
        return set()
    return {line.strip().strip("{}").upper() for line in out.splitlines() if line.strip()}


def active_ipv4_interfaces() -> list[str]:
    """注册表里配了 IPv4 地址、且物理网卡在 Up 的接口 GUID；虚拟/断开的不碰。

    PowerShell 查不到物理网卡时退回「有 IPv4 地址就算」；APIPA(169.254.x) 跳过。
    """
    if not is_windows():
        return []
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TCPIP_IFACE_KEY) as root:
            names: list[str] = []
            index = 0
            while True:
                try:
                    names.append(winreg.EnumKey(root, index))
                except OSError:
                    break
                index += 1
    except (OSError, ImportError):
        return []
    physical = _physical_up_guids()
    active = []
    for sub in names:
        path = TCPIP_IFACE_KEY + "\\" + sub
        ip = _reg_get_text(path, "DhcpIPAddress") or _reg_get_text(path, "IPAddress")
        if not ip or ip.startswith("169.254.") or ip.startswith("0.0.0.0"):
            continue
        if physical and sub.strip("{}").upper() not in physical:
            continue
        active.append(sub)
    return active


def _powershell_exe() -> str:
    # 审查 P3-92：与 bootstart 共用 powershell → pwsh 回退探测。
    from .bootstart import powershell_exe

    return powershell_exe() or "powershell"


def _nic_power_command(disable: bool) -> list[str]:
    verb = (
        "Disable-NetAdapterPowerManagement" if disable else "Enable-NetAdapterPowerManagement"
    )
    selector = (
        "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }"
        if disable
        else "Get-NetAdapter -Physical -ErrorAction SilentlyContinue"
    )
    script = (
        f"{selector} | "
        f"ForEach-Object {{ {verb} -Name $_.Name -NoRestart -ErrorAction SilentlyContinue }}"
    )
    return [_powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script]


def _qos_app_names() -> list[str]:
    """QoS 策略要匹配的可执行文件名（Windows QoS 按文件名精确匹配）。

    审查 ops-platform-11：无人值守自启用的进程是 pythonw.exe（bootstart 优先选它），
    冻结版是 campusnet.exe，只写 python.exe 时服务自身流量命中不了策略。这里把
    python.exe / pythonw.exe 与当前解释器（或冻结版）的进程名一起列上。
    """
    names = ["python.exe", "pythonw.exe"]
    frozen = None
    try:
        from .bootstart import frozen_prefix

        frozen = frozen_prefix()
    except Exception:  # noqa: BLE001 - 取不到冻结前缀就退回当前解释器
        frozen = None
    # 冻结前缀是 Windows 路径（反斜杠）；在 Linux/macOS 上 Path(...).name 不会拆反斜杠
    # （tests-quality 的跨平台用例就翻过车），这里用 PureWindowsPath 取文件名。
    candidate = (
        PureWindowsPath(frozen[0]).name if frozen else Path(sys.executable).name
    )
    if candidate and candidate.lower().endswith(".exe"):
        names.append(candidate)
    result: list[str] = []
    for name in names:
        if name and name not in result:
            result.append(name)
    return result


def _qos_policy_command(remove: bool) -> list[str]:
    """给本机 python / 服务进程流量打 DSCP 46（EF）；路由器/交换机支持 WMM/QoS 时会优先转发。

    审查 ops-platform-2：New-NetQosPolicy 的 -AppPathNameMatchCondition 是 String
    单值参数，传数组会参数绑定失败（旧实现先删旧策略再建新策略，一失败连原有 QoS
    都没了）。改为按可执行文件名逐个建策略 CampusNet-Priority-1..N，每个只传一个
    字符串；旧策略（含旧版单个 CampusNet-Priority）按前缀枚举清理。
    """
    prefix = "CampusNet-Priority"
    if remove:
        script = (
            f"$prefix = '{prefix}';"
            "Get-NetQosPolicy -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Name -like ($prefix + '*') } | "
            "ForEach-Object { Remove-NetQosPolicy -Name $_.Name -Confirm:$false "
            "-ErrorAction SilentlyContinue }"
        )
    else:
        # 审查 security-surface-5：单引号转义与 bootstart.ps_quote 同一份实现（含弯引号
        # U+2018–U+201B，PowerShell 会把弯引号也当字符串定界符）。
        from .bootstart import ps_quote

        names = _qos_app_names()
        quoted = ",".join(ps_quote(name) for name in names)
        # 已存在的策略若正好按序号逐个匹配这些进程名就什么都不做；否则先清掉前缀下的
        # 旧策略（含旧版只匹配 python.exe 的 CampusNet-Priority），再逐个重建。
        script = (
            f"$prefix = '{prefix}';"
            f"$want = @({quoted});"
            "$have = @(Get-NetQosPolicy -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Name -like ($prefix + '*') });"
            "$ok = ($have.Count -eq $want.Count);"
            "if ($ok) { for ($i = 0; $i -lt $want.Count; $i++) {"
            "$p = @($have | Where-Object { $_.Name -eq ($prefix + '-' + ($i + 1)) });"
            "if ($p.Count -ne 1 -or ([string]$p[0].AppPathNameMatchCondition) -ne $want[$i]) {"
            "$ok = $false; break } } };"
            "if ($ok) { exit 0 };"
            "$have | ForEach-Object { Remove-NetQosPolicy -Name $_.Name -Confirm:$false "
            "-ErrorAction SilentlyContinue };"
            "for ($i = 0; $i -lt $want.Count; $i++) {"
            "New-NetQosPolicy -Name ($prefix + '-' + ($i + 1)) "
            "-AppPathNameMatchCondition $want[$i] -DSCPAction 46 -NetworkProfile All "
            "-ErrorAction Stop | Out-Null }"
        )
    return [_powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script]


# 网卡高级属性（tune --max）：驱动没暴露的关键词自动跳过，改过的项 --restore 时重置回默认
NIC_ADV_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("*InterruptModeration", "0"),   # 关中断合并：少等一次合并窗口，降延迟
    ("*EEE", "0"),                   # 关节能以太网：避免链路空闲时降功耗再唤醒
    ("AdvancedEEE", "0"),
    ("EnableGreenEthernet", "0"),
    ("GigaLite", "0"),
    ("PowerSavingMode", "0"),
    ("*RSS", "1"),                   # 接收端缩放
    ("*NumRssQueues", "max"),        # RSS 队列数取驱动允许的最大值
    ("*ReceiveBuffers", "max"),      # 收发缓冲区：驱动没给候选表时取 max(当前, 默认×2)
    ("*TransmitBuffers", "max"),
)


def _nic_adv_script(apply: bool) -> str:
    """网卡高级属性的 PowerShell 脚本：apply=True 调性能档，False 重置回驱动默认。"""
    if apply:
        pairs = ",".join(f"@('{kw}','{want}')" for kw, want in NIC_ADV_KEYWORDS)
        return (
            "$ErrorActionPreference='SilentlyContinue';"
            f"$targets=@({pairs});"
            "$changed=0;$skipped=0;$failed=0;"
            "Get-NetAdapter -Physical | ForEach-Object {"
            "$name=$_.Name;"
            "foreach($t in $targets){"
            "$kw=$t[0];$want=$t[1];"
            "$p=Get-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $kw -ErrorAction SilentlyContinue;"
            "if(-not $p){$skipped++;continue};"
            "$valid=@($p.ValidRegistryValues);"
            "if($want -eq 'max'){"
            "$nums=@($valid | Where-Object { $_ -match '^[0-9]+$' } | ForEach-Object { [int]$_ });"
            "if($nums.Count -gt 0){$want=[string](($nums | Measure-Object -Maximum).Maximum)}"
            "else{$cur=[int](@($p.RegistryValue)[0]);$def=[int]$p.DefaultRegistryValue;$want=[string]([Math]::Max($cur,$def*2))}"
            "} elseif($valid.Count -gt 0 -and ($valid -notcontains $want)){$skipped++;continue};"
            "if(@(@($p.RegistryValue) | Where-Object { $_ -ne $want }).Count -eq 0){continue};"
            "try{Set-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $kw -RegistryValue $want -NoRestart -ErrorAction Stop; $changed++}"
            "catch{$failed++}"
            "}"
            "};"
            "Write-Output ('nic_adv changed=' + $changed + ' skipped=' + $skipped + ' failed=' + $failed)"
        )
    kws = ",".join(f"'{kw}'" for kw, _ in NIC_ADV_KEYWORDS)
    return (
        "$ErrorActionPreference='SilentlyContinue';"
        f"$kws=@({kws});"
        "$restored=0;$failed=0;"
        "Get-NetAdapter -Physical | ForEach-Object {"
        "$name=$_.Name;"
        "foreach($kw in $kws){"
        "$p=Get-NetAdapterAdvancedProperty -Name $name -RegistryKeyword $kw -ErrorAction SilentlyContinue;"
        "if(-not $p){continue};"
        "$cur=(@($p.RegistryValue) -join ',');$def=(@($p.DefaultRegistryValue) -join ',');"
        "if($cur -eq $def){continue};"
        "try{Reset-NetAdapterAdvancedProperty -Name $name -DisplayName $p.DisplayName -NoRestart -ErrorAction Stop; $restored++}"
        "catch{$failed++}"
        "}"
        "};"
        "Write-Output ('nic_adv restored=' + $restored + ' failed=' + $failed)"
    )


def _nic_adv_command(apply: bool) -> list[str]:
    return [_powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", _nic_adv_script(apply)]


def build_dns_query(domain: str) -> bytes:
    """构造一个 A 记录的标准 DNS 查询包。"""
    tid = int(time.time() * 1000) & 0xFFFF
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in (domain or "").strip(".").split("."):
        raw = label.encode("ascii", "ignore")
        qname += bytes([len(raw)]) + raw
    qname += b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def dns_latency(server: str, domain: str = DNS_TEST_DOMAIN, timeout: float = 1.5) -> float | None:
    """向 server 发一个 UDP DNS 查询并计时（毫秒）；超时/出错返回 None。"""
    if not server:
        return None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        t0 = time.perf_counter()
        sock.sendto(build_dns_query(domain), (server, 53))
        data, _ = sock.recvfrom(512)
        elapsed = (time.perf_counter() - t0) * 1000
        return round(elapsed, 2) if len(data) >= 12 else None
    except OSError:
        return None
    finally:
        sock.close()


def rank_dns(servers: tuple[str, ...] | list[str] = DNS_CANDIDATES) -> list[dict[str, Any]]:
    """按响应延迟给候选 DNS 排序；超时的排最后且 latency_ms 为 None。"""
    rows = [{"server": s, "latency_ms": dns_latency(s)} for s in servers]
    rows.sort(key=lambda r: (r["latency_ms"] is None, r["latency_ms"] if r["latency_ms"] is not None else 1e9))
    return rows


# ---------------------------------------------------------------- 体检


def diagnose() -> list[TuneItem]:
    """只读体检：返回每一项的状态与建议；不修改任何系统设置。"""
    items: list[TuneItem] = []
    if not is_windows():
        items.append(TuneItem("platform", "平台", "unknown", platform.system(), "网速调优项目前只适配 Windows；质量监控与测速仍可用"))
        return items

    adapters = net_adapters()
    if not adapters:
        items.append(TuneItem("link", "物理链路", "warn", "没有已连接的物理网卡", "检查网线/Wi-Fi 是否断开"))
    for ad in adapters:
        if "loopback" in ad["description"].lower() or "npcap" in ad["description"].lower():
            continue
        mbps = _speed_mbps(ad["link_speed"])
        wireless = "802.11" in ad["media"] or "wireless" in ad["media"].lower()
        if mbps is None:
            items.append(TuneItem("link", f"物理链路（{ad['name']}）", "unknown", ad["link_speed"], ad["description"]))
        elif wireless:
            ok = mbps >= 400
            items.append(TuneItem(
                "link", f"物理链路（{ad['name']}，无线）", "ok" if ok else "warn", f"{mbps:g} Mbps",
                "无线协商速率" + ("正常" if ok else "偏低：靠近 AP、切 5GHz 或改用网线"),
            ))
        else:
            ok = mbps >= 1000
            items.append(TuneItem(
                "link", f"物理链路（{ad['name']}）", "ok" if ok else "warn", f"{mbps:g} Mbps",
                "千兆协商正常" if ok else "只协商到百兆：检查网线（Cat5e 以上）、网口与交换机是否千兆",
            ))

    wifi = wifi_status()
    if wifi:
        signal = wifi.get("signal_pct")
        rx = wifi.get("rx_mbps")
        low_signal = signal is not None and signal < 50
        low_rate = rx is not None and rx < 200
        items.append(TuneItem(
            "wifi", "无线信号", "warn" if (low_signal or low_rate) else "ok",
            f"SSID={wifi.get('ssid', '?')} 信号={signal if signal is not None else '?'}% 协商={rx if rx is not None else '?'} Mbps",
            "信号弱或协商速率低：靠近路由器 / 切 5GHz 频段" if (low_signal or low_rate) else "无线状态良好",
        ))
    else:
        items.append(TuneItem("wifi", "无线信号", "skip", "未连接 Wi-Fi", "有线连接不受影响"))

    tcp = tcp_global()
    if tcp:
        auto = _tcp_setting(tcp, "接收窗口自动调节", "auto-tun")
        auto_ok = "normal" in auto.lower() or "正常" in auto
        items.append(TuneItem("tcp_autotuning", "接收窗口自动调谐", "ok" if auto_ok else "warn", auto or "?",
                              "应为 normal；被改成 disabled/restricted 会限制大窗口吞吐", True))
        rss = _tcp_setting(tcp, "接收方缩放", "receive-side scaling", "rss")
        items.append(TuneItem("tcp_rss", "接收端缩放 RSS", "ok" if _looks_enabled(rss) else "warn", rss or "?",
                              "多核并行收包；应启用", True))
        ecn = _tcp_setting(tcp, "ECN")
        items.append(TuneItem("tcp_ecn", "ECN", "ok" if _looks_enabled(ecn) else "warn", ecn or "?",
                              "显式拥塞通知，减少丢包重传；应启用", True))
        heur = _tcp_setting(tcp, "启发式", "heuristics")
        if heur:
            items.append(TuneItem("tcp_heuristics", "TCP 启发式限速", "ok" if _looks_disabled(heur) else "warn", heur,
                                  "Windows 的启发式会按历史 RTT 压窗口；建议禁用", True))
        ts = _tcp_setting(tcp, "时间戳", "timestamps")
        if ts:
            items.append(TuneItem("tcp_timestamps", "RFC 1323 时间戳", "ok" if _looks_enabled(ts) else "warn", ts,
                                  "有助于 RTT 估算与大窗口；应启用", True))
        rsc = _tcp_setting(tcp, "接收段合并", "receive segment coalescing", "rsc")
        if rsc:
            items.append(TuneItem("tcp_rsc", "接收段合并 RSC", "ok" if _looks_enabled(rsc) else "warn", rsc or "?",
                                  "网卡侧合并数据包降低 CPU 占用；应启用", True))
        pacing = _tcp_setting(tcp, "节奏", "pacing")
        if pacing:
            pacing_ok = pacing.strip().lower() in ("always", "initialwindow")
            items.append(TuneItem("tcp_pacing", "TCP 节奏整形（pacing）",
                                  "ok" if pacing_ok else "warn", pacing,
                                  "按 pacing 节奏平滑发包，减少突发丢包；激进档（--max）设为 always", True))
        syn = _tcp_setting(tcp, "syn")
        if syn:
            items.append(TuneItem("tcp_synretry", "SYN 重试次数",
                                  "ok" if syn.strip() == "2" else "warn", syn,
                                  "默认 4 次；设为 2 掉线/换网后能更快判定失败并重试", True))

    supp = tcp_supplemental()
    if supp:
        congestion = _tcp_setting(supp, "拥塞控制提供程序", "congestion")
        if congestion:
            ok_cong = "cubic" in congestion.lower()
            items.append(TuneItem("tcp_congestion", "TCP 拥塞控制算法", "ok" if ok_cong else "warn",
                                  congestion, "Windows 11 默认 CUBIC；显式设为 cubic 即可", True))

    throttle = _reg_get(SYS_PROFILE_KEY, "NetworkThrottlingIndex")
    if throttle != NET_THROTTLING_OFF:
        items.append(TuneItem("throttling", "网络节流（NetworkThrottlingIndex）",
                              "warn" if throttle is not None else "unknown",
                              str(throttle) if throttle is not None else "未设置（默认 10）",
                              "默认每毫秒限 10 个包；设为 0xffffffff 关闭限流", True))
    else:
        items.append(TuneItem("throttling", "网络节流（NetworkThrottlingIndex）", "ok", "已关闭", ""))

    resp = _reg_get(SYS_PROFILE_KEY, "SystemResponsiveness")
    resp_ok = resp is not None and resp <= 10
    items.append(TuneItem("responsiveness", "多媒体系统响应度（SystemResponsiveness）",
                          "ok" if resp_ok else "warn",
                          str(resp) if resp is not None else "未设置（默认 20）",
                          "默认给多媒体保留 20% CPU；设为 0/10 让网络处理优先", True))

    limit = _reg_get(PSCHED_KEY, "NonBestEffortLimit")
    items.append(TuneItem("psched", "可保留带宽上限（NonBestEffortLimit）",
                          "ok" if limit == 0 else "warn",
                          str(limit) if limit is not None else "未设置（默认 80）",
                          "QoS 默认保留 20% 带宽；设为 0 不保留", True))

    power = wifi_power_ac()
    if power is not None:
        items.append(TuneItem("wifi_power", "无线网卡节能模式（已接通电源）",
                              "ok" if power == 0 else "warn", str(power),
                              "0=最高性能；非 0 时空闲会降功率，可能掉速/断流", True))

    current = dns_servers()
    candidates = rank_dns()
    fastest = next((r for r in candidates if r["latency_ms"] is not None), None)
    current_servers = [s for item in current for s in item["servers"]]
    current_rows = [{"server": s, "latency_ms": dns_latency(s)} for s in current_servers]
    worst_current = max((r["latency_ms"] for r in current_rows if r["latency_ms"] is not None), default=None)
    dns_ok = worst_current is not None and worst_current <= 60
    items.append(TuneItem(
        "dns", "DNS 延迟",
        "ok" if dns_ok else "warn" if current_servers else "unknown",
        f"当前 {current_servers or '未读取到'}；最快候选 {fastest['server'] if fastest else '?'} "
        f"({fastest['latency_ms'] if fastest else '?'} ms)",
        "校园网内网域名依赖校内 DNS；只想提速公网解析可用 --dns 把首选换成最快的公网 DNS"
        "（仅对自动获取 DNS 的接口生效，接口是静态 DNS 时会拒绝并提示）",
        True,
    ))
    return items


# ---------------------------------------------------------------- 调优（可逆）


def _tcp_fix_commands() -> list[tuple[str, str, list[str]]]:
    return [
        ("tcp_autotuning", "接收窗口自动调谐 → normal", ["netsh", "int", "tcp", "set", "global", "autotuninglevel=normal"]),
        ("tcp_rss", "接收端缩放 → enabled", ["netsh", "int", "tcp", "set", "global", "rss=enabled"]),
        ("tcp_ecn", "ECN → enabled", ["netsh", "int", "tcp", "set", "global", "ecncapability=enabled"]),
        ("tcp_timestamps", "RFC 1323 时间戳 → enabled", ["netsh", "int", "tcp", "set", "global", "timestamps=enabled"]),
        ("tcp_heuristics", "TCP 启发式 → disabled", ["netsh", "int", "tcp", "set", "global", "heuristics=disabled"]),
        ("tcp_rsc", "接收段合并 → enabled", ["netsh", "int", "tcp", "set", "global", "rsc=enabled"]),
        ("tcp_congestion", "拥塞控制 → cubic", ["netsh", "int", "tcp", "set", "supplemental", "template=internet", "congestionprovider=cubic"]),
    ]


def _powercfg_wifi(value: int) -> list[tuple[str, str, list[str]]]:
    return [
        ("wifi_power", f"无线节能模式 → {value}", ["powercfg", "/setacvalueindex", "SCHEME_CURRENT", WIFI_SUB_GUID, WIFI_SET_GUID, str(value)]),
        ("wifi_power_apply", "应用电源方案", ["powercfg", "/setactive", "SCHEME_CURRENT"]),
    ]


def apply_fixes(
    include_dns: bool = False,
    dry_run: bool = False,
    *,
    dns_servers_to_set: list[str] | None = None,
    aggressive: bool = False,
    allow_static_dns_overwrite: bool = False,
    stop: Any = None,
) -> list[FixResult]:
    """应用提速设置；每项独立，失败不拦后续。dry_run 只回报要做什么。

    aggressive=True（CLI 的 `tune --max`）再加两项低延迟设置：
    关闭网卡节能、关闭每接口的延迟 ACK/Nagle（TcpAckFrequency/TCPNoDelay）。

    include_dns=True 时（审查 P2-57）：改前把原接口的 DNS 配置（自动获取还是
    静态列表）记进 settings 供 restore 回滚；接口当前是静态 DNS 时必须显式
    传 allow_static_dns_overwrite=True 才覆盖，避免悄悄换掉校内 DNS。
    审查 monitor-concurrency-9：与 restore_defaults/CLI 串行执行。
    审查 monitor-concurrency-1：tune_dns_interface 的记录收敛到锁内、只在 DNS
    实际修改成功后才写（不再由 server/CLI 在门禁拦下时也无条件写）。
    审查 monitor-concurrency-8：先在进程锁外用可感知 stop 的跨进程文件锁排队，
    拿到文件锁后才进 _TUNE_LOCK 临界区（照 ddns._ddns_lock）；旧写法先持 RLock
    再等文件锁，同进程第二个线程会无超时地堵在 RLock 上、stop 也失效。
    审查 monitor-concurrency-2 / fix-regressions-1：「新版本接管」标记 tune_dns_managed
    只在 _apply_fixes_locked 的 include_dns 分支里、真正准备改 DNS 之前才落；锁忙 /
    不可用 / 停止等提前返回路径没改 DNS，不留标记，旧版存量（只有
    tune_dns_interface、无备份表）的 restore 仍会走 source=dhcp 迁移兜底。
    """
    stop = _effective_stop(stop)
    with _tune_process_lock(stop) as (status, detail):
        if status == "busy":
            return [_tune_busy_result("tune_busy")]
        if status == "unavailable":
            return [_tune_unavailable_result("tune_busy", detail)]
        if status == "stopped":
            return [_tune_stopped_result("tune_busy")]
        with _TUNE_LOCK:
            if stop is not None and stop.is_set():
                return [_tune_stopped_result("tune_busy")]
            return _apply_fixes_locked(
                include_dns=include_dns,
                dry_run=dry_run,
                dns_servers_to_set=dns_servers_to_set,
                aggressive=aggressive,
                allow_static_dns_overwrite=allow_static_dns_overwrite,
            )


def _apply_fixes_locked(
    include_dns: bool = False,
    dry_run: bool = False,
    *,
    dns_servers_to_set: list[str] | None = None,
    aggressive: bool = False,
    allow_static_dns_overwrite: bool = False,
) -> list[FixResult]:
    results: list[FixResult] = []

    def run_cmd(key: str, name: str, args: list[str]) -> None:
        command = " ".join(args)
        if dry_run:
            results.append(FixResult(key, name, command, True, "dry-run"))
            return
        rc, out = _run(args)
        results.append(FixResult(key, name, command, rc == 0, out[-200:] if out else ""))

    if not is_windows():
        results.append(FixResult("platform", "平台", "", False, "提速调优目前只支持 Windows"))
        return results

    for key, name, args in _tcp_fix_commands():
        run_cmd(key, name, args)

    reg_targets = [
        ("throttling", "关闭网络节流（NetworkThrottlingIndex=0xffffffff）", SYS_PROFILE_KEY, "NetworkThrottlingIndex", NET_THROTTLING_OFF),
        ("responsiveness", "SystemResponsiveness=0", SYS_PROFILE_KEY, "SystemResponsiveness", 0),
        ("psched", "保留带宽上限=0（NonBestEffortLimit）", PSCHED_KEY, "NonBestEffortLimit", 0),
    ]
    for key, name, path, value_name, value in reg_targets:
        if dry_run:
            results.append(FixResult(key, name, f"reg {path}\\{value_name}={value}", True, "dry-run"))
            continue
        ok, detail = _reg_set(path, value_name, value)
        results.append(FixResult(key, name, f"reg {path}\\{value_name}={value}", ok, detail))

    for key, name, args in _powercfg_wifi(0):
        run_cmd(key, name, args)

    if aggressive:
        run_cmd("nic_power", "网卡电源管理 → 禁用（不因省电断网）", _nic_power_command(True))
        run_cmd("nic_adv", "网卡高级属性 → 关中断合并/节能，RSS 队列与收发缓冲区调到上限", _nic_adv_command(True))
        run_cmd("qos_priority", "QoS 策略 → 本机 Python/服务进程流量 DSCP 46（EF）", _qos_policy_command(False))
        run_cmd(
            "tcp_pacing",
            "TCP 节奏整形 → always（按 pacing 平滑发包，减少突发丢包）",
            ["netsh", "int", "tcp", "set", "global", "pacingprofile=always"],
        )
        run_cmd(
            "tcp_synretry",
            "SYN 重试次数 → 2（掉线/换网后更快判定失败并重试）",
            ["netsh", "int", "tcp", "set", "global", "maxsynretransmissions=2"],
        )
        guids = active_ipv4_interfaces()
        if not guids:
            results.append(FixResult("tcp_low_latency", "关闭延迟 ACK / Nagle", "", False, "没有找到活动的 IPv4 接口"))
        for guid in guids:
            path = TCPIP_IFACE_KEY + "\\" + guid
            for value_name, value in TCP_LOW_LATENCY:
                command = f"reg {path}\\{value_name}={value}"
                if dry_run:
                    results.append(FixResult("tcp_low_latency", f"{value_name}={value}（{guid[:8]}…）", command, True, "dry-run"))
                    continue
                ok, detail = _reg_set(path, value_name, value)
                results.append(FixResult("tcp_low_latency", f"{value_name}={value}（{guid[:8]}…）", command, ok, detail))

    if include_dns:
        servers = list(dns_servers_to_set or [r["server"] for r in rank_dns() if r["latency_ms"] is not None][:2])
        if not servers:
            results.append(FixResult("dns", "切换 DNS", "", False, "没有可用的 DNS 候选"))
        else:
            # 只改一张网卡：最后一个非 loopback 接口（通常才是物理网卡）
            alias = dns_target_interface()
            if not alias:
                alias = dns_servers()[0]["interface"] if dns_servers() else ""
            if not alias:
                results.append(FixResult("dns", "切换 DNS", "", False, "读不到网卡名"))
            else:
                # 审查 P2-57：先备份原 DNS 配置；静态 DNS 要显式确认才覆盖。
                blocked = (
                    None if dry_run else _prepare_dns_change(alias, allow_static_dns_overwrite)
                )
                if blocked is not None:
                    results.append(blocked)
                else:
                    # 审查 fix-regressions-1：tune_dns_managed 只在 _prepare_dns_change
                    # 通过（确实要改 DNS）之后、发 netsh 之前才落。静态 DNS 门禁拦下 /
                    # 读不到快照 / 备份保存失败时走上面 blocked 分支，一条 netsh 都不发，
                    # 也不留 tune_dns_managed 或空备份表——旧版存量（只有
                    # tune_dns_interface）仍能靠 restore 的 source=dhcp 迁移兜底恢复。
                    # 走到这里说明 _prepare_dns_change 已把接口快照写进备份表
                    # （_dns_backup_recorded() 必为 True），原先在门禁前写的
                    # _save_dns_backup({}) 标记不再需要。
                    if not dry_run:
                        _mark_dns_managed()
                    dns_mark = len(results)
                    run_cmd("dns", f"首选 DNS → {servers[0]}（{alias}）",
                            ["netsh", "interface", "ipv4", "set", "dnsservers", "name=" + alias, "static", servers[0], "primary"])
                    if len(servers) > 1:
                        run_cmd("dns", f"备用 DNS → {servers[1]}（{alias}）",
                                ["netsh", "interface", "ipv4", "add", "dnsservers", "name=" + alias, servers[1], "index=2"])
                    # 审查 monitor-concurrency-1：tune_dns_interface 只在 DNS 真的
                    # 改成功时、在同一个 _TUNE_LOCK 临界区内记录（server/CLI 不再
                    # 在门禁拦下时也无条件写，restore 就不会把受保护的静态 DNS
                    # 兜底成 source=dhcp）。
                    if not dry_run:
                        dns_results = results[dns_mark:]
                        if dns_results and all(r.ok for r in dns_results):
                            _save_dns_interface(alias)
    return results


def restore_defaults(
    dry_run: bool = False,
    *,
    dns_interface: str = "",
    aggressive: bool = False,
    stop: Any = None,
) -> list[FixResult]:
    """把 apply_fixes 改过的项恢复成 Windows 默认值。

    DNS 按 tune --dns 改前记录的原始配置回滚（审查 P2-57）：原本是静态列表就
    恢复静态列表，只有原本是自动获取才 source=dhcp。没有记录 `dns_interface`
    时也不再碰本机其他手动配置的静态 DNS 接口（审查 P2-57 复核补充），只恢复
    自己改过、留有备份的接口；旧版本只记了接口名没备份时保留 source=dhcp 兜底。
    审查 monitor-concurrency-9：与 apply_fixes/CLI 串行执行。
    审查 monitor-concurrency-1/5：有 dns_interface 但备份里没有该接口时不再
    执行 source=dhcp（旧版本迁移兜底另行限定）；成功恢复的接口条目从备份删除，
    备份清空且 DNS 命令全成功时清掉 tune_dns_interface。
    审查 monitor-concurrency-8：先拿跨进程文件锁再进 _TUNE_LOCK（同 apply_fixes）。
    审查 monitor-concurrency-2：source=dhcp 迁移兜底只认「新版本从未接管过」的
    旧版存量记录（tune_dns_managed 标记不存在）。
    """
    stop = _effective_stop(stop)
    with _tune_process_lock(stop) as (status, detail):
        if status == "busy":
            return [_tune_busy_result("tune_busy")]
        if status == "unavailable":
            return [_tune_unavailable_result("tune_busy", detail)]
        if status == "stopped":
            return [_tune_stopped_result("tune_busy")]
        with _TUNE_LOCK:
            if stop is not None and stop.is_set():
                return [_tune_stopped_result("tune_busy")]
            return _restore_defaults_locked(
                dry_run=dry_run, dns_interface=dns_interface, aggressive=aggressive
            )


def _restore_defaults_locked(
    dry_run: bool = False,
    *,
    dns_interface: str = "",
    aggressive: bool = False,
) -> list[FixResult]:
    results: list[FixResult] = []

    def run_cmd(key: str, name: str, args: list[str]) -> bool:
        command = " ".join(args)
        if dry_run:
            results.append(FixResult(key, name, command, True, "dry-run"))
            return True
        rc, out = _run(args)
        results.append(FixResult(key, name, command, rc == 0, out[-200:] if out else ""))
        return rc == 0

    if not is_windows():
        results.append(FixResult("platform", "平台", "", False, "仅 Windows"))
        return results

    for key, name, args in [
        ("tcp_autotuning", "自动调谐 → normal（默认）", ["netsh", "int", "tcp", "set", "global", "autotuninglevel=normal"]),
        ("tcp_rss", "RSS → default", ["netsh", "int", "tcp", "set", "global", "rss=default"]),
        ("tcp_ecn", "ECN → default", ["netsh", "int", "tcp", "set", "global", "ecncapability=default"]),
        ("tcp_timestamps", "时间戳 → default", ["netsh", "int", "tcp", "set", "global", "timestamps=default"]),
        ("tcp_heuristics", "启发式 → default", ["netsh", "int", "tcp", "set", "global", "heuristics=default"]),
        ("tcp_rsc", "RSC → default", ["netsh", "int", "tcp", "set", "global", "rsc=default"]),
        ("tcp_congestion", "拥塞控制 → default", ["netsh", "int", "tcp", "set", "supplemental", "template=internet", "congestionprovider=default"]),
    ]:
        run_cmd(key, name, args)

    for key, name, path, value_name in [
        ("throttling", "删除 NetworkThrottlingIndex（回到默认）", SYS_PROFILE_KEY, "NetworkThrottlingIndex"),
        ("responsiveness", "删除 SystemResponsiveness（回到默认）", SYS_PROFILE_KEY, "SystemResponsiveness"),
        ("psched", "删除 NonBestEffortLimit（回到默认）", PSCHED_KEY, "NonBestEffortLimit"),
    ]:
        if dry_run:
            results.append(FixResult(key, name, f"reg delete {path}\\{value_name}", True, "dry-run"))
            continue
        ok, detail = _reg_delete(path, value_name)
        results.append(FixResult(key, name, f"reg delete {path}\\{value_name}", ok, detail))

    for key, name, args in _powercfg_wifi(1):
        run_cmd(key, name, args)

    if aggressive:
        for guid in active_ipv4_interfaces():
            path = TCPIP_IFACE_KEY + "\\" + guid
            for value_name, _ in TCP_LOW_LATENCY:
                if dry_run:
                    results.append(FixResult("tcp_low_latency", f"删除 {value_name}（{guid[:8]}…）", f"reg delete {path}\\{value_name}", True, "dry-run"))
                    continue
                ok, detail = _reg_delete(path, value_name)
                results.append(FixResult("tcp_low_latency", f"删除 {value_name}（{guid[:8]}…）", f"reg delete {path}\\{value_name}", ok, detail))
        run_cmd("nic_power", "网卡电源管理 → 恢复默认", _nic_power_command(False))
        run_cmd("nic_adv", "网卡高级属性 → 恢复驱动默认", _nic_adv_command(False))
        run_cmd("qos_priority", "移除 QoS 策略 CampusNet-Priority", _qos_policy_command(True))
        run_cmd(
            "tcp_pacing",
            "TCP 节奏整形 → default",
            ["netsh", "int", "tcp", "set", "global", "pacingprofile=default"],
        )
        run_cmd(
            "tcp_synretry",
            "SYN 重试次数 → 4（Windows 默认）",
            ["netsh", "int", "tcp", "set", "global", "maxsynretransmissions=4"],
        )

    # 审查 P2-57：DNS 恢复优先按改前备份回滚原始静态列表 / 自动获取。
    backup = _load_dns_backup()
    backup_recorded = _dns_backup_recorded()
    managed = _dns_managed_recorded()
    aliases: list[str] = []
    if dns_interface:
        aliases.append(dns_interface)
    # 备份里其它接口（apply 成功但 tune_dns_interface 写失败/过期）也要恢复。
    for alias in backup:
        if alias not in aliases:
            aliases.append(alias)
    if not aliases:
        results.append(FixResult(
            "dns",
            "DNS 未改动",
            "",
            True,
            "跳过：未记录到 tune --dns 改过的接口，不动手动配置的静态 DNS",
        ))
    dns_ok_all = True
    backup_changed = False
    for alias in aliases:
        entry = backup.get(alias)
        if isinstance(entry, dict):
            auto = bool(entry.get("auto", True))
            servers = [str(s).strip() for s in entry.get("servers") or [] if str(s).strip()]
            alias_ok = True
            if auto:
                alias_ok = run_cmd("dns", f"DNS 恢复自动获取（{alias}）",
                        ["netsh", "interface", "ipv4", "set", "dnsservers", "name=" + alias, "source=dhcp"]) and alias_ok
            elif servers:
                alias_ok = run_cmd("dns", f"DNS 恢复原静态首选 {servers[0]}（{alias}）",
                        ["netsh", "interface", "ipv4", "set", "dnsservers", "name=" + alias, "static", servers[0], "primary"]) and alias_ok
                for index, server in enumerate(servers[1:], start=2):
                    alias_ok = run_cmd("dns", f"DNS 恢复原静态备用 {server}（{alias}）",
                            ["netsh", "interface", "ipv4", "add", "dnsservers", "name=" + alias, server, f"index={index}"]) and alias_ok
            else:
                alias_ok = False
                results.append(FixResult(
                    "dns",
                    f"DNS 原配置没有记录到服务器地址（{alias}）",
                    "",
                    True,
                    "跳过：无法恢复原静态 DNS 列表",
                ))
            if alias_ok and not dry_run:
                # 审查 monitor-concurrency-5：恢复成功后删掉该接口的备份条目，
                # 否则下一次 --restore 还会拿旧快照把用户后来手动配的 DNS 改掉。
                backup.pop(alias, None)
                backup_changed = True
            elif not alias_ok:
                dns_ok_all = False
        elif dns_interface and alias == dns_interface and not backup_recorded and not managed:
            # 旧版本只记了接口名、没存原始配置：保留「恢复自动获取」的迁移兜底。
            # 审查 monitor-concurrency-1：新版本备份表存在（哪怕 {}）时不再兜底，
            # 防止「静态 DNS 被门禁拦下 → 仍记了接口名 → restore 误发 source=dhcp」。
            # 审查 monitor-concurrency-2 / fix-regressions-1：这个兜底只对真正旧版
            # 存量生效——新版本 apply_fixes 只有在 _apply_fixes_locked 的 include_dns
            # 分支 _prepare_dns_change 通过后（备份表已写入、即将发 netsh）才写
            # tune_dns_managed；锁忙 / 不可用 / 被停止 / 无 DNS 候选 / 静态 DNS 门禁
            # 拦下等不改 DNS 的路径都不留标记，旧版存量仍可走这里恢复。
            ok = run_cmd("dns", f"DNS 恢复自动获取（{alias}）",
                    ["netsh", "interface", "ipv4", "set", "dnsservers", "name=" + alias, "source=dhcp"])
            if ok:
                backup_changed = True
            else:
                dns_ok_all = False
        elif dns_interface and alias == dns_interface:
            results.append(FixResult(
                "dns",
                f"DNS 未改动（{alias}）",
                "",
                True,
                "跳过：没有该接口的原始 DNS 备份，不把它改成自动获取",
            ))
            backup_changed = True
    if backup_changed and not dry_run:
        saved = _save_dns_backup(backup)
        if not saved:
            results.append(FixResult(
                "dns", "清理 DNS 回滚记录", "", False, "回滚记录清理失败，下次恢复可能重复回滚"
            ))
        elif not backup and dns_ok_all:
            # 备份清空且本轮回滚命令全部成功：清掉 tune_dns_interface，
            # 之后再来 --restore 不会对已恢复的接口重复动作（审查 monitor-concurrency-5）。
            _save_dns_interface("")
    return results


# ---------------------------------------------------------------- 测速


def _v6_create_connection(
    address: tuple[str, int],
    timeout: float | object = socket._GLOBAL_DEFAULT_TIMEOUT,
    source_address: tuple[str, int] | None = None,
) -> socket.socket:
    """只按 IPv6（AAAA）解析并连接；没有 IPv6 路由 / 没有 AAAA 时抛 OSError。"""
    host, port = address
    infos = socket.getaddrinfo(str(host).strip("[]"), port, socket.AF_INET6, socket.SOCK_STREAM)
    last: OSError | None = None
    for family, socktype, proto, _canon, sockaddr in infos:
        sock = socket.socket(family, socktype, proto)
        try:
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)  # type: ignore[arg-type]
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise last or OSError("没有可用的 IPv6 地址")


_IP_UNICAST_IF = 31  # Windows IPPROTO_IP 层的 IP_UNICAST_IF（ws2ipdef.h），值=网络字节序接口索引
_BIND_HINT_TTL = 120.0
_BIND_HINT_CACHE: dict[str, tuple[float, int, tuple[str, ...]]] = {}
# 只查这一个 IP 的接口索引与 DNS：比 failover 的全量 Get-NetIPConfiguration 快一倍多
# （实测 3.1s vs 7.6s，PowerShell 启动才是大头）；ip 已过 IPv4Address 校验才拼进脚本。
_PS_BIND_HINT = (
    "$a = Get-NetIPAddress -AddressFamily IPv4 -IPAddress '__IP__' -ErrorAction SilentlyContinue "
    "| Select-Object -First 1; if ($a) { [pscustomobject]@{ Index = [int]$a.InterfaceIndex; "
    "Dns = @((Get-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex "
    "-AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses) } | ConvertTo-Json -Compress }"
)


def _bind_hint(source_ip: str) -> tuple[int, tuple[str, ...]]:
    """source_ip 对应网卡的 (接口索引, DNS 服务器)；枚举失败返回 (0, ())。

    代理 TUN（Clash/Mihomo）接管默认路由后，系统 DNS 会把测速域名解析成
    198.18.0.0/15 的 fake-IP；绑源地址的连接去连 fake-IP 必然超时（两块物理网卡
    都会 timeout）。这里取网卡自己的 DNS，改用绑源地址的 UDP 直查真实 A 记录。
    """
    try:
        ipaddress.IPv4Address(source_ip)
    except ValueError:
        return 0, ()
    now = time.monotonic()
    hit = _BIND_HINT_CACHE.get(source_ip)
    if hit is not None and now - hit[0] < _BIND_HINT_TTL:
        return hit[1], hit[2]
    if_index, dns = 0, ()
    try:
        from . import failover as failover_mod

        if failover_mod._is_windows():
            data = failover_mod._powershell_json(_PS_BIND_HINT.replace("__IP__", source_ip), timeout=10.0)
            if isinstance(data, dict):
                if_index = int(data.get("Index") or 0)
                dns = tuple(failover_mod._clean_dns(data.get("Dns")))
        else:
            for item in failover_mod.adapters(include_virtual=True):
                if item.ip == source_ip:
                    if_index, dns = int(item.index or 0), tuple(item.dns or ())
                    break
    except Exception:  # noqa: BLE001 - 枚举失败退化为只绑源地址
        pass
    _BIND_HINT_CACHE[source_ip] = (now, if_index, dns)
    return if_index, dns


def _bound_candidates(host: str, port: int, dns: tuple[str, ...], source_ip: str) -> list[tuple[str, int]]:
    """按网卡解析目标地址：过滤 TUN fake-IP，系统解析全是假地址时问网卡 DNS。"""
    host = str(host or "").strip().strip("[]")
    if not host:
        return []
    try:
        ipaddress.IPv4Address(host)
        return [(host, port)]
    except ValueError:
        pass
    from . import failover as failover_mod

    addrs: list[str] = []
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, OverflowError, UnicodeError):
        infos = []
    for info in infos or []:
        try:
            ip = str(info[4][0])
        except (IndexError, TypeError, ValueError):
            continue
        if ip and ip not in addrs:
            addrs.append(ip)
    real = [ip for ip in addrs if not failover_mod._is_fake_ip(ip)]
    if real:
        return [(ip, port) for ip in real]
    resolved: list[str] = []
    for server in dns:
        for ip in failover_mod._dns_query_a(server, host, source_ip=source_ip, timeout=1.5):
            if ip and not failover_mod._is_fake_ip(ip) and ip not in resolved:
                resolved.append(ip)
        if resolved:
            break
    return [(ip, port) for ip in resolved]


def _make_bound_create_connection(source_ip: str, *, if_index: int = 0, dns: tuple[str, ...] = ()):
    """按网卡源地址绑定的 socket.create_connection 替身。

    - 域名解析走 _bound_candidates（绕开 TUN fake-IP，改用真实 IP 连接）；
    - Windows 上额外设 IP_UNICAST_IF，把出接口钉在源地址所在网卡；
    - 同时用 source_address 绑源（strong host 模型下 bind 到本地 IP 即锁定接口）。
    """

    def _create(
        address: tuple[str, int],
        timeout: float | object = socket._GLOBAL_DEFAULT_TIMEOUT,
        source_address: tuple[str, int] | None = None,
    ) -> socket.socket:
        host, port = str(address[0]), int(address[1])
        candidates = _bound_candidates(host, port, dns, source_ip)
        if not candidates:
            raise OSError(
                f"按网卡解析 {host} 失败：系统 DNS 只给了代理 TUN fake-IP，且网卡 DNS 没查到真实地址"
            )
        last: OSError | None = None
        for ip, dest_port in candidates:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    sock.settimeout(timeout)  # type: ignore[arg-type]
                if is_windows() and if_index > 0:
                    try:
                        sock.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF, struct.pack("!I", int(if_index)))
                    except OSError:
                        pass
                sock.bind(source_address or (source_ip, 0))
                sock.connect((ip, dest_port))
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                return sock
            except OSError as exc:
                last = exc
                sock.close()
        raise last or OSError(f"无法连接到 {host}")

    return _create


def _bound_creator(source_ip: str):
    """空 source_ip 返回 None；回环源地址不需要查网卡（测试里的 127.0.0.1 走系统解析）。"""
    if not source_ip:
        return None
    try:
        is_loop = ipaddress.IPv4Address(source_ip).is_loopback
    except ValueError:
        is_loop = False
    if_index, dns = (0, ()) if is_loop else _bind_hint(source_ip)
    return _make_bound_create_connection(source_ip, if_index=if_index, dns=dns)


def _opener(source_ip: str = "", ipv6: bool = False):
    """测速直连：不读 http_proxy（校园网门户是内网地址，代理到不了）。

    source_ip 非空时把每条连接绑到该本地 IPv4（多网卡时指定走哪块网卡）；
    ipv6=True 时只解析 AAAA 并走 IPv6 连接。两者都设时按源地址 + IPv6 绑定。
    绑源地址的 IPv4 路径走 _bound_creator：过滤 TUN fake-IP、用网卡 DNS 查真实
    地址、Windows 上补 IP_UNICAST_IF，否则代理 TUN 下按网卡测速全部超时。
    那块网卡 / IPv6 没有到目标的链路时连不上，worker 里记错误、这条流不计字节。
    审查 security-surface-4：不再用 urllib.request.build_opener（它会补上默认的
    FTPHandler/FileHandler/DataHandler，且默认重定向放行 ftp://）；只装 HTTP/HTTPS
    处理器与只认 http(s) 的重定向处理器（probe._HttpOnlyRedirect 同口径）。
    """
    ctx = tls_mod.portal_context(False)
    if not source_ip and not ipv6:
        handlers: list[Any] = [
            probe_mod._NoProxy(),
            probe_mod._HttpOnlyRedirect(),
            urllib.request.HTTPHandler(),
            urllib.request.HTTPSHandler(context=ctx),
        ]
    else:
        bound_creator = None if ipv6 else _bound_creator(source_ip)

        class _BoundHTTPConnection(http.client.HTTPConnection):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                if source_ip:
                    kwargs.setdefault("source_address", (source_ip, 0))
                super().__init__(*args, **kwargs)
                if ipv6:
                    self._create_connection = _v6_create_connection
                elif bound_creator is not None:
                    self._create_connection = bound_creator

        class _BoundHTTPSConnection(http.client.HTTPSConnection):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                if source_ip:
                    kwargs.setdefault("source_address", (source_ip, 0))
                super().__init__(*args, **kwargs)
                if ipv6:
                    self._create_connection = _v6_create_connection
                elif bound_creator is not None:
                    self._create_connection = bound_creator

        class _BoundHTTPHandler(urllib.request.HTTPHandler):
            def http_open(self, req: urllib.request.Request) -> Any:
                return self.do_open(_BoundHTTPConnection, req)

        class _BoundHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req: urllib.request.Request) -> Any:
                return self.do_open(_BoundHTTPSConnection, req, context=ctx)

        handlers = [
            probe_mod._NoProxy(),
            probe_mod._HttpOnlyRedirect(),
            _BoundHTTPHandler(),
            _BoundHTTPSHandler(),
        ]
    opener = urllib.request.OpenerDirector()
    for handler in (
        *handlers,
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        urllib.request.UnknownHandler(),
    ):
        opener.add_handler(handler)
    opener.addheaders = [("User-Agent", stealth.user_agent()), ("Cache-Control", "no-cache")]
    return opener


def _wait_speedtest_seconds(
    seconds: float,
    threads: list[threading.Thread],
    counts: list[int] | None = None,
) -> None:
    """测速计时等待的注入点：默认睡满 seconds，测试可 monkeypatch 本函数。

    审查 tests-quality-6：旧测试用 sys._getframe(1) 读生产函数的局部变量名
    threads/counts 来决定何时提前收工，改个局部变量名就静默退回固定 0.2 秒
    sleep（Windows 偶发红复发且无告警）。现在把「等哪些线程、看哪份计数」显式
    传给这个函数，测试只 monkeypatch 它，不碰全进程 time.sleep，也不依赖帧内省。
    """
    time.sleep(seconds)


def _speedtest_targets(
    targets: list[str],
    streams: int = DEFAULT_STREAMS,
    seconds: float = DEFAULT_SPEEDTEST_SECONDS,
    timeout: float = 15.0,
    source_ip: str = "",
    ipv6: bool = False,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    """在给定的测速源集合上跑并发下载；第 idx 条流固定用 targets[idx % len]。

    流到源的分配是轮询：N 条流分给 M 个源，每个源分到 ceil/floor(N/M) 条。
    每条流独立计数，单条流挂了只在 errors 里记一笔，不影响其它流与总和。
    stop：调用方传入的外部停止事件（只读，本函数**不改动**它）；计时结束只
    置位内部另建的 read_stop（审查 monitor-concurrency-1：旧写法直接把调用方
    的事件 set 掉，speedtest_auto 的候选回退在首候选结束瞬间就被自己的 stop
    打断，bufferbloat 永远只试第一个源）。
    """
    streams = max(1, min(int(streams), 16))
    seconds = max(1.0, min(float(seconds), 60.0))
    if source_ip and not ipv6:
        # 预热：Windows 上查网卡索引/DNS 要走 PowerShell（实测 3–7 秒），放到计时
        # 窗口之外；否则几条流同时首次枚举，头几秒全耗在枚举上，3 秒测速颗粒无收。
        _bind_hint(source_ip)
    read_stop = threading.Event()

    def halted() -> bool:
        return read_stop.is_set() or (stop is not None and stop.is_set())

    counts = [0] * streams
    errors: list[str] = []

    def worker(idx: int) -> None:
        target = targets[idx % len(targets)]
        try:
            opener = _opener(source_ip, ipv6) if (source_ip or ipv6) else _opener()
            with opener.open(target, timeout=timeout) as resp:
                while not halted():
                    chunk = resp.read(SPEEDTEST_CHUNK)
                    # 审查 monitor-concurrency-7：stop 之后才读完的整块不能再计入
                    # 分子（elapsed 在 stop 时刻就截断了，慢链路会虚高数倍）。
                    if not chunk or halted():
                        break
                    counts[idx] += len(chunk)
        except Exception as exc:  # noqa: BLE001 - 单个流失败只记录
            errors.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(streams)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    _wait_speedtest_seconds(seconds, threads)
    read_stop.set()
    # 计时到「停止」为止：join 等待卡住的流可能多出十几秒，算进去会低估吞吐。
    # 审查 monitor-concurrency-7：分子在 stop 时刻立刻快照，与 elapsed 同一时刻，
    # 不再等 join 之后才 sum（那时 stop 后才读完的块已被计入）。
    elapsed = max(0.001, time.perf_counter() - t0)
    total = sum(counts)
    for t in threads:
        t.join(timeout=timeout)
    mbps = total * 8 / elapsed / 1_000_000
    out: dict[str, Any] = {
        "ok": total > 0,
        "mbps": round(mbps, 2),
        "bytes": total,
        "seconds": round(elapsed, 2),
        "streams": streams,
        "url": targets[0],
        "urls": list(targets),
        "errors": errors[:3],
    }
    if ipv6:
        out["ipv6"] = True
    return out


def _is_http_url(url: str) -> bool:
    """测速地址是否可用（http/https 且能解析）。

    审查 cli-api-6：畸形 url（如 ``http://[bad``、端口越界）会让 urlsplit/.port
    抛 ValueError；这里按「不可用」处理，不让异常冒成 HTTP 500 / CLI traceback。
    """
    try:
        parts = safe_urlsplit(url)
        _ = parts.port
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)


def speedtest(
    url: str = "",
    streams: int = DEFAULT_STREAMS,
    seconds: float = DEFAULT_SPEEDTEST_SECONDS,
    timeout: float = 15.0,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    """多线程并发下载，返回总吞吐 Mbps（bytes*8/elapsed/1e6）。"""
    target = (url or DEFAULT_SPEEDTEST_URL).strip()
    try:
        parts = safe_urlsplit(target)
        _ = parts.port
    except ValueError:
        return {"ok": False, "error": f"url 不合法: {target}", "mbps": 0.0}
    if parts.scheme.lower() not in ("http", "https"):
        return {"ok": False, "error": f"只支持 http/https: {target}", "mbps": 0.0}
    if stop is not None and stop.is_set():
        return {"ok": False, "skipped": "stopped", "mbps": 0.0, "error": "测速已停止"}
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result()
        kwargs: dict[str, Any] = {}
        if stop is not None and _accepts_kwarg(_speedtest_targets, "stop"):
            kwargs["stop"] = stop
        return _speedtest_targets(
            [target], streams=streams, seconds=seconds, timeout=timeout, **kwargs
        )


def speedtest_multi(
    urls: tuple[str, ...] | list[str] | None = None,
    streams: int = DEFAULT_STREAMS,
    seconds: float = DEFAULT_SPEEDTEST_SECONDS,
    timeout: float = 15.0,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    """多源并发聚合测速：并发流轮询摊到多个镜像上，吞吐相加。

    单源测速看不出「对端按连接/按源限速」和「本机链路余量」的区别；把流
    同时打到多个镜像，测到的总和才是这台机器真正能跑到的下行天花板。
    urls 缺省用 SPEEDTEST_CANDIDATES（三路镜像）；非 http/https 的源丢掉，
    全丢光就返回失败。
    """
    candidates = [u.strip() for u in (urls or SPEEDTEST_CANDIDATES) if u and u.strip()]
    valid = [u for u in candidates if _is_http_url(u)]
    if not valid:
        return {"ok": False, "error": "没有可用的 http/https 测速地址", "mbps": 0.0}
    if stop is not None and stop.is_set():
        return {"ok": False, "skipped": "stopped", "mbps": 0.0, "error": "测速已停止"}
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result()
        kwargs: dict[str, Any] = {}
        if stop is not None and _accepts_kwarg(_speedtest_targets, "stop"):
            kwargs["stop"] = stop
        return _speedtest_targets(valid, streams=streams, seconds=seconds, timeout=timeout, **kwargs)


def speedtest_ipv6(
    urls: tuple[str, ...] | list[str] | None = None,
    streams: int = DEFAULT_STREAMS,
    seconds: float = DEFAULT_SPEEDTEST_SECONDS,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """强制走 IPv6（只解析 AAAA）测速；本机没有 IPv6 路由时各流报错、ok=False。"""
    candidates = [u.strip() for u in (urls or IPV6_SPEEDTEST_CANDIDATES) if u and u.strip()]
    valid = [u for u in candidates if _is_http_url(u)]
    if not valid:
        return {"ok": False, "error": "没有可用的 http/https 测速地址", "mbps": 0.0, "ipv6": True}
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result("ipv6")
        result = _speedtest_targets(valid, streams=streams, seconds=seconds, timeout=timeout, ipv6=True)
    result["ipv6"] = True
    return result


def _upload_connection(url: str, timeout: float, source_ip: str = "") -> tuple[http.client.HTTPConnection, str]:
    """建一条指向上传端点的连接，返回 (连接, 请求路径)。"""
    try:
        parts = safe_urlsplit(url)
        port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise ValueError(f"url 不合法: {url}") from exc
    host = parts.hostname or ""
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    source = (source_ip, 0) if source_ip else None
    if parts.scheme.lower() == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=tls_mod.portal_context(False), source_address=source
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout, source_address=source)
    if source_ip:
        creator = _bound_creator(source_ip)
        if creator is not None:
            conn._create_connection = creator
    return conn, path


def _start_upload_request(conn: http.client.HTTPConnection, path: str, length: int) -> None:
    """发一个 POST 的请求头（正文由调用方按块灌）。"""
    conn.putrequest("POST", path, skip_accept_encoding=True)
    conn.putheader("User-Agent", stealth.user_agent())
    conn.putheader("Content-Type", "application/octet-stream")
    conn.putheader("Cache-Control", "no-cache")
    conn.putheader("Content-Length", str(length))
    conn.endheaders()


def _upload_stream(
    url: str, stop: threading.Event, timeout: float, counts: list[int], idx: int, source_ip: str = ""
) -> None:
    """一条上传流：每轮 POST 一个 UPLOAD_REQUEST_BYTES 大小的体，发完读响应、复用连接继续。

    stop 置位时当前请求写一半就放弃——不等响应，直接关连接。
    """
    conn, path = _upload_connection(url, timeout, source_ip)
    chunk = b"\0" * UPLOAD_CHUNK
    try:
        while not stop.is_set():
            _start_upload_request(conn, path, UPLOAD_REQUEST_BYTES)
            sent = 0
            while sent < UPLOAD_REQUEST_BYTES and not stop.is_set():
                conn.send(chunk)
                sent += len(chunk)
                # 审查 monitor-concurrency-7：stop 之后才从 send 阻塞里返回的块
                # 不能再计入分子（elapsed 在 stop 时刻截断，上传同样会虚高）。
                if stop.is_set():
                    break
                counts[idx] += len(chunk)
            if stop.is_set():
                break
            if sent >= UPLOAD_REQUEST_BYTES:
                resp = conn.getresponse()
                resp.read()
                if resp.will_close:
                    conn.close()
                    conn, path = _upload_connection(url, timeout, source_ip)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def speedtest_upload(
    urls: tuple[str, ...] | list[str] | None = None,
    streams: int = DEFAULT_STREAMS,
    seconds: float = DEFAULT_SPEEDTEST_SECONDS,
    timeout: float = 15.0,
    source_ip: str = "",
) -> dict[str, Any]:
    """多线程并发上传测速（POST 灌数据到 __up 这类端点），返回上行吞吐 Mbps。

    与下载测速对称：N 条流各一条 keep-alive 连接，每轮 POST 16 MiB 的体、
    发完读掉 200 响应再发下一轮；TCP 背压让 send 阻塞，测到的就是真实上行速率。
    到点就停、当前请求不等响应直接关连接。
    """
    candidates = [u.strip() for u in (urls or UPLOAD_SPEEDTEST_CANDIDATES) if u and u.strip()]
    valid = [u for u in candidates if _is_http_url(u)]
    if not valid:
        return {"ok": False, "error": "没有可用的 http/https 上传测速地址", "mbps": 0.0, "upload": True}
    streams = max(1, min(int(streams), 16))
    seconds = max(1.0, min(float(seconds), 60.0))
    if source_ip and not source_ip.startswith("127."):
        _bind_hint(source_ip)  # 同 _speedtest_targets：枚举网卡放在计时窗口外
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result("upload")
        stop = threading.Event()
        counts = [0] * streams
        errors: list[str] = []

        def worker(idx: int) -> None:
            target = valid[idx % len(valid)]
            try:
                _upload_stream(target, stop, timeout, counts, idx, source_ip=source_ip)
            except Exception as exc:  # noqa: BLE001 - 单个流失败只记录
                errors.append(f"{type(exc).__name__}: {exc}")

        threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(streams)]
        t0 = time.perf_counter()
        for t in threads:
            t.start()
        _wait_speedtest_seconds(seconds, threads, counts)
        stop.set()
        elapsed = max(0.001, time.perf_counter() - t0)
        # 审查 monitor-concurrency-7：分子与 elapsed 同一时刻快照，不再等 join。
        total = sum(counts)
        for t in threads:
            t.join(timeout=timeout)
    mbps = total * 8 / elapsed / 1_000_000
    return {
        "ok": total > 0,
        "mbps": round(mbps, 2),
        "bytes": total,
        "seconds": round(elapsed, 2),
        "streams": streams,
        "url": valid[0],
        "urls": list(valid),
        "errors": errors[:3],
        "upload": True,
    }


def _resolve_bind(bind: str) -> tuple[str, str]:
    """把 --bind 的「网卡名或 IPv4」解析成 (名字, IPv4)；找不到返回 ("", "")。"""
    raw = (bind or "").strip()
    if not raw:
        return "", ""
    try:
        ipaddress.IPv4Address(raw)
        return raw, raw
    except ValueError:
        pass
    from . import access as access_mod

    low = raw.lower()
    adapters = access_mod.physical_ipv4_addresses()
    for name, ip in adapters:
        if name.lower() == low:
            return name, ip
    for name, ip in adapters:
        if low in name.lower():
            return name, ip
    return "", ""


def _bound_targets(
    valid: list[str],
    streams: int,
    seconds: float,
    timeout: float,
    source_ip: str,
) -> dict[str, Any]:
    """按网卡绑源测速的候选回退：先多源并发跑一遍（流轮询分给前 min(streams, 源数)
    个源）；没跑出数据时，再对上一轮**没被流覆盖到**的候选逐个整组流重试——
    直连路径上首源被挡/超慢时，不至于让只分到死源的流白等，也不重复跑已试过的源。"""
    result = _speedtest_targets(valid, streams=streams, seconds=seconds, timeout=timeout, source_ip=source_ip)
    if result.get("ok"):
        return result
    for target in valid[min(streams, len(valid)):]:
        r = _speedtest_targets([target], streams=streams, seconds=seconds, timeout=timeout, source_ip=source_ip)
        if r.get("ok"):
            return r
        result = r if r.get("errors") else result
    return result


def speedtest_bound(
    bind: str,
    urls: tuple[str, ...] | list[str] | None = None,
    streams: int = DEFAULT_STREAMS,
    seconds: float = DEFAULT_SPEEDTEST_SECONDS,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """绑定指定网卡（名字或本机 IPv4）的源地址测速，用来指定走哪块网卡。"""
    name, ip = _resolve_bind(bind)
    if not ip:
        return {"ok": False, "error": f"找不到网卡或 IPv4: {bind}", "mbps": 0.0}
    candidates = [u.strip() for u in (urls or SPEEDTEST_CANDIDATES) if u and u.strip()]
    valid = [u for u in candidates if _is_http_url(u)]
    if not valid:
        return {"ok": False, "error": "没有可用的 http/https 测速地址", "mbps": 0.0}
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result("bind")
        result = _bound_targets(valid, streams, seconds, timeout, ip)
    result["bind"] = {"name": name, "ip": ip}
    return result


def speedtest_interfaces(
    urls: tuple[str, ...] | list[str] | None = None,
    streams: int = 2,
    seconds: float = 3.0,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """每块物理网卡各绑自己的源 IP 测一遍，比较各出口的链路余量。

    返回 {ok, mbps（最佳的那块）, best, interfaces: [{name, ip, ok, mbps, bytes, seconds, errors}]}；
    某块网卡没有到目标的链路时它那行 ok=False，不影响其它网卡。
    """
    from . import access as access_mod

    candidates = [u.strip() for u in (urls or SPEEDTEST_CANDIDATES) if u and u.strip()]
    valid = [u for u in candidates if _is_http_url(u)]
    if not valid:
        return {"ok": False, "error": "没有可用的 http/https 测速地址", "mbps": 0.0, "interfaces": []}
    adapters = access_mod.physical_ipv4_addresses()
    if not adapters:
        return {"ok": False, "error": "没有找到活动的物理网卡（IPv4）", "mbps": 0.0, "interfaces": []}
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result("interfaces")
        rows: list[dict[str, Any]] = []
        for name, ip in adapters:
            r = _bound_targets(valid, streams, seconds, timeout, ip)
            rows.append(
                {
                    "name": name,
                    "ip": ip,
                    "ok": bool(r.get("ok")),
                    "mbps": r.get("mbps", 0.0),
                    "bytes": r.get("bytes", 0),
                    "seconds": r.get("seconds", 0.0),
                    "errors": list(r.get("errors") or []),
                }
            )
    best = max((r for r in rows if r["ok"]), key=lambda r: r["mbps"], default=None)
    return {"ok": best is not None, "mbps": best["mbps"] if best else 0.0, "best": best, "interfaces": rows}


def speedtest_auto(
    urls: tuple[str, ...] | list[str] | None = None,
    streams: int = DEFAULT_STREAMS,
    seconds: float = DEFAULT_SPEEDTEST_SECONDS,
    stop: threading.Event | None = None,
) -> dict[str, Any]:
    """按候选列表依次测速，返回第一个测到数据的源，并附上尝试过的源。

    stop：外部停止事件（bufferbloat 用）。置位后候选之间不再继续尝试，
    并透传给 speedtest → _speedtest_targets，让慢连接尽早放弃。
    """
    tried: list[str] = []
    last: dict[str, Any] = {"ok": False, "mbps": 0.0, "errors": ["没有可用测速地址"]}
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result()
        for url in urls or SPEEDTEST_CANDIDATES:
            if stop is not None and stop.is_set():
                last["skipped"] = "stopped"
                break
            tried.append(url)
            kwargs: dict[str, Any] = {"url": url, "streams": streams, "seconds": seconds}
            if stop is not None and _accepts_kwarg(speedtest, "stop"):
                kwargs["stop"] = stop
            last = speedtest(**kwargs)
            last["tried"] = tried
            if last.get("ok"):
                return last
    last["tried"] = tried
    return last


def speedtest_squeeze(
    urls: tuple[str, ...] | list[str] | None = None,
    seconds: float = SQUEEZE_SECONDS,
    schedule: tuple[int, ...] = SQUEEZE_SCHEDULE,
    gain: float = SQUEEZE_GAIN,
    multi: bool = False,
) -> dict[str, Any]:
    """榨干测速：并发流逐档加码（4 → 8 → 16），直到吞吐不再明显上涨。

    每档用 speedtest_auto 跑一遍（multi=True 时改用 speedtest_multi，把流
    摊到全部镜像上）；下一档相对当前最佳吞吐的增幅 < gain（默认 5%）就停，
    避免继续加流白耗资源。返回最佳档的完整结果，附 ramp 明细（每档
    streams / mbps / ok）与 squeezed=True。第一档就失败（所有源都连不上）
    时直接返回失败结果，不空转后续档位。
    """
    ramp: list[dict[str, Any]] = []
    best: dict[str, Any] | None = None
    last: dict[str, Any] = {"ok": False, "mbps": 0.0, "errors": ["没有可用测速地址"]}
    with _speed_guard() as acquired:
        if not acquired:
            return _speed_busy_result()
        for streams in schedule:
            if multi:
                result = speedtest_multi(urls=urls, streams=streams, seconds=seconds)
            else:
                result = speedtest_auto(urls=urls, streams=streams, seconds=seconds)
            last = result
            mbps = float(result.get("mbps", 0.0) or 0.0)
            ramp.append(
                {
                    "streams": streams,
                    "ok": bool(result.get("ok")),
                    "mbps": mbps,
                    "url": result.get("url", ""),
                }
            )
            if not result.get("ok"):
                break
            if best is None:
                best = result
                continue
            prev = float(best.get("mbps", 0.0) or 0.0)
            if prev <= 0 or (mbps - prev) / prev < gain:
                break  # 加流不再明显上涨：已经摸到天花板
            if mbps > prev:
                best = result
    out = dict(best if best is not None else last)
    out["squeezed"] = True
    out["ramp"] = ramp
    return out


# ---------------------------------------------------------------- bufferbloat

BLOAT_GRADES = ((5.0, "A"), (30.0, "B"), (60.0, "C"), (100.0, "D"))
BLOAT_SECONDS = 5.0
# 审查 monitor-concurrency-8：每个候选测速最坏要等满一次连接超时（出站被封时
# 阻塞在 open 而不是立即拒绝）。bufferbloat 的 join 超时按候选数折算，不能再用
# 固定的 seconds+20 盖不住「3 候选 × 15 秒」。
DEFAULT_SPEEDTEST_TIMEOUT = 15.0
BLOAT_JOIN_GRACE = 5.0


def bloat_grade(bloat_ms: float) -> str:
    """把满载相对空载的延迟增量（ms）分级：A 最好，F 最差。"""
    for limit, grade in BLOAT_GRADES:
        if bloat_ms <= limit:
            return grade
    return "F"


def bufferbloat(
    urls: tuple[str, ...] | list[str] | None = None,
    streams: int = DEFAULT_STREAMS,
    seconds: float = BLOAT_SECONDS,
    multi: bool = False,
    gateway: str = "",
    upload: bool = False,
) -> dict[str, Any]:
    """测 bufferbloat：空载 ping 默认网关 → 边下载边 ping → 算延迟增量。

    下载期间延迟涨得越多，说明链路缓冲越容易被灌满（队友卡、游戏跳 ping
    的根源）。返回 {ok, idle_ms, loaded_ms, bloat_ms, grade, speed_mbps, ...}；
    没有默认网关、网关不回 ICMP 或下载源不可用（造不出负载）时 ok=False，
    不会把负载不足误判成 A 级。

    upload=True 时再跑一轮上行负载（speedtest_upload 灌 __up）并同样采样网关
    延迟；两个方向取延迟增量更差的一边评级（上行带宽窄，常比下行更堵）。此时
    loaded_ms/bloat_ms/grade 是较差方向的取值，另给 download_*/upload_* 明细；
    上传负载造不出来时 upload_ok=False、评级仍按下行。
    """
    from . import quality as quality_mod

    gw = (gateway or quality_mod.default_gateway() or "").strip()
    if not gw:
        return {"ok": False, "error": "没有默认网关，无法测 bufferbloat", "grade": ""}
    idle = quality_mod.ping_stats(gw, count=4, timeout_ms=1000)
    if not idle or idle.get("avg_ms") is None:
        return {"ok": False, "error": f"网关 {gw} 不响应 ICMP", "gateway": gw, "grade": ""}
    idle_ms = float(idle["avg_ms"])

    holder: dict[str, Any] = {}
    stop = threading.Event()

    def _download() -> None:
        # 审查 monitor-concurrency-12：下载线程纳入测速互斥（直到退出才释放）；
        # 在 worker 线程里拿锁，主线程只管 ping，避免主线程持锁让 worker 误判 busy。
        try:
            with _speed_guard() as acquired:
                if not acquired:
                    holder["busy"] = True
                    return
                try:
                    if multi:
                        kwargs: dict[str, Any] = {
                            "urls": urls, "streams": streams, "seconds": seconds,
                        }
                        if _accepts_kwarg(speedtest_multi, "stop"):
                            kwargs["stop"] = stop
                        holder["speed"] = speedtest_multi(**kwargs)
                    else:
                        kwargs = {"urls": urls, "streams": streams, "seconds": seconds}
                        if _accepts_kwarg(speedtest_auto, "stop"):
                            kwargs["stop"] = stop
                        holder["speed"] = speedtest_auto(**kwargs)
                except Exception as exc:  # noqa: BLE001 - 后台线程异常转成失败结果
                    holder["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            holder["done"] = True

    worker = threading.Thread(target=_download, daemon=True)
    worker.start()
    time.sleep(min(1.0, max(0.2, seconds / 3)))
    # 审查 monitor-concurrency-9：满载 ping 次数取约 seconds 个（去掉 +3），
    # 让 ping 覆盖下载窗口而不是在下载结束后还空载测一大截把 bloat 稀释。
    loaded = quality_mod.ping_stats(
        gw, count=max(2, min(10, int(seconds) - 1)), timeout_ms=1000
    )
    # 审查 monitor-concurrency-8：join 超时要盖住 speedtest_auto 最坏耗时
    # （每个候选可能阻塞在连接超时上，不是立即拒绝）；超时返回前先发 stop，
    # 别让后台下载线程继续跑。
    candidates = [u for u in (urls or SPEEDTEST_CANDIDATES) if u and str(u).strip()]
    candidate_count = max(1, len(candidates))
    join_timeout = (
        float(seconds) + DEFAULT_SPEEDTEST_TIMEOUT * candidate_count + BLOAT_JOIN_GRACE
    )
    worker.join(timeout=join_timeout)
    if worker.is_alive():
        stop.set()
        return {
            "ok": False,
            "error": "下载超时，已停止后台测速",
            "gateway": gw,
            "idle_ms": round(idle_ms, 2),
            "grade": "",
        }
    if holder.get("busy"):
        return {
            "ok": False,
            "skipped": "busy",
            "error": "另一个测速正在进行，请稍后重试",
            "gateway": gw,
            "idle_ms": round(idle_ms, 2),
            "grade": "",
        }

    speed = holder.get("speed") or {}
    if not speed.get("ok"):
        return {
            "ok": False,
            "error": "下载源不可用，未能制造负载",
            "gateway": gw,
            "idle_ms": round(idle_ms, 2),
            "grade": "",
        }
    if not loaded or loaded.get("avg_ms") is None:
        return {
            "ok": False,
            "error": "满载期间网关不响应 ICMP",
            "gateway": gw,
            "idle_ms": round(idle_ms, 2),
            "grade": "",
        }
    loaded_ms = float(loaded["avg_ms"])
    bloat = round(max(0.0, loaded_ms - idle_ms), 2)
    result: dict[str, Any] = {
        "ok": True,
        "gateway": gw,
        "idle_ms": round(idle_ms, 2),
        "loaded_ms": round(loaded_ms, 2),
        "bloat_ms": bloat,
        "grade": bloat_grade(bloat),
        "streams": streams,
        "seconds": seconds,
        "speed_mbps": speed.get("mbps", 0.0),
        "speed_ok": True,
    }
    if upload:
        up = _bloat_upload_phase(gw, idle_ms, streams, seconds)
        result["upload_ok"] = bool(up.get("ok"))
        if up.get("ok"):
            result["download_loaded_ms"] = result["loaded_ms"]
            result["download_bloat_ms"] = bloat
            result["upload_loaded_ms"] = up["loaded_ms"]
            result["upload_bloat_ms"] = up["bloat_ms"]
            result["upload_mbps"] = up["mbps"]
            if up["bloat_ms"] > bloat:
                result["loaded_ms"] = up["loaded_ms"]
                result["bloat_ms"] = up["bloat_ms"]
                result["grade"] = bloat_grade(up["bloat_ms"])
                result["worst_direction"] = "upload"
            else:
                result["worst_direction"] = "download"
        else:
            result["upload_error"] = str(up.get("error") or "上传负载失败")
            if up.get("skipped"):
                result["upload_skipped"] = up["skipped"]
    return result


def _bloat_upload_phase(gw: str, idle_ms: float, streams: int, seconds: float) -> dict[str, Any]:
    """bufferbloat 的上行负载阶段：后台跑 speedtest_upload，主线程同时 ping 网关。

    结构与下载阶段对称（worker 在测速互斥里跑，ping 在主线程）。speedtest_upload
    没有外部 stop 参数：join 超时后它自己的计时到点会收尾（daemon 线程），这里只
    报失败，不把半截数据当结果。
    """
    from . import quality as quality_mod

    holder: dict[str, Any] = {}

    def _upload() -> None:
        try:
            with _speed_guard() as acquired:
                if not acquired:
                    holder["busy"] = True
                    return
                try:
                    holder["speed"] = speedtest_upload(streams=streams, seconds=seconds)
                except Exception as exc:  # noqa: BLE001 - 后台线程异常转成失败结果
                    holder["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            holder["done"] = True

    worker = threading.Thread(target=_upload, daemon=True)
    worker.start()
    time.sleep(min(1.0, max(0.2, seconds / 3)))
    loaded = quality_mod.ping_stats(
        gw, count=max(2, min(10, int(seconds) - 1)), timeout_ms=1000
    )
    join_timeout = (
        float(seconds) + DEFAULT_SPEEDTEST_TIMEOUT * len(UPLOAD_SPEEDTEST_CANDIDATES) + BLOAT_JOIN_GRACE
    )
    worker.join(timeout=join_timeout)
    if worker.is_alive():
        return {"ok": False, "error": "上传超时，已停止后台测速"}
    if holder.get("busy"):
        return {"ok": False, "skipped": "busy", "error": "另一个测速正在进行，请稍后重试"}
    speed = holder.get("speed") or {}
    if not speed.get("ok"):
        return {"ok": False, "error": "上传源不可用，未能制造负载"}
    if not loaded or loaded.get("avg_ms") is None:
        return {"ok": False, "error": "满载期间网关不响应 ICMP"}
    loaded_ms = float(loaded["avg_ms"])
    return {
        "ok": True,
        "loaded_ms": round(loaded_ms, 2),
        "bloat_ms": round(max(0.0, loaded_ms - idle_ms), 2),
        "mbps": speed.get("mbps", 0.0),
    }


# ---------------------------------------------------------------- 测速历史


def speed_record(result: dict[str, Any]) -> dict[str, Any] | None:
    """把一次测速结果压成一条历史记录；失败或没有吞吐数据返回 None。

    kind 区分 download / multi / max / bufferbloat；bufferbloat 的吞吐在
    speed_mbps 字段，另记延迟增量 bloat_ms 与分级 grade。
    """
    if not isinstance(result, dict) or not result.get("ok"):
        return None
    urls = [str(u) for u in (result.get("urls") or []) if u]
    if "bloat_ms" in result:
        kind = "bufferbloat"
        raw_mbps = result.get("speed_mbps")
    elif "interfaces" in result:
        kind = "interfaces"
        raw_mbps = result.get("mbps")
    elif result.get("ipv6"):
        kind = "ipv6"
        raw_mbps = result.get("mbps")
    elif result.get("upload"):
        kind = "upload"
        raw_mbps = result.get("mbps")
    elif result.get("bind"):
        kind = "bind"
        raw_mbps = result.get("mbps")
    elif result.get("ramp"):
        kind = "max"
        raw_mbps = result.get("mbps")
    elif len(urls) > 1:
        kind = "multi"
        raw_mbps = result.get("mbps")
    else:
        kind = "download"
        raw_mbps = result.get("mbps")
    if raw_mbps is None:
        return None
    try:
        mbps = round(float(raw_mbps), 2)
    except (TypeError, ValueError):
        return None
    source = " + ".join(urls) if urls else str(result.get("url") or "")
    if kind == "bind":
        source = f"{result['bind'].get('name')} ({result['bind'].get('ip')})"
    elif kind == "interfaces":
        source = " / ".join(f"{r.get('name')}={r.get('mbps')}" for r in result.get("interfaces") or [])
    return {
        "kind": kind,
        "mbps": mbps,
        "streams": result.get("streams"),
        "seconds": result.get("seconds"),
        "bytes": result.get("bytes"),
        "url": source[:500],
        "bloat_ms": result.get("bloat_ms"),
        "grade": str(result.get("grade") or ""),
    }


def speed_records(result: dict[str, Any]) -> list[dict[str, Any]]:
    """把一次测速结果拆成要入库的历史记录；--both 的结果拆成下行 + 上行两条。"""
    if isinstance(result, dict) and isinstance(result.get("download"), dict) and isinstance(result.get("upload"), dict):
        out: list[dict[str, Any]] = []
        for part in (result["download"], result["upload"]):
            rec = speed_record(part)
            if rec:
                out.append(rec)
        return out
    rec = speed_record(result)
    return [rec] if rec else []
