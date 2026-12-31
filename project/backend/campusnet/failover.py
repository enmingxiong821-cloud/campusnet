"""双网卡主备：探测各出口，按接口度量切换默认路由。

Windows 默认路由看接口度量（InterfaceMetric，越小越优先）。切换前保存原值，
restore 写回；修改度量需要管理员权限。只处理 IPv4 默认网关，虚拟网卡默认排除。
度量值只影响新连接，已有 TCP 连接不会迁移。
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import access as access_mod
from .charset import decode_bytes

CREATE_NO_WINDOW = 0x08000000
METRICS_KEY = "failover_metrics"
PREFERRED_METRIC = 1
BACKUP_METRIC = 50
DEFAULT_PROBE_TARGET = "www.baidu.com:443"
# 审查 P3-19：switch/restore 串行化。并发切换时 B 可能在 A 改完度量后把
# 「当前度量」当原始值；两条 netsh 序列交错还会留下错误的中间态。
_FAILOVER_LOCK = threading.RLock()
# 审查 monitor-concurrency-8：CLI 与 HTTP 服务是两个进程，进程内 RLock 挡不住
# 跨进程交错。再用 lockfile 的跨进程文件锁（锁文件与数据库同目录）串行 switch/restore。
CROSS_PROCESS_LOCK_TIMEOUT = 30.0
# 审查 fix-regressions-6：等锁循环的 stop 此前只有测试传，生产入口（server/CLI）
# 无人传入。调用方未显式给 stop 时可用 set_default_stop() 登记进程级停止事件
# （server 关闭流程 / 信号处理用）。
_DEFAULT_STOP: Any = None


def set_default_stop(event: Any) -> None:
    """登记（传 None 清除）进程级停止事件；未显式传 stop 的调用使用它。"""
    global _DEFAULT_STOP
    _DEFAULT_STOP = event


def _effective_stop(stop: Any) -> Any:
    return stop if stop is not None else _DEFAULT_STOP


def _process_lock_path(store: Any) -> Path | None:
    """跨进程锁文件路径：跟 store 的数据库放在一起；无数据库路径时不分进程加锁。"""
    db = getattr(store, "db_path", None) if store is not None else None
    if not db:
        return None
    path = Path(str(db))
    return path.with_name(path.name + ".failover.lock")


@contextmanager
def _failover_process_lock(store: Any, stop: Any = None):
    """在进程内 RLock 之外再拿一把跨进程文件锁，等待超时抛 FailoverError。

    审查 monitor-concurrency-11：等锁循环感知 stop（置位即放弃等待），锁路径建不起来
    时立刻报真实原因（mkdir 失败 / 路径是目录 / 锁文件始终没被创建），不再把
    SingleInstance 的 False 一律当成「另一个进程持锁」白等满 CROSS_PROCESS_LOCK_TIMEOUT。
    """
    path = _process_lock_path(store)
    if path is None:
        yield
        return
    from .lockfile import SingleInstance

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise FailoverError(f"双网卡切换锁路径不可用：{exc}") from exc
    if path.is_dir():
        raise FailoverError(f"双网卡切换锁路径不可用：{path} 是一个目录")

    lock = SingleInstance(path)
    deadline = time.monotonic() + max(0.0, float(CROSS_PROCESS_LOCK_TIMEOUT))
    missing = 0
    while not lock.acquire():
        if stop is not None and stop.is_set():
            raise FailoverError("收到停止指令，放弃等待双网卡切换锁")
        if path.exists():
            missing = 0
        else:
            # 真正的持锁者一定已经把锁文件建出来了；始终看不到文件说明 acquire
            # 失败在 open 一步（目录不可写/ACL/只读盘），不是有人在用。
            missing += 1
            if missing >= 4:
                raise FailoverError(f"双网卡切换锁路径不可用：无法创建锁文件 {path}")
        if time.monotonic() >= deadline:
            raise FailoverError("另一个进程正在执行双网卡切换或恢复，请稍后重试")
        time.sleep(0.05)
    if stop is not None and stop.is_set():
        lock.release()
        raise FailoverError("收到停止指令，放弃等待双网卡切换锁")
    try:
        yield
    finally:
        lock.release()


@contextmanager
def _failover_locked(store: Any, stop: Any = None):
    """先拿跨进程文件锁，再进进程内 _FAILOVER_LOCK（审查 monitor-concurrency-8）。

    照 ddns._ddns_lock 的锁序：旧写法先 with _FAILOVER_LOCK 再轮询文件锁，同进程
    第二个线程在 RLock 上被无超时挂住、调用方的 stop 也感知不到。拿到文件锁后、
    进入临界区前再复查一次 stop。
    """
    stop = _effective_stop(stop)
    with _failover_process_lock(store, stop):
        with _FAILOVER_LOCK:
            if stop is not None and stop.is_set():
                raise FailoverError("收到停止指令，放弃等待双网卡切换锁")
            yield


class FailoverError(Exception):
    """双网卡切换失败；needs_admin 表示只是权限不够。"""

    def __init__(self, message: str, *, needs_admin: bool = False) -> None:
        super().__init__(message)
        self.needs_admin = needs_admin


@dataclass
class Adapter:
    name: str
    ip: str
    gateway: str = ""
    index: int = 0
    metric: int = 0
    status: str = ""
    description: str = ""
    media: str = ""
    is_virtual: bool = False
    health: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ip": self.ip,
            "gateway": self.gateway,
            "index": self.index,
            "metric": self.metric,
            "status": self.status,
            "description": self.description,
            "media": self.media,
            "is_virtual": self.is_virtual,
            "health": self.health,
        }


def _is_windows() -> bool:
    """单点判断平台：测试可以钉住它，在 Linux CI 上照常覆盖 Windows 分支。"""
    return os.name == "nt"


def _run(args: list[str], timeout: float = 15.0) -> tuple[bool, str]:
    kwargs: dict[str, Any] = {}
    if _is_windows():
        kwargs["creationflags"] = CREATE_NO_WINDOW
    if args:
        from .bootstart import is_powershell_command, powershell_env

        if is_powershell_command(args[0]):
            # 审查 ops-platform-8：补回 PowerShell 自带模块目录，避免 PSModulePath
            # 被改坏时 Get-NetIPConfiguration / Get-NetIPInterface 加载失败。
            kwargs["env"] = powershell_env()
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    text = decode_bytes((proc.stdout or b"") + (proc.stderr or b""))
    return proc.returncode == 0, text.strip()


def _powershell_json(script: str, timeout: float = 15.0) -> Any:
    # 审查 ops-platform-8：不再写死 "powershell"，统一走 bootstart 的
    # powershell → pwsh 回退探测；只有 pwsh 的机器上也能检测网卡。
    from .bootstart import powershell_exe

    exe = powershell_exe()
    if not exe:
        return None
    ok, text = _run([exe, "-NoProfile", "-Command", script], timeout=timeout)
    if not ok or not text.strip():
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


_PS_ADAPTERS = (
    "Get-NetIPConfiguration -ErrorAction SilentlyContinue | "
    "Where-Object { $_.NetAdapter.Status -eq 'Up' -and $_.IPv4Address -ne $null } | "
    "ForEach-Object { [pscustomobject]@{ "
    "Name = $_.InterfaceAlias; "
    "Index = [int]$_.InterfaceIndex; "
    "IP = [string](@($_.IPv4Address)[0].IPAddress); "
    "Gateway = [string](@($_.IPv4DefaultGateway)[0].NextHop); "
    "Status = [string]$_.NetAdapter.Status; "
    "Description = [string]$_.NetAdapter.InterfaceDescription; "
    "Media = [string]$_.NetAdapter.PhysicalMediaType; "
    "Metric = [int](Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex "
    "-AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceMetric } } | "
    "ConvertTo-Json -Compress"
)


def _is_virtual(name: str) -> bool:
    try:
        return bool(access_mod._is_virtual_name(name))  # noqa: SLF001 - 同项目的网卡分类
    except Exception:  # noqa: BLE001
        return False


def _from_items(items: list[dict[str, Any]]) -> list[Adapter]:
    adapters: list[Adapter] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "").strip()
        ip = str(item.get("IP") or "").strip()
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        adapters.append(
            Adapter(
                name=name,
                ip=ip,
                gateway=str(item.get("Gateway") or "").strip(),
                index=int(item.get("Index") or 0),
                metric=int(item.get("Metric") or 0),
                status=str(item.get("Status") or ""),
                description=str(item.get("Description") or ""),
                media=str(item.get("Media") or ""),
                is_virtual=_is_virtual(name),
            )
        )
    return adapters


def _posix_adapters() -> list[Adapter]:
    """Linux 退路：ip -o -4 addr + ip route；不做度量切换。"""
    ok, text = _run(["ip", "-o", "-4", "addr", "show"])
    if not ok:
        return []
    gateways: dict[str, str] = {}
    ok, route = _run(["ip", "route", "show", "default"])
    if ok:
        for line in route.splitlines():
            match = re.search(r"default via (\d+\.\d+\.\d+\.\d+).*?\bdev (\S+)", line)
            if match:
                gateways[match.group(2)] = match.group(1)
    adapters: list[Adapter] = []
    for match in re.finditer(r"^\s*\d+:\s+(\S+)\s+inet (\d+\.\d+\.\d+\.\d+)/\d+", text, re.M):
        name, ip = match.group(1), match.group(2)
        if ip.startswith("127."):
            continue
        adapters.append(
            Adapter(
                name=name,
                ip=ip,
                gateway=gateways.get(name, ""),
                is_virtual=_is_virtual(name),
            )
        )
    return adapters


def adapters(include_virtual: bool = False) -> list[Adapter]:
    """列出有 IPv4 地址且网卡 Up 的出口；默认排除虚拟网卡。"""
    if _is_windows():
        data = _powershell_json(_PS_ADAPTERS)
        if isinstance(data, dict):
            data = [data]
        items = data if isinstance(data, list) else []
        found = _from_items(items)
    else:
        found = _posix_adapters()
    if not include_virtual:
        found = [item for item in found if not item.is_virtual]
    return found


def parse_target(target: str) -> tuple[str, int]:
    """解析探测目标 host[:port]（审查 cli-api-5）。

    缺省端口 443；给了端口就必须是 1–65535 的整数，主机不能为空。以前只
    int(port) 不校验，Windows 下 getaddrinfo 会把 70000 回绕成 4464、-1 变成
    65535，健康探测打到完全不同的端口；非数字端口则把整串当主机静默走 443。
    """
    text = str(target if target is not None else "").strip()
    if not text:
        raise FailoverError("探测目标不能为空（格式 host[:port]）")
    if ":" not in text:
        return text, 443
    host, _, port_text = text.rpartition(":")
    host = host.strip()
    if not host:
        raise FailoverError(f"探测目标缺少主机：{target!r}")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise FailoverError(f"探测目标端口无效（应为 1–65535）：{target!r}") from exc
    if not 1 <= port <= 65535:
        raise FailoverError(f"探测目标端口必须在 1–65535 之间：{target!r}")
    return host, port


def probe_adapter(
    adapter: Adapter, host: str = "www.baidu.com", port: int = 443, timeout: float = 2.0
) -> dict[str, Any]:
    """把 TCP 连接绑到该网卡的源地址上，测它自己能不能出去。"""
    try:
        port_value = int(port)
    except (TypeError, ValueError):
        return {"ok": False, "error": f"端口无效：{port!r}"}
    if not 1 <= port_value <= 65535:
        return {"ok": False, "error": f"端口必须在 1–65535 之间：{port_value}"}
    try:
        addr = socket.getaddrinfo(
            host, port_value, socket.AF_INET, socket.SOCK_STREAM
        )[0][4]
    except (OSError, OverflowError) as exc:
        return {"ok": False, "error": f"解析 {host} 失败：{type(exc).__name__}"}
    started = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(max(0.2, timeout))
        sock.bind((adapter.ip, 0))
        sock.connect(addr)
        return {
            "ok": True,
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            "target": f"{host}:{port_value}",
        }
    except OSError as exc:
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
            "target": f"{host}:{port_value}",
        }
    finally:
        sock.close()


def status(
    probe: bool = False,
    target: str = DEFAULT_PROBE_TARGET,
    include_virtual: bool = False,
) -> dict[str, Any]:
    host, port = parse_target(target)
    items = adapters(include_virtual=include_virtual)
    for item in items:
        if probe:
            item.health = probe_adapter(item, host=host, port=port)
    return {
        "ok": True,
        "platform": "windows" if _is_windows() else "posix",
        "adapters": [item.as_dict() for item in items],
        "target": target,
    }


def _match(items: list[Adapter], wanted: str) -> Adapter | None:
    wanted = (wanted or "").strip()
    if not wanted:
        return None
    for item in items:
        if item.name == wanted or item.ip == wanted:
            return item
    for item in items:
        if wanted.lower() in item.name.lower():
            return item
    return None


def select(
    primary: str = "",
    backup: str = "",
    target: str = DEFAULT_PROBE_TARGET,
    include_virtual: bool = False,
) -> tuple[Adapter | None, str]:
    """按探测结果选主/备；返回 (目标网卡, 原因)。"""
    host, port = parse_target(target)
    items = adapters(include_virtual=include_virtual)
    if not items:
        return None, "没有可用的 IPv4 出口"
    # 选择前逐个探测：调用方可以直接 select()，不必先 status(probe=True)。
    for item in items:
        item.health = probe_adapter(item, host=host, port=port)
    primary_item = _match(items, primary)
    backup_item = _match(items, backup)
    if primary_item and primary_item.health.get("ok"):
        return primary_item, f"主用 {primary_item.name} 探测正常"
    if backup_item and backup_item.health.get("ok"):
        return backup_item, f"主用不可用，切到备用 {backup_item.name}"
    healthy = [item for item in items if item.health.get("ok")]
    if healthy:
        return healthy[0], f"主/备都不可用，改用 {healthy[0].name}"
    return None, "所有出口探测都不通"


def _apply_metric(adapter: Adapter, metric: int, dry_run: bool = False) -> str:
    if adapter.index <= 0:
        raise FailoverError(f"{adapter.name} 没有有效的接口索引")
    command = f"netsh interface ipv4 set interface {adapter.index} metric={int(metric)}"
    # dry-run 只出计划：在 Linux/CI 上也能打印「如果执行会跑什么」。
    if dry_run:
        return command
    if not _is_windows():
        raise FailoverError("接口度量切换目前只支持 Windows")
    ok, output = _run(["netsh", "interface", "ipv4", "set", "interface",
                       str(adapter.index), f"metric={int(metric)}"])
    if not ok:
            if any(token in output for token in ("请求的操作需要提升", "elevation", "管理员")):
                raise FailoverError("需要管理员权限才能修改接口度量", needs_admin=True)
            raise FailoverError(output[:200] or f"命令失败：{command}")
    return command


def _load_saved(store: Any) -> dict[str, int]:
    if store is None:
        return {}
    try:
        raw = store.get_setting(METRICS_KEY, {})
    except Exception:  # noqa: BLE001
        return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, int] = {}
    for key, value in raw.items():
        try:
            metric = int(value)
        except (TypeError, ValueError, OverflowError):
            # 审查 storage-config-7：存量 Infinity/超大浮点（"1e400"、float("inf")）
            # int() 抛 OverflowError，与类型错误一样跳过，不让 restore 整段崩掉。
            continue
        # 超大整数（10**400 这类）int() 不抛异常，但显然不是网卡度量：照脏值
        # 跳过，避免 restore 拿一串天文数字去拼 netsh 命令。
        if not (0 < metric <= 2**31 - 1):
            continue
        out[str(key)] = metric
    return out


def switch_to(
    target: Adapter,
    store: Any = None,
    *,
    metric: int = PREFERRED_METRIC,
    demote_others: bool = True,
    include_virtual: bool = False,
    dry_run: bool = False,
    stop: Any = None,
) -> dict[str, Any]:
    """把 target 设为默认出口；返回执行的命令与保存的原度量。

    默认不碰虚拟网卡：把 Tailscale / WireGuard 的度量抬高会直接切断远程
    管理通道，用户要的就是「换物理出口」，不是「关掉 VPN」。只有显式
    include_virtual=True（或目标本身是虚拟网卡）才纳入。
    """
    # 审查 P3-19：switch/restore 全程串行，防止并发切换互相覆盖原始度量、
    # 让两条 netsh 序列交错。审查 monitor-concurrency-8：跨进程再加文件锁，
    # 且先拿文件锁再进 RLock（_failover_locked），等锁期间不占进程锁、可被 stop 打断。
    with _failover_locked(store, stop):
        # 先拒后写：不支持切换的平台不要先把原度量写进 settings，否则一份
        # 永远没法 restore 的脏记录会留在库里。
        if not dry_run and not _is_windows():
            raise FailoverError("接口度量切换目前只支持 Windows")
        items = adapters(include_virtual=include_virtual or target.is_virtual)
        # 已有记录不被覆盖：setdefault 只补没记过的网卡，原始度量保持第一次的值。
        saved = _load_saved(store)
        for item in items:
            saved.setdefault(str(item.index), item.metric)
        # 先落盘再改系统：中途某条 netsh 失败时，已经改过的网卡仍能 restore 回去。
        if store is not None and not dry_run:
            try:
                store.set_setting(METRICS_KEY, saved)
            except Exception:  # noqa: BLE001
                pass
        try:
            commands = [_apply_metric(target, metric, dry_run=dry_run)]
            if demote_others:
                for item in items:
                    if item.index != target.index and item.gateway:
                        commands.append(_apply_metric(item, max(BACKUP_METRIC, item.metric), dry_run=dry_run))
        except FailoverError as exc:
            # 命令失败保留已落盘的原始度量，并明确提示先 restore 再重试。
            raise FailoverError(
                f"{exc}（原始度量记录已保留，请先执行恢复 restore）",
                needs_admin=exc.needs_admin,
            ) from exc
        return {
            "ok": True,
            "target": target.name,
            "metric": metric,
            "commands": commands,
            "saved": saved,
            "dry_run": dry_run,
        }


def restore(store: Any, dry_run: bool = False, *, stop: Any = None) -> dict[str, Any]:
    """按切换前保存的度量恢复；没有保存记录时返回空。

    审查 monitor-concurrency-7：只清除本次实际恢复成功的网卡记录。当前不在
    adapters 列表里的已保存网卡（被拔线/禁用，或重启后 InterfaceIndex 变化）
    在结果里列为 missing，其原始度量记录继续保留，等网卡回来还能恢复。
    审查 monitor-concurrency-8：锁序改为先跨进程文件锁后 _FAILOVER_LOCK。
    """
    with _failover_locked(store, stop):
        saved = _load_saved(store)
        if not saved:
            return {"ok": True, "restored": [], "missing": [], "dry_run": dry_run, "message": "没有保存的度量记录"}
        items = {str(item.index): item for item in adapters(include_virtual=True)}
        restored: list[str] = []
        missing: list[str] = []
        restored_keys: set[str] = set()
        try:
            for index_text, metric in saved.items():
                item = items.get(index_text)
                if item is None:
                    missing.append(index_text)
                    continue
                restored.append(_apply_metric(item, metric, dry_run=dry_run))
                restored_keys.add(index_text)
        except FailoverError as exc:
            # 中途失败不清理保存记录：已改回的网卡不会重复写，剩下的一次可继续。
            raise FailoverError(
                f"{exc}（度量记录已保留，修正后可重新执行恢复 restore）",
                needs_admin=exc.needs_admin,
            ) from exc
        if store is not None and not dry_run:
            remaining = {
                key: value for key, value in saved.items() if key not in restored_keys
            }
            try:
                store.set_setting(METRICS_KEY, remaining)
            except Exception:  # noqa: BLE001
                pass
        return {
            "ok": True,
            "restored": restored,
            "missing": missing,
            "dry_run": dry_run,
        }
