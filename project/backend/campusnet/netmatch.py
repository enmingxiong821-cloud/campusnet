"""按网络身份匹配账号：多网络多方案（校园 Wi-Fi / 宿舍有线 / 热点）自动切换。

配置放在账号附加字段，零迁移：

* ``match_ssid=CAMPUS,eduroam`` —— 当前 Wi-Fi SSID 包含任一关键字（不区分大小写）。
  只按逗号分隔（SSID 本身可以带空格，比如 ``Library WiFi``，不能按空白拆）。
* ``match_gateway=10.128.0.0/16,172.26.`` —— 通向门户的默认网关落在任一 CIDR 网段或前缀

两类都配时必须同时满足（AND）。条件不满足的账号本轮直接跳过（状态记 unknown、
同一网络状态只写一条事件），不会去碰不属于当前网络的门户。两类都没配返回 matched，
行为与旧版完全一致。

网关不能直接取 ``ipconfig`` 的第一个「默认网关」：装了 Clash/Mihomo TUN 时排第一的
是虚拟网关（198.18.0.0/15），双栈下 IPv6 网关还可能排在前面。这里按「账号绑定网卡
的 IPv4 / 通向门户的路由」从 ``route print -4``（POSIX 用 ``ip route get``）里挑出
真正那条默认路由。
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Callable

from .urlsafe import safe_urlsplit

_FAKE_NETWORKS = (ipaddress.IPv4Network("198.18.0.0/15"),)
CREATE_NO_WINDOW = 0x08000000


def _no_window_flags() -> int:
    """pythonw 宿主跑 route/ip 时不弹控制台窗（审查 ops-platform-3）。"""
    return CREATE_NO_WINDOW if os.name == "nt" else 0


@dataclass
class MatchVerdict:
    matched: bool
    configured: bool = False
    reason: str = ""
    fingerprint: str = ""


def _split(spec: str) -> list[str]:
    """按逗号拆条目并去空白；SSID 里的空格保留。"""
    return [part.strip() for part in (spec or "").split(",") if part.strip()]


def _gateway_hit(gateway: str, spec: str) -> bool:
    if not gateway:
        return False
    if "/" in spec:
        try:
            return ipaddress.ip_address(gateway) in ipaddress.ip_network(spec, strict=False)
        except ValueError:
            return False
    return gateway.startswith(spec)


def _safe(getter: Callable[[], str] | None) -> str:
    if getter is None:
        return ""
    try:
        return (getter() or "").strip()
    except Exception:  # noqa: BLE001 - 取不到网络身份按「未知」处理
        return ""


def _run(args: list[str], timeout: float = 5.0) -> str:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            timeout=timeout,
            creationflags=_no_window_flags(),
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    raw = proc.stdout or b""
    for enc in ("utf-8", "gb18030", "mbcs"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def _is_fake_gateway(gateway: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(gateway)
    except ValueError:
        return True
    return any(addr in net for net in _FAKE_NETWORKS)


def _parse_windows_default_routes(text: str) -> list[tuple[str, str, int]]:
    """解析 ``route print -4`` 的默认路由行 → [(网关, 接口 IPv4, 跃点)]。

    表头是本地化的，数据行全是数字：「0.0.0.0 0.0.0.0 网关 接口 跃点」。
    """
    routes: list[tuple[str, str, int]] = []
    for line in (text or "").splitlines():
        fields = line.split()
        if len(fields) < 5:
            continue
        dest, mask, gateway, iface, metric = fields[:5]
        if dest != "0.0.0.0" or mask != "0.0.0.0":
            continue
        try:
            ipaddress.IPv4Address(gateway)
            ipaddress.IPv4Address(iface)
            hops = int(metric)
        except ValueError:
            continue
        routes.append((gateway, iface, hops))
    return routes


def _pick_route(routes: list[tuple[str, str, int]], local_ip: str) -> str:
    """优先挑接口 IP 与 local_ip 相同的默认路由，其次跃点最小的非 fake 路由。"""
    ordered = sorted(routes, key=lambda item: item[2])
    if local_ip:
        for gateway, iface, _hops in ordered:
            if iface == local_ip and not _is_fake_gateway(gateway):
                return gateway
    for gateway, _iface, _hops in ordered:
        if not _is_fake_gateway(gateway):
            return gateway
    return ""


def _local_ip_toward(portal_url: str) -> str:
    """UDP connect 不发包，只让内核查一次到门户的路由，拿到出口本机 IPv4。"""
    import socket

    try:
        parts = safe_urlsplit((portal_url or "").strip())
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return ""
    if not host:
        return ""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect((host, port))
        return sock.getsockname()[0]
    except OSError:
        return ""
    finally:
        sock.close()


def _posix_gateway(portal_url: str = "") -> str:
    host = ""
    try:
        host = safe_urlsplit((portal_url or "").strip()).hostname or ""
    except ValueError:
        host = ""
    commands: list[list[str]] = []
    if host:
        commands.append(["ip", "route", "get", host])
    commands.append(["ip", "route", "show", "default"])
    for cmd in commands:
        hit = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", _run(cmd))
        if hit:
            return hit.group(1)
    hit = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", _run(["route", "-n", "get", "default"]))
    return hit.group(1) if hit else ""


def route_gateway(
    portal_url: str = "", interface: str = "", platform: str | None = None
) -> str:
    """通向门户的默认网关（IPv4）。定位顺序：绑定网卡 IPv4 → 当前绑定 IP → 门户路由出口。"""
    from . import bind as bind_mod

    local_ip = ""
    if interface:
        try:
            local_ip, _ = bind_mod.resolve(interface)
        except Exception:  # noqa: BLE001 - 解析失败按未绑定处理
            local_ip = ""
    if not local_ip:
        local_ip = bind_mod.current() or ""
    if not local_ip and portal_url:
        local_ip = _local_ip_toward(portal_url)
    name = platform or ("nt" if os.name == "nt" else "posix")
    if name == "nt":
        routes = _parse_windows_default_routes(_run(["route", "print", "-4"]))
        return _pick_route(routes, local_ip)
    return _posix_gateway(portal_url)


def default_ssid() -> str:
    from . import wifi as wifi_mod

    return wifi_mod.current_ssid()


def _ssid_unavailable_note() -> str:
    """默认路径读不到 SSID 时，向 wifi 问清原因（审查 ops-platform-4）。

    区分「确实没连无线」（返回空串，沿用原来的不匹配语义）与「平台/工具
    根本读不到 SSID」（返回明确说明，让跳过原因不是含糊的『SSID 未知』）。
    """
    from . import wifi as wifi_mod

    try:
        probe = wifi_mod.probe_ssid()
    except Exception:  # noqa: BLE001 - 探测失败按未知处理
        return ""
    if probe.status == wifi_mod.SSID_UNSUPPORTED:
        detail = f"（{probe.detail}）" if probe.detail else ""
        return f"当前平台无法读取 Wi-Fi SSID{detail}"
    if probe.status == wifi_mod.SSID_ERROR:
        return "读取 Wi-Fi SSID 失败"
    return ""


def default_gateway(portal_url: str = "", interface: str = "") -> str:
    return route_gateway(portal_url=portal_url, interface=interface)


def evaluate(
    extra: dict[str, Any] | None,
    *,
    ssid_getter: Callable[[], str] | None = None,
    gateway_getter: Callable[[], str] | None = None,
    portal_url: str = "",
    interface: str = "",
) -> MatchVerdict:
    """判定当前网络是否满足账号的 match_ssid / match_gateway 规则。"""
    fields = extra or {}
    ssid_spec = str(fields.get("match_ssid") or "").strip()
    gw_spec = str(fields.get("match_gateway") or "").strip()
    if not ssid_spec and not gw_spec:
        return MatchVerdict(True, False)

    ssid = ""
    if ssid_spec:
        note = ""
        if ssid_getter is not None:
            ssid = _safe(ssid_getter)
        else:
            ssid = _safe(default_ssid)
            if not ssid:
                note = _ssid_unavailable_note()
        wanted = [part.lower() for part in _split(ssid_spec)]
        if not ssid or not any(part in ssid.lower() for part in wanted):
            if not ssid and note:
                reason = f"{note}，跳过 match_ssid={ssid_spec}"
            else:
                reason = f"SSID {ssid or '未知'} 不匹配 {ssid_spec}"
            return MatchVerdict(
                False, True, reason, f"ssid={ssid}|gw=|spec={ssid_spec}|{gw_spec}"
            )

    gateway = ""
    if gw_spec:
        getter = gateway_getter
        if getter is None:
            getter = lambda: default_gateway(portal_url=portal_url, interface=interface)  # noqa: E731
        gateway = _safe(getter)
        specs = _split(gw_spec)
        if not any(_gateway_hit(gateway, spec) for spec in specs):
            reason = f"网关 {gateway or '未知'} 不匹配 {gw_spec}"
            return MatchVerdict(
                False, True, reason, f"ssid={ssid}|gw={gateway}|spec={ssid_spec}|{gw_spec}"
            )

    return MatchVerdict(
        True,
        True,
        f"ssid={ssid or '-'} gateway={gateway or '-'}",
        f"ssid={ssid}|gw={gateway}|spec={ssid_spec}|{gw_spec}",
    )
