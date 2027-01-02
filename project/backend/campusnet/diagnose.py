"""离线原因分层与路径 MTU 探测。

把「探活失败」拆成可操作的几类：没有地址、没有默认网关、网关不通、
DNS 失败、被门户拦截、探测地址不可达。分类只做本机只读探测，
不修改任何系统设置。

审查 ops-platform-13：原文档/常量里还有「会话失效（auth_session_expired）」一档，
但 diagnose() 的调用方（CLI / HTTP API）从不提供会话状态，classify 的 session
参数只有单测传入——永远走不到，已整档移除，行为与文档保持一致。

MTU 探测走 RFC 1191 的 DF 位思路：Windows `ping -f -l <payload>`，
Linux `ping -M do -s <payload>`，macOS `ping -D -s <payload>`；
对 576–1500 做二分，payload = MTU - 28（IPv4 头 20 + ICMP 头 8）。
"""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import socket
import subprocess
from dataclasses import dataclass, field
from typing import Any

from . import probe as probe_mod
from . import quality

CAUSE_ONLINE = "online"
CAUSE_LINK_DOWN = "link_down"
CAUSE_NO_IP = "no_ip"
CAUSE_GATEWAY_UNREACHABLE = "gateway_unreachable"
CAUSE_DNS_FAILURE = "dns_failure"
CAUSE_PORTAL_REQUIRED = "portal_required"
CAUSE_CAPTIVE_UNKNOWN = "captive_unknown"
CAUSE_PROBE_UNREACHABLE = "probe_unreachable"
CAUSE_UNKNOWN = "unknown"

CAUSES = (
    CAUSE_ONLINE,
    CAUSE_LINK_DOWN,
    CAUSE_NO_IP,
    CAUSE_GATEWAY_UNREACHABLE,
    CAUSE_DNS_FAILURE,
    CAUSE_PORTAL_REQUIRED,
    CAUSE_CAPTIVE_UNKNOWN,
    CAUSE_PROBE_UNREACHABLE,
    CAUSE_UNKNOWN,
)

_SUMMARY = {
    CAUSE_ONLINE: "网络已放行",
    CAUSE_LINK_DOWN: "没有默认网关（链路断开或 Wi-Fi 未连接）",
    CAUSE_NO_IP: "本机没有 IPv4 地址（DHCP 未拿到地址或网卡未启用）",
    CAUSE_GATEWAY_UNREACHABLE: "默认网关不可达",
    CAUSE_DNS_FAILURE: "DNS 解析失败",
    CAUSE_PORTAL_REQUIRED: "被认证门户拦截，需要登录",
    CAUSE_CAPTIVE_UNKNOWN: "响应不是探针预期内容（疑似劫持页）",
    CAUSE_PROBE_UNREACHABLE: "探测地址不可达",
    CAUSE_UNKNOWN: "原因不明",
}

_TARGET_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


@dataclass
class Diagnosis:
    cause: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    mtu: dict[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "cause": self.cause,
            "summary": self.summary,
            "evidence": self.evidence,
            "mtu": self.mtu,
        }


def local_ipv4() -> str:
    """取本机出口 IPv4；UDP connect 不发包，只让内核选源地址。"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 80))
            return str(sock.getsockname()[0])
    except OSError:
        return ""


_FAKE_NET = ipaddress.IPv4Network("198.18.0.0/15")


def _is_fake_ip(addr: str) -> bool:
    """198.18.0.0/15：Clash/Mihomo 等 TUN 的 fake-IP 段。"""
    try:
        return ipaddress.IPv4Address(str(addr or "").strip()) in _FAKE_NET
    except ValueError:
        return False


def _physical_egress() -> tuple[str, str]:
    """TUN 接管默认路由时，找 metric 最小的物理出口 → (ip, gateway)；找不到返回空串。"""
    try:
        from . import failover as failover_mod

        items = [a for a in failover_mod.adapters(include_virtual=False) if a.gateway]
    except Exception:  # noqa: BLE001 - 枚举失败按没有回退
        return "", ""
    if not items:
        return "", ""
    best = min(items, key=lambda a: a.metric)
    return best.ip, best.gateway


def classify(
    status: str,
    *,
    detail: str = "",
    has_ip: bool | None = None,
    gateway: str = "",
    gateway_ok: bool | None = None,
    dns_ok: bool | None = None,
) -> Diagnosis:
    """纯函数分类：输入探测结果与几个环境布尔值，输出原因。"""
    evidence: dict[str, Any] = {
        "probe_status": status,
        "probe_detail": detail,
        "has_ip": has_ip,
        "gateway": gateway,
        "gateway_ok": gateway_ok,
        "dns_ok": dns_ok,
    }
    if status == "online":
        cause = CAUSE_ONLINE
    elif has_ip is False:
        cause = CAUSE_NO_IP
    elif not gateway:
        cause = CAUSE_LINK_DOWN
    elif gateway_ok is False:
        cause = CAUSE_GATEWAY_UNREACHABLE
    elif status in ("portal_page", "redirected"):
        cause = CAUSE_PORTAL_REQUIRED
    elif status == "captive_unknown":
        cause = CAUSE_CAPTIVE_UNKNOWN
    elif status == "unreachable":
        cause = CAUSE_DNS_FAILURE if dns_ok is False else CAUSE_PROBE_UNREACHABLE
    else:
        cause = CAUSE_UNKNOWN
    return Diagnosis(cause, _SUMMARY[cause], evidence)


def _no_window_flags() -> int:
    """审查 P2-61：pythonw 宿主没有控制台，子进程不传 CREATE_NO_WINDOW 会弹黑窗。"""
    return 0x08000000 if os.name == "nt" else 0


def _ping_ok(target: str, payload: int, timeout_s: float) -> bool:
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(max(1, int(timeout_s * 1000))),
               "-f", "-l", str(payload), target]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout_s * 1000))),
               "-D", "-s", str(payload), target]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout_s)))),
               "-M", "do", "-s", str(payload), target]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout_s + 2,
            creationflags=_no_window_flags(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def mtu_probe(
    target: str,
    *,
    low: int = 576,
    high: int = 1500,
    timeout_s: float = 1.0,
) -> dict[str, Any]:
    """对 target 二分探测 IPv4 路径 MTU；失败返回 ok=False。"""
    target = (target or "").strip()
    if not _TARGET_RE.match(target):
        return {"ok": False, "target": target, "mtu": None, "error": "目标地址不合法"}
    lo, hi = max(68, int(low)), max(68, int(high))
    if lo > hi:
        lo, hi = hi, lo
    if not _ping_ok(target, lo - 28, timeout_s):
        return {"ok": False, "target": target, "mtu": None, "error": "最小包也不通"}
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _ping_ok(target, mid - 28, timeout_s):
            lo = mid
        else:
            hi = mid - 1
    return {
        "ok": True,
        "target": target,
        "mtu": lo,
        "payload": lo - 28,
        "method": "rfc1191-df-binary-search",
    }


def diagnose(
    probe_url: str = "",
    *,
    status: str | None = None,
    detail: str = "",
    with_mtu: bool = False,
    mtu_target: str = "",
    timeout: float = 2.0,
) -> Diagnosis:
    """跑一次只读诊断；status 可注入（测试/已有探活结果复用）。"""
    if status is None:
        if probe_url:
            result = probe_mod.probe_configured(probe_url, timeout=timeout)
        else:
            result = probe_mod.probe_any(timeout=timeout)
        status, detail = result.status, result.detail
    ip = local_ipv4()
    gateway = quality.default_gateway() if ip else ""
    tun_gateway = ""
    if ip and (_is_fake_ip(ip) or _is_fake_ip(gateway)):
        # 默认路由被代理 TUN 接管时 local_ipv4/default_gateway 拿到的是 198.18.x
        # 的 fake 地址（如 198.18.0.1 / 198.18.0.2）；证据里改报物理出口，
        # TUN 网关单独记 tun_gateway，不把 198.18.0.1 当成本机 IP。
        # quality.default_gateway() 现在会跳过 TUN 网关直接给物理网关，
        # 此时 fake 的是 ip 本身：tun_gateway 记 fake 的那个（网关假记网关，否则记 ip）。
        tun_gateway = gateway if _is_fake_ip(gateway) else ip
        real_ip, real_gateway = _physical_egress()
        if real_ip:
            ip, gateway = real_ip, real_gateway
    gateway_ok: bool | None = None
    if ip and gateway:
        stats = quality.ping_stats(gateway, count=1, timeout_ms=1000)
        gateway_ok = bool(stats and stats.get("received"))
    dns_ok: bool | None = None
    if status == "unreachable":
        dns_ok = quality.dns_lookup_ms() is not None
    diag = classify(
        status,
        detail=detail,
        has_ip=bool(ip),
        gateway=gateway,
        gateway_ok=gateway_ok,
        dns_ok=dns_ok,
    )
    diag.evidence["local_ip"] = ip
    if tun_gateway:
        diag.evidence["tun_gateway"] = tun_gateway
    if with_mtu:
        target = mtu_target or gateway
        if target:
            diag.mtu = mtu_probe(target)
        else:
            diag.mtu = {"ok": False, "target": "", "mtu": None, "error": "没有可探测的目标"}
    return diag
