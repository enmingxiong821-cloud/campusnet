"""网络质量采样：延迟 / 抖动 / 丢包 / DNS / 门户 / 外网可达，打分并留历史。

Monitor 后台按 `quality_interval` 采样（默认 60 秒），也可以 `campusnet quality`
或 `POST /api/quality/sample` 手动触发一次。只用标准库与系统自带 ping，不引依赖。

为什么要有这一层：探活只回答「通 / 不通」；链路劣化（丢包、抖动、DNS 变慢、
门户响应变慢）在「还通」的时候就已经能看见。分数连续低于阈值会写事件并
可经通知渠道发出（notify_events 里加 quality）。
"""

from __future__ import annotations

import ipaddress
import os
import platform
import re
import socket
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from typing import Any

from . import probe as probe_mod
from .urlsafe import safe_urlsplit

CREATE_NO_WINDOW = 0x08000000


def _no_window_flags() -> int:
    """pythonw 宿主采样 ping/ipconfig 时不弹控制台窗（审查 ops-platform-3）。"""
    return CREATE_NO_WINDOW if os.name == "nt" else 0

DEFAULT_PING_COUNT = 4
DEFAULT_PING_TIMEOUT_MS = 1000
DEFAULT_CANARY = probe_mod.DEFAULT_PROBES[0]
DEFAULT_PORT = 80
DNS_TEST_HOST = "www.msftconnecttest.com"

# 分数阈值：连续低于 quality_alert_score 达 quality_alert_after 次写告警事件。
DEFAULT_QUALITY_ALERT_SCORE = 50
DEFAULT_QUALITY_ALERT_AFTER = 3
DEFAULT_QUALITY_INTERVAL = 60

# Windows ping 中文「时间=12ms」/ 英文「time=12ms」，以及「时间<1ms」。
_PING_TIME_RE = re.compile(r"(?:time|时间)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.I)
_GATEWAY_RE = re.compile(
    r"(?:默认网关|Default Gateway)[^:\n]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", re.I
)
# Clash/Mihomo 等代理 TUN 的 fake-IP 段：它的「网关」是本机 TUN 端点，不是真网关。
_TUN_GATEWAY_NET = ipaddress.IPv4Network("198.18.0.0/15")


def _is_tun_gateway(gateway: str) -> bool:
    try:
        return ipaddress.IPv4Address(str(gateway or "").strip()) in _TUN_GATEWAY_NET
    except ValueError:
        return False


def _windows_gateway(text: str) -> str:
    """从 ipconfig 输出挑默认网关：跳过虚拟网卡（TUN 等）与 198.18.0.0/15 的网关。

    ipconfig 按适配器分块（块头是「…适配器 名称:」行）。Clash/Mihomo 的 TUN 也是一块
    虚拟网卡，metric 最低常排在最前——旧实现只取全文第一个网关匹配，于是把默认网关
    认成 198.18.0.2：ping 网关测的其实是本机 TUN 端点（永远 0.5ms），bufferbloat
    与质量采样都被它带偏成「A 级 / 0 丢包」。这里取第一个非虚拟网卡的网关；
    全部落空时退回第一个匹配（保持旧行为，至少有个值）。
    """
    from . import access as access_mod

    first_any = ""
    adapter = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.endswith(":") and ("适配器" in line or "adapter" in line.lower()):
            adapter = line
            continue
        match = _GATEWAY_RE.search(line)
        if not match:
            continue
        gateway = match.group(1)
        if not first_any:
            first_any = gateway
        if _is_tun_gateway(gateway):
            continue
        if adapter and access_mod._is_virtual_name(adapter):
            continue
        return gateway
    return first_any


def _decode(raw: bytes) -> str:
    """系统命令输出解码：中文 Windows 的 ping 是 GBK，英文系统是 UTF-8/ASCII。"""
    for enc in ("utf-8", "gb18030", "mbcs"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


@dataclass
class QualitySample:
    score: int
    grade: str
    latency_ms: float | None = None
    jitter_ms: float | None = None
    loss_pct: float | None = None
    dns_ms: float | None = None
    portal_ms: float | None = None
    canary_ms: float | None = None
    online: bool | None = None
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def ping_command(host: str, count: int = DEFAULT_PING_COUNT, timeout_ms: int = DEFAULT_PING_TIMEOUT_MS) -> list[str]:
    """各平台 ping 的参数写法不一样，单独抽出来方便测试。

    注意 `-W` 的单位：Linux 是秒，macOS（BSD ping）是毫秒。
    两处写混了 macOS 上 `-W 1` 只等 1ms，丢包恒 100%，质量和诊断全误判。
    """
    system = platform.system().lower()
    if system == "windows":
        return ["ping", "-n", str(count), "-w", str(timeout_ms), host]
    if system == "darwin":
        return ["ping", "-c", str(count), "-W", str(max(1, int(timeout_ms))), host]
    wait_seconds = max(1, int(round(timeout_ms / 1000)))
    return ["ping", "-c", str(count), "-W", str(wait_seconds), host]


def ping_stats(
    host: str,
    count: int = DEFAULT_PING_COUNT,
    timeout_ms: int = DEFAULT_PING_TIMEOUT_MS,
) -> dict[str, float] | None:
    """对 host 发 count 个 ICMP：返回 {sent, received, loss_pct, avg_ms, jitter_ms, min_ms, max_ms}。

    走系统 ping（不需要管理员权限）。输出解析失败或命令跑不起来返回 None。
    """
    if not host:
        return None
    try:
        proc = subprocess.run(
            ping_command(host, count, timeout_ms),
            capture_output=True,
            timeout=count * (timeout_ms / 1000.0) + 5,
            creationflags=_no_window_flags(),
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    text = _decode(proc.stdout or b"") + _decode(proc.stderr or b"")
    times: list[float] = []
    for line in text.splitlines():
        m = _PING_TIME_RE.search(line)
        if m:
            # 「<1ms」在输出里写作 time<1ms，按 0.5ms 记，别当成 1ms 夸大一倍
            times.append(0.5 if "<" in m.group(0) else float(m.group(1)))
    sent = max(1, int(count))
    received = min(sent, len(times))
    if received == 0:
        return {
            "sent": sent,
            "received": 0,
            "loss_pct": 100.0,
            "avg_ms": None,
            "jitter_ms": None,
            "min_ms": None,
            "max_ms": None,
        }
    diffs = [abs(times[i] - times[i - 1]) for i in range(1, len(times))]
    return {
        "sent": sent,
        "received": received,
        "loss_pct": round((sent - received) / sent * 100, 1),
        "avg_ms": round(sum(times) / len(times), 2),
        "jitter_ms": round(sum(diffs) / len(diffs), 2) if diffs else 0.0,
        "min_ms": round(min(times), 2),
        "max_ms": round(max(times), 2),
    }


def tcp_connect_ms(
    host: str,
    port: int = DEFAULT_PORT,
    attempts: int = 3,
    timeout: float = 2.0,
    *,
    stop: threading.Event | None = None,
) -> dict[str, float | None] | None:
    """TCP 建连耗时（门户/外网服务可达性），返回均值、抖动与失败比例。"""
    if not host:
        return None
    samples: list[float] = []
    for _ in range(max(1, attempts)):
        if stop is not None and stop.is_set():
            break
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                samples.append((time.perf_counter() - t0) * 1000)
        except OSError:
            continue
    sent = max(1, attempts)
    if not samples:
        return {"sent": sent, "loss_pct": 100.0, "avg_ms": None, "jitter_ms": None}
    diffs = [abs(samples[i] - samples[i - 1]) for i in range(1, len(samples))]
    return {
        "sent": sent,
        "loss_pct": round((sent - len(samples)) / sent * 100, 1),
        "avg_ms": round(sum(samples) / len(samples), 2),
        "jitter_ms": round(sum(diffs) / len(diffs), 2) if diffs else 0.0,
    }


def dns_lookup_ms(
    hostname: str = DNS_TEST_HOST,
    *,
    timeout: float = 2.0,
    stop: threading.Event | None = None,
) -> float | None:
    """域名解析耗时（毫秒）；失败、超时或被停止打断返回 None。

    socket.getaddrinfo 没有超时参数，DNS 卡住时整个后台采样线程会被挂死，
    stop() 的 join 也跟着失约（审查 monitor-concurrency-2）。放到守护线程里
    等，带截止时间并响应 stop。
    """
    if not hostname:
        return None
    t0 = time.perf_counter()
    done = threading.Event()
    state: dict[str, BaseException] = {}

    def _resolve() -> None:
        try:
            socket.getaddrinfo(hostname, 80, proto=socket.IPPROTO_TCP)
        except BaseException as exc:  # noqa: BLE001 - 解析失败统一转 None
            state["error"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=_resolve, name="campusnet-dns", daemon=True)
    worker.start()
    deadline = time.monotonic() + max(0.05, float(timeout))
    while not done.wait(0.1):
        if stop is not None and stop.is_set():
            return None
        if time.monotonic() >= deadline:
            return None
    if state:
        return None
    return round((time.perf_counter() - t0) * 1000, 2)


def default_gateway() -> str:
    """当前默认网关（IPv4）。拿不到返回空串。"""
    system = platform.system().lower()
    try:
        if system == "windows":
            proc = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                timeout=10,
                creationflags=_no_window_flags(),
            )
            text = _decode(proc.stdout or b"")
            return _windows_gateway(text)
        if system == "darwin":
            proc = subprocess.run(
                ["route", "-n", "get", "default"],
                capture_output=True,
                timeout=5,
                creationflags=_no_window_flags(),
            )
            m = re.search(r"gateway:\s*(\S+)", _decode(proc.stdout or b""))
            return m.group(1) if m else ""
        proc = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            timeout=5,
            creationflags=_no_window_flags(),
        )
        m = re.search(r"default via (\S+)", _decode(proc.stdout or b""))
        return m.group(1) if m else ""
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""


def portal_port(portal_url: str) -> int:
    try:
        parts = safe_urlsplit((portal_url or "").strip())
    except ValueError:
        return DEFAULT_PORT
    if parts.port:
        return parts.port
    return 443 if parts.scheme.lower() == "https" else DEFAULT_PORT


def score_of(
    *,
    latency_ms: float | None = None,
    jitter_ms: float | None = None,
    loss_pct: float | None = None,
    dns_ms: float | None = None,
    portal_ms: float | None = None,
    canary_ms: float | None = None,
) -> tuple[int, str]:
    """把测量值折成 0-100 分与等级。

    扣分项（上限固定，满分 100）：
      丢包   每 1% 扣 0.6，最多 60；100% 丢包直接 0 分「断」
      延迟   超过 10ms 的部分每 ms 扣 1.5，最多 30
      抖动   超过 3ms 的部分每 ms 扣 3，最多 15
      DNS    超过 20ms 的部分每 ms 扣 0.2，最多 10
      门户   超过 30ms 的部分每 ms 扣 0.25，最多 10
      外网   HTTP 往返（含建连）超过 100ms 的部分每 ms 扣 0.15，最多 15
    等级：≥85 优 / ≥70 良 / ≥50 一般 / 其余 差。
    """
    if loss_pct is not None and loss_pct >= 100:
        return 0, "断"
    score = 100.0
    if loss_pct:
        score -= min(60.0, float(loss_pct) * 0.6)
    if latency_ms is not None:
        score -= min(30.0, max(0.0, float(latency_ms) - 10.0) * 1.5)
    if jitter_ms is not None:
        score -= min(15.0, max(0.0, float(jitter_ms) - 3.0) * 3.0)
    if dns_ms is not None:
        score -= min(10.0, max(0.0, float(dns_ms) - 20.0) * 0.2)
    if portal_ms is not None:
        score -= min(10.0, max(0.0, float(portal_ms) - 30.0) * 0.25)
    if canary_ms is not None:
        # HTTP 往返含 DNS/TCP/TLS 建连，天然比 ICMP 慢，不套 ICMP 的 10ms 曲线
        score -= min(15.0, max(0.0, float(canary_ms) - 100.0) * 0.15)
    score = int(round(max(0.0, min(100.0, score))))
    if score >= 85:
        grade = "优"
    elif score >= 70:
        grade = "良"
    elif score >= 50:
        grade = "一般"
    else:
        grade = "差"
    return score, grade


def sample(
    portal_url: str = "",
    canary_url: str = DEFAULT_CANARY,
    *,
    ping_count: int = DEFAULT_PING_COUNT,
    timeout: float = 2.0,
    stop: threading.Event | None = None,
) -> QualitySample:
    """采样一次并打分。任何一项失败只留空值，不抛异常。

    stop 由后台监控传入：stop() 置位后，还没开始的步骤直接跳过。
    ping / DNS / HTTP 探针在慢机器上一次采样能拖到 5 秒以上，而 stop()
    只等 5 秒——不理会停止信号的话，用户点「停止」会看到它报没停下来。
    """
    def stopped() -> bool:
        return stop is not None and stop.is_set()

    gateway = "" if stopped() else default_gateway()
    portal_host = ""
    portal_ms: float | None = None
    portal_loss: float | None = None
    if portal_url and not stopped():
        try:
            parts = safe_urlsplit(portal_url.strip())
        except ValueError:
            parts = None
        if parts is not None and parts.hostname:
            portal_host = parts.hostname
            if stop is not None:
                tcp = tcp_connect_ms(
                    portal_host, portal_port(portal_url), timeout=timeout, stop=stop
                )
            else:
                tcp = tcp_connect_ms(portal_host, portal_port(portal_url), timeout=timeout)
            if tcp:
                portal_ms = tcp.get("avg_ms")
                portal_loss = tcp.get("loss_pct")

    # ping 目标优先门户主机：它代表「到校园网门户」这一跳的真实往返。
    # 默认网关可能是 VPN / 代理的虚拟网卡（198.18.0.0/15），ping 它永远是
    # 亚毫秒，看不出链路抖动。没有门户时退回默认网关。
    ping_target = portal_host or gateway
    ping = ping_stats(ping_target, count=ping_count) if ping_target and not stopped() else None

    dns_ms = None
    if not stopped():
        if stop is not None:
            dns_ms = dns_lookup_ms(stop=stop)
        else:
            dns_ms = dns_lookup_ms()

    t0 = time.perf_counter()
    if stopped():
        online = False
        probe_status = "stopped"
        canary_ms = None
    else:
        try:
            # 账号的 probe_url 支持空格/逗号分隔的多目标，检测主路径走的是
            # probe_configured；这里若调单 URL 的 probe() 每次都会 InvalidURL、
            # online 恒 False，触发假的低质量告警（审查 monitor-concurrency-4）。
            pr = probe_mod.probe_configured(
                canary_url or DEFAULT_CANARY, timeout=timeout, stop=stop
            )
            online = bool(pr.online)
            probe_status = pr.status
        except Exception as exc:  # noqa: BLE001 - 探针本身不该抛，这里兜底
            online = False
            probe_status = f"error:{type(exc).__name__}"
        canary_ms = round((time.perf_counter() - t0) * 1000, 2)

    latency_ms = ping["avg_ms"] if ping else None
    jitter_ms = ping["jitter_ms"] if ping else None
    loss_pct = ping["loss_pct"] if ping else None
    if latency_ms is None and portal_ms is not None:
        # 没有默认网关（或 ping 不出来）时用门户 TCP 往返顶上
        latency_ms, jitter_ms, loss_pct = portal_ms, None, portal_loss
    if latency_ms is None:
        # 审查 monitor-concurrency-2：ping 一个回包都没收到时 ping_stats 返回
        # avg_ms=None / loss_pct=100；100% 只是「没测到」（网关不回 ICMP、AP 隔离
        # 很常见），不是实测丢包。外网探针在线时不能拿它把样本短路成 0 分「断」，
        # 应置空走 canary 曲线；离线时下面分支照样给 0 分。
        loss_pct = None
    canary_used = False
    if latency_ms is None and online:
        # 只剩 HTTP 探针可测：不给 latency_ms 塞一个「ICMP 延迟」，改走 canary 曲线
        canary_used = True

    if latency_ms is None and not online:
        # 网关 ping 不到、门户连不上、外网也不通：没有任何可用的延迟样本，
        # 不能因为「没测到丢包」就按满分算。
        score, grade = 0, "差"
    else:
        score, grade = score_of(
            latency_ms=latency_ms,
            jitter_ms=jitter_ms,
            loss_pct=loss_pct,
            dns_ms=dns_ms,
            portal_ms=portal_ms,
            canary_ms=canary_ms if canary_used else None,
        )
    detail_bits = [f"online={online}", f"probe={probe_status}"]
    if ping_target:
        detail_bits.append(f"ping={ping_target}")
    if gateway:
        detail_bits.append(f"gateway={gateway}")
    detail = " ".join(detail_bits)
    return QualitySample(
        score=score,
        grade=grade,
        latency_ms=latency_ms,
        jitter_ms=jitter_ms,
        loss_pct=loss_pct,
        dns_ms=dns_ms,
        portal_ms=portal_ms,
        canary_ms=canary_ms,
        online=online,
        detail=detail,
    )


def summarize(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """把一段样本汇总成看板用的统计。"""
    count = len(samples)
    if not count:
        return {
            "count": 0,
            "avg_score": None,
            "min_score": None,
            "avg_latency_ms": None,
            "avg_loss_pct": None,
            "avg_dns_ms": None,
            "online_pct": None,
            "worst_grade": None,
        }

    def _avg(key: str) -> float | None:
        vals = [float(s[key]) for s in samples if s.get(key) is not None]
        return round(sum(vals) / len(vals), 2) if vals else None

    scores = [int(s["score"]) for s in samples]
    online_vals = [bool(s["online"]) for s in samples if s.get("online") is not None]
    worst = min(samples, key=lambda s: int(s["score"])).get("grade")
    return {
        "count": count,
        "avg_score": round(sum(scores) / count, 1),
        "min_score": min(scores),
        "avg_latency_ms": _avg("latency_ms"),
        "avg_loss_pct": _avg("loss_pct"),
        "avg_dns_ms": _avg("dns_ms"),
        "online_pct": round(sum(1 for x in online_vals if x) / len(online_vals) * 100, 1)
        if online_vals
        else None,
        "worst_grade": worst,
    }
