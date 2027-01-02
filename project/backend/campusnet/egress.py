"""出口体检：公网 IPv4 / STUN 映射 / NAT 映射行为 / HTTP 出口。

校园网里「我在公网看起来是谁」和「两个不同 STUN 服务器看到的映射是否一致」
决定了 P2P、远程串流、游戏联机的可行性：对称 NAT（address/port-dependent
mapping）下打洞基本失败，而全锥形（endpoint-independent）成功率高。这里只做
诊断，不改网络：

- STUN Binding Request（RFC 5389，UDP 3478）拿 XOR-MAPPED-ADDRESS；
- 同一个本地 socket 依次问两个 STUN 服务器：映射 IP:port 相同 → 端点无关；
  同 IP 不同端口 → 地址/端口相关（对称型）；IP 不同 → 多出口；
- UDP 被校园网拦掉时退回 HTTPS（Cloudflare trace / ipify）拿公网 IP；
- 不依赖第三方库，全部标准库。
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import secrets
import socket
import struct
import time
import urllib.error
import urllib.request
from typing import Any

from . import probe as probe_mod
from .urlsafe import safe_urlsplit

STUN_MAGIC = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_SUCCESS = 0x0101
STUN_BINDING_ERROR = 0x0111
ATTR_MAPPED = 0x0001
ATTR_XOR_MAPPED = 0x0020
ATTR_ERROR = 0x0009

STUN_SERVERS: tuple[tuple[str, int], ...] = (
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun.nextcloud.com", 3478),
)
HTTP_PUBLIC_IP_URLS: tuple[str, ...] = (
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://api.ipify.org?format=json",
    "https://ifconfig.me/all.json",
)
DEFAULT_TIMEOUT = 1.5
HTTP_TIMEOUT = 5.0


class EgressError(Exception):
    """出口体检失败。"""


def _local_ipv4() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.5)
        sock.connect(("1.1.1.1", 80))
        return str(sock.getsockname()[0])
    except OSError:
        return ""
    finally:
        sock.close()


_FAKE_NET = ipaddress.IPv4Network("198.18.0.0/15")


def _is_fake_ip(addr: str) -> bool:
    """198.18.0.0/15：Clash/Mihomo 等代理 TUN 的 fake-IP 段。"""
    try:
        return ipaddress.IPv4Address(str(addr or "").strip()) in _FAKE_NET
    except ValueError:
        return False


def _physical_local_ipv4() -> str:
    """TUN 接管时取物理网卡的局域网 IPv4（access.lan_ip）；拿不到返回空串。"""
    try:
        from . import access as access_mod

        ip = str(access_mod.lan_ip() or "").strip()
    except Exception:  # noqa: BLE001 - 枚举失败按拿不到处理
        return ""
    if not ip or _is_fake_ip(ip):
        return ""
    return ip


def _binding_request() -> tuple[bytes, bytes]:
    txid = secrets.token_bytes(12)
    packet = struct.pack("!HHI", STUN_BINDING_REQUEST, 0, STUN_MAGIC) + txid
    return packet, txid


def _parse_attrs(data: bytes) -> list[tuple[int, bytes]]:
    attrs: list[tuple[int, bytes]] = []
    offset = 20
    while offset + 4 <= len(data):
        atype, length = struct.unpack("!HH", data[offset : offset + 4])
        value = data[offset + 4 : offset + 4 + length]
        if len(value) != length:
            break
        attrs.append((atype, value))
        offset += 4 + ((length + 3) // 4) * 4
    return attrs


def _decode_mapped(value: bytes, txid: bytes, xor: bool) -> tuple[str, int] | None:
    if len(value) < 8:
        return None
    family = value[1]
    port = struct.unpack("!H", value[2:4])[0]
    if family == 0x01:
        raw = value[4:8]
        if xor:
            port ^= STUN_MAGIC >> 16
            raw = bytes(a ^ b for a, b in zip(raw, struct.pack("!I", STUN_MAGIC)))
        return socket.inet_ntoa(raw), port
    if family == 0x02 and len(value) >= 20:
        raw = value[4:20]
        if xor:
            port ^= STUN_MAGIC >> 16
            mask = struct.pack("!I", STUN_MAGIC) + txid
            raw = bytes(a ^ b for a, b in zip(raw, mask))
        return socket.inet_ntop(socket.AF_INET6, raw), port
    return None


def parse_binding_response(data: bytes, txid: bytes) -> dict[str, Any]:
    """解析 STUN Binding 响应；供测试与调用方复用。"""
    if len(data) < 20:
        raise EgressError("STUN 响应过短")
    mtype, length, magic = struct.unpack("!HHI", data[:8])
    if magic != STUN_MAGIC or data[8:20] != txid:
        raise EgressError("STUN 响应的事务 ID 不匹配")
    if mtype == STUN_BINDING_ERROR:
        code = ""
        for atype, value in _parse_attrs(data):
            if atype == ATTR_ERROR and len(value) >= 4:
                code = f"{value[2] * 100 + value[3]}"
        raise EgressError(f"STUN 错误响应（{code or '未知'}）")
    if mtype != STUN_BINDING_SUCCESS:
        raise EgressError(f"STUN 非成功响应 0x{mtype:04x}")
    mapped: tuple[str, int] | None = None
    for atype, value in _parse_attrs(data):
        if atype == ATTR_XOR_MAPPED:
            mapped = _decode_mapped(value, txid, True)
            if mapped:
                break
        if atype == ATTR_MAPPED and mapped is None:
            mapped = _decode_mapped(value, txid, False)
    if mapped is None:
        raise EgressError("STUN 响应没有 MAPPED-ADDRESS")
    return {"ip": mapped[0], "port": mapped[1]}


def _resolve(host: str, port: int) -> tuple[int, Any]:
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
    except (OSError, OverflowError) as exc:
        # 审查 P2-34：socket.gaierror 是 OSError 子类。原来没包，--server 给了
        # 解析不了的主机名时异常一路穿出 stun_exchange / nat_mapping（它们只接
        # EgressError），CLI 直出 traceback。这里统一转成 EgressError 交给调用方。
        # 审查 cli-api-2：越界端口在部分平台由 getaddrinfo 抛 OverflowError，一并收。
        raise EgressError(f"解析不到 {host}：{exc}") from exc
    if not infos:
        raise EgressError(f"解析不到 {host}")
    return infos[0][0], infos[0][4]


def _matches_stun_reply(data: bytes, txid: bytes, source: Any, addr: Any) -> bool:
    """这个数据报是不是本次 STUN 请求的响应（来源地址 + 事务 ID 都对上）。"""
    if len(data) < 20:
        return False
    if struct.unpack("!I", data[4:8])[0] != STUN_MAGIC or data[8:20] != txid:
        return False
    try:
        if source and addr and (
            str(source[0]) != str(addr[0]) or int(source[1]) != int(addr[1])
        ):
            return False
    except (TypeError, ValueError, IndexError):
        return False
    return True


def stun_exchange(
    sock: socket.socket, host: str, port: int = 3478, timeout: float = DEFAULT_TIMEOUT
) -> dict[str, Any]:
    """在给定 UDP socket 上做一次 Binding；返回映射与耗时。

    审查 monitor-concurrency-6：nat_mapping 复用同一个 socket 依次问多台服务器，
    上一台超时后的迟到响应（或窗口内其它来源的 UDP 包）会先到达。这里在
    deadline 内循环 recvfrom，来源地址/事务 ID 对不上的数据报丢弃后继续等，
    直到收到本次请求的响应或超时。
    """
    _, addr = _resolve(host, port)
    packet, txid = _binding_request()
    started = time.perf_counter()
    # 审查 cli-api-2：timeout=inf/超大会在 sock.settimeout 抛 OverflowError（既不是
    # EgressError 也不是 OSError），直接调用 stun_exchange 的代码会拿到裸异常。
    # 这里首层校验成有限正数并转成 EgressError。
    try:
        budget = max(0.2, float(timeout))
    except (TypeError, ValueError, OverflowError) as exc:
        raise EgressError(f"超时值非法：{timeout!r}") from exc
    if not math.isfinite(budget):
        raise EgressError(f"超时必须有限：{timeout!r}")
    deadline = started + budget
    try:
        sock.settimeout(budget)
    except OverflowError as exc:
        raise EgressError(f"超时值超出系统范围：{timeout!r}") from exc
    try:
        sock.sendto(packet, addr)
    except OSError as exc:
        raise EgressError(f"{host}:{port} 失败：{type(exc).__name__}") from exc
    while True:
        try:
            data, source = sock.recvfrom(2048)
        except socket.timeout as exc:
            raise EgressError(f"{host}:{port} 超时（UDP 可能被网络拦截）") from exc
        except OSError as exc:
            raise EgressError(f"{host}:{port} 失败：{type(exc).__name__}") from exc
        if _matches_stun_reply(data, txid, source, addr):
            break
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            raise EgressError(f"{host}:{port} 超时（未收到匹配的 STUN 响应）")
        sock.settimeout(max(0.01, remaining))
    mapped = parse_binding_response(data, txid)
    mapped["server"] = f"{host}:{port}"
    mapped["latency_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return mapped


def stun_query(
    host: str,
    port: int = 3478,
    timeout: float = DEFAULT_TIMEOUT,
    source_ip: str = "",
) -> dict[str, Any]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if source_ip:
            # 只接受明确的单播 IPv4："" / 0.0.0.0 会把 socket 绑到所有网卡
            # （CodeQL py/bind-socket-all-network-interfaces 也会拦）。
            try:
                addr = ipaddress.IPv4Address(source_ip.strip())
            except ValueError as exc:
                raise EgressError(f"source_ip 不是合法 IPv4：{source_ip!r}") from exc
            if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
                raise EgressError(f"source_ip 不能是 {addr}")
            sock.bind((str(addr), 0))
        return stun_exchange(sock, host, port, timeout=timeout)
    finally:
        sock.close()


def nat_mapping(
    servers: tuple[tuple[str, int], ...] | list[tuple[str, int]] = STUN_SERVERS,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """同一 socket 依次问多个 STUN 服务器，判断 NAT 映射行为。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    mapped: list[dict[str, Any]] = []
    errors: list[str] = []
    try:
        for host, port in servers:
            try:
                mapped.append(stun_exchange(sock, host, port, timeout=timeout))
            except EgressError as exc:
                errors.append(str(exc))
    finally:
        sock.close()
    behavior = "unknown"
    if len(mapped) >= 2:
        first, second = mapped[0], mapped[1]
        if (first["ip"], first["port"]) == (second["ip"], second["port"]):
            behavior = "endpoint-independent"
        elif first["ip"] != second["ip"]:
            behavior = "multi-egress"
        else:
            behavior = "address/port-dependent"
    elif len(mapped) == 1:
        behavior = "single-server-only"
    elif errors:
        behavior = "blocked"
    return {
        "behavior": behavior,
        "mapped": mapped,
        "errors": errors[:3],
    }


def _http_get(url: str, timeout: float = HTTP_TIMEOUT) -> str:
    # 审查 security-surface-4：入口只认 http/https，且用 http(s)-only 重定向处理器
    # （probe._HttpOnlyRedirect 同口径）替换默认处理器，302 Location: ftp:// 会被拒、
    # 不会让本机对任意 host:port 发起 FTP 连接。
    try:
        scheme = safe_urlsplit(url).scheme.lower()
    except ValueError as exc:
        raise EgressError(f"{url} 失败：地址无法解析") from exc
    if scheme not in ("http", "https"):
        raise EgressError(f"{url} 失败：只支持 http/https")
    request = urllib.request.Request(
        url, headers={"User-Agent": "campusnet-egress", "Accept": "application/json,text/plain,*/*"}
    )
    opener = urllib.request.build_opener(
        probe_mod._NoProxy(),
        probe_mod._HttpOnlyRedirect(),
    )
    try:
        with opener.open(request, timeout=timeout) as resp:
            return resp.read(4096).decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise EgressError(f"{url} 失败：{type(exc).__name__}") from exc


def _parse_public_ip(text: str, url: str) -> dict[str, str]:
    """从 Cloudflare trace / ipify / ifconfig 的响应里取 IP 与位置。"""
    trace = dict(
        line.split("=", 1) for line in text.splitlines() if "=" in line and line.count("=") == 1
    )
    if trace.get("ip"):
        return {"ip": trace["ip"].strip(), "source": url, "colo": trace.get("colo", ""), "loc": trace.get("loc", "")}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = {}
    if isinstance(data, dict):
        ip = str(data.get("ip") or data.get("ip_addr") or "").strip()
        if ip:
            return {"ip": ip, "source": url, "colo": str(data.get("country") or ""), "loc": ""}
    match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text or "")
    if match:
        return {"ip": match.group(1), "source": url, "colo": "", "loc": ""}
    raise EgressError("响应里没有公网 IP")


def public_ip_http(timeout: float = HTTP_TIMEOUT) -> dict[str, str]:
    """逐个 HTTP 源查公网 IP；timeout 是整段 HTTP 查询的总预算。

    审查 monitor-concurrency-7：旧实现把 timeout 原样传给 HTTP_PUBLIC_IP_URLS 的
    3 个 URL，每个都给一份完整超时（HTTP_TIMEOUT=5 时最坏 15 秒），调用方的
    timeout 对这一段完全无效。改为总预算分配：每个 URL 只用剩余预算，首次失败后
    后续 URL 不再拿到一整份时长；预算耗尽立即结束并报错。
    """
    errors: list[str] = []
    deadline = time.monotonic() + max(0.0, float(timeout))
    for url in HTTP_PUBLIC_IP_URLS:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            errors.append("HTTP 出口查询预算耗尽")
            break
        try:
            return _parse_public_ip(_http_get(url, timeout=remaining), url)
        except EgressError as exc:
            errors.append(str(exc))
    raise EgressError("; ".join(errors[:2]) or "HTTP 出口查询失败")


def status(
    servers: tuple[tuple[str, int], ...] | list[tuple[str, int]] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    http_timeout: float | None = None,
) -> dict[str, Any]:
    """出口体检：本地地址、公网 IP、STUN 映射、NAT 行为。

    审查 monitor-concurrency-7：http_timeout 缺省跟随 timeout（旧默认固定
    HTTP_TIMEOUT=5.0，server 把 ?timeout=0.5 只传给了 STUN，HTTP 段最坏仍卡
    15 秒）。显式传 http_timeout 时以它为整段 HTTP 查询的总预算。
    """
    targets = tuple(servers or STUN_SERVERS)
    mapping = nat_mapping(targets, timeout=timeout)
    http_budget = float(timeout if http_timeout is None else http_timeout)
    http_info: dict[str, str] = {}
    http_error = ""
    try:
        http_info = public_ip_http(timeout=max(0.0, http_budget))
    except EgressError as exc:
        http_error = str(exc)
    public_ip = http_info.get("ip") or ""
    if not public_ip and mapping["mapped"]:
        public_ip = mapping["mapped"][0]["ip"]
    local_ip = _local_ipv4()
    tun_local = local_ip if _is_fake_ip(local_ip) else ""
    if tun_local:
        local_ip = _physical_local_ipv4() or local_ip
    note = (
        "STUN 映射一致（endpoint-independent）→ 打洞成功率高"
        if mapping["behavior"] == "endpoint-independent"
        else "STUN 映射不一致（address/port-dependent）→ 对称 NAT，P2P 打洞成功率低"
        if mapping["behavior"] == "address/port-dependent"
        else "UDP 被拦截或只有一个 STUN 响应，无法判定完整 NAT 类型"
        if mapping["behavior"] in ("blocked", "single-server-only", "unknown")
        else "多个 STUN 看到不同出口 IP（多出口/VPN 分流）"
    )
    report: dict[str, Any] = {
        "ok": bool(public_ip or mapping["mapped"]),
        "local_ipv4": local_ip,
        "public_ip": public_ip,
        "public_source": http_info.get("source", "") or (
            mapping["mapped"][0]["server"] if mapping["mapped"] else ""
        ),
        "http": http_info,
        "http_error": http_error,
        "stun": mapping,
        "note": note,
    }
    if tun_local:
        # RFC 5780：STUN 测到的只是路径最外层 NAT 的可观测行为。代理 TUN 接管时 UDP 先被
        # TUN 抓走、由代理出口 SNAT，得到的 endpoint-independent 是代理服务器的 NAT，
        # 不是校园网出口——不点破会让人误判「校园网能打洞」。
        report["tun"] = True
        report["tun_local_ipv4"] = tun_local
        report["note"] = (
            note + "；当前默认路由被代理 TUN 接管：公网 IP / STUN 映射反映的是代理出口的 NAT，"
            "不是校园网直连出口（关掉 TUN 再测才是校园网出口）"
        )
    return report
