"""局域网 WOL 中继：让外网设备隔着路由器叫醒关机电脑。

UU 远程这类产品的「远程开机」不是云端直接发魔术包——魔术包是二层广播，
出不了路由器。它们的做法是在同一局域网里放一个常开的小程序（路由器插件、
光猫插件或 NAS 上的辅助客户端），由它接收云端指令、在 LAN 内发 WOL。
本模块实现同样的中继端与客户端，不依赖第三方库：

- 中继端：`python utils/run.py power relay --token <token>`，跑在 NAS / 常开
  小主机 / 有 Python 的路由器上；只接受带 Bearer token 的 `POST /wake`，
  只允许全局广播或本机网卡的定向广播，可选 MAC 白名单。
- 客户端：`power wake --relay http://nas:8787 --relay-token <token> --mac ...`，
  在任何能访问中继的设备上执行（手机 App / 另一台电脑 / 计划任务）。

安全边界：中继是「能发 UDP 广播」的最小权限服务，token 泄露等于别人能叫醒
白名单内的机器；不要把端口直接暴露到公网，走 Tailscale / WireGuard / 内网。
"""

from __future__ import annotations

import hmac
import http.client
import ipaddress
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from . import power
from .urlsafe import safe_urlsplit

DEFAULT_RELAY_HOST = "0.0.0.0"
DEFAULT_RELAY_PORT = 8787
TOKEN_ENV = "CAMPUSNET_RELAY_TOKEN"
ALLOW_ENV = "CAMPUSNET_RELAY_MACS"
MAX_BODY = 4096
MAX_PER_MINUTE = 30
# 回错误响应后排空 body 的上限：只服务正常客户端，超大 body 直接关连接（审查 P2-47）。
DRAIN_LIMIT = 64 * 1024
# 审查 security-core-2：请求头 / 请求体 / 错误路径排空的读取总时限。中继以前
# 没有任何读超时，声明 Content-Length 却不发 body 的连接能把 worker 线程永久卡住。
HEADER_READ_TIMEOUT = 10.0
BODY_READ_TIMEOUT = 5.0
DRAIN_TIMEOUT = 2.0
# 并发连接（线程）上限（审查 security-core-2）：超出直接关连接，不开新线程。
MAX_CONNECTIONS = 32
# 审查 security-core-1：单来源 IP 最多同时占用的连接数，一个来源不能占满全部槽位。
MAX_CONNECTIONS_PER_IP = 8
# 审查 security-core-2：请求头总字节上限（stdlib parse_headers 只限单行 64KB 与 100 行）。
MAX_HEADER_BYTES = 64 * 1024
# 审查 security-core-1：响应写出的总截止时间（socket 超时只是逐次 send 超时）。
WRITE_TIMEOUT = 10.0
WRITE_CHUNK = 16 * 1024
# 审查 security-core-1：keep-alive 空闲等下一请求的超时（HTTP/1.0 下一般用不到，防御性保留）。
KEEPALIVE_IDLE_TIMEOUT = 2.5
# 审查 review6 security-core-2：中继侧与 server 同样的防槽位饿死措施——
# 给回环来源预留一部分槽位；非回环来源首请求总时限压到 3 秒，并加新连接令牌桶
# （突发 16、每秒补 2 个），少数来源靠「连上不发字节→超时→重连」占不满全部槽位。
LOOPBACK_RESERVED_SLOTS = MAX_CONNECTIONS // 4
NON_LOOPBACK_FIRST_REQUEST_TIMEOUT = 3.0
NON_LOOPBACK_CONN_BURST = 16
NON_LOOPBACK_CONN_RATE = 2.0


def _is_loopback_ip(ip: str) -> bool:
    """来源是否回环地址（IPv4 127.0.0.0/8、IPv6 ::1，含 IPv4 映射地址）。"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """审查 review6 security-core-3：拒绝跟随任何 3xx 重定向。

    urllib 的默认 HTTPRedirectHandler 会把请求头（含 Authorization: Bearer 中继
    令牌）原样复制到重定向后的 URL，且不比对主机——中继被反代/写错/302 到登录页
    时令牌就泄露给重定向目标。redirect_request 返回 None 让 urllib 把 3xx 当
    HTTPError 抛出，由 wake_via_relay 折成 RelayError。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, D102
        return None


class _DeadlineReader:
    """带「总截止时间」的 socket 读取器（与 server._DeadlineReader 同款，保持中继零依赖）。

    审查 security-core-2：socket.timeout 只是逐次 recv 超时，慢速滴流可以无限续命；
    这里给每个读取阶段设 time.monotonic() 总截止时间，每次 recv 前取
    min(单次上限, 剩余时间)，越过即抛 TimeoutError。
    """

    def __init__(self, sock: socket.socket, per_read_timeout: float) -> None:
        self._sock = sock
        self._per_read = per_read_timeout
        self._deadline = time.monotonic() + per_read_timeout
        self._buffer = bytearray()
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True
        self._buffer.clear()

    def start_request(self, total_timeout: float) -> None:
        self._deadline = time.monotonic() + total_timeout

    def _fill(self) -> bool:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("读取超过总时限")
        self._sock.settimeout(min(self._per_read, remaining))
        chunk = self._sock.recv(65536)
        if not chunk:
            return False
        self._buffer.extend(chunk)
        return True

    def readline(self, limit: int = -1) -> bytes:
        max_len = limit if limit is not None and limit > 0 else None
        while True:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                end = newline + 1
                if max_len is not None and end > max_len:
                    end = max_len
                data = bytes(self._buffer[:end])
                del self._buffer[:end]
                return data
            if max_len is not None and len(self._buffer) >= max_len:
                data = bytes(self._buffer[:max_len])
                del self._buffer[:max_len]
                return data
            if not self._fill():
                data = bytes(self._buffer)
                self._buffer.clear()
                return data

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunks = [bytes(self._buffer)]
            self._buffer.clear()
            while self._fill():
                chunks.append(bytes(self._buffer))
                self._buffer.clear()
            return b"".join(chunks)
        if size == 0:
            return b""
        while len(self._buffer) < size:
            if not self._fill():
                break
        data = bytes(self._buffer[:size])
        del self._buffer[:size]
        return data


class _DeadlineWriter:
    """带「总截止时间」的 socket 写出器（与 server._DeadlineWriter 同款，保持中继零依赖）。

    审查 security-core-1：socket 超时只是逐次 send 的超时，慢读客户端可以无限拖住
    响应写出。整段响应共用一个 time.monotonic() 总截止时间，超时抛 TimeoutError。
    """

    def __init__(self, sock: socket.socket, total_timeout: float) -> None:
        self._sock = sock
        self._timeout = total_timeout
        self._deadline: float | None = None
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True

    def flush(self) -> None:
        return

    def start_response(self) -> None:
        self._deadline = None

    def write(self, data: bytes) -> int:
        view = memoryview(data)
        if not view:
            return 0
        if self._deadline is None:
            self._deadline = time.monotonic() + self._timeout
        while view:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("响应写出超过总时限")
            self._sock.settimeout(min(self._timeout, remaining))
            sent = self._sock.send(view[:WRITE_CHUNK])
            if sent <= 0:
                raise ConnectionError("连接已关闭")
            view = view[sent:]
        return len(data)


class _HeaderTooLarge(Exception):
    """请求头总字节数超过上限（审查 security-core-2）。"""


class _HeaderBudgetReader:
    """请求头阶段的字节预算包装（审查 security-core-2），超出即抛 _HeaderTooLarge。"""

    def __init__(self, inner: _DeadlineReader, budget: int) -> None:
        self._inner = inner
        self._remaining = budget

    @property
    def closed(self) -> bool:
        return self._inner.closed

    def close(self) -> None:
        self._inner.close()

    def _consume(self, data: bytes) -> bytes:
        self._remaining -= len(data)
        if self._remaining < 0:
            raise _HeaderTooLarge()
        return data

    def readline(self, limit: int = -1) -> bytes:
        cap = self._remaining + 1
        if limit is None or limit <= 0 or limit > cap:
            limit = cap
        return self._consume(self._inner.readline(limit))

    def read(self, size: int = -1) -> bytes:
        cap = self._remaining + 1
        if size is None or size < 0 or size > cap:
            size = cap
        return self._consume(self._inner.read(size))


def _client_ip_of(client_address: Any) -> str:
    """取来源 IP 字符串；地址形状不对时统一归到 '?'。"""
    try:
        return str(client_address[0])
    except (TypeError, IndexError, KeyError):
        return "?"


class _RelayServer(ThreadingHTTPServer):
    """带并发连接上限的中继服务器（审查 security-core-2）。"""

    daemon_threads = True
    max_connections = MAX_CONNECTIONS
    max_connections_per_ip = MAX_CONNECTIONS_PER_IP

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._connection_slots = threading.BoundedSemaphore(self.max_connections)
        # 审查 security-core-1：按来源 IP 限制并发，单个来源占不满全部槽位。
        self._slots_lock = threading.Lock()
        self._active_total = 0
        self._active_by_ip: dict[str, int] = {}
        # 审查 review6 security-core-2：回环保留位与非回环来源新连接令牌桶。
        self._loopback_reserved = self.max_connections // 4
        self._conn_buckets: dict[str, tuple[float, float]] = {}

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
            return
        super().handle_error(request, client_address)

    def _try_admit(self, client_address: Any) -> str | None:
        """按来源 IP 与总槽位判断是否放行；放行时占住一个槽位并返回来源 IP。

        审查 review6 security-core-2：回环来源可用预留位；非回环来源另受令牌桶
        限制，连上不发请求再重连的循环不能长期占满全部并发槽位。
        """
        ip = _client_ip_of(client_address)
        loopback = _is_loopback_ip(ip)
        now = time.monotonic()
        with self._slots_lock:
            if self._active_by_ip.get(ip, 0) >= self.max_connections_per_ip:
                return None
            if self._active_total >= self.max_connections:
                return None
            if (
                not loopback
                and self._active_total
                >= self.max_connections - self._loopback_reserved
            ):
                return None
            bucket: tuple[float, float] | None = None
            if not loopback:
                burst = float(NON_LOOPBACK_CONN_BURST)
                tokens, last = self._conn_buckets.get(ip, (burst, now))
                tokens = min(
                    burst, tokens + max(0.0, now - last) * NON_LOOPBACK_CONN_RATE
                )
                if tokens < 1.0:
                    return None
                bucket = (tokens - 1.0, now)
            if not self._connection_slots.acquire(blocking=False):
                return None
            if bucket is not None:
                if len(self._conn_buckets) > 1024:
                    for key in [
                        k
                        for k, (tok, ts) in self._conn_buckets.items()
                        if k != ip
                        and tok + max(0.0, now - ts) * NON_LOOPBACK_CONN_RATE
                        >= float(NON_LOOPBACK_CONN_BURST)
                    ]:
                        self._conn_buckets.pop(key, None)
                self._conn_buckets[ip] = bucket
            self._active_total += 1
            self._active_by_ip[ip] = self._active_by_ip.get(ip, 0) + 1
        return ip

    def _release_slot(self, ip: str) -> None:
        with self._slots_lock:
            self._active_total = max(0, self._active_total - 1)
            count = self._active_by_ip.get(ip, 0) - 1
            if count > 0:
                self._active_by_ip[ip] = count
            else:
                self._active_by_ip.pop(ip, None)
            self._connection_slots.release()

    def process_request(self, request: Any, client_address: Any) -> None:
        """并发连接已满（或同一来源 IP 过多）时直接关掉新连接，不为它新建线程。"""
        ip = self._try_admit(client_address)
        if ip is None:
            self.close_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._release_slot(ip)
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release_slot(_client_ip_of(client_address))


class RelayError(Exception):
    """中继调用或配置失败。"""


def normalize_mac(mac: str) -> str:
    cleaned = "".join(ch for ch in (mac or "") if ch in "0123456789abcdefABCDEF")
    if len(cleaned) != 12:
        raise RelayError(f"MAC 地址格式不对：{mac!r}（应形如 AA:BB:CC:DD:EE:FF）")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2)).upper()


def _token_from_headers(headers: Any) -> str:
    raw = str(headers.get("Authorization", "") or "")
    if raw.lower().startswith("bearer "):
        return raw[7:].strip()
    return str(headers.get("X-WOL-Token", "") or "").strip()


def _reject_json_constant(name: str) -> Any:
    """json.loads 的 parse_constant：标准 JSON 不允许 Infinity / NaN（审查 security-core-3）。"""
    raise RelayError(f"不支持的 JSON 数值: {name}")


def _parse_json(raw: bytes) -> dict[str, Any]:
    try:
        # 审查 security-core-3：默认 json.loads 放行 NaN/Infinity 字面量，它们会在
        # 后续 int() 处炸成 OverflowError；解析入口统一按 400 拒绝。
        # RecursionError 同 server._read_body：超深嵌套不是 ValueError，别漏成 500。
        data = json.loads(
            raw.decode("utf-8"), parse_constant=_reject_json_constant
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RelayError("请求体不是合法 JSON") from exc
    if not isinstance(data, dict):
        raise RelayError("请求体必须是 JSON 对象")
    return data


def wake_via_relay(
    url: str,
    mac: str,
    token: str,
    *,
    broadcast: str = "",
    port: int = 0,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """调用远端中继发 WOL；返回中继的 JSON 响应。

    审查 security-core-1：只抛 RelayError——畸形 URL、中继回非 HTTP 响应
    （http.client.HTTPException：InvalidURL / BadStatusLine / IncompleteRead）
    以及读取错误响应体时的超时/断连，都在这里折成 RelayError，不再让
    InvalidURL/BadStatusLine/TimeoutError 逃到 CLI 变成 traceback 或被误报成
    数据库损坏。
    """
    target = (url or "").strip().rstrip("/")
    # 与 capport._safe_url 同口径：空白/控制字符与无法按 ASCII 编码的字符
    # （http.client 会抛 InvalidURL / UnicodeEncodeError）在入口直接拒绝。
    if not target or not target.isascii() or any(
        ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in target
    ):
        raise RelayError("中继地址必须是 http(s):// 开头的完整地址（不能含空白或控制字符）")
    try:
        parsed = safe_urlsplit(target)
    except ValueError as exc:
        raise RelayError("中继地址必须是 http(s):// 开头的完整地址") from exc
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise RelayError("中继地址必须是 http(s):// 开头的完整地址")
    if not token:
        raise RelayError("缺少中继令牌（--relay-token 或 CAMPUSNET_RELAY_TOKEN）")
    payload: dict[str, Any] = {"mac": normalize_mac(mac)}
    if broadcast:
        payload["broadcast"] = broadcast
    if port:
        payload["port"] = int(port)
    try:
        request = urllib.request.Request(
            target + "/wake",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "User-Agent": "campusnet-relay-client",
            },
        )
    except ValueError as exc:
        raise RelayError(f"中继地址不合法（{type(exc).__name__}）") from exc
    # 审查 review6 security-core-3：拒绝自动重定向（默认 handler 会把
    # Authorization: Bearer 令牌原样转发给 302 目标）；3xx 折成 RelayError。
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect()
    )
    try:
        with opener.open(request, timeout=timeout) as resp:
            raw = resp.read(8192)
            status = resp.status
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            try:
                exc.close()
            except Exception:  # noqa: BLE001 - 关闭响应失败不影响报错
                pass
            raise RelayError(
                f"中继返回 HTTP {exc.code} 重定向，已拒绝跟随（避免把令牌发往其它地址）"
            ) from exc
        # 审查 security-core-1：exc.read 位于 except 块内，外层 except 盖不到它
        # 抛出的超时/断连/截断；单独兜住，绝不把裸异常漏给调用方。
        try:
            raw = exc.read(8192) if exc.fp else b""
        except (http.client.HTTPException, TimeoutError, OSError, ValueError) as read_exc:
            raise RelayError(
                f"中继返回 HTTP {exc.code}，读取错误响应失败（{type(read_exc).__name__}）"
            ) from exc
        try:
            detail = _parse_json(raw)
            message = str(detail.get("error") or detail)
        except RelayError:
            message = raw.decode("utf-8", "replace")[:200] or f"HTTP {exc.code}"
        raise RelayError(f"中继拒绝：{message}") from exc
    except http.client.HTTPException as exc:
        # 非 HTTP 响应（BadStatusLine / 截断的 IncompleteRead / InvalidURL 等）。
        raise RelayError(f"中继响应不是合法的 HTTP（{type(exc).__name__}）") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise RelayError(f"连不上中继（{type(exc).__name__}）") from exc
    try:
        data = _parse_json(raw)
    except RelayError as exc:
        raise RelayError(f"中继响应无法解析（HTTP {status}）") from exc
    if data.get("ok") is not True:
        raise RelayError(f"中继未确认成功：{data.get('error') or data}")
    return data


def _local_broadcasts() -> set[str]:
    """本机网卡的定向广播地址（含全局广播）。"""
    allowed = {"255.255.255.255"}
    for network, prefix in power.local_ipv4_networks():
        try:
            allowed.add(str(ipaddress.IPv4Network(f"{network}/{prefix}").broadcast_address))
        except ValueError:
            continue
    return allowed


def _broadcast_allowed(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return value in _local_broadcasts()


def make_server(
    host: str = DEFAULT_RELAY_HOST,
    port: int = DEFAULT_RELAY_PORT,
    token: str = "",
    allowed_macs: tuple[str, ...] | list[str] = (),
) -> ThreadingHTTPServer:
    """构造中继 HTTP 服务；调用方负责 serve_forever / shutdown。"""
    if not token:
        raise RelayError("中继令牌不能为空")
    allow = {normalize_mac(item) for item in allowed_macs if item.strip()}
    failures: dict[str, list[float]] = {}
    failures_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        server_version = "campusnet-relay"
        # 审查 security-core-5：不把宿主 Python 的精确版本拼进 Server 头。
        sys_version = ""
        timeout = HEADER_READ_TIMEOUT

        def version_string(self) -> str:
            return self.server_version

        def setup(self) -> None:
            super().setup()
            # 审查 security-core-2：stdlib 的 rfile 是无时限缓冲流，换成带总截止
            # 时间的读取器；先关掉 stdlib 建的那个 makefile，避免重复持有引用。
            original = self.rfile
            self.rfile = _DeadlineReader(
                self.connection, self.timeout or HEADER_READ_TIMEOUT
            )
            try:
                original.close()
            except Exception:  # noqa: BLE001 - 关闭旧流失败不影响后续读取
                pass
            # 审查 security-core-1：响应写出同样带总截止时间。
            self.wfile = _DeadlineWriter(self.connection, WRITE_TIMEOUT)
            self._served_requests = 0

        def handle_one_request(self) -> None:
            reader = self.rfile
            if isinstance(reader, _DeadlineReader):
                # 每条请求（keep-alive 复用同一连接时也一样）重新起算请求头总时限。
                # 审查 review6 security-core-2：非回环来源的首请求时限压短。
                if self._served_requests == 0:
                    total = HEADER_READ_TIMEOUT
                    if not _is_loopback_ip(
                        _client_ip_of(getattr(self, "client_address", None))
                    ):
                        total = min(total, NON_LOOPBACK_FIRST_REQUEST_TIMEOUT)
                else:
                    total = KEEPALIVE_IDLE_TIMEOUT
                reader.start_request(total)
            writer = self.wfile
            if isinstance(writer, _DeadlineWriter):
                writer.start_response()
            self._served_requests += 1
            try:
                super().handle_one_request()
            finally:
                # 审查 security-core-2：keep-alive 空闲期不保留上一请求的头。
                self.headers = None

        def parse_request(self) -> bool:
            """限制请求头总字节数（审查 security-core-2）；超限回 431 并关连接。"""
            reader = self.rfile
            if not isinstance(reader, _DeadlineReader):
                return super().parse_request()
            budget = _HeaderBudgetReader(reader, MAX_HEADER_BYTES)
            self.rfile = budget
            try:
                return super().parse_request()
            except _HeaderTooLarge:
                self.close_connection = True
                try:
                    self.send_error(
                        HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                        "Request headers too large",
                        f"请求头总字节数超过 {MAX_HEADER_BYTES} 字节上限",
                    )
                except (ConnectionError, TimeoutError):
                    pass
                return False
            finally:
                self.rfile = reader

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _parse_content_length(self) -> tuple[int | None, str]:
            """按 server._read_raw_body 的口径解析请求体长度（审查 security-core-4）。

            返回 (长度, 错误文案)：合法时错误为空串。任意 Transfer-Encoding、
            重复 Content-Length、非法或负数长度都与 server 一样按 400 拒绝并
            标记关连接——两边对 CL/TE 的解释不一致时，经共享 HTTP 代理可用冲突
            CL / TE+CL 夹带第二条请求（请求走私）。
            """
            if self.headers.get("Transfer-Encoding"):
                self.close_connection = True
                return None, "不支持 Transfer-Encoding"
            lengths = self.headers.get_all("Content-Length", [])
            if len(lengths) > 1:
                self.close_connection = True
                return None, "Content-Length 无效"
            try:
                length = int(lengths[0]) if lengths else 0
            except ValueError:
                self.close_connection = True
                return None, "Content-Length 非法"
            if length < 0:
                self.close_connection = True
                return None, "Content-Length 非法"
            return length, ""

        def _drain_body(self) -> None:
            """错误路径上把未读的请求体排空（审查 P2-47）。

            Windows 上带着未读 body 直接关连接会发 RST，客户端（含测试里的
            urllib）读到的是 ConnectionAbortedError 而不是 401/429 响应。
            审查 security-core-2：排空同样有总截止时间（DRAIN_TIMEOUT），客户端
            声明了长度却不发 body 时到点放弃并关连接，不会永久卡住线程。
            审查 security-core-4：CL/TE 口径与 do_POST 一致，畸形 framing 不排空
            直接关连接。
            """
            if getattr(self, "_body_read", False):
                return
            self._body_read = True
            length, _error = self._parse_content_length()
            if length is None:
                return
            if 0 < length <= DRAIN_LIMIT:
                reader = self.rfile
                if isinstance(reader, _DeadlineReader):
                    reader.start_request(DRAIN_TIMEOUT)
                else:
                    self.connection.settimeout(DRAIN_TIMEOUT)
                try:
                    reader.read(length)
                except (TimeoutError, OSError):
                    self.close_connection = True
            elif length > 0:
                self.close_connection = True

        def _reject(self, status: int, message: str) -> None:
            """先回错误响应，再排空 body，避免客户端收不到响应。"""
            self._send(status, {"ok": False, "error": message})
            self._drain_body()

        def _authorized(self) -> bool:
            candidate = _token_from_headers(self.headers)
            return bool(candidate) and hmac.compare_digest(
                candidate.encode("utf-8"), token.encode("utf-8")
            )

        def _rate_limited(self) -> bool:
            source = self.client_address[0] if self.client_address else "?"
            now = time.monotonic()
            with failures_lock:
                if len(failures) > 1024:
                    # 来源 IP 很多时（放在反代/公网后面）别让限速表无限长。
                    for key in [
                        k for k, v in failures.items()
                        if not any(now - t < 60.0 for t in v)
                    ]:
                        failures.pop(key, None)
                hits = [t for t in failures.get(source, []) if now - t < 60.0]
                if len(hits) >= MAX_PER_MINUTE:
                    failures[source] = hits
                    return True
                hits.append(now)
                failures[source] = hits
                return False

        def _path_of(self) -> str:
            try:
                return safe_urlsplit(self.path).path
            except ValueError:
                # 畸形请求目标（如非法 IPv6 字面量）按找不到路径处理
                return ""

        def do_GET(self) -> None:  # noqa: N802
            if self._path_of() == "/healthz":
                self._send(HTTPStatus.OK, {"ok": True, "service": "campusnet-wol-relay"})
                return
            self._send(HTTPStatus.NOT_FOUND, {"ok": False, "error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self._path_of() != "/wake":
                self._reject(HTTPStatus.NOT_FOUND, "not found")
                return
            # 先限速再验令牌：否则拿着错误令牌可以无限次猜（虽然 32 字节随机
            # 令牌猜不中，但没必要把尝试成本降到零）；限速表本身也不会被刷爆。
            if self._rate_limited():
                self._reject(HTTPStatus.TOO_MANY_REQUESTS, "请求过于频繁")
                return
            if not self._authorized():
                self._reject(HTTPStatus.UNAUTHORIZED, "令牌不正确")
                return
            # 审查 security-core-4：与 server._read_raw_body 同口径拒绝任意
            # Transfer-Encoding 与重复 / 非法 Content-Length。
            length, length_error = self._parse_content_length()
            if length is None:
                self._reject(HTTPStatus.BAD_REQUEST, length_error)
                return
            if length <= 0 or length > MAX_BODY:
                self._reject(HTTPStatus.BAD_REQUEST, "请求体为空或过大")
                return
            reader = self.rfile
            if isinstance(reader, _DeadlineReader):
                reader.start_request(BODY_READ_TIMEOUT)
            self._body_read = True
            try:
                raw = reader.read(length)
            except (TimeoutError, OSError):
                # 审查 security-core-2：body 读到一半超时/断开，不能把线程留在 read 上。
                self.close_connection = True
                self._reject(HTTPStatus.REQUEST_TIMEOUT, "请求体读取超时或连接中断")
                return
            if len(raw) != length:
                self.close_connection = True
                self._reject(HTTPStatus.BAD_REQUEST, "请求体长度不足")
                return
            try:
                payload = _parse_json(raw)
            except RelayError as exc:
                self._reject(HTTPStatus.BAD_REQUEST, str(exc))
                return
            try:
                mac = normalize_mac(str(payload.get("mac") or ""))
            except RelayError as exc:
                self._reject(HTTPStatus.BAD_REQUEST, str(exc))
                return
            if allow and mac not in allow:
                self._reject(HTTPStatus.FORBIDDEN, "MAC 不在白名单")
                return
            broadcast = str(payload.get("broadcast") or "255.255.255.255").strip()
            if not _broadcast_allowed(broadcast):
                self._reject(HTTPStatus.BAD_REQUEST, "广播地址不在本机网段")
                return
            # 审查 P2-47：显式 port=0 不能借 `or` 悄悄变成默认 9 端口，按越界拒绝。
            raw_port = payload.get("port")
            if raw_port in (None, ""):
                port_num = power.WOL_PORT
            else:
                # 审查 security-core-3：bool 是 int 子类（true 会变成端口 1）；JSON 里的
                # 1e999 解析成 float('inf')，int() 抛 OverflowError 不在旧捕获列表里，
                # 会让请求直接断连并刷服务端 traceback。这里显式拒绝 bool 并补上
                # OverflowError，与 server._account_from_payload 的严格口径一致。
                if isinstance(raw_port, bool):
                    self._reject(HTTPStatus.BAD_REQUEST, "端口非法")
                    return
                try:
                    port_num = int(raw_port)
                except (TypeError, ValueError, OverflowError):
                    self._reject(HTTPStatus.BAD_REQUEST, "端口非法")
                    return
            if not 1 <= port_num <= 65535:
                self._reject(HTTPStatus.BAD_REQUEST, "端口超出 1-65535")
                return
            try:
                target = power.wake(mac, broadcast, port_num)
            except power.PowerError as exc:
                self._reject(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send(HTTPStatus.OK, {"ok": True, "mac": mac, "target": target})

    httpd = _RelayServer((host, port), Handler)
    return httpd


def allowed_macs_from_env() -> tuple[str, ...]:
    raw = os.environ.get(ALLOW_ENV, "")
    return tuple(item.strip() for item in raw.split(",") if item.strip())
