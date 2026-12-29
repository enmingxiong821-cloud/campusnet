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


class _RelayServer(ThreadingHTTPServer):
    """带并发连接上限的中继服务器（审查 security-core-2）。"""

    daemon_threads = True
    max_connections = MAX_CONNECTIONS

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._connection_slots = threading.BoundedSemaphore(self.max_connections)

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionError, TimeoutError, OSError)):
            return
        super().handle_error(request, client_address)

    def process_request(self, request: Any, client_address: Any) -> None:
        """并发连接已满时直接关掉新连接，不为它新建线程。"""
        if not self._connection_slots.acquire(blocking=False):
            self.close_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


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


def _parse_json(raw: bytes) -> dict[str, Any]:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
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
    """调用远端中继发 WOL；返回中继的 JSON 响应。"""
    target = (url or "").strip().rstrip("/")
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
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as resp:
            raw = resp.read(8192)
            status = resp.status
    except urllib.error.HTTPError as exc:
        raw = exc.read(8192) if exc.fp else b""
        try:
            detail = _parse_json(raw)
            message = str(detail.get("error") or detail)
        except RelayError:
            message = raw.decode("utf-8", "replace")[:200] or f"HTTP {exc.code}"
        raise RelayError(f"中继拒绝：{message}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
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
        timeout = HEADER_READ_TIMEOUT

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

        def handle_one_request(self) -> None:
            # 每条请求（keep-alive 复用同一连接时也一样）重新起算请求头总时限。
            reader = self.rfile
            if isinstance(reader, _DeadlineReader):
                reader.start_request(HEADER_READ_TIMEOUT)
            super().handle_one_request()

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

        def _drain_body(self) -> None:
            """错误路径上把未读的请求体排空（审查 P2-47）。

            Windows 上带着未读 body 直接关连接会发 RST，客户端（含测试里的
            urllib）读到的是 ConnectionAbortedError 而不是 401/429 响应。
            审查 security-core-2：排空同样有总截止时间（DRAIN_TIMEOUT），客户端
            声明了长度却不发 body 时到点放弃并关连接，不会永久卡住线程。
            """
            if getattr(self, "_body_read", False):
                return
            self._body_read = True
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self.close_connection = True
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
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._reject(HTTPStatus.BAD_REQUEST, "Content-Length 非法")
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
                try:
                    port_num = int(raw_port)
                except (TypeError, ValueError):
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
