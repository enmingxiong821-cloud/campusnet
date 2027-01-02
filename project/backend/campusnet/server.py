"""本地 HTTP API 服务：账号管理、探活、手动登录、事件流、静态前端。"""

from __future__ import annotations

import ipaddress
import json
import math
import mimetypes
import os
import re
import socket
import sqlite3
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from . import (
    __version__,
    access,
    bootstart,
    discovery,
    portal,
    ports,
    quality,
    speedup,
    stealth,
)
from . import bind as bind_mod
from . import bundle as bundle_mod
from . import credentials as credentials_mod
from . import crypto as crypto_mod
from . import ddns as ddns_mod
from . import diagnose as diagnose_mod
from . import egress as egress_mod
from . import failover as failover_mod
from . import ipv6 as ipv6_mod
from . import logout as logout_mod
from . import notify as notify_mod
from . import plugins as plugins_mod
from . import probe as probe_mod
from . import usage as usage_mod
from . import wifi as wifi_mod
from .auth import ApiAuth
from .lockfile import SingleInstance
from .monitor import (
    DEFAULT_MAX_QUALITY_SAMPLES,
    MonitorManager,
)
from .monitor import _int_setting as _monitor_int_setting
from .monitor import _keep_setting as _monitor_keep_setting
from .paths import API_HOST, API_PORT, FRONTEND_DIR, instance_lock_path, stdout_ready
from .storage import Account, Device, Store, WakePlan, sqlite_row_id
from .urlsafe import safe_urlsplit, strip_url_userinfo

Handler = Callable[[dict[str, Any], "ApiHandler"], Any]
MAX_REQUEST_BODY = 1024 * 1024
BODY_READ_TIMEOUT = 5.0
# 请求行与请求头的读取上限。BaseHTTPRequestHandler 只对「请求体」按 Content-Length
# 做有界读取（见 _read_raw_body），请求行与请求头走的是 rfile.readline()，本身没有
# 任何时限：一个连上就不发数据的客户端能永久占住一条线程，而 ThreadingHTTPServer
# 来者不拒地开线程，几十个空连接就能把服务饿死。设了之后超时会由
# handle_one_request 捕获 TimeoutError 并关闭连接，线程随即释放。
# 10 秒比请求体的 5 秒宽：这里等的是正常的慢客户端，不是已经开始的传输。
# 审查 security-core-5：这两个都是「整次请求行+头 / 整个请求体」的总截止时间，
# 由 _DeadlineReader 逐次 recv 前按剩余时间收窄，不是逐次 recv 超时。
HEADER_READ_TIMEOUT = 10.0
# 并发连接（线程）上限（审查 security-core-5）：ThreadingHTTPServer 每连接一条
# 线程且来者不拒，不设上限时一批慢连接就能把线程/内存耗尽。超出上限的新连接
# 直接关闭，不排队也不开线程。
MAX_CONNECTIONS = 64
# 审查 security-core-1：单来源 IP 最多同时占用的连接数，以及给回环来源预留的槽位数。
# 不设每 IP 上限时，一个局域网客户端开满 64 条慢连接就能让所有合法请求被直接关掉；
# 预留一半槽位给回环（本机控制台、健康检查、Docker HEALTHCHECK）作为保底。
# 每 IP 上限 16 高于浏览器同源并发（HTTP/1.1 约 6 条）与 SSE，不会误伤正常控制台。
MAX_CONNECTIONS_PER_IP = 16
LOOPBACK_RESERVED_SLOTS = MAX_CONNECTIONS // 2
# 审查 security-core-1：响应写出的总截止时间。读路径已有总时限，但响应写以前直接
# 走 stdlib 的 wfile（socket 超时只是逐次 send），慢读客户端可以无限占住线程。
WRITE_TIMEOUT = 10.0
# 审查 security-core-6：写总预算随响应体大小增长。固定 10 秒对 168 KB 的首页
# 要求约 16.5 KiB/s，慢链路（Tailscale 中继 / 拥塞 WiFi）下首页会被中途截断；
# 预算改为 WRITE_TIMEOUT + 响应体字节数 / MIN_WRITE_RATE（64 KiB/s）。
MIN_WRITE_RATE = 64 * 1024
WRITE_CHUNK = 16 * 1024
# 审查 security-core-1：keep-alive 空闲等下一请求的超时。首请求仍用 HEADER_READ_TIMEOUT，
# 已服务过的连接空闲等下一请求时压到 2.5 秒，连接不能白占 10 秒槽位。
KEEPALIVE_IDLE_TIMEOUT = 2.5
# 审查 security-core-2：请求头总字节上限。stdlib 的 parse_headers 只限单行 64KB
# （_MAXLINE）与 100 行（_MAXHEADERS），没有任何总字节上限：90 个 65KB 的头就能让
# 单个未认证请求塞进约 6MB，并在 keep-alive 空闲期一直留在 self.headers 里。
MAX_HEADER_BYTES = 64 * 1024
# 审查 review6 security-core-2：非回环来源连上后必须在很短时间内发出首个请求行，
# 否则只靠「连上不发字节 → 等满 HEADER_READ_TIMEOUT → 重连」就能把 32 个非回环
# 槽位长期占满（回环保留只保住本机）。首请求总时限压到 3 秒，同时给每个非回环
# 来源加新连接令牌桶（突发 16、每秒补 2 个）：2 个来源重连速率被限到约 4 条/秒，
# 稳态只能占到少数槽位，局域网合法客户端始终有余量。回环来源不受限制。
NON_LOOPBACK_FIRST_REQUEST_TIMEOUT = 3.0
NON_LOOPBACK_CONN_BURST = 16
NON_LOOPBACK_CONN_RATE = 2.0
# 审查 review10 monitor-concurrency-2：serve() 关闭时等在途请求线程收尾的上限。
# 超时后不再等（卡死的请求不能永久挡住关闭），但实例锁一定在等待之后才释放。
SHUTDOWN_HANDLER_DRAIN_TIMEOUT = 35.0
# 审查 review6 security-core-5：Host 头语法（reg-name 或 [IPv6]，可选 :port）。
_HOST_HEADER_RE = re.compile(
    r"^(?:\[([0-9A-Fa-f:.]+)\]|([A-Za-z0-9._-]+))(?::([0-9]{1,5}))?$"
)


def _host_header_valid(value: str, *, allow_at: bool = False) -> bool:
    """Host 头的值是否符合 RFC 9112 §3.2 的 field-value 语法（host[:port]）。

    allow_at 只给 /api/pair 开：该接口的配对链接由 _pair_public_host 自己按
    白名单校验 Host 并回落监听地址，要保留它处理 evil@127.0.0.1 这类异常值
    并安全回落的行为（既有回归用例）；其它接口一律严格拒绝。
    """
    if not isinstance(value, str) or not value:
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    if allow_at and "@" in value:
        value = value.rsplit("@", 1)[1]
    match = _HOST_HEADER_RE.fullmatch(value)
    if match is None:
        return False
    ipv6, name, port = match.groups()
    if ipv6 is not None:
        try:
            ipaddress.IPv6Address(ipv6)
        except ValueError:
            return False
    elif name is not None:
        if len(name) > 253:
            return False
        stripped = name[:-1] if name.endswith(".") else name
        if not stripped or any(not label for label in stripped.split(".")):
            return False
        if all(ch.isdigit() or ch == "." for ch in name):
            try:
                ipaddress.IPv4Address(name)
            except ValueError:
                return False
    if port is not None and not 1 <= int(port) <= 65535:
        return False
    return True


class _DeadlineReader:
    """带「总截止时间」的 socket 读取器，替代 stdlib 无时限的缓冲 rfile。

    审查 security-core-5：socket 的 timeout 是逐次 recv 超时——客户端每几秒发
    1 字节就能无限续命（1 MiB 体可拖约 48 天）。这里给请求行/请求头与请求体
    各设一个 time.monotonic() 总截止时间，每次 recv 前取
    min(单次上限, 剩余时间)；越过截止时间即抛 TimeoutError（子类 OSError）。

    只实现 BaseHTTPRequestHandler / http.client.parse_headers 用到的接口：
    readline(limit) 与 read(n)。内部缓冲保留多读到的字节，keep-alive 下一条
    请求仍从缓冲区续读，不会丢数据。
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
        """给当前读取阶段一个总时限：请求头用 HEADER_READ_TIMEOUT，体用 BODY_READ_TIMEOUT。"""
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
    """带「总截止时间」的 socket 写出器，替代 stdlib 无截止的 wfile（审查 security-core-1）。

    socket 超时只是「本次 send 的最长阻塞」：慢读客户端收一点停一会儿，每次 send
    都能重新等满超时，整段响应可以被无限拖住。这里给整段响应设 time.monotonic()
    总截止时间（第一次 write 起算），每次 send 前把 socket 超时收紧到剩余时间并
    分块写出；超时抛 TimeoutError（handle_one_request 会关闭连接释放线程）。

    审查 security-core-6：总预算 = total_timeout + 预期响应体字节数 / min_rate
    （start_response 给出字节数时）。固定预算不随响应大小缩放，慢链路的大响应
    会被截断；给出字节数后预算按最低速率线性增长。
    """

    def __init__(
        self,
        sock: socket.socket,
        total_timeout: float,
        min_rate: float = MIN_WRITE_RATE,
    ) -> None:
        self._sock = sock
        self._timeout = total_timeout
        self._min_rate = min_rate
        self._deadline: float | None = None
        self._extra_budget = 0.0
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        self._closed = True

    def flush(self) -> None:
        """无缓冲写出，没有待刷的数据（stdlib 在请求末尾会调 wfile.flush()）。"""
        return

    def start_response(self, expected_bytes: int = 0) -> None:
        """下一个请求：在第一次 write 时重新起算整段响应的总截止时间。

        expected_bytes 是即将写出的响应体字节数：预算按最低速率
        （MIN_WRITE_RATE）追加 expected_bytes / min_rate 秒，慢链路的大响应
        不会被截断（审查 security-core-6）。不传时保持原有的固定预算。
        """
        self._deadline = None
        if self._min_rate > 0 and expected_bytes > 0:
            self._extra_budget = expected_bytes / self._min_rate
        else:
            self._extra_budget = 0.0

    def write(self, data: bytes) -> int:
        view = memoryview(data)
        if not view:
            return 0
        if self._deadline is None:
            self._deadline = time.monotonic() + self._timeout + self._extra_budget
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
    """请求头阶段给 rfile 套一层字节预算，超出即抛 _HeaderTooLarge（审查 security-core-2）。

    只在 parse_request 期间替换 self.rfile；解析完（或出错）立即还原成
    _DeadlineReader，后续请求体读取不受这层预算影响。
    """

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
        # 最多多读 1 字节：刚好越过预算就能判超限，又不会把整行超大内容读进内存。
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


def _is_loopback_ip(ip: str) -> bool:
    """来源是否回环地址（IPv4 127.0.0.0/8、IPv6 ::1，含 IPv4 映射地址）。"""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


class _QuietServer(ThreadingHTTPServer):
    """客户端半路断开、或往 TLS 端口发明文 HTTP 时，不打整段 traceback。"""

    max_connections = MAX_CONNECTIONS
    max_connections_per_ip = MAX_CONNECTIONS_PER_IP

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._connection_slots = threading.BoundedSemaphore(self.max_connections)
        # 审查 security-core-1：按来源 IP 与回环保留位分配槽位，一个来源 IP 的
        # 未认证慢连接不能占满全部槽位、把合法请求挡在门外。
        self._slots_lock = threading.Lock()
        self._active_total = 0
        self._active_by_ip: dict[str, int] = {}
        self._loopback_reserved = self.max_connections // 2
        # 审查 review6 security-core-2：非回环来源新连接令牌桶 ip -> (tokens, last)。
        self._conn_buckets: dict[str, tuple[float, float]] = {}

    def handle_error(self, request: Any, client_address: Any) -> None:
        import ssl as _ssl

        exc = sys.exc_info()[1]
        if isinstance(exc, (_ssl.SSLError, ConnectionError, TimeoutError)):
            return
        super().handle_error(request, client_address)

    def _try_admit(self, client_address: Any) -> str | None:
        """按来源 IP、总槽位与回环保留位判断是否放行；放行时占住一个槽位。

        审查 review6 security-core-2：非回环来源还要消耗一个「新连接令牌」，
        连上不发请求再重连的循环不能按全速反复占满 32 个非回环槽位。
        返回来源 IP（释放时按同一个键归还）；不放行返回 None。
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
                and self._active_total >= self.max_connections - self._loopback_reserved
            ):
                return None
            bucket: tuple[float, float] | None = None
            if not loopback:
                burst = float(NON_LOOPBACK_CONN_BURST)
                tokens, last = self._conn_buckets.get(ip, (burst, now))
                tokens = min(burst, tokens + max(0.0, now - last) * NON_LOOPBACK_CONN_RATE)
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
        """并发连接已满或同一来源 IP 超过上限时直接关掉新连接，不为它新建线程。"""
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


class ApiError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


def _notify_event(store: Store, category: str, text: str) -> None:
    """尽力发一条事件通知（电源动作/配对等）；失败绝不影响主流程。"""
    try:
        from .notify import Notifier

        Notifier.from_store(store).send_event(category, text)
    except Exception:  # noqa: BLE001 - 通知只是旁路
        pass


def _endpoint_of(url: str) -> str:
    """URL 的比较键：host:port（默认端口按 scheme 补齐）；解析失败返回空串。

    审查 P1（security-core-1）：只比 hostname 会放过「同主机换端口」——密码会被
    提交到同主机的另一个服务（例如攻击者监听的 9999）；把端口算进去，换成
    https 默认端口也算换目标。

    审查 review6 security-core-1：Python urlsplit 以最后一个 @ 之后为 host，
    而 Chromium 的 WHATWG URL 在特殊 scheme 下遇反斜杠会截断 authority——
    `http://evil\\@10.20.30.40:8080/x` 在 Python 眼里是 10.20.30.40:8080，
    浏览器眼里却是 evil。含反斜杠/控制字符/空白的地址一律视作无效端点（返回
    空串），下游按 400 / 重填密码处理，绝不放行浏览器登录把已存密码送到另一个
    主机。普通 userinfo 在 Python 与 WHATWG 里都以最后一个 @ 分隔（不构成解析
    分歧），抓包模板的 ``[[USER]]:[[PW]]@`` 占位符又是受支持形态——先在文本
    层摘掉 userinfo 再解析 host（顺带绕开 3.11+ urlsplit 对方括号占位符的
    ValueError）。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    if any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return ""
    try:
        parts = safe_urlsplit(strip_url_userinfo(raw))
        host = (parts.hostname or "").lower()
        if not host:
            return ""
        port = parts.port
    except ValueError:
        return ""
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return f"{host}:{port}"


# extra_fields 里能改变「登录请求发到哪台主机」的键（审查 P1，security-surface-2）：
# captive_api 返回的 user-portal-url 会被 monitor 当成门户地址；prefer 打开时
# 一定替换、insecure 打开时能被中间人喂假应答。改这些键与改 portal_url 等价。
_ENDPOINT_CHANGING_EXTRA_KEYS = ("captive_api", "capport_prefer_user_url", "capport_insecure")


def _require_pw_for_host_change(existing: Account, account: Account) -> None:
    """已存密码的账号要改到别的门户主机（或抓包模板指向别的主机）时，必须重新填密码确认。

    账号写权限不应等于「能把已存的明文密码提交到任意主机」（P1-2）：改
    portal_url 主机、或写一个指向其它主机的 capture 模板，下一次登录就会把
    密码送过去。请求里带了新密码（说明调用方本来就知道密码）则放行。

    审查 P1（security-core-1）：原来的 `if host_old and ...` 在旧 portal_url 为空
    （pppoe/dot1x 账号允许为空）时把整段门禁跳过——免密码就能改到任意 http 主机；
    且只比 hostname 放过同主机换端口。这里用 host:port 比较键，空也算不同。
    """
    old_ep = _endpoint_of(existing.portal_url)
    new_ep = _endpoint_of(account.portal_url)
    if new_ep != old_ep:
        raise ApiError(HTTPStatus.BAD_REQUEST, "修改门户地址（主机/端口）需要重新填写密码确认")
    capture: Any = None
    try:
        from . import capture as capture_mod

        capture = capture_mod.load(account.extra_fields)
    except Exception:  # noqa: BLE001 - 模板坏了按没有处理（回放时自然失败）
        capture = None
    if isinstance(capture, dict):
        cap_url = str(capture.get("url") or "").strip()
        if cap_url:
            cap_ep = _endpoint_of(cap_url)
            if not cap_ep:
                raise ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "抓包回放的提交地址格式不合法（主机部分不能带反斜杠、用户信息或控制字符）",
                )
            if cap_ep != new_ep:
                raise ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "抓包回放的提交地址必须与门户地址同一主机端口；修改请同时填写密码确认",
                )
    # 审查 P1（security-surface-2）：extra_fields 也能改登录目标（capport 的
    # user-portal-url / 不校验证书），改这些键同样要重新填密码确认。
    for key in _ENDPOINT_CHANGING_EXTRA_KEYS:
        old_value = str(existing.extra_fields.get(key) or "").strip()
        new_value = str(account.extra_fields.get(key) or "").strip()
        if new_value != old_value:
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                f"修改附加字段 {key} 会改变登录请求的目标地址，需要重新填写密码确认",
            )


def _account_from_payload(
    payload: dict[str, Any], existing: Account | None = None
) -> Account:
    base = existing or Account()

    def take(key: str, default: Any = "") -> Any:
        # 显式 JSON null 与缺省同义：否则 str(None) 会把密码写成字面量 "None"
        # 覆盖已存密码（审查 P2）。
        value = payload.get(key, default)
        return default if value is None else value

    def text_field(key: str, default: str) -> str:
        """审查 cli-api-13：字符串字段不再用 str() 强转对象/数字/布尔成 repr 值。"""
        value = payload.get(key, default)
        if value is None:
            return default
        if not isinstance(value, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 必须是字符串")
        return value

    # 审查 cli-api-2 / P2-1：密码字段只接受字符串或 JSON null。
    # - null / 缺省 / 纯空白字符串 = 没提供密码（保留已存密码，主机门禁按未提供处理）；
    # - 非字符串（false、数字等）直接 400，不再 str() 成 'False' 覆盖已存密码。
    raw_password = payload.get("password")
    password_value = base.password
    if raw_password is None:
        pass
    elif not isinstance(raw_password, str):
        raise ApiError(
            HTTPStatus.BAD_REQUEST, "password 必须是字符串"
        )
    elif raw_password.strip():
        password_value = raw_password

    account = Account(
        id=base.id,
        name=text_field("name", base.name).strip(),
        portal_url=text_field("portal_url", base.portal_url).strip(),
        probe_url=(
            text_field("probe_url", base.probe_url)
            or "http://www.msftconnecttest.com/connecttest.txt"
        ).strip(),
        username=text_field("username", base.username).strip(),
        password=password_value,
        username_field=text_field("username_field", base.username_field).strip(),
        password_field=text_field("password_field", base.password_field).strip(),
        password_mode=text_field("password_mode", base.password_mode) or "plain",
        login_mode=text_field("login_mode", base.login_mode) or "http",
        interface=text_field("interface", base.interface or "").strip(),
        submit_button=text_field("submit_button", base.submit_button).strip(),
        max_retries=base.max_retries,
        enabled=base.enabled,
    )
    raw_retries = payload.get("max_retries", base.max_retries)
    if raw_retries is None:
        raw_retries = base.max_retries if base.max_retries is not None else 3
    # 审查 cli-api-13：只接受真正的整数（bool 是 int 子类，float/str 都拒绝），
    # 不再 int(1.5)→1、int(True)→1、int("3")→3 静默改写。
    if isinstance(raw_retries, bool) or not isinstance(raw_retries, int):
        raise ApiError(HTTPStatus.BAD_REQUEST, "max_retries 必须是整数")
    account.max_retries = raw_retries
    if not 1 <= account.max_retries <= 20:
        raise ApiError(HTTPStatus.BAD_REQUEST, "max_retries 应在 1–20 之间")
    raw_enabled = payload.get("enabled", base.enabled)
    if isinstance(raw_enabled, bool):
        account.enabled = raw_enabled
    elif raw_enabled is None:
        account.enabled = base.enabled
    elif isinstance(raw_enabled, int) and raw_enabled in (0, 1):
        account.enabled = bool(raw_enabled)
    else:
        raise ApiError(HTTPStatus.BAD_REQUEST, "enabled 必须是 true/false")
    # 审查 cli-api-3：extra_fields 非对象（且非 null）返回 400，不再静默清空成 {}
    # 把已有 capture 模板 / wifi_ssid / user_type 等配置抹掉；值必须是字符串。
    raw_extra = payload.get("extra_fields")
    if raw_extra is None:
        extra = base.extra_fields
        account_extra = dict(extra) if isinstance(extra, dict) else {}
    elif not isinstance(raw_extra, dict):
        raise ApiError(
            HTTPStatus.BAD_REQUEST, "extra_fields 必须是 JSON 对象（键值均为字符串）"
        )
    else:
        if not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in raw_extra.items()
        ):
            raise ApiError(
                HTTPStatus.BAD_REQUEST, "extra_fields 的键和值都必须是字符串"
            )
        account_extra = dict(raw_extra)
    account.extra_fields = account_extra

    # 审查 P3-3 / P3-5：字段不变量校验与凭据导入共用 credentials.validate_account：
    # login_mode / 密码编码白名单、max_retries 1–20、门户与探活地址都必须是
    # http(s):// 绝对地址（带 netloc，空 netloc 的 "http:"、"http:///x" 不再放行）。
    invalid = credentials_mod.validate_account(account)
    if invalid:
        raise ApiError(HTTPStatus.BAD_REQUEST, invalid)
    # 审查 review6 security-core-1：validate_account 只看 scheme/netloc，不看
    # 反斜杠/userinfo——`http://evil\@10.0.0.1:8080/x` 在 Python 与 Chromium 眼里的
    # 主机不同，必须按端点解析失败直接 400 拒掉（门户地址与抓包模板地址都校验）。
    if account.portal_url and not _endpoint_of(account.portal_url):
        raise ApiError(
            HTTPStatus.BAD_REQUEST,
            "门户地址格式不合法（主机部分不能带反斜杠、用户信息或控制字符）",
        )
    try:
        from . import capture as capture_mod

        captured = capture_mod.load(account.extra_fields)
    except Exception:  # noqa: BLE001 - 模板坏了按没有处理（回放时自然失败）
        captured = None
    if isinstance(captured, dict):
        cap_url = str(captured.get("url") or "").strip()
        if cap_url and not _endpoint_of(cap_url):
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                "抓包回放的提交地址格式不合法（主机部分不能带反斜杠、用户信息或控制字符）",
            )
    if (
        existing is not None
        and existing.password
        and (raw_password is None or not raw_password.strip())
    ):
        _require_pw_for_host_change(existing, account)
    return account


def _utf8_safe_text(value: Any) -> str:
    """把输入规整成可 UTF-8 编码的字符串（孤立代理项替换为 '?'）。

    审查 security-core-2：json.loads 接受 "\\ud800" 这样的孤立代理项转义，随后
    encode("utf-8")（令牌比较、配对码哈希）会抛 UnicodeEncodeError，落到分发层
    通用异常变成 500 并逐请求写 events 表。
    """
    text = str(value)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")
    return text


def _sanitize_json_value(value: Any) -> Any:
    """递归把 JSON 里所有字符串做代理项安全化（key 也处理）。"""
    if isinstance(value, str):
        return _utf8_safe_text(value)
    if isinstance(value, dict):
        return {
            _utf8_safe_text(key): _sanitize_json_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    return value


def _reject_json_constant(name: str) -> Any:
    """json.loads 的 parse_constant：标准 JSON 不允许 Infinity / NaN（审查 security-core-6）。

    放行这些常量后，它们在后续 int()/float() 处抛 OverflowError 变成 500，
    或原样落库让响应输出非法 JSON；在解析入口统一按 400 拒绝。
    """
    raise ValueError(f"不支持的 JSON 数值: {name}")


def _finite_json_value(value: Any) -> Any:
    """把非有限浮点（旧版本写进库的 NaN / Infinity）换成 null（审查 storage-config-4）。"""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {key: _finite_json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_finite_json_value(item) for item in value]
    return value


class ApiHandler(BaseHTTPRequestHandler):
    server_version = f"campusnet/{__version__}"
    # 审查 security-core-5：stdlib 的 version_string() 会把 sys_version 拼进 Server
    # 头，默认是宿主 Python 的精确版本（如 Python/3.13.9），未认证的 401/404/501
    # 也带。清空并覆写 version_string()，只回产品名与版本。
    sys_version = ""
    protocol_version = "HTTP/1.1"
    # 连接级读超时，由 StreamRequestHandler.setup() 落到 socket 上，
    # 覆盖请求行与请求头的读取（请求体另有 BODY_READ_TIMEOUT 单独收口）。
    timeout = HEADER_READ_TIMEOUT

    store: Store
    manager: MonitorManager
    routes: dict[tuple[str, str], Handler]
    auth: ApiAuth | None
    auth_required: bool
    trust_proxy: bool = False

    def version_string(self) -> str:
        return self.server_version

    # ---------- 基础工具 ----------
    def setup(self) -> None:
        super().setup()
        # 审查 security-core-5：stdlib 的 rfile 是无时限缓冲流，逐次 readline/read
        # 只受 socket 逐次 recv 超时约束，慢速滴流可无限占住线程。改用带总截止
        # 时间的读取器；先关掉 stdlib 建的那个 makefile，避免重复持有引用。
        original = self.rfile
        self.rfile = _DeadlineReader(self.connection, self.timeout or HEADER_READ_TIMEOUT)
        try:
            original.close()
        except Exception:  # noqa: BLE001 - 关闭旧流失败不影响后续读取
            pass
        # 审查 security-core-1：响应写出同样换成带总截止时间的写出器。
        self.wfile = _DeadlineWriter(self.connection, WRITE_TIMEOUT)
        self._served_requests = 0

    def handle_one_request(self) -> None:
        reader = self.rfile
        if isinstance(reader, _DeadlineReader):
            # 每条请求（keep-alive 复用同一连接时也一样）重新起算请求头总时限；
            # 已服务过的连接空闲等下一请求时用更短的 KEEPALIVE_IDLE_TIMEOUT。
            if self._served_requests == 0:
                total = HEADER_READ_TIMEOUT
                # 审查 review6 security-core-2：非回环来源的首个请求必须在更短
                # 的时限内发出，不能躺满整个 HEADER_READ_TIMEOUT 占槽。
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
            # 审查 security-core-2：keep-alive 空闲期不能留着上一请求的 Message
            # （全部头行）与请求体缓存，否则空闲连接也能长期占住数 MB 内存。
            self.headers = None
            self.__dict__.pop("_request_body", None)

    def parse_request(self) -> bool:
        """给请求头加总字节上限（审查 security-core-2）；超限回 431 并关连接。

        审查 review6 security-core-5：按 RFC 9112 §3.2 校验 Host——HTTP/1.1 缺
        Host、多条 Host、非法 Host 值一律 400 并关连接。以前直接放行，所有 Host
        判定（同源/回环/配对链接）只取 headers.get 的第一条，反代与本服务对多条
        Host 的口径不一致时可被用于 Host 走私。
        """
        reader = self.rfile
        if not isinstance(reader, _DeadlineReader):
            ok = super().parse_request()
            return ok and self._validate_host_header()
        budget = _HeaderBudgetReader(reader, MAX_HEADER_BYTES)
        self.rfile = budget
        try:
            ok = super().parse_request()
        except _HeaderTooLarge:
            self.close_connection = True
            try:
                # 审查 review8 cli-api-3：431 也走 API 契约的 JSON 错误体
                # {ok:false,error}，不再回 stdlib 的 HTML 错误页（契约里 _BASE_RESPONSES
                # 同时补上了 408/431）。
                self._send(
                    HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                    {
                        "ok": False,
                        "error": f"请求头总字节数超过 {MAX_HEADER_BYTES} 字节上限",
                    },
                )
            except (ConnectionError, TimeoutError):
                pass
            return False
        finally:
            self.rfile = reader
        if not ok:
            return False
        return self._validate_host_header()

    def _validate_host_header(self) -> bool:
        """RFC 9112 §3.2：HTTP/1.1 必须恰有一条合法的 Host，多条/非法一律 400。"""
        hosts = (
            self.headers.get_all("Host", []) if self.headers is not None else []
        )
        pair_request = False
        if len(hosts) == 1:
            try:
                pair_request = safe_urlsplit(self.path).path.rstrip("/") in (
                    "/api/pair",
                    "/api/v1/pair",
                )
            except ValueError:
                pair_request = False
        if len(hosts) > 1:
            bad = True
        elif len(hosts) == 1:
            bad = not _host_header_valid(hosts[0], allow_at=pair_request)
        else:
            # 审查 security-core-5：stdlib 接受任意 HTTP/1.x（1.0 ≤ x < 2.0）。
            # RFC 9110 §2.5 要求把不认识的高次版本按本端最高次版本（1.1）处理，
            # RFC 9112 §3.2 要求缺 Host 的 HTTP/1.1 请求回 400——所以除了
            # HTTP/1.0 与 HTTP/0.9，缺 Host 一律拒绝（旧实现只判 == "HTTP/1.1"，
            # HTTP/1.2 / HTTP/1.9 请求行缺 Host 会被放行）。
            bad = self.request_version not in ("HTTP/0.9", "HTTP/1.0")
        if not bad:
            return True
        self.close_connection = True
        try:
            # 审查 review9 cli-api-6：与同层 431（_HeaderTooLarge）一致，400 也走
            # API 契约的 JSON 错误体 {ok:false,error}，不再回 stdlib 的 HTML 错误页。
            self._send(
                HTTPStatus.BAD_REQUEST,
                {
                    "ok": False,
                    "error": "HTTP/1.1 及以上版本的请求必须有且只有一个合法的 Host 头",
                },
            )
        except (ConnectionError, TimeoutError):
            pass
        return False

    def handle_expect_100(self) -> bool:
        """写完临时 100 Continue 后重置写总预算（审查 security-core-1）。

        stdlib 在 parse_request 里调用本方法写 100 Continue，这次 write 会落到
        _DeadlineWriter 上成为「第一次 write」并起算整段响应写时限；随后读请求体
        + 处理器耗时只要超过 WRITE_TIMEOUT，最终响应写就必抛 TimeoutError、
        连接被关，客户端只拿到 100 Continue 后再读到 EOF。写完 100 立即重置，
        最终响应的预算由 _send 按响应体大小重新起算。
        """
        ok = super().handle_expect_100()
        writer = self.wfile
        if isinstance(writer, _DeadlineWriter):
            writer.start_response()
        return ok

    def _limit_unauthenticated_keepalive(self) -> None:
        """非回环来源的未认证连接只服务一个请求就关闭（审查 security-core-2）。

        keep-alive 允许每条连接每 2.5 秒打一次公开的 GET /api/health 无限续命：
        32 个非回环槽位（64 总槽位预留一半给回环）只要 2 个来源地址（或同一台
        带 IPv4 + IPv6 的机器）各开 16 条连接就能长期占满，局域网合法客户端
        全被挡在门外。这里对未带有效凭据的非回环连接不再保持 keep-alive——响应
        写完即关连接；已认证的令牌/会话连接照常复用。
        """
        if self.auth is None or not getattr(self, "auth_required", False):
            return
        if _is_loopback_ip(_client_ip_of(self.client_address)):
            return
        if not self.auth.authenticated(self.headers):
            self.close_connection = True

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002, D102
        return  # 静默，避免刷屏

    def _read_raw_body(self) -> bytes:
        """有界读取并缓存本次请求体，包括随后被拒绝的请求。"""
        if hasattr(self, "_request_body"):
            return self._request_body
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise ApiError(HTTPStatus.BAD_REQUEST, "不支持 Transfer-Encoding")
        lengths = self.headers.get_all("Content-Length", [])
        try:
            if len(lengths) > 1:
                raise ValueError("重复长度")
            length = int(lengths[0]) if lengths else 0
            if length < 0:
                raise ValueError("负长度")
        except ValueError as exc:
            self.close_connection = True
            raise ApiError(HTTPStatus.BAD_REQUEST, "Content-Length 无效") from exc
        if length > MAX_REQUEST_BODY:
            self.close_connection = True
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "请求体超过 1 MiB 上限")
        reader = self.rfile
        if isinstance(reader, _DeadlineReader):
            # 审查 security-core-5：请求体同样是总截止时间（BODY_READ_TIMEOUT 整段），
            # 分块读由 _DeadlineReader 在每次 recv 前收窄超时。
            reader.start_request(BODY_READ_TIMEOUT)
            try:
                raw = reader.read(length) if length else b""
            except (TimeoutError, OSError) as exc:
                self.close_connection = True
                raise ApiError(
                    HTTPStatus.REQUEST_TIMEOUT, "请求体读取超时或连接中断"
                ) from exc
        else:
            previous_timeout = self.connection.gettimeout()
            try:
                self.connection.settimeout(BODY_READ_TIMEOUT)
                raw = self.rfile.read(length) if length else b""
            except (TimeoutError, OSError) as exc:
                self.close_connection = True
                raise ApiError(
                    HTTPStatus.REQUEST_TIMEOUT, "请求体读取超时或连接中断"
                ) from exc
            finally:
                self.connection.settimeout(previous_timeout)
        if len(raw) != length:
            self.close_connection = True
            raise ApiError(HTTPStatus.BAD_REQUEST, "请求体长度不足")
        self._request_body = raw
        return raw

    def _read_body(self) -> dict[str, Any]:
        raw = self._read_raw_body()
        if not raw:
            return {}
        try:
            # 审查 security-core-6：parse_constant 拒掉 Infinity / NaN（Python 的
            # json.loads 默认放行非标准常量）；ValueError 同时覆盖 JSONDecodeError
            # 与 UnicodeDecodeError。
            data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
        except (ValueError, RecursionError) as exc:
            # 审查 security-core-1：超深嵌套（约 6 KB 即可）会让 json.loads 抛
            # RecursionError（不是 ValueError），漏出去就是 500 + 逐请求写 events。
            raise ApiError(
                HTTPStatus.BAD_REQUEST, f"请求体不是合法 JSON: {exc}"
            ) from exc
        if not isinstance(data, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "请求体必须是 JSON 对象")
        try:
            # 审查 security-core-2：孤立代理项在这里统一安全化，后面任何
            # encode("utf-8")（令牌校验、配对码哈希、事件文本）都不会再炸成 500。
            # 审查 security-core-1：能通过 loads 的千层嵌套会在这里再抛 RecursionError。
            return _sanitize_json_value(data)
        except RecursionError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "请求体 JSON 嵌套过深") from exc

    def _is_https(self) -> bool:
        """当前连接是否 HTTPS：TLS 直连，或反代声明了 X-Forwarded-Proto: https。"""
        import ssl as _ssl

        if isinstance(self.connection, _ssl.SSLSocket):
            return True
        if getattr(self, "trust_proxy", False):
            return self.headers.get("X-Forwarded-Proto", "").strip().lower() == "https"
        return False

    def _send(
        self,
        status: int,
        payload: Any,
        content_type: str = "application/json; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        if content_type.startswith("application/json"):
            try:
                # 审查 storage-config-4：货真价实的 JSON 不允许 NaN / Infinity；
                # 存量脏数据（旧版本写进库的）退化成 null，响应仍是合法 JSON。
                text = json.dumps(
                    payload, ensure_ascii=False, default=str, allow_nan=False
                )
            except (TypeError, ValueError):
                text = json.dumps(
                    _finite_json_value(payload),
                    ensure_ascii=False,
                    default=str,
                    allow_nan=False,
                )
            body = text.encode("utf-8")
        else:
            body = (
                payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
            )
        writer = self.wfile
        if isinstance(writer, _DeadlineWriter):
            # 审查 security-core-6：写总预算随响应体大小缩放；同时清掉此前临时
            # 1xx 响应（Expect: 100-continue）留下的计时，最终响应重新起算。
            writer.start_response(len(body))
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if self.close_connection:
            # 审查 security-core-2：连接马上要关闭（含未认证的非回环连接只服务
            # 一个请求）时明确告知客户端，避免它尝试复用已关闭的连接。
            self.send_header("Connection", "close")
        # 免令牌的回环模式下，跨站 iframe 里的请求算同源，Sec-Fetch-Site 拦不到：
        # 不让别的站点把控制台套进 iframe，避免点击劫持。
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        if content_type.startswith("text/html"):
            # 页面本身只有内联脚本/样式（没有外部 CDN），所以脚本与样式必须允许
            # unsafe-inline；其余一律锁到同源，禁 base 改写与跨站表单提交。
            # 这是 X-Frame-Options 之外的纵深：即使将来 XFO 被浏览器忽略，
            # frame-ancestors 仍然拦点击劫持。
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; "
                "form-action 'self'",
            )
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # ---------- 路由分发 ----------
    def _dispatch(self, method: str) -> None:
        # 审查 security-core-2：未认证的非回环连接只服务这一个请求。
        self._limit_unauthenticated_keepalive()
        # 畸形请求目标（如绝对 URI 里的非法 IPv6 字面量）会让 urlsplit 抛
        # ValueError：不接住就是连接重置/整段 traceback，按 400 降级（审查 P2-10）。
        try:
            parsed = safe_urlsplit(self.path)
        except ValueError:
            self.close_connection = True
            try:
                self._send(
                    HTTPStatus.BAD_REQUEST, {"ok": False, "error": "请求路径格式不合法"}
                )
            except (ConnectionError, TimeoutError):
                pass
            return
        path = parsed.path.rstrip("/") or "/"
        query = urllib.parse.parse_qs(parsed.query)
        handler = self.routes.get((method, path))
        if handler is None:
            # 审查 P3-35：模板路由（如 /api/accounts/{id}）也要参与方法判断。
            allowed = _allowed_methods(self.__class__, path)
            try:
                if allowed:
                    self._send(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        {"ok": False, "error": f"{path} 只支持 {'/'.join(allowed)}"},
                        extra_headers={"Allow": ", ".join(allowed)},
                    )
                elif path.startswith("/api/"):
                    # 审查 review10 cli-api-1：不存在的 API 路径回 404（与 GET 同
                    # 口径），不再拿 405「只支持 GET/HEAD」冒充「方法不对」。
                    self._send(
                        HTTPStatus.NOT_FOUND,
                        {"ok": False, "error": f"找不到 {path}"},
                    )
                elif method in ("GET", "HEAD"):
                    self._serve_static(path)
                elif method == "CONNECT" or _static_asset_exists(path):
                    # 审查 fix-regressions-4：静态资源只接受 GET/HEAD；其它方法不能
                    # 落到 _serve_static 拿到 200 静态文件，统一回 JSON 405 + Allow。
                    # 审查 review10 cli-api-1：非 /api 路径只在静态文件确实存在
                    # （或 CONNECT 的 authority-form 目标）时才回 405，否则 404。
                    self._send(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        {"ok": False, "error": f"{path} 只支持 GET/HEAD"},
                        extra_headers={"Allow": "GET, HEAD"},
                    )
                else:
                    self._send(
                        HTTPStatus.NOT_FOUND,
                        {"ok": False, "error": f"找不到 {path}"},
                    )
            except (ConnectionError, TimeoutError):
                # 审查 security-core-1：写出有总时限后，客户端提前断开/慢读超时会在
                # 写响应或静态文件时抛 ConnectionError/TimeoutError，不是 API 异常。
                self.close_connection = True
            return
        try:
            handler({"query": query, "path": path}, self)
        except ApiError as exc:
            self._send(exc.status, {"ok": False, "error": exc.message})
        except (ConnectionError, TimeoutError):
            # 审查 P3-7：客户端半路断开（关标签页/休眠）时 _send 抛的
            # ConnectionResetError/BrokenPipeError 不是 API 异常，不该写 error 事件。
            self.close_connection = True
            return
        except Exception as exc:  # noqa: BLE001 - API 不能因单请求崩掉
            self.store.add_event(
                f"API 处理异常 {method} {path}: {exc}", level="error", stage="api"
            )
            # 只回错误类型，异常消息可能带本机路径/内部细节，详情进事件日志。
            self._send(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {
                    "ok": False,
                    "error": f"服务器内部错误（{type(exc).__name__}），详情已记入事件日志",
                },
            )

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch("PUT")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    # ---------- 静态资源 ----------
    def _serve_static(self, path: str) -> None:
        rel = "index.html" if path == "/" else path.lstrip("/")
        target = (FRONTEND_DIR / rel).resolve()
        try:
            target.relative_to(FRONTEND_DIR.resolve())
        except ValueError:
            self._send(HTTPStatus.FORBIDDEN, {"ok": False, "error": "非法路径"})
            return
        if not target.is_file():
            self._send(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"找不到 {path}"})
            return
        ctype, _ = mimetypes.guess_type(str(target))
        if target.suffix == ".webmanifest":
            ctype = "application/manifest+json"  # PWA 清单，mimetypes 不一定认这个扩展名
        try:
            data = target.read_bytes()
        except OSError:
            # 文件在 is_file() 之后被删、权限不对、磁盘出错都会走到这里。
            # 让它抛出去的话，连接只能被重置，浏览器看到的是一个空白页。
            self._send(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"ok": False, "error": f"读取 {path} 失败"},
            )
            return
        self._send(
            HTTPStatus.OK, data, ctype or "application/octet-stream"
        )


# ---------------------------------------------------------------- 路由实现


def routes_accounts(
    store: Store, manager: MonitorManager
) -> dict[tuple[str, str], Handler]:
    def _public(account: Account) -> dict[str, Any]:
        item = account.public()
        # 暂停信息不落账号表（那是用户配置），每次从 settings 里算：
        # 前端据此把「下线」按钮换成「恢复」，不必自己记时间。
        # 只读一次暂停表：paused_until 与 pause_remaining 同源，读两次就多一次
        # SQLite 连接，账号多时每 10 秒轮询要白开几十个连接。
        try:
            until = logout_mod.paused_until(store, account.id)
        except Exception:  # noqa: BLE001
            until = 0.0
        item["paused_until"] = until
        item["pause_remaining"] = max(0, int(until - time.time())) if until else 0
        return item

    def list_accounts(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(
            HTTPStatus.OK,
            {"ok": True, "accounts": [_public(a) for a in store.list_accounts()]},
        )

    def create_account(ctx: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        account = _account_from_payload(payload)
        new_id = store.add_account(account)
        # 回包里的 account 直接拿 public()：不回填 id 的话前端会收到 id=0，
        # 想用新账号立刻发请求（登录/注销）就会打到不存在的 0 号。
        account.id = new_id
        store.add_event(
            f"新增账号 {account.name}", level="info", stage="account", account_id=new_id
        )
        h._send(
            HTTPStatus.CREATED, {"ok": True, "id": new_id, "account": account.public()}
        )

    def _account_id(ctx: dict[str, Any]) -> int:
        params = ctx.get("params") or {}
        raw = params.get("id")
        if raw is None:
            raise ApiError(HTTPStatus.BAD_REQUEST, "缺少账号 ID")
        # 审查 storage-config-6：走统一的 sqlite_row_id（0..2^63-1，拒 bool/小数/
        # 越界），10**30 这类值不再在绑参时抛 OverflowError 变成 500 + 异常事件。
        try:
            return sqlite_row_id(raw, field="账号")
        except ValueError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"账号 ID 非法: {raw}") from exc

    def update_account(ctx: dict[str, Any], h: ApiHandler) -> None:
        account_id = _account_id(ctx)
        existing = store.get_account(account_id)
        if existing is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"账号 {account_id} 不存在")
        account = _account_from_payload(h._read_body(), existing)
        account.id = account_id
        store.update_account(account_id, account)
        store.add_event(
            f"更新账号 {account.name}",
            level="info",
            stage="account",
            account_id=account_id,
        )
        # 改完顺手清冷却。界面上的提示写着「改对密码请更新账号」，
        # 不清的话用户照做了也还得干等冷却走完，那句话就成了空头支票。
        if manager.clear_credential_cooldown(account_id):
            store.add_event(
                f"账号 {account.name} 凭据已更新，解除登录冷却",
                level="info",
                stage="account",
                account_id=account_id,
            )
        h._send(HTTPStatus.OK, {"ok": True, "account": account.public()})

    def delete_account(ctx: dict[str, Any], h: ApiHandler) -> None:
        account_id = _account_id(ctx)
        if not store.delete_account(account_id):
            raise ApiError(HTTPStatus.NOT_FOUND, f"账号 {account_id} 不存在")
        # 冷却字典按 account_id 存，删号必须一并清掉：rowid 会被复用，
        # 之后新建的账号可能拿到同一个 id，白白继承上一个账号的冷却。
        manager.clear_credential_cooldown(account_id)
        # 暂停表同理：rowid 复用会让新账号莫名背上一段「已下线」。
        logout_mod.clear_pause(store, account_id)
        store.add_event(f"删除账号 #{account_id}", level="warning", stage="account")
        h._send(HTTPStatus.OK, {"ok": True})

    return {
        ("GET", "/api/accounts"): list_accounts,
        ("POST", "/api/accounts"): create_account,
        ("PUT", "/api/accounts/{id}"): update_account,
        ("DELETE", "/api/accounts/{id}"): delete_account,
    }


def _clamped_float(value: Any, default: float, low: float, high: float) -> float:
    """把查询参数里的数值夹到区间内。

    非法值退回默认值（探活这类接口不值得为它报 400），但不能任由调用方丢一个超大
    timeout 进来：ThreadingHTTPServer 来者不拒地开线程，一个长请求就占住一条。
    """
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        # 审查 security-core-6：float(10**400) 抛 OverflowError，同样退回默认值。
        return default
    if not math.isfinite(number):
        # 审查 security-core-5：min/max 对 NaN 的顺序比较会把 NaN 吞成上界
        # （min(30.0, nan) 返回 30.0），?timeout=nan / ?limit=nan 会被静默顶到
        # 最长而不是按约定退回默认值；±inf 同样按非法值处理。
        return default
    return max(low, min(high, number))


def _usage_account_id(raw: Any) -> int:
    """usage 系列接口的 account 过滤值（审查 cli-api-9）。

    缺省 / 空 / 0 = 全部账号；给了就只接受 0–10**9 的整数。非法字符串与负数
    返回 400，不再被 _clamped_float 静默夹成 0 去查询全部账号（与 /api/events
    的 account_id 口径一致）。
    """
    if raw is None:
        return 0
    if isinstance(raw, bool):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"account 非法: {raw}")
    if isinstance(raw, int):
        account_id = raw
    elif isinstance(raw, float):
        if not math.isfinite(raw) or not raw.is_integer():
            raise ApiError(HTTPStatus.BAD_REQUEST, f"account 非法: {raw}")
        account_id = int(raw)
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return 0
        try:
            account_id = int(text)
        except ValueError:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"account 非法: {raw}") from None
    else:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"account 非法: {raw}")
    if not 0 <= account_id <= 10**9:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"account 非法: {raw}")
    return account_id


def _confirm_ok(payload: dict[str, Any]) -> bool:
    """确认位只认 JSON true：字符串 "false"/"0" 或数字 1 都不算确认（审查 P2-32）。"""
    return payload.get("confirm") is True


def _bool_field(payload: dict[str, Any], key: str, default: bool = False) -> bool:
    """严格布尔参数：只认 JSON true/false（兼容整数 0/1），字符串 "false" 不再当真。

    此前直接 bool(payload.get(key))，脚本客户端发 {"restore": "false"} 会被当成
    真并真的执行恢复默认（审查 P2-32）。非法类型按 400 拒绝。
    """
    if key not in payload or payload[key] is None:
        return default
    value = payload[key]
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 必须是 true/false")


def _strict_int_field(payload: dict[str, Any], key: str, default: int) -> int:
    """严格整型参数（审查 cli-api-6）：只认 JSON 整数，与 _coerce_setting 同口径。

    旧实现用 int() 松散强转：字符串 "60"、小数 60.9、true 都被静默接受并改写
    （true→1、60.9→60）；_coerce_setting 对同一字段是严格 400。这里统一：
    bool（int 子类）、float、str 等非 int 一律 400；缺省才用 default。
    """
    if key not in payload:
        return default
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 必须是整数")
    return value


def _strict_text_field(payload: dict[str, Any], key: str, default: str = "") -> str:
    """严格字符串参数（审查 review8 cli-api-9）：只认 JSON 字符串，别的类型 400。

    旧实现 str(payload.get(key) or "") 会把数字 SSID 123 变成 "123" 继续去连、
    把数组 adapter 变成字符串去匹配；缺省或 null 才用 default。
    """
    if key not in payload or payload[key] is None:
        return default
    value = payload[key]
    if not isinstance(value, str):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 必须是字符串")
    return value


def _strict_string_list_field(
    payload: dict[str, Any], key: str, default: list[str] | None = None
) -> list[str]:
    """严格字符串数组参数（审查 review8 cli-api-9）：元素必须全是 str。"""
    if key not in payload or payload[key] is None:
        return list(default or [])
    value = payload[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要字符串数组")
    return list(value)


def _strict_finite_float(
    payload: dict[str, Any], key: str, default: float
) -> float:
    """严格有限数值参数（审查 review8 cli-api-9）：拒 bool / 字符串 / NaN / Inf。

    旧实现 _clamped_float(float(value)) 把 true 当 1.0、'9' 当 9.0；与
    _strict_int_field / _coerce_setting 的 float 分支同口径，缺省或 null 才用 default。
    """
    if key not in payload or payload[key] is None:
        return default
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 必须是数字")
    try:
        number = float(value)
    except OverflowError:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 超出允许范围") from None
    if not math.isfinite(number):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要有限数字")
    return number


def routes_actions(
    store: Store, manager: MonitorManager
) -> dict[tuple[str, str], Handler]:
    def probe_now(ctx: dict[str, Any], h: ApiHandler) -> None:
        url = (ctx["query"].get("url") or [probe_mod.DEFAULT_PROBES[0]])[0]
        timeout = _clamped_float((ctx["query"].get("timeout") or ["5"])[0], 5.0, 0.5, 30.0)
        result = probe_mod.probe(url, timeout=timeout)
        h._send(HTTPStatus.OK, {"ok": True, "result": result.__dict__})

    def detect_portal(ctx: dict[str, Any], h: ApiHandler) -> None:
        url = (
            ctx["query"].get("url")
            or ["http://www.msftconnecttest.com/connecttest.txt"]
        )[0]
        found = probe_mod.detect_portal_url(url)
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "portal_url": found,
                "hint": None if found else "未能从跳转中识别门户地址，请手动填写",
            },
        )

    def discover_portal(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        seed = (query.get("seed") or [""])[0]
        timeout = _clamped_float((query.get("timeout") or ["4"])[0], 4.0, 0.5, 30.0)
        scan = (query.get("scan") or ["1"])[0] not in ("0", "false", "no")
        report = discovery.discover(
            seed=seed, timeout=timeout, include_gateway_scan=scan
        )
        best = report["candidates"][0] if report["candidates"] else None
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "report": report,
                "best": best,
                "account_fields": discovery.to_account_fields(best) if best else None,
            },
        )

    def login_now(ctx: dict[str, Any], h: ApiHandler) -> None:
        params = ctx.get("params") or {}
        try:
            account_id = sqlite_row_id(params.get("id", ""), field="账号")
        except ValueError as exc:
            raise ApiError(
                HTTPStatus.BAD_REQUEST, f"账号 ID 非法: {params.get('id')}"
            ) from exc
        account = store.get_account(account_id)
        if account is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"账号 {account_id} 不存在")
        monitor = manager.ensure(store)
        # 与后台检测共用按账号互斥锁（审查 P2-28）：手动登录期间后台轮次不会对
        # 同一账号并发登录/复检，避免同一出口 IP 双认证请求互相顶掉会话。
        with monitor.account_lock(account_id):
            # 手动登录 = 用户现在就要联网：把之前的「下线暂停」清掉，
            # 否则登录成功后监控仍然跳过它，界面也一直挂着「已下线」。
            if logout_mod.clear_pause(store, account_id):
                store.add_event(
                    f"手动登录 {account.name}，清除手动下线暂停",
                    level="info",
                    stage="logout",
                    account_id=account_id,
                )
            # 手动登录也吐进度：浏览器模式下可能要等十几秒，不能让前端干等
            try:
                bind_ip, _ = bind_mod.resolve(account.interface)
            except bind_mod.BindError as exc:
                raise ApiError(
                    HTTPStatus.BAD_REQUEST, f"网卡绑定失败：{exc}"
                ) from exc
            with bind_mod.using(bind_ip):
                result = portal.login(
                    account,
                    headless=monitor.headless,
                    on_progress=lambda stage, message: monitor.emit_progress(
                        account, stage, message
                    ),
                    store=store,
                )
            store.add_event(
                f"手动登录 {account.name}: {result.state} - {result.message}",
                level="info" if result.ok else "warning",
                stage="manual_login",
                state=result.state,
                account_id=account_id,
            )
            store.set_state(account_id, "logged_in" if result.ok else "failed")
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "state": result.state,
                "message": result.message,
                "detail": result.detail,
            },
        )

    def logout_now(ctx: dict[str, Any], h: ApiHandler) -> None:
        params = ctx.get("params") or {}
        try:
            account_id = sqlite_row_id(params.get("id", ""), field="账号")
        except ValueError as exc:
            raise ApiError(
                HTTPStatus.BAD_REQUEST, f"账号 ID 非法: {params.get('id')}"
            ) from exc
        account = store.get_account(account_id)
        if account is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"账号 {account_id} 不存在")
        payload = h._read_body()
        # 审查 cli-api-6：与 _coerce_setting 同一严格口径，只收 JSON 整数——
        # 旧实现 int() 把 true 静默改成 1 秒暂停、1.9→1、"30"→30。
        pause = _strict_int_field(
            payload, "pause_seconds", logout_mod.DEFAULT_PAUSE_SECONDS
        )
        # 审查 review10 cli-api-6：与 CLI --pause 同口径（越界退 2），API 侧
        # 越界直接 400，不再 200 接受后静默夹成 0 / 7 天。
        if not 0 <= pause <= logout_mod.MAX_PAUSE_SECONDS:
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                f"pause_seconds 必须在 0–{logout_mod.MAX_PAUSE_SECONDS} 之间",
            )
        monitor = manager.ensure(store)
        # 与后台检测共用按账号互斥锁（审查 P2-28）：注销期间后台轮次不会对同一
        # 账号并发登录/复检。
        with monitor.account_lock(account_id):
            try:
                bind_ip, _ = bind_mod.resolve(account.interface)
            except bind_mod.BindError as exc:
                raise ApiError(
                    HTTPStatus.BAD_REQUEST, f"网卡绑定失败：{exc}"
                ) from exc
            # 先写暂停再发注销请求（审查 P2-28）：在途检测轮次（入口暂停检查已过）
            # 会在登录前复查暂停并被拦下，避免注销刚成功又被后台登回去。
            if pause > 0:
                try:
                    logout_mod.set_pause(store, account_id, pause)
                except Exception:  # noqa: BLE001 - 写暂停失败不阻断注销本身
                    pass
            # 注销请求也要从绑定网卡发出：门户按源 IP 找会话，从默认路由发出去
            # 注销的是另一块网卡上的账号。
            with bind_mod.using(bind_ip):
                result = logout_mod.logout_account(
                    account,
                    store=store,
                    pause_seconds=pause,
                    on_progress=lambda stage, message: monitor.emit_progress(
                        account, stage, message
                    ),
                )
        # 外层 ok 是「请求处理成功」，注销本身的成败在 logout.ok：
        # 前端 api() 把 ok:false 当整次调用失败，会丢掉 message 只显示 HTTP 200。
        h._send(HTTPStatus.OK, {"ok": True, "logout": result})

    def resume_account(ctx: dict[str, Any], h: ApiHandler) -> None:
        params = ctx.get("params") or {}
        try:
            account_id = sqlite_row_id(params.get("id", ""), field="账号")
        except ValueError as exc:
            raise ApiError(
                HTTPStatus.BAD_REQUEST, f"账号 ID 非法: {params.get('id')}"
            ) from exc
        account = store.get_account(account_id)
        if account is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"账号 {account_id} 不存在")
        cleared = logout_mod.clear_pause(store, account_id)
        if cleared:
            store.add_event(
                f"恢复自动重连 {account.name}",
                level="info",
                stage="logout",
                account_id=account_id,
            )
        h._send(HTTPStatus.OK, {"ok": True, "resumed": cleared, "paused_until": 0.0})

    def progress(ctx: dict[str, Any], h: ApiHandler) -> None:
        """增量拉取实时进度。前端带上次 seq 回来，只拿新增部分。"""
        query = ctx["query"]
        try:
            seq = int((query.get("seq") or ["0"])[0])
        except ValueError:
            raise ApiError(HTTPStatus.BAD_REQUEST, "seq 必须是整数") from None
        account_raw = (query.get("account_id") or [""])[0]
        try:
            account_id = (
                sqlite_row_id(account_raw, field="account_id") if account_raw else None
            )
        except ValueError:
            raise ApiError(
                HTTPStatus.BAD_REQUEST, f"account_id 非法: {account_raw}"
            ) from None

        monitor = manager.ensure(store)
        if (query.get("latest") or [""])[0] not in ("", "0", "false"):
            limit_val = int(
                _clamped_float((query.get("limit") or ["30"])[0], 30, 1, 1000)
            )
            # 审查 cli-api-8：latest 模式同样遵守 account_id 过滤（之前静默忽略，
            # 按契约带 latest=1&account_id=X 会拿到别的账号进度）。monitor 不在本组
            # 可改范围，这里取足够窗口后在 server 侧按账号过滤再截尾 limit 条。
            if account_id is not None:
                cap = int(getattr(monitor, "progress_cap", limit_val) or limit_val)
                payload = monitor.latest_progress(limit=max(limit_val, cap))
                payload["items"] = [
                    item
                    for item in payload.get("items", [])
                    if item.get("account_id") == account_id
                ][-limit_val:]
            else:
                payload = monitor.latest_progress(limit=limit_val)
        else:
            payload = monitor.progress_since(seq, account_id=account_id)
        payload["ok"] = True
        payload["checking"] = monitor.running
        h._send(HTTPStatus.OK, payload)

    def check_all(_: dict[str, Any], h: ApiHandler) -> None:
        monitor = manager.ensure(store)
        results, fresh = monitor.try_check_all()
        if not fresh:
            # 审查 P3-18：后台检测正占着这一轮时不能静默把上一轮（甚至空）结果
            # 当成本次检测结果回 200；明确 409 + checking 让调用方知道稍后再试。
            h._send(
                HTTPStatus.CONFLICT,
                {
                    "ok": False,
                    "error": "监控正在检测中，请等待本轮完成后再试",
                    "checking": True,
                },
            )
            return
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "results": results,
                "checked_at": monitor.last_results_at,
            },
        )

    return {
        ("GET", "/api/probe"): probe_now,
        ("GET", "/api/detect-portal"): detect_portal,
        ("GET", "/api/discover"): discover_portal,
        ("GET", "/api/progress"): progress,
        ("POST", "/api/accounts/{id}/login"): login_now,
        ("POST", "/api/accounts/{id}/logout"): logout_now,
        ("POST", "/api/accounts/{id}/resume"): resume_account,
        ("POST", "/api/check"): check_all,
    }


def routes_monitor(
    store: Store, manager: MonitorManager
) -> dict[tuple[str, str], Handler]:
    def status(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(HTTPStatus.OK, {"ok": True, "status": manager.ensure(store).status()})

    def start(ctx: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        monitor = manager.ensure(store)
        # 审查 cli-api-4：与 PUT /api/settings 一致，先把整批字段解析校验完，
        # 任何一项非法都在落库/热更新之前返回 400，不再出现「后面的字段报错、
        # 前面的 interval/headless 已经写进库并改了运行中的 Monitor」。
        new_interval: int | None = None
        new_headless: bool | None = None
        new_autostart: bool | None = None
        if "interval" in payload:
            from .monitor import Monitor

            # 审查 cli-api-6：严格整数（拒 bool/float/str，与 _coerce_setting 同口径）；
            # 以前 int("60")→60、int(60.9)→60 静默接受。范围仍按 Monitor._clamp 夹取。
            interval_val = _strict_int_field(payload, "interval", 0)
            new_interval = Monitor._clamp(interval_val)
        # 审查 review10 cli-api-5：显式 JSON null 视作缺省（不覆盖库中值），与
        # _strict_int_field / _strict_text_field / PUT /api/settings 同口径；
        # 旧写法 `"headless" in payload` 会把 null 经 _bool_field 当 false 落库。
        if payload.get("headless") is not None:
            new_headless = _bool_field(payload, "headless")
        if payload.get("autostart") is not None:
            new_autostart = _bool_field(payload, "autostart")
        if new_interval is not None:
            previous_interval = monitor.interval
            monitor.interval = new_interval
            store.set_setting("interval", new_interval)
            wake = getattr(monitor, "_wake", None)
            if new_interval != previous_interval and wake is not None:
                # 审查 storage-config-2：监控线程可能正睡在旧间隔（最长 3600 秒）的
                # _wake.wait 上，而 start() 对已运行线程直接返回 False 不叫醒它；
                # 这里 set 现有 _wake 事件，让新间隔立即生效（唤醒后马上跑下一轮）。
                wake.set()
        if new_headless is not None:
            monitor.headless = new_headless
            store.set_setting("headless", new_headless)
        if new_autostart is not None:
            store.set_setting("autostart", new_autostart)
        started = monitor.start()
        store.add_event(
            f"监控{'已启动' if started else '已在运行中'}，间隔 {monitor.interval} 秒",
            level="info",
            stage="monitor",
        )
        h._send(
            HTTPStatus.OK, {"ok": True, "started": started, "status": monitor.status()}
        )

    def stop(_: dict[str, Any], h: ApiHandler) -> None:
        stopped = manager.monitor.stop() if manager.monitor else True
        if stopped:
            store.add_event("监控已停止", level="info", stage="monitor")
        else:
            # 线程还在收尾（正卡在探活/采样步骤）：别再写「监控已停止」误导用户，
            # 响应保留 stopped=false 供前端展示「正在停止」（审查 P2-26）。
            store.add_event(
                "监控停止请求已发出，后台线程仍在收尾",
                level="warning",
                stage="monitor",
            )
        h._send(HTTPStatus.OK, {"ok": True, "stopped": stopped})

    return {
        ("GET", "/api/monitor"): status,
        ("POST", "/api/monitor/start"): start,
        ("POST", "/api/monitor/stop"): stop,
    }


def routes_events(store: Store) -> dict[tuple[str, str], Handler]:
    def list_events(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        limit = int(_clamped_float((query.get("limit") or ["200"])[0], 200, 1, 2000))
        account_raw = (query.get("account_id") or [""])[0]
        try:
            account_id = (
                sqlite_row_id(account_raw, field="account_id") if account_raw else None
            )
        except ValueError:
            raise ApiError(
                HTTPStatus.BAD_REQUEST, f"account_id 非法: {account_raw}"
            ) from None
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "events": store.list_events(limit=limit, account_id=account_id),
            },
        )

    def clear_events(_: dict[str, Any], h: ApiHandler) -> None:
        store.clear_events()
        h._send(HTTPStatus.OK, {"ok": True})

    return {
        ("GET", "/api/events"): list_events,
        ("POST", "/api/events/clear"): clear_events,
    }


# PUT /api/settings 允许写入的键及其类型。没有白名单时任何 JSON 都能落进
# settings 表，而 MonitorManager.ensure() 会 `int(get_setting("interval", ...))`
# ——一条 {"interval": "abc"} 就足以让服务从此起不来（坏值进了库，重启也一样）。
# 校验放在 API 边界上：这是外部输入进入系统的入口。
_SETTING_KINDS: dict[str, type] = {
    "interval": int,
    "headless": bool,
    "autostart": bool,
    "max_events": int,
    "notify_channel": str,
    "notify_url": str,
    "notify_key": str,
    "notify_after_failures": int,
    "notify_events": list,
    "stealth_profile": str,
    "stealth_jitter_pct": int,
    "stealth_redact": bool,
    "stealth_mask_network": bool,
    "quality_enabled": bool,
    "quality_interval": int,
    "quality_alert_score": int,
    "quality_alert_after": int,
    "speedtest_url": str,
    "daily_login_limit": int,
    "session_keepalive": bool,
    "session_keepalive_interval": int,
    "usage_sample_interval": int,
    "usage_alert_balance": int,
    "usage_alert_used_gb": float,
    "quiet_hours": str,
    # 审查 P3-27：monitor._prune_aux_tables 读取的四个裁剪阈值此前不在白名单，
    # 控制台/CLI 无法配置，只能改数据库文件。
    "max_quality_samples": int,
    "max_speed_tests": int,
    "max_usage_samples": int,
    "login_attempts_keep_days": int,
}

# 整型设置项的合法范围（审查 P3-29）：只校验类型挡不住 max_events=-1 这类
# 语义非法值——monitor 侧 `prune_events` 的 keep=max(1, keep) 会把它变成
# 「只保留 1 条」，一次 PUT 就不可逆地清空事件历史。越界一律 400。
_SETTING_RANGES: dict[str, tuple[int, int]] = {
    "interval": (10, 3600),
    "max_events": (50, 200000),
    "notify_after_failures": (1, 100),
    "stealth_jitter_pct": (0, 100),
    "quality_interval": (5, 86400),
    "quality_alert_score": (0, 100),
    "quality_alert_after": (1, 100),
    "daily_login_limit": (0, 100000),
    "session_keepalive_interval": (30, 86400),
    # 0 表示关闭用量采样（见 usage.sample_interval），必须放行
    "usage_sample_interval": (0, 86400),
    "usage_alert_balance": (0, 1000000),
    # 审查 storage-config-4：usage.thresholds 会做 int(used_gb * 1024**3)，
    # 超大值/非有限值会让它抛 OverflowError；上限 1e6 GB 足够覆盖任何校园网套餐。
    "usage_alert_used_gb": (0, 1000000),
    "max_quality_samples": (50, 200000),
    "max_speed_tests": (50, 200000),
    "max_usage_samples": (50, 200000),
    "login_attempts_keep_days": (1, 365),
}


def _coerce_setting(key: str, value: Any) -> Any:
    """按白名单校验设置值，非法直接 400，不让坏值进库。"""
    kind = _SETTING_KINDS.get(key)
    if kind is None:
        raise ApiError(
            HTTPStatus.BAD_REQUEST,
            f"设置项 {key} 不可写（可写：{'、'.join(sorted(_SETTING_KINDS))}）",
        )
    # bool 是 int 的子类，不单独判的话 True 会当成 1 悄悄写进去。
    if kind is bool:
        if not isinstance(value, bool):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要 true/false")
    elif kind is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要整数")
        bounds = _SETTING_RANGES.get(key)
        if bounds is not None and not bounds[0] <= value <= bounds[1]:
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                f"{key} 应在 {bounds[0]}–{bounds[1]} 之间",
            )
    elif kind is float:
        # 前端 number 输入框可能给出整数；bool 是 int 子类，必须单独挡掉。
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要数字")
        try:
            value = float(value)
        except OverflowError:
            # 审查 storage-config-4 / security-core-6：10**400 这类超大整数直接 400。
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 超出允许范围") from None
        if not math.isfinite(value):
            # NaN / Infinity 会让 thresholds 抛 OverflowError，或输出非法 JSON。
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要有限数字")
        bounds = _SETTING_RANGES.get(key)
        if bounds is not None and not bounds[0] <= value <= bounds[1]:
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                f"{key} 应在 {bounds[0]}–{bounds[1]} 之间",
            )
    elif kind is str:
        if not isinstance(value, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要字符串")
        if key == "quiet_hours":
            from . import quiethours as quiet_mod

            value = value.strip()
            try:
                quiet_mod.parse(value)
            except ValueError as exc:
                raise ApiError(HTTPStatus.BAD_REQUEST, str(exc)) from None
        elif key == "notify_url":
            # 审查 review8 cli-api-1：notify_url 的格式校验按「生效渠道」决定，
            # 只有 generic 渠道才真的用它（Bark/钉钉等走 notify_key 拼地址）。
            # 校验放在 settings_update 整批类型校验之后按渠道判，非 generic 渠道
            # 不再因库里残留的历史坏 notify_url 拒掉整次保存。
            pass
        elif key == "speedtest_url":
            # 审查 review8 cli-api-2：speedtest_url 以前 PUT 任意字符串都 200 落库，
            # 坏 URL 只在 CLI 上以不一致的报错暴露；与 notify_url 同口径按
            # notify.is_http_url 校验 http(s) 完整地址，空串表示清除（走内置候选）。
            if value.strip() and not notify_mod.is_http_url(value):
                raise ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "speedtest_url 需要 http:// 或 https:// 开头的完整地址（留空表示清除）",
                )
    elif not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 需要字符串数组")
    return value


# 审查 review9 security-core-1 / security-surface-2：落库的凭据封装前缀
# （v2. 本机密钥 / DPAPI. Windows DPAPI），与 crypto.obfuscate 输出一一对应。
_SECRET_PREFIXES = ("v2.", "v3.dpapi.")


def _plain_setting_text(value: Any) -> str:
    """取设置项的明文：已封装的值先 deobfuscate 还原，旧版明文原样返回。

    审查 review9 security-core-1 / security-surface-2：既用于按生效 URL 校验
    notify_url，也用于判断一个带前缀的值到底是真密文还是恰好以 v2. 开头的明文。
    审查 review10 security-surface-2：带封装前缀却解不开（换机/丢密钥/损坏）的
    值视为不可用，返回空串——不能回退成密文原文，否则它会被当成坏 URL 把之后
    所有不带 notify_url 的设置保存全部 400 拒掉。
    """
    text = str(value or "").strip()
    if text.startswith(_SECRET_PREFIXES):
        return crypto_mod.deobfuscate(text).strip()
    return text


def _public_settings(store: Store) -> dict[str, Any]:
    """GET/PUT /api/settings 响应里的设置（审查 review8 storage-config-2 / security-core-2）。

    store.all_settings() 是内部全量视图（bundle 还要拿原值再自己打码），不能直接
    交给 API 客户端：
    - ddns_config 里的 token_obf / key_id / zone / source_arg 是 /api/ddns 刻意
      只报「是否已设置」的凭据材料（bundle._redact_settings 也按白名单打码），
      这里复用同一份白名单脱敏；
    - notify_key 已封装落库，明文/密文都不回显，只回空串 + has_notify_key 布尔；
    - notify_url 同样可能内嵌 bearer 凭据（审查 review9 security-core-1），已封装
      落库且不回显，只回空串 + has_notify_url 布尔。
    """
    settings = dict(store.all_settings())
    if "ddns_config" in settings:
        settings["ddns_config"] = bundle_mod._redact_ddns_config(  # noqa: SLF001
            settings["ddns_config"]
        )
    if "notify_key" in settings:
        raw_key = settings.get("notify_key")
        settings["notify_key"] = ""
        settings["has_notify_key"] = bool(str(raw_key or "").strip())
    if "notify_url" in settings:
        raw_url = settings.get("notify_url")
        settings["notify_url"] = ""
        settings["has_notify_url"] = bool(str(raw_url or "").strip())
    return settings


def routes_system(
    store: Store, manager: MonitorManager
) -> dict[tuple[str, str], Handler]:
    def health(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "version": __version__,
                "accounts": len(store.list_accounts()),
            },
        )

    def healthz(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(HTTPStatus.OK, {"ok": True, "version": __version__})

    def network_interfaces(_: dict[str, Any], h: ApiHandler) -> None:
        """本机网卡与 IPv4，供账号绑定下拉选（多网卡多拨）。"""
        items = []
        for name, address in access.local_ipv4_addresses():
            try:
                bind_mod.resolve(address)
            except bind_mod.BindError:
                # 回环 / 链路本地这类地址绑上去也出不去，不列进下拉。
                continue
            items.append({"name": name, "address": address})
        h._send(HTTPStatus.OK, {"ok": True, "interfaces": items})

    def settings_update(ctx: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        # 先整批校验再落库：一条坏值不该让前面几条写进去、后面几条没写。
        checked = {str(key): _coerce_setting(str(key), value)
                   for key, value in payload.items()}
        # 审查 review8 cli-api-1：notify_url 只在生效渠道是 generic（或缺省沿用
        # 库中值）时才要求 http(s) 地址；Bark/钉钉等渠道不用它，库里残留的旧坏值
        # 不该让整次保存被 400 卡死。
        channel = str(
            checked.get("notify_channel", store.get_setting("notify_channel", "generic"))
            or ""
        ).strip().lower() or "generic"
        if channel not in notify_mod.CHANNELS:
            # 与 Notifier.from_store 同口径：未知渠道名按 generic 处理。
            channel = "generic"
        # 审查 review9 cli-api-2：按「生效 URL」校验——只切 notify_channel=generic
        # 而请求不带 notify_url 时，库中残留的坏 notify_url 会成为生效配置，必须
        # 同样拦下；非 generic 渠道仍不因历史坏值拒保存（保留 review8 修复）。
        # 审查 review10 security-surface-2：本次请求提交的 notify_url 必须合法
        # （明文或能解开的回写密文）；请求没带 notify_url 时，库中解不开的存量
        # 密文经 _plain_setting_text 视为空、不再连带拒掉其它设置的保存，而旧版
        # 明文坏值仍按生效 URL 拦下（保留 review9 cli-api-2）。
        if channel == "generic":
            if "notify_url" in checked:
                submitted = str(checked["notify_url"] or "").strip()
                if submitted.startswith(_SECRET_PREFIXES):
                    # 客户端回写的真密文：解出明文再校验；解不开的伪密文按明文
                    # 口径交给 is_http_url 判非法（与落库封装分支一致）。
                    effective_notify_url = (
                        crypto_mod.deobfuscate(submitted).strip() or submitted
                    )
                else:
                    effective_notify_url = submitted
            else:
                effective_notify_url = _plain_setting_text(
                    store.get_setting("notify_url", "")
                )
            if effective_notify_url and not notify_mod.is_http_url(
                effective_notify_url
            ):
                raise ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "notify_url 需要 http:// 或 https:// 开头的完整地址（留空表示清除）",
                )
        # 审查 review9 security-surface-2：去掉了「前缀嗅探」——先 deobfuscate
        # 验真，只有真能解出非空明文的才按密文原样存（兼容客户端回写），否则
        # 一律按明文封装。gotify 主机名以 v2. 开头的 key（v2.example.com/token）
        # 不再被误当密文原样落库、读取端也能正常还原。
        if "notify_key" in checked:
            notify_key_value = str(checked["notify_key"] or "").strip()
            if not notify_key_value:
                checked["notify_key"] = ""
            elif notify_key_value.startswith(_SECRET_PREFIXES) and (
                crypto_mod.deobfuscate(notify_key_value).strip()
            ):
                checked["notify_key"] = notify_key_value
            else:
                checked["notify_key"] = crypto_mod.obfuscate(notify_key_value)
        # 审查 review9 security-core-1：notify_url 里常内嵌 bearer 凭据（钉钉/企微
        # access_token、Telegram bot token、ServerChan SendKey），与 notify_key
        # 同口径落库前封装；空串表示清除，已是真密文的回写值验真后原样存。
        if "notify_url" in checked:
            notify_url_raw = str(checked["notify_url"] or "").strip()
            if not notify_url_raw:
                checked["notify_url"] = ""
            elif notify_url_raw.startswith(_SECRET_PREFIXES) and (
                crypto_mod.deobfuscate(notify_url_raw).strip()
            ):
                checked["notify_url"] = notify_url_raw
            else:
                checked["notify_url"] = crypto_mod.obfuscate(notify_url_raw)
        for key, value in checked.items():
            store.set_setting(key, value)
        monitor = manager.monitor
        if monitor is not None:
            # 审查 cli-api-4：PUT /api/settings 以前只落库不热更新已构造的 Monitor，
            # GET /api/monitor 仍报旧值、_next_delay / headless 也继续按旧值跑。
            # 这里与 POST /api/monitor/start 同口径同步到运行中的实例。
            if "interval" in checked:
                from .monitor import Monitor

                previous_interval = monitor.interval
                monitor.interval = Monitor._clamp(int(checked["interval"]))
                wake = getattr(monitor, "_wake", None)
                if monitor.interval != previous_interval and wake is not None:
                    # 审查 storage-config-2：热更新缩短/改变间隔后立刻叫醒可能正睡在
                    # 旧间隔（最长 3600 秒）上的监控线程，不然新间隔要等旧等待睡满。
                    wake.set()
            if "headless" in checked:
                monitor.headless = bool(checked["headless"])
        stealth.configure_from_store(store)
        h._send(HTTPStatus.OK, {"ok": True, "settings": _public_settings(store)})

    def settings_get(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(HTTPStatus.OK, {"ok": True, "settings": _public_settings(store)})

    def bootstart_status(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(HTTPStatus.OK, {"ok": True, **bootstart.status().as_dict()})

    def validate_bootstart_request(h: ApiHandler) -> None:
        # Rejected requests may have unread bodies; do not reuse that connection.
        if (
            h.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            h.close_connection = True
            raise ApiError(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "自启动操作要求 application/json"
            )

    def bootstart_install(ctx: dict[str, Any], h: ApiHandler) -> None:
        validate_bootstart_request(h)
        payload = h._read_body()
        address = h.server.server_address
        if not isinstance(address, tuple):
            raise ApiError(
                HTTPStatus.INTERNAL_SERVER_ERROR, "服务监听地址不是 TCP 地址"
            )
        host = payload.get("host", address[0])
        raw_port = payload.get("port", address[1])
        # mode / password 都定死取值范围。密码只在这一次请求里存在：不存库、不进事件日志、
        # 不进响应，交给 bootstart 之后就没人再持有它。
        mode = payload.get("mode", "auto")
        if mode not in ("auto", "task"):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"不支持的模式：{mode}")
        password = payload.get("password", "")
        if not isinstance(password, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, "password 必须为字符串")
        if mode == "task" and bootstart.platform_name() != "windows":
            # install() 也会拒绝，但那会走成 500——请求本身就不对，该是 400。
            raise ApiError(HTTPStatus.BAD_REQUEST, "计划任务模式只支持 Windows")
        if password:
            # 审查 review8 security-core-1：门禁从「mode == "task" 且带密码」改到
            # 所有模式——bootstart.install 的 auto 重注册分支也会把密码交给
            # register_task，而 auto 模式本身用不到密码。非 task 模式携带非空密码
            # 一律 400，不给它绕过传输门禁的载体。
            if mode != "task":
                raise ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "只有计划任务模式（mode=task）可以携带密码；auto 模式不接受密码",
                )
            # 计划任务模式会把 Windows 登录密码交给系统注册计划任务；明文 HTTP 上
            # 传输等于把它暴露给同网段抓包。只接受 HTTPS（TLS 直连或反代声明）或
            # 本机回环来源，其余按 400 拒绝（审查 P2 复核补充）。
            client = getattr(h, "client_address", None)
            client_ip = client[0] if isinstance(client, tuple) and client else ""
            try:
                is_loopback = bool(client_ip) and ipaddress.ip_address(client_ip).is_loopback
            except ValueError:
                is_loopback = False
            if not h._is_https() and not is_loopback:
                raise ApiError(
                    HTTPStatus.BAD_REQUEST,
                    "计划任务模式携带密码只接受 HTTPS 或本机回环访问；"
                    "请启用 --tls，或在本机用 127.0.0.1 / localhost 操作",
                )
        try:
            if (
                not isinstance(host, str)
                or isinstance(raw_port, bool)
                or not isinstance(raw_port, (int, str))
            ):
                raise ValueError("host 必须为字符串，port 必须为整数")
            port = int(raw_port)
            bootstart.launch_args(host, port)
        except (ValueError, TypeError, OverflowError) as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"启动参数无效：{exc}") from exc
        result = bootstart.install(host=host, port=port, mode=mode, password=password)
        # 事件里只写结果与载体，绝不写请求内容——密码就在那个 body 里。
        store.add_event(
            f"开机自启动安装请求（{mode}）-> {'成功' if result.installed else '未生效'}：{result.detail}",
            level="info" if result.installed else "warning",
            stage="server",
        )
        h._send(
            HTTPStatus.OK if result.success else HTTPStatus.INTERNAL_SERVER_ERROR,
            {
                "ok": result.success,
                "error": "" if result.success else result.detail,
                **result.as_dict(),
            },
        )

    def bootstart_uninstall(_: dict[str, Any], h: ApiHandler) -> None:
        validate_bootstart_request(h)
        h._read_body()
        result = bootstart.uninstall()
        store.add_event(
            f"开机自启动卸载请求：{result.detail}",
            level="info" if result.success else "warning",
            stage="server",
        )
        h._send(
            HTTPStatus.OK if result.success else HTTPStatus.INTERNAL_SERVER_ERROR,
            {
                "ok": result.success,
                "error": "" if result.success else result.detail,
                **result.as_dict(),
            },
        )

    def power_info(_: dict[str, Any], h: ApiHandler) -> None:
        """远程开机需要的信息：网卡 MAC、唤醒命令与硬件路线说明（只读）。"""
        from . import power as power_mod

        # 用 Host 头定定向广播：它就是手机实际访问的那个地址，所以「属于哪个
        # 子网」不用猜。绑回环时 Host 是 127.0.0.1，算不出子网，退回全局广播。
        host = _host_without_port(h.headers.get("Host", ""))
        h._send(HTTPStatus.OK, {"ok": True, **power_mod.wake_info(host=host)})

    def power_action(ctx: dict[str, Any], h: ApiHandler) -> None:
        """远程关机 / 重启：手机控制台上的一键操作，必须显式确认。"""
        from . import power as power_mod

        action = str((ctx.get("params") or {}).get("action", "")).lower()
        if action not in ("off", "reboot"):
            raise ApiError(HTTPStatus.NOT_FOUND, f"不支持的电源操作：{action}")
        payload = h._read_body()
        if not _confirm_ok(payload):
            raise ApiError(
                HTTPStatus.BAD_REQUEST, "关机/重启需要显式确认（confirm=true）"
            )
        try:
            command = power_mod.shutdown() if action == "off" else power_mod.reboot()
        except power_mod.PowerError as exc:
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, f"执行失败：{exc}") from exc
        label = "关机" if action == "off" else "重启"
        store.add_event(
            f"收到远程{label}指令：{command}", level="warning", stage="power"
        )
        _notify_event(store, "power", f"🔌 收到远程{label}指令：{command}")
        h._send(HTTPStatus.OK, {"ok": True, "action": action, "command": command})

    def doctor_power(_: dict[str, Any], h: ApiHandler) -> None:
        """电源体检（只读）：远程开关机前置条件逐项结论。"""
        from . import powerprep as powerprep_mod

        items = powerprep_mod.run(fix=False)
        h._send(HTTPStatus.OK, {"ok": True, "items": [i.as_dict() for i in items]})

    def doctor_power_fix(_: dict[str, Any], h: ApiHandler) -> None:
        """批量修复可自动化的项；与电源动作一样要求 confirm，走同源 + 会话保护。"""
        from . import powerprep as powerprep_mod

        payload = h._read_body()
        if not _confirm_ok(payload):
            raise ApiError(
                HTTPStatus.BAD_REQUEST, "修复系统设置需要显式确认（confirm=true）"
            )
        items = powerprep_mod.run(fix=True)
        store.add_event("电源体检执行了自动修复", level="warning", stage="power")
        h._send(HTTPStatus.OK, {"ok": True, "items": [i.as_dict() for i in items]})

    def notify_channels(_: dict[str, Any], h: ApiHandler) -> None:
        """可选通知渠道（供前端下拉框）。"""
        from .notify import CHANNELS

        h._send(HTTPStatus.OK, {"ok": True, "channels": CHANNELS})

    def notify_test(_: dict[str, Any], h: ApiHandler) -> None:
        """按当前配置发一条测试通知，用于确认链路能通。"""
        from .notify import Notifier, send_test

        notifier = Notifier.from_store(store)
        if not notifier.enabled:
            raise ApiError(
                HTTPStatus.BAD_REQUEST, "未配置通知渠道（先选渠道并填 key / URL）"
            )
        if not send_test(notifier):
            raise ApiError(HTTPStatus.BAD_GATEWAY, "测试通知发送失败，请检查 key/URL")
        h._send(HTTPStatus.OK, {"ok": True})

    return {
        ("GET", "/api/health"): health,
        ("GET", "/healthz"): healthz,
        ("GET", "/api/network/interfaces"): network_interfaces,
        ("GET", "/api/settings"): settings_get,
        ("PUT", "/api/settings"): settings_update,
        ("GET", "/api/bootstart"): bootstart_status,
        ("POST", "/api/bootstart/install"): bootstart_install,
        ("POST", "/api/bootstart/uninstall"): bootstart_uninstall,
        ("POST", "/api/power/{action}"): power_action,
        ("GET", "/api/power/info"): power_info,
        ("GET", "/api/doctor/power"): doctor_power,
        ("POST", "/api/doctor/power/fix"): doctor_power_fix,
        ("GET", "/api/notify/channels"): notify_channels,
        ("POST", "/api/notify/test"): notify_test,
    }


def routes_wake(store: Store) -> dict[tuple[str, str], Handler]:
    """唤醒计划与设备清单：远程开机的一半（WOL 是二层广播，只对局域网有效）。"""

    def _mac_valid(mac: str) -> bool:
        from . import power

        try:
            power.magic_packet(mac)
            return True
        except power.PowerError:
            return False

    def _plan_from_payload(payload: dict[str, Any]) -> WakePlan:
        # 审查 cli-api-5：显式 JSON null 按缺省处理，str(None) 会变成字面量 "None"。
        # 审查 cli-api-13：字符串字段只接受字符串；port 只接受整数（bool/float 拒绝）。
        def plan_text(key: str) -> str:
            value = payload.get(key)
            if value is None:
                return ""
            if not isinstance(value, str):
                raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 必须是字符串")
            return value.strip()

        name = plan_text("name")
        mac = plan_text("mac")
        schedule = plan_text("schedule")
        if not name or not mac or not schedule:
            raise ApiError(HTTPStatus.BAD_REQUEST, "唤醒计划需要 name / mac / schedule")
        if not _mac_valid(mac):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"MAC 地址格式不对：{mac}")
        from . import wakeplan

        if wakeplan.parse_schedule(schedule) is None:
            raise ApiError(
                HTTPStatus.BAD_REQUEST,
                f"时间表格式不对：{schedule}（形如 07:30 或 mon-fri 07:30）",
            )
        broadcast = plan_text("broadcast") or "255.255.255.255"
        try:
            ipaddress.IPv4Address(broadcast)
        except ValueError:
            raise ApiError(
                HTTPStatus.BAD_REQUEST, f"广播地址格式不对：{broadcast}"
            ) from None
        raw_port = payload.get("port", 9)
        if raw_port is None:
            raw_port = 9
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise ApiError(HTTPStatus.BAD_REQUEST, "port 必须是整数")
        port = raw_port
        if not 1 <= port <= 65535:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"port 超出 1-65535：{port}")
        return WakePlan(
            name=name,
            mac=mac,
            broadcast=broadcast,
            port=port,
            schedule=schedule,
            enabled=_bool_field(payload, "enabled", True),
        )

    def _path_id(ctx: dict[str, Any], label: str) -> int:
        raw = (ctx.get("params") or {}).get("id")
        if raw is None:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"缺少{label} ID")
        try:
            return sqlite_row_id(raw, field=label)
        except ValueError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"{label} ID 非法：{raw}") from exc

    # ---------- 唤醒计划 ----------
    def list_wake_plans(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(
            HTTPStatus.OK,
            {"ok": True, "plans": [p.public() for p in store.list_wake_plans()]},
        )

    def create_wake_plan(_: dict[str, Any], h: ApiHandler) -> None:
        plan = _plan_from_payload(h._read_body())
        new_id = store.add_wake_plan(plan)
        plan.id = new_id
        store.add_event(
            f"新增唤醒计划 {plan.name}（{plan.schedule}）", level="info", stage="wake"
        )
        h._send(HTTPStatus.CREATED, {"ok": True, "id": new_id, "plan": plan.public()})

    def delete_wake_plan(ctx: dict[str, Any], h: ApiHandler) -> None:
        plan_id = _path_id(ctx, "计划")
        if not store.delete_wake_plan(plan_id):
            raise ApiError(HTTPStatus.NOT_FOUND, f"计划 {plan_id} 不存在")
        store.add_event(f"删除唤醒计划 #{plan_id}", level="warning", stage="wake")
        h._send(HTTPStatus.OK, {"ok": True})

    # ---------- 设备清单 ----------
    def _device_from_payload(payload: dict[str, Any]) -> Device:
        # 审查 cli-api-5：显式 JSON null 按缺省处理，避免 str(None) 变成 "None"。
        # 审查 cli-api-13：name/mac/note 只接受字符串（数字不再被 str() 成 '5'）。
        def device_text(key: str) -> str:
            value = payload.get(key)
            if value is None:
                return ""
            if not isinstance(value, str):
                raise ApiError(HTTPStatus.BAD_REQUEST, f"{key} 必须是字符串")
            return value.strip()

        name = device_text("name")
        mac = device_text("mac")
        if not name or not mac:
            raise ApiError(HTTPStatus.BAD_REQUEST, "设备需要 name / mac")
        if not _mac_valid(mac):
            raise ApiError(HTTPStatus.BAD_REQUEST, f"MAC 地址格式不对：{mac}")
        return Device(name=name, mac=mac, note=device_text("note"))

    def list_devices(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(
            HTTPStatus.OK,
            {"ok": True, "devices": [d.public() for d in store.list_devices()]},
        )

    def create_device(_: dict[str, Any], h: ApiHandler) -> None:
        device = _device_from_payload(h._read_body())
        new_id = store.add_device(device)
        device.id = new_id
        store.add_event(
            f"新增唤醒设备 {device.name}（{device.mac}）", level="info", stage="wake"
        )
        h._send(HTTPStatus.CREATED, {"ok": True, "id": new_id, "device": device.public()})

    def delete_device(ctx: dict[str, Any], h: ApiHandler) -> None:
        device_id = _path_id(ctx, "设备")
        if not store.delete_device(device_id):
            raise ApiError(HTTPStatus.NOT_FOUND, f"设备 {device_id} 不存在")
        store.add_event(f"删除唤醒设备 #{device_id}", level="warning", stage="wake")
        h._send(HTTPStatus.OK, {"ok": True})

    def wake_device(ctx: dict[str, Any], h: ApiHandler) -> None:
        from . import power

        device_id = _path_id(ctx, "设备")
        device = next((d for d in store.list_devices() if d.id == device_id), None)
        if device is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"设备 {device_id} 不存在")
        try:
            target = power.wake(device.mac)
        except power.PowerError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, f"发送失败：{exc}") from exc
        store.add_event(
            f"一键唤醒 {device.name}（{device.mac}）", level="info", stage="wake"
        )
        h._send(HTTPStatus.OK, {"ok": True, "mac": device.mac, "target": target})

    return {
        ("GET", "/api/wake-plans"): list_wake_plans,
        ("POST", "/api/wake-plans"): create_wake_plan,
        ("DELETE", "/api/wake-plans/{id}"): delete_wake_plan,
        ("GET", "/api/devices"): list_devices,
        ("POST", "/api/devices"): create_device,
        ("DELETE", "/api/devices/{id}"): delete_device,
        ("POST", "/api/devices/{id}/wake"): wake_device,
    }


_PAIR_GLOBAL_FAILURES: list[float] = []
# 审查 security-core-6：全局 5 分钟窗口失败总预算。没有它时，轮换来源地址
# （IPv4 多地址或 IPv6 /64 内自行配置地址）每换一个新地址就又能失败 2 次并写 2 条
# 事件，配对码尝试上限从「每源 3 次」变成不限。30 次/5 分钟足够正常输错重试，
# 对 30 位熵的 6 位码仍是不现实的猜解量。
_PAIR_GLOBAL_MAX = 30
# 来源表容量上限（审查 security-core-6）：超限按最旧尝试时间淘汰，不被地址轮换撑爆。
_PAIR_MAX_SOURCES = 1024
_PAIR_SOURCE_WINDOW = 300.0
_PAIR_SOURCE_LOCK = threading.Lock()


class _PairFailureTable(dict):
    """来源 → 失败时间戳的字典；clear() 同步清空全局预算。

    既有测试/运维代码只调用 `_PAIR_SOURCE_FAILURES.clear()` 复位来源限速表，
    子类让全局预算跟着复位，避免测试之间互相串味。
    """

    def clear(self) -> None:
        super().clear()
        _PAIR_GLOBAL_FAILURES.clear()


_PAIR_SOURCE_FAILURES: dict[str, list[float]] = _PairFailureTable()


def _pair_source_key(address: Any) -> str:
    """把来源地址归一为限速键（审查 security-core-6）：IPv6 按 /64 前缀聚合。

    同网段 IPv6 /64 内的地址可由客户端自行配置/轮换，按完整地址记键等于每个地址
    都是新来源；按 network 聚合后同一段共享 3 次上限。IPv4（含 IPv4 映射的 IPv6）
    原样记。
    """
    raw = str(address[0]) if address else "?"
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return raw or "?"
    if isinstance(addr, ipaddress.IPv6Address):
        mapped = addr.ipv4_mapped
        if mapped is not None:
            return str(mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def _pair_source_failed(address: Any) -> bool:
    """按来源 + 全局预算记一次「码不存在」的尝试，返回是否已达上限。

    不存在的配对码在 pair_codes 里没有行可加计数，只能记在内存里。窗口取配对码的
    TTL（5 分钟）：猜解本来就只能在这个窗口内完成，重启后清零可以接受。

    审查 security-core-6：来源键按 IPv6 /64 聚合；另有 5 分钟全局失败总预算，
    超限后对所有新来源也回 True（调用方回 429 且不写 events）；来源表满时淘汰
    最旧来源，内存有界。
    """
    from . import pair as pair_mod

    source = _pair_source_key(address)
    now = time.monotonic()
    cutoff = now - _PAIR_SOURCE_WINDOW
    with _PAIR_SOURCE_LOCK:
        for key in [
            k
            for k, hits in _PAIR_SOURCE_FAILURES.items()
            if not any(t > cutoff for t in hits)
        ]:
            del _PAIR_SOURCE_FAILURES[key]
        _PAIR_GLOBAL_FAILURES[:] = [t for t in _PAIR_GLOBAL_FAILURES if t > cutoff]
        # 全局预算先判：轮换来源地址也绕不过 5 分钟内的总尝试上限。
        if len(_PAIR_GLOBAL_FAILURES) >= _PAIR_GLOBAL_MAX:
            return True
        hits = _PAIR_SOURCE_FAILURES.get(source)
        if hits is None:
            if len(_PAIR_SOURCE_FAILURES) >= _PAIR_MAX_SOURCES:
                oldest = min(
                    _PAIR_SOURCE_FAILURES,
                    key=lambda k: min(_PAIR_SOURCE_FAILURES[k]),
                )
                _PAIR_SOURCE_FAILURES.pop(oldest, None)
            hits = []
            _PAIR_SOURCE_FAILURES[source] = hits
        # 已经锁定的来源不再往列表里追加：窗口是 5 分钟，不设上限的话一个来源
        # 能在这段时间里把列表撑到任意长度，猜码变成一条内存耗尽的路子。
        # 旧时间戳仍会在下一次调用时被上面的清理循环淘汰。
        if len(hits) >= pair_mod.MAX_FAILURES:
            return True
        hits.append(now)
        _PAIR_GLOBAL_FAILURES.append(now)
        return len(hits) >= pair_mod.MAX_FAILURES


def routes_pair(
    store: Store, auth: ApiAuth | None
) -> dict[tuple[str, str], Handler]:
    """扫码配对：生成一次性配对码，手机凭码换正式会话（不必手抄令牌）。"""

    def generate(_: dict[str, Any], h: ApiHandler) -> None:
        from datetime import datetime, timedelta

        from . import pair as pair_mod

        store.purge_pair_codes()  # 顺手清过期码，避免表无限增长
        code = pair_mod.generate_code()
        expires_at = (
            datetime.now() + timedelta(seconds=pair_mod.PAIR_TTL_SECONDS)
        ).strftime("%Y-%m-%d %H:%M:%S")
        store.add_pair_code(pair_mod.code_hash(code), expires_at)
        # TLS/反代 HTTPS 下链接必须是 https（否则手机把明文打到 TLS 端口永远
        # 连不上）；Host 头也只接受回环/局域网 IP/本机主机名（审查 P2-4）。
        scheme = "https" if h._is_https() else "http"
        host = _pair_public_host(h)
        url = f"{scheme}://{host}/#pair={code}"
        store.add_event("生成了一个扫码配对码", level="info", stage="pair")
        h._send(
            HTTPStatus.OK,
            {"ok": True, "code": code, "url": url, "expires_at": expires_at},
        )

    def claim(_: dict[str, Any], h: ApiHandler) -> None:
        from datetime import datetime

        from . import pair as pair_mod

        payload = h._read_body()
        # 审查 security-core-2：孤立代理项会让 code_hash 的 encode("utf-8") 抛
        # UnicodeEncodeError（500 + 写事件），先做 UTF-8 安全化。
        code = _utf8_safe_text(payload.get("code", "")).strip().upper()
        if not code:
            raise ApiError(HTTPStatus.BAD_REQUEST, "缺少配对码")
        chash = pair_mod.code_hash(code)
        record = store.get_pair_code(chash)
        if record is None:
            # 猜一个不存在的码原本不计数，「失败锁定」就只在过期码上生效，
            # 而这正是暴力猜解会走的那条路。先判锁定再记事件：已锁定的来源
            # 继续重试不该再往 events 表里写（审查 P2：未认证客户端可刷大表）。
            if _pair_source_failed(h.client_address):
                raise ApiError(
                    HTTPStatus.TOO_MANY_REQUESTS, "尝试次数过多，请稍后再试"
                )
            store.add_event("配对失败：无效配对码", level="warning", stage="pair")
            raise ApiError(HTTPStatus.UNAUTHORIZED, "配对码无效或已过期")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if record["expires_at"] < now:
            # 审查 security-core-3：已用/过期/已锁定同样算失败尝试，统一先过
            # 来源限速——否则持有已用或已过期码的人可继续无限刷 events（已用
            # 记录到过期才 purge，过期记录更可能长期留在库里）。
            if _pair_source_failed(h.client_address):
                raise ApiError(
                    HTTPStatus.TOO_MANY_REQUESTS, "尝试次数过多，请稍后再试"
                )
            store.record_pair_failure(chash)
            store.add_event("配对失败：配对码已过期", level="warning", stage="pair")
            raise ApiError(HTTPStatus.UNAUTHORIZED, "配对码已过期")
        if record["used_at"]:
            if _pair_source_failed(h.client_address):
                raise ApiError(
                    HTTPStatus.TOO_MANY_REQUESTS, "尝试次数过多，请稍后再试"
                )
            store.add_event("配对失败：配对码已被使用", level="warning", stage="pair")
            raise ApiError(HTTPStatus.UNAUTHORIZED, "配对码已被使用")
        if record["failures"] >= pair_mod.MAX_FAILURES:
            if _pair_source_failed(h.client_address):
                raise ApiError(
                    HTTPStatus.TOO_MANY_REQUESTS, "尝试次数过多，请稍后再试"
                )
            store.add_event(
                "配对失败：尝试次数过多已锁定", level="warning", stage="pair"
            )
            raise ApiError(
                HTTPStatus.TOO_MANY_REQUESTS, "尝试次数过多，请重新生成配对码"
            )
        user_agent = h.headers.get("User-Agent", "")
        if not store.mark_pair_code_used(chash, user_agent):
            # 上面的 used_at 检查到这一步之间，码可能已被另一个并发请求领走。
            if _pair_source_failed(h.client_address):
                raise ApiError(
                    HTTPStatus.TOO_MANY_REQUESTS, "尝试次数过多，请稍后再试"
                )
            store.add_event("配对失败：配对码已被使用", level="warning", stage="pair")
            raise ApiError(HTTPStatus.UNAUTHORIZED, "配对码已被使用")
        store.add_event("扫码配对成功", level="info", stage="pair")
        _notify_event(store, "pair", "📱 有设备通过配对码登录了控制台")
        if auth is not None:
            session = auth.issue_session()
            h._send(
                HTTPStatus.OK,
                {"ok": True, "authenticated": True},
                extra_headers={"Set-Cookie": auth.set_cookie(session, secure=h._is_https())},
            )
        else:
            h._send(HTTPStatus.OK, {"ok": True})

    return {
        ("POST", "/api/pair"): generate,
        ("POST", "/api/pair/claim"): claim,
    }


def routes_auth(auth: ApiAuth | None) -> dict[tuple[str, str], Handler]:
    """认证入口公开，业务 API 由分发层统一保护。"""

    def status(_: dict[str, Any], h: ApiHandler) -> None:
        required = bool(getattr(h, "auth_required", False))
        authenticated = (
            bool(auth and auth.authenticated(h.headers)) if required else True
        )
        h._send(
            HTTPStatus.OK,
            {"ok": True, "required": required, "authenticated": authenticated},
        )

    def login(_: dict[str, Any], h: ApiHandler) -> None:
        if auth is None:
            h._send(
                HTTPStatus.OK, {"ok": True, "required": False, "authenticated": True}
            )
            return
        payload = h._read_body()
        # 审查 security-core-2：token 里的孤立代理项会让 check_token 的
        # encode("utf-8") 抛 UnicodeEncodeError（500）；先做 UTF-8 安全化。
        token = _utf8_safe_text(payload.get("token", ""))
        session = auth.login(token)
        if session is None:
            h._send(
                HTTPStatus.UNAUTHORIZED,
                {"ok": False, "error": "控制台令牌不正确"},
                extra_headers={"WWW-Authenticate": "Bearer"},
            )
            return
        h._send(
            HTTPStatus.OK,
            {"ok": True, "required": True, "authenticated": True},
            extra_headers={"Set-Cookie": auth.set_cookie(session, secure=h._is_https())},
        )

    def logout(_: dict[str, Any], h: ApiHandler) -> None:
        if auth is not None:
            auth.logout(h.headers)
        h._send(
            HTTPStatus.OK,
            {"ok": True},
            extra_headers={"Set-Cookie": ApiAuth.clear_cookie(secure=h._is_https())},
        )

    return {
        ("GET", "/api/auth/status"): status,
        ("POST", "/api/auth/login"): login,
        ("POST", "/api/auth/logout"): logout,
    }


def routes_ddns(store: Store) -> dict[tuple[str, str], Handler]:
    """DDNS 状态与手动更新；配置走 CLI（令牌不进浏览器表单）。"""

    def status_(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(HTTPStatus.OK, {"ok": True, "ddns": ddns_mod.status(store)})

    def update_(_: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        dry_run = _bool_field(payload, "dry_run")
        if not dry_run and not _confirm_ok(payload):
            raise ApiError(
                HTTPStatus.BAD_REQUEST, "更新 DNS 记录需要显式确认（confirm=true）"
            )
        try:
            result = ddns_mod.update(
                store, dry_run=dry_run, force=_bool_field(payload, "force")
            )
        except ddns_mod.DdnsError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, str(exc)) from exc
        # 多域名时可能部分失败：HTTP 仍 200（请求已处理），ok 反映逐域结果。
        h._send(HTTPStatus.OK, {"ok": bool(result.get("ok", True)), "result": result})

    return {
        ("GET", "/api/ddns"): status_,
        ("POST", "/api/ddns/update"): update_,
    }


def routes_failover(store: Store) -> dict[tuple[str, str], Handler]:
    """双网卡主备：状态、切换、恢复（切换需要管理员）。"""

    def _handle_error(exc: failover_mod.FailoverError) -> None:
        raise ApiError(
            HTTPStatus.FORBIDDEN if exc.needs_admin else HTTPStatus.BAD_REQUEST,
            str(exc),
        )

    def status_(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        target = (query.get("target") or [failover_mod.DEFAULT_PROBE_TARGET])[0]
        try:
            report = failover_mod.status(
                probe=(query.get("probe") or ["0"])[0] not in ("0", "false", "no"),
                target=target,
                include_virtual=(query.get("all") or ["0"])[0] not in ("0", "false", "no"),
            )
        except failover_mod.FailoverError as exc:
            # 审查 review6 cli-api-5：越界/非法 target 应回 400（与 switch_ 同口径），
            # 不再被通用 500 兜底。
            _handle_error(exc)
        h._send(HTTPStatus.OK, {"ok": True, "failover": report})

    def switch_(ctx: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        dry_run = _bool_field(payload, "dry_run")
        if not _confirm_ok(payload) and not dry_run:
            raise ApiError(HTTPStatus.BAD_REQUEST, "切换默认出口需要 confirm=true")
        # 审查 review8 cli-api-9：target / primary / backup / adapter 只收字符串，
        # 数字/数组一律 400（旧实现 str() 强转后继续去匹配网卡，回 404 而非 400）。
        target_spec = _strict_text_field(payload, "target") or failover_mod.DEFAULT_PROBE_TARGET
        include_virtual = _bool_field(payload, "all")
        try:
            if _bool_field(payload, "auto"):
                chosen, reason = failover_mod.select(
                    _strict_text_field(payload, "primary"),
                    _strict_text_field(payload, "backup"),
                    target=target_spec,
                    include_virtual=include_virtual,
                )
            else:
                wanted = _strict_text_field(payload, "adapter").strip()
                # 审查 review9 cli-api-5：缺 adapter / 空白 / null 是缺必填参数，
                # 回 400 与「没有匹配的出口网卡」404 区分开（与 wifi/connect 同口径）。
                if not wanted:
                    raise ApiError(
                        HTTPStatus.BAD_REQUEST, "缺少 adapter（网卡名称或本机 IPv4）"
                    )
                items = failover_mod.adapters(include_virtual=True)
                chosen = next(
                    (item for item in items if item.name == wanted or item.ip == wanted),
                    None,
                ) or next(
                    (item for item in items if wanted and wanted.lower() in item.name.lower()),
                    None,
                )
                reason = f"指定 {wanted}"
            if chosen is None:
                raise ApiError(HTTPStatus.NOT_FOUND, "没有匹配的出口网卡")
            result = failover_mod.switch_to(
                chosen,
                store,
                dry_run=dry_run,
                include_virtual=include_virtual,
            )
        except failover_mod.FailoverError as exc:
            _handle_error(exc)
        result["reason"] = reason
        h._send(HTTPStatus.OK, {"ok": True, "result": result})

    def restore_(ctx: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        dry_run = _bool_field(payload, "dry_run")
        if not _confirm_ok(payload) and not dry_run:
            raise ApiError(HTTPStatus.BAD_REQUEST, "恢复度量需要 confirm=true")
        try:
            result = failover_mod.restore(store, dry_run=dry_run)
        except failover_mod.FailoverError as exc:
            _handle_error(exc)
        h._send(HTTPStatus.OK, {"ok": True, "result": result})

    return {
        ("GET", "/api/failover"): status_,
        ("POST", "/api/failover/switch"): switch_,
        ("POST", "/api/failover/restore"): restore_,
    }


def routes_wifi() -> dict[tuple[str, str], Handler]:
    """无线 AP 扫描与按信号连接（Windows netsh；其它平台返回空/不支持）。"""

    def scan(_: dict[str, Any], h: ApiHandler) -> None:
        aps = wifi_mod.scan()
        ranked = wifi_mod.rank_aps(aps, [])
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "current_ssid": wifi_mod.current_ssid(),
                "saved_profiles": wifi_mod.saved_profiles(),
                "access_points": [ap.as_dict() for ap in ranked],
            },
        )

    def connect(ctx: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        # 审查 review8 cli-api-9：ssid / patterns 只收字符串类型——旧实现 str() 强转
        # 会把数字 123 当 SSID「123」去连、把 [1] 当规则「1」匹配。
        ssid = _strict_text_field(payload, "ssid").strip()
        patterns = _strict_string_list_field(payload, "patterns")
        if ssid:
            wanted = [ssid]
        elif patterns:
            wanted = [item.strip() for item in patterns if item.strip()]
            if not wanted:
                # 审查 cli-api-10：全空白 patterns 不能伪装成「未配置规则，跳过」的成功。
                raise ApiError(HTTPStatus.BAD_REQUEST, "ssid 或 patterns 不能为空")
        else:
            raise ApiError(HTTPStatus.BAD_REQUEST, "需要 ssid 或 patterns")
        check = wifi_mod.connect_best(wanted)
        h._send(
            HTTPStatus.OK,
            {"ok": check.ok, "detail": check.detail, "ssid": check.ssid},
        )

    return {
        ("GET", "/api/wifi/scan"): scan,
        ("POST", "/api/wifi/connect"): connect,
    }


def routes_quality(
    store: Store, manager: MonitorManager
) -> dict[tuple[str, str], Handler]:
    """网络质量看板与网速体检/调优/测速。"""

    def quality_get(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        limit = int(_clamped_float((query.get("limit") or ["60"])[0], 60, 1, 2000))
        requested_minutes = int(
            _clamped_float((query.get("minutes") or ["60"])[0], 60, 1, 7 * 24 * 60)
        )
        # 审查 P3-23：quality_samples 按条数裁剪（默认保留 2000 条），默认 60 秒
        # 采样下实际只能回溯约 33 小时；minutes 允许到 7 天却不提示，调用方会
        # 误以为拿全了窗口。按「保留条数 × 采样间隔」算真实可回溯窗口，
        # 超出的部分截断并在响应里用 truncated/retention_minutes 明示。
        keep = _monitor_keep_setting(
            store, "max_quality_samples", DEFAULT_MAX_QUALITY_SAMPLES
        )
        interval = max(
            5, _monitor_int_setting(store, "quality_interval", quality.DEFAULT_QUALITY_INTERVAL)
        )
        retention_minutes = max(1, keep * interval // 60)
        minutes = min(requested_minutes, retention_minutes)
        samples = store.list_quality_samples(limit=limit, minutes=minutes)
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "latest": samples[0] if samples else None,
                "samples": samples,
                "summary": quality.summarize(samples),
                "minutes": minutes,
                "requested_minutes": requested_minutes,
                "retention_minutes": retention_minutes,
                "truncated": requested_minutes > minutes,
                "settings": {
                    "quality_enabled": bool(store.get_setting("quality_enabled", True)),
                    "quality_interval": store.get_setting("quality_interval", quality.DEFAULT_QUALITY_INTERVAL),
                    "quality_alert_score": store.get_setting("quality_alert_score", quality.DEFAULT_QUALITY_ALERT_SCORE),
                    "quality_alert_after": store.get_setting("quality_alert_after", quality.DEFAULT_QUALITY_ALERT_AFTER),
                },
            },
        )

    def quality_sample(_: dict[str, Any], h: ApiHandler) -> None:
        h._read_body()
        monitor = manager.ensure(store)
        sample = monitor.sample_quality()
        if sample is None:
            raise ApiError(HTTPStatus.INTERNAL_SERVER_ERROR, "网络质量采样失败")
        if isinstance(sample, dict) and sample.get("skipped"):
            # 审查 monitor-concurrency-2：sample_quality 与后台定时采样共用锁，
            # 被占用时返回 {"ok": True, "skipped": "busy"}。透传给调用方，别把
            # skipped 当样本塞进 sample 字段（前端会读 r.sample.grade 崩掉）。
            h._send(HTTPStatus.OK, {"ok": True, "skipped": sample["skipped"]})
            return
        h._send(HTTPStatus.OK, {"ok": True, "sample": sample})

    def speed_get(_: dict[str, Any], h: ApiHandler) -> None:
        items = [item.as_dict() for item in speedup.diagnose()]
        counts: dict[str, int] = {}
        for item in items:
            counts[item["status"]] = counts.get(item["status"], 0) + 1
        h._send(HTTPStatus.OK, {"ok": True, "items": items, "counts": counts})

    def speed_test(_: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        url = payload.get("url", "")
        if not isinstance(url, str):
            raise ApiError(HTTPStatus.BAD_REQUEST, "url 必须是字符串")
        # 审查 review9 cli-api-1：显式 url 单独留一份——upload 分支只用它（与 CLI
        # `speedtest --upload --url` 一致）；settings.speedtest_url 是下载源，不能
        # 当上传端点。
        explicit_url = url.strip()

        def _check_url(candidate: str) -> None:
            if not candidate:
                return
            # 审查 cli-api-6：畸形 url（如 http://[bad、端口越界）会让 speedup 里的
            # urlsplit/.port 抛 ValueError，落成 500 并写 error 事件；这里先按 400 拒。
            try:
                _ = safe_urlsplit(candidate).port
            except ValueError:
                raise ApiError(HTTPStatus.BAD_REQUEST, "url 不合法") from None

        _check_url(explicit_url)
        # 审查 review8 cli-api-2：payload 未给 url（或空串）时回落 settings 里的
        # speedtest_url（PUT /api/settings 可写、CLI 也读它，README 明确可用）。
        if not explicit_url:
            stored_url = store.get_setting("speedtest_url", "")
            url = stored_url if isinstance(stored_url, str) else ""
        # 审查 cli-api-6：streams 先判类型再夹取——旧实现 int(_clamped_float(...))
        # 把 "8"→8、true→1、8.9→8 静默改写；现在只收 JSON 整数，越界夹到 1–16。
        streams = max(1, min(16, _strict_int_field(payload, "streams", 4)))
        # 审查 review8 cli-api-9：seconds 拒 bool / 字符串 / 非有限值（旧实现
        # float(true)=1.0、float('9')=9.0 静默改写），合法数值仍夹到 1–30 秒。
        seconds = max(1.0, min(30.0, _strict_finite_float(payload, "seconds", 6.0)))
        multi = _bool_field(payload, "multi")
        both_flag = _bool_field(payload, "both")
        upload_flag = _bool_field(payload, "upload")
        # 审查 review9 cli-api-1：回落 settings 的 url 只在下载类分支使用并校验；
        # 纯 upload:true 不吃它（存量坏 speedtest_url 也不该拦下上行测速）。
        if url.strip() and (both_flag or not upload_flag):
            _check_url(url.strip())
        ipv6_flag = _bool_field(payload, "ipv6")
        per_interface_flag = _bool_field(payload, "per_interface")
        bufferbloat_flag = _bool_field(payload, "bufferbloat")
        squeeze_flag = _bool_field(payload, "max")
        bind = _strict_text_field(payload, "bind").strip()
        if both_flag:
            down_urls = [url.strip()] if url.strip() else None
            if multi:
                down = speedup.speedtest_multi(urls=down_urls, streams=streams, seconds=seconds)
            else:
                down = speedup.speedtest_auto(urls=down_urls, streams=streams, seconds=seconds)
            up = speedup.speedtest_upload(streams=streams, seconds=seconds)
            result = {
                "ok": bool(down.get("ok") or up.get("ok")),
                "mbps": down.get("mbps", 0.0),
                "upload_mbps": up.get("mbps", 0.0),
                "download": down,
                "upload": up,
                "both": True,
            }
        elif upload_flag:
            # 上行：POST 灌数据到 __up 端点；显式给了 url 就作为上传端点，
            # 与 CLI `speedtest --upload --url` 的语义对齐（审查 cli-api-8）；
            # 不读 settings.speedtest_url（下载源，审查 review9 cli-api-1）。
            result = speedup.speedtest_upload(
                urls=[explicit_url] if explicit_url else None,
                streams=streams,
                seconds=seconds,
            )
        elif ipv6_flag:
            # 强制走 IPv6：只解析 AAAA 再连
            result = speedup.speedtest_ipv6(
                urls=[url.strip()] if url.strip() else None, streams=streams, seconds=seconds
            )
        elif per_interface_flag:
            result = speedup.speedtest_interfaces(
                urls=[url.strip()] if url.strip() else None, streams=streams, seconds=seconds
            )
        elif bind:
            result = speedup.speedtest_bound(
                bind, urls=[url.strip()] if url.strip() else None, streams=streams, seconds=seconds
            )
        elif bufferbloat_flag:
            # bufferbloat：空载 ping 网关 → 边下载边 ping → 延迟增量分级；
            # bloat_upload:true 时追加一轮上行负载，两方向取更差的一边评级
            bloat_kwargs: dict[str, Any] = {
                "urls": [url.strip()] if url.strip() else None,
                "streams": streams,
                "seconds": seconds,
                "multi": multi,
            }
            if _bool_field(payload, "bloat_upload"):
                bloat_kwargs["upload"] = True
            result = speedup.bufferbloat(**bloat_kwargs)
        elif squeeze_flag:
            # 榨干模式：并发流 4→8→16 逐档加码，直到吞吐不再上涨
            result = speedup.speedtest_squeeze(
                urls=[url.strip()] if url.strip() else None, seconds=seconds, multi=multi
            )
        elif multi:
            # 多源并发聚合：流摊到多个镜像，吞吐相加
            result = speedup.speedtest_multi(
                urls=[url.strip()] if url.strip() else None, streams=streams, seconds=seconds
            )
        elif url.strip():
            result = speedup.speedtest(url=url.strip(), streams=streams, seconds=seconds)
        else:
            # 没给地址用候选列表（Cloudflare 对超大单请求会 403，留给下一个源）
            result = speedup.speedtest_auto(streams=streams, seconds=seconds)
        for record in speedup.speed_records(result):
            try:
                store.add_speed_test(record)
            except Exception:  # 历史写不进去不该影响测速响应
                pass
        if result.get("both"):
            store.add_event(
                f"测速：下行 {result.get('mbps', 0)} Mbps / 上行 {result.get('upload_mbps', 0)} Mbps"
                f"（{streams} 流 × {seconds} 秒）",
                level="info",
                stage="speed",
            )
        elif "interfaces" in result:
            store.add_event(
                f"测速：逐网卡最佳 {result.get('mbps', 0)} Mbps（{len(result.get('interfaces') or [])} 块网卡）",
                level="info",
                stage="speed",
            )
        else:
            store.add_event(
                f"测速：{result.get('mbps', 0)} Mbps（{result.get('streams')} 流 × {result.get('seconds')} 秒）",
                level="info",
                stage="speed",
            )
        h._send(HTTPStatus.OK, {"ok": bool(result.get("ok")), **result})

    def speed_history(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        limit = int(_clamped_float((query.get("limit") or ["50"])[0], 50, 1, 2000))
        h._send(HTTPStatus.OK, {"ok": True, "items": store.list_speed_tests(limit=limit)})

    def speed_history_clear(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(HTTPStatus.OK, {"ok": True, "cleared": store.clear_speed_tests()})

    def egress_get(ctx: dict[str, Any], h: ApiHandler) -> None:
        timeout = _clamped_float((ctx["query"].get("timeout") or ["1.5"])[0], 1.5, 0.5, 5.0)
        h._send(HTTPStatus.OK, {"ok": True, "egress": egress_mod.status(timeout=timeout)})

    def usage_get(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        account_id = _usage_account_id((query.get("account") or [None])[0])
        timeout = _clamped_float((query.get("timeout") or ["6"])[0], 6.0, 1.0, 20.0)
        result = usage_mod.collect_all(store, account_id=account_id, timeout=timeout)
        h._send(
            HTTPStatus.OK,
            {
                "ok": bool(result.get("ok")),
                "usage": result.get("items") or [],
                "error": result.get("error", ""),
            },
        )

    def usage_sample(_: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        account_id = _usage_account_id(payload.get("account", 0))
        # 审查 review9 cli-api-3：与 speed/test 的 seconds 同口径严格拒 bool /
        # 字符串 / 数组 / 非有限值（旧 _clamped_float 把 "9"→9、true→1、[]→6）。
        timeout = max(1.0, min(20.0, _strict_finite_float(payload, "timeout", 6.0)))
        result = usage_mod.sample(store, account_id=account_id, timeout=timeout)
        response: dict[str, Any] = {
            "ok": bool(result.get("ok")),
            "usage": result.get("items") or [],
            "alerts": result.get("alerts") or [],
            "saved": result.get("saved", 0),
            "error": result.get("error", ""),
        }
        if result.get("skipped"):
            # 审查 monitor-concurrency-4：usage.sample 与后台采样共用锁，被占用时
            # 返回 {"ok": True, "skipped": "busy", "items": []}。以前这里只拼
            # ok/usage/alerts/saved/error，调用方（前端）分不清「采样在途」与
            # 「没有账号」，会把用量表清空。把 skipped 透传给调用方。
            response["skipped"] = result["skipped"]
        h._send(HTTPStatus.OK, response)

    def usage_history(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        account_id = _usage_account_id((query.get("account") or [None])[0])
        limit = int(_clamped_float((query.get("limit") or ["20"])[0], 20, 1, 2000))
        data = usage_mod.history(store, account_id=account_id, limit=limit)
        h._send(HTTPStatus.OK, {"ok": True, "history": data.get("items") or []})

    def usage_summary(ctx: dict[str, Any], h: ApiHandler) -> None:
        """今日增量：靠采样表算，不联网。"""
        query = ctx["query"]
        account_id = _usage_account_id((query.get("account") or [None])[0])
        data = usage_mod.daily_usage(store, account_id=account_id)
        # 审查 review9 cli-api-9：把 daily_usage 的截断提示透传给 API/前端，否则
        # 今日用量被保留上限截断时只看到一个偏低的数字。
        h._send(
            HTTPStatus.OK,
            {
                "ok": True,
                "since": data.get("since"),
                "summary": data.get("items") or [],
                "truncated": bool(data.get("truncated")),
                "retention_samples": data.get("retention_samples"),
                "note": data.get("note", ""),
            },
        )

    def ipv6_get(_: dict[str, Any], h: ApiHandler) -> None:
        h._send(HTTPStatus.OK, {"ok": True, "status": ipv6_mod.status()})

    def speed_fix(_: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        if not _confirm_ok(payload):
            raise ApiError(
                HTTPStatus.BAD_REQUEST, "修改系统网络设置需要显式确认（confirm=true）"
            )
        restore = _bool_field(payload, "restore")
        aggressive = _bool_field(payload, "max")
        include_dns = _bool_field(payload, "dns")
        if restore:
            saved = str(store.get_setting("tune_dns_interface", "") or "")
            results = speedup.restore_defaults(dns_interface=saved, aggressive=aggressive)
            label = "恢复默认"
        else:
            results = speedup.apply_fixes(
                include_dns=include_dns, aggressive=aggressive
            )
            # 审查 review7 monitor-concurrency-2：tune_dns_interface 只由
            # speedup.apply_fixes 在 _TUNE_LOCK 临界区内、DNS 命令全部成功后
            # 一处写入；这里不再无条件补写（锁 busy / unavailable 时写标记会
            # 让 restore 误发 source=dhcp）。
            label = "一键提速（激进）" if aggressive else "一键提速"
        ok_count = sum(1 for item in results if item.ok)
        store.add_event(
            f"网速调优（{label}）：{ok_count}/{len(results)} 项成功",
            level="info" if ok_count == len(results) else "warning",
            stage="tune",
        )
        h._send(
            HTTPStatus.OK,
            {
                "ok": ok_count == len(results),
                "results": [item.as_dict() for item in results],
            },
        )

    def diagnose_get(ctx: dict[str, Any], h: ApiHandler) -> None:
        query = ctx["query"]
        flag = (query.get("mtu") or ["0"])[0].strip().lower()
        with_mtu = flag in ("1", "true", "yes")
        mtu_target = (query.get("mtu_target") or [""])[0].strip()
        # 审查 storage-config-8：settings 里从来没有写入点叫 probe_url（也不在
        # _SETTING_KINDS 白名单里），以前读的是死配置。改为与 monitor.sample_quality
        # 同口径：取首个启用账号的 probe_url。
        accounts = store.list_accounts(enabled_only=True)
        probe_url = str(accounts[0].probe_url or "") if accounts else ""
        diag = diagnose_mod.diagnose(
            probe_url, with_mtu=with_mtu, mtu_target=mtu_target
        )
        h._send(HTTPStatus.OK, {"ok": True, "diagnosis": diag.as_dict()})

    def plugins_list(_: dict[str, Any], h: ApiHandler) -> None:
        items, errors = plugins_mod.scan()
        h._send(
            HTTPStatus.OK,
            {"ok": True, "plugins": [p.as_dict() for p in items], "errors": errors},
        )

    def plugins_run(_: dict[str, Any], h: ApiHandler) -> None:
        payload = h._read_body()
        name = payload.get("name", "")
        if not isinstance(name, str) or not name.strip():
            raise ApiError(HTTPStatus.BAD_REQUEST, "name 必须是非空字符串")
        # 审查 cli-api-13：只有缺省 / null 才当空对象；[]、0、"" 等假值非 dict 一律 400。
        args = payload.get("payload", {})
        if args is None:
            args = {}
        if not isinstance(args, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "payload 必须是对象")
        result = plugins_mod.run_named(name.strip(), args)
        if result is None:
            raise ApiError(HTTPStatus.NOT_FOUND, f"没有名为 {name.strip()} 的插件")
        h._send(HTTPStatus.OK, {"ok": bool(result.ok), "result": result.as_dict()})

    return {
        ("GET", "/api/diagnose"): diagnose_get,
        ("GET", "/api/plugins"): plugins_list,
        ("POST", "/api/plugins/run"): plugins_run,
        ("GET", "/api/quality"): quality_get,
        ("POST", "/api/quality/sample"): quality_sample,
        ("GET", "/api/speed"): speed_get,
        ("POST", "/api/speed/test"): speed_test,
        ("POST", "/api/speed/fix"): speed_fix,
        ("GET", "/api/speed/history"): speed_history,
        ("POST", "/api/speed/history/clear"): speed_history_clear,
        ("GET", "/api/egress"): egress_get,
        ("GET", "/api/usage"): usage_get,
        ("POST", "/api/usage/sample"): usage_sample,
        ("GET", "/api/usage/history"): usage_history,
        ("GET", "/api/usage/summary"): usage_summary,
        ("GET", "/api/ipv6"): ipv6_get,
    }


def build_handler(
    store: Store,
    manager: MonitorManager,
    auth: ApiAuth | None = None,
    auth_required: bool = False,
    trust_proxy: bool = False,
) -> type[ApiHandler]:
    routes: dict[tuple[str, str], Handler] = {}
    stealth.configure_from_store(store)
    for group in (
        routes_accounts(store, manager),
        routes_actions(store, manager),
        routes_monitor(store, manager),
        routes_events(store),
        routes_system(store, manager),
        routes_wake(store),
        routes_pair(store, auth),
        routes_quality(store, manager),
        routes_wifi(),
        routes_failover(store),
        routes_ddns(store),
        routes_auth(auth),
    ):
        routes.update(group)

    handler_cls = type(
        "BoundApiHandler",
        (ApiHandler,),
        {
            "store": store,
            "manager": manager,
            "routes": routes,
            "auth": auth,
            "auth_required": auth_required,
            "trust_proxy": trust_proxy,
        },
    )
    return handler_cls


def _static_asset_exists(path: str) -> bool:
    """path 是否对应前端目录里真实存在的静态文件（审查 review10 cli-api-1）。

    与 _serve_static 同一套解析与越界判断；不存在、越界或解析失败都返回 False。
    """
    rel = "index.html" if path == "/" else path.lstrip("/")
    try:
        target = (FRONTEND_DIR / rel).resolve()
        target.relative_to(FRONTEND_DIR.resolve())
    except (OSError, ValueError):
        return False
    return target.is_file()


def _match_route(
    handler: type[ApiHandler], method: str, path: str
) -> tuple[Handler | None, dict[str, str]]:
    """把 /api/accounts/3 映射到模板 /api/accounts/{id}。"""
    exact = handler.routes.get((method, path))
    if exact is not None:
        return exact, {}
    parts = path.strip("/").split("/")
    for (route_method, template), fn in handler.routes.items():
        if route_method != method:
            continue
        tparts = template.strip("/").split("/")
        if len(tparts) != len(parts):
            continue
        params: dict[str, str] = {}
        ok = True
        for t, p in zip(tparts, parts):
            if t.startswith("{") and t.endswith("}"):
                params[t[1:-1]] = p
            elif t != p:
                ok = False
                break
        if ok:
            return fn, params
    return None, {}


def _allowed_methods(handler: type[ApiHandler], path: str) -> list[str]:
    """同一路径（含 /api/accounts/{id} 这类模板）允许的 HTTP 方法（审查 P3-35）。

    旧实现拿模板字面量和具体路径做 `p == path` 比较，模板永远不相等，
    方法不匹配时只能落到静态资源 404。
    """
    methods = {route_method for (route_method, _template) in handler.routes}
    return sorted(
        m for m in methods if _match_route(handler, m, path)[0] is not None
    )


EXTENSION_SCHEME = "chrome-extension://"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _host_without_port(host_header: str) -> str:
    """Host 头里去掉端口的部分；IPv6 的方括号也一并去掉。"""
    host = (host_header or "").strip()
    if host.startswith("["):  # [::1]:2268
        return host[1:].split("]", 1)[0]
    return host.rsplit(":", 1)[0]


def _pair_public_host(h: ApiHandler) -> str:
    """配对链接里可使用的主机（含端口，审查 P2-4）。

    只接受回环、私网/链路本地 IP、本机主机名，避免异常 Host 头（反代写错或
    Host 注入）把带一次性配对码的链接指到外部地址；不接受时退回监听地址，
    监听在通配地址上则退回回环。
    """
    raw = (h.headers.get("Host") or "").strip()
    if raw and not any(ch in raw for ch in "/\\?#@ \t\r\n"):
        host = ""
        port = ""
        if raw.startswith("["):
            end = raw.find("]")
            if end > 0:
                rest = raw[end + 1 :]
                if not rest or (rest.startswith(":") and rest[1:].isdigit()):
                    host, port = raw[1:end], rest
        elif raw.count(":") == 1:
            name, _, maybe_port = raw.partition(":")
            if maybe_port.isdigit():
                host, port = name, ":" + maybe_port
        else:
            host = raw
        if host:
            low = host.lower()
            allowed = low in LOOPBACK_HOSTS
            if not allowed:
                try:
                    ip = ipaddress.ip_address(host)
                except ValueError:
                    ip = None
                if ip is not None:
                    allowed = ip.is_loopback or ip.is_private or ip.is_link_local
                else:
                    try:
                        allowed = low == socket.gethostname().lower()
                    except OSError:
                        allowed = False
            if allowed:
                return f"[{host}]{port}" if ":" in host else f"{host}{port}"
    addr = getattr(getattr(h, "server", None), "server_address", None)
    fallback = addr[0] if isinstance(addr, tuple) and addr else "127.0.0.1"
    if fallback in ("", "0.0.0.0", "::"):
        fallback = "127.0.0.1"
    port_num = addr[1] if isinstance(addr, tuple) and len(addr) > 1 else None
    host_part = f"[{fallback}]" if ":" in fallback else fallback
    return f"{host_part}:{port_num}" if port_num else host_part


def _host_is_loopback(host_header: str) -> bool:
    """Host 头（可能带端口）是否指向本机回环。"""
    return _host_without_port(host_header).lower() in LOOPBACK_HOSTS


def _is_extension_origin(origin: str) -> bool:
    """是否浏览器扩展的来源（Origin 由浏览器设定，页面 JS 改不了）。"""
    if not origin.startswith(EXTENSION_SCHEME):
        return False
    rest = origin[len(EXTENSION_SCHEME) :]
    return bool(rest) and "/" not in rest


def require_same_origin(h: ApiHandler, *, token_ok: bool = False) -> None:
    """校验浏览器请求的来源；允许无 Origin 的本地 CLI 客户端。

    覆盖写请求与有副作用的 GET（后者见 `_dispatch` 里的说明）：两种都值得防跨站。

    两条豁免，前提都是「请求方确实拿到了凭据」，网页拿不到：

    1. **显式令牌有效**（token_ok）。CSRF 的成因是浏览器自动附带 Cookie，而
       Authorization / X-CampusNet-Token 这类自定义头跨站页读不到、要发也会先触发
       预检——OWASP 的 CSRF 备忘单把「自定义请求头」列为有效防御。传入的必须是
       「令牌有效」而不是「带了头」，否则等于放行任何人。
    2. **浏览器扩展访问本机回环**。MV3 扩展 service worker 发非 GET 请求时，Origin
       必然是 `chrome-extension://<id>`（浏览器设定，见 w3c/webextensions#777），
       永远不可能等于 Host，于是被一刀切拦掉——这正是扩展「优先把检测交给本地服务」
       从来没生效过、一直静默回落的原因。网页的 Origin 只会是 http(s) 或 null，
       伪造不出这个 scheme，所以按 scheme 放行不会给网页写权限；再限定 Host 是回环，
       跨机访问仍然必须带令牌。不校验扩展 id：本机任何进程本来就能不带 Origin、不带
       令牌直连 127.0.0.1:2268，卡 id 挡不住任何真实攻击者，只会让开发期加载未打包的
       扩展变得麻烦。
    """
    if token_ok:
        return
    origin = h.headers.get("Origin")
    if origin is not None and _is_extension_origin(origin):
        if _host_is_loopback(h.headers.get("Host", "")):
            return
    valid = True
    if origin is not None:
        try:
            parsed = safe_urlsplit(origin)
            valid = (
                parsed.scheme in ("http", "https")
                and bool(parsed.netloc)
                and parsed.netloc.lower() == h.headers.get("Host", "").lower()
                and parsed.username is None
                and not parsed.path
                and not parsed.query
                and not parsed.fragment
            )
        except ValueError:
            valid = False
    if not valid or h.headers.get("Sec-Fetch-Site") == "cross-site":
        h.close_connection = True
        raise ApiError(HTTPStatus.FORBIDDEN, "不接受跨来源请求")


def require_loopback_host(h: ApiHandler) -> None:
    """免令牌模式下要求 Host 指向回环地址。

    服务只绑回环、又没开鉴权时，唯一的信任锚是「请求确实发向本机」。DNS 重绑定
    让这条不成立：攻击者把自己的域名解析到 127.0.0.1，浏览器于是认为「页面
    evil.com」与「被访问的 evil.com:2268（实为本机服务）」同源——Origin 与 Host
    自然相等，上面那条同源校验和浏览器本身都看不出异常，页面却能读回
    /api/settings、直接调用 /api/power/off。重绑定改得了 DNS，改不了 Host 头。
    """
    if not _host_is_loopback(h.headers.get("Host", "")):
        h.close_connection = True
        raise ApiError(
            HTTPStatus.FORBIDDEN,
            "未启用令牌时只接受来自本机回环地址的请求（请用 127.0.0.1 或 "
            "localhost 访问；确实在服务前面放了反向代理，则设 "
            "CAMPUSNET_TRUST_PROXY=1——注意那等于放弃回环这一信任锚，"
            "改由反代那一层自己负责鉴权）",
        )


def _trust_proxy_enabled() -> bool:
    """部署者是否声明「服务前面有反向代理」。默认否。

    反代场景下浏览器看到的 Host 是外面的域名，与本机服务收到的 Host 一致，
    同源校验必然通过——这与 DNS 重绑定的流量在服务端长得一模一样，无法区分，
    只能由部署者显式声明。开了这个开关就等于把「同源」重新当作信任锚，
    因此必须由反代那一层自己保证鉴权。
    """
    return os.environ.get("CAMPUSNET_TRUST_PROXY", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _install_dispatch(handler: type[ApiHandler]) -> None:
    public_api = {
        ("GET", "/healthz"),
        ("GET", "/api/health"),
        ("GET", "/api/auth/status"),
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/logout"),
        ("POST", "/api/pair/claim"),
    }

    def _dispatch(self: ApiHandler, method: str) -> None:
        # 审查 cli-api-7：HEAD 按 GET 路由分发（_send 已按 self.command 抑制 body），
        # 鉴权 / 同源 / public_api 的判断也用映射后的方法。
        route_method = "GET" if method == "HEAD" else method
        # 每个请求重置缓存，不能把 keep-alive 上一请求的正文重复使用。
        self.__dict__.pop("_request_body", None)
        # 审查 security-core-2：未认证的非回环连接只服务这一个请求（不保持 keep-alive）。
        self._limit_unauthenticated_keepalive()
        try:
            self._read_raw_body()
        except ApiError as exc:
            self._send(exc.status, {"ok": False, "error": exc.message})
            return
        try:
            parsed = safe_urlsplit(self.path)
        except ValueError:
            # 同 ApiHandler._dispatch：畸形请求目标按 400 处理（审查 P2-10）。
            self.close_connection = True
            self._send(
                HTTPStatus.BAD_REQUEST, {"ok": False, "error": "请求路径格式不合法"}
            )
            return
        path = parsed.path
        # RFC 9112 的 origin-form 必须以 / 开头，但 stdlib 的 parse_request 不校验
        # （它只把开头的 // 折叠成一个 /），而下面 _match_route 用的是 strip("/") 匹配
        # 模板。于是 `GET api/settings` 这种目标照样命中路由，却绕开所有
        # path.startswith("/api/") 的门禁——鉴权与回环校验一起跳过，服务绑到 0.0.0.0
        # 时局域网内零令牌就能读设置（含 notify_key）、读账号、关机。
        # 绝对 URI 请求行（GET http://h//api/settings）经 urlsplit 后 path 是
        # `//api/settings`，同样能命中 strip("/") 的模板，却绕开同一道门禁。
        # 前导斜杠不论几个都折成一个，让下游（门禁 / 版本别名 / 路由 / 静态）
        # 只见到一种形状。
        path = "/" + path.lstrip("/")
        path = path.rstrip("/") or "/"
        if path.startswith("/api/v1/"):
            # 版本化别名：/api/v1/accounts → /api/accounts。
            # 老前端与扩展继续用不带版本的路径，互不影响。
            path = "/api/" + path[len("/api/v1/") :]
        query = urllib.parse.parse_qs(parsed.query)
        fn, params = _match_route(handler, route_method, path)
        # 审查 security-core-3：鉴权门必须在 405/Allow 之前。旧实现先对「路径存在
        # 但方法不匹配」回 405 并带 Allow 头与「只支持 X/Y」文案，局域网未认证者
        # 可用 405 / 401 / 404 三态逐个探测路由表与允许方法。未通过鉴权的 /api/
        # 路径一律先回 401（不论方法是否匹配、路径是否存在），不回 Allow 头。
        if (
            getattr(handler, "auth_required", False)
            and path.startswith("/api/")
            and (route_method, path) not in public_api
            and (self.auth is None or not self.auth.authenticated(self.headers))
        ):
            try:
                self._send(
                    HTTPStatus.UNAUTHORIZED,
                    {"ok": False, "error": "需要先登录控制台"},
                    extra_headers={"WWW-Authenticate": "Bearer"},
                )
            except (ConnectionError, TimeoutError):
                self.close_connection = True
            return
        if fn is None:
            # 审查 P3-35：模板路由（/api/accounts/{id} 等）也参与方法与 Allow 判断。
            allowed = _allowed_methods(handler, path)
            try:
                if allowed:
                    self._send(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        {"ok": False, "error": f"{path} 只支持 {'/'.join(allowed)}"},
                        extra_headers={"Allow": ", ".join(allowed)},
                    )
                elif path.startswith("/api/"):
                    # 审查 review10 cli-api-1：不存在的 API 路径（任何方法）一律
                    # 404「找不到 <path>」，与 GET 同口径；405 只留给「路径存在
                    # 但方法不对」，不再把拼错端点/旧路由误导成换方法重试。
                    self._send(
                        HTTPStatus.NOT_FOUND,
                        {"ok": False, "error": f"找不到 {path}"},
                    )
                elif route_method == "GET":
                    # 审查 fix-regressions-4：只有 GET/HEAD（route_method 已把 HEAD
                    # 映射到 GET）可以取静态资源；旧实现 fn is None 就无条件走
                    # _serve_static，PATCH/TRACE/CONNECT 等新绑定的方法也能拿到
                    # 200 + 静态文件（甚至 TRACE 回 200）。其它方法统一 JSON 405。
                    self._serve_static(path)
                elif method == "CONNECT" or _static_asset_exists(path):
                    # 审查 review10 cli-api-1：非 /api 路径仅当静态文件确实存在时
                    # 才回 405「只支持 GET/HEAD」，否则同样是 404。（CONNECT 的目标
                    # 是 authority-form host:port，不是资源路径，按既有约定始终 405。）
                    self._send(
                        HTTPStatus.METHOD_NOT_ALLOWED,
                        {"ok": False, "error": f"{path} 只支持 GET/HEAD"},
                        extra_headers={"Allow": "GET, HEAD"},
                    )
                else:
                    self._send(
                        HTTPStatus.NOT_FOUND,
                        {"ok": False, "error": f"找不到 {path}"},
                    )
            except (ConnectionError, TimeoutError):
                # 审查 security-core-1：写出有总时限后，客户端提前断开/慢读超时会在
                # 写响应或静态文件时抛 ConnectionError/TimeoutError，不是 API 异常。
                self.close_connection = True
            return
        try:
            # 免令牌（服务绑在回环上）时，唯一的信任锚是「请求确实发向本机」。
            # 放在这里而不是更靠前，是为了让 ApiError 走下面那条统一出口变成
            # 403——抛到 _dispatch 外面就只有连接重置，客户端读不到原因。
            # 必须连 GET 一起挡：重绑定下浏览器认为页面与被访问的服务同源，
            # 读 /api/settings 的响应它照样能拿到手里。
            if (
                not handler.auth
                and not handler.trust_proxy
                and path.startswith("/api/")
            ):
                require_loopback_host(self)
            # 跨来源的 GET 与写请求一样要挡。下面这些 GET 是有副作用的：
            # /api/probe 与 /api/discover 会去扫网段、连端口，/api/doctor/power 会跑
            # powercfg / PowerShell。响应被同源策略挡着、又没有 CORS 头，页面读不到，
            # 但它不必读到也能借着这些接口驱动本机做事——这正是「盲打 CSRF」。
            # public_api 里那几条无副作用的探活与状态接口除外：Docker 的
            # HEALTHCHECK、扩展的存活探测、控制台启动前的「服务起来了没」都走它们，
            # 而扩展的 fetch 也会带上 cross-site 标记。
            if method in ("POST", "PUT", "DELETE", "PATCH") or (
                path.startswith("/api/") and (route_method, path) not in public_api
            ):
                require_same_origin(
                    self,
                    token_ok=bool(
                        self.auth and self.auth.explicit_token_ok(self.headers)
                    ),
                )
            fn({"query": query, "path": path, "params": params}, self)
        except ApiError as exc:
            self._send(exc.status, {"ok": False, "error": exc.message})
        except (ConnectionError, TimeoutError):
            # 审查 P3-7：响应写出时客户端已断开（ConnectionResetError /
            # BrokenPipeError / 超时）不是 API 处理异常——不写 error 事件、不再补发。
            self.close_connection = True
            return
        except Exception as exc:  # noqa: BLE001
            self.store.add_event(
                f"API 处理异常 {method} {path}: {exc}", level="error", stage="api"
            )
            # 只回错误类型，异常消息可能带本机路径/内部细节，详情进事件日志。
            self._send(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {
                    "ok": False,
                    "error": f"服务器内部错误（{type(exc).__name__}），详情已记入事件日志",
                },
            )

    handler.do_GET = lambda self: _dispatch(self, "GET")  # type: ignore[method-assign]
    handler.do_POST = lambda self: _dispatch(self, "POST")  # type: ignore[method-assign]
    handler.do_PUT = lambda self: _dispatch(self, "PUT")  # type: ignore[method-assign]
    handler.do_DELETE = lambda self: _dispatch(self, "DELETE")  # type: ignore[method-assign]
    handler.do_HEAD = lambda self: _dispatch(self, "HEAD")  # type: ignore[method-assign]
    # 审查 cli-api-9：PATCH/TRACE/CONNECT 等标准方法以前落到 stdlib 的 501 HTML
    # 错误页；显式绑定后走统一分发，返回契约承诺的 JSON 405 + Allow。
    # （未知扩展方法如 FOO 仍按 stdlib 回 501，保留 review4 既有行为。）
    for _method in ("PATCH", "TRACE", "CONNECT"):
        setattr(
            handler,
            f"do_{_method}",
            (lambda m: lambda self: _dispatch(self, m))(_method),
        )

    def _options(self: ApiHandler) -> None:
        """处理浏览器或代理发出的预检，避免 BaseHTTPRequestHandler 返回 501。"""
        # do_OPTIONS 是直接挂在 handler 上的，不经过 _dispatch，于是也漏掉了那里
        # 统一读正文的那一步。HTTP/1.1 默认 keep-alive，正文不读走就留在 socket
        # 缓冲区里，下一次循环会把它当成「下一个请求」的头——前置代理复用这条
        # 上游连接时，攻击者用一个带正文的 OPTIONS 就能塞进一条自己发不出的请求
        # （CL.0 请求走私）。读完即可，预检本身照常返回 204。
        # 长度非法／超限时 _read_raw_body 已经把 close_connection 置上了，
        # 这里只需照常回一个错误体，让客户端知道是它自己的请求有问题。
        # 先丢掉上一请求缓存的正文：BaseHTTPRequestHandler 在 keep-alive 下复用
        # 同一个实例，不重置的话这里读的是上一个请求的体。
        self.__dict__.pop("_request_body", None)
        # 审查 security-core-2：OPTIONS 也走同一条 keep-alive 策略，不能成为
        # 未认证的非回环连接续命占槽的后门。
        self._limit_unauthenticated_keepalive()
        try:
            self._read_raw_body()
        except ApiError as exc:
            self._send(exc.status, {"ok": False, "error": exc.message})
            return
        writer = self.wfile
        if isinstance(writer, _DeadlineWriter):
            # 审查 fix-regressions-3 纵深：读完请求体后重新起算 204 的写预算，
            # 不沿用 100 Continue 阶段的计时（_options 不走 _send）。
            writer.start_response(0)
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Allow", "GET, HEAD, POST, PUT, DELETE, OPTIONS")
        self.send_header(
            "Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, DELETE, OPTIONS"
        )
        self.send_header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization, X-CampusNet-Token",
        )
        self.end_headers()

    handler.do_OPTIONS = _options  # type: ignore[method-assign]


def serve(
    store: Store | None = None,
    host: str = API_HOST,
    port: int = API_PORT,
    autostart: bool = True,
    blocking: bool = True,
    auto_shift: bool = False,
    auth_required: bool | None = None,
    tls: bool = False,
    tls_cert: str = "",
    tls_key: str = "",
) -> ThreadingHTTPServer:
    """启动 API + 前端静态服务。

    端口被占时默认直接报错退出，而不是抛一串用户读不懂的
    OSError traceback —— 新手看到「端口被占，换一个」才知道该做什么。
    auto_shift=True 时自动往后找一个空闲端口。
    """
    stdout_ready()
    # 审查 cli-api-10：programmatic 调用 serve(port=-1/70000) 以前会在端口预检里
    # 被当成「已被占用」并建议一个同样越界的端口。参数校验放在实例锁/Store 之前。
    # port=0 保留给测试/调用方让系统挑临时端口（CLI 入口 _port_arg 已拦 0）。
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        print(f"[错误] --port 必须在 1–65535 之间：{port}", file=sys.stderr)
        raise SystemExit(2)
    # TLS 证书与私钥必须成对给：只给一半时以前会把缺的那半走自签，结果把用户
    # 指定的那个文件（证书或私钥）直接覆盖成自签内容。参数错误用退出码 2。
    if bool(tls_cert) != bool(tls_key):
        print(
            "[错误] --tls-cert 与 --tls-key 必须同时提供（或都不给，自动用自签证书）。",
            file=sys.stderr,
        )
        raise SystemExit(2)
    lock = SingleInstance(instance_lock_path())
    if not lock.acquire():
        holder = lock.holder_pid()
        detail = f"（持有者 PID {holder}）" if holder else ""
        print(f"[错误] 校园网自连服务已有实例运行{detail}。", file=sys.stderr)
        raise SystemExit(1)

    # 审查 review7 fix-regressions-6：把进程级停止事件接到真实生命周期——serve()
    # 启动时登记为 failover / speedup 的默认 stop，停止服务（release / finally /
    # 异常退出）时置位并清除登记；正在等跨进程锁的请求（一键提速 / 双网卡切换）
    # 在关闭过程中立刻返回「收到停止指令」，不再等满 CROSS_PROCESS_LOCK_TIMEOUT。
    stop_event = threading.Event()
    failover_mod.set_default_stop(stop_event)
    speedup.set_default_stop(stop_event)
    # 审查 review10 monitor-concurrency-1 / monitor-concurrency-2：serve 创建的
    # httpd 与在途请求线程登记表要能在异常清理块里访问；关闭流程必须等请求线程
    # 收尾后才清 set_default_stop 与释放实例锁。
    httpd: _QuietServer | None = None
    inflight_handlers: set[threading.Thread] = set()
    inflight_lock = threading.Lock()

    def _drain_inflight_handlers() -> None:
        """关闭流程：等在途请求线程收尾（带上限）再放行停止事件/实例锁。"""
        deadline = time.monotonic() + float(SHUTDOWN_HANDLER_DRAIN_TIMEOUT)
        current = threading.current_thread()
        while True:
            with inflight_lock:
                alive = [
                    t
                    for t in inflight_handlers
                    if t is not current and t.is_alive()
                ]
            if not alive:
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            alive[0].join(remaining)

    try:
        try:
            store = store or Store()
        except (sqlite3.DatabaseError, RuntimeError, OSError) as exc:
            # 审查 storage-config-11：库文件损坏时 Store() 抛裸的 DatabaseError，
            # 以前 serve 直接甩 traceback。给一句话结论 + 恢复入口，退出码 1。
            # 审查 review6 storage-config-7：库版本过高时 init_db 抛 RuntimeError、
            # CAMPUSNET_DB 指向不可建路径时 mkdir 抛 OSError，一并按同一友好提示
            # 退出 1，而不是甩 Python traceback。
            print(
                f"[错误] 数据库文件损坏或无法打开：{exc}\n"
                "        若同目录下有 -wal / -shm 文件请一并保留（可能还能恢复）；"
                "可先跑 doctor 看完整性结论，或用 `python utils/run.py db-restore <备份文件>` 从备份恢复。",
                file=sys.stderr,
            )
            raise SystemExit(1) from exc
        manager = MonitorManager()
        if auth_required is None:
            auth_required = host not in ("127.0.0.1", "localhost", "::1")
        try:
            auth = ApiAuth() if auth_required else None
        except RuntimeError as exc:
            # 审查 review6 cli-api-3：令牌文件过短/不可读时 ApiAuth() 抛 RuntimeError；
            # serve --host（需鉴权）以前直出 traceback，这里给一行错误 + 退出 1。
            print(f"[错误] {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        handler_cls = build_handler(
            store,
            manager,
            auth=auth,
            auth_required=bool(auth_required),
            trust_proxy=_trust_proxy_enabled(),
        )
        _install_dispatch(handler_cls)

        try:
            port = ports.resolve_ports(
                {port: "服务"}, host=host, auto_shift=auto_shift
            )[port]
        except ports.PortConfigError as exc:
            # 审查 cli-api-5：监听地址/端口本身不合法（如 IPv6 监听地址、越界端口），
            # 换端口或关掉占用者都解决不了——只打印原因，不追加误导性的占用提示。
            print(f"[错误] {exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        except OSError as exc:
            print(f"[错误] {exc}", file=sys.stderr)
            hint_port = port + 20 if 0 < port <= 65515 else 2268
            print(
                f"        换个端口启动：python utils/run.py serve --port {hint_port}\n"
                "        或先关掉占用它的那个程序。",
                file=sys.stderr,
            )
            raise SystemExit(1) from exc

        try:
            httpd = _QuietServer((host, port), handler_cls)
        except OSError as exc:
            # 预检通过但 bind 仍失败：端口在竞态窗口内被抢占
            print(f"[错误] 端口 {port} 绑定失败：{exc}", file=sys.stderr)
            raise SystemExit(1) from exc
        httpd.daemon_threads = True
        # 审查 review10 monitor-concurrency-2：daemon 线程让进程可随时退出，但
        # ThreadingMixIn 因此不 join 它们——包一层 process_request_thread 登记每条
        # 请求线程，关闭时先在 _drain_inflight_handlers 里等它们收尾再释放实例锁，
        # 避免在途登录/测速/提速请求与下一次 serve 的监控并发操作同一库与门户。
        _original_request_thread = getattr(httpd, "process_request_thread", None)
        if _original_request_thread is not None:

            def _tracked_request_thread(request: Any, client_address: Any) -> None:
                me = threading.current_thread()
                with inflight_lock:
                    inflight_handlers.add(me)
                try:
                    _original_request_thread(request, client_address)
                finally:
                    with inflight_lock:
                        inflight_handlers.discard(me)

            httpd.process_request_thread = _tracked_request_thread  # type: ignore[method-assign]

        scheme = "http"
        if tls or tls_cert or tls_key:
            import ssl as _ssl

            from . import selfcert

            if tls_cert and tls_key:
                # 用户指定的证书/私钥：缺文件就报错，绝不拿自签内容写回用户路径。
                cert_path, key_path = Path(tls_cert), Path(tls_key)
                if not cert_path.is_file() or not key_path.is_file():
                    print(
                        f"[错误] TLS 证书或私钥文件不存在：{cert_path} / {key_path}",
                        file=sys.stderr,
                    )
                    raise SystemExit(1)
            else:
                cert_path = store.db_path.parent / "tls" / "cert.pem"
                key_path = store.db_path.parent / "tls" / "key.pem"
                try:
                    cert_path, key_path = selfcert.ensure_self_signed(cert_path, key_path)
                except (OSError, PermissionError) as exc:
                    # 审查 security-core-3：tls 目录不可建（同名文件占位）、备份改名、
                    # 私钥权限收紧或原子写失败都会抛 OSError/PermissionError。以前不接
                    # 会被 cli.main 的 OSError 兜底误报成「数据库文件损坏或无法打开」，
                    # 这里给出 TLS 专属的清晰原因（含证书/私钥路径）并退出 1。
                    print(
                        f"[错误] TLS 自签证书无法生成或写入：{exc}\n"
                        f"        证书：{cert_path}\n"
                        f"        私钥：{key_path}\n"
                        "        请检查该目录是否被同名文件占用、是否有写权限后重试。",
                        file=sys.stderr,
                    )
                    raise SystemExit(1) from exc
            ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
            try:
                ctx.load_cert_chain(str(cert_path), str(key_path))
            except (OSError, _ssl.SSLError) as exc:
                # 审查 review6 security-core-4：提示里给出要删除/替换的文件路径，
                # 用户不必猜是哪个文件坏了（自签证书下次启动会自动重新生成）。
                print(
                    f"[错误] TLS 证书/私钥加载失败：{exc}\n"
                    f"        证书：{cert_path}\n"
                    f"        私钥：{key_path}\n"
                    "        请删除或替换上述文件后重试（自签证书会自动重新生成）。",
                    file=sys.stderr,
                )
                raise SystemExit(1) from exc
            # 握手放到各连接自己的处理线程里做：慢客户端不会卡住 accept
            httpd.socket = ctx.wrap_socket(
                httpd.socket, server_side=True, do_handshake_on_connect=False
            )
            scheme = "https"

        if autostart:
            want = bool(store.get_setting("autostart", True))
            if want:
                manager.start(store)
            store.add_event(
                f"服务启动 {scheme}://{host}:{port}（自动监控={'开' if want else '关'}）",
                level="info",
                stage="server",
            )

        if not blocking:
            released = False
            original_shutdown = httpd.shutdown
            original_close = httpd.server_close

            def release() -> None:
                nonlocal released
                if not released:
                    released = True
                    stop_event.set()
                    try:
                        manager.stop()
                    finally:
                        # 审查 review10 monitor-concurrency-2：先等在途请求线程
                        # 收尾，再清 set_default_stop 与释放实例锁。
                        try:
                            _drain_inflight_handlers()
                        finally:
                            failover_mod.set_default_stop(None)
                            speedup.set_default_stop(None)
                            lock.release()

            def shutdown() -> None:
                try:
                    original_shutdown()
                finally:
                    release()

            def server_close() -> None:
                try:
                    original_close()
                finally:
                    release()

            httpd.shutdown = shutdown  # type: ignore[method-assign]
            httpd.server_close = server_close  # type: ignore[method-assign]
            # 审查 tests-quality-8：测试与关闭路径的 shutdown() 要等 serve_forever
            # 轮询一次（默认 0.5 秒）；把生产路径上的轮询间隔也压到 0.01 秒，
            # 行为不变，停止响应更快。
            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.01},
                daemon=True,
            )
            thread.start()
            return httpd

        print(f"校园网自连服务已启动： {scheme}://{host}:{port}  （Ctrl+C 停止）")
        if auth is not None:
            print(
                "局域网控制台已启用令牌保护。令牌可用 `python utils/run.py token` 查看。"
            )
        if scheme == "https":
            print("已启用 HTTPS（自签证书，浏览器首次访问需点「继续前往」）。")
        elif auth is not None:
            print(
                "提示：当前是明文 HTTP，同一局域网内抓包能看到令牌与 Cookie；"
                "加 --tls 即可启用 HTTPS（自签证书，免安装）。",
                file=sys.stderr,
            )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n正在停止监控与服务…")
        finally:
            stop_event.set()
            try:
                manager.stop()
            finally:
                try:
                    httpd.server_close()
                finally:
                    try:
                        _drain_inflight_handlers()
                    finally:
                        failover_mod.set_default_stop(None)
                        speedup.set_default_stop(None)
                        lock.release()
        return httpd
    except BaseException:
        # 审查 review10 monitor-concurrency-1：启动阶段（manager.start 之后、写
        # 「服务启动」事件、thread.start 等）抛异常时，正常退出路径的清理一样要做：
        # 先停已启动的监控线程，再关监听套接字，等在途请求收尾；最后才清
        # failover/speedup 的默认停止事件并释放实例锁。任何清理失败都不掩盖原始异常。
        stop_event.set()
        try:
            if httpd is not None:
                try:
                    try:
                        manager.stop()
                    finally:
                        httpd.server_close()
                except Exception:  # noqa: BLE001 - 清理失败不能掩盖原始异常
                    pass
                _drain_inflight_handlers()
        finally:
            failover_mod.set_default_stop(None)
            speedup.set_default_stop(None)
            lock.release()
        raise
