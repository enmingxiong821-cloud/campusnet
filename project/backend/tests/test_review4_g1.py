"""review4 G1（server / relay / selfcert / crypto / paths）回归测试。

覆盖审查发现：
- security-core-1：响应写出总截止时间、keep-alive 空闲超时、按来源 IP 限并发与回环保留槽位
- security-core-2：请求头总字节上限（431）与 keep-alive 空闲期清空 self.headers
- security-core-3：中继 /wake 的 port=1e999 / Infinity / bool 返回 400
- security-core-4：selfcert 对已有 key.pem 也收紧到 0600，失败拒绝继续
- security-core-5：Server 头不泄露宿主 Python 版本（server 与 relay）
- storage-config-5：decrypt_blob 对非整数 iterations 统一抛 CredentialExportError
- storage-config-7：paths.data_home 文档如实说明密钥位置
- storage-config-8：/api/diagnose 的 probe_url 回落到首个启用账号
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import __version__, crypto, paths, relay, selfcert
from campusnet import server as server_mod
from campusnet.auth import ApiAuth
from campusnet.monitor import MonitorManager
from campusnet.storage import Account, Store

MAC = "AA:BB:CC:DD:EE:FF"
RELAY_TOKEN = "t" * 32


# ---------------------------------------------------------------- 公共辅助


class _Api(str):
    pass


def _start_api(store: Store, auth: ApiAuth | None = None, auth_required: bool = False):
    handler = server_mod.build_handler(
        store, MonitorManager(), auth=auth, auth_required=auth_required
    )
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, _Api(f"http://127.0.0.1:{httpd.server_address[1]}")


@pytest.fixture()
def api(store: Store):  # noqa: ANN001
    httpd, thread, base = _start_api(store)
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.fixture()
def auth_api(store: Store):  # noqa: ANN001
    auth = ApiAuth(token="t" * 43)
    httpd, thread, base = _start_api(store, auth=auth, auth_required=True)
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.fixture()
def relay_server(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    monkeypatch.setattr(
        relay.power, "wake", lambda mac, broadcast, port: f"{broadcast}:{port}"
    )
    httpd = relay.make_server("127.0.0.1", 0, RELAY_TOKEN, (MAC,))
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        yield httpd, f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def call(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:  # noqa: ANN001
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


def _raw_request(port: int, request: bytes, timeout: float = 5.0) -> bytes:
    """发一段原始请求并读到对端关连接为止。"""
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(request)
        sock.settimeout(timeout)
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def _read_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    """从原始 socket 读一条 HTTP 响应（按 Content-Length 读满正文）。"""
    sock.settimeout(5)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            raise AssertionError("连接在响应头写完前关闭")
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        key, _, value = line.partition(":")
        headers[key.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0"))
    while len(rest) < length:
        chunk = sock.recv(65536)
        if not chunk:
            break
        rest += chunk
    return status, headers, rest[:length]


def _relay_post(url: str, body: bytes, token: str = RELAY_TOKEN) -> tuple[int, dict]:
    parsed = urllib.parse.urlsplit(url)
    import http.client

    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    try:
        conn.request(
            "POST",
            "/wake",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
        try:
            return resp.status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return resp.status, {"raw": raw.decode("utf-8", "replace")}
    finally:
        conn.close()


def _make_quiet_server(store: Store, **attrs) -> server_mod._QuietServer:  # noqa: ANN003
    handler = server_mod.build_handler(store, MonitorManager())
    server_mod._install_dispatch(handler)
    cls = type("_TestQuietServer", (server_mod._QuietServer,), attrs)
    return cls(("127.0.0.1", 0), handler)


# ---------------------------------------------------------------- security-core-1


class _SlowSocket:
    """模拟收得极慢的客户端：每次 send 只收 1 字节并耗一点时间。"""

    def __init__(self, delay: float = 0.02) -> None:
        self.delay = delay
        self.timeouts: list[float] = []
        self.sent = 0

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)

    def send(self, data: object) -> int:
        self.sent += 1
        time.sleep(self.delay)
        return 1


class _FastSocket:
    def settimeout(self, value: float) -> None:
        return

    def send(self, data: object) -> int:
        return len(data)  # type: ignore[arg-type]


def test_deadline_writer_enforces_total_write_budget() -> None:
    """审查 security-core-1：响应写出有总截止时间，慢读客户端拖不住线程。"""
    sock = _SlowSocket()
    writer = server_mod._DeadlineWriter(sock, 0.15)
    writer.start_response()
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        writer.write(b"x" * 100_000)
    elapsed = time.monotonic() - start
    assert elapsed < 1.5
    assert sock.sent > 1, "应按剩余时间分块写出，而不是一次 send 阻塞到底"
    assert all(value <= 0.15 + 1e-9 for value in sock.timeouts)
    assert min(sock.timeouts) < 0.15, "每次 send 前的 socket 超时应随剩余时间收紧"


def test_deadline_writer_deadline_covers_whole_response() -> None:
    """同一个响应内跨多次 write 共用同一个总截止；下一个响应重新起算。"""
    writer = server_mod._DeadlineWriter(_FastSocket(), 0.1)
    writer.start_response()
    assert writer.write(b"head") == 4
    time.sleep(0.15)
    with pytest.raises(TimeoutError):
        writer.write(b"body")
    writer.start_response()
    assert writer.write(b"body") == 4


def test_api_handler_swaps_in_deadline_writer_and_clears_headers(store: Store) -> None:
    """审查 security-core-1/2：wfile 换成带总时限的写出器；空闲期清空 self.headers。"""
    seen: list = []
    handler = server_mod.build_handler(store, MonitorManager())
    server_mod._install_dispatch(handler)

    class _Recording(handler):
        def handle_one_request(self) -> None:
            seen.append(self)
            super().handle_one_request()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Recording)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    port = httpd.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            body = b"{}"
            sock.sendall(
                b"POST /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Content-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\n\r\n"
                + body
            )
            status, _, _ = _read_response(sock)
            assert status == 405
            inst = seen[0]
            assert isinstance(inst.wfile, server_mod._DeadlineWriter)
            assert isinstance(inst.rfile, server_mod._DeadlineReader)
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and inst.headers is not None:
                time.sleep(0.01)
            assert inst.headers is None, "keep-alive 空闲期不能保留上一请求的头"
            assert "_request_body" not in inst.__dict__
            # 同一连接（keep-alive）还能继续发请求
            sock.sendall(
                b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Connection: close\r\n\r\n"
            )
            status, _, _ = _read_response(sock)
            assert status == 200
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_keepalive_idle_connection_closes_on_idle_timeout(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-1：已服务过的 keep-alive 连接空闲等下一请求时按短超时关闭。"""
    monkeypatch.setattr(server_mod, "KEEPALIVE_IDLE_TIMEOUT", 0.3)
    httpd, thread, _ = _start_api(store)
    try:
        with socket.create_connection(
            ("127.0.0.1", httpd.server_address[1]), timeout=5
        ) as sock:
            sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            status, _, _ = _read_response(sock)
            assert status == 200
            start = time.monotonic()
            sock.settimeout(5)
            assert sock.recv(100) == b"", "空闲 keep-alive 连接应在空闲超时后被关闭"
            assert time.monotonic() - start < 3.0
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_quiet_server_reserves_slots_and_caps_per_ip(store: Store) -> None:
    """审查 security-core-1：单来源 IP 有上限，非回环来源留出回环预留槽位。"""
    httpd = _make_quiet_server(store, max_connections=6, max_connections_per_ip=2)
    try:
        assert httpd._loopback_reserved == 3
        admitted: list[str] = []
        assert httpd._try_admit(("10.0.0.1", 1)) == "10.0.0.1"
        admitted.append("10.0.0.1")
        assert httpd._try_admit(("10.0.0.1", 2)) == "10.0.0.1"
        admitted.append("10.0.0.1")
        assert httpd._try_admit(("10.0.0.1", 3)) is None, "同一 IP 超上限应被拒绝"
        assert httpd._try_admit(("10.0.0.2", 1)) == "10.0.0.2"
        admitted.append("10.0.0.2")
        # 非回环来源最多用 max_connections - reserved = 3 个槽位
        assert httpd._try_admit(("10.0.0.3", 1)) is None
        for ip in ("127.0.0.1", "::1", "127.0.0.2"):
            assert httpd._try_admit((ip, 1)) == ip
            admitted.append(ip)
        assert httpd._connection_slots._value == 0
        assert httpd._try_admit(("127.0.0.3", 1)) is None
        for ip in admitted:
            httpd._release_slot(ip)
        assert httpd._connection_slots._value == 6
        assert httpd._active_total == 0
        assert httpd._active_by_ip == {}
        assert httpd._try_admit(("10.0.0.1", 4)) == "10.0.0.1"
        httpd._release_slot("10.0.0.1")
    finally:
        httpd.server_close()


def test_quiet_server_rejects_excess_connections_from_same_ip(store: Store) -> None:
    """审查 security-core-1：同一来源 IP 的连接超过每 IP 上限时直接关闭。"""
    httpd = _make_quiet_server(store, max_connections=4, max_connections_per_ip=2)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    port = httpd.server_address[1]
    held: list[socket.socket] = []
    try:
        for _ in range(2):
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.sendall(b"G")  # 占住槽位（慢请求头）
            held.append(sock)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and httpd._active_total < 2:
            time.sleep(0.01)
        assert httpd._active_total == 2
        head = b""
        with socket.create_connection(("127.0.0.1", port), timeout=5) as third:
            third.sendall(
                b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                b"Connection: close\r\n\r\n"
            )
            third.settimeout(1.0)
            try:
                head = third.recv(4096)
            except OSError:
                head = b""
        assert b" 200 " not in head, "超过每 IP 上限的连接应被直接关闭"
        held[0].close()
        held.pop(0)
        deadline = time.monotonic() + 3.0
        recovered = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=5) as fourth:
                    fourth.sendall(
                        b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    fourth.settimeout(1.0)
                    body = b""
                    while True:
                        chunk = fourth.recv(4096)
                        if not chunk:
                            break
                        body += chunk
                if b" 200 " in body:
                    recovered = True
                    break
            except OSError:
                time.sleep(0.05)
        assert recovered
    finally:
        for sock in held:
            sock.close()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- security-core-2


def test_server_rejects_oversized_header_block(
    auth_api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-2：请求头总字节超过上限直接回 431（且早于鉴权）。"""
    assert server_mod.MAX_HEADER_BYTES == 64 * 1024
    monkeypatch.setattr(server_mod, "MAX_HEADER_BYTES", 200)
    port = int(str(auth_api).rsplit(":", 1)[1])
    host_line = b"Host: 127.0.0.1\r\n"  # 17 字节
    pad = b"X-Pad: " + b"a" * (184 - len(b"X-Pad: "))
    # 预算 200：Host 行吃掉 17，剩 183；下一行读满 184 字节即越界（全部字节已被读入）
    data = _raw_request(
        port,
        b"GET /api/settings HTTP/1.1\r\n" + host_line + pad,
    )
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
    assert " 431 " in head.splitlines()[0], head
    # 正常大小的请求不受影响
    status, _ = call(f"{auth_api}/api/health")
    assert status == 200


def test_relay_rejects_oversized_header_block(
    relay_server, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-2：中继同样限制请求头总字节数。"""
    assert relay.MAX_HEADER_BYTES == 64 * 1024
    _, url = relay_server
    monkeypatch.setattr(relay, "MAX_HEADER_BYTES", 200)
    parsed = urllib.parse.urlsplit(url)
    host_line = b"Host: x\r\n"  # 9 字节
    pad = b"X-Pad: " + b"a" * (192 - len(b"X-Pad: "))
    with socket.create_connection((parsed.hostname, parsed.port), timeout=5) as sock:
        sock.sendall(b"GET /healthz HTTP/1.1\r\n" + host_line + pad)
        sock.settimeout(5)
        data = b""
        while True:
            try:
                chunk = sock.recv(65536)
            except OSError:
                break
            if not chunk:
                break
            data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
    assert " 431 " in head.splitlines()[0], head


# ---------------------------------------------------------------- security-core-3


def test_relay_wake_rejects_infinite_bool_and_non_finite_port(relay_server) -> None:  # noqa: ANN001
    """审查 security-core-3：port=1e999 / Infinity / bool 都回 400，不再断连刷 traceback。"""
    _, url = relay_server
    for bad_body in (
        b'{"mac":"AA:BB:CC:DD:EE:FF","port":1e999}',
        b'{"mac":"AA:BB:CC:DD:EE:FF","port":Infinity}',
        b'{"mac":"AA:BB:CC:DD:EE:FF","port":NaN}',
        b'{"mac":"AA:BB:CC:DD:EE:FF","port":true}',
        b'{"mac":"AA:BB:CC:DD:EE:FF","port":"abc"}',
    ):
        status, data = _relay_post(url, bad_body)
        assert status == 400, (bad_body, status, data)
        assert data.get("ok") is False
    status, data = _relay_post(url, b'{"mac":"AA:BB:CC:DD:EE:FF","port":9}')
    assert status == 200 and data.get("ok") is True
    assert str(data.get("target", "")).endswith(":9")


# ---------------------------------------------------------------- security-core-4


class _PosixOsProxy:
    """只把 name 伪装成 posix，chmod 调用记下来并委托给真 os.chmod。"""

    name = "posix"

    def __init__(self, chmod_error: Exception | None = None) -> None:
        self.chmod_calls: list[tuple[str, int]] = []
        self._chmod_error = chmod_error

    def chmod(self, path: object, mode: int) -> None:
        self.chmod_calls.append((str(path), mode))
        if self._chmod_error is not None:
            raise self._chmod_error
        os.chmod(path, mode)

    def __getattr__(self, item: str):  # noqa: ANN204
        return getattr(os, item)


def test_selfcert_tightens_existing_key_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-4：两文件都在时也要把已有 key.pem 收紧到 0600。"""
    cert = tmp_path / "tls" / "cert.pem"
    key = tmp_path / "tls" / "key.pem"
    selfcert.ensure_self_signed(cert, key, bits=1024)
    proxy = _PosixOsProxy()
    monkeypatch.setattr(selfcert, "os", proxy)
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert (str(key), 0o600) in proxy.chmod_calls


def test_selfcert_new_key_is_tightened_after_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-4：新生成的私钥写完同样 chmod 0600。"""
    cert = tmp_path / "tls" / "cert.pem"
    key = tmp_path / "tls" / "key.pem"
    proxy = _PosixOsProxy()
    monkeypatch.setattr(selfcert, "os", proxy)
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert key.read_text(encoding="ascii").startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert (str(key), 0o600) in proxy.chmod_calls


def test_selfcert_chmod_failure_refuses_to_continue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-4：权限收不紧要拒绝继续，且不能把旧私钥截成空文件。"""
    cert = tmp_path / "tls" / "cert.pem"
    key = tmp_path / "tls" / "key.pem"
    selfcert.ensure_self_signed(cert, key, bits=1024)
    key_before = key.read_bytes()
    proxy = _PosixOsProxy(chmod_error=PermissionError("denied"))
    monkeypatch.setattr(selfcert, "os", proxy)
    with pytest.raises(PermissionError, match="0600"):
        selfcert.ensure_self_signed(cert, key, bits=1024)
    assert key.read_bytes() == key_before
    # 只有私钥在、证书缺失（走重新生成）：先收紧再覆写，失败时旧私钥保持完整
    cert.unlink()
    with pytest.raises(PermissionError, match="0600"):
        selfcert.ensure_self_signed(cert, key, bits=1024)
    assert key.read_bytes() == key_before
    assert not cert.exists()


# ---------------------------------------------------------------- security-core-5


def _server_header_of(port: int, request: bytes) -> tuple[str, str]:
    data = _raw_request(port, request)
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
    lines = head.split("\r\n")
    server_lines = [line for line in lines if line.lower().startswith("server:")]
    assert server_lines, head
    return lines[0], server_lines[0].split(":", 1)[1].strip()


def test_server_header_hides_python_version(auth_api) -> None:  # noqa: ANN001
    """审查 security-core-5：401/404/501 等响应都不带宿主 Python 精确版本。"""
    port = int(str(auth_api).rsplit(":", 1)[1])
    expected = f"campusnet/{__version__}"
    cases = (
        (b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", " 200 "),
        (b"GET /api/settings HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", " 401 "),
        (b"FOO /x HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", " 501 "),
    )
    for request, status_token in cases:
        status_line, server_header = _server_header_of(port, request)
        assert status_token in status_line, status_line
        assert server_header == expected
        assert "Python" not in server_header


def test_relay_server_header_hides_python_version(relay_server) -> None:  # noqa: ANN001
    """审查 security-core-5：中继的 Server 头同样不带 Python 版本。"""
    _, url = relay_server
    parsed = urllib.parse.urlsplit(url)
    for request, status_token in (
        (b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n", " 200 "),
        (b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n", " 404 "),
    ):
        with socket.create_connection((parsed.hostname, parsed.port), timeout=5) as sock:
            sock.sendall(request)
            sock.settimeout(5)
            data = b""
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        lines = data.split(b"\r\n\r\n", 1)[0].decode("latin1").split("\r\n")
        server_lines = [line for line in lines if line.lower().startswith("server:")]
        assert server_lines, lines
        assert status_token in lines[0], lines[0]
        assert server_lines[0].split(":", 1)[1].strip() == "campusnet-relay"
        assert "Python" not in server_lines[0]


# ---------------------------------------------------------------- storage-config-5


@pytest.mark.parametrize("bad", [float("inf"), float("nan"), True, 2000.0])
def test_decrypt_blob_rejects_non_integer_iterations(bad: object) -> None:
    """审查 storage-config-5：非整数 iterations 统一抛 CredentialExportError。"""
    envelope = crypto.encrypt_blob(b"data", "pw", iterations=1000)
    with pytest.raises(crypto.CredentialExportError, match="参数"):
        crypto.decrypt_blob({**envelope, "iterations": bad}, "pw")


def test_decrypt_blob_missing_iterations_is_export_error() -> None:
    """缺 iterations 仍是「缺少 KDF 参数」，不是裸 KeyError。"""
    envelope = crypto.encrypt_blob(b"data", "pw", iterations=1000)
    broken = {key: value for key, value in envelope.items() if key != "iterations"}
    with pytest.raises(crypto.CredentialExportError, match="缺少 KDF 参数"):
        crypto.decrypt_blob(broken, "pw")


# ---------------------------------------------------------------- storage-config-7


def test_data_home_docstring_documents_key_location() -> None:
    """审查 storage-config-7：data_home 的文档不再说密钥落在数据根目录里。"""
    doc = paths.data_home.__doc__ or ""
    assert "数据库、日志、API 令牌" in doc
    assert "密钥都落这里" not in doc
    assert "~/.campusnet_obf.key" in doc


# ---------------------------------------------------------------- storage-config-8


def test_diagnose_uses_first_enabled_account_probe_url(
    api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 storage-config-8：/api/diagnose 用首个启用账号的 probe_url，不再读死配置。"""
    from campusnet import diagnose as diagnose_mod

    seen: dict = {}

    def fake(probe_url: str = "", **kwargs) -> diagnose_mod.Diagnosis:  # noqa: ANN003
        seen["probe_url"] = probe_url
        return diagnose_mod.Diagnosis(cause="online", summary="ok")

    monkeypatch.setattr(server_mod.diagnose_mod, "diagnose", fake)
    status, data = call(f"{api}/api/diagnose")
    assert status == 200 and data["ok"] is True
    assert seen["probe_url"] == ""

    store.add_account(
        Account(
            name="停用",
            portal_url="http://10.0.0.1/",
            probe_url="http://probe.disabled/",
            username="u",
            enabled=False,
        )
    )
    store.add_account(
        Account(
            name="启用",
            portal_url="http://10.0.0.1/",
            probe_url="http://probe.enabled/",
            username="u",
            enabled=True,
        )
    )
    status, _ = call(f"{api}/api/diagnose")
    assert status == 200
    assert seen["probe_url"] == "http://probe.enabled/"
