"""v2.18.0 全量审查 G1 修复回归（server / relay / crypto / auth / selfcert）。

覆盖 review5 发现：
- security-core-1：Expect: 100-continue 的 100 Continue 不提前起算最终响应写预算
- security-core-2：未认证的非回环连接只服务一个请求（不再 keep-alive 占满槽位）
- security-core-3：未认证的 405 不再先于鉴权门返回（不回 Allow / 方法文案）
- security-core-4：relay 拒绝重复/冲突 Content-Length 与 Transfer-Encoding+CL
- security-core-5：_clamped_float 对 NaN / ±inf 退回默认值
- security-core-6：响应写总预算随响应体大小缩放
- storage-config-2：CAMPUSNET_KEY_FILE 指向目录时报错、不改名备份
- storage-config-8：CAMPUSNET_KEY_FILE 空串/空白回退默认密钥路径
- storage-config-9：crypto/auth/selfcert 权限收紧不把只读文件的写位补回
- tests-quality-8：serve(blocking=False) 的后台线程用 0.01s 轮询
- monitor-concurrency-4：/api/usage/sample 响应透传 skipped
"""

from __future__ import annotations

import base64
import http.client
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from campusnet import auth as auth_mod
from campusnet import crypto, relay, selfcert
from campusnet import server as server_mod
from campusnet.auth import ApiAuth
from campusnet.monitor import MonitorManager
from campusnet.storage import Store

RELAY_TOKEN = "t" * 32
MAC = "AA:BB:CC:DD:EE:FF"
TOKEN = "t" * 43


class _Api(str):
    pass


def _start_api(
    store: Store, auth: ApiAuth | None = None, auth_required: bool = False
) -> tuple[ThreadingHTTPServer, threading.Thread, _Api]:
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
    auth = ApiAuth(token=TOKEN)
    httpd, thread, base = _start_api(store, auth=auth, auth_required=True)
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def call(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:  # noqa: ANN001
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


def _port_of(base: str) -> int:
    return int(str(base).rsplit(":", 1)[1])


def _read_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes]:
    """从原始 socket 读一条 HTTP 响应（按 Content-Length 读满正文）。"""
    sock.settimeout(30)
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


def _http(
    port: int,
    method: str,
    path: str,
    *,
    token: str = "",
    body: object = None,
) -> tuple[int, dict[str, str], dict]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        headers: dict[str, str] = {}
        raw = None
        if token:
            headers["X-CampusNet-Token"] = token
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        try:
            payload = json.loads(data.decode("utf-8")) if data else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = {}
        return (
            resp.status,
            {key.lower(): value for key, value in resp.getheaders()},
            payload,
        )
    finally:
        conn.close()


# ---------------------------------------------------------------- security-core-1


def test_expect_100_continue_does_not_start_write_budget(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-1：100 Continue 的临时写不占最终响应的写总预算。

    审查 fix-regressions-3：原断言只靠「慢处理 0.4s > WRITE_TIMEOUT 0.25s 仍 200」
    守不住 handle_expect_100 覆盖——_send 里 start_response(len(body)) 本来就会
    重置截止时间，把覆盖删掉也照样绿。这里在路由入口（写完 100 Continue 之后、
    _send 之前）直接断言写出器的 deadline 已被 handle_expect_100 清掉。
    """
    monkeypatch.setattr(server_mod, "WRITE_TIMEOUT", 0.25)
    handler = server_mod.build_handler(store, MonitorManager())
    deadline_at_entry: list[float | None] = []

    def slow(_ctx, h) -> None:  # noqa: ANN001
        # 100 Continue 已写出（write 会把 _deadline 设为非 None）；只有
        # handle_expect_100 的覆盖会在进入处理器前把它重置回 None。
        deadline_at_entry.append(getattr(h.wfile, "_deadline", "missing"))
        time.sleep(0.4)
        h._send(200, {"ok": True, "slow": True})

    handler.routes[("POST", "/api/slow")] = slow
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    port = httpd.server_address[1]
    body = b'{"hello": 1}'
    request = (
        b"POST /api/slow HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"Expect: 100-continue\r\nContent-Type: application/json\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\n"
        b"Connection: close\r\n\r\n"
    )
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
            sock.settimeout(30)
            sock.sendall(request)
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = sock.recv(4096)
                assert chunk, "带 Expect 的请求应先收到 100 Continue"
                head += chunk
            assert head.startswith(b"HTTP/1.1 100 "), head
            rest = head.split(b"\r\n\r\n", 1)[1]
            sock.sendall(body)
            data = rest
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        final_head, _, final_body = data.partition(b"\r\n\r\n")
        assert final_head
        assert b" 200 " in final_head.split(b"\r\n")[0], final_head
        payload = json.loads(final_body.decode("utf-8"))
        assert payload == {"ok": True, "slow": True}
        assert deadline_at_entry == [None], (
            "handle_expect_100 必须在 100 Continue 写出后重置写总预算（_deadline=None）"
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- security-core-2


def test_unauthenticated_non_loopback_connection_closes_after_one_request(
    auth_api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-2：未认证的非回环连接只服务一个请求就关连接。"""
    monkeypatch.setattr(server_mod, "_is_loopback_ip", lambda ip: False)
    port = _port_of(auth_api)
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        status, headers, _body = _read_response(sock)
        assert status == 200
        assert headers.get("connection", "").lower() == "close"
        sock.settimeout(10)
        assert sock.recv(100) == b"", "未认证的非回环连接应在响应后关闭"


def test_unauthenticated_non_loopback_options_closes_connection(
    auth_api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """OPTIONS 也走同一条 keep-alive 策略，不能成为占槽的后门。"""
    monkeypatch.setattr(server_mod, "_is_loopback_ip", lambda ip: False)
    port = _port_of(auth_api)
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(b"OPTIONS /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        sock.settimeout(30)
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    assert b" 204 " in data.split(b"\r\n", 1)[0], data
    assert b"connection: close" in data.lower()


def test_authenticated_non_loopback_connection_keeps_alive(
    auth_api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """已认证的非回环连接照常 keep-alive，同一连接可继续发请求。"""
    monkeypatch.setattr(server_mod, "_is_loopback_ip", lambda ip: False)
    port = _port_of(auth_api)
    auth_header = f"Authorization: Bearer {TOKEN}\r\n".encode("ascii")
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(
            b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n" + auth_header + b"\r\n"
        )
        status, headers, _body = _read_response(sock)
        assert status == 200
        assert headers.get("connection", "").lower() != "close"
        sock.sendall(
            b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n" + auth_header
            + b"Connection: close\r\n\r\n"
        )
        status2, _headers2, _body2 = _read_response(sock)
        assert status2 == 200


def test_loopback_unauthenticated_connection_keeps_alive(auth_api: _Api) -> None:
    """本机回环不受限制：同一连接连续两个请求仍正常。"""
    port = _port_of(auth_api)
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        status, headers, _body = _read_response(sock)
        assert status == 200
        assert headers.get("connection", "").lower() != "close"
        sock.sendall(
            b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Connection: close\r\n\r\n"
        )
        status2, _headers2, _body2 = _read_response(sock)
        assert status2 == 200


# ---------------------------------------------------------------- security-core-3


def test_unauthenticated_method_mismatch_returns_401_without_allow(
    auth_api: _Api,
) -> None:
    """审查 security-core-3：未认证时不回 405 / Allow，统一 401。"""
    port = _port_of(auth_api)
    for method, path in (
        ("POST", "/api/settings"),
        ("DELETE", "/api/health"),
        ("POST", "/api/accounts/1"),
    ):
        status, headers, data = _http(
            port, method, path, body={} if method != "DELETE" else None
        )
        assert status == 401, (method, path, status, data)
        assert "allow" not in headers, (method, path, headers)
        assert data.get("ok") is False
        assert "只支持" not in str(data.get("error", ""))
    # 不存在的 /api/ 路径同样统一 401，不泄露路由是否存在
    status, headers, _ = _http(port, "GET", "/api/no-such-route")
    assert status == 401 and "allow" not in headers
    # 带有效令牌时才给出 405 + Allow 与方法文案
    status, headers, data = _http(port, "POST", "/api/settings", token=TOKEN, body={})
    assert status == 405
    assert "GET" in headers.get("allow", "") and "PUT" in headers.get("allow", "")
    assert "只支持" in str(data.get("error", ""))
    # 公开探活接口仍免认证
    status, _, _ = _http(port, "GET", "/api/health")
    assert status == 200


# ---------------------------------------------------------------- security-core-4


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
        yield httpd, httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize(
    "framing,expected_error",
    [
        ("Content-Length: 29\r\nContent-Length: 29", "Content-Length 无效"),
        ("Content-Length: 29\r\nContent-Length: 9999", "Content-Length 无效"),
        ("Transfer-Encoding: chunked\r\nContent-Length: 29", "Transfer-Encoding"),
    ],
)
def test_relay_rejects_conflicting_framing_headers(
    relay_server, framing: str, expected_error: str
) -> None:  # noqa: ANN001
    """审查 security-core-4：重复/冲突 CL 与 TE+CL 一律 400（与 server 同口径）。"""
    _httpd, port = relay_server
    request = (
        b"POST /wake HTTP/1.1\r\nHost: x\r\n"
        + f"Authorization: Bearer {RELAY_TOKEN}\r\n{framing}\r\n\r\n".encode("ascii")
    )
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(request)
        sock.settimeout(30)
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    status_line = data.split(b"\r\n", 1)[0]
    assert b" 400 " in status_line, data
    assert expected_error in data.decode("utf-8", "replace")


def test_relay_normal_wake_still_succeeds(relay_server) -> None:  # noqa: ANN001
    """同口径校验不能误伤正常请求。"""
    _httpd, port = relay_server
    body = json.dumps({"mac": MAC}).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        conn.request(
            "POST",
            "/wake",
            body=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {RELAY_TOKEN}",
            },
        )
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()
    assert resp.status == 200 and data["ok"] is True


# ---------------------------------------------------------------- security-core-5


def test_clamped_float_treats_non_finite_as_invalid() -> None:
    """审查 security-core-5：NaN / ±inf 退回默认值，不落到上界。"""
    assert server_mod._clamped_float("nan", 5.0, 0.5, 30.0) == 5.0
    assert server_mod._clamped_float("inf", 5.0, 0.5, 30.0) == 5.0
    assert server_mod._clamped_float("-inf", 5.0, 0.5, 30.0) == 5.0
    assert server_mod._clamped_float(float("nan"), 5.0, 0.5, 30.0) == 5.0
    assert server_mod._clamped_float("10", 5.0, 0.5, 30.0) == 10.0
    assert server_mod._clamped_float("100", 5.0, 0.5, 30.0) == 30.0
    assert server_mod._clamped_float("abc", 10.0, 0.5, 30.0) == 10.0


def test_events_limit_nan_falls_back_to_default(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """?limit=nan 退回默认 200，而不是被静默顶到上界 2000。"""
    seen: list[int] = []
    original = store.list_events

    def spy(*, limit: int = 200, account_id=None):  # noqa: ANN001, ANN202
        seen.append(limit)
        return original(limit=limit, account_id=account_id)

    monkeypatch.setattr(store, "list_events", spy)
    status, data = call(f"{api}/api/events?limit=nan")
    assert status == 200 and data["ok"] is True
    assert seen == [200]


# ---------------------------------------------------------------- security-core-6


class _RateSocket:
    """按固定速率收数据的假 socket：每次 send 最多收 bytes_per_tick，消耗假时钟 delay。

    审查 tests-quality-8：以前每次 send 真实 sleep(0.05)，21 次约 1.05 秒；
    现在时间由注入的假 monotonic 时钟推进，用例降到毫秒级、不随机器抖动。
    """

    def __init__(self, bytes_per_tick: int, delay: float, clock: list[float]) -> None:
        self.bytes_per_tick = bytes_per_tick
        self.delay = delay
        self.clock = clock
        self.timeouts: list[float] = []

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)

    def send(self, data: object) -> int:
        self.clock[0] += self.delay
        return min(len(data), self.bytes_per_tick)  # type: ignore[arg-type]


def test_deadline_writer_scales_budget_with_response_size(
    monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 security-core-6：写总预算随响应体大小缩放，慢链路不截断大响应。"""
    body = b"x" * 168111  # 与 frontend/index.html 同量级
    # 8192 字节 / 50ms ≈ 160 KiB/s：整段约 1.03 秒；固定 0.2 秒预算必超时。
    # 注入假时钟：每次 send 只推进 0.05 秒，不真实 sleep（审查 tests-quality-8）。
    clock = [0.0]
    fake_time = SimpleNamespace(monotonic=lambda: clock[0])
    monkeypatch.setattr(server_mod, "time", fake_time)
    scaled = _RateSocket(bytes_per_tick=8192, delay=0.05, clock=clock)
    writer = server_mod._DeadlineWriter(scaled, 0.2)
    writer.start_response(len(body))
    started = time.monotonic()
    assert writer.write(body) == len(body)
    # 21 次分块 × 0.05 秒 ≈ 1.05 秒虚拟时间；真实耗时不到 0.5 秒。
    assert clock[0] == pytest.approx(0.05 * 21)
    assert time.monotonic() - started < 0.5

    # 对照：不告知响应体大小时仍是固定预算，到点即超时（旧行为）。
    clock2 = [0.0]
    fake_time2 = SimpleNamespace(monotonic=lambda: clock2[0])
    monkeypatch.setattr(server_mod, "time", fake_time2)
    fixed = _RateSocket(bytes_per_tick=8192, delay=0.05, clock=clock2)
    writer2 = server_mod._DeadlineWriter(fixed, 0.2)
    writer2.start_response()
    with pytest.raises(TimeoutError):
        writer2.write(body)
    assert clock2[0] <= 0.3, "固定预算应在约 0.2 秒虚拟时间到点即停"


def test_send_passes_response_size_to_deadline_writer(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """_send 把响应体字节数交给写总预算（静态首页 168 KB 量级）。"""
    seen: list[int] = []
    original = server_mod._DeadlineWriter.start_response

    def spy(self, expected_bytes: int = 0) -> None:  # noqa: ANN001
        seen.append(expected_bytes)
        original(self, expected_bytes)

    monkeypatch.setattr(server_mod._DeadlineWriter, "start_response", spy)
    index_size = len((server_mod.FRONTEND_DIR / "index.html").read_bytes())
    with urllib.request.urlopen(f"{api}/", timeout=30) as resp:
        assert resp.status == 200
        assert len(resp.read()) == index_size
    assert index_size in seen and index_size > 100_000


# ---------------------------------------------------------------- storage-config-2 / storage-config-8


def test_local_key_refuses_directory_without_renaming(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:  # noqa: ANN001
    """审查 storage-config-2：密钥路径是目录时报错，绝不把整个目录改名备份。"""
    directory = tmp_path / "somedir"
    directory.mkdir()
    (directory / "important.txt").write_text("keep", encoding="utf-8")
    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", str(directory))

    with pytest.raises(RuntimeError, match="不是普通文件"):
        crypto._local_key()

    assert directory.is_dir()
    assert (directory / "important.txt").read_text(encoding="utf-8") == "keep"
    assert list(tmp_path.glob("somedir.corrupt-*.bak")) == []


def test_local_key_blank_env_falls_back_to_default_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:  # noqa: ANN001
    """审查 storage-config-8：CAMPUSNET_KEY_FILE 空串/空白回退默认密钥路径。"""
    default = tmp_path / "default-obf.key"
    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    monkeypatch.setattr(crypto, "_key_file_path", lambda: str(default))
    for blank in ("", "   "):
        monkeypatch.setenv("CAMPUSNET_KEY_FILE", blank)
        if default.exists():
            default.unlink()
        key = crypto._local_key()
        assert len(key) == 32
        assert default.is_file()
        assert crypto._local_key() == key

    # 前后带空白的密钥路径同样先 strip 再使用（落到 padded.key，不是带空格的名字）
    padded = tmp_path / "padded.key"
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", f"  {padded}  ")
    padded_key = crypto._local_key()
    assert len(padded_key) == 32
    assert padded.is_file()
    assert crypto._local_key() == padded_key


# ---------------------------------------------------------------- storage-config-9


class _FakePosixOs:
    """os 代理：name 伪装 posix，stat 返回指定权限位，os.chmod 调用被记录。"""

    name = "posix"

    def __init__(self, mode: int) -> None:
        self.mode = mode
        self.chmod_calls: list[tuple[str, int]] = []

    def stat(self, path: object, *args: object, **kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(st_mode=self.mode)

    def chmod(self, path: object, mode: int) -> None:
        self.chmod_calls.append((str(path), mode))

    def __getattr__(self, item: str):  # noqa: ANN204
        return getattr(os, item)


def _record_chmod(monkeypatch, module) -> list[tuple[str, int]]:  # noqa: ANN001
    """记录 module.Path.chmod 的调用，不真的动 Windows 只读位。"""
    calls: list[tuple[str, int]] = []

    def recording(path, mode, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        calls.append((str(path), mode))

    monkeypatch.setattr(module.Path, "chmod", recording)
    return calls


def test_crypto_key_permission_does_not_re_add_write_bit(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:  # noqa: ANN001
    """审查 storage-config-9：只读密钥只摘组/其他位（0444→0400），有写位才 0600。"""
    key_file = tmp_path / "obf.key"
    key = crypto.secrets.token_bytes(32)
    key_file.write_text(
        base64.urlsafe_b64encode(key).decode("ascii"), encoding="utf-8"
    )
    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", str(key_file))

    monkeypatch.setattr(crypto, "os", _FakePosixOs(0o100400))
    calls = _record_chmod(monkeypatch, crypto)
    assert crypto._local_key() == key
    assert calls == [(str(key_file), 0o400)]

    monkeypatch.setattr(crypto, "os", _FakePosixOs(0o100444))
    calls = _record_chmod(monkeypatch, crypto)
    assert crypto._local_key() == key
    assert calls == [(str(key_file), 0o400)]

    monkeypatch.setattr(crypto, "os", _FakePosixOs(0o100644))
    calls = _record_chmod(monkeypatch, crypto)
    assert crypto._local_key() == key
    assert calls == [(str(key_file), 0o600)]


def test_auth_token_permission_does_not_re_add_write_bit(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:  # noqa: ANN001
    """审查 storage-config-9：只读令牌文件只摘组/其他位，不补回写位。"""
    token_file = tmp_path / "console.api-token"
    token = "a" * 40
    token_file.write_text(token + "\n", encoding="utf-8")

    monkeypatch.setattr(auth_mod, "os", _FakePosixOs(0o100400))
    calls = _record_chmod(monkeypatch, auth_mod)
    assert ApiAuth(token_file).token == token
    assert calls == [(str(token_file), 0o400)]

    monkeypatch.setattr(auth_mod, "os", _FakePosixOs(0o100444))
    calls = _record_chmod(monkeypatch, auth_mod)
    assert ApiAuth(token_file).token == token
    assert calls == [(str(token_file), 0o400)]

    monkeypatch.setattr(auth_mod, "os", _FakePosixOs(0o100644))
    calls = _record_chmod(monkeypatch, auth_mod)
    assert ApiAuth(token_file).token == token
    assert calls == [(str(token_file), 0o600)]


def test_selfcert_key_permission_does_not_re_add_write_bit(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:  # noqa: ANN001
    """审查 storage-config-9：只读 TLS 私钥不补回写位，有写位才收紧到 0600。"""
    cert = tmp_path / "tls" / "cert.pem"
    key = tmp_path / "tls" / "key.pem"
    selfcert.ensure_self_signed(cert, key, bits=1024)

    monkeypatch.setattr(selfcert, "os", _FakePosixOs(0o100400))
    readonly = selfcert.os
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert readonly.chmod_calls == [(str(key), 0o400)]

    monkeypatch.setattr(selfcert, "os", _FakePosixOs(0o100444))
    loose_readonly = selfcert.os
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert loose_readonly.chmod_calls == [(str(key), 0o400)]

    monkeypatch.setattr(selfcert, "os", _FakePosixOs(0o100644))
    writable = selfcert.os
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert writable.chmod_calls == [(str(key), 0o600)]


# ---------------------------------------------------------------- tests-quality-8


class _FakeLock:
    def __init__(self) -> None:
        self.releases = 0

    def acquire(self) -> bool:
        return True

    def holder_pid(self) -> int:
        return 4321

    def release(self) -> None:
        self.releases += 1


class _FakeManager:
    def start(self, store) -> None:  # noqa: ANN001
        return None

    def stop(self) -> None:
        return None


def test_serve_non_blocking_thread_uses_short_poll_interval(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 tests-quality-8：生产 serve(blocking=False) 的后台线程也传 poll_interval。"""
    seen: dict = {}

    class _FakeServer:
        def __init__(self, address, handler):  # noqa: ANN001
            self.server_address = address
            self.daemon_threads = False

        def serve_forever(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
            seen["kwargs"] = kwargs

        def shutdown(self) -> None:
            return None

        def server_close(self) -> None:
            return None

    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", lambda path: _FakeLock())
    monkeypatch.setattr(server_mod, "MonitorManager", lambda: _FakeManager())
    monkeypatch.setattr(server_mod, "ApiAuth", lambda *a, **k: object())
    monkeypatch.setattr(
        server_mod.ports, "resolve_ports", lambda spec, **kw: {p: p for p in spec}
    )
    monkeypatch.setattr(server_mod, "_QuietServer", _FakeServer)

    httpd = server_mod.serve(
        store=store, host="127.0.0.1", port=12345, blocking=False, autostart=False
    )
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and "kwargs" not in seen:
        time.sleep(0.01)
    assert seen.get("kwargs") == {"poll_interval": 0.01}
    httpd.shutdown()
    httpd.server_close()


# ---------------------------------------------------------------- monitor-concurrency-4


def test_usage_sample_response_passes_through_skipped_busy(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-4：采样锁被占用时响应透传 skipped=busy。"""
    monkeypatch.setattr(
        server_mod.usage_mod,
        "sample",
        lambda store, account_id=0, timeout=6.0: {
            "ok": True,
            "skipped": "busy",
            "items": [],
        },
    )
    status, data = call(f"{api}/api/usage/sample", "POST", {"account": 0})
    assert status == 200 and data["ok"] is True
    assert data["skipped"] == "busy"
    assert data["usage"] == [] and data["saved"] == 0


def test_usage_sample_normal_response_has_no_skipped(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """正常采样结果不带 skipped 字段，保持原响应形状。"""
    monkeypatch.setattr(
        server_mod.usage_mod,
        "sample",
        lambda store, account_id=0, timeout=6.0: {
            "ok": True,
            "items": [{"account_id": 1}],
            "alerts": [],
            "saved": 1,
            "error": "",
        },
    )
    status, data = call(f"{api}/api/usage/sample", "POST", {})
    assert status == 200
    assert "skipped" not in data
    assert data["usage"] == [{"account_id": 1}] and data["saved"] == 1
