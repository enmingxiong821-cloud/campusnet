"""v2.16.0 全量审查 G1（server / relay / SECURITY.md）回归测试。

覆盖：security-core-1（深层嵌套 JSON 400 不写 events）、security-core-2（中继读超时
与并发上限）、cli-api-5（null 字段回落默认值）、cli-api-7（HEAD 支持）。
"""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer

import pytest
from campusnet import relay
from campusnet import server as server_mod
from campusnet.auth import ApiAuth
from campusnet.monitor import MonitorManager
from campusnet.storage import Store

MAC = "AA:BB:CC:DD:EE:FF"
RELAY_TOKEN = "t" * 32


# ---------------------------------------------------------------- 服务端夹具


class _Api(str):
    pass


def _start_api(store: Store, auth: ApiAuth | None = None, auth_required: bool = False) -> tuple[ThreadingHTTPServer, threading.Thread, _Api]:
    manager = MonitorManager()
    handler = server_mod.build_handler(
        store, manager, auth=auth, auth_required=auth_required
    )
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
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


@pytest.fixture(autouse=True)
def _reset_pair_source_failures():
    server_mod._PAIR_SOURCE_FAILURES.clear()
    yield
    server_mod._PAIR_SOURCE_FAILURES.clear()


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


def _raw_post(url: str, path: str, body: bytes) -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


# ---------------------------------------------------------------- security-core-1


def test_public_posts_deep_json_return_400_without_events(
    auth_api: _Api, store: Store
) -> None:
    """深层嵌套 JSON（约 6 KB 即可）在公开接口上按 400 处理，不 500、不写 events。"""
    store.clear_events()
    deep_dict = b'{"a":' * 1000 + b"1" + b"}" * 1000
    deep_list = b"[" * 60000 + b"]" * 60000
    for path in ("/api/auth/login", "/api/pair/claim"):
        for body in (deep_dict, deep_list):
            status, raw = _raw_post(auth_api, path, body)
            assert status == 400, (path, status, raw[:160])
            payload = json.loads(raw.decode("utf-8"))
            assert payload["ok"] is False
    assert store.list_events(limit=200) == []
    assert server_mod._PAIR_SOURCE_FAILURES == {}


# ---------------------------------------------------------------- cli-api-5


def test_wake_plan_null_fields_fall_back_to_defaults(api: _Api) -> None:
    # 显式 null 的 name 视为缺失，而不是字面量 "None"
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": None, "mac": MAC, "schedule": "07:30"},
    )
    assert status == 400 and data["ok"] is False

    # broadcast 为 null 回落到全局广播，而不是 "None"
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": "早八", "mac": MAC, "schedule": "07:30", "broadcast": None},
    )
    assert status == 201, data
    assert data["plan"]["name"] == "早八"
    assert data["plan"]["broadcast"] == "255.255.255.255"

    # 非法广播地址在创建时就拒绝
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": "早八", "mac": MAC, "schedule": "07:30", "broadcast": "not-an-ip"},
    )
    assert status == 400 and data["ok"] is False


def test_device_null_fields_fall_back_to_defaults(api: _Api) -> None:
    status, data = call(
        f"{api}/api/devices", "POST", {"name": None, "mac": MAC}
    )
    assert status == 400 and data["ok"] is False

    status, data = call(
        f"{api}/api/devices",
        "POST",
        {"name": "树莓派", "mac": MAC, "note": None},
    )
    assert status == 201, data
    assert data["device"]["name"] == "树莓派"
    assert data["device"]["note"] == ""


# ---------------------------------------------------------------- cli-api-7


def _head_request(base: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict, bytes, int]:
    parsed = urllib.parse.urlsplit(base)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    try:
        conn.request("HEAD", path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, dict(resp.getheaders()), body, len(body)  # type: ignore[return-value]
    finally:
        conn.close()


def test_head_api_health_matches_get(api: _Api) -> None:
    with urllib.request.urlopen(f"{api}/api/health", timeout=10) as resp:
        get_body = resp.read()
        get_status = resp.status
    assert get_status == 200
    status, headers, body, _ = _head_request(api, "/api/health")
    assert status == 200
    assert body == b""
    assert int(headers.get("Content-Length", "0")) == len(get_body)


def test_head_static_root_is_supported(api: _Api) -> None:
    status, headers, body, _ = _head_request(api, "/")
    assert status == 200
    assert body == b""
    assert int(headers.get("Content-Length", "0")) > 0


def test_head_public_health_allows_cross_site_like_get(api: _Api) -> None:
    status, _, body, _ = _head_request(
        api, "/api/health", headers={"Origin": "https://foreign.invalid"}
    )
    assert status == 200 and body == b""


def test_head_non_public_api_follows_get_gates(api: _Api) -> None:
    # 非 public 的 /api/ GET/HEAD 一样要过同源校验（回环 CLI 无 Origin 放行）
    status, _, body, _ = _head_request(api, "/api/settings")
    assert status == 200 and body == b""
    status, _, _, _ = _head_request(
        api, "/api/settings", headers={"Origin": "https://foreign.invalid"}
    )
    assert status == 403


def test_options_allow_lists_head(api: _Api) -> None:
    request = urllib.request.Request(f"{api}/api/health", method="OPTIONS")
    with urllib.request.urlopen(request, timeout=5) as response:
        assert response.status == 204
        allow = response.headers.get("Allow", "")
        assert "HEAD" in allow and "GET" in allow


# ---------------------------------------------------------------- security-core-2


@pytest.fixture()
def relay_server(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    monkeypatch.setattr(
        relay.power,
        "wake",
        lambda mac, broadcast, port: f"{broadcast}:{port}",
    )
    httpd = relay.make_server("127.0.0.1", 0, RELAY_TOKEN, (MAC,))
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield httpd, f"http://127.0.0.1:{httpd.server_address[1]}"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_relay_server_is_bounded_and_has_read_timeout(relay_server) -> None:  # noqa: ANN001
    httpd, url = relay_server
    assert isinstance(httpd, relay._RelayServer)
    assert httpd.RequestHandlerClass.timeout == relay.HEADER_READ_TIMEOUT
    assert httpd.max_connections == relay.MAX_CONNECTIONS
    # 正常请求照常工作，槽位随后归还
    with urllib.request.urlopen(url + "/healthz", timeout=5) as resp:
        assert json.loads(resp.read().decode())["ok"] is True
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline and httpd._connection_slots._value != relay.MAX_CONNECTIONS:
        time.sleep(0.01)
    assert httpd._connection_slots._value == relay.MAX_CONNECTIONS


@pytest.mark.parametrize(
    "path,headers,expected",
    [
        ("/wake", {"Authorization": "Bearer wrong"}, b"401"),
        ("/nope", {}, b"404"),
    ],
)
def test_relay_reject_does_not_hang_draining_missing_body(
    relay_server, monkeypatch: pytest.MonkeyPatch, path: str, headers: dict[str, str], expected: bytes
) -> None:  # noqa: ANN001
    """未认证/未命中路径的 _reject 排空 body 必须有总时限：不发 body 也能关连接放线程。"""
    httpd, url = relay_server
    monkeypatch.setattr(relay, "DRAIN_TIMEOUT", 0.4)
    parsed = urllib.parse.urlsplit(url)
    sock = socket.create_connection((parsed.hostname, parsed.port), timeout=5)
    try:
        sock.settimeout(3.0)
        lines = [f"POST {path} HTTP/1.1", "Host: x", "Content-Length: 100"]
        lines += [f"{key}: {value}" for key, value in headers.items()]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
        data = b""
        while True:
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                pytest.fail("中继没有在排空超时后关闭连接，线程仍被卡住")
            if not chunk:
                break
            data += chunk
        assert data.startswith(b"HTTP/1.0 ") or data.startswith(b"HTTP/1.1 ")
        assert expected in data.split(b"\r\n", 1)[0]
    finally:
        sock.close()


def test_relay_body_read_timeout_closes_connection(
    relay_server, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """已授权的 POST /wake 声明了 body 却迟迟不发：到总时限回 408 并关连接。"""
    httpd, url = relay_server
    monkeypatch.setattr(relay, "BODY_READ_TIMEOUT", 0.4)
    parsed = urllib.parse.urlsplit(url)
    sock = socket.create_connection((parsed.hostname, parsed.port), timeout=5)
    try:
        sock.settimeout(3.0)
        request = (
            f"POST /wake HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {RELAY_TOKEN}\r\n"
            "Content-Length: 40\r\n\r\n"
        )
        sock.sendall(request.encode("utf-8"))
        data = b""
        while True:
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                pytest.fail("请求体读取没有总时限，连接未在超时后关闭")
            if not chunk:
                break
            data += chunk
        assert b"408" in data.split(b"\r\n", 1)[0]
    finally:
        sock.close()


def test_relay_rejects_connections_over_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(relay._RelayServer, "max_connections", 1)
    httpd = relay.make_server("127.0.0.1", 0, RELAY_TOKEN, ())
    httpd.RequestHandlerClass.timeout = 5.0
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    host, port = httpd.server_address[0], httpd.server_address[1]
    first = socket.create_connection((host, port), timeout=3)
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and httpd._connection_slots._value != 0:
            time.sleep(0.01)
        assert httpd._connection_slots._value == 0, "第一条连接应占住唯一并发槽"
        second = socket.create_connection((host, port), timeout=3)
        second.settimeout(3.0)
        try:
            assert second.recv(16) == b"", "超出并发上限的新连接应被直接关闭"
        finally:
            second.close()
    finally:
        first.close()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
