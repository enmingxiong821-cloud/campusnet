"""WOL 中继：客户端 + 服务端（本地回环，不触网、不发真广播）。"""

from __future__ import annotations

import http.client
import json
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from campusnet import relay

TOKEN = "t" * 32
MAC = "AA:BB:CC:DD:EE:FF"


@pytest.fixture()
def relay_server(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    calls: list[tuple[str, str, int]] = []

    def fake_wake(mac: str, broadcast: str, port: int) -> str:
        calls.append((mac, broadcast, port))
        return f"{broadcast}:{port}"

    monkeypatch.setattr("campusnet.relay.power.wake", fake_wake)
    httpd = relay.make_server("127.0.0.1", 0, TOKEN, (MAC,))
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}", calls
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_normalize_mac() -> None:
    assert relay.normalize_mac("aa-bb-cc-dd-ee-ff") == MAC
    with pytest.raises(relay.RelayError):
        relay.normalize_mac("AA:BB")


def test_client_wakes_and_passes_params(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    result = relay.wake_via_relay(url, MAC.lower(), TOKEN, broadcast="255.255.255.255", port=7)
    assert result["ok"] is True and result["mac"] == MAC
    assert calls == [(MAC, "255.255.255.255", 7)]


def test_client_rejects_wrong_token_and_mac(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    with pytest.raises(relay.RelayError) as exc:
        relay.wake_via_relay(url, MAC, "bad")
    assert "令牌" in str(exc.value)
    with pytest.raises(relay.RelayError) as exc:
        relay.wake_via_relay(url, "11:22:33:44:55:66", TOKEN)
    assert "白名单" in str(exc.value)
    assert calls == []


def test_client_rejects_bad_broadcast_and_url(relay_server) -> None:  # noqa: ANN001
    url, _ = relay_server
    with pytest.raises(relay.RelayError) as exc:
        relay.wake_via_relay(url, MAC, TOKEN, broadcast="8.8.8.8")
    assert "广播" in str(exc.value)
    with pytest.raises(relay.RelayError):
        relay.wake_via_relay("ftp://x", MAC, TOKEN)


def test_health_is_public(relay_server) -> None:  # noqa: ANN001
    url, _ = relay_server
    with urllib.request.urlopen(url + "/healthz", timeout=5) as resp:
        data = json.loads(resp.read().decode())
    assert data["ok"] is True and data["service"] == "campusnet-wol-relay"


def test_make_server_requires_token() -> None:
    with pytest.raises(relay.RelayError):
        relay.make_server("127.0.0.1", 0, "")


def test_unknown_path_404(relay_server) -> None:  # noqa: ANN001
    url, _ = relay_server
    try:
        urllib.request.urlopen(url + "/nope", timeout=5)
    except urllib.error.HTTPError as exc:
        assert exc.code == 404
    else:  # pragma: no cover
        raise AssertionError("应返回 404")


# ---------------------------------------------------------------- 服务端校验 / 限速 / 鉴权（审查 P2-47）


def _raw_request(
    url: str,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    content_length: str | None = None,
) -> tuple[int, dict]:
    parsed = urllib.parse.urlsplit(url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
    try:
        conn.putrequest(method, path)
        for key, value in (headers or {}).items():
            conn.putheader(key, value)
        if content_length is not None:
            conn.putheader("Content-Length", content_length)
        conn.endheaders()
        if body:
            conn.send(body)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, json.loads(data.decode("utf-8"))
    finally:
        conn.close()


def _post_json(
    url: str, payload: object, *, token: str = TOKEN, path: str = "/wake", header: str = "Authorization"
) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if header == "Authorization":
        headers["Authorization"] = f"Bearer {token}"
    elif token:
        headers[header] = token
    raw = json.dumps(payload).encode("utf-8")
    return _raw_request(url, "POST", path, headers=headers, body=raw, content_length=str(len(raw)))


def test_x_wol_token_header_fallback(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    status, data = _post_json(url, {"mac": MAC}, token=TOKEN, header="X-WOL-Token")
    assert status == 200 and data["ok"] is True
    assert calls == [(MAC, "255.255.255.255", 9)]

    status, data = _post_json(url, {"mac": MAC}, token="bad", header="X-WOL-Token")
    assert status == 401 and "令牌" in data["error"]

    # Authorization 不是 Bearer 时回退到 X-WOL-Token
    headers = {"Content-Type": "application/json", "Authorization": "Basic xyz", "X-WOL-Token": TOKEN}
    raw = json.dumps({"mac": MAC}).encode("utf-8")
    status, data = _raw_request(url, "POST", "/wake", headers=headers, body=raw, content_length=str(len(raw)))
    assert status == 200 and data["ok"] is True
    assert len(calls) == 2


def test_rate_limit_blocks_after_repeated_bad_tokens(
    relay_server, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    url, calls = relay_server
    monkeypatch.setattr(relay, "MAX_PER_MINUTE", 3)
    for _ in range(3):
        status, data = _post_json(url, {"mac": MAC}, token="bad")
        assert status == 401 and "令牌" in data["error"]
    status, data = _post_json(url, {"mac": MAC}, token="bad")
    assert status == 429 and "频繁" in data["error"]
    # 限速期间连正确令牌也拒绝，且不会真的发唤醒包
    status, data = _post_json(url, {"mac": MAC})
    assert status == 429
    assert calls == []


def test_body_length_and_json_validation(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    auth = {"Authorization": f"Bearer {TOKEN}"}

    status, data = _raw_request(url, "POST", "/wake", headers=auth)
    assert status == 400 and "请求体为空或过大" in data["error"]

    status, data = _raw_request(url, "POST", "/wake", headers=auth, content_length="0")
    assert status == 400 and "请求体为空或过大" in data["error"]

    status, data = _raw_request(url, "POST", "/wake", headers=auth, content_length="abc")
    assert status == 400 and "Content-Length 非法" in data["error"]

    oversized = b"x" * (relay.MAX_BODY + 1)
    status, data = _raw_request(
        url, "POST", "/wake", headers=auth, body=oversized, content_length=str(len(oversized))
    )
    assert status == 400 and "请求体为空或过大" in data["error"]

    bad_json = b"not json"
    status, data = _raw_request(
        url, "POST", "/wake", headers=auth, body=bad_json, content_length=str(len(bad_json))
    )
    assert status == 400 and "合法 JSON" in data["error"]

    not_object = b'["x"]'
    status, data = _raw_request(
        url, "POST", "/wake", headers=auth, body=not_object, content_length=str(len(not_object))
    )
    assert status == 400 and "JSON 对象" in data["error"]
    assert calls == []


def test_post_unknown_path_404(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    status, data = _post_json(url, {"mac": MAC}, path="/nope")
    assert status == 404 and data["error"] == "not found"
    assert calls == []


def test_mac_broadcast_and_port_validation(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    status, data = _post_json(url, {"mac": "AA:BB"})
    assert status == 400 and "MAC" in data["error"]

    status, data = _post_json(url, {"mac": "11:22:33:44:55:66"})
    assert status == 403 and "白名单" in data["error"]

    status, data = _post_json(url, {"mac": MAC, "broadcast": "8.8.8.8"})
    assert status == 400 and "广播" in data["error"]

    for bad_port in (0, -1, 70000):
        status, data = _post_json(url, {"mac": MAC, "port": bad_port})
        assert status == 400 and "端口超出 1-65535" in data["error"]

    status, data = _post_json(url, {"mac": MAC, "port": "abc"})
    assert status == 400 and "端口非法" in data["error"]

    # 不传 port 走默认 9；传合法端口按原值发
    status, data = _post_json(url, {"mac": MAC})
    assert status == 200 and data["target"].endswith(":9")
    status, data = _post_json(url, {"mac": MAC, "port": 7})
    assert status == 200 and data["target"].endswith(":7")
    assert calls == [(MAC, "255.255.255.255", 9), (MAC, "255.255.255.255", 7)]


def test_wake_failure_returns_400(relay_server, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    url, _ = relay_server

    def boom(mac, broadcast, port):  # noqa: ANN001, ANN202
        raise relay.power.PowerError("网卡不可用")

    monkeypatch.setattr(relay.power, "wake", boom)
    status, data = _post_json(url, {"mac": MAC})
    assert status == 400 and "网卡不可用" in data["error"]


def test_broadcast_allowed_uses_local_networks(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        relay.power,
        "local_ipv4_networks",
        lambda: [("192.168.1.0", 24), ("bad-ip", 24), ("10.0.0.0", 99)],
    )
    allowed = relay._local_broadcasts()
    assert "255.255.255.255" in allowed and "192.168.1.255" in allowed
    assert relay._broadcast_allowed("192.168.1.255") is True
    assert relay._broadcast_allowed("8.8.8.8") is False
    assert relay._broadcast_allowed("not-an-ip") is False


def test_allowed_macs_from_env_and_whitelist_normalization(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(relay.ALLOW_ENV, " aa:bb:cc:dd:ee:ff , ,11-22-33-44-55-66 ")
    assert relay.allowed_macs_from_env() == ("aa:bb:cc:dd:ee:ff", "11-22-33-44-55-66")
    monkeypatch.delenv(relay.ALLOW_ENV, raising=False)
    assert relay.allowed_macs_from_env() == ()
    with pytest.raises(relay.RelayError):
        relay.make_server("127.0.0.1", 0, TOKEN, ("not-a-mac",))


def test_server_normalizes_whitelist_entries(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, int]] = []
    monkeypatch.setattr(
        relay.power, "wake", lambda mac, broadcast, port: (calls.append((mac, broadcast, port)), "t")[1]
    )
    httpd = relay.make_server("127.0.0.1", 0, TOKEN, ("aa-bb-cc-dd-ee-ff",))
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}"
        status, data = _post_json(url, {"mac": "aa-bb-cc-dd-ee-ff"})
        assert status == 200 and data["mac"] == MAC
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
    assert calls == [(MAC, "255.255.255.255", 9)]


@pytest.fixture()
def stub_server():  # noqa: ANN201
    """可编程返回的假中继服务端，测客户端的错误映射。"""
    state: dict = {"status": 200, "body": b"", "content_type": "application/json"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            body = state["body"]
            self.send_response(state["status"])
            self.send_header("Content-Type", state["content_type"])
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}", state
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_client_error_mappings(stub_server) -> None:  # noqa: ANN001
    url, state = stub_server

    state.update(status=404, body=b'{"error": "bad zone"}')
    with pytest.raises(relay.RelayError, match="中继拒绝：bad zone"):
        relay.wake_via_relay(url, MAC, TOKEN)

    state.update(status=500, body=b"oops", content_type="text/plain")
    with pytest.raises(relay.RelayError, match="中继拒绝：oops"):
        relay.wake_via_relay(url, MAC, TOKEN)

    state.update(status=502, body=b"")
    with pytest.raises(relay.RelayError, match="中继拒绝：HTTP 502"):
        relay.wake_via_relay(url, MAC, TOKEN)

    state.update(status=200, body=b"not json")
    with pytest.raises(relay.RelayError, match="响应无法解析（HTTP 200）"):
        relay.wake_via_relay(url, MAC, TOKEN)

    state.update(status=200, body=b'{"ok": false, "error": "nope"}')
    with pytest.raises(relay.RelayError, match="中继未确认成功：nope"):
        relay.wake_via_relay(url, MAC, TOKEN)

    state.update(status=200, body=b'{"ok": false}')
    with pytest.raises(relay.RelayError, match="中继未确认成功"):
        relay.wake_via_relay(url, MAC, TOKEN)

    state.update(status=200, body=b'{"ok": true, "mac": "AA:BB:CC:DD:EE:FF"}')
    assert relay.wake_via_relay(url, MAC, TOKEN)["ok"] is True

    with pytest.raises(relay.RelayError, match="令牌"):
        relay.wake_via_relay(url, MAC, "")


def test_client_connection_failure(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    """连不上中继 → RelayError。

    tests-quality-6：打桩 opener 立即抛连接被拒，不真连死端口（Windows 连 127.0.0.1
    未监听端口要 ~1s）。
    """

    class _RefusedOpener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN201
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

    monkeypatch.setattr(relay.urllib.request, "build_opener", lambda *a, **k: _RefusedOpener())
    with pytest.raises(relay.RelayError, match="连不上中继"):
        relay.wake_via_relay("http://127.0.0.1:1", MAC, TOKEN, timeout=1.0)


def test_run_relay_token_env_and_shutdown(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet.cli import power as cli_power

    monkeypatch.delenv(relay.TOKEN_ENV, raising=False)
    args = SimpleNamespace(token=None, allow_mac=None, host="127.0.0.1", port=8787)
    assert cli_power._run_relay(args) == 2
    err = capsys.readouterr().err
    assert "令牌" in err and relay.TOKEN_ENV in err

    monkeypatch.setenv(relay.TOKEN_ENV, "env-token")
    seen: dict = {}

    class FakeServer:
        def serve_forever(self) -> None:
            raise KeyboardInterrupt

        def server_close(self) -> None:
            seen["closed"] = True

    def fake_make_server(host, port, token, allowed):  # noqa: ANN001, ANN202
        seen.update(host=host, port=port, token=token, allowed=allowed)
        return FakeServer()

    monkeypatch.setattr(relay, "make_server", fake_make_server)
    monkeypatch.setattr(relay, "allowed_macs_from_env", lambda: ("AA:BB:CC:DD:EE:FF",))
    rc = cli_power._run_relay(args)
    out = capsys.readouterr()
    assert rc == 0
    assert seen["token"] == "env-token" and seen["allowed"] == ("AA:BB:CC:DD:EE:FF",)
    assert seen["closed"] is True
    assert "WOL 中继已启动" in out.out and "MAC 白名单" in out.out and "正在停止中继" in out.out


def test_run_relay_allow_mac_args_and_start_failures(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet.cli import power as cli_power

    class QuietServer:
        def serve_forever(self) -> None:
            return

        def server_close(self) -> None:
            return

    seen: dict = {}

    def fake_make_server(host, port, token, allowed):  # noqa: ANN001, ANN202
        seen.update(host=host, port=port, token=token, allowed=allowed)
        return QuietServer()

    monkeypatch.setattr(relay, "make_server", fake_make_server)
    monkeypatch.setattr(relay, "allowed_macs_from_env", lambda: ("env-mac",))
    args = SimpleNamespace(token="tok", allow_mac=["aa:bb:cc:dd:ee:ff"], host="0.0.0.0", port=9999)
    assert cli_power._run_relay(args) == 0
    out = capsys.readouterr().out
    assert seen["token"] == "tok" and seen["allowed"] == ("aa:bb:cc:dd:ee:ff",) and seen["port"] == 9999
    assert "http://0.0.0.0:9999/wake" in out and "aa:bb:cc:dd:ee:ff" in out

    # 没有白名单时不打印白名单行
    monkeypatch.setattr(relay, "allowed_macs_from_env", lambda: ())
    assert cli_power._run_relay(SimpleNamespace(token="tok", allow_mac=None, host="127.0.0.1", port=8787)) == 0
    assert "MAC 白名单" not in capsys.readouterr().out

    for exc in (relay.RelayError("坏配置"), OSError("端口被占用")):
        def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
            raise exc

        monkeypatch.setattr(relay, "make_server", boom)
        rc = cli_power._run_relay(SimpleNamespace(token="tok", allow_mac=None, host="127.0.0.1", port=1))
        captured = capsys.readouterr()
        assert rc == 1 and "中继启动失败" in captured.err and str(exc) in captured.err
