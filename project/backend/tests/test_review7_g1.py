"""review7 G1_server_core 修复回归测试。

覆盖 review7 发现：
- security-core-1：wake_via_relay 对畸形 URL、非 HTTP 响应、错误响应体读取
  超时/截断统一抛 RelayError（CLI 只打印一行失败，不甩 traceback）
- security-core-3：serve --tls 的 ensure_self_signed 失败打印 TLS 专属原因
  （列出证书/私钥路径 + 退出 1），不再被说成「数据库文件损坏」
- security-core-4：selfcert 校验证书有效期：过期/临期/尚未生效都会重新生成
- security-core-5：HTTP/1.1 及以上（含 1.2/1.9）缺 Host 一律 400；HTTP/1.0 不受影响
- security-core-6：配对失败限速加 5 分钟全局预算、IPv6 /64 聚合与来源表容量上限
- cli-api-5：resolve_ports 的 IPv6/越界端口抛 PortConfigError，serve 不再打印
  「换个端口启动 / 先关掉占用它的程序」误导提示
- cli-api-6：monitor/start interval、logout pause_seconds、speed_test streams
  只收 JSON 整数（拒 bool/float/str），与 _coerce_setting 同口径
- fix-regressions-4：PATCH/TRACE/CONNECT 等非 GET/HEAD 方法落到静态路径时回
  JSON 405 + Allow: GET, HEAD，不再 200 返回静态文件
- storage-config-2：PUT /api/settings 与 POST /api/monitor/start 热更新 interval
  后 set 监控线程的 _wake，缩短的间隔立即生效而不是睡满旧间隔
"""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from campusnet import cli as cli_mod
from campusnet import logout as logout_mod
from campusnet import monitor as monitor_mod
from campusnet import netwatch as netwatch_mod
from campusnet import pair as pair_mod
from campusnet import ports, relay, selfcert
from campusnet import server as server_mod
from campusnet import speedup as speedup_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Store

TOKEN = "t" * 32
MAC = "AA:BB:CC:DD:EE:FF"
BASE_ACCOUNT = {
    "name": "回归",
    "portal_url": "http://10.0.0.1/login",
    "username": "u",
    "password": "p",
}


class _Api(str):
    pass


def _start_api(
    store: Store,
    *,
    auth=None,  # noqa: ANN001
    auth_required: bool = False,
    trust_proxy: bool = False,
) -> tuple[ThreadingHTTPServer, threading.Thread, _Api, MonitorManager]:
    manager = MonitorManager()
    handler = server_mod.build_handler(
        store,
        manager,
        auth=auth,
        auth_required=auth_required,
        trust_proxy=trust_proxy,
    )
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, _Api(f"http://127.0.0.1:{httpd.server_address[1]}"), manager


@pytest.fixture()
def api_env(store: Store):  # noqa: ANN201
    httpd, thread, base, manager = _start_api(store)
    try:
        yield SimpleNamespace(
            base=base,
            manager=manager,
            port=int(str(base).rsplit(":", 1)[1]),
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=10)


@pytest.fixture()
def api(api_env) -> _Api:  # noqa: ANN001
    return api_env.base


@pytest.fixture(autouse=True)
def _reset_pair_failure_tables():
    """配对失败限速是模块级全局状态（来源表 + 全局预算），每例前后都复位。"""
    server_mod._PAIR_SOURCE_FAILURES.clear()
    yield
    server_mod._PAIR_SOURCE_FAILURES.clear()


def _port_of(base: _Api) -> int:
    return int(str(base).rsplit(":", 1)[1])


def call(url: str, method: str = "GET", body: object = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


_RAW_TIMEOUT = 15.0


def _raw_response(
    port: int, request: bytes, timeout: float = _RAW_TIMEOUT
) -> tuple[bytes, bytes]:
    """原始 socket 发请求并读响应；超时/连接错误显式 fail，不静默当空响应。"""
    started = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.sendall(request)
            sock.settimeout(timeout)
            data = b""
            while True:
                try:
                    chunk = sock.recv(65536)
                except TimeoutError as exc:
                    pytest.fail(
                        f"等待响应超时（{time.monotonic() - started:.1f}s，"
                        f"已收到 {len(data)} 字节）: {exc}"
                    )
                except OSError as exc:
                    pytest.fail(
                        f"读取响应出错（{time.monotonic() - started:.1f}s，"
                        f"已收到 {len(data)} 字节）: {exc}"
                    )
                if not chunk:
                    break
                data += chunk
                if len(data) > 200_000:
                    break
    except (TimeoutError, OSError) as exc:
        pytest.fail(
            f"连接/发送请求失败（{time.monotonic() - started:.1f}s，"
            f"请求 {request[:120]!r}）: {exc}"
        )
    head, _, body = data.partition(b"\r\n\r\n")
    return head, body


def _status_code(head: bytes) -> int:
    parts = head.split(b"\r\n", 1)[0].split()
    assert len(parts) >= 2 and parts[1].isdigit(), head
    return int(parts[1])


def _header(head: bytes, name: bytes) -> bytes:
    for line in head.split(b"\r\n")[1:]:
        key, sep, value = line.partition(b":")
        if sep and key.strip().lower() == name:
            return value.strip()
    return b""


def _read_full_request(conn: socket.socket) -> None:
    """把一条 HTTP 请求连同请求体读完，避免带未读数据关连接触发 RST 竞态。"""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(65536)
        if not chunk:
            return
        buf += chunk
    head, _sep, rest = buf.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == b"content-length":
            try:
                length = int(value.strip())
            except ValueError:
                length = 0
            break
    while len(rest) < length:
        chunk = conn.recv(65536)
        if not chunk:
            return
        rest += chunk


def _one_shot_tcp_server(payload: bytes, *, hold_seconds: float = 0.0) -> int:
    """只回一段固定字节的本地 TCP 服务（security-core-1 的假中继），返回端口。

    审查 review8 tests-quality-2：必须先把客户端请求（含请求体）读完再回包并
    优雅 shutdown(SHUT_WR)，否则未读数据会让 close 发 RST，客户端有时抛
    ConnectionResetError 走 relay 的 OSError 分支，而不是确定命中断言要验的
    HTTPException（BadStatusLine）分支。
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = int(srv.getsockname()[1])

    def serve() -> None:
        conn = None
        try:
            srv.settimeout(10.0)
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            try:
                _read_full_request(conn)
            except OSError:
                pass
            conn.sendall(payload)
            if hold_seconds:
                time.sleep(hold_seconds)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            for sock in (conn, srv):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    threading.Thread(target=serve, daemon=True).start()
    return port


def _stub_monitor_loop(
    monkeypatch: pytest.MonkeyPatch, rounds: list[float] | None = None
) -> None:
    """监控线程别真去探测网络：check_all 只记轮次，其余辅助步骤瞬间返回。"""

    def fake_check_all(self) -> list:  # noqa: ANN001
        if rounds is not None:
            rounds.append(time.monotonic())
        return []

    monkeypatch.setattr(monitor_mod.Monitor, "check_all", fake_check_all)
    monkeypatch.setattr(monitor_mod.Monitor, "_dispatch_wake_plans", lambda self: None)
    monkeypatch.setattr(monitor_mod.Monitor, "sample_quality", lambda self, stop=None: None)
    monkeypatch.setattr(netwatch_mod, "start", lambda *a, **k: None)


def _wait_until(predicate, *, timeout: float, what: str) -> None:  # noqa: ANN001
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    pytest.fail(f"等待超时（{timeout:.0f}s）：{what}")


class _FakeLock:
    def acquire(self) -> bool:
        return True

    def holder_pid(self) -> int:
        return 4321

    def release(self) -> None:
        return None


class _FakeServer:
    def __init__(self, address, handler) -> None:  # noqa: ANN001
        self.server_address = address
        self.daemon_threads = False


def _patch_serve_basics(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", lambda path: _FakeLock())
    monkeypatch.setattr(server_mod, "_QuietServer", _FakeServer)


# -------------------------------------------- security-core-1


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:9/a b",
        "http://127.0.0.1:9/a\tb",
        "http://127.0.0.1:9/a\x7fb",
        "http://127.0.0.1:9/x\ninjected",
        "http://127.0.0.1:9/路径",
    ],
)
def test_wake_via_relay_rejects_malformed_url_as_relayerror(bad_url: str) -> None:
    """审查 security-core-1：含空白/控制字符/非 ASCII 的中继 URL 入口直接 RelayError。"""
    with pytest.raises(relay.RelayError):
        relay.wake_via_relay(bad_url, MAC, TOKEN)


def test_wake_via_relay_non_http_response_is_relayerror() -> None:
    """中继回 'GARBAGE'（BadStatusLine）必须折成 RelayError，不是 http.client 异常。"""
    port = _one_shot_tcp_server(b"GARBAGE\r\n\r\n")
    with pytest.raises(relay.RelayError, match="不是合法的 HTTP") as excinfo:
        relay.wake_via_relay(f"http://127.0.0.1:{port}", MAC, TOKEN, timeout=5.0)
    assert "BadStatusLine" in str(excinfo.value)


def test_wake_via_relay_stalled_error_body_is_relayerror() -> None:
    """HTTP 500 且响应体停滞：错误分支里 exc.read 的超时也要折成 RelayError。"""
    port = _one_shot_tcp_server(
        b"HTTP/1.1 500 ERR\r\nContent-Type: text/plain\r\n"
        b"Content-Length: 100\r\n\r\npartial",
        hold_seconds=4.0,
    )
    started = time.monotonic()
    with pytest.raises(relay.RelayError):
        relay.wake_via_relay(f"http://127.0.0.1:{port}", MAC, TOKEN, timeout=0.8)
    assert time.monotonic() - started < 10.0


def test_wake_via_relay_truncated_error_body_is_relayerror() -> None:
    """HTTP 500 半截响应体就断连：截断/重置同样只能抛 RelayError。"""
    port = _one_shot_tcp_server(
        b"HTTP/1.1 500 ERR\r\nContent-Length: 100\r\n\r\npartial"
    )
    with pytest.raises(relay.RelayError):
        relay.wake_via_relay(f"http://127.0.0.1:{port}", MAC, TOKEN, timeout=5.0)


def test_power_wake_cli_bad_relay_url_returns_one_without_traceback(
    capsys: pytest.CaptureFixture,
) -> None:
    """CLI 兜底：畸形 --relay URL 只打印「中继唤醒失败」，退 1，不甩 traceback。"""
    rc = cli_mod.main(
        [
            "power", "wake",
            "--relay", "http://127.0.0.1:9/a b",
            "--relay-token", TOKEN,
            "--mac", MAC,
        ]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert "中继唤醒失败" in captured.err
    assert "Traceback" not in captured.err
    assert "Traceback" not in captured.out


# -------------------------------------------- security-core-3


def test_serve_tls_selfcert_failure_reports_tls_error(
    store: Store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 security-core-3：TLS 自签证书写不进去时给 TLS 专属提示，不说成数据库损坏。"""
    _patch_serve_basics(monkeypatch)
    monkeypatch.setattr(
        server_mod.ports, "resolve_ports", lambda spec, **kw: {p: p for p in spec}
    )
    # RSA 生成与此无关，桩掉省时间；失败点在下面的 mkdir / 原子写入
    monkeypatch.setattr(selfcert, "generate_self_signed", lambda **kw: ("CERT", "KEY"))
    # tls 目录位置被同名普通文件占住 → ensure_self_signed 的 mkdir 抛 OSError
    tls_blocker = store.db_path.parent / "tls"
    tls_blocker.write_text("occupied", encoding="ascii")
    with pytest.raises(SystemExit) as error:
        server_mod.serve(
            store=store, host="127.0.0.1", port=12345, autostart=False, tls=True
        )
    assert error.value.code == 1
    err = capsys.readouterr().err
    assert "TLS 自签证书无法生成或写入" in err
    assert str(tls_blocker / "cert.pem") in err
    assert str(tls_blocker / "key.pem") in err
    assert "数据库文件损坏" not in err
    assert "换个端口" not in err


# -------------------------------------------- security-core-4


def test_selfcert_expired_or_near_expiry_is_regenerated(tmp_path: Path) -> None:
    """审查 security-core-4：过期（days=-1）与 5 天临期证书都不算有效，会被重生成。"""
    for days in (-1, 5):
        cert = tmp_path / f"cert-{days}.pem"
        key = tmp_path / f"key-{days}.pem"
        old_cert, old_key = selfcert.generate_self_signed(days=days, bits=1024)
        cert.write_text(old_cert, encoding="ascii")
        key.write_text(old_key, encoding="ascii")
        assert selfcert._cert_pair_valid(cert, key) is False, days
        assert selfcert._cert_time_valid(cert) is False, days
        selfcert.ensure_self_signed(cert, key, bits=1024)
        assert cert.read_text(encoding="ascii") != old_cert, days
        assert key.read_text(encoding="ascii") != old_key, days
        assert selfcert._cert_pair_valid(cert, key) is True, days
        assert any(tmp_path.glob(f"cert-{days}.pem.corrupt-*")), days


def test_selfcert_valid_pair_is_reused(tmp_path: Path) -> None:
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    selfcert.ensure_self_signed(cert, key, bits=1024)
    first_cert = cert.read_bytes()
    first_key = key.read_bytes()
    assert selfcert._cert_pair_valid(cert, key) is True
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert cert.read_bytes() == first_cert
    assert key.read_bytes() == first_key
    assert list(tmp_path.glob("*.corrupt-*")) == []


def test_selfcert_not_yet_valid_cert_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """notBefore 在未来（本机时钟回拨等）：同样视为无效，不沿用。"""
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert selfcert._cert_time_valid(cert) is True
    real_time = time.time
    monkeypatch.setattr(selfcert.time, "time", lambda: real_time() - 40 * 86400)
    assert selfcert._cert_time_valid(cert) is False


# -------------------------------------------- security-core-5


def test_missing_host_rejected_for_http11_and_higher_minor_versions(api: _Api) -> None:
    """审查 security-core-5：HTTP/1.2、HTTP/1.9 缺 Host 也按 400 拒绝（RFC 9110 §2.5）。"""
    port = _port_of(api)
    for version in (b"HTTP/1.1", b"HTTP/1.2", b"HTTP/1.9"):
        head, _ = _raw_response(
            port, b"GET /api/health " + version + b"\r\nConnection: close\r\n\r\n"
        )
        assert _status_code(head) == 400, (version, head)
    # HTTP/1.0 不要求 Host；后续主机门禁可能回 403，但不得按缺 Host 400 拒绝
    head, _ = _raw_response(
        port, b"GET /api/health HTTP/1.0\r\nConnection: close\r\n\r\n"
    )
    assert _status_code(head) != 400, head
    # 带合法 Host 的 HTTP/1.2 正常放行
    head, _ = _raw_response(
        port,
        b"GET /api/health HTTP/1.2\r\nHost: 127.0.0.1:"
        + str(port).encode("ascii")
        + b"\r\nConnection: close\r\n\r\n",
    )
    assert _status_code(head) == 200, head


# -------------------------------------------- security-core-6


def test_pair_source_failed_locks_same_source() -> None:
    src = ("192.0.2.10", 40000)
    results = [
        server_mod._pair_source_failed(src) for _ in range(pair_mod.MAX_FAILURES + 2)
    ]
    assert results[: pair_mod.MAX_FAILURES - 1] == [False] * (pair_mod.MAX_FAILURES - 1)
    assert results[pair_mod.MAX_FAILURES - 1 :] == [True] * 3


def test_pair_source_failed_global_budget_stops_address_rotation() -> None:
    """审查 security-core-6：轮换来源地址也受 5 分钟全局失败预算约束。"""
    results = []
    for i in range(2000):
        addr = (f"10.{i // 250}.{i % 250 + 1}.7", 1234)
        results.append(server_mod._pair_source_failed(addr))
    assert results.count(False) == server_mod._PAIR_GLOBAL_MAX
    assert all(results[server_mod._PAIR_GLOBAL_MAX :])
    assert len(server_mod._PAIR_SOURCE_FAILURES) <= server_mod._PAIR_GLOBAL_MAX


def test_pair_source_failures_table_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(server_mod, "_PAIR_GLOBAL_MAX", 10**6)
    monkeypatch.setattr(server_mod, "_PAIR_MAX_SOURCES", 8)
    for i in range(60):
        server_mod._pair_source_failed((f"10.9.{i // 250}.{i % 250 + 1}", 1))
    assert len(server_mod._PAIR_SOURCE_FAILURES) <= 8
    assert server_mod._PAIR_SOURCE_FAILURES


def test_pair_source_key_aggregates_ipv6_64_and_maps_ipv4() -> None:
    key_a = server_mod._pair_source_key(("2001:db8:aaaa:bbbb:1::1", 1))
    key_b = server_mod._pair_source_key(("2001:db8:aaaa:bbbb:ffff:ffff:ffff:fffe", 2))
    assert key_a == key_b == "2001:db8:aaaa:bbbb::/64"
    other = server_mod._pair_source_key(("2001:db8:aaaa:bbbc::1", 1))
    assert other != key_a
    assert server_mod._pair_source_key(("::ffff:10.0.0.5", 1)) == "10.0.0.5"
    assert server_mod._pair_source_key(("10.0.0.5", 1)) == "10.0.0.5"
    assert server_mod._pair_source_key(()) == "?"
    assert server_mod._pair_source_key(("not-an-ip", 1)) == "not-an-ip"


def test_pair_claim_global_budget_returns_429_without_events(
    api: _Api, store: Store
) -> None:
    """全局预算耗尽后：不存在的配对码直接 429，且不再往 events 写「配对失败」。"""
    for i in range(server_mod._PAIR_GLOBAL_MAX):
        server_mod._pair_source_failed((f"10.0.{i // 250}.{i % 250 + 1}.9", 1))
    store.clear_events()
    status, data = call(f"{api}/api/pair/claim", "POST", {"code": "ZZZZ99"})
    assert status == 429, (status, data)
    assert data["ok"] is False and "尝试次数过多" in data["error"]
    assert store.list_events(limit=100) == []


# -------------------------------------------- cli-api-5


def test_serve_ipv6_host_has_no_port_conflict_hint(
    store: Store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-5：IPv6 监听地址被拒时不再提示「换个端口 / 关掉占用者」。"""
    _patch_serve_basics(monkeypatch)
    with pytest.raises(SystemExit) as error:
        server_mod.serve(store=store, host="::1", port=34591, autostart=False)
    assert error.value.code == 1
    err = capsys.readouterr().err
    assert "IPv6" in err and "只支持 IPv4" in err
    assert "换个端口" not in err
    assert "先关掉占用它的那个程序" not in err


def test_serve_port_conflict_still_prints_port_hint(
    store: Store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """真正的端口占用（普通 OSError）仍保留换端口 / 关进程提示。"""
    _patch_serve_basics(monkeypatch)

    def boom(spec, **kw):  # noqa: ANN001, ANN003, ANN202
        raise OSError("端口 2268（服务）已被占用：PID 4242")

    monkeypatch.setattr(server_mod.ports, "resolve_ports", boom)
    with pytest.raises(SystemExit) as error:
        server_mod.serve(store=store, host="127.0.0.1", port=2268, autostart=False)
    assert error.value.code == 1
    err = capsys.readouterr().err
    assert "换个端口启动" in err
    assert "先关掉占用它的那个程序" in err


def test_port_config_error_is_oserror_subclass_and_specific() -> None:
    assert issubclass(ports.PortConfigError, OSError)
    with pytest.raises(ports.PortConfigError):
        ports.resolve_ports({34591: "服务"}, host="::1")
    with pytest.raises(ports.PortConfigError):
        ports.resolve_ports({70000: "服务"}, host="127.0.0.1")
    with pytest.raises(ports.PortConfigError):
        ports.resolve_ports({0: "服务"}, host="127.0.0.1")


# -------------------------------------------- cli-api-6


@pytest.mark.parametrize("bad", ["60", 60.9, True, False, None, [60], {"v": 60}])
def test_monitor_start_interval_rejects_non_integer_types(
    api_env, store: Store, bad  # noqa: ANN001
) -> None:
    """审查 cli-api-6：monitor/start 的 interval 只收 JSON 整数（与 _coerce_setting 同口径）。"""
    base = api_env.base
    status, before = call(f"{base}/api/monitor")
    assert status == 200
    interval_before = before["status"]["interval"]
    settings_before = store.all_settings()
    status, data = call(f"{base}/api/monitor/start", "POST", {"interval": bad})
    assert status == 400, (bad, data)
    assert data["ok"] is False and "interval" in data["error"]
    status, after = call(f"{base}/api/monitor")
    assert status == 200 and after["status"]["interval"] == interval_before
    assert store.all_settings() == settings_before


def test_monitor_start_accepts_int_interval_and_clamps(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    _stub_monitor_loop(monkeypatch)
    base = api_env.base
    try:
        status, data = call(f"{base}/api/monitor/start", "POST", {"interval": 45})
        assert status == 200 and data["started"] is True
        assert data["status"]["interval"] == 45
        status, data = call(f"{base}/api/monitor/start", "POST", {"interval": 5})
        assert status == 200 and data["status"]["interval"] == 10  # 夹到 MIN_INTERVAL
    finally:
        call(f"{base}/api/monitor/stop", "POST", {})


@pytest.mark.parametrize("bad", [True, 1.9, "30", None, [30]])
def test_logout_pause_seconds_rejects_non_integer_types(
    api: _Api, store: Store, bad  # noqa: ANN001
) -> None:
    """审查 cli-api-6：logout 的 pause_seconds 只收 JSON 整数（true 不再变 1 秒）。"""
    status, created = call(f"{api}/api/accounts", "POST", BASE_ACCOUNT)
    assert status == 201, created
    account_id = created["id"]
    status, data = call(
        f"{api}/api/accounts/{account_id}/logout", "POST", {"pause_seconds": bad}
    )
    assert status == 400, (bad, data)
    assert "pause_seconds" in data["error"]
    assert logout_mod.paused_until(store, account_id) == 0.0


def test_speed_test_streams_requires_strict_int(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 cli-api-6：speed_test 的 streams 只收 JSON 整数，越界仍夹到 1–16。"""
    seen: dict = {}

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen["streams"] = streams
        return {
            "ok": True,
            "mbps": 12.3,
            "bytes": 1000,
            "seconds": seconds,
            "streams": streams,
            "url": "auto",
            "errors": [],
        }

    monkeypatch.setattr(speedup_mod, "speedtest_auto", fake_auto)
    for bad in ("8", True, 8.5, None, [8]):
        status, data = call(
            f"{api}/api/speed/test", "POST", {"streams": bad, "seconds": 1}
        )
        assert status == 400, (bad, data)
        assert "streams" in data["error"]
    assert seen == {}
    status, data = call(f"{api}/api/speed/test", "POST", {"streams": 8, "seconds": 1})
    assert status == 200, data
    assert seen == {"streams": 8}
    status, data = call(f"{api}/api/speed/test", "POST", {"streams": 99, "seconds": 1})
    assert status == 200, data
    assert seen == {"streams": 16}


# -------------------------------------------- fix-regressions-4


def test_non_get_methods_on_static_paths_return_405_json(api: _Api) -> None:
    """审查 fix-regressions-4：PATCH/TRACE/CONNECT 落静态路径回 JSON 405 + Allow。"""
    port = _port_of(api)
    host = f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
    cases = [
        b"PATCH /index.html HTTP/1.1",
        b"TRACE / HTTP/1.1",
        b"CONNECT 127.0.0.1:2268 HTTP/1.1",
    ]
    for request_line in cases:
        head, body = _raw_response(
            port,
            request_line
            + b"\r\n"
            + host
            + b"Content-Length: 0\r\nConnection: close\r\n\r\n",
        )
        assert _status_code(head) == 405, (request_line, head)
        assert _header(head, b"content-type").startswith(b"application/json"), head
        allow = _header(head, b"allow").decode("ascii", "replace")
        assert "GET" in allow and "HEAD" in allow, (request_line, allow)
        payload = json.loads(body.decode("utf-8"))
        assert payload["ok"] is False and "只支持" in payload["error"], payload
    # 静态资源本身仍只对 GET/HEAD 正常服务
    for method in (b"GET", b"HEAD"):
        head, body = _raw_response(
            port,
            method + b" / HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n",
        )
        assert _status_code(head) == 200, (method, head)
        if method == b"GET":
            lowered = body.lower()
            assert b"<!doctype" in lowered or b"<html" in lowered
        else:
            assert body == b""
    # API 路径的 405 + Allow 约定保持不变（PATCH /api/settings → GET, PUT）
    head, _ = _raw_response(
        port,
        b"PATCH /api/settings HTTP/1.1\r\n"
        + host
        + b"Content-Length: 0\r\nConnection: close\r\n\r\n",
    )
    assert _status_code(head) == 405, head
    allow = _header(head, b"allow").decode("ascii", "replace")
    assert "GET" in allow and "PUT" in allow, allow


# -------------------------------------------- storage-config-2


def test_interval_hot_update_wakes_sleeping_monitor_loop(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    """审查 storage-config-2：PUT /api/settings 与 monitor/start 热更新 interval 后立即叫醒循环。"""
    rounds: list[float] = []
    _stub_monitor_loop(monkeypatch, rounds)
    base = api_env.base
    try:
        status, data = call(f"{base}/api/monitor/start", "POST", {"interval": 3600})
        assert status == 200 and data["started"] is True
        _wait_until(lambda: len(rounds) >= 1, timeout=15.0, what="监控首轮检测")
        # 让循环进入 _wake.wait(约 3600 秒)；即使它还没睡下，wake.set() 也会留在标志上
        time.sleep(0.5)
        status, data = call(f"{base}/api/settings", "PUT", {"interval": 10})
        assert status == 200 and data["settings"]["interval"] == 10
        started = time.monotonic()
        _wait_until(
            lambda: len(rounds) >= 2, timeout=10.0, what="PUT /api/settings 热更新后下一轮"
        )
        assert time.monotonic() - started < 8.0
        # 现在循环睡在新间隔 10 秒上；POST /api/monitor/start 改 interval 也要立刻叫醒
        time.sleep(0.5)
        status, data = call(f"{base}/api/monitor/start", "POST", {"interval": 30})
        assert status == 200 and data["started"] is False
        assert data["status"]["interval"] == 30
        started = time.monotonic()
        _wait_until(
            lambda: len(rounds) >= 3,
            timeout=10.0,
            what="POST /api/monitor/start 热更新后下一轮",
        )
        assert time.monotonic() - started < 8.0
    finally:
        call(f"{base}/api/monitor/stop", "POST", {})
