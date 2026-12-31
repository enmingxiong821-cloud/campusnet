"""review6 G1_server_core 修复回归测试。

覆盖 review6 发现：
- security-core-1：含反斜杠 / userinfo 的门户地址按端点无效 400，不得绕过主机门禁
- security-core-2：非回环新连接令牌桶 + 首请求短时限；relay 回环保留与令牌桶
- security-core-3：wake_via_relay 拒绝跟随 3xx，不把 Bearer 令牌发给重定向目标
- security-core-4：selfcert 校验已有证书对、损坏备份重生成、原子写、serve 提示路径
- security-core-5：HTTP/1.1 缺 Host / 重复 Host / 非法 Host / 空 Host 一律 400
- cli-api-4：POST /api/monitor/start 先校验后落库，400 时不留下部分写入
- cli-api-8：GET /api/progress?latest=1 时 account_id 过滤生效
- cli-api-9：PATCH / TRACE 返回 JSON 405 + Allow（不是 stdlib 501 HTML）
- cli-api-13：账号 / 计划 / 设备 / 插件的字段类型严格校验
- storage-config-7：库版本过高（RuntimeError）与库路径不可建（OSError）的
  cli.main / serve 一行提示 + 退出 1，不再甩 traceback
"""

from __future__ import annotations

import http.client
import json
import socket
import sqlite3
import ssl
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from campusnet import cli as cli_mod
from campusnet import relay, selfcert
from campusnet import server as server_mod
from campusnet.auth import ApiAuth
from campusnet.monitor import MonitorManager
from campusnet.storage import Account, Store

TOKEN = "t" * 43
MAC = "AA:BB:CC:DD:EE:FF"
BASE_ACCOUNT = {
    "name": "校验",
    "portal_url": "http://10.0.0.1/login",
    "username": "u",
    "password": "p",
}


class _Api(str):
    pass


def _start_api(
    store: Store,
    *,
    auth: ApiAuth | None = None,
    auth_required: bool = False,
    trust_proxy: bool = False,
) -> tuple[ThreadingHTTPServer, threading.Thread, _Api, MonitorManager]:
    manager = MonitorManager()
    handler = server_mod.build_handler(
        store, manager, auth=auth, auth_required=auth_required, trust_proxy=trust_proxy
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
        yield SimpleNamespace(base=base, manager=manager, port=int(str(base).rsplit(":", 1)[1]))
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.fixture()
def api(api_env) -> _Api:  # noqa: ANN001
    return api_env.base


@pytest.fixture()
def auth_api(store: Store):  # noqa: ANN201
    httpd, thread, base, _manager = _start_api(
        store, auth=ApiAuth(token=TOKEN), auth_required=True
    )
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _port_of(base: _Api) -> int:
    return int(str(base).rsplit(":", 1)[1])


def call(
    url: str,
    method: str = "GET",
    body: object = None,
    *,
    token: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("X-CampusNet-Token", token)
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        # tests-quality-1：本地 HTTP 请求的壁钟余量放大到 30s（原 10s 在全量跑时
        # 会被偶发的 ~3s 回环停滞打穿）。
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


_RAW_TIMEOUT = 15.0


def _raw_response(port: int, request: bytes) -> tuple[bytes, bytes]:
    """原始 socket 发请求并读响应；超时/连接错误显式 fail，不静默当空响应。

    review7 tests-quality-9：旧实现 ``except (TimeoutError, OSError): break`` 后返回
    head=b''，慢回环时失败信息只剩 ``assert b" 400 " in b""``，分不清产品回归与本地超时。
    review7 tests-quality-1：连接/读超时从 5s 放大到 15s，给全量跑时偶发的 ~3s
    回环停滞留出余量。
    """
    started = time.monotonic()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=_RAW_TIMEOUT) as sock:
            sock.sendall(request)
            sock.settimeout(_RAW_TIMEOUT)
            data = b""
            while True:
                try:
                    chunk = sock.recv(65536)
                except TimeoutError as exc:
                    elapsed = time.monotonic() - started
                    pytest.fail(
                        f"等待响应超时（{elapsed:.1f}s，已收到 {len(data)} 字节："
                        f"{data[:200]!r}）: {exc}"
                    )
                except OSError as exc:
                    elapsed = time.monotonic() - started
                    pytest.fail(
                        f"读取响应出错（{elapsed:.1f}s，已收到 {len(data)} 字节："
                        f"{data[:200]!r}）: {exc}"
                    )
                if not chunk:
                    break
                data += chunk
                if len(data) > 200_000:
                    break
    except (TimeoutError, OSError) as exc:
        elapsed = time.monotonic() - started
        pytest.fail(
            f"连接/发送请求失败（{elapsed:.1f}s，请求 {request[:120]!r}）: "
            f"{type(exc).__name__}: {exc}"
        )
    head, _, body = data.partition(b"\r\n\r\n")
    return head, body


# -------------------------------------------- security-core-1


def test_endpoint_of_rejects_backslash_and_userinfo() -> None:
    """审查 security-core-1：Python 与 Chromium 对含反斜杠的 URL 主机口径不同。

    userinfo 本身两端都以最后一个 @ 分隔（不构成分歧），且抓包模板的
    ``[[USER]]:[[PW]]@`` 是受支持形态——摘掉 userinfo 后 host 仍正确比较。
    """
    bad = "http://evil.example\\@10.20.30.40:8080/eportal/index.jsp"
    assert server_mod._endpoint_of(bad) == ""
    assert server_mod._endpoint_of("http://user:pass@10.20.30.40:8080/x") == "10.20.30.40:8080"
    assert server_mod._endpoint_of("http://[[USER]]:[[PW]]@10.20.30.40:8080/x") == "10.20.30.40:8080"
    assert server_mod._endpoint_of("http://evil.example\n@10.20.30.40:8080/x") == ""
    assert server_mod._endpoint_of("http://10.20.30.40:8080/eportal/index.jsp") == "10.20.30.40:8080"
    assert server_mod._endpoint_of("http://10.20.30.40/eportal/index.jsp") == "10.20.30.40:80"


def test_put_backslash_portal_url_without_password_rejected(
    auth_api: _Api, store: Store
) -> None:
    """审查 security-core-1：带令牌但不知道已存密码，不能用反斜杠 URL 绕过主机门禁。"""
    status, created = call(
        f"{auth_api}/api/accounts",
        "POST",
        {
            "name": "acc",
            "portal_url": "http://10.20.30.40:8080/eportal/index.jsp",
            "username": "u",
            "password": "secret",
            "login_mode": "http",
        },
        token=TOKEN,
    )
    assert status == 201, created
    acc_id = created["id"]
    bad = "http://evil.example\\@10.20.30.40:8080/eportal/index.jsp"
    status, data = call(
        f"{auth_api}/api/accounts/{acc_id}",
        "PUT",
        {"portal_url": bad, "login_mode": "browser"},
        token=TOKEN,
    )
    assert status == 400, data
    assert "门户地址" in data["error"]
    saved = store.get_account(acc_id)
    assert saved is not None
    assert saved.portal_url == "http://10.20.30.40:8080/eportal/index.jsp"
    assert saved.login_mode == "http"
    assert saved.password == "secret"

    # 就算带了新密码，非法端点也直接 400，不落库覆盖原密码
    status, data = call(
        f"{auth_api}/api/accounts/{acc_id}",
        "PUT",
        {"portal_url": bad, "login_mode": "browser", "password": "newpw"},
        token=TOKEN,
    )
    assert status == 400
    saved = store.get_account(acc_id)
    assert saved is not None and saved.password == "secret"

    # userinfo 地址同样拒绝
    status, data = call(
        f"{auth_api}/api/accounts/{acc_id}",
        "PUT",
        {"portal_url": "http://user:x@10.20.30.40:8080/eportal/index.jsp"},
        token=TOKEN,
    )
    assert status == 400 and "门户地址" in data["error"]


def test_put_normal_host_change_still_requires_password(
    auth_api: _Api, store: Store
) -> None:
    """正常换主机仍要求重填密码确认（原有 P1 门禁不被削弱）。"""
    status, created = call(
        f"{auth_api}/api/accounts",
        "POST",
        {
            "name": "acc",
            "portal_url": "http://10.20.30.40:8080/eportal/index.jsp",
            "username": "u",
            "password": "secret",
        },
        token=TOKEN,
    )
    assert status == 201
    acc_id = created["id"]
    status, data = call(
        f"{auth_api}/api/accounts/{acc_id}",
        "PUT",
        {"portal_url": "http://evil.example/login", "login_mode": "browser"},
        token=TOKEN,
    )
    assert status == 400 and "密码确认" in data["error"]
    saved = store.get_account(acc_id)
    assert saved is not None and saved.portal_url == "http://10.20.30.40:8080/eportal/index.jsp"


def test_create_account_rejects_backslash_capture_url(auth_api: _Api) -> None:
    """审查 security-core-1：抓包模板提交地址含反斜杠按 400 拒绝；模板 userinfo 占位符仍可保存。"""
    status, data = call(
        f"{auth_api}/api/accounts",
        "POST",
        {
            "name": "cap",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "password": "p",
            "extra_fields": {
                "capture": json.dumps({"url": "http://evil.example\\@10.0.0.1/login", "method": "POST"})
            },
        },
        token=TOKEN,
    )
    assert status == 400, data
    assert "抓包" in data["error"]
    # [[USER]]:[[PW]]@ 是抓包模板的受支持 userinfo 形态，保存不能被误拒
    status, data = call(
        f"{auth_api}/api/accounts",
        "POST",
        {
            "name": "cap2",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "password": "p",
            "extra_fields": {
                "capture": json.dumps({"url": "http://[[USER]]:[[PW]]@10.0.0.1/login", "method": "POST"})
            },
        },
        token=TOKEN,
    )
    assert status == 201, data


# -------------------------------------------- security-core-2


def test_quiet_server_token_bucket_limits_non_loopback_reconnects(store: Store) -> None:
    """审查 security-core-2：非回环来源新连接受令牌桶限制，回环不受限。"""
    handler = server_mod.build_handler(store, MonitorManager())
    cls = type(
        "_BucketTestServer",
        (server_mod._QuietServer,),
        {"max_connections": 64, "max_connections_per_ip": 64},
    )
    httpd = cls(("127.0.0.1", 0), handler)
    try:
        burst = server_mod.NON_LOOPBACK_CONN_BURST
        assert 1 <= burst <= 16
        admitted: list[str] = []
        for i in range(burst):
            assert httpd._try_admit(("10.0.0.1", 1000 + i)) == "10.0.0.1"
            admitted.append("10.0.0.1")
        # 突发额度用尽：立刻重连被拒
        assert httpd._try_admit(("10.0.0.1", 2000)) is None
        for ip in admitted:
            httpd._release_slot(ip)
        # 释放槽位不等于重置令牌桶
        assert httpd._try_admit(("10.0.0.1", 2001)) is None
        # 回环来源不受令牌桶影响
        for i in range(20):
            assert httpd._try_admit(("127.0.0.1", 3000 + i)) == "127.0.0.1"
        assert server_mod.NON_LOOPBACK_FIRST_REQUEST_TIMEOUT <= 3.0
    finally:
        httpd.server_close()


def test_non_loopback_first_request_short_timeout(
    store: Store, monkeypatch
) -> None:
    """审查 security-core-2：非回环来源连上不发字节时按短时限关闭，不再躺满 10 秒。"""
    monkeypatch.setattr(server_mod, "_is_loopback_ip", lambda ip: False)
    monkeypatch.setattr(server_mod, "NON_LOOPBACK_FIRST_REQUEST_TIMEOUT", 0.25)
    handler = server_mod.build_handler(store, MonitorManager())
    server_mod._install_dispatch(handler)
    httpd = server_mod._QuietServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    port = httpd.server_address[1]
    try:
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
            sock.settimeout(10)
            assert sock.recv(100) == b"", "静默连接应在首请求短时限后被服务端关闭"
        elapsed = time.monotonic() - started
        # tests-quality-1：上限乘 3（0.25s 短时限 + 回环偶发 ~3s 停滞仍有余量）
        assert elapsed < 6.0, elapsed
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_relay_reserves_loopback_slots_and_limits_reconnects(monkeypatch) -> None:
    """审查 security-core-2：relay 同样有回环保留位与非回环新连接令牌桶。"""
    monkeypatch.setattr(relay.power, "wake", lambda mac, broadcast, port: "target")
    httpd = relay.make_server("127.0.0.1", 0, "t" * 32, ())
    try:
        assert httpd._loopback_reserved == relay.MAX_CONNECTIONS // 4
        admitted: list[str] = []
        for ip in ("10.1.1.1", "10.1.1.2", "10.1.1.3"):
            for i in range(8):
                assert httpd._try_admit((ip, i)) == ip
                admitted.append(ip)
        # 24 个非回环槽位占满（32 - 8 保留给回环），第四个来源被拒
        assert httpd._try_admit(("10.1.1.4", 1)) is None
        assert httpd._try_admit(("127.0.0.1", 1)) == "127.0.0.1"
        for ip in admitted + ["127.0.0.1"]:
            httpd._release_slot(ip)
        # 令牌桶：单个来源连续重连耗尽突发额度后被拒
        for i in range(relay.NON_LOOPBACK_CONN_BURST):
            assert httpd._try_admit(("10.2.2.2", 9000 + i)) == "10.2.2.2"
            httpd._release_slot("10.2.2.2")
        assert httpd._try_admit(("10.2.2.2", 9999)) is None
        # 回环来源不消耗令牌
        for i in range(20):
            assert httpd._try_admit(("127.0.0.1", 5000 + i)) == "127.0.0.1"
            httpd._release_slot("127.0.0.1")
    finally:
        httpd.server_close()


# -------------------------------------------- security-core-3


def test_wake_via_relay_refuses_redirect_without_leaking_token() -> None:
    """审查 security-core-3：中继 302 时拒绝跟随，Bearer 令牌不会发给重定向目标。"""
    hits: list[dict] = []
    victim_url: list[str] = []

    class _Victim(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # noqa: A002, ANN001, ANN002
            return

        def do_GET(self):  # noqa: N802
            hits.append(dict(self.headers))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        do_POST = do_GET  # noqa: N815

    class _Redirector(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # noqa: A002, ANN001, ANN002
            return

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self.send_response(302)
            self.send_header("Location", victim_url[0])
            self.send_header("Content-Length", "0")
            self.end_headers()

    victim = ThreadingHTTPServer(("127.0.0.1", 0), _Victim)
    victim.daemon_threads = True
    victim_url.append(f"http://127.0.0.1:{victim.server_address[1]}/steal")
    redirector = ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
    redirector.daemon_threads = True
    threads = [
        threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        for s in (victim, redirector)
    ]
    for thread in threads:
        thread.start()
    try:
        with pytest.raises(relay.RelayError, match="重定向"):
            relay.wake_via_relay(
                f"http://127.0.0.1:{redirector.server_address[1]}",
                MAC,
                "t" * 32,
            )
        assert hits == [], "重定向目标不应收到任何请求（更不能带 Authorization）"
    finally:
        for server in (redirector, victim):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)


# -------------------------------------------- security-core-4


def _assert_pair_loads(cert, key) -> None:  # noqa: ANN001
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.load_cert_chain(str(cert), str(key))


def test_selfcert_repairs_corrupt_pair_and_backs_up(tmp_path) -> None:
    """审查 security-core-4：已有坏证书对先备份 .corrupt-*，再重新生成可用的一对。"""
    tls = tmp_path / "tls"
    cert = tls / "cert.pem"
    key = tls / "key.pem"
    selfcert.ensure_self_signed(cert, key, bits=1024)
    original_key = key.read_bytes()
    cert.write_text(cert.read_text(encoding="ascii")[:203], encoding="ascii")

    selfcert.ensure_self_signed(cert, key, bits=1024)
    _assert_pair_loads(cert, key)
    assert cert.stat().st_size > 203
    backups = [p.name for p in tls.glob("*.corrupt-*")]
    assert any(name.startswith("cert.pem.corrupt-") for name in backups)
    assert any(name.startswith("key.pem.corrupt-") for name in backups)
    key_backup = next(tls.glob("key.pem.corrupt-*"))
    assert key_backup.read_bytes() == original_key
    assert list(tls.glob("*.tmp-*")) == []


def test_selfcert_regenerates_mismatched_pair(tmp_path) -> None:
    """审查 security-core-4：cert 与 key 不匹配（load_cert_chain 失败）也会自愈。"""
    first = tmp_path / "first"
    second = tmp_path / "second"
    cert = first / "cert.pem"
    key = first / "key.pem"
    other_cert = second / "cert.pem"
    other_key = second / "key.pem"
    selfcert.ensure_self_signed(cert, key, bits=1024)
    selfcert.ensure_self_signed(other_cert, other_key, bits=1024)
    old_cert = cert.read_bytes()
    old_key = key.read_bytes()
    key.write_bytes(other_key.read_bytes())

    # 不匹配时不可沿用；ensure 应备份后重新生成一对匹配的证书
    selfcert.ensure_self_signed(cert, key, bits=1024)
    _assert_pair_loads(cert, key)
    assert cert.read_bytes() != old_cert
    assert key.read_bytes() != other_key.read_bytes()
    assert any(first.glob("cert.pem.corrupt-*"))
    assert any(first.glob("key.pem.corrupt-*"))
    assert list(first.glob("*.tmp-*")) == []
    assert old_key  # 原私钥存在过（备份里保留）

    # 有效的一对再调一次：原样复用，不再生成
    current_cert = cert.read_bytes()
    current_key = key.read_bytes()
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert cert.read_bytes() == current_cert
    assert key.read_bytes() == current_key


def test_serve_tls_failure_message_lists_paths(
    store: Store, tmp_path, monkeypatch, capsys
) -> None:
    """审查 security-core-4：serve 加载证书失败时提示里给出要删除的 cert/key 路径。"""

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

    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", lambda path: _FakeLock())
    monkeypatch.setattr(server_mod, "_QuietServer", _FakeServer)
    monkeypatch.setattr(
        server_mod.ports, "resolve_ports", lambda spec, **kw: {p: p for p in spec}
    )
    cert = tmp_path / "bad-cert.pem"
    key = tmp_path / "bad-key.pem"
    cert.write_text("not a certificate", encoding="ascii")
    key.write_text("not a key", encoding="ascii")
    with pytest.raises(SystemExit) as error:
        server_mod.serve(
            store=store,
            host="127.0.0.1",
            port=12345,
            autostart=False,
            tls_cert=str(cert),
            tls_key=str(key),
        )
    assert error.value.code == 1
    err = capsys.readouterr().err
    assert "TLS 证书/私钥加载失败" in err
    assert str(cert) in err and str(key) in err


# -------------------------------------------- security-core-5


@pytest.mark.parametrize(
    "host_block",
    [
        b"",
        b"Host: 127.0.0.1\r\nHost: evil.example\r\n",
        b"Host: a b\r\n",
        b"Host:\r\n",
        b"Host: evil.example@127.0.0.1\r\n",
        b"Host: evil.example\\@127.0.0.1\r\n",
        # review7 tests-quality-3：补齐 _host_header_valid 的 5 类拒绝分支
        b"Host: [zz::1]\r\n",  # 非 IPv6 字符（正则不匹配）
        b"Host: [1:2:3:4:5:6:7:8:9]\r\n",  # 形似 IPv6 但 ipaddress 解析失败
        b"Host: " + b"a" * 254 + b"\r\n",  # hostname 超过 253
        b"Host: a..b\r\n",  # 空 label
        b"Host: .\r\n",  # 去掉尾点后为空
        b"Host: 999.999.999.999\r\n",  # 全数字但不是合法 IPv4
        b"Host: 127.0.0.1:0\r\n",  # 端口 0
        b"Host: 127.0.0.1:65536\r\n",  # 端口超出 65535
    ],
)
def test_http11_invalid_host_header_returns_400(api: _Api, host_block: bytes) -> None:
    """审查 security-core-5：缺 Host / 重复 Host / 非法 Host 值按 RFC 9112 §3.2 回 400。"""
    request = (
        b"GET /api/health HTTP/1.1\r\n" + host_block + b"Connection: close\r\n\r\n"
    )
    head, _body = _raw_response(_port_of(api), request)
    assert b" 400 " in head.split(b"\r\n", 1)[0], head


def test_http11_valid_host_header_still_works(api: _Api) -> None:
    for host in (b"Host: 127.0.0.1\r\n", b"Host: 127.0.0.1:2268\r\n", b"Host: [::1]:2268\r\n"):
        head, _body = _raw_response(
            _port_of(api),
            b"GET /api/health HTTP/1.1\r\n" + host + b"Connection: close\r\n\r\n",
        )
        assert b" 200 " in head.split(b"\r\n", 1)[0], (host, head)


def test_account_payload_endpoint_fallback_400_for_empty_host_url(
    auth_api: _Api, store: Store
) -> None:
    """review7 tests-quality-3：validate_account 放行但 _endpoint_of 判空的空主机 URL。

    ``http://:8080/x`` 有 scheme 与 netloc，credentials.validate_account 返回 None；
    而 _endpoint_of 解析出的端点是空串，server._account_from_payload 必须按 400 兜底
    拒绝（POST 建号与 PUT 改号都不落库）。
    """
    payload = {
        "name": "空主机",
        "portal_url": "http://:8080/x",
        "username": "u",
        "password": "p",
    }
    status, data = call(f"{auth_api}/api/accounts", "POST", payload, token=TOKEN)
    assert status == 400, data
    assert "门户地址" in data["error"]
    assert all(acc.name != "空主机" for acc in store.list_accounts())

    status, created = call(
        f"{auth_api}/api/accounts",
        "POST",
        {**payload, "name": "正常", "portal_url": "http://10.20.30.40:8080/eportal/index.jsp"},
        token=TOKEN,
    )
    assert status == 201, created
    acc_id = created["id"]
    status, data = call(
        f"{auth_api}/api/accounts/{acc_id}",
        "PUT",
        {"portal_url": "http://:8080/x"},
        token=TOKEN,
    )
    assert status == 400, data
    assert "门户地址" in data["error"]
    saved = store.get_account(acc_id)
    assert saved is not None and saved.portal_url == "http://10.20.30.40:8080/eportal/index.jsp"


# -------------------------------------------- cli-api-4


def test_monitor_start_validates_all_before_saving(api_env, store: Store) -> None:  # noqa: ANN001
    """审查 cli-api-4：后面的字段非法返回 400 时，前面的 interval/headless 不得落库。"""
    base = api_env.base
    status_before, data_before = call(f"{base}/api/monitor")
    assert status_before == 200
    settings_before = store.all_settings()
    interval_before = data_before["status"]["interval"]
    headless_before = data_before["status"]["headless"]

    status, data = call(
        f"{base}/api/monitor/start", "POST", {"interval": 45, "headless": "bad"}
    )
    assert status == 400 and "headless" in data["error"]
    assert store.all_settings() == settings_before
    status_after, data_after = call(f"{base}/api/monitor")
    assert data_after["status"]["interval"] == interval_before
    assert data_after["status"]["headless"] == headless_before

    status, data = call(
        f"{base}/api/monitor/start", "POST", {"headless": False, "autostart": "x"}
    )
    assert status == 400 and "autostart" in data["error"]
    assert store.all_settings() == settings_before
    status_after, data_after = call(f"{base}/api/monitor")
    assert data_after["status"]["headless"] == headless_before


# -------------------------------------------- cli-api-8


def test_progress_latest_honours_account_id(api_env, store: Store) -> None:  # noqa: ANN001
    """审查 cli-api-8：latest=1 时 account_id 过滤生效，不再返回其它账号进度。"""
    base = api_env.base
    monitor = api_env.manager.ensure(store)
    monitor.emit_progress(Account(id=1, name="甲"), "login", "a1")
    monitor.emit_progress(Account(id=2, name="乙"), "login", "b1")
    monitor.emit_progress(Account(id=1, name="甲"), "login", "a2")

    status, data = call(f"{base}/api/progress?latest=1&account_id=1&limit=10")
    assert status == 200 and data["ok"] is True
    assert [item["account_id"] for item in data["items"]] == [1, 1]
    assert [item["message"] for item in data["items"]] == ["a1", "a2"]

    status, data = call(f"{base}/api/progress?latest=1&account_id=999")
    assert status == 200 and data["items"] == []

    status, data = call(f"{base}/api/progress?latest=1&limit=2")
    assert status == 200
    assert [item["message"] for item in data["items"]] == ["b1", "a2"]

    status, data = call(f"{base}/api/progress?account_id=1&seq=0")
    assert status == 200
    assert [item["account_id"] for item in data["items"]] == [1, 1]


# -------------------------------------------- cli-api-9


@pytest.mark.parametrize("method", ["PATCH", "TRACE"])
def test_patch_and_trace_return_json_405(api: _Api, method: str) -> None:
    """审查 cli-api-9：PATCH / TRACE 返回契约定下的 JSON 405 + Allow。"""
    conn = http.client.HTTPConnection("127.0.0.1", _port_of(api), timeout=30)
    try:
        body = b"{}" if method == "PATCH" else None
        headers = {"Content-Type": "application/json"} if method == "PATCH" else {}
        conn.request(method, "/api/settings", body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {key.lower(): value for key, value in resp.getheaders()}
    finally:
        conn.close()
    assert resp.status == 405, (method, resp.status, raw[:200])
    assert resp_headers.get("content-type", "").startswith("application/json")
    assert "GET" in resp_headers.get("allow", "") and "PUT" in resp_headers.get("allow", "")
    assert raw.lstrip().startswith(b"{"), raw[:200]
    payload = json.loads(raw.decode("utf-8"))
    assert payload["ok"] is False and "只支持" in payload["error"]


# -------------------------------------------- cli-api-13


@pytest.mark.parametrize(
    "override,needle",
    [
        ({"max_retries": 1.5}, "max_retries"),
        ({"max_retries": True}, "max_retries"),
        ({"max_retries": "3"}, "max_retries"),
        ({"name": {"x": 1}}, "name"),
        ({"portal_url": 123}, "portal_url"),
        ({"username": ["u"]}, "username"),
        ({"enabled": 1.0}, "enabled"),
    ],
)
def test_account_payload_rejects_strictly_typed_fields(
    api: _Api, override: dict, needle: str
) -> None:
    """审查 cli-api-13：accounts 字段类型严格，不再 int()/str() 静默改写。"""
    status, data = call(f"{api}/api/accounts", "POST", {**BASE_ACCOUNT, **override})
    assert status == 400, (override, data)
    assert needle in data["error"], (override, data)


def test_account_payload_keeps_valid_types(api: _Api) -> None:
    status, data = call(
        f"{api}/api/accounts", "POST", {**BASE_ACCOUNT, "max_retries": 2, "enabled": 0}
    )
    assert status == 201, data
    assert data["account"]["max_retries"] == 2
    assert data["account"]["enabled"] is False


@pytest.mark.parametrize(
    "override,needle",
    [
        ({"port": True}, "port"),
        ({"port": 1.5}, "port"),
        ({"port": "9"}, "port"),
        ({"name": 5}, "name"),
        ({"schedule": 730}, "schedule"),
        ({"broadcast": 123}, "broadcast"),
    ],
)
def test_wake_plan_payload_rejects_strictly_typed_fields(
    api: _Api, override: dict, needle: str
) -> None:
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": "早八", "mac": MAC, "schedule": "07:30", **override},
    )
    assert status == 400, (override, data)
    assert needle in data["error"], (override, data)


def test_device_payload_rejects_non_string_fields(api: _Api) -> None:
    status, data = call(
        f"{api}/api/devices", "POST", {"name": "树莓派", "mac": MAC, "note": 5}
    )
    assert status == 400 and "note" in data["error"]
    status, data = call(f"{api}/api/devices", "POST", {"name": 5, "mac": MAC})
    assert status == 400 and "name" in data["error"]


@pytest.mark.parametrize("payload", [[], 0, "", 3.5])
def test_plugins_run_rejects_non_dict_payload(api: _Api, payload: object) -> None:
    """审查 cli-api-13：只有缺省 / null 算空对象，[]、0、"" 等假值一律 400。"""
    status, data = call(
        f"{api}/api/plugins/run", "POST", {"name": "echo", "payload": payload}
    )
    assert status == 400, (payload, data)
    assert "payload" in data["error"]


# -------------------------------------------- storage-config-7


def _make_version_db(path, version: int = 10) -> None:  # noqa: ANN001
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(f"PRAGMA user_version = {version}")
        conn.commit()
    finally:
        conn.close()


class _FakeServeLock:
    def acquire(self) -> bool:
        return True

    def holder_pid(self) -> int:
        return 4321

    def release(self) -> None:
        return None


class _FakeServeServer:
    def __init__(self, address, handler) -> None:  # noqa: ANN001
        self.server_address = address
        self.daemon_threads = False


def test_cli_main_handles_future_version_and_unwritable_db(
    tmp_path, monkeypatch, capsys
) -> None:
    """审查 storage-config-7：版本过高 RuntimeError / 路径不可建 OSError 都一行提示退 1。"""
    db = tmp_path / "future.db"
    _make_version_db(db, 10)
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    rc = cli_mod.main(["list"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "数据库版本" in err
    assert "Traceback" not in err

    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_DB", str(blocker / "sub" / "db.sqlite"))
    rc = cli_mod.main(["list"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "数据库" in err
    assert "Traceback" not in err


def _patch_serve_deps(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", lambda path: _FakeServeLock())
    monkeypatch.setattr(server_mod, "_QuietServer", _FakeServeServer)


def test_serve_handles_future_version_db(tmp_path, monkeypatch, capsys) -> None:
    """审查 storage-config-7：库版本过高时 serve 打一行提示并退 1，不甩 traceback。"""
    db = tmp_path / "future.db"
    _make_version_db(db, 10)
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    _patch_serve_deps(monkeypatch)
    with pytest.raises(SystemExit) as error:
        server_mod.serve(port=0, blocking=False, autostart=False)
    assert error.value.code == 1
    err = capsys.readouterr().err
    assert "数据库版本" in err
    assert "Traceback" not in err


def test_serve_handles_unwritable_db_path(tmp_path, monkeypatch, capsys) -> None:
    """审查 storage-config-7：CAMPUSNET_DB 指向普通文件之下时 serve 友好退出 1。"""
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_DB", str(blocker / "sub" / "db.sqlite"))
    _patch_serve_deps(monkeypatch)
    with pytest.raises(SystemExit) as error:
        server_mod.serve(port=0, blocking=False, autostart=False)
    assert error.value.code == 1
    err = capsys.readouterr().err
    assert "数据库" in err
    assert "Traceback" not in err
