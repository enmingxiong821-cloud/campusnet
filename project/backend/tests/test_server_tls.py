"""审查 P2-49：serve() 的 TLS 装配分支、_is_https() 与 _QuietServer.handle_error 回归。"""

from __future__ import annotations

import http.client
import json
import socket
import ssl

import pytest
from campusnet import server as server_mod
from campusnet.storage import Store


class _FakeLock:
    """替代 SingleInstance，记录释放次数。"""

    def __init__(self, path):  # noqa: ANN001
        self.path = path
        self.releases = 0

    def acquire(self) -> bool:
        return True

    def holder_pid(self):  # noqa: ANN201
        return 4321

    def release(self) -> None:
        self.releases += 1


def _patch_env(monkeypatch, lock) -> None:  # noqa: ANN001
    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", lambda path: lock)
    monkeypatch.setattr(
        server_mod.ports, "resolve_ports", lambda spec, **kw: {p: p for p in spec}
    )


def _https_client() -> ssl.SSLContext:
    ctx = ssl._create_unverified_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _request(
    port: int,
    method: str,
    path: str,
    body: object = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
    conn = http.client.HTTPSConnection(
        "127.0.0.1", port, context=_https_client(), timeout=30
    )
    try:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        try:
            data = json.loads(raw.decode("utf-8")) if raw else {}
        except json.JSONDecodeError:
            data = {"raw": raw.decode("utf-8", "replace")}
        return (
            resp.status,
            data,
            {key.lower(): value for key, value in resp.getheaders()},
        )
    finally:
        conn.close()


def test_serve_tls_self_signed_serves_https_and_secure_cookie(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """真正走 serve(tls=True)：自签证书落数据库目录、scheme=https、Cookie Secure。

    此前测试自建 SSLContext 绕过了生产装配分支（审查 P2-49）。
    """
    lock = _FakeLock("x")
    _patch_env(monkeypatch, lock)
    real_auth = server_mod.ApiAuth
    token = "t" * 43
    monkeypatch.setattr(server_mod, "ApiAuth", lambda *a, **k: real_auth(token=token))

    httpd = server_mod.serve(
        store,
        host="127.0.0.1",
        port=0,
        blocking=False,
        autostart=False,
        tls=True,
        auth_required=True,
    )
    try:
        cert = store.db_path.parent / "tls" / "cert.pem"
        key = store.db_path.parent / "tls" / "key.pem"
        assert cert.is_file() and key.is_file(), "默认证书应生成在数据库目录的 tls/ 下"
        port = int(httpd.server_address[1])

        status, data, headers = _request(
            port,
            "POST",
            "/api/auth/login",
            {"token": token},
            {"Origin": f"https://127.0.0.1:{port}"},
        )
        assert status == 200 and data["authenticated"] is True
        cookie = headers.get("set-cookie", "")
        assert "Secure" in cookie, cookie

        status, data, _ = _request(
            port,
            "POST",
            "/api/pair",
            {},
            {"X-CampusNet-Token": token},
        )
        assert status == 200, data
        assert data["url"] == f"https://127.0.0.1:{port}/#pair={data['code']}"

        # 往 TLS 端口发明文 HTTP：_QuietServer.handle_error 静默丢弃，服务不受影响
        with socket.create_connection(("127.0.0.1", port), timeout=30) as raw:
            raw.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            try:
                raw.recv(1024)
            except OSError:
                pass
        status, data, _ = _request(port, "GET", "/healthz")
        assert status == 200 and data["ok"] is True
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert lock.releases == 1

    # 显式 --tls-cert / --tls-key：直接加载给定文件，不再调用自签生成
    import campusnet.selfcert as selfcert_mod

    monkeypatch.setattr(
        selfcert_mod,
        "ensure_self_signed",
        lambda *a, **k: pytest.fail("显式证书不应再生成自签证书"),
    )
    httpd2 = server_mod.serve(
        store,
        host="127.0.0.1",
        port=0,
        blocking=False,
        autostart=False,
        tls_cert=str(cert),
        tls_key=str(key),
    )
    try:
        port2 = int(httpd2.server_address[1])
        status, data, _ = _request(port2, "POST", "/api/pair", {})
        assert status == 200, data
        assert data["url"].startswith(f"https://127.0.0.1:{port2}/#pair=")
    finally:
        httpd2.shutdown()
        httpd2.server_close()
    assert lock.releases == 2


def test_serve_tls_bad_cert_exits_with_code_1(
    store: Store, tmp_path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    """证书/私钥加载失败必须退出码 1 并释放单实例锁（审查 P2-49）。"""
    lock = _FakeLock("x")
    _patch_env(monkeypatch, lock)

    class _FakeServer:
        def __init__(self, address, handler):  # noqa: ANN001
            self.server_address = address
            self.daemon_threads = False

    monkeypatch.setattr(server_mod, "_QuietServer", _FakeServer)
    cert = tmp_path / "bad-cert.pem"
    key = tmp_path / "bad-key.pem"
    cert.write_text("not a certificate", encoding="ascii")
    key.write_text("not a key", encoding="ascii")

    with pytest.raises(SystemExit) as error:
        server_mod.serve(
            store,
            host="127.0.0.1",
            port=12345,
            autostart=False,
            tls_cert=str(cert),
            tls_key=str(key),
        )
    assert error.value.code == 1
    assert "TLS 证书/私钥加载失败" in capsys.readouterr().err
    assert lock.releases == 1


def test_is_https_trust_proxy_and_forwarded_proto() -> None:
    """_is_https() 只在声明 trust_proxy 时采信 X-Forwarded-Proto（审查 P2-49）。"""
    from types import SimpleNamespace

    method = server_mod.ApiHandler._is_https

    assert method(SimpleNamespace(connection=object(), headers={}, trust_proxy=False)) is False
    assert (
        method(
            SimpleNamespace(
                connection=object(),
                headers={"X-Forwarded-Proto": "https"},
                trust_proxy=False,
            )
        )
        is False
    ), "未声明 trust_proxy 时不信任转发头"
    assert (
        method(
            SimpleNamespace(
                connection=object(),
                headers={"X-Forwarded-Proto": "https"},
                trust_proxy=True,
            )
        )
        is True
    )
    assert (
        method(
            SimpleNamespace(
                connection=object(),
                headers={"X-Forwarded-Proto": "http"},
                trust_proxy=True,
            )
        )
        is False
    )
    assert method(SimpleNamespace(connection=object(), headers={}, trust_proxy=True)) is False
    assert (
        method(
            SimpleNamespace(
                connection=object(),
                headers={"X-Forwarded-Proto": " HTTPS "},
                trust_proxy=True,
            )
        )
        is True
    )


def test_quiet_server_handle_error_silences_disconnect_errors(
    capsys: pytest.CaptureFixture,
) -> None:
    """TLS 端口收到明文 HTTP / 客户端断开时不得打印 traceback（审查 P2-49）。"""
    httpd = object.__new__(server_mod._QuietServer)
    for exc in (
        ssl.SSLError("plain HTTP to TLS port"),
        ConnectionError("connection reset"),
        TimeoutError("slow client"),
    ):
        try:
            raise exc
        except type(exc):
            httpd.handle_error(None, None)
    assert capsys.readouterr().err == ""
