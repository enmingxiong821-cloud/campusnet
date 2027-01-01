"""review9 G7_ops 回归：updater 保留环境代理 + POSIX 单文件资产补可执行位。"""

from __future__ import annotations

import hashlib
import json
import os
import socket
import stat
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import probe as probe_mod
from campusnet import updater

GH_URL = "https://github.com/enmingxiong821-cloud/campusnet/releases/download/v9.9.9/"


def _clear_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)


class _Counter:
    def __init__(self) -> None:
        self.hits = 0
        self._lock = threading.Lock()

    def bump(self) -> None:
        with self._lock:
            self.hits += 1


def _start_server(handler_cls: type[BaseHTTPRequestHandler]):  # noqa: ANN202
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return server


def _stop_server(server) -> None:  # noqa: ANN001
    server.shutdown()
    server.server_close()


class _Resp:
    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._offset = 0
        self.headers = {"Content-Length": str(len(payload))}

    def read(self, n: int = -1) -> bytes:
        if n < 0:
            n = len(self._payload)
        chunk = self._payload[self._offset:self._offset + n]
        self._offset += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *args):  # noqa: ANN002
        return False


def _asset(name: str, payload: bytes) -> dict:
    return {
        "name": name,
        "browser_download_url": GH_URL + name,
        "digest": "sha256:" + hashlib.sha256(payload).hexdigest(),
    }


# ---------------------------------------------------------- ops-platform-1


def test_api_opener_keeps_env_proxy_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    """_build_api_opener 装默认 ProxyHandler（读环境代理），不再是 _NoProxy。

    标准库的 ProxyHandler() 只在构造时 getproxies() 非空才动态挂出 http_open/https_open，
    否则 add_handler 会把它丢掉（CI 上没有代理环境变量，直接断言会误红）。这里先设上
    代理环境变量再建 opener，与「确实需要代理」的真实运行口径一致。
    """
    _clear_proxy_env(monkeypatch)
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    opener = updater._build_api_opener()
    proxies = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert proxies, "opener 缺少 ProxyHandler，环境代理会被忽略"
    assert not any(isinstance(h, probe_mod._NoProxy) for h in proxies)
    assert any(isinstance(h, probe_mod._HttpOnlyRedirect) for h in opener.handlers)


def test_fetch_latest_uses_environment_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    """设 http_proxy 后 fetch_latest 命中本地代理，且不直连 API。"""
    _clear_proxy_env(monkeypatch)
    proxy_hits = _Counter()
    api_hits = _Counter()
    proxy_payload = json.dumps({"tag_name": "v9.9.9-proxy"}).encode()
    direct_payload = json.dumps({"tag_name": "v0.0.0-direct"}).encode()

    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            proxy_hits.bump()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(proxy_payload)))
            self.end_headers()
            self.wfile.write(proxy_payload)

    class ApiHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            api_hits.bump()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(direct_payload)))
            self.end_headers()
            self.wfile.write(direct_payload)

    proxy = _start_server(ProxyHandler)
    api = _start_server(ApiHandler)
    try:
        proxy_url = f"http://127.0.0.1:{proxy.server_address[1]}"
        monkeypatch.setenv("http_proxy", proxy_url)
        monkeypatch.setenv("HTTP_PROXY", proxy_url)
        data = updater.fetch_latest(
            api=f"http://127.0.0.1:{api.server_address[1]}/releases/latest",
            timeout=5.0,
        )
    finally:
        _stop_server(proxy)
        _stop_server(api)

    assert data["tag_name"] == "v9.9.9-proxy"
    assert proxy_hits.hits >= 1
    assert api_hits.hits == 0


def test_fetch_latest_rejects_ftp_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    """保留代理后仍拒绝 302 到 ftp://：不得对 trap 端口发起连接。"""
    _clear_proxy_env(monkeypatch)
    trap = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    trap.bind(("127.0.0.1", 0))
    trap.listen(1)
    trap.settimeout(0.2)
    trap_port = trap.getsockname()[1]

    class RedirectHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"ftp://127.0.0.1:{trap_port}/pwn")
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd = _start_server(RedirectHandler)
    try:
        with pytest.raises(updater.UpdateError) as excinfo:
            updater.fetch_latest(
                api=f"http://127.0.0.1:{httpd.server_address[1]}/releases/latest",
                timeout=5.0,
            )
        assert "ftp" in str(excinfo.value).lower()
        with pytest.raises(OSError):
            trap.accept()
    finally:
        _stop_server(httpd)
        trap.close()


# ---------------------------------------------------------- ops-platform-2


def test_download_asset_marks_single_file_assets_executable_on_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSIX 上单文件可执行资产落盘后 +x；zip/apk/sha256/other 不设；chmod 失败吞掉。"""
    payload = b"#!/bin/sh\necho hi\n"
    calls: list[tuple[Path, int]] = []
    monkeypatch.setattr(updater, "_IS_POSIX", True)
    monkeypatch.setattr(updater.os, "chmod", lambda p, m: calls.append((Path(p), m)))
    monkeypatch.setattr(
        updater, "_open_download", lambda request, timeout=60.0: _Resp(payload)
    )

    result = updater.download_asset(_asset("campusnet-9.9.9-linux-x64", payload), tmp_path)
    assert calls and calls[0][0] == Path(result["path"])
    assert calls[0][1] & 0o111

    for name, sub in (
        ("campusnet-9.9.9.zip", "zip"),
        ("campusnet-9.9.9.apk", "apk"),
        ("campusnet-9.9.9-linux-x64.sha256", "sha"),
        ("notes.bin", "other"),
    ):
        calls.clear()
        updater.download_asset(_asset(name, payload), tmp_path / sub)
        assert calls == [], f"{name} 不应被 chmod"

    # Windows（非 POSIX）不设权限位
    calls.clear()
    monkeypatch.setattr(updater, "_IS_POSIX", False)
    updater.download_asset(_asset("campusnet-9.9.9-linux-arm64", payload), tmp_path / "nt")
    assert calls == []

    # chmod 抛 OSError 不能让已校验落盘的文件变成下载失败
    monkeypatch.setattr(updater, "_IS_POSIX", True)

    def _boom(path: object, mode: int) -> None:  # noqa: ARG001
        raise OSError("chmod not permitted")

    monkeypatch.setattr(updater.os, "chmod", _boom)
    ok = updater.download_asset(
        _asset("campusnet-9.9.9-macos-arm64", payload), tmp_path / "mac"
    )
    assert Path(ok["path"]).read_bytes() == payload


@pytest.mark.skipif(os.name == "nt", reason="POSIX 权限位只在 POSIX 上有意义")
def test_download_asset_sets_real_exec_bit_on_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"bin"
    monkeypatch.setattr(
        updater, "_open_download", lambda request, timeout=60.0: _Resp(payload)
    )
    result = updater.download_asset(_asset("campusnet-9.9.9-linux-x64", payload), tmp_path)
    mode = stat.S_IMODE(os.stat(result["path"]).st_mode)
    assert mode & 0o111 == 0o111
