"""review10 G4_storage 修复回归测试。

覆盖 review10 发现：
- storage-config-1：并发写者下 integrity_check / backup_database 全部成功；
  有 -wal 时走 SQLite 自身只读连接，静止 WAL 库走快照 + immutable 校验
- storage-config-2：credentials.existing_accounts 与 bundle._fallback_mask_map_from_db
  复用 storage._open_readonly，对已关闭的 WAL 库不留 -shm/-wal 旁挂文件
- storage-config-3：import_records 的 dry_run 与真实导入对同批重复键计数一致
- security-core-1：doctor._update_check 走只认 http(s) 重定向的 opener，
  302 到 ftp:// 不会连接 trap 端口，同时保留环境代理语义
"""

from __future__ import annotations

import json
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import Request

import pytest
from campusnet import bundle as bundle_mod
from campusnet import credentials as cred_mod
from campusnet import doctor as doctor_mod
from campusnet import storage as storage_mod
from campusnet.storage import Account, Store


def _clear_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ):
        monkeypatch.delenv(name, raising=False)


def _start_server(handler_cls: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    httpd._test_thread = thread  # type: ignore[attr-defined]
    return httpd


def _stop_server(httpd: ThreadingHTTPServer) -> None:
    httpd.shutdown()
    httpd.server_close()
    thread = getattr(httpd, "_test_thread", None)
    if thread is not None:
        thread.join(timeout=5)


# ------------------------------------------------------------ storage-config-1


def test_concurrent_writer_integrity_check_and_backup_all_succeed(
    tmp_path: Path,
) -> None:
    """监控进程持续写事件时，只读校验与在线备份循环 200 次必须全部成功。

    旧实现（exists→copyfile -wal）在并发 checkpoint 下随机抛
    FileNotFoundError / PermissionError 或「读不出结构版本」；这里钉住新口径：
    有 -wal/-shm 时用 SQLite mode=ro 连接、无写者迹象时用副本 + immutable。
    """
    db = tmp_path / "campusnet.db"
    store = Store(db)
    store.add_account(
        Account(
            name="并发测试",
            portal_url="http://10.0.0.1/login",
            username="20240001",
            password="x",
        )
    )
    backups = tmp_path / "backups"
    backups.mkdir()
    stop = threading.Event()
    writer_errors: list[BaseException] = []

    def writer() -> None:
        worker = Store(db)
        index = 0
        while not stop.is_set():
            try:
                worker.add_event(f"msg-{index}", level="info")
                index += 1
            except BaseException as exc:  # noqa: BLE001 - 收集后统一断言
                writer_errors.append(exc)

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    failures: list[tuple[str, str]] = []
    try:
        time.sleep(0.05)
        for index in range(200):
            ok, detail = storage_mod.integrity_check(db)
            if not ok:
                failures.append(("integrity_check", detail))
            try:
                produced = storage_mod.backup_database(
                    backups / "copy.db", source=db
                )
                assert produced.is_file()
            except BaseException as exc:  # noqa: BLE001 - 收集后统一断言
                failures.append(("backup_database", f"{type(exc).__name__}: {exc}"))
            if failures:
                break
    finally:
        stop.set()
        thread.join(timeout=10)
    assert not failures, f"并发写下只读校验/备份失败：{failures[:5]}"
    assert not writer_errors, f"写线程出错：{writer_errors[:3]}"
    assert storage_mod.integrity_check(backups / "copy.db") == (True, "ok")


# ------------------------------------------------------------ storage-config-2


def test_ro_readers_leave_no_wal_shm_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """existing_accounts 与 bundle 兜底读 WAL 库后，目录里不得多出 -shm/-wal。"""
    db = tmp_path / "wal.db"
    store = Store(db)
    live_id = store.add_account(
        Account(
            name="张三2023",
            portal_url="http://10.0.0.1/login",
            username="20231234567",
            password="x",
        )
    )
    store.add_account(
        Account(
            name="李四2024",
            portal_url="http://10.0.0.1/login",
            username="20249876543",
            password="x",
        )
    )
    assert live_id
    store.delete_account(2)
    header = db.read_bytes()[:20]
    assert header[:16] == b"SQLite format 3\x00"
    assert header[18] == 2 and header[19] == 2, "测试库必须是 WAL 模式"
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(f"{db}{suffix}")
        if side.exists():
            side.unlink()
    before = {p.name for p in tmp_path.iterdir()}

    accounts = cred_mod.existing_accounts(db)
    assert ("张三2023", "20231234567") in accounts
    assert {p.name for p in tmp_path.iterdir()} == before, (
        "existing_accounts 不应新建 -shm/-wal"
    )

    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    mask = bundle_mod._fallback_mask_map_from_db()
    assert mask.get("张三2023") and mask.get("20231234567")
    assert mask.get("李四2024") and mask.get("20249876543"), "删号 tombstone 也要读到"
    assert {p.name for p in tmp_path.iterdir()} == before, (
        "bundle 兜底读不应新建 -shm/-wal"
    )

    # 只读介质（模拟）：mode=ro 连源库会被拒，走临时快照仍能读
    real_connect = storage_mod.sqlite3.connect
    root = str(tmp_path.resolve())

    def guarded(target, *args, **kwargs):  # noqa: ANN001, ANN202
        text = os.fspath(target) if isinstance(target, (str, os.PathLike)) else ""
        if root in text and "immutable=1" not in text:
            raise storage_mod.sqlite3.OperationalError("unable to open database file")
        return real_connect(target, *args, **kwargs)

    monkeypatch.setattr(storage_mod.sqlite3, "connect", guarded)
    assert ("张三2023", "20231234567") in cred_mod.existing_accounts(db)
    assert bundle_mod._fallback_mask_map_from_db().get("张三2023")


# ------------------------------------------------------------ storage-config-3


def test_dry_run_counts_duplicate_keys_like_real_import(tmp_path: Path) -> None:
    """同批两条同 (name, username) 记录：dry-run 与真实导入计数必须一致。"""
    source = Store(tmp_path / "source.db")
    source.add_account(
        Account(
            name="dup",
            portal_url="http://10.0.0.1/login",
            username="s1",
            password="pw",
        )
    )
    records = cred_mod.decrypt_export(
        cred_mod.export_accounts(source, "pw", iterations=1000), "pw"
    )
    duplicated = [records[0], dict(records[0])]

    dry = cred_mod.import_records(None, duplicated, dry_run=True, existing={})
    assert (dry.created, dry.updated, dry.skipped) == (1, 1, 0)

    target = Store(tmp_path / "target.db")
    real = cred_mod.import_records(target, duplicated)
    assert (real.created, real.updated, real.skipped) == (1, 1, 0)
    assert (dry.created, dry.updated) == (real.created, real.updated)
    assert len(target.list_accounts()) == 1

    # 全部已存在时两条都算更新
    existing = cred_mod.existing_accounts(target.db_path)
    again_dry = cred_mod.import_records(
        None, duplicated, dry_run=True, existing=dict(existing)
    )
    again_real = cred_mod.import_records(target, duplicated)
    assert (again_dry.created, again_dry.updated) == (0, 2)
    assert (again_real.created, again_real.updated) == (0, 2)


# ------------------------------------------------------------ security-core-1


def test_update_check_refuses_non_http_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """302 到 ftp://127.0.0.1:<trap> 时 doctor._update_check 不得连接 trap 端口。"""
    _clear_proxy_env(monkeypatch)
    trap = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    trap.bind(("127.0.0.1", 0))
    trap.listen(1)
    trap.settimeout(0.3)
    trap_port = trap.getsockname()[1]
    hits = {"api": 0}

    class RedirectHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            hits["api"] += 1
            self.send_response(302)
            self.send_header("Location", f"ftp://127.0.0.1:{trap_port}/pwn")
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd = _start_server(RedirectHandler)
    try:
        monkeypatch.setattr(
            doctor_mod,
            "UPDATE_API",
            f"http://127.0.0.1:{httpd.server_address[1]}/releases/latest",
        )
        check = doctor_mod._update_check()
        assert check.status == doctor_mod.OK
        assert "已忽略" in check.detail
        assert hits["api"] >= 1, "请求应确实打到被告知的服务端（不是没连上）"
        try:
            conn, _addr = trap.accept()
        except OSError:
            conn = None
        if conn is not None:
            conn.close()
        assert conn is None, "非 http(s) 重定向被跟随了：本机连到了 trap 端口"
    finally:
        _stop_server(httpd)
        trap.close()


def test_update_check_uses_environment_proxy(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """保留环境代理语义：设 http_proxy 后 _update_check 经代理取版本、不直连。"""
    _clear_proxy_env(monkeypatch)
    hits = {"proxy": 0, "api": 0}
    proxy_payload = json.dumps({"tag_name": "v99.9.9"}).encode("utf-8")
    direct_payload = json.dumps({"tag_name": "v0.0.0"}).encode("utf-8")

    class ProxyHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"

        def log_message(self, *args: object) -> None:
            return

        def do_GET(self) -> None:
            hits["proxy"] += 1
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
            hits["api"] += 1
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
        monkeypatch.setattr(
            doctor_mod,
            "UPDATE_API",
            f"http://127.0.0.1:{api.server_address[1]}/releases/latest",
        )
        check = doctor_mod._update_check()
    finally:
        _stop_server(proxy)
        _stop_server(api)
    assert hits["proxy"] >= 1, "环境代理应被使用"
    assert hits["api"] == 0, "有环境代理时不应直连 API"
    assert check.status == doctor_mod.WARN
    assert "99.9.9" in check.detail


def test_update_check_still_supports_stubbed_urlopen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """既有 test_doctor 通过替换 urllib.request.urlopen 打桩，这条注入点要保留。"""

    class FakeResponse:
        def read(self) -> bytes:
            return b'{"tag_name": "v9.9.9"}'

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *_exc: object) -> bool:
            return False

    seen: list[Request] = []

    def fake_urlopen(request, timeout=None):  # noqa: ANN001, ANN202
        seen.append(request)
        return FakeResponse()

    monkeypatch.setattr(
        "urllib.request.urlopen", fake_urlopen
    )
    check = doctor_mod._update_check()
    assert seen and seen[0].full_url == doctor_mod.UPDATE_API
    assert check.status == doctor_mod.WARN and "9.9.9" in check.detail
