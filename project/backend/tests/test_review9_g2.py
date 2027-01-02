"""review9 G2_server 修复回归测试。

覆盖 review9 发现：
- security-core-1：notify_url 落库前封装（库/WAL 无明文 token）、GET 不回显只回
  has_notify_url、Notifier.from_store 还原、菜单写入路径同样封装
- security-surface-2：v2. 开头的明文 notify_key（gotify host）不再被当密文原样存
- cli-api-1：POST /api/speed/test 的 upload:true 不把 settings.speedtest_url 当上传端点
- cli-api-2：PUT /api/settings 按生效 URL 校验 notify_url（只切 generic 也校验库中旧值）
- cli-api-3：POST /api/usage/sample 的 timeout 严格类型
- cli-api-5：POST /api/failover/switch 缺 adapter / 空白 / null → 400
- cli-api-6：HTTP/1.1 缺 Host / 非法 Host 的 400 回 JSON {ok:false,error}
- cli-api-9：GET /api/usage/summary 透传 truncated / retention_samples / note
- storage-config-1：只读目录/只读介质上的 WAL 库可校验、备份、还原、doctor 自检；
  只读校验不在可写目录留下 -shm/-wal
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from campusnet import crypto as crypto_mod
from campusnet import doctor as doctor_mod
from campusnet import failover as failover_mod
from campusnet import menu as menu_mod
from campusnet import notify as notify_mod
from campusnet import openapi
from campusnet import server as server_mod
from campusnet import speedup as speedup_mod
from campusnet import storage as storage_mod
from campusnet import usage as usage_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Store

REVIEW9_TOKEN = "dingtalk-access-token-should-never-hit-disk"


def _start_api(store: Store) -> tuple[ThreadingHTTPServer, threading.Thread, str]:
    handler = server_mod.build_handler(store, MonitorManager())
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture()
def api_env(store: Store):  # noqa: ANN201
    httpd, thread, base = _start_api(store)
    try:
        yield SimpleNamespace(base=base, port=httpd.server_address[1])
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=10)


def call(url: str, method: str = "GET", body: object = None) -> tuple[int, dict]:
    data = (
        json.dumps(body, ensure_ascii=False).encode("utf-8")
        if body is not None
        else None
    )
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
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


def _db_bytes_with_wal(db_path: Path) -> bytes:
    blob = db_path.read_bytes() if db_path.exists() else b""
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            blob += sidecar.read_bytes()
    return blob


def _raw_http(port: int, request: bytes, timeout: float = 15.0) -> tuple[bytes, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(request)
        sock.settimeout(timeout)
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(4096)
            except (TimeoutError, ConnectionError):
                break
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    head, _, body = raw.partition(b"\r\n\r\n")
    return head, body


# ---------------------------------------------------------------- security-core-1


def test_notify_url_obfuscated_at_rest_and_not_echoed(
    api_env, store: Store  # noqa: ANN001
) -> None:
    hook = f"https://oapi.dingtalk.com/robot/send?access_token={REVIEW9_TOKEN}"
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "generic", "notify_url": hook},
    )
    assert status == 200, data
    assert REVIEW9_TOKEN not in json.dumps(data, ensure_ascii=False)
    assert data["settings"]["notify_url"] == ""
    assert data["settings"]["has_notify_url"] is True

    stored = store.get_setting("notify_url")
    assert isinstance(stored, str)
    assert stored.startswith(("v2.", "v3.dpapi."))
    assert REVIEW9_TOKEN not in stored
    assert REVIEW9_TOKEN.encode("utf-8") not in _db_bytes_with_wal(Path(store.db_path))

    # from_store 还原后仍是可用的 http(s) 地址，通知渠道 enabled
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.url == hook
    assert notifier.enabled is True
    assert notify_mod.is_http_url(notifier.url)

    # GET 不回显明文也不回显密文
    status, data = call(f"{api_env.base}/api/settings")
    assert status == 200
    text = json.dumps(data, ensure_ascii=False)
    assert REVIEW9_TOKEN not in text and stored not in text
    assert data["settings"]["notify_url"] == ""
    assert data["settings"]["has_notify_url"] is True

    # 空串清除
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"notify_url": ""})
    assert status == 200, data
    assert store.get_setting("notify_url") == ""
    assert data["settings"]["notify_url"] == ""
    assert data["settings"]["has_notify_url"] is False
    assert notify_mod.Notifier.from_store(store).url == ""

    # 旧版存量明文通知 URL 仍兼容读出
    legacy = "https://hook.test/x?token=legacy-token"
    store.set_setting("notify_url", legacy)
    assert notify_mod.Notifier.from_store(store).url == legacy


def test_notify_url_valid_ciphertext_rewrite_kept_verbatim(
    api_env, store: Store  # noqa: ANN001
) -> None:
    """审查 review10 tests-quality-2：PUT 已是有效密文的 notify_url 原样落库，不二次封装。

    走 server.py 的「前缀是 v2./v3.dpapi. 且 deobfuscate 验真出非空明文 → 原样存」分支：
    客户端回写服务端自己的密文时库值必须全等、from_store 仍能还原原 URL。
    """
    url = "https://hook.test/incoming?access_token=abc"
    encrypted = crypto_mod.obfuscate(url)
    assert isinstance(encrypted, str) and encrypted.startswith(("v2.", "v3.dpapi."))

    status, data = call(f"{api_env.base}/api/settings", "PUT", {"notify_url": encrypted})
    assert status == 200, data
    assert store.get_setting("notify_url") == encrypted, "有效密文回写不能被二次封装"
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.url == url
    assert notifier.enabled is True
    assert data["settings"]["notify_url"] == "", "响应不回显密文/明文"
    assert data["settings"]["has_notify_url"] is True


def test_menu_configure_notify_obfuscates_url_at_rest(store: Store, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(notify_mod, "send_test", lambda notifier: True)
    hook = "https://oapi.dingtalk.com/robot/send?access_token=menu-token"
    lines: list[str] = []
    rc = menu_mod.configure_notify(lambda prompt="": hook, lines.append)
    assert rc == 0
    stored = store.get_setting("notify_url")
    assert isinstance(stored, str) and stored.startswith(("v2.", "v3.dpapi."))
    assert "menu-token" not in stored
    assert notify_mod.Notifier.from_store(store).url == hook


# ---------------------------------------------------------------- security-surface-2


def test_notify_key_v2_prefixed_plaintext_is_encrypted_not_trusted(
    api_env, store: Store  # noqa: ANN001
) -> None:
    gotify_key = "v2.example.com/AbCdEfToken"
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "gotify", "notify_key": gotify_key},
    )
    assert status == 200, data
    stored = store.get_setting("notify_key")
    assert stored.startswith(("v2.", "v3.dpapi."))
    assert stored != gotify_key
    assert gotify_key not in stored
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.key == gotify_key
    assert notifier.enabled is True

    # 前缀相似但解不出明文的伪密文也按明文封装
    fake = "v3.dpapi.not-real"
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"notify_key": fake})
    assert status == 200, data
    stored_fake = store.get_setting("notify_key")
    assert stored_fake != fake
    assert notify_mod.Notifier.from_store(store).key == fake

    # 真密文回写仍原样保留（不被二次封装）
    already = crypto_mod.obfuscate("keep-me")
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"notify_key": already})
    assert status == 200, data
    assert store.get_setting("notify_key") == already
    assert notify_mod.Notifier.from_store(store).key == "keep-me"


def test_notify_from_store_keeps_legacy_plaintext_with_v2_prefix(store: Store) -> None:
    """旧版回归落库的 v2. 开头明文 key，读取端不再 deobfuscate 成空串。"""
    store.set_setting("notify_channel", "gotify")
    store.set_setting("notify_key", "v2.example.com/LegacyToken")
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.key == "v2.example.com/LegacyToken"
    assert notifier.enabled is True


# ---------------------------------------------------------------- cli-api-2


def test_notify_url_validated_by_effective_url(
    api_env, store: Store  # noqa: ANN001
) -> None:
    store.set_setting("notify_channel", "bark")
    store.set_setting("notify_url", "notaurl")  # 旧版本遗留的坏值

    # 非 generic 渠道仍不因历史坏值拒保存
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"interval": 45})
    assert status == 200, data

    # 只切到 generic（请求不带 notify_url）也要按库中生效 URL 拦下
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_channel": "generic"}
    )
    assert status == 400, data
    assert "notify_url" in data["error"]

    # 同请求清空坏值可切到 generic
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "generic", "notify_url": ""},
    )
    assert status == 200, data
    assert store.get_setting("notify_url") == ""

    # 之后的合法 URL 落库为密文，生效渠道切到 generic 时能被还原而非误判
    hook = "https://hook.test/x?token=abc"
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "bark", "notify_url": hook},
    )
    assert status == 200, data
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_channel": "generic"}
    )
    assert status == 200, data
    assert notify_mod.Notifier.from_store(store).url == hook


# ---------------------------------------------------------------- cli-api-1


def _stub_speedup(monkeypatch: pytest.MonkeyPatch) -> dict:
    seen: dict = {}

    def fake_upload(urls=None, streams=4, seconds=6.0, timeout=15.0, source_ip=""):  # noqa: ANN001, ANN202
        seen["upload"] = {"urls": urls, "streams": streams, "seconds": seconds}
        return {
            "ok": True,
            "mbps": 66.0,
            "bytes": 1000,
            "seconds": seconds,
            "streams": streams,
            "url": (urls or ["__up"])[0],
            "urls": urls or ["__up"],
            "errors": [],
            "upload": True,
        }

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN202
        seen["auto"] = {"urls": urls, "streams": streams, "seconds": seconds}
        return {
            "ok": True,
            "mbps": 55.5,
            "bytes": 1000,
            "seconds": seconds,
            "streams": streams,
            "url": "auto",
            "urls": urls or ["auto"],
            "errors": [],
        }

    def fake_speedtest(url="", streams=4, seconds=6.0, timeout=15.0):  # noqa: ANN001, ANN202
        seen["speedtest"] = {"url": url, "streams": streams, "seconds": seconds}
        return {
            "ok": True,
            "mbps": 88.8,
            "bytes": 1000,
            "seconds": seconds,
            "streams": streams,
            "url": url,
            "errors": [],
        }

    monkeypatch.setattr(speedup_mod, "speedtest_upload", fake_upload)
    monkeypatch.setattr(speedup_mod, "speedtest_auto", fake_auto)
    monkeypatch.setattr(speedup_mod, "speedtest", fake_speedtest)
    return seen


def test_speed_test_upload_ignores_speedtest_url_setting(
    api_env, store: Store, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    seen = _stub_speedup(monkeypatch)
    download = "https://download.example/__down?bytes=100000000"
    store.set_setting("speedtest_url", download)

    # upload:true 不带显式 url → 走默认 __up，不把下载镜像当上传端点
    status, data = call(f"{api_env.base}/api/speed/test", "POST", {"upload": True})
    assert status == 200, data
    assert seen["upload"]["urls"] is None
    assert download not in json.dumps(data)

    # 显式 url 优先作为上传端点
    status, data = call(
        f"{api_env.base}/api/speed/test",
        "POST",
        {"upload": True, "url": "  https://up.example/endpoint  "},
    )
    assert status == 200, data
    assert seen["upload"]["urls"] == ["https://up.example/endpoint"]

    # 下载分支仍回落 settings.speedtest_url
    status, data = call(f"{api_env.base}/api/speed/test", "POST", {})
    assert status == 200, data
    assert seen["speedtest"]["url"] == download

    # 存量坏 speedtest_url 不拦下纯 upload:true
    store.set_setting("speedtest_url", "http://[bad")
    status, data = call(f"{api_env.base}/api/speed/test", "POST", {"upload": True})
    assert status == 200, data
    assert seen["upload"]["urls"] is None


# ---------------------------------------------------------------- cli-api-3


def test_usage_sample_timeout_strict_types(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    seen: list[float] = []

    def fake_sample(store, account_id=0, timeout=6.0):  # noqa: ANN001, ANN202
        seen.append(timeout)
        return {"ok": True, "items": [], "alerts": [], "saved": 0}

    monkeypatch.setattr(usage_mod, "sample", fake_sample)

    for bad in ("9", True, False, [3], {"v": 3}, 10**400):
        status, data = call(
            f"{api_env.base}/api/usage/sample", "POST", {"timeout": bad}
        )
        assert status == 400, (bad, data)
        assert "timeout" in data["error"], (bad, data)
    assert seen == []

    status, data = call(f"{api_env.base}/api/usage/sample", "POST", {"timeout": 9})
    assert status == 200, data
    assert seen[-1] == 9.0
    status, data = call(f"{api_env.base}/api/usage/sample", "POST", {})
    assert status == 200, data
    assert seen[-1] == 6.0
    status, data = call(f"{api_env.base}/api/usage/sample", "POST", {"timeout": 99})
    assert status == 200, data
    assert seen[-1] == 20.0


# ---------------------------------------------------------------- cli-api-5


def test_failover_switch_missing_adapter_is_400(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    item = failover_mod.Adapter(
        "以太网", "10.0.0.2", gateway="10.0.0.1", index=3, metric=25
    )
    monkeypatch.setattr(
        server_mod.failover_mod, "adapters", lambda include_virtual=True: [item]
    )
    switched: list[str] = []
    monkeypatch.setattr(
        server_mod.failover_mod,
        "switch_to",
        lambda target, store, **kw: (
            switched.append(target.name) or {"ok": True, "target": target.name}
        ),
    )

    for bad in (
        {"dry_run": True},
        {"confirm": True},
        {"confirm": True, "adapter": ""},
        {"dry_run": True, "adapter": "   "},
        {"dry_run": True, "adapter": None},
    ):
        status, data = call(f"{api_env.base}/api/failover/switch", "POST", bad)
        assert status == 400, (bad, data)
        assert data["ok"] is False
        assert "adapter" in data["error"]
    assert switched == []

    # 合法 adapter 但无匹配网卡仍是 404
    status, data = call(
        f"{api_env.base}/api/failover/switch",
        "POST",
        {"adapter": "不存在", "dry_run": True},
    )
    assert status == 404, data

    status, data = call(
        f"{api_env.base}/api/failover/switch",
        "POST",
        {"adapter": "以太网", "dry_run": True},
    )
    assert status == 200, data
    assert switched == ["以太网"]

    # openapi 说明同步
    spec = openapi.build([("POST", "/api/failover/switch"), ("GET", "/api/health")])
    op = spec["paths"]["/api/v1/failover/switch"]["post"]
    assert "adapter" in op["responses"]["400"]["description"]
    assert "JSON" in spec["paths"]["/api/v1/health"]["get"]["responses"]["400"]["description"]


# ---------------------------------------------------------------- cli-api-6


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /api/health HTTP/1.1\r\n\r\n",
        b"GET /api/health HTTP/1.1\r\nHost: a b\r\n\r\n",
    ],
)
def test_bad_host_400_returns_json(api_env, raw: bytes) -> None:  # noqa: ANN001
    head, body = _raw_http(api_env.port, raw)
    assert b" 400 " in head.split(b"\r\n", 1)[0], head[:200]
    assert b"application/json" in head.lower(), head[:300]
    payload = json.loads(body.decode("utf-8"))
    assert payload["ok"] is False
    assert "Host" in payload["error"]


# ---------------------------------------------------------------- cli-api-9


def test_usage_summary_passes_through_truncation_fields(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    note = "每账号只保留最近 50 条用量样本，今日增量只覆盖 window_start 之后"
    monkeypatch.setattr(
        server_mod.usage_mod,
        "daily_usage",
        lambda store, account_id=0: {
            "ok": True,
            "since": "2026-12-26 00:00:00",
            "retention_samples": 50,
            "truncated": True,
            "note": note,
            "items": [
                {
                    "account_id": 1,
                    "used_human": "1.00 GB",
                    "truncated": True,
                    "retention_samples": 50,
                }
            ],
        },
    )
    status, data = call(f"{api_env.base}/api/usage/summary")
    assert status == 200
    assert data["summary"][0]["used_human"] == "1.00 GB"
    assert data["truncated"] is True
    assert data["retention_samples"] == 50
    assert data["note"] == note

    monkeypatch.setattr(
        server_mod.usage_mod,
        "daily_usage",
        lambda store, account_id=0: {
            "ok": True,
            "since": "2026-12-26 00:00:00",
            "items": [],
        },
    )
    status, data = call(f"{api_env.base}/api/usage/summary")
    assert status == 200
    assert data["truncated"] is False
    assert data["note"] == ""


# ---------------------------------------------------------------- storage-config-1


def _simulate_readonly_dir(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
    """把 directory 模拟成只读介质：该目录下的库只允许 immutable=1 的只读 URI 打开。

    跨平台确定性做法——不依赖 Windows 不生效的 chmod 只读位或 POSIX 权限。
    """
    real_connect = sqlite3.connect
    root = str(directory.resolve())

    def guarded(target, *args, **kwargs):  # noqa: ANN001, ANN202
        text = os.fspath(target) if isinstance(target, (str, os.PathLike)) else ""
        normalized = text.replace("/", os.sep) if os.sep != "/" else text
        if (root in text or root in normalized) and "immutable=1" not in text:
            raise sqlite3.OperationalError("unable to open database file")
        return real_connect(target, *args, **kwargs)

    monkeypatch.setattr(storage_mod.sqlite3, "connect", guarded)


def test_wal_checks_leave_no_sidecars(tmp_path: Path) -> None:
    db = tmp_path / "wal.db"
    store = Store(db)
    store.set_setting("k", "v")
    header = db.read_bytes()[:20]
    assert header[:16] == b"SQLite format 3\x00"
    assert header[18] == 2 and header[19] == 2, "测试库必须是 WAL 模式"
    before = {p.name for p in tmp_path.iterdir()}

    assert storage_mod.integrity_check(db) == (True, "ok")
    assert storage_mod._read_user_version(db) == storage_mod.SCHEMA_VERSION
    tables = storage_mod._sqlite_tables(db)
    assert tables is not None
    assert {"accounts", "settings", "events"} <= tables

    assert {p.name for p in tmp_path.iterdir()} == before, "只读校验不应留下 -shm/-wal"


def test_readonly_dir_wal_db_check_backup_restore(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ro_dir = tmp_path / "readonly"
    ro_dir.mkdir()
    source = ro_dir / "backup.db"
    Store(source).set_setting("k", "v")
    for suffix in ("-wal", "-shm"):
        target = Path(f"{source}{suffix}")
        if target.exists():
            target.unlink()
    before = {p.name for p in ro_dir.iterdir()}
    _simulate_readonly_dir(monkeypatch, ro_dir)

    assert storage_mod.integrity_check(source) == (True, "ok")
    assert storage_mod._read_user_version(source) == storage_mod.SCHEMA_VERSION
    assert storage_mod._sqlite_tables(source) is not None

    # db-backup --source：只读源库可备份
    backup = tmp_path / "out" / "copy.db"
    produced = storage_mod.backup_database(backup, source=source)
    assert produced.exists()
    assert storage_mod.integrity_check(produced)[0] is True
    restored_store = Store(produced)
    assert restored_store.get_setting("k") == "v"

    # db-restore：只读介质上的备份可还原
    dest = tmp_path / "live" / "campusnet.db"
    storage_mod.restore_database(source, target=dest)
    assert storage_mod.integrity_check(dest)[0] is True
    assert Store(dest).get_setting("k") == "v"

    assert {p.name for p in ro_dir.iterdir()} == before, "只读目录不应出现旁挂文件"


def test_wal_with_live_wal_file_checked_readonly_without_copying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """有活跃 -wal 时走 SQLite 自身只读连接（review10 storage-config-1 目标行为）。

    review9 的「有 -wal 就 copyfile 到临时目录」在并发 checkpoint 下会抢文件报错，
    review10 改为 mode=ro 由 SQLite 处理 -wal 回放；只读目录才退回复制慢路径。
    这里钉住：有活跃写者时校验成功、能看到未 checkpoint 的 WAL 内容、不再 copyfile。
    """
    db = tmp_path / "live.db"
    store = Store(db)
    store.set_setting("k", "initial")
    holder = sqlite3.connect(db)
    try:
        holder.execute("PRAGMA journal_mode=WAL")
        holder.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('k', '\"pending\"')"
        )
        holder.commit()
        wal = Path(f"{db}-wal")
        if not wal.exists() or wal.stat().st_size == 0:
            pytest.skip("当前平台/驱动在打开连接期间未保留 -wal 文件")
        copied: list[tuple[str, str]] = []
        real_copyfile = shutil.copyfile

        def spy(src, dst, *args, **kwargs):  # noqa: ANN001, ANN202
            copied.append((str(src), str(dst)))
            return real_copyfile(src, dst, *args, **kwargs)

        monkeypatch.setattr(storage_mod.shutil, "copyfile", spy)
        ok, detail = storage_mod.integrity_check(db)
        assert (ok, detail) == (True, "ok")
        assert not copied, "有活跃 -wal 时应由 SQLite 只读连接处理，不再复制文件到临时目录"
        assert storage_mod._read_user_version(db) == storage_mod.SCHEMA_VERSION
        assert storage_mod._sqlite_tables(db) is not None
        # 只读连接能回放到 -wal 里未 checkpoint 的改动
        with storage_mod._open_readonly(db) as conn:
            row = conn.execute("SELECT value FROM settings WHERE key='k'").fetchone()
        assert row and row[0] == '"pending"'
    finally:
        holder.close()


def test_doctor_storage_check_on_readonly_wal_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ro_dir = tmp_path / "ro"
    ro_dir.mkdir()
    db = ro_dir / "doctor.db"
    Store(db).set_setting("k", "v")
    for suffix in ("-wal", "-shm"):
        target = Path(f"{db}{suffix}")
        if target.exists():
            target.unlink()
    monkeypatch.setenv("CAMPUSNET_DB", str(db))

    # 普通只读版本读取不再留下旁挂文件
    before = {p.name for p in ro_dir.iterdir()}
    assert doctor_mod._read_schema_version(db) == storage_mod.SCHEMA_VERSION
    assert {p.name for p in ro_dir.iterdir()} == before

    # 只读介质：完整性/版本已只读校验通过，Store 建写连接失败降为 WARN 而非「完整性检查失败」FAIL
    _simulate_readonly_dir(monkeypatch, ro_dir)
    check, store_obj = doctor_mod._storage_check()
    assert check.status == doctor_mod.WARN, check
    assert "完整性检查失败" not in check.detail
    assert "结构版本" in check.detail
    assert store_obj is None


# ---------------------------------------------------------------- review10 tests-quality-2


def test_sqlite_tables_and_restore_reject_corrupt_backup(tmp_path: Path) -> None:
    """审查 review10 tests-quality-2：损坏备份走 _sqlite_tables → None / restore 可读 ValueError。"""
    corrupt = tmp_path / "corrupt.db"
    corrupt.write_bytes(b"this is not a sqlite database file" * 64)

    assert storage_mod._sqlite_tables(corrupt) is None, "不是 SQLite 的文件要返回 None"
    assert storage_mod._read_user_version(corrupt) is None
    ok, detail = storage_mod.integrity_check(corrupt)
    assert ok is False and detail, "损坏文件完整性检查要给出可读原因"

    dest = tmp_path / "live.db"
    Store(dest).set_setting("k", "keep")
    with pytest.raises(ValueError) as excinfo:
        storage_mod.restore_database(corrupt, target=dest)
    assert "备份文件" in str(excinfo.value), "拒绝原因要是可读的 ValueError"
    # 损坏备份被拒后现有库原样保留
    assert Store(dest).get_setting("k") == "keep"
    assert not list(tmp_path.glob("*.pre-restore-*")), "拒绝损坏备份前不应先动现有库"


def test_doctor_storage_check_non_readonly_operational_error_is_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 review10 tests-quality-2：Store 抛非只读 OperationalError 仍是 FAIL 文案。"""
    db = tmp_path / "doctor_fail.db"
    Store(db).set_setting("k", "v")
    for suffix in ("-wal", "-shm"):
        side = Path(f"{db}{suffix}")
        if side.exists():
            side.unlink()
    monkeypatch.setenv("CAMPUSNET_DB", str(db))

    def boom(path):  # noqa: ANN001, ANN202
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(storage_mod, "Store", boom)
    check, store_obj = doctor_mod._storage_check()
    assert check.status == doctor_mod.FAIL, check
    assert "无法打开" in check.detail
    assert "disk I/O error" in check.detail
    assert store_obj is None
