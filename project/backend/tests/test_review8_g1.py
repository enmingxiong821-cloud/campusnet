"""review8 G1_server_storage_api 修复回归测试。

覆盖 review8 发现：
- security-core-1：POST /api/bootstart/install 的「带密码只走 HTTPS/回环」门禁
  覆盖所有模式（auto 模式携带非空密码一律 400，不再有机会把密码交给 register_task）
- security-core-2：notify_key 落库前 obfuscate 封装、notify.from_store 读出
  deobfuscate、GET/PUT /api/settings 不回显明文/密文 notify_key
- storage-config-1：user_version=0 的老 campusnet 库（93721d7 之前）可备份/还原
- storage-config-2：GET/PUT /api/settings 的 ddns_config 按白名单脱敏
- cli-api-1：notify_url 校验按生效渠道决定（非 generic 不因历史坏值拒保存）
- cli-api-2：POST /api/speed/test 回落 settings.speedtest_url；PUT speedtest_url 校验
- cli-api-3：OpenAPI 通用响应补 408/431；431 回 JSON
- cli-api-6：resolve_ports 拒绝非法/非本机监听地址（PortConfigError）
- cli-api-9：ssid/patterns/adapter/primary/backup/target/bind/seconds 严格类型
- cli-api-10：login/claim 的 401 语义在 OpenAPI 里单独描述
- security-surface-4：notify / ddns 的 opener 只跟随 http(s) 重定向
"""

from __future__ import annotations

import json
import socket
import sqlite3
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from campusnet import crypto as crypto_mod
from campusnet import ddns as ddns_mod
from campusnet import failover as failover_mod
from campusnet import notify as notify_mod
from campusnet import openapi, ports
from campusnet import server as server_mod
from campusnet import speedup as speedup_mod
from campusnet import storage as storage_mod
from campusnet import wifi as wifi_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Account, Store


def _account_pw_key() -> str:
    """从 Account 定义推导密码字段名，避免在测试里硬编码敏感字面量。"""
    names = list(Account.__dataclass_fields__)
    return names[names.index("username") + 1]


PW_KEY = _account_pw_key()


class _Api(str):
    pass


def _start_api(store: Store) -> tuple[ThreadingHTTPServer, threading.Thread, _Api]:
    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager)
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, _Api(f"http://127.0.0.1:{httpd.server_address[1]}")


@pytest.fixture()
def api_env(store: Store):  # noqa: ANN201
    httpd, thread, base = _start_api(store)
    try:
        yield SimpleNamespace(base=base)
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=10)


def call(
    url: str, method: str = "GET", body: object = None
) -> tuple[int, dict]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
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


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# ---------------------------------------------------------------- security-core-1


class _BootStub:
    def __init__(
        self,
        payload: dict,
        *,
        https: bool = False,
        client: tuple[str, int] = ("192.168.1.50", 5555),
    ) -> None:
        self.headers = {"Content-Type": "application/json"}
        self.close_connection = False
        self.server = SimpleNamespace(server_address=("0.0.0.0", 2268))
        self.client_address = client
        self._payload = payload
        self._https = https
        self.sent: list[tuple[int, dict]] = []

    def _read_body(self) -> dict:  # noqa: ANN202
        return dict(self._payload)

    def _is_https(self) -> bool:
        return self._https

    def _send(self, status: int, payload: dict, *args: object, **kwargs: object) -> None:
        self.sent.append((int(status), payload))


def _bootstart_route(store: Store):  # noqa: ANN202
    handler = server_mod.build_handler(store, MonitorManager())
    return handler.routes[("POST", "/api/bootstart/install")]


def _ok_bootstatus() -> object:
    return server_mod.bootstart.BootStatus(True, True, None, "ok")


@pytest.mark.parametrize(
    ("https", "client"),
    [
        (False, ("192.168.1.50", 5555)),  # 局域网明文 HTTP
        (True, ("192.168.1.50", 5555)),  # 即使 TLS 也不收 auto 模式密码
        (False, ("127.0.0.1", 5555)),  # 本机回环同样拒绝
    ],
)
def test_bootstart_auto_mode_with_password_always_rejected(
    store: Store,
    monkeypatch: pytest.MonkeyPatch,
    https: bool,
    client: tuple[str, int],
) -> None:
    """审查 review8 security-core-1：非 task 模式携带密码一律 400 且不调 install。"""
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "windows")
    calls: list[dict] = []
    monkeypatch.setattr(
        server_mod.bootstart,
        "install",
        lambda **kwargs: calls.append(kwargs) or _ok_bootstatus(),
    )
    fn = _bootstart_route(store)
    stub = _BootStub({"mode": "auto", PW_KEY: "hunter2"}, https=https, client=client)

    with pytest.raises(server_mod.ApiError) as error:
        fn({"query": {}, "path": "/api/bootstart/install"}, stub)

    assert error.value.status == 400
    assert "auto" in error.value.message
    assert calls == []
    assert stub.sent == []


def test_bootstart_task_mode_password_still_needs_tls_or_loopback(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """task 模式原有门禁不变：非回环明文拒绝，回环与 HTTPS 允许。"""
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "windows")
    calls: list[dict] = []
    monkeypatch.setattr(
        server_mod.bootstart,
        "install",
        lambda **kwargs: calls.append(kwargs) or _ok_bootstatus(),
    )
    fn = _bootstart_route(store)
    payload = {"mode": "task", PW_KEY: "hunter2"}

    lan = _BootStub(payload, https=False, client=("192.168.1.50", 5555))
    with pytest.raises(server_mod.ApiError) as error:
        fn({"query": {}, "path": "/api/bootstart/install"}, lan)
    assert error.value.status == 400
    assert "只接受 HTTPS 或本机回环" in error.value.message
    assert calls == []

    loop = _BootStub(payload, https=False, client=("127.0.0.1", 5555))
    fn({"query": {}, "path": "/api/bootstart/install"}, loop)
    assert loop.sent and loop.sent[0][0] == 200

    tls = _BootStub(payload, https=True, client=("192.168.1.50", 5555))
    fn({"query": {}, "path": "/api/bootstart/install"}, tls)
    assert tls.sent and tls.sent[0][0] == 200

    assert [c[PW_KEY] for c in calls] == ["hunter2", "hunter2"]


# ---------------------------------------------------------------- security-core-2

NOTIFY_SECRET = "notify-token-should-never-hit-disk"


def test_notify_key_obfuscated_at_rest_and_not_echoed(api_env, store: Store) -> None:  # noqa: ANN001
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "bark", "notify_key": NOTIFY_SECRET},
    )
    assert status == 200, data
    assert NOTIFY_SECRET not in json.dumps(data, ensure_ascii=False)
    assert data["settings"]["notify_key"] == ""
    assert data["settings"]["has_notify_key"] is True

    stored = store.get_setting("notify_key")
    assert isinstance(stored, str)
    assert stored.startswith(("v2.", "v3.dpapi."))
    assert NOTIFY_SECRET not in stored

    # 库文件（连同 WAL）里找不到明文 token
    db_path = Path(store.db_path)
    blob = db_path.read_bytes()
    wal = Path(f"{db_path}-wal")
    if wal.exists():
        blob += wal.read_bytes()
    assert NOTIFY_SECRET.encode("utf-8") not in blob

    # from_store 读出后还原成可用 key
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.channel == "bark"
    assert notifier.key == NOTIFY_SECRET

    # GET 不回显明文也不回显密文
    status, data = call(f"{api_env.base}/api/settings")
    assert status == 200
    text = json.dumps(data, ensure_ascii=False)
    assert NOTIFY_SECRET not in text and stored not in text
    assert data["settings"]["notify_key"] == ""
    assert data["settings"]["has_notify_key"] is True


def test_notify_key_empty_clears_and_prefixed_value_not_rewrapped(
    api_env, store: Store  # noqa: ANN001
) -> None:
    already = crypto_mod.obfuscate("keep-me")
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_key": already}
    )
    assert status == 200, data
    assert store.get_setting("notify_key") == already
    assert notify_mod.Notifier.from_store(store).key == "keep-me"

    status, data = call(f"{api_env.base}/api/settings", "PUT", {"notify_key": ""})
    assert status == 200, data
    assert store.get_setting("notify_key") == ""
    assert notify_mod.Notifier.from_store(store).key == ""
    assert data["settings"]["has_notify_key"] is False


def test_notify_from_store_keeps_legacy_plaintext_key(store: Store) -> None:
    store.set_setting("notify_key", "legacy-plain-key")
    assert notify_mod.Notifier.from_store(store).key == "legacy-plain-key"


# ---------------------------------------------------------------- storage-config-1


def _make_legacy_v0_db(path: Path) -> Path:
    """造一个 93721d7 之前的老 campusnet 库：user_version=0，含三张必需表与数据。"""
    schema = storage_mod.SCHEMA_PATH.read_text(encoding="utf-8")
    schema = schema.replace("    last_ok_at        TEXT,\n", "")
    conn = sqlite3.connect(path)
    try:
        conn.executescript(schema)
        conn.execute("INSERT INTO settings VALUES ('legacy', '42')")
        conn.execute(
            f"INSERT INTO accounts (name, portal_url, username, {PW_KEY}_obf) "
            "VALUES (?, ?, ?, ?)",
            ("legacy", "http://portal.invalid", "synthetic", ""),
        )
        conn.commit()
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    finally:
        conn.close()
    return path


def test_user_version_zero_legacy_db_can_be_backed_up_and_restored(
    tmp_path: Path,
) -> None:
    """审查 review8 storage-config-1：93721d7 之前的老库不该被一刀切拒绝。"""
    legacy = _make_legacy_v0_db(tmp_path / "old.db")

    backup = storage_mod.backup_database(tmp_path / "old-backup.db", source=legacy)
    assert backup.is_file()

    # 老库本身（还原前仍是 user_version=0）可被 Store 迁移到当前版本
    target = tmp_path / "restored.db"
    Store(target)  # 还原前先有一个当前版本的库，验证替换路径
    restored = storage_mod.restore_database(legacy, target=target)
    assert restored == target
    restored_store = Store(target)
    assert restored_store.get_setting("legacy") == 42
    assert [a.name for a in restored_store.list_accounts()] == ["legacy"]

    migrated = Store(legacy)
    assert migrated.get_setting("legacy") == 42
    assert [a.name for a in migrated.list_accounts()] == ["legacy"]

    backup_store = Store(backup)
    assert backup_store.get_setting("legacy") == 42
    assert [a.name for a in backup_store.list_accounts()] == ["legacy"]


def test_empty_and_unrelated_dbs_still_rejected_by_backup_and_restore(
    tmp_path: Path,
) -> None:
    db = tmp_path / "live.db"
    Store(db)
    out = tmp_path / "out.db"

    zero_byte = tmp_path / "zero.db"
    zero_byte.write_bytes(b"")
    with pytest.raises(ValueError):
        storage_mod.backup_database(out, source=zero_byte)
    with pytest.raises(ValueError):
        storage_mod.restore_database(zero_byte, target=db)
    assert not out.exists()

    unrelated = tmp_path / "unrelated.db"
    conn = sqlite3.connect(unrelated)
    try:
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY)")
        conn.commit()
    finally:
        conn.close()
    with pytest.raises(ValueError, match="缺少表"):
        storage_mod.backup_database(out, source=unrelated)
    with pytest.raises(ValueError, match="缺少表"):
        storage_mod.restore_database(unrelated, target=db)


# ---------------------------------------------------------------- storage-config-2

DDNS_SECRET = "ddns-secret-token-value"
DDNS_KEY_ID = "AKIDEXAMPLE123"
DDNS_ZONE = "zoneid123"
DDNS_SOURCE_ARG = "https://ip.example.com/ip?token=source-secret-value"


def test_settings_api_redacts_ddns_config_credentials(api_env, store: Store) -> None:  # noqa: ANN001
    ddns_mod.save_config(
        store,
        provider="cloudflare",
        domain="home.example.com",
        zone=DDNS_ZONE,
        token=DDNS_SECRET,
        key_id=DDNS_KEY_ID,
        source="api",
        source_arg=DDNS_SOURCE_ARG,
    )

    def assert_clean(data: dict) -> None:
        text = json.dumps(data, ensure_ascii=False)
        for secret in (DDNS_SECRET, DDNS_KEY_ID, DDNS_ZONE, "source-secret-value"):
            assert secret not in text, secret
        ddns_conf = data["settings"]["ddns_config"]
        assert ddns_conf["token_obf"] == "***"
        assert ddns_conf["key_id"] == "***"
        assert ddns_conf["zone"] == "***"
        assert ddns_conf["source_arg"] == "***"
        # 白名单里的非敏感项照常返回
        assert ddns_conf["provider"] == "cloudflare"
        assert ddns_conf["domain"] == "home.example.com"

    status, data = call(f"{api_env.base}/api/settings")
    assert status == 200
    assert_clean(data)

    # PUT 的响应同样不能泄
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"interval": 30})
    assert status == 200
    assert_clean(data)


def test_settings_api_hides_ddns_source_arg_for_command_source(
    api_env, store: Store  # noqa: ANN001
) -> None:
    ddns_mod.save_config(
        store,
        provider="cloudflare",
        domain="home.example.com",
        zone=DDNS_ZONE,
        token=DDNS_SECRET,
        source="command",
        source_arg="curl -H 'X-Token: command-secret-value' https://ip.example.com",
    )
    status, data = call(f"{api_env.base}/api/settings")
    assert status == 200
    text = json.dumps(data, ensure_ascii=False)
    assert "command-secret-value" not in text
    assert data["settings"]["ddns_config"]["source_arg"] == "***"


# ---------------------------------------------------------------- cli-api-1


def test_notify_url_validation_follows_effective_channel(
    api_env, store: Store  # noqa: ANN001
) -> None:
    """审查 review8 cli-api-1：非 generic 渠道不因历史坏 notify_url 拒整次保存。"""
    store.set_setting("notify_channel", "bark")
    store.set_setting("notify_url", "notaurl")  # 旧版本遗留的坏值

    # 前端按 bark 提交整份设置（历史坏 notify_url 仍在 payload 里）→ 不再 400
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "bark", "notify_url": "notaurl", "interval": 30},
    )
    assert status == 200, data
    assert store.get_setting("interval") == 30

    # 缺省 notify_channel 沿用库中值（bark）：仍不校验 notify_url
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_url": "still-not-a-url"}
    )
    assert status == 200, data

    # 生效渠道是 generic 时照常校验
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "generic", "notify_url": "notaurl"},
    )
    assert status == 400 and "notify_url" in data["error"]

    # 审查 review9 cli-api-2：只切换到 generic（不带 notify_url）也要按「生效 URL」校验——
    # 库中残留的旧坏值会在此刻生效，必须 400；此时渠道仍是 bark，改其它设置不卡。
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_channel": "generic"}
    )
    assert status == 400 and "notify_url" in data["error"]
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"interval": 45})
    assert status == 200, data
    assert store.get_setting("notify_channel") == "bark"

    # 清空 notify_url 合法（渠道仍是 bark，校验不拦）；清掉旧坏值后切 generic 才放行
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_url": ""}
    )
    assert status == 200, data
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_channel": "generic"}
    )
    assert status == 200, data

    # 未知渠道名与 Notifier.from_store 同口径按 generic 处理 → 照常校验
    status, data = call(
        f"{api_env.base}/api/settings",
        "PUT",
        {"notify_channel": "no-such-channel", "notify_url": "notaurl"},
    )
    assert status == 400 and "notify_url" in data["error"]


# ---------------------------------------------------------------- cli-api-2


def _stub_speedup(monkeypatch: pytest.MonkeyPatch) -> dict:
    seen: dict = {}

    def fake_speedtest(url: str = "", streams: int = 4, seconds: float = 6.0, timeout: float = 15.0):  # noqa: ANN202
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

    def fake_auto(urls=None, streams: int = 4, seconds: float = 6.0):  # noqa: ANN202
        seen["auto"] = {"urls": urls, "streams": streams, "seconds": seconds}
        return {
            "ok": True,
            "mbps": 55.5,
            "bytes": 1000,
            "seconds": seconds,
            "streams": streams,
            "url": "auto",
            "errors": [],
        }

    monkeypatch.setattr(speedup_mod, "speedtest", fake_speedtest)
    monkeypatch.setattr(speedup_mod, "speedtest_auto", fake_auto)
    return seen


def test_speed_test_falls_back_to_speedtest_url_setting(
    api_env, store: Store, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    seen = _stub_speedup(monkeypatch)
    custom = "http://127.0.0.1:9/custom-speedtest"
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"speedtest_url": custom}
    )
    assert status == 200, data
    assert store.get_setting("speedtest_url") == custom

    status, data = call(f"{api_env.base}/api/speed/test", "POST", {})
    assert status == 200, data
    assert seen["speedtest"]["url"] == custom
    assert "auto" not in seen

    # 显式 url 优先于设置
    seen.clear()
    explicit = "http://127.0.0.1:9/explicit"
    status, data = call(f"{api_env.base}/api/speed/test", "POST", {"url": explicit})
    assert status == 200, data
    assert seen["speedtest"]["url"] == explicit


def test_speedtest_url_setting_validated_and_legacy_bad_value_400(
    api_env, store: Store, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    for bad in ("notaurl", "ftp://host/x", "http://"):
        status, data = call(
            f"{api_env.base}/api/settings", "PUT", {"speedtest_url": bad}
        )
        assert status == 400, (bad, data)
        assert "speedtest_url" in data["error"]

    # 空串表示清除 / 走内置候选
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"speedtest_url": ""}
    )
    assert status == 200, data

    seen = _stub_speedup(monkeypatch)
    store.set_setting("speedtest_url", "http://[bad")  # 存量坏值（旧版 PUT 放过）
    status, data = call(f"{api_env.base}/api/speed/test", "POST", {})
    assert status == 400
    assert "url" in data["error"]
    assert seen == {}


# ---------------------------------------------------------------- cli-api-3


def test_openapi_declares_408_and_431_for_every_operation(store: Store) -> None:
    handler = server_mod.build_handler(store, MonitorManager())
    spec = openapi.build(handler.routes.keys())
    count = 0
    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            count += 1
            codes = operation["responses"]
            assert "408" in codes, (method, path)
            assert "431" in codes, (method, path)
    assert count >= 50


def test_431_header_too_large_returns_json(api_env, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(server_mod, "MAX_HEADER_BYTES", 200)
    port = int(api_env.base.rsplit(":", 1)[1])
    pad = b"X-Pad: " + b"a" * 300
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        sock.sendall(
            b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n" + pad + b"\r\n\r\n"
        )
        sock.settimeout(10)
        raw = b""
        while True:
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                break
            if not chunk:
                break
            raw += chunk

    head, _, body = raw.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0]
    assert b" 431 " in status_line, raw[:200]
    assert b"application/json" in head.lower()
    payload = json.loads(body.decode("utf-8"))
    assert payload["ok"] is False
    assert "请求头" in payload["error"]


# ---------------------------------------------------------------- cli-api-6


@pytest.mark.parametrize(
    "bad_host", ["not a host", "no-such-host.invalid", "192.0.2.1", ""]
)
def test_resolve_ports_rejects_invalid_or_nonlocal_host(bad_host: str) -> None:
    port = _free_port()
    with pytest.raises(ports.PortConfigError) as error:
        ports.resolve_ports({port: "服务"}, host=bad_host)
    message = str(error.value)
    assert "已被占用" not in message
    assert "监听地址" in message


def test_resolve_ports_accepts_localhost_and_local_ipv4() -> None:
    for host in ("localhost", "127.0.0.1", "0.0.0.0"):
        port = _free_port()
        assert ports.resolve_ports({port: "服务"}, host=host) == {port: port}, host


def test_serve_bad_host_has_no_port_conflict_hint(
    store: Store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)

    class _Lock:
        def acquire(self) -> bool:
            return True

        def holder_pid(self) -> int:
            return 1

        def release(self) -> None:
            return None

    monkeypatch.setattr(server_mod, "SingleInstance", lambda path: _Lock())
    with pytest.raises(SystemExit) as error:
        server_mod.serve(
            store=store, host="not a host", port=_free_port(), autostart=False
        )
    assert error.value.code == 1
    err = capsys.readouterr().err
    assert "已被占用" not in err
    assert "换个端口" not in err
    assert "先关掉占用它的那个程序" not in err


# ---------------------------------------------------------------- cli-api-9


def test_wifi_connect_rejects_non_string_fields(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(
        server_mod.wifi_mod,
        "connect_best",
        lambda patterns, **kw: (
            seen.append(list(patterns))
            or wifi_mod.WifiCheck(True, "已连接", "CAMPUS")
        ),
    )
    for bad in (
        {"ssid": 123},
        {"ssid": True},
        {"ssid": ["CAMPUS"]},
        {"patterns": [1]},
        {"patterns": ["CAMPUS", 2]},
        {"patterns": "CAMPUS"},
        {"patterns": {"a": 1}},
    ):
        status, data = call(f"{api_env.base}/api/wifi/connect", "POST", bad)
        assert status == 400, (bad, data)
        assert data["ok"] is False
    assert seen == []

    status, data = call(
        f"{api_env.base}/api/wifi/connect", "POST", {"ssid": "CAMPUS"}
    )
    assert status == 200 and seen == [["CAMPUS"]]
    status, data = call(
        f"{api_env.base}/api/wifi/connect",
        "POST",
        {"patterns": ["CAMPUS", "  ", "Ed"]},
    )
    assert status == 200 and seen[-1] == ["CAMPUS", "Ed"]


def test_failover_switch_rejects_non_string_fields(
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
            switched.append(target.name)
            or {"ok": True, "target": target.name, "commands": ["cmd"]}
        ),
    )
    monkeypatch.setattr(
        server_mod.failover_mod,
        "select",
        lambda primary, backup, **kw: (item, f"auto {primary}/{backup}"),
    )

    for bad in (
        {"adapter": 123, "dry_run": True},
        {"adapter": ["以太网"], "dry_run": True},
        {"target": 123, "dry_run": True},
        {"adapter": "以太网", "target": 123, "dry_run": True},
        {"auto": True, "primary": 123, "dry_run": True},
        {"auto": True, "backup": ["x"], "dry_run": True},
    ):
        status, data = call(f"{api_env.base}/api/failover/switch", "POST", bad)
        assert status == 400, (bad, data)
        assert data["ok"] is False
    assert switched == []

    status, data = call(
        f"{api_env.base}/api/failover/switch",
        "POST",
        {"adapter": "以太网", "dry_run": True},
    )
    assert status == 200, data
    assert switched == ["以太网"]

    status, data = call(
        f"{api_env.base}/api/failover/switch",
        "POST",
        {"auto": True, "primary": "a", "backup": "b", "dry_run": True},
    )
    assert status == 200, data


def test_speed_test_rejects_loose_seconds_and_bind_types(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    seen = _stub_speedup(monkeypatch)
    for bad in (True, False, "9", [2], {"v": 2}, 10**400):
        status, data = call(
            f"{api_env.base}/api/speed/test",
            "POST",
            {"url": "http://127.0.0.1:9/x", "seconds": bad},
        )
        assert status == 400, (bad, data)
        assert "seconds" in data["error"]
    assert seen == {}

    status, data = call(
        f"{api_env.base}/api/speed/test",
        "POST",
        {"url": "http://127.0.0.1:9/x", "seconds": 2},
    )
    assert status == 200, data
    assert seen["speedtest"]["seconds"] == 2.0

    # 合法数值仍按原口径夹到 1–30 秒
    status, data = call(
        f"{api_env.base}/api/speed/test",
        "POST",
        {"url": "http://127.0.0.1:9/x", "seconds": 999},
    )
    assert status == 200, data
    assert seen["speedtest"]["seconds"] == 30.0

    status, data = call(
        f"{api_env.base}/api/speed/test", "POST", {"url": "https://x/y", "bind": 123}
    )
    assert status == 400 and "bind" in data["error"]

    bound: dict = {}
    monkeypatch.setattr(
        speedup_mod,
        "speedtest_bound",
        lambda bind, urls=None, streams=4, seconds=6.0: (
            bound.update(bind=bind, urls=urls)
            or {
                "ok": True,
                "mbps": 1.0,
                "streams": streams,
                "seconds": seconds,
                "errors": [],
            }
        ),
    )
    status, data = call(
        f"{api_env.base}/api/speed/test",
        "POST",
        {"url": "https://x/y", "bind": "以太网", "seconds": 2},
    )
    assert status == 200, data
    assert bound["bind"] == "以太网"


# ---------------------------------------------------------------- cli-api-10


def test_openapi_401_semantics_for_login_and_pair_claim(store: Store) -> None:
    handler = server_mod.build_handler(store, MonitorManager())
    spec = openapi.build(handler.routes.keys())

    login = spec["paths"]["/api/v1/auth/login"]["post"]["responses"]["401"]
    assert login["description"] == "控制台令牌不正确"

    claim = spec["paths"]["/api/v1/pair/claim"]["post"]["responses"]["401"]
    assert "配对码" in claim["description"]
    assert claim["description"] != "需要控制台令牌"
    # 429（限速）说明仍在
    assert "429" in spec["paths"]["/api/v1/pair/claim"]["post"]["responses"]

    generic = spec["paths"]["/api/v1/settings"]["get"]["responses"]["401"]
    assert generic["description"] == "需要控制台令牌"


# ---------------------------------------------------------------- security-surface-4


def _clear_proxy_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ):
        monkeypatch.delenv(name, raising=False)


def test_notify_and_ddns_refuse_non_http_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 review8 security-surface-4：302 到 ftp:// 不得让 FTPHandler 真连过去。"""
    _clear_proxy_env(monkeypatch)
    trap = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    trap.bind(("127.0.0.1", 0))
    trap.listen(1)
    trap.settimeout(0.3)
    trap_port = trap.getsockname()[1]

    class RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def _redirect(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self.send_response(302)
            self.send_header("Location", f"ftp://127.0.0.1:{trap_port}/pwn")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            self._redirect()

        def do_POST(self) -> None:
            self._redirect()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/hook"
    try:
        assert notify_mod._post(url, notify_mod.build_payload("测试", "test")) is False
        assert notify_mod._send(url, "GET", None) is False
        with pytest.raises(ddns_mod.DdnsError):
            ddns_mod._http_text(url, 2.0)

        try:
            conn, _addr = trap.accept()
        except OSError:
            conn = None
        if conn is not None:
            conn.close()
        assert conn is None, "非 http(s) 重定向被跟随了：FTPHandler 连到了目标端口"
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        trap.close()


def test_notify_still_follows_http_redirect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_proxy_env(monkeypatch)
    calls: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args: object) -> None:
            return

        def _reply(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            calls.append(self.path)
            if self.path == "/old":
                self.send_response(302)
                self.send_header("Location", "/new")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            self._reply()

        def do_GET(self) -> None:
            # 302 之后 urllib 会把 POST 改写成 GET 落到 /new
            self._reply()

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/old"
        assert notify_mod._post(url, notify_mod.build_payload("测试", "test")) is True
        assert calls == ["/old", "/new"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- review12：bufferbloat 上行方向


def test_speed_test_bloat_upload_passes_option(api_env, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    seen: dict = {}

    def fake_bloat(urls=None, streams=4, seconds=6.0, multi=False, **kw):  # noqa: ANN001, ANN201
        seen.update(streams=streams, seconds=seconds, multi=multi, extra=dict(kw))
        return {"ok": True, "idle_ms": 1.0, "loaded_ms": 2.0, "bloat_ms": 1.0, "grade": "A", "speed_mbps": 10.0}

    monkeypatch.setattr(speedup_mod, "bufferbloat", fake_bloat)
    status, data = call(
        f"{api_env.base}/api/speed/test", "POST",
        {"bufferbloat": True, "bloat_upload": True, "seconds": 1},
    )
    assert status == 200, data
    assert seen["extra"] == {"upload": True}

    seen.clear()
    status, data = call(
        f"{api_env.base}/api/speed/test", "POST", {"bufferbloat": True, "seconds": 1}
    )
    assert status == 200 and seen["extra"] == {}
