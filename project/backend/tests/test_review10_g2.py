"""review10 G2_server 修复回归测试。

覆盖 review10 发现（G2_server 组）：
- security-surface-2：解不开的存量 notify_url 密文不再让其它设置保存 400，
  Notifier.from_store 按空 URL 处理
- monitor-concurrency-1：serve() 启动阶段异常时停掉已启动的监控线程、关闭
  httpd 并释放实例锁
- monitor-concurrency-2：serve() 关闭时等在途请求线程收尾后才释放实例锁
- monitor-concurrency-3：speedup._speed_guard 按 0.05s 轮询重试，连续 4 次
  找不到锁路径才降级，path 存在等到超时回 busy
- cli-api-1：不存在的 API 路径任意方法回 404，只有路径存在方法不对才 405
- cli-api-5：POST /api/monitor/start 显式 null 的 headless/autostart 不改库
- cli-api-6：POST /api/accounts/{id}/logout 的 pause_seconds 越界回 400
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from campusnet import crypto as crypto_mod
from campusnet import monitor as monitor_mod
from campusnet import notify as notify_mod
from campusnet import openapi
from campusnet import server as server_mod
from campusnet import speedup as speedup_mod
from campusnet.lockfile import SingleInstance
from campusnet.monitor import MonitorManager
from campusnet.storage import Store

BASE_ACCOUNT = {
    "name": "review10",
    "portal_url": "http://10.0.0.1/login",
    "username": "u",
    "password": "p",
}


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


def _wait_until(predicate, *, timeout: float, what: str) -> None:  # noqa: ANN001
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    pytest.fail(f"等待超时（{timeout:.0f}s）：{what}")


def _monitor_alive() -> bool:
    return any(
        t.name == "campusnet-monitor" and t.is_alive() for t in threading.enumerate()
    )


def _idle_monitor_loop(self) -> None:  # noqa: ANN001
    """代替 Monitor._loop：只等停止事件，不探网络。"""
    self._stop.wait(60.0)


def _patch_serve_env(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(
        server_mod.ports, "resolve_ports", lambda spec, **kw: {p: p for p in spec}
    )
    monkeypatch.setattr(monitor_mod.Monitor, "_loop", _idle_monitor_loop)


# ---------------------------------------------------------------- security-surface-2


def test_undecryptable_notify_url_does_not_block_other_settings(
    api_env, store: Store  # noqa: ANN001
) -> None:
    broken = "v2.broken.ciphertext"
    assert crypto_mod.deobfuscate(broken) == ""
    store.set_setting("notify_channel", "generic")
    store.set_setting("notify_url", broken)

    # 解不开的存量密文视为不可用：其它设置照常保存
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"interval": 30})
    assert status == 200, data
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"headless": True})
    assert status == 200, data
    assert store.get_setting("interval") == 30
    assert server_mod._plain_setting_text(broken) == ""  # noqa: SLF001

    # 通知器按空 URL 处理，不把密文原文当生效地址
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.url == ""
    assert notifier.enabled is False

    # 本次请求提交非法 notify_url 仍 400
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_url": "notaurl"}
    )
    assert status == 400 and "notify_url" in data["error"]

    # 合法 URL 仍可保存并被 from_store 还原
    hook = "https://hook.test/x?token=abc"
    status, data = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_url": hook}
    )
    assert status == 200, data
    assert notify_mod.Notifier.from_store(store).url == hook


# ---------------------------------------------------------------- monitor-concurrency-1


def test_serve_startup_exception_cleans_up_monitor_httpd_and_lock(
    tmp_db, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    class _BoomStartStore(Store):
        def add_event(self, *args, **kwargs):  # noqa: ANN002, ANN003
            if args and "服务启动" in str(args[0]):
                raise sqlite3.OperationalError("database is locked")
            return super().add_event(*args, **kwargs)

    created: list = []
    real_quiet = server_mod._QuietServer

    class _RecordingQuiet(real_quiet):  # type: ignore[misc, valid-type]
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ANN003
            super().__init__(*args, **kwargs)
            created.append(self)

    _patch_serve_env(monkeypatch)
    monkeypatch.setattr(server_mod, "_QuietServer", _RecordingQuiet)
    boom_store = _BoomStartStore(tmp_db)

    with pytest.raises(sqlite3.OperationalError):
        server_mod.serve(
            store=boom_store,
            host="127.0.0.1",
            port=0,
            autostart=True,
            blocking=False,
            auth_required=False,
        )

    assert not _monitor_alive(), "serve() 抛错后已启动的监控线程必须被停掉"
    assert created, "应已创建服务实例"
    with pytest.raises(OSError):
        created[0].socket.getsockname()  # 监听套接字必须已关闭
    lock_path = server_mod.instance_lock_path()
    probe = SingleInstance(lock_path)
    assert probe.acquire(), "实例锁必须已释放"
    probe.release()


# ---------------------------------------------------------------- monitor-concurrency-2


def test_serve_release_waits_for_inflight_handlers(
    tmp_db, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    store = Store(tmp_db)
    entered = threading.Event()
    proceed = threading.Event()
    original_list = store.list_accounts

    def slow_list_accounts():  # noqa: ANN202
        entered.set()
        proceed.wait(20.0)
        return original_list()

    monkeypatch.setattr(store, "list_accounts", slow_list_accounts)
    _patch_serve_env(monkeypatch)

    httpd = server_mod.serve(
        store=store,
        host="127.0.0.1",
        port=0,
        autostart=True,
        blocking=False,
        auth_required=False,
    )
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    result: dict = {}

    def client() -> None:
        try:
            result["resp"] = call(f"{base}/api/health")
        except Exception as exc:  # noqa: BLE001
            result["error"] = exc

    req_thread = threading.Thread(target=client, daemon=True)
    req_thread.start()
    try:
        assert entered.wait(10.0), "请求应已进入 handler"
        lock_path = server_mod.instance_lock_path()
        closed = threading.Event()

        def closer() -> None:
            httpd.shutdown()
            httpd.server_close()
            closed.set()

        close_thread = threading.Thread(target=closer, daemon=True)
        close_thread.start()
        try:
            time.sleep(0.4)
            assert not closed.is_set(), "在途请求未结束前 shutdown/server_close 不能返回"
            assert lock_path.exists(), "在途请求未结束时实例锁不能先释放"
        finally:
            proceed.set()
        req_thread.join(timeout=15.0)
        close_thread.join(timeout=15.0)
    finally:
        proceed.set()

    assert not req_thread.is_alive() and not close_thread.is_alive()
    assert result.get("resp", (None, None))[0] == 200, result
    _wait_until(lambda: not _monitor_alive(), timeout=10.0, what="监控线程收尾")
    probe = SingleInstance(lock_path)
    assert probe.acquire(), "请求线程收尾后实例锁应已释放"
    probe.release()


# ---------------------------------------------------------------- monitor-concurrency-3


def test_speed_guard_waits_until_timeout_when_lock_path_exists(
    tmp_db, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    path = speedup_mod._speed_lock_path()
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    monkeypatch.setattr(speedup_mod, "CROSS_PROCESS_LOCK_TIMEOUT", 0.25)
    try:
        started = time.monotonic()
        with speedup_mod._speed_guard() as acquired:
            assert acquired is False
        elapsed = time.monotonic() - started
    finally:
        holder.release()
    assert elapsed >= 0.2, f"持锁时应轮询等待到超时再 busy，实际 {elapsed:.3f}s"
    assert elapsed < 10.0


def test_speed_guard_retries_on_transient_missing_lock(
    tmp_db, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    path = speedup_mod._speed_lock_path()
    assert path is not None
    if path.exists():
        path.unlink()
    attempts = {"n": 0}

    class _FlakyLock:
        def __init__(self, lock_path) -> None:  # noqa: ANN001
            self.path = lock_path
            self.acquired = False

        def acquire(self) -> bool:
            attempts["n"] += 1
            if attempts["n"] < 3:
                return False
            self.acquired = True
            return True

        def release(self) -> None:
            self.acquired = False

    monkeypatch.setattr("campusnet.lockfile.SingleInstance", _FlakyLock)
    monkeypatch.setattr(speedup_mod, "CROSS_PROCESS_LOCK_TIMEOUT", 5.0)
    with speedup_mod._speed_guard() as acquired:
        assert acquired is True
        assert attempts["n"] == 3, "不能在第一次 exists() 为假时就降级无锁放行"


def test_speed_guard_degrades_after_four_consecutive_missing_checks(
    tmp_db, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    path = speedup_mod._speed_lock_path()
    assert path is not None
    if path.exists():
        path.unlink()

    class _NeverAcquire:
        def __init__(self, lock_path) -> None:  # noqa: ANN001
            self.path = lock_path

        def acquire(self) -> bool:
            return False

        def release(self) -> None:
            return None

    monkeypatch.setattr("campusnet.lockfile.SingleInstance", _NeverAcquire)
    monkeypatch.setattr(speedup_mod, "CROSS_PROCESS_LOCK_TIMEOUT", 5.0)
    started = time.monotonic()
    with speedup_mod._speed_guard() as acquired:
        assert acquired is True, "连续 4 次找不到锁路径应降级为仅进程内互斥"
    elapsed = time.monotonic() - started
    assert elapsed < 3.0, f"降级应发生在 4 次轮询后而不是等满超时，实际 {elapsed:.2f}s"


# ---------------------------------------------------------------- cli-api-1


@pytest.mark.parametrize(
    "method,path,body",
    [
        ("POST", "/api/does-not-exist", {}),
        ("PUT", "/api/does-not-exist", {}),
        ("DELETE", "/api/accounts/999/nope", None),
        ("GET", "/api/does-not-exist", None),
    ],
)
def test_unknown_api_path_returns_404_for_any_method(
    api_env, method: str, path: str, body  # noqa: ANN001
) -> None:
    status, data = call(f"{api_env.base}{path}", method, body)
    assert status == 404, (method, path, status, data)
    assert data["ok"] is False and "找不到" in data["error"]


def test_existing_route_with_wrong_method_still_405(api_env) -> None:  # noqa: ANN001
    status, data = call(f"{api_env.base}/api/check", "GET")
    assert status == 405, data
    assert data["ok"] is False and "只支持" in data["error"]
    assert "POST" in data["error"]


def test_static_method_rules_distinguish_missing_file(api_env) -> None:  # noqa: ANN001
    status, data = call(f"{api_env.base}/index.html", "POST", {})
    assert status == 405, data
    assert data["ok"] is False and "只支持 GET/HEAD" in data["error"]

    status, data = call(f"{api_env.base}/missing-review10-asset.js", "POST", {})
    assert status == 404, data
    assert data["ok"] is False and "找不到" in data["error"]


# ---------------------------------------------------------------- cli-api-5


def test_monitor_start_null_headless_and_autostart_do_not_overwrite(
    api_env, store: Store, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    monkeypatch.setattr(monitor_mod.Monitor, "start", lambda self: False)
    store.set_setting("headless", True)
    store.set_setting("autostart", True)

    status, data = call(f"{api_env.base}/api/monitor/start", "POST", {"headless": None})
    assert status == 200, data
    assert store.get_setting("headless") is True
    assert data["status"]["headless"] is True

    status, data = call(
        f"{api_env.base}/api/monitor/start", "POST", {"autostart": None}
    )
    assert status == 200, data
    assert store.get_setting("autostart") is True

    status, data = call(
        f"{api_env.base}/api/monitor/start",
        "POST",
        {"headless": False, "autostart": False},
    )
    assert status == 200, data
    assert store.get_setting("headless") is False
    assert store.get_setting("autostart") is False


# ---------------------------------------------------------------- cli-api-6


def test_logout_pause_seconds_out_of_range_is_400(api_env) -> None:  # noqa: ANN001
    status, created = call(f"{api_env.base}/api/accounts", "POST", BASE_ACCOUNT)
    assert status == 201, created
    account_id = created["id"]
    max_pause = server_mod.logout_mod.MAX_PAUSE_SECONDS
    for bad in (-5, -1, max_pause + 1, 9999999999):
        status, data = call(
            f"{api_env.base}/api/accounts/{account_id}/logout",
            "POST",
            {"pause_seconds": bad},
        )
        assert status == 400, (bad, data)
        assert data["ok"] is False and "pause_seconds" in data["error"]


def test_logout_pause_seconds_bounds_accepted(
    api_env, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    status, created = call(f"{api_env.base}/api/accounts", "POST", BASE_ACCOUNT)
    assert status == 201, created
    account_id = created["id"]
    seen: list[int] = []

    def fake_logout(account, store=None, pause_seconds=600, on_progress=None):  # noqa: ANN001, ANN202
        seen.append(pause_seconds)
        return {
            "ok": True,
            "state": "success",
            "message": "已注销",
            "detail": "",
            "verified": True,
            "online": False,
            "pause_seconds": pause_seconds,
            "pause_until": 0.0,
            "elapsed": 0.0,
        }

    monkeypatch.setattr(server_mod.logout_mod, "logout_account", fake_logout)
    max_pause = server_mod.logout_mod.MAX_PAUSE_SECONDS
    for value in (0, max_pause):
        status, data = call(
            f"{api_env.base}/api/accounts/{account_id}/logout",
            "POST",
            {"pause_seconds": value},
        )
        assert status == 200, (value, data)
    assert seen == [0, max_pause]


# ---------------------------------------------------------------- openapi 同步


def test_openapi_syncs_404_405_and_logout_pause_range(store: Store) -> None:
    routes = set(server_mod.build_handler(store, MonitorManager()).routes)
    spec = openapi.build(routes)
    health = spec["paths"]["/api/v1/health"]["get"]["responses"]
    assert "404" in health
    assert "方法" in health["405"]["description"]
    logout = spec["paths"]["/api/v1/accounts/{id}/logout"]["post"]
    assert "604800" in logout["summary"]
    assert "604800" in logout["responses"]["400"]["description"]
