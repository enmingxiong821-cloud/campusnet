"""P3 审查回归：security-core / monitor-concurrency / storage-config（C 组）。

覆盖条目：P3-1 / P3-3 / P3-4 / P3-5 / P3-6 / P3-7 / P3-18 / P3-19 / P3-20 /
P3-21 / P3-22 / P3-23 / P3-27 / P3-29 / P3-35 / P3-68。
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
import types
from pathlib import Path

import pytest

from campusnet import auth as auth_mod
from campusnet import credentials as cred_mod
from campusnet import failover
from campusnet import monitor as monitor_mod
from campusnet import server as server_mod
from campusnet.auth import ApiAuth
from campusnet.monitor import CheckOutcome, Monitor, MonitorManager
from campusnet.storage import (
    STATE_ONLINE,
    STATE_OFFLINE,
    STATE_UNKNOWN,
    Account,
    Store,
)


# ---------------------------------------------------------------- HTTP 小工具


@pytest.fixture()
def live_api(store: Store):
    """启动真实本地 HTTP 服务，返回 (base_url, manager)。"""
    from http.server import ThreadingHTTPServer

    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager)
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield base, manager
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def _request(base: str, path: str, method: str = "GET", body: object = None):
    import http.client

    host_port = base.split("://", 1)[1]
    host, port = host_port.rsplit(":", 1)
    conn = http.client.HTTPConnection(host, int(port), timeout=10)
    try:
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        conn.request(method, path, payload, headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw.strip() else {}
        header_map = {key.lower(): value for key, value in resp.getheaders()}
        return resp.status, header_map, data
    finally:
        conn.close()


# ---------------------------------------------------------------- P3-1 lockfile


def test_p3_1_posix_release_unlinks_while_still_holding_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSIX 上必须先持锁 unlink、再解锁关闭，否则解锁后新持锁者的文件会被删。"""
    from campusnet import lockfile

    fake_fcntl = types.ModuleType("fcntl")
    fake_fcntl.LOCK_EX, fake_fcntl.LOCK_NB, fake_fcntl.LOCK_UN = 2, 4, 8
    calls: list[int] = []
    fake_fcntl.flock = lambda fd, op: calls.append(op)
    monkeypatch.setitem(sys.modules, "fcntl", fake_fcntl)

    lock = lockfile.SingleInstance(tmp_path / "p3.lock")
    path = lock.path
    monkeypatch.setattr(lockfile.os, "name", "posix")

    events: list[str] = []

    def record_unlink() -> None:
        # 调用 unlink 时 _unlock_fd 还没被调用（events 顺序即持锁顺序）。
        events.append("unlink")

    real_unlock = lockfile._unlock_fd

    def record_unlock(fd: int) -> None:
        events.append("unlock")
        real_unlock(fd)

    monkeypatch.setattr(lock, "_safe_unlink", record_unlink)
    monkeypatch.setattr(lockfile, "_unlock_fd", record_unlock)

    assert lock.acquire() is True
    lock.release()

    assert events == ["unlink", "unlock"]
    assert lock.acquired is False
    try:
        path.unlink()
    except OSError:
        pass


def test_lock_holder_pid_swallows_close_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 tests-quality-5：holder_pid 关闭 fd 失败也不能往外抛。

    release() 在 POSIX 上持锁时先调 holder_pid() 再 unlink，os.close 的 OSError
    若是冒出去，v2.15.0 发布时 Linux 3.10/3.12/3.13 CI 红的回归就再没有用例钉住。
    """
    from campusnet import lockfile

    lock = lockfile.SingleInstance(tmp_path / "tq5_close.lock")
    assert lock.acquire() is True
    real_close = os.close

    def close_then_fail(fd: int) -> None:
        real_close(fd)  # 真关掉，避免测试自己泄漏 fd
        raise OSError("关闭 fd 失败")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(lockfile.os, "close", close_then_fail)
            assert lock.holder_pid() == os.getpid()
            # 关闭失败被吞掉，持锁状态不受影响
            assert lock.acquired is True
            assert lock._fd is not None  # noqa: SLF001
    finally:
        lock.release()


def test_lock_acquire_write_pid_failure_unlocks_and_closes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 tests-quality-5：拿到锁后写 PID 失败必须解锁、关闭 fd 并返回 False。"""
    from campusnet import lockfile

    lock = lockfile.SingleInstance(tmp_path / "tq5_write.lock")
    real_close = os.close
    real_unlock = lockfile._unlock_fd  # noqa: SLF001
    unlocked: list[int] = []
    closed: list[int] = []

    def record_unlock(fd: int) -> None:
        unlocked.append(fd)
        real_unlock(fd)

    def record_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def write_fails(*_args: object, **_kwargs: object) -> int:
        raise OSError("写 PID 失败")

    monkeypatch.setattr(lockfile, "_unlock_fd", record_unlock)
    monkeypatch.setattr(lockfile.os, "close", record_close)
    monkeypatch.setattr(lockfile.os, "write", write_fails)

    assert lock.acquire() is False
    assert lock.acquired is False
    assert lock._fd is None  # noqa: SLF001
    assert unlocked, "写 PID 失败前拿到的锁必须解开"
    assert closed == unlocked, "解锁后必须关闭同一个 fd"


# ---------------------------------------------------------------- P3-3 portal_url


def test_p3_3_portal_url_requires_netloc(live_api) -> None:  # noqa: ANN001
    base, _ = live_api
    for bad in ("http:", "http://", "http:///x", "https:/x"):
        status, _, data = _request(
            base,
            "/api/accounts",
            "POST",
            {"name": "校验", "portal_url": bad, "username": "u"},
        )
        assert status == 400, (bad, data)
        assert data["ok"] is False
        assert "门户地址" in data["error"]

    status, _, data = _request(
        base,
        "/api/accounts",
        "POST",
        {"name": "校验", "portal_url": "http://10.0.0.1/x", "username": "u"},
    )
    assert status == 201, data


# ---------------------------------------------------------------- P3-4 auth token


def test_p3_4_short_token_refuses_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "short.api-token"
    path.write_text("too-short\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="过短"):
        ApiAuth(path)
    assert path.read_text(encoding="utf-8") == "too-short\n"


def test_p3_4_transient_read_error_refuses_overwrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "t.api-token"
    original = "a" * 40 + "\n"
    path.write_text(original, encoding="utf-8")
    with monkeypatch.context() as patch:
        patch.setattr(
            type(path),
            "read_text",
            lambda *_a, **_k: (_ for _ in ()).throw(PermissionError("被占用")),
        )
        with pytest.raises(RuntimeError, match="读取失败"):
            ApiAuth(path)
    assert path.read_text(encoding="utf-8") == original


def test_p3_4_concurrent_creation_keeps_existing_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "race.api-token"
    existing = "b" * 40

    def racing_link(_src, dst, *_a, **_k):  # noqa: ANN001, ANN202
        Path(dst).write_text(existing + "\n", encoding="utf-8")
        raise FileExistsError("另一个进程先落位了")

    monkeypatch.setattr(auth_mod.os, "link", racing_link)
    auth = ApiAuth(path)
    assert auth.token == existing
    assert path.read_text(encoding="utf-8").strip() == existing


# ---------------------------------------------------------------- P3-5 导入校验


def _envelope(accounts: list[dict], passphrase: str = "pw") -> dict:
    blob = json.dumps({"accounts": accounts}, ensure_ascii=False).encode("utf-8")
    envelope = cred_mod.crypto.encrypt_blob(blob, passphrase, iterations=1000)
    envelope["kind"] = cred_mod.KIND
    return envelope


def test_p3_5_import_validates_records_and_reports_reasons(store: Store) -> None:
    records = [
        {
            "name": "正常",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "password": "p",
            "login_mode": "eportal",
            "password_mode": "base64",
            "max_retries": 5,
        },
        {
            "name": "坏模式",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "login_mode": "telepathy",
        },
        {
            "name": "坏编码",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "password_mode": "rot13",
        },
        {
            "name": "坏门户",
            "portal_url": "ftp://10.0.0.1/x",
            "username": "u",
        },
        {
            "name": "坏探活",
            "portal_url": "http://10.0.0.1/x",
            "probe_url": "file:///etc/passwd",
            "username": "u",
        },
        {
            "name": "坏重试类型",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "max_retries": "abc",
        },
        {
            "name": "上限夹取",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "max_retries": 999,
        },
        {
            "name": "下限夹取",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "max_retries": 0,
        },
    ]
    report = cred_mod.import_accounts(store, _envelope(records), "pw")
    assert report.created == 3
    assert report.skipped == 5
    assert len(report.skipped_reasons) == 5
    assert "跳过原因" in report.summary()
    by_name = {item.name: item for item in store.list_accounts()}
    assert set(by_name) == {"正常", "上限夹取", "下限夹取"}
    assert by_name["上限夹取"].max_retries == 20
    assert by_name["下限夹取"].max_retries == 1


# ---------------------------------------------------------------- P3-6 导出临时文件


def test_p3_6_write_export_temp_is_unique_and_exclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "creds.json"
    bait = tmp_path / ".creds.json.tmp"
    bait.write_text("bait", encoding="utf-8")

    seen: list[tuple[str, int]] = []
    real_open = os.open

    def spy(path, flags, mode=0o777):  # noqa: ANN001, ANN202
        seen.append((str(path), flags))
        return real_open(path, flags, mode)

    monkeypatch.setattr(cred_mod.os, "open", spy)
    cred_mod.write_export({"kind": cred_mod.KIND, "x": 1}, target)

    assert target.exists()
    assert bait.read_text(encoding="utf-8") == "bait"
    temps = [(name, flags) for name, flags in seen if name.endswith(".tmp")]
    assert temps
    for name, flags in temps:
        assert name != str(bait)
        assert flags & os.O_EXCL
        assert not flags & os.O_TRUNC
    assert not list(tmp_path.glob(".creds.json.*.tmp"))


# ---------------------------------------------------------------- P3-7 断连


def test_p3_7_client_disconnect_not_logged_as_api_error(
    live_api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    base, _ = live_api

    def boom():
        raise ConnectionResetError("客户端断开了")

    monkeypatch.setattr(store, "list_accounts", boom)
    try:
        _request(base, "/api/accounts", "GET")
    except Exception:  # noqa: BLE001 - 服务端不回应直接断连也算预期
        pass

    events = [e["message"] for e in store.list_events(limit=50)]
    assert not any("API 处理异常" in message for message in events), events


# ---------------------------------------------------------------- P3-18 /api/check


def test_p3_18_check_busy_returns_409_and_fresh_has_checked_at(
    live_api, store: Store
) -> None:  # noqa: ANN001
    base, manager = live_api
    monitor = manager.ensure(store)
    monitor.last_results = [{"account_name": "上一轮", "online": True, "state": "online"}]

    assert monitor._lock.acquire(blocking=False)  # noqa: SLF001
    try:
        status, _, data = _request(base, "/api/check", "POST", {})
    finally:
        monitor._lock.release()  # noqa: SLF001

    assert status == 409
    assert data["ok"] is False
    assert data["checking"] is True
    assert "检测" in data["error"]
    assert "results" not in data

    status, _, data = _request(base, "/api/check", "POST", {})
    assert status == 200
    assert data["results"] == []
    assert isinstance(data["checked_at"], float)


# ---------------------------------------------------------------- P3-19 failover


def _adapter(name="以太网", ip="10.0.0.2", gateway="10.0.0.1", index=1, metric=25):
    return failover.Adapter(
        name=name, ip=ip, gateway=gateway, index=index, metric=metric,
        status="Up",
    )


def test_p3_19_failover_concurrent_switch_is_serialized_and_keeps_original(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    primary = _adapter("以太网", index=1, metric=25)
    backup = _adapter("WLAN", "10.0.0.3", index=2, metric=30)
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    monkeypatch.setattr(
        failover, "adapters", lambda include_virtual=False: [primary, backup]
    )
    active = {"now": 0, "max": 0}
    applied: list[tuple[int, int]] = []

    def fake_apply(adapter, metric, dry_run=False):  # noqa: ANN001, ANN202
        active["now"] += 1
        active["max"] = max(active["max"], active["now"])
        time.sleep(0.02)
        # 真的把网卡当前度量改成目标值：没有锁时后到者会把改后的值当原始值记下
        adapter.metric = metric
        applied.append((adapter.index, metric))
        active["now"] -= 1
        return f"cmd {adapter.index} {metric}"

    monkeypatch.setattr(failover, "_apply_metric", fake_apply)

    barrier = threading.Barrier(2)
    errors: list[BaseException] = []

    def worker(target):  # noqa: ANN001, ANN202
        try:
            barrier.wait(timeout=5)
            failover.switch_to(target, store)
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=(primary,)),
        threading.Thread(target=worker, args=(backup,)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert not errors
    assert active["max"] == 1, "并发 switch_to 必须串行执行 netsh 序列"
    # 原始度量只记一次，后来者不能把改后的值当原始值覆盖
    assert store.get_setting(failover.METRICS_KEY) == {"1": 25, "2": 30}


def test_p3_19_saved_metric_kept_after_metric_changed_by_switch(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 tests-quality-12：切换真的改掉 adapter.metric 后，后来者不能覆盖原始值。

    旧用例的 fake_apply 不改 metric，两轮都会记下 {1:25,2:30}，即使锁被删掉断言也绿。
    """
    primary = _adapter("以太网", index=1, metric=25)
    backup = _adapter("WLAN", "10.0.0.3", index=2, metric=30)
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    monkeypatch.setattr(
        failover, "adapters", lambda include_virtual=False: [primary, backup]
    )

    def fake_apply(adapter, metric, dry_run=False):  # noqa: ANN001, ANN202
        adapter.metric = metric
        return f"cmd {adapter.index} {metric}"

    monkeypatch.setattr(failover, "_apply_metric", fake_apply)

    failover.switch_to(primary, store)
    assert store.get_setting(failover.METRICS_KEY) == {"1": 25, "2": 30}
    # 第一轮切换确实改掉了两块网卡的当前度量（不是原地不动）
    assert primary.metric == failover.PREFERRED_METRIC
    assert backup.metric != 30

    failover.switch_to(backup, store)
    # 第二轮看到的是改后的度量，但原始记录仍是第一次的原值
    assert backup.metric == failover.PREFERRED_METRIC
    assert primary.metric == max(failover.BACKUP_METRIC, 25)
    assert store.get_setting(failover.METRICS_KEY) == {"1": 25, "2": 30}


def test_p3_19_switch_failure_keeps_saved_and_hints_restore(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    primary = _adapter("以太网", index=1, metric=25)
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=False: [primary])

    def boom(adapter, metric, dry_run=False):  # noqa: ANN001, ANN202
        raise failover.FailoverError("netsh 失败")

    monkeypatch.setattr(failover, "_apply_metric", boom)
    with pytest.raises(failover.FailoverError) as exc:
        failover.switch_to(primary, store)
    assert "restore" in str(exc.value)
    assert store.get_setting(failover.METRICS_KEY) == {"1": 25}


# ---------------------------------------------------------------- P3-20 / P3-21 / P3-68 monitor


def test_p3_20_wake_plan_mark_failure_dedupes_and_isolates(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import wakeplan
    from campusnet.storage import WakePlan

    store.add_wake_plan(WakePlan(name="A", mac="AA:BB:CC:DD:EE:01", schedule="00:00"))
    store.add_wake_plan(WakePlan(name="B", mac="AA:BB:CC:DD:EE:02", schedule="00:00"))
    sent: list[str] = []
    monkeypatch.setattr(
        wakeplan, "send_wol", lambda mac, broadcast, port: sent.append(mac) or "ok"
    )
    mark_calls: list[int] = []

    def flaky_mark(plan_id, when):  # noqa: ANN001, ANN202
        mark_calls.append(plan_id)
        raise RuntimeError("database is locked")

    monkeypatch.setattr(store, "mark_wake_plan_run", flaky_mark)

    mon = Monitor(store, interval=10)
    mon._dispatch_wake_plans()  # noqa: SLF001
    assert sorted(sent) == ["AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"]
    assert len(mark_calls) == 2, "第一条计划标记失败不能跳过第二条"

    mon._dispatch_wake_plans()  # noqa: SLF001
    assert len(sent) == 2, "标记失败后下一轮不能重复发魔术包"

    messages = [e["message"] for e in store.list_events(limit=50)]
    assert sum("记录运行时间失败" in m for m in messages) == 2


def test_p3_21_error_paths_never_raise_when_event_write_fails(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import notify as notify_mod
    from campusnet import wakeplan as wakeplan_mod
    from campusnet import wifi as wifi_mod
    from campusnet.storage import WakePlan

    def dead_event(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise OSError("database is locked")

    # 1) check_all 单账号异常 + 写事件失败：剩余账号照常检测
    store.add_account(
        Account(name="坏", portal_url="http://10.0.0.1/x", username="u", password="p")
    )
    store.add_account(
        Account(name="好", portal_url="http://10.0.0.1/y", username="u", password="p")
    )
    mon = Monitor(store, interval=10)

    def fake_check(acc):  # noqa: ANN001, ANN202
        if acc.name == "坏":
            raise ValueError("boom")
        return CheckOutcome(acc.id, acc.name, True, STATE_ONLINE, "ok")

    monkeypatch.setattr(mon, "check_account", fake_check)
    monkeypatch.setattr(store, "add_event", dead_event)
    results = mon.check_all()
    assert len(results) == 2
    by_name = {r["account_name"]: r for r in results}
    assert by_name["好"]["online"] is True
    assert by_name["坏"]["state"] == STATE_UNKNOWN

    # 2) _prune_events：裁剪失败 + 写事件失败都不能抛
    monkeypatch.setattr(
        store, "prune_events", lambda keep: (_ for _ in ()).throw(RuntimeError("锁了"))
    )
    mon._prune_events()  # noqa: SLF001

    # 3) _notify：通知异常 + 写事件失败不能抛
    class BoomNotifier:
        url = "http://fake"
        after_failures = 3

        def observe(self, *args: object) -> str:
            raise RuntimeError("webhook 炸了")

    monkeypatch.setattr(
        notify_mod.Notifier,
        "from_store",
        classmethod(lambda cls, _store: BoomNotifier()),
    )
    account = Account(
        id=1, name="甲", portal_url="http://10.0.0.1/x", username="u", password="p"
    )
    mon._notify(account, CheckOutcome(1, "甲", False, STATE_OFFLINE, "掉线"))  # noqa: SLF001

    # 4) _check_network_identity：wifi 异常 + 写事件失败不能抛
    wifi_account = Account(
        name="乙", portal_url="http://10.0.0.1/x", username="u", password="p"
    )
    wifi_account.extra_fields = {"wifi_ssid": "CAMPUS"}
    monkeypatch.setattr(
        wifi_mod,
        "ensure_campus_wifi",
        lambda wanted: (_ for _ in ()).throw(RuntimeError("netsh 炸了")),
    )
    mon._check_network_identity(wifi_account)  # noqa: SLF001

    # 5) _dispatch_wake_plans：发送成功但写事件失败不能抛，也不能跳过标记
    store.add_wake_plan(WakePlan(name="计划", mac="AA:BB:CC:DD:EE:FF", schedule="00:00"))
    sent: list[str] = []
    monkeypatch.setattr(
        wakeplan_mod, "send_wol", lambda mac, broadcast, port: sent.append(mac) or "ok"
    )
    mon._dispatch_wake_plans()  # noqa: SLF001
    assert sent == ["AA:BB:CC:DD:EE:FF"]


def test_p3_22_loop_empty_results_uses_regular_interval(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    mon = Monitor(store, interval=300, retry_interval=5, warmup_seconds=0)
    delays: list[float] = []

    def wait(delay: float) -> None:
        delays.append(delay)
        if len(delays) >= 2:
            mon._stop.set()

    monkeypatch.setattr(mon, "check_all", lambda: [])
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon._wake, "wait", wait)
    mon._loop()

    assert len(delays) == 2
    assert all(255.0 <= delay <= 345.0 for delay in delays), delays


def test_p3_68_loop_contains_wake_quality_and_delay_errors(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    mon = Monitor(store, interval=30, warmup_seconds=0)
    waits: list[float] = []

    def boom(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("分支炸了")

    monkeypatch.setattr(mon, "check_all", lambda: [])
    monkeypatch.setattr(mon, "_dispatch_wake_plans", boom)
    monkeypatch.setattr(mon, "_maybe_sample_quality", boom)
    monkeypatch.setattr(mon, "_next_delay", boom)

    def wait(delay: float) -> None:
        waits.append(delay)
        if len(waits) >= 2:
            mon._stop.set()

    monkeypatch.setattr(mon._wake, "wait", wait)
    mon._loop()

    assert len(waits) == 2, "三个分支异常后循环仍要继续下一轮"
    assert mon.running_loop is False
    messages = [e["message"] for e in store.list_events(limit=100)]
    assert any("唤醒计划调度异常" in m for m in messages)
    assert any("网络质量采样异常" in m for m in messages)
    assert any("计算下一轮间隔异常" in m for m in messages)


def test_p3_68_loop_outer_guard_never_escapes(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    mon = Monitor(store, interval=10, warmup_seconds=0)
    monkeypatch.setattr(mon, "check_all", lambda: [])
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(
        mon._wake,
        "wait",
        lambda delay: (_ for _ in ()).throw(RuntimeError("wait 炸了")),
    )

    mon._loop()  # 不该抛

    assert mon.running_loop is False
    messages = [e["message"] for e in store.list_events(limit=100)]
    assert any("监控循环意外终止" in m for m in messages)


def test_p3_68_quality_notify_and_wake_send_failures_are_contained(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import notify as notify_mod
    from campusnet import wakeplan
    from campusnet.storage import WakePlan

    mon = Monitor(store, interval=10)

    class BoomNotifier:
        def send_event(self, *args: object, **kwargs: object) -> bool:
            raise RuntimeError("webhook 炸了")

    monkeypatch.setattr(notify_mod, "refresh", lambda _n, _s: BoomNotifier())
    mon._send_quality_notify("质量偏低", "degraded")  # noqa: SLF001

    store.add_wake_plan(WakePlan(name="计划", mac="AA:BB:CC:DD:EE:FF", schedule="00:00"))
    monkeypatch.setattr(
        wakeplan,
        "send_wol",
        lambda *a, **k: (_ for _ in ()).throw(OSError("网卡不可用")),
    )
    mon._dispatch_wake_plans()  # noqa: SLF001
    messages = [e["message"] for e in store.list_events(limit=20)]
    assert any("发送失败" in m for m in messages)


def test_p3_68_wifi_auto_connect_failure_paths(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import wifi as wifi_mod

    account = Account(
        name="甲", portal_url="http://10.0.0.1/x", username="u", password="p"
    )
    account.extra_fields = {"wifi_ssid": "CAMPUS", "wifi_auto_connect": "1"}
    mon = Monitor(store, interval=10)

    monkeypatch.setattr(
        wifi_mod,
        "ensure_campus_wifi",
        lambda wanted: wifi_mod.WifiCheck(False, "当前热点", "MyPhone"),
    )
    monkeypatch.setattr(
        wifi_mod,
        "connect_campus_wifi",
        lambda wanted, connect_wait=30.0: wifi_mod.WifiCheck(False, "连不上 CAMPUS", ""),
    )
    mon._check_network_identity(account)  # noqa: SLF001
    messages = [e["message"] for e in store.list_events(limit=20)]
    assert any("无线自动连回失败" in m for m in messages)

    monkeypatch.setattr(
        wifi_mod,
        "connect_campus_wifi",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("netsh 崩了")),
    )
    mon._check_network_identity(account)  # noqa: SLF001 - 不该抛
    messages = [e["message"] for e in store.list_events(limit=20)]
    assert any("网络身份检查异常" in m for m in messages)

    # 身份检查抛异常也不能阻断 check_account 的探活结论
    monkeypatch.setattr(
        wifi_mod,
        "connect_campus_wifi",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("netsh 崩了")),
    )
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: monitor_mod.probe_mod.ProbeResult(
            True, "online", "ok", url
        ),
    )
    acc_id = store.add_account(account)
    outcome = mon.check_account(store.get_account(acc_id))
    assert outcome.online is True and outcome.state == STATE_ONLINE


# ---------------------------------------------------------------- P3-23 / P3-27 / P3-29 / P3-35 路由


def test_p3_23_quality_window_matches_retention(live_api, store: Store) -> None:  # noqa: ANN001
    base, _ = live_api
    store.set_setting("quality_interval", 60)
    store.set_setting("max_quality_samples", 2000)

    status, _, data = _request(base, "/api/quality?minutes=10080")
    assert status == 200
    assert data["truncated"] is True
    assert data["requested_minutes"] == 10080
    assert data["minutes"] == 2000  # 2000 条 × 60 秒 ≈ 33.3 小时
    assert data["retention_minutes"] == 2000

    status, _, data = _request(base, "/api/quality?minutes=60")
    assert status == 200 and data["truncated"] is False and data["minutes"] == 60

    store.set_setting("max_quality_samples", 20000)
    status, _, data = _request(base, "/api/quality?minutes=10080")
    assert status == 200 and data["truncated"] is False and data["minutes"] == 10080


def test_p3_27_aux_prune_settings_are_writable(live_api) -> None:  # noqa: ANN001
    base, _ = live_api
    payload = {
        "max_quality_samples": 3000,
        "max_speed_tests": 4000,
        "max_usage_samples": 5000,
        "login_attempts_keep_days": 10,
    }
    status, _, data = _request(base, "/api/settings", "PUT", payload)
    assert status == 200, data
    for key, value in payload.items():
        assert data["settings"][key] == value
    status, _, data = _request(base, "/api/settings", "PUT", {"max_speed_tests": "many"})
    assert status == 400 and data["ok"] is False


def test_p3_29_setting_ranges_and_zero_semantics(live_api, store: Store) -> None:  # noqa: ANN001
    base, _ = live_api
    for key, bad in (
        ("max_events", -1),
        ("max_events", 0),
        ("max_events", 49),
        ("interval", 5),
        ("quality_interval", 1),
        ("login_attempts_keep_days", 0),
    ):
        status, _, data = _request(base, "/api/settings", "PUT", {key: bad})
        assert status == 400, (key, bad, data)
        assert data["ok"] is False

    status, _, data = _request(
        base,
        "/api/settings",
        "PUT",
        {"max_events": 50, "usage_sample_interval": 0, "interval": 10},
    )
    assert status == 200, data
    assert store.get_setting("max_events") == 50
    assert store.get_setting("usage_sample_interval") == 0

    # 0 在 daily_login_limit 上是「不限制」，_int_setting 不再吞成默认值
    store.set_setting("daily_login_limit", 0)
    assert monitor_mod._int_setting(store, "daily_login_limit", 60) == 0

    # 存量脏值 max_events=0 不能把事件裁剪成只留 1 条
    for i in range(8):
        store.add_event(f"保留事件 {i}", level="info", stage="test")
    store.set_setting("max_events", 0)
    mon = Monitor(store, interval=10)
    mon._prune_events()  # noqa: SLF001
    messages = [e["message"] for e in store.list_events(limit=100)]
    assert all(f"保留事件 {i}" in messages for i in range(8))


def test_p3_35_method_not_allowed_on_template_routes(live_api) -> None:  # noqa: ANN001
    base, _ = live_api

    status, headers, data = _request(base, "/api/accounts/1", "GET")
    assert status == 405, data
    assert data["ok"] is False
    allow = headers.get("allow", "")
    assert "PUT" in allow and "DELETE" in allow
    assert "PUT" in data["error"] or "DELETE" in data["error"]

    status, headers, _ = _request(base, "/api/accounts/1/login", "GET")
    assert status == 405
    assert "POST" in headers.get("allow", "")

    status, _, _ = _request(base, "/api/accounts/1/nope", "GET")
    assert status == 404
