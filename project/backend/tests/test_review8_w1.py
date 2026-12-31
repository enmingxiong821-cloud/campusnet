"""review8 W1_tests_quality 修复回归：补齐未覆盖分支并固化确定性用例。

覆盖发现：
- tests-quality-4：monitor.py / usage.py 的节流、停止与异常兜底分支
- tests-quality-5：drcom.logout / ruijie.logout 自签 https 重试的放弃条件与 stop 分支
- tests-quality-7：review7 其余新增行的零覆盖分支（bundle/logout/speedup/cli/dot1x/
  failover/notify/portal/relay/selfcert/server/storage/stealth）
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import sqlite3
import ssl
import threading
import time
import types
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from campusnet import (
    bundle,
    cli,
    dot1x,
    drcom,
    failover,
    lockfile,
    logging_setup,
    notify,
    portal,
    relay,
    ruijie,
    selfcert,
    stealth,
    usage,
)
from campusnet import monitor as monitor_mod
from campusnet import server as server_mod
from campusnet import speedup as sp
from campusnet import storage as storage_mod
from campusnet.cli import net as cli_net
from campusnet.cli import system as cli_system
from campusnet.monitor import Monitor, MonitorManager
from campusnet.storage import Account, Store


class _SettingStore:
    """只回答 get_setting 的桩，用来喂异常/脏值给节流读数函数。"""

    def __init__(self, value=None, exc=None) -> None:  # noqa: ANN001
        self._value = value
        self._exc = exc

    def get_setting(self, key, default=None):  # noqa: ANN001, ANN201
        if self._exc is not None:
            raise self._exc
        return self._value


def _blocker(tmp_path: Path) -> Path:
    """普通文件当父路径，mkdir 必抛 OSError（Windows/Linux 一致）。"""
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    return blocker


# ================================================================ tests-quality-4：monitor 节流/停止/兜底


def test_accepts_kwarg_returns_false_when_signature_unavailable() -> None:
    # object() 不可调用，inspect.signature 抛 TypeError → 兜底 False
    assert monitor_mod._accepts_kwarg(object(), "stop") is False
    assert usage._accepts_kwarg(object(), "stop") is False


def test_quality_last_sample_at_handles_errors_and_dirty_values() -> None:
    assert monitor_mod._quality_last_sample_at(_SettingStore(exc=RuntimeError("boom"))) == 0.0
    assert monitor_mod._quality_last_sample_at(_SettingStore(True)) == 0.0
    assert monitor_mod._quality_last_sample_at(_SettingStore("not-a-float")) == 0.0
    assert monitor_mod._quality_last_sample_at(_SettingStore(123.5)) == 123.5


def test_quality_throttled_gap_nonpositive_is_never_throttled() -> None:
    assert monitor_mod._quality_throttled(1000.0, 0, now=1001.0) is False
    assert monitor_mod._quality_throttled(1000.0, -5, now=1001.0) is False
    assert monitor_mod._quality_throttled(0.0, 60, now=1001.0) is False


def test_maybe_sample_quality_returns_none_when_stop_already_set(store) -> None:  # noqa: ANN001
    store.add_account(Account(name="A", portal_url="http://10.0.0.1/x", username="u"))
    mon = Monitor(store, interval=15)
    called: list[object] = []
    mon.sample_quality = lambda *a, **k: called.append(1) or {"ok": True}  # type: ignore[method-assign]
    mon._stop.set()
    assert mon._maybe_sample_quality() is None
    assert called == []
    assert mon._quality_last_at == 0.0


def test_mark_quality_sampled_swallows_set_setting_error(store, monkeypatch) -> None:  # noqa: ANN001
    mon = Monitor(store, interval=15)

    def boom(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("settings locked")

    monkeypatch.setattr(store, "set_setting", boom)
    mon._mark_quality_sampled()  # 不应抛异常


def test_portal_session_event_needed_clears_announced_over_256(store) -> None:  # noqa: ANN001
    mon = Monitor(store, interval=15)
    mon._portal_session_announced = {(i, "old", "2026-01-01") for i in range(257)}
    check = SimpleNamespace(status="offline", detail="probe failed")
    assert mon._portal_session_event_needed(999, check, "门户会话存在") is True
    assert len(mon._portal_session_announced) == 1


# ================================================================ tests-quality-4：usage 节流/停止/兜底


def test_usage_last_sample_at_handles_errors_and_dirty_values() -> None:
    assert usage._last_sample_at(_SettingStore(exc=RuntimeError("boom"))) == 0.0
    assert usage._last_sample_at(_SettingStore(True)) == 0.0
    assert usage._last_sample_at(_SettingStore("not-a-float")) == 0.0
    assert usage._last_sample_at(_SettingStore(10**400)) == 0.0
    assert usage._last_sample_at(_SettingStore("12.5")) == 12.5


def test_previous_baseline_returns_none_when_samples_unreadable() -> None:
    def boom(**_kwargs):  # noqa: ANN003, ANN202
        raise RuntimeError("db locked")

    fake = SimpleNamespace(list_usage_samples=boom)
    assert usage._previous_baseline(fake, 1) is None


def test_maybe_sample_returns_stopped_when_stop_set_while_waiting_lock(
    store, monkeypatch  # noqa: ANN001
) -> None:
    store.add_account(Account(name="A", portal_url="http://10.0.0.1/x", username="u"))
    store.set_setting("usage_sample_interval", 900)
    stop = threading.Event()
    attempts: list[int] = []

    class _StopLock:
        def __init__(self, path) -> None:  # noqa: ANN001
            self.path = Path(path)

        def acquire(self) -> bool:
            attempts.append(1)
            stop.set()
            return False

        def release(self) -> None:
            return None

    monkeypatch.setattr(lockfile, "SingleInstance", _StopLock)
    sampled: list[int] = []
    monkeypatch.setattr(
        usage,
        "sample_enabled",
        lambda *a, **k: sampled.append(1) or {"ok": True, "items": []},
    )
    result = usage.maybe_sample(store, stop=stop)
    assert result.get("skipped") == "stopped"
    assert attempts == [1]
    assert sampled == []
    assert store.get_setting(usage.SAMPLE_LAST_KEY, None) is None


def test_maybe_sample_returns_unavailable_when_lock_path_blocked(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    blocker = _blocker(tmp_path)

    class _BlockedStore:
        db_path = str(blocker / "sub" / "test.db")

        def get_setting(self, key, default=None):  # noqa: ANN001, ANN201
            return default

    result = usage.maybe_sample(_BlockedStore())
    assert result.get("ok") is False
    assert result.get("skipped") == "unavailable"
    assert "用量采样锁路径不可用" in result.get("error", "")


def test_maybe_sample_swallows_throttle_key_write_error(
    store, monkeypatch  # noqa: ANN001
) -> None:
    store.add_account(Account(name="A", portal_url="http://10.0.0.1/x", username="u"))
    store.set_setting("usage_sample_interval", 900)

    def boom(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("write failed")

    monkeypatch.setattr(store, "set_setting", boom)
    expected = {"ok": True, "items": [{"account_id": 1}]}
    monkeypatch.setattr(usage, "sample_enabled", lambda *a, **k: dict(expected))
    assert usage.maybe_sample(store) == expected


def test_maybe_sample_swallows_failure_event_write_error(
    store, monkeypatch  # noqa: ANN001
) -> None:
    store.add_account(Account(name="A", portal_url="http://10.0.0.1/x", username="u"))
    store.set_setting("usage_sample_interval", 900)

    def boom(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("events locked")

    monkeypatch.setattr(store, "add_event", boom)
    expected = {"ok": False, "error": "门户不通", "items": []}
    monkeypatch.setattr(usage, "sample_enabled", lambda *a, **k: dict(expected))
    assert usage.maybe_sample(store) == expected
    assert store.get_setting(usage.SAMPLE_LAST_KEY, None) is not None


# ================================================================ tests-quality-5：logout TLS 重试放弃条件与 stop


def _tls_error(exc_type: type[BaseException], message: str) -> None:
    try:
        raise ssl.SSLCertVerificationError(
            "certificate verify failed: self-signed certificate"
        )
    except ssl.SSLCertVerificationError as cause:
        raise exc_type(message) from cause


@pytest.mark.parametrize("case", ["non_tls", "insecure", "stop"])
def test_drcom_logout_send_error_not_retried(case: str, monkeypatch) -> None:  # noqa: ANN001
    openers: list[bool] = []
    monkeypatch.setattr(
        drcom,
        "_opener",
        lambda insecure, cookies=None: openers.append(bool(insecure)) or object(),
    )
    monkeypatch.setattr(drcom, "local_ip", lambda _u: "10.0.0.9")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")
    stop = threading.Event() if case == "stop" else None
    calls: list[tuple[str, str]] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append((url, str(kwargs.get("method"))))
        if case == "stop":
            stop.set()
        if case == "non_tls":
            raise drcom.DrcomError("连不上门户接口（OSError）")
        _tls_error(drcom.DrcomError, "连不上门户接口（URLError）")

    monkeypatch.setattr(drcom, "_request", fake_request)
    url = (
        "https://10.0.0.9/eportal/portal/login"
        if case == "insecure"
        else "http://10.0.0.9/eportal/portal/login"
    )
    with pytest.raises(drcom.DrcomError, match="连不上门户接口"):
        drcom.logout(
            url,
            username="u",
            ip="1.2.3.4",
            mac="aabbccddeeff",
            timeout=1.0,
            stop=stop,
        )
    assert len(calls) == 1 and calls[0][1] == "POST"
    assert openers == [case == "insecure"]


def test_drcom_logout_stops_before_second_account_attempt(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(drcom, "_opener", lambda insecure, cookies=None: object())
    monkeypatch.setattr(drcom, "local_ip", lambda _u: "10.0.0.9")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")
    stop = threading.Event()
    calls: list[str] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append(str(kwargs.get("method")))
        stop.set()
        return 200, '{"result":0,"msg":"注销失败"}'

    monkeypatch.setattr(drcom, "_request", fake_request)
    state, message, _detail = drcom.logout(
        "http://10.0.0.9/eportal/portal/login",
        username="u",
        ip="1.2.3.4",
        mac="aabbccddeeff",
        timeout=1.0,
        stop=stop,
    )
    assert state == "error" and "停止" in message
    assert calls == ["POST"], "第一轮未成功后置 stop，不能再发第二轮账号尝试"


def test_drcom_logout_stops_before_get_retry(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(drcom, "_opener", lambda insecure, cookies=None: object())
    monkeypatch.setattr(drcom, "local_ip", lambda _u: "10.0.0.9")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")
    stop = threading.Event()
    calls: list[str] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append(str(kwargs.get("method")))
        stop.set()
        return 404, '{"result":0,"msg":"未成功"}'

    monkeypatch.setattr(drcom, "_request", fake_request)
    state, message, _detail = drcom.logout(
        "http://10.0.0.9/eportal/portal/login",
        username="u",
        ip="1.2.3.4",
        mac="aabbccddeeff",
        timeout=1.0,
        stop=stop,
    )
    assert state == "error" and "停止" in message
    assert calls == ["POST"], "收到停止指令后不能再发 GET 重试"


@pytest.mark.parametrize("case", ["non_tls", "insecure", "stop"])
def test_ruijie_logout_send_error_not_retried(case: str, monkeypatch) -> None:  # noqa: ANN001
    openers: list[bool] = []
    monkeypatch.setattr(
        ruijie,
        "_opener",
        lambda insecure, follow=True, cookies=None: openers.append(bool(insecure))
        or object(),
    )
    stop = threading.Event() if case == "stop" else None
    calls: list[tuple[str, str]] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append((url, str(kwargs.get("method"))))
        if case == "stop":
            stop.set()
        if case == "non_tls":
            raise ruijie.RuijieError("连不上门户接口（OSError）")
        _tls_error(ruijie.RuijieError, "连不上门户接口（URLError）")

    monkeypatch.setattr(ruijie, "_request", fake_request)
    url = (
        "https://10.0.0.9/eportal/index.jsp"
        if case == "insecure"
        else "http://10.0.0.9/eportal/index.jsp"
    )
    with pytest.raises(ruijie.RuijieError, match="连不上门户接口"):
        ruijie.logout(
            url, query_string="wlanuserip=1.2.3.4", timeout=1.0, stop=stop
        )
    assert len(calls) == 1 and calls[0][1] == "POST"
    assert openers == [case == "insecure"]


def test_ruijie_logout_stops_before_probe_when_stop_set_by_qs_lookup(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(ruijie, "_opener", lambda *a, **k: object())
    stop = threading.Event()

    def fake_qs(_base):  # noqa: ANN001, ANN202
        stop.set()
        return ""

    monkeypatch.setattr(ruijie, "query_string_from_portal", fake_qs)
    probes: list[int] = []
    monkeypatch.setattr(
        ruijie,
        "probe_query_string",
        lambda *a, **k: probes.append(1) or "",
    )
    state, message, _detail = ruijie.logout(
        "http://10.0.0.9/eportal/index.jsp",
        query_string="",
        timeout=1.0,
        stop=stop,
    )
    assert state == "error" and "停止" in message
    assert probes == [], "stop 已置位时不应再探测 queryString"


def test_ruijie_logout_stops_after_probe_when_stop_set(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(ruijie, "_opener", lambda *a, **k: object())
    stop = threading.Event()
    seen_stop: list[bool] = []

    def fake_probe(base, timeout=6.0, stop=None):  # noqa: ANN001, ANN202
        seen_stop.append(stop is not None)
        stop.set()
        return "wlanuserip=1.2.3.4"

    monkeypatch.setattr(ruijie, "query_string_from_portal", lambda _b: "")
    monkeypatch.setattr(ruijie, "probe_query_string", fake_probe)
    calls: list[int] = []
    monkeypatch.setattr(
        ruijie, "_request", lambda *a, **k: calls.append(1) or (200, "{}", {})
    )
    state, message, _detail = ruijie.logout(
        "http://10.0.0.9/eportal/index.jsp",
        query_string="",
        timeout=1.0,
        stop=stop,
    )
    assert state == "error" and "停止" in message
    assert seen_stop == [True]
    assert calls == [], "探测期间 stop 置位后不得再提交注销请求"


def test_ruijie_logout_stops_before_get_retry(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(ruijie, "_opener", lambda *a, **k: object())
    stop = threading.Event()
    calls: list[str] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append(str(kwargs.get("method")))
        stop.set()
        return 200, '{"result":"failed","message":"未成功"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, message, _detail = ruijie.logout(
        "http://10.0.0.9/eportal/index.jsp",
        query_string="wlanuserip=1.2.3.4",
        timeout=1.0,
        stop=stop,
    )
    assert state == "error" and "停止" in message
    assert calls == ["POST"], "POST 未成功后置 stop，不得再发 GET 重试"


# ================================================================ tests-quality-7：bundle 兜底


def _write_bundle_log(text: str) -> Path:
    target = logging_setup.log_dir()
    target.mkdir(parents=True, exist_ok=True)
    path = target / "campusnet-2026-12-30.log"
    path.write_text(text, encoding="utf-8")
    return path


def test_bundle_store_none_fallback_masks_live_account_from_default_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    db = tmp_path / "default.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    store = Store(db)
    store.add_account(
        Account(
            name="张三2023",
            username="20231234567",
            portal_url="http://10.0.0.1/login",
        )
    )
    _write_bundle_log("探活 张三2023 (20231234567) 失败\n")

    mapping = bundle._fallback_mask_map_from_db()
    assert mapping.get("张三2023") and mapping.get("20231234567")

    out = tmp_path / "bundle.zip"
    bundle.build_bundle(out, store=None, log_files=1)
    with zipfile.ZipFile(out) as archive:
        logs_text = archive.read("logs/campusnet-2026-12-30.log").decode("utf-8")
    assert "张三2023" not in logs_text
    assert "20231234567" not in logs_text


def test_bundle_fallback_skips_corrupt_deleted_alias_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    db = tmp_path / "default.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    store = Store(db)
    store.add_account(
        Account(
            name="李四2024",
            username="20249876543",
            portal_url="http://10.0.0.1/login",
        )
    )
    conn = sqlite3.connect(db)
    try:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (storage_mod._DELETED_ALIASES_KEY, "{not-json"),
        )
        conn.commit()
    finally:
        conn.close()

    mapping = bundle._fallback_mask_map_from_db()
    assert mapping.get("李四2024") and mapping.get("20249876543")


def test_bundle_fallback_mask_map_returns_empty_when_path_lookup_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    def boom() -> str:
        raise RuntimeError("路径解析失败")

    monkeypatch.setattr("campusnet.paths.db_path", boom)
    assert bundle._fallback_mask_map_from_db() == {}


def test_bundle_fallback_mask_map_returns_empty_when_storage_lookup_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    db = tmp_path / "default.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    Store(db).add_event("hello")
    monkeypatch.delattr(storage_mod, "_DELETED_ALIASES_KEY")
    assert bundle._fallback_mask_map_from_db() == {}


def test_bundle_fallback_mask_map_swallows_connection_close_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    db = tmp_path / "default.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    db.write_bytes(b"placeholder")

    class _BrokenConn:
        def execute(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
            raise sqlite3.Error("broken schema")

        def close(self) -> None:
            raise OSError("close failed")

    monkeypatch.setattr(bundle.sqlite3, "connect", lambda *a, **k: _BrokenConn())
    assert bundle._fallback_mask_map_from_db() == {}


# ================================================================ tests-quality-7：logout 暂停锁退路


class _DelegatingStore:
    def __init__(self, real: Store, db_path: str) -> None:
        self._real = real
        self.db_path = db_path

    def get_setting(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        return self._real.get_setting(*args, **kwargs)

    def set_setting(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        return self._real.set_setting(*args, **kwargs)


class _NeverAcquireLock:
    def __init__(self, path) -> None:  # noqa: ANN001
        self.path = Path(path)

    def acquire(self) -> bool:
        return False

    def release(self) -> None:
        return None


def test_logout_set_pause_falls_back_when_lock_dir_unavailable(
    tmp_path: Path, store: Store
) -> None:
    from campusnet import logout

    blocker = _blocker(tmp_path)
    fake = _DelegatingStore(store, str(blocker / "sub" / "test.db"))
    assert logout._acquire_pause_process_lock(fake) is None
    assert logout.set_pause(fake, 7, 60) > 0
    assert logout.paused_until(store, 7) > time.time()


def test_logout_process_lock_path_is_directory_falls_back(store: Store) -> None:
    from campusnet import logout

    path = logout._pause_lock_path(store)
    assert path is not None
    path.mkdir(parents=True)
    try:
        assert logout._acquire_pause_process_lock(store) is None
        assert logout.set_pause(store, 3, 60) > 0
    finally:
        path.rmdir()
    assert logout.paused_until(store, 3) > time.time()


def test_logout_process_lock_missing_file_degrades_fast(
    monkeypatch: pytest.MonkeyPatch, store: Store
) -> None:  # noqa: ANN001
    from campusnet import logout

    path = logout._pause_lock_path(store)
    assert path is not None and not path.exists()
    monkeypatch.setattr(lockfile, "SingleInstance", _NeverAcquireLock)
    started = time.monotonic()
    assert logout._acquire_pause_process_lock(store) is None
    assert time.monotonic() - started < 3.0


def test_logout_process_lock_timeout_when_lock_file_exists(
    monkeypatch: pytest.MonkeyPatch, store: Store
) -> None:  # noqa: ANN001
    from campusnet import logout

    path = logout._pause_lock_path(store)
    assert path is not None
    path.write_text("held", encoding="utf-8")
    monkeypatch.setattr(lockfile, "SingleInstance", _NeverAcquireLock)
    monkeypatch.setattr(logout, "PAUSE_LOCK_TIMEOUT", 0.05)
    try:
        started = time.monotonic()
        assert logout._acquire_pause_process_lock(store) is None
        assert time.monotonic() - started < 3.0
    finally:
        path.unlink()


def test_logout_pause_guard_swallows_lock_release_oserror(
    monkeypatch: pytest.MonkeyPatch, store: Store
) -> None:  # noqa: ANN001
    from campusnet import logout

    class _ReleaseBoom:
        def __init__(self, path) -> None:  # noqa: ANN001
            self.path = Path(path)

        def acquire(self) -> bool:
            return True

        def release(self) -> None:
            raise OSError("release failed")

    monkeypatch.setattr(lockfile, "SingleInstance", _ReleaseBoom)
    with logout._pause_guard(store):
        assert logout.set_pause(store, 5, 60) > 0
    assert logout.paused_until(store, 5) > time.time()


# ================================================================ tests-quality-7：speedup DNS 标记异常


def test_dns_managed_helpers_swallow_store_errors(monkeypatch) -> None:  # noqa: ANN001
    def boom(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("db unavailable")

    monkeypatch.setattr(storage_mod, "Store", boom)
    assert sp._dns_managed_recorded() is False
    assert sp._mark_dns_managed() is None


# ================================================================ tests-quality-7：cli


def test_cli_db_path_related_returns_false_when_path_lookup_raises(monkeypatch) -> None:  # noqa: ANN001
    def boom() -> str:
        raise OSError("no path")

    monkeypatch.setattr("campusnet.paths.db_path", boom)
    err = OSError(2, "disk error", "some-file")
    assert cli._db_path_related(err) is False


def test_cmd_quality_watch_exits_cleanly_on_keyboard_interrupt(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(cli_net, "stdout_ready", lambda: None)
    monkeypatch.setattr(cli_net, "Store", lambda: object())

    class _FakeMonitor:
        def __init__(self, store) -> None:  # noqa: ANN001
            self.store = store

        def sample_quality(self):  # noqa: ANN201
            return {"ok": True, "skipped": "busy"}

    monkeypatch.setattr(monitor_mod, "Monitor", _FakeMonitor)

    def sleep(_seconds):  # noqa: ANN001, ANN202
        raise KeyboardInterrupt

    monkeypatch.setattr(time, "sleep", sleep)
    rc = cli_net.cmd_quality(SimpleNamespace(watch=5, history=None, json=False))
    assert rc == 0


def test_cmd_notify_accepts_valid_url_and_sends(
    monkeypatch, capsys: pytest.CaptureFixture[str]
) -> None:  # noqa: ANN001
    monkeypatch.setattr(cli_system, "stdout_ready", lambda: None)
    monkeypatch.setattr(cli_system, "Store", lambda: object())

    class _FakeNotifier:
        def __init__(self) -> None:
            self.url = ""
            self.channel = "generic"
            self.key = ""
            self.enabled = True

    fake = _FakeNotifier()
    sent: list[object] = []
    monkeypatch.setattr(
        notify.Notifier,
        "from_store",
        classmethod(lambda cls, store: fake),
    )
    monkeypatch.setattr(notify, "send_test", lambda n: sent.append(n) or True)

    rc = cli_system.cmd_notify(SimpleNamespace(url=" https://example.com/hook "))
    captured = capsys.readouterr()
    assert rc == 0
    assert fake.url == "https://example.com/hook", "--url 去掉首尾空白后应写入 notifier.url"
    assert sent == [fake]
    assert "测试通知已发送" in captured.out


# ================================================================ tests-quality-7：dot1x / failover / notify / portal


def test_connect_lan_returns_early_when_set_userdata_fails(monkeypatch) -> None:  # noqa: ANN001
    calls: list[str] = []

    def fake_add(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        return True, "已添加"

    def fake_set(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        calls.append("set")
        return False, "凭据写入失败"

    def fake_reconnect(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        calls.append("reconnect")
        return True, "已触发"

    monkeypatch.setattr(dot1x, "add_lan_profile", fake_add)
    monkeypatch.setattr(dot1x, "set_lan_userdata", fake_set)
    monkeypatch.setattr(dot1x, "reconnect_lan", fake_reconnect)

    ok, message = dot1x.connect_lan("以太网", username="u")
    assert ok is False
    assert "凭据写入失败" in message
    assert "reconnect" not in calls


def test_failover_locked_checks_stop_after_process_lock(store: Store, monkeypatch) -> None:  # noqa: ANN001
    stop = threading.Event()

    @contextlib.contextmanager
    def fake_process_lock(_store, _stop=None):  # noqa: ANN001
        stop.set()  # 模拟拿到跨进程锁之后、进进程内锁之前 stop 被置位
        yield

    monkeypatch.setattr(failover, "_failover_process_lock", fake_process_lock)
    with pytest.raises(failover.FailoverError, match="停止指令"):
        with failover._failover_locked(store, stop):
            pass


def test_notify_send_builds_request_for_valid_url(monkeypatch) -> None:  # noqa: ANN001
    seen: list[object] = []

    class _Resp:
        status = 200

        def __enter__(self):  # noqa: ANN204
            return self

        def __exit__(self, *exc):  # noqa: ANN002, ANN003, ANN202
            return False

    def fake_urlopen(request, timeout=None):  # noqa: ANN001, ANN202
        seen.append(request)
        return _Resp()

    class _FakeOpener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN202
            seen.append(request)
            return _Resp()

    # 当前实现走 _http_opener().open()（限制重定向到 http(s)）；旧实现走 urlopen。
    if hasattr(notify, "_http_opener"):
        monkeypatch.setattr(notify, "_http_opener", lambda: _FakeOpener())
    else:  # pragma: no cover - 兼容旧结构
        monkeypatch.setattr(notify.urllib.request, "urlopen", fake_urlopen)
    assert notify._send("https://example.com/hook", "POST", b"{}") is True
    assert len(seen) == 1
    request = seen[0]
    assert request.full_url == "https://example.com/hook"  # type: ignore[attr-defined]
    assert request.get_method() == "POST"  # type: ignore[attr-defined]
    # 同样覆盖 _post 的有效地址分支（同样经 _http_opener().open）
    seen.clear()
    if hasattr(notify, "_http_opener"):
        assert notify._post("https://example.com/hook", {"a": 1}) is True
        assert len(seen) == 1 and seen[0].full_url == "https://example.com/hook"  # type: ignore[attr-defined]


def test_fetch_portal_page_passes_stop_to_follow(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(portal, "_opener", lambda *a, **k: object())
    calls: list[tuple[object, str, object]] = []

    def fake_follow(opener, url, referer="", timeout=6.0, max_redirects=3, stop=None):  # noqa: ANN001, ANN202
        calls.append((opener, url, stop))
        return 200, "<html>ok</html>", url, {}

    monkeypatch.setattr(portal, "_fetch_follow", fake_follow)
    stop = threading.Event()
    body = portal._fetch_portal_page("http://10.0.0.1/", timeout=1.0, stop=stop)
    assert body == "<html>ok</html>"
    assert len(calls) == 1 and calls[0][2] is stop


def test_wake_via_relay_request_constructor_value_error_becomes_relayerror(
    monkeypatch,
) -> None:  # noqa: ANN001
    def boom(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise ValueError("bad request target")

    monkeypatch.setattr(relay.urllib.request, "Request", boom)
    with pytest.raises(relay.RelayError, match="中继地址不合法"):
        relay.wake_via_relay("http://127.0.0.1:9", "AA:BB:CC:DD:EE:FF", "t" * 32)


# ================================================================ tests-quality-7：selfcert / server / storage / stealth


def test_cert_time_valid_returns_false_for_corrupt_cert(tmp_path: Path) -> None:
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:  # pragma: no cover - 非 CPython 没有私有解码器
        pytest.skip("非 CPython 无 _test_decode_cert")
    bad = tmp_path / "bad.pem"
    bad.write_text(
        "-----BEGIN CERTIFICATE-----\nnot-base64\n-----END CERTIFICATE-----\n",
        encoding="ascii",
    )
    assert selfcert._cert_time_valid(bad) is False


def _raw_http(port: int, request: bytes, timeout: float = 15.0) -> tuple[int, dict[str, str], bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.sendall(request)
        sock.settimeout(timeout)
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        key, _, value = line.partition(b":")
        headers[key.strip().lower().decode("ascii", "replace")] = (
            value.strip().decode("ascii", "replace")
        )
    return status, headers, body


def test_base_handler_dispatch_rejects_non_get_on_static_path(store: Store) -> None:
    """不装 _install_dispatch 时基类 _dispatch 的静态 405 分支也要回归。"""
    handler = server_mod.build_handler(store, MonitorManager())
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        port = int(httpd.server_address[1])
        # 基类只挂了 GET/POST/PUT/DELETE 的 do_*；静态路径上用 PUT 走 _dispatch 的 405 分支
        status, headers, body = _raw_http(
            port,
            b"PUT /index.html HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=10)
    assert status == 405
    assert headers.get("content-type", "").startswith("application/json")
    allow = headers.get("allow", "")
    assert "GET" in allow and "HEAD" in allow
    payload = json.loads(body.decode("utf-8"))
    assert payload["ok"] is False and "只支持" in payload["error"]


def test_restrict_journal_permissions_posix_early_returns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    store = Store(tmp_path / "data.db")
    monkeypatch.setattr(storage_mod, "os", types.SimpleNamespace(name="posix"))
    conn = sqlite3.connect(store.db_path)
    try:
        assert conn.in_transaction is False
        store._restrict_journal_permissions(conn)  # 非写事务连接直接返回
        store._restrict_journal_permissions(None)  # 没有 -journal 文件直接返回
    finally:
        conn.close()


class _PosixOsProxy:
    name = "posix"

    def __init__(self, real: object) -> None:
        self._real = real
        self.calls: list[tuple[Path, int]] = []

    def __getattr__(self, item: str):  # noqa: ANN202
        return getattr(self._real, item)

    def chmod(self, path, mode):  # noqa: ANN001, ANN202
        self.calls.append((Path(path), mode))
        return self._real.chmod(path, mode)


def test_stealth_make_writable_uses_posix_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    fake = _PosixOsProxy(os)
    monkeypatch.setattr(stealth, "os", fake)
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")
    folder = tmp_path / "dir"
    folder.mkdir()

    stealth.make_writable(target)
    stealth.make_writable(folder)

    assert (target, 0o600) in fake.calls
    assert (folder, 0o700) in fake.calls

    # 清理才能让 tmp_path 在 Windows/Linux 都被 pytest 正常删除
    shutil.rmtree(folder, ignore_errors=True)
