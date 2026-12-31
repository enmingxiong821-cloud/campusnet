"""review7 W1_tests_quality 修复回归：补齐未覆盖分支 + 本地 HTTP 超时显式失败。

覆盖发现：
- tests-quality-4：bootstart._task_action_via_powershell 兜底与 task_action_args 兜底分支
- tests-quality-5：speedup / monitor / usage / failover 跨进程锁 guard 的不可用/停止/降级分支
- tests-quality-7：storage restore / dot1x 清理 / selfcert 原子写 / relay 未覆盖路径
- tests-quality-9：test_review6_g1._raw_response 超时/连接失败显式 fail（不再静默空响应）
"""

from __future__ import annotations

import os
import socket
import sqlite3
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import bootstart as boot_mod
from campusnet import dot1x, failover, lockfile, relay, selfcert, usage
from campusnet import monitor as monitor_mod
from campusnet import speedup as sp
from campusnet import storage as storage_mod
from campusnet.lockfile import SingleInstance
from campusnet.monitor import Monitor
from campusnet.storage import Store


def _blocker(tmp_path: Path) -> Path:
    """在 tmp_path 下放一个普通文件，用它的子路径当数据库路径 → mkdir 必抛 OSError。"""
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    return blocker


class _NeverAcquire:
    """SingleInstance 替身：acquire 恒 False 且绝不创建锁文件（模拟只读盘/ACL）。"""

    def __init__(self, path) -> None:  # noqa: ANN001
        self.path = Path(path)
        self.acquired = False

    def acquire(self) -> bool:
        return False

    def release(self) -> None:
        return None


# ================================================================ tests-quality-4：bootstart PowerShell 兜底


def _windows_with_schtasks(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(boot_mod, "platform_name", lambda: "windows")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: "/usr/bin/schtasks")


def test_task_action_args_falls_back_to_powershell_when_xml_unavailable(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-4：schtasks XML 读不到时走 PowerShell Get-ScheduledTask 兜底。"""
    _windows_with_schtasks(monkeypatch)
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kw: (False, ""))
    scripts: list[str] = []

    def fake_ps(script: str, env=None):  # noqa: ANN001, ANN202
        scripts.append(script)
        return True, "EXEC=py.exe\nARGS=run.py --port 2268\n"

    monkeypatch.setattr(boot_mod, "_run_powershell_script", fake_ps)

    assert boot_mod.task_action_args() == ("py.exe", "run.py --port 2268")
    assert scripts and "Get-ScheduledTask" in scripts[0]


def test_task_action_args_falls_back_when_xml_has_no_command(monkeypatch) -> None:  # noqa: ANN001
    """XML 有输出但没有 <Command>：仍退到 PowerShell 兜底，而不是把 None 当最终结果。"""
    _windows_with_schtasks(monkeypatch)
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kw: (True, "<Task><Actions/></Task>"))
    monkeypatch.setattr(
        boot_mod,
        "_run_powershell_script",
        lambda *a, **k: (True, "EXEC=py.exe\nARGS=serve --port 2268\n"),
    )
    assert boot_mod.task_action_args() == ("py.exe", "serve --port 2268")


def test_task_action_via_powershell_returns_none_without_powershell(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: None)
    assert boot_mod._task_action_via_powershell() is None


def test_task_action_via_powershell_returns_none_when_script_fails(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(
        boot_mod, "_run_powershell_script", lambda *a, **k: (False, "拒绝访问。")
    )
    assert boot_mod._task_action_via_powershell() is None


@pytest.mark.parametrize(
    "output",
    ["EXEC=\nARGS=run.py --port 2268\n", "ARGS=only-args\n", "", "EXEC=   \n"],
)
def test_task_action_via_powershell_returns_none_when_exec_missing(
    monkeypatch, output: str  # noqa: ANN001
) -> None:
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(boot_mod, "_run_powershell_script", lambda *a, **k: (True, output))
    assert boot_mod._task_action_via_powershell() is None


def test_task_action_via_powershell_returns_exe_and_args(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "powershell.exe")
    monkeypatch.setattr(
        boot_mod,
        "_run_powershell_script",
        lambda *a, **k: (True, 'EXEC="C:\\py\\pythonw.exe"\nARGS=run.py serve --port 2268\n'),
    )
    assert boot_mod._task_action_via_powershell() == (
        '"C:\\py\\pythonw.exe"',
        "run.py serve --port 2268",
    )


def test_task_action_args_returns_none_off_windows_or_without_schtasks(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(boot_mod, "platform_name", lambda: "linux")
    assert boot_mod.task_action_args() is None
    monkeypatch.setattr(boot_mod, "platform_name", lambda: "windows")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: None)
    assert boot_mod.task_action_args() is None


def test_xml_field_self_closing_returns_empty_string() -> None:
    """tests-quality-4：_xml_field 对自闭合标签返回 ""（不是 None）。"""
    assert boot_mod._xml_field("<Command/>", "Command") == ""
    assert boot_mod._xml_field("<Command />", "Command") == ""
    assert boot_mod._xml_field("<Task></Task>", "Command") is None
    assert boot_mod._xml_field("<Command>py.exe</Command>", "Command") == "py.exe"
    assert boot_mod._xml_field("<Arguments></Arguments>", "Arguments") == ""


# ================================================================ tests-quality-5：跨进程锁 guard 分支


def test_tune_lock_path_falls_back_when_db_path_resolution_fails(monkeypatch) -> None:  # noqa: ANN001
    def boom() -> Path:
        raise RuntimeError("路径解析失败")

    monkeypatch.setattr("campusnet.paths.db_path", boom)
    assert sp._tune_lock_path() is None
    with sp._tune_process_lock() as (status, detail):
        assert (status, detail) == ("ok", "")


def test_tune_process_lock_mkdir_failure_is_unavailable(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    blocker = _blocker(tmp_path)
    monkeypatch.setenv("CAMPUSNET_DB", str(blocker / "sub" / "test.db"))
    started = time.monotonic()
    res = sp.apply_fixes()
    assert time.monotonic() - started < 5.0
    assert len(res) == 1 and res[0].ok is False and "锁路径不可用" in res[0].detail
    started = time.monotonic()
    res2 = sp.restore_defaults()
    assert time.monotonic() - started < 5.0
    assert len(res2) == 1 and res2[0].ok is False and "锁路径不可用" in res2[0].detail


def test_tune_process_lock_unavailable_when_lock_file_cannot_be_created(  # noqa: ANN001
    monkeypatch, tmp_db
) -> None:
    path = sp._tune_lock_path()
    assert path is not None and not path.exists()
    monkeypatch.setattr(lockfile, "SingleInstance", _NeverAcquire)
    started = time.monotonic()
    with sp._tune_process_lock() as (status, detail):
        assert status == "unavailable" and "无法创建锁文件" in detail
    assert time.monotonic() - started < 5.0


def test_tune_process_lock_stop_after_acquire_releases_lock(tmp_db) -> None:  # noqa: ANN001
    path = sp._tune_lock_path()
    assert path is not None
    stop = threading.Event()
    stop.set()
    with sp._tune_process_lock(stop) as (status, _detail):
        assert status == "stopped"
    assert not path.exists(), "stop 分支必须释放并清理跨进程锁文件"
    assert SingleInstance(path).is_held_by_other_process() is False


def test_speed_guard_degrades_when_lock_path_unavailable(monkeypatch) -> None:  # noqa: ANN001
    def boom() -> Path:
        raise RuntimeError("路径解析失败")

    monkeypatch.setattr("campusnet.paths.db_path", boom)
    assert sp._speed_lock_path() is None
    with sp._speed_guard() as acquired:
        assert acquired is True


def test_speed_guard_degrades_on_mkdir_failure_and_directory_path(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    blocker = _blocker(tmp_path)
    monkeypatch.setenv("CAMPUSNET_DB", str(blocker / "sub" / "test.db"))
    with sp._speed_guard() as acquired:
        assert acquired is True, "mkdir 失败应降级为仅进程内互斥"

    other = tmp_path / "dir_case"
    other.mkdir()
    monkeypatch.setenv("CAMPUSNET_DB", str(other / "test.db"))
    path = sp._speed_lock_path()
    assert path is not None
    path.mkdir(parents=True)  # 锁路径是个目录 → 也要降级
    try:
        with sp._speed_guard() as acquired2:
            assert acquired2 is True
    finally:
        path.rmdir()


def test_speed_guard_same_thread_reentry_keeps_depth(tmp_db) -> None:  # noqa: ANN001
    assert getattr(sp._SPEED_LOCK_STATE, "depth", 0) == 0
    with sp._speed_guard() as outer:
        assert outer is True
        assert sp._SPEED_LOCK_STATE.depth == 1
        with sp._speed_guard() as inner:
            assert inner is True
            assert sp._SPEED_LOCK_STATE.depth == 2
        assert sp._SPEED_LOCK_STATE.depth == 1
    assert sp._SPEED_LOCK_STATE.depth == 0
    assert sp._SPEED_LOCK.acquire(blocking=False), "外层退出后进程内锁应已释放"
    sp._SPEED_LOCK.release()


def test_usage_sample_guard_path_none_and_same_thread_reentry(store) -> None:  # noqa: ANN001
    fake_store = types.SimpleNamespace(db_path=None)
    with usage._sample_guard(fake_store) as (status, detail):
        assert (status, detail) == ("ok", "")
    with usage._sample_guard(store) as (outer_status, _outer_detail):
        assert outer_status == "ok"
        with usage._sample_guard(store) as (inner_status, _inner_detail):
            assert inner_status == "ok"


def test_usage_sample_guard_mkdir_failure_unavailable(tmp_path) -> None:  # noqa: ANN001
    blocker = _blocker(tmp_path)
    fake_store = types.SimpleNamespace(db_path=str(blocker / "sub" / "test.db"))
    started = time.monotonic()
    with usage._sample_guard(fake_store) as (status, detail):
        assert status == "unavailable"
        assert "用量采样锁路径不可用" in detail
    assert time.monotonic() - started < 5.0


def test_usage_sample_guard_missing_lock_file_unavailable(monkeypatch, store) -> None:  # noqa: ANN001
    path = usage._sample_lock_path(store)
    assert path is not None and not path.exists()
    monkeypatch.setattr(lockfile, "SingleInstance", _NeverAcquire)
    started = time.monotonic()
    out = usage.sample(store)
    assert time.monotonic() - started < 5.0
    assert out.get("ok") is False and out.get("skipped") == "unavailable"
    assert "无法创建锁文件" in out.get("error", "")
    out2 = usage.sample_enabled(store)
    assert out2.get("skipped") == "unavailable"


def test_usage_sample_stop_after_acquire_releases_lock(store) -> None:  # noqa: ANN001
    path = usage._sample_lock_path(store)
    assert path is not None
    stop = threading.Event()
    stop.set()
    out = usage.sample(store, stop=stop)
    assert out.get("skipped") == "stopped" and out.get("items") == []
    assert not path.exists(), "stop 分支必须释放并清理跨进程锁文件"
    assert SingleInstance(path).is_held_by_other_process() is False
    out2 = usage.sample_enabled(store, stop=stop)
    assert out2.get("skipped") == "stopped"


def test_quality_sample_guard_degrades_to_ok(tmp_path, store) -> None:  # noqa: ANN001
    with monitor_mod._quality_sample_guard(types.SimpleNamespace(db_path=None)) as status:
        assert status == "ok"

    blocker = _blocker(tmp_path)
    with monitor_mod._quality_sample_guard(
        types.SimpleNamespace(db_path=str(blocker / "sub" / "q.db"))
    ) as status2:
        assert status2 == "ok"

    path = monitor_mod._quality_lock_path(store)
    assert path is not None
    path.mkdir(parents=True)
    try:
        with monitor_mod._quality_sample_guard(store) as status3:
            assert status3 == "ok"
    finally:
        path.rmdir()


def test_quality_sample_guard_missing_lock_file_degrades_to_ok(monkeypatch, store) -> None:  # noqa: ANN001
    path = monitor_mod._quality_lock_path(store)
    assert path is not None and not path.exists()
    monkeypatch.setattr(lockfile, "SingleInstance", _NeverAcquire)
    started = time.monotonic()
    with monitor_mod._quality_sample_guard(store) as status:
        assert status == "ok"
    assert time.monotonic() - started < 5.0


def test_monitor_quality_state_settings_error_fallbacks(monkeypatch, store) -> None:  # noqa: ANN001
    mon = Monitor(store)
    mon._quality_low_streak = 3
    mon._quality_alerted = True

    def boom(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("设置读写失败")

    monkeypatch.setattr(store, "get_setting", boom)
    assert mon._load_quality_state() == (3, True)
    monkeypatch.setattr(store, "set_setting", boom)
    mon._save_quality_state(5, True)  # 不应抛异常


def test_failover_process_lock_mkdir_failure_raises(tmp_path) -> None:  # noqa: ANN001
    blocker = _blocker(tmp_path)
    fake_store = types.SimpleNamespace(db_path=str(blocker / "sub" / "test.db"))
    with pytest.raises(failover.FailoverError, match="锁路径不可用"):
        with failover._failover_process_lock(fake_store):
            pass


def test_failover_process_lock_missing_lock_file_raises(monkeypatch, store) -> None:  # noqa: ANN001
    path = failover._process_lock_path(store)
    assert path is not None and not path.exists()
    monkeypatch.setattr(lockfile, "SingleInstance", _NeverAcquire)
    started = time.monotonic()
    with pytest.raises(failover.FailoverError, match="无法创建锁文件"):
        with failover._failover_process_lock(store):
            pass
    assert time.monotonic() - started < 5.0


def test_failover_process_lock_stop_after_acquire_releases_lock(store) -> None:  # noqa: ANN001
    path = failover._process_lock_path(store)
    assert path is not None
    stop = threading.Event()
    stop.set()
    with pytest.raises(failover.FailoverError, match="停止指令"):
        with failover._failover_process_lock(store, stop):
            pass
    assert not path.exists(), "stop 分支必须释放并清理跨进程锁文件"
    assert SingleInstance(path).is_held_by_other_process() is False


# ================================================================ tests-quality-7：storage restore / dot1x / selfcert / relay


def _make_backup_db(tmp_path: Path, name: str = "backup.db") -> Path:
    """造一个结构版本 1、含 accounts/settings/events 三表的最小 campusnet 备份库。"""
    db = tmp_path / name
    conn = sqlite3.connect(db)
    try:
        conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY)")
        conn.execute("CREATE TABLE settings (key TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY)")
        conn.execute("PRAGMA user_version = 1")
        conn.commit()
    finally:
        conn.close()
    return db


def test_pre_restore_backup_returns_none_on_stat_error(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    dst = tmp_path / "data.db"
    dst.write_bytes(b"x")
    orig_stat = Path.stat

    def fake_stat(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        if self == dst:
            raise OSError("stat 失败")
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)
    assert storage_mod._pre_restore_backup(dst) is None


def test_pre_restore_backup_copy_error_removes_partial_backup(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    dst = tmp_path / "data.db"
    dst.write_bytes(b"SQLite format 3\x00" + b"0" * 100)

    def fake_copy(src, backup):  # noqa: ANN001
        backup.write_bytes(b"partial")
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(storage_mod, "_copy_db_via_backup", fake_copy)
    assert storage_mod._pre_restore_backup(dst) is None
    assert list(tmp_path.glob("*.pre-restore-*.bak")) == []


def test_pre_restore_backup_unlink_error_is_swallowed(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    dst = tmp_path / "data.db"
    dst.write_bytes(b"SQLite format 3\x00" + b"0" * 100)

    def fake_copy(src, backup):  # noqa: ANN001
        backup.write_bytes(b"partial")
        raise OSError("copy failed")

    monkeypatch.setattr(storage_mod, "_copy_db_via_backup", fake_copy)
    orig_unlink = Path.unlink

    def deny_unlink(self, *a, **k):  # noqa: ANN001, ANN002, ANN003
        if ".pre-restore-" in self.name:
            raise OSError("unlink denied")
        return orig_unlink(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", deny_unlink)
    assert storage_mod._pre_restore_backup(dst) is None


def test_restore_database_rejects_unreadable_version(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    src = _make_backup_db(tmp_path)
    dst = tmp_path / "target.db"
    Store(dst)
    monkeypatch.setattr(storage_mod, "_read_user_version", lambda path: None)
    with pytest.raises(ValueError, match="读不出结构版本"):
        storage_mod.restore_database(src, target=dst)


def test_restore_database_rejects_unreadable_tables(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    src = _make_backup_db(tmp_path)
    dst = tmp_path / "target.db"
    Store(dst)
    monkeypatch.setattr(storage_mod, "_sqlite_tables", lambda path: None)
    with pytest.raises(ValueError, match="无法读取表结构"):
        storage_mod.restore_database(src, target=dst)


def test_restore_database_tmp_name_exhaustion_raises(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    src = _make_backup_db(tmp_path)
    dst = tmp_path / "target.db"
    Store(dst)

    def always_exists(path, flags, mode=0o777):  # noqa: ANN001
        raise FileExistsError("已存在")

    monkeypatch.setattr(storage_mod.os, "open", always_exists)
    with pytest.raises(RuntimeError, match="连续重名"):
        storage_mod.restore_database(src, target=dst)


def test_restore_database_tmp_create_oserror_raises(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    src = _make_backup_db(tmp_path)
    dst = tmp_path / "target.db"
    Store(dst)

    def deny(path, flags, mode=0o777):  # noqa: ANN001
        raise PermissionError("拒绝写入")

    monkeypatch.setattr(storage_mod.os, "open", deny)
    with pytest.raises(OSError, match="无法创建还原临时文件"):
        storage_mod.restore_database(src, target=dst)


def test_restore_database_copy_verification_failure_cleans_tmp(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    src = _make_backup_db(tmp_path)
    dst = tmp_path / "target.db"
    Store(dst)

    def fake_check(path):  # noqa: ANN001, ANN202
        if Path(path) == src:
            return True, "ok"
        return False, "复制结果损坏"

    monkeypatch.setattr(storage_mod, "integrity_check", fake_check)
    with pytest.raises(ValueError, match="备份复制结果校验失败"):
        storage_mod.restore_database(src, target=dst)
    assert list(tmp_path.glob(f"{dst.name}.restore.*.tmp*")) == []


def test_restore_database_cleanup_unlink_oserror_swallowed(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    src = _make_backup_db(tmp_path)
    dst = tmp_path / "target.db"
    Store(dst)

    def fake_check(path):  # noqa: ANN001, ANN202
        return (True, "ok") if Path(path) == src else (False, "坏")

    monkeypatch.setattr(storage_mod, "integrity_check", fake_check)
    orig_unlink = Path.unlink

    def deny_unlink(self, *a, **k):  # noqa: ANN001, ANN002, ANN003
        if ".restore." in self.name:
            raise OSError("unlink denied")
        return orig_unlink(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", deny_unlink)
    with pytest.raises(ValueError, match="备份复制结果校验失败"):
        storage_mod.restore_database(src, target=dst)


def test_restore_database_rolls_back_sidecars_when_replace_fails(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    src = _make_backup_db(tmp_path)
    dst = tmp_path / "target.db"
    Store(dst)
    stale_wal = Path(f"{dst}-wal")
    stale_wal.write_bytes(b"stale-wal")
    orig_replace = os.replace

    def fake_replace(source, target):  # noqa: ANN001
        p_source, p_target = Path(source), Path(target)
        if p_target == dst and ".restore." in p_source.name:
            raise OSError("替换失败")
        if p_source.name.startswith(f"{dst.name}-wal.old-"):
            raise OSError("回滚失败")
        return orig_replace(source, target)

    monkeypatch.setattr(storage_mod.os, "replace", fake_replace)
    # 跳过替换前备份：_pre_restore_backup 会用 sqlite 打开 dst，把无效的旧 -wal 清掉
    monkeypatch.setattr(storage_mod, "_pre_restore_backup", lambda path: None)
    with pytest.raises(OSError, match="还原数据库失败"):
        storage_mod.restore_database(src, target=dst)
    # 回滚也失败时旧 WAL 仍在 .old- 隐藏名下，不会被静默丢弃
    assert list(tmp_path.glob(f"{dst.name}-wal.old-*"))


def test_dot1x_make_writable_swallows_chmod_oserror(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    target = tmp_path / "f.txt"
    target.write_text("x", encoding="utf-8")

    def deny(*_a, **_k):  # noqa: ANN002, ANN003
        raise OSError("chmod denied")

    monkeypatch.setattr(dot1x.os, "chmod", deny)
    dot1x._make_writable(target)  # 不应抛


def test_dot1x_wipe_temp_xml_missing_path_is_ok(tmp_path) -> None:  # noqa: ANN001
    assert dot1x._wipe_temp_xml(tmp_path / "gone.xml") is True


def test_dot1x_remove_tree_missing_and_nested_dirs(tmp_path) -> None:  # noqa: ANN001
    assert dot1x._remove_tree(tmp_path / "missing") == []

    tmpdir = tmp_path / "campusnet_dot1x_x"
    sub = tmpdir / "sub"
    sub.mkdir(parents=True)
    (sub / "profile.xml").write_text("secret", encoding="utf-8")
    assert dot1x._remove_tree(tmpdir) == []
    assert not tmpdir.exists()


def test_dot1x_remove_tree_reports_leftovers_when_rmtree_fails(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    tmpdir = tmp_path / "campusnet_dot1x_left"
    tmpdir.mkdir()
    (tmpdir / "profile.xml").write_text("secret", encoding="utf-8")

    def boom(path):  # noqa: ANN001
        raise OSError("busy")

    monkeypatch.setattr(dot1x.shutil, "rmtree", boom)
    leftovers = dot1x._remove_tree(tmpdir)
    assert any("profile.xml" in item for item in leftovers)

    empty = tmp_path / "campusnet_dot1x_empty"
    empty.mkdir()
    assert dot1x._remove_tree(empty) == [str(empty)]


def test_dot1x_sweep_stale_temp_dirs_glob_error_returns_zero(monkeypatch) -> None:  # noqa: ANN001
    def boom(self, pattern):  # noqa: ANN001
        raise OSError("glob failed")

    monkeypatch.setattr(Path, "glob", boom)
    assert dot1x._sweep_stale_temp_dirs() == 0


def test_dot1x_sweep_stale_temp_dirs_removes_only_old_dirs(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    base = tmp_path / "temp"
    base.mkdir()
    stale = base / f"{dot1x._DOT1X_TMP_PREFIX}stale"
    stale.mkdir()
    (stale / "profile.xml").write_text("secret", encoding="utf-8")
    old = time.time() - dot1x._DOT1X_STALE_SECONDS - 60
    os.utime(stale, (old, old))

    fresh = base / f"{dot1x._DOT1X_TMP_PREFIX}fresh"
    fresh.mkdir()
    plain = base / f"{dot1x._DOT1X_TMP_PREFIX}plain.txt"
    plain.write_text("x", encoding="utf-8")
    denied = base / f"{dot1x._DOT1X_TMP_PREFIX}denied"
    denied.mkdir()
    os.utime(denied, (old, old))

    orig_stat = Path.stat

    def fake_stat(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        if self == denied:
            raise OSError("stat denied")
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", fake_stat)
    monkeypatch.setattr(dot1x.tempfile, "gettempdir", lambda: str(base))

    assert dot1x._sweep_stale_temp_dirs() == 1
    assert not stale.exists()
    assert fresh.exists() and plain.exists()
    assert orig_stat(denied)  # denied 的 stat 被桩打穿，直接查真实状态确认它还在


def test_dot1x_run_with_temp_xml_ignores_sweep_error(monkeypatch) -> None:  # noqa: ANN001
    def boom() -> int:
        raise RuntimeError("清扫失败")

    monkeypatch.setattr(dot1x, "_sweep_stale_temp_dirs", boom)
    monkeypatch.setattr(dot1x, "_call_with_stop", lambda fn, *a, **k: (True, "ok"))
    ok, message = dot1x._run_with_temp_xml(
        "<xml/>", "profile.xml", lambda p: ["echo", p], timeout=1.0
    )
    assert ok is True and message == "ok"


def test_dot1x_run_with_temp_xml_reports_oserror(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(dot1x, "_sweep_stale_temp_dirs", lambda: 0)

    def deny(*_a, **_k):  # noqa: ANN002, ANN003
        raise PermissionError("拒绝写入")

    monkeypatch.setattr(dot1x.os, "open", deny)
    ok, message = dot1x._run_with_temp_xml(
        "<xml/>", "profile.xml", lambda p: ["echo", p], timeout=1.0
    )
    assert ok is False and "PermissionError" in message and "拒绝写入" in message


def test_selfcert_backup_corrupt_skips_existing_backup_names(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(selfcert.time, "time", lambda: 1000.0)
    path = tmp_path / "cert.pem"
    path.write_text("corrupt", encoding="ascii")
    (tmp_path / "cert.pem.corrupt-1000").write_text("older", encoding="ascii")
    (tmp_path / "cert.pem.corrupt-1000-1").write_text("even older", encoding="ascii")

    backup = selfcert._backup_corrupt(path)
    assert backup == tmp_path / "cert.pem.corrupt-1000-2"
    assert backup.read_text(encoding="ascii") == "corrupt"
    assert not path.exists()


def test_selfcert_atomic_write_cleans_tmp_when_replace_fails(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    target = tmp_path / "cert.pem"

    def deny(source, dest):  # noqa: ANN001
        raise OSError("replace failed")

    monkeypatch.setattr(selfcert.os, "replace", deny)
    with pytest.raises(OSError, match="replace failed"):
        selfcert._atomic_write(target, "hello", private=True)
    assert list(tmp_path.glob(".cert.pem.tmp-*")) == []
    assert not target.exists()


def test_selfcert_atomic_write_swallows_unlink_error_after_replace_failure(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    target = tmp_path / "cert.pem"
    monkeypatch.setattr(
        selfcert.os, "replace", lambda s, d: (_ for _ in ()).throw(OSError("replace failed"))
    )
    orig_unlink = Path.unlink

    def deny_unlink(self, *a, **k):  # noqa: ANN001, ANN002, ANN003
        if ".tmp-" in self.name:
            raise OSError("unlink denied")
        return orig_unlink(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", deny_unlink)
    with pytest.raises(OSError, match="replace failed"):
        selfcert._atomic_write(target, "hello")
    assert list(tmp_path.glob(".cert.pem.tmp-*"))


def test_relay_is_loopback_ip_handles_invalid_and_mapped_addresses() -> None:
    assert relay._is_loopback_ip("not-an-ip") is False
    assert relay._is_loopback_ip("::ffff:127.0.0.1") is True
    assert relay._is_loopback_ip("::1") is True
    assert relay._is_loopback_ip("127.0.0.1") is True
    assert relay._is_loopback_ip("10.0.0.1") is False


def test_relay_prunes_refilled_connection_buckets(monkeypatch) -> None:  # noqa: ANN001
    httpd = relay.make_server("127.0.0.1", 0, "t" * 32, ())
    try:
        clock = {"t": 100.0}
        monkeypatch.setattr(relay.time, "monotonic", lambda: clock["t"])
        assert httpd._try_admit(("10.9.9.9", 1)) == "10.9.9.9"
        httpd._release_slot("10.9.9.9")
        assert "10.9.9.9" in httpd._conn_buckets
        clock["t"] += 20.0  # 旧桶补满 16 令牌，可被清理
        for i in range(1030):
            ip = f"10.1.{i // 250}.{i % 250 + 1}"
            assert httpd._try_admit((ip, 1)) is not None
            httpd._release_slot(ip)
            if "10.9.9.9" not in httpd._conn_buckets:
                break
        assert "10.9.9.9" not in httpd._conn_buckets, "补满令牌的旧连接桶应被清理"
        assert len(httpd._conn_buckets) <= 1025
    finally:
        httpd.server_close()


def test_wake_via_relay_swallows_http_error_close_failure(monkeypatch) -> None:  # noqa: ANN001
    import urllib.error

    class _RedirectHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: ANN002
            return

        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET  # noqa: N815

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    monkeypatch.setattr(
        urllib.error.HTTPError,
        "close",
        lambda self: (_ for _ in ()).throw(RuntimeError("close failed")),
    )
    try:
        with pytest.raises(relay.RelayError, match="重定向"):
            relay.wake_via_relay(
                f"http://127.0.0.1:{httpd.server_address[1]}", "AA:BB:CC:DD:EE:FF", "t" * 32
            )
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_relay_non_loopback_first_request_and_keepalive_branches(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-7：relay.handle_one_request 非回环首请求短时限与 keep-alive 两条分支。

    relay 的 Handler 沿用 BaseHTTPRequestHandler 默认的 HTTP/1.0 应答，http.client 读完后
    会自行关连接；要走到同一连接上的第二次 handle_one_request（KEEPALIVE_IDLE_TIMEOUT
    分支），用裸 socket 发 HTTP/1.1 keep-alive 请求。
    """
    monkeypatch.setattr(relay, "_is_loopback_ip", lambda ip: False)
    # relay 的 Handler 继承 stdlib 默认 HTTP/1.0（每条连接只服务一个请求）；
    # 这里临时把基类协议版本调到 1.1，才能在同一连接上触发第二次 handle_one_request。
    monkeypatch.setattr(BaseHTTPRequestHandler, "protocol_version", "HTTP/1.1")
    httpd = relay.make_server("127.0.0.1", 0, "t" * 32, ())
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    port = httpd.server_address[1]
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
            sock.settimeout(30)

            def read_one(buf: bytes) -> tuple[bytes, bytes]:
                while b"\r\n\r\n" not in buf:
                    chunk = sock.recv(4096)
                    assert chunk, "relay 应返回 /healthz 响应"
                    buf += chunk
                head, _, rest = buf.partition(b"\r\n\r\n")
                length = 0
                for line in head.split(b"\r\n")[1:]:
                    key, _, value = line.partition(b":")
                    if key.strip().lower() == b"content-length":
                        length = int(value.strip())
                while len(rest) < length:
                    chunk = sock.recv(4096)
                    assert chunk
                    rest += chunk
                return head, rest[length:]

            sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            head1, buf = read_one(b"")
            assert b" 200 " in head1.split(b"\r\n", 1)[0], head1
            # 同一连接发第二条（keep-alive 复用）→ 走 KEEPALIVE_IDLE_TIMEOUT 分支
            sock.sendall(
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            head2, _rest = read_one(buf)
            assert b" 200 " in head2.split(b"\r\n", 1)[0], head2
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ================================================================ tests-quality-9：_raw_response 超时显式 fail


def test_raw_response_times_out_with_diagnostic_message(monkeypatch) -> None:  # noqa: ANN001
    import test_review6_g1 as g1

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    held: list[socket.socket] = []

    def accept_one() -> None:
        try:
            conn, _ = listener.accept()
            held.append(conn)
        except OSError:
            return

    acceptor = threading.Thread(target=accept_one, daemon=True)
    acceptor.start()
    monkeypatch.setattr(g1, "_RAW_TIMEOUT", 0.2)
    try:
        with pytest.raises(pytest.fail.Exception) as error:
            g1._raw_response(port, b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        message = str(error.value)
        assert "等待响应超时" in message and "已收到 0 字节" in message
    finally:
        for conn in held:
            conn.close()
        listener.close()
        acceptor.join(timeout=5)


def test_raw_response_fails_loudly_when_connect_refused(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-8：连接失败走显式 fail；打桩 create_connection，不建真 socket 干等。"""
    import test_review6_g1 as g1

    connect_calls: list[tuple[str, int]] = []

    def refuse(address, timeout=None):  # noqa: ANN001, ANN202
        connect_calls.append((address[0], address[1]))
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(g1.socket, "create_connection", refuse)
    started = time.monotonic()
    with pytest.raises(pytest.fail.Exception) as error:
        g1._raw_response(9, b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
    elapsed = time.monotonic() - started
    message = str(error.value)
    assert "连接/发送请求失败" in message
    assert "ConnectionRefusedError" in message
    assert connect_calls == [("127.0.0.1", 9)]
    assert elapsed < 0.5, f"连接被拒应立即失败，不应等系统回环超时（耗时 {elapsed:.2f}s）"
