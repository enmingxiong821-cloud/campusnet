"""review7 G4_storage_stealth 回归测试：storage/bundle/capture/credentials/dot1x/stealth/logging_setup/logout。"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import stat
import subprocess
import sys
import time
import zipfile
from datetime import date
from pathlib import Path

import pytest
from campusnet import bundle, capture, credentials, dot1x, logging_setup, logout, stealth
from campusnet import cli as cli_mod
from campusnet import storage as storage_mod
from campusnet.storage import Account, Store


def _zip_entries(path: Path) -> dict[str, str]:
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name).decode("utf-8") for name in archive.namelist()}


def _write_log(name: str, text: str) -> Path:
    target = logging_setup.log_dir()
    target.mkdir(parents=True, exist_ok=True)
    path = target / name
    path.write_text(text, encoding="utf-8")
    return path


# ---------- security-surface-2：改名/换学号记 tombstone 并匿名化历史事件 ----------


def test_ss2_rename_anonymizes_events_and_bundle_logs(tmp_path: Path) -> None:  # noqa: ANN001
    store = Store(tmp_path / "data.db")
    aid = store.add_account(
        Account(
            name="张三2023",
            username="20231234567",
            portal_url="http://10.0.0.1/eportal/portal/login",
        )
    )
    store.add_event("张三2023: 登录失败 20231234567", account_id=aid)
    _write_log("campusnet-2026-12-30.log", "探活 张三2023 (20231234567) 失败\n")

    loaded = store.get_account(aid)
    assert loaded is not None
    loaded.name = "新名字"
    loaded.username = "newuser"
    assert store.update_account(aid, loaded) is True

    aliases = store.deleted_account_aliases()
    assert "张三2023" in aliases and "20231234567" in aliases

    messages = " ".join(str(item.get("message") or "") for item in store.list_events())
    assert "张三2023" not in messages
    assert "20231234567" not in messages

    out = tmp_path / "bundle.zip"
    bundle.build_bundle(out, store=store, log_files=1)
    entries = _zip_entries(out)
    events_json = entries["events.json"]
    logs_text = entries["logs/campusnet-2026-12-30.log"]
    assert "张三2023" not in events_json and "20231234567" not in events_json
    assert "张三2023" not in logs_text and "20231234567" not in logs_text


# ---------- security-surface-3：name_map 在 list_events 抛错/无 store 时仍生效 ----------


class _MaskStubStore:
    """list_events 一定抛错、其余可用的 stub（复现排查包在库异常时的路径）。"""

    db_path = None

    def __init__(self, accounts: list[Account], aliases: list[str]) -> None:
        self._accounts = accounts
        self._aliases = aliases

    def list_accounts(self) -> list[Account]:
        return list(self._accounts)

    def list_events(self, limit: int = 200) -> list[dict]:
        raise RuntimeError("db locked")

    def deleted_account_aliases(self) -> list[str]:
        return list(self._aliases)

    def all_settings(self) -> dict:
        return {}


def test_ss3_bundle_masks_logs_when_list_events_fails(tmp_path: Path) -> None:  # noqa: ANN001
    _write_log("campusnet-2026-12-30.log", "探活 张三2023 (20231234567) 失败\n")
    stub = _MaskStubStore(
        [Account(name="张三2023", username="20231234567")],
        ["张三2023", "20231234567"],
    )
    out = tmp_path / "bundle.zip"
    bundle.build_bundle(out, store=stub, log_files=1)
    entries = _zip_entries(out)
    assert "db locked" in entries["events.json"]
    logs_text = entries["logs/campusnet-2026-12-30.log"]
    assert "张三2023" not in logs_text
    assert "20231234567" not in logs_text


def test_ss3_bundle_masks_logs_by_tombstone_when_accounts_fail(tmp_path: Path) -> None:  # noqa: ANN001
    _write_log("campusnet-2026-12-30.log", "探活 张三2023 (20231234567) 失败\n")

    class AccountsFailStore(_MaskStubStore):
        def list_accounts(self) -> list[Account]:
            raise RuntimeError("accounts broken")

    stub = AccountsFailStore([], ["张三2023", "20231234567"])
    out = tmp_path / "bundle.zip"
    bundle.build_bundle(out, store=stub, log_files=1)
    logs_text = _zip_entries(out)["logs/campusnet-2026-12-30.log"]
    assert "张三2023" not in logs_text
    assert "20231234567" not in logs_text


def test_ss3_bundle_store_none_reads_default_db_for_masking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    db = tmp_path / "default.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    store = Store(db)
    aid = store.add_account(
        Account(name="张三2023", username="20231234567", portal_url="http://10.0.0.1/login")
    )
    store.delete_account(aid)
    _write_log("campusnet-2026-12-30.log", "探活 张三2023 (20231234567) 失败\n")

    out = tmp_path / "bundle.zip"
    bundle.build_bundle(out, store=None, log_files=1)
    logs_text = _zip_entries(out)["logs/campusnet-2026-12-30.log"]
    assert "张三2023" not in logs_text
    assert "20231234567" not in logs_text


# ---------- security-surface-4：成功路径也消费临时 EAP XML 未清理警告 ----------


def _warning_message(filename: str) -> str:
    return (
        f"{dot1x.TEMP_XML_WARNING_MARK}，请手工删除："
        f"C:\\Temp\\campusnet_dot1x_x\\{filename}"
    )


def test_ss4_connect_lan_success_keeps_and_logs_temp_xml_warning(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:  # noqa: ANN001
    warning = _warning_message("eapuserdata.xml")
    monkeypatch.setattr(
        dot1x,
        "add_lan_profile",
        lambda interface, profile_name="campusnet", stop=None: (True, f"确定。 | {warning}"),
    )
    monkeypatch.setattr(
        dot1x,
        "reconnect_lan",
        lambda interface="", stop=None: (True, "已触发"),
    )
    caplog.set_level(logging.WARNING, logger="campusnet.dot1x")

    ok, message = dot1x.connect_lan("以太网", username="")

    assert ok is True
    assert dot1x.TEMP_XML_WARNING_MARK in message
    assert "eapuserdata.xml" in message
    assert any("eapuserdata.xml" in record.getMessage() for record in caplog.records)


def test_ss4_connect_wlan_success_keeps_and_logs_temp_xml_warning(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:  # noqa: ANN001
    warning = _warning_message("wlanprofile.xml")
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(dot1x, "wlan_profile_xml", lambda *a, **k: "<WLANProfile/>")
    monkeypatch.setattr(
        dot1x, "_run_with_temp_xml", lambda *a, **k: (True, f"已添加 | {warning}")
    )
    monkeypatch.setattr(dot1x, "_run_netsh", lambda *a, **k: (True, "已连接"))
    caplog.set_level(logging.WARNING, logger="campusnet.dot1x")

    ok, message = dot1x.connect_wlan("CampusWiFi", username="")

    assert ok is True
    assert dot1x.TEMP_XML_WARNING_MARK in message
    assert "wlanprofile.xml" in message
    assert any("wlanprofile.xml" in record.getMessage() for record in caplog.records)


def test_ss4_clean_message_is_not_logged(caplog: pytest.LogCaptureFixture) -> None:  # noqa: ANN001
    caplog.set_level(logging.WARNING, logger="campusnet.dot1x")
    assert dot1x._log_temp_xml_warning("全部成功") is False
    assert dot1x._temp_xml_warning_parts("全部成功") == []
    assert not caplog.records


# ---------- security-surface-5：敏感键下的 dict/list 子树整体打码 ----------


def test_ss5_capture_scrubs_nested_sensitive_containers() -> None:
    text = (
        "curl 'http://10.0.0.1/login' -H 'Content-Type: application/json' "
        "--data '{\"username\":\"alice\",\"pass\":\"pw123\","
        "\"auth\":{\"value\":\"SECRETVALUE\"},"
        "\"session\":[{\"data\":\"SECRETLIST\"}]}'"
    )
    draft = capture.build_capture(text, username="alice", password="pw123")
    body = draft.capture.get("body") or json.dumps(draft.capture.get("json"), ensure_ascii=False)
    assert "SECRETVALUE" not in body
    assert "SECRETLIST" not in body
    parsed = json.loads(body)
    assert parsed["auth"]["value"] == "***"
    assert parsed["session"][0]["data"] == "***"


def test_ss5_scrub_mapping_masks_sensitive_subtree_but_keeps_placeholders() -> None:
    masked: list[str] = []
    value = {
        "auth": {"value": "SECRET", "nested": [{"data": 123}]},
        "session": [{"data": "[[PW]]", "empty": "", "none": None}],
        "plain": "keep",
    }
    out = capture._scrub_mapping(value, [], masked, "")
    assert out["auth"] == {"value": "***", "nested": [{"data": "***"}]}
    assert out["session"] == [{"data": "[[PW]]", "empty": "", "none": None}]
    assert out["plain"] == "keep"
    assert "auth" in masked


# ---------- security-surface-6：非 UTF-8 凭据导出文件给可读错误 ----------


def test_ss6_read_export_non_utf8_raises_credential_file_error(tmp_path: Path) -> None:
    path = tmp_path / "gbk.json"
    path.write_bytes('{"kind":"campusnet-credentials","x":"中文"}'.encode("gbk"))
    with pytest.raises(credentials.CredentialFileError) as excinfo:
        credentials.read_export(path)
    assert isinstance(excinfo.value, credentials.ExportError)
    assert "UTF-8" in str(excinfo.value)


def test_ss6_cli_cred_import_non_utf8_no_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:  # noqa: ANN001
    path = tmp_path / "gbk.json"
    path.write_bytes('{"kind":"campusnet-credentials","x":"中文"}'.encode("gbk"))
    code = cli_mod.main(["cred", "import", "--file", str(path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "导入失败" in captured.err and "UTF-8" in captured.err
    assert "Traceback" not in captured.err


# ---------- security-surface-7：只读过期截图先清只读位重试，仍失败写告警 ----------


def _make_expired_screenshot(tmp_path: Path) -> Path:
    shot = tmp_path / "browser-fail-20200101-000000.png"
    shot.write_bytes(b"\x89PNG" + b"secret-page" * 20)
    old_ts = time.time() - 30 * 86400
    os.utime(shot, (old_ts, old_ts))
    return shot


def test_ss7_prune_screenshots_retries_after_make_writable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    shot = _make_expired_screenshot(tmp_path)
    real_wipe = stealth.wipe_file
    real_make_writable = stealth.make_writable
    calls: list[str] = []
    made_writable: list[str] = []

    def fake_wipe(path):  # noqa: ANN001, ANN202
        calls.append(str(path))
        if len(calls) == 1:
            return False
        return real_wipe(path)

    def fake_make_writable(path):  # noqa: ANN001, ANN202
        made_writable.append(str(path))
        real_make_writable(path)

    monkeypatch.setattr(stealth, "wipe_file", fake_wipe)
    monkeypatch.setattr(stealth, "make_writable", fake_make_writable)

    removed = logging_setup._DailySink(tmp_path, 7)._prune_screenshots(date.today())

    assert removed == [shot]
    assert not shot.exists()
    assert len(calls) == 2
    assert made_writable and made_writable[0] == str(shot)


def test_ss7_prune_screenshots_logs_warning_when_still_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:  # noqa: ANN001
    shot = _make_expired_screenshot(tmp_path)
    made_writable: list[str] = []
    monkeypatch.setattr(stealth, "wipe_file", lambda path: False)
    monkeypatch.setattr(
        stealth, "make_writable", lambda path: made_writable.append(str(path))
    )
    caplog.set_level(logging.WARNING, logger="campusnet.logging_setup")

    removed = logging_setup._DailySink(tmp_path, 7)._prune_screenshots(date.today())

    assert removed == []
    assert shot.exists()
    assert made_writable == [str(shot)]
    assert any(shot.name in record.getMessage() for record in caplog.records)


def test_ss7_dot1x_make_writable_delegates_to_stealth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    called: list[Path] = []
    monkeypatch.setattr(stealth, "make_writable", lambda path: called.append(Path(path)))
    target = tmp_path / "eapuserdata.xml"
    dot1x._make_writable(target)
    assert called == [target]


# ---------- storage-config-1：备份两阶段落盘，坏源不毁旧备份 ----------


def test_sc1_backup_failure_keeps_existing_good_backup(tmp_path: Path) -> None:
    live = tmp_path / "live.db"
    store = Store(live)
    store.add_event("hello")
    out = tmp_path / "backup.db"
    storage_mod.backup_database(out, source=live)
    good = out.read_bytes()
    assert len(good) > 0

    bad = tmp_path / "bad.db"
    bad.write_bytes(b"this is not a sqlite database" * 64)
    with pytest.raises((ValueError, sqlite3.DatabaseError)):
        storage_mod.backup_database(out, source=bad)

    assert out.read_bytes() == good
    assert [p for p in tmp_path.glob(".*.tmp")] == []


def test_sc1_backup_rejects_empty_sqlite_source(tmp_path: Path) -> None:
    empty = tmp_path / "empty.db"
    sqlite3.connect(empty).close()
    out = tmp_path / "empty-backup.db"
    with pytest.raises(ValueError):
        storage_mod.backup_database(out, source=empty)
    assert not out.exists()
    assert [p for p in tmp_path.glob(".*.tmp")] == []


def _make_campusnet_like_db(path: Path, *, version: int, tables: tuple[str, ...]) -> None:
    conn = sqlite3.connect(path)
    try:
        for name in tables:
            conn.execute(f"CREATE TABLE {name} (id INTEGER PRIMARY KEY)")
        conn.execute(f"PRAGMA user_version = {version}")
        conn.commit()
    finally:
        conn.close()


def test_sc1_backup_rejects_newer_schema_version_and_keeps_old_target(
    tmp_path: Path,
) -> None:
    """审查 review8 tests-quality-3：结构版本高于当前支持的源库拒绝备份，旧备份不被改。"""
    newer = tmp_path / "newer.db"
    _make_campusnet_like_db(
        newer,
        version=storage_mod.SCHEMA_VERSION + 1,
        tables=("accounts", "settings", "events"),
    )
    out = tmp_path / "backup.db"
    out.write_bytes(b"OLD-GOOD-BACKUP")

    with pytest.raises(ValueError, match="高于当前支持的"):
        storage_mod.backup_database(out, source=newer)

    assert out.read_bytes() == b"OLD-GOOD-BACKUP"
    assert [p for p in tmp_path.glob(".*.tmp")] == []


def test_sc1_backup_rejects_missing_required_tables(tmp_path: Path) -> None:
    """审查 review8 tests-quality-3：缺 settings/events 的无关库不得产出「成功」备份。"""
    live = tmp_path / "live.db"
    Store(live).add_event("hello")
    partial = tmp_path / "partial.db"
    _make_campusnet_like_db(partial, version=1, tables=("accounts",))
    out = tmp_path / "backup.db"
    out.write_bytes(b"OLD-GOOD-BACKUP")

    with pytest.raises(ValueError, match="缺少表") as excinfo:
        storage_mod.backup_database(out, source=partial)

    message = str(excinfo.value)
    assert "settings" in message and "events" in message
    assert out.read_bytes() == b"OLD-GOOD-BACKUP"
    assert [p for p in tmp_path.glob(".*.tmp")] == []


@pytest.mark.parametrize(
    ("attr", "message"),
    [
        ("_read_user_version", "读不出结构版本"),
        ("_sqlite_tables", "无法读取表结构"),
    ],
)
def test_sc1_backup_rejects_unreadable_source_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, attr: str, message: str
) -> None:  # noqa: ANN001
    """审查 review8 tests-quality-3：结构版本/表结构读不出时拒绝备份且不动目标。"""
    live = tmp_path / "live.db"
    Store(live).add_event("hello")
    out = tmp_path / "backup.db"
    out.write_bytes(b"OLD-GOOD-BACKUP")
    monkeypatch.setattr(storage_mod, attr, lambda _path: None)

    with pytest.raises(ValueError, match=message):
        storage_mod.backup_database(out, source=live)

    assert out.read_bytes() == b"OLD-GOOD-BACKUP"
    assert [p for p in tmp_path.glob(".*.tmp")] == []


def test_sc1_backup_tmp_create_oserror_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 review8 tests-quality-3：临时文件建不出来时抛 OSError 且不写目标。"""
    live = tmp_path / "live.db"
    Store(live).add_event("hello")
    out = tmp_path / "backup.db"

    real_open = os.open

    def deny(path, flags, mode=0o777, **kwargs):  # noqa: ANN001, ANN202
        # POSIX 的 shutil.rmtree 清理临时快照目录时会带 dir_fd 关键字调 os.open（review10
        # storage-config-1 的 _temp_copy_connection，顶层 rmtree 也会显式传 dir_fd=None）；
        # 这类调用放行给真 os.open，只拦不带 dir_fd 的备份临时名创建。
        if "dir_fd" in kwargs:
            return real_open(path, flags, mode, **kwargs)
        raise PermissionError("拒绝写入")

    monkeypatch.setattr(storage_mod.os, "open", deny)

    with pytest.raises(OSError, match="无法创建备份临时文件"):
        storage_mod.backup_database(out, source=live)

    assert not out.exists()
    assert [p for p in tmp_path.glob(".*.tmp")] == []


def test_sc1_backup_tmp_name_exhaustion_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 review8 tests-quality-3：连续 8 次临时名重名时抛 RuntimeError。"""
    live = tmp_path / "live.db"
    Store(live).add_event("hello")
    out = tmp_path / "backup.db"

    real_open = os.open

    def always_exists(path, flags, mode=0o777, **kwargs):  # noqa: ANN001, ANN202
        # 同上：POSIX 的 shutil.rmtree 带 dir_fd 关键字调 os.open 时放行，只拦备份临时名。
        if "dir_fd" in kwargs:
            return real_open(path, flags, mode, **kwargs)
        raise FileExistsError("已存在")

    monkeypatch.setattr(storage_mod.os, "open", always_exists)

    with pytest.raises(RuntimeError, match="连续重名"):
        storage_mod.backup_database(out, source=live)

    assert not out.exists()
    assert [p for p in tmp_path.glob(".*.tmp")] == []


def test_sc1_backup_tmp_verification_failure_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 review8 tests-quality-3：临时备份校验失败时抛 ValueError 且清掉 tmp。"""
    live = tmp_path / "live.db"
    Store(live).add_event("hello")
    out = tmp_path / "backup.db"

    def fake_check(path):  # noqa: ANN001, ANN202
        if Path(path) == live:
            return True, "ok"
        return False, "复制结果损坏"

    monkeypatch.setattr(storage_mod, "integrity_check", fake_check)

    with pytest.raises(ValueError, match="备份结果校验失败"):
        storage_mod.backup_database(out, source=live)

    assert not out.exists()
    assert list(tmp_path.glob(f".{out.name}.backup.*.tmp")) == []


def test_sc1_backup_cleanup_unlink_oserror_is_swallowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 review8 tests-quality-3：清理临时文件时 unlink 失败也要吞掉原异常仍报出。"""

    live = tmp_path / "live.db"
    Store(live).add_event("hello")
    out = tmp_path / "backup.db"

    def fake_check(path):  # noqa: ANN001, ANN202
        if Path(path) == live:
            return True, "ok"
        return False, "复制结果损坏"

    monkeypatch.setattr(storage_mod, "integrity_check", fake_check)
    orig_unlink = Path.unlink

    def deny_unlink(self, *a, **k):  # noqa: ANN001, ANN002, ANN003
        if ".backup." in self.name and self.name.endswith(".tmp"):
            raise OSError("unlink denied")
        return orig_unlink(self, *a, **k)

    monkeypatch.setattr(Path, "unlink", deny_unlink)

    with pytest.raises(ValueError, match="备份结果校验失败"):
        storage_mod.backup_database(out, source=live)

    assert list(tmp_path.glob(f".{out.name}.backup.*.tmp")), "unlink 被拒时 tmp 应仍在"


# ---------- storage-config-3：暂停表跨进程并发不丢条目 ----------


def test_sc3_set_pause_cross_process_no_lost_updates(tmp_path: Path) -> None:  # noqa: ANN001
    db = tmp_path / "data.db"
    store = Store(db)
    script = (
        "import sys\n"
        "from campusnet import logout\n"
        "from campusnet.storage import Store\n"
        "store = Store(sys.argv[1])\n"
        "start = int(sys.argv[2]); count = int(sys.argv[3])\n"
        "for i in range(start, start + count):\n"
        "    assert logout.set_pause(store, i, 600) > 0\n"
    )
    env = os.environ.copy()
    backend = str(Path(__file__).resolve().parents[1])
    env["PYTHONPATH"] = backend + os.pathsep + env.get("PYTHONPATH", "")
    env.setdefault("PYTHONIOENCODING", "utf-8")
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(db), str(1 + k * 30), "25"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        for k in range(4)
    ]
    try:
        for proc in procs:
            _, err = proc.communicate(timeout=120)
            assert proc.returncode == 0, err
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()

    expected = {str(1 + k * 30 + j) for k in range(4) for j in range(25)}
    pauses = logout._read_pauses(store)
    assert expected <= set(pauses)
    assert logout.paused_until(store, 1) > time.time()


def test_sc3_pause_guard_reentrant(tmp_path: Path) -> None:  # noqa: ANN001
    store = Store(tmp_path / "data.db")
    with logout._pause_guard(store):
        with logout._pause_guard(store):
            assert logout.set_pause(store, 7, 60) > 0
    assert logout.paused_until(store, 7) > time.time()


# ---------- storage-config-6：pre-restore 备份先以 0600 O_EXCL 预建 ----------


def test_sc6_pre_restore_backup_precreates_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    dst = tmp_path / "data.db"
    Store(dst).add_event("hi")
    real_open = os.open
    calls: list[tuple[str, int, int]] = []

    def spy_open(path, flags, mode=0o777, *args, **kwargs):  # noqa: ANN001, ANN202
        calls.append((str(path), flags, mode))
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(os, "open", spy_open)
    backup = storage_mod._pre_restore_backup(dst)
    monkeypatch.undo()

    assert backup is not None and backup.exists()
    pre_calls = [(path, flags, mode) for path, flags, mode in calls if ".pre-restore-" in path]
    assert pre_calls, "应当用 os.open 预建 .pre-restore 备份"
    assert any(
        (flags & os.O_EXCL) and (flags & os.O_CREAT) and mode == 0o600
        for _path, flags, mode in pre_calls
    )
    conn = sqlite3.connect(backup)
    try:
        assert conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    finally:
        conn.close()
    if os.name == "posix":
        assert stat.S_IMODE(backup.stat().st_mode) == 0o600


# ---------- storage-config-7：非 WAL 写事务提交前收紧 -journal 权限 ----------


class _FakePosixOs:
    """把 storage.os 换成「像 POSIX」的代理，记录对 -journal 的 chmod。"""

    name = "posix"

    def __init__(self, real: object) -> None:
        self._real = real
        self.journal_calls: list[tuple[str, int, bool | None]] = []
        self.conn: sqlite3.Connection | None = None

    def __getattr__(self, item: str):  # noqa: ANN202
        return getattr(self._real, item)

    def chmod(self, path, mode):  # noqa: ANN001, ANN202
        text = str(path)
        if text.endswith("-journal"):
            in_tx = self.conn.in_transaction if self.conn is not None else None
            self.journal_calls.append((text, mode, in_tx))
        return self._real.chmod(path, mode)


def test_sc7_restrict_journal_during_write_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    store = Store(tmp_path / "data.db")
    conn = sqlite3.connect(store.db_path)
    try:
        mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
        assert str(mode).lower() == "delete"
    finally:
        conn.close()

    fake_os = _FakePosixOs(os)
    monkeypatch.setattr(storage_mod, "os", fake_os)
    journal = Path(f"{store.db_path}-journal")

    with store._connection() as db_conn:
        fake_os.conn = db_conn
        db_conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("test.key", json.dumps("v")),
        )
        assert db_conn.in_transaction is True
        assert journal.exists()
        # POSIX 上 SQLite 建的 -journal 会沿用库文件已收紧的 0600（本就不用再 chmod），
        # 这里显式放大到 0644 模拟 umask 建出的现场，让提交前收紧把它收回来——
        # 否则 Linux CI 上 journal_calls 为空。Windows 上 chmod 只动只读位，无副作用。
        os.chmod(journal, 0o644)

    journal_calls = fake_os.journal_calls
    assert journal_calls, "写事务提交前应收紧 -journal 权限"
    assert any(mode == 0o600 and in_tx is True for _path, mode, in_tx in journal_calls)
    assert not journal.exists()
