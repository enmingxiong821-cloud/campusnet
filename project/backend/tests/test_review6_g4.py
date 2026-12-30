"""review6 G4_storage_stealth 回归测试：storage/crypto/stealth/capture/credentials/dot1x/bundle/doctor。"""

from __future__ import annotations

import base64
import json
import os
import shutil
import sqlite3
import stat
import time
import zipfile
from pathlib import Path

import pytest
from campusnet import bundle, capture, crypto, dot1x, stealth
from campusnet import credentials as cred_mod
from campusnet import doctor as doctor_mod
from campusnet import storage as storage_mod
from campusnet.storage import Account, Store

FAST = 1000


def _envelope(records: list[dict]) -> dict:
    data = json.dumps(
        {"kind": cred_mod.KIND, "accounts": records}, ensure_ascii=False
    ).encode("utf-8")
    return crypto.encrypt_blob(data, "pw", iterations=FAST)


def _zip_entries(path: str) -> dict[str, str]:
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name).decode("utf-8") for name in archive.namelist()}


# ------ security-surface-1 ------


def test_ss1_escaped_quotes_mask_whole_value() -> None:
    """security-surface-1：带转义引号的敏感值整段打码，引号后的尾巴不残留。"""
    mask = stealth._MASK
    out, changed = stealth.scrub_kv('{"passwd":"a\\"b"}')
    assert changed is True
    assert out == '{"passwd":"' + mask + '"}'
    assert 'b"' not in out

    out, changed = stealth.scrub_kv("{'passwd': 'it\\'s'}")
    assert changed is True
    assert out == "{'passwd': '" + mask + "'}"
    assert "s'" not in out

    # 跨行未闭合引号值：遮到行尾，不吞下一行
    out = stealth.redact('token: "line1-secret\nnext line ok')
    assert "line1-secret" not in out
    assert out.splitlines()[1] == "next line ok"
    assert mask in out.splitlines()[0]

    # 同行闭合引号仍完整遮到闭合引号，后面正常内容保留
    out = stealth.redact('token: "line1-secret" tail')
    assert "line1-secret" not in out
    assert out.endswith('" tail')


def test_ss1_storage_add_event_masks_escaped_token(store: Store) -> None:
    store.add_event('resp {"passwd":"a\\"b"}')
    message = store.list_events(limit=1)[0]["message"]
    assert "a\\\"b" not in message
    assert 'b"' not in message
    assert stealth._MASK in message


# ------ security-surface-2 / 3 ------


def test_ss2_redact_masks_url_userinfo_and_capture_helpers() -> None:
    """security-surface-2：stealth.redact 给 URL userinfo 打码；capture 回显地址去 userinfo/query。"""
    secret = "s3cr@t"
    out = stealth.redact(f"http://alice:{secret}@10.0.0.5/x?ticket=ST-9")
    assert secret not in out
    assert "ST-9" not in out
    assert out.startswith(f"http://alice:{stealth._MASK}@10.0.0.5/x")
    # host:port 没有 @ 不受影响
    assert stealth.redact("http://10.0.0.5:8080/x") == "http://10.0.0.5:8080/x"

    url = "http://alice:s3cr@t@10.0.0.5/portal/login?ticket=ST-9&x=1#frag"
    assert capture.strip_url_userinfo(url) == "http://10.0.0.5/portal/login?ticket=ST-9&x=1#frag"
    assert capture.display_url(url) == "http://10.0.0.5/portal/login"
    assert capture.display_url("http://10.0.0.5:8080/p?x=1") == "http://10.0.0.5:8080/p"


def test_ss3_redirect_hint_params_and_session_ids_are_masked() -> None:
    """security-surface-3：userip/mac/wlanacname/PHPSESSID 等查询参数也进敏感词表。"""
    cases = (
        (
            "探活失败 redirected - HTTP 302 -> "
            "http://10.0.0.1/srun_portal_pc?ac_id=8&userip=10.1.2.3&wlanacname=AC-1",
            ("10.1.2.3", "AC-1"),
        ),
        (
            "HTTP 302 -> http://10.0.0.1/drcom/login?user_ip=10.1.2.3"
            "&wlan_user_mac=AABBCCDDEEFF&ac_id=12",
            ("10.1.2.3", "AABBCCDDEEFF"),
        ),
        (
            "HTTP 302 -> http://10.0.0.1/login?mac=AABBCCDDEEFF&userip=10.1.2.3",
            ("AABBCCDDEEFF", "10.1.2.3"),
        ),
        ("GET /login?PHPSESSID=abc123 HTTP/1.1", ("abc123",)),
    )
    for text, leaked in cases:
        out = stealth.redact(text)
        for item in leaked:
            assert item not in out, text
        assert stealth._MASK in out
    out = stealth.redact("http://10.0.0.1/login?ac_id=8&keep=1")
    assert "ac_id=8" in out and "keep=1" in out


# ------ security-surface-4 / 5 ------


def test_ss4_scrub_mapping_masks_numeric_sensitive_values() -> None:
    """security-surface-4：JSON 数字 token/sessionId 同样打码，不再原样随模板落库。"""
    payload = {
        "user": "alice",
        "password": "pw123",
        "token": 123456,
        "nested": {"sessionId": 55566777},
        "note": "ok",
    }
    curl = (
        "curl 'http://10.0.0.1/login' -H 'Content-Type: application/json' "
        "--data '" + json.dumps(payload) + "'"
    )
    draft = capture.build_capture(curl, username="alice", password="pw123")
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "123456" not in blob
    assert "55566777" not in blob
    body = draft.capture.get("body")
    assert isinstance(body, str)
    parsed = json.loads(body)
    assert parsed["token"] == "***" and parsed["nested"]["sessionId"] == "***"
    assert parsed["note"] == "ok"
    assert any("token" in note and "sessionId" in note for note in draft.notes)

    masked: list[str] = []
    out = capture._scrub_mapping(
        {"token": 42, "sessionId": True, "note": "ok", "password": capture.PH_PW},
        [],
        masked,
    )
    assert out["token"] == "***" and out["sessionId"] == "***"
    assert out["note"] == "ok" and out["password"] == capture.PH_PW
    assert masked == ["token", "sessionId"]


def test_ss5_import_null_fields_never_become_none_literal(tmp_path) -> None:
    """security-surface-5：导入的 JSON null 与缺省同义，不再 str() 成 "None" 覆盖账号。"""
    store = Store(tmp_path / "target.db")
    store.add_account(
        Account(
            name="a",
            portal_url="http://10.0.0.1/x",
            username="",
            password="oldpw",
        )
    )
    envelope = _envelope(
        [
            {
                "name": "a",
                "portal_url": "http://10.0.0.1/x",
                "probe_url": None,
                "username": None,
                "password": None,
                "username_field": None,
                "password_field": None,
                "password_mode": None,
                "login_mode": None,
                "interface": None,
                "submit_button": None,
                "max_retries": 3,
                "enabled": None,
            }
        ]
    )
    report = cred_mod.import_accounts(store, envelope, "pw")
    assert (report.created, report.updated, report.skipped) == (0, 1, 0)
    saved = store.list_accounts()[0]
    assert saved.username == ""
    assert getattr(saved, "password") == ""
    assert saved.username_field == ""
    assert getattr(saved, "password_field") == ""
    assert getattr(saved, "password_mode") == "plain"
    assert saved.login_mode == "http"
    assert saved.submit_button == "" and saved.interface == ""
    assert saved.enabled is True

    account, reason = cred_mod._account_from_record(
        {"name": "b", "portal_url": "http://10.0.0.1/x", "password": 12345}
    )
    assert account is None and "必须是字符串" in reason


# ------ security-surface-7 ------


def test_ss7_dot1x_readonly_temp_xml_is_zeroed_and_removed(monkeypatch, tmp_path) -> None:
    """security-surface-7：临时 XML 只读时先清只读位重试，目录清空且无告警。"""
    monkeypatch.setattr(dot1x.tempfile, "gettempdir", lambda: str(tmp_path))

    def fake_netsh(args, timeout=15.0):  # noqa: ANN001, ANN201
        os.chmod(Path(args[-1]), stat.S_IREAD)
        return True, "确定。"

    monkeypatch.setattr(dot1x, "_run_netsh", fake_netsh)
    ok, message = dot1x._run_with_temp_xml(
        "<EapHostUserCredentials>pw</EapHostUserCredentials>",
        "eapuserdata.xml",
        lambda path: ["netsh", "lan", "x", path],
        timeout=1,
    )
    assert ok is True and "警告" not in message
    assert list(tmp_path.glob("campusnet_dot1x_*")) == []


def test_ss7_dot1x_warns_when_temp_xml_stays_locked(monkeypatch, tmp_path) -> None:
    """security-surface-7：文件被占用清不掉时，返回消息必须带未清理路径告警。"""
    monkeypatch.setattr(dot1x.tempfile, "gettempdir", lambda: str(tmp_path))
    held: dict[str, object] = {}

    def fake_netsh(args, timeout=15.0):  # noqa: ANN001, ANN201
        target = Path(args[-1])
        held["handle"] = open(target, "rb")  # noqa: SIM115 - 测试结束手动关闭
        os.chmod(target, stat.S_IREAD)
        return True, "确定。"

    monkeypatch.setattr(dot1x, "_run_netsh", fake_netsh)
    try:
        ok, message = dot1x._run_with_temp_xml(
            "<EapHostUserCredentials>pw</EapHostUserCredentials>",
            "eapuserdata.xml",
            lambda path: ["netsh", "lan", "x", path],
            timeout=1,
        )
    finally:
        handle = held.get("handle")
        if handle is not None:
            handle.close()  # type: ignore[union-attr]
    assert ok is True
    assert "警告" in message and "campusnet_dot1x_" in message
    for entry in tmp_path.glob("campusnet_dot1x_*"):
        for item in entry.rglob("*"):
            try:
                os.chmod(item, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
        shutil.rmtree(entry, ignore_errors=True)


def test_ss7_dot1x_sweeps_stale_temp_dirs(monkeypatch, tmp_path) -> None:
    """security-surface-7：入口按 mtime 清理超过 1 天的 campusnet_dot1x_* 残留目录。"""
    monkeypatch.setattr(dot1x.tempfile, "gettempdir", lambda: str(tmp_path))
    stale = tmp_path / "campusnet_dot1x_stale"
    stale.mkdir()
    (stale / "eapuserdata.xml").write_text("pw", encoding="utf-8")
    old = time.time() - 2 * 86400
    os.utime(stale, (old, old))
    fresh = tmp_path / "campusnet_dot1x_fresh"
    fresh.mkdir()
    monkeypatch.setattr(dot1x, "_run_netsh", lambda args, timeout=15.0: (True, "ok"))

    ok, message = dot1x._run_with_temp_xml(
        "<x/>", "x.xml", lambda path: ["netsh", "lan", "x", path], timeout=1
    )
    assert ok is True and message == "ok"
    assert not stale.exists()
    assert fresh.exists()


# ------ security-surface-9 / 10 ------


def test_ss9_bundle_log_tail_masks_deleted_account_aliases(store: Store, tmp_path, monkeypatch) -> None:
    """security-surface-9：删号后历史日志尾部经 tombstone 打码，旧姓名/学号不进排查包。"""
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(logs))
    account_id = store.add_account(
        Account(
            name="张三2023",
            portal_url="http://10.0.0.1/",
            username="20231234567",
            password="pw",
        )
    )
    (logs / "campusnet-2026-12-30.log").write_text(
        "探活 张三2023 (20231234567) 失败\n", encoding="utf-8"
    )

    assert store.delete_account(account_id) is True
    aliases = store.deleted_account_aliases()
    assert "张三2023" in aliases and "20231234567" in aliases
    settings = store.all_settings()
    assert "internal.deleted_account_aliases" not in settings
    assert "张三2023" not in json.dumps(settings, ensure_ascii=False)

    result = bundle.build_bundle(tmp_path / "stale-log.zip", store=store, lines=10)
    tail = _zip_entries(result["path"])["logs/campusnet-2026-12-30.log"]
    assert "张三2023" not in tail
    assert "20231234567" not in tail
    assert stealth.mask_name("张三2023") in tail
    assert stealth.mask_name("20231234567") in tail


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_ss10_bundle_zip_is_0600_on_posix(tmp_path) -> None:
    """security-surface-10：POSIX 上排查包 zip 收紧到 0600。"""
    result = bundle.build_bundle(tmp_path / "bundle.zip", lines=10)
    mode = stat.S_IMODE(Path(result["path"]).stat().st_mode)
    assert mode == 0o600


# ------ storage-config-1 / 3 / 4 / 5 / 11 ------


def test_sc1_restore_rejects_empty_and_foreign_and_keeps_pre_restore_copy(tmp_path) -> None:
    """storage-config-1：0 字节/无关 SQLite 库拒绝还原，替换前留 .pre-restore 备份。"""
    target = tmp_path / "data.db"
    store = Store(target)
    account_id = store.add_account(
        Account(name="宿舍", portal_url="http://10.0.0.1/", username="u", password="pw")
    )
    store.set_setting("interval", 15)

    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")
    with pytest.raises(ValueError):
        storage_mod.restore_database(empty, target=target)

    foreign = tmp_path / "foreign.db"
    conn = sqlite3.connect(foreign)
    conn.execute("CREATE TABLE foo(x)")
    conn.execute("PRAGMA user_version = 9")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="campusnet"):
        storage_mod.restore_database(foreign, target=target)

    # 拒绝后现库原样
    check = Store(target)
    assert check.get_setting("interval") == 15
    assert [item.id for item in check.list_accounts()] == [account_id]

    backup = storage_mod.backup_database(tmp_path / "bk.db", source=target)
    store.set_setting("interval", 99)
    assert storage_mod.restore_database(backup, target=target) == target
    assert Store(target).get_setting("interval") == 15

    pre = list(tmp_path.glob("data.db.pre-restore-*.bak"))
    assert len(pre) == 1
    conn = sqlite3.connect(pre[0])
    try:
        row = conn.execute("SELECT value FROM settings WHERE key = 'interval'").fetchone()
    finally:
        conn.close()
    assert row is not None and json.loads(row[0]) == 99


def test_sc3_restore_aborts_when_old_wal_cannot_be_moved(tmp_path, monkeypatch) -> None:
    """storage-config-3：旧 -wal 改名移走失败时中止还原，不动现库。"""
    db = tmp_path / "data.db"
    store = Store(db)
    store.set_setting("interval", 15)
    backup = storage_mod.backup_database(tmp_path / "bk.db", source=db)
    store.set_setting("interval", 99)
    stale = Path(f"{db}-wal")
    stale.write_bytes(b"stale-wal-bytes")

    monkeypatch.setattr(storage_mod, "_pre_restore_backup", lambda path: None)
    real_replace = os.replace

    def guarded(src, dst, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN201
        if Path(src) == stale:
            raise PermissionError("locked")
        return real_replace(src, dst, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(storage_mod.os, "replace", guarded)
        with pytest.raises(OSError, match="还原数据库失败"):
            storage_mod.restore_database(backup, target=db)
    assert stale.exists()
    stale.unlink()
    assert Store(db).get_setting("interval") == 99


def test_sc3_restore_reports_leftover_sidecar_when_unlink_fails(tmp_path, monkeypatch) -> None:
    """storage-config-3：旧 WAL 已挪走不会被回放；删不掉时明确报错而不是静默。"""
    db = tmp_path / "data.db"
    store = Store(db)
    store.set_setting("interval", 15)
    backup = storage_mod.backup_database(tmp_path / "bk.db", source=db)
    store.set_setting("interval", 99)
    stale = Path(f"{db}-wal")
    stale.write_bytes(b"stale-wal-bytes")
    monkeypatch.setattr(storage_mod, "_pre_restore_backup", lambda path: None)

    original_unlink = Path.unlink

    def guarded_unlink(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN201
        if ".old-" in self.name:
            raise PermissionError("locked")
        return original_unlink(self, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "unlink", guarded_unlink)
        with pytest.raises(RuntimeError, match="手工删除"):
            storage_mod.restore_database(backup, target=db)
    leftovers = list(tmp_path.glob("data.db-wal.old-*"))
    assert len(leftovers) == 1
    assert not stale.exists()
    assert Store(db).get_setting("interval") == 15


def test_sc4_restore_keeps_uncheckpointed_wal_changes(tmp_path) -> None:
    """storage-config-4：带 -wal 的备份通过 backup API 还原，WAL 里的改动不丢。"""
    live = tmp_path / "live.db"
    Store(live)
    raw = sqlite3.connect(live)
    try:
        raw.execute("PRAGMA wal_autocheckpoint=0")
        raw.execute("INSERT INTO events (message) VALUES ('copy-wal-event')")
        raw.commit()
        both = tmp_path / "both.db"
        shutil.copyfile(live, both)
        for suffix in ("-wal", "-shm"):
            side = Path(f"{live}{suffix}")
            if side.exists():
                shutil.copyfile(side, Path(f"{both}{suffix}"))
    finally:
        raw.close()

    target = tmp_path / "target.db"
    Store(target)
    storage_mod.restore_database(both, target=target)
    messages = [row[0] for row in sqlite3.connect(target).execute("SELECT message FROM events")]
    assert "copy-wal-event" in messages


def test_sc5_backup_source_and_restore_target_expand_home(tmp_path, monkeypatch) -> None:
    """storage-config-5：backup source 与 restore target 的 ~ 路径都展开。"""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    db = tmp_path / "data.db"
    Store(db).set_setting("interval", 7)

    backup = storage_mod.backup_database(tmp_path / "bk.db", source="~/data.db")
    assert backup.exists()
    restored = storage_mod.restore_database(backup, target="~/restored.db")
    assert restored == tmp_path / "restored.db"
    assert restored.exists()
    assert Store(restored).get_setting("interval") == 7
    assert not (Path.cwd() / "~").exists()


def test_sc11_restore_uses_random_exclusive_temp_file(tmp_path, monkeypatch) -> None:
    """storage-config-11：还原临时名随机 + O_EXCL 且不 O_TRUNC，不用固定 .restore.tmp。"""
    db = tmp_path / "data.db"
    Store(db).set_setting("interval", 5)
    backup = storage_mod.backup_database(tmp_path / "bk.db", source=db)
    calls: list[tuple[str, int, int]] = []
    real_open = os.open

    def spy(path, flags, mode=0o777, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN201
        if ".restore." in str(path):
            calls.append((str(path), flags, mode))
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(storage_mod.os, "open", spy)
    storage_mod.restore_database(backup, target=db)

    restore_calls = [item for item in calls if item[0].endswith(".tmp")]
    assert restore_calls
    name, flags, mode = restore_calls[0]
    assert flags & os.O_EXCL
    assert not flags & os.O_TRUNC
    assert flags & os.O_CREAT
    assert mode == 0o600
    assert Path(name).name != "data.db.restore.tmp"
    assert not (tmp_path / "data.db.restore.tmp").exists()


# ------ storage-config-2 / 8 / 10 ------


def test_sc2_read_permission_error_never_renames_or_regenerates_key(tmp_path, monkeypatch) -> None:
    """storage-config-2：读密钥 OSError 直接抛 KeyPermissionError，不备份改名也不换新密钥。"""
    key_file = tmp_path / "obf.key"
    original = base64.urlsafe_b64encode(crypto.secrets.token_bytes(32)).decode("ascii")
    key_file.write_text(original, encoding="utf-8")
    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", str(key_file))
    real_read_text = Path.read_text

    def guarded(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN201
        if self == key_file:
            raise PermissionError("denied")
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", guarded)
    with pytest.raises(crypto.KeyPermissionError):
        crypto._local_key()
    with pytest.raises(crypto.KeyReadError):
        crypto._read_key_file(key_file)
    assert real_read_text(key_file, encoding="utf-8") == original
    assert list(tmp_path.glob("obf.key.corrupt-*.bak")) == []
    assert [item.name for item in tmp_path.iterdir()] == ["obf.key"]


def test_sc8_delete_account_clears_usage_samples_and_login_attempts(store: Store, account: Account) -> None:
    """storage-config-8：删号同步清除 usage_samples 与 login_attempts 的孤儿行。"""
    account_id = store.add_account(account)
    store.add_usage_sample(account_id, {"online": True, "sum_bytes": 123})
    store.record_login_attempt(account_id)
    assert store.list_usage_samples(account_id)
    assert store.count_login_attempts_today(account_id) == 1

    assert store.delete_account(account_id) is True
    assert store.list_usage_samples(account_id) == []
    assert store.latest_usage_sample(account_id) is None
    assert store.count_login_attempts_today(account_id) == 0
    assert store.prune_usage_samples(50) == 0


def test_sc10_doctor_keyfile_check_strips_blank_env(tmp_path, monkeypatch) -> None:
    """storage-config-10：CAMPUSNET_KEY_FILE 空白时 doctor 与 crypto 用同一个默认路径。"""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", "   ")

    expected = home / ".campusnet_obf.key"
    assert crypto.key_file_path() == expected
    check = doctor_mod._keyfile_check()
    assert check.status == doctor_mod.OK
    assert "尚未生成" in check.detail
    assert str(expected) in check.detail
    assert "（   ）" not in check.detail
