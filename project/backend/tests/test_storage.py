"""存储层单元测试。"""

from __future__ import annotations

import logging
import os
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path

import pytest
from campusnet import storage as storage_mod
from campusnet.storage import (
    STATE_FAILED,
    STATE_ONLINE,
    Account,
    Device,
    Store,
    WakePlan,
    accounts_to_rows,
)


def test_usage_samples_roundtrip_and_prune(store: Store, account: Account) -> None:
    account_id = store.add_account(account)
    first = store.add_usage_sample(
        account_id,
        {
            "online": True,
            "sum_bytes": 100,
            "sum_seconds": 60,
            "user_balance": 5,
            "wallet_balance": None,
            "devices": 2,
        },
    )
    assert first > 0
    store.add_usage_sample(account_id, {"online": False})
    latest = store.latest_usage_sample(account_id)
    assert latest is not None and latest["online"] == 0 and latest["sum_bytes"] is None
    rows = store.list_usage_samples(account_id, limit=10)
    assert len(rows) == 2 and rows[0]["online"] == 0

    store.add_usage_sample(account_id + 1, {"online": True})
    # 审查 P2-30：按账号分区各留最新 keep 条——这个账号 2 条删 1 条，另一个账号
    # 只有 1 条，不会因为「全表只留 1 条」被挤掉。
    removed = store.prune_usage_samples(keep=1)
    assert removed == 1
    rows = store.list_usage_samples(limit=10)
    assert len(rows) == 2
    assert {row["account_id"] for row in rows} == {account_id, account_id + 1}


def test_prune_usage_samples_keeps_latest_per_account(store: Store, account: Account) -> None:
    """审查 P2-30：全局裁剪会删掉当天早期样本；按账号分区后每个账号的基线各自保住。"""
    first = store.add_account(account)
    second = store.add_account(
        Account(name="第二", portal_url="http://b", username="u2", password="p")
    )
    for i in range(5):
        store.add_usage_sample(first, {"online": True, "sum_bytes": i * 100})
        store.add_usage_sample(second, {"online": True, "sum_bytes": i * 200})

    # 两个账号共 10 条，keep=5：旧实现只留全表最新 5 条（第一个账号全被删），
    # 新实现每个账号各留 5 条，一条都不该删。
    assert store.prune_usage_samples(keep=5) == 0
    assert [r["sum_bytes"] for r in store.usage_samples_since(account_id=first)] == [
        0, 100, 200, 300, 400,
    ]
    assert len(store.usage_samples_since(account_id=second)) == 5

    store.add_usage_sample(first, {"online": True, "sum_bytes": 500})
    store.add_usage_sample(second, {"online": True, "sum_bytes": 1000})
    assert store.prune_usage_samples(keep=5) == 2
    assert len(store.usage_samples_since(account_id=first)) == 5
    assert len(store.usage_samples_since(account_id=second)) == 5
    assert store.usage_samples_since(account_id=first)[-1]["sum_bytes"] == 500
    assert store.usage_samples_since(account_id=second)[-1]["sum_bytes"] == 1000


def test_usage_samples_since_limit_keeps_newest_in_ascending_order(
    store: Store, account: Account
) -> None:
    """审查 P2-30：超过 limit 时保留最近 N 条再正序返回，不能截掉尾部最新样本。"""
    account_id = store.add_account(account)
    for i in range(5):
        store.add_usage_sample(account_id, {"online": True, "sum_bytes": i})
    rows = store.usage_samples_since(account_id=account_id, limit=2)
    assert [row["sum_bytes"] for row in rows] == [3, 4]


def test_usage_samples_since_filters_and_orders(store: Store, account: Account) -> None:
    account_id = store.add_account(account)
    store.add_usage_sample(account_id, {"online": True, "sum_bytes": 1})
    store.add_usage_sample(account_id, {"online": True, "sum_bytes": 2})
    # 时间筛选：未来的 since 一条都取不到，过去的 since 全取到
    assert store.usage_samples_since(since="2999-01-01 00:00:00") == []
    rows = store.usage_samples_since(since="2000-01-01 00:00:00", account_id=account_id)
    assert [row["sum_bytes"] for row in rows] == [1, 2]  # 正序，增量要做差
    assert store.usage_samples_since(account_id=account_id + 1) == []


def test_add_and_get_account(store: Store, account: Account) -> None:
    new_id = store.add_account(account)
    assert new_id > 0

    loaded = store.get_account(new_id)
    assert loaded is not None
    assert loaded.name == "宿舍"
    assert loaded.username == "20240001"
    assert loaded.password == "p@ssw0rd"
    assert loaded.enabled is True


def test_password_not_exposed_in_public(account: Account) -> None:
    account.password = "topsecret"
    public = account.public()
    assert "topsecret" not in str(public)
    # 只放行「有没有密码」这一个布尔。控制台编辑框永远拿不到明文，
    # 界面只能靠它把「留空 = 不修改」这句提示坐实。
    assert public["has_password"] is True

    account.password = ""
    assert account.public()["has_password"] is False


def test_update_account_writes_password_verbatim(store: Store, account: Account) -> None:
    """存储层忠实写入传入的 Account——「留空 = 保留原密码」不是它的职责。

    那条语义在服务端（`server._account_from_payload`），由
    `test_server.test_update_keeps_password_when_blank_and_replaces_when_given` 锁住。
    本用例原来叫 `..._keeps_password_when_blank`，但函数体把空串赋下去又立刻用旧值
    覆盖回去，实际只断言了改名字，「留空」那一支谁也没验过。
    """
    new_id = store.add_account(account)
    changed = store.get_account(new_id)
    assert changed is not None
    changed.name = "改过的名字"
    changed.password = "换过的密码"
    assert store.update_account(new_id, changed)

    again = store.get_account(new_id)
    assert again is not None
    assert again.name == "改过的名字"
    assert again.password == "换过的密码"


def test_extra_fields_roundtrip(store: Store) -> None:
    acc = Account(
        name="drcom",
        portal_url="http://10.0.0.1/login",
        username="u",
        password="p",
        extra_fields={"0MKKey": "1", "hiddenPwd": ""},
    )
    new_id = store.add_account(acc)
    loaded = store.get_account(new_id)
    assert loaded is not None
    assert loaded.extra_fields == {"0MKKey": "1", "hiddenPwd": ""}


def test_delete_and_missing_get(store: Store, account: Account) -> None:
    new_id = store.add_account(account)
    assert store.delete_account(new_id) is True
    assert store.get_account(new_id) is None
    assert store.delete_account(new_id) is False


def test_list_accounts_enabled_filter(store: Store) -> None:
    on = Account(
        name="开", portal_url="http://a", username="u", password="p", enabled=True
    )
    off = Account(
        name="关", portal_url="http://b", username="u", password="p", enabled=False
    )
    store.add_account(on)
    store.add_account(off)

    assert len(store.list_accounts()) == 2
    enabled_only = store.list_accounts(enabled_only=True)
    assert len(enabled_only) == 1 and enabled_only[0].name == "开"


def test_set_state_updates_last_checked(store: Store, account: Account) -> None:
    new_id = store.add_account(account)
    store.set_state(new_id, STATE_ONLINE)
    loaded = store.get_account(new_id)
    assert loaded is not None
    assert loaded.last_state == STATE_ONLINE
    assert loaded.last_checked_at
    assert loaded.last_ok_at == loaded.last_checked_at
    store.set_state(new_id, STATE_FAILED)
    assert store.get_account(new_id).last_ok_at == loaded.last_ok_at


def test_events_order_and_filter(store: Store, account: Account) -> None:
    acc_id = store.add_account(account)
    store.add_event("第一条", account_id=acc_id)
    store.add_event("第二条", account_id=acc_id, level="warning")
    store.add_event("别的账号", account_id=None)

    events = store.list_events(limit=10)
    assert [e["message"] for e in events][:2] == ["别的账号", "第二条"]
    assert events[0]["account_id"] is None

    scoped = store.list_events(limit=10, account_id=acc_id)
    assert {e["message"] for e in scoped} == {"第一条", "第二条"}
    assert scoped[0]["message"] == "第二条"  # DESC


def test_clear_events(store: Store) -> None:
    store.add_event("x")
    store.clear_events()
    assert store.list_events() == []


def test_settings_roundtrip(store: Store) -> None:
    store.set_setting("interval", 45)
    store.set_setting("headless", False)
    store.set_setting("autostart", True)

    assert store.get_setting("interval") == 45
    assert store.get_setting("headless") is False
    assert store.get_setting("missing", "fallback") == "fallback"

    settings = store.all_settings()
    assert settings["interval"] == 45 and settings["autostart"] is True


def test_reinit_db_is_idempotent(tmp_db) -> None:  # noqa: ANN001
    first = Store(tmp_db)
    first.add_account(
        Account(name="x", portal_url="http://a", username="u", password="p")
    )
    second = Store(tmp_db)
    assert len(second.list_accounts()) == 1


def test_accounts_to_rows(store: Store, account: Account) -> None:
    store.add_account(account)
    rows = accounts_to_rows(store.list_accounts())
    assert rows and "password" not in rows[0]


def test_failed_state_roundtrip(store: Store, account: Account) -> None:
    new_id = store.add_account(account)
    store.set_state(new_id, STATE_FAILED)
    loaded = store.get_account(new_id)
    assert loaded is not None and loaded.last_state == STATE_FAILED


def test_connection_commits_and_closes(store: Store) -> None:
    with store._connection() as conn:
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?)", ("commit_test", "42")
        )
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
    assert store.get_setting("commit_test") == 42


def test_connection_rolls_back_and_closes(store: Store) -> None:
    conn: sqlite3.Connection | None = None
    with pytest.raises(RuntimeError, match="abort transaction"):
        with store._connection() as current:
            conn = current
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?)",
                ("rollback_test", "42"),
            )
            raise RuntimeError("abort transaction")
    assert conn is not None
    with pytest.raises(sqlite3.ProgrammingError):
        conn.execute("SELECT 1")
    assert store.get_setting("rollback_test") is None


def test_store_operations_close_connections(
    store: Store, account: Account, monkeypatch
) -> None:
    opened = []
    original = store.connect

    def tracked_connect():
        conn = original()
        opened.append(conn)
        return conn

    monkeypatch.setattr(store, "connect", tracked_connect)
    store.init_db()
    account_id = store.add_account(account)
    store.list_accounts()
    store.get_account(account_id)
    store.update_account(account_id, account)
    store.set_state(account_id, STATE_ONLINE)
    event_id = store.add_event("connection test", account_id=account_id)
    store.list_events()
    store.event_count()
    store.event_exists(event_id)
    store.prune_events()
    store.clear_events()
    store.set_setting("connection_test", True)
    store.get_setting("connection_test")
    store.all_settings()
    store.delete_account(account_id)
    assert opened
    for conn in opened:
        with pytest.raises(sqlite3.ProgrammingError):
            conn.execute("SELECT 1")


@contextmanager
def _sqlite(path):
    """`with sqlite3.connect(...)` 只管提交/回滚、不关连接（会出 ResourceWarning）；这里补上 close。"""
    conn = sqlite3.connect(path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _legacy_database(path):
    schema = storage_mod.SCHEMA_PATH.read_text(encoding="utf-8")
    schema = schema.replace("    last_ok_at        TEXT,\n", "")
    with _sqlite(path) as conn:
        conn.executescript(schema)
        conn.execute("INSERT INTO settings VALUES ('legacy', '42')")
        conn.execute(
            "INSERT INTO accounts (name, portal_url, username, password_obf) VALUES (?, ?, ?, ?)",
            ("legacy", "http://portal.invalid", "synthetic", ""),
        )


def test_legacy_schema_migrates_without_data_loss(tmp_path):
    path = tmp_path / "legacy.db"
    _legacy_database(path)
    migrated = Store(path)
    assert migrated.get_setting("legacy") == 42
    assert migrated.list_accounts()[0].last_ok_at is None
    assert Store(path).list_accounts()[0].name == "legacy"
    with _sqlite(path) as conn:
        assert (
            conn.execute("PRAGMA user_version").fetchone()[0]
            == storage_mod.SCHEMA_VERSION
        )
        assert [r[1] for r in conn.execute("PRAGMA table_info(accounts)")].count(
            "last_ok_at"
        ) == 1


def test_migration_failure_rolls_back_schema_and_version(tmp_path, monkeypatch):
    path = tmp_path / "legacy.db"
    _legacy_database(path)
    original = Store._migrate_v2

    def fail(conn):
        original(conn)
        raise RuntimeError("injected migration failure")

    monkeypatch.setattr(Store, "_migrate_v2", staticmethod(fail))
    with pytest.raises(RuntimeError, match="injected"):
        Store(path)
    with _sqlite(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert "last_ok_at" not in {
            r[1] for r in conn.execute("PRAGMA table_info(accounts)")
        }
        assert (
            conn.execute("SELECT value FROM settings WHERE key='legacy'").fetchone()[0]
            == "42"
        )


def test_newer_database_version_is_rejected(tmp_path):
    path = tmp_path / "future.db"
    with _sqlite(path) as conn:
        conn.execute("PRAGMA user_version = 999")
    with pytest.raises(RuntimeError, match="拒绝降级"):
        Store(path)
    with _sqlite(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 999
        assert (
            conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            == []
        )


def test_wake_plan_roundtrip(store: Store) -> None:
    new_id = store.add_wake_plan(
        WakePlan(name="宿舍台式机", mac="AA:BB:CC:DD:EE:FF", schedule="07:30")
    )

    plans = store.list_wake_plans()
    assert [p.id for p in plans] == [new_id]
    loaded = plans[0]
    assert loaded.name == "宿舍台式机"
    assert loaded.mac == "AA:BB:CC:DD:EE:FF"
    assert loaded.enabled is True
    assert loaded.last_run_at is None


def test_wake_plan_delete_and_mark_run(store: Store) -> None:
    from datetime import datetime

    new_id = store.add_wake_plan(
        WakePlan(name="p", mac="AA:BB:CC:DD:EE:FF", schedule="07:30")
    )

    store.mark_wake_plan_run(new_id, datetime(2026, 10, 13, 7, 30))
    loaded = store.list_wake_plans()[0]
    assert loaded.last_run_at == "2026-10-13 07:30:00"

    assert store.delete_wake_plan(new_id) is True
    assert store.delete_wake_plan(new_id) is False
    assert store.list_wake_plans() == []


def test_device_roundtrip_and_delete(store: Store) -> None:
    new_id = store.add_device(
        Device(name="树莓派", mac="11:22:33:44:55:66", note="宿舍跳板")
    )

    devices = store.list_devices()
    assert devices[0].id == new_id
    assert devices[0].name == "树莓派"
    assert devices[0].note == "宿舍跳板"

    assert store.delete_device(new_id) is True
    assert store.list_devices() == []


def test_setting_string_roundtrip_keeps_type(store: Store) -> None:
    """字符串恰好是合法 JSON 时也要读回字符串，不能被 json.loads 改成 int/bool/None。"""
    store.set_setting("note", "123")
    store.set_setting("flag", "true")
    store.set_setting("blank", "null")

    assert store.get_setting("note") == "123"
    assert store.get_setting("flag") == "true"
    assert store.get_setting("blank") == "null"


def test_connect_makes_wal_sidecars_land_before_returning(tmp_db) -> None:  # noqa: ANN001
    """审查 P2-29：connect() 先读一行让 -wal/-shm 落盘，后面的 chmod 才有对象可收紧。

    旁挂文件在最后一个连接关闭时会被 SQLite 删掉，所以断言必须在连接仍开着时做。
    """
    store = Store(tmp_db)
    conn = store.connect()
    try:
        assert Path(f"{tmp_db}-wal").exists()
        assert Path(f"{tmp_db}-shm").exists()
    finally:
        conn.close()


@pytest.mark.skipif(os.name != "posix", reason="Windows 不看 POSIX 权限位")
def test_store_restricts_db_permissions_to_0600(tmp_db) -> None:  # noqa: ANN001
    """库里存着加密后的账号密码与通知密钥，库文件（含 WAL 旁挂文件）要收紧到 0600。

    审查 P2-29：旁挂文件是 connect() 之后才按 umask 建出来的，旧用例连接都不开、
    写 `if side.exists()` 恒假，等于没测。现在开着连接断言它们真的存在且是 0600。
    """
    store = Store(tmp_db)
    assert stat.S_IMODE(tmp_db.stat().st_mode) == 0o600
    conn = store.connect()
    try:
        for suffix in ("-wal", "-shm"):
            side = Path(f"{tmp_db}{suffix}")
            assert side.exists(), f"旁挂文件 {suffix} 没落盘，断言会落空"
            assert stat.S_IMODE(side.stat().st_mode) == 0o600
    finally:
        conn.close()


@pytest.mark.skipif(os.name != "posix", reason="Windows 不看 POSIX 权限位")
def test_restrict_permissions_swallows_oserror(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    """收紧权限失败（只读挂载、权限不足）不能让服务起不来。"""

    def boom(path, mode):  # noqa: ANN001
        raise OSError("只读挂载")

    monkeypatch.setattr(storage_mod.os, "chmod", boom)
    Store(tmp_db)  # 不该抛


def test_speed_tests_roundtrip(store: Store) -> None:
    assert store.list_speed_tests() == []
    first = store.add_speed_test(
        {"kind": "download", "mbps": 120.5, "streams": 8, "seconds": 5.0, "bytes": 1000, "url": "https://a"}
    )
    second = store.add_speed_test(
        {"kind": "bufferbloat", "mbps": 88.0, "streams": 4, "seconds": 6.0, "url": "https://b",
         "bloat_ms": 12.5, "grade": "B"}
    )
    assert first > 0 and second > first
    rows = store.list_speed_tests(limit=10)
    assert [r["kind"] for r in rows] == ["bufferbloat", "download"]
    assert rows[0]["mbps"] == 88.0 and rows[0]["bloat_ms"] == 12.5 and rows[0]["grade"] == "B"
    assert rows[1]["url"] == "https://a" and rows[1]["streams"] == 8 and rows[1]["bytes"] == 1000
    assert len(store.list_speed_tests(limit=1)) == 1

    for i in range(3):
        store.add_speed_test({"kind": "download", "mbps": 10.0 + i, "url": "u"})
    assert store.prune_speed_tests(keep=2) == 3
    assert len(store.list_speed_tests(limit=100)) == 2
    assert store.clear_speed_tests() == 2
    assert store.list_speed_tests() == []

    assert store.add_speed_test({}) > 0
    assert store.list_speed_tests()[0]["kind"] == "download"


def test_account_interface_roundtrip(store: Store, account: Account) -> None:
    account.interface = "以太网 2"
    account_id = store.add_account(account)
    loaded = store.get_account(account_id)
    assert loaded is not None and loaded.interface == "以太网 2"
    assert loaded.public()["interface"] == "以太网 2"

    loaded.interface = "WLAN"
    assert store.update_account(account_id, loaded)
    assert store.get_account(account_id).interface == "WLAN"

    loaded.interface = ""
    store.update_account(account_id, loaded)
    assert store.get_account(account_id).interface == ""


def _v8_database(path: Path) -> None:
    """造一个没有 interface 列的 v8 库，验证迁移只补列、不动数据。"""
    schema = storage_mod.SCHEMA_PATH.read_text(encoding="utf-8")
    schema = schema.replace("    interface         TEXT    NOT NULL DEFAULT '',\n", "")
    with _sqlite(path) as conn:
        conn.executescript(schema)
        conn.execute("PRAGMA user_version = 8")
        conn.execute(
            "INSERT INTO accounts (name, portal_url, username, password_obf) VALUES (?, ?, ?, ?)",
            ("legacy", "http://portal.invalid", "synthetic", ""),
        )


def test_v8_database_gains_interface_column(tmp_path: Path) -> None:
    path = tmp_path / "v8.db"
    _v8_database(path)
    migrated = Store(path)
    account = migrated.list_accounts()[0]
    assert account.name == "legacy"
    assert account.interface == ""
    with _sqlite(path) as conn:
        columns = [row[1] for row in conn.execute("PRAGMA table_info(accounts)")]
    assert columns.count("interface") == 1
    assert storage_mod.SCHEMA_VERSION == 9


# ---------- 审查 P3-24 / P3-26 / P3-28 ----------


def test_add_usage_sample_keeps_missing_devices_null(
    store: Store, account: Account
) -> None:
    """审查 P3-24：devices 缺失应落 NULL（设备数未知），不能伪造成 0 台设备。"""
    account_id = store.add_account(account)
    store.add_usage_sample(account_id, {"online": True, "sum_bytes": 1})
    store.add_usage_sample(account_id, {"online": True, "devices": 0})
    rows = store.list_usage_samples(account_id, limit=10)
    assert rows[0]["devices"] == 0  # 真正上报 0 台仍存 0
    assert rows[1]["devices"] is None  # 缺失字段保留 NULL


def test_update_and_delete_account_clear_old_portal_session(
    store: Store, account: Account
) -> None:
    """审查 P3-26：改了 portal_url/username 或删号后，旧会话行不该永久遗留。"""
    from campusnet import session as session_mod

    account_id = store.add_account(account)
    old_key = session_mod.session_key(account.portal_url, account.username)
    store.save_portal_session(old_key, "blob")
    assert store.get_portal_session(old_key) == "blob"

    changed = store.get_account(account_id)
    assert changed is not None
    changed.username = "renamed"
    assert store.update_account(account_id, changed)
    assert store.get_portal_session(old_key) == ""

    new_key = session_mod.session_key(changed.portal_url, changed.username)
    store.save_portal_session(new_key, "blob2")
    assert store.delete_account(account_id) is True
    assert store.get_portal_session(new_key) == ""


def test_prune_portal_sessions_drops_expired_rows(store: Store) -> None:
    """审查 P3-26：portal_sessions 按 updated_at 过期裁剪。"""
    store.save_portal_session("fresh", "b1")
    store.save_portal_session("old", "b2")
    with store._connection() as conn:
        conn.execute(
            "UPDATE portal_sessions SET updated_at = "
            "datetime('now','localtime','-40 days') WHERE session_key = 'old'"
        )
    assert store.prune_portal_sessions(max_age_days=30) == 1
    assert store.get_portal_session("old") == ""
    assert store.get_portal_session("fresh") == "b1"


def test_init_db_skips_ddl_and_write_lock_when_version_current(
    tmp_db, monkeypatch
) -> None:  # noqa: ANN001
    """审查 P3-28：版本已是最新时，Store() 不再跑 DDL / BEGIN IMMEDIATE / 回写版本。"""
    Store(tmp_db)
    executed: list[str] = []
    original = Store.connect

    def traced(self):
        conn = original(self)
        conn.set_trace_callback(executed.append)
        return conn

    monkeypatch.setattr(Store, "connect", traced)
    Store(tmp_db)
    upper = "\n".join(executed).upper()
    assert "CREATE TABLE" not in upper
    assert "CREATE INDEX" not in upper
    assert "BEGIN IMMEDIATE" not in upper
    assert "PRAGMA USER_VERSION =" not in upper
    assert "PRAGMA JOURNAL_MODE" in upper
    # 审查 storage-config-1：已是 WAL 时只回读模式，不再执行带 = 的切换语句
    assert "PRAGMA JOURNAL_MODE =" not in upper


class _JournalModeConn:
    """包一层真实连接：拦下 `PRAGMA journal_mode = ...` 模拟只读 / 不支持 WAL。"""

    def __init__(self, real, action):
        self._real = real
        self._action = action

    def __getattr__(self, name):
        return getattr(self._real, name)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def execute(self, sql, *args):
        if "journal_mode" in sql and "=" in sql:
            if self._action == "readonly":
                raise sqlite3.OperationalError("attempt to write a readonly database")
            if self._action == "noop":
                return _FakeCursor("delete")
        return self._real.execute(sql, *args)


class _FakeCursor:
    def __init__(self, value):
        self._value = value

    def fetchone(self):
        return (self._value,)


def test_init_db_switches_delete_db_to_wal_when_writable(tmp_db) -> None:  # noqa: ANN001
    """审查 storage-config-1：最新 schema 的 DELETE 模式库，可写时仍升级为 WAL。"""
    Store(tmp_db)
    with _sqlite(tmp_db) as conn:
        assert conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0].lower() == "delete"
    Store(tmp_db)
    with _sqlite(tmp_db) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"


def test_init_db_survives_readonly_delete_db(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    """审查 storage-config-1：只读库 / 只读介质上 Store() 不再抛 readonly 错误。"""
    Store(tmp_db)
    with _sqlite(tmp_db) as conn:
        assert conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0].lower() == "delete"
    original = sqlite3.connect
    monkeypatch.setattr(
        storage_mod.sqlite3,
        "connect",
        lambda *a, **k: _JournalModeConn(original(*a, **k), "readonly"),
    )
    Store(tmp_db)  # 不该抛 OperationalError

    check = original(tmp_db)
    try:
        assert check.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
    finally:
        check.close()


def test_init_db_warns_once_when_wal_not_supported(
    tmp_db, monkeypatch, caplog
) -> None:  # noqa: ANN001
    """审查 storage-config-8：WAL 切换返回旧模式（如 NFS）时告警一次且不崩。"""
    Store(tmp_db)
    with _sqlite(tmp_db) as conn:
        assert conn.execute("PRAGMA journal_mode = DELETE").fetchone()[0].lower() == "delete"
    monkeypatch.setattr(storage_mod, "_JOURNAL_MODE_WARNED", False)
    original = sqlite3.connect
    monkeypatch.setattr(
        storage_mod.sqlite3,
        "connect",
        lambda *a, **k: _JournalModeConn(original(*a, **k), "noop"),
    )
    with caplog.at_level(logging.WARNING, logger="campusnet.storage"):
        Store(tmp_db)
        Store(tmp_db)
    messages = [r.getMessage() for r in caplog.records if "WAL" in r.getMessage()]
    assert len(messages) == 1
    assert "delete" in messages[0]


def test_note_journal_mode_ignores_wal_and_warns_once(monkeypatch, caplog) -> None:  # noqa: ANN001
    monkeypatch.setattr(storage_mod, "_JOURNAL_MODE_WARNED", False)
    with caplog.at_level(logging.WARNING, logger="campusnet.storage"):
        storage_mod._note_journal_mode("WAL")
        storage_mod._note_journal_mode("delete")
        storage_mod._note_journal_mode("truncate")
    assert len(caplog.records) == 1
    assert "delete" in caplog.records[0].getMessage()


class _PosixOsProxy:
    """只把 name 伪装成 posix 的 os 代理：不改全局 os.name，免得 pathlib 在
    Windows 3.10 上按 os.name 选 PosixPath 抛 NotImplementedError（同 test_crypto）。"""

    name = "posix"

    def __getattr__(self, item: str):
        return getattr(os, item)


def test_restrict_permissions_covers_journal_sidecar(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    """审查 storage-config-8：回滚日志 -journal 旁挂文件也要收紧到 0600。"""
    store = Store(tmp_db)
    journal = Path(f"{tmp_db}-journal")
    journal.write_text("x", encoding="utf-8")
    seen: list[tuple[str, int]] = []
    proxy = _PosixOsProxy()
    monkeypatch.setattr(storage_mod, "os", proxy)
    monkeypatch.setattr(
        proxy, "chmod", lambda path, mode: seen.append((str(path), mode))
    )
    store._restrict_permissions()
    assert (str(journal), 0o600) in seen


# ------ review4 security-surface-4 / storage-config-2 ------


def test_delete_account_anonymizes_its_events(store: Store) -> None:
    """security-surface-4：删号不删 events；留在表里的账号名/学号前缀要打码。"""
    from campusnet import stealth as stealth_mod

    account_id = store.add_account(
        Account(
            name="张三",
            portal_url="http://10.0.0.1/",
            username="20231234567",
            password="p",
        )
    )
    store.add_event(
        "张三(20231234567): 探活失败 offline - x",
        level="warning",
        stage="probe",
        account_id=account_id,
    )
    store.add_event("其它事件", level="info", account_id=None)

    assert store.delete_account(account_id) is True

    messages = [item["message"] for item in store.list_events(limit=10)]
    joined = "\n".join(messages)
    assert "张三" not in joined and "20231234567" not in joined
    assert stealth_mod.mask_name("张三") in joined
    assert "其它事件" in messages  # 不分账号的系统事件不受影响


def test_add_usage_sample_clamps_out_of_range_integers(store: Store, account: Account) -> None:
    """storage-config-2：超 SQLite 64 位范围的整数字段按未知落 NULL，不能抛 OverflowError。"""
    account_id = store.add_account(account)
    sample_id = store.add_usage_sample(
        account_id,
        {
            "online": True,
            "sum_bytes": 10**20,
            "sum_seconds": 2**63,
            "user_balance": -(2**63) - 1,
            "wallet_balance": float("inf"),
            "devices": 10**30,
        },
    )
    assert sample_id > 0
    latest = store.latest_usage_sample(account_id)
    assert latest is not None
    assert latest["sum_bytes"] is None and latest["sum_seconds"] is None
    assert latest["user_balance"] is None and latest["wallet_balance"] is None
    assert latest["devices"] is None
    # 边界值本身仍可落库
    store.add_usage_sample(account_id, {"online": True, "sum_bytes": 2**63 - 1, "devices": 0})
    latest = store.latest_usage_sample(account_id)
    assert latest is not None
    assert latest["sum_bytes"] == 2**63 - 1 and latest["devices"] == 0


# ------ review5 storage-config-6 / storage-config-11 ------


def test_store_rejects_out_of_range_ids_with_value_error(store: Store, account: Account) -> None:
    """storage-config-6：越界 ID 不能抛 OverflowError（API 层会变 500），统一抛 ValueError。"""
    huge = 10**30
    assert storage_mod.sqlite_row_id(0) == 0
    assert storage_mod.sqlite_row_id(2**63 - 1) == 2**63 - 1
    assert storage_mod.sqlite_row_id("12") == 12
    for bad in (huge, -1, 2**63, True, 1.5, "abc", None):
        with pytest.raises(ValueError):
            storage_mod.sqlite_row_id(bad)

    account_id = store.add_account(account)
    calls = [
        lambda: store.get_account(huge),
        lambda: store.update_account(huge, account),
        lambda: store.delete_account(huge),
        lambda: store.set_state(huge, STATE_ONLINE),
        lambda: store.event_exists(huge),
        lambda: store.list_events(limit=5, account_id=huge),
        lambda: store.add_event("x", account_id=huge),
        lambda: store.record_login_attempt(huge),
        lambda: store.count_login_attempts_today(huge),
        lambda: store.delete_wake_plan(huge),
        lambda: store.delete_device(huge),
        lambda: store.add_usage_sample(huge, {"online": True}),
        lambda: store.list_usage_samples(account_id=huge),
    ]
    for call in calls:
        with pytest.raises(ValueError):
            call()
    # 合法 ID 照常工作
    assert store.get_account(account_id) is not None
    assert store.get_account(999999) is None
    assert store.list_events(limit=5, account_id=account_id) == []


def test_backup_and_restore_database_roundtrip(tmp_path, account: Account) -> None:
    """storage-config-11：backup_database 导出完整库，restore_database 原样还原。"""
    db = tmp_path / "data.db"
    store = Store(db)
    acc_id = store.add_account(account)
    store.set_setting("interval", 15)
    store.add_event("备份前事件", level="info")

    backup = storage_mod.backup_database(tmp_path / "backup.db", source=db)
    assert backup.exists() and storage_mod.integrity_check(backup)[0] is True
    backup_store = Store(backup)
    assert [a.id for a in backup_store.list_accounts()] == [acc_id]
    assert backup_store.get_setting("interval") == 15

    # 改坏现状：删账号再改设置
    assert store.delete_account(acc_id) is True
    store.set_setting("interval", 99)
    assert store.list_accounts() == []

    # 留下旧的 -wal 残片，还原时要一并清掉（否则 SQLite 会把它回放到新库上）
    stale_wal = Path(f"{db}-wal")
    stale_wal.write_bytes(b"stale-wal-bytes")
    restored = storage_mod.restore_database(backup, target=db)
    assert restored == db
    assert not stale_wal.exists()

    store2 = Store(db)
    assert [a.id for a in store2.list_accounts()] == [acc_id]
    assert store2.get_setting("interval") == 15


def test_backup_and_restore_reject_bad_inputs(tmp_path) -> None:  # noqa: ANN001
    db = tmp_path / "data.db"
    Store(db)
    with pytest.raises(FileNotFoundError):
        storage_mod.backup_database(tmp_path / "out.db", source=tmp_path / "missing.db")
    with pytest.raises(ValueError):
        storage_mod.backup_database(db, source=db)

    broken = tmp_path / "broken.bin"
    broken.write_bytes(b"not a sqlite file")
    with pytest.raises(ValueError):
        storage_mod.restore_database(broken, target=db)
    with pytest.raises(FileNotFoundError):
        storage_mod.restore_database(tmp_path / "nope.db", target=db)
    with pytest.raises(ValueError):
        storage_mod.restore_database(db, target=db)

    # 结构版本比当前程序新的备份拒绝还原
    newer = tmp_path / "newer.db"
    conn = sqlite3.connect(newer)
    conn.execute(f"PRAGMA user_version = {storage_mod.SCHEMA_VERSION + 1}")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError):
        storage_mod.restore_database(newer, target=db)
