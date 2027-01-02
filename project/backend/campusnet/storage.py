"""SQLite 存储层：账号、事件日志、配置项。"""

from __future__ import annotations

import json
import logging
import math
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Iterator

from . import crypto, stealth
from .paths import SCHEMA_PATH
from .paths import db_path as db_path_default

_WRITE_LOCK = threading.Lock()
SCHEMA_VERSION = 9
_JOURNAL_MODE_WARNED = False
# 审查 security-surface-9：删号时把被删账号的 name/username 记到 settings 的内部键当
# tombstone，bundle 把它并进日志尾部打码表；all_settings() 会过滤这个内部键，不随
# API / settings.json 外泄。
_DELETED_ALIASES_KEY = "internal.deleted_account_aliases"


def _note_journal_mode(mode: str) -> None:
    """日志模式不是 wal 时告警一次（如 NFS/SMB 上 SQLite 无法启用 WAL）。"""
    global _JOURNAL_MODE_WARNED
    normalized = (mode or "").strip().lower()
    if normalized == "wal" or _JOURNAL_MODE_WARNED:
        return
    _JOURNAL_MODE_WARNED = True
    logging.getLogger(__name__).warning(
        "SQLite 未能切换到 WAL 日志模式（当前 %s）：并发读写会退化，继续按现有模式运行",
        normalized or "unknown",
    )

STATE_UNKNOWN = "unknown"
STATE_ONLINE = "online"
STATE_OFFLINE = "offline"
STATE_LOGGED_IN = "logged_in"
STATE_FAILED = "failed"
# 手动注销后的暂停期：监控跳过该账号，既不探活也不重登。
# 与 offline 分开，否则每一轮都在事件里记一次「掉线」，而这是用户主动做的。
STATE_PAUSED = "paused"

# SQLite INTEGER 是有符号 64 位：越界整数绑定会抛 OverflowError（审查 storage-config-2）。
_SQLITE_INT_MIN = -(2**63)
_SQLITE_INT_MAX = 2**63 - 1


def _sqlite_int(value: Any) -> Any:
    """把要落进 SQLite INTEGER 列的值收进有符号 64 位范围（审查 storage-config-2）。

    门户返回 10**20 这类超大整数时 sqlite3 绑定直接抛 OverflowError，把整批用量
    采样打断；入口处越界/非有限一律按「未知」落 NULL（不伪造 0），与同函数其它
    缺失字段的语义一致。
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value if _SQLITE_INT_MIN <= value <= _SQLITE_INT_MAX else None
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        if value < _SQLITE_INT_MIN or value > _SQLITE_INT_MAX:
            return None
        return int(value) if value.is_integer() else value
    return value


# SQLite INTEGER 的上界：行号（账号/计划/设备/事件）超过它绑参就抛 OverflowError。
SQLITE_INT_MAX = _SQLITE_INT_MAX


def sqlite_row_id(value: Any, *, field: str = "id") -> int:
    """把入参收成一个合法的 SQLite 行号（0..2^63-1）；非法/越界抛 ValueError。

    审查 storage-config-6：账号、唤醒计划、设备 ID 与事件的 account_id 直接绑进
    `WHERE id = ?`，10**30 这类越界整数会让 sqlite3 抛 OverflowError，API 层变成
    500 并每次写一条异常事件。统一在这里拦成 ValueError，入口（server 的
    _account_id / _path_id 与 CLI）可以把 ValueError 映射成 400/参数错；bool 与
    小数按非法处理。
    """
    if isinstance(value, bool):
        raise ValueError(f"{field} 必须是整数")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip():
        try:
            number = int(value.strip())
        except ValueError as exc:
            raise ValueError(f"{field} 必须是整数") from exc
    else:
        raise ValueError(f"{field} 必须是整数")
    if not 0 <= number <= _SQLITE_INT_MAX:
        raise ValueError(f"{field} 超出范围（0..{_SQLITE_INT_MAX}）")
    return number


@dataclass
class Account:
    id: int = 0
    name: str = ""
    portal_url: str = ""
    probe_url: str = "http://www.msftconnecttest.com/connecttest.txt"
    username: str = ""
    password: str = field(default="", repr=False)
    username_field: str = ""
    password_field: str = ""
    password_mode: str = "plain"
    login_mode: str = "http"
    # 绑定的网卡名或本机 IPv4；空串 = 系统默认路由（旧行为）。
    # 多网卡多拨靠它把每个账号的登录流量从各自网卡发出去。
    interface: str = ""
    extra_fields: dict[str, str] = field(default_factory=dict)
    submit_button: str = ""
    max_retries: int = 3
    enabled: bool = True
    last_state: str = STATE_UNKNOWN
    last_checked_at: str | None = None
    last_ok_at: str | None = None

    @property
    def password_encoded(self) -> str:
        return crypto.encode_password(self.password, self.password_mode)

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "portal_url": self.portal_url,
            "probe_url": self.probe_url,
            "username": self.username,
            # 只回「有没有密码」，绝不回密码本身。编辑框永远拿不到明文，
            # 于是「留空 = 不修改」这条规则用户无从确认——他只看到一个空框，
            # 分不清密码还在、还是被清空了。给个布尔就够了，不泄露任何内容。
            "has_password": bool(self.password),
            "username_field": self.username_field,
            "password_field": self.password_field,
            "password_mode": self.password_mode,
            "login_mode": self.login_mode,
            "interface": self.interface,
            "extra_fields": self.extra_fields,
            "submit_button": self.submit_button,
            "max_retries": self.max_retries,
            "enabled": self.enabled,
            "last_state": self.last_state,
            "last_checked_at": self.last_checked_at,
            "last_ok_at": self.last_ok_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Account":
        try:
            extra = json.loads(row["extra_fields"] or "{}")
        except json.JSONDecodeError:
            extra = {}
        return cls(
            id=row["id"],
            name=row["name"],
            portal_url=row["portal_url"],
            probe_url=row["probe_url"],
            username=row["username"],
            password=crypto.deobfuscate(row["password_obf"]),
            username_field=row["username_field"],
            password_field=row["password_field"],
            password_mode=row["password_mode"],
            login_mode=row["login_mode"],
            # 迁移前建的库没有这一列；init_db 会补，但 Store 之外构造的 Row
            # （测试、旧备份恢复）也可能走到这里，取不到就按默认路由处理。
            interface=row["interface"] if "interface" in row.keys() else "",
            extra_fields=extra if isinstance(extra, dict) else {},
            submit_button=row["submit_button"],
            max_retries=row["max_retries"],
            enabled=bool(row["enabled"]),
            last_state=row["last_state"],
            last_checked_at=row["last_checked_at"],
            last_ok_at=row["last_ok_at"],
        )


@dataclass
class WakePlan:
    """唤醒计划：每天/每周几点发一个 WOL 魔术包到指定 MAC。"""

    id: int = 0
    name: str = ""
    mac: str = ""
    broadcast: str = "255.255.255.255"
    port: int = 9
    schedule: str = ""
    enabled: bool = True
    last_run_at: str | None = None

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "mac": self.mac,
            "broadcast": self.broadcast,
            "port": self.port,
            "schedule": self.schedule,
            "enabled": self.enabled,
            "last_run_at": self.last_run_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "WakePlan":
        return cls(
            id=row["id"],
            name=row["name"],
            mac=row["mac"],
            broadcast=row["broadcast"],
            port=row["port"],
            schedule=row["schedule"],
            enabled=bool(row["enabled"]),
            last_run_at=row["last_run_at"],
        )


@dataclass
class Device:
    """可唤醒设备清单：名称 + MAC + 备注，一键发 WOL。"""

    id: int = 0
    name: str = ""
    mac: str = ""
    note: str = ""
    created_at: str = ""

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "mac": self.mac,
            "note": self.note,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Device":
        return cls(
            id=row["id"],
            name=row["name"],
            mac=row["mac"],
            note=row["note"] or "",
            created_at=row["created_at"],
        )


class Store:
    """SQLite 存储。默认路径在实例化时才解析，改环境变量能立刻生效。"""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else db_path_default()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()
        self._restrict_permissions()

    def _restrict_permissions(self) -> None:
        """库文件收紧到 0600。

        库里存着账号密码（加密后）与通知 Webhook 的密钥，而 sqlite 建文件用的是
        umask（通常 0644）——同机其他用户读得到。加密密钥文件本来就是 0600 建出来的
        （见 crypto），库却一直敞着。WAL 模式下还有 -wal / -shm 两个旁挂文件，
        正文会落在那里，一并收紧；WAL 未生效的环境（回滚日志模式）还会有
        -journal（事务期间含改动页正文），同样要收紧。Windows 不看 POSIX 权限位，跳过。
        """
        if os.name != "posix":
            return
        for suffix in ("", "-wal", "-shm", "-journal"):
            target = Path(f"{self.db_path}{suffix}")
            try:
                if not target.exists():
                    continue
                mode = os.stat(target).st_mode & 0o777
                # 审查 storage-config-1 / storage-config-9：只收紧、不放大。
                # 用户把库设为只读（0444/0400）后 0600 会给属主补回写位，只读
                # 保持失效并被 _switch_to_wal 改写库头。这里不再跳过只读文件，
                # 而是只摘掉组/其他位（0444→0400、0440→0400）；有写位的常规
                # 文件同样变成 0600；本来就没有组/其他位的文件保持原样。
                new_mode = mode & ~0o077
                if new_mode != mode:
                    os.chmod(target, new_mode)
            except OSError:  # 只读挂载、权限不足等：收紧失败不该让服务起不来
                pass

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            # 审查 P2-29：-wal / -shm 不是 connect 时就存在，要等第一次真正碰库文件
            # 才按 umask（通常 0644）建出来——原来 chmod 发生在它们落盘之前，等于
            # 没收紧。这里先读一行 sqlite_master 触发旁挂文件创建，再收紧权限。
            conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        except BaseException:
            conn.close()
            raise
        # -wal / -shm 会在最后一个连接干净关闭时被 SQLite 删掉，下一次打开又以
        # umask 重建——只在 __init__ 收一次权限不够，重建出来的旁挂文件里落着
        # 事件正文与 settings，同机其他用户读得到。每次建连接、旁挂文件落盘后补一次。
        self._restrict_permissions()
        return conn

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """提交或回滚事务后立即关闭连接，不依赖垃圾回收。"""
        conn = self.connect()
        try:
            with conn:
                yield conn
                # 审查 storage-config-7：非 WAL（回滚日志）模式下，第一条写语句会让
                # SQLite 按 umask 建出 db-journal（事务期间含改动页正文）；connect()
                # 时的收紧发生在 journal 出现之前。提交前再收紧一次，把事务窗口内的
                # -journal 一并收成 0600。
                self._restrict_journal_permissions(conn)
        finally:
            conn.close()

    def _restrict_journal_permissions(self, conn: sqlite3.Connection | None = None) -> None:
        """写事务提交前收紧事务期间才出现的 -journal（审查 storage-config-7）。

        只读连接（没有未提交事务）或非 POSIX 直接跳过；-journal 不存在时也不必把
        四个旁挂路径都 stat 一遍。
        """
        if os.name != "posix":
            return
        if conn is not None and not conn.in_transaction:
            return
        if not Path(f"{self.db_path}-journal").exists():
            return
        self._restrict_permissions()

    def init_db(self) -> None:
        # 审查 P3-28：版本已等于当前 schema 时只做读取校验，
        # 不再跑全量 CREATE TABLE/INDEX、不再 BEGIN IMMEDIATE 抢写锁、也不再
        # 无条件回写 user_version（那会脏库头，在只读介质上直接报 readonly）。
        # doctor / bundle / status 这类只读命令经 Store() 走的就是这条快路径。
        # 审查 storage-config-1：快路径先用不带 = 的 PRAGMA journal_mode 只读查询
        # 当前模式（不改写库头）；只有不是 WAL 且确实可写时才持写锁切换，只读库 /
        # 只读介质上捕获 readonly 错误后按现有模式继续。
        with self._connection() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"数据库版本 {version} 高于当前支持的 {SCHEMA_VERSION}，拒绝降级运行"
                )
            mode = ""
            if version == SCHEMA_VERSION:
                row = conn.execute("PRAGMA journal_mode").fetchone()
                mode = str(row[0]).strip().lower() if row and row[0] is not None else ""
        if version == SCHEMA_VERSION:
            if mode != "wal":
                self._switch_to_wal()
            return
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
        with _WRITE_LOCK, self._connection() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"数据库版本 {version} 高于当前支持的 {SCHEMA_VERSION}，拒绝降级运行"
                )
            self._set_wal(conn)
            conn.execute("BEGIN IMMEDIATE")
            # 获得写锁后重读，覆盖独立进程并发初始化的情形。
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"数据库版本 {version} 高于当前支持的 {SCHEMA_VERSION}，拒绝降级运行"
                )
            statement = ""
            for line in schema.splitlines(keepends=True):
                statement += line
                if sqlite3.complete_statement(statement):
                    if "PRAGMA journal_mode" not in statement:
                        conn.execute(statement)
                    statement = ""
            if statement.strip():
                raise RuntimeError("数据库结构脚本包含未结束的 SQL")
            if version < 2:
                self._migrate_v2(conn)
            if version < 8:
                self._migrate_v8(conn)
            if version < 9:
                self._migrate_v9(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            # 审查 P2-29：建库 / 迁移的写事务让 -wal/-shm 按 umask 落了盘，事务没结束
            # 前它们一直敞着；连接关闭时虽会被删掉，这里仍在事务内补一次收紧。
            self._restrict_permissions()

    @staticmethod
    def _set_wal(conn: sqlite3.Connection) -> None:
        """切 WAL 并检查返回模式：不支持 WAL 的文件系统会静默保持旧模式。"""
        row = conn.execute("PRAGMA journal_mode = WAL").fetchone()
        _note_journal_mode(str(row[0]) if row and row[0] is not None else "")

    def _switch_to_wal(self) -> None:
        """最新库但当前不是 WAL：可写才切换；只读库 / 只读介质静默保持原模式。"""
        with _WRITE_LOCK, self._connection() as conn:
            try:
                row = conn.execute("PRAGMA journal_mode = WAL").fetchone()
            except sqlite3.OperationalError:
                # attempt to write a readonly database：只读命令不该因此失败
                return
            self._restrict_permissions()
            _note_journal_mode(str(row[0]) if row and row[0] is not None else "")

    @staticmethod
    def _migrate_v2(conn: sqlite3.Connection) -> None:
        """旧库新增事实字段；不从当前状态推断未知的历史成功时间。"""
        columns = {row[1] for row in conn.execute("PRAGMA table_info(accounts)")}
        if "last_ok_at" not in columns:
            conn.execute("ALTER TABLE accounts ADD COLUMN last_ok_at TEXT")

    @staticmethod
    def _migrate_v8(conn: sqlite3.Connection) -> None:
        """会话用量采样表：SRUN rad_user_info 的历史曲线与阈值告警。"""
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS usage_samples (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                account_id    INTEGER NOT NULL,
                ts            TEXT    NOT NULL DEFAULT (datetime('now','localtime')),
                online        INTEGER NOT NULL DEFAULT 0,
                sum_bytes     INTEGER,
                sum_seconds   INTEGER,
                user_balance  INTEGER,
                wallet_balance INTEGER,
                devices       INTEGER
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_usage_samples_account_id "
            "ON usage_samples (account_id, id DESC)"
        )

    @staticmethod
    def _migrate_v9(conn: sqlite3.Connection) -> None:
        """账号绑定网卡：多网卡多拨时每个账号从自己的网卡登录。"""
        columns = {row[1] for row in conn.execute("PRAGMA table_info(accounts)")}
        if "interface" not in columns:
            conn.execute(
                "ALTER TABLE accounts ADD COLUMN interface TEXT NOT NULL DEFAULT ''"
            )

    # ---------- accounts ----------
    def list_accounts(self, enabled_only: bool = False) -> list[Account]:
        sql = "SELECT * FROM accounts"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id"
        with self._connection() as conn:
            return [Account.from_row(r) for r in conn.execute(sql)]

    def get_account(self, account_id: int) -> Account | None:
        account_id = sqlite_row_id(account_id, field="账号 ID")
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM accounts WHERE id = ?", (account_id,)
            ).fetchone()
        return Account.from_row(row) if row else None

    def add_account(self, account: Account) -> int:
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO accounts (name, portal_url, probe_url, username, password_obf,
                                      username_field, password_field, password_mode, login_mode,
                                      interface, extra_fields, submit_button, max_retries, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    account.name,
                    account.portal_url,
                    account.probe_url,
                    account.username,
                    crypto.obfuscate(account.password),
                    account.username_field,
                    account.password_field,
                    account.password_mode,
                    account.login_mode,
                    account.interface,
                    json.dumps(account.extra_fields, ensure_ascii=False),
                    account.submit_button,
                    account.max_retries,
                    1 if account.enabled else 0,
                ),
            )
            rowid = cur.lastrowid
            return int(rowid) if rowid is not None else 0

    def update_account(self, account_id: int, account: Account) -> bool:
        account_id = sqlite_row_id(account_id, field="账号 ID")
        with _WRITE_LOCK, self._connection() as conn:
            old = conn.execute(
                "SELECT name, portal_url, username FROM accounts WHERE id = ?",
                (account_id,),
            ).fetchone()
            cur = conn.execute(
                """
                UPDATE accounts SET name = ?, portal_url = ?, probe_url = ?, username = ?,
                       password_obf = ?, username_field = ?, password_field = ?,
                       password_mode = ?, login_mode = ?, interface = ?,
                       extra_fields = ?, submit_button = ?, max_retries = ?, enabled = ?,
                       updated_at = datetime('now','localtime')
                 WHERE id = ?
                """,
                (
                    account.name,
                    account.portal_url,
                    account.probe_url,
                    account.username,
                    crypto.obfuscate(account.password),
                    account.username_field,
                    account.password_field,
                    account.password_mode,
                    account.login_mode,
                    account.interface,
                    json.dumps(account.extra_fields, ensure_ascii=False),
                    account.submit_button,
                    account.max_retries,
                    1 if account.enabled else 0,
                    account_id,
                ),
            )
            if cur.rowcount > 0 and old is not None:
                old_name = str(old["name"] or "")
                old_username = str(old["username"] or "")
                # 审查 P3-26：门户地址或账号名变了，旧 (portal_url, username) 的会话行
                # 再也命中不了，留着只是一份没人会读的加密 Cookie。
                if old["portal_url"] != account.portal_url or old_username != account.username:
                    self._forget_portal_session_for(conn, old["portal_url"], old_username)
                # 审查 security-surface-2：改名/换学号后旧姓名/学号从 accounts 表消失，
                # 但历史事件正文与日志尾部仍原样带旧值。与删号（security-surface-4/9）
                # 同口径：匿名化该账号的历史事件，并把旧 name/username 记进 tombstone，
                # bundle 的日志尾部打码沿用同一张表。
                if old_name != str(account.name or "") or old_username != str(
                    account.username or ""
                ):
                    self._anonymize_events_for(conn, account_id, old_name, old_username)
                    self._remember_deleted_aliases(conn, old_name, old_username)
            return cur.rowcount > 0

    def delete_account(self, account_id: int) -> bool:
        account_id = sqlite_row_id(account_id, field="账号 ID")
        with _WRITE_LOCK, self._connection() as conn:
            old = conn.execute(
                "SELECT name, portal_url, username FROM accounts WHERE id = ?", (account_id,)
            ).fetchone()
            cur = conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
            # 审查 P3-26：删号后旧会话行会永久遗留（含门户会话标识），顺手清掉。
            if cur.rowcount > 0 and old is not None:
                # 审查 security-surface-4：events 表不随账号级联删除，正文里
                # 「账号名/学号: ...」的前缀会原样留在库里并随排查包外发；删号时
                # 把该 account_id 的事件正文里的账号名/用户名打码（与 bundle 同口径）。
                self._anonymize_events_for(conn, account_id, old["name"], old["username"])
                self._forget_portal_session_for(conn, old["portal_url"], old["username"])
                # 审查 storage-config-8：用量采样与登录尝试同样按 account_id 清掉，
                # 否则删号后个人用量历史永远留在库里并继续出现在 /api/usage/history。
                conn.execute(
                    "DELETE FROM usage_samples WHERE account_id = ?", (account_id,)
                )
                conn.execute(
                    "DELETE FROM login_attempts WHERE account_id = ?", (account_id,)
                )
                # 审查 security-surface-9：记下被删账号的 name/username，bundle 的
                # 日志尾部打码把它并进 name_map，删号后历史日志也不再带旧姓名/学号。
                self._remember_deleted_aliases(conn, old["name"], old["username"])
            return cur.rowcount > 0

    @staticmethod
    def _remember_deleted_aliases(conn: sqlite3.Connection, *aliases: str) -> None:
        """把被删账号的 name/username 追加进 tombstone（审查 security-surface-9）。

        存在 settings 的内部键里，只供 bundle 对历史日志尾部做打码；all_settings()
        过滤该键，API 与排查包 settings.json 都看不到它。
        """
        values: list[str] = []
        for item in aliases:
            text = str(item or "")
            if len(text) >= 2 and text not in values:
                values.append(text)
        if not values:
            return
        row = conn.execute(
            "SELECT value FROM settings WHERE key = ?", (_DELETED_ALIASES_KEY,)
        ).fetchone()
        existing: list[str] = []
        if row is not None:
            try:
                parsed = json.loads(row["value"])
            except (TypeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, list):
                existing = [str(item) for item in parsed if isinstance(item, str)]
        merged = list(dict.fromkeys([*existing, *values]))[-500:]
        conn.execute(
            "INSERT INTO settings (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (_DELETED_ALIASES_KEY, json.dumps(merged, ensure_ascii=False)),
        )

    @staticmethod
    def _anonymize_events_for(
        conn: sqlite3.Connection, account_id: int, name: str, username: str
    ) -> None:
        """把某账号事件正文里的账号名/用户名打码（审查 security-surface-4）。"""
        masks: dict[str, str] = {}
        for raw in (name, username):
            text = str(raw or "")
            # 与 bundle._account_mask_map 同口径：1 个字符的名字替换会误伤正文，跳过。
            if len(text) >= 2:
                masks.setdefault(text, stealth.mask_name(text))
        if not masks:
            return
        rows = conn.execute(
            "SELECT id, message FROM events WHERE account_id = ?", (account_id,)
        ).fetchall()
        for row in rows:
            message = str(row["message"] or "")
            masked = message
            for raw in sorted(masks, key=len, reverse=True):
                if raw in masked:
                    masked = masked.replace(raw, masks[raw])
            if masked != message:
                conn.execute(
                    "UPDATE events SET message = ? WHERE id = ?", (masked, row["id"])
                )

    def set_state(self, account_id: int, state: str) -> None:
        account_id = sqlite_row_id(account_id, field="账号 ID")
        with _WRITE_LOCK, self._connection() as conn:
            conn.execute(
                """
                UPDATE accounts SET last_state = ?, last_checked_at = datetime('now','localtime'),
                       last_ok_at = CASE WHEN ? IN ('online', 'logged_in')
                           THEN datetime('now','localtime') ELSE last_ok_at END
                 WHERE id = ?
                """,
                (state, state, account_id),
            )

    # ---------- events ----------
    def add_event(
        self,
        message: str,
        level: str = "info",
        stage: str = "",
        state: str = "",
        account_id: int | None = None,
    ) -> int:
        message = stealth.scrub(message)
        if account_id is not None:
            account_id = sqlite_row_id(account_id, field="account_id")
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO events (account_id, level, stage, state, message)
                VALUES (?, ?, ?, ?, ?)
                """,
                (account_id, level, stage, state, message),
            )
            rowid = cur.lastrowid
            return int(rowid) if rowid is not None else 0

    def list_events(
        self, limit: int = 200, account_id: int | None = None
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM events"
        params: list[Any] = []
        if account_id is not None:
            sql += " WHERE account_id = ?"
            params.append(sqlite_row_id(account_id, field="account_id"))
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 2000)))
        with self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def clear_events(self) -> None:
        with _WRITE_LOCK, self._connection() as conn:
            conn.execute("DELETE FROM events")

    def prune_events(self, keep: int = 2000) -> int:
        """只保留最近 keep 条，避免监控长期运行把库撑爆。

        监控默认 15 秒一轮，每轮至少写一条事件，一年下来就是上百万行。
        """
        # 审查 storage-config-1：SQLite INTEGER 上界之外的 LIMIT 绑参抛
        # OverflowError；调用方（monitor._keep_setting）已夹取，这里再兜一层
        # 直接调用方，避免一次裁剪把整轮监控打断。
        keep = max(1, min(int(keep), _SQLITE_INT_MAX))
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM events WHERE id NOT IN "
                "(SELECT id FROM events ORDER BY id DESC LIMIT ?)",
                (keep,),
            )
            return max(0, cur.rowcount or 0)

    def event_count(self) -> int:
        with self._connection() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()
        return int(row["n"]) if row else 0

    def event_exists(self, event_id: int) -> bool:
        """确认某条事件还在表里。

        裁剪限频要用它兜底：记过一次公告后，后续轮次的裁剪会把那条
        公告本身删掉，若只看时间戳就永远不会补记。
        """
        event_id = sqlite_row_id(event_id, field="事件 ID")
        with self._connection() as conn:
            row = conn.execute(
                "SELECT 1 FROM events WHERE id = ? LIMIT 1", (event_id,)
            ).fetchone()
        return row is not None

    # ---------- portal sessions ----------

    def save_portal_session(self, key: str, blob: str) -> None:
        with _WRITE_LOCK, self._connection() as conn:
            conn.execute(
                "INSERT INTO portal_sessions (session_key, cookies, updated_at) "
                "VALUES (?, ?, datetime('now','localtime')) "
                "ON CONFLICT(session_key) DO UPDATE SET cookies = excluded.cookies, "
                "updated_at = excluded.updated_at",
                (key, blob),
            )

    def get_portal_session(self, key: str) -> str:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT cookies FROM portal_sessions WHERE session_key = ?", (key,)
            ).fetchone()
        return str(row["cookies"]) if row else ""

    def delete_portal_session(self, key: str) -> bool:
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM portal_sessions WHERE session_key = ?", (key,)
            )
            return (cur.rowcount or 0) > 0

    @staticmethod
    def _forget_portal_session_for(
        conn: sqlite3.Connection, portal_url: str, username: str
    ) -> None:
        """审查 P3-26：删掉某个 (portal_url, username) 对应的会话行。

        延迟导入 session：session -> crypto 不反向依赖 storage，但放函数里
        避免模块级循环导入，也只在真正改账号时才付出 PBKDF2 派生开销。
        """
        if not portal_url and not username:
            return
        from . import session as session_mod

        conn.execute(
            "DELETE FROM portal_sessions WHERE session_key = ?",
            (session_mod.session_key(portal_url, username),),
        )

    def prune_portal_sessions(self, max_age_days: int = 30) -> int:
        """审查 P3-26：按 updated_at 清理过期会话行。

        portal_sessions 是唯一没有裁剪入口的只增表：session_key 算法升级后
        旧键全部成孤儿，只剩时间能兜底。生产调用点（monitor 的周期裁剪）不在
        本次改动范围内，先提供统一入口与测试。
        """
        days = max(1, int(max_age_days))
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM portal_sessions WHERE updated_at < "
                "datetime('now','localtime', ?)",
                (f"-{days} days",),
            )
            return max(0, cur.rowcount or 0)

    # ---------- login attempts ----------

    def record_login_attempt(self, account_id: int) -> int:
        account_id = sqlite_row_id(account_id, field="账号 ID")
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "INSERT INTO login_attempts (account_id) VALUES (?)", (account_id,)
            )
            return int(cur.lastrowid or 0)

    def count_login_attempts_today(self, account_id: int) -> int:
        account_id = sqlite_row_id(account_id, field="账号 ID")
        with self._connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM login_attempts "
                "WHERE account_id = ? AND date(ts) = date('now','localtime')",
                (account_id,),
            ).fetchone()
        return int(row["n"]) if row else 0

    def prune_login_attempts(self, keep_days: int = 7) -> int:
        keep = max(1, int(keep_days))
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM login_attempts WHERE date(ts) < date('now','localtime', ?)",
                (f"-{keep} days",),
            )
            return max(0, cur.rowcount or 0)

    # ---------- settings ----------
    def set_setting(self, key: str, value: Any) -> None:
        # 一律走 json：裸存字符串时 get_setting 的 json.loads 会把恰好合法的
        # "123"/"true"/"null" 读成 int/bool/None，类型往返就丢了。
        blob = json.dumps(value, ensure_ascii=False)
        with _WRITE_LOCK, self._connection() as conn:
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, blob),
            )

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT value FROM settings WHERE key = ?", (key,)
            ).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except json.JSONDecodeError:
            return row["value"]

    def all_settings(self) -> dict[str, Any]:
        with self._connection() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        out: dict[str, Any] = {}
        for row in rows:
            # 审查 security-surface-9：删号 tombstone 是内部键（原始姓名/学号），
            # 不随 GET /api/settings 与排查包 settings.json 返回。
            if row["key"] == _DELETED_ALIASES_KEY:
                continue
            try:
                out[row["key"]] = json.loads(row["value"])
            except json.JSONDecodeError:
                out[row["key"]] = row["value"]
        return out

    def deleted_account_aliases(self) -> list[str]:
        """已删账号的 name/username 清单（审查 security-surface-9，供 bundle 日志打码）。"""
        raw = self.get_setting(_DELETED_ALIASES_KEY, [])
        if not isinstance(raw, list):
            return []
        return [str(item) for item in raw if isinstance(item, str) and len(item) >= 2]

    # ---------- wake plans ----------
    def list_wake_plans(self, enabled_only: bool = False) -> list[WakePlan]:
        sql = "SELECT * FROM wake_plans"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id"
        with self._connection() as conn:
            return [WakePlan.from_row(r) for r in conn.execute(sql)]

    def add_wake_plan(self, plan: WakePlan) -> int:
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "INSERT INTO wake_plans (name, mac, broadcast, port, schedule, enabled) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    plan.name,
                    plan.mac,
                    plan.broadcast,
                    plan.port,
                    plan.schedule,
                    1 if plan.enabled else 0,
                ),
            )
            rowid = cur.lastrowid
            return int(rowid) if rowid is not None else 0

    def delete_wake_plan(self, plan_id: int) -> bool:
        plan_id = sqlite_row_id(plan_id, field="计划 ID")
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute("DELETE FROM wake_plans WHERE id = ?", (plan_id,))
            return cur.rowcount > 0

    def mark_wake_plan_run(self, plan_id: int, when: datetime) -> None:
        plan_id = sqlite_row_id(plan_id, field="计划 ID")
        with _WRITE_LOCK, self._connection() as conn:
            conn.execute(
                "UPDATE wake_plans SET last_run_at = ? WHERE id = ?",
                (when.strftime("%Y-%m-%d %H:%M:%S"), plan_id),
            )

    # ---------- devices ----------
    def list_devices(self) -> list[Device]:
        with self._connection() as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY id").fetchall()
        return [Device.from_row(r) for r in rows]

    def add_device(self, device: Device) -> int:
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "INSERT INTO devices (name, mac, note) VALUES (?, ?, ?)",
                (device.name, device.mac, device.note),
            )
            rowid = cur.lastrowid
            return int(rowid) if rowid is not None else 0

    def delete_device(self, device_id: int) -> bool:
        device_id = sqlite_row_id(device_id, field="设备 ID")
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
            return cur.rowcount > 0

    # ---------- pair codes ----------
    def add_pair_code(self, code_hash: str, expires_at: str) -> None:
        """存配对码哈希（不存明文）。expires_at 形如 YYYY-MM-DD HH:MM:SS。"""
        with _WRITE_LOCK, self._connection() as conn:
            conn.execute(
                "INSERT INTO pair_codes (code_hash, expires_at) VALUES (?, ?)",
                (code_hash, expires_at),
            )

    def get_pair_code(self, code_hash: str) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM pair_codes WHERE code_hash = ?", (code_hash,)
            ).fetchone()
        return dict(row) if row else None

    def mark_pair_code_used(self, code_hash: str, user_agent: str) -> bool:
        """领取配对码，返回是否领到。

        `used_at IS NULL` 写在 WHERE 里，并发请求只有一个能改到行——先查后写会在
        两个请求之间留出窗口，同码被双领，「单次使用」就只是句空话了。
        """
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "UPDATE pair_codes SET used_at = datetime('now','localtime'), "
                "user_agent = ? WHERE code_hash = ? AND used_at IS NULL",
                (user_agent, code_hash),
            )
            return (cur.rowcount or 0) > 0

    def record_pair_failure(self, code_hash: str) -> int:
        """记一次失败并返回当前失败次数（用于 3 次锁定）。"""
        with _WRITE_LOCK, self._connection() as conn:
            conn.execute(
                "UPDATE pair_codes SET failures = failures + 1 WHERE code_hash = ?",
                (code_hash,),
            )
            row = conn.execute(
                "SELECT failures FROM pair_codes WHERE code_hash = ?", (code_hash,)
            ).fetchone()
        return int(row["failures"]) if row else 0

    def purge_pair_codes(self) -> int:
        """删除过期配对码，避免表无限增长。"""
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM pair_codes WHERE expires_at < datetime('now','localtime')"
            )
            return cur.rowcount or 0

    # ---------- quality samples ----------

    def add_quality_sample(self, sample: dict[str, Any]) -> int:
        """存一条网络质量样本；字段来自 quality.QualitySample.as_dict()。"""
        online = sample.get("online")
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO quality_samples
                    (score, grade, latency_ms, jitter_ms, loss_pct, dns_ms,
                     portal_ms, canary_ms, online, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(sample.get("score", 0)),
                    str(sample.get("grade", "")),
                    sample.get("latency_ms"),
                    sample.get("jitter_ms"),
                    sample.get("loss_pct"),
                    sample.get("dns_ms"),
                    sample.get("portal_ms"),
                    sample.get("canary_ms"),
                    None if online is None else (1 if online else 0),
                    str(sample.get("detail", ""))[:500],
                ),
            )
            rowid = cur.lastrowid
            return int(rowid) if rowid is not None else 0

    def list_quality_samples(self, limit: int = 120, minutes: int | None = None) -> list[dict[str, Any]]:
        """最近的样本（按时间倒序）。minutes 给了就只取该窗口内的。"""
        sql = "SELECT * FROM quality_samples"
        params: list[Any] = []
        if minutes is not None:
            sql += " WHERE ts >= datetime('now','localtime', ?)"
            params.append(f"-{max(1, int(minutes))} minutes")
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(int(limit), 2000)))
        with self._connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["online"] = None if d.get("online") is None else bool(d["online"])
            out.append(d)
        return out

    def quality_summary(self, minutes: int = 60) -> dict[str, Any]:
        """窗口内的汇总：平均/最低分、平均延迟、平均丢包、在线比例、最差等级。"""
        from .quality import summarize

        return summarize(self.list_quality_samples(limit=2000, minutes=minutes))

    def prune_quality_samples(self, keep: int = 2000) -> int:
        # 审查 storage-config-1：SQLite INTEGER 上界之外的 LIMIT 绑参抛
        # OverflowError；调用方（monitor._keep_setting）已夹取，这里再兜一层
        # 直接调用方，避免一次裁剪把整轮监控打断。
        keep = max(1, min(int(keep), _SQLITE_INT_MAX))
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM quality_samples WHERE id NOT IN "
                "(SELECT id FROM quality_samples ORDER BY id DESC LIMIT ?)",
                (keep,),
            )
            return max(0, cur.rowcount or 0)

    def add_speed_test(self, record: dict[str, Any]) -> int:
        """存一条测速历史；字段来自 speedup.speed_record()。"""
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO speed_tests
                    (kind, mbps, streams, seconds, bytes, url, bloat_ms, grade)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(record.get("kind") or "download")[:20],
                    record.get("mbps"),
                    record.get("streams"),
                    record.get("seconds"),
                    record.get("bytes"),
                    str(record.get("url") or "")[:500],
                    record.get("bloat_ms"),
                    str(record.get("grade") or "")[:8],
                ),
            )
            rowid = cur.lastrowid
            return int(rowid) if rowid is not None else 0

    def list_speed_tests(self, limit: int = 20) -> list[dict[str, Any]]:
        """最近的测速记录（按时间倒序）。"""
        limit = max(1, min(int(limit), 2000))
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM speed_tests ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def clear_speed_tests(self) -> int:
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute("DELETE FROM speed_tests")
            return max(0, cur.rowcount or 0)

    def prune_speed_tests(self, keep: int = 2000) -> int:
        # 审查 storage-config-1：SQLite INTEGER 上界之外的 LIMIT 绑参抛
        # OverflowError；调用方（monitor._keep_setting）已夹取，这里再兜一层
        # 直接调用方，避免一次裁剪把整轮监控打断。
        keep = max(1, min(int(keep), _SQLITE_INT_MAX))
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM speed_tests WHERE id NOT IN "
                "(SELECT id FROM speed_tests ORDER BY id DESC LIMIT ?)",
                (keep,),
            )
            return max(0, cur.rowcount or 0)

    # ---------- usage samples ----------
    def add_usage_sample(self, account_id: int, sample: dict[str, Any]) -> int:
        """存一条会话用量采样；缺失字段保留 NULL，不伪造 0。"""
        account_id = sqlite_row_id(account_id, field="账号 ID")
        devices_raw = sample.get("devices")
        devices: int | None = None
        if devices_raw is not None:
            try:
                devices = _sqlite_int(int(devices_raw))
            except (TypeError, ValueError, OverflowError):
                devices = None
        with _WRITE_LOCK, self._connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO usage_samples
                    (account_id, online, sum_bytes, sum_seconds,
                     user_balance, wallet_balance, devices)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    account_id,
                    1 if sample.get("online") else 0,
                    # 审查 storage-config-2：入口处把越界整数清成 NULL，避免 sqlite3
                    # 绑定抛 OverflowError 把整批采样（或接口/CLI）带崩。
                    _sqlite_int(sample.get("sum_bytes")),
                    _sqlite_int(sample.get("sum_seconds")),
                    _sqlite_int(sample.get("user_balance")),
                    _sqlite_int(sample.get("wallet_balance")),
                    # 审查 P3-24：devices 缺失要保留 NULL，不能落成 0——「设备数未知」
                    # 与「0 台设备」在库里必须可区分，与同函数其它字段语义一致。
                    devices,
                ),
            )
            return int(cur.lastrowid or 0)

    def list_usage_samples(self, account_id: int = 0, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 2000))
        sql = "SELECT * FROM usage_samples"
        args: list[Any] = []
        if account_id:
            sql += " WHERE account_id = ?"
            args.append(sqlite_row_id(account_id, field="账号 ID"))
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(limit)
        with self._connection() as conn:
            return [dict(row) for row in conn.execute(sql, tuple(args))]

    def latest_usage_sample(self, account_id: int) -> dict[str, Any] | None:
        rows = self.list_usage_samples(account_id=account_id, limit=1)
        return rows[0] if rows else None

    def prune_usage_samples(self, keep: int = 2000) -> int:
        """每个账号各保留最新 keep 条采样。

        审查 P2-30：原来不分账号只留全局最新 keep 条——采样下限 60 秒时单个账号
        一天就有 1440 条，两个启用账号 2880 条/天 > 2000，每小时裁剪会把当天最早
        的样本删掉，daily_usage 的「今日增量」基线就丢了（用量被静默低估）。改成
        按账号分区保留：单账号 1440 条/天 < 2000，当天的基线至少留得住。
        """
        # 审查 storage-config-1：SQLite INTEGER 上界之外的 LIMIT 绑参抛
        # OverflowError；调用方（monitor._keep_setting）已夹取，这里再兜一层
        # 直接调用方，避免一次裁剪把整轮监控打断。
        keep = max(1, min(int(keep), _SQLITE_INT_MAX))
        with _WRITE_LOCK, self._connection() as conn:
            account_ids = [
                int(row[0])
                for row in conn.execute("SELECT DISTINCT account_id FROM usage_samples")
            ]
            removed = 0
            for account_id in account_ids:
                # (account_id, id DESC) 索引正好给这个子查询用
                cur = conn.execute(
                    "DELETE FROM usage_samples WHERE account_id = ? AND id NOT IN "
                    "(SELECT id FROM usage_samples WHERE account_id = ? "
                    "ORDER BY id DESC LIMIT ?)",
                    (account_id, account_id, keep),
                )
                removed += max(0, cur.rowcount or 0)
            return removed

    def usage_samples_since(
        self, since: str = "", account_id: int = 0, limit: int = 20000
    ) -> list[dict[str, Any]]:
        """按时间正序取采样，用于算「今日增量」。

        ts 是 `YYYY-MM-DD HH:MM:SS` 本地时间字符串，字符串比较即可筛选。
        正序是必须的：增量要按相邻两条做差，倒序会把方向算反。

        审查 P2-30：先按 id 倒序截出最近 limit 条再翻回正序——原来是正序 LIMIT，
        跨账号当天超过 limit 行时被截掉的反而是尾部最新样本。默认 20000 条：
        按 60 秒采样下限 1440 条/账号/天，够当天十几个账号的全量。
        """
        clauses: list[str] = []
        args: list[Any] = []
        if since:
            clauses.append("ts >= ?")
            args.append(str(since))
        if account_id:
            clauses.append("account_id = ?")
            args.append(sqlite_row_id(account_id, field="账号 ID"))
        sql = "SELECT * FROM usage_samples"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql = f"SELECT * FROM ({sql} ORDER BY id DESC LIMIT ?) ORDER BY id ASC"
        args.append(max(1, min(int(limit), 50000)))
        with self._connection() as conn:
            return [dict(row) for row in conn.execute(sql, tuple(args))]


def accounts_to_rows(accounts: Iterable[Account]) -> list[dict[str, Any]]:
    return [a.public() for a in accounts]


# ---------- 数据库完整性检查 / 备份 / 还原（审查 storage-config-11）


def _wal_sidecar(path: Path) -> Path:
    """同目录的 `<db>-wal` 旁挂文件路径。"""
    return path.with_name(path.name + "-wal")


def _shm_sidecar(path: Path) -> Path:
    """同目录的 `<db>-shm` 旁挂文件路径。"""
    return path.with_name(path.name + "-shm")


def _sqlite_is_wal(path: Path) -> bool:
    """读文件头 18/19 字节判断是否 WAL 模式（2 = WAL，1 = 传统回滚日志）。

    不打开 SQLite 连接，纯只读文件读：不依赖目录写权限，也不产生任何旁挂文件。
    """
    try:
        with open(path, "rb") as handle:
            header = handle.read(100)
    except OSError:
        return False
    return (
        len(header) >= 20
        and header[:16] == b"SQLite format 3\x00"
        and header[18] == 2
        and header[19] == 2
    )


_SNAPSHOT_ATTEMPTS = 5


def _temp_copy_connection(
    resolved: Path, *, include_wal: bool
) -> tuple[Path, sqlite3.Connection]:
    """把源库复制到私有临时目录并校验快照自洽，返回 (临时目录, 连接)。

    审查 review10 storage-config-1：
    - `include_wal=True`（只读目录 / 只读介质上 mode=ro 打不开的慢路径）：复制
      主文件与 -wal，在临时目录里用普通连接打开（SQLite 自行回放 -wal）；-shm
      不复制，打开时会按 -wal 重建。
    - `include_wal=False`（源目录无 -wal 且无 -shm 的静止 WAL 库）：只复制主文件，
      用 `mode=ro&immutable=1` 打开副本——immutable 只在确认没有写者（无 -wal 且
      无 -shm）时使用，绝不忽略可能存在的未 checkpoint WAL 内容；同时不在源目录
      留下 -shm/-wal，只读目录/只读介质上也能读。

    无论哪条路径，快照都要过一遍 PRAGMA quick_check：复制途中源库若正被并发
    checkpoint 改写，可能复制到半旧半新的 torn 快照，quick_check 会报错/抛异常，
    此时丢弃重新复制（最多 _SNAPSHOT_ATTEMPTS 次）；连续多次都不过（源库真损坏）
    则返回最后一次的连接，由调用方按损坏库口径报错。
    """
    for attempt in range(_SNAPSHOT_ATTEMPTS):
        temp_dir = Path(tempfile.mkdtemp(prefix="campusnet-dbcheck-"))
        try:
            temp_db = temp_dir / resolved.name
            shutil.copyfile(resolved, temp_db)
            if include_wal:
                wal = _wal_sidecar(resolved)
                if wal.exists():
                    # -wal 在检查与复制之间被并发 checkpoint 删掉时会抛
                    # FileNotFoundError，由 _open_readonly 重试（重走逻辑）。
                    shutil.copyfile(wal, _wal_sidecar(temp_db))
                conn = sqlite3.connect(temp_db, timeout=5)
            else:
                uri = temp_db.resolve().as_uri() + "?mode=ro&immutable=1"
                conn = sqlite3.connect(uri, uri=True, timeout=5)
            try:
                row = conn.execute("PRAGMA quick_check").fetchone()
                ok = bool(row and str(row[0]).lower() == "ok")
            except sqlite3.Error:
                ok = False
            if ok or attempt == _SNAPSHOT_ATTEMPTS - 1:
                return temp_dir, conn
            conn.close()
            shutil.rmtree(temp_dir, ignore_errors=True)
        except BaseException:
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise
    raise sqlite3.OperationalError(f"无法为数据库生成一致快照：{resolved}")


@contextmanager
def _open_readonly(path: Path) -> Iterator[sqlite3.Connection]:
    """只读打开 SQLite 供校验/备份使用（审查 review9 storage-config-1 / review10 storage-config-1）。

    优先让 SQLite 自己打开源库，不再用 exists→copyfile 抢文件：
    - 有 -wal 或 -shm（有写者 / 尚未 checkpoint 的改动）：普通 `mode=ro` 直接打开
      源库，由 SQLite 处理 -wal 回放、并发 checkpoint 与临时删文件；
    - 无 -wal 且无 -shm 的静止 WAL 库：把主文件复制到临时目录，用
      `mode=ro&immutable=1` 打开副本并 quick_check 校验（immutable 只在没有写者
      迹象时用；直接对可能随时被 checkpoint 改写的源库用 immutable 不加锁，会
      读到半改的页）；源目录不留 -shm/-wal；
    - 传统（DELETE 模式）库：普通 `mode=ro`。

    只有只读目录 / 只读介质上 `mode=ro` 打不开（`unable to open database file`）
    才退回「复制到临时目录」的慢路径；复制中途 -wal 被 checkpoint 删掉
    （FileNotFoundError / PermissionError）时重试一次（重新检查 -wal 后重走逻辑）。
    """
    resolved = path.resolve()
    temp_dir: Path | None = None
    conn: sqlite3.Connection | None = None
    try:
        for attempt in range(2):
            wal_exists = _wal_sidecar(resolved).exists()
            shm_exists = _shm_sidecar(resolved).exists()
            if not wal_exists and not shm_exists and _sqlite_is_wal(resolved):
                # 静止 WAL 库：走快照副本 + immutable（无写者时才用 immutable）
                try:
                    temp_dir, conn = _temp_copy_connection(
                        resolved, include_wal=False
                    )
                    break
                except (FileNotFoundError, PermissionError):
                    if attempt == 1:
                        raise
                    continue
            try:
                conn = sqlite3.connect(
                    resolved.as_uri() + "?mode=ro", uri=True, timeout=5
                )
                break
            except sqlite3.OperationalError:
                # 只读目录 / 只读介质：mode=ro 无法建/写 -shm 等 → 慢路径
                try:
                    temp_dir, conn = _temp_copy_connection(resolved, include_wal=True)
                    break
                except (FileNotFoundError, PermissionError):
                    if attempt == 1:
                        raise
        if conn is None:  # pragma: no cover - 循环内要么 break 要么 raise
            raise sqlite3.OperationalError(f"无法只读打开数据库：{resolved}")
        try:
            yield conn
        finally:
            conn.close()
    finally:
        if temp_dir is not None:
            shutil.rmtree(temp_dir, ignore_errors=True)


def integrity_check(path: Path | str | None = None) -> tuple[bool, str]:
    """只读打开数据库跑 PRAGMA quick_check，返回 (是否完整, 说明)。

    库文件损坏（断电、WAL 未落、磁盘故障）时 Store() 会抛裸的
    sqlite3.DatabaseError；doctor、db-backup、db-restore 先用这里给出可读结论，
    不直接甩 traceback。文件不存在视为通过（首次启动时才创建）。

    审查 review9 storage-config-1：WAL 库走 `_open_readonly`（无 -wal 用
    immutable=1，有 -wal 复制到临时目录），只读介质上也能校验，且不在可写目录
    里留下 -shm/-wal。
    """
    target = Path(path) if path is not None else db_path_default()
    if not target.exists():
        return True, "数据库尚未创建"
    try:
        with _open_readonly(target) as conn:
            row = conn.execute("PRAGMA quick_check").fetchone()
            result = str(row[0]) if row and row[0] is not None else ""
    except (sqlite3.Error, OSError, ValueError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if result.lower() == "ok":
        return True, "ok"
    return False, result or "PRAGMA quick_check 未返回 ok"


def _read_user_version(path: Path) -> int | None:
    """只读连接读 PRAGMA user_version；打不开/读不出返回 None（review9 storage-config-1）。"""
    try:
        with _open_readonly(path) as conn:
            row = conn.execute("PRAGMA user_version").fetchone()
    except (sqlite3.Error, OSError, ValueError):
        return None
    try:
        return int(row[0]) if row and row[0] is not None else None
    except (TypeError, ValueError):
        return None


def _restrict_db_file(path: Path) -> None:
    """POSIX 上把数据库/备份文件收紧到 0600（Windows 不看 POSIX 权限位，跳过）。"""
    if os.name != "posix":
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


_RESTORE_REQUIRED_TABLES = ("accounts", "settings", "events")


def _sqlite_tables(path: Path) -> set[str] | None:
    """读一个 SQLite 文件的表名集合；打不开/不是库返回 None（审查 storage-config-1）。

    审查 review9 storage-config-1：与 integrity_check 同一只读打开口径——不再用
    可写的 sqlite3.connect(path) 打开源备份（只读介质上的 WAL 库会失败，可写目录
    还会留下 -shm/-wal）。
    """
    try:
        with _open_readonly(path) as conn:
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
    except (sqlite3.Error, OSError, ValueError):
        return None
    return {str(row[0]) for row in rows if row and row[0] is not None}


def _copy_db_via_backup(src_path: Path, dst_path: Path) -> None:
    """用 sqlite3 backup API 把 src 落成自洽单文件 dst，含未 checkpoint 的 WAL 改动。

    审查 review10 storage-config-1：主路径用普通连接打开源库（只调 src.backup，
    不写源库）——由 SQLite 自己处理 WAL 回放、并发 checkpoint 与临时删文件；
    review9 的 mode=ro + copyfile 路径在监控进程并发写时会随机报
    FileNotFoundError / PermissionError。可写连接在只读目录 / 只读介质上打不开
    （OperationalError）时，才退回 `_open_readonly` 的只读路径（静止 WAL 用
    immutable=1，只读介质上的 -wal 用临时目录副本）。
    """

    def _backup(src_conn: sqlite3.Connection) -> None:
        dst_conn = sqlite3.connect(dst_path, timeout=10)
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()

    src_conn: sqlite3.Connection | None = None
    try:
        src_conn = sqlite3.connect(src_path, timeout=10)
        _backup(src_conn)
        return
    except sqlite3.OperationalError:
        pass
    finally:
        if src_conn is not None:
            src_conn.close()
    with _open_readonly(src_path) as ro_conn:
        _backup(ro_conn)


def _pre_restore_backup(dst_path: Path) -> Path | None:
    """还原前把现有库另存一份带时间戳的 .pre-restore 备份（审查 storage-config-1）。

    当前库不存在/0 字节或打不开（已损坏）时跳过；备份失败不阻断还原本身。
    """
    try:
        if not dst_path.is_file() or dst_path.stat().st_size == 0:
            return None
    except OSError:
        return None
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    # 审查 storage-config-6：备份文件必须在 sqlite3.connect 写库之前就以 0600 建好
    # （O_EXCL 预建），否则整库复制窗口内它是按 umask（常见 0644）对同机其他用户可读。
    backup: Path | None = None
    for attempt in range(8):
        suffix = f"-{secrets.token_hex(4)}" if attempt else ""
        candidate = dst_path.with_name(f"{dst_path.name}.pre-restore-{stamp}{suffix}.bak")
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        except OSError:
            return None
        os.close(fd)
        backup = candidate
        break
    if backup is None:
        return None
    try:
        _copy_db_via_backup(dst_path, backup)
    except (sqlite3.Error, OSError):
        try:
            if backup.exists():
                backup.unlink()
        except OSError:
            pass
        return None
    _restrict_db_file(backup)
    return backup


def backup_database(target: Path | str, *, source: Path | str | None = None) -> Path:
    """把数据库完整备份到 target，返回备份文件路径（审查 storage-config-11）。

    用 sqlite3 的 backup API 而不是直接复制文件：WAL 里还没 checkpoint 的改动
    也会一起带进备份，备份出来的库自洽可打开。备份里同样有加密凭据与设置，
    POSIX 上以 0600 落盘；目标与源是同一个文件时拒绝。

    审查 storage-config-1：先校验源是完整可用的 campusnet 库，再用「同目录随机名
    临时文件 → 成功后才 os.replace 到目标」的两阶段写法。任何失败只删临时文件，
    已存在的旧备份原样保留（旧实现先 unlink 目标，源库损坏时把上一份好备份清成 0 字节）。
    """
    # 审查 storage-config-5：source 与 target 一样做 expanduser，'~/data.db' 不能
    # 在 cwd 下当字面量 ~ 目录处理。
    src_path = Path(source).expanduser() if source is not None else db_path_default()
    dst_path = Path(target).expanduser()
    if not src_path.is_file():
        raise FileNotFoundError(f"数据库不存在：{src_path}")
    if dst_path.exists() and dst_path.resolve() == src_path.resolve():
        raise ValueError("备份目标不能是数据库本身")
    # 审查 storage-config-1：源库先过完整性 + 结构版本 + 必需表校验，不满足就
    # 直接报错，一个字节都不碰目标（空 SQLite 库 / 无关库不能产出「成功」的备份）。
    ok, detail = integrity_check(src_path)
    if not ok:
        raise ValueError(f"源数据库不是可用的 SQLite 数据库：{detail}")
    version = _read_user_version(src_path)
    if version is None:
        raise ValueError("源数据库读不出结构版本，不是可用的 campusnet 数据库")
    if version > SCHEMA_VERSION:
        raise ValueError(
            f"源数据库结构版本 {version} 高于当前支持的 {SCHEMA_VERSION}，拒绝备份"
        )
    # 审查 review8 storage-config-1：user_version=0 是引入 PRAGMA user_version
    # （93721d7）之前的老 campusnet 库——表结构与数据完整，Store.init_db 的迁移链
    # 能把它迁到当前版本，不能一刀切拒掉。是否 campusnet 库交给下面的必需表检查
    # （空库 / 无关库缺 accounts/settings/events 照样拒绝）。
    tables = _sqlite_tables(src_path)
    if tables is None:
        raise ValueError("源数据库无法读取表结构，拒绝备份")
    missing = [name for name in _RESTORE_REQUIRED_TABLES if name not in tables]
    if missing:
        raise ValueError(
            "源数据库不是 campusnet 数据库（缺少表：" + "、".join(missing) + "），拒绝备份"
        )
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp: Path | None = None
    for _ in range(8):
        candidate = dst_path.with_name(
            f".{dst_path.name}.backup.{secrets.token_hex(6)}.tmp"
        )
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        except OSError as exc:
            raise OSError(f"无法创建备份临时文件：{exc}") from exc
        os.close(fd)
        tmp = candidate
        break
    if tmp is None:
        raise RuntimeError("无法创建备份临时文件：连续重名")
    try:
        _copy_db_via_backup(src_path, tmp)
        tmp_ok, tmp_detail = integrity_check(tmp)
        if not tmp_ok:
            raise ValueError(f"备份结果校验失败：{tmp_detail}")
        _restrict_db_file(tmp)
        os.replace(tmp, dst_path)
    finally:
        for leftover in (
            tmp,
            Path(f"{tmp}-wal"),
            Path(f"{tmp}-shm"),
            Path(f"{tmp}-journal"),
        ):
            try:
                if leftover.exists():
                    leftover.unlink()
            except OSError:
                pass
    _restrict_db_file(dst_path)
    return dst_path


def restore_database(source: Path | str, *, target: Path | str | None = None) -> Path:
    """用备份文件替换数据库（默认替换当前库），返回还原后的库路径。

    审查 storage-config-11：先对备份做 quick_check 并拒绝还原比当前程序更新的
    结构版本；再写同目录临时文件、原子替换，最后清掉旧库遗留的 -wal / -shm /
    -journal——不回删的话旧 WAL 会被 SQLite 回放到新库上，库就又被带坏了。

    审查 storage-config-1：备份必须是 campusnet 库（结构版本 0..SCHEMA_VERSION 且
    含 accounts/settings/events 表；0 是旧版无 user_version 的库，还原后由 Store
    迁移到当前版本），0 字节文件或无关 SQLite 库直接拒绝；替换前
    自动把当前库另存为带时间戳的 .pre-restore 备份。
    审查 storage-config-3：旧旁挂文件在 os.replace 之前先改名移走，失败即中止。
    审查 storage-config-4：用 sqlite3 backup API 复制，带 -wal 的备份不丢未 checkpoint 改动。
    审查 storage-config-5：target 做 expanduser，'~/xxx.db' 不再在 cwd 建 ~ 目录。
    审查 storage-config-11：临时名随机 + O_EXCL（不 O_TRUNC），避免共享目录预置
    同名文件/链接或并发恢复互踩。
    """
    src_path = Path(source).expanduser()
    dst_path = Path(target).expanduser() if target is not None else db_path_default()
    if not src_path.is_file():
        raise FileNotFoundError(f"备份文件不存在：{src_path}")
    if dst_path.exists() and src_path.resolve() == dst_path.resolve():
        raise ValueError("备份文件不能是数据库本身")
    ok, detail = integrity_check(src_path)
    if not ok:
        raise ValueError(f"备份文件不是可用的 SQLite 数据库：{detail}")
    version = _read_user_version(src_path)
    if version is None:
        raise ValueError("备份文件读不出结构版本，不是可用的 campusnet 数据库备份")
    if version > SCHEMA_VERSION:
        raise ValueError(
            f"备份的数据库结构版本 {version} 高于当前支持的 {SCHEMA_VERSION}，拒绝还原"
        )
    # 审查 review8 storage-config-1：user_version=0 是 93721d7 之前的老 campusnet
    # 备份（当时 schema 不设 user_version），Store.init_db 能把还原后的库迁到当前
    # 版本；与 backup_database 同口径，是否有必需表交给下面的结构检查。
    tables = _sqlite_tables(src_path)
    if tables is None:
        raise ValueError("备份文件无法读取表结构，拒绝还原")
    missing = [name for name in _RESTORE_REQUIRED_TABLES if name not in tables]
    if missing:
        raise ValueError(
            "备份文件不是 campusnet 数据库（缺少表：" + "、".join(missing) + "），拒绝还原"
        )
    dst_path.parent.mkdir(parents=True, exist_ok=True)

    # 审查 storage-config-1：替换前把现有库另存一份，误还原时还能回退。
    _pre_restore_backup(dst_path)

    tmp: Path | None = None
    token = secrets.token_hex(6)
    for _ in range(8):
        candidate = dst_path.with_name(
            f"{dst_path.name}.restore.{secrets.token_hex(6)}.tmp"
        )
        try:
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        except OSError as exc:
            raise OSError(f"无法创建还原临时文件：{exc}") from exc
        os.close(fd)
        tmp = candidate
        break
    if tmp is None:
        raise RuntimeError("无法创建还原临时文件：连续重名")
    moved: list[tuple[Path, Path]] = []
    try:
        # 审查 storage-config-4：用 backup API 复制源库，源带 -wal 时未 checkpoint
        # 的改动也会一起进临时库（旧实现 shutil.copyfile 只拷主文件，静默丢 WAL）。
        _copy_db_via_backup(src_path, tmp)
        tmp_ok, tmp_detail = integrity_check(tmp)
        if not tmp_ok:
            raise ValueError(f"备份复制结果校验失败：{tmp_detail}")
        _restrict_db_file(tmp)

        # 审查 storage-config-3：旧库的 -wal/-shm/-journal 必须在 os.replace 之前
        # 改名移走——残留的旧 WAL 会被 SQLite 回放（覆写）到刚恢复的新库上。
        try:
            for suffix in ("-wal", "-shm", "-journal"):
                side = Path(f"{dst_path}{suffix}")
                if not side.exists():
                    continue
                hiding = side.with_name(f"{side.name}.old-{token}")
                os.replace(side, hiding)
                moved.append((side, hiding))
            os.replace(tmp, dst_path)
        except OSError as exc:
            # 还原失败则把移走的旧旁挂文件放回原位，保持原库原样。
            for original, hiding in reversed(moved):
                try:
                    os.replace(hiding, original)
                except OSError:
                    pass
            raise OSError(f"还原数据库失败：{type(exc).__name__}: {exc}") from exc
    finally:
        for leftover in (
            tmp,
            Path(f"{tmp}-wal"),
            Path(f"{tmp}-shm"),
            Path(f"{tmp}-journal"),
        ):
            try:
                if leftover.exists():
                    leftover.unlink()
            except OSError:
                pass
    # 移走的旧旁挂文件已不在 dst 的旁挂位置（不会被回放）；删不掉要报错而不是静默继续。
    cleanup_failed: list[str] = []
    for _original, hiding in moved:
        try:
            hiding.unlink()
        except OSError:
            cleanup_failed.append(str(hiding))
    _restrict_db_file(dst_path)
    if cleanup_failed:
        raise RuntimeError(
            "数据库已还原，但旧 WAL/日志残留文件删不掉，请手工删除："
            + "、".join(cleanup_failed)
        )
    return dst_path
