"""账号凭据的可移植导出/导入。

为什么需要它：Windows 上密码走 DPAPI，绑定当前用户与这台机器；备份
`database/campusnet.db` 并不能在重装系统或换机后恢复密码。这里把账号
（含明文密码）打包成只受口令保护的封套，用于迁移。

导入策略是「同名 + 同账号覆盖，其余新增」，重复导入不会产生重复账号。
"""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import crypto
from .storage import Account
from .urlsafe import safe_urlsplit

KIND = "campusnet-credentials"

#: 与 server._account_from_payload 共用的账号字段白名单/范围（审查 P3-5）。
LOGIN_MODES = (
    "http", "browser", "manual", "auto", "srun", "eportal", "drcom", "ruijie",
    "pppoe", "dot1x",
)
password_MODES = ("plain", "base64", "md5", "md5_base64", "sha256")
MIN_RETRIES = 1
MAX_RETRIES = 20


def validate_account(account: Account) -> str | None:
    """校验账号字段不变量；返回中文错误说明，合法返回 None。

    审查 P3-5：API 建号/改号与凭据导入共用同一份校验，导入不能再绕过
    login_mode / 密码编码白名单、URL scheme 与 max_retries 范围检查。
    """
    if not str(account.name or "").strip():
        return "账号名称不能为空"
    interface = str(account.interface or "")
    if len(interface) > 64 or any(ch in interface for ch in "\r\n\t"):
        return "网卡名不合法（最多 64 字符，不含控制字符）"
    if account.login_mode not in LOGIN_MODES:
        return f"不支持的登录模式: {account.login_mode}"
    # pppoe / dot1x 不走 Web 门户：portal_url 可以留空；给了仍按 http/https 校验
    link_mode = account.login_mode in ("pppoe", "dot1x")
    if not account.portal_url and not link_mode:
        return "门户地址不能为空"
    if account.portal_url:
        # 审查 review6 security-core-1：与 server._endpoint_of 同口径——含反斜杠/
        # 空白/控制字符或 userinfo 的门户地址在 Chromium 眼里可能落到另一个主机
        # （反斜杠截断 authority），凭据导入（CLI 路径）不能绕过 API 的 400 校验。
        url = str(account.portal_url)
        if any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
            return "门户地址不能包含反斜杠、空白或控制字符"
        try:
            parsed = safe_urlsplit(url)
        except ValueError:
            return "门户地址格式不合法"
        if parsed.username is not None or parsed.password is not None:
            return "门户地址不能包含 userinfo（user:pass@）"
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return "门户地址必须是 http:// 或 https:// 开头的绝对地址"
    if account.probe_url:
        try:
            probe_parts = safe_urlsplit(account.probe_url)
        except ValueError:
            return "探活地址格式不合法"
        if probe_parts.scheme not in ("http", "https") or not probe_parts.netloc:
            return "探活地址必须是 http(s):// 开头的绝对地址"
    if account.password_mode not in password_MODES:
        return f"不支持的密码编码方式: {account.password_mode}"
    if isinstance(account.max_retries, bool) or not isinstance(account.max_retries, int):
        return "max_retries 必须是整数"
    if not MIN_RETRIES <= account.max_retries <= MAX_RETRIES:
        return "max_retries 应在 1–20 之间"
    return None

#: 导出包含的字段；last_state / last_checked_at 这类运行态刻意不带走。
_FIELDS = (
    "name",
    "portal_url",
    "probe_url",
    "username",
    "password",
    "username_field",
    "password_field",
    "password_mode",
    "login_mode",
    "interface",
    "extra_fields",
    "submit_button",
    "max_retries",
    "enabled",
)

ExportError = crypto.CredentialExportError


class CredentialFileError(ExportError):
    """导出文件本身有问题：读不到、不是 JSON、不是本程序的封套。"""


@dataclass
class ImportReport:
    created: int = 0
    updated: int = 0
    skipped: int = 0
    dry_run: bool = False
    # 审查 P3-5：跳过原因逐条留档，导入者能看出是哪条记录、为什么被拒。
    skipped_reasons: list[str] = field(default_factory=list)

    def summary(self) -> str:
        prefix = "（试运行，未写入数据库）" if self.dry_run else ""
        text = (
            f"{prefix}新增 {self.created} 个，更新 {self.updated} 个，"
            f"跳过 {self.skipped} 个。"
        )
        if self.skipped_reasons:
            text += f"（跳过原因：{'；'.join(self.skipped_reasons)}）"
        return text


def _record(account: Account) -> dict[str, Any]:
    return {name: getattr(account, name) for name in _FIELDS}


def export_accounts(
    store: Any, passphrase: str, *, iterations: int = crypto.EXPORT_ITERATIONS
) -> dict[str, Any]:
    """把库里的账号（含明文密码）打包成口令保护的封套。"""
    payload = json.dumps(
        {
            "kind": KIND,
            "exported_at": datetime.now().isoformat(timespec="seconds"),
            "accounts": [_record(item) for item in store.list_accounts()],
        },
        ensure_ascii=False,
        sort_keys=True,
    ).encode("utf-8")
    envelope = crypto.encrypt_blob(payload, passphrase, iterations=iterations)
    envelope["kind"] = KIND
    return envelope


def write_export(envelope: dict[str, Any], path: Path | str) -> Path:
    """原子写入，并在 POSIX 上收紧到 0600——它等价于一份明文口令。"""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    # 审查 P3-6：临时名随机 + O_EXCL（不设 O_TRUNC），避免可预测的 .tmp 被
    # 预先放符号链接/已有文件截断，也避免并发导出互相覆盖；与 auth.py 一致。
    temp = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(temp, flags, 0o600), "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            try:
                os.fsync(stream.fileno())
            except OSError:
                pass
        temp.replace(target)
        if os.name == "posix":
            os.chmod(target, 0o600)
    finally:
        try:
            temp.unlink()
        except OSError:
            pass
    return target


def _reject_json_constant(name: str) -> Any:
    """json.loads 的 parse_constant：标准 JSON 不允许 Infinity / NaN（审查 storage-config-5）。

    导出文件的 KDF iterations 写成 Infinity 时，若放行这个常量，下游 int() 会抛裸
    OverflowError；在解析入口统一按 CredentialFileError 拒绝，与 crypto.decrypt_blob
    的防线一致。
    """
    raise ValueError(f"不支持的 JSON 数值: {name}")


def read_export(path: Path | str) -> dict[str, Any]:
    source = Path(path)
    try:
        raw = source.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        # 审查 security-surface-6：UnicodeDecodeError 是 ValueError 子类而不是 OSError，
        # GBK/ANSI 或被记事本改坏的导出文件会抛裸解码异常穿透到 CLI traceback。
        raise CredentialFileError(f"导出文件不是 UTF-8 文本：{exc}") from exc
    except OSError as exc:
        raise CredentialFileError(f"读不到导出文件：{exc}") from exc
    try:
        envelope = json.loads(raw, parse_constant=_reject_json_constant)
    except RecursionError as exc:
        # 审查 review8 storage-config-3：超深嵌套（如 '[' * 200000）的 JSON 让
        # 解码器抛 RecursionError（RuntimeError 子类，不是 ValueError），以前裸穿透到
        # CLI 落到通用异常兜底报「错误：RecursionError」退出 1，这里统一转成
        # CredentialFileError（CLI 退 2）。
        raise CredentialFileError("导出文件不是合法 JSON：嵌套过深") from exc
    except ValueError as exc:  # 含 json.JSONDecodeError（其子类）
        raise CredentialFileError(f"导出文件不是合法 JSON：{exc}") from exc
    if not isinstance(envelope, dict) or envelope.get("kind") != KIND:
        raise CredentialFileError("这不是校园网自连的凭据导出文件")
    return envelope


def decrypt_export(envelope: dict[str, Any], passphrase: str) -> list[Any]:
    """先解密并解析导出封套，返回账号记录列表；全程不碰数据库。

    审查 review9 storage-config-2：口令不对 / 明文损坏在这里就抛 ExportError，
    CLI 能在构造 Store（mkdir + init_db + 迁移）之前把错误报出来，错误口令的
    导入不再产生任何磁盘副作用。
    """
    plain = crypto.decrypt_blob(envelope, passphrase)
    try:
        data = json.loads(plain.decode("utf-8"))
    except RecursionError as exc:
        # 审查 review8 storage-config-3：封套能解出口令、但明文是超深嵌套 JSON 时，
        # json.loads 抛 RecursionError（不是 JSONDecodeError），同样归到
        # CredentialFileError / ExportError，调用方与 CLI 都不会收到裸异常。
        raise CredentialFileError("导出内容解析失败：嵌套过深") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CredentialFileError(f"导出内容解析失败：{exc}") from exc
    records = data.get("accounts") if isinstance(data, dict) else None
    if not isinstance(records, list):
        raise CredentialFileError("导出内容里没有账号列表")
    return records


def existing_accounts(db_path: Path | str) -> dict[tuple[str, str], int]:
    """只读读取已有账号映射（review9 storage-config-2 / review10 storage-config-2）。

    --dry-run 必须是只读诊断：旧实现无条件构造 Store()，库不存在时建出 106KB
    的库、旧版库顺手迁移并改 user_version。这里复用 storage._open_readonly
    只查 accounts 表（静止 WAL 库 immutable=1、有写者 mode=ro、只读介质走临时
    副本），不建库、不迁移、不改 user_version，也不在数据目录留下 -shm/-wal；
    库不存在返回空映射。
    """
    path = Path(db_path)
    if not path.exists():
        return {}
    from .storage import _open_readonly

    try:
        with _open_readonly(path) as conn:
            try:
                rows = conn.execute("SELECT id, name, username FROM accounts").fetchall()
            except sqlite3.OperationalError as exc:
                if "no such table" in str(exc).lower():
                    # 空库 / 尚未建表的库：等同于没有任何已有账号（Store 会把它建成空库）
                    return {}
                raise ExportError(f"读不到现有数据库：{exc}") from exc
    except (sqlite3.Error, OSError) as exc:
        raise ExportError(f"读不到现有数据库：{exc}") from exc
    return {
        (str(name or ""), str(username or "")): int(account_id)
        for account_id, name, username in rows
    }


def import_records(
    store: Any | None,
    records: list[Any],
    *,
    dry_run: bool = False,
    existing: dict[tuple[str, str], int] | None = None,
) -> ImportReport:
    """把已解密的记录合入数据库；dry_run / 已有映射由调用方决定是否打开 Store。"""
    if not dry_run and store is None:
        raise ExportError("导入需要数据库连接")
    if existing is None:
        if store is None:
            existing = {}
        else:
            existing = {
                (item.name, item.username): item.id for item in store.list_accounts()
            }
    report = ImportReport(dry_run=dry_run)
    for item in records:
        account, reason = _account_from_record(item)
        if account is None:
            report.skipped += 1
            report.skipped_reasons.append(reason)
            continue
        key = (account.name, account.username)
        target = existing.get(key)
        if target is None:
            report.created += 1
            if dry_run:
                # 审查 review10 storage-config-3：试运行也给新键占位（0 表示「本批新建」，
                # 不会被当成已有 id 用于更新），同一批里后续同 (name, username) 的记录
                # 按「更新」计数，与真实导入（store.add_account 返回值写回 existing）一致。
                existing[key] = 0
            else:
                existing[key] = store.add_account(account)
        else:
            report.updated += 1
            if not dry_run:
                account.id = target
                store.update_account(target, account)
    return report


def import_accounts(
    store: Any,
    envelope: dict[str, Any],
    passphrase: str,
    *,
    dry_run: bool = False,
) -> ImportReport:
    records = decrypt_export(envelope, passphrase)
    return import_records(store, records, dry_run=dry_run)


def _account_from_record(item: object) -> tuple[Account | None, str]:
    """把导出里的一条记录还原成 Account；非法记录返回 (None, 原因)。

    审查 P3-5：与 API 建号共用 validate_account，未知 login_mode / 密码编码、
    非 http(s) URL、越界 max_retries 不再静默入库。max_retries 越界按 1–20 夹取，
    与 monitor 侧对存量脏值「夹取而不是拒绝」的口径一致。
    """
    if not isinstance(item, dict):
        return None, "记录不是 JSON 对象"

    def take(key: str, default: Any = "") -> Any:
        # 审查 security-surface-5：显式 JSON null 与缺省同义——以前 str(None) 会把
        # username / password / 字段名写成字面量 "None" 覆盖已有账号；与
        # server._account_from_payload 的 take() 同口径。
        value = item.get(key, default)
        return default if value is None else value

    try:
        name = str(take("name", "")).strip()
        portal_url = str(take("portal_url", "")).strip()
        username = str(take("username", "")).strip()
        # 审查 security-core-4：portal_url / username 是否必填交给下面的
        # validate_account（pppoe/dot1x 允许空 portal_url，API 也允许空 username），
        # 这里只留名称预检，避免导出→导入静默丢掉合法账号。
        if not name:
            return None, "缺少账号名称"
        # 审查 security-surface-5：密码与 server 口径一致——只接受字符串或 JSON null，
        # null/缺省 = 空密码，非字符串（数字/布尔）按单条跳过而不是 str() 成怪值。
        raw_pass = item.get("password")
        if raw_pass is None:
            password = ""
        elif not isinstance(raw_pass, str):
            return None, "password 必须是字符串"
        else:
            password = raw_pass
        probe_url = str(take("probe_url", "") or "").strip() or Account.probe_url
        raw_retries = item.get("max_retries")
        if raw_retries in (None, ""):
            max_retries = 3
        else:
            try:
                max_retries = int(raw_retries)
            except (TypeError, ValueError, OverflowError):
                # 审查 security-core-6 收尾：JSON 的 Infinity/超大浮点（int(inf) 抛
                # OverflowError）按单条跳过，不能让整批 import_accounts 崩掉。
                return None, "max_retries 必须是整数"
        max_retries = max(MIN_RETRIES, min(MAX_RETRIES, max_retries))
        raw_enabled = take("enabled", True)
        enabled = raw_enabled if isinstance(raw_enabled, bool) else bool(raw_enabled)
        account = Account(
            name=name,
            portal_url=portal_url,
            probe_url=probe_url,
            username=username,
            password=password,
            username_field=str(take("username_field", "")),
            password_field=str(take("password_field", "")),
            password_mode=str(take("password_mode", "") or "plain"),
            login_mode=str(take("login_mode", "") or "http"),
            interface=str(take("interface", "") or "").strip(),
            submit_button=str(take("submit_button", "")),
            max_retries=max_retries,
            enabled=enabled,
        )
    except (TypeError, ValueError) as exc:
        return None, f"字段类型不合法：{exc}"
    reason = validate_account(account)
    if reason:
        return None, reason
    extra = item.get("extra_fields")
    account.extra_fields = (
        {str(key): ("" if value is None else str(value)) for key, value in extra.items()}
        if isinstance(extra, dict)
        else {}
    )
    return account, ""
