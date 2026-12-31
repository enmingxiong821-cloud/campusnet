"""故障排查包：把自检结果、最近事件、脱敏设置与日志打成 zip。

人在外面排查不了时，运行 ``campusnet bundle`` 得到一个小 zip：doctor JSON、
最近事件、最近日志尾部、账号与设置的脱敏副本，直接发给帮忙看的人即可。
凭据一律不进包：账号名与备注名打码；门户/探活 URL 去掉查询串与 userinfo；
事件正文与日志尾部里的账号名打码、URL 去查询串、敏感键值打码；notify / ddns 的
key、url、token 打码；附加字段里键名命中 stealth 敏感词表（token/key/secret/pass/
auth/session/credential 等）或带 capture/header 的整项打码。
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import stat
import sys
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlunsplit

from . import __version__, stealth
from . import capture as capture_mod
from .logging_setup import log_dir
from .urlsafe import safe_urlsplit

_SETTINGS_SECRET_HINTS = ("key", "url", "token", "secret", "password")
# 审查 security-surface-6：附加字段的键名词表与 stealth 落盘/事件正文同口径（pass /
# auth / session / credential / chksum / user_account 等），再补上排查包里特指的两项
# ——抓包模板 capture 与请求头 header。
_EXTRA_SECRET_HINTS = tuple(
    dict.fromkeys((*stealth.SENSITIVE_KEY_HINTS, "capture", "header"))
)


def _mask_username(name: str) -> str:
    # 审查 security-surface-4：打码实现收敛到 stealth.mask_name，删号匿名化与
    # bundle 用同一口径。
    return stealth.mask_name(name)


# ddns_config 是整体存在 settings 里的 dict，键名不含任何提示词，但里面有
# token_obf（密文）、key_id（阿里云 AccessKeyId / DNSPod SecretId）、zone 与
# 可能是带令牌 URL 或一条命令的 source_arg。按子键白名单脱敏：只有枚举/数值
# 这类无害子键露出，其余一律打码。
_DDNS_SAFE_KEYS = frozenset(
    {"provider", "domain", "domains", "record_type", "ttl", "interval", "enabled", "source"}
)


def _redact_ddns_config(value: Any) -> Any:
    if not isinstance(value, dict):
        return "***"
    source = str(value.get("source") or "")
    out: dict[str, Any] = {}
    for key, item in value.items():
        if key in _DDNS_SAFE_KEYS:
            out[key] = item
        elif key == "source_arg":
            # interface 的 source_arg 就是网卡名，可以露；api/command 可能是
            # 带 token 的 URL 或一条命令。
            out[key] = item if source == "interface" else ("***" if item not in ("", None) else item)
        else:
            out[key] = "***" if item not in ("", None) else item
    return out


def _redact_setting(key: str, value: Any) -> Any:
    low = str(key).lower()
    if any(hint in low for hint in _SETTINGS_SECRET_HINTS):
        return "***" if value not in ("", None) else value
    if low == "ddns_config":
        return _redact_ddns_config(value)
    if isinstance(value, dict):
        return {k: _redact_setting(k, v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_setting(key, item) for item in value]
    return value


def _redact_settings(settings: dict[str, Any]) -> dict[str, Any]:
    return {key: _redact_setting(key, value) for key, value in settings.items()}


def _strip_url_secrets(value: Any) -> Any:
    """去掉 URL 的查询串/片段与 userinfo，避免令牌随排查包外泄（审查 P2-7）。"""
    text = str(value or "")
    if not text:
        return text
    try:
        parts = safe_urlsplit(text)
    except ValueError:
        return "***"
    if not parts.scheme and not parts.netloc:
        return text
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _account_mask_map(accounts: Any) -> dict[str, str]:
    """账号名/用户名 → 打码后的形态，供事件正文替换（审查 security-surface-4）。"""
    mapping: dict[str, str] = {}
    for item in accounts or []:
        for raw in (getattr(item, "username", ""), getattr(item, "name", "")):
            text = str(raw or "")
            if len(text) >= 2:
                mapping.setdefault(text, _mask_username(text))
    return mapping


def _deleted_account_mask_map(store: Any) -> dict[str, str]:
    """已删账号的 name/username → 打码形态（审查 security-surface-9）。

    账号删掉后 _account_mask_map 不再含旧姓名/学号，历史日志尾部会原样带出；
    从 storage 的 tombstone 读回来并进日志/事件的全局 name_map。
    """
    try:
        aliases = store.deleted_account_aliases()
    except Exception:  # noqa: BLE001 - 旧 store / 打桩没有该方法时按空表
        return {}
    mapping: dict[str, str] = {}
    for raw in aliases or []:
        text = str(raw or "")
        if len(text) >= 2:
            mapping.setdefault(text, _mask_username(text))
    return mapping


def _fallback_mask_map_from_db() -> dict[str, str]:
    """store 不可用（CLI 在数据库打不开时传 store=None）时的只读兜底（审查 security-surface-3）。

    直接从默认库文件以只读 URI 读账号 name/username 与删号 tombstone；打不开 /
    读不出就返回空表，绝不在排查包路径上新建或改写库文件。
    """
    try:
        from .paths import db_path as default_db_path

        db = Path(default_db_path())
        if not db.is_file():
            return {}
        uri = db.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=2)
    except Exception:  # noqa: BLE001 - 兜底读不到就按无映射处理
        return {}
    try:
        from .storage import _DELETED_ALIASES_KEY

        mapping: dict[str, str] = {}
        try:
            rows = conn.execute("SELECT name, username FROM accounts").fetchall()
        except sqlite3.Error:
            rows = []
        for row in rows:
            for raw in row:
                text = str(raw or "")
                if len(text) >= 2:
                    mapping.setdefault(text, _mask_username(text))
        try:
            alias_row = conn.execute(
                "SELECT value FROM settings WHERE key = ?", (_DELETED_ALIASES_KEY,)
            ).fetchone()
        except sqlite3.Error:
            alias_row = None
        if alias_row is not None:
            try:
                parsed = json.loads(alias_row[0])
            except (TypeError, ValueError):
                parsed = None
            if isinstance(parsed, list):
                for item in parsed:
                    text = str(item or "")
                    if len(text) >= 2:
                        mapping.setdefault(text, _mask_username(text))
        return mapping
    except Exception:  # noqa: BLE001
        return {}
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


_URL_RE = re.compile(r"https?://[^\s<>\"']+")


# 事件正文开头的「账号名: ...」前缀（monitor 写事件常带 f"{account.name}: "）。
_EVENT_PREFIX_RE = re.compile(r"^\s*([^\n:：]{1,60}?)\s*[:：]\s")
_NOT_NAME_PREFIXES = frozenset({"http", "https", "ftp", "file"})


def _orphan_event_mask_map(events: Any, accounts: Any) -> dict[Any, dict[str, str]]:
    """security-surface-4 / fix-regressions-3：按 account_id 收集孤儿事件的前缀打码表。

    返回 ``{account_id: {前缀: 打码形态}}``。以前返回一张全局表并并进 name_map，
    任意「前缀: 」都会被当账号名在**所有**账号的事件与日志里全局替换（通用短语
    「登录失败: 」「网络质量持续偏低: 」会污染其它账号的正常文案）。现在每张表
    只作用于该 account_id 自己的事件，不再外溢。
    """
    known = {getattr(item, "id", None) for item in accounts or []}
    mapping: dict[Any, dict[str, str]] = {}
    for event in events or []:
        if not isinstance(event, dict):
            continue
        account_id = event.get("account_id")
        if account_id is None or account_id in known:
            continue
        match = _EVENT_PREFIX_RE.match(str(event.get("message") or ""))
        if not match:
            continue
        prefix = match.group(1).strip()
        # 排除 URL/IP/域名/路径这类不是账号名的前缀；纯数字学号（如 20231234567）保留。
        if (
            len(prefix) < 2
            or "/" in prefix
            or "\\" in prefix
            or prefix.lower() in _NOT_NAME_PREFIXES
            or ("." in prefix and any(ch.isdigit() for ch in prefix) and " " not in prefix)
        ):
            continue
        mapping.setdefault(account_id, {}).setdefault(prefix, _mask_username(prefix))
    return mapping


def _redact_event_text(text: str, name_map: dict[str, str]) -> str:
    """事件正文脱敏：账号名打码、URL 去查询串/userinfo、敏感 KV 打码。

    审查 security-surface-4：事件 message 常以 ``f"{account.name}: ..."`` 开头，
    探活失败还会带上带完整查询串的 Location，原样打进排查包等于把学号/姓名与
    令牌发给了外部帮排查的人。
    security-surface-2：与 storage.add_event / logging_setup 同口径调用
    stealth.redact（同一份词表 + JSON 引号键 + {MD5}/{SRBX1} 密文），再走
    capture._scrub_kv 把遮罩统一成 ***。
    security-surface-7：排查包是要发给外部帮排查的，脱敏不能受 stealth_redact
    （日志落盘开关）影响，所以这里用 redact 而不是 scrub。
    """
    out = _mask_account_names(str(text or ""), name_map)
    out = _URL_RE.sub(lambda match: str(_strip_url_secrets(match.group(0))), out)
    out = stealth.redact(out)
    out, _hit = capture_mod._scrub_kv(out)
    return out


def _mask_account_names(text: str, name_map: dict[str, str] | None) -> str:
    """把正文里的账号名/用户名换成打码形态（长的先换，避免短串先吃掉长串）。"""
    out = text
    for raw in sorted(name_map or {}, key=len, reverse=True):
        if raw and raw in out:
            out = out.replace(raw, name_map[raw])
    return out


def _redact_log_text(text: str, name_map: dict[str, str] | None = None) -> str:
    """日志尾部落包前再脱敏一遍（兜住直写/旧日志的明文）。

    与事件正文同一条链：账号名打码（审查 security-surface-9，doctor/CLI 的
    「探活 学号」会经 print 落进日志）→ URL 去查询串（审查 security-surface-10）
    → stealth.redact（审查 security-surface-7，不随 stealth_redact 开关关闭）。
    """
    out = _mask_account_names(str(text or ""), name_map)
    out = _URL_RE.sub(lambda match: str(_strip_url_secrets(match.group(0))), out)
    out = stealth.redact(out)
    out, _hit = capture_mod._scrub_kv(out)
    return out


def _redact_extra_value(key: str, value: Any) -> Any:
    """security-surface-7：附加字段里的 URL/查询串值同样去查询串与打码敏感参数。"""
    low = str(key).lower()
    if any(hint in low for hint in _EXTRA_SECRET_HINTS):
        return "***"
    if isinstance(value, dict):
        return {str(k): _redact_extra_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_extra_value(key, item) for item in value]
    if not isinstance(value, str):
        return value
    text_value = value
    if text_value.lower().startswith(("http://", "https://")):
        text_value = _strip_url_secrets(text_value)
    text_value, _hit = capture_mod._scrub_kv(text_value)
    return text_value


def _redact_event(
    event: Any,
    name_map: dict[str, str],
    orphan_maps: dict[Any, dict[str, str]] | None = None,
) -> Any:
    if not isinstance(event, dict):
        return event
    out = dict(event)
    # 审查 fix-regressions-3：孤儿事件前缀只对同一 account_id 的事件生效。
    own_map = name_map
    if orphan_maps:
        extra = orphan_maps.get(event.get("account_id"))
        if extra:
            own_map = dict(name_map)
            own_map.update(extra)
    for key in ("message", "detail"):
        if isinstance(out.get(key), str):
            out[key] = _redact_event_text(out[key], own_map)
    return out


def _redact_account(public: dict[str, Any]) -> dict[str, Any]:
    out = dict(public)
    out["username"] = _mask_username(str(out.get("username") or ""))
    # 审查 P2-7：备注名常被直接填成学号/姓名，与 username 一样打码；
    # portal_url / probe_url 的查询串可能带 token，整段去掉。
    if "name" in out:
        out["name"] = _mask_username(str(out.get("name") or ""))
    for key in ("portal_url", "probe_url"):
        if key in out:
            out[key] = _strip_url_secrets(out.get(key))
    extra = out.get("extra_fields") if isinstance(out.get("extra_fields"), dict) else {}
    out["extra_fields"] = {
        key: _redact_extra_value(key, value) for key, value in extra.items()
    }
    return out


def _tail(path: Path, max_lines: int) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return "\n".join(lines[-max(1, int(max_lines)) :])


def _latest_logs(limit: int) -> list[Path]:
    if limit <= 0:
        return []
    try:
        files = sorted(log_dir().glob("campusnet-*.log"))
    except OSError:
        return []
    return files[-limit:]


def build_bundle(
    out_path: Path | str = "campusnet-bundle.zip",
    *,
    store: Any = None,
    events_limit: int = 100,
    lines: int = 400,
    log_files: int = 3,
) -> dict[str, Any]:
    """写故障排查 zip，返回 {path, size, files}。"""
    target = Path(out_path).expanduser()
    if target.suffix.lower() != ".zip":
        target = target.with_name(target.name + ".zip")
    target.parent.mkdir(parents=True, exist_ok=True)
    entries: dict[str, str] = {
        "info.json": json.dumps(
            {
                "version": __version__,
                "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "platform": sys.platform,
            },
            ensure_ascii=False,
            indent=2,
        )
    }
    from . import doctor as doctor_mod

    try:
        # 审查 security-surface-7：doctor 的 detail 带本机绝对路径（含用户名）、
        # 令牌与密钥文件位置；逐项过 stealth.redact（home → ~）再落包，不能因为
        # 用户在隐身设置里关了 redact 就把主机标识带出去。
        entries["doctor.json"] = json.dumps(
            [
                {
                    "name": item.name,
                    "status": item.status,
                    "detail": stealth.redact(item.detail),
                }
                for item in doctor_mod.run(probe=False)
            ],
            ensure_ascii=False,
            indent=2,
        )
    except Exception as exc:  # noqa: BLE001 - 自检坏了也要出包
        entries["doctor.json"] = json.dumps(
            [{"error": stealth.redact(f"{type(exc).__name__}: {exc}")}],
            ensure_ascii=False,
        )
    # 账号名/用户名 → 打码形态；没有 store（或没读成账号）时是空表，日志尾部照常脱敏。
    name_map: dict[str, str] = {}
    if store is None:
        # 审查 security-surface-3：CLI 在数据库打不开时传 store=None，仍尝试从默认库
        # 只读读账号名/tombstone，能读到多少就遮多少。
        name_map.update(_fallback_mask_map_from_db())
    else:
        accounts: list[Any] = []
        accounts_ok = True
        try:
            accounts = list(store.list_accounts())
            entries["accounts.json"] = json.dumps(
                [_redact_account(item.public()) for item in accounts],
                ensure_ascii=False,
                indent=2,
            )
        except Exception as exc:  # noqa: BLE001
            accounts_ok = False
            entries["accounts.json"] = json.dumps([{"error": str(exc)}])
        # 审查 security-surface-3：name_map 的构建移出 events 的 try——list_events
        # 抛错（库锁住 / 事件表损坏）时账号名与删号 tombstone 映射仍必须生效，日志
        # 尾部照样打码；accounts 读取失败时 accounts 为空表，也至少先并入 tombstone。
        name_map = _account_mask_map(accounts)
        # 审查 security-surface-9：删号后历史日志仍可能带旧姓名/学号，tombstone
        # 并进全局映射表（事件与日志都遮）。
        name_map.update(_deleted_account_mask_map(store))
        if not accounts_ok and not name_map:
            name_map.update(_fallback_mask_map_from_db())
        try:
            events = list(store.list_events(limit=max(1, int(events_limit))))
            # security-surface-4 / fix-regressions-3：已删除账号的孤儿事件按正文前缀
            # 补打码，但每张表只作用于该 account_id 自己的事件（不再并进全局 name_map）。
            orphan_maps = _orphan_event_mask_map(events, accounts)
            entries["events.json"] = json.dumps(
                [_redact_event(item, name_map, orphan_maps) for item in events],
                ensure_ascii=False,
                indent=2,
            )
        except Exception as exc:  # noqa: BLE001
            entries["events.json"] = json.dumps([{"error": str(exc)}])
        try:
            entries["settings.json"] = json.dumps(
                _redact_settings(store.all_settings()), ensure_ascii=False, indent=2
            )
        except Exception as exc:  # noqa: BLE001
            entries["settings.json"] = json.dumps({"error": str(exc)})
    # security-surface-9：日志尾部与事件正文同一份账号名映射（doctor 的「探活 学号」
    # 经 print 落进日志，只脱敏事件不管日志等于把学号原样打进排查包）。
    for path in _latest_logs(max(0, int(log_files))):
        entries[f"logs/{path.name}"] = _redact_log_text(_tail(path, lines), name_map)
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, text in entries.items():
            archive.writestr(name, text.encode("utf-8"))
    if os.name == "posix":
        # 审查 security-surface-10：排查包里有日志尾部/事件/settings/doctor 路径，
        # 与日志、凭据导出、截图同一口径收紧到 0600（只摘组/其他位，不放大）。
        try:
            mode = stat.S_IMODE(target.stat().st_mode)
            os.chmod(target, mode & ~0o077)
        except OSError:
            pass
    return {
        "path": str(target),
        "size": target.stat().st_size,
        "files": sorted(entries.keys()),
    }
