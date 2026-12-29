"""故障排查包：把自检结果、最近事件、脱敏设置与日志打成 zip。

人在外面排查不了时，运行 ``campusnet bundle`` 得到一个小 zip：doctor JSON、
最近事件、最近日志尾部、账号与设置的脱敏副本，直接发给帮忙看的人即可。
凭据一律不进包：账号名与备注名打码；门户/探活 URL 去掉查询串与 userinfo；
事件正文里的账号名打码、URL 去查询串、敏感键值打码；notify / ddns 的
key、url、token 打码；附加字段里名字带 token/key/secret/capture/header 的整项打码。
"""

from __future__ import annotations

import json
import re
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
_EXTRA_SECRET_HINTS = (
    "token",
    "key",
    "secret",
    "capture",
    "cookie",
    "header",
    "password",
    "upass",
    "pwd",
)


def _mask_username(name: str) -> str:
    text = str(name or "")
    if len(text) <= 2:
        return "*" * len(text)
    if len(text) <= 6:
        return text[0] + "*" * (len(text) - 2) + text[-1]
    return text[:2] + "*" * (len(text) - 4) + text[-2:]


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


_URL_RE = re.compile(r"https?://[^\s<>\"']+")


def _redact_event_text(text: str, name_map: dict[str, str]) -> str:
    """事件正文脱敏：账号名打码、URL 去查询串/userinfo、敏感 KV 打码。

    审查 security-surface-4：事件 message 常以 ``f"{account.name}: ..."`` 开头，
    探活失败还会带上带完整查询串的 Location，原样打进排查包等于把学号/姓名与
    令牌发给了外部帮排查的人。
    """
    out = str(text or "")
    for raw in sorted(name_map, key=len, reverse=True):
        if raw and raw in out:
            out = out.replace(raw, name_map[raw])
    out = _URL_RE.sub(lambda match: str(_strip_url_secrets(match.group(0))), out)
    out, _hit = capture_mod._scrub_kv(out)
    return out


def _redact_log_text(text: str) -> str:
    """security-surface-2：日志尾部落包前再脱敏一遍（兜住直写/旧日志的明文）。"""
    out = stealth.scrub(text)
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


def _redact_event(event: Any, name_map: dict[str, str]) -> Any:
    if not isinstance(event, dict):
        return event
    out = dict(event)
    for key in ("message", "detail"):
        if isinstance(out.get(key), str):
            out[key] = _redact_event_text(out[key], name_map)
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
        entries["doctor.json"] = doctor_mod.render(doctor_mod.run(probe=False), as_json=True)
    except Exception as exc:  # noqa: BLE001 - 自检坏了也要出包
        entries["doctor.json"] = json.dumps([{"error": f"{type(exc).__name__}: {exc}"}])
    if store is not None:
        accounts: list[Any] = []
        try:
            accounts = list(store.list_accounts())
            entries["accounts.json"] = json.dumps(
                [_redact_account(item.public()) for item in accounts],
                ensure_ascii=False,
                indent=2,
            )
        except Exception as exc:  # noqa: BLE001
            entries["accounts.json"] = json.dumps([{"error": str(exc)}])
        try:
            name_map = _account_mask_map(accounts)
            entries["events.json"] = json.dumps(
                [
                    _redact_event(item, name_map)
                    for item in store.list_events(limit=max(1, int(events_limit)))
                ],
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
    for path in _latest_logs(max(0, int(log_files))):
        entries[f"logs/{path.name}"] = _redact_log_text(_tail(path, lines))
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, text in entries.items():
            archive.writestr(name, text.encode("utf-8"))
    return {
        "path": str(target),
        "size": target.stat().st_size,
        "files": sorted(entries.keys()),
    }
