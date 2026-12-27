"""门户会话保持：Cookie 加密持久化，少走一次重复认证。

门户会话多数按 IP/MAC 判定，但仍有不少门户把「已认证」挂在 JSESSIONID /
PHPSESSID 一类 Cookie 上。登录成功后把 Cookie 用 `crypto.obfuscate` 封装
存进 `portal_sessions` 表，下次登录前先装回 CookieJar：
- 门户会话还在时，打开门户页直接是成功页，不需要重新提交凭据；
- 会话过期时，带着旧 Cookie 走正常登录流程也不受影响。

没有 store（测试 / 一次性调用）时所有函数都是空操作，不碰数据库。
"""

from __future__ import annotations

import hashlib
import json
from http.cookiejar import Cookie, CookieJar
from typing import Any

from . import crypto


def session_key(portal_url: str, username: str) -> str:
    """会话缓存键：PBKDF2-HMAC-SHA256 派生（不把账号直接当普通哈希输入）。"""
    raw = f"{(portal_url or '').strip()}\n{(username or '').strip()}"
    digest = hashlib.pbkdf2_hmac(
        "sha256", raw.encode("utf-8"), b"campusnet-session-key-v2", 120_000
    )
    return digest.hex()[:24]


def _cookie_to_dict(cookie: Cookie) -> dict[str, Any]:
    return {
        "name": cookie.name,
        "value": cookie.value,
        "domain": cookie.domain,
        "path": cookie.path,
        "secure": bool(cookie.secure),
        "expires": cookie.expires,
        "domain_specified": bool(cookie.domain_specified),
        "domain_initial_dot": bool(cookie.domain_initial_dot),
        "path_specified": bool(cookie.path_specified),
    }


def _dict_to_cookie(item: dict[str, Any]) -> Cookie | None:
    name = str(item.get("name") or "")
    domain = str(item.get("domain") or "")
    if not name or not domain:
        return None
    expires = item.get("expires")
    return Cookie(
        version=0,
        name=name,
        value=str(item.get("value") or ""),
        port=None,
        port_specified=False,
        domain=domain,
        domain_specified=bool(item.get("domain_specified", True)),
        domain_initial_dot=bool(item.get("domain_initial_dot", domain.startswith("."))),
        path=str(item.get("path") or "/"),
        path_specified=bool(item.get("path_specified", True)),
        secure=bool(item.get("secure", False)),
        expires=int(expires) if isinstance(expires, (int, float)) else None,
        discard=expires is None,
        comment=None,
        comment_url=None,
        rest={},
        rfc2109=False,
    )


def dump(jar: CookieJar) -> str:
    return json.dumps(
        [_cookie_to_dict(c) for c in jar], ensure_ascii=False, separators=(",", ":")
    )


def load_jar(blob: str) -> CookieJar:
    jar = CookieJar()
    if not blob:
        return jar
    try:
        rows = json.loads(blob)
    except json.JSONDecodeError:
        return jar
    if not isinstance(rows, list):
        return jar
    for item in rows:
        if isinstance(item, dict):
            cookie = _dict_to_cookie(item)
            if cookie is not None:
                jar.set_cookie(cookie)
    return jar


def load(store: Any, portal_url: str, username: str) -> CookieJar:
    """按 (门户, 用户名) 取回加密 Cookie；失败/无 store 返回空 jar。"""
    if store is None:
        return CookieJar()
    try:
        blob = store.get_portal_session(session_key(portal_url, username))
        if not blob:
            return CookieJar()
        return load_jar(crypto.deobfuscate(blob))
    except Exception:  # noqa: BLE001 - 会话恢复失败不能挡住登录
        return CookieJar()


def save(store: Any, portal_url: str, username: str, jar: CookieJar) -> bool:
    """登录成功后把 Cookie 加密写回；空 jar 或 store 缺失直接跳过。"""
    if store is None or jar is None or len(jar) == 0:
        return False
    try:
        blob = crypto.obfuscate(dump(jar))
        store.save_portal_session(session_key(portal_url, username), blob)
        return True
    except Exception:  # noqa: BLE001
        return False


def clear(store: Any, portal_url: str, username: str) -> bool:
    if store is None:
        return False
    try:
        return bool(store.delete_portal_session(session_key(portal_url, username)))
    except Exception:  # noqa: BLE001
        return False
