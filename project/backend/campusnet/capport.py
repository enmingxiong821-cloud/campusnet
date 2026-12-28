"""RFC 8908 Captive Portal API 客户端（RFC 8910 DHCP/RA option 114 的 API 端）。

RFC 8910 通过 DHCPv4 option 114（旧码 160）/ DHCPv6 / IPv6 RA 把 captive portal API
的 URI 下发给客户端；客户端 GET 该 URI，得到 ``application/captive+json``：

    {"captive": true, "user-portal-url": "https://portal.example/login"}

``captive=false`` 表示网络没有强制门户（已放行）；``captive=true`` 表示需要登录，
``user-portal-url`` 是给用户看的门户地址。

Windows 上纯标准库拿不到 DHCP option 114 的原始报文（需要抓 DHCP 或管理员权限），
所以 API 地址由账号附加字段 ``captive_api`` 显式提供：
``--option captive_api=https://portal.example/api``。拿不到 API 时回退普通探活。
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from . import probe as probe_mod
from .urlsafe import safe_urlsplit

ACCEPT = "application/captive+json"
MAX_BODY = 64 * 1024


@dataclass
class CapportResult:
    ok: bool
    captive: bool | None = None
    user_portal_url: str = ""
    venue_info_url: str = ""
    can_extend_session: bool | None = None
    seconds_remaining: float | None = None
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "captive": self.captive,
            "user_portal_url": self.user_portal_url,
            "venue_info_url": self.venue_info_url,
            "can_extend_session": self.can_extend_session,
            "seconds_remaining": self.seconds_remaining,
            "detail": self.detail,
        }


def _safe_url(value: object) -> str:
    """只接受 http/https 绝对地址；其余（javascript:、相对路径）一律丢掉。"""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text or len(text) > 2048:
        return ""
    # 控制字符（含 \r\n\t 与空字节）不进 URL：http.client 会在请求时以 InvalidURL 拒绝，
    # 不如在解析入口就丢掉（审查 login-protocols-4 收尾）。
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return ""
    try:
        parts = safe_urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return ""
    return text


def parse(body: str) -> CapportResult:
    """解析 capport+json 正文；字段缺失/类型不对时 ok=False，调用方回退普通探活。"""
    try:
        data = json.loads(body or "")
    except (ValueError, TypeError):
        return CapportResult(False, detail="响应不是 JSON")
    if not isinstance(data, dict):
        return CapportResult(False, detail="响应不是 JSON 对象")
    captive = data.get("captive")
    if not isinstance(captive, bool):
        return CapportResult(False, detail="缺少 captive 布尔字段")
    extend = data.get("can-extend-session")
    seconds = data.get("seconds-remaining")
    return CapportResult(
        True,
        captive,
        _safe_url(data.get("user-portal-url")),
        _safe_url(data.get("venue-info-url")),
        extend if isinstance(extend, bool) else None,
        float(seconds) if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) else None,
        "ok",
    )


def fetch(api_url: str, timeout: float = 6.0, insecure: bool = False) -> CapportResult:
    """GET captive portal API；任何网络/格式错误都折成 ok=False，绝不抛异常。"""
    url = (api_url or "").strip()
    try:
        parts = safe_urlsplit(url)
    except ValueError:
        return CapportResult(False, detail="captive API 地址格式非法")
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return CapportResult(False, detail="captive API 地址必须是 http/https 绝对地址")
    try:
        opener = probe_mod._build_follow_opener(insecure)
        request = urllib.request.Request(
            url, headers={"Accept": ACCEPT, "Cache-Control": "no-cache"}
        )
        with opener.open(request, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY)
            body = raw.decode("utf-8", errors="replace")
            result = parse(body)
            if result.ok:
                content_type = (resp.headers.get("Content-Type") or "").split(";")[0].strip()
                result.detail = f"HTTP {resp.status}" + (f" {content_type}" if content_type else "")
            return result
    except urllib.error.HTTPError as exc:
        return CapportResult(False, detail=f"HTTP {exc.code}")
    except urllib.error.URLError as exc:
        return CapportResult(False, detail=f"连不上 captive API：{exc.reason}")
    except Exception as exc:  # noqa: BLE001 - 探活辅助，任何异常都不能打断检测
        return CapportResult(False, detail=f"{type(exc).__name__}: {exc}")


def from_extra(extra: dict[str, Any]) -> str:
    """账号附加字段里的 captive API 地址（空串 = 未配置）。"""
    value = (extra or {}).get("captive_api")
    return str(value).strip() if value is not None else ""


def truthy(value: object) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")
