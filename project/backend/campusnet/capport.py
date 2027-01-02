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
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any

from . import probe as probe_mod
from .urlsafe import safe_urlsplit

ACCEPT = "application/captive+json"
MAX_BODY = 64 * 1024
#: 审查 monitor-concurrency-1：逐跳跟随的上限与总预算，与 probe.MAX_REDIRECTS / 15 秒同口径。
MAX_REDIRECTS = 5
TOTAL_BUDGET = 15.0


class _RedirectHop(Exception):
    """内部信号：某一跳收到 3xx，由 fetch 的逐跳循环决定是否继续跟随。"""

    def __init__(self, code: int, location: str) -> None:
        super().__init__(f"HTTP {code} -> {location}")
        self.code = code
        self.location = location


class _HopRedirect(urllib.request.HTTPRedirectHandler):
    """把 3xx 抛回 fetch 的逐跳处理器（审查 monitor-concurrency-1）。

    挂在 probe._build_follow_opener() 的 opener 上时 handler_order=100 先于内置的
    _HttpOnlyRedirect（500）执行：不在 opener 内部自动跟跳（urllib 默认 10 跳、
    每跳拿一整份 timeout，最坏 10×6=60 秒以上，期间 stop 完全失效），而是把
    3xx 变成 _RedirectHop 信号，交给外层循环逐跳检查 stop、总预算与跳数上限。
    """

    handler_order = 100

    def http_error_302(self, req, fp, code, msg, headers):  # noqa: ANN001, D102
        location = ""
        if headers is not None:
            location = headers.get("Location") or headers.get("URI") or ""
        try:
            fp.close()
        except Exception:  # noqa: BLE001 - 关不关得掉都不影响重定向判定
            pass
        raise _RedirectHop(int(code), str(location))

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


@dataclass
class CapportResult:
    ok: bool
    captive: bool | None = None
    user_portal_url: str = ""
    venue_info_url: str = ""
    can_extend_session: bool | None = None
    seconds_remaining: float | None = None
    # RFC 8908 §3：按字节数限额的会话（与 seconds-remaining 同语义，二选一或都给）。
    bytes_remaining: float | None = None
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "captive": self.captive,
            "user_portal_url": self.user_portal_url,
            "venue_info_url": self.venue_info_url,
            "can_extend_session": self.can_extend_session,
            "seconds_remaining": self.seconds_remaining,
            "bytes_remaining": self.bytes_remaining,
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
    nbytes = data.get("bytes-remaining")
    return CapportResult(
        ok=True,
        captive=captive,
        user_portal_url=_safe_url(data.get("user-portal-url")),
        venue_info_url=_safe_url(data.get("venue-info-url")),
        can_extend_session=extend if isinstance(extend, bool) else None,
        seconds_remaining=float(seconds) if isinstance(seconds, (int, float)) and not isinstance(seconds, bool) else None,
        bytes_remaining=float(nbytes) if isinstance(nbytes, (int, float)) and not isinstance(nbytes, bool) else None,
        detail="ok",
    )


def fetch(
    api_url: str,
    timeout: float = 6.0,
    insecure: bool = False,
    stop: Any = None,
) -> CapportResult:
    """GET captive portal API；任何网络/格式错误都折成 ok=False，绝不抛异常。

    stop（审查 monitor-concurrency-1）：threading.Event 之类，置位后不再发下一跳。
    重定向改为逐跳跟随：最多 MAX_REDIRECTS 跳，整条链共用 TOTAL_BUDGET 秒总预算；
    不再交给 urllib 默认的 10 跳自动跟随（每跳一整份 timeout，最坏 66 秒）。
    """
    url = (api_url or "").strip()
    try:
        parts = safe_urlsplit(url)
    except ValueError:
        return CapportResult(False, detail="captive API 地址格式非法")
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        return CapportResult(False, detail="captive API 地址必须是 http/https 绝对地址")
    deadline = time.monotonic() + TOTAL_BUDGET
    current = url
    seen = {url}
    try:
        opener = probe_mod._build_follow_opener(insecure)
        # 测试打桩的 opener 可能只实现了 open（没有 add_handler）：真实
        # OpenerDirector 才挂可停止的逐跳重定向处理器。
        if hasattr(opener, "add_handler"):
            opener.add_handler(_HopRedirect())
        for hop in range(MAX_REDIRECTS + 1):
            if stop is not None and stop.is_set():
                return CapportResult(False, detail="收到停止指令，已中断 captive API 查询")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return CapportResult(False, detail="captive API 查询超时")
            request = urllib.request.Request(
                current, headers={"Accept": ACCEPT, "Cache-Control": "no-cache"}
            )
            try:
                with opener.open(
                    request, timeout=max(0.05, min(float(timeout), remaining))
                ) as resp:
                    raw = resp.read(MAX_BODY)
                    body = raw.decode("utf-8", errors="replace")
                    result = parse(body)
                    if result.ok:
                        content_type = (resp.headers.get("Content-Type") or "").split(";")[0].strip()
                        result.detail = f"HTTP {resp.status}" + (
                            f" {content_type}" if content_type else ""
                        )
                    return result
            except _RedirectHop as hop_exc:
                status = hop_exc.code
                if hop_exc.location:
                    try:
                        nxt = urllib.parse.urljoin(current, hop_exc.location)
                        scheme = safe_urlsplit(nxt).scheme.lower()
                    except ValueError:
                        return CapportResult(False, detail=f"HTTP {status}")
                    # 只跟 http/https（ftp:// 等一律拒掉，不发连接），不跟已访问过的
                    # 地址，跳数到上限就停。
                    if scheme in ("http", "https") and nxt not in seen:
                        if hop < MAX_REDIRECTS:
                            seen.add(nxt)
                            current = nxt
                            continue
                        # 审查 tests-quality-2：最后一个允许的跳数（hop ==
                        # MAX_REDIRECTS）仍收到可跟的 302 → 跳出循环，由循环后的
                        # 「跳转超过上限」分支统一收尾（此前该 return 结构性不可达）。
                        break
                return CapportResult(False, detail=f"HTTP {status}")
        return CapportResult(False, detail="跳转超过上限")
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
