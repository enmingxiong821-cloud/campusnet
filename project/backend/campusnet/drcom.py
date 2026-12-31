"""Dr.COM / 城市热点新版 ePortal 登录（`rcn` 一次性令牌 + JSON 结果）。

与旧版表单 Dr.COM 的区别：

- 页面没有可提交的登录表单，登录走 JSON(P) 接口；
- `/eportal/portal/login` 必须带 `loadConfig` 刚下发的 `rcn`，是一次性令牌；
- 账号可能带运营商后缀（`学号@unicom` 等），由用户在 username 里自行填写；
- `wlan_user_mac` 必须大写且不带冒号；
- `ret_code=2` / “已经在线” 不是失败，等价于当前 IP 已认证。

参考：公开逆向记录（Jiangyu0911/campus-net-auto-login）与 SZU 客户端参数表。
"""

from __future__ import annotations

import http.client
import json
import random
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.cookiejar import CookieJar
from typing import Any, Callable

from . import charset as charset_mod
from . import stealth
from .probe import build_portal_opener, is_tls_verify_error
from .urlsafe import safe_urlsplit

ProgressCallback = Callable[[str, str], None]

DEFAULT_JS_VERSION = "4.1.3"
DEFAULT_TERMINAL_TYPE = "1"
DEFAULT_LANG = "zh-cn"
CALLBACK = "dr1003"
_TIMEOUT = 10.0

_ERR_HINTS: tuple[tuple[str, str], ...] = (
    ("页面已超时", "rcn 令牌过期或缺失，需重新取令牌"),
    ("请重新刷新", "rcn 令牌过期或缺失，需重新取令牌"),
    ("Radius检查账号/密码无效", "账号或密码错误"),
    ("检查账号/密码无效", "账号或密码错误"),
    ("密码错误", "账号或密码错误"),
    ("AC认证失败", "账号不存在或运营商后缀不对"),
    ("账号不存在", "账号不存在或运营商后缀不对"),
    ("策略检查", "登录触发实名/共享策略管控（凭据正确）"),
    ("违规", "登录触发实名/共享策略管控（凭据正确）"),
)


class DrcomError(Exception):
    """Dr.COM ePortal 调用失败。"""


def eportal_root(portal_url: str) -> str:
    """从门户地址推出 `/eportal` 根路径（保留非标准端口）。"""
    try:
        parts = safe_urlsplit((portal_url or "").strip())
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    path = parts.path or ""
    idx = path.lower().find("/eportal")
    prefix = path[:idx] if idx > 0 else ""
    return f"{parts.scheme}://{parts.netloc}{prefix}/eportal"


def _opener(insecure: bool, cookies: CookieJar | None = None) -> urllib.request.OpenerDirector:
    # 审查 login-protocols-1：直连 + 只认 http(s) 重定向的 opener
    opener = build_portal_opener(
        insecure, follow=True, cookies=cookies if cookies is not None else CookieJar()
    )
    opener.addheaders = stealth.opener_headers()
    return opener


def _request(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str = "GET",
    body: dict[str, str] | None = None,
    referer: str = "",
    xhr: bool = True,
    timeout: float = _TIMEOUT,
) -> tuple[int, str]:
    hdrs = stealth.headers(xhr=xhr, referer=referer, method=method, origin=_origin_of(referer))
    data = urllib.parse.urlencode(body).encode("utf-8") if body is not None else None
    if data is not None:
        hdrs["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
    request = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with opener.open(request, timeout=timeout) as resp:
            raw = charset_mod.decompress(resp.read(300_000), resp.headers.get("Content-Encoding"))
            return resp.status, charset_mod.decode(raw, content_type=resp.headers.get("Content-Type"))
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(300_000)
        except Exception:  # noqa: BLE001
            pass
        raw = charset_mod.decompress(raw, (exc.headers or {}).get("Content-Encoding"))
        return exc.code, charset_mod.decode(raw)
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, ValueError) as exc:
        raise DrcomError(f"连不上门户接口（{type(exc).__name__}）") from exc


def _origin_of(url: str) -> str:
    try:
        parts = safe_urlsplit((url or "").strip())
    except ValueError:
        return ""
    if parts.scheme and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return ""


def parse_json_body(text: str) -> dict[str, Any]:
    """兼容 `callback({...})` 与裸 JSON；解析失败返回空 dict。"""
    raw = (text or "").strip()
    if not raw:
        return {}
    if raw[0] not in "{[":
        start = raw.find("(")
        end = raw.rfind(")")
        if start != -1 and end > start:
            raw = raw[start + 1:end].strip()
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def local_mac() -> str:
    """本机 MAC（大写无冒号）；取不到返回空串。"""
    node = uuid.getnode()
    if node == 0:
        return ""
    return f"{node:012X}"


def local_ip(portal_url: str) -> str:
    """本机走到门户的源 IPv4；不实际发包。"""
    try:
        parts = safe_urlsplit((portal_url or "").strip())
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return ""
    if not host:
        return ""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.5)
            sock.connect((host, port))
            return str(sock.getsockname()[0])
        finally:
            sock.close()
    except OSError:
        return ""


def fetch_rcn(opener: urllib.request.OpenerDirector, root: str, referer: str, timeout: float) -> str:
    """GET loadConfig 取一次性 `rcn`；取不到返回空串。"""
    url = f"{root}/portal/page/loadConfig?program_index="
    status, text = _request(opener, url, referer=referer, xhr=True, timeout=timeout)
    if status >= 400:
        return ""
    data = parse_json_body(text)
    nested = data.get("data")
    if isinstance(nested, dict) and nested.get("rcn"):
        return str(nested["rcn"])
    if data.get("rcn"):
        return str(data["rcn"])
    match = re.search(r'"rcn"\s*:\s*"([^"]+)"', text or "")
    return match.group(1) if match else ""


def interpret(data: dict[str, Any], text: str = "") -> tuple[str, str]:
    """把 Dr.COM 响应折成 (state, message)，state ∈ success/already_online/failed。"""
    msg = str(data.get("msg") or data.get("message") or "").strip()
    try:
        ret_code = int(data.get("ret_code", 0) or 0)
    except (TypeError, ValueError):
        ret_code = 0
    try:
        result = int(data.get("result", 0) if data.get("result") is not None else data.get("result", 0))
    except (TypeError, ValueError):
        result = 1 if str(data.get("result", "")).lower() in ("1", "true", "success") else 0

    if ret_code == 2 or "已经在线" in msg:
        return "already_online", msg or "该 IP 已经在线"
    if result == 1 or ret_code == 1:
        return "success", msg or "登录成功"
    combined = f"{msg} {text or ''}"
    for hint, reason in _ERR_HINTS:
        if hint in combined:
            return "failed", reason
    return "failed", msg or (text or "门户未返回结果")[:120]


def login(
    portal_url: str,
    username: str,
    password: str,
    *,
    ip: str = "",
    mac: str = "",
    timeout: float = _TIMEOUT,
    on_progress: ProgressCallback | None = None,
    cookies: CookieJar | None = None,
    stop: Any = None,
) -> tuple[str, str, str]:
    """执行新版 Dr.COM ePortal 两步登录，返回 (state, message, detail)。

    stop（threading.Event 或 None）置位后不再发第二步请求（审查 login-protocols-3）。
    """
    emit = on_progress or (lambda _s, _m: None)
    base = (portal_url or "").strip()
    root = eportal_root(base)
    if not root:
        return "error", "未配置门户地址", ""

    insecure = base.lower().startswith("https")
    opener = _opener(insecure, cookies)
    emit("connect", f"正在获取 ePortal 一次性令牌（{root}）")
    if stop is not None and stop.is_set():
        emit("fail", "收到停止指令，已中断 Dr.COM 登录")
        return "error", "收到停止指令，已中断 Dr.COM 登录", ""
    try:
        rcn = fetch_rcn(opener, root, base, timeout)
    except DrcomError as exc:
        # 审查 login-protocols-6：http 门户 302 到 https 自签时按 https 自动跳过
        # 证书校验重试一次（与 http_login / probe 同口径）。
        if insecure or not is_tls_verify_error(exc) or (stop is not None and stop.is_set()):
            raise
        insecure = True
        opener = _opener(True, cookies)
        rcn = fetch_rcn(opener, root, base, timeout)
    if stop is not None and stop.is_set():
        emit("fail", "收到停止指令，已中断 Dr.COM 登录")
        return "error", "收到停止指令，已中断 Dr.COM 登录", ""
    if not rcn:
        # 老版本 ePortal 没有 loadConfig/rcn 这一步，直接带账号密码打 portal/login
        # 也能登录（返回同样是 dr1003({...})）。按旧版 JSONP 继续试一次，
        # 不再在取不到 rcn 时直接判死——否则这类学校永远过不去 drcom 模式。
        emit("parse", "未取到 rcn 令牌，按旧版 ePortal JSONP 直接登录")

    client_ip = (ip or local_ip(base)).strip()
    client_mac = re.sub(r"[^0-9A-Fa-f]", "", mac or local_mac()).upper()
    params = {
        "callback": CALLBACK,
        "login_method": "1",
        "user_account": username,
        "user_password": password,
        "wlan_user_ip": client_ip,
        "wlan_user_ipv6": "",
        "wlan_user_mac": client_mac,
        "wlan_ac_ip": "",
        "wlan_ac_name": "",
        "jsVersion": DEFAULT_JS_VERSION,
        "terminal_type": DEFAULT_TERMINAL_TYPE,
        "lang": DEFAULT_LANG,
        "is_page": "1",
        "is_page_new": "1234",
        "v": str(random.SystemRandom().randint(500, 10499)),
        "_": str(int(time.time() * 1000)),
    }
    if rcn:
        params["rcn"] = rcn
    if stop is not None and stop.is_set():
        emit("fail", "收到停止指令，已中断 Dr.COM 登录")
        return "error", "收到停止指令，已中断 Dr.COM 登录", ""
    url = f"{root}/portal/login?{urllib.parse.urlencode(params)}"
    emit("submit", f"{'令牌已取到' if rcn else '旧版接口'}，提交登录（账号 {username}）")
    try:
        status, text = _request(opener, url, method="POST", body={}, referer=base, xhr=True, timeout=timeout)
    except DrcomError as exc:
        if insecure or not is_tls_verify_error(exc) or (stop is not None and stop.is_set()):
            raise
        insecure = True
        opener = _opener(True, cookies)
        status, text = _request(opener, url, method="POST", body={}, referer=base, xhr=True, timeout=timeout)
    if stop is not None and stop.is_set():
        emit("fail", "收到停止指令，已中断 Dr.COM 登录")
        return "error", "收到停止指令，已中断 Dr.COM 登录", ""
    data = parse_json_body(text)
    state, message = interpret(data, text)
    if state == "failed" and status >= 400:
        message = f"HTTP {status}: {message}"
    emit("done" if state in ("success", "already_online") else "fail", message)
    return (
        state,
        message,
        f"root={root} ip={client_ip} mac={client_mac} rcn={'yes' if rcn else 'no'}",
    )


def interpret_logout(data: dict[str, Any], text: str = "") -> tuple[str, str]:
    """把 Dr.COM 注销响应折成 (state, message)，state ∈ success/offline/failed。

    注销成功同样是 `result=1`；但不少门户在「本来就没登录」时返回 0 加一句
    「未登录 / 不在线」——对调用方来说这和注销成功等价，归到 offline。
    """
    msg = str(data.get("msg") or data.get("message") or data.get("msga") or "").strip()
    try:
        ret_code = int(data.get("ret_code", -1))
    except (TypeError, ValueError):
        ret_code = -1
    raw_result = str(data.get("result", "")).strip().lower()
    low = f"{msg} {text or ''}".lower()
    if raw_result in ("1", "ok", "success", "true") or ret_code == 1:
        return "success", msg or "注销成功"
    if any(marker in low for marker in ("注销成功", "已注销", "下线成功", "退出成功", "logout success")):
        return "success", msg or "注销成功"
    if any(marker in low for marker in ("未登录", "不在线", "无会话", "没有登录", "already log", "not logged", "not online")):
        return "offline", msg or "门户显示当前无会话"
    return "failed", msg or (text or "门户未返回注销结果")[:120]


def _logout_params(
    username: str, client_ip: str, client_mac: str, js_version: str
) -> dict[str, str]:
    return {
        "callback": CALLBACK,
        "login_method": "1",
        "user_account": username,
        "user_password": "",
        "ac_logout": "1",
        "register_mode": "1",
        "wlan_user_ip": client_ip,
        "wlan_user_ipv6": "",
        "wlan_user_mac": client_mac,
        "wlan_ac_ip": "",
        "wlan_ac_name": "",
        "jsVersion": js_version,
        "terminal_type": DEFAULT_TERMINAL_TYPE,
        "lang": DEFAULT_LANG,
        "v": str(random.SystemRandom().randint(500, 10499)),
        "_": str(int(time.time() * 1000)),
    }


def logout(
    portal_url: str,
    username: str = "",
    *,
    ip: str = "",
    mac: str = "",
    timeout: float = _TIMEOUT,
    on_progress: ProgressCallback | None = None,
    cookies: CookieJar | None = None,
    js_version: str = DEFAULT_JS_VERSION,
    stop: Any = None,
) -> tuple[str, str, str]:
    """新版 Dr.COM ePortal 注销，返回 (state, message, detail)。

    参数表对齐公开实现（guet-drcom）：`ac_logout=1` + `register_mode=1` +
    真实 `wlan_user_ip/mac`。第一次带真实账号；门户忽略账号时（很多学校
    只用 IP 定位会话）也应当成功，失败再退回固定的 drcom/123 参数表。
    POST 被 404/405 拒绝时，同一组参数改 GET 再试一次。
    stop（threading.Event 或 None）置位后不再发下一步请求（审查 review7
    login-protocols-10）。
    """
    emit = on_progress or (lambda _s, _m: None)
    base = (portal_url or "").strip()
    root = eportal_root(base)
    if not root:
        return "error", "未配置门户地址", ""

    insecure = base.lower().startswith("https")
    opener = _opener(insecure, cookies)

    def send(url: str, method: str) -> tuple[int, str]:
        """发请求；证书校验失败且还没跳过校验时换 insecure opener 重发一次。

        审查 review7 login-protocols-10：与 drcom.login 同口径——入口 http 而门户
        302 到 https 自签时，按配置 scheme 判出的 opener 还在校验证书，注销会卡在
        CERTIFICATE_VERIFY_FAILED（登录已有重试，注销漏了）。
        """
        nonlocal insecure, opener
        body = {} if method == "POST" else None
        try:
            return _request(
                opener, url, method=method, body=body, referer=base, xhr=True, timeout=timeout
            )
        except DrcomError as exc:
            if insecure or not is_tls_verify_error(exc) or (stop is not None and stop.is_set()):
                raise
            insecure = True
            opener = _opener(True, cookies)
            return _request(
                opener, url, method=method, body=body, referer=base, xhr=True, timeout=timeout
            )

    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断 Dr.COM 注销", ""
    client_ip = (ip or local_ip(base)).strip()
    client_mac = re.sub(r"[^0-9A-Fa-f]", "", mac or local_mac()).upper()
    url_root = f"{root}/portal/logout"
    emit("connect", f"提交注销请求（{url_root}）")

    last_state, last_message = "failed", "门户未返回注销结果"
    attempts = 0
    for account_value, password_value in ((username or "drcom", ""), ("drcom", "123")):
        params = _logout_params(account_value, client_ip, client_mac, js_version)
        params["user_password"] = password_value
        url = f"{url_root}?{urllib.parse.urlencode(params)}"
        attempts += 1
        if stop is not None and stop.is_set():
            return "error", "收到停止指令，已中断 Dr.COM 注销", ""
        status, text = send(url, "POST")
        state, message = interpret_logout(parse_json_body(text), text)
        if state in ("success", "offline"):
            emit("done", message)
            return state, message, f"root={root} ip={client_ip} mac={client_mac} attempts={attempts}"
        last_state, last_message = state, message
        # 少数网关只放行 GET 的 portal/logout；404/405 时同参数再试一次
        if status in (400, 404, 405):
            attempts += 1
            if stop is not None and stop.is_set():
                return "error", "收到停止指令，已中断 Dr.COM 注销", ""
            status, text = send(url, "GET")
            state, message = interpret_logout(parse_json_body(text), text)
            if state in ("success", "offline"):
                emit("done", message)
                return state, message, f"root={root} ip={client_ip} mac={client_mac} attempts={attempts}"
            last_state, last_message = state, message

    emit("fail", last_message)
    return last_state, last_message, f"root={root} ip={client_ip} mac={client_mac} attempts={attempts}"
