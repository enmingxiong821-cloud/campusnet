"""锐捷 ePortal（Ruijie）认证：`InterFace.do` + queryString + RSA。

公开实现的共同链路：

1. 从被拦截的 HTTP 请求（`generate_204` / 任意 http 地址）里取 `index.jsp?...`
   的 `queryString`，或者直接用门户地址自带的查询串；
2. `POST /eportal/InterFace.do?method=pageInfo` 用 `queryString` 换 RSA 公钥
   （`publicKeyExponent` / `publicKeyModulus`）；
3. 密码按 `明文>MAC` 拼接后做无填充教科书 RSA（`pow(m, e, n)`，十六进制左补零），
   带 `passwordEncrypt=true` 提交 `InterFace.do?method=login`；
4. 返回 JSON 的 `result == "success"` 即成功，`message` 含“已经在线”也算在线。

只用标准库（`pow` 做模幂），不依赖 requests。
"""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from typing import Any, Callable

from . import charset as charset_mod
from . import stealth
from .drcom import local_ip, local_mac
from .probe import build_portal_opener, is_tls_verify_error
from .urlsafe import safe_urlsplit

ProgressCallback = Callable[[str, str], None]

_TIMEOUT = 12.0
_INTERCEPT_PROBES: tuple[str, ...] = (
    "http://connect.rom.miui.com/generate_204",
    "http://www.msftconnecttest.com/connecttest.txt",
    "http://connectivitycheck.gstatic.com/generate_204",
)
_QUERY_RE = re.compile(r"""['"]([^'"]*index\.jsp\?[^'"]+)['"]""", re.I)


class RuijieError(Exception):
    """锐捷 ePortal 调用失败。"""


def eportal_root(portal_url: str) -> str:
    """`scheme://host[:port][/prefix]/eportal`。"""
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


def _origin(url: str) -> str:
    try:
        parts = safe_urlsplit((url or "").strip())
    except ValueError:
        return ""
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def _opener(
    insecure: bool, follow: bool = True, cookies: CookieJar | None = None
) -> urllib.request.OpenerDirector:
    # 审查 login-protocols-1：直连 + 只认 http(s) 重定向的 opener
    # （follow=False 时不跟随任何跳转；不挂默认 FTP/File 处理器）。
    opener = build_portal_opener(
        insecure, follow=follow, cookies=cookies if cookies is not None else CookieJar()
    )
    opener.addheaders = stealth.opener_headers()
    return opener


def _request(
    opener: urllib.request.OpenerDirector,
    url: str,
    *,
    method: str = "GET",
    form: dict[str, str] | None = None,
    referer: str = "",
    xhr: bool = True,
    timeout: float = _TIMEOUT,
) -> tuple[int, str, dict[str, str]]:
    try:
        hdrs = stealth.headers(xhr=xhr, referer=referer, method=method, origin=_origin(referer))
        data = urllib.parse.urlencode(form).encode("utf-8") if form is not None else None
        if data is not None:
            hdrs["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
        request = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        with opener.open(request, timeout=timeout) as resp:
            raw = charset_mod.decompress(resp.read(300_000), resp.headers.get("Content-Encoding"))
            hdrs_out = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, charset_mod.decode(raw, content_type=resp.headers.get("Content-Type")), hdrs_out
    except urllib.error.HTTPError as exc:
        raw = b""
        try:
            raw = exc.read(300_000)
        except Exception:  # noqa: BLE001
            pass
        hdrs_out = {k.lower(): v for k, v in (exc.headers or {}).items()}
        raw = charset_mod.decompress(raw, hdrs_out.get("content-encoding"))
        return exc.code, charset_mod.decode(raw), hdrs_out
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, ValueError) as exc:
        raise RuijieError(f"连不上门户接口（{type(exc).__name__}）") from exc


def extract_query_string(text: str, location: str = "") -> str:
    """从拦截页的脚本/跳转里提取 `index.jsp?...` 的查询串。"""
    for candidate in (location or "", text or ""):
        if "index.jsp?" in candidate:
            match = re.search(r"index\.jsp\?([^'\"\s<>]+)", candidate)
            if match:
                return match.group(1)
        found = _QUERY_RE.search(candidate or "")
        if found:
            query = found.group(1)
            idx = query.find("?")
            if idx != -1:
                return query[idx + 1:]
    return ""


def query_string_from_portal(portal_url: str) -> str:
    """门户地址自身带查询串时直接用（如用户从浏览器地址栏复制）。"""
    try:
        parts = safe_urlsplit((portal_url or "").strip())
    except ValueError:
        return ""
    return parts.query if parts.query else ""


def probe_query_string(portal_url: str, timeout: float = 6.0, stop: Any = None) -> str:
    """请求会被门户劫持的 HTTP 地址，从返回页 / Location 里取 queryString。

    stop（threading.Event 或 None）置位后不再试剩下的探针（审查 login-protocols-3）。
    """
    insecure = portal_url.lower().startswith("https")
    # 探针地址一般是 http；若将来换成 https 探针，按门户 scheme 决定是否校验证书
    opener = _opener(insecure=insecure, follow=False)
    targets = list(_INTERCEPT_PROBES)
    for url in targets:
        if stop is not None and stop.is_set():
            return ""
        try:
            status, text, hdrs = _request(
                opener, url, referer="", xhr=False, timeout=min(timeout, 5.0),
            )
        except RuijieError:
            continue
        if stop is not None and stop.is_set():
            return ""
        if status == 204:
            return ""
        query = extract_query_string(text, hdrs.get("location", ""))
        if query:
            return query
    return ""


def rsa_encrypt(secret: str, exponent: str, modulus: str) -> str:
    """无填充教科书 RSA：`pow(int(secret), e, n)`，输出固定长度十六进制。"""
    try:
        exp = int(exponent, 16) if isinstance(exponent, str) and not exponent.lower().startswith("0x") else int(exponent, 0)
        mod = int(modulus, 16) if isinstance(modulus, str) and not modulus.lower().startswith("0x") else int(modulus, 0)
    except (TypeError, ValueError) as exc:
        raise RuijieError("RSA 公钥格式不对") from exc
    if mod <= 0:
        raise RuijieError("RSA 模数为空")
    cipher = pow(int.from_bytes(secret.encode("utf-8"), "big"), exp, mod)
    width = ((mod.bit_length() + 7) // 8) * 2
    return format(cipher, "x").rjust(width, "0")


def parse_json(text: str) -> dict[str, Any]:
    raw = (text or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def interpret(data: dict[str, Any], status: int = 200, text: str = "") -> tuple[str, str]:
    result = str(data.get("result", "")).strip().lower()
    message = str(data.get("message") or data.get("msg") or "").strip()
    if result == "success":
        return "success", message or "登录成功"
    low = f"{message} {text or ''}".lower()
    if "已经在线" in low or "already online" in low:
        return "already_online", message or "已经在线"
    if result in ("fail", "failed") or message:
        if "密码" in message or "password" in message:
            return "failed", message
        return "failed", message
    return "failed", message or f"门户返回 HTTP {status}"


def login(
    portal_url: str,
    username: str,
    password: str,
    *,
    ip: str = "",
    mac: str = "",
    query_string: str = "",
    insecure: bool = False,
    timeout: float = _TIMEOUT,
    on_progress: ProgressCallback | None = None,
    cookies: CookieJar | None = None,
    stop: Any = None,
) -> tuple[str, str, str]:
    """执行锐捷 ePortal 登录，返回 (state, message, detail)。

    stop（threading.Event 或 None）置位后不再发下一步请求（审查 login-protocols-3）：
    探针 → pageInfo → login 各阶段之间都会检查。
    """
    emit = on_progress or (lambda _s, _m: None)
    base = (portal_url or "").strip()
    root = eportal_root(base)
    if not root:
        return "error", "未配置门户地址", ""

    if insecure is False:
        insecure = base.lower().startswith("https")
    opener = _opener(insecure, follow=True, cookies=cookies)

    def send(url: str, **kwargs: Any) -> tuple[int, str, dict[str, str]]:
        """发请求；TLS 证书校验失败且还没跳过校验时换 insecure opener 重试一次。

        审查 login-protocols-6：http 门户 302 到 https 自签时，按配置 scheme
        判出来的 opener 还在校验证书，pageInfo / login 会卡在 CERTIFICATE_VERIFY_FAILED。
        """
        nonlocal insecure, opener
        try:
            return _request(opener, url, **kwargs)
        except RuijieError as exc:
            if (
                insecure
                or not is_tls_verify_error(exc)
                or (stop is not None and stop.is_set())
            ):
                raise
            insecure = True
            opener = _opener(True, follow=True, cookies=cookies)
            return _request(opener, url, **kwargs)

    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断锐捷登录", ""
    # 审查 review7 login-protocols-9：queryString 来自 JSON 额外字段，可能被写成数字/对象/
    # 列表；入口先归一成字符串，parse_qs 不再因非字符串抛 TypeError 穿出登录入口。
    qs = str(query_string or "").strip() or query_string_from_portal(base)
    if not qs:
        qs = (
            probe_query_string(base, timeout=timeout, stop=stop)
            if stop is not None
            else probe_query_string(base, timeout=timeout)
        )
    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断锐捷登录", ""
    if not qs:
        return "error", "未能从拦截页取到锐捷 queryString（可能已在线，或门户地址不是拦截页）", ""

    mac_value = re.sub(r"[^0-9A-Fa-f]", "", mac or local_mac()).upper()
    params = urllib.parse.parse_qs(qs)
    mac_from_qs = (params.get("mac") or params.get("user_mac") or [""])[0]
    if mac_from_qs:
        mac_value = re.sub(r"[^0-9A-Fa-f]", "", mac_from_qs).upper()

    emit("connect", f"正在获取锐捷 RSA 公钥（{root}）")
    referer = base if "?" in base else f"{root}/index.jsp?{qs}"
    status, text, _ = send(
        f"{root}/InterFace.do?method=pageInfo",
        method="POST", form={"queryString": qs}, referer=referer, xhr=True, timeout=timeout,
    )
    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断锐捷登录", ""
    info = parse_json(text)
    if not info and status >= 400:
        return "error", f"pageInfo 失败（HTTP {status}）", f"root={root}"
    exponent = str(info.get("publicKeyExponent") or "")
    modulus = str(info.get("publicKeyModulus") or "")
    if exponent and modulus:
        # 公开实现：secret = 明文 + ">" + MAC；passwordEncrypt=true
        secret = f"{password}>{mac_value}"
        try:
            encrypted = rsa_encrypt(secret, exponent, modulus)
        except RuijieError as exc:
            return "error", str(exc), ""
        password_field = encrypted
        encrypt_flag = "true"
    else:
        password_field = password
        encrypt_flag = "false"

    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断锐捷登录", ""
    emit("submit", f"提交锐捷登录（账号 {username}）")
    form = {
        "userId": username,
        "password": password_field,
        "service": "",
        "queryString": qs,
        "operatorPwd": "",
        "operatorUserId": "",
        "validcode": "",
        "passwordEncrypt": encrypt_flag,
        "_": str(int(time.time() * 1000)),
    }
    status, text, _ = send(
        f"{root}/InterFace.do?method=login",
        method="POST", form=form, referer=referer, xhr=True, timeout=timeout,
    )
    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断锐捷登录", ""
    data = parse_json(text)
    state, message = interpret(data, status, text)
    emit("done" if state in ("success", "already_online") else "fail", message)
    return state, message, f"root={root} encrypted={encrypt_flag} ip={ip or local_ip(base)}"


def interpret_logout(data: dict[str, Any], status: int = 200, text: str = "") -> tuple[str, str]:
    """把锐捷注销响应折成 (state, message)，state ∈ success/offline/failed。"""
    result = str(data.get("result", "")).strip().lower()
    message = str(data.get("message") or data.get("msg") or "").strip()
    low = f"{message} {text or ''}".lower()
    if result == "success":
        return "success", message or "注销成功"
    if any(marker in low for marker in ("注销成功", "已注销", "下线成功", "退出成功", "logout success")):
        return "success", message or "注销成功"
    if any(marker in low for marker in ("未登录", "不在线", "无会话", "没有登录", "already log", "not logged", "not online")):
        return "offline", message or "门户显示当前无会话"
    return "failed", message or f"门户返回 HTTP {status}"


def logout(
    portal_url: str,
    *,
    username: str = "",
    query_string: str = "",
    insecure: bool = False,
    timeout: float = _TIMEOUT,
    on_progress: ProgressCallback | None = None,
    cookies: CookieJar | None = None,
    stop: Any = None,
) -> tuple[str, str, str]:
    """锐捷 ePortal 注销：`InterFace.do?method=logout`。

    queryString 和登录时是同一份（门户用它定位本次会话）；地址里带查询串
    可直接用，否则重新走一次拦截页取。取不到也照样提交空表单——部分门户
    只按 IP 注销，能成。
    stop（threading.Event 或 None）置位后不再发下一步请求（审查 review7
    login-protocols-10）。
    """
    emit = on_progress or (lambda _s, _m: None)
    base = (portal_url or "").strip()
    root = eportal_root(base)
    if not root:
        return "error", "未配置门户地址", ""

    if insecure is False:
        insecure = base.lower().startswith("https")
    opener = _opener(insecure, follow=True, cookies=cookies)

    def send(url: str, **kwargs: Any) -> tuple[int, str, dict[str, str]]:
        """发请求；证书校验失败且还没跳过校验时换 insecure opener 重发一次。

        审查 review7 login-protocols-10：与 ruijie.login 的 send 同口径——入口 http
        而门户 302 到 https 自签时，按配置 scheme 判出的 opener 还在校验证书，
        注销会卡在 CERTIFICATE_VERIFY_FAILED（登录已能重试，注销漏了）。
        """
        nonlocal insecure, opener
        try:
            return _request(opener, url, **kwargs)
        except RuijieError as exc:
            if (
                insecure
                or not is_tls_verify_error(exc)
                or (stop is not None and stop.is_set())
            ):
                raise
            insecure = True
            opener = _opener(True, follow=True, cookies=cookies)
            return _request(opener, url, **kwargs)

    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断锐捷注销", ""
    qs = str(query_string or "").strip() or query_string_from_portal(base)
    if not qs:
        if stop is not None and stop.is_set():
            return "error", "收到停止指令，已中断锐捷注销", ""
        if stop is not None:
            qs = probe_query_string(base, timeout=timeout, stop=stop)
        else:
            qs = probe_query_string(base, timeout=timeout)
    if stop is not None and stop.is_set():
        return "error", "收到停止指令，已中断锐捷注销", ""
    referer = base if "?" in base else (f"{root}/index.jsp?{qs}" if qs else base)
    emit("connect", f"提交注销请求（{root}/InterFace.do?method=logout）")
    status, text, _ = send(
        f"{root}/InterFace.do?method=logout",
        method="POST",
        form=({"queryString": qs} if qs else {}),
        referer=referer,
        xhr=True,
        timeout=timeout,
    )
    data = parse_json(text)
    state, message = interpret_logout(data, status, text)
    if state not in ("success", "offline") and qs:
        if stop is not None and stop.is_set():
            return "error", "收到停止指令，已中断锐捷注销", ""
        # 有些网关只认 GET 的 InterFace.do?method=logout&queryString=...
        emit("submit", "POST 注销未成功，改 GET 重试")
        url = f"{root}/InterFace.do?method=logout&{urllib.parse.urlencode({'queryString': qs})}"
        status, text, _ = send(
            url, method="GET", referer=referer, xhr=True, timeout=timeout
        )
        state, message = interpret_logout(parse_json(text), status, text)
    emit("done" if state in ("success", "offline") else "fail", message)
    return (
        state,
        message,
        f"root={root} qs={'yes' if qs else 'no'} user={username}",
    )
