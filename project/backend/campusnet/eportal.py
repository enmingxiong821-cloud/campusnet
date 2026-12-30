"""通用 ePortal / 华为 AC 的经典 ACSetting 登录（旧一代 Dr.COM/华为 Web 认证）。

登录接口：
    POST {origin}/eportal/?c=ACSetting&a=Login&wlanuserip=..&mac=..
    body: DDDDD=<账号>&upass=<密码>&R1=0&R2=&R3=0&R6=0&para=00&0MKKey=123456

成功应答形如 ``<script>Msg=00;time=0;msga=''</script>``：``Msg`` 为 0/00 即成功，
其余数字把 ``msga`` 当原因。不同学校把 ePortal 挂在 80 / 801 / 803，门户地址没写
端口时逐个尝试；R1/R3/para 等运营商字段可由附加字段（或 CLI ``--option``）覆盖。
"""

from __future__ import annotations

import http.client
import ipaddress
import re
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from typing import Any, Callable

from . import bind as bind_mod
from . import charset as charset_mod
from . import stealth
from . import tls as tls_mod
from .drcom import local_ip, local_mac
from .urlsafe import safe_urlsplit

ProgressCallback = Callable[[str, str], None]
TIMEOUT = 10.0
EXTRA_PORTS = (801, 803)


class _NoProxy(urllib.request.ProxyHandler):
    """强制直连，不读系统代理（门户是内网地址）。"""

    def __init__(self) -> None:
        super().__init__({})


def _opener(insecure: bool, cookies: CookieJar | None = None) -> urllib.request.OpenerDirector:
    ctx = tls_mod.portal_context(insecure)
    opener = urllib.request.build_opener(
        _NoProxy(),
        urllib.request.HTTPCookieProcessor(cookies if cookies is not None else CookieJar()),
        *bind_mod.handlers(ctx),
    )
    opener.addheaders = stealth.opener_headers()
    return opener


def _origins(portal_url: str) -> list[str]:
    """候选 origin：门户地址带端口就只试它；不带端口按 80 → 801 → 803 依次试。"""
    try:
        parts = safe_urlsplit((portal_url or "").strip())
    except ValueError:
        return []
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return []
    host = parts.hostname
    if ":" in host:  # IPv6
        host = f"[{host}]"
    if parts.port:
        return [f"{parts.scheme}://{host}:{parts.port}"]
    return [f"{parts.scheme}://{host}"] + [
        f"{parts.scheme}://{host}:{port}" for port in EXTRA_PORTS
    ]


def _request(
    opener: urllib.request.OpenerDirector,
    url: str,
    data: bytes | None = None,
    referer: str = "",
    timeout: float = TIMEOUT,
) -> tuple[int, str]:
    headers = {"Referer": referer} if referer else {}
    request = urllib.request.Request(
        url, data=data, headers=headers, method="POST" if data is not None else "GET"
    )
    try:
        with opener.open(request, timeout=timeout) as resp:
            raw = resp.read(200_000)
            content_type = resp.headers.get("Content-Type", "")
            return resp.status, charset_mod.decode(raw, content_type=content_type)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(50_000)
        except Exception:  # noqa: BLE001
            raw = b""
        content_type = (exc.headers or {}).get("Content-Type", "")
        return exc.code, charset_mod.decode(raw, content_type=content_type)
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException, ValueError):
        return 0, ""


def interpret(text: str, status: int = 200) -> tuple[str, str]:
    """把 ACSetting 响应折成 (state, message)：success / already_online / failed。"""
    body = text or ""
    msg_hit = re.search(r"\bMsg\s*=\s*(\d+)", body, re.I)
    msga_hit = re.search(r"\bmsga\s*=\s*'([^']*)'", body, re.I)
    msga = msga_hit.group(1).strip() if msga_hit else ""
    low = body.lower()
    if "已经在线" in body or "已在线" in body or "already online" in low:
        return "already_online", msga or "该 IP 已经在线"
    if msg_hit:
        try:
            code = int(msg_hit.group(1))
        except ValueError:
            code = -1
        if code == 0:
            return "success", msga or "认证成功"
        return "failed", (f"[{msg_hit.group(1)}] {msga}" if msga else f"认证失败（Msg={msg_hit.group(1)}）")
    if "无法获取用户认证账号" in body:
        return "failed", "接口未收到账号参数（该门户可能需要其它字段）"
    if "dr.comwebloginid_3.htm" in low or "认证成功" in body or '"success"' in low:
        return "success", msga or "认证成功"
    return "failed", f"HTTP {status} 未识别响应"


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _option(options: dict[str, Any], *names: str, default: str = "") -> str:
    for name in names:
        value = options.get(name)
        if value is not None and str(value) != "":
            return str(value)
    return default


def login(
    portal_url: str,
    username: str,
    password: str,
    *,
    ip: str = "",
    mac: str = "",
    options: dict[str, Any] | None = None,
    timeout: float = TIMEOUT,
    on_progress: ProgressCallback | None = None,
    cookies: CookieJar | None = None,
    stop: Any = None,
) -> tuple[str, str, str]:
    """执行经典 ACSetting 登录，返回 (state, message, detail)。

    stop（threading.Event 或 None）置位后不再试剩下的 origin（审查 login-protocols-3）：
    80/801/803 三个 origin 各 timeout 10 秒，不检查 stop 能把 stop() 的等待顶穿。
    """
    emit = on_progress or (lambda _s, _m: None)
    base = (portal_url or "").strip()
    origins = _origins(base)
    if not origins:
        return "error", "未配置门户地址", ""
    opts = options or {}
    client_ip = _option(opts, "wlanuserip", "ip", default="") or (ip or local_ip(base)).strip()
    client_mac = re.sub(
        r"[^0-9A-Fa-f]", "", _option(opts, "mac", default="") or mac or local_mac()
    ).upper()
    payload = {
        "DDDDD": username,
        "upass": password,
        "R1": _option(opts, "R1", "r1", default="0"),
        "R2": _option(opts, "R2", "r2", default=""),
        "R3": _option(opts, "R3", "r3", default="0"),
        "R6": _option(opts, "R6", "r6", default="0"),
        "para": _option(opts, "para", default="00"),
        "0MKKey": _option(opts, "0MKKey", "0mkkey", default="123456"),
        "buttonClicked": "",
        "redirect_url": "",
        "err_flag": "",
    }
    data = urllib.parse.urlencode(payload).encode("utf-8")
    insecure = base.lower().startswith("https")
    errors: list[str] = []
    got_response = False
    for origin in origins:
        if stop is not None and stop.is_set():
            emit("fail", "收到停止指令，已中断 ACSetting 登录")
            return "error", "收到停止指令，已中断 ACSetting 登录", f"stopped={origin}"
        host = safe_urlsplit(origin).hostname or ""
        query = urllib.parse.urlencode(
            {
                "c": "ACSetting",
                "a": "Login",
                "protocol": "http:",
                "hostname": host,
                "iTermType": "1",
                "wlanuserip": client_ip,
                "wlanacip": _option(opts, "wlanacip", default=host if _is_ip(host) else ""),
                "wlanacname": _option(opts, "wlanacname", default=""),
                "mac": client_mac,
                "ip": client_ip,
                "enAdvert": "0",
                "queryACIP": "0",
                "loginMethod": "1",
            }
        )
        url = f"{origin}/eportal/?{query}"
        emit("connect", f"提交 ACSetting 登录（{origin}）")
        status, text = _request(
            _opener(insecure, cookies), url, data, referer=f"{origin}/", timeout=timeout
        )
        if stop is not None and stop.is_set():
            emit("fail", "收到停止指令，已中断 ACSetting 登录")
            return "error", "收到停止指令，已中断 ACSetting 登录", f"stopped={origin}"
        if status == 0:
            errors.append(f"{origin}：连不上")
            continue
        got_response = True
        state, message = interpret(text, status)
        if state in ("success", "already_online"):
            emit("done", message)
            return state, message, f"origin={origin} ip={client_ip} mac={client_mac}"
        errors.append(f"{origin}：{message}")
    emit("fail", errors[-1] if errors else "ACSetting 登录失败")
    state = "failed" if got_response else "error"
    return state, "；".join(errors[-3:]) or "ACSetting 登录失败", f"origins={len(origins)}"
