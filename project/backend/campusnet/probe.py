"""HTTP 探活：判断当前是否已被校园网认证放行。"""

from __future__ import annotations

import inspect
import socket
import ssl
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin

from . import bind as bind_mod
from . import charset as charset_mod
from . import stealth
from . import tls as tls_mod
from .urlsafe import safe_urlsplit

DEFAULT_PROBES = (
    "http://www.msftconnecttest.com/connecttest.txt",
    "http://connectivitycheck.gstatic.com/generate_204",
)

# 正文明文，放行时应命中其中之一。
# RFC 8952 建议用「canary」请求：响应与预期不一致即判定被劫持。
#
# 只列这两个默认探针的真实正文（connecttest.txt 回 "Microsoft Connect Test"，
# ncsi.txt 回 "Microsoft NCSI"）。不要往里加裸的 "ok" / "204"：这两个子串在
# 任意门户页里都可能出现（"book"、"ok?"），加进来等于把这张表废掉；
# 204 类探针的正文本来就是空的，由 _canary_matches 单独放行。
ONLINE_MARKERS = ("microsoft connect test", "microsoft ncsi")

# 门户页常见特征。命中则 302/200 都判为未认证。
PORTAL_BODY_MARKERS = (
    "eportal",
    "srun_portal",
    "drcom",
    "captive",
    "portal/login",
    "请登录",
    "上网登录",
    "用户认证",
    "网络认证",
)

# 跟随跳转的最大层数。
#
# 相对跳转可形成环；没有深度限制时，每轮探活都可能反复请求同一地址。
# 限制单次探活的请求次数，避免把监控循环变成门户的压力源。
MAX_REDIRECTS = 5

# 探活正文读取上限（压缩字节数）。gzip 登录页常超过 4KB，必须在解压前
# 留够整个压缩流（审查 login-protocols-5）；解压后仍受 charset 的 4MB 上限约束。
PROBE_READ_LIMIT = 64 * 1024


@dataclass
class ProbeResult:
    online: bool
    status: str
    detail: str = ""
    final_url: str = ""

    def __bool__(self) -> bool:  # pragma: no cover - 便利方法
        return self.online


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102, ANN001
        return None


class _NoProxy(urllib.request.ProxyHandler):
    """强制直连，不读 http_proxy / HTTP_PROXY 环境变量。

    实测：设了 `http_proxy=http://127.0.0.1:9` 后，探活返回
    `unreachable`——请求被代理接管了。而门户地址是内网 IP
    （实测某高校门户在 172.26.0.0/16 段），代理根本到不了，走代理必然失败。

    同类项目的通行做法：guet-drcom 每次请求都加 `--noproxy '*'`，
    zju-web-login 用 `session.trust_env = False`。
    """

    def __init__(self) -> None:
        super().__init__({})


def _build_opener(insecure: bool) -> urllib.request.OpenerDirector:
    ctx = tls_mod.portal_context(insecure)
    handlers = [
        _NoProxy(),
        _NoRedirect(),
        *bind_mod.handlers(ctx),
    ]
    opener = urllib.request.build_opener(*handlers)
    opener.addheaders = stealth.opener_headers()
    return opener


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102, ANN001
        return None


class _HttpOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """只跟随 http/https 重定向（审查 security-surface-3）。

    CPython 的 HTTPRedirectHandler 在 http_error_302 里显式放行 ftp://
    （scheme 白名单是 ('http', 'https', 'ftp', '')），redirect_request 不再
    二次校验；capport.fetch 收到网关应答的 302 Location: ftp://host/ 时会
    让本机对任意主机发起 FTP 连接。这里把非 http(s) 目标直接拒掉。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102, ANN001
        try:
            scheme = safe_urlsplit(str(newurl or "")).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme not in ("http", "https"):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"拒绝重定向到非 http/https 地址：{newurl}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_follow_opener(insecure: bool = False) -> urllib.request.OpenerDirector:
    """跟随跳转的直连 opener：给 Captive Portal API（RFC 8908）这类会 302 的地址用。

    与 _build_opener 的唯一区别是不挂 _NoRedirect；同样直连、不读系统代理、
    带网卡绑定。

    审查 security-surface-3：不用 build_opener——它会补上默认的 FileHandler /
    FTPHandler / DataHandler（file:// 会被读成本地文件），且默认重定向处理器放行
    ftp://；这里只装 HTTP/HTTPS 处理器与只认 http(s) 的重定向处理器。
    """
    ctx = tls_mod.portal_context(insecure)
    opener = urllib.request.OpenerDirector()
    for handler in (
        _NoProxy(),
        _HttpOnlyRedirect(),
        *bind_mod.handlers(ctx),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        # 没有处理器认得的 scheme（file://、ftp:// 等）由它抛 URLError，
        # 而不是让 open() 返回 None 在调用方炸成 AttributeError
        urllib.request.UnknownHandler(),
    ):
        opener.add_handler(handler)
    opener.addheaders = stealth.opener_headers()
    return opener


def is_tls_verify_error(exc: BaseException | None) -> bool:
    """连接异常是否出在 TLS 握手 / 证书校验上（审查 login-protocols-6）。

    沿 __cause__ / __context__ 链查找：协议模块常把 URLError 包成自己的
    RuijieError / DrcomError / SrunError，原始 SSL 原因在 cause 上。
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        reason = getattr(current, "reason", None)
        for item in (current, reason):
            if item is None:
                continue
            if isinstance(item, ssl.SSLError):
                return True
            text = f"{type(item).__name__}: {item}".upper()
            if "CERTIFICATE_VERIFY_FAILED" in text:
                return True
        current = current.__cause__ or current.__context__
    return False


def _accepts_stop(func: Any) -> bool:
    """func 是否接受 stop 关键字参数（兼容旧打桩签名）。"""
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return False
    return "stop" in params or any(
        param.kind is inspect.Parameter.VAR_KEYWORD for param in params.values()
    )


def build_portal_opener(
    insecure: bool,
    *,
    follow: bool = True,
    cookies: Any = None,
) -> urllib.request.OpenerDirector:
    """协议专用直连 opener：只装 HTTP/HTTPS 处理器与 http(s)-only 重定向（审查 login-protocols-1）。

    不用 urllib.request.build_opener：它会补上默认的 FileHandler / FTPHandler /
    DataHandler，且默认重定向处理器放行 ftp://（302 Location: ftp://host:port
    会让本机真的去连那个端口）。与 _build_follow_opener 同口径；
    follow=False 时不跟随任何重定向。
    """
    ctx = tls_mod.portal_context(insecure)
    opener = urllib.request.OpenerDirector()
    handlers: list[Any] = [
        _NoProxy(),
        _HttpOnlyRedirect() if follow else _NoRedirect(),
    ]
    if cookies is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookies))
    handlers.extend(
        (
            *bind_mod.handlers(ctx),
            urllib.request.HTTPDefaultErrorHandler(),
            urllib.request.HTTPErrorProcessor(),
            urllib.request.UnknownHandler(),
        )
    )
    for handler in handlers:
        opener.add_handler(handler)
    return opener


def _decode_body(raw: bytes, headers: Any = None) -> str:
    """解压后按页面声明的字符集解码，中文门户大量使用 GBK。"""
    if not raw:
        return ""
    encoding = ""
    content_type = ""
    if headers is not None:
        encoding = (headers.get("Content-Encoding") or headers.get("content-encoding") or "").lower()
        content_type = headers.get("Content-Type") or headers.get("content-type") or ""
    # security-surface-5：统一走 charset.decompress——gzip/deflate 解压有上限，
    # 坏流（BadGzipFile/EOFError/zlib.error）由它兜住原样返回，不会漏出异常。
    raw = charset_mod.decompress(raw, encoding)
    return charset_mod.decode(raw, content_type=content_type)


def _detail_url(url: str) -> str:
    """回显到 detail / final_url 的 URL 去掉 userinfo、查询串与片段（审查 review8 security-surface-6）。

    302 Location 的查询串是门户/劫持页可控的任意参数（user=学号、token、sig）：
    原样写进 ProbeResult.detail 会随 monitor 的「探活失败」事件持久化进 events
    表并进入 bundle；stealth.scrub 只遮名单里的参数名。统一走 portal._detail_url
    同口径，只保留 scheme://host/path。
    """
    from . import portal as portal_mod

    return portal_mod._detail_url(url)


def _is_https_url(url: str) -> bool:
    """地址是否是 https（审查 review8 login-protocols-4）。"""
    try:
        return safe_urlsplit(str(url or "").strip()).scheme.lower() == "https"
    except ValueError:
        return False


def looks_like_portal_body(text: str) -> bool:
    """正文是否是门户/认证页。"""
    if not text:
        return False
    low = text.lower()
    return any(marker in low for marker in PORTAL_BODY_MARKERS)


def _canary_matches(body: str, url: str = "", status: int = 0) -> bool:
    """默认探针的正文是不是预期内容（RFC 8952 的 canary 语义）。

    空正文只对 204 类探针放行（HTTP 204 或 generate_204 本来就没有正文可核）；
    msftconnecttest 这类有明确文案的探针收到 200 空正文一律判未命中，否则
    门户/透明代理回 200 空页会被误判成「已在线」（审查 P2-24）。
    """
    lowered = body.strip().lower()
    if lowered:
        return any(marker in lowered for marker in ONLINE_MARKERS)
    return status == 204 or "generate_204" in (url or "").lower()


def probe(
    url: str,
    timeout: float = 5.0,
    insecure: bool = False,
    _depth: int = 0,
    _opener: urllib.request.OpenerDirector | None = None,
    _canary: bool | None = None,
    stop: threading.Event | None = None,
) -> ProbeResult:
    """请求一个明文探测地址；被劫持到门户页才视为未认证。

    判定依据来自 RFC 8952 与 Firefox 的 CaptiveDetect.sys.mjs：
    用「canary」请求探活，响应与预期不一致才算被劫持。

    关键区分——302 不等于掉线。实测 www.qq.com 首页就返回
    302 跳 https（正常行为），早前一律判 redirected 会误报掉线，
    触发无意义的重连。所以 302 时要先看跳转目标像不像门户。
    """
    if not url:
        url = DEFAULT_PROBES[0]
    # 是不是默认探针只在最外层判一次，随跳转带下去。默认探针常见的一跳是
    # http → https（msftconnecttest 就是这样），跳过去之后新地址不在
    # DEFAULT_PROBES 里；每层重新判的话，canary 校验就在跟完跳转后静默失效，
    # 门户只要回一个 200 登录页就被当成「已在线」。
    if _canary is None:
        _canary = url in DEFAULT_PROBES
    # 只认 http/https。urllib 的 opener 默认挂着 FileHandler，喂 file:// 进去会把
    # 本地文件读出来当正文（online 分支的 detail 就是正文前 120 字节），而 API 的
    # url 参数是外部可控的；ftp:// 同理。这里挡在发请求之前。
    try:
        scheme = safe_urlsplit(url).scheme.lower()
    except ValueError:
        # 审查 P2-10：畸形 URL（如 http://[::1）不能让「永不抛异常」的探活炸掉
        return ProbeResult(False, "bad_url", f"URL 无法解析：{url}", url)
    if scheme not in ("http", "https"):
        return ProbeResult(
            False, "unsupported_scheme", f"只支持 http/https，收到 {scheme or '空'}", url
        )
    if _depth >= MAX_REDIRECTS:
        return ProbeResult(False, "redirect_loop", f"跳转超过 {MAX_REDIRECTS} 层，判定为跳转环", url)
    # 审查 login-protocols-7：跳转链每一跳发请求前都检查停止事件，
    # 否则 5 跳 × 5 秒超时能把 stop() 的等待拖到 25 秒以上。
    if stop is not None and stop.is_set():
        return ProbeResult(False, "stopped", "收到停止指令，已中断探测", url)
    # 同一次探活只建一个 opener：每层重建一次，Cookie 与处理器状态
    # 都丢在重来里，跟跳转深度叠加后纯属白烧。
    opener = _opener if _opener is not None else _build_opener(insecure)
    request = urllib.request.Request(url, headers=stealth.headers())
    try:
        with opener.open(request, timeout=timeout) as resp:
            # 审查 login-protocols-5：先读到压缩体上限再解压。原来只读 4096
            # 字节，gzip 流在这里被截断，解压失败退回压缩字节，登录页会被
            # 当文本解成乱码判成 online（掉线报在线）。
            body = _decode_body(resp.read(PROBE_READ_LIMIT), resp.headers)
            final = resp.geturl()
            # 审查 review7 login-protocols-3：opener 挂着 _NoRedirect，final 就是本次请求
            # 地址——自定义 probe_url 自身带 portal/login/auth 字样时，is_portal_url(final)
            # 只会把「正常 200 响应」恒判 portal_page。只有 final 与请求地址不同（真的
            # 发生过重定向，例如外部传入跟跳转的 opener）才按 URL 判门户页；3xx 的
            # 门户跳转判定在下面 HTTPError 分支按 Location 做。
            redirected = bool(final) and final != url
            if (redirected and is_portal_url(final)) or looks_like_portal_body(body):
                return ProbeResult(
                    False, "portal_page", f"HTTP {resp.status} 但返回了门户页", final
                )
            # 正文对不上同样是劫持。少了这一条，门户只要原样回一个 200 登录页
            # ——文案又恰好不在 PORTAL_BODY_MARKERS 里（英文页、新厂商页）——
            # 就被判成「已在线」：用户以为连上了，实际没认证，监控也不会再重连。
            # 「掉线报在线」是这个项目最不能出的错，所以这里按 RFC 8952 收口。
            # 只对默认探针生效：用户自定义的 probe_url 期望正文是什么我们并不知道，
            # 拿这张表去卡它只会把正常网络判成掉线。
            if (
                _canary or final in DEFAULT_PROBES
            ) and not _canary_matches(body, final, getattr(resp, "status", 0)):
                return ProbeResult(
                    False,
                    "captive_unknown",
                    f"HTTP {resp.status} 但正文不是探针预期内容",
                    final,
                )
            return ProbeResult(True, "online", body.strip()[:120], final)
    except urllib.error.HTTPError as exc:
        location = exc.headers.get("Location", "") if exc.headers else ""
        if exc.code in (301, 302, 303, 307, 308) and location:
            try:
                location = urljoin(exc.geturl() or url, location)
            except ValueError:
                safe = _detail_url(location)
                return ProbeResult(False, "bad_url", f"URL 无法解析：{safe}", safe)
            # 审查 review8 security-surface-6：Location 的查询串里的 wlanuserip/mac
            # 等提示要在截断前先记进 portal 的提示缓存——final_url 去掉查询串后
            # monitor 的 remember_redirect_hints(check.final_url) 抠不到它们。
            try:
                from . import portal as portal_mod

                portal_mod.remember_redirect_hints(location)
            except Exception:  # noqa: BLE001 - 记提示失败不影响探活
                pass
            safe_location = _detail_url(location)
            # 跳到门户才是掉线；跳到同站 https 属正常跳转
            if is_portal_url(location):
                return ProbeResult(
                    False, "redirected", f"HTTP {exc.code} -> {safe_location}", safe_location
                )
            try:
                followed = probe(
                    location,
                    timeout=timeout,
                    insecure=insecure,
                    _depth=_depth + 1,
                    _opener=opener,
                    _canary=_canary,
                    stop=stop,
                )
            except Exception:  # noqa: BLE001
                followed = ProbeResult(
                    False, "redirected", f"HTTP {exc.code} -> {safe_location}", safe_location
                )
            # 审查 review8 login-protocols-4：探针配 http、被网关/门户 302 到 https
            # 自签（校园网常见）时，递归沿用按入口 scheme 建的 insecure=False opener
            # 只会拿到 tls_error → 恒判离线、每轮重复登录。对 https 目标换跳过校验
            # 的 opener 重探一次（_opener=None + insecure=True 让递归重建 opener）。
            if (
                not followed.online
                and not insecure
                and followed.status == "tls_error"
                and _is_https_url(location)
            ):
                try:
                    followed = probe(
                        location,
                        timeout=timeout,
                        insecure=True,
                        _depth=_depth + 1,
                        _canary=_canary,
                        stop=stop,
                    )
                except Exception:  # noqa: BLE001
                    pass
            if followed.online:
                return ProbeResult(
                    True, "redirected_ok", f"HTTP {exc.code} -> {safe_location}", safe_location
                )
            return followed
        if exc.code in (204, 200):
            return ProbeResult(True, "online", f"HTTP {exc.code}", url)
        return ProbeResult(False, "http_error", f"HTTP {exc.code}", url)
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ssl.SSLError):
            return ProbeResult(False, "tls_error", str(reason), url)
        if isinstance(reason, socket.timeout):
            return ProbeResult(False, "timeout", "探测超时", url)
        return ProbeResult(False, "unreachable", str(reason), url)
    except (TimeoutError, socket.timeout):
        return ProbeResult(False, "timeout", "探测超时", url)
    except ValueError:
        # 3.11+ 的 urllib 处理 Location 时会先 urlparse；畸形方括号在 opener 内部
        # 就抛 ValueError。与 3.10 走完重定向后的 bad_url 对齐（dev-process-7）。
        return ProbeResult(False, "bad_url", f"URL 无法解析：{url}", url)
    except Exception as exc:  # noqa: BLE001 - 探活必须永不抛异常
        return ProbeResult(False, "error", f"{type(exc).__name__}: {exc}", url)


def is_portal_url(url: str) -> bool:
    lowered = url.lower()
    return any(token in lowered for token in ("login", "eportal", "portal", "auth", "logon", "drcom"))


def probe_any(
    urls: tuple[str, ...] = DEFAULT_PROBES,
    timeout: float = 5.0,
    insecure: bool = False,
    stop: threading.Event | None = None,
) -> ProbeResult:
    """依次尝试多个探测地址，任一放行即视为在线。

    stop 是后台监控的停止事件：每个目标之前检查一次，已叫停就不再发起
    下一个 5 秒请求（审查 monitor-concurrency-2）。
    """
    last = ProbeResult(False, "no_probe", "没有可用探测地址")
    for candidate in urls:
        if stop is not None and stop.is_set():
            return ProbeResult(False, "stopped", "收到停止指令，跳过剩余探测", candidate)
        if stop is not None and _accepts_stop(probe):
            last = probe(candidate, timeout=timeout, insecure=insecure, stop=stop)
        else:
            last = probe(candidate, timeout=timeout, insecure=insecure)
        if last.online:
            return last
    return last


def _plugin_probe(raw: str, timeout: float, stop: threading.Event | None = None) -> ProbeResult | None:
    """启用中的 probe 插件可接管本次探活；返回 None 则走内置探针。

    stop（审查 login-protocols-7）：已叫停就不启动插件；插件运行期间叫停时
    plugins.run_kind / run_plugin 会杀掉子进程，这里不再采信其结果。
    """
    from . import plugins as plugins_mod

    if stop is not None and stop.is_set():
        return ProbeResult(False, "stopped", "收到停止指令，跳过剩余探测", raw)
    payload = {"probe_url": raw, "timeout": timeout}
    extra: dict[str, Any] = {}
    if stop is not None and _accepts_stop(plugins_mod.run_kind):
        extra["stop"] = stop
    results = plugins_mod.run_kind("probe", payload, **extra)
    for result in results:
        data = result.data if isinstance(result.data, dict) else {}
        if result.ok and isinstance(data.get("online"), bool):
            return ProbeResult(
                bool(data["online"]),
                str(data.get("status") or f"plugin:{result.name}"),
                str(data.get("detail") or ""),
                str(data.get("final_url") or ""),
            )
    if stop is not None and stop.is_set():
        return ProbeResult(False, "stopped", "收到停止指令，跳过剩余探测", raw)
    return None


def _targets_use_https(targets: list[str] | tuple[str, ...]) -> bool:
    """探测目标里是否有 https 地址（审查 login-protocols-5）。"""
    for target in targets:
        try:
            if safe_urlsplit(str(target).strip()).scheme.lower() == "https":
                return True
        except ValueError:
            continue
    return False


def probe_configured(
    raw: str,
    timeout: float = 5.0,
    insecure: bool | None = None,
    stop: threading.Event | None = None,
) -> ProbeResult:
    """按账号配置的探测地址探活；配置里可以写多个，任一放行即算在线。

    单地址与 probe() 逐字节等价，是历史默认行为；多地址是刻意的加固：
    canary 在校园网里常被 CDN 拦、被限速或被 DNS 劫持成不明确的结果，
    只挂一个地址会把「其实在线」判成「未放行」，进而产出大量
    「在线未确认」，并放大日志与请求量。

    insecure 省略（None）时按目标地址自动判断：probe_url 里有 https 地址
    （校园网常见自签成功页/门户页）就跳过证书校验，与门户同口径；否则校验。
    显式传 True/False 时以调用方为准（审查 login-protocols-5）。

    分隔符用空格、逗号或换行都行，例如：
        http://www.msftconnecttest.com/connecttest.txt, http://captive.apple.com/hotspot-detect.html
    """
    plugin_result = _plugin_probe(raw, timeout, stop=stop)
    if plugin_result is not None:
        return plugin_result
    targets = [item for item in (raw or "").replace(",", " ").split() if item]
    if insecure is None:
        insecure = _targets_use_https(targets)
    if not targets:
        # 留空时沿用默认 canary，与 probe() 的行为保持一致。
        if stop is not None and _accepts_stop(probe):
            return probe(raw, timeout=timeout, insecure=bool(insecure), stop=stop)
        return probe(raw, timeout=timeout, insecure=bool(insecure))
    return probe_any(tuple(targets), timeout=timeout, insecure=bool(insecure), stop=stop)


def detect_portal_url(start_url: str, timeout: float = 5.0) -> str | None:
    """从普通网址的 302 跳转里找出认证门户地址。"""
    try:
        parts = safe_urlsplit(start_url)
    except ValueError:
        # 审查 P2-10：畸形 URL 直接当作找不到门户，不往上抛
        return None
    if parts.scheme not in ("http", "https"):
        return None
    opener = _build_opener(insecure=parts.scheme == "https")
    request = urllib.request.Request(start_url, headers=stealth.headers())
    try:
        with opener.open(request, timeout=timeout) as resp:
            return resp.geturl() if is_portal_url(resp.geturl()) else None
    except urllib.error.HTTPError as exc:
        location = exc.headers.get("Location", "") if exc.headers else ""
        if exc.code in (301, 302, 303, 307, 308) and location:
            try:
                location = urljoin(exc.geturl() or start_url, location)
            except ValueError:
                return None
            try:
                ok_scheme = safe_urlsplit(location).scheme in ("http", "https")
            except ValueError:
                ok_scheme = False
            if ok_scheme and is_portal_url(location):
                return location
        return None
    except Exception:  # noqa: BLE001
        return None
