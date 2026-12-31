"""隐身层：请求伪装、节奏抖动、脱敏与痕迹擦除。

三件事分开做：

- **指纹一致**：`headers()` 给出一套自洽的浏览器请求头（UA、Accept-Language、
  sec-ch-ua、Sec-Fetch-*、Referer/Origin）。同一个进程内 `random` 档位只选一次，
  避免 challenge 与 login 两次请求的 UA 不一致。
- **节奏不规律**：`jitter_delay()` 在监视间隔上叠加 ±`jitter` 比例扰动（默认 15%），
  固定秒数的轮询是脚本最容易留下的特征之一。
- **不留明文**：`redact()` / `scrub()` 把 `{MD5}`/`{SRBX1}` 密文、`passwd`/
  `challenge`/`info`/`chksum`/`rcn` 等键值、URL 查询串、Cookie、Authorization、
  以及可选的 IP/MAC 打码；`wipe_file()` 覆写后删除临时文件。

零第三方依赖；配置可由环境变量或数据库 settings 注入（`configure_from_store`）。
"""

from __future__ import annotations

import math
import os
import random
import re
import stat
import threading
from pathlib import Path
from typing import Any

_UA_CHROME = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
_UA_EDGE = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
)
_UA_FIREFOX = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0"

PROFILES: dict[str, dict[str, str]] = {
    "chrome": {
        "ua": _UA_CHROME,
        "accept_language": "zh-CN,zh;q=0.9,en;q=0.8",
        "sec_ch_ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "platform": "Windows",
        "accept_encoding": "gzip, deflate",
    },
    "edge": {
        "ua": _UA_EDGE,
        "accept_language": "zh-CN,zh;q=0.9,en;q=0.8",
        "sec_ch_ua": '"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "platform": "Windows",
        "accept_encoding": "gzip, deflate",
    },
    "firefox": {
        "ua": _UA_FIREFOX,
        "accept_language": "zh-CN,zh;q=0.8,en-US;q=0.5,en;q=0.3",
        "sec_ch_ua": "",
        "platform": "Windows",
        "accept_encoding": "gzip, deflate",
    },
}
PROFILE_CHOICES = ("chrome", "edge", "firefox", "random")
DEFAULT_PROFILE = "chrome"
DEFAULT_JITTER = 0.15
DEFAULT_REDACT = True
DEFAULT_MASK_NETWORK = False

_NAVIGATE_ACCEPT = (
    "text/html,application/xhtml+xml,application/xml;q=0.9,"
    "image/avif,image/webp,image/apng,*/*;q=0.8"
)
_XHR_ACCEPT = "*/*"


def _env_flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def _clamp_fraction(value: float) -> float:
    try:
        return max(0.0, min(0.5, float(value)))
    except (TypeError, ValueError):
        return DEFAULT_JITTER


_lock = threading.Lock()
_config: dict[str, Any] = {
    "profile": (os.environ.get("CAMPUSNET_STEALTH_PROFILE", DEFAULT_PROFILE) or DEFAULT_PROFILE).lower(),
    "jitter": _clamp_fraction(_env_float("CAMPUSNET_STEALTH_JITTER", DEFAULT_JITTER)),
    "redact": _env_flag("CAMPUSNET_STEALTH_REDACT", DEFAULT_REDACT),
    "mask_network": _env_flag("CAMPUSNET_STEALTH_MASK_NETWORK", DEFAULT_MASK_NETWORK),
}
_sticky_profile = ""


def configure(
    *,
    profile: str | None = None,
    jitter: float | None = None,
    redact: bool | None = None,
    mask_network: bool | None = None,
) -> None:
    """运行期调整隐身参数；不传的项保持原值。"""
    global _sticky_profile
    with _lock:
        if profile is not None:
            name = str(profile).strip().lower()
            if name in PROFILE_CHOICES:
                if name != _config["profile"]:
                    _sticky_profile = ""
                _config["profile"] = name
        if jitter is not None:
            _config["jitter"] = _clamp_fraction(jitter)
        if redact is not None:
            _config["redact"] = bool(redact)
        if mask_network is not None:
            _config["mask_network"] = bool(mask_network)


def _jitter_from_percent(raw_pct: Any) -> float | None:
    """stealth_jitter_pct（整数百分比）→ 抖动比例；脏值退回 None（不改当前值）。

    审查 storage-config-1：旧版 PUT /api/settings 对 stealth_jitter_pct 没有范围
    校验，存量库里可能是 10**400 这类超大整数，float() 会抛 OverflowError。
    这里把转换整个放进 try 并校验有限性，绝不让配置读取把 build_handler 带崩。
    """
    if isinstance(raw_pct, bool) or not isinstance(raw_pct, int):
        return None
    try:
        pct = float(raw_pct)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(pct):
        return None
    return pct / 100.0


def configure_from_store(store: Any) -> None:
    """从 settings 表读取隐身参数（读不到就保持当前值）。"""
    if store is None:
        return
    try:
        raw_profile = store.get_setting("stealth_profile", None)
        raw_pct = store.get_setting("stealth_jitter_pct", None)
        raw_redact = store.get_setting("stealth_redact", None)
        raw_mask = store.get_setting("stealth_mask_network", None)
    except Exception:  # noqa: BLE001 - 配置读取失败不该影响业务
        return
    profile = str(raw_profile).strip().lower() if raw_profile is not None else None
    jitter = _jitter_from_percent(raw_pct)
    configure(
        profile=profile if profile in PROFILE_CHOICES else None,
        jitter=jitter,
        redact=raw_redact if isinstance(raw_redact, bool) else None,
        mask_network=raw_mask if isinstance(raw_mask, bool) else None,
    )


def config() -> dict[str, Any]:
    with _lock:
        return dict(_config)


def reset() -> None:
    """测试用：恢复到环境变量默认值。"""
    global _sticky_profile
    with _lock:
        _config.update(
            {
                "profile": (os.environ.get("CAMPUSNET_STEALTH_PROFILE", DEFAULT_PROFILE) or DEFAULT_PROFILE).lower(),
                "jitter": _clamp_fraction(_env_float("CAMPUSNET_STEALTH_JITTER", DEFAULT_JITTER)),
                "redact": _env_flag("CAMPUSNET_STEALTH_REDACT", DEFAULT_REDACT),
                "mask_network": _env_flag("CAMPUSNET_STEALTH_MASK_NETWORK", DEFAULT_MASK_NETWORK),
            }
        )
        _sticky_profile = ""


def active_profile(profile: str | None = None) -> str:
    """把 `random` 解析成进程内固定的一个档位。"""
    global _sticky_profile
    name = (profile or config()["profile"] or DEFAULT_PROFILE).strip().lower()
    if name == "random":
        with _lock:
            if not _sticky_profile:
                _sticky_profile = random.SystemRandom().choice(("chrome", "edge", "firefox"))
            return _sticky_profile
    return name if name in PROFILES else DEFAULT_PROFILE


def user_agent(profile: str | None = None) -> str:
    return PROFILES[active_profile(profile)]["ua"]


def headers(
    profile: str | None = None,
    *,
    referer: str = "",
    origin: str = "",
    xhr: bool = False,
    accept: str | None = None,
    method: str = "GET",
) -> dict[str, str]:
    """生成一套自洽的浏览器请求头。

    xhr=True 对应门户 Portal.js 里的 jQuery/axios 请求（`Accept: */*`、
    `Sec-Fetch-Mode: cors`、`Sec-Fetch-Dest: empty`、`X-Requested-With`）；
    默认对应地址栏导航。
    """
    name = active_profile(profile)
    prof = PROFILES[name]
    if accept is None:
        accept = _XHR_ACCEPT if xhr else _NAVIGATE_ACCEPT
    headers_out: dict[str, str] = {
        "User-Agent": prof["ua"],
        "Accept": accept,
        "Accept-Language": prof["accept_language"],
        # 浏览器都会带这个头；缺了它 urllib 会发 `Accept-Encoding: identity`，
        # 正好撞上自家检测规则（NET-S2-01 / NET-S3-04）。只声明 gzip/deflate：
        # 标准库能解这两种，br/zstd 解不了，声明了反而会把响应解坏。
        "Accept-Encoding": prof.get("accept_encoding", "gzip, deflate"),
        "Cache-Control": "no-cache",
        "Pragma": "no-cache",
    }
    if prof["sec_ch_ua"]:
        headers_out["sec-ch-ua"] = prof["sec_ch_ua"]
        headers_out["sec-ch-ua-mobile"] = "?0"
        headers_out["sec-ch-ua-platform"] = f'"{prof["platform"]}"'
    if xhr:
        headers_out["X-Requested-With"] = "XMLHttpRequest"
        headers_out["Sec-Fetch-Mode"] = "cors"
        headers_out["Sec-Fetch-Dest"] = "empty"
        headers_out["Sec-Fetch-Site"] = "same-origin" if (referer or origin) else "cross-site"
    else:
        headers_out["Upgrade-Insecure-Requests"] = "1"
        headers_out["Sec-Fetch-Mode"] = "navigate"
        headers_out["Sec-Fetch-Dest"] = "document"
        headers_out["Sec-Fetch-User"] = "?1"
        headers_out["Sec-Fetch-Site"] = "same-origin" if referer else "none"
    if referer:
        headers_out["Referer"] = referer
    if origin and method.upper() not in ("GET", "HEAD"):
        headers_out["Origin"] = origin
    return headers_out


def opener_headers(profile: str | None = None, *, xhr: bool = False) -> list[tuple[str, str]]:
    """给 `OpenerDirector.addheaders` 用的最小头集合（逐请求头在调用点补）。"""
    h = headers(profile, xhr=xhr)
    return [(k, v) for k, v in h.items() if k in ("User-Agent", "Accept", "Accept-Language")]


# ---------------------------------------------------------------- 时间抖动


def jitter_delay(delay: float, fraction: float | None = None) -> float:
    """在 delay 上叠加 ±fraction 的均匀抖动；fraction 默认取当前配置。"""
    base = float(delay)
    if base <= 0:
        return base
    frac = config()["jitter"] if fraction is None else _clamp_fraction(fraction)
    if frac <= 0:
        return base
    spread = base * frac
    return max(1.0, base + random.SystemRandom().uniform(-spread, spread))


# ---------------------------------------------------------------- 脱敏

_MASK = "[REDACTED]"
_CIPHER_RE = re.compile(r"\{\s*(MD5|SRBX1)\s*\}[A-Za-z0-9+/=_-]+", re.I)
# 审查 security-surface-2：敏感键词表只维护这一份——capture 抓包脱敏、stealth 脱敏
# （storage.add_event / logging_setup 落盘）与 bundle 排查包共用同一套。大小写不敏感、
# 按「包含」命中：pass / passwd / pw / upwd / 0mkkey / secretKey / token / session /
# auth / credential / key 等与 chksum / info / rcn / challenge / cookie / user_account
# 的并集。stealth 原来的 \b 词表不认 JSON 引号键（"token": "x"）且漏了短键名，capture
# 的词表又缺 chksum/info/rcn/challenge/cookie/user_account，现在收敛到 SENSITIVE_KV_RE。
SENSITIVE_KEY_HINTS: tuple[str, ...] = (
    "token",
    "secret",
    "api-key",
    "apikey",
    "api_key",
    "pass",
    "passwd",
    "password",
    "upass",
    "pwd",
    "pw",
    "upwd",
    "0mkkey",
    "key",
    "session",
    "auth",
    "authorization",
    "credential",
    "chksum",
    "info",
    "rcn",
    "challenge",
    "cookie",
    "user_account",
)
# 键名两侧允许成对引号（JSON 的 "passwd":"x" 或 {'token': 'x'}，以及 JSON 转义后的
# \"token\": \"x\"），打码时保留原来的引号形态；前缀放宽成「前一字符不是
# [A-Za-z0-9_]」：( ) # / 引号等分隔符都算键边界。值可以是占位符 [[...]]、成对引号
# 串（允许转义）、未闭合引号（截断的门户响应/错误消息，比如 {"token":"AAAA 或
# {'token': 'AAAA，一直遮到行尾）或不含空白/右括号的裸值；分隔符补了全角冒号/等号与
# URL 编码的 %3D，PHP 风格参数（user[passwd]=x）在键名后允许补一个 ]。
_SENSITIVE_KEY_TAIL = r"[A-Za-z0-9_.-]*"
_SENSITIVE_KEY_PATTERN = (
    _SENSITIVE_KEY_TAIL
    + r"(?:"
    + "|".join(re.escape(hint) for hint in SENSITIVE_KEY_HINTS)
    + r")"
    + _SENSITIVE_KEY_TAIL
)
# 引号可以是裸引号，也可以是 JSON 转义后的 \" / \'；未闭合分支的 . 不匹配换行，
# 所以最多遮到行尾，不会把后面的正常日志一起吃掉。
_SENSITIVE_VALUE_PATTERN = (
    r"\[\[[A-Za-z0-9_]+\]\]"
    r"|(?P<vq>(?:\\?[\"']))(?:(?!(?P=vq))(?:\\.|.))*(?P=vq)"
    r"|(?P<vq_open>(?:\\?[\"']))(?:(?!(?P=vq_open))(?:\\.|.))*"
    r"|[^\s&;,#\"')]+"
)
SENSITIVE_KV_RE = re.compile(
    # 键边界用零宽负向后行断言：不消耗边界字符，上一处匹配（如 passwd: {）结束在
    # 引号前时，后面的 'token': '... 仍能单独起匹配。
    r"(?i)(?<![A-Za-z0-9_])"
    r"(?P<q>(?:\\?[\"'])?)"
    r"(?P<key>" + _SENSITIVE_KEY_PATTERN + r")"
    r"(?P=q)(?P<rb>\])?"
    r"(?P<sep>\s*(?:[=:：＝]|%3[Dd])\s*)"
    r"(?P<val>" + _SENSITIVE_VALUE_PATTERN + r")"
)
# 命令行回显的 `--passwd <值>`：只有带 -- 前缀、用空白分隔时才按敏感键处理，
# 避免把普通英文（"session expired"）当成键值对；`--passwd=<值>` 仍由上面那条匹配。
SENSITIVE_FLAG_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])"
    r"(?P<key>--" + _SENSITIVE_KEY_PATTERN + r")"
    r"(?P<sep>\s+)"
    r"(?P<val>" + _SENSITIVE_VALUE_PATTERN + r")"
)


def mask_name(name: str) -> str:
    """账号名/用户名打码：短的整串星号，长的留首尾少量字符（bundle 与删号匿名化共用）。"""
    text = str(name or "")
    if len(text) <= 2:
        return "*" * len(text)
    if len(text) <= 6:
        return text[0] + "*" * (len(text) - 2) + text[-1]
    return text[:2] + "*" * (len(text) - 4) + text[-2:]


def scrub_kv(text: str, *, mask: str = _MASK) -> tuple[str, bool]:
    """把文本里敏感键名对应的值换成 mask，返回 (新文本, 是否改动)。

    审查 security-surface-2 / security-surface-8：这是「敏感键值脱敏」的唯一实现——
    stealth.redact、capture._scrub_kv（mask="***"）、storage.add_event、
    logging_setup 与 bundle 都走这里，不再各维护半份词表。已是占位符（[[...]]）或
    已打码（*** / mask）的值原样保留，避免二次处理。未闭合的引号值（截断的 JSON
    或 dict repr）只保留开引号，一直遮到行尾。
    """
    state = [False]

    def repl(match: re.Match[str]) -> str:
        groups = match.groupdict()
        quote = groups.get("q") or ""
        val_quote = groups.get("vq") or groups.get("vq_open") or ""
        value = groups.get("val") or ""
        unclosed = groups.get("vq_open") is not None
        if unclosed:
            inner = value[len(val_quote) :]
        elif val_quote:
            inner = value[len(val_quote) : -len(val_quote)]
        else:
            inner = value
        if inner.startswith("[[") or inner == "***" or inner == mask:
            return match.group(0)
        state[0] = True
        closing = "" if unclosed else val_quote
        return (
            groups.get("prefix", "")
            + quote
            + groups.get("key", "")
            + quote
            + (groups.get("rb") or "")
            + groups.get("sep", "")
            + val_quote
            + mask
            + closing
        )

    out = SENSITIVE_KV_RE.sub(repl, text)
    out = SENSITIVE_FLAG_RE.sub(repl, out)
    return out, state[0]
_SENSITIVE_QUERY_RE = re.compile(
    r"(?i)([?&](?:passwd|upass|user_pass|user_password|password|pwd|token|api[_-]?key|rcn|chksum|info|challenge|"
    r"user_account|user_pass|userId|user_name|"
    # 审查 security-surface-10：门户回跳票据/签名/会话与内网地址参数同样按敏感处理，
    # 否则日志尾部与普通 URL 里的这些查询串会原样落进排查包。
    r"ticket|sign|signature|code|sid|sessid|phpsessid|jsessionid|sessionid|"
    # 审查 security-surface-3：与 portal._REDIRECT_HINT_KEYS 认的 wlanuserip/userip/
    # user_ip/ip/wlanacip/wlanacname/mac（及深澜的 wlan_user_ip/wlan_user_mac）对齐，
    # 非 /eportal/ 路径的 302 门跳地址与普通 /login 查询串也不能把内网 IP/MAC 落盘。
    r"wlanuserip|wlanacip|wlanacname|wlanusermac|wlan_user_ip|wlan_user_mac|"
    r"userip|user_ip|ip|mac)=)[^&#\s]+"
)
_PORTAL_QUERY_RE = re.compile(
    r"(?i)(https?://[^\s?]+(?:/eportal/[^\s?]*|/cgi-bin/[a-z_]+))\?[^\s)]+"
)
_HEADER_SECRET_RE = re.compile(r"(?i)\b((?:proxy-)?authorization|cookie|set-cookie)\s*:\s*[^\r\n]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
# 审查 security-surface-2：URL userinfo（http://user:pass@host/）里的密码同样要打码，
# 否则抓包模板/重定向地址里的 HTTP Basic 凭据会原样进事件、日志与外发通知。
# 只认带 @ 的 user:pass@ 形态，host:port（没有 @）不受影响。
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/?#@:,;]+):([^\s/?#,;]+)@")


def redact(
    text: str,
    *,
    secrets: tuple[str, ...] | list[str] = (),
    mask_network: bool | None = None,
    mask: str = _MASK,
) -> str:
    """把文本里的凭据/令牌/查询串/（可选）IP、MAC 打码。"""
    if not text:
        return ""
    out = str(text)
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), mask)
    out = _CIPHER_RE.sub(lambda m: "{" + m.group(1) + "}" + mask, out)
    # security-surface-2：JSON 引号键与 pass/pw/upwd/0mkkey/secretKey/session/auth/
    # credential/key 等短键名同样按公共词表打码（与 capture/storage/logging 同口径）。
    out, _hit = scrub_kv(out, mask=mask)
    # security-surface-2：userinfo 里的密码换成 mask，保留 user@host 结构便于排障。
    out = _URL_USERINFO_RE.sub(
        lambda m: m.group(1) + m.group(2) + ":" + mask + "@", out
    )
    out = _PORTAL_QUERY_RE.sub(lambda m: m.group(1) + "?" + mask, out)
    out = _SENSITIVE_QUERY_RE.sub(lambda m: m.group(1) + mask, out)
    out = _HEADER_SECRET_RE.sub(lambda m: m.group(1) + ": " + mask, out)
    use_net = config()["mask_network"] if mask_network is None else bool(mask_network)
    if use_net:
        out = _IPV4_RE.sub("[IP]", out)
        out = _MAC_RE.sub("[MAC]", out)
    try:
        home = str(Path.home())
        if home and home not in ("/", "\\"):
            out = out.replace(home, "~")
    except Exception:  # noqa: BLE001
        pass
    return out


def scrub(text: str, *, secrets: tuple[str, ...] | list[str] = ()) -> str:
    """按当前配置脱敏；`stealth_redact=false` 时原样返回。"""
    if not config()["redact"]:
        return text
    return redact(text, secrets=secrets)


def make_writable(path: Path | str) -> None:
    """清掉只读位，让 wipe_file / rmtree 能处理只读临时文件（审查 security-surface-7）。

    logging_setup 的过期截图清理与 dot1x 的临时 EAP XML 清理共用；失败只吞掉，
    调用方按后续 wipe 的返回值决定是否告警。
    """
    target = Path(path)
    try:
        if os.name == "nt":
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        else:
            # 目录要保留属主可进入位（0o700）；给 0o600 会把 x 位摘掉，后续
            # os.walk 下不去、shutil.rmtree / rglob 报 PermissionError（Linux CI）。
            # 普通文件仍收紧到 0o600。
            os.chmod(target, 0o700 if target.is_dir() else 0o600)
    except OSError:
        pass


def wipe_file(path: Path | str) -> bool:
    """用零覆盖后删除文件；返回是否真的删掉了。"""
    target = Path(path)
    try:
        if target.is_file():
            size = target.stat().st_size
            with target.open("r+b") as handle:
                left = size
                chunk = b"\0" * min(65536, max(size, 1))
                while left > 0:
                    handle.write(chunk[: min(len(chunk), left)])
                    left -= len(chunk)
                handle.flush()
            target.unlink()
        return not target.exists()
    except OSError:
        return False


def wipe_files(paths: list[Path] | tuple[Path, ...]) -> int:
    return sum(1 for p in paths if wipe_file(p))


# ---------------------------------------------------------------- Playwright 隐身


def playwright_context_options(profile: str | None = None) -> dict[str, Any]:
    """`browser.new_context(**kwargs)` 的隐身参数：真实 UA、zh-CN、时区、非零视口。"""
    ua = user_agent(profile)
    viewports = ((1920, 1080), (1536, 864), (1366, 768), (1600, 900))
    width, height = random.SystemRandom().choice(viewports)
    extra = {
        k: v
        for k, v in headers(profile).items()
        if k not in ("User-Agent", "Accept")
    }
    return {
        "user_agent": ua,
        "locale": "zh-CN",
        "timezone_id": "Asia/Shanghai",
        "viewport": {"width": width, "height": height},
        "device_scale_factor": 1,
        "is_mobile": False,
        "has_touch": False,
        "color_scheme": "light",
        "extra_http_headers": extra,
    }


PLAYWRIGHT_INIT_SCRIPT = """
Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
Object.defineProperty(navigator, 'languages', { get: () => ['zh-CN', 'zh', 'en'] });
Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3, 4, 5] });
if (!window.chrome) { window.chrome = { runtime: {} }; }
"""


def playwright_launch_args() -> list[str]:
    return [
        "--disable-blink-features=AutomationControlled",
        "--disable-features=Translate,BackForwardCache",
        "--no-first-run",
        "--no-default-browser-check",
    ]


def apply_config_to_store_defaults() -> dict[str, Any]:
    """给服务端/前端展示用的参数清单。"""
    return {
        "profiles": list(PROFILE_CHOICES),
        "profile": config()["profile"],
        "jitter_pct": round(config()["jitter"] * 100),
        "redact": config()["redact"],
        "mask_network": config()["mask_network"],
    }


def current_user_agent() -> str:
    """当前档位的 UA；改造期间给旧调用方兜底。"""
    return user_agent()
