"""从浏览器「Copy as cURL」抓出登录请求，生成可回放的抓包模板。

不少门户页面是 JS 渲染、没有 ``<form>``，表单登录解析不到字段。常见做法是在
浏览器 F12 里手动登录一次，把登录请求复制成 cURL，之后照着这份请求重放
（参照 yugongl53/campus-autologin 的「抓一次登录请求」思路；这里改成模板 +
占位符，凭据不落进模板）：

  ``[[USER]]``       账号
  ``[[PW]]``         密码（按账号 password_mode 编码后的值）
  ``[[PW_B64]]``     密码 base64
  ``[[PW_MD5]]``     密码 md5 十六进制
  ``[[PW_MD5_B64]]`` 密码 md5 的 base64
  ``[[BASIC]]``      -u/--user 的 Basic 凭据 base64(user:password)，回放时现算

模板存进账号附加字段 ``capture``（JSON 字符串），``portal.http_login`` 看到
capture 就走 ``capture_login`` 回放，不依赖页面表单。支持 bash / cmd 两种
Chrome Copy as cURL 风格；表单 urlencoded、扁平 JSON 与原始正文都能重放。
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, quote, quote_plus, unquote, urlencode, urlunsplit

from . import stealth
from .urlsafe import safe_urlsplit

PH_USER = "[[USER]]"
PH_PW = "[[PW]]"
PH_PW_B64 = "[[PW_B64]]"
PH_PW_MD5 = "[[PW_MD5]]"
PH_PW_MD5_B64 = "[[PW_MD5_B64]]"
# 审查 P3-10：-u/--user 抓包生成的 Basic 认证占位符，回放时按当前账号现算。
PH_BASIC = "[[BASIC]]"

# 抓包里不该原样回放的请求头：长度/编码由客户端自己算，cookie 交给 CookieJar。
_DROP_HEADERS = {
    "content-length",
    "host",
    "connection",
    "accept-encoding",
    "cookie",
}

# 审查 P2-8 / security-surface-2 / security-surface-3：凭据类键名只维护这一份词表
# （stealth.SENSITIVE_KEY_HINTS），查询串、表单、JSON 嵌套键、请求头与字段脱敏共用；
# stealth 落盘（storage.add_event / logging_setup）、bundle 与这里用的是同一套词表与
# 同一个正则，不再各维护半份。大小写不敏感、按「包含」匹配，覆盖 pass / passwd /
# password1 / user_pass / upass、pwd / userpwd / mypwd / upwd、pw、0mkkey、secretKey、
# token、session、auth、credential、key 以及 chksum / info / rcn / challenge / cookie /
# user_account 等键名。
_SENSITIVE_KEY_HINTS = stealth.SENSITIVE_KEY_HINTS

# 审查 P2-8：认证/会话类请求头不进模板。值要么是会话令牌，要么是编码后的凭据，
# 写进模板就等于以明文落进账号 extra_fields；回放时由账号配置或 CookieJar 提供。
# cookie 已在公共词表里（security-surface-2 并集），这里直接复用。
_SENSITIVE_HEADER_HINTS = _SENSITIVE_KEY_HINTS

# 字段名/查询参数里像凭据的提示词：模板里出现这些名字且值不是占位符时打码。
_SENSITIVE_VALUE_HINTS = _SENSITIVE_KEY_HINTS

# 文本（URL / 正文 / 请求头值）里 `token=...`、`pass: ...` 这类片段（审查 P2-8）。
# security-surface-1：JSON 文本里被引号包住的键（"passwd":"..."、{'token': '...'}）同样识别。
# security-surface-2：正则收敛到 stealth.SENSITIVE_KV_RE（词表并集 + 引号键），这里只保留
# 名字给外部引用。
_SENSITIVE_KV_RE = stealth.SENSITIVE_KV_RE

_PLACEHOLDERS = (
    "[[USER]]",
    "[[PW]]",
    "[[PW_B64]]",
    "[[PW_MD5]]",
    "[[PW_MD5_B64]]",
    "[[BASIC]]",
)


def _has_placeholder(text: str) -> bool:
    return any(item in text for item in _PLACEHOLDERS)


def _is_sensitive_header(name: str) -> bool:
    low = name.lower()
    return any(hint in low for hint in _SENSITIVE_HEADER_HINTS)


def _secret_forms(username: str, password: str) -> list[tuple[str, str]]:
    """已知凭据的各种编码形态 → 占位符，长的在前避免短串先吃掉长串（审查 P2-8）。"""
    forms: list[tuple[str, str]] = []
    if username and password:
        # HTTP Basic 的 `Authorization: Basic base64(user:pw)` 不是明文密码替换能
        # 覆盖的编码凭据（复核员补充第 2 条）：整串打码，不落模板。
        forms.append((_b64(username + ":" + password), "***"))
    if password:
        forms.extend(
            (
                (_b64(_md5(password)), PH_PW_MD5_B64),
                (_b64(password), PH_PW_B64),
                (_md5(password), PH_PW_MD5),
                (password, PH_PW),
            )
        )
    seen: set[str] = set()
    out: list[tuple[str, str]] = []
    for needle, placeholder in forms:
        if needle and needle not in seen:
            seen.add(needle)
            out.append((needle, placeholder))
    return out


def _scrub_text(text: str, forms: list[tuple[str, str]]) -> str:
    out = str(text)
    for needle, placeholder in forms:
        if needle and needle in out:
            out = out.replace(needle, placeholder)
    return out


def _scrub_kv(text: str) -> tuple[str, bool]:
    """URL/正文里敏感参数的值打码；占位符与已打码的不动（审查 P2-8）。

    security-surface-2：实现收敛到 stealth.scrub_kv（同一份词表与正则），
    这里只固定打码符号为 *** 并保持 (文本, 是否改动) 的返回形态。
    """
    return stealth.scrub_kv(text, mask="***")


def _mask_sensitive_subtree(value: Any, key: str, masked: list[str]) -> Any:
    """敏感键（auth/session/credential 等）下的整棵子树一律打码（审查 security-surface-5）。

    容器保留结构、标量叶子换成 "***"；占位符（[[USER]]/[[PW]] 等）与已打码的
    "***"、空值/None 原样保留——占位符不含明文，回放还要靠它。
    """
    if isinstance(value, dict):
        return {
            str(k): _mask_sensitive_subtree(v, key, masked) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_mask_sensitive_subtree(item, key, masked) for item in value]
    if value is None:
        return value
    if isinstance(value, str) and (value in ("", "***") or _has_placeholder(value)):
        return value
    masked.append(key)
    return "***"


def _scrub_mapping(
    value: Any,
    forms: list[tuple[str, str]],
    masked: list[str],
    key: str = "",
) -> Any:
    """递归扫模板结构：敏感键的值打码，其余字符串替换已知凭据形态（审查 P2-8）。"""
    low = key.lower()
    if low and any(hint in low for hint in _SENSITIVE_VALUE_HINTS):
        # 审查 security-surface-5：敏感键判断必须先于 dict/list 递归——以前先把
        # 容器递归下去、把子键名当新 key 传入，auth/session 下叫 value/data 的子键
        # 不含敏感词，整棵子树原样写进抓包模板。命中敏感键时对整棵子树打码。
        if isinstance(value, (dict, list)):
            return _mask_sensitive_subtree(value, key, masked)
        # 审查 security-surface-4：敏感键判断要先于类型判断——JSON 里的数字 token /
        # sessionId / 验证码以前在 isinstance(value, str) 处被原样返回，随模板落库；
        # 命中敏感键的非占位符值不论 str/int/float/bool 一律打码（None 保持原样）。
        if isinstance(value, str):
            if value not in ("", "***") and not _has_placeholder(value):
                masked.append(key)
                return "***"
            return value
        if value is None:
            return value
        masked.append(key)
        return "***"
    if isinstance(value, dict):
        return {
            str(k): _scrub_mapping(v, forms, masked, str(k)) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_scrub_mapping(item, forms, masked, key) for item in value]
    if not isinstance(value, str):
        return value
    text = _scrub_text(value, forms)
    text, hit = _scrub_kv(text)
    if hit:
        masked.append(key or "正文")
    return text

# 字段名里常见的账号 / 密码提示词（与 portal 的识别保持一致，补了 pw / passwd）。
_USER_HINTS = ("user", "name", "account", "login", "dddd", "uid", "student")
_PW_HINTS = ("pass", "pwd", "pw", "upass", "0mkkey", "upwd", "secret")

_OPTIONS_WITH_VALUE = {
    "-H",
    "--header",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "-b",
    "--cookie",
    "-X",
    "--request",
    "--url",
    "-A",
    "--user-agent",
    "-e",
    "--referer",
    "-u",
    "--user",
    "-o",
    "--output",
    "-m",
    "--max-time",
    "--connect-timeout",
    "--proxy",
    "-x",
    "--resolve",
}


def _looks_cmd_style(text: str) -> bool:
    return bool(re.search(r"\^\s*\n|\^\"", text))


def _split_cmd_style(text: str) -> list[str]:
    """cmd.exe 的 Copy as cURL：``^"`` 当引号、``^`` 续行，其余按空白拆。"""
    text = re.sub(r"\s*\^\s*\n", " ", text)
    args: list[str] = []
    buf: list[str] = []
    quote = False
    index = 0
    while index < len(text):
        char = text[index]
        if char == "^" and index + 1 < len(text):
            nxt = text[index + 1]
            # cmd 里 ^" 是把一个引号「逃逸」给 curl.exe：对 curl 而言它就是引号分隔符
            if nxt == '"':
                quote = not quote
            else:
                buf.append(nxt)
            index += 2
            continue
        if char == '"':
            quote = not quote
            index += 1
            continue
        if char.isspace() and not quote:
            if buf:
                args.append("".join(buf))
                buf = []
            index += 1
            continue
        buf.append(char)
        index += 1
    if buf:
        args.append("".join(buf))
    return args


def split_curl_args(text: str) -> list[str]:
    """把一段 cURL 文本拆成参数列表；bash 与 cmd 两种风格都认。"""
    raw = (text or "").replace("\r\n", "\n").strip()
    if not raw:
        return []
    if _looks_cmd_style(raw):
        return _split_cmd_style(raw)
    # bash：行尾反斜杠续行
    raw = re.sub(r"\\\n", " ", raw)
    try:
        return shlex.split(raw, posix=True)
    except ValueError:
        return raw.split()


@dataclass
class ParsedCurl:
    url: str = ""
    method: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: str = ""
    body: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    json_body: dict[str, Any] | None = None
    content_type: str = ""
    # 审查 P3-10：-u/--user 的原始 user:pass，由 build_capture 转成 Basic 占位头。
    basic_auth: str = ""


def _header_lookup(headers: dict[str, str], name: str) -> str:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return ""


def parse_curl(text: str) -> ParsedCurl:
    """解析 cURL 命令文本。解析不到 URL 时 url 为空串。"""
    args = split_curl_args(text)
    if not args:
        return ParsedCurl()
    # 跳过开头的 curl / curl.exe / $ / > 之类前缀
    index = 0
    while index < len(args) and not args[index].startswith("-"):
        token = args[index].lower()
        if token in ("curl", "curl.exe", "$", ">"):
            index += 1
            continue
        break
    parsed = ParsedCurl()
    data_parts: list[str] = []
    positional: list[str] = []
    while index < len(args):
        token = args[index]
        if token.startswith("--") and "=" in token and token.split("=", 1)[0] in _OPTIONS_WITH_VALUE:
            option, value = token.split("=", 1)
            index += 1
        elif token in _OPTIONS_WITH_VALUE:
            option = token
            value = args[index + 1] if index + 1 < len(args) else ""
            index += 2
        elif (
            token.startswith("-")
            and not token.startswith("--")
            and len(token) > 2
            and token[:2] in _OPTIONS_WITH_VALUE
        ):
            # 审查 P3-10：-XPOST / -H'a: b' 这类短选项与值粘连的写法
            option, value = token[:2], token[2:]
            index += 1
        elif token.startswith("-"):
            index += 1  # --compressed / -k / -s 等无值开关
            continue
        else:
            positional.append(token)
            index += 1
            continue

        if option in ("-H", "--header"):
            name, sep, header_value = value.partition(":")
            if sep and name.strip():
                parsed.headers[name.strip()] = header_value.strip()
        elif option in ("-d", "--data", "--data-raw", "--data-binary"):
            data_parts.append(value)
        elif option == "--data-urlencode":
            # name=value：curl 会对 value 做百分号编码；重放时统一 urlencode，等价。
            if "=" in value and not value.startswith("="):
                data_parts.append(value)
            elif value:
                data_parts.append(value)
        elif option in ("-b", "--cookie"):
            parsed.cookies = (parsed.cookies + "; " + value).strip("; ") if parsed.cookies else value
        elif option in ("-X", "--request"):
            parsed.method = value.strip().upper()
        elif option in ("-u", "--user"):
            # 审查 P3-10：不再静默丢弃 Basic 凭据，交给 build_capture 转占位头
            parsed.basic_auth = value
        elif option == "--url":
            parsed.url = value.strip()
        elif option in ("-A", "--user-agent"):
            parsed.headers.setdefault("User-Agent", value)
        elif option in ("-e", "--referer"):
            parsed.headers.setdefault("Referer", value)
        # 其它带值选项（-o/-m/--proxy...）读完就丢

    if not parsed.url and positional:
        parsed.url = positional[0].strip()
    parsed.body = "&".join(part for part in data_parts if part)
    parsed.content_type = _header_lookup(parsed.headers, "Content-Type")
    if not parsed.method:
        parsed.method = "POST" if parsed.body else "GET"

    body = parsed.body.strip()
    content_type = parsed.content_type.lower()
    if body and ("json" in content_type or body.startswith(("{", "["))):
        # 审查 P3-17：Content-Type 含 json 或正文以 { / [ 开头时只走 JSON / 原始
        # 正文分支。嵌套对象、null 值或顶层数组里常带 '='（base64 等），不能再
        # 落进 urlencoded 分支被 parse_qsl 拆成垃圾字段。
        try:
            loaded = json.loads(body)
        except ValueError:
            loaded = None
        if isinstance(loaded, dict):
            # 嵌套 JSON 也认（审查 P2-8）：交给 build_capture 递归替换占位符
            parsed.json_body = loaded
            parsed.fields = {}
        return parsed
    if body and ("urlencoded" in content_type or "=" in body):
        pairs = parse_qsl(body, keep_blank_values=True)
        if pairs:
            parsed.fields = {key: value for key, value in pairs}
            return parsed
    return parsed


def _b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _md5(text: str) -> str:
    # 只用于匹配门户前端 md5(password) 的抓包值，不是安全哈希。
    return hashlib.md5(text.encode("utf-8"), usedforsecurity=False).hexdigest()


def _match_by_value(fields: dict[str, str], password: str) -> tuple[str, str]:
    """按值认出密码字段及其编码方式，返回 (字段名, 占位符)。"""
    if not password:
        return "", ""
    candidates = (
        (password, PH_PW),
        (_b64(password), PH_PW_B64),
        (_md5(password), PH_PW_MD5),
        (_b64(_md5(password)), PH_PW_MD5_B64),
    )
    for key, value in fields.items():
        for needle, placeholder in candidates:
            if value == needle:
                return key, placeholder
    return "", ""


def _match_by_name(fields: dict[str, str], hints: tuple[str, ...]) -> str:
    for key in fields:
        low = key.lower()
        if any(hint in low for hint in hints):
            return key
    return ""


def _query_fields(url: str) -> dict[str, str]:
    """URL 查询串解成字段字典（GET 登录的账号/密码就放在这里）。"""
    try:
        return {key: value for key, value in parse_qsl(safe_urlsplit(url).query, keep_blank_values=True)}
    except ValueError:
        return {}


def _templated_url(url: str, username: str, password: str, pass_placeholder: str) -> str:
    """把 URL 查询串里的账号/密码（含百分号编码与常见编码形态）换成占位符。

    GET 登录把凭据放在查询串里：``?user=u1&upass=p%40ss``。只做原始字符串
    ``replace(password, PH_PW)`` 时，密码含 @ / + / 空格，或抓包里
    本身就是 base64 / md5 时都匹配不上，编码后的凭据会原样留在模板里（P1-4）。
    这里按 parse_qsl 解码后比对，命中就换成占位符再重新编码。
    """
    if not password and not username:
        return url
    try:
        parts = safe_urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        return url
    if not pairs:
        return url
    pw_forms: dict[str, str] = {}
    if password:
        plain = pass_placeholder or PH_PW
        for form in (
            password,
            quote(password, safe=""),
            quote_plus(password),
        ):
            pw_forms[form] = plain
        pw_forms[_b64(password)] = PH_PW_B64
        pw_forms[_md5(password)] = PH_PW_MD5
        pw_forms[_md5(password).upper()] = PH_PW_MD5
        pw_forms[_b64(_md5(password))] = PH_PW_MD5_B64
    changed = False
    out_pairs: list[tuple[str, str]] = []
    for key, value in pairs:
        if value in pw_forms:
            out_pairs.append((key, pw_forms[value]))
            changed = True
        elif username and value == username:
            out_pairs.append((key, PH_USER))
            changed = True
        else:
            out_pairs.append((key, value))
    if not changed:
        return url
    query = urlencode(out_pairs, quote_via=quote_plus)
    for placeholder in (PH_USER, PH_PW, PH_PW_B64, PH_PW_MD5, PH_PW_MD5_B64):
        query = query.replace(quote_plus(placeholder), placeholder)
    return urlunsplit(parts._replace(query=query))


def _templated_userinfo(
    url: str, username: str, password: str, pass_placeholder: str
) -> tuple[str, bool]:
    """把 URL userinfo（``http://user:pass@host/``）里的凭据换成占位符或打码。

    security-surface-8：userinfo 里的密码常被百分号编码（``p%40ss``），_scrub_text
    只认明文/base64/md5 形态，编码后的密码会原样落进模板。返回 (新 URL, 是否对
    未知密码打码)。
    """
    try:
        parts = safe_urlsplit(url)
    except ValueError:
        return url, False
    if "@" not in parts.netloc:
        return url, False
    userinfo, _, hostpart = parts.netloc.rpartition("@")
    if not hostpart:
        return url, False
    user_raw, sep, pass_raw = userinfo.partition(":")
    user_out = user_raw
    if username and user_raw:
        if user_raw == quote(username, safe="") or unquote(user_raw) == username:
            user_out = PH_USER
    pass_out = pass_raw
    masked = False
    if sep and pass_raw:
        if password:
            plain = pass_placeholder or PH_PW
            forms = {
                password: plain,
                quote(password, safe=""): plain,
                quote_plus(password): plain,
                _b64(password): PH_PW_B64,
                quote(_b64(password), safe=""): PH_PW_B64,
                _md5(password): PH_PW_MD5,
                _md5(password).upper(): PH_PW_MD5,
                _b64(_md5(password)): PH_PW_MD5_B64,
            }
            decoded = unquote(pass_raw)
            if pass_raw in forms:
                pass_out = forms[pass_raw]
            elif decoded == password:
                pass_out = plain
            elif decoded in forms:
                pass_out = forms[decoded]
            else:
                pass_out = "***"
                masked = True
        else:
            pass_out = "***"
            masked = True
    if sep:
        netloc = f"{user_out}:{pass_out}@{hostpart}"
    else:
        netloc = f"{user_out}@{hostpart}"
    if netloc == parts.netloc:
        return url, False
    return urlunsplit(parts._replace(netloc=netloc)), masked


def strip_url_userinfo(url: str) -> str:
    """剥掉 URL netloc 里的 userinfo，保留 scheme/host/path/query。

    审查 security-surface-2：抓包模板本身就是 ``[[USER]]:[[PW]]@host`` 形态，回放时
    render_value 会还原成明文密码；回显、落盘与进度事件前必须先经过这里。
    """
    raw = str(url or "")
    try:
        parts = safe_urlsplit(raw)
    except ValueError:
        return raw.rsplit("@", 1)[-1]
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    if netloc == parts.netloc:
        return raw
    return urlunsplit(parts._replace(netloc=netloc))


def display_url(url: str) -> str:
    """给进度回显/日志用的地址：去 userinfo、查询串与片段（审查 security-surface-2）。

    与 portal._detail_url 同口径只留 scheme://host[:port]/path，避免回放请求地址里的
    明文 userinfo 与查询串票据进入 /api/progress、events 与日志。
    """
    raw = str(url or "")
    try:
        parts = safe_urlsplit(raw)
    except ValueError:
        return raw.split("?", 1)[0].split("#", 1)[0].rsplit("@", 1)[-1]
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _landing_from(parsed: ParsedCurl) -> str:
    """回放前先 GET 一次的门户页：优先 Referer，其次提交地址的上一级目录。

    审查 security-surface-4：Referer 的查询串常带 user=...&pass=... 之类明文凭据，
    landing_url 会进 CLI 回显/--json 并被 curl --apply 写进 accounts.portal_url，
    所以这里和 url_template 一样只保留 scheme://netloc/path（去 query/fragment，
    顺带去掉 userinfo），不把查询串带出去。
    """
    referer = _header_lookup(parsed.headers, "Referer").strip()
    if referer.lower().startswith(("http://", "https://")):
        try:
            parts = safe_urlsplit(referer)
        except ValueError:
            return ""
        # 审查 cli-api-7：Referer 可能是 `http:///x` 这类空主机地址，不能原样当门户页。
        if not parts.netloc:
            return ""
        netloc = parts.netloc
        if "@" in netloc:
            netloc = netloc.rsplit("@", 1)[1]
        return urlunsplit((parts.scheme, netloc, parts.path or "/", "", ""))
    try:
        parts = safe_urlsplit(parsed.url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    netloc = parts.netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    path = parts.path or "/"
    if "/" in path.rstrip("/"):
        path = path.rsplit("/", 1)[0] + "/"
    else:
        path = "/"
    return urlunsplit((parts.scheme, netloc, path, "", ""))


@dataclass
class CaptureDraft:
    capture: dict[str, Any]
    url: str
    method: str
    username_field: str = ""
    password_field: str = ""
    field_names: list[str] = field(default_factory=list)
    landing_url: str = ""
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "username_field": self.username_field,
            "password_field": self.password_field,
            "field_names": list(self.field_names),
            "landing_url": self.landing_url,
            "notes": list(self.notes),
            "capture": self.capture,
        }


def build_capture(
    text: str,
    *,
    username: str = "",
    password: str = "",
    username_field: str = "",
    password_field: str = "",
) -> CaptureDraft:
    """cURL 文本 → 抓包模板。凭据值会被替换成占位符，模板里不留明文。"""
    parsed = parse_curl(text)
    if not parsed.url:
        raise ValueError("cURL 里找不到 URL")
    if not parsed.url.lower().startswith(("http://", "https://")):
        raise ValueError("cURL 的 URL 必须是 http/https")
    notes: list[str] = []
    fields: dict[str, str] = dict(parsed.fields)
    json_body = parsed.json_body
    if json_body is not None:
        views = {key: str(value) for key, value in json_body.items()}
    elif fields:
        views = fields
    else:
        # GET 登录：凭据在 URL 查询串里，字段识别也按查询串来（P1-4）
        views = _query_fields(parsed.url)

    user_field = username_field.strip()
    if not user_field and username and username in views.values():
        user_field = next(key for key, value in views.items() if value == username)
    if not user_field:
        user_field = _match_by_name(views, _USER_HINTS)

    pass_field = password_field.strip()
    pass_placeholder = PH_PW
    if not pass_field:
        pass_field, matched_placeholder = _match_by_value(views, password)
        if pass_field:
            pass_placeholder = matched_placeholder or PH_PW
    if not pass_field:
        pass_field = _match_by_name(views, _PW_HINTS)
        if pass_field:
            pass_placeholder = PH_PW
    if pass_field and password:
        current = views.get(pass_field, "")
        if current not in (password, _b64(password), _md5(password), _b64(_md5(password))):
            notes.append(
                "密码字段值与明文/base64/md5 都对不上，可能是前端加密后的密文；"
                "回放会按账号 password_mode 编码后发送，若被拒绝请改用对应协议或插件"
            )
    if not user_field:
        notes.append("没认出账号字段，可用 --username-field 指定")
    if not pass_field:
        notes.append("没认出密码字段，可用 --password-field 指定")

    def scalar(value: Any) -> Any:
        if not isinstance(value, str) or value in _PLACEHOLDERS:
            return value
        if password:
            for needle, placeholder in (
                (password, pass_placeholder or PH_PW),
                (_b64(password), PH_PW_B64),
                (_md5(password), PH_PW_MD5),
                (_b64(_md5(password)), PH_PW_MD5_B64),
            ):
                if value == needle:
                    return placeholder
        if username and value == username:
            return PH_USER
        return value

    def templated(mapping: dict[str, Any]) -> dict[str, Any]:
        def walk(value: Any, key: str, top: bool) -> Any:
            # 审查 P2-8：嵌套 JSON 递归替换，不能只处理顶层
            if isinstance(value, dict):
                return {str(k): walk(v, str(k), False) for k, v in value.items()}
            if isinstance(value, list):
                return [walk(item, key, False) for item in value]
            if top and key == user_field:
                return PH_USER
            if top and key == pass_field:
                # 只有按值认出的那种编码才用对应占位符；手动指定时按默认 PH_PW
                return pass_placeholder if pass_placeholder else PH_PW
            return scalar(value)  # 非字符串（JSON 数字/布尔）保持原类型

        return {key: walk(value, key, True) for key, value in mapping.items()}

    secret_forms = _secret_forms(username, password)
    masked: list[str] = []

    if json_body is not None:
        template_obj = _scrub_mapping(templated(json_body), secret_forms, masked)
        template_fields: dict[str, Any] = {}
        if all(not isinstance(v, (dict, list)) for v in template_obj.values()):
            template_json: dict[str, Any] | None = template_obj
            template_body = ""
        else:
            # 嵌套 JSON 序列化成 body 字符串保存，占位符仍由 render_value 替换；
            # 回放走 portal.capture_login 的 body 分支，无需改 portal（审查 P2-8）。
            template_json = None
            template_body = json.dumps(template_obj, ensure_ascii=False)
        content_type = parsed.content_type or "application/json"
    else:
        template_fields = (
            _scrub_mapping(templated(fields), secret_forms, masked) if fields else {}
        )
        template_json = None
        template_body = parsed.body
        content_type = parsed.content_type or (
            "application/x-www-form-urlencoded" if fields else ""
        )
        if not fields and template_body:
            rendered = template_body
            if user_field:
                rendered = re.sub(
                    r"(?<=[=])" + re.escape(username) + r"(?=&|$)", PH_USER, rendered
                ) if username else rendered
            if pass_field and password:
                rendered = rendered.replace(password, pass_placeholder or PH_PW)
            rendered = _scrub_text(rendered, secret_forms)
            rendered, hit = _scrub_kv(rendered)
            if hit:
                masked.append("正文")
            template_body = rendered

    headers_out: dict[str, str] = {}
    dropped_headers: list[str] = []
    for key, value in parsed.headers.items():
        if key.lower() in _DROP_HEADERS:
            continue
        if _is_sensitive_header(key):
            # 审查 P2-8：认证头与令牌头不落模板（含 Basic base64(user:pw) 编码凭据）
            dropped_headers.append(key)
            continue
        text_value = _scrub_text(value, secret_forms)
        text_value, hit = _scrub_kv(text_value)
        if hit:
            masked.append(key)
        headers_out[key] = text_value

    # 审查 P3-10：-u/--user 转成 Basic 占位头；无法安全映射就明确提示，不再静默丢。
    if parsed.basic_auth:
        basic_user, sep, basic_pass = parsed.basic_auth.partition(":")
        if not sep or not basic_user:
            notes.append("已忽略 -u，需手动补 Authorization（无法解析 user:pass）")
        elif username and basic_user != username:
            notes.append(
                "已忽略 -u，需手动补 Authorization（"
                f"-u 用户名 {basic_user} 与当前账号不一致）"
            )
        else:
            headers_out["Authorization"] = f"Basic {PH_BASIC}"
            notes.append(
                "已将 -u/--user 转为 Authorization: Basic [[BASIC]]"
                "（回放时按当前账号重新计算 base64）"
            )
            if password and basic_pass and basic_pass != password:
                notes.append(
                    "抓包里 -u 的密码与当前密码不一致，回放会用当前账号密码重新生成"
                )

    url_template = _templated_url(parsed.url, username, password, pass_placeholder)
    url_template, userinfo_masked = _templated_userinfo(
        url_template, username, password, pass_placeholder
    )
    url_template = _scrub_text(url_template, secret_forms)
    if username and PH_USER not in url_template:
        # 账号放在查询串里（GET 登录）也能回放
        url_template = re.sub(
            r"([?&][^=&#]+=)" + re.escape(username) + r"(?=&|#|$)", r"\1" + PH_USER, url_template
        )
    url_template, hit = _scrub_kv(url_template)
    if hit:
        masked.append("URL")
    if userinfo_masked:
        masked.append("URL 用户信息")
    if dropped_headers:
        notes.append(
            "已丢弃可能含凭据的敏感请求头（不写进模板，回放时不会携带）："
            + "、".join(dict.fromkeys(dropped_headers))
        )
    if masked:
        notes.append(
            "模板中疑似凭据的内容已打码（***），回放前如需该值请手动补回："
            + "、".join(dict.fromkeys(masked))
        )

    capture: dict[str, Any] = {
        "version": 1,
        "url": url_template,
        "method": parsed.method or "POST",
        "content_type": content_type,
        "headers": headers_out,
    }
    if template_json is not None:
        capture["json"] = template_json
    elif template_fields:
        capture["fields"] = template_fields
    elif template_body:
        capture["body"] = template_body
    if parsed.cookies:
        capture["cookies_hint"] = True  # 只记「抓包时带过 cookie」，不存其值

    # 审查 security-surface-4：landing_url 会随 as_dict/--json/--apply 落进库里，
    # 和 url_template 一样过一遍已知凭据形态替换与敏感键值打码，绝不带明文出去。
    landing_url = _landing_from(parsed)
    landing_url = _scrub_text(landing_url, secret_forms)
    landing_url, landing_hit = _scrub_kv(landing_url)
    if landing_hit:
        masked.append("落地页")

    return CaptureDraft(
        capture=capture,
        # 审查 P3-8：回显 / --json 的 url 用模板化并打码后的地址，明文密码不外泄
        url=url_template,
        method=capture["method"],
        username_field=user_field,
        password_field=pass_field,
        field_names=list(views.keys()),
        landing_url=landing_url,
        notes=notes,
    )


def load(extra_fields: dict[str, Any] | None) -> dict[str, Any] | None:
    """从账号附加字段里取 capture 模板；没有或格式不对返回 None。"""
    raw = (extra_fields or {}).get("capture")
    if isinstance(raw, dict):
        data = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            data = json.loads(raw)
        except ValueError:
            return None
    else:
        return None
    if not isinstance(data, dict):
        return None
    url = str(data.get("url") or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return None
    fields = data.get("fields")
    if fields is not None and not isinstance(fields, dict):
        return None
    json_body = data.get("json")
    if json_body is not None and not isinstance(json_body, dict):
        return None
    return data


_FORM_SEGMENT_RE = re.compile(r"[^=&\s]+(?:=[^&]*)?")


def _needs_url_encoding(text: str) -> bool:
    """占位符所在文本是否 URL 或 urlencoded 正文（这两处替换值必须先编码）。"""
    stripped = text.strip()
    if stripped.lower().startswith(("http://", "https://")):
        return True
    if not stripped or stripped[0] in "{[":
        return False
    # security-surface-4：结尾多写的 & 与无等号的 flag 项（login&user=...）也是表单正文
    if "=" not in stripped and "&" not in stripped:
        return False
    segments = stripped.split("&")
    if segments and segments[-1] == "":
        segments.pop()
    return bool(segments) and all(_FORM_SEGMENT_RE.fullmatch(seg) for seg in segments)


def render_value(
    value: str, *, username: str, password_encoded: str, password_raw: str
) -> str:
    """把模板里的占位符换成当前账号的值。

    审查 login-protocols-2：URL 查询串与 urlencoded 正文里的占位符替换值用
    quote_plus 编码，密码/账号含 & + # % 空格或中文时回放不会被截断、拆成别的
    参数或让请求行编码失败；JSON/表单字段值和请求头保持原文，由调用方编码。
    """
    text = str(value)
    # 审查 P3-10：Basic 凭据按当前账号用户名 + 原始密码现算 base64
    basic = _b64(username + ":" + password_raw)
    replacements = (
        (PH_BASIC, basic),
        (PH_PW_MD5_B64, _b64(_md5(password_raw))),
        (PH_PW_MD5, _md5(password_raw)),
        (PH_PW_B64, _b64(password_raw)),
        (PH_PW, password_encoded),
        (PH_USER, username),
    )
    encode = _needs_url_encoding(text)
    for needle, replacement in replacements:
        if encode:
            replacement = quote_plus(replacement)
        text = text.replace(needle, replacement)
    return text
