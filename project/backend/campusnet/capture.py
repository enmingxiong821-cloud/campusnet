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
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

PH_USER = "[[USER]]"
PH_PW = "[[PW]]"
PH_PW_B64 = "[[PW_B64]]"
PH_PW_MD5 = "[[PW_MD5]]"
PH_PW_MD5_B64 = "[[PW_MD5_B64]]"

# 抓包里不该原样回放的请求头：长度/编码由客户端自己算，cookie 交给 CookieJar。
_DROP_HEADERS = {
    "content-length",
    "host",
    "connection",
    "accept-encoding",
    "cookie",
}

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
        elif option == "--url":
            parsed.url = value.strip()
        elif option in ("-A", "--user-agent"):
            parsed.headers.setdefault("User-Agent", value)
        elif option in ("-e", "--referer"):
            parsed.headers.setdefault("Referer", value)
        # 其它带值选项（-u/-o/-m/--proxy...）读完就丢

    if not parsed.url and positional:
        parsed.url = positional[0].strip()
    parsed.body = "&".join(part for part in data_parts if part)
    parsed.content_type = _header_lookup(parsed.headers, "Content-Type")
    if not parsed.method:
        parsed.method = "POST" if parsed.body else "GET"

    body = parsed.body.strip()
    content_type = parsed.content_type.lower()
    if body and ("json" in content_type or body.startswith(("{", "["))):
        try:
            loaded = json.loads(body)
        except ValueError:
            loaded = None
        if isinstance(loaded, dict) and loaded and all(
            isinstance(value, (str, int, float, bool)) for value in loaded.values()
        ):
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
        return {key: value for key, value in parse_qsl(urlsplit(url).query, keep_blank_values=True)}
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
        parts = urlsplit(url)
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


def _landing_from(parsed: ParsedCurl) -> str:
    """回放前先 GET 一次的门户页：优先 Referer，其次提交地址的上一级目录。"""
    referer = _header_lookup(parsed.headers, "Referer").strip()
    if referer.lower().startswith(("http://", "https://")):
        parts = urlsplit(referer)
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
    try:
        parts = urlsplit(parsed.url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return ""
    path = parts.path or "/"
    if "/" in path.rstrip("/"):
        path = path.rsplit("/", 1)[0] + "/"
    else:
        path = "/"
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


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

    def templated(mapping: dict[str, Any], *, is_json: bool) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in mapping.items():
            if key == user_field:
                out[key] = PH_USER
            elif key == pass_field:
                # 只有按值认出的那种编码才用对应占位符；手动指定时按默认 PH_PW
                out[key] = pass_placeholder if pass_placeholder else PH_PW
            elif isinstance(value, str) and password and value == password:
                out[key] = PH_PW
            else:
                out[key] = value  # 非字符串（JSON 数字/布尔）保持原类型
        return out

    if json_body is not None:
        template_fields: dict[str, Any] = {}
        template_json: dict[str, Any] | None = templated(json_body, is_json=True)
        template_body = ""
        content_type = parsed.content_type or "application/json"
    else:
        template_fields = templated(fields, is_json=False) if fields else {}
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
            template_body = rendered

    headers_out: dict[str, str] = {}
    for key, value in parsed.headers.items():
        if key.lower() in _DROP_HEADERS:
            continue
        text_value = value
        if password:
            text_value = text_value.replace(password, PH_PW)
        headers_out[key] = text_value

    url_template = _templated_url(parsed.url, username, password, pass_placeholder)
    if password:
        url_template = url_template.replace(password, PH_PW)
    if username and PH_USER not in url_template:
        # 账号放在查询串里（GET 登录）也能回放
        url_template = re.sub(
            r"([?&][^=&#]+=)" + re.escape(username) + r"(?=&|#|$)", r"\1" + PH_USER, url_template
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

    return CaptureDraft(
        capture=capture,
        url=parsed.url,
        method=capture["method"],
        username_field=user_field,
        password_field=pass_field,
        field_names=list(views.keys()),
        landing_url=_landing_from(parsed),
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


def render_value(
    value: str, *, username: str, password_encoded: str, password_raw: str
) -> str:
    """把模板里的占位符换成当前账号的值。"""
    text = str(value)
    replacements = (
        (PH_PW_MD5_B64, _b64(_md5(password_raw))),
        (PH_PW_MD5, _md5(password_raw)),
        (PH_PW_B64, _b64(password_raw)),
        (PH_PW, password_encoded),
        (PH_USER, username),
    )
    for needle, replacement in replacements:
        text = text.replace(needle, replacement)
    return text
