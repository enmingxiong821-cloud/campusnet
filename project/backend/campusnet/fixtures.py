"""门户 fixture 的脱敏与离线回放。

目的：让「新增一所学校」变成用户能参与的活。用户在未认证状态下跑一条命令，
导出一份已脱敏的门户页（删掉所有输入值、脚本正文、学号、手机号、内网地址与
URL 里的令牌），贴到 issue / PR 里；我们拿它做离线回放测试，不必远程调试。

三条约束：

1. 只保留结构：标签名、name / id / type / placeholder / action / method、隐藏域名单；
2. 一切「值」都不带走：value 属性、脚本与样式正文、注释、URL 查询串；
3. 回放不联网：直接对本地 HTML 做识别，可在 CI 里跑。
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

_ACCOUNT_RE = re.compile(r"(?<!\d)20\d{8}(?!\d)")
_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_PRIVATE_IP_RE = re.compile(
    r"(?<!\d)(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}"
    r"|192\.168\.\d{1,3})\.\d{1,3}(?!\d)"
)
_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")

_DROP_CONTENT_TAGS = {"script", "style", "noscript"}
_KEEP_ATTRS = {
    "name",
    "id",
    "type",
    "placeholder",
    "action",
    "method",
    "class",
    "title",
}
_VOID_TAGS = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "source",
    "track",
    "wbr",
}


@dataclass
class Fixture:
    html: str
    url: str = ""
    note: str = ""


class _Scrubber(HTMLParser):
    """重建 HTML：只留结构，丢掉一切值。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _DROP_CONTENT_TAGS:
            self._skip_depth += 1
            self.parts.append(f"<{tag}>")
            return
        kept = []
        for name, value in attrs:
            if name not in _KEEP_ATTRS:
                continue
            # 审查 login-protocols-8：HTMLParser(convert_charrefs=True) 已把属性值
            # 里的实体解码（&quot; 变成 "），直接拼回去会截断属性；先转义再脱敏。
            # 脱敏占位符（<学号> 等）在转义之后替换，仍按纯文本显示。
            escaped = html.escape(value or "", quote=True)
            kept.append(f'{name}="{_scrub_text(escaped)}"')
        attributes = (" " + " ".join(kept)) if kept else ""
        self.parts.append(f"<{tag}{attributes}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in _DROP_CONTENT_TAGS and self._skip_depth:
            self._skip_depth -= 1
            self.parts.append(f"</{tag}>")
            return
        if tag not in _VOID_TAGS:
            self.parts.append(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        # 审查 login-protocols-8：正文里解码后的 &lt;form&gt; 不能再变回真标签，
        # 统一转义后再做学号/手机号/内网地址脱敏（占位符保持字面文本）。
        text = _scrub_text(html.escape(data)).strip()
        if text:
            self.parts.append(text)

    def handle_comment(self, data: str) -> None:
        return


def _strip_query(url: str) -> str:
    return (url or "").split("?", 1)[0]


def _scrub_text(text: str) -> str:
    text = _strip_query(text)
    text = _ACCOUNT_RE.sub("<学号>", text)
    text = _PHONE_RE.sub("<手机号>", text)
    text = _PRIVATE_IP_RE.sub("<内网地址>", text)
    return _TOKEN_RE.sub("<令牌>", text)


def sanitize_html(html: str) -> str:
    """把门户页脱敏成只剩结构的 HTML。"""
    scrubber = _Scrubber()
    scrubber.feed(html or "")
    scrubber.close()
    return "".join(scrubber.parts)


def render(fixture: Fixture) -> str:
    header = [
        "<!-- 校园网自连门户 fixture（已脱敏）",
        f"     来源: {_scrub_text(fixture.url) or '(未提供)'}",
        "     已删除: 输入值、脚本与样式正文、注释、URL 查询串、学号、手机号、内网地址、长令牌",
    ]
    if fixture.note:
        header.append(f"     说明: {_scrub_text(fixture.note)}")
    header.append("     用途: 离线回放识别厂商与字段；可直接贴到 issue / PR -->")
    return "\n".join(header) + "\n" + fixture.html + "\n"


def write_fixture(fixture: Fixture, path: Path | str) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render(fixture), encoding="utf-8")
    return target


def read_fixture(path: Path | str) -> Fixture:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    url = ""
    for line in text.splitlines()[:6]:
        match = re.match(r"\s*来源:\s*(\S+)", line)
        if match and match.group(1) != "(未提供)":
            url = match.group(1)
            break
    body = text.split("-->", 1)[1] if "-->" in text else text
    return Fixture(html=body.strip(), url=url)


def fetch_page(url: str, timeout: float = 8.0) -> str:
    """抓取门户页正文（默认按 GBK/GB2312 嗅探解码，https 门户多为自签证书）。

    审查 login-protocols-5：url 来自 CLI / 报告输入，只接受 http/https 绝对地址——
    stdlib 的 FileHandler 会把 file:// 读成本地文件写进 fixture；重定向目标由
    probe._build_follow_opener 的 http(s)-only 重定向处理器把关（审查 security-surface-3）。
    """
    import urllib.error
    import urllib.request

    from . import charset as charset_mod
    from . import probe as probe_mod
    from . import stealth
    from .urlsafe import safe_urlsplit

    try:
        parts = safe_urlsplit((url or "").strip())
    except ValueError as exc:
        raise ValueError(f"门户地址格式非法：{url}") from exc
    if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
        raise ValueError("门户地址只支持 http/https 绝对地址")

    # 审查 login-protocols-4：stealth.headers() 固定发 Accept-Encoding: gzip, deflate，
    # 响应必须按 Content-Encoding 解压后再解码，否则 gzip 门户页会被当文本解成乱码，
    # 导出的 fixture 拿不到表单。同时改用 probe 的直连跟随 opener（不读系统代理、
    # 带网卡绑定）并给正文设 200KB 上限，与项目其他抓取路径一致。
    def _fetch_once(insecure: bool) -> str:
        opener = probe_mod._build_follow_opener(insecure=insecure)
        request = urllib.request.Request(url, headers=stealth.headers())
        with opener.open(request, timeout=timeout) as response:
            raw = charset_mod.decompress(
                response.read(200_000), response.headers.get("Content-Encoding")
            )
            content_type = response.headers.get("Content-Type", "")
        return charset_mod.decode(raw, content_type=content_type)

    insecure = url.lower().startswith("https")
    try:
        return _fetch_once(insecure)
    except urllib.error.URLError as exc:
        # 审查 login-protocols-6：http 门户 302 到 https 自签时按 https 自动
        # 跳过证书校验重抓一次（与 http_login / probe 同口径）。
        if insecure or not probe_mod.is_tls_verify_error(exc):
            raise
        return _fetch_once(True)


def replay(path: Path | str) -> dict[str, object]:
    """离线回放：对本地 fixture 做厂商识别与字段提取，不联网。"""
    from . import discovery

    fixture = read_fixture(path)
    candidate = discovery.analyze_portal(fixture.url, fixture.html)
    vendor, signature = discovery.identify_vendor(fixture.html, fixture.url)
    return {
        "url": fixture.url,
        "vendor": vendor,
        "signature": signature,
        "username_field": candidate.username_field,
        "password_field": candidate.password_field,
        "suggested_login_mode": candidate.suggested_login_mode,
        "suggested_password_mode": candidate.suggested_password_mode,
        "needs_captcha": candidate.needs_captcha,
        "hidden_fields": sorted(candidate.hidden_fields),
    }
