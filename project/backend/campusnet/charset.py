"""字符集嗅探：校园网门户大量使用 GBK/GB2312，按 UTF-8 硬解会得到乱码字段名。

顺序：HTTP 头 charset → <meta charset> → 试解码（UTF-8 严格 → GBK → latin-1）。
"""

from __future__ import annotations

import re
import zlib

_META_CHARSET_RE = re.compile(
    rb"""<meta[^>]+charset\s*=\s*["']?\s*([\w-]+)""", re.I
)
_META_HTTP_EQUIV_RE = re.compile(
    rb"""<meta[^>]+content\s*=\s*["'][^"']*charset\s*=\s*([\w-]+)""", re.I
)

_ALIASES = {
    "gb2312": "gbk",
    "gb_2312": "gbk",
    "gb-2312": "gbk",
    "gbk": "gbk",
    "gb18030": "gb18030",
    "utf8": "utf-8",
    "utf-8": "utf-8",
    "iso-8859-1": "latin-1",
    "windows-1252": "latin-1",
    "latin1": "latin-1",
}


def normalize(name: str | None) -> str:
    if not name:
        return ""
    return _ALIASES.get(name.strip().strip("\"'").lower(), name.strip().strip("\"'").lower())


_HEADER_CHARSET_RE = re.compile(r"""charset\s*=\s*["']?\s*([\w-]+)""", re.I)


def from_header(content_type: str | None) -> str:
    """从 Content-Type 里取 charset，容忍带引号的写法。"""
    if not content_type:
        return ""
    match = _HEADER_CHARSET_RE.search(content_type)
    return normalize(match.group(1)) if match else ""


def from_meta(head: bytes) -> str:
    """从页面 head 的 <meta> 里取 charset。"""
    for pattern in (_META_CHARSET_RE, _META_HTTP_EQUIV_RE):
        match = pattern.search(head[:4096])
        if match:
            try:
                return normalize(match.group(1).decode("ascii"))
            except UnicodeDecodeError:
                continue
    return ""


def sniff(raw: bytes, content_type: str | None = None, declared: str = "") -> str:
    """综合判定页面编码，返回可用的 codec 名。

    latin-1（ISO-8859-1 / windows-1252）对任意字节都能解码成功，所以响应头 /
    <meta> 里的 latin-1 声明不进入优先候选，只在最后兜底（审查 login-protocols-14）；
    只有调用方显式传的 declared 才按原样优先。
    """
    header = from_header(content_type)
    meta = from_meta(raw)
    candidates: list[str] = []
    if declared:
        candidates.append(declared)
    # HTTP 头里的 ISO-8859-1 多半是 Tomcat/JSP 的服务器默认值，不是页面真实编码；
    # meta 缺失时若让 latin-1 进优先候选，GBK 正文永远轮不到 utf-8/gb18030 试解码，
    # 整页被解成乱码（审查 login-protocols-14）。
    for name in (header, meta):
        if name and name != "latin-1" and name not in candidates:
            candidates.append(name)

    for name in candidates:
        try:
            raw.decode(name)
            return name
        except (UnicodeDecodeError, LookupError):
            continue

    # 头里没写或写错了：UTF-8 严格解，再 GB18030（超集，覆盖 GBK/GB2312）
    for name in ("utf-8", "gb18030"):
        try:
            raw.decode(name)
            return name
        except UnicodeDecodeError:
            continue
    return "latin-1"


# security-surface-5：单次解压上限。高压缩比响应（200KB gzip 可膨胀到 200MB）
# 不能整块解进内存，超过上限只留前 MAX_DECOMPRESSED 字节。
MAX_DECOMPRESSED = 4 * 1024 * 1024


def decompress(
    raw: bytes,
    content_encoding: str | None = None,
    max_size: int = MAX_DECOMPRESSED,
) -> bytes:
    """按 Content-Encoding 解压 gzip/deflate；解不开就原样返回（不丢正文）。

    声明了 `Accept-Encoding: gzip, deflate` 之后门户/服务端可能回压缩体，
    所有读响应的地方都要先过这一道，否则会把压缩字节当文本解析。
    解压结果最多 max_size 字节（security-surface-5：防压缩炸弹）。
    """
    if not raw:
        return raw
    encoding = (content_encoding or "").lower()
    if not encoding or "identity" in encoding:
        return raw
    limit = max(0, int(max_size))
    if "gzip" in encoding:
        # 审查 login-protocols-5：截断的 gzip 流（调用方只读了前 N 字节）用
        # GzipFile 会抛 EOFError 被吞掉并原样返回压缩字节；改用 decompressobj
        # 能把已读部分解压出前缀，调用方仍能识别登录页文案。
        try:
            return zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, limit)
        except zlib.error:
            return raw
    if "deflate" in encoding:
        try:
            return zlib.decompressobj().decompress(raw, limit)
        except zlib.error:
            try:
                return zlib.decompressobj(-zlib.MAX_WBITS).decompress(raw, limit)
            except zlib.error:
                return raw
    return raw


def decode(
    raw: bytes,
    content_type: str | None = None,
    declared: str = "",
    errors: str = "replace",
) -> str:
    """按嗅探结果解码；latin-1 永不失败，作为最后兜底。"""
    if not raw:
        return ""
    name = sniff(raw, content_type=content_type, declared=declared)
    try:
        return raw.decode(name, errors=errors if name != "latin-1" else "replace")
    except (UnicodeDecodeError, LookupError):
        return raw.decode("utf-8", errors="replace")


def decode_bytes(raw: bytes) -> str:
    """解码本机命令行工具的输出（powercfg / netsh / getmac / PowerShell）。

    子进程把控制台代码页（中文 Windows 上是 GBK）的字节直接写进管道，
    按 UTF-8 硬解会得到一串 U+FFFD：按中文关键字判定或解析的分支会全部失效
    （睡眠超时「当前交流电源设置索引」、netsh 的「媒体已断开连接」、
    PowerShell 的「拒绝访问」都是这样）。顺序与网页一致：
    UTF-8 严格 → GB18030（GBK 超集）→ latin-1。
    """
    return decode(raw)


def needs_charset_fix(text: str) -> bool:
    """粗判是否解错了：出现大量替换字符或典型乱码片段。"""
    if not text:
        return False
    return text.count("\ufffd") >= 3
