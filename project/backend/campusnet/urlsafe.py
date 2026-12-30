"""跨 Python 版本的 urllib.parse.urlsplit 包装（审查 P2-10 / dev-process-7）。

Windows Python 3.10 的 urlsplit 不校验方括号里的主机名：
``urlsplit("http://[bad]/x")`` 原样返回（hostname 为 ``bad``），3.11+ 才抛
ValueError；端口越界/非数字的 ValueError 则要等访问 ``SplitResult.port`` 时
才触发。只靠 ``except ValueError`` 兜底的调用点在 3.10 上走不到兜底，
安全门禁（同源 Origin、主机变更、脱敏等）在不同解释器上判定不一致。

``safe_urlsplit`` 在 urlsplit 之后显式做方括号主机（IPv6 字面量，含 %zone
剥离）与端口校验，让 3.10 与 3.11+ 对畸形 URL 都以 ValueError 拒绝；
非方括号输入的行为与 urllib.parse.urlsplit 相同。
"""

from __future__ import annotations

import ipaddress
import urllib.parse


def _check_bracketed_host(netloc: str) -> None:
    """方括号必须包住合法的 IPv6 字面量，且方括号后只能是端口或结束。"""
    hostport = netloc.rpartition("@")[2]
    if not hostport.startswith("["):
        raise ValueError("Invalid IPv6 URL")
    end = hostport.find("]", 1)
    if end < 0:
        raise ValueError("Invalid IPv6 URL")
    rest = hostport[end + 1 :]
    if rest and not rest.startswith(":"):
        raise ValueError("Invalid IPv6 URL")
    # 3.10 的 hostname 只剥外层方括号不校验内容；显式过一遍 IPv6（允许 %zone）
    literal = hostport[1:end].split("%", 1)[0]
    try:
        ipaddress.IPv6Address(literal)
    except ValueError:
        raise ValueError("Invalid IPv6 URL") from None


def safe_urlsplit(
    url: str, scheme: str = "", allow_fragments: bool = True
) -> urllib.parse.SplitResult:
    """urllib.parse.urlsplit + 方括号主机/IPv6 与端口校验。

    动态取 ``urllib.parse.urlsplit``（不 from-import 绑定），测试里 monkeypatch
    标准库函数模拟 3.10 行为时也能生效。
    """
    if scheme == "" and allow_fragments:
        # 默认参数走单参调用：与直接调 urljoin/urlsplit 的旧行为一致，也兼容
        # 测试里 monkeypatch 的 ``lambda url: ...`` 单参假实现。
        parts = urllib.parse.urlsplit(url)
    else:
        parts = urllib.parse.urlsplit(url, scheme, allow_fragments)
    if "[" in parts.netloc or "]" in parts.netloc:
        _check_bracketed_host(parts.netloc)
    _ = parts.port  # 端口越界/非数字也在这里抛 ValueError，不拖到属性访问
    return parts


def strip_url_userinfo(url: str) -> str:
    """去掉 URL authority 里的 userinfo（最后一个 @ 之前），其余原样返回。

    审查 review6 security-core-1：抓包模板 URL 的 userinfo 可以是
    ``[[USER]]:[[PW]]@`` 占位符——3.11+ 的 urlsplit 会把方括号当 IPv6 字面量
    抛 ValueError。host 比较前先在文本层把 userinfo 摘掉即可（反斜杠/空白/控制
    字符的拒绝由调用方负责：剩下的部分里 Python 与 WHATWG 都以最后一个 @ 分隔
    userinfo）。无 ``://`` 或 netloc 里没有 @ 时原样返回。
    """
    raw = str(url or "")
    head, sep, tail = raw.partition("://")
    if not sep:
        return raw
    cut = len(tail)
    for ch in "/?#":
        idx = tail.find(ch)
        if 0 <= idx < cut:
            cut = idx
    netloc, rest = tail[:cut], tail[cut:]
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    return head + sep + netloc + rest
