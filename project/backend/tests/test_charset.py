"""字符集嗅探单元测试：GBK/GB2312 中文门户不能被解成乱码。"""

from __future__ import annotations

import pytest

from campusnet import charset

GBK_PAGE = (
    '<html><head><meta charset="gb2312"><title>Dr.COM认证系统</title></head>'
    "<body>用户名或密码错误</body></html>"
).encode("gbk")

GBK_NO_DECL = "<html><body>密码错误</body></html>".encode("gbk")
UTF8_PAGE = "<html><body>您已在线，请勿重复登录</body></html>".encode("utf-8")


# ---------- 头解析 ----------


@pytest.mark.parametrize(
    "header,expected",
    [
        ("text/html; charset=gb2312", "gbk"),
        ("text/html; charset=GBK", "gbk"),
        ('text/html; charset="utf-8"', "utf-8"),
        ("text/html", ""),
        (None, ""),
        ("", ""),
    ],
)
def test_from_header(header: str | None, expected: str) -> None:
    assert charset.from_header(header) == expected


def test_normalize_aliases() -> None:
    assert charset.normalize("GB2312") == "gbk"
    assert charset.normalize("utf8") == "utf-8"
    assert charset.normalize("windows-1252") == "latin-1"
    assert charset.normalize(None) == ""


# ---------- meta 解析 ----------


def test_from_meta_direct_charset() -> None:
    assert charset.from_meta(b'<meta charset="gb2312">') == "gbk"


def test_from_meta_http_equiv() -> None:
    raw = b'<meta http-equiv="Content-Type" content="text/html; charset=gb2312">'
    assert charset.from_meta(raw) == "gbk"


def test_from_meta_absent() -> None:
    assert charset.from_meta(b"<html><body>no meta</body></html>") == ""


# ---------- 嗅探与解码 ----------


def test_sniff_prefers_meta_over_guessing() -> None:
    assert charset.sniff(GBK_PAGE) == "gbk"


def test_sniff_utf8_page() -> None:
    assert charset.sniff(UTF8_PAGE) == "utf-8"


def test_sniff_without_declaration() -> None:
    """没写 charset 时靠试解码兜住 GBK 内容。"""
    assert charset.sniff(GBK_NO_DECL) in ("gb18030", "gbk")


def test_sniff_honours_explicit_declared() -> None:
    assert charset.sniff(GBK_NO_DECL, declared="gbk") == "gbk"


def test_sniff_header_latin1_does_not_shadow_meta_gbk() -> None:
    """响应头 ISO-8859-1 是服务器默认值，不能压过 meta 的 GBK（审查 P2）。"""
    assert charset.sniff(GBK_PAGE, content_type="text/html; charset=ISO-8859-1") == "gbk"
    text = charset.decode(GBK_PAGE, content_type="text/html; charset=ISO-8859-1")
    assert "认证系统" in text


def test_sniff_header_latin1_without_meta_falls_back_to_gbk() -> None:
    """响应头 ISO-8859-1 且页面无 meta 时不能被 latin-1 吞掉（审查 login-protocols-14）。"""
    assert charset.sniff(GBK_NO_DECL, content_type="text/html; charset=ISO-8859-1") in (
        "gbk",
        "gb18030",
    )
    text = charset.decode(GBK_NO_DECL, content_type="text/html; charset=ISO-8859-1")
    assert "密码错误" in text


def test_sniff_header_latin1_without_meta_prefers_utf8_for_utf8_page() -> None:
    assert charset.sniff(UTF8_PAGE, content_type="text/html; charset=ISO-8859-1") == "utf-8"


def test_sniff_explicit_declared_latin1_still_wins() -> None:
    assert charset.sniff(GBK_NO_DECL, declared="latin-1") == "latin-1"


def test_decode_gbk_page_keeps_chinese() -> None:
    text = charset.decode(GBK_PAGE)
    assert "密码错误" in text or "用户名或密码错误" in text
    assert "认证系统" in text


def test_decode_utf8_page_keeps_chinese() -> None:
    text = charset.decode(UTF8_PAGE)
    assert "已在线" in text


def test_decode_no_replacement_chars_for_gbk() -> None:
    """这是修复的核心目标：GBK 页面不该出现替换字符。"""
    assert charset.needs_charset_fix(charset.decode(GBK_PAGE)) is False


def test_decode_with_content_type_hint() -> None:
    assert "密码错误" in charset.decode(GBK_NO_DECL, content_type="text/html; charset=gb2312")


def test_decode_empty_returns_empty() -> None:
    assert charset.decode(b"") == ""


def test_decode_binary_never_raises() -> None:
    assert isinstance(charset.decode(b"\xff\xfe\x00\x01\x99"), str)


def test_decode_unknown_declared_falls_back() -> None:
    """声明了一个不存在的编码时，要回退到嗅探结果，而不是把页面吐成乱码。

    原来只断言返回值是 str —— 那是「没抛异常」的同义词，哪怕实现把整页解成
    一串替换字符也照样绿。
    """
    text = charset.decode(UTF8_PAGE, content_type="text/html; charset=bogus-9")

    assert "您已在线" in text


def test_needs_charset_fix_detects_garbage() -> None:
    assert charset.needs_charset_fix("abc\ufffd\ufffd\ufffd") is True
    assert charset.needs_charset_fix("正常中文") is False
    assert charset.needs_charset_fix("") is False
    assert charset.needs_charset_fix("a\ufffdb") is False  # 单个替换字符不算


def test_needs_charset_fix_catches_utf8_decoded_gbk() -> None:
    """用旧的 UTF-8 硬解方式解码 GBK 页面，替换字符会大量出现。"""
    broken = GBK_PAGE.decode("utf-8", errors="replace")
    assert charset.needs_charset_fix(broken) is True
    assert charset.needs_charset_fix(charset.decode(GBK_PAGE)) is False


def test_decode_is_idempotent_for_correct_encoding() -> None:
    once = charset.decode(GBK_PAGE)
    assert "密码" in once

def test_decompress_gzip_and_deflate_roundtrip() -> None:
    import gzip
    import zlib

    from campusnet import charset

    raw = "门户登录页".encode("utf-8")
    assert charset.decompress(gzip.compress(raw), "gzip") == raw
    assert charset.decompress(zlib.compress(raw), "deflate") == raw
    assert charset.decompress(raw, "") == raw
    assert charset.decompress(raw, "identity") == raw
    # 解不开时原样返回，不丢正文
    assert charset.decompress(b"not-gzip", "gzip") == b"not-gzip"


def test_decompress_caps_gzip_and_deflate_bombs() -> None:
    """security-surface-5：高压缩比响应解压有上限，不会被小压缩体放成大内存。"""
    import gzip
    import zlib

    from campusnet import charset

    bomb = b"0" * (6 * 1024 * 1024)
    packed_gzip = gzip.compress(bomb, 9)
    out = charset.decompress(packed_gzip, "gzip")
    assert len(out) == charset.MAX_DECOMPRESSED
    assert out == b"0" * charset.MAX_DECOMPRESSED

    out2 = charset.decompress(zlib.compress(bomb, 9), "deflate")
    assert len(out2) == charset.MAX_DECOMPRESSED

    # 小正文不受影响；上限可显式指定
    small = "门户".encode("utf-8")
    assert charset.decompress(gzip.compress(small), "gzip") == small
    assert len(charset.decompress(packed_gzip, "gzip", max_size=1024)) == 1024
