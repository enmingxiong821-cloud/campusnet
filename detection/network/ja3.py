"""TLS ClientHello 的 JA3 计算与来源分类（零第三方依赖，仅标准库）。

检测逻辑：UA 声称 Chrome/Edge/Firefox，但 JA3 等于本机 Python/OpenSSL 栈
（urllib/requests 走的就是它）→ 脚本伪装浏览器。基线由同一主机抓一次真实
浏览器握手得到（`tshark -r browser.pcap -Y "tls.handshake.type==1" -T fields
-e tls.handshake.ja3`），填进 browser_baseline.json。
"""

from __future__ import annotations

import hashlib
import json
import ssl
from pathlib import Path
from typing import Any, Iterable

GREASE = {
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}


class ClientHelloError(ValueError):
    """不是合法的 TLS ClientHello。"""


def _u16(data: bytes, pos: int) -> int:
    if pos + 2 > len(data):
        raise ClientHelloError("截断：u16 越界")
    return int.from_bytes(data[pos:pos + 2], "big")


def _u8(data: bytes, pos: int) -> int:
    if pos + 1 > len(data):
        raise ClientHelloError("截断：u8 越界")
    return data[pos]


def parse_client_hello(data: bytes) -> dict[str, Any]:
    """解析一条 TLS record 里的 ClientHello；只取 JA3 需要的字段与 SNI。"""
    if len(data) < 9 or data[0] != 0x16:
        raise ClientHelloError("不是 TLS handshake record")
    pos = 5  # record header
    if data[pos] != 0x01:
        raise ClientHelloError("第一条握手不是 ClientHello")
    hello_len = int.from_bytes(data[pos + 1:pos + 4], "big")
    body = data[pos + 4:pos + 4 + hello_len]
    if len(body) < hello_len:
        raise ClientHelloError("ClientHello 长度不足")
    version = _u16(body, 0)
    pos = 2 + 32  # version + random
    sid_len = _u8(body, pos)
    pos += 1 + sid_len
    cs_len = _u16(body, pos)
    pos += 2
    ciphers = [_u16(body, pos + i) for i in range(0, cs_len, 2)]
    pos += cs_len
    cm_len = _u8(body, pos)
    pos += 1 + cm_len
    extensions: list[int] = []
    curves: list[int] = []
    point_formats: list[int] = []
    sni = ""
    if pos + 2 <= len(body):
        ext_len = _u16(body, pos)
        pos += 2
        end = pos + ext_len
        while pos + 4 <= end:
            ext_type = _u16(body, pos)
            ext_size = _u16(body, pos + 2)
            ext_data = body[pos + 4:pos + 4 + ext_size]
            pos += 4 + ext_size
            extensions.append(ext_type)
            if ext_type == 0x0000 and len(ext_data) >= 5:
                name_len = _u16(ext_data, 3)
                sni = ext_data[5:5 + name_len].decode("ascii", "replace")
            elif ext_type == 0x000A and len(ext_data) >= 2:
                size = _u16(ext_data, 0)
                curves = [
                    _u16(ext_data, 2 + i) for i in range(0, size, 2)
                    if 2 + i + 2 <= len(ext_data)
                ]
            elif ext_type == 0x000B and len(ext_data) >= 1:
                size = ext_data[0]
                point_formats = list(ext_data[1:1 + size])
    return {
        "version": version,
        "ciphers": ciphers,
        "extensions": extensions,
        "curves": curves,
        "point_formats": point_formats,
        "sni": sni,
    }


def _decimal(values: Iterable[int]) -> str:
    kept = [str(v) for v in values if v not in GREASE]
    return "-".join(kept) if kept else "-"


def ja3_string(hello: dict[str, Any]) -> str:
    return ",".join(
        (
            str(hello["version"]),
            _decimal(hello["ciphers"]),
            _decimal(hello["extensions"]),
            _decimal(hello["curves"]),
            _decimal(hello["point_formats"]),
        )
    )


def ja3_hash(hello: dict[str, Any]) -> str:
    return hashlib.md5(ja3_string(hello).encode("ascii")).hexdigest()


def python_client_hello(server_hostname: str = "example.com") -> bytes:
    """用当前解释器的 ssl 栈生成一条真实 ClientHello（不建连）。"""
    context = ssl.create_default_context()
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=server_hostname)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return outgoing.read()


def python_ja3(server_hostname: str = "example.com") -> str:
    return ja3_hash(parse_client_hello(python_client_hello(server_hostname)))


def load_baseline(path: Path | str | None = None) -> dict[str, list[str]]:
    if path is None:
        path = Path(__file__).with_name("browser_baseline.json")
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {
        "chrome": [str(v) for v in data.get("chrome", [])],
        "edge": [str(v) for v in data.get("edge", [])],
        "firefox": [str(v) for v in data.get("firefox", [])],
    }


def classify(
    ja3: str,
    *,
    baseline: dict[str, list[str]] | None = None,
    python: str | None = None,
) -> str:
    """把 JA3 归到 python-ssl / browser / unknown 三类。"""
    baseline = baseline if baseline is not None else load_baseline()
    python = python if python is not None else python_ja3()
    if ja3 == python:
        return "python-ssl"
    known = set(baseline.get("chrome", []) + baseline.get("edge", []) + baseline.get("firefox", []))
    return "browser" if ja3 in known else "unknown"


def main() -> int:
    hello = parse_client_hello(python_client_hello())
    print(f"python ssl JA3 string: {ja3_string(hello)}")
    print(f"python ssl JA3 hash:   {ja3_hash(hello)}")
    print(f"SNI:                   {hello['sni']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
