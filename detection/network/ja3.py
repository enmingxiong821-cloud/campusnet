"""TLS ClientHello 的 JA3 计算与来源分类（零第三方依赖，仅标准库）。

检测逻辑：UA 声称 Chrome/Edge/Firefox，但 JA3 命中已知 Python/OpenSSL 客户端栈
（urllib/requests 走的就是它）→ 脚本伪装浏览器。

- python_baseline.json：实测的 Python+OpenSSL JA3 列表（审查 P2-63）。换
  Python/OpenSSL 大版本指纹会旋转，新环境用 `python detection/network/ja3.py`
  现算后追加；classify 默认还会并入当前解释器的 python_ja3()，但异机部署
  （Zeek/传感器）不依赖分类器所在主机的 OpenSSL 指纹。
- browser_baseline.json：浏览器基线，仅用于 `browser` 标签。由同一主机抓一次
  真实浏览器握手得到（`tshark -r browser.pcap -Y "tls.handshake.type==1"
  -T fields -e tls.handshake.ja3`）；浏览器升级后旧值会失效，需重抓更新。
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
    # 审查 P3-94：空列表按 JA3 规范/tshark 编码为空字符串（旧实现返回 "-"）
    kept = [str(v) for v in values if v not in GREASE]
    return "-".join(kept)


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


PYTHON_BASELINE_FILE = Path(__file__).with_name("python_baseline.json")


def _check_fixture_only(path: Path | str, data: dict[str, Any], hint: str) -> None:
    """审查 detection-audit-3：_fixture_only 必须是布尔 false；true 或字符串 "true"
    （以及任何非布尔值）都按输入错误拒绝，不能绕过夹具基线守卫。"""
    if "_fixture_only" not in data:
        return
    flag = data["_fixture_only"]
    if not isinstance(flag, bool):
        raise ValueError(f"{path}: _fixture_only 必须是布尔值（true/false）")
    if flag:
        raise ValueError(
            f"{path}: _fixture_only=true，夹具基线不能用于判定；{hint}"
        )


def load_baseline(path: Path | str | None = None) -> dict[str, list[str]]:
    if path is None:
        path = Path(__file__).with_name("browser_baseline.json")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: 读取失败：{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: 基线顶层必须是对象")
    # 审查 detection-audit-13 / detection-audit-3：夹具基线不能当真基线，
    # chrome/edge/firefox 与 python_baseline 一样必须是字符串数组（旧实现逐字符拆字符串）。
    _check_fixture_only(path, data, "请按 detection/README.md 重抓真实浏览器 ClientHello 并改为 false")
    baseline: dict[str, list[str]] = {}
    for name in ("chrome", "edge", "firefox"):
        values = data.get(name, [])
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ValueError(f"{path}: {name} 必须是字符串数组")
        baseline[name] = list(values)
    return baseline


def load_python_baseline(path: Path | str | None = None) -> list[str]:
    """读实测的 Python/OpenSSL JA3 列表。

    审查 detection-audit-7：文件缺失/坏 JSON/顶层非对象/_fixture_only=true 一律抛
    ValueError（由 verify_network 映射为输入错误 2），不能静默吞成空表只报「缺少基线」；
    仅当列表合法但为空时返回空表，由调用方给出覆盖失败提示。
    """
    if path is None:
        path = PYTHON_BASELINE_FILE
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path}: 读取失败：{exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: 基线顶层必须是对象")
    _check_fixture_only(path, data, "请按 detection/README.md 实测后改为 false")
    values = data.get("python")
    if values is None:
        return []
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError(f"{path}: python 必须是字符串数组")
    return [v.strip().lower() for v in values if v.strip()]


def python_hashes(python: str | Iterable[str] | None = None) -> set[str]:
    """python-ssl 判定用的指纹集合：记录在案的基线 + 显式/本机指纹（审查 P2-63）。"""
    known = set(load_python_baseline())
    if isinstance(python, str):
        known.add(python.strip().lower())
    elif python is not None:
        known.update(str(p).strip().lower() for p in python if str(p).strip())
    else:
        try:
            known.add(python_ja3())
        except Exception:  # pragma: no cover - 极少数没有 ssl 的环境
            pass
    known.discard("")
    return known


def classify(
    ja3: str,
    *,
    baseline: dict[str, list[str]] | None = None,
    python: str | Iterable[str] | None = None,
) -> str:
    """把 JA3 归到 python-ssl / browser / unknown 三类。

    `python=None` 时判定集合 = python_baseline.json + 当前解释器指纹；
    显式传入字符串/列表时只比较「基线 + 传入值」（夹具与异机部署用）。
    """
    baseline = baseline if baseline is not None else load_baseline()
    digest = str(ja3).strip().lower()
    if digest in python_hashes(python):
        return "python-ssl"
    known = {
        str(v).strip().lower()
        for name in ("chrome", "edge", "firefox")
        for v in baseline.get(name, [])
    }
    return "browser" if digest in known else "unknown"


def main() -> int:
    hello = parse_client_hello(python_client_hello())
    print(f"python ssl JA3 string: {ja3_string(hello)}")
    print(f"python ssl JA3 hash:   {ja3_hash(hello)}")
    print(f"SNI:                   {hello['sni']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
