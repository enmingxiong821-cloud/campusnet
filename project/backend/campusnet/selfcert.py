"""自签 HTTPS 证书生成（纯标准库）。

局域网控制台默认明文 HTTP，令牌与会话 Cookie 在同网段可被抓包。`serve --tls`
用这里的自签证书把控制台包成 HTTPS：不依赖 openssl / cryptography，任何装了
Python 的 Windows 机器都能直接开。

只做一件事：生成一张 CN=campusnet、SAN 含 localhost / 127.0.0.1 / ::1 的
RSA-2048 自签证书（X.509 v3，SHA-256 签名），写成 cert.pem + key.pem。
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

# ---------------------------------------------------------------- DER 基础


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def _int(value: int) -> bytes:
    if value == 0:
        return _tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _tlv(0x02, raw)


def _seq(*items: bytes) -> bytes:
    return _tlv(0x30, b"".join(items))


def _set(*items: bytes) -> bytes:
    return _tlv(0x31, b"".join(items))


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        chunk = [value & 0x7F]
        value >>= 7
        while value:
            chunk.append(0x80 | (value & 0x7F))
            value >>= 7
        body += bytes(reversed(chunk))
    return _tlv(0x06, body)


def _null() -> bytes:
    return b"\x05\x00"


def _utf8(text: str) -> bytes:
    return _tlv(0x0C, text.encode("utf-8"))


def _bitstring(raw: bytes, unused: int = 0) -> bytes:
    return _tlv(0x03, bytes([unused]) + raw)


def _octets(raw: bytes) -> bytes:
    return _tlv(0x04, raw)


def _utctime(moment: datetime) -> bytes:
    return _tlv(0x17, moment.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def _bool(value: bool) -> bytes:
    return _tlv(0x01, b"\xff" if value else b"\x00")


def _pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


# ---------------------------------------------------------------- RSA


def _is_probable_prime(n: int, rounds: int = 24) -> bool:
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % small == 0:
            return n == small
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int, e: int = 65537) -> int:
    while True:
        candidate = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if (candidate - 1) % e == 0:
            continue
        if _is_probable_prime(candidate):
            return candidate


def _rsa_keypair(bits: int = 2048) -> dict[str, int]:
    e = 65537
    half = bits // 2
    while True:
        p = _gen_prime(half, e)
        q = _gen_prime(bits - half, e)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        try:
            d = pow(e, -1, phi)
        except ValueError:
            continue
        return {
            "n": n,
            "e": e,
            "d": d,
            "p": p,
            "q": q,
            "dp": d % (p - 1),
            "dq": d % (q - 1),
            "qi": pow(q, -1, p),
        }


def _pkcs1_private(key: dict[str, int]) -> bytes:
    return _seq(
        _int(0),
        _int(key["n"]),
        _int(key["e"]),
        _int(key["d"]),
        _int(key["p"]),
        _int(key["q"]),
        _int(key["dp"]),
        _int(key["dq"]),
        _int(key["qi"]),
    )


def _spki(key: dict[str, int]) -> bytes:
    rsa_alg = _seq(_oid("1.2.840.113549.1.1.1"), _null())
    pub = _seq(_int(key["n"]), _int(key["e"]))
    return _seq(rsa_alg, _bitstring(pub))


# ---------------------------------------------------------------- X.509


def _name(common_name: str) -> bytes:
    atv = _seq(_oid("2.5.4.3"), _utf8(common_name))
    return _seq(_set(atv))


def _extension(oid: str, value: bytes, critical: bool = False) -> bytes:
    items = [_oid(oid)]
    if critical:
        items.append(_bool(True))
    items.append(_octets(value))
    return _seq(*items)


def _san(hosts: tuple[str, ...]) -> bytes:
    names = []
    for host in hosts:
        try:
            import ipaddress

            ip = ipaddress.ip_address(host)
            names.append(_tlv(0x87, ip.packed))
        except ValueError:
            names.append(_tlv(0x82, host.encode("ascii")))
    return _seq(*names)


def _sha256_rsa_sign(data: bytes, key: dict[str, int]) -> bytes:
    digest = hashlib.sha256(data).digest()
    digest_info = _seq(
        _seq(_oid("2.16.840.1.101.3.4.2.1"), _null()),
        _octets(digest),
    )
    size = (key["n"].bit_length() + 7) // 8
    # RFC 8017 §9.2 EMSA-PKCS1-v1_5：EM = 00 || 01 || PS(0xFF…) || 00 || DigestInfo。
    # 以前直接把裸 DigestInfo 做私钥幂运算，签名不合法（openssl verify 会判失败，
    # 审查 P2）；补齐填充后才是标准的 RSASSA-PKCS1-v1_5。
    pad_len = size - len(digest_info) - 3
    if pad_len < 8:
        raise ValueError("RSA 模数太短，放不下 PKCS#1 v1.5 填充")
    em = b"\x00\x01" + b"\xff" * pad_len + b"\x00" + digest_info
    signature = pow(int.from_bytes(em, "big"), key["d"], key["n"])
    return signature.to_bytes(size, "big")


def generate_self_signed(
    common_name: str = "campusnet",
    hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "::1"),
    days: int = 825,
    bits: int = 2048,
) -> tuple[str, str]:
    """返回 (cert_pem, key_pem)。一张自签叶证书，SAN 覆盖 hosts。"""
    key = _rsa_keypair(bits)
    now = datetime.now(timezone.utc)
    not_before = now - timedelta(days=1)
    not_after = now + timedelta(days=days)
    serial = secrets.randbits(127) | 1

    sig_alg = _seq(_oid("1.2.840.113549.1.1.11"), _null())
    name = _name(common_name)
    extensions = _seq(
        _extension("2.5.29.19", _seq(), critical=True),
        # digitalSignature(0) + keyEncipherment(2) → 1010 0000，5 bit unused
        _extension("2.5.29.15", _bitstring(b"\xa0", 5), critical=True),
        _extension("2.5.29.37", _seq(_oid("1.3.6.1.5.5.7.3.1"))),
        _extension("2.5.29.17", _san(hosts)),
    )
    tbs = _seq(
        _tlv(0xA0, _int(2)),  # version v3
        _int(serial),
        sig_alg,
        name,
        _seq(_utctime(not_before), _utctime(not_after)),
        name,
        _spki(key),
        _tlv(0xA3, extensions),
    )
    cert = _seq(tbs, sig_alg, _bitstring(_sha256_rsa_sign(tbs, key)))
    return _pem("CERTIFICATE", cert), _pem("RSA PRIVATE KEY", _pkcs1_private(key))


def ensure_self_signed(
    cert_path: Path,
    key_path: Path,
    *,
    hosts: tuple[str, ...] = ("localhost", "127.0.0.1", "::1"),
    days: int = 825,
    bits: int = 2048,
) -> tuple[Path, Path]:
    """证书与私钥缺任一就重新生成一对；已存在则原样返回（私钥权限照样收紧）。"""
    cert_path = Path(cert_path)
    key_path = Path(key_path)
    if cert_path.is_file() and key_path.is_file():
        # 审查 security-core-4：从备份/旧机拷来的 key.pem 可能是 0644，以前直接
        # return 永远不收紧；这里与 crypto._restrict_key_permissions / auth 令牌
        # 同一口径，收紧失败拒绝继续（这把私钥能解局域网的 HTTPS 控制台流量）。
        _restrict_key_permissions(key_path)
        return cert_path, key_path
    cert_pem, key_pem = generate_self_signed(hosts=hosts, days=days, bits=bits)
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        # 先收紧再截断覆写：权限收不紧就拒绝继续，也不留下被 O_TRUNC 清空的私钥。
        _restrict_key_permissions(key_path)
    _write_private(key_path, key_pem)
    # os.open 的 mode 只在新建时生效（且受 umask 影响），写完再统一收紧一次。
    _restrict_key_permissions(key_path)
    cert_path.write_text(cert_pem, encoding="ascii")
    return cert_path, key_path


def _restrict_key_permissions(key_path: Path) -> None:
    """POSIX 上把 TLS 私钥文件收紧到 0600（与 crypto._restrict_key_permissions 对齐）。

    审查 security-core-4：os.open(..., 0o600) 对已存在的 key.pem 不改变既有权限，
    全文件以前没有任何 chmod。Windows 没有 POSIX 权限位，直接跳过。
    审查 storage-config-9：只收紧、不放大——无写位的只读私钥（如 0400/0444）
    只摘掉组/其他权限位（0444 → 0400），不把写位补回去。
    """
    if os.name != "posix":
        return
    try:
        mode = os.stat(key_path).st_mode & 0o777
        os.chmod(key_path, 0o600 if mode & 0o222 else mode & ~0o077)
    except OSError as exc:
        raise PermissionError(
            f"TLS 私钥文件 {key_path} 权限无法收紧到 0600：{type(exc).__name__}: {exc}。"
            "该文件能解密局域网 HTTPS 控制台流量，请确认它归当前运行用户所有并手动"
            "设为 0600 后重试。"
        ) from exc


def _write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("ascii"))
    finally:
        os.close(fd)
