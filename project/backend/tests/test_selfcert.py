"""自签证书生成：结构能被 ssl 接受、SAN 能通过主机名校验、文件复用/重建。"""

from __future__ import annotations

import socket
import ssl
import threading
from pathlib import Path

import pytest
from campusnet import selfcert


@pytest.fixture(scope="module")
def shared_self_signed(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """2048 位 RSA 自签只生成一次，两条握手用例复用（tests-quality-5）。

    单次生成实测 0.7–1.9s，两条用例各生成一次是 Windows/CI 耗时不稳的来源。
    """
    cert_pem, key_pem = selfcert.generate_self_signed(bits=2048)
    folder = tmp_path_factory.mktemp("selfcert_shared")
    cert = folder / "cert.pem"
    key = folder / "key.pem"
    cert.write_text(cert_pem, encoding="ascii")
    key.write_text(key_pem, encoding="ascii")
    return cert, key


def test_generated_cert_handshakes_with_hostname_check(
    shared_self_signed: tuple[Path, Path],
) -> None:
    cert, key = shared_self_signed

    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(str(cert), str(key))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve_one() -> None:
        conn, _ = listener.accept()
        with server_ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(16)
            tls.sendall(b"ok")

    thread = threading.Thread(target=serve_one, daemon=True)
    thread.start()
    client_ctx = ssl.create_default_context(cafile=str(cert))
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with client_ctx.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.sendall(b"x")
                assert tls.recv(16) == b"ok"
                subject = dict(item[0] for item in tls.getpeercert()["subject"])
                assert subject["commonName"] == "campusnet"
                san = tls.getpeercert()["subjectAltName"]
                assert ("DNS", "localhost") in san
                assert ("IP Address", "127.0.0.1") in san
    finally:
        thread.join(timeout=5)
        listener.close()


def test_generated_cert_rejects_wrong_host(
    shared_self_signed: tuple[Path, Path],
) -> None:
    cert, key = shared_self_signed
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(str(cert), str(key))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve_one() -> None:
        conn, _ = listener.accept()
        try:
            with server_ctx.wrap_socket(conn, server_side=True):
                pass
        except (ssl.SSLError, OSError):
            pass

    thread = threading.Thread(target=serve_one, daemon=True)
    thread.start()
    client_ctx = ssl.create_default_context(cafile=str(cert))
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with pytest.raises(ssl.SSLCertVerificationError):
                client_ctx.wrap_socket(raw, server_hostname="evil.example")
    finally:
        thread.join(timeout=5)
        listener.close()


def test_ensure_self_signed_creates_and_reuses(tmp_path: Path) -> None:
    cert = tmp_path / "tls" / "cert.pem"
    key = tmp_path / "tls" / "key.pem"
    got_cert, got_key = selfcert.ensure_self_signed(cert, key, bits=1024)
    assert (got_cert, got_key) == (cert, key)
    assert cert.read_text(encoding="ascii").startswith("-----BEGIN CERTIFICATE-----")
    assert key.read_text(encoding="ascii").startswith("-----BEGIN RSA PRIVATE KEY-----")
    first_cert = cert.read_bytes()
    first_key = key.read_bytes()

    # 两张都在：原样复用，不再生成
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert cert.read_bytes() == first_cert
    assert key.read_bytes() == first_key

    # 只缺私钥：重新生成一对
    key.unlink()
    selfcert.ensure_self_signed(cert, key, bits=1024)
    assert key.exists() and cert.read_bytes() != first_cert


def test_der_helpers_edge_cases() -> None:
    assert selfcert._len(0x7F) == b"\x7f"
    assert selfcert._len(0x80) == b"\x81\x80"
    assert selfcert._len(0x1234) == b"\x82\x12\x34"
    assert selfcert._int(0) == b"\x02\x01\x00"
    assert selfcert._int(0x80) == b"\x02\x02\x00\x80"
    # 多字节 OID 编码：2.16.840.1.101.3.4.2.1（sha256WithRSAEncryption）
    assert selfcert._oid("2.16.840.1.101.3.4.2.1") == bytes.fromhex(
        "0609608648016503040201"
    )


def test_sha256_rsa_sign_is_pkcs1_v15_padded() -> None:
    """签名必须是合法 RSASSA-PKCS1-v1_5：00 01 FF… 00 DigestInfo（审查 P2）。"""
    import hashlib

    key = selfcert._rsa_keypair(1024)
    sig = selfcert._sha256_rsa_sign(b"hello", key)
    size = (key["n"].bit_length() + 7) // 8
    em = pow(int.from_bytes(sig, "big"), key["e"], key["n"]).to_bytes(size, "big")
    prefix = bytes.fromhex("3031300d060960864801650304020105000420")
    assert em[:2] == b"\x00\x01"
    assert em[size - 51 - 1] == 0
    assert em[2 : size - 51 - 1] == b"\xff" * (size - 51 - 3)
    assert em[-51:] == prefix + hashlib.sha256(b"hello").digest()
