"""出口体检：STUN 解析、NAT 行为、HTTP 公网 IP、CLI/API。"""

from __future__ import annotations

import socket
import struct
import threading

import pytest

from campusnet import egress

MAGIC = egress.STUN_MAGIC


def _xor_attr(ip: str, port: int) -> bytes:
    raw = socket.inet_aton(ip)
    xip = bytes(a ^ b for a, b in zip(raw, struct.pack("!I", MAGIC)))
    value = b"\x00\x01" + struct.pack("!H", port ^ (MAGIC >> 16)) + xip
    return struct.pack("!HH", 0x0020, len(value)) + value


def _response(txid: bytes, ip: str = "1.2.3.4", port: int = 5678) -> bytes:
    attr = _xor_attr(ip, port)
    return struct.pack("!HHI", 0x0101, len(attr), MAGIC) + txid + attr


def test_parse_binding_response_xor_ipv4() -> None:
    txid = b"123456789012"
    data = _response(txid, "203.0.113.9", 62000)
    mapped = egress.parse_binding_response(data, txid)
    assert mapped == {"ip": "203.0.113.9", "port": 62000}


def test_parse_binding_response_rejects_bad_txid_and_error() -> None:
    txid = b"123456789012"
    with pytest.raises(egress.EgressError):
        egress.parse_binding_response(_response(b"000000000000"), txid)
    err = struct.pack("!HHI", 0x0111, 0, MAGIC) + txid
    with pytest.raises(egress.EgressError):
        egress.parse_binding_response(err, txid)


def test_stun_exchange_against_local_udp_server() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(5)
    port = server.getsockname()[1]

    def serve() -> None:
        data, addr = server.recvfrom(1024)
        txid = data[8:20]
        server.sendto(_response(txid, "198.51.100.7", 40000), addr)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        result = egress.stun_query("127.0.0.1", port, timeout=2)
    finally:
        server.close()
        thread.join(timeout=3)
    assert result["ip"] == "198.51.100.7" and result["port"] == 40000
    assert result["latency_ms"] >= 0


def test_nat_mapping_behaviors(monkeypatch: pytest.MonkeyPatch) -> None:
    seq = [
        {"ip": "1.1.1.1", "port": 5000, "server": "a:1", "latency_ms": 1.0},
        {"ip": "1.1.1.1", "port": 5000, "server": "b:2", "latency_ms": 1.0},
    ]
    monkeypatch.setattr(egress, "stun_exchange", lambda *a, **k: seq.pop(0))
    assert egress.nat_mapping([("a", 1), ("b", 2)])["behavior"] == "endpoint-independent"

    seq[:] = [
        {"ip": "1.1.1.1", "port": 5000, "server": "a:1", "latency_ms": 1.0},
        {"ip": "1.1.1.1", "port": 6000, "server": "b:2", "latency_ms": 1.0},
    ]
    assert egress.nat_mapping([("a", 1), ("b", 2)])["behavior"] == "address/port-dependent"

    seq[:] = [
        {"ip": "1.1.1.1", "port": 5000, "server": "a:1", "latency_ms": 1.0},
        {"ip": "2.2.2.2", "port": 5000, "server": "b:2", "latency_ms": 1.0},
    ]
    assert egress.nat_mapping([("a", 1), ("b", 2)])["behavior"] == "multi-egress"


def test_parse_public_ip_formats() -> None:
    trace = "fl=1\nip=203.0.113.1\ncolo=HKG\nloc=HK\n"
    assert egress._parse_public_ip(trace, "u")["ip"] == "203.0.113.1"
    assert egress._parse_public_ip('{"ip":"203.0.113.2"}', "u")["ip"] == "203.0.113.2"
    assert egress._parse_public_ip('{"ip_addr":"203.0.113.3"}', "u")["ip"] == "203.0.113.3"
    assert egress._parse_public_ip("你的 IP 是 203.0.113.4", "u")["ip"] == "203.0.113.4"


def test_status_falls_back_to_http(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_local_ipv4", lambda: "10.0.0.9")
    monkeypatch.setattr(
        egress,
        "nat_mapping",
        lambda *a, **k: {"behavior": "blocked", "mapped": [], "errors": ["udp blocked"]},
    )
    monkeypatch.setattr(
        egress,
        "public_ip_http",
        lambda timeout=5.0: {"ip": "203.0.113.1", "source": "cf", "colo": "HKG", "loc": "HK"},
    )
    report = egress.status()
    assert report["ok"] is True and report["public_ip"] == "203.0.113.1"
    assert report["local_ipv4"] == "10.0.0.9"
    assert "UDP" in report["note"]


def test_cli_egress_json(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import cli

    monkeypatch.setattr(
        egress,
        "status",
        lambda **kwargs: {
            "ok": True,
            "local_ipv4": "10.0.0.9",
            "public_ip": "203.0.113.1",
            "public_source": "stun",
            "stun": {"behavior": "endpoint-independent", "mapped": [], "errors": []},
            "note": "ok",
        },
    )
    rc = cli.main(["egress", "--json"])
    assert rc == 0
    text = capsys.readouterr().out
    assert "203.0.113.1" in text
