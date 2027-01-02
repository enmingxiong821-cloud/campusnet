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


def _xor6_attr(ip: str, port: int, txid: bytes) -> bytes:
    raw = socket.inet_pton(socket.AF_INET6, ip)
    mask = struct.pack("!I", MAGIC) + txid
    xip = bytes(a ^ b for a, b in zip(raw, mask))
    value = b"\x00\x02" + struct.pack("!H", port ^ (MAGIC >> 16)) + xip
    return struct.pack("!HH", 0x0020, len(value)) + value


def test_parse_ipv6_xor_mapped() -> None:
    txid = b"abcdefghijkl"
    attr = _xor6_attr("2001:db8::1", 40000, txid)
    data = struct.pack("!HHI", 0x0101, len(attr), MAGIC) + txid + attr
    assert egress.parse_binding_response(data, txid) == {"ip": "2001:db8::1", "port": 40000}


def test_decode_mapped_rejects_short_and_unknown_family() -> None:
    assert egress._decode_mapped(b"\x00\x09\x00\x01", b"0" * 12, True) is None
    assert egress._decode_mapped(b"\x00\x03\x00\x01\x01\x02\x03\x04", b"0" * 12, True) is None


def test_error_response_with_code() -> None:
    txid = b"123456789012"
    value = b"\x00\x00\x04\x04"  # class 4, number 4 -> 404
    attr = struct.pack("!HH", 0x0009, len(value)) + value
    data = struct.pack("!HHI", 0x0111, len(attr), MAGIC) + txid + attr
    with pytest.raises(egress.EgressError) as exc:
        egress.parse_binding_response(data, txid)
    assert "404" in str(exc.value)


def test_parse_public_ip_invalid_raises() -> None:
    with pytest.raises(egress.EgressError):
        egress._parse_public_ip("nothing here", "u")


def test_public_ip_http_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_get(url: str, timeout: float = 5.0) -> str:
        calls.append(url)
        if len(calls) == 1:
            return "nope"
        return '{"ip":"203.0.113.9"}'

    monkeypatch.setattr(egress, "_http_get", fake_get)
    result = egress.public_ip_http()
    assert result["ip"] == "203.0.113.9" and len(calls) == 2


def test_public_ip_http_all_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_http_get", lambda *a, **k: "nope")
    with pytest.raises(egress.EgressError):
        egress.public_ip_http()


def test_http_get_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class Opener:
        def open(self, request, timeout=5.0):  # noqa: ANN001
            raise OSError("blocked")

    monkeypatch.setattr(egress.urllib.request, "build_opener", lambda *a, **k: Opener())
    with pytest.raises(egress.EgressError):
        egress._http_get("https://example.test")


def test_local_ipv4_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    class Sock:
        def settimeout(self, value):  # noqa: ANN001
            pass

        def connect(self, addr):  # noqa: ANN001
            raise OSError("no route")

        def close(self):
            pass

    monkeypatch.setattr(egress.socket, "socket", lambda *a, **k: Sock())
    assert egress._local_ipv4() == ""


def test_stun_exchange_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    class Sock:
        def settimeout(self, value):  # noqa: ANN001
            pass

        def sendto(self, data, addr):  # noqa: ANN001
            pass

        def recvfrom(self, size):  # noqa: ANN001
            raise socket.timeout()

    monkeypatch.setattr(egress, "_resolve", lambda host, port: (socket.AF_INET, ("1.2.3.4", port)))
    with pytest.raises(egress.EgressError) as exc:
        egress.stun_exchange(Sock(), "x", 3478)
    assert "超时" in str(exc.value)


def test_nat_mapping_single_and_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    seq = [{"ip": "1.1.1.1", "port": 1, "server": "a", "latency_ms": 1.0}]

    def one(sock, host, port, timeout=1.5):
        if seq:
            return seq.pop()
        raise egress.EgressError("blocked")

    monkeypatch.setattr(egress, "stun_exchange", one)
    result = egress.nat_mapping([("a", 1), ("b", 2)])
    assert result["behavior"] == "single-server-only" and len(result["errors"]) == 1

    monkeypatch.setattr(egress, "stun_exchange", lambda *a, **k: (_ for _ in ()).throw(egress.EgressError("x")))
    assert egress.nat_mapping([("a", 1)])["behavior"] == "blocked"


def test_status_all_sources_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_local_ipv4", lambda: "10.0.0.2")
    monkeypatch.setattr(
        egress, "nat_mapping", lambda *a, **k: {"behavior": "blocked", "mapped": [], "errors": ["x"]}
    )
    monkeypatch.setattr(
        egress, "public_ip_http", lambda **k: (_ for _ in ()).throw(egress.EgressError("http down"))
    )
    report = egress.status()
    assert report["ok"] is False and report["public_ip"] == ""
    assert "http down" in report["http_error"]


def test_stun_query_rejects_unsafe_source_ip() -> None:
    """source_ip 只能是明确的单播 IPv4：空/通配/组播/回环一律拒绝。"""
    for bad in ("0.0.0.0", "224.0.0.1", "127.0.0.1", "not-an-ip"):
        with pytest.raises(egress.EgressError):
            egress.stun_query("stun.example", source_ip=bad)


def test_resolve_wraps_gaierror_as_egress_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 P2-34：解析不了的主机名要转成 EgressError，不能把 socket.gaierror 抛给 CLI。"""

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(egress.socket, "getaddrinfo", boom)
    with pytest.raises(egress.EgressError) as exc:
        egress._resolve("nonexistent.invalid", 3478)
    assert "nonexistent.invalid" in str(exc.value)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        with pytest.raises(egress.EgressError):
            egress.stun_exchange(sock, "nonexistent.invalid", 3478)
        # nat_mapping 只接 EgressError：包装后它能收进 errors，而不是整段崩掉
        result = egress.nat_mapping([("nonexistent.invalid", 3478)], timeout=0.2)
    finally:
        sock.close()
    assert result["behavior"] == "blocked"
    assert any("nonexistent.invalid" in item for item in result["errors"])


def test_cli_egress_resolve_failure_reports_cleanly(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    """审查 P2-34：--server 给解析不了的主机名时给中文错误行与结构化结果，不出 traceback。"""
    from campusnet import cli

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise socket.gaierror(11001, "getaddrinfo failed")

    monkeypatch.setattr(egress, "_local_ipv4", lambda: "")
    monkeypatch.setattr(egress.socket, "getaddrinfo", boom)
    monkeypatch.setattr(
        egress,
        "public_ip_http",
        lambda timeout=5.0: {"ip": "203.0.113.1", "source": "cf", "colo": "", "loc": ""},
    )
    rc = cli.main(["egress", "--server", "nonexistent.invalid:3478"])
    captured = capsys.readouterr()
    assert rc == 0  # 还有 HTTP 回退拿到的公网 IP，报告本身算 ok
    assert "STUN 映射: 不可用" in captured.out
    assert "nonexistent.invalid" in captured.out


def test_cli_egress_rejects_ipv6_literal_server(capsys) -> None:  # noqa: ANN001
    """审查 P2-34：STUN 只走 IPv4，带方括号的 IPv6 字面量直接返回 2 并说明。"""
    from campusnet import cli

    rc = cli.main(["egress", "--server", "[::1]:3478"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "只支持 IPv4" in captured.err


def test_cli_egress_status_error_returns_one(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    from campusnet import cli

    def boom(**kwargs):  # noqa: ANN003, ANN202
        raise egress.EgressError("底层炸了")

    monkeypatch.setattr(egress, "status", boom)
    rc = cli.main(["egress"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "出口体检失败：底层炸了" in captured.err


# ---------- review4 G3_monitor：STUN 迟到/杂包过滤 ----------


def test_stun_exchange_discards_stale_txid_and_answers_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-6：事务 ID 对不上的旧响应不能误判为本次失败。"""
    server = ("1.2.3.4", 3478)

    class Sock:
        def __init__(self) -> None:
            self.calls = 0
            self.txid = b""

        def settimeout(self, value):  # noqa: ANN001
            pass

        def sendto(self, data, addr):  # noqa: ANN001
            self.txid = data[8:20]

        def recvfrom(self, size):  # noqa: ANN001
            self.calls += 1
            if self.calls == 1:
                return _response(b"000000000000", "9.9.9.9", 1), server
            if self.calls == 2:
                # 事务 ID 正确但来源地址不是目标服务器：同样要丢弃
                return _response(self.txid, "9.9.9.9", 2), ("9.9.9.9", 3478)
            return _response(self.txid, "198.51.100.7", 40000), server

    monkeypatch.setattr(egress, "_resolve", lambda host, port: (socket.AF_INET, server))
    sock = Sock()
    result = egress.stun_exchange(sock, "x", 3478, timeout=1.0)
    assert result["ip"] == "198.51.100.7" and result["port"] == 40000
    assert sock.calls == 3


def test_nat_mapping_ignores_previous_server_late_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-6：上一台服务器超时后的迟到回包不能被下一台误收。"""
    addrs = {"a": ("10.0.0.1", 3478), "b": ("10.0.0.2", 3478)}

    class LateReplySock:
        def __init__(self) -> None:
            self.sends = 0
            self.plan: list = []
            self.first: tuple[bytes, tuple[str, int]] = (b"", ("", 0))

        def settimeout(self, value):  # noqa: ANN001
            pass

        def close(self) -> None:
            pass

        def sendto(self, data, addr):  # noqa: ANN001
            self.sends += 1
            current = (data[8:20], addr)
            if self.sends == 1:
                self.first = current
                self.plan = ["timeout"]
            else:
                self.plan = [("stale", self.first), ("good", current)]

        def recvfrom(self, size):  # noqa: ANN001
            step = self.plan.pop(0)
            if step == "timeout":
                raise socket.timeout()
            _, (txid, addr) = step
            return _response(txid, "198.51.100.7", 40000), tuple(addr)

    monkeypatch.setattr(
        egress, "_resolve", lambda host, port: (socket.AF_INET, addrs[host])
    )
    monkeypatch.setattr(egress.socket, "socket", lambda *a, **k: LateReplySock())
    result = egress.nat_mapping([("a", 3478), ("b", 3478)], timeout=0.3)
    assert [item["server"] for item in result["mapped"]] == ["b:3478"]
    assert result["behavior"] == "single-server-only"
    assert len(result["errors"]) == 1 and "超时" in result["errors"][0]


# ---------- review5 G3_monitor：HTTP 段超时纳入 timeout 预算 ----------


def test_status_http_timeout_follows_timeout(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-7：status(timeout=0.5) 的 HTTP 预算也应是 0.5 秒。"""
    seen: dict[str, float] = {}
    monkeypatch.setattr(egress, "_local_ipv4", lambda: "10.0.0.9")
    monkeypatch.setattr(
        egress,
        "nat_mapping",
        lambda *a, **k: {"behavior": "blocked", "mapped": [], "errors": []},
    )

    def fake_http(timeout: float = 5.0) -> dict[str, str]:
        seen["http"] = timeout
        return {"ip": "203.0.113.1", "source": "cf"}

    monkeypatch.setattr(egress, "public_ip_http", fake_http)
    egress.status(timeout=0.5)
    assert seen["http"] == 0.5
    egress.status(timeout=0.5, http_timeout=2.5)
    assert seen["http"] == 2.5


def test_public_ip_http_budget_is_shared_across_urls(
    monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-7：3 个 URL 共用总预算，不再各给一整份 5 秒。"""
    clock = {"now": 100.0}
    monkeypatch.setattr(egress.time, "monotonic", lambda: clock["now"])
    seen: list[float] = []

    def fake_get(url: str, timeout: float = 5.0) -> str:
        seen.append(timeout)
        clock["now"] += 0.25
        raise egress.EgressError("down")

    monkeypatch.setattr(egress, "_http_get", fake_get)
    with pytest.raises(egress.EgressError):
        egress.public_ip_http(timeout=0.6)
    assert seen == pytest.approx([0.6, 0.35, 0.1])

    # 预算在第一个 URL 就耗尽时不再尝试后续 URL。
    seen.clear()
    clock["now"] = 100.0

    def fast_fail(url: str, timeout: float = 5.0) -> str:
        seen.append(timeout)
        clock["now"] += 1.0
        raise egress.EgressError("down")

    monkeypatch.setattr(egress, "_http_get", fast_fail)
    with pytest.raises(egress.EgressError):
        egress.public_ip_http(timeout=0.6)
    assert len(seen) == 1


# ---------- review12：代理 TUN 下的出口体检语义 ----------


def test_status_under_tun_reports_physical_ip_and_flags_proxy_nat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_local_ipv4", lambda: "198.18.0.1")
    monkeypatch.setattr(egress, "_physical_local_ipv4", lambda: "10.128.228.108")
    monkeypatch.setattr(
        egress, "nat_mapping",
        lambda *a, **k: {
            "behavior": "endpoint-independent",
            "mapped": [{"server": "s", "ip": "203.0.113.1", "port": 1, "latency_ms": 1.0}],
            "errors": [],
        },
    )
    monkeypatch.setattr(egress, "public_ip_http", lambda timeout=5.0: {"ip": "203.0.113.1", "source": "cf"})
    report = egress.status()
    assert report["local_ipv4"] == "10.128.228.108"
    assert report["tun"] is True and report["tun_local_ipv4"] == "198.18.0.1"
    assert "代理 TUN" in report["note"] and "代理出口" in report["note"]
    assert report["ok"] is True


def test_status_under_tun_without_physical_keeps_tun_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_local_ipv4", lambda: "198.18.0.1")
    monkeypatch.setattr(egress, "_physical_local_ipv4", lambda: "")
    monkeypatch.setattr(
        egress, "nat_mapping", lambda *a, **k: {"behavior": "blocked", "mapped": [], "errors": ["x"]}
    )
    monkeypatch.setattr(
        egress, "public_ip_http", lambda timeout=5.0: (_ for _ in ()).throw(egress.EgressError("down"))
    )
    report = egress.status()
    assert report["tun"] is True and report["local_ipv4"] == "198.18.0.1"
    assert report["ok"] is False


def test_status_without_tun_has_no_tun_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(egress, "_local_ipv4", lambda: "10.0.0.9")
    monkeypatch.setattr(
        egress, "nat_mapping", lambda *a, **k: {"behavior": "blocked", "mapped": [], "errors": ["x"]}
    )
    monkeypatch.setattr(egress, "public_ip_http", lambda timeout=5.0: {"ip": "203.0.113.1", "source": "cf"})
    report = egress.status()
    assert "tun" not in report and "tun_local_ipv4" not in report


def test_cli_egress_under_tun_prints_flag(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import cli

    monkeypatch.setattr(
        egress,
        "status",
        lambda **kwargs: {
            "ok": True, "local_ipv4": "10.128.228.108", "tun": True, "tun_local_ipv4": "198.18.0.1",
            "public_ip": "203.0.113.1", "public_source": "cf",
            "stun": {"behavior": "endpoint-independent", "mapped": [], "errors": []},
            "note": "ok；代理出口",
        },
    )
    rc = cli.main(["egress"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "代理 TUN: 是（198.18.0.1）" in out and "本地 IPv4: 10.128.228.108" in out
