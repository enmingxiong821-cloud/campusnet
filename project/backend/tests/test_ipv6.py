"""IPv6 体检（ipv6.py）与 `ipv6` 命令测试：假 socket / 假 PowerShell 输出，不依赖本机 IPv6。"""

from __future__ import annotations

import json
import socket

import pytest
from campusnet import cli, ipv6
from campusnet.storage import Store


class _Sock:
    def __init__(self, local=("2001:db8::5", 1234), fail=None) -> None:
        self.local = local
        self.fail = fail
        self.timeout = None
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def connect(self, addr) -> None:  # noqa: ANN001
        if self.fail is not None:
            raise self.fail

    def getsockname(self):  # noqa: ANN201
        return self.local

    def close(self) -> None:
        self.closed = True


def test_is_usable_ipv6_filters_special_ranges() -> None:
    assert ipv6.is_usable_ipv6("2408:8207:1234::1") is True
    assert ipv6.is_usable_ipv6("fe80::1%12") is False
    assert ipv6.is_usable_ipv6("::1") is False
    assert ipv6.is_usable_ipv6("ff02::1") is False
    assert ipv6.is_usable_ipv6("::") is False
    assert ipv6.is_usable_ipv6("::ffff:192.168.1.1") is False
    assert ipv6.is_usable_ipv6("not-an-address") is False
    assert ipv6.is_usable_ipv6("") is False


def test_parse_addresses_keeps_only_usable() -> None:
    out = "\n".join(
        [
            "以太网|2408:8207:1234::1|Dhcp",
            "以太网|fe80::1234:5678%12|WellKnown",
            "Loopback|::1|WellKnown",
            "WLAN|2409:8a00::2|RouterAdvertisement",
            "乱码行没有竖线",
            "坏|not-ip|Dhcp",
            "短|1.2.3.4",
        ]
    )
    rows = ipv6.parse_addresses(out)
    assert rows == [
        {"interface": "以太网", "address": "2408:8207:1234::1", "origin": "Dhcp"},
        {"interface": "WLAN", "address": "2409:8a00::2", "origin": "RouterAdvertisement"},
    ]
    assert ipv6.parse_addresses("") == []


def test_local_ipv6_addresses_windows_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ipv6.os, "name", "posix")
    monkeypatch.setattr(
        ipv6, "_run", lambda args, timeout=ipv6.PS_TIMEOUT: (False, "")
    )
    assert ipv6.local_ipv6_addresses() == []

    monkeypatch.setattr(ipv6.os, "name", "nt")
    monkeypatch.setattr(ipv6, "_powershell_exe", lambda: "powershell")
    seen: dict = {}

    def fake_run(args, timeout=ipv6.PS_TIMEOUT):  # noqa: ANN001, ANN201
        seen["args"] = args
        return True, "以太网|2408:8207:1234::1|Dhcp"

    monkeypatch.setattr(ipv6, "_run", fake_run)
    rows = ipv6.local_ipv6_addresses()
    assert rows == [{"interface": "以太网", "address": "2408:8207:1234::1", "origin": "Dhcp"}]
    assert seen["args"][0] == "powershell" and "Get-NetIPAddress" in seen["args"][-1]

    monkeypatch.setattr(ipv6, "_run", lambda args, timeout=ipv6.PS_TIMEOUT: (False, "拒绝访问"))
    assert ipv6.local_ipv6_addresses() == []


def test_powershell_exe_delegates_to_bootstart(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-8：ipv6 不再自己 which，统一走 bootstart 的回退探测。"""
    from campusnet import bootstart as boot_mod

    monkeypatch.setattr(
        boot_mod.shutil, "which", lambda name: "/usr/bin/pwsh" if name == "pwsh" else None
    )
    assert ipv6._powershell_exe() == "/usr/bin/pwsh"
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: None)
    assert ipv6._powershell_exe() == "powershell"


def test_run_injects_psmodulepath_only_for_powershell(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-8：PowerShell 子进程要补回自带模块目录，ip/ifconfig 不动 env。"""
    from types import SimpleNamespace

    seen: dict = {}

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen["args"] = args
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=b"ok", stderr=b"")

    monkeypatch.setattr(ipv6.subprocess, "run", fake_run)

    ok, _ = ipv6._run(["powershell", "-NoProfile", "-Command", "Get-NetIPAddress"])
    assert ok is True
    assert "powershell\\v1.0\\modules" in seen["kwargs"]["env"]["PSModulePath"].lower()

    ok, _ = ipv6._run(["/usr/bin/pwsh", "-NoProfile", "-Command", "x"])
    assert ok is True and "env" in seen["kwargs"]

    ok, _ = ipv6._run(["ip", "-o", "-6", "addr", "show"])
    assert ok is True and "env" not in seen["kwargs"]


def test_local_ipv6_addresses_posix_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ipv6.os, "name", "posix")

    def fake_ip(args, timeout=ipv6.PS_TIMEOUT):  # noqa: ANN001
        if args[:2] == ["ip", "-o"]:
            return True, (
                "2: eth0    inet6 2408:8207::1/64 scope global\n"
                "3: wlan0   inet6 fe80::1/64 scope link\n"
            )
        return False, ""

    monkeypatch.setattr(ipv6, "_run", fake_ip)
    assert ipv6.local_ipv6_addresses() == [
        {"interface": "eth0", "address": "2408:8207::1", "origin": "ip"}
    ]

    def fake_ifconfig(args, timeout=ipv6.PS_TIMEOUT):  # noqa: ANN001
        if args and args[0] == "ip":
            return False, ""
        return True, (
            "eth0: flags=4163<UP,BROADCAST,RUNNING>\n"
            "    inet6 2408:8207::2  prefixlen 64  scopeid 0x0<global>\n"
            "    inet6 fe80::2  prefixlen 64  scopeid 0x20<link>\n"
        )

    monkeypatch.setattr(ipv6, "_run", fake_ifconfig)
    assert ipv6.local_ipv6_addresses() == [
        {"interface": "eth0", "address": "2408:8207::2", "origin": "ifconfig"}
    ]


def test_exit_ipv6_success_and_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    sock = _Sock(local=("2408:8207:1234::9", 5353))
    monkeypatch.setattr(ipv6.socket, "socket", lambda *a: sock)
    assert ipv6.exit_ipv6() == "2408:8207:1234::9"
    assert sock.closed is True and sock.timeout == 0.5

    bad = _Sock(fail=OSError("network unreachable"))
    monkeypatch.setattr(ipv6.socket, "socket", lambda *a: bad)
    assert ipv6.exit_ipv6() == ""
    assert bad.closed is True

    def no_v6(*a):  # noqa: ANN002, ANN202
        raise OSError("Address family not supported")

    monkeypatch.setattr(ipv6.socket, "socket", no_v6)
    assert ipv6.exit_ipv6() == ""


def test_tcp_probe_success_and_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    sock = _Sock()
    monkeypatch.setattr(ipv6.socket, "socket", lambda *a: sock)
    ms = ipv6.tcp_probe("2606:4700:4700::1111", 443, timeout=1.0)
    assert ms is not None and ms >= 0 and sock.closed is True and sock.timeout == 1.0

    bad = _Sock(fail=TimeoutError("timed out"))
    monkeypatch.setattr(ipv6.socket, "socket", lambda *a: bad)
    assert ipv6.tcp_probe("2606:4700:4700::1111") is None
    assert bad.closed is True

    def no_v6(*a):  # noqa: ANN002, ANN202
        raise OSError("Address family not supported")

    monkeypatch.setattr(ipv6.socket, "socket", no_v6)
    assert ipv6.tcp_probe("2606:4700:4700::1111") is None


def test_status_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ipv6, "local_ipv6_addresses",
        lambda: [{"interface": "以太网", "address": "2408:8207:1234::1", "origin": "Dhcp"}],
    )
    monkeypatch.setattr(ipv6, "exit_ipv6", lambda: "2408:8207:1234::1")
    latency = {"2606:4700:4700::1111": 12.5, "2001:4860:4860::8888": None}

    def fake_probe(host, port=443, timeout=ipv6.PROBE_TIMEOUT):  # noqa: ANN001, ANN201
        return latency.get(host)

    monkeypatch.setattr(ipv6, "tcp_probe", fake_probe)
    report = ipv6.status(targets=(("Cloudflare", "2606:4700:4700::1111", 443), ("Google", "2001:4860:4860::8888", 443)))
    assert report["ok"] is True and report["has_route"] is True
    assert report["addresses"][0]["address"] == "2408:8207:1234::1"
    assert [p["ok"] for p in report["probes"]] == [True, False]
    assert report["best"]["name"] == "Cloudflare" and report["best"]["latency_ms"] == 12.5

    latency["2606:4700:4700::1111"] = None
    empty = ipv6.status(targets=(("Cloudflare", "2606:4700:4700::1111", 443),))
    assert empty["ok"] is False and empty["best"] is None


def test_cli_ipv6_text_json_and_exit_code(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    report = {
        "ok": True,
        "addresses": [{"interface": "以太网", "address": "2408:8207:1234::1", "origin": "Dhcp"}],
        "exit_ip": "2408:8207:1234::1",
        "has_route": True,
        "probes": [
            {"name": "Cloudflare", "host": "2606:4700:4700::1111", "port": 443, "latency_ms": 12.5, "ok": True},
            {"name": "Google", "host": "2001:4860:4860::8888", "port": 443, "latency_ms": None, "ok": False},
        ],
        "best": {"name": "Cloudflare", "latency_ms": 12.5},
    }
    monkeypatch.setattr(ipv6, "status", lambda: report)
    rc = cli.main(["ipv6"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "以太网: 2408:8207:1234::1（Dhcp）" in out
    assert "12.5 ms" in out and "不通" in out

    rc = cli.main(["ipv6", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0 and data["exit_ip"] == "2408:8207:1234::1"

    monkeypatch.setattr(ipv6, "status", lambda: {"ok": False, "addresses": [], "exit_ip": "", "probes": []})
    rc = cli.main(["ipv6"])
    out = capsys.readouterr().out
    assert rc == 1 and "没有（未拿到全局 IPv6 地址）" in out and "无（没有 IPv6 默认路由）" in out


def test_cli_ipv6_speed_records_history(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import speedup as speedup_mod

    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "ipv6.db"))
    monkeypatch.setattr(ipv6, "status", lambda: {"ok": True, "addresses": [], "exit_ip": "2408::1", "probes": []})
    seen: dict = {}

    def fake_v6(streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.update(streams=streams, seconds=seconds)
        return {"ok": True, "mbps": 300.0, "bytes": 10, "seconds": 2.0, "streams": streams,
                "url": "https://[2606:4700::1]/x", "urls": ["https://[2606:4700::1]/x"], "errors": [], "ipv6": True}

    monkeypatch.setattr(speedup_mod, "speedtest_ipv6", fake_v6)
    rc = cli.main(["ipv6", "--speed", "--streams", "4", "--seconds", "2"])
    out = capsys.readouterr().out
    assert rc == 0 and "IPv6 下行吞吐 300.0 Mbps" in out and seen == {"streams": 4, "seconds": 2.0}
    rows = Store(tmp_path / "ipv6.db").list_speed_tests()
    assert len(rows) == 1 and rows[0]["kind"] == "ipv6" and rows[0]["mbps"] == 300.0

    monkeypatch.setattr(
        speedup_mod, "speedtest_ipv6",
        lambda streams=4, seconds=6.0: {"ok": False, "errors": ["gaierror: no IPv6"], "mbps": 0.0, "ipv6": True},
    )
    rc = cli.main(["ipv6", "--speed"])
    out = capsys.readouterr().out
    assert rc == 0 and "IPv6 测速失败: gaierror: no IPv6" in out


def test_socket_family_constant_used(monkeypatch: pytest.MonkeyPatch) -> None:
    """tcp_probe / exit_ipv6 必须用 AF_INET6 建 socket，而不是默认 AF_INET。"""
    seen: list[tuple] = []

    def fake_socket(family=socket.AF_INET, type=socket.SOCK_STREAM, proto=0):  # noqa: ANN001, ANN201
        seen.append((family, type))
        return _Sock()

    monkeypatch.setattr(ipv6.socket, "socket", fake_socket)
    ipv6.exit_ipv6()
    ipv6.tcp_probe("::1")
    assert seen == [(socket.AF_INET6, socket.SOCK_DGRAM), (socket.AF_INET6, socket.SOCK_STREAM)]
