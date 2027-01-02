"""网速体检 / 调优 / 测速单元测试：全部用假命令输出与假注册表，不碰真机。"""

from __future__ import annotations

import socket
import struct
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import speedup as sp

# ---------------------------------------------------------------- 解析工具


def test_kv_and_find_value() -> None:
    text = "项目 : 值\n空的 :\n没有分隔符\n  状态 : 已连接  \n"
    pairs = sp._kv(text)
    assert pairs == [("项目", "值"), ("状态", "已连接")]
    assert sp._find_value(pairs, "状态", "State") == "已连接"
    assert sp._find_value(pairs, "不存在") == ""


def test_looks_enabled_disabled() -> None:
    for value in ("enabled", "已启用", "allowed", "允许", "开启"):
        assert sp._looks_enabled(value), value
    for value in ("disabled", "已禁用", "禁用"):
        assert sp._looks_disabled(value), value
    assert not sp._looks_enabled("disabled")
    assert not sp._looks_disabled("enabled")
    assert not sp._looks_enabled("")
    assert not sp._looks_disabled("default")


@pytest.mark.parametrize(
    "text,expected",
    [
        ("1 Gbps", 1000.0),
        ("100 Mbps", 100.0),
        ("866.7 Mbps", 866.7),
        ("1.2 Gbps", 1200.0),
        ("9600 kbps", 9.6),
        ("weird", None),
        ("", None),
    ],
)
def test_speed_mbps(text: str, expected: float | None) -> None:
    assert sp._speed_mbps(text) == expected


def test_tcp_setting_matches_needles_case_insensitive() -> None:
    tcp = {"接收窗口自动调节级别": "normal", "Receive-Side Scaling State": "enabled"}
    assert sp._tcp_setting(tcp, "接收窗口自动调节", "auto-tun") == "normal"
    assert sp._tcp_setting(tcp, "receive-side scaling", "rss") == "enabled"
    assert sp._tcp_setting(tcp, "ECN") == ""


def test_build_dns_query_format() -> None:
    q = sp.build_dns_query("www.example.com")
    assert len(q) > 12
    assert q[2:4] == b"\x01\x00"  # 标准查询 + 递归期望
    assert q[4:6] == b"\x00\x01"  # QDCOUNT=1
    assert q.endswith(b"\x00" + b"\x00\x01" + b"\x00\x01")
    assert b"\x03www\x07example\x03com\x00" in q
    empty = sp.build_dns_query("")
    assert empty[12:] == b"\x00\x00\x00\x01\x00\x01"


# ---------------------------------------------------------------- Windows 采集（假 _run）


def test_windows_only_helpers_return_empty_on_other_platforms(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    assert sp.is_windows() is False
    assert sp.net_adapters() == []
    assert sp.wifi_status() is None
    assert sp.tcp_global() == {}
    assert sp.wifi_power_ac() is None
    assert sp._reg_get(sp.SYS_PROFILE_KEY, "X") is None
    assert sp._reg_set(sp.SYS_PROFILE_KEY, "X", 1)[0] is False
    assert sp._reg_delete(sp.SYS_PROFILE_KEY, "X")[0] is False
    assert sp.dns_servers() == []


def test_net_adapters_parses_powershell_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    out = "以太网|Realtek PCIe GbE|1 Gbps|802.3\n坏行\nWi-Fi|Intel AX201|866.7 Mbps|Native 802.11\n"
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, out))
    items = sp.net_adapters()
    assert len(items) == 2
    assert items[0]["name"] == "以太网" and items[0]["link_speed"] == "1 Gbps"
    assert items[1]["media"] == "Native 802.11"

    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (1, "err"))
    assert sp.net_adapters() == []


def test_wifi_status_connected_and_disconnected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    connected = (
        "    状态                  : 已连接\n"
        "    SSID                  : CampusWiFi\n"
        "    信号                  : 72%\n"
        "    接收速率              : 866.7 Mbps\n"
        "    传输速率              : 433.3 Mbps\n"
    )
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, connected))
    st = sp.wifi_status()
    assert st == {"ssid": "CampusWiFi", "signal_pct": 72, "rx_mbps": 866.7, "tx_mbps": 433.3}

    disconnected = "    状态                  : 已断开连接\n"
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, disconnected))
    assert sp.wifi_status() is None

    english = (
        "    State                  : connected\n"
        "    SSID                   : Dorm\n"
        "    Signal                 : 40%\n"
        "    Receive rate (Mbps)    : 150\n"
        "    Transmit rate (Mbps)   : 72.2\n"
    )
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, english))
    # "Receive rate (Mbps) : 150" → _speed_mbps 认不出纯数字，rx 为 None 但信号/SSID 正常解析
    st2 = sp.wifi_status()
    assert st2 is not None and st2["ssid"] == "Dorm" and st2["signal_pct"] == 40

    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (1, ""))
    assert sp.wifi_status() is None


def test_tcp_global_parses_kv(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    out = (
        "接收窗口自动调节级别                 : normal\n"
        "接收方缩放状态                       : enabled\n"
        "ECN 功能                             : disabled\n"
    )
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, out))
    tcp = sp.tcp_global()
    assert tcp["接收窗口自动调节级别"] == "normal"
    assert tcp["ECN 功能"] == "disabled"

    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (1, ""))
    assert sp.tcp_global() == {}


def test_wifi_power_ac_parses_hex_and_decimal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    hex_out = "    当前交流电源设置索引: 0x00000000\n"
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, hex_out))
    assert sp.wifi_power_ac() == 0

    dec_out = "    Current AC Power Setting Index: 3\n"
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, dec_out))
    assert sp.wifi_power_ac() == 3

    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, "nothing here"))
    assert sp.wifi_power_ac() is None

    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (1, ""))
    assert sp.wifi_power_ac() is None


def test_dns_servers_parses_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    out = "以太网|10.0.0.2,223.5.5.5\nWLAN|10.0.0.2, 10.0.0.3\nno pipe line\n"
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, out))
    rows = sp.dns_servers()
    assert rows == [
        {"interface": "以太网", "servers": ["10.0.0.2", "223.5.5.5"]},
        {"interface": "WLAN", "servers": ["10.0.0.2", "10.0.0.3"]},
    ]
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (1, ""))
    assert sp.dns_servers() == []


# ---------------------------------------------------------------- 注册表（假 winreg）


class _FakeKey:
    def __init__(self, store: dict) -> None:
        self.store = store

    def __enter__(self):  # noqa: ANN204
        return self

    def __exit__(self, *a):  # noqa: ANN002, ANN204
        return False


def _install_fake_winreg(monkeypatch: pytest.MonkeyPatch, store: dict | None = None):
    store = {} if store is None else store

    def query(key, name):  # noqa: ANN001, ANN201
        if name not in key.store:
            raise FileNotFoundError(name)
        return key.store[name], 4

    def delete(key, name):  # noqa: ANN001, ANN201
        if name not in key.store:
            raise FileNotFoundError(name)
        del key.store[name]

    fake = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE=object(),
        KEY_SET_VALUE=2,
        REG_DWORD=4,
        OpenKey=lambda root, path, *a: _FakeKey(store.setdefault(path, {})),
        CreateKeyEx=lambda root, path, *a: _FakeKey(store.setdefault(path, {})),
        QueryValueEx=query,
        SetValueEx=lambda key, name, _reserved, _typ, value: key.store.__setitem__(name, value),
        DeleteValue=delete,
    )
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    return store


def test_registry_get_set_delete_roundtrip(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_winreg(monkeypatch)
    assert sp._reg_get(sp.SYS_PROFILE_KEY, "X") is None
    ok, detail = sp._reg_set(sp.SYS_PROFILE_KEY, "X", 0xFFFFFFFF)
    assert ok and "X=" in detail
    assert sp._reg_get(sp.SYS_PROFILE_KEY, "X") == 0xFFFFFFFF
    ok, detail = sp._reg_delete(sp.SYS_PROFILE_KEY, "X")
    assert ok
    ok, detail = sp._reg_delete(sp.SYS_PROFILE_KEY, "X")
    assert ok and "本来就不存在" in detail


def test_registry_errors_are_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_fake_winreg(monkeypatch)

    def bad_open(*a, **k):  # noqa: ANN002, ANN003
        raise PermissionError("denied")

    sys.modules["winreg"].OpenKey = bad_open
    sys.modules["winreg"].CreateKeyEx = bad_open
    assert sp._reg_get(sp.SYS_PROFILE_KEY, "X") is None
    ok, detail = sp._reg_set(sp.SYS_PROFILE_KEY, "X", 1)
    assert ok is False and "PermissionError" in detail


# ---------------------------------------------------------------- DNS 探测与排序


def test_dns_latency_ok_short_and_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Sock:
        def __init__(self, reply: bytes, fail: bool = False) -> None:
            self.reply = reply
            self.fail = fail
            self.closed = False

        def settimeout(self, t):  # noqa: ANN001, ANN201
            pass

        def sendto(self, data, addr):  # noqa: ANN001, ANN201
            self.addr = addr

        def recvfrom(self, n):  # noqa: ANN001, ANN201
            if self.fail:
                raise OSError("timeout")
            return self.reply, ("1.1.1.1", 53)

        def close(self):  # noqa: ANN201
            self.closed = True

    holder: dict = {}

    def factory(*a, **k):  # noqa: ANN002, ANN003
        holder["sock"] = _Sock(holder["reply"])
        return holder["sock"]

    monkeypatch.setattr(sp.socket, "socket", factory)
    holder["reply"] = b"\x00" * 12
    assert sp.dns_latency("223.5.5.5") is not None

    holder["reply"] = b"\x00" * 4
    assert sp.dns_latency("223.5.5.5") is None

    holder["reply"] = b""
    holder["fail"] = True
    assert sp.dns_latency("223.5.5.5") is None
    assert sp.dns_latency("") is None


def test_rank_dns_sorts_none_last(monkeypatch: pytest.MonkeyPatch) -> None:
    table = {"a": 30.0, "b": None, "c": 5.0}
    monkeypatch.setattr(sp, "dns_latency", lambda server, **k: table[server])
    ranked = sp.rank_dns(["a", "b", "c"])
    assert [r["server"] for r in ranked] == ["c", "a", "b"]
    assert ranked[-1]["latency_ms"] is None


# ---------------------------------------------------------------- 体检


def test_diagnose_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    items = sp.diagnose()
    assert len(items) == 1
    assert items[0].key == "platform" and items[0].status == "unknown"


def test_diagnose_windows_reports_statuses(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "net_adapters", lambda: [
        {"name": "以太网", "description": "Realtek PCIe GbE", "link_speed": "1 Gbps", "media": "802.3"},
        {"name": "Wi-Fi", "description": "Intel AX201", "link_speed": "300 Mbps", "media": "Native 802.11"},
        {"name": "Npcap", "description": "Npcap Loopback Adapter", "link_speed": "10 Gbps", "media": "802.3"},
    ])
    monkeypatch.setattr(sp, "wifi_status", lambda: {
        "ssid": "Campus", "signal_pct": 80, "rx_mbps": 866.7, "tx_mbps": 433.3
    })
    monkeypatch.setattr(sp, "tcp_global", lambda: {
        "接收窗口自动调节级别": "normal",
        "接收方缩放状态": "enabled",
        "ECN 功能": "disabled",
        "TCP 启发式": "disabled",
        "RFC 1323 时间戳": "allowed",
    })
    reg = {"NetworkThrottlingIndex": 0xFFFFFFFF, "SystemResponsiveness": 10, "NonBestEffortLimit": None}
    monkeypatch.setattr(sp, "_reg_get", lambda path, name: reg[name])
    monkeypatch.setattr(sp, "wifi_power_ac", lambda: 0)
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["1.1.1.1"]}])
    monkeypatch.setattr(sp, "rank_dns", lambda: [{"server": "223.5.5.5", "latency_ms": 5.0}])
    monkeypatch.setattr(sp, "dns_latency", lambda server, **k: 8.0)

    by_key = {item.key: item for item in sp.diagnose()}
    # Npcap Loopback 被过滤，只剩以太网与 Wi-Fi 两条 link
    links = [item for item in sp.diagnose() if item.key == "link"]
    assert len(links) == 2
    assert any(i.status == "ok" and "1000 Mbps" in i.value for i in links)
    assert any(i.status == "warn" and "无线" in i.name for i in links)
    assert by_key["wifi"].status == "ok"
    assert by_key["tcp_autotuning"].status == "ok"
    assert by_key["tcp_rss"].status == "ok"
    assert by_key["tcp_ecn"].status == "warn"
    assert by_key["tcp_heuristics"].status == "ok"
    assert by_key["tcp_timestamps"].status == "ok"
    assert by_key["throttling"].status == "ok"
    assert by_key["responsiveness"].status == "ok"
    assert by_key["psched"].status == "warn"
    assert by_key["wifi_power"].status == "ok"
    assert by_key["dns"].status == "ok"


def test_diagnose_windows_degraded_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "net_adapters", lambda: [])
    monkeypatch.setattr(sp, "wifi_status", lambda: None)
    monkeypatch.setattr(sp, "tcp_global", lambda: {
        "接收窗口自动调节级别": "disabled",
        "接收方缩放状态": "disabled",
        "ECN 功能": "disabled",
        "TCP 启发式": "enabled",
        "RFC 1323 时间戳": "disabled",
    })
    reg = {"NetworkThrottlingIndex": 10, "SystemResponsiveness": 20, "NonBestEffortLimit": 80}
    monkeypatch.setattr(sp, "_reg_get", lambda path, name: reg[name])
    monkeypatch.setattr(sp, "wifi_power_ac", lambda: 2)
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    monkeypatch.setattr(sp, "rank_dns", lambda: [{"server": "223.5.5.5", "latency_ms": None}])
    monkeypatch.setattr(sp, "dns_latency", lambda server, **k: None)

    by_key = {item.key: item for item in sp.diagnose()}
    assert by_key["link"].status == "warn"
    assert by_key["wifi"].status == "skip"
    for key in ("tcp_autotuning", "tcp_rss", "tcp_ecn", "tcp_heuristics", "tcp_timestamps",
                "throttling", "responsiveness", "psched", "wifi_power"):
        assert by_key[key].status == "warn", key
        assert by_key[key].fixable is True
    assert by_key["dns"].status == "unknown"


def test_diagnose_unknown_link_speed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "net_adapters", lambda: [
        {"name": "X", "description": "Unknown NIC", "link_speed": "?", "media": "802.3"}
    ])
    monkeypatch.setattr(sp, "wifi_status", lambda: None)
    monkeypatch.setattr(sp, "tcp_global", lambda: {})
    monkeypatch.setattr(sp, "_reg_get", lambda path, name: 0xFFFFFFFF if name == "NetworkThrottlingIndex" else 0)
    monkeypatch.setattr(sp, "wifi_power_ac", lambda: None)
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["210.0.0.1"]}])
    monkeypatch.setattr(sp, "rank_dns", lambda: [{"server": "223.5.5.5", "latency_ms": 3.0}])
    monkeypatch.setattr(sp, "dns_latency", lambda server, **k: 5.0)
    by_key = {item.key: item for item in sp.diagnose()}
    assert by_key["link"].status == "unknown"
    assert "tcp_autotuning" not in by_key and "wifi_power" not in by_key
    assert by_key["dns"].status == "ok"


# ---------------------------------------------------------------- 调优与恢复


def test_apply_fixes_dry_run_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    called: list = []
    monkeypatch.setattr(sp, "_run", lambda *a, **k: called.append(a) or (0, ""))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: called.append(a) or (True, ""))
    results = sp.apply_fixes(dry_run=True)
    assert called == []
    assert results and all(r.ok for r in results)
    keys = {r.key for r in results}
    assert {"tcp_autotuning", "tcp_rss", "tcp_ecn", "tcp_timestamps", "tcp_heuristics",
            "throttling", "responsiveness", "psched", "wifi_power"} <= keys
    assert "dns" not in keys


def test_apply_fixes_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    results = sp.apply_fixes()
    assert len(results) == 1 and results[0].ok is False and results[0].key == "platform"


def test_apply_fixes_runs_commands_and_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    commands: list[list[str]] = []
    reg_sets: list[tuple] = []

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN201
        commands.append(args)
        if "show" in args:
            # 审查 P2-57：改 DNS 前会读原配置；这里是自动获取，可正常覆盖。
            return (0, "通过 DHCP 配置的 DNS 服务器: 10.0.0.2")
        return (0, "ok")

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_set", lambda path, name, value: reg_sets.append((path, name, value)) or (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [
        {"interface": "vEthernet (WSL)", "servers": ["172.1.1.1"]},
        {"interface": "以太网", "servers": ["10.0.0.2"]},
    ])
    results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5", "119.29.29.29"])
    assert all(r.ok for r in results)
    assert ("网络节流" in "".join(r.name for r in results))
    assert (sp.SYS_PROFILE_KEY, "NetworkThrottlingIndex", sp.NET_THROTTLING_OFF) in reg_sets
    assert (sp.SYS_PROFILE_KEY, "SystemResponsiveness", 0) in reg_sets
    assert (sp.PSCHED_KEY, "NonBestEffortLimit", 0) in reg_sets
    dns_cmds = [c for c in commands if "dnsservers" in c and "show" not in c]
    assert dns_cmds[0] == [
        "netsh", "interface", "ipv4", "set", "dnsservers", "name=以太网", "static",
        "223.5.5.5", "primary",
    ]
    assert dns_cmds[1][:6] == ["netsh", "interface", "ipv4", "add", "dnsservers", "name=以太网"]
    assert dns_cmds[1][-1] == "index=2"


def test_apply_fixes_dns_without_alias_or_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "_run", lambda *a, **k: (0, ""))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    monkeypatch.setattr(sp, "rank_dns", lambda: [{"server": "223.5.5.5", "latency_ms": None}])
    results = sp.apply_fixes(include_dns=True)
    dns_results = [r for r in results if r.key == "dns"]
    assert len(dns_results) == 1 and dns_results[0].ok is False


def test_apply_fixes_dns_falls_back_to_first_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    cmds: list[list[str]] = []

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN201
        cmds.append(args)
        if "show" in args:
            return (0, "DNS servers configured through DHCP: 127.0.0.1")
        return (0, "")

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "Loopback Pseudo-Interface 1", "servers": ["127.0.0.1"]}])
    results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    dns_results = [r for r in results if r.key == "dns"]
    assert dns_results and all(r.ok for r in dns_results)
    assert any("Loopback" in " ".join(c) for c in cmds)


def test_apply_fixes_reports_command_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (1, "需要管理员权限"))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (False, "拒绝访问"))
    results = sp.apply_fixes()
    assert all(r.ok is False for r in results)
    assert any("需要管理员权限" in r.detail for r in results)


def test_restore_defaults_dry_run_and_real(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    called: list = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: called.append(args) or (0, ""))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: called.append(a) or (True, ""))
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["1.1.1.1"]}])

    dry = sp.restore_defaults(dry_run=True)
    assert called == [] and all(r.ok for r in dry)
    assert any(r.key == "throttling" for r in dry)

    real = sp.restore_defaults()
    assert all(r.ok for r in real)
    cmds = [c for c in called if isinstance(c, list) and c]
    assert any(c[-1] == "rss=default" for c in cmds)
    # 审查 P2-57 复核补充：没记录 tune_dns_interface 时不再把静态 DNS 重置成 DHCP
    assert not any(c[:3] == ["netsh", "interface", "ipv4"] for c in cmds)
    assert any(r.key == "dns" and "跳过" in r.detail for r in real)
    assert any(c[-1] == "1" for c in cmds if c[:1] == ["powercfg"])


def test_restore_defaults_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    results = sp.restore_defaults()
    assert len(results) == 1 and results[0].ok is False


# ---------------------------------------------------------------- 测速


@pytest.fixture()
def fast_speedtest_clock(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN001, ANN201
    """把测速的计时等待换成「等 worker 线程读完/写入」。

    源码把 seconds 下限钳在 1.0（max(1.0, ...)），传 0.05 也还是睡满 1 秒；
    匹配的下载/上传字节数在回环内早就读完，等整秒纯属白等。但固定只睡 0.2s
    在慢的 Windows CI 上不够——线程还没连上/没读完就被 stop 了，测速结果
    ok=False（v2.17.0 review4 修复后 CI Windows 3.12 实测 4 条 speedtest 用例红）。
    审查 tests-quality-6：旧实现 monkeypatch 全进程 time.sleep 并用
    sys._getframe(1) 读生产函数的局部变量名 threads/counts；改名后静默退回
    0.2s 固定 sleep 且无红灯。现在改为 monkeypatch speedup 的显式注入点
    `_wait_speedtest_seconds(seconds, threads, counts)`，并在用例结束时自检
    fast 分支确实命中（未命中直接 fail）。
    """
    real_sleep = time.sleep
    hits = {"download": 0, "upload": 0}

    def fast_wait(
        seconds: float,
        threads: list,
        counts: list | None = None,
    ) -> None:
        if counts is None:
            hits["download"] += 1
            # 下载：worker 读完测试响应体（256KB）就自行退出，等它们跑完。
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and any(t.is_alive() for t in threads):
                real_sleep(0.01)
            return
        hits["upload"] += 1
        # 上传：worker 不收到 stop 不会退出，等到有字节入账就够；
        # 全部 worker 已失败退出（如 _upload_connection 抛错）则立刻返回。
        deadline = time.monotonic() + 5.0
        while (
            time.monotonic() < deadline
            and sum(counts) <= 0
            and (not threads or any(t.is_alive() for t in threads))
        ):
            real_sleep(0.01)

    monkeypatch.setattr(sp, "_wait_speedtest_seconds", fast_wait)
    yield hits
    if hits["download"] + hits["upload"] == 0:
        pytest.fail(
            "fast_speedtest_clock 没有命中 speedup._wait_speedtest_seconds："
            "测速等待入口可能被改名/绕过，这个 fixture 已失效（审查 tests-quality-6）"
        )


def test_speedtest_timing_uses_injectable_wait_helper(
    monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 tests-quality-6：下载/上传的计时等待都走 _wait_speedtest_seconds，可注入。"""
    seen: list[tuple[float, int, bool]] = []

    def fake_wait(seconds: float, threads: list, counts: list | None = None) -> None:
        seen.append((seconds, len(threads), counts is not None))

    class _FailingOpener:
        def open(self, target, timeout=15.0):  # noqa: ANN001, ANN201
            raise OSError("stub refused")

    monkeypatch.setattr(sp, "_wait_speedtest_seconds", fake_wait)
    monkeypatch.setattr(sp, "_opener", lambda *a, **k: _FailingOpener())
    down = sp._speedtest_targets(["http://127.0.0.1:1/x"], streams=2, seconds=1.0, timeout=1.0)
    assert down["ok"] is False
    assert seen == [(1.0, 2, False)]

    seen.clear()
    monkeypatch.setattr(sp, "_upload_stream", lambda *a, **k: None)
    up = sp.speedtest_upload(urls=["http://127.0.0.1:1/__up"], streams=3, seconds=1.0)
    assert up["ok"] is False and up["upload"] is True
    assert seen == [(1.0, 3, True)]


class _DownloadHandler(BaseHTTPRequestHandler):
    body = b"x" * (256 * 1024)

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):  # noqa: ANN002, ANN002
        return


@pytest.fixture()
def download_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _DownloadHandler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/file"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_speedtest_downloads_and_computes_mbps(download_server: str, fast_speedtest_clock) -> None:  # noqa: ANN001
    result = sp.speedtest(url=download_server, streams=2, seconds=1.0, timeout=3.0)
    assert result["ok"] is True
    assert result["streams"] == 2
    assert result["bytes"] >= 2 * 256 * 1024
    assert result["mbps"] > 0
    assert result["url"] == download_server
    assert result["errors"] == []


def test_speedtest_rejects_bad_scheme_and_clamps_streams(download_server: str, monkeypatch: pytest.MonkeyPatch, fast_speedtest_clock) -> None:  # noqa: ANN001
    bad = sp.speedtest(url="ftp://example.com/file")
    assert bad["ok"] is False and "http" in bad["error"]

    class _FailingOpener:
        def open(self, target, timeout=15.0):  # noqa: ANN001, ANN201
            raise OSError("stub refused")

    # 只是验 streams 被夹到 16/1：不真开 16 条回环连接下载，worker 立刻失败即可。
    monkeypatch.setattr(sp, "_opener", lambda *a, **k: _FailingOpener())
    many = sp.speedtest(url=download_server, streams=999, seconds=1.0, timeout=3.0)
    assert many["streams"] == 16
    few = sp.speedtest(url=download_server, streams=0, seconds=1.0, timeout=3.0)
    assert few["streams"] == 1


def test_speedtest_records_worker_errors(monkeypatch: pytest.MonkeyPatch, fast_speedtest_clock) -> None:  # noqa: ANN001
    class _BadOpener:
        def open(self, target, timeout=15.0):  # noqa: ANN001, ANN201
            raise OSError("connection refused")

    monkeypatch.setattr(sp, "_opener", lambda: _BadOpener())
    result = sp.speedtest(url="http://127.0.0.1:1/x", streams=1, seconds=1.0)
    assert result["ok"] is False and result["mbps"] == 0.0
    assert any("connection refused" in e for e in result["errors"])


def test_speedtest_auto_falls_through_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_speedtest(url="", streams=4, seconds=6.0, timeout=15.0):  # noqa: ANN001, ANN201
        calls.append(url)
        if url == "u1":
            return {"ok": False, "mbps": 0.0, "errors": ["403"]}
        return {"ok": True, "mbps": 88.8, "bytes": 1, "seconds": 6.0, "streams": streams, "url": url, "errors": []}

    monkeypatch.setattr(sp, "speedtest", fake_speedtest)
    result = sp.speedtest_auto(urls=["u1", "u2", "u3"], streams=2, seconds=1.0)
    assert result["ok"] is True and result["url"] == "u2"
    assert calls == ["u1", "u2"]
    assert result["tried"] == ["u1", "u2"]

    monkeypatch.setattr(sp, "speedtest", lambda **k: {"ok": False, "mbps": 0.0, "errors": ["x"]})
    failed = sp.speedtest_auto(urls=["a", "b"])
    assert failed["ok"] is False and failed["tried"] == ["a", "b"]

    empty = sp.speedtest_auto(urls=[], streams=1)
    # urls=[] 会回落到内置候选；用假 speedtest 再测一次全失败路径
    assert "tried" in empty


# ---------------------------------------------------------------- 榨干模式（自适应并发）


def test_speedtest_squeeze_stops_when_gain_plateaus(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int] = []

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.append(streams)
        mbps = {4: 20.0, 8: 60.0, 16: 61.0}[streams]
        return {
            "ok": True, "mbps": mbps, "bytes": 1, "seconds": seconds,
            "streams": streams, "url": "u",
        }

    monkeypatch.setattr(sp, "speedtest_auto", fake_auto)
    result = sp.speedtest_squeeze(urls=["u"], seconds=1.0)

    # 8 流相对 4 流 +200%（继续加码）；16 流相对 8 流只 +1.7% < 5% → 停
    assert seen == [4, 8, 16]
    assert result["ok"] is True and result["streams"] == 8
    assert result["squeezed"] is True
    assert [r["streams"] for r in result["ramp"]] == [4, 8, 16]


def test_speedtest_squeeze_stops_early_when_first_round_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[int] = []

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.append(streams)
        return {"ok": False, "mbps": 0.0, "errors": ["403"]}

    monkeypatch.setattr(sp, "speedtest_auto", fake_auto)
    result = sp.speedtest_squeeze(urls=["u"], seconds=1.0)

    assert seen == [4]
    assert result["ok"] is False and result["squeezed"] is True
    assert result["ramp"][0]["ok"] is False


def test_speedtest_squeeze_keeps_best_when_later_round_worse(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[int] = []

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.append(streams)
        mbps = {4: 50.0, 8: 40.0, 16: 45.0}[streams]
        return {
            "ok": True, "mbps": mbps, "bytes": 1, "seconds": 1.0,
            "streams": streams, "url": "u",
        }

    monkeypatch.setattr(sp, "speedtest_auto", fake_auto)
    result = sp.speedtest_squeeze(urls=["u"], seconds=1.0)

    assert seen == [4, 8]
    assert result["streams"] == 4  # 8 流反而掉速 → 停，最佳仍是 4 流


# ---------------------------------------------------------------- 多源并发聚合


def test_speedtest_multi_aggregates_across_sources(download_server: str, fast_speedtest_clock) -> None:  # noqa: ANN001
    other = download_server + "?src=2"
    result = sp.speedtest_multi(urls=[download_server, other], streams=4, seconds=1.0, timeout=3.0)
    assert result["ok"] is True
    assert result["urls"] == [download_server, other]
    assert result["url"] == download_server
    assert result["streams"] == 4
    assert result["bytes"] >= 4 * 256 * 1024
    assert result["errors"] == []


def test_speedtest_multi_filters_bad_schemes_and_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    bad = sp.speedtest_multi(urls=["ftp://example.com/a", "file:///b"])
    assert bad["ok"] is False and "http" in bad["error"]

    seen: list[list[str]] = []

    def fake_targets(targets, streams=4, seconds=6.0, timeout=15.0):  # noqa: ANN001, ANN201
        seen.append(list(targets))
        return {"ok": True, "mbps": 1.0, "url": targets[0], "urls": list(targets)}

    monkeypatch.setattr(sp, "_speedtest_targets", fake_targets)
    out = sp.speedtest_multi(urls=["ftp://a", "http://ok/1", " https://ok/2 ", ""], streams=2)
    assert seen == [["http://ok/1", "https://ok/2"]]
    assert out["ok"] is True


def test_speedtest_multi_defaults_to_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_targets(targets, streams=4, seconds=6.0, timeout=15.0):  # noqa: ANN001, ANN201
        seen.append(list(targets))
        return {"ok": True, "mbps": 1.0}

    monkeypatch.setattr(sp, "_speedtest_targets", fake_targets)
    sp.speedtest_multi(streams=2, seconds=1.0)
    assert seen == [list(sp.SPEEDTEST_CANDIDATES)]


def test_speedtest_squeeze_multi_routes_rounds_to_multi(monkeypatch: pytest.MonkeyPatch) -> None:
    multi_streams: list[int] = []

    def fake_multi(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        multi_streams.append(streams)
        return {
            "ok": True, "mbps": {4: 110.0, 8: 112.0}[streams], "bytes": 1, "seconds": 1.0,
            "streams": streams, "url": "a", "urls": ["a", "b"],
        }

    def fail_auto(*a, **k):  # noqa: ANN002, ANN003, ANN201
        raise AssertionError("multi=True 时不该走单源 speedtest_auto")

    monkeypatch.setattr(sp, "speedtest_multi", fake_multi)
    monkeypatch.setattr(sp, "speedtest_auto", fail_auto)
    result = sp.speedtest_squeeze(urls=["a", "b"], seconds=1.0, multi=True)

    assert multi_streams == [4, 8]  # 8 流相对 4 流只 +1.8% < 5% → 停
    assert result["ok"] is True and result["squeezed"] is True
    assert result["streams"] == 4 and result["urls"] == ["a", "b"]


def test_opener_has_no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    # 传的是 ProxyHandler({})：空代理表。urllib 在表为空时不会把 ProxyHandler
    # 放进 handlers 列表，所以「要么没有 ProxyHandler，要么它的代理表是空的」都算直连。
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:7890")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:7890")
    opener = sp._opener()
    proxies = [h for h in opener.handlers if type(h).__name__ == "ProxyHandler"]
    assert not proxies or not proxies[0].proxies
    assert any(type(h).__name__ == "HTTPSHandler" for h in opener.handlers)
    headers = dict(opener.addheaders)
    assert "User-Agent" in headers and "Cache-Control" in headers


def test_tcp_supplemental_parses_and_guards_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    assert sp.tcp_supplemental() == {}
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, "拥塞控制提供程序 : cubic\n模板 : internet"))
    assert sp.tcp_supplemental()["拥塞控制提供程序"] == "cubic"
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (1, ""))
    assert sp.tcp_supplemental() == {}


def test_diagnose_reports_rsc_and_congestion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "net_adapters", lambda: [])
    monkeypatch.setattr(sp, "wifi_status", lambda: None)
    monkeypatch.setattr(sp, "wifi_power_ac", lambda: None)
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    monkeypatch.setattr(sp, "rank_dns", lambda: [])
    monkeypatch.setattr(sp, "_reg_get", lambda path, name: 0xFFFFFFFF if name == "NetworkThrottlingIndex" else 0)
    monkeypatch.setattr(sp, "tcp_global", lambda: {
        "接收窗口自动调节级别": "normal", "接收方缩放状态": "enabled", "ECN 功能": "enabled",
        "TCP 启发式": "disabled", "RFC 1323 时间戳": "enabled", "接收段合并状态": "enabled",
    })
    monkeypatch.setattr(sp, "tcp_supplemental", lambda: {"拥塞控制提供程序": "cubic"})
    by_key = {item.key: item for item in sp.diagnose()}
    assert by_key["tcp_rsc"].status == "ok" and by_key["tcp_rsc"].fixable is True
    assert by_key["tcp_congestion"].status == "ok" and by_key["tcp_congestion"].value == "cubic"

    monkeypatch.setattr(sp, "tcp_global", lambda: {
        "接收窗口自动调节级别": "normal", "接收方缩放状态": "enabled", "ECN 功能": "enabled",
        "TCP 启发式": "disabled", "RFC 1323 时间戳": "enabled", "接收段合并状态": "disabled",
    })
    monkeypatch.setattr(sp, "tcp_supplemental", lambda: {"拥塞控制提供程序": "ctcp"})
    by_key = {item.key: item for item in sp.diagnose()}
    assert by_key["tcp_rsc"].status == "warn"
    assert by_key["tcp_congestion"].status == "warn" and by_key["tcp_congestion"].fixable is True


def test_apply_fixes_toggles_rsc_and_congestion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    cmds: list[list[str]] = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: cmds.append(args) or (0, "ok"))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    dry = sp.apply_fixes(dry_run=True)
    keys = {r.key for r in dry}
    assert {"tcp_rsc", "tcp_congestion"} <= keys
    assert cmds == []

    real = sp.apply_fixes()
    assert all(r.ok for r in real)
    assert ["netsh", "int", "tcp", "set", "global", "rsc=enabled"] in cmds
    assert ["netsh", "int", "tcp", "set", "supplemental", "template=internet", "congestionprovider=cubic"] in cmds


def test_restore_defaults_resets_rsc_and_congestion(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    cmds: list[list[str]] = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: cmds.append(args) or (0, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    results = sp.restore_defaults()
    assert any(r.key == "tcp_rsc" for r in results) and any(r.key == "tcp_congestion" for r in results)
    assert ["netsh", "int", "tcp", "set", "global", "rsc=default"] in cmds
    assert ["netsh", "int", "tcp", "set", "supplemental", "template=internet", "congestionprovider=default"] in cmds


def test_dataclasses_as_dict() -> None:
    item = sp.TuneItem("k", "n", "warn", "v", "h", True)
    assert item.as_dict() == {"key": "k", "name": "n", "status": "warn", "value": "v", "hint": "h", "fixable": True}
    res = sp.FixResult("k", "n", "cmd", True, "d")
    assert res.as_dict() == {"key": "k", "name": "n", "command": "cmd", "ok": True, "detail": "d"}


# ---------------------------------------------------------------- 激进档 / DNS 恢复范围


def test_aggressive_apply_dry_run_lists_low_latency_and_nic_power(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "active_ipv4_interfaces", lambda: ["{GUID-1}", "{GUID-2}"])
    results = sp.apply_fixes(aggressive=True, dry_run=True)
    keys = {r.key for r in results}
    assert "nic_power" in keys and "tcp_low_latency" in keys and "qos_priority" in keys
    assert "tcp_pacing" in keys and "tcp_synretry" in keys and "nic_adv" in keys
    assert all(r.ok for r in results)
    assert sum(1 for r in results if r.key == "tcp_low_latency") == 6


def test_aggressive_restore_dry_run_lists_registry_deletes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "active_ipv4_interfaces", lambda: ["{GUID-1}"])
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    results = sp.restore_defaults(dry_run=True, aggressive=True)
    deletes = [r for r in results if r.key == "tcp_low_latency"]
    assert len(deletes) == 3 and all("reg delete" in r.command for r in deletes)
    assert any(r.key == "nic_power" for r in results) and any(r.key == "qos_priority" for r in results)
    assert any(r.key == "tcp_pacing" for r in results) and any(r.key == "tcp_synretry" for r in results)
    assert any(r.key == "nic_adv" for r in results)


def test_qos_policy_matches_pythonw_and_service_exe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-11 / ops-platform-2：只写 python.exe 匹配不到 pythonw.exe
    （自启）与 campusnet.exe（冻结版）；且 New-NetQosPolicy 的
    -AppPathNameMatchCondition 是 String 单值参数，必须按进程名逐个建策略
    （CampusNet-Priority-1..N），不能把 $want 数组传进去。"""
    monkeypatch.setattr(
        sp, "_qos_app_names", lambda: ["python.exe", "pythonw.exe", "campusnet.exe"]
    )

    script = sp._qos_policy_command(False)[-1]

    for name in ("python.exe", "pythonw.exe", "campusnet.exe"):
        assert "'" + name + "'" in script
    # 单值传参：每个策略只收 $want[$i]，绝不把整个数组塞给 -AppPathNameMatchCondition
    assert "-AppPathNameMatchCondition $want[$i]" in script
    assert "AppPathNameMatchCondition $want " not in script
    assert "-Name ($prefix + '-' + ($i + 1))" in script
    assert "Remove-NetQosPolicy" in script
    assert "DSCPAction 46" in script
    # 旧策略（含旧版单个 CampusNet-Priority）按前缀清理
    assert "like ($prefix + '*')" in script

    remove_script = sp._qos_policy_command(True)[-1]
    assert "like ($prefix + '*')" in remove_script
    assert "Remove-NetQosPolicy -Name" in remove_script


def _real_powershell() -> str:
    import shutil

    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        pytest.skip("没有 PowerShell，跳过真机脚本验证")
    return exe


_QOS_PS_CACHE: dict | None = None


def _qos_three_apps(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        sp, "_qos_app_names", lambda: ["python.exe", "pythonw.exe", "campusnet.exe"]
    )


def _run_qos_powershell_checks() -> dict:
    """一次 PowerShell 进程跑完 3 个 QoS 相关检查并缓存结果。

    原来 3 个用例各起一个 powershell.exe（各 2-3 秒冷启动）：参数类型探针、
    首次应用脚本、幂等脚本互不依赖，合成一个 -Command 即可（幂等场景的
    ``exit 0`` 放在最后）。
    """
    global _QOS_PS_CACHE
    if _QOS_PS_CACHE is not None:
        return _QOS_PS_CACHE
    import subprocess
    import tempfile

    exe = _real_powershell()
    script = sp._qos_policy_command(False)[-1]
    probe = (
        "$c = Get-Command New-NetQosPolicy -ErrorAction SilentlyContinue;"
        "if (-not $c) { '__PROBE__=MISSING' } else { "
        "'__PROBE__=' + $c.Parameters['AppPathNameMatchCondition'].ParameterType.FullName };"
    )
    seed1 = (
        "$global:pol = @([pscustomobject]@{ Name = 'CampusNet-Priority'; "
        "AppPathNameMatchCondition = 'python.exe' })"
    )
    seed2 = (
        "$global:pol = @("
        "[pscustomobject]@{ Name = 'CampusNet-Priority-1'; AppPathNameMatchCondition = 'python.exe' },"
        "[pscustomobject]@{ Name = 'CampusNet-Priority-2'; AppPathNameMatchCondition = 'pythonw.exe' },"
        "[pscustomobject]@{ Name = 'CampusNet-Priority-3'; AppPathNameMatchCondition = 'campusnet.exe' })"
    )
    with tempfile.TemporaryDirectory(prefix="campusnet-qos-") as tmpdir:
        log1 = Path(tmpdir) / "qos1.log"
        log2 = Path(tmpdir) / "qos2.log"
        harness1 = _QOS_STUB.replace("__LOG__", str(log1).replace("'", "''")).replace(
            "__SEED__", seed1
        ) + script
        harness2 = (
            _QOS_STUB.replace("__LOG__", str(log2).replace("'", "''")).replace("__SEED__", seed2)
            + "Add-Content -Path $log -Value 'START';"
            + script
        )
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-Command", probe + harness1 + harness2],
            capture_output=True,
            timeout=120,
        )
        lines1 = log1.read_text(encoding="utf-8").splitlines() if log1.exists() else []
        lines2 = log2.read_text(encoding="utf-8").splitlines() if log2.exists() else []
    out = proc.stdout.decode("utf-8", errors="replace")
    param_type = ""
    for line in out.splitlines():
        if line.startswith("__PROBE__="):
            param_type = line.split("=", 1)[1].strip()
            break
    _QOS_PS_CACHE = {
        "returncode": proc.returncode,
        "stderr": proc.stderr.decode("utf-8", errors="replace"),
        "param_type": param_type,
        "log1": lines1,
        "log2": lines2,
    }
    return _QOS_PS_CACHE


def test_new_netqospolicy_apppath_param_is_single_string(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-2：在真实 PowerShell 上确认 -AppPathNameMatchCondition
    是 System.String 单值参数（传数组会参数绑定失败）。"""
    _qos_three_apps(monkeypatch)
    result = _run_qos_powershell_checks()
    assert result["returncode"] == 0, result["stderr"]
    if result["param_type"] == "MISSING":
        pytest.skip("本机 PowerShell 没有 NetQos 模块")
    assert result["param_type"] == "System.String"


_QOS_STUB = """
$ErrorActionPreference = 'Stop'
$log = '__LOG__'
__SEED__
function Get-NetQosPolicy { [CmdletBinding()] param([string]$Name) return $global:pol }
function Remove-NetQosPolicy { [CmdletBinding()] param([Parameter(Mandatory=$true)][string]$Name, [switch]$Confirm) Add-Content -Path $log -Value ("REMOVE|" + $Name); $global:pol = @($global:pol | Where-Object { $_.Name -ne $Name }) }
function New-NetQosPolicy { [CmdletBinding()] param([Parameter(Mandatory=$true)][string]$Name, [Parameter(Mandatory=$true)][string]$AppPathNameMatchCondition, [int]$DSCPAction, [string]$NetworkProfile) Add-Content -Path $log -Value ("NEW|" + $Name + "|" + $AppPathNameMatchCondition + "|" + $DSCPAction); $global:pol += [pscustomobject]@{ Name = $Name; AppPathNameMatchCondition = $AppPathNameMatchCondition } }
"""


def test_qos_script_runs_against_real_powershell_with_single_string_params(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-2：把生成的脚本放进真实 PowerShell 跑，桩函数用 [string]
    重现 CDXML cmdlet 的参数绑定——旧脚本把 $want 数组传进去会立刻转换失败；
    新脚本应删掉旧版单个 CampusNet-Priority，再逐个建 CampusNet-Priority-1..3。"""
    _qos_three_apps(monkeypatch)
    result = _run_qos_powershell_checks()
    assert result["returncode"] == 0, result["stderr"]
    assert result["log1"] == [
        "REMOVE|CampusNet-Priority",
        "NEW|CampusNet-Priority-1|python.exe|46",
        "NEW|CampusNet-Priority-2|pythonw.exe|46",
        "NEW|CampusNet-Priority-3|campusnet.exe|46",
    ]


def test_qos_script_idempotent_when_policies_match(monkeypatch) -> None:  # noqa: ANN001
    """已有逐进程匹配的 CampusNet-Priority-1..3 时脚本直接 exit 0，不删不建。"""
    _qos_three_apps(monkeypatch)
    result = _run_qos_powershell_checks()
    assert result["returncode"] == 0, result["stderr"]
    assert result["log2"] == ["START"]


def test_qos_app_names_cover_pythonw_and_frozen_exe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import bootstart as boot_mod

    names = sp._qos_app_names()
    assert "python.exe" in names and "pythonw.exe" in names
    assert len(names) == len(set(names))

    monkeypatch.setattr(boot_mod, "frozen_prefix", lambda: [r"C:\Apps\campusnet.exe"])
    assert "campusnet.exe" in sp._qos_app_names()


def test_nic_adv_script_apply_and_restore() -> None:
    apply_args = sp._nic_adv_command(True)
    assert apply_args[0] and apply_args[1:3] == ["-NoProfile", "-NonInteractive"]
    apply = apply_args[-1]
    for kw, _ in sp.NIC_ADV_KEYWORDS:
        assert "'" + kw + "'" in apply
    assert "Set-NetAdapterAdvancedProperty" in apply and "-NoRestart" in apply
    assert "Measure-Object -Maximum" in apply  # max 档取驱动候选表最大值
    assert "DefaultRegistryValue" in apply and "$def*2" in apply  # 没有候选表时取默认×2
    assert "Get-NetAdapter -Physical" in apply

    restore = sp._nic_adv_command(False)[-1]
    for kw, _ in sp.NIC_ADV_KEYWORDS:
        assert "'" + kw + "'" in restore
    assert "Reset-NetAdapterAdvancedProperty" in restore and "-DisplayName $p.DisplayName" in restore
    assert "-NoRestart" in restore and "Set-NetAdapterAdvancedProperty" not in restore


def test_restore_dns_only_touches_recorded_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    called: list = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: called.append(args) or (0, ""))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, ""))
    monkeypatch.setattr(
        sp, "dns_servers", lambda: [
            {"interface": "以太网", "servers": ["1.1.1.1"]},
            {"interface": "WLAN", "servers": ["2.2.2.2"]},
        ]
    )
    sp.restore_defaults(dns_interface="以太网")
    dns_cmds = [c for c in called if c[:3] == ["netsh", "interface", "ipv4"] and c[-1] == "source=dhcp"]
    assert len(dns_cmds) == 1 and "name=以太网" in dns_cmds[0]


def test_restore_dns_without_recorded_interface_keeps_static_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 P2-57 复核补充：从未跑过 tune --dns 就 --restore，不能动手动静态 DNS。"""
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    called: list = []

    def fake_run(args, timeout=20.0):
        called.append(args)
        if "show" in args:
            text = "通过 DHCP 配置的 DNS 服务器: 10.0.0.1" if "WLAN" in args[-1] else "静态配置的 DNS 服务器: 1.1.1.1"
            return 0, text
        return 0, ""

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, ""))
    monkeypatch.setattr(
        sp, "dns_servers", lambda: [
            {"interface": "以太网", "servers": ["1.1.1.1"]},
            {"interface": "WLAN", "servers": ["10.0.0.1"]},
        ]
    )
    results = sp.restore_defaults()
    dns_cmds = [c for c in called if c[:3] == ["netsh", "interface", "ipv4"]]
    assert dns_cmds == []
    assert any(r.key == "dns" and r.ok and "跳过" in r.detail for r in results)


def test_dns_target_interface_prefers_last_non_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        sp, "dns_servers", lambda: [
            {"interface": "Loopback Pseudo-Interface 1", "servers": ["127.0.0.1"]},
            {"interface": "WLAN", "servers": ["1.1.1.1"]},
            {"interface": "以太网", "servers": ["2.2.2.2"]},
        ]
    )
    assert sp.dns_target_interface() == "以太网"


def test_dns_target_interface_skips_disconnected_and_virtual(monkeypatch: pytest.MonkeyPatch) -> None:
    """有默认路由的才是真在用的网卡：跳过 TUN 代理，也不选断开的 WLAN。"""
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        sp,
        "_run",
        lambda *a, **k: (
            0,
            "FlClash|Meta Tunnel\n以太网|Realtek Gaming 2.5GbE Family Controller\n",
        ),
    )
    monkeypatch.setattr(
        sp, "dns_servers", lambda: [
            {"interface": "FlClash", "servers": ["198.18.0.2"]},
            {"interface": "以太网", "servers": ["210.27.82.101"]},
            {"interface": "WLAN", "servers": ["210.27.82.102"]},
        ]
    )
    assert sp.dns_target_interface() == "以太网"


# ---------------------------------------------------------------- bufferbloat


def test_bloat_grade_thresholds() -> None:
    assert sp.bloat_grade(0.0) == "A" and sp.bloat_grade(5.0) == "A"
    assert sp.bloat_grade(5.1) == "B" and sp.bloat_grade(30.0) == "B"
    assert sp.bloat_grade(30.1) == "C" and sp.bloat_grade(60.0) == "C"
    assert sp.bloat_grade(60.1) == "D" and sp.bloat_grade(100.0) == "D"
    assert sp.bloat_grade(100.1) == "F"


def test_bufferbloat_reports_delta_and_grade(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import quality as quality_mod

    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    calls: list[dict] = []

    def fake_ping(host, count=4, timeout_ms=1000):  # noqa: ANN001, ANN201
        calls.append({"host": host, "count": count})
        avg = 2.0 if len(calls) == 1 else 42.0
        return {"sent": count, "received": count, "loss_pct": 0.0, "avg_ms": avg}

    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(quality_mod, "ping_stats", fake_ping)
    monkeypatch.setattr(
        sp, "speedtest_auto", lambda urls=None, streams=4, seconds=6.0: {"ok": True, "mbps": 100.0}
    )

    out = sp.bufferbloat(seconds=1.0)
    assert out["ok"] is True
    assert out["gateway"] == "10.0.0.1"
    assert out["idle_ms"] == 2.0 and out["loaded_ms"] == 42.0
    assert out["bloat_ms"] == 40.0 and out["grade"] == "C"
    assert out["speed_mbps"] == 100.0
    assert [c["host"] for c in calls] == ["10.0.0.1", "10.0.0.1"]


def test_bufferbloat_multi_uses_multi_source(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import quality as quality_mod

    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": 1.0})
    monkeypatch.setattr(
        sp, "speedtest_multi", lambda urls=None, streams=4, seconds=6.0: {"ok": True, "mbps": 90.0}
    )

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN201
        raise AssertionError("multi=True 不该走单源")

    monkeypatch.setattr(sp, "speedtest_auto", boom)
    out = sp.bufferbloat(seconds=1.0, multi=True)
    assert out["ok"] is True and out["grade"] == "A" and out["bloat_ms"] == 0.0


def test_bufferbloat_failure_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import quality as quality_mod

    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "")
    out = sp.bufferbloat(seconds=1.0)
    assert out["ok"] is False and "网关" in out["error"]

    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: None)
    out = sp.bufferbloat(seconds=1.0)
    assert out["ok"] is False and "ICMP" in out["error"]

    # 网关能 ping 但下载源全挂：不能把「没造出负载」误报成 A 级
    monkeypatch.setattr(quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": 1.0})
    monkeypatch.setattr(sp, "speedtest_auto", lambda **k: {"ok": False, "mbps": 0.0, "errors": ["x"]})
    out = sp.bufferbloat(seconds=1.0)
    assert out["ok"] is False and "负载" in out["error"]

    # 下载成功但满载期间网关不回包
    calls = {"n": 0}

    def ping(host, count=4, timeout_ms=1000):  # noqa: ANN001, ANN201
        calls["n"] += 1
        return {"avg_ms": 1.0} if calls["n"] == 1 else None

    monkeypatch.setattr(quality_mod, "ping_stats", ping)
    monkeypatch.setattr(sp, "speedtest_auto", lambda **k: {"ok": True, "mbps": 50.0})
    out = sp.bufferbloat(seconds=1.0)
    assert out["ok"] is False and "ICMP" in out["error"]


def test_bufferbloat_upload_phase_takes_worse_direction(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import quality as quality_mod

    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    # 三轮 ping：空载 2ms → 下载满载 20ms（+18，B）→ 上传满载 80ms（+78，D）
    answers = iter([2.0, 20.0, 80.0])
    pings: list[int] = []

    def fake_ping(host, count=4, timeout_ms=1000):  # noqa: ANN001, ANN201
        pings.append(count)
        return {"avg_ms": next(answers)}

    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(quality_mod, "ping_stats", fake_ping)
    monkeypatch.setattr(sp, "speedtest_auto", lambda urls=None, streams=4, seconds=6.0: {"ok": True, "mbps": 100.0})
    monkeypatch.setattr(sp, "speedtest_upload", lambda streams=4, seconds=6.0: {"ok": True, "mbps": 20.0})

    out = sp.bufferbloat(seconds=1.0, upload=True)
    assert out["ok"] is True and out["upload_ok"] is True
    assert out["download_bloat_ms"] == 18.0 and out["download_loaded_ms"] == 20.0
    assert out["upload_bloat_ms"] == 78.0 and out["upload_loaded_ms"] == 80.0
    # 评级取更差的一边：loaded_ms/bloat_ms/grade 都是上行的值
    assert out["bloat_ms"] == 78.0 and out["loaded_ms"] == 80.0
    assert out["grade"] == "D" and out["worst_direction"] == "upload"
    assert out["upload_mbps"] == 20.0 and out["speed_mbps"] == 100.0
    assert len(pings) == 3


def test_bufferbloat_upload_phase_keeps_download_grade_when_better(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import quality as quality_mod

    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    answers = iter([2.0, 50.0, 6.0])  # 下载 +48（C）比上传 +4（A）差
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": next(answers)})
    monkeypatch.setattr(sp, "speedtest_auto", lambda urls=None, streams=4, seconds=6.0: {"ok": True, "mbps": 100.0})
    monkeypatch.setattr(sp, "speedtest_upload", lambda streams=4, seconds=6.0: {"ok": True, "mbps": 10.0})

    out = sp.bufferbloat(seconds=1.0, upload=True)
    assert out["ok"] is True and out["upload_ok"] is True
    assert out["bloat_ms"] == 48.0 and out["grade"] == "C"
    assert out["worst_direction"] == "download"
    assert out["upload_bloat_ms"] == 4.0 and out["download_bloat_ms"] == 48.0


def test_bufferbloat_upload_failure_keeps_download_grade(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import quality as quality_mod

    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    answers = iter([2.0, 42.0, 3.0])  # 第三轮 ping 在上传阶段照样采样，但上传失败时不计入
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": next(answers)})
    monkeypatch.setattr(sp, "speedtest_auto", lambda urls=None, streams=4, seconds=6.0: {"ok": True, "mbps": 100.0})
    monkeypatch.setattr(
        sp, "speedtest_upload", lambda streams=4, seconds=6.0: {"ok": False, "mbps": 0.0, "errors": ["refused"]}
    )

    out = sp.bufferbloat(seconds=1.0, upload=True)
    assert out["ok"] is True and out["upload_ok"] is False
    assert "上传" in out["upload_error"]
    assert out["bloat_ms"] == 40.0 and out["grade"] == "C"
    assert "upload_bloat_ms" not in out and "worst_direction" not in out


def test_bufferbloat_default_does_not_call_upload(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import quality as quality_mod

    monkeypatch.setattr(sp.time, "sleep", lambda *_a: None)
    monkeypatch.setattr(quality_mod, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(quality_mod, "ping_stats", lambda host, count=4, timeout_ms=1000: {"avg_ms": 2.0})
    monkeypatch.setattr(sp, "speedtest_auto", lambda urls=None, streams=4, seconds=6.0: {"ok": True, "mbps": 100.0})

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN201
        raise AssertionError("upload=False 不该跑上行负载")

    monkeypatch.setattr(sp, "speedtest_upload", boom)
    out = sp.bufferbloat(seconds=1.0)
    assert out["ok"] is True and "upload_ok" not in out


def test_speed_record_kinds_and_rejects_failed() -> None:
    assert sp.speed_record({"ok": False, "mbps": 1.0}) is None
    assert sp.speed_record({"ok": True}) is None
    assert sp.speed_record({"ok": True, "mbps": "nope"}) is None
    assert sp.speed_record(None) is None  # type: ignore[arg-type]

    d = sp.speed_record(
        {"ok": True, "mbps": 123.456, "streams": 8, "seconds": 5.0, "bytes": 99,
         "url": "https://a", "urls": ["https://a"]}
    )
    assert d == {
        "kind": "download", "mbps": 123.46, "streams": 8, "seconds": 5.0, "bytes": 99,
        "url": "https://a", "bloat_ms": None, "grade": "",
    }

    m = sp.speed_record(
        {"ok": True, "mbps": 200, "urls": ["https://a", "https://b"], "url": "https://a",
         "streams": 8, "seconds": 5.0}
    )
    assert m is not None and m["kind"] == "multi" and m["url"] == "https://a + https://b"

    x = sp.speed_record(
        {"ok": True, "mbps": 300, "urls": ["https://a"], "url": "https://a",
         "ramp": [{"streams": 4, "mbps": 200}], "streams": 8, "seconds": 4.0}
    )
    assert x is not None and x["kind"] == "max"

    b = sp.speed_record(
        {"ok": True, "speed_mbps": 88.0, "bloat_ms": 12.5, "grade": "B", "streams": 6, "seconds": 5.0}
    )
    assert b is not None and b["kind"] == "bufferbloat" and b["mbps"] == 88.0
    assert b["bloat_ms"] == 12.5 and b["grade"] == "B"


def test_resolve_bind_ip_name_and_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import access as access_mod

    monkeypatch.setattr(
        access_mod, "physical_ipv4_addresses",
        lambda: [("以太网", "10.0.0.2"), ("WLAN", "10.1.0.2")],
    )
    assert sp._resolve_bind("10.0.0.2") == ("10.0.0.2", "10.0.0.2")
    assert sp._resolve_bind(" 以太网 ") == ("以太网", "10.0.0.2")
    assert sp._resolve_bind("wlan") == ("WLAN", "10.1.0.2")
    assert sp._resolve_bind("以太") == ("以太网", "10.0.0.2")
    assert sp._resolve_bind("不存在的网卡") == ("", "")
    assert sp._resolve_bind("") == ("", "")


def test_speedtest_bound_passes_source_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_targets(targets, streams=4, seconds=6.0, timeout=15.0, source_ip=""):  # noqa: ANN001, ANN201
        seen.update(targets=targets, streams=streams, seconds=seconds, source_ip=source_ip)
        return {"ok": True, "mbps": 88.0, "bytes": 10, "seconds": 1.0, "streams": streams,
                "url": targets[0], "urls": list(targets), "errors": []}

    monkeypatch.setattr(sp, "_speedtest_targets", fake_targets)
    result = sp.speedtest_bound("10.0.0.2", urls=["https://a/x"], streams=2, seconds=1.0)
    assert result["ok"] is True and result["mbps"] == 88.0
    assert result["bind"] == {"name": "10.0.0.2", "ip": "10.0.0.2"}
    assert seen == {"targets": ["https://a/x"], "streams": 2, "seconds": 1.0, "source_ip": "10.0.0.2"}

    assert sp.speedtest_bound("不存在的网卡")["ok"] is False
    assert "http" in sp.speedtest_bound("10.0.0.2", urls=["ftp://a"])["error"]


def test_speedtest_interfaces_runs_each_adapter_and_picks_best(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import access as access_mod

    monkeypatch.setattr(
        access_mod, "physical_ipv4_addresses",
        lambda: [("以太网", "10.0.0.2"), ("WLAN", "10.1.0.2")],
    )
    by_ip = {
        "10.0.0.2": {"ok": True, "mbps": 50.0, "bytes": 100, "seconds": 1.0, "errors": []},
        "10.1.0.2": {"ok": True, "mbps": 120.0, "bytes": 200, "seconds": 1.0, "errors": []},
    }

    def fake_targets(targets, streams=4, seconds=6.0, timeout=15.0, source_ip=""):  # noqa: ANN001, ANN201
        return dict(by_ip[source_ip])

    monkeypatch.setattr(sp, "_speedtest_targets", fake_targets)
    result = sp.speedtest_interfaces(urls=["https://a/x"], streams=2, seconds=1.0)
    assert result["ok"] is True and result["mbps"] == 120.0
    assert result["best"]["name"] == "WLAN"
    assert [(r["name"], r["ip"], r["ok"], r["mbps"]) for r in result["interfaces"]] == [
        ("以太网", "10.0.0.2", True, 50.0),
        ("WLAN", "10.1.0.2", True, 120.0),
    ]

    by_ip["10.0.0.2"] = {"ok": False, "mbps": 0.0, "bytes": 0, "seconds": 1.0, "errors": ["timeout"]}
    by_ip["10.1.0.2"] = {"ok": False, "mbps": 0.0, "bytes": 0, "seconds": 1.0, "errors": ["refused"]}
    failed = sp.speedtest_interfaces(urls=["https://a/x"], streams=1, seconds=1.0)
    assert failed["ok"] is False and failed["best"] is None and len(failed["interfaces"]) == 2
    assert failed["interfaces"][0]["errors"] == ["timeout"]

    monkeypatch.setattr(access_mod, "physical_ipv4_addresses", lambda: [])
    assert "物理网卡" in sp.speedtest_interfaces(urls=["https://a/x"])["error"]
    assert "http" in sp.speedtest_interfaces(urls=["ftp://a"])["error"]


def test_speedtest_bound_downloads_via_local_source_address(download_server: str, fast_speedtest_clock) -> None:  # noqa: ANN001
    result = sp._speedtest_targets(
        [download_server], streams=1, seconds=1.0, timeout=3.0, source_ip="127.0.0.1"
    )
    assert result["ok"] is True and result["bytes"] > 0 and result["errors"] == []


def test_bound_hostname_download_uses_bound_creator(download_server: str, fast_speedtest_clock) -> None:  # noqa: ANN001
    # 主机名（不是字面 IP）走 _BoundHTTPConnection._create_connection → 按网卡解析
    url = download_server.replace("127.0.0.1", "localhost")
    result = sp._speedtest_targets([url], streams=1, seconds=1.0, timeout=3.0, source_ip="127.0.0.1")
    assert result["ok"] is True and result["bytes"] > 0 and result["errors"] == []


def test_bound_candidates_prefers_real_system_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sp.socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.9", port))],
    )
    assert sp._bound_candidates("speed.example", 443, ("119.29.29.29",), "10.0.0.2") == [("203.0.113.9", 443)]


def test_bound_candidates_fake_ip_falls_back_to_adapter_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import failover as fo

    monkeypatch.setattr(
        sp.socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.2.97", port))],
    )
    calls: list[tuple] = []

    def fake_dns(server, host, *, source_ip="", timeout=1.5):  # noqa: ANN001, ANN201
        calls.append((server, host, source_ip))
        return ["198.18.9.9", "172.66.0.218"]

    monkeypatch.setattr(fo, "_dns_query_a", fake_dns)
    out = sp._bound_candidates("speed.cloudflare.com", 443, ("119.29.29.29",), "10.0.0.2")
    assert out == [("172.66.0.218", 443)]  # 网卡 DNS 回的 fake-IP 同样被过滤
    assert calls == [("119.29.29.29", "speed.cloudflare.com", "10.0.0.2")]
    # 没有网卡 DNS 可用时如实返回空：调用方报「按网卡解析失败」，不去连 fake-IP 干等超时
    assert sp._bound_candidates("speed.cloudflare.com", 443, (), "10.0.0.2") == []


def test_bound_candidates_literal_ip_skips_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("字面 IP 不该再走解析")

    monkeypatch.setattr(sp.socket, "getaddrinfo", boom)
    assert sp._bound_candidates("172.66.0.218", 443, (), "10.0.0.2") == [("172.66.0.218", 443)]
    assert sp._bound_candidates("", 443, (), "10.0.0.2") == []


def test_make_bound_create_connection_sets_unicast_if_and_binds(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple] = []

    class _FakeSock:
        def __init__(self, family, socktype, proto=0):  # noqa: ANN001
            events.append(("socket", family, socktype))

        def settimeout(self, t):  # noqa: ANN001
            events.append(("settimeout", t))

        def setsockopt(self, level, opt, value):  # noqa: ANN001
            events.append(("setsockopt", level, opt, value))

        def bind(self, addr):  # noqa: ANN001
            events.append(("bind", addr))

        def connect(self, addr):  # noqa: ANN001
            events.append(("connect", addr))

        def close(self):  # noqa: ANN001
            events.append(("close",))

    monkeypatch.setattr(sp, "is_windows", lambda: True)
    monkeypatch.setattr(sp.socket, "socket", _FakeSock)
    creator = sp._make_bound_create_connection("10.0.0.2", if_index=10, dns=())
    sock = creator(("172.66.0.218", 443), timeout=5.0)
    assert isinstance(sock, _FakeSock)
    assert ("setsockopt", socket.IPPROTO_IP, sp._IP_UNICAST_IF, struct.pack("!I", 10)) in events
    assert ("bind", ("10.0.0.2", 0)) in events
    assert ("connect", ("172.66.0.218", 443)) in events
    assert ("setsockopt", socket.IPPROTO_TCP, socket.TCP_NODELAY, 1) in events


def test_make_bound_create_connection_windows_off_skips_unicast_if(monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple] = []

    class _FakeSock:
        def __init__(self, *args, **kwargs):  # noqa: ANN002, ANN003
            pass

        def settimeout(self, t):  # noqa: ANN001
            pass

        def setsockopt(self, level, opt, value):  # noqa: ANN001
            events.append((level, opt, value))

        def bind(self, addr):  # noqa: ANN001
            pass

        def connect(self, addr):  # noqa: ANN001
            pass

        def close(self):  # noqa: ANN001
            pass

    monkeypatch.setattr(sp, "is_windows", lambda: False)
    monkeypatch.setattr(sp.socket, "socket", _FakeSock)
    creator = sp._make_bound_create_connection("10.0.0.2", if_index=10, dns=())
    creator(("172.66.0.218", 443), timeout=5.0)
    assert not any(opt == sp._IP_UNICAST_IF for _lvl, opt, _val in events)


def test_make_bound_create_connection_tries_next_candidate(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import failover as fo

    monkeypatch.setattr(
        sp.socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.2.97", port))],
    )
    monkeypatch.setattr(fo, "_dns_query_a", lambda server, host, **k: ["172.66.0.218", "162.159.140.220"])
    attempted: list[str] = []
    closed: list[int] = []

    class _Sock:
        def __init__(self, *a, **k):  # noqa: ANN002, ANN003
            pass

        def settimeout(self, t):  # noqa: ANN001
            pass

        def setsockopt(self, *a):  # noqa: ANN002
            pass

        def bind(self, addr):  # noqa: ANN001
            pass

        def connect(self, addr):  # noqa: ANN001
            attempted.append(addr[0])
            if addr[0] == "172.66.0.218":
                raise OSError("unreachable")

        def close(self):  # noqa: ANN001
            closed.append(1)

    monkeypatch.setattr(sp, "is_windows", lambda: False)
    monkeypatch.setattr(sp.socket, "socket", _Sock)
    creator = sp._make_bound_create_connection("10.0.0.2", if_index=0, dns=("119.29.29.29",))
    sock = creator(("speed.cloudflare.com", 443), timeout=5.0)
    assert isinstance(sock, _Sock)
    assert attempted == ["172.66.0.218", "162.159.140.220"]
    assert len(closed) == 1  # 失败的那个 socket 已关


def test_make_bound_create_connection_raises_when_only_fake_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        sp.socket,
        "getaddrinfo",
        lambda host, port, family=0, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.2.97", port))],
    )
    creator = sp._make_bound_create_connection("10.0.0.2", if_index=0, dns=())
    with pytest.raises(OSError, match="fake-IP"):
        creator(("speed.cloudflare.com", 443), timeout=5.0)


def test_bind_hint_uses_targeted_windows_lookup_and_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import failover as fo

    sp._BIND_HINT_CACHE.clear()
    seen: dict = {}

    def fake_ps(script, timeout=15.0):  # noqa: ANN001, ANN201
        seen["script"] = script
        return {"Index": 12, "Dns": ["119.29.29.29", "223.6.6.6"]}

    monkeypatch.setattr(fo, "_is_windows", lambda: True)
    monkeypatch.setattr(fo, "_powershell_json", fake_ps)
    try:
        assert sp._bind_hint("10.9.9.9") == (12, ("119.29.29.29", "223.6.6.6"))
        assert "10.9.9.9" in seen["script"] and "Get-NetIPAddress" in seen["script"]

        def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
            raise AssertionError("第二次应命中缓存，不再起 PowerShell")

        monkeypatch.setattr(fo, "_powershell_json", boom)
        assert sp._bind_hint("10.9.9.9") == (12, ("119.29.29.29", "223.6.6.6"))
        # 非 IPv4 不拼进 PowerShell 脚本
        assert sp._bind_hint("x'; calc") == (0, ())
    finally:
        sp._BIND_HINT_CACHE.clear()


def test_bound_creator_skips_hint_for_loopback_and_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(sp, "_bind_hint", lambda ip: (calls.append(ip), (0, ()))[1])
    assert sp._bound_creator("") is None
    assert sp._bound_creator("127.0.0.1") is not None
    assert calls == []
    assert sp._bound_creator("10.0.0.2") is not None
    assert calls == ["10.0.0.2"]


def test_speedtest_targets_warms_bind_hint_outside_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class _FailingOpener:
        def open(self, *a, **k):  # noqa: ANN002, ANN003, ANN202
            raise OSError("stub refused")

    monkeypatch.setattr(sp, "_bind_hint", lambda ip: (calls.append(ip), (0, ()))[1])
    monkeypatch.setattr(sp, "_opener", lambda *a, **k: _FailingOpener())
    monkeypatch.setattr(sp, "_wait_speedtest_seconds", lambda *a, **k: None)
    r = sp._speedtest_targets(["https://a/x"], streams=1, seconds=1.0, timeout=1.0, source_ip="10.0.0.2")
    assert r["ok"] is False and calls == ["10.0.0.2"]
    # ipv6 / 未绑定时不碰网卡枚举
    calls.clear()
    sp._speedtest_targets(["https://a/x"], streams=1, seconds=1.0, timeout=1.0, source_ip="10.0.0.2", ipv6=True)
    assert calls == []


def test_bound_targets_falls_back_to_single_source(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake(targets, streams=4, seconds=6.0, timeout=15.0, source_ip=""):  # noqa: ANN001, ANN201
        calls.append(list(targets))
        if len(targets) > 1:
            return {"ok": False, "mbps": 0.0, "bytes": 0, "seconds": seconds, "streams": streams,
                    "url": targets[0], "urls": list(targets), "errors": ["首源被挡"]}
        ok = targets[0] == "https://good"
        return {"ok": ok, "mbps": 30.0 if ok else 0.0, "bytes": 10 if ok else 0, "seconds": seconds,
                "streams": streams, "url": targets[0], "urls": list(targets), "errors": [] if ok else ["dead"]}

    monkeypatch.setattr(sp, "_speedtest_targets", fake)
    # streams=1：首轮只覆盖 targets[0]，回退只补跑没覆盖到的源
    r = sp._bound_targets(["https://dead", "https://good"], 1, 1.0, 3.0, "10.0.0.2")
    assert r["ok"] is True and r["url"] == "https://good" and r["mbps"] == 30.0
    assert calls == [["https://dead", "https://good"], ["https://good"]]
    # streams=2：首轮两条流已覆盖全部候选，失败也不再重复跑
    calls.clear()
    r = sp._bound_targets(["https://dead", "https://good"], 2, 1.0, 3.0, "10.0.0.2")
    assert r["ok"] is False and calls == [["https://dead", "https://good"]]


def test_speed_record_bind_and_interfaces_kinds() -> None:
    b = sp.speed_record(
        {"ok": True, "mbps": 99.0, "urls": ["https://a"], "url": "https://a",
         "bind": {"name": "以太网", "ip": "10.0.0.2"}}
    )
    assert b is not None and b["kind"] == "bind" and b["url"] == "以太网 (10.0.0.2)"

    i = sp.speed_record(
        {"ok": True, "mbps": 120.0, "interfaces": [
            {"name": "以太网", "mbps": 50.0}, {"name": "WLAN", "mbps": 120.0}]}
    )
    assert i is not None and i["kind"] == "interfaces" and i["url"] == "以太网=50.0 / WLAN=120.0"


# ---------------------------------------------------------------- IPv6 强制测速


@pytest.fixture()
def download_server_v6():
    class _Server6(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    try:
        httpd = _Server6(("::1", 0), _DownloadHandler)
    except OSError as exc:  # 本机禁用 IPv6 时跳过
        pytest.skip(f"本机没有 IPv6 回环: {exc}")
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://[::1]:{httpd.server_address[1]}/file"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_v6_create_connection_only_uses_aaaa(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    class _Sock:
        def settimeout(self, t):  # noqa: ANN001
            seen["timeout"] = t

        def connect(self, sa):  # noqa: ANN001
            seen["sa"] = sa

        def close(self):  # noqa: ANN201
            seen["closed"] = True

    monkeypatch.setattr(
        sp.socket, "getaddrinfo",
        lambda host, port, family, socktype: (seen.update(family=family, host=host), [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2408::1", port, 0, 0))])[1],
    )
    monkeypatch.setattr(sp.socket, "socket", lambda *a: _Sock())
    sock = sp._v6_create_connection(("speed.cloudflare.com", 443), timeout=5.0)
    assert sock is not None
    assert seen["family"] == socket.AF_INET6 and seen["host"] == "speed.cloudflare.com"
    assert seen["sa"] == ("2408::1", 443, 0, 0) and seen["timeout"] == 5.0

    def no_aaaa(host, port, family, socktype):  # noqa: ANN001, ANN202
        raise socket.gaierror("No address associated with hostname")

    monkeypatch.setattr(sp.socket, "getaddrinfo", no_aaaa)
    with pytest.raises(OSError):
        sp._v6_create_connection(("ipv4only.example", 443))

    # 解析出多条，第一条连接失败时换下一条；全失败抛最后一次错误
    class _Flaky:
        def __init__(self):  # noqa: ANN204
            self.attempts = 0

        def settimeout(self, t):  # noqa: ANN001
            pass

        def connect(self, sa):  # noqa: ANN001
            self.attempts += 1
            if sa[0] != "2408::1":
                raise OSError("unreachable")

        def close(self):  # noqa: ANN201
            pass

    flaky = _Flaky()
    monkeypatch.setattr(
        sp.socket, "getaddrinfo",
        lambda *a: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2408::9", 443, 0, 0)),
                    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2408::1", 443, 0, 0))],
    )
    monkeypatch.setattr(sp.socket, "socket", lambda *a: flaky)
    assert sp._v6_create_connection(("dual.example", 443)) is not None and flaky.attempts == 2


def test_v6_create_connection_empty_infos_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.socket, "getaddrinfo", lambda *a: [])
    with pytest.raises(OSError, match="IPv6"):
        sp._v6_create_connection(("x.example", 443))


def test_speedtest_ipv6_downloads_over_v6_loopback(download_server_v6: str, fast_speedtest_clock) -> None:  # noqa: ANN001
    result = sp.speedtest_ipv6(urls=[download_server_v6], streams=1, seconds=1.0, timeout=3.0)
    assert result["ok"] is True and result["ipv6"] is True
    assert result["bytes"] > 0 and result["errors"] == []
    assert result["url"] == download_server_v6


def test_speedtest_ipv6_routes_and_validates(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_targets(targets, streams=4, seconds=6.0, timeout=15.0, source_ip="", ipv6=False):  # noqa: ANN001, ANN201
        seen.update(targets=targets, streams=streams, seconds=seconds, source_ip=source_ip, ipv6=ipv6)
        return {"ok": True, "mbps": 300.0, "bytes": 1, "seconds": 1.0, "streams": streams,
                "url": targets[0], "urls": list(targets), "errors": []}

    monkeypatch.setattr(sp, "_speedtest_targets", fake_targets)
    result = sp.speedtest_ipv6(urls=["https://a/x", "ftp://bad"], streams=4, seconds=1.0)
    assert result["ok"] is True and result["ipv6"] is True
    assert seen == {"targets": ["https://a/x"], "streams": 4, "seconds": 1.0, "source_ip": "", "ipv6": True}

    bad = sp.speedtest_ipv6(urls=["ftp://bad"])
    assert bad["ok"] is False and "http" in bad["error"] and bad["ipv6"] is True

    seen.clear()
    sp.speedtest_ipv6(urls=None, streams=2)
    assert seen["targets"] == list(sp.IPV6_SPEEDTEST_CANDIDATES) and seen["ipv6"] is True


def test_speed_record_ipv6_kind() -> None:
    rec = sp.speed_record(
        {"ok": True, "mbps": 300.0, "urls": ["https://speed.cloudflare.com/__down"], "ipv6": True}
    )
    assert rec is not None and rec["kind"] == "ipv6" and rec["mbps"] == 300.0


# ---------------------------------------------------------------- 上传测速


class _UploadHandler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        try:
            remaining = int(self.headers.get("Content-Length", "0") or 0)
            while remaining > 0:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
        except OSError:
            pass

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def upload_server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _UploadHandler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/__up"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_speedtest_upload_sends_bytes_and_counts(upload_server: str, fast_speedtest_clock) -> None:  # noqa: ANN001
    result = sp.speedtest_upload(urls=[upload_server], streams=2, seconds=1.0, timeout=5.0)
    assert result["ok"] is True and result["upload"] is True
    assert result["bytes"] > 0 and result["streams"] == 2
    assert result["url"] == upload_server and result["urls"] == [upload_server]


def test_upload_connection_parses_url_and_query() -> None:
    conn, path = sp._upload_connection("http://127.0.0.1:9/__up?bytes=1", 2.0)
    assert conn.host == "127.0.0.1" and conn.port == 9 and path == "/__up?bytes=1"
    conn.close()
    conn, path = sp._upload_connection("https://speed.cloudflare.com/__up", 2.0)
    assert conn.host == "speed.cloudflare.com" and conn.port == 443 and path == "/__up"
    conn.close()


def test_speedtest_upload_errors_and_validation(monkeypatch: pytest.MonkeyPatch, fast_speedtest_clock) -> None:  # noqa: ANN001
    assert "http" in sp.speedtest_upload(urls=["ftp://x"])["error"]

    def boom(url, timeout, source_ip=""):  # noqa: ANN001, ANN201
        raise OSError("refused")

    monkeypatch.setattr(sp, "_upload_connection", boom)
    result = sp.speedtest_upload(streams=1, seconds=1.0)
    assert result["ok"] is False and result["upload"] is True
    assert result["url"] == "https://speed.cloudflare.com/__up"
    assert any("refused" in e for e in result["errors"])


def test_speed_record_upload_and_speed_records_both() -> None:
    rec = sp.speed_record(
        {"ok": True, "mbps": 66.0, "upload": True, "url": "https://u/__up", "streams": 2, "seconds": 2.0, "bytes": 10}
    )
    assert rec is not None and rec["kind"] == "upload" and rec["mbps"] == 66.0 and rec["url"] == "https://u/__up"

    both = {
        "ok": True, "mbps": 88.0, "both": True,
        "download": {"ok": True, "mbps": 88.0, "url": "https://d", "urls": ["https://d"]},
        "upload": {"ok": True, "mbps": 66.0, "upload": True, "url": "https://u/__up", "urls": ["https://u/__up"]},
    }
    recs = sp.speed_records(both)
    assert [r["kind"] for r in recs] == ["download", "upload"]
    assert [r["mbps"] for r in recs] == [88.0, 66.0]
    assert sp.speed_records({"ok": False}) == []

    partial = {"ok": True, "download": {"ok": False, "errors": ["x"]}, "upload": {"ok": True, "mbps": 66.0, "upload": True, "url": "u"}}
    assert [r["kind"] for r in sp.speed_records(partial)] == ["upload"]


# ---------------------------------------------------------------- 审查 P2-57：DNS 回滚与静态 DNS 保护


def test_dns_snapshot_reads_static_dhcp_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    outputs = {
        "static": (0, "静态配置的 DNS 服务器: 10.0.0.2\n                                    10.0.0.3"),
        "dhcp": (0, "通过 DHCP 配置的 DNS 服务器: 10.0.0.1"),
        "fail": (1, "错误"),
    }
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: outputs[args[-1].split("=")[-1]])
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "static", "servers": ["10.0.0.2", "10.0.0.3"]}])
    assert sp._dns_snapshot("static") == {"auto": False, "servers": ["10.0.0.2", "10.0.0.3"]}
    assert sp._dns_snapshot("dhcp") == {"auto": True, "servers": []}
    assert sp._dns_snapshot("fail") is None


def test_apply_fixes_dns_backs_up_static_and_restore_restores_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    commands: list[list[str]] = []

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN201
        commands.append(args)
        if "show" in args:
            return (0, "静态配置的 DNS 服务器: 10.0.0.2\n                                    10.0.0.3")
        return (0, "ok")

    monkeypatch.setattr(sp, "_run", fake_run)
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["10.0.0.2", "10.0.0.3"]}])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")

    # 静态 DNS 没有显式确认时拒绝覆盖，也不写备份
    blocked = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    assert any(r.key == "dns" and r.ok is False and "静态 DNS" in r.detail for r in blocked)
    assert not any("223.5.5.5" in c for c in commands)
    assert sp._load_dns_backup() == {}

    applied = sp.apply_fixes(
        include_dns=True,
        dns_servers_to_set=["223.5.5.5", "119.29.29.29"],
        allow_static_dns_overwrite=True,
    )
    assert all(r.ok for r in applied), [r for r in applied if not r.ok]
    assert sp._load_dns_backup() == {"以太网": {"auto": False, "servers": ["10.0.0.2", "10.0.0.3"]}}
    assert any("223.5.5.5" in c and c[-1] == "primary" for c in commands)

    commands.clear()
    restored = sp.restore_defaults(dns_interface="以太网")
    assert all(r.ok for r in restored)
    dns_cmds = [c for c in commands if c[:3] == ["netsh", "interface", "ipv4"]]
    assert dns_cmds[0] == [
        "netsh", "interface", "ipv4", "set", "dnsservers", "name=以太网", "static",
        "10.0.0.2", "primary",
    ]
    assert dns_cmds[1] == [
        "netsh", "interface", "ipv4", "add", "dnsservers", "name=以太网", "10.0.0.3", "index=2",
    ]
    assert not any(c[-1] == "source=dhcp" for c in commands)


def test_apply_fixes_dns_keeps_first_backup_on_second_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "_run", lambda *a, **k: (0, "ok"))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")
    snapshots = iter([
        {"auto": False, "servers": ["10.0.0.2"]},
        {"auto": False, "servers": ["223.5.5.5"]},
    ])
    monkeypatch.setattr(sp, "_dns_snapshot", lambda alias: next(snapshots))
    saved: dict = {}
    monkeypatch.setattr(sp, "_load_dns_backup", lambda: {k: dict(v) for k, v in saved.items()})
    monkeypatch.setattr(sp, "_save_dns_backup", lambda backup: saved.update(backup) or True)

    for _ in range(2):
        results = sp.apply_fixes(
            include_dns=True,
            dns_servers_to_set=["223.5.5.5"],
            allow_static_dns_overwrite=True,
        )
        assert any(r.key == "dns" and r.ok for r in results)
    assert saved == {"以太网": {"auto": False, "servers": ["10.0.0.2"]}}


def test_apply_fixes_dns_skips_when_snapshot_unreadable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    commands: list[list[str]] = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: commands.append(args) or (0, "ok"))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")
    monkeypatch.setattr(sp, "_dns_snapshot", lambda alias: None)

    results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    dns_results = [r for r in results if r.key == "dns"]
    assert len(dns_results) == 1 and dns_results[0].ok is False
    assert "回滚" in dns_results[0].detail
    assert not any("223.5.5.5" in c for c in commands)


def test_apply_fixes_dns_skips_when_backup_cannot_save(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    commands: list[list[str]] = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: commands.append(args) or (0, "ok"))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(sp, "dns_servers", lambda: [])
    monkeypatch.setattr(sp, "dns_target_interface", lambda: "以太网")
    monkeypatch.setattr(sp, "_dns_snapshot", lambda alias: {"auto": True, "servers": []})
    monkeypatch.setattr(sp, "_load_dns_backup", lambda: {})
    monkeypatch.setattr(sp, "_save_dns_backup", lambda backup: False)

    results = sp.apply_fixes(include_dns=True, dns_servers_to_set=["223.5.5.5"])
    assert any(r.key == "dns" and r.ok is False and "回滚信息保存失败" in r.detail for r in results)
    assert not any("223.5.5.5" in c for c in commands)


def test_restore_defaults_uses_own_backup_when_interface_not_recorded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    commands: list[list[str]] = []
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: commands.append(args) or (0, "ok"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: (True, "ok"))
    assert sp._save_dns_backup({"WLAN": {"auto": True, "servers": []}})

    results = sp.restore_defaults()
    assert all(r.ok for r in results)
    dns_cmds = [c for c in commands if c[:3] == ["netsh", "interface", "ipv4"]]
    assert dns_cmds == [
        ["netsh", "interface", "ipv4", "set", "dnsservers", "name=WLAN", "source=dhcp"]
    ]


# ---------------------------------------------------------------- 审查 P2-61：pythonw 下不弹黑窗


def test_run_passes_create_no_window_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    class _Done:
        returncode = 0
        stdout = b"ok"
        stderr = b""

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN201
        seen.update(kwargs)
        return _Done()

    monkeypatch.setattr(sp, "_no_window_flags", lambda: 0x08000000)
    monkeypatch.setattr(sp.subprocess, "run", fake_run)
    rc, out = sp._run(["netsh", "interface", "show", "interfaces"])
    assert rc == 0 and out == "ok"
    assert seen.get("creationflags") == 0x08000000


# ---------------------------------------------------------------- 审查 P3-93：SSID 不能被 BSSID 行命中


def test_wifi_status_ignores_bssid_when_ssid_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    out = (
        "    状态                  : 已连接\n"
        "    SSID                  : \n"
        "    BSSID                 : aa:bb:cc:dd:ee:ff\n"
        "    信号                  : 60%\n"
    )
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, out))

    st = sp.wifi_status()

    assert st is not None and st["ssid"] == ""
    assert st["signal_pct"] == 60


def test_wifi_status_reads_ssid_not_bssid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    out = (
        "    状态                  : 已连接\n"
        "    BSSID                 : aa:bb:cc:dd:ee:ff\n"
        "    SSID                  : CampusWiFi\n"
        "    信号                  : 60%\n"
    )
    monkeypatch.setattr(sp, "_run", lambda args, timeout=20.0: (0, out))

    st = sp.wifi_status()

    assert st is not None and st["ssid"] == "CampusWiFi"


# ---------------------------------------------------------------- 审查 P3-70：注册表网卡筛选


def _install_iface_winreg(monkeypatch, subkeys: dict, fail_open: bool = False):  # noqa: ANN001, ANN202
    """模拟 Tcpip\\Parameters\\Interfaces 下的枚举与取值。"""

    class _Key:
        def __init__(self, names=None, values=None):  # noqa: ANN001, ANN202
            self.names = names or []
            self.values = values or {}

        def __enter__(self):  # noqa: ANN204
            return self

        def __exit__(self, *args):  # noqa: ANN002, ANN204
            return False

    def open_key(root, path, *args):  # noqa: ANN001, ANN002, ANN202
        if path == sp.TCPIP_IFACE_KEY:
            if fail_open:
                raise OSError("denied")
            return _Key(names=list(subkeys))
        prefix = sp.TCPIP_IFACE_KEY + "\\"
        if path.startswith(prefix):
            sub = path[len(prefix):]
            if sub not in subkeys:
                raise FileNotFoundError(path)
            return _Key(values=subkeys[sub])
        raise FileNotFoundError(path)

    def query(key, name):  # noqa: ANN001, ANN202
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name], 7

    def enum_key(key, index):  # noqa: ANN001, ANN202
        if index >= len(key.names):
            raise OSError("no more data")
        return key.names[index]

    fake = types.SimpleNamespace(
        HKEY_LOCAL_MACHINE=object(),
        KEY_SET_VALUE=2,
        REG_DWORD=4,
        OpenKey=open_key,
        QueryValueEx=query,
        EnumKey=enum_key,
        CreateKeyEx=lambda root, path, *a: _Key(values={}),
        SetValueEx=lambda *a, **k: None,
        DeleteValue=lambda *a, **k: None,
    )
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")


def test_active_ipv4_interfaces_filters_apipa_virtual_and_empty(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_iface_winreg(monkeypatch, {
        "{GUID-OK}": {"DhcpIPAddress": "10.10.0.5"},
        "{GUID-STATIC}": {"IPAddress": ["192.168.56.9", "fe80::1"]},
        "{GUID-APIPA}": {"DhcpIPAddress": "169.254.3.4"},
        "{GUID-ZERO}": {"IPAddress": ["0.0.0.0"]},
        "{GUID-EMPTY}": {},
        "{GUID-VIRTUAL}": {"DhcpIPAddress": "192.168.56.1"},
    })
    # PowerShell 只报物理 Up 的两块；大小写/花括号归一化也要认得出
    monkeypatch.setattr(sp, "_run", lambda *a, **k: (0, "guid-ok\n{GUID-STATIC}\n"))

    assert set(sp.active_ipv4_interfaces()) == {"{GUID-OK}", "{GUID-STATIC}"}


def test_active_ipv4_interfaces_falls_back_when_physical_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_iface_winreg(monkeypatch, {
        "{GUID-OK}": {"DhcpIPAddress": "10.10.0.5"},
        "{GUID-APIPA}": {"IPAddress": ["169.254.1.1"]},
        "{GUID-EMPTY}": {},
    })
    monkeypatch.setattr(sp, "_run", lambda *a, **k: (1, "powershell failed"))

    assert sp.active_ipv4_interfaces() == ["{GUID-OK}"]


def test_active_ipv4_interfaces_open_failure_and_non_windows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_iface_winreg(monkeypatch, {}, fail_open=True)
    assert sp.active_ipv4_interfaces() == []

    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    assert sp.active_ipv4_interfaces() == []


def test_physical_up_guids_normalizes_and_empty_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sp, "_run", lambda *a, **k: (0, " {aaa-1} \n\n{BBB-2}\n"))
    assert sp._physical_up_guids() == {"AAA-1", "BBB-2"}

    monkeypatch.setattr(sp, "_run", lambda *a, **k: (1, "err"))
    assert sp._physical_up_guids() == set()


def test_reg_get_text_handles_list_str_missing_and_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_iface_winreg(monkeypatch, {
        "X": {"Multi": ["1.1.1.1", "2.2.2.2"], "Plain": "hello"},
    })
    path = sp.TCPIP_IFACE_KEY + "\\X"
    assert sp._reg_get_text(path, "Plain") == "hello"
    assert sp._reg_get_text(path, "Multi") == "1.1.1.1,2.2.2.2"
    assert sp._reg_get_text(path, "Miss") == ""

    monkeypatch.setattr(sp.platform, "system", lambda: "Linux")
    assert sp._reg_get_text(path, "Plain") == ""


# ---------------------------------------------------------------- 审查 P3-92：PowerShell 回退与 PSModulePath


def test_powershell_exe_uses_pwsh_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import bootstart as boot_mod

    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "/opt/pwsh")
    assert sp._powershell_exe() == "/opt/pwsh"

    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: None)
    assert sp._powershell_exe() == "powershell"


def test_run_injects_psmodulepath_for_powershell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import bootstart as boot_mod

    seen: dict = {}

    class _Done:
        returncode = 0
        stdout = b""
        stderr = b""

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        seen["args"] = list(args)
        seen["env"] = kwargs.get("env")
        return _Done()

    monkeypatch.setattr(sp.subprocess, "run", fake_run)

    sp._run(["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-Command", "x"])
    # 环境变量值里的路径大小写随宿主（Git Bash 是 C:\\WINDOWS\\system32）；按小写比较
    assert boot_mod.WINDOWS_PS_MODULES.lower() in seen["env"]["PSModulePath"].lower()

    sp._run(["netsh", "int", "tcp", "show", "global"])
    assert seen["env"] is None


def test_speedup_powershell_calls_use_shared_exe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import bootstart as boot_mod

    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "/opt/pwsh")
    calls: list[list[str]] = []

    def fake_run(args, timeout=20.0):  # noqa: ANN001, ANN002, ANN202
        calls.append(list(args))
        script = args[-1]
        if "Get-NetAdapter" in script:
            return 0, "以太网|Realtek|1 Gbps|802.3"
        if "Get-DnsClientServerAddress" in script:
            return 0, "以太网|223.5.5.5"
        if "Get-NetIPConfiguration" in script:
            return 0, "以太网|Realtek PCIe"
        return 0, ""

    monkeypatch.setattr(sp, "_run", fake_run)

    assert sp.net_adapters()[0]["name"] == "以太网"
    assert sp.dns_servers()[0]["servers"] == ["223.5.5.5"]
    assert sp.dns_target_interface() == "以太网"
    assert [call[0] for call in calls] == ["/opt/pwsh", "/opt/pwsh", "/opt/pwsh"]


# ---------------------------------------------------------------- 畸形 URL（审查 cli-api-6）


def test_speedtest_malformed_urls_are_handled() -> None:
    """畸形 url 不再让 urlsplit/.port 的 ValueError 冒出来（审查 cli-api-6）。"""
    for bad in ("http://[bad", "http://example.com:99999/x"):
        result = sp.speedtest(url=bad, streams=1, seconds=1.0)
        assert result["ok"] is False
        assert "url 不合法" in result["error"]

    assert sp.speedtest_multi(urls=["http://[bad"])["ok"] is False
    assert sp.speedtest_ipv6(urls=["http://[bad"])["ok"] is False
    assert sp.speedtest_upload(urls=["http://[bad"])["ok"] is False
    assert sp.speedtest_interfaces(urls=["http://[bad"])["ok"] is False
    assert sp.speedtest_bound("127.0.0.1", urls=["http://[bad"])["ok"] is False


def test_speedtest_multi_skips_malformed_candidates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict = {}

    def fake_targets(targets, streams=4, seconds=6.0, timeout=15.0, **kw):  # noqa: ANN001, ANN201, ANN003
        seen["targets"] = list(targets)
        return {
            "ok": True, "mbps": 1.0, "bytes": 1, "seconds": 1.0, "streams": streams,
            "url": targets[0], "urls": list(targets), "errors": [],
        }

    monkeypatch.setattr(sp, "_speedtest_targets", fake_targets)
    out = sp.speedtest_multi(urls=["http://[bad", "http://ok/1"])
    assert out["ok"] is True
    assert seen["targets"] == ["http://ok/1"]


def test_diagnose_dns_hint_mentions_static_restriction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """docs-consistency-1：--dns 提示要写明仅对自动获取 DNS 的接口生效。"""
    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "net_adapters", lambda: [])
    monkeypatch.setattr(sp, "wifi_status", lambda: None)
    monkeypatch.setattr(sp, "tcp_global", lambda: {})
    monkeypatch.setattr(sp, "_reg_get", lambda path, name: None)
    monkeypatch.setattr(sp, "wifi_power_ac", lambda: None)
    monkeypatch.setattr(sp, "dns_servers", lambda: [{"interface": "以太网", "servers": ["1.1.1.1"]}])
    monkeypatch.setattr(sp, "rank_dns", lambda: [{"server": "223.5.5.5", "latency_ms": 5.0}])
    monkeypatch.setattr(sp, "dns_latency", lambda server, **k: 8.0)
    by_key = {item.key: item for item in sp.diagnose()}
    assert "静态 DNS" in by_key["dns"].hint
    assert "仅对自动获取 DNS 的接口生效" in by_key["dns"].hint


# ---------- review4 G3_monitor：调优互斥 ----------


def test_apply_and_restore_report_busy_when_another_tune_holds_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-9：另一个进程持锁时返回明确「正在执行」结果。"""
    from campusnet.lockfile import SingleInstance

    monkeypatch.setattr(sp.platform, "system", lambda: "Windows")
    monkeypatch.setattr(sp, "_run", lambda *a, **k: pytest.fail("持锁时不应执行命令"))
    monkeypatch.setattr(sp, "_reg_set", lambda *a, **k: pytest.fail("持锁时不应执行命令"))
    monkeypatch.setattr(sp, "_reg_delete", lambda *a, **k: pytest.fail("持锁时不应执行命令"))
    path = sp._tune_lock_path()  # noqa: SLF001
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        monkeypatch.setattr(sp, "CROSS_PROCESS_LOCK_TIMEOUT", 0.05)
        applied = sp.apply_fixes()
        assert len(applied) == 1 and applied[0].ok is False
        assert "另一个 tune 正在执行" in applied[0].detail
        restored = sp.restore_defaults()
        assert len(restored) == 1 and restored[0].ok is False
        assert "另一个 tune 正在执行" in restored[0].detail
    finally:
        holder.release()


def test_apply_fixes_serializes_concurrent_calls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-9：进程内并发 apply_fixes 被 RLock 串行化。"""
    entered = threading.Event()
    release = threading.Event()
    active = {"n": 0, "max": 0}
    calls: list[int] = []

    def fake_locked(**kwargs):  # noqa: ANN003, ANN202
        active["n"] += 1
        active["max"] = max(active["max"], active["n"])
        calls.append(1)
        entered.set()
        release.wait(5)
        active["n"] -= 1
        return [sp.FixResult("ok", "模拟", "", True)]

    monkeypatch.setattr(sp, "_apply_fixes_locked", fake_locked)
    results: list[list] = []
    first = threading.Thread(target=lambda: results.append(sp.apply_fixes()))
    first.start()
    second = None
    try:
        assert entered.wait(2)
        second = threading.Thread(target=lambda: results.append(sp.apply_fixes()))
        second.start()
        time.sleep(0.2)
        assert calls == [1], "第二路应被 RLock 挡住，不能与第一路交错执行"
    finally:
        release.set()
        first.join(timeout=3)
        if second is not None:
            second.join(timeout=3)
    assert active["max"] == 1 and len(calls) == 2 and len(results) == 2
