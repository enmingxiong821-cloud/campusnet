"""网络身份检查（wifi.py）单元测试。

netsh 全被隔离在 _run_netsh 单点，所以这里不碰真实系统命令：
monkeypatch 掉它，就能把「有线 / 热点 / 校园网」三种现场全部构造出来。
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from campusnet import cli as cli_mod
from campusnet import wifi as wifi_mod

INTERFACES_ZH = """接口名称 : WLAN
    描述 : Intel(R) Wi-Fi 6 AX201 160MHz
    GUID : 8f1c2d3e-4a5b-6c7d-8e9f-0a1b2c3d4e5f
    物理地址 : a4:b1:c2:d3:e4:f5
    状态 : 已连接
    SSID : CAMPUS
    BSSID : 8c:85:90:11:22:33
    网络类型 : 基础设施
    无线电类型 : 802.11ac
    信号强度 : 92%
"""

INTERFACES_EN = """Name : Wi-Fi
    Description : Intel(R) Wi-Fi 6
    GUID : 1111-2222
    Physical address : a4:b1:c2:d3:e4:f5
    State : connected
    SSID : CAMPUS
    BSSID : 8c:85:90:11:22:33
    Channel : 44
"""

PROFILES_ZH = """接口名称 : WLAN

当前用户配置文件 : OTHER

---------------------------------------------------------------------------
    所有用户配置文件 : CAMPUS-5G
    所有用户配置文件 : MyPhone
    所有用户配置文件 : CAMPUS
"""

PROFILES_EN = """Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : CAMPUS
    All User Profile     : Guest
"""


@pytest.fixture(autouse=True)
def _default_windows_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    """本文件原有用例都按 Windows 的 netsh 路径写；跨平台用例自行改 _platform。

    这样同一套用例在 Linux / macOS 的 CI 上也能复现 Windows 的 netsh 分支，
    不会被真实平台分支带走。scan() 仍按 os.name 判断，不受本夹具影响。
    """
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "windows")


@pytest.fixture()
def netsh_calls(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    """拦截所有 netsh 调用，返回调用参数列表。"""
    calls: list[list[str]] = []

    def fake_run(args: list[str], timeout: float = wifi_mod.NETSH_TIMEOUT):
        calls.append(list(args))
        return True, INTERFACES_ZH

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake_run)
    return calls


# ---------- current_ssid ----------


def test_current_ssid_reads_chinese_output(netsh_calls) -> None:  # noqa: ANN001
    assert wifi_mod.current_ssid() == "CAMPUS"


def test_current_ssid_reads_english_output(monkeypatch: pytest.MonkeyPatch) -> None:
    """netsh 输出随系统语言变化，英文环境下也要认。"""
    monkeypatch.setattr(
        wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, INTERFACES_EN)
    )
    assert wifi_mod.current_ssid() == "CAMPUS"


def test_current_ssid_skips_bssid_line(monkeypatch: pytest.MonkeyPatch) -> None:
    """BSSID 行的字段名形近 SSID，误读会拿到一串 MAC 地址。"""
    raw = "SSID : \nBSSID : 8c:85:90:11:22:33\n"
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, raw))
    # SSID 段为空时不应把 BSSID 的 MAC 当成 SSID 返回
    assert wifi_mod.current_ssid() == ""


def test_current_ssid_skips_disconnected_interface_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 ops-platform-12：多块无线网卡时，第一块未连接网卡的空 SSID 行不能
    让解析提前返回空串——后面已连接网卡的 SSID 才是当前连接。"""
    raw = (
        "接口名称 : WLAN\n"
        "    状态 : 已断开连接\n"
        "    SSID : \n"
        "    BSSID : 00:00:00:00:00:00\n"
        "\n"
        "接口名称 : WLAN 2\n"
        "    状态 : 已连接\n"
        "    SSID : CAMPUS\n"
        "    BSSID : 8c:85:90:11:22:33\n"
    )
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, raw))

    assert wifi_mod.current_ssid() == "CAMPUS"
    probe = wifi_mod.probe_ssid()
    assert probe.status == wifi_mod.SSID_CONNECTED and probe.ssid == "CAMPUS"


def test_multi_interface_hotspot_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """多网卡场景下读到的若是手机热点，身份检查照样要拦。"""
    raw = (
        "接口名称 : WLAN\n"
        "    状态 : 已断开连接\n"
        "    SSID : \n"
        "    BSSID : 00:00:00:00:00:00\n"
        "\n"
        "接口名称 : WLAN 2\n"
        "    状态 : 已连接\n"
        "    SSID : MyPhone\n"
        "    BSSID : 8c:85:90:11:22:33\n"
    )
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, raw))

    check = wifi_mod.ensure_campus_wifi(["CAMPUS"])
    assert check.ok is False and check.ssid == "MyPhone"


def test_current_ssid_empty_when_netsh_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        wifi_mod, "_run_netsh", lambda args, timeout=8.0: (False, "没有找到无线接口")
    )
    assert wifi_mod.current_ssid() == ""


def test_current_ssid_empty_when_no_match(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, "接口名称 : WLAN\n状态 : 已连接\n")
    )
    assert wifi_mod.current_ssid() == ""


# ---------- ensure_campus_wifi ----------


def test_empty_patterns_passes_without_running_netsh(netsh_calls) -> None:  # noqa: ANN001
    """留空即关闭：一个 netsh 都不该发，否则有线用户也要被拖慢。"""
    check = wifi_mod.ensure_campus_wifi([])
    assert check.ok is True
    assert netsh_calls == []


def test_empty_patterns_passes_with_blank_strings(netsh_calls) -> None:  # noqa: ANN001
    check = wifi_mod.ensure_campus_wifi(["", ""])
    assert check.ok is True
    assert netsh_calls == []


def test_wired_connection_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    """有线读不到 SSID，不能判定「不在校园网」。"""
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (False, ""))
    check = wifi_mod.ensure_campus_wifi(["CAMPUS"])
    assert check.ok is True
    assert check.ssid == ""


def test_matching_ssid_passes(netsh_calls) -> None:  # noqa: ANN001
    check = wifi_mod.ensure_campus_wifi(["CAMPUS"])
    assert check.ok is True
    assert check.ssid == "CAMPUS"


def test_ssid_match_is_case_insensitive(monkeypatch: pytest.MonkeyPatch) -> None:
    """校园网 SSID 常被写成 CAMPUS / campus 两种。"""
    monkeypatch.setattr(
        wifi_mod,
        "_run_netsh",
        lambda args, timeout=8.0: (True, INTERFACES_ZH.replace("CAMPUS", "campus")),
    )
    assert wifi_mod.ensure_campus_wifi(["CAMPUS"]).ok is True
    assert wifi_mod.ensure_campus_wifi(["campus"]).ok is True


def test_ssid_match_is_substring(netsh_calls) -> None:  # noqa: ANN001
    """SSID 常带后缀（CAMPUS-5G），按包含匹配而不是全等。"""
    assert wifi_mod.ensure_campus_wifi(["CAMPUS"]).ok is True


def test_any_pattern_matches_passes(netsh_calls) -> None:  # noqa: ANN001
    """pattern 之间是「或」关系，命中任意一个即可。"""
    check = wifi_mod.ensure_campus_wifi(["OTHER-NET", "CAMPUS", "THIRD"])
    assert check.ok is True


def test_hotspot_ssid_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """核心用例：连着手机热点时必须判失败，且信息要能解释后果。"""
    monkeypatch.setattr(
        wifi_mod,
        "_run_netsh",
        lambda args, timeout=8.0: (True, INTERFACES_ZH.replace("CAMPUS", "MyPhone")),
    )
    check = wifi_mod.ensure_campus_wifi(["CAMPUS"])
    assert check.ok is False
    assert check.ssid == "MyPhone"
    assert "MyPhone" in check.detail
    assert "CAMPUS" in check.detail


def test_rejected_check_never_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    """只返回 ok=False，不抛异常——真因该由门户报，不该被这里盖掉。"""
    monkeypatch.setattr(
        wifi_mod,
        "_run_netsh",
        lambda args, timeout=8.0: (True, INTERFACES_ZH.replace("CAMPUS", "Guest")),
    )
    result = wifi_mod.ensure_campus_wifi(["CAMPUS"])
    assert isinstance(result, wifi_mod.WifiCheck)
    assert result.ok is False


def test_timeout_error_is_swallowed(monkeypatch: pytest.MonkeyPatch) -> None:
    """netsh 超时抛异常时 _run_netsh 自己兜住，读不到 SSID 即按有线放行。"""

    def boom(args: list[str], timeout: float = 8.0, **_: object):
        raise subprocess.TimeoutExpired(args, timeout)

    monkeypatch.setattr(wifi_mod.subprocess, "run", boom)
    assert wifi_mod.current_ssid() == ""


# ---------- connect_to ----------


def test_connect_to_invokes_netsh(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(
        wifi_mod, "_run_netsh", lambda args, timeout=8.0: (seen.append(list(args)) or (True, "ok"))
    )
    ok, out = wifi_mod.connect_to("CAMPUS")
    assert (ok, out) == (True, "ok")
    assert seen == [["netsh", "wlan", "connect", "name=CAMPUS"]]


# ---------- saved_profiles ----------


def test_saved_profiles_parses_chinese_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, PROFILES_ZH))
    assert wifi_mod.saved_profiles() == ["CAMPUS-5G", "MyPhone", "CAMPUS"]


def test_saved_profiles_parses_english_output(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, PROFILES_EN))
    assert wifi_mod.saved_profiles() == ["CAMPUS", "Guest"]


def test_saved_profiles_returns_empty_on_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (False, ""))
    assert wifi_mod.saved_profiles() == []


# ---------- connect_campus_wifi ----------


def test_connect_campus_wifi_skips_when_already_on_campus(netsh_calls) -> None:  # noqa: ANN001
    check = wifi_mod.connect_campus_wifi(["CAMPUS"])
    assert check.ok is True
    assert check.ssid == "CAMPUS"
    assert all("connect" not in call for call in netsh_calls)


def test_connect_campus_wifi_connects_matching_saved_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = {"ssid": "MyPhone"}
    calls: list[list[str]] = []

    def fake(args: list[str], timeout: float = 8.0):
        calls.append(list(args))
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "interfaces":
            return True, INTERFACES_ZH.replace("CAMPUS", state["ssid"])
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "profiles":
            return True, PROFILES_ZH
        if args[:3] == ["netsh", "wlan", "connect"]:
            state["ssid"] = "CAMPUS-5G"
            return True, "已连接"
        return False, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    check = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=0)

    assert check.ok is True
    assert check.ssid == "CAMPUS-5G"
    assert ["netsh", "wlan", "connect", "name=CAMPUS-5G"] in calls


def test_connect_campus_wifi_reports_when_no_saved_profile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[list[str]] = []

    def fake(args: list[str], timeout: float = 8.0):
        calls.append(list(args))
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "interfaces":
            return True, INTERFACES_ZH.replace("CAMPUS", "MyPhone")
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "profiles":
            return True, PROFILES_ZH
        return False, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    check = wifi_mod.connect_campus_wifi(["UNIVERSITY"], connect_wait=0)

    assert check.ok is False
    assert "UNIVERSITY" in check.detail
    assert all("connect" not in call for call in calls)


def test_connect_campus_wifi_empty_patterns_does_not_touch_netsh(
    netsh_calls,
) -> None:  # noqa: ANN001
    check = wifi_mod.connect_campus_wifi(["", ""])
    assert check.ok is True
    assert netsh_calls == []


def test_connect_campus_wifi_reports_connect_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake(args: list[str], timeout: float = 8.0):
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "interfaces":
            return True, INTERFACES_ZH.replace("CAMPUS", "MyPhone")
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "profiles":
            return True, PROFILES_ZH
        return False, "无线接口未启用"

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    check = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=0)

    assert check.ok is False
    assert "无线接口未启用" in check.detail


def test_connect_campus_wifi_reports_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(args: list[str], timeout: float = 8.0):
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "interfaces":
            return True, INTERFACES_ZH.replace("CAMPUS", "MyPhone")
        if args[:3] == ["netsh", "wlan", "show"] and args[3] == "profiles":
            return True, PROFILES_ZH
        return True, "已发起连接"

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    check = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=0)

    assert check.ok is False
    assert "未连上" in check.detail


def test_cli_wifi_connect_uses_connect_campus_wifi(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(
        wifi_mod,
        "connect_campus_wifi",
        lambda patterns, connect_wait=30.0: (
            seen.append(list(patterns))
            or wifi_mod.WifiCheck(True, "已连接校园网（CAMPUS）", "CAMPUS")
        ),
    )

    rc = cli_mod.main(["wifi", "--connect", "CAMPUS", "--wait", "5"])

    assert rc == 0
    assert seen == [["CAMPUS"]]
    assert "已连接" in capsys.readouterr().out


# ---------- CLI 暴露层 ----------


def test_show_ssid_does_not_touch_database(
    tmp_db: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """纯诊断开关：不该为了看一眼 SSID 先在磁盘落一个库文件。

    Store() 构造会 mkdir 并建表，所以早退必须发生在它之前。
    """
    monkeypatch.setattr(
        wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, INTERFACES_ZH)
    )
    assert not tmp_db.exists(), "前置：库里还没有文件"

    rc = cli_mod.main(["add", "--show-ssid"])

    assert rc == 0
    assert "当前 Wi-Fi：CAMPUS" in capsys.readouterr().out
    assert not tmp_db.exists(), "--show-ssid 不该创建数据库"


def test_show_ssid_reports_wired_as_not_connected(
    tmp_db: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda args, timeout=8.0: (False, ""))
    assert cli_mod.main(["add", "--show-ssid"]) == 0
    assert "(未连接无线网)" in capsys.readouterr().out
    assert not tmp_db.exists()


def test_show_ssid_tolerates_bad_extra_json(
    tmp_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """同时给了非法 --extra 时，--show-ssid 仍应正常返回，不被参数校验牵连。"""
    monkeypatch.setattr(
        wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, INTERFACES_ZH)
    )
    assert cli_mod.main(["add", "--show-ssid", "--extra", "{not json"]) == 0
    assert not tmp_db.exists()


def test_wifi_ssid_flag_lands_in_extra_fields(tmp_db: Path) -> None:
    """--wifi-ssid 省掉手写 JSON，但结果必须和手写等价。"""
    assert (
        cli_mod.main(
            [
                "add",
                "--name",
                "宿舍",
                "--portal",
                "http://10.0.0.1/eportal/portal/login",
                "--wifi-ssid",
                "CAMPUS",
                "--username",
                "20240001",
                "--password",
                "campus@2024",
            ]
        )
        == 0
    )
    from campusnet.storage import Store

    acc = Store(tmp_db).list_accounts()[0]
    assert acc.extra_fields["wifi_ssid"] == "CAMPUS"


def test_wifi_auto_connect_flag_lands_in_extra_fields(tmp_db: Path) -> None:
    assert (
        cli_mod.main(
            [
                "add",
                "--name",
                "宿舍",
                "--portal",
                "http://10.0.0.1/eportal/portal/login",
                "--wifi-ssid",
                "CAMPUS",
                "--wifi-auto-connect",
                "--username",
                "20240001",
                "--password",
                "campus@2024",
            ]
        )
        == 0
    )
    from campusnet.storage import Store

    acc = Store(tmp_db).list_accounts()[0]
    assert acc.extra_fields["wifi_ssid"] == "CAMPUS"
    assert acc.extra_fields["wifi_auto_connect"] == "1"


def test_cli_wifi_lists_wired_and_wireless_adapters(
    tmp_db: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """`run.py wifi`：当前 SSID、物理网卡（有线 + 无线）与网关候选一次看全。"""
    from campusnet import access as access_mod

    monkeypatch.setattr(
        wifi_mod, "_run_netsh", lambda args, timeout=8.0: (True, INTERFACES_ZH)
    )
    monkeypatch.setattr(
        access_mod,
        "local_ipv4_addresses",
        lambda _platform=None: [
            ("以太网", "10.128.235.208"),
            ("WLAN", "10.129.5.7"),
        ],
    )

    rc = cli_mod.main(["wifi"])
    out = capsys.readouterr().out

    assert rc == 0
    assert "当前 Wi-Fi: CAMPUS" in out
    assert "以太网" in out and "10.128.235.208" in out
    assert "WLAN" in out and "10.129.5.7" in out
    assert "10.129.0.1" in out
    assert not tmp_db.exists(), "wifi 总览不该创建数据库"


def test_explicit_extra_overrides_wifi_ssid_flag(tmp_db: Path) -> None:
    """显式 JSON 是逃生舱，优先于便捷开关，不该被 --wifi-ssid 覆盖。"""
    assert (
        cli_mod.main(
            [
                "add",
                "--name",
                "宿舍",
                "--portal",
                "http://10.0.0.1/eportal/portal/login",
                "--wifi-ssid",
                "WRONG",
                "--extra",
                '{"wifi_ssid": "CAMPUS"}',
                "--username",
                "20240001",
                "--password",
                "campus@2024",
            ]
        )
        == 0
    )
    from campusnet.storage import Store

    acc = Store(tmp_db).list_accounts()[0]
    assert acc.extra_fields["wifi_ssid"] == "CAMPUS"

# ---------- 扫描与 AP 优选 ----------

NETWORKS_EN = """Interface name : Wi-Fi

There are 2 networks currently visible.

SSID 1 : CAMPUS
    Network type            : Infrastructure
    Authentication          : WPA2-Enterprise
    Encryption              : CCMP
    BSSID 1                 : 8c:85:90:11:22:33
         Signal             : 92%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 36
    BSSID 2                 : 8c:85:90:44:55:66
         Signal             : 70%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6

SSID 2 : MyPhone
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 12:34:56:78:9a:bc
         Signal             : 99%
         Band               : 2.4 GHz
         Channel            : 11
"""

NETWORKS_ZH = """接口名称 : WLAN

SSID 1 : 校园网
    网络类型 : 基础结构
    身份验证 : WPA2-企业
    加密 : CCMP
    BSSID 1 : AA-BB-CC-DD-EE-FF
         信号 : 81%
         无线电类型 : 802.11ax
         频带 : 5 GHz
         信道 : 44
"""


def test_parse_networks_english_multiple_bssids() -> None:
    aps = wifi_mod.parse_networks(NETWORKS_EN)
    assert len(aps) == 3
    first = aps[0]
    assert first.ssid == "CAMPUS" and first.bssid == "8C:85:90:11:22:33"
    assert first.signal == 92 and first.band == "5 GHz" and first.channel == "36"
    assert first.auth == "WPA2-Enterprise" and first.secure is True
    assert aps[1].signal == 70 and aps[1].band == "2.4 GHz"


def test_parse_networks_chinese_and_bssid_dashes() -> None:
    aps = wifi_mod.parse_networks(NETWORKS_ZH)
    assert len(aps) == 1
    assert aps[0].ssid == "校园网" and aps[0].bssid == "AA:BB:CC:DD:EE:FF"
    assert aps[0].signal == 81 and aps[0].channel == "44"


def test_rank_aps_prefers_5g_on_tie() -> None:
    aps = [
        wifi_mod.AccessPoint("CAMPUS", "a", signal=80, band="2.4 GHz"),
        wifi_mod.AccessPoint("CAMPUS", "b", signal=80, band="5 GHz"),
        wifi_mod.AccessPoint("OTHER", "c", signal=99, band="5 GHz"),
    ]
    ranked = wifi_mod.rank_aps(aps, ["CAMPUS"])
    assert [ap.bssid for ap in ranked] == ["b", "a"]


def test_connect_best_picks_strongest_saved(monkeypatch: pytest.MonkeyPatch) -> None:
    aps = [
        wifi_mod.AccessPoint("CAMPUS-2G", "a", signal=70, band="2.4 GHz"),
        wifi_mod.AccessPoint("CAMPUS-5G", "b", signal=88, band="5 GHz"),
    ]
    state = {"ssid": "MyPhone"}
    monkeypatch.setattr(wifi_mod, "scan", lambda interface="": aps)
    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: ["CAMPUS-2G", "CAMPUS-5G"])
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: state["ssid"])
    calls: list[str] = []

    def fake_connect(name: str) -> tuple[bool, str]:
        calls.append(name)
        state["ssid"] = name
        return True, "ok"

    monkeypatch.setattr(wifi_mod, "connect_to", fake_connect)
    check = wifi_mod.connect_best(["CAMPUS"], connect_wait=0)
    assert check.ok is True and check.ssid == "CAMPUS-5G"
    assert calls == ["CAMPUS-5G"]


def test_cli_wifi_scan_json(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    aps = [
        wifi_mod.AccessPoint("CAMPUS", "AA:BB:CC:DD:EE:FF", signal=90, band="5 GHz", channel="44"),
    ]
    monkeypatch.setattr(wifi_mod, "scan", lambda interface="": aps)
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "MyPhone")
    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: ["CAMPUS"])
    rc = cli_mod.main(["wifi", "--scan", "--json"])
    assert rc == 0
    import json

    data = json.loads(capsys.readouterr().out)
    assert data["access_points"][0]["ssid"] == "CAMPUS"
    assert data["current_ssid"] == "MyPhone"


def test_rank_min_signal_and_best_ap(monkeypatch: pytest.MonkeyPatch) -> None:
    aps = [
        wifi_mod.AccessPoint("CAMPUS", "a", signal=10, band="5 GHz"),
        wifi_mod.AccessPoint("CAMPUS", "b", signal=80, band="2.4 GHz"),
    ]
    assert [ap.bssid for ap in wifi_mod.rank_aps(aps, ["CAMPUS"], min_signal=50)] == ["b"]
    monkeypatch.setattr(wifi_mod, "scan", lambda interface="": aps)
    assert wifi_mod.best_ap(["CAMPUS"], min_signal=50).bssid == "b"
    assert wifi_mod.best_ap(["NOPE"]) is None


def test_connect_best_no_profiles_and_no_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "MyPhone")
    monkeypatch.setattr(wifi_mod, "scan", lambda interface="": [])
    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: [])
    assert wifi_mod.connect_best(["CAMPUS"]).ok is False

    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: ["Other"])
    check = wifi_mod.connect_best(["CAMPUS"])
    assert check.ok is False and "没有匹配" in check.detail


def test_connect_best_empty_rules_is_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """cli-api-10 收尾：显式传入的空规则不是「跳过」，返回失败。"""
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "CAMPUS")
    for empty in ([], ["", "  "]):
        check = wifi_mod.connect_best(empty)
        assert check.ok is False and "SSID 规则为空" in check.detail


def test_scan_returns_empty_on_non_windows_and_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod.os, "name", "posix")
    assert wifi_mod.scan() == []
    monkeypatch.setattr(wifi_mod.os, "name", "nt")
    monkeypatch.setattr(wifi_mod, "_run_netsh", lambda *a, **k: (False, ""))
    assert wifi_mod.scan() == []


def test_cli_wifi_scan_empty(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import cli as cli_mod2

    monkeypatch.setattr(wifi_mod, "scan", lambda interface="": [])
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "")
    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: [])
    rc = cli_mod2.main(["wifi", "--scan"])
    assert rc == 1
    assert "未扫描到 AP" in capsys.readouterr().out


# ---------- 审查 ops-platform-4：macOS / Linux 的 SSID 读取 ----------


def test_current_ssid_linux_reads_iwgetid(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "linux")
    seen: list[list[str]] = []

    def fake(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        seen.append(list(args))
        if args[0] == "iwgetid":
            return True, "CAMPUS-5G\n"
        return False, "FileNotFoundError: nmcli"

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    assert wifi_mod.current_ssid() == "CAMPUS-5G"
    assert seen[0] == ["iwgetid", "-r"]


def test_current_ssid_linux_falls_back_to_nmcli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "linux")
    calls: list[list[str]] = []

    def fake(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        calls.append(list(args))
        if args[0] == "iwgetid":
            return False, "FileNotFoundError: iwgetid"
        if args[0] == "nmcli":
            return True, "no:Other\nyes:CAMPUS-5G\n"
        return False, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    assert wifi_mod.current_ssid() == "CAMPUS-5G"
    assert any(call[0] == "nmcli" for call in calls)


def test_current_ssid_linux_unescapes_nmcli_colon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "linux")

    def fake(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        if args[0] == "iwgetid":
            return False, "FileNotFoundError: iwgetid"
        return True, "yes:Lab\\:2G\n"

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    assert wifi_mod.current_ssid() == "Lab:2G"


def test_linux_hotspot_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """Linux 上读到 SSID 后热点保护要真正生效，不再被当成有线放行。"""
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "linux")

    def fake(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        if args[0] == "iwgetid":
            return False, "FileNotFoundError: iwgetid"
        return True, "yes:MyPhone\n"

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    check = wifi_mod.ensure_campus_wifi(["CAMPUS"])

    assert check.ok is False and check.ssid == "MyPhone"
    assert "CAMPUS" in check.detail


def test_linux_without_tools_reports_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "linux")
    monkeypatch.setattr(
        wifi_mod,
        "_run_netsh",
        lambda args, timeout=8.0: (False, "FileNotFoundError: " + args[0]),
    )

    probe = wifi_mod.probe_ssid()
    check = wifi_mod.ensure_campus_wifi(["CAMPUS"])

    assert probe.ssid == "" and probe.status == wifi_mod.SSID_UNSUPPORTED
    assert check.ok is True and "无法读取" in check.detail and "跳过" in check.detail


def test_linux_no_wireless_is_distinguished_from_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "linux")

    def fake(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        if args[0] == "iwgetid":
            return False, "FileNotFoundError: iwgetid"
        return True, "no:Other\n"

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    probe = wifi_mod.probe_ssid()
    check = wifi_mod.ensure_campus_wifi(["CAMPUS"])

    assert probe.status == wifi_mod.SSID_NO_WIRELESS
    assert check.ok is True and "未连接无线网" in check.detail


def test_current_ssid_darwin_reads_networksetup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "darwin")
    monkeypatch.setattr(wifi_mod, "_airport_binary", lambda: None)
    listing = (
        "Hardware Port: Wi-Fi\n"
        "Device: en0\n"
        "Ethernet Address: a4:b1:c2:d3:e4:f5\n\n"
        "Hardware Port: Ethernet\n"
        "Device: en1\n"
    )

    def fake(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        if args[:2] == ["networksetup", "-listallhardwareports"]:
            return True, listing
        if args[:2] == ["networksetup", "-getairportnetwork"]:
            if args[2] == "en0":
                return True, "Current Wi-Fi Network: CAMPUS\n"
            return True, "You are not associated with an AirPort network.\n"
        return False, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    assert wifi_mod.current_ssid() == "CAMPUS"


def test_current_ssid_darwin_airport_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "darwin")
    monkeypatch.setattr(wifi_mod, "_airport_binary", lambda: "/usr/sbin/airport")

    def fake(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        if args[:2] == ["networksetup", "-listallhardwareports"]:
            return False, "FileNotFoundError: networksetup"
        if args[0] == "/usr/sbin/airport":
            return True, "     SSID: eduroam\n     BSSID: 8c:85:90:11:22:33\n"
        return False, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake)

    assert wifi_mod.current_ssid() == "eduroam"


def test_darwin_not_associated_and_unsupported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "darwin")
    monkeypatch.setattr(wifi_mod, "_airport_binary", lambda: None)

    def not_associated(args: list[str], timeout: float = 8.0) -> tuple[bool, str]:
        if args[:2] == ["networksetup", "-listallhardwareports"]:
            return True, "Hardware Port: Wi-Fi\nDevice: en0\n"
        return True, "You are not associated with an AirPort network.\n"

    monkeypatch.setattr(wifi_mod, "_run_netsh", not_associated)
    assert wifi_mod.probe_ssid().status == wifi_mod.SSID_NO_WIRELESS

    monkeypatch.setattr(
        wifi_mod,
        "_run_netsh",
        lambda args, timeout=8.0: (False, "FileNotFoundError: " + args[0]),
    )
    assert wifi_mod.probe_ssid().status == wifi_mod.SSID_UNSUPPORTED
