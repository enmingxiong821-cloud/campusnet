"""电源体检（power prep）：Windows/Linux/macOS 检查项、修复路径与 CLI 接线。"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from campusnet import cli as cli_mod
from campusnet import powerprep


def _patch_run(monkeypatch: pytest.MonkeyPatch, output: str = "") -> None:
    """让所有系统命令都失败（或返回给定文本），避免测试真的执行 reg/powercfg。"""
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, output))


def test_run_windows_returns_all_items(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_run(monkeypatch)
    monkeypatch.setattr(
        powerprep,
        "_check_time_skew",
        lambda: powerprep.PowerItem("时间偏差", powerprep.OK, "跳过"),
    )

    items = powerprep.run(fix=False, plat="win32")

    assert [i.name for i in items] == [
        "管理员权限",
        "快速启动",
        "网卡魔术包唤醒",
        "可唤醒设备",
        "睡眠超时",
        "远程桌面",
        "自动登录",
        "时间偏差",
        "BIOS 来电自启",
    ]
    assert all(i.status in (powerprep.OK, powerprep.WARN, powerprep.MANUAL) for i in items)


def test_run_linux_returns_items(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_run(monkeypatch)
    monkeypatch.setattr(powerprep.shutil, "which", lambda _name: None)
    monkeypatch.setattr(
        powerprep,
        "_check_time_skew",
        lambda: powerprep.PowerItem("时间偏差", powerprep.OK, "跳过"),
    )

    items = powerprep.run(fix=False, plat="linux")

    names = [i.name for i in items]
    assert "网卡 WOL" in names
    assert "定时唤醒" in names
    assert "时间偏差" in names


def test_fast_startup_ok_when_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: "0x0")

    assert powerprep._check_fast_startup(fix=False).status == powerprep.OK


def test_fast_startup_warns_and_fixes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: "0x1")
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    monkeypatch.setattr(powerprep, "_set_reg_dword", lambda key, value, data: True)

    assert powerprep._check_fast_startup(fix=False).status == powerprep.WARN
    fixed = powerprep._check_fast_startup(fix=True)
    assert fixed.status == powerprep.FIXED
    assert fixed.undo


def test_fast_startup_fix_needs_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: "0x1")
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)

    assert powerprep._check_fast_startup(fix=True).status == powerprep.MANUAL


def test_wake_on_lan_parses_powershell(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = json.dumps(
        [
            {"Name": "以太网", "WakeOnMagicPacket": "Enabled", "WakeOnPattern": "Disabled"},
            {"Name": "Wi-Fi", "WakeOnMagicPacket": "Disabled", "WakeOnPattern": "Disabled"},
        ]
    )
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, payload))

    item = powerprep._check_wake_on_lan(fix=False)

    assert item.status == powerprep.WARN
    assert "Wi-Fi" in item.detail


def test_time_skew_skips_when_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise(*args, **kwargs):  # noqa: ANN002, ANN003
        raise OSError("offline")

    monkeypatch.setattr(powerprep.urllib.request, "urlopen", _raise)

    item = powerprep._check_time_skew()

    assert item.status == powerprep.OK
    assert "跳过" in item.detail


def test_time_skew_warns_when_skewed(monkeypatch: pytest.MonkeyPatch) -> None:
    class Response:
        headers = {"Date": "Mon, 13 Oct 2020 00:00:00 GMT"}

        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *args) -> None:  # noqa: ANN002
            return None

    monkeypatch.setattr(powerprep.urllib.request, "urlopen", lambda *a, **k: Response())

    item = powerprep._check_time_skew()

    assert item.status == powerprep.WARN
    assert "超过 5 分钟" in item.detail


def test_render_and_exit_code() -> None:
    items = [
        powerprep.PowerItem("A", powerprep.OK, "好"),
        powerprep.PowerItem("B", powerprep.MANUAL, "要人工"),
    ]

    assert powerprep.exit_code(items) == 1
    text = powerprep.render(items)
    assert "[OK  ] A" in text
    assert "[人工] B" in text


def test_render_json() -> None:
    items = [powerprep.PowerItem("A", powerprep.OK, "好")]

    data = json.loads(powerprep.render(items, as_json=True))

    assert data[0]["name"] == "A"
    assert data[0]["status"] == "ok"


def test_cli_power_prep(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        powerprep,
        "run",
        lambda fix=False, yes=False, plat=None: [
            powerprep.PowerItem("测试", powerprep.OK, "通过")
        ],
    )

    assert cli_mod.main(["power", "prep"]) == 0
    assert "测试" in capsys.readouterr().out


def test_cli_power_prep_json(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        powerprep,
        "run",
        lambda fix=False, yes=False, plat=None: [
            powerprep.PowerItem("测试", powerprep.OK, "通过")
        ],
    )

    assert cli_mod.main(["power", "prep", "--json"]) == 0
    assert '"status"' in capsys.readouterr().out


def test_cli_power_prep_fix_yes(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    calls: list[tuple] = []

    def fake_run(fix: bool = False, yes: bool = False, plat=None):  # noqa: ANN001, ANN002
        calls.append((fix, yes))
        return [powerprep.PowerItem("测试", powerprep.FIXED, "已修")]

    monkeypatch.setattr(powerprep, "run", fake_run)

    assert cli_mod.main(["power", "prep", "--fix", "--yes"]) == 0
    assert calls == [(True, True)]


def test_cli_doctor_power(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        powerprep,
        "run",
        lambda fix=False, yes=False, plat=None: [
            powerprep.PowerItem("测试", powerprep.OK, "通过")
        ],
    )

    assert cli_mod.main(["doctor", "--power"]) == 0
    assert "测试" in capsys.readouterr().out


# ------------------------------------------------------- 平台分支补测（F2）
# 下面按「不修 / 修成功 / 修失败 / 无权限」四态覆盖各项，让平台相关路径
# 都有可判定的结论；全部用 stub，不真的改注册表或跑 powercfg。


def test_reg_helpers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        powerprep, "_run", lambda args, timeout=20: (True, "  HiberbootEnabled  REG_DWORD  0x0")
    )
    assert powerprep._reg_query_value("k", "HiberbootEnabled") == "0x0"

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert powerprep._reg_query_value("k", "HiberbootEnabled") is None
    assert powerprep._set_reg_dword("k", "v", 0) is False

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, "ok"))
    assert powerprep._set_reg_dword("k", "v", 0) is True


def test_run_helper_swallows_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):
        raise OSError("missing binary")

    monkeypatch.setattr(powerprep.subprocess, "run", boom)
    assert powerprep._run(["nope"]) == (False, "")


def test_is_admin_and_check_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, ""))
    assert powerprep._is_admin() is True
    assert powerprep._check_admin().status == powerprep.OK

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert powerprep._is_admin() is False
    assert powerprep._check_admin().status == powerprep.MANUAL


def test_fast_startup_fix_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: "0x1")
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    monkeypatch.setattr(powerprep, "_set_reg_dword", lambda key, value, data: False)

    item = powerprep._check_fast_startup(fix=True)
    assert item.status == powerprep.MANUAL
    assert "修改失败" in item.detail


def test_wake_magic_adapters_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    # 命令失败 → readable=False；空输出（命令成功却没有网卡报告）→ readable=True
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert powerprep._wake_magic_adapters() == ([], [], False)

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, "   "))
    assert powerprep._wake_magic_adapters() == ([], [], True)

    # 坏 JSON → 读不出来
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, "not json"))
    assert powerprep._wake_magic_adapters() == ([], [], False)

    payload = json.dumps([{"Name": ""}, "junk", {"Name": "eth0", "WakeOnMagicPacket": "Disabled"}])
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, payload))
    allowed, denied, readable = powerprep._wake_magic_adapters()
    assert allowed == [] and denied == ["eth0"]
    assert readable is True


def test_wake_magic_adapters_only_trusts_wake_on_magic_packet(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-4：WakeOnPattern=Enabled 不能替代 WakeOnMagicPacket。"""
    payload = json.dumps(
        [
            # 只开 Pattern：魔术包唤不醒，必须判 denied 可修，不能判 allowed
            {"Name": "pattern-only", "WakeOnMagicPacket": "Disabled", "WakeOnPattern": "Enabled"},
            # 只开 MagicPacket：够了
            {"Name": "magic-only", "WakeOnMagicPacket": "Enabled", "WakeOnPattern": "Disabled"},
            # 驱动不支持：不参与判定
            {"Name": "vethernet", "WakeOnMagicPacket": "Unsupported", "WakeOnPattern": "Unsupported"},
        ]
    )
    seen: dict = {}

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        seen["args"] = args
        return True, payload

    monkeypatch.setattr(powerprep, "_run", fake_run)
    allowed, denied, readable = powerprep._wake_magic_adapters()

    assert allowed == ["magic-only"]
    assert denied == ["pattern-only"]
    assert readable is True
    # 模块缺失时脚本要非 0 退出，才能把「模块坏了」和「驱动没暴露」分开
    assert "Get-Command Get-NetAdapterPowerManagement" in " ".join(seen["args"])

    # Pattern 开着、MagicPacket 关着 → WARN 且可修（旧逻辑会报 OK）
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: (allowed, denied, readable))
    item = powerprep._check_wake_on_lan(fix=False)
    assert item.status == powerprep.WARN
    assert item.fixable is True
    assert "pattern-only" in item.detail


def test_wake_on_lan_unreadable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], [], False))
    item = powerprep._check_wake_on_lan(fix=False)
    assert item.status == powerprep.MANUAL
    assert item.fixable is False
    assert "NetAdapter 模块不可用或命令失败" in item.detail


def test_wake_on_lan_unsupported_only_blames_driver_not_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-5：命令成功但没有任何网卡报告电源管理（全是 Unsupported /
    物理网卡不在返回集）时，detail 要说驱动未暴露，不能再说 PowerShell 模块坏了。"""
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], [], True))
    item = powerprep._check_wake_on_lan(fix=False)

    assert item.status == powerprep.MANUAL
    assert item.fixable is False
    assert "Get-NetAdapterPowerManagement" in item.detail
    assert "驱动未暴露" in item.detail
    assert "模块不可用" not in item.detail


def test_wake_on_lan_accepts_legacy_two_tuple_stub(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """只返回 (allowed, denied) 二元组的旧调用方/测试桩不能崩。"""
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], []))
    item = powerprep._check_wake_on_lan(fix=False)
    assert item.status == powerprep.MANUAL
    assert item.fixable is False


def test_wake_on_lan_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: (["eth0"], [], True))
    item = powerprep._check_wake_on_lan(fix=False)
    assert item.status == powerprep.OK
    assert "eth0" in item.detail


def test_wake_on_lan_fix_needs_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["eth0"], True))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)
    assert powerprep._check_wake_on_lan(fix=True).status == powerprep.MANUAL


def test_wake_on_lan_fix_all_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["eth0", "wlan0"], True))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, ""))
    item = powerprep._check_wake_on_lan(fix=True)
    assert item.status == powerprep.FIXED
    assert "eth0" in item.detail


def test_wake_on_lan_fix_partial_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["eth0"], True))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    item = powerprep._check_wake_on_lan(fix=True)
    assert item.status == powerprep.MANUAL
    assert "eth0" in item.detail


def test_wake_on_lan_fix_escapes_curly_quote_in_adapter_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 security-surface-5：网卡别名里的弯引号 U+2019 也要翻倍转义，
    否则 PowerShell 会提前闭合字符串、把后面的文本当语句执行。"""
    calls: list[list[str]] = []

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        calls.append(list(args))
        return True, ""

    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["eth\u2019lan"], True))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    monkeypatch.setattr(powerprep, "_run", fake_run)

    item = powerprep._check_wake_on_lan(fix=True)

    assert item.status == powerprep.FIXED
    script = " ".join(calls[0])
    assert "eth\u2019\u2019lan" in script
    assert "eth\u2019lan" not in script


def test_wake_armed_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert powerprep._check_wake_armed().status == powerprep.MANUAL

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, "  \n "))
    assert powerprep._check_wake_armed().status == powerprep.WARN

    # 审查 ops-platform-14：键盘/鼠标默认就在 wake_armed 名单里。旧用例拿「设备 1..5」
    # 断言非空即 OK，正是被这个 bug 误导；现在只有非网卡设备时必须 WARN。
    text = "\n".join(
        ["HID Keyboard Device", "HID-compliant mouse (001)", *[f"设备 {i}" for i in range(1, 5)]]
    )
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, text))
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["以太网"]))
    item = powerprep._check_wake_armed()
    assert item.status == powerprep.WARN
    assert item.fixable is True
    assert "HID Keyboard Device" in item.detail
    assert "…" in item.detail  # 超过 3 个时截断


def test_wake_armed_requires_nic_in_list(monkeypatch: pytest.MonkeyPatch) -> None:
    nic = "Realtek Gaming 2.5GbE Family Controller"
    lines = [
        "HID-compliant mouse (001)",
        "HID Keyboard Device (002)",
        nic,
        "USB Root Hub",
    ]
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, "\n".join(lines)))
    monkeypatch.setattr(powerprep, "_physical_adapter_identifiers", lambda: ["以太网", nic])
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["以太网"]))

    item = powerprep._check_wake_armed()

    assert item.status == powerprep.OK
    assert nic in item.detail
    assert "HID" not in item.detail  # 详情只列命中的网卡条目

    # 命中插座越多越截断
    many = "\n".join(f"NIC {i}" for i in range(1, 6))
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, many))
    monkeypatch.setattr(powerprep, "_physical_adapter_identifiers", lambda: ["NIC"])
    item2 = powerprep._check_wake_armed()
    assert item2.status == powerprep.OK and "…" in item2.detail


def test_wake_armed_fix_runs_even_when_hid_devices_listed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """旧逻辑见名单非空就不修；HID 在名单里时网卡始终没被 deviceenablewake。"""
    nic = "Realtek Gaming 2.5GbE Family Controller"
    monkeypatch.setattr(powerprep, "_physical_adapter_identifiers", lambda: ["以太网", nic])
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["以太网"]))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    calls: list[list[str]] = []

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if args[:2] == ["powercfg", "/devicequery"] and args[-1] == "wake_armed":
            return True, "HID Keyboard Device (002)\nHID-compliant mouse (001)"
        if args[:2] == ["powercfg", "/devicequery"] and args[-1] == "wake_programmable":
            return True, f"{nic}\nHID Keyboard Device (002)"
        return True, ""

    monkeypatch.setattr(powerprep, "_run", fake_run)

    item = powerprep._check_wake_armed(fix=True)

    assert item.status == powerprep.FIXED
    assert ["powercfg", "/deviceenablewake", nic] in calls
    # 审查 ops-platform-4：适配器别名（「以太网」）不在 wake_programmable 里，
    # /deviceenablewake 不认它，传进去只会误报修改失败。
    assert ["powercfg", "/deviceenablewake", "以太网"] not in calls


def test_sleep_timeout_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert powerprep._check_sleep_timeout(fix=False).status == powerprep.MANUAL

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, "无索引"))
    assert "无法解析" in powerprep._check_sleep_timeout(fix=False).detail

    # 已是 0：OK
    monkeypatch.setattr(
        powerprep, "_run",
        lambda args, timeout=20: (True, "当前交流电源设置索引: 0x00000000"),
    )
    assert powerprep._check_sleep_timeout(fix=False).status == powerprep.OK

    # 非 0 且不提权修改：MANUAL
    mono = lambda args, timeout=20: (True, "当前交流电源设置索引: 0x0000001e")  # noqa: E731
    monkeypatch.setattr(powerprep, "_run", mono)
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)
    assert powerprep._check_sleep_timeout(fix=True).status == powerprep.MANUAL

    # 非 0 且警告（不修）
    assert powerprep._check_sleep_timeout(fix=False).status == powerprep.WARN


def test_sleep_timeout_fix_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    text = "当前交流电源设置索引: 0x0000001e"
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, text))
    assert powerprep._check_sleep_timeout(fix=True).status == powerprep.FIXED

    # /change 失败：MANUAL
    def selective(args, timeout=20):
        if args[:1] == ["powercfg"] and "/change" in args:
            return False, ""
        return True, text

    monkeypatch.setattr(powerprep, "_run", selective)
    assert powerprep._check_sleep_timeout(fix=True).status == powerprep.MANUAL


def test_sleep_timeout_plain_decimal(monkeypatch: pytest.MonkeyPatch) -> None:
    """十进制也能解析，且 STANDBYIDLE 的秒要换算成分钟（0x708=1800 s→30 分钟）。"""
    monkeypatch.setattr(
        powerprep, "_run", lambda args, timeout=20: (True, "当前交流电源设置索引: 1800")
    )
    item = powerprep._check_sleep_timeout(fix=False)
    assert item.status == powerprep.WARN
    assert "30 分钟" in item.detail
    assert "standby-timeout-ac 30" in item.undo

    monkeypatch.setattr(
        powerprep, "_run", lambda args, timeout=20: (True, "当前交流电源设置索引: 0x00000708")
    )
    item2 = powerprep._check_sleep_timeout(fix=False)
    assert "30 分钟" in item2.detail and "standby-timeout-ac 30" in item2.undo


def test_remote_desktop_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: "0x0")
    assert powerprep._check_remote_desktop(fix=False).status == powerprep.OK

    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: None)
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)
    assert powerprep._check_remote_desktop(fix=True).status == powerprep.MANUAL

    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: None)
    assert powerprep._check_remote_desktop(fix=False).status == powerprep.WARN

    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    monkeypatch.setattr(powerprep, "_set_reg_dword", lambda key, value, data: True)
    assert powerprep._check_remote_desktop(fix=True).status == powerprep.FIXED

    monkeypatch.setattr(powerprep, "_set_reg_dword", lambda key, value, data: False)
    assert powerprep._check_remote_desktop(fix=True).status == powerprep.MANUAL


def test_auto_logon_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: "1")
    assert powerprep._check_auto_logon().status == powerprep.OK

    monkeypatch.setattr(powerprep, "_reg_query_value", lambda key, value: None)
    assert powerprep._check_auto_logon().status == powerprep.MANUAL


def test_bios_ac_recovery_reads_board(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        powerprep, "_run", lambda args, timeout=20: (True, "Manufacturer  Product\nASUS  PRIME B450M")
    )
    assert "ASUS" in powerprep._check_bios_ac_recovery().detail

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert "未知主板" in powerprep._check_bios_ac_recovery().detail


def test_bios_ac_recovery_handles_wmic_crlf_and_blank_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-8：wmic 输出是 \\r\\r\\n 且末尾带空行，旧代码取
    splitlines()[-1] 恒为空串，主板总被报成「未知主板」。"""
    text = "Manufacturer  Product\r\r\nASUS  PRIME B450M\r\r\n\r\r\n"
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, text))
    item = powerprep._check_bios_ac_recovery()
    assert "ASUS" in item.detail and "未知主板" not in item.detail

    # 只有表头 + 空行：仍应是未知主板，不能把表头当厂商
    header_only = "Manufacturer  Product\r\r\n\r\r\n"
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, header_only))
    assert "未知主板" in powerprep._check_bios_ac_recovery().detail

    # wmic 不在时走 CIM 回退，输出带尾空行也要取到最后一条非空行
    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        if args[:1] == ["wmic"]:
            return False, ""
        return True, "ASUS PRIME B450M\n\n"

    monkeypatch.setattr(powerprep, "_run", fake_run)
    assert "ASUS" in powerprep._check_bios_ac_recovery().detail


def test_linux_wol_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    # 没装 ethtool
    monkeypatch.setattr(powerprep.shutil, "which", lambda _name: None)
    assert powerprep._check_linux_wol(fix=False).status == powerprep.MANUAL

    monkeypatch.setattr(powerprep.shutil, "which", lambda _name: "/sbin/ethtool")

    # 列不出网卡
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert "无法列出网卡" in powerprep._check_linux_wol(fix=False).detail

    # 有网卡且支持 g
    def all_ok(args, timeout=20):
        if args[:3] == ["ip", "-o", "link"]:
            return True, "1: lo: <LOOPBACK> \n2: eth0: <BROADCAST>"
        return True, "Wake-on: g"

    monkeypatch.setattr(powerprep, "_run", all_ok)
    item = powerprep._check_linux_wol(fix=False)
    assert item.status == powerprep.OK and "eth0" in item.detail

    # 有网卡但不支持 g：警告
    def no_g(args, timeout=20):
        if args[:3] == ["ip", "-o", "link"]:
            return True, "2: eth0: <BROADCAST>"
        return True, "Wake-on: d"

    monkeypatch.setattr(powerprep, "_run", no_g)
    assert powerprep._check_linux_wol(fix=False).status == powerprep.WARN

    # 真实 ethtool 输出：`Supports Wake-on: pumbg` 在 `Wake-on: d` 之前，
    # 不锚行首会先命中 Supports 行把 Wake-on: d 也判成已开启（审查 P2）
    def realistic(args, timeout=20):
        if args[:3] == ["ip", "-o", "link"]:
            return True, "2: eth0: <BROADCAST>"
        return True, "Settings for eth0:\n\tSupports Wake-on: pumbg\n\tWake-on: d\n\tLink detected: yes"

    monkeypatch.setattr(powerprep, "_run", realistic)
    assert powerprep._check_linux_wol(fix=False).status == powerprep.WARN

    # 修成功
    def fix_ok(args, timeout=20):
        if args[:3] == ["ip", "-o", "link"]:
            return True, "2: eth0: <BROADCAST>"
        if args[:2] == ["sudo", "-n"]:
            return True, ""
        return True, "Wake-on: d"

    monkeypatch.setattr(powerprep, "_run", fix_ok)
    assert powerprep._check_linux_wol(fix=True).status == powerprep.FIXED

    # 修失败
    def fix_fail(args, timeout=20):
        if args[:3] == ["ip", "-o", "link"]:
            return True, "2: eth0: <BROADCAST>"
        if args[:2] == ["sudo", "-n"]:
            return False, ""
        return True, "Wake-on: d"

    monkeypatch.setattr(powerprep, "_run", fix_fail)
    assert powerprep._check_linux_wol(fix=True).status == powerprep.MANUAL


def test_linux_wol_no_physical_iface(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep.shutil, "which", lambda _name: "/sbin/ethtool")
    monkeypatch.setattr(
        powerprep, "_run", lambda args, timeout=20: (True, "1: lo: <LOOPBACK>")
    )
    assert powerprep._check_linux_wol(fix=False).status == powerprep.MANUAL


def test_linux_rtcwake_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep.shutil, "which", lambda _name: "/usr/bin/rtcwake")
    assert powerprep._check_linux_rtcwake().status == powerprep.OK

    monkeypatch.setattr(powerprep.shutil, "which", lambda _name: None)
    assert powerprep._check_linux_rtcwake().status == powerprep.MANUAL


def test_macos_womp_variants(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    assert powerprep._check_macos_womp(fix=False).status == powerprep.MANUAL

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, " womp 1\n"))
    assert powerprep._check_macos_womp(fix=False).status == powerprep.OK

    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (True, " womp 0\n"))
    assert powerprep._check_macos_womp(fix=False).status == powerprep.WARN

    def fix_ok(args, timeout=20):
        if args[:2] == ["sudo", "-n"]:
            return True, ""
        return True, " womp 0\n"

    monkeypatch.setattr(powerprep, "_run", fix_ok)
    assert powerprep._check_macos_womp(fix=True).status == powerprep.FIXED

    def fix_fail(args, timeout=20):
        if args[:2] == ["sudo", "-n"]:
            return False, ""
        return True, " womp 0\n"

    monkeypatch.setattr(powerprep, "_run", fix_fail)
    assert powerprep._check_macos_womp(fix=True).status == powerprep.MANUAL


def test_time_skew_without_date_header(monkeypatch: pytest.MonkeyPatch) -> None:
    class Response:
        headers: dict = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(powerprep.urllib.request, "urlopen", lambda *a, **k: Response())
    assert "未返回 Date 头" in powerprep._check_time_skew().detail


def test_time_skew_unparsable_date(monkeypatch: pytest.MonkeyPatch) -> None:
    class Response:
        headers = {"Date": "不是一个时间"}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(powerprep.urllib.request, "urlopen", lambda *a, **k: Response())
    assert "无法解析" in powerprep._check_time_skew().detail


def test_time_skew_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(timezone.utc)

    class Response:
        headers = {"Date": now.strftime("%a, %d %b %Y %H:%M:%S GMT")}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    monkeypatch.setattr(powerprep.urllib.request, "urlopen", lambda *a, **k: Response())
    assert powerprep._check_time_skew().status == powerprep.OK


def test_run_darwin_branch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        powerprep,
        "_check_time_skew",
        lambda: powerprep.PowerItem("时间偏差", powerprep.OK, "跳过"),
    )
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    names = [i.name for i in powerprep.run(fix=False, plat="darwin")]
    assert names == ["网卡唤醒", "时间偏差"]


def test_exit_code_fixed_is_zero() -> None:
    assert powerprep.exit_code([powerprep.PowerItem("a", powerprep.FIXED, "")]) == 0
    assert powerprep.exit_code([powerprep.PowerItem("a", powerprep.WARN, "")]) == 0
    assert powerprep.exit_code([powerprep.PowerItem("a", powerprep.MANUAL, "")]) == 1


def test_exit_code_ignores_advisory_bios_item(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 ops-platform-15：BIOS 来电自启是纯提示项（advisory），不计入退出码；
    否则它在 Windows 上恒为 MANUAL，power prep --json 的退出码恒为 1。"""
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    bios = powerprep._check_bios_ac_recovery()
    assert bios.advisory is True

    ok_item = powerprep.PowerItem("快速启动", powerprep.OK, "好")
    assert powerprep.exit_code([ok_item, bios]) == 0
    # 真正待办的 MANUAL 仍计数
    todo = powerprep.PowerItem("自动登录", powerprep.MANUAL, "未开启")
    assert powerprep.exit_code([ok_item, bios, todo]) == 1


def test_exit_code_ignores_admin_prompt_when_not_admin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-11：非管理员时的「管理员权限」MANUAL 只是提示（advisory），
    其余项全 OK 时 power prep 的退出码不能恒为 1。"""
    monkeypatch.setattr(powerprep, "_run", lambda args, timeout=20: (False, ""))
    admin_item = powerprep._check_admin()
    assert admin_item.status == powerprep.MANUAL
    assert admin_item.advisory is True

    ok_items = [
        powerprep.PowerItem("快速启动", powerprep.OK, "已关闭"),
        powerprep.PowerItem("远程桌面", powerprep.OK, "已开启"),
        powerprep.PowerItem("睡眠超时", powerprep.OK, "已设为 0"),
        powerprep.PowerItem("网卡魔术包唤醒", powerprep.OK, "已开启"),
        admin_item,
        powerprep._check_bios_ac_recovery(),
    ]
    assert powerprep.exit_code(ok_items) == 0


def test_wake_armed_fix_enables_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: (["eth0"], []))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    calls: list[list[str]] = []

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if args[:2] == ["powercfg", "/devicequery"] and args[-1] == "wake_programmable":
            return True, "eth0"
        if args[:2] == ["powercfg", "/devicequery"]:
            return True, ""
        return True, ""

    monkeypatch.setattr(powerprep, "_run", fake_run)
    item = powerprep._check_wake_armed(fix=True)
    assert item.status == powerprep.FIXED and "eth0" in item.detail
    assert ["powercfg", "/deviceenablewake", "eth0"] in calls


def test_wake_armed_fix_requires_admin(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: (["eth0"], []))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        if args[:2] == ["powercfg", "/devicequery"] and args[-1] == "wake_programmable":
            return True, "eth0"
        return True, ""

    monkeypatch.setattr(powerprep, "_run", fake_run)
    item = powerprep._check_wake_armed(fix=True)
    assert item.status == powerprep.MANUAL and "管理员" in item.detail


def test_wake_armed_fix_does_not_pass_alias_to_deviceenablewake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-4：只允许 wake_programmable 里的设备描述；适配器别名
    即使来自 _wake_magic_adapters 也绝不传给 powercfg /deviceenablewake。"""
    monkeypatch.setattr(powerprep, "_physical_adapter_identifiers", lambda: ["以太网", "Realtek NIC"])
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: ([], ["以太网"]))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    calls: list[list[str]] = []

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if args[:2] == ["powercfg", "/devicequery"] and args[-1] == "wake_armed":
            return True, "HID Keyboard Device (002)"
        return True, ""

    monkeypatch.setattr(powerprep, "_run", fake_run)

    item = powerprep._check_wake_armed(fix=True)

    assert item.status == powerprep.MANUAL
    assert not any(c[:2] == ["powercfg", "/deviceenablewake"] for c in calls)


def test_wake_armed_fix_skips_devices_already_armed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-4：已出现在 wake_armed 里的设备不再重复 enablewake。"""
    monkeypatch.setattr(powerprep, "_wake_magic_adapters", lambda: (["eth0"], []))
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    calls: list[list[str]] = []
    matched = iter([[], ["eth0"]])  # wake_armed 比对无命中；programmable 命中但已在名单里

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if args[:2] == ["powercfg", "/devicequery"] and args[-1] == "wake_armed":
            return True, "eth0"
        if args[:2] == ["powercfg", "/devicequery"] and args[-1] == "wake_programmable":
            return True, "eth0"
        return True, ""

    monkeypatch.setattr(powerprep, "_run", fake_run)
    monkeypatch.setattr(powerprep, "_match_wake_devices", lambda devices, ids: next(matched))

    item = powerprep._check_wake_armed(fix=True)

    assert item.status == powerprep.MANUAL
    assert not any(c[:2] == ["powercfg", "/deviceenablewake"] for c in calls)


# ------------------------------------------- 审查 P3-92：PowerShell 回退与 PSModulePath


def test_powershell_exe_uses_pwsh_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        powerprep.shutil,
        "which",
        lambda name: "/usr/bin/pwsh" if name == "pwsh" else None,
    )

    assert powerprep._powershell_exe() == "/usr/bin/pwsh"


def test_run_injects_psmodulepath_only_for_powershell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import bootstart as boot_mod

    seen: dict = {}

    class Result:
        returncode = 0
        stdout = b""
        stderr = b""

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        seen["args"] = list(args)
        seen["env"] = kwargs.get("env")
        return Result()

    monkeypatch.setattr(powerprep.subprocess, "run", fake_run)

    powerprep._run(["C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "-Command", "echo 1"])
    assert boot_mod.WINDOWS_PS_MODULES.lower() in seen["env"]["PSModulePath"].lower()

    powerprep._run(["reg", "query", "HKLM\\SYSTEM"])
    assert seen["args"] == ["reg", "query", "HKLM\\SYSTEM"]
    assert seen["env"] is None


def test_wake_magic_adapters_uses_pwsh_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        powerprep.shutil,
        "which",
        lambda name: "/usr/bin/pwsh" if name == "pwsh" else None,
    )
    seen: dict = {}

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN002, ANN202
        seen["args"] = list(args)
        return True, "[]"

    monkeypatch.setattr(powerprep, "_run", fake_run)

    assert powerprep._wake_magic_adapters() == ([], [], True)
    assert seen["args"][0] == "/usr/bin/pwsh"
