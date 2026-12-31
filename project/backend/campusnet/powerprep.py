"""电源体检：回答「断电 / 关机之后，人不在现场时这台机器还能不能被救起来」。

与 doctor 的分工：doctor 回答「无人值守认证现在处不处于正常状态」，
power prep 回答「远程开关机这件事的前置条件齐不齐」——快速启动关没关、
网卡允不允许魔术包唤醒、远程桌面开没开、有没有自动登录、时间准不准、
BIOS 来电自启设没设。能自动修的（快速启动、网卡唤醒、睡眠超时）用 `--fix` 一键改，
改不动的（BIOS、自动登录口令、需要管理员）标成「需人工」并说明怎么改、怎么改回去。

只做检测与本地系统设置，不发网络请求（时间比对除外，联网失败就跳过）。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

from . import probe as probe_mod
from . import tls as tls_mod
from .charset import decode_bytes

OK = "ok"
FIXED = "fixed"
WARN = "warn"
MANUAL = "manual"

CREATE_NO_WINDOW = 0x08000000
TIME_SKEW_THRESHOLD_SECONDS = 300  # 5 分钟：超过就可能导致 HMAC/HTTPS 握手失败
DEFAULT_TIME_TARGET = "https://www.baidu.com"


@dataclass
class PowerItem:
    name: str
    status: str
    detail: str
    fixable: bool = False
    undo: str = ""
    #: 纯提示项（软件读不到、只能人工去 BIOS 看），不计入 exit_code（ops-platform-15）。
    advisory: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _powershell_exe() -> str:
    """审查 P3-92：powerprep 自己的 PowerShell 探测统一走 bootstart 的
    powershell → pwsh 回退；都没有时保留 "powershell" 让 _run 如实报错。"""
    from .bootstart import powershell_exe

    return powershell_exe() or "powershell"


def _run(args: list[str], timeout: int = 20) -> tuple[bool, str]:
    """跑一条系统命令，返回 (是否成功, 合并后的文本输出)。"""
    kwargs: dict[str, object] = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    if args:
        from .bootstart import is_powershell_command, powershell_env

        if is_powershell_command(args[0]):
            # 审查 P3-92：PowerShell 调用统一补回自带模块目录，避免打包运行时 /
            # 某些终端改坏 PSModulePath 后 NetAdapter 等模块加载失败。
            kwargs["env"] = powershell_env()
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False, ""
    text = decode_bytes((proc.stdout or b"") + (proc.stderr or b""))
    return proc.returncode == 0, text


def _is_admin() -> bool:
    """当前进程是否提权（管理员）。无法判断时按「非管理员」处理。

    `net session` 依赖 Server 服务：服务没启动时管理员也会被判成非管理员
    （System error 2114）。遇到这种情况改用 IsUserAnAdmin() 复核。
    """
    ok, text = _run(["net", "session"])
    if ok:
        return True
    if os.name == "nt" and ("2114" in text or "服务尚未启动" in text or "not started" in text.lower()):
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:  # noqa: BLE001 - 复核也失败就按非管理员
            return False
    return False


def _reg_query_value(key: str, value: str) -> str | None:
    """读注册表一个值；读不到返回 None。"""
    ok, text = _run(["reg", "query", key, "/v", value])
    if not ok:
        return None
    match = re.search(rf"{re.escape(value)}\s+REG_\w+\s+(.+)", text)
    return match.group(1).strip() if match else None


def _set_reg_dword(key: str, value: str, data: int) -> bool:
    ok, _ = _run(
        ["reg", "add", key, "/v", value, "/t", "REG_DWORD", "/d", str(data), "/f"]
    )
    return ok


# ---------------------------------------------------------------- Windows


def _check_admin() -> PowerItem:
    if _is_admin():
        return PowerItem("管理员权限", OK, "当前已是管理员，可自动修复各项系统设置")
    return PowerItem(
        "管理员权限",
        MANUAL,
        "当前不是管理员：快速启动、网卡唤醒、远程桌面这些项需要一次提权才能改"
        "（右键桌面上的「校园网自连」快捷方式选「以管理员身份运行」，"
        "或在管理员终端里执行 python utils/run.py power prep --fix）",
        fixable=False,
        # 审查 ops-platform-11：这条只是权限提示（真正要改的项自己会报可修的
        # WARN/MANUAL），不该让非管理员终端的 power prep 退出码恒为 1。
        advisory=True,
    )


def _check_fast_startup(fix: bool) -> PowerItem:
    """快速启动（HiberbootEnabled=1）会让「关机」实为休眠，WOL 与来电行为都不符合预期。"""
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
    undo = "改回去：reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power\" "
    undo += "/v HiberbootEnabled /t REG_DWORD /d 1 /f"
    raw = _reg_query_value(key, "HiberbootEnabled")
    enabled = raw in ("0x1", "1")
    if enabled:
        if fix:
            if not _is_admin():
                return PowerItem(
                    "快速启动", MANUAL, "需要管理员权限才能关闭，本次未能修改",
                    fixable=True, undo=undo,
                )
            if _set_reg_dword(key, "HiberbootEnabled", 0):
                return PowerItem(
                    "快速启动", FIXED, "已关闭（HiberbootEnabled=0）",
                    fixable=True, undo=undo,
                )
            return PowerItem(
                "快速启动", MANUAL, "修改失败，本次未能关闭", fixable=True, undo=undo
            )
        return PowerItem(
            "快速启动",
            WARN,
            "已开启——「关机」其实是休眠，会导致 WOL 与断电重来电后的行为不符合预期；"
            "用 --fix 可关闭（需管理员）",
            fixable=True,
            undo=undo,
        )
    return PowerItem("快速启动", OK, "已关闭，关机就是真关机", fixable=True, undo=undo)


def _wake_magic_adapters() -> tuple[list[str], list[str], bool]:
    """返回 (允许魔术包唤醒的网卡名, WakeOnMagicPacket 明确关着可修的网卡名, 是否读到结果)。

    枚举必须在 PowerShell 里就转成字符串：`ConvertTo-Json` 在 5.1 上把
    Enabled / Disabled / Unsupported 写成 0 / 1 / 2，Python 侧拿 `== "enabled"`
    比对永远为假，于是每块网卡（含 vEthernet 这类根本管不了唤醒的）都被判成
    「没开魔术包唤醒」，`--fix` 一轮下来还是同样的结果。

    审查 ops-platform-4：Wake on Magic Packet 与 Wake on Pattern Match 是网卡的
    两项独立设置，魔术包唤醒只依赖 WakeOnMagicPacket。旧实现把两项并进同一个集合、
    任一为 Enabled 就归 allowed，WakeOnPattern 开着的网卡会被报「允许魔术包唤醒」
    OK 且 --fix 永不修。现在只看 WakeOnMagicPacket：Enabled 进 allowed，Disabled
    进 denied（可修），Unsupported / 空不参与。

    审查 ops-platform-5：第三项 readable 区分「命令失败/输出解析不了」与「命令成功
    但没有任何网卡报告电源管理（驱动未暴露 MSFT_NetAdapterPowerManagementSettingData）」。
    脚本先用 Get-Command 确认 cmdlet 在，模块缺失时以非 0 退出；所以 ok 且输出为空
    或全是 Unsupported 时，就确实是驱动没暴露，而不是 PowerShell 模块坏了。
    """
    script = (
        "if (-not (Get-Command Get-NetAdapterPowerManagement -ErrorAction SilentlyContinue))"
        " { exit 3 };"
        "Get-NetAdapterPowerManagement -ErrorAction SilentlyContinue | "
        "ForEach-Object { [pscustomobject]@{ "
        "Name = $_.Name; "
        "WakeOnMagicPacket = [string]$_.WakeOnMagicPacket; "
        "WakeOnPattern = [string]$_.WakeOnPattern } } | ConvertTo-Json -Compress"
    )
    ok, text = _run([_powershell_exe(), "-NoProfile", "-Command", script])
    if not ok:
        # 命令失败（含模块不在）：读不到，如实说读不到
        return [], [], False
    if not text.strip():
        # 命令成功但没有任何网卡报告电源管理：驱动未暴露，不是模块坏了
        return [], [], True
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return [], [], False
    if data is None:
        return [], [], True
    if isinstance(data, dict):
        data = [data]
    allowed, denied = [], []
    for item in data:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name", "")).strip()
        if not name:
            continue
        magic = str(item.get("WakeOnMagicPacket", "")).strip().lower()
        if magic == "enabled":
            allowed.append(name)
        elif magic == "disabled":
            denied.append(name)
        # Unsupported / 空：这块网卡不报告电源管理，列进去只会让人以为「改一下就好」；
        # WakeOnPattern 开着也替代不了魔术包（审查 ops-platform-4），不参与判定。
    return allowed, denied, True


def _unpack_wake_magic(
    result: tuple[list[str], list[str]] | tuple[list[str], list[str], bool],
) -> tuple[list[str], list[str], bool]:
    """把 _wake_magic_adapters() 的返回值统一成 (allowed, denied, readable)。

    兼容只返回 (allowed, denied) 二元组的旧测试桩/调用方：没有第三项时按
    「有网卡就算读到了」推断。
    """
    if len(result) == 2:
        allowed, denied = result
        return list(allowed), list(denied), bool(allowed or denied)
    allowed, denied, readable = result
    return list(allowed), list(denied), bool(readable)


def _check_wake_on_lan(fix: bool) -> PowerItem:
    undo = "改回去：Set-NetAdapterPowerManagement -Name <网卡名> "
    undo += "-WakeOnMagicPacket Disabled -WakeOnPattern Disabled"
    allowed, denied, readable = _unpack_wake_magic(_wake_magic_adapters())
    if not allowed and not denied:
        if not readable:
            # PowerShell 或模块不可用：无法判定，报「需人工」而不是假装 OK。
            # fixable 必须是 False：读网卡状态靠 Get-NetAdapterPowerManagement，改它靠同
            # 一模块的 Set-*，模块不可用时 --fix 会落回这条分支，什么也改不了。标成可修会
            # 让 CLI（cli/power.py 的「将尝试自动修复」）和控制台（index.html 的确认框）都
            # 把它算进待修清单，用户确认一圈却什么都没发生；这条 detail 自己也写着
            # 「请手动…」，前后矛盾。
            return PowerItem(
                "网卡魔术包唤醒",
                MANUAL,
                "无法读取网卡电源管理（PowerShell 的 NetAdapter 模块不可用或命令失败）；"
                "请手动在设备管理器 → 网卡 → 电源管理里勾选「允许此设备唤醒计算机」",
                fixable=False,
                undo=undo,
            )
        # 审查 ops-platform-5：命令成功、模块正常，只是没有任何物理网卡报告电源管理
        # （驱动没暴露 MSFT_NetAdapterPowerManagementSettingData，部分 Realtek 与虚拟
        # 网卡就是这样）——别再误导用户去排查 PowerShell / NetAdapter 模块。
        return PowerItem(
            "网卡魔术包唤醒",
            MANUAL,
            "Get-NetAdapterPowerManagement 未返回任何物理网卡的电源管理数据"
            "（网卡驱动未暴露该项，软件读不到）；"
            "请手动在设备管理器 → 网卡 → 电源管理里勾选「允许此设备唤醒计算机」",
            fixable=False,
            undo=undo,
        )
    if denied:
        if fix:
            if not _is_admin():
                return PowerItem(
                    "网卡魔术包唤醒", MANUAL,
                    "需要管理员权限才能打开，本次未能修改", fixable=True, undo=undo,
                )
            from .bootstart import ps_quote

            fixed, failed = [], []
            for name in denied:
                # 网卡名是用户可控的（可以改成带单引号/弯引号的），直接拼进 -Command 会被
                # 当成命令分隔；ps_quote 按 PowerShell 单引号规则转义（含弯引号，
                # 审查 security-surface-5）。
                script = (
                    f"Set-NetAdapterPowerManagement -Name {ps_quote(name)}"
                    f" -WakeOnMagicPacket Enabled -WakeOnPattern Enabled"
                )
                if _run([_powershell_exe(), "-NoProfile", "-Command", script])[0]:
                    fixed.append(name)
                else:
                    failed.append(name)
            if not failed:
                return PowerItem(
                    "网卡魔术包唤醒", FIXED, f"已为 {', '.join(fixed)} 打开魔术包唤醒",
                    fixable=True, undo=undo,
                )
            return PowerItem(
                "网卡魔术包唤醒", MANUAL,
                f"{', '.join(failed)} 修改失败，其余已打开",
                fixable=True, undo=undo,
            )
        return PowerItem(
            "网卡魔术包唤醒",
            WARN,
            f"{', '.join(denied)} 的 WakeOnMagicPacket 未开启（只开 WakeOnPattern 不能替代魔术包），"
            "关机后无法被 WOL 叫醒；用 --fix 可打开（需管理员）",
            fixable=True,
            undo=undo,
        )
    return PowerItem(
        "网卡魔术包唤醒",
        OK,
        f"{', '.join(allowed)} 已开启 WakeOnMagicPacket 魔术包唤醒",
        fixable=True,
        undo=undo,
    )


def _physical_adapter_identifiers() -> list[str]:
    """物理网卡的别名与设备描述（用于和 powercfg 的唤醒设备名单比对）。

    审查 ops-platform-14：`powercfg /devicequery wake_armed` 打印的是设备描述
    （驱动名，如 "Realtek Gaming 2.5GbE Family Controller"），而 Get-NetAdapter
    的 Name 常是用户起的别名（如「以太网」）。两边都取，匹配任一即算网卡在名单里。
    """
    script = (
        "Get-NetAdapter -Physical -ErrorAction SilentlyContinue | "
        "ForEach-Object { [pscustomobject]@{ Name = $_.Name; "
        "Description = $_.InterfaceDescription } } | ConvertTo-Json -Compress"
    )
    ok, text = _run([_powershell_exe(), "-NoProfile", "-Command", script])
    if not ok or not text.strip():
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    identifiers: list[str] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        for key in ("Name", "Description"):
            value = str(item.get(key, "") or "").strip()
            if value and value not in identifiers:
                identifiers.append(value)
    return identifiers


def _wake_adapter_identifiers() -> list[str]:
    """和 wake_armed 名单比对用的网卡标识（物理网卡 + 唤醒设置里读到的别名）。"""
    identifiers: list[str] = []
    for item in _physical_adapter_identifiers():
        if item not in identifiers:
            identifiers.append(item)
    allowed, denied, _readable = _unpack_wake_magic(_wake_magic_adapters())
    for item in [*allowed, *denied]:
        if item and item not in identifiers:
            identifiers.append(item)
    return identifiers


def _match_wake_devices(devices: list[str], identifiers: list[str]) -> list[str]:
    """从 wake_armed 输出行里挑出属于网卡的条目。

    大小写不敏感的双向包含：设备行常带实例编号后缀（如 "(001)"），适配器别名
    也可能只是设备描述的一部分。过短的标识（不足 3 字符）不参与，避免误配。
    """
    wanted = [item.strip().lower() for item in identifiers if len(item.strip()) >= 3]
    if not wanted:
        return []
    hits: list[str] = []
    for device in devices:
        low = device.strip().lower()
        if not low:
            continue
        if any(ident in low or low in ident for ident in wanted):
            hits.append(device)
    return hits


def _check_wake_armed(fix: bool = False) -> PowerItem:
    """powercfg 里当前真正能唤醒系统的设备（对应 UU 的「允许唤醒此计算机」）。

    `WakeOnMagicPacket` 只是网卡自己的开关；Windows 还要把设备加入
    「允许此设备唤醒计算机」名单，WOL 才会在 S5 生效。`--fix` 对网卡执行
    `powercfg /deviceenablewake`（需管理员），与 UU 安装时勾选的状态一致。

    审查 ops-platform-14：键盘/鼠标默认就在 wake_armed 名单里，不能把「名单
    非空」当「网卡已允许唤醒」——必须拿名单与网卡标识比对，只有网卡命中才算 OK。
    """
    undo = '改回去：powercfg /devicedisablewake "<网卡名>"'
    ok, text = _run(["powercfg", "/devicequery", "wake_armed"])
    if not ok:
        return PowerItem("可唤醒设备", MANUAL, "无法读取（powercfg 不可用）")
    devices = [line.strip() for line in text.splitlines() if line.strip()]
    identifiers = _wake_adapter_identifiers()
    armed = _match_wake_devices(devices, identifiers)
    if armed:
        shown = ", ".join(armed[:3]) + ("…" if len(armed) > 3 else "")
        return PowerItem("可唤醒设备", OK, shown, fixable=True, undo=undo)
    if not fix:
        if devices:
            shown = ", ".join(devices[:3]) + ("…" if len(devices) > 3 else "")
            return PowerItem(
                "可唤醒设备",
                WARN,
                f"允许唤醒名单里只有 {shown} 等设备，没有识别到物理网卡——"
                "WOL 在 S5 仍会失效；用 --fix 尝试允许网卡唤醒（需管理员）",
                fixable=True,
                undo=undo,
            )
        return PowerItem(
            "可唤醒设备",
            WARN,
            "当前没有任何设备被允许唤醒——WOL 会失效；用 --fix 尝试允许网卡唤醒（需管理员）",
            fixable=True,
            undo=undo,
        )
    # 审查 ops-platform-4：powercfg /deviceenablewake 只认 wake_programmable
    # 列出的设备描述，不认 Get-NetAdapter 的适配器别名（「以太网」「WLAN」）。
    # 把别名送进去必然失败、已允许的也会被重复处理，最后误报「修改失败」；
    # 这里只取 wake_programmable 中匹配到网卡、且还不在 wake_armed 名单里的设备名。
    ok_prog, prog_text = _run(["powercfg", "/devicequery", "wake_programmable"])
    programmable = (
        [line.strip() for line in prog_text.splitlines() if line.strip()]
        if ok_prog and prog_text.strip()
        else []
    )
    armed_names = {device.strip().lower() for device in devices if device.strip()}
    names = list(
        dict.fromkeys(
            name
            for name in _match_wake_devices(programmable, identifiers)
            if name.strip().lower() not in armed_names
        )
    )
    if not names:
        return PowerItem(
            "可唤醒设备", MANUAL,
            "没有在 powercfg 的可唤醒设备名单（wake_programmable）里读到物理网卡；"
            "请手动在设备管理器 → 网卡 → 电源管理里勾选「允许此设备唤醒计算机」",
            fixable=False,
        )
    if not _is_admin():
        return PowerItem(
            "可唤醒设备", MANUAL,
            "需要管理员权限才能允许设备唤醒，本次未能修改",
            fixable=True,
            undo=undo,
        )
    fixed, failed = [], []
    for name in names:
        if _run(["powercfg", "/deviceenablewake", name])[0]:
            fixed.append(name)
        else:
            failed.append(name)
    if fixed and not failed:
        return PowerItem("可唤醒设备", FIXED, f"已允许 {', '.join(fixed)} 唤醒计算机", fixable=True, undo=undo)
    if fixed:
        return PowerItem(
            "可唤醒设备", MANUAL, f"已允许 {', '.join(fixed)}；{', '.join(failed)} 修改失败",
            fixable=True, undo=undo,
        )
    return PowerItem(
        "可唤醒设备", MANUAL, f"{', '.join(failed)} 修改失败，请手动在设备管理器设置",
        fixable=True, undo=undo,
    )


def _check_sleep_timeout(fix: bool) -> PowerItem:
    """睡眠/休眠超时：远程开机场景下应只关显示器、不睡眠（睡眠后需要人按电源键）。"""
    ok, text = _run(["powercfg", "/query", "SCHEME_CURRENT", "SUB_SLEEP", "STANDBYIDLE"])
    if not ok:
        return PowerItem("睡眠超时", MANUAL, "无法读取（powercfg /query 失败）")
    match = re.search(
        r"(?:当前交流电源设置索引|Current AC Power Setting Index)\s*:\s*"
        r"(0x[0-9a-fA-F]+|\d+)",
        text,
    )
    if not match:
        return PowerItem("睡眠超时", MANUAL, "无法解析睡眠超时设置")
    raw = match.group(1)
    # powercfg 的 STANDBYIDLE 值是「秒」（0x708 = 1800 s = 30 分钟）：以前直接当分钟，
    # 详情差 60 倍、undo 的 standby-timeout-ac 也写错（审查 P2）。
    seconds = int(raw, 16) if raw.startswith("0x") else int(raw)
    minutes = max(1, round(seconds / 60)) if seconds else 0
    undo = f"改回去：powercfg /change standby-timeout-ac {minutes}"
    if minutes != 0:
        if fix:
            if not _is_admin():
                return PowerItem(
                    "睡眠超时", MANUAL, "需要管理员权限才能修改，本次未能修改",
                    fixable=True, undo=undo,
                )
            if _run(["powercfg", "/change", "standby-timeout-ac", "0"])[0]:
                return PowerItem(
                    "睡眠超时", FIXED, "已设为 0（永不休眠，只关显示器）",
                    fixable=True, undo=undo,
                )
            return PowerItem(
                "睡眠超时", MANUAL, "修改失败，本次未能修改", fixable=True, undo=undo
            )
        return PowerItem(
            "睡眠超时",
            WARN,
            f"交流电源下 {minutes} 分钟后睡眠——远程场景下建议设为 0；用 --fix 可改（需管理员）",
            fixable=True,
            undo=undo,
        )
    return PowerItem("睡眠超时", OK, "已设为 0（永不休眠）", fixable=True, undo=undo)


def _check_remote_desktop(fix: bool) -> PowerItem:
    """远程桌面（fDenyTSConnections=0 才开启）。"""
    key = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
    undo = "改回去：reg add \"HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\" "
    undo += "/v fDenyTSConnections /t REG_DWORD /d 1 /f"
    raw = _reg_query_value(key, "fDenyTSConnections")
    disabled = raw not in ("0x0", "0")
    if disabled:
        if fix:
            if not _is_admin():
                return PowerItem(
                    "远程桌面", MANUAL, "需要管理员权限才能开启，本次未能修改",
                    fixable=True, undo=undo,
                )
            if _set_reg_dword(key, "fDenyTSConnections", 0):
                return PowerItem(
                    "远程桌面", FIXED, "已开启（fDenyTSConnections=0）",
                    fixable=True, undo=undo,
                )
            return PowerItem(
                "远程桌面", MANUAL, "修改失败，本次未能开启", fixable=True, undo=undo
            )
        return PowerItem(
            "远程桌面",
            WARN,
            "未开启——人在外面就看不到桌面；用 --fix 可开启（需管理员）",
            fixable=True,
            undo=undo,
        )
    return PowerItem("远程桌面", OK, "已开启", fixable=True, undo=undo)


def _check_auto_logon() -> PowerItem:
    """自动登录：只提示，不自动写（涉及登录口令，且 DPAPI 绑当前用户）。"""
    key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    raw = _reg_query_value(key, "AutoAdminLogon")
    if raw == "1":
        return PowerItem("自动登录", OK, "已开启，断电重来电后能直接进桌面再自动认证")
    return PowerItem(
        "自动登录",
        MANUAL,
        "未开启——断电重来电后机器会停在登录界面，服务（登录后语义）起不来；"
        "可用 Sysinternals Autologon 或系统 netplwiz 配置（涉及口令，本工具不代填）",
    )


_STOCK_URLOPEN = urllib.request.urlopen


def _open_time_request(
    request: urllib.request.Request, timeout: float, context: Any
) -> Any:
    """打开时间比对请求（审查 security-surface-4）。

    默认的 urllib.request.urlopen 会装 FTPHandler/FileHandler，且默认重定向处理器
    放行 ftp://（302 Location: ftp://host:port 会让本机真去连那个端口）。默认路径
    改用与 probe.build_portal_opener 同口径的直连 opener（只认 http(s) 重定向，
    insecure=True 的上下文照旧跳过证书校验）；若 urllib.request.urlopen 被替换
    （既有用例靠它打桩避免真实联网），仍走那个注入点。
    """
    urlopen = urllib.request.urlopen
    if urlopen is not _STOCK_URLOPEN:
        return urlopen(request, timeout=timeout, context=context)
    opener = probe_mod.build_portal_opener(True, follow=True)
    return opener.open(request, timeout=timeout)


def _check_time_skew() -> PowerItem:
    """时间偏差：断电后主板电池老化会导致时钟漂移，HMAC/HTTPS 握手会失败。"""
    target = os.environ.get("CAMPUSNET_TIME_SERVER", DEFAULT_TIME_TARGET)
    # 关校验是必须的：时钟本身就是被测对象，证书有效期先一步失败的话，
    # 这一项永远测不出偏差，反而变成常绿。
    context = tls_mod.portal_context(insecure=True)
    request = urllib.request.Request(target, headers={"User-Agent": "campusnet"})
    try:
        with _open_time_request(request, timeout=5, context=context) as response:
            header = response.headers.get("Date", "")
    except Exception:  # noqa: BLE001 - 连不上就跳过，不把体检判成红
        return PowerItem("时间偏差", OK, "未能联网比对（已跳过）")
    if not header:
        return PowerItem("时间偏差", OK, "目标未返回 Date 头（已跳过）")
    try:
        server_time = datetime.strptime(header, "%a, %d %b %Y %H:%M:%S %Z").replace(
            tzinfo=timezone.utc
        )
        skew = abs((datetime.now(timezone.utc) - server_time).total_seconds())
    except ValueError:
        return PowerItem("时间偏差", OK, "无法解析目标时间（已跳过）")
    if skew > TIME_SKEW_THRESHOLD_SECONDS:
        return PowerItem(
            "时间偏差",
            WARN,
            f"与目标相差约 {int(skew // 60)} 分钟，超过 5 分钟——断电后主板电池可能老化，"
            "建议开启系统时间自动同步或更换主板电池",
        )
    return PowerItem("时间偏差", OK, f"与目标相差约 {int(skew)} 秒")


def _parse_wmic_baseboard(text: str) -> str:
    """从 `wmic baseboard get Manufacturer,Product` 输出里取主板厂商。

    审查 ops-platform-8：wmic 的行结束是 \\r\\r\\n 且末尾还有空行，splitlines()
    会切出一串空串，旧代码取 [-1] 恒为 ''，主板总被报成「未知主板」。
    这里过滤空行后从后往前找第一条不是表头的数据行。
    """
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    for line in reversed(lines):
        if line.lower().startswith("manufacturer"):
            continue
        match = re.search(r"(\S+)\s+(.+)$", line)
        if match:
            return match.group(1).strip() or "未知主板"
    return "未知主板"


def _check_bios_ac_recovery() -> PowerItem:
    """BIOS「来电自启」读不到（软件层面拿不到），只给主板型号与键位指引。"""
    ok, text = _run(["wmic", "baseboard", "get", "Manufacturer,Product"])
    board = "未知主板"
    if ok:
        board = _parse_wmic_baseboard(text)
    else:
        # Win11 24H2 / Server 2025 起 wmic 默认已移除：换 CIM 查一次
        ok2, text2 = _run([
            _powershell_exe(), "-NoProfile", "-NonInteractive", "-Command",
            "$b = Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "if ($b) { ($b.Manufacturer + ' ' + $b.Product).Trim() }",
        ])
        if ok2 and text2.strip():
            lines = [line.strip() for line in text2.splitlines() if line.strip()]
            if lines:
                board = lines[-1] or "未知主板"
    return PowerItem(
        "BIOS 来电自启",
        MANUAL,
        f"{board}：软件读不到这项设置，需进 BIOS 手动改——开机按 Del/F2 进 BIOS，"
        "找 Restore AC Power Loss / After Power Loss / AC Power Recovery，设为 Power On",
        # 审查 ops-platform-15：BIOS 设置软件永远读不到，这条只是提示、不是待办；
        # 以前它恒为 MANUAL，导致 Windows 上 power prep 的退出码恒为 1。
        advisory=True,
    )


def _windows_checks(fix: bool) -> list[PowerItem]:
    return [
        _check_admin(),
        _check_fast_startup(fix),
        _check_wake_on_lan(fix),
        _check_wake_armed(fix),
        _check_sleep_timeout(fix),
        _check_remote_desktop(fix),
        _check_auto_logon(),
        _check_time_skew(),
        _check_bios_ac_recovery(),
    ]


# ---------------------------------------------------------------- Linux / macOS


def _check_linux_wol(fix: bool) -> PowerItem:
    undo = "改回去：sudo ethtool -s <网卡> wol d"
    exe = shutil.which("ethtool")
    if not exe:
        return PowerItem("网卡 WOL", MANUAL, "未安装 ethtool（sudo apt install ethtool）")
    ok, text = _run(["ip", "-o", "link"])
    if not ok:
        return PowerItem("网卡 WOL", MANUAL, "无法列出网卡")
    ifaces = re.findall(r":\s*([\w.-]+):", text)
    enabled, disabled = [], []
    for iface in ifaces:
        if iface == "lo":
            continue
        code, out = _run([exe, iface])
        if not code:
            continue
        # 必须锚在行首的 `Wake-on:`：ethtool 前面还有一行 `Supports Wake-on: pumbg`，
        # 不锚定会先命中它，Wake-on: d 也被当成已开启（审查 P2）。
        match = re.search(r"(?m)^\s*Wake-on:\s*(\S+)", out)
        supports_g = match and "g" in match.group(1)
        (enabled if supports_g else disabled).append(iface)
    if disabled:
        if fix:
            # 逐块试：多网卡时只修第一块却报「已为 a, b 打开」是假消息，
            # 用户会以为 b 也开了，回头唤醒失败根本想不到是这里。
            fixed = [
                iface
                for iface in disabled
                if _run(["sudo", "-n", exe, "-s", iface, "wol", "g"])[0]
            ]
            if fixed:
                rest = [iface for iface in disabled if iface not in fixed]
                detail = f"已为 {', '.join(fixed)} 打开魔术包唤醒"
                if rest:
                    detail += f"；{', '.join(rest)} 未能修改（免密 sudo 不可用）"
                return PowerItem("网卡 WOL", FIXED, detail, fixable=True, undo=undo)
            return PowerItem(
                "网卡 WOL", MANUAL,
                "需要 sudo 权限才能打开，本次未能修改（免密 sudo 不可用）",
                fixable=True, undo=undo,
            )
        return PowerItem(
            "网卡 WOL",
            WARN,
            f"{', '.join(disabled)} 未开启 WOL；需 sudo ethtool -s <网卡> wol g（--fix 尝试用免密 sudo）",
            fixable=True,
            undo=undo,
        )
    if enabled:
        return PowerItem("网卡 WOL", OK, f"{', '.join(enabled)} 支持魔术包唤醒", fixable=True, undo=undo)
    return PowerItem("网卡 WOL", MANUAL, "没有可判断的物理网卡")


def _check_linux_rtcwake() -> PowerItem:
    if shutil.which("rtcwake"):
        return PowerItem("定时唤醒", OK, "rtcwake 可用，可用它做「定时唤醒」")
    return PowerItem("定时唤醒", MANUAL, "未安装 rtcwake（util-linux 包内）")


def _linux_checks(fix: bool) -> list[PowerItem]:
    return [_check_linux_wol(fix), _check_linux_rtcwake(), _check_time_skew()]


def _check_macos_womp(fix: bool) -> PowerItem:
    undo = "改回去：sudo pmset -a womp 0"
    ok, text = _run(["pmset", "-g"])
    if not ok:
        return PowerItem("网卡唤醒", MANUAL, "无法读取 pmset 设置")
    match = re.search(r"^\s*womp\s+(\d+)", text, re.MULTILINE)
    on = match and match.group(1) == "1"
    if not on:
        if fix and _run(["sudo", "-n", "pmset", "-a", "womp", "1"])[0]:
            return PowerItem(
                "网卡唤醒", FIXED, "已打开 wake on magic packet（womp=1）",
                fixable=True, undo=undo,
            )
        if fix:
            return PowerItem(
                "网卡唤醒", MANUAL, "需要 sudo 权限才能打开，本次未能修改（免密 sudo 不可用）",
                fixable=True, undo=undo,
            )
        return PowerItem(
            "网卡唤醒", WARN, "womp=0，关机后无法被 WOL 唤醒；用 --fix 可改（需 sudo）",
            fixable=True, undo=undo,
        )
    return PowerItem("网卡唤醒", OK, "womp=1，支持魔术包唤醒", fixable=True, undo=undo)


def _macos_checks(fix: bool) -> list[PowerItem]:
    return [_check_macos_womp(fix), _check_time_skew()]


# ---------------------------------------------------------------- 编排


def run(
    fix: bool = False, yes: bool = False, plat: str | None = None
) -> list[PowerItem]:
    """执行电源体检；fix=True 时对可自动修复项尝试修复。

    yes 仅用于 CLI 的非交互确认（在命令行层处理），这里保留参数便于签名统一。
    """
    del yes  # 交互确认由 CLI/API 层处理
    name = plat or sys.platform
    if name == "win32":
        checks = _windows_checks(fix)
    elif name == "darwin":
        checks = _macos_checks(fix)
    else:
        checks = _linux_checks(fix)
    return checks


def render(items: list[PowerItem], *, as_json: bool = False) -> str:
    if as_json:
        return json.dumps([item.as_dict() for item in items], ensure_ascii=False, indent=2)
    label = {OK: "OK  ", FIXED: "已修", WARN: "WARN", MANUAL: "人工"}
    lines = [
        f"[{label.get(item.status, item.status)}] {item.name}: {item.detail}"
        + (f"\n      如何改回去：{item.undo}" if item.undo else "")
        for item in items
    ]
    return "\n".join(lines)


def exit_code(items: list[PowerItem]) -> int:
    """只有仍需人工处理的 MANUAL 项才算「有未竟事项」返回 1。

    审查 ops-platform-15：BIOS 来电自启是纯提示（advisory=True，软件读不到），
    以前它在 Windows 上恒为 MANUAL、退出码恒为 1；现在提示项不计入，
    OK/FIXED/WARN 也都是能用的状态。审查 ops-platform-11：非管理员时的
    「管理员权限」MANUAL 同样是纯提示（advisory=True），不再让普通终端的
    power prep 退出码恒为 1。
    """
    return 1 if any(item.status == MANUAL and not item.advisory for item in items) else 0
