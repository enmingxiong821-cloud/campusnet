"""review7 G6_ops 修复回归：快捷方式 cmd 转义 / 更新资产架构 / 开机自启文案与 verify。

覆盖发现：
- ops-platform-1：无空格含 & 路径的 cmd 命令行转义（并保留 2>&1 句柄复制）
- ops-platform-2：32 位 ARM / 32 位 Windows 不再映射到 64 位资产
- ops-platform-3：auto 模式禁用任务 + 启动文件夹写入失败要报失败（CLI 退出码 1）
- ops-platform-4：utils/start.bat 与 start.sh 不再写死 --port 2268
- ops-platform-5：verify 在系统单元未生效时继续验证已启用的用户级单元
- ops-platform-6：Apple Silicon + Rosetta 2（x86_64 解释器）仍映射 macos-arm64
- ops-platform-7：packaging 两份服务文件注释里的 install.sh 默认落点改为 campusnet-src
- ops-platform-8：auto 模式禁用任务时 detail 不再同时说「不再写启动文件夹」与「已补写」
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from campusnet import bootstart as boot_mod
from campusnet import cli as cli_mod
from campusnet import shortcuts as shortcuts_mod
from campusnet import updater

REPO_ROOT = Path(__file__).resolve().parents[3]


def _force(monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", platform)


def _fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """与 test_bootstart.fake_home 同款隔离：三平台家目录与系统级载体都指到临时目录。"""
    appdata = tmp_path / "appdata"
    config = tmp_path / "config"
    home = tmp_path / "home"
    for path in (appdata, config, home):
        path.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(
        boot_mod,
        "_linux_system_unit_path",
        lambda: tmp_path / "etc-systemd" / boot_mod.SYSTEMD_UNIT,
    )
    monkeypatch.setattr(
        boot_mod,
        "_macos_daemon_plist_path",
        lambda: tmp_path / "launchdaemons" / f"{boot_mod.LAUNCHDAEMON_LABEL}.plist",
    )
    return tmp_path


# ================================================================ ops-platform-1：cmd 转义 &


def test_cmd_escape_escapes_unquoted_ampersand_only() -> None:
    """引号外的 & 转成 ^&；引号内的 & 与 2>&1 句柄复制保持原样。"""
    assert shortcuts_mod._escape_cmd_command_line(r"C:\a&b\repo\python.exe menu") == (
        r"C:\a^&b\repo\python.exe menu"
    )
    quoted = r'"C:\a&b c\python.exe" "C:\a&b c\run.py" menu'
    assert shortcuts_mod._escape_cmd_command_line(quoted) == quoted
    redirect = r'cmd > "C:\logs\out.log" 2>&1'
    assert shortcuts_mod._escape_cmd_command_line(redirect) == redirect
    # 命令分隔符形态的 & 同样按字面量转义，不会被 cmd 当分隔符执行
    assert shortcuts_mod._escape_cmd_command_line("echo a & echo b") == "echo a ^& echo b"


def test_elevate_command_line_keeps_redirect_and_quoted_ampersand() -> None:
    """审查 ops-platform-1：提权命令行里 2>&1 仍是重定向，引号内含 & 的路径不改。"""
    inner = (
        r'"C:\Program Files\Python312\python.exe" '
        r'"C:\a&b c\run.py" tune --fix > "C:\Temp\campusnet_tune.log" 2>&1'
    )
    line = shortcuts_mod.elevate_command_line("/c " + inner)
    assert "2>&1" in line
    assert "2>^&1" not in line
    assert r"C:\a&b c\run.py" in line

    bare = (
        r'"C:\python.exe" C:\a&b\repo\utils\run.py tune --fix '
        r'> "C:\Temp\out.log" 2> "C:\Temp\err.log"'
    )
    elevated = shortcuts_mod.elevate_command_line("/c " + bare)
    assert r"C:\a^&b\repo\utils\run.py" in elevated
    assert r'> "C:\Temp\out.log" 2> "C:\Temp\err.log"' in elevated


def _extract_lnk_arguments(script: str) -> str:
    match = re.search(r"\$s\.Arguments = '((?:[^']|'')*)'", script)
    assert match is not None
    return match.group(1).replace("''", "'")


def _decode_encoded_arguments(arguments: str) -> str:
    import base64

    prefix = "-NoProfile -EncodedCommand "
    assert arguments.startswith(prefix), arguments[:60]
    return base64.b64decode(arguments[len(prefix):].strip()).decode("utf-16-le")


def test_windows_shortcuts_escape_ampersand_in_lnk_arguments(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """审查 ops-platform-1：无空格 & 路径写进 .lnk 的 cmd /k 参数要带 ^&。"""
    command = r"C:\a&brepo\python.exe C:\a&brepo\utils\run.py menu"
    scripts: list[str] = []
    monkeypatch.setattr(
        shortcuts_mod,
        "_run_powershell",
        lambda script: (scripts.append(script) or (True, "")),
    )
    monkeypatch.setattr(
        shortcuts_mod, "launch_command_line", lambda args, console=False: command
    )

    ok, _ = shortcuts_mod.create_windows(shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path)
    assert ok is True
    arguments = _extract_lnk_arguments(scripts[0])
    assert r"C:\a^&brepo\python.exe C:\a^&brepo\utils\run.py menu" in arguments
    assert arguments == shortcuts_mod._cmd_command("/k", command)

    scripts.clear()
    ok, _ = shortcuts_mod.create_windows_elevated(shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path)
    assert ok is True
    decoded = _decode_encoded_arguments(_extract_lnk_arguments(scripts[0]))
    assert r"C:\a^&brepo\python.exe C:\a^&brepo\utils\run.py menu" in decoded


def test_cmd_command_unquoted_ampersand_path_reaches_child(tmp_path: Path) -> None:
    """审查 ops-platform-1 的实测回归：仓库路径含 & 且无空格时，
    list2cmdline 不给它加引号、cmd /? 规则 2 又剥掉外层引号——旧实现里 & 成为
    命令分隔符，路径被截断；现在 ^& 必须让子进程收到原样 argv。"""
    if os.name != "nt":
        pytest.skip("需要 cmd.exe 才能验证命令行转义")
    work = tmp_path / "a&brepo"
    work.mkdir()
    if " " in str(work):
        pytest.skip("临时目录路径带空格，list2cmdline 会自动给路径加引号，无法复现无引号 & 场景")
    helper = work / "argv.py"
    out = work / "out.json"
    helper.write_text(
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(out)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
        encoding="utf-8",
    )
    arg_path = str(work / "x&y.txt")
    command = subprocess.list2cmdline([sys.executable, str(helper), "menu", arg_path])
    # 复现前提：含 & 的路径在 list2cmdline 输出里确实没有引号包着
    assert str(work) in command
    assert f'"{work}' not in command
    arguments = shortcuts_mod._cmd_command("/c", command)
    assert "^&" in arguments
    proc = subprocess.run("cmd.exe /d " + arguments, capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode("mbcs", errors="replace")
    assert json.loads(out.read_text(encoding="utf-8")) == ["menu", arg_path]


# ================================================================ ops-platform-2：32 位架构不映射 64 位资产


ASSETS = [
    {"name": "campusnet-2.20.0-windows-x64.exe"},
    {"name": "campusnet-2.20.0-windows-arm64.exe"},
    {"name": "campusnet-2.20.0-linux-x64"},
    {"name": "campusnet-2.20.0-linux-arm64"},
    {"name": "campusnet-2.20.0-macos-arm64"},
]


def test_platform_key_32bit_arm_never_maps_to_arm64() -> None:
    """审查 ops-platform-2：armv7l / armv6l / armv8l 是 32 位用户态，不能映射 linux-arm64。"""
    for arch in ("armv7l", "armv6l", "armv8l"):
        key = updater.platform_key("linux", arch)
        assert key == f"linux-{arch}"
        assert key != "linux-arm64"
        assert updater.pick_asset(ASSETS, key) is None
    # 真正的 64 位 ARM 仍映射到 arm64 资产
    for arch in ("aarch64", "arm64"):
        assert updater.platform_key("linux", arch) == "linux-arm64"
        assert updater.pick_asset(ASSETS, "linux-arm64")["name"].endswith("linux-arm64")


def test_platform_key_windows_32bit_not_mapped_to_x64() -> None:
    """审查 ops-platform-2：win32 的 x86 / i386 / i686 不能再落到 windows-x64。"""
    for arch in ("x86", "i386", "i686"):
        key = updater.platform_key("win32", arch)
        assert key == "windows-x86"
        assert updater.pick_asset(ASSETS, key) is None
    assert updater.platform_key("win32", "AMD64") == "windows-x64"
    assert updater.platform_key("win32", "x86_64") == "windows-x64"
    assert updater.platform_key("win32", "arm64") == "windows-arm64"
    # 32 位 ARM Windows 也不能落进 64 位资产
    for arch in ("arm", "armv7l"):
        assert updater.platform_key("win32", arch) == f"windows-{arch}"
        assert updater.pick_asset(ASSETS, f"windows-{arch}") is None
    # 32 位 x86 的 Linux 仍按原逻辑不落到 x64
    assert updater.platform_key("linux", "i686") == "linux-i686"
    assert updater.platform_key("linux", "x86") == "linux-x86"


# ================================================================ ops-platform-6：Rosetta 2 / Apple Silicon


def test_platform_key_darwin_rosetta_x86_64_maps_to_arm64(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-6：Apple Silicon 上用 x86_64 解释器（Rosetta 2）仍应匹配 macos-arm64。"""
    monkeypatch.setattr(updater, "_darwin_on_apple_silicon", lambda: True)
    assert updater.platform_key("darwin", "x86_64") == "macos-arm64"
    asset = updater.pick_asset(ASSETS, updater.platform_key("darwin", "x86_64"))
    assert asset is not None and asset["name"].endswith("macos-arm64")


def test_platform_key_darwin_intel_x86_64_stays_macos_x64(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(updater, "_darwin_on_apple_silicon", lambda: False)
    assert updater.platform_key("darwin", "x86_64") == "macos-x64"
    assert updater.pick_asset(ASSETS, "macos-x64") is None


def test_platform_key_darwin_native_arm64_skips_sysctl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected() -> bool:
        raise AssertionError("原生 arm64 不需要再调 sysctl")

    monkeypatch.setattr(updater, "_darwin_on_apple_silicon", unexpected)
    assert updater.platform_key("darwin", "arm64") == "macos-arm64"


def _sysctl_runner(responses: dict[str, object], seen: list[list[str]]) -> object:
    def fake_run(args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        seen.append(list(args))
        value = responses.get(args[-1])
        if isinstance(value, BaseException):
            raise value
        if isinstance(value, tuple):
            returncode, text = value
            return SimpleNamespace(returncode=returncode, stdout=text.encode(), stderr=b"")
        return SimpleNamespace(returncode=0, stdout=str(value).encode(), stderr=b"")

    return fake_run


def test_darwin_on_apple_silicon_reads_sysctl(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []
    monkeypatch.setattr(
        updater.subprocess, "run", _sysctl_runner({"sysctl.proc_translated": "1\n"}, seen)
    )
    assert updater._darwin_on_apple_silicon() is True
    assert seen == [["sysctl", "-n", "sysctl.proc_translated"]]

    seen.clear()
    monkeypatch.setattr(
        updater.subprocess,
        "run",
        _sysctl_runner(
            {"sysctl.proc_translated": "0\n", "hw.optional.arm64": "1\n"}, seen
        ),
    )
    assert updater._darwin_on_apple_silicon() is True
    assert [args[-1] for args in seen] == ["sysctl.proc_translated", "hw.optional.arm64"]

    monkeypatch.setattr(
        updater.subprocess,
        "run",
        _sysctl_runner(
            {"sysctl.proc_translated": "0\n", "hw.optional.arm64": "0\n"}, []
        ),
    )
    assert updater._darwin_on_apple_silicon() is False


def test_darwin_on_apple_silicon_failure_keeps_macos_x64(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """sysctl 缺失 / 超时 / 返回非零时判断失败，保持 macos-x64。"""
    monkeypatch.setattr(
        updater.subprocess,
        "run",
        _sysctl_runner({"sysctl.proc_translated": FileNotFoundError("sysctl")}, []),
    )
    assert updater._darwin_on_apple_silicon() is False

    monkeypatch.setattr(
        updater.subprocess,
        "run",
        _sysctl_runner({"sysctl.proc_translated": subprocess.TimeoutExpired(["sysctl"], 5)}, []),
    )
    assert updater._darwin_on_apple_silicon() is False

    monkeypatch.setattr(
        updater.subprocess,
        "run",
        _sysctl_runner(
            {
                "sysctl.proc_translated": (1, "unrecognized"),
                "hw.optional.arm64": (1, "unrecognized"),
            },
            [],
        ),
    )
    assert updater._darwin_on_apple_silicon() is False


# ================================================================ ops-platform-3 / 8：auto 模式禁用任务


def _windows_disabled_task_setup(
    monkeypatch: pytest.MonkeyPatch, state: bool | None
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: state)
    monkeypatch.setattr(
        boot_mod,
        "task_action_args",
        lambda: boot_mod.task_action(boot_mod.API_HOST, 2268),
    )


@pytest.mark.parametrize("state", [False, None])
def test_auto_install_write_failure_with_disabled_task_reports_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: bool | None
) -> None:
    """审查 ops-platform-3：任务被禁用/状态未知 + 启动文件夹写不进去 ⇒ 两个载体都失效，
    install 必须 installed=False / success=False，activate 报失败，CLI 退出码 1。"""
    _fake_home(tmp_path, monkeypatch)
    _windows_disabled_task_setup(monkeypatch, state)

    def boom(path, text):  # noqa: ANN001, ANN202
        raise PermissionError(13, "拒绝访问")

    monkeypatch.setattr(boot_mod, "_write_entry", boom)

    result = boot_mod.install(port=2268)

    assert result.installed is False
    assert result.success is False
    assert result.effective is False
    assert "写入失败" in result.detail
    assert "拒绝访问" in result.detail
    assert "登录后不会自启" in result.detail
    assert boot_mod.activate(result).startswith("开机自启动操作失败")

    assert cli_mod.main(["bootstart", "install", "--port", "2268"]) == 1


def test_windows_auto_install_disabled_task_detail_not_contradictory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-8：任务被禁用、启动文件夹已补写时，detail 不能再出现
    「不再写启动文件夹载体」这类与「已补写/保留了登录脚本」矛盾的话。"""
    _fake_home(tmp_path, monkeypatch)
    _windows_disabled_task_setup(monkeypatch, False)

    result = boot_mod.install(port=2268)

    assert result.installed is True
    # 审查 ops-platform-6：启动文件夹登录脚本写入成功 → 登录后仍会拉起，effective=True
    assert result.effective is True
    assert "禁用" in result.detail
    assert "不再写启动文件夹" not in result.detail
    assert "已补写启动文件夹登录脚本" in result.detail
    assert "启动文件夹" in result.detail
    assert boot_mod._windows_launcher_path().exists()

    # 已存在旧脚本时改成「保留了」，同样不能出现「不再写」
    boot_mod._windows_launcher_path().write_text("@echo off\r\n", encoding="utf-8")
    second = boot_mod.install(port=2268)
    assert "不再写启动文件夹" not in second.detail
    assert "保留了启动文件夹里的登录脚本" in second.detail


def test_windows_auto_install_unknown_state_detail_not_contradictory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-8：任务启用状态未知（None）时同样不能两句话并存。"""
    _fake_home(tmp_path, monkeypatch)
    _windows_disabled_task_setup(monkeypatch, None)

    result = boot_mod.install(port=2268)

    assert result.installed is True
    # 审查 ops-platform-6：启动文件夹登录脚本写入成功 → 登录后仍会拉起，effective=True
    assert result.effective is True
    assert "无法确认" in result.detail
    assert "不再写启动文件夹" not in result.detail
    assert "已补写启动文件夹登录脚本" in result.detail


def test_windows_auto_install_enabled_task_still_says_no_launcher(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ops-platform-8 修复不能把启用分支的「不再写启动文件夹载体」弄丢。"""
    _fake_home(tmp_path, monkeypatch)
    _windows_disabled_task_setup(monkeypatch, True)

    result = boot_mod.install(port=2268)

    assert result.installed is True and result.effective is True
    assert "不再写启动文件夹载体" in result.detail
    assert "已补写" not in result.detail
    assert "保留了" not in result.detail
    assert not boot_mod._windows_launcher_path().exists()


# ================================================================ ops-platform-4：启动脚本端口


def test_start_scripts_do_not_hardcode_port_2268() -> None:
    """审查 ops-platform-4：start.bat / start.sh 不能写死 --port 2268，
    要跟 serve 默认（CAMPUSNET_API_PORT，未设置时 2268）一致。"""
    bat = (REPO_ROOT / "utils" / "start.bat").read_bytes()
    # 保持 ASCII-only + CRLF，否则 cmd 的 for/if 块在 GBK 控制台下会断
    assert all(byte < 128 for byte in bat)
    assert b"\r\n" in bat and b"\n" not in bat.replace(b"\r\n", b"")
    bat_text = bat.decode("ascii")
    bat_code = [
        line for line in bat_text.splitlines() if not line.lstrip().upper().startswith("REM")
    ]
    serve_lines = [line for line in bat_code if "-m campusnet serve" in line]
    assert len(serve_lines) == 1
    assert "--port" not in serve_lines[0]
    assert not any("--port 2268" in line and "serve" in line for line in bat_code)

    sh_text = (REPO_ROOT / "utils" / "start.sh").read_text(encoding="utf-8")
    exec_lines = [line for line in sh_text.splitlines() if line.startswith("exec ")]
    assert len(exec_lines) == 1
    assert "campusnet serve" in exec_lines[0]
    assert "--port" not in exec_lines[0]


# ================================================================ ops-platform-5：verify 双载体优先级


def _linux_carrier_runner(
    *,
    system_enabled: bool,
    system_active: bool,
    user_enabled: bool,
    user_active: bool,
    linger: bool,
    calls: list[list[str]],
):
    def fake(args):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if "--user" in args:
            if "is-enabled" in args:
                return user_enabled, "enabled" if user_enabled else "disabled"
            if "is-active" in args:
                return user_active, "active" if user_active else "inactive"
            return False, ""
        if "is-enabled" in args:
            return system_enabled, "enabled" if system_enabled else "disabled"
        if "is-active" in args:
            return system_active, "active" if system_active else "inactive"
        if "show-user" in args:
            return linger, "Linger=yes" if linger else "Linger=no"
        return False, ""

    return fake


def _write_carriers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    system_unit = boot_mod._linux_system_unit_path()
    system_unit.parent.mkdir(parents=True, exist_ok=True)
    system_unit.write_text("[Unit]\n", encoding="utf-8")
    user_unit = boot_mod._linux_unit_path()
    user_unit.parent.mkdir(parents=True, exist_ok=True)
    user_unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        boot_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("systemctl", "loginctl") else None,
    )
    monkeypatch.setenv("USER", "dorm")


def test_verify_linux_falls_through_disabled_system_unit_to_user_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-5：系统单元存在但 disabled、用户单元 enabled+active+linger
    时，status 报用户单元生效，verify 也必须验证用户单元，而不是停在系统单元失败。"""
    _force(monkeypatch, "linux")
    _fake_home(tmp_path, monkeypatch)
    _write_carriers(tmp_path, monkeypatch)
    calls: list[list[str]] = []
    monkeypatch.setattr(
        boot_mod,
        "_run_quiet",
        _linux_carrier_runner(
            system_enabled=False,
            system_active=False,
            user_enabled=True,
            user_active=True,
            linger=True,
            calls=calls,
        ),
    )

    status = boot_mod.status()
    assert status.installed is True and status.effective is True
    assert "systemd 登录自启动" in status.detail

    ok, detail = boot_mod.verify()
    assert ok is True
    assert "systemd user 单元已启用、linger 已开且正在运行" in detail
    assert "系统级" not in detail
    assert "sudo systemctl enable" not in detail
    # 用户级检查确实走了 --user 通道
    assert any("--user" in args and "is-enabled" in args for args in calls)


def test_verify_linux_effective_system_unit_wins_without_checking_user_unit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """系统级单元本身已启用并运行时维持原优先级：直接返回系统级结论。"""
    _force(monkeypatch, "linux")
    _fake_home(tmp_path, monkeypatch)
    _write_carriers(tmp_path, monkeypatch)
    calls: list[list[str]] = []
    monkeypatch.setattr(
        boot_mod,
        "_run_quiet",
        _linux_carrier_runner(
            system_enabled=True,
            system_active=True,
            user_enabled=True,
            user_active=True,
            linger=True,
            calls=calls,
        ),
    )

    ok, detail = boot_mod.verify()
    assert ok is True
    assert "系统级" in detail
    assert not any("--user" in args for args in calls)


def test_verify_linux_system_only_disabled_still_reports_system_hint(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """只有系统级单元（无用户级单元）时保持原结论：提示 sudo systemctl enable。"""
    _force(monkeypatch, "linux")
    _fake_home(tmp_path, monkeypatch)
    system_unit = boot_mod._linux_system_unit_path()
    system_unit.parent.mkdir(parents=True, exist_ok=True)
    system_unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        boot_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("systemctl", "loginctl") else None,
    )
    calls: list[list[str]] = []
    monkeypatch.setattr(
        boot_mod,
        "_run_quiet",
        _linux_carrier_runner(
            system_enabled=False,
            system_active=False,
            user_enabled=False,
            user_active=False,
            linger=False,
            calls=calls,
        ),
    )

    ok, detail = boot_mod.verify()
    assert ok is False
    assert "sudo systemctl enable" in detail


# ================================================================ ops-platform-7：packaging 注释落点


def test_packaging_service_comments_document_campusnet_src_default() -> None:
    """审查 ops-platform-7：系统级服务文件注释里的 install.sh 默认落点应与
    install.sh 的 DEFAULT_DIR（campusnet-src）一致，并注明旧目录有 utils/run.py 才沿用。"""
    service = (REPO_ROOT / "packaging" / "campusnet.service").read_text(encoding="utf-8")
    assert "~/.local/share/campusnet-src" in service
    assert "utils/run.py" in service
    assert "install.sh 的默认落点是当前用户的 ~/.local/share/campusnet，" not in service

    plist = (REPO_ROOT / "packaging" / "com.campusnet.daemon.plist").read_text(
        encoding="utf-8"
    )
    assert "~/Library/Application Support/campusnet-src" in plist
    assert "utils/run.py" in plist
    assert "install.sh 的默认落点是 ~/Library/Application Support/campusnet，" not in plist

    install_sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    assert "campusnet-src" in install_sh
