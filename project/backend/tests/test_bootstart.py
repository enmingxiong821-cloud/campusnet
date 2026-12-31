"""开机自启动（bootstart.py）单元测试。

三种平台的落地载体完全不同，但同一时刻只能真实运行在一种系统上。
所以这里全部走 CAMPUSNET_FORCE_PLATFORM 注入平台名，把每个分支的
生成与读写逻辑都实际执行一遍；系统命令（systemctl）一律 monkeypatch
掉，不碰真实机器状态。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from campusnet import bootstart as boot_mod
from campusnet import cli as cli_mod


@pytest.fixture()
def fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """把三平台的家目录类路径全部改到临时目录，避免触碰真实用户目录。"""
    appdata = tmp_path / "appdata"
    config = tmp_path / "config"
    home = tmp_path / "home"
    for path in (appdata, config, home):
        path.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("APPDATA", str(appdata))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    # 系统级载体（/etc/systemd/system、/Library/LaunchDaemons）也隔离到临时目录，
    # 避免本机真的装有系统级服务时干扰 status/verify 用例。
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


def _force(monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", platform)


# ---------- platform_name ----------


def test_unknown_platform_has_no_startup_side_effects(monkeypatch):
    monkeypatch.setattr(boot_mod, "platform_name", lambda: "freebsd")
    def unexpected():
        pytest.fail("unsupported platform must not resolve startup paths")
    monkeypatch.setattr(boot_mod, "entry_path", unexpected)
    assert not boot_mod.status().supported
    assert not boot_mod.install().success
    assert not boot_mod.uninstall().success


def test_platform_override_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "darwin")
    assert boot_mod.platform_name() == "darwin"


def test_platform_override_ignores_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    """乱填的值必须被忽略，否则会走进某个平台分支却带着错误预期。"""
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "plan9")
    assert boot_mod.platform_name() in ("windows", "linux", "darwin")


# ---------- 各平台文件生成 ----------


def test_windows_launcher_uses_start_and_run_script(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "windows")
    text = boot_mod.windows_launcher_text(port=2268)
    assert "start " in text
    assert str(boot_mod.run_script()) in text
    assert "serve" in text and "2268" in text
    # 必须 cd 到仓库根，否则相对路径与日志落点都会跑偏
    assert f'cd /d "{boot_mod.ROOT}"' in text


def test_systemd_unit_has_restart_and_install_section(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "linux")
    text = boot_mod.systemd_unit_text(port=2268)
    assert "[Service]" in text and "[Install]" in text
    assert "Restart=on-failure" in text
    assert "WantedBy=default.target" in text
    assert f"WorkingDirectory={boot_mod.ROOT}" in text


def test_xdg_desktop_is_application_type(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "linux")
    text = boot_mod.xdg_desktop_text(port=2268)
    assert "Type=Application" in text
    assert "Exec=" in text
    assert "X-GNOME-Autostart-enabled=true" in text


def test_macos_plist_has_runatload(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "darwin")
    text = boot_mod.macos_plist_text(port=2268)
    assert "<key>RunAtLoad</key>" in text
    assert boot_mod.LAUNCH_AGENT_LABEL in text
    # 当前只注册登录启动，不配置进程退出后的重新拉起策略。
    assert "<key>KeepAlive</key>" not in text


def test_macos_plist_escapes_special_chars(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "darwin")
    monkeypatch.setattr(
        boot_mod, "launch_command", lambda host="", port=0: ["/bin/a&b<c>"]
    )
    monkeypatch.setattr(boot_mod, "ROOT", Path("/tmp/a&b<c>"))
    text = boot_mod.macos_plist_text(port=2268)
    assert "<string>/bin/a&amp;b&lt;c&gt;</string>" in text
    assert text.count("a&amp;b&lt;c&gt;") == 2, "参数与工作目录都要转义"
    assert "a&b<c>" not in text
    assert str(boot_mod.ROOT) not in text
    stripped = text.replace("&amp;", "").replace("&lt;", "").replace("&gt;", "")
    assert "&" not in stripped


# ---------- install / status / uninstall ----------


def test_windows_install_writes_entry(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    # 审查 ops-platform-8：auto 模式遇到已注册计划任务就不再写 .cmd；这里测启动文件夹载体，
    # 固定成「没有计划任务」的干净机器（本机可能真装过同名任务）。
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)
    result = boot_mod.install(port=2268)
    assert result.installed
    assert result.path is not None and result.path.exists()
    assert result.path.name == boot_mod.WINDOWS_LAUNCHER
    assert boot_mod.status().installed


def test_windows_uninstall_removes_entry(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    # 本机若真装过计划任务，uninstall 会去删真实任务（可能没权限）；
    # 这里只测「启动文件夹」载体，固定成「没有计划任务」的干净机器。
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)
    boot_mod.install(port=2268)
    result = boot_mod.uninstall()
    assert not result.installed
    assert not boot_mod.status().installed
    # 幂等：再卸一次不报错
    assert boot_mod.uninstall().installed is False


def test_linux_install_falls_back_to_desktop_without_systemd(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)
    result = boot_mod.install(port=2268)
    assert result.installed
    assert result.path is not None and result.path.name == "campusnet.desktop"


def test_linux_install_uses_systemd_when_available(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    calls: list[list[str]] = []

    def fake_run(args, timeout=20):  # noqa: ANN001, ANN202
        calls.append(list(args))
        return True, ""

    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)
    result = boot_mod.install(port=2268)
    assert result.installed
    assert boot_mod._linux_unit_path().exists()
    assert any("enable" in call for call in calls)


def test_linux_install_reports_enable_failure(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """enable 失败必须如实报未生效，不能让用户以为装好了。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, timeout=20: (False, "boom"))
    result = boot_mod.install(port=2268)
    assert result.installed is False
    assert result.success is False
    assert "boom" in result.detail


def test_linux_uninstall_removes_both_carriers(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """systemd 与 desktop 两种载体都要清，否则会留一份在暗处继续拉起服务。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    desktop = boot_mod._linux_desktop_path()
    for path in (unit, desktop):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")

    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)
    boot_mod.uninstall()
    assert not unit.exists() and not desktop.exists()


def test_linux_uninstall_without_unit_does_not_reload(fake_home, monkeypatch):
    """无 systemd unit 时，不应为不存在的 unit 执行 daemon-reload。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _: "/usr/bin/systemctl")
    calls = []
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args: calls.append(args) or (False, "bus unavailable"))
    result = boot_mod.uninstall()
    assert result.success
    assert result.installed is False
    assert calls == []


def test_linux_uninstall_desktop_only_does_not_call_systemctl(fake_home, monkeypatch):
    _force(monkeypatch, "linux")
    desktop = boot_mod._linux_desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _: "/usr/bin/systemctl")
    calls = []
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args: calls.append(args) or (False, "unexpected"))
    result = boot_mod.uninstall()
    assert result.success
    assert not desktop.exists()
    assert calls == []


def test_linux_uninstall_reports_reload_failure(fake_home, monkeypatch):
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _: "/usr/bin/systemctl")
    calls = []
    def run(args):
        calls.append(args)
        return (True, "disabled") if "disable" in args else (False, "reload failed")
    monkeypatch.setattr(boot_mod, "_run_quiet", run)
    result = boot_mod.uninstall()
    assert not result.success
    assert not result.installed
    assert "reload failed" in result.detail
    assert calls[-1][-1] == "daemon-reload"


@pytest.mark.parametrize("ok,message,expected", [
    (True, "enabled", True),
    (False, "disabled", False),
    (True, "static", False),
    (False, "Failed to connect to bus", False),
])
def test_linux_status_checks_enablement(fake_home, monkeypatch, ok, message, expected):
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _: "/usr/bin/systemctl")
    calls = []
    def run(args):
        calls.append(args)
        return ok, message
    monkeypatch.setattr(boot_mod, "_run_quiet", run)
    assert boot_mod.status().installed is expected
    assert calls == [["/usr/bin/systemctl", "--user", "is-enabled", "campusnet.service"]]


def test_linux_reload_failure_stops_enable(fake_home, monkeypatch):
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _: "/usr/bin/systemctl")
    calls = []
    def run(args):
        calls.append(args)
        # 审查 P3-86：install 先探测用户总线（show-environment），这里让它通过，
        # 专门验证 daemon-reload 失败时不会再往下执行 enable。
        if "show-environment" in args:
            return True, ""
        return False, "reload failed"
    monkeypatch.setattr(boot_mod, "_run_quiet", run)
    # 启动自检同样走 _run_quiet，这里只关心 daemon-reload 失败时的行为
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    assert not boot_mod.install().installed
    assert calls[-1][-1] == "daemon-reload"
    assert not any("enable" in call for call in calls)


def test_systemd_exec_quotes_paths(monkeypatch):
    monkeypatch.setattr(boot_mod, "launch_command", lambda host, port: [
        "/opt/python bin/python", "/opt/campus %net/run.py", "serve",
    ])
    text = boot_mod.systemd_unit_text()
    assert 'ExecStart="/opt/python bin/python" "/opt/campus %%net/run.py" "serve"' in text


def test_desktop_exec_quotes_paths(monkeypatch):
    monkeypatch.setattr(boot_mod, "launch_command", lambda host, port: [
        "/opt/python bin/python", "/opt/campus %net/run.py", "serve",
    ])
    text = boot_mod.xdg_desktop_text()
    assert 'Exec="/opt/python bin/python" "/opt/campus %%net/run.py" "serve"' in text


@pytest.mark.parametrize("host,port", [
    ("127.0.0.1 & echo injected", 2268),
    ("localhost\nExecStart=bad", 2268),
    ("127.0.0.1", 0),
    ("127.0.0.1", 65536),
])
def test_invalid_launch_arguments_do_not_write(fake_home, monkeypatch, host, port):
    _force(monkeypatch, "windows")
    result = boot_mod.install(host, port)
    assert not result.installed
    assert not result.success
    assert not boot_mod.entry_path().exists()


def test_macos_install_writes_plist(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "darwin")
    result = boot_mod.install(port=2268)
    assert result.installed
    assert result.path is not None and result.path.suffix == ".plist"
    assert "RunAtLoad" in result.path.read_text(encoding="utf-8")


def test_status_reports_not_installed_on_clean_machine(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    # 「干净机器」= 本机也没注册过同名计划任务；否则 status 会如实报已安装。
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)
    result = boot_mod.status()
    assert result.supported and not result.installed


def test_install_overwrites_existing_entry(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """重复安装要覆盖而不是报错，用户改端口后重装是常见路径。"""
    _force(monkeypatch, "windows")
    # 审查 ops-platform-8：已有计划任务时 auto 不再写 .cmd，这里固定成没有计划任务
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)
    boot_mod.install(port=2268)
    second = boot_mod.install(port=2270)
    assert second.installed
    assert second.path is not None
    assert "2270" in second.path.read_text(encoding="utf-8")


# ---------- activate 文案 ----------


def test_activate_distinguishes_supported_states() -> None:
    unsupported = boot_mod.BootStatus(False, False, None, "没有可用载体")
    assert "不支持" in boot_mod.activate(unsupported)
    installed = boot_mod.BootStatus(True, True, Path("x"), "ok")
    assert "已开启" in boot_mod.activate(installed)
    missing = boot_mod.BootStatus(True, False, Path("x"), "未安装")
    assert "未开启" in boot_mod.activate(missing)


def test_as_dict_serializes_path() -> None:
    payload = boot_mod.BootStatus(True, True, Path("/tmp/x"), "ok").as_dict()
    assert payload["installed"] is True
    # 只断言落点被字符串化带出；Path 在不同系统上的分隔符规范化不是被测逻辑
    assert "tmp" in str(payload["path"])
    assert isinstance(payload["platform"], str)


# ---------- CLI ----------


def test_cli_bootstart_status_exit_zero(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _force(monkeypatch, "windows")
    assert cli_mod.main(["bootstart", "status"]) == 0
    assert "开机自启动" in capsys.readouterr().out


def test_cli_bootstart_install_then_uninstall(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    _force(monkeypatch, "windows")
    # 不依赖本机是否注册过同名计划任务：删真实任务需要管理员权限。
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)
    assert cli_mod.main(["bootstart", "install", "--port", "2268"]) == 0
    assert "已开启" in capsys.readouterr().out
    assert cli_mod.main(["bootstart", "uninstall"]) == 0
    assert "未开启" in capsys.readouterr().out


def test_cli_bootstart_install_returns_one_on_failure(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """装不上必须给非零退出码，脚本里的 set -e 才能拦住。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, timeout=20: (False, "no"))
    assert cli_mod.main(["bootstart", "install"]) == 1


# ---------- 载体生效判定与 WSL ----------


def _clear_desktop_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("XDG_CURRENT_DESKTOP", "DESKTOP_SESSION", "DISPLAY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(name, raising=False)


def test_is_wsl_detects_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WSL_DISTRO_NAME", "Ubuntu")
    assert boot_mod.is_wsl() is True

    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    if sys.platform != "linux":
        # 非 Linux 平台没有 /proc/version，不可能是 WSL
        assert boot_mod.is_wsl() is False


def test_install_refuses_on_wsl_without_systemd(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WSL 没有 systemd 也没有桌面会话，写 XDG autostart 等于没写。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)
    monkeypatch.setenv("WSL_DISTRO_NAME", "Ubuntu")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))

    result = boot_mod.install(port=2268)

    assert result.installed is False
    assert result.success is False
    assert "WSL" in result.detail
    assert not boot_mod._linux_desktop_path().exists()


def test_install_fails_when_launch_verify_fails(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """启动自检失败就别写启动项：否则用户重启后才发现它起不来。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(
        boot_mod, "verify_launch", lambda: (False, "ModuleNotFoundError: campusnet")
    )

    result = boot_mod.install(port=2268)

    assert result.installed is False
    assert "启动自检失败" in result.detail
    assert not boot_mod.entry_path().exists()


def test_verify_launch_passes_on_real_interpreter() -> None:
    """真的干跑一次导入：本仓库路径正确时必须通过。"""
    ok, message = boot_mod.verify_launch()

    assert ok is True, message


def test_status_reports_ineffective_desktop_entry(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """有 XDG 文件但没有桌面会话，必须如实说「不会生效」。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)
    _clear_desktop_env(monkeypatch)
    desktop = boot_mod._linux_desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")

    result = boot_mod.status()

    assert result.installed is True
    assert result.effective is False
    assert "不会被执行" in result.detail
    assert "不会生效" in boot_mod.activate(result)


def test_status_marks_wsl_without_systemd_as_not_installed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)
    monkeypatch.setenv("WSL_DISTRO_NAME", "Ubuntu")

    result = boot_mod.status()

    assert result.installed is False
    assert result.effective is False
    assert "WSL" in result.detail


def test_as_dict_carries_effective() -> None:
    payload = boot_mod.BootStatus(True, True, Path("/tmp/x"), "ok", True, effective=False).as_dict()

    assert payload["effective"] is False
    assert payload["installed"] is True


# ---------- Windows 计划任务模式（开机触发、无需登录） ----------


def test_task_action_keeps_exe_and_args_separate(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "windows")

    exe, args = boot_mod.task_action(host="127.0.0.1", port=2268)

    assert exe
    assert "serve" in args
    assert "--port 2268" in args


def test_task_install_registers_and_reports_success(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    seen: list[tuple] = []
    monkeypatch.setattr(
        boot_mod,
        "register_task",
        lambda host, port, password: (seen.append((host, port, password)) or (True, "")),
    )

    result = boot_mod.install(port=2268, mode="task", password="secret")

    assert result.installed and result.success and result.effective
    assert seen == [("127.0.0.1", 2268, "secret")]
    assert "无需登录" in result.detail
    # 计划任务没有文件路径，提示里不该出现 None
    assert "None" not in boot_mod.activate(result)


def test_task_install_without_password_falls_back_to_s4u(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """不填 Windows 账户密码时走 S4U：照样「开机触发、无需登录」，只是不存密码。"""
    _force(monkeypatch, "windows")
    monkeypatch.setenv("USERNAME", "tester")
    monkeypatch.setenv("USERDOMAIN", "TESTBOX")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    captured: dict[str, object] = {}

    def fake_run(script: str, env: dict[str, str] | None = None):
        captured["script"] = script
        captured["env"] = dict(env or {})
        return True, ""

    monkeypatch.setattr(boot_mod, "_run_powershell_script", fake_run)

    result = boot_mod.install(port=2268, mode="task", password="")

    assert result.installed and result.effective
    script = str(captured["script"])
    assert "-LogonType S4U" in script
    assert "-Password $sec" not in script
    assert "CAMPUSNET_TASK_PASSWORD" not in captured["env"]
    assert "-AtStartup" in script and "-ExecutionTimeLimit ([TimeSpan]::Zero)" in script
    assert "-RestartCount 3" in script
    assert "tester" in script


def test_task_install_explains_admin_requirement(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """非管理员账户注册这种任务会被系统拒绝，提示要能直接指导用户。"""
    _force(monkeypatch, "windows")
    # register_task 要先拿到 Windows 账户名；CI 的 Linux runner 上没有这两个变量。
    monkeypatch.setenv("USERNAME", "tester")
    monkeypatch.setenv("USERDOMAIN", "TESTBOX")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(
        boot_mod,
        "_run_powershell_script",
        lambda script, env=None: (False, "Register-ScheduledTask : Access is denied."),
    )

    result = boot_mod.install(port=2268, mode="task", password="pw")

    assert result.installed is False
    assert "管理员权限" in result.detail
    assert "bootstart install --mode task" in result.detail


@pytest.mark.parametrize(
    "message",
    [
        "Register-ScheduledTask : Access is denied.",
        "Register-ScheduledTask : 拒绝访问。",
        "Register-ScheduledTask : 拒绝访问。 (0x80070005)",
    ],
)
def test_permission_denied_is_recognised_in_any_locale(message: str) -> None:
    """中文 Windows 回的是「拒绝访问」。

    旧实现只匹配英文串，于是中文用户永远看不到提权指引，
    只会对着一串 PowerShell 原始报错发呆。
    """
    assert boot_mod._looks_like_permission_denied(message) is True
    assert boot_mod._looks_like_permission_denied("找不到路径 C:\\nope") is False


def test_task_script_hardens_daemon_settings(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """注册脚本必须显式关掉几个会「悄悄杀掉常驻守护」的默认值。"""
    _force(monkeypatch, "windows")
    monkeypatch.setenv("USERNAME", "tester")
    monkeypatch.setenv("USERDOMAIN", "TESTBOX")
    captured: dict[str, str] = {}

    def fake_run(script: str, env: dict[str, str] | None = None):  # noqa: ANN001
        captured["script"] = script
        return True, ""

    monkeypatch.setattr(boot_mod, "_run_powershell_script", fake_run)

    ok, _ = boot_mod.register_task("127.0.0.1", 2268, "pw")

    assert ok is True
    script = captured["script"]
    # 默认上限 3 天，到点直接终止常驻进程；必须设成 0（无限）
    assert "-ExecutionTimeLimit ([TimeSpan]::Zero)" in script
    assert "-MultipleInstances IgnoreNew" in script
    assert "-DontStopOnIdleEnd" in script
    # 开机触发是「有电就来」，登录触发是补网（开机那刻网卡常常还没就绪）
    assert "-AtStartup" in script
    assert "-AtLogOn" in script
    # 密码不能进脚本本体
    assert "pw" not in script.replace("CAMPUSNET_TASK_PASSWORD", "")


def test_task_password_never_lands_in_script(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """密码只能经环境变量传给子进程，不能出现在脚本或返回值里。"""
    _force(monkeypatch, "windows")
    monkeypatch.setenv("USERNAME", "tester")
    monkeypatch.setenv("USERDOMAIN", "TESTBOX")
    captured: dict[str, object] = {}

    def fake_run(script: str, env: dict[str, str] | None = None):
        captured["script"] = script
        captured["env"] = dict(env or {})
        return True, ""

    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "_run_powershell_script", fake_run)

    result = boot_mod.install(port=2268, mode="task", password="s3cret-pw")

    assert result.installed is True
    assert "s3cret-pw" not in str(captured["script"])
    assert "$env:CAMPUSNET_TASK_PASSWORD" in str(captured["script"])
    assert captured["env"].get("CAMPUSNET_TASK_PASSWORD") == "s3cret-pw"  # type: ignore[union-attr]
    assert "s3cret-pw" not in result.detail


def test_task_mode_is_windows_only(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))

    result = boot_mod.install(port=2268, mode="task", password="x")

    assert result.installed is False
    assert "Windows" in result.detail


def test_status_prefers_registered_task(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)

    result = boot_mod.status()

    assert result.installed is True
    assert result.effective is True
    assert "计划任务" in result.detail
    assert "None" not in boot_mod.activate(result)


# ---------- 审查 ops-platform-8：被禁用的计划任务不能报成已生效 ----------


def test_status_reports_disabled_task_as_installed_but_ineffective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: False)

    result = boot_mod.status()

    assert result.installed is True
    assert result.effective is False
    assert "禁用" in result.detail
    assert "不会生效" in boot_mod.activate(result)


def test_status_unknown_task_enabled_state_is_not_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-9：非中英文 schtasks 输出解析不到（None）时，status 不能
    默认 effective=True，要在 detail 里写明「无法确认启用状态」。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: None)

    result = boot_mod.status()

    assert result.installed is True
    assert result.effective is False
    assert "无法确认启用状态" in result.detail
    assert "None" not in boot_mod.activate(result)


def test_task_enabled_reads_xml_settings_any_locale(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-9：优先读 schtasks /XML 的 <Settings>，XML 标签名不随
    系统语言变（德语/法语 Windows 上也能判）。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(
        boot_mod.shutil, "which", lambda name: "schtasks" if name == "schtasks" else None
    )
    seen: list[list[str]] = []
    enabled_xml = (
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?><Task><Settings>"
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
        "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"
        "</Settings><Triggers><BootTrigger /></Triggers></Task>"
    )
    monkeypatch.setattr(
        boot_mod, "_run_quiet", lambda args: (seen.append(list(args)) or (True, enabled_xml))
    )
    assert boot_mod.task_enabled() is True
    assert any("/XML" in arg for arg in seen[0])

    disabled_xml = (
        "<Task><Settings><Enabled>false</Enabled>"
        "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings></Task>"
    )
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args: (True, disabled_xml))
    assert boot_mod.task_enabled() is False


def test_task_enabled_ignores_disabled_trigger_flag(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    """<Triggers> 里单个触发器的 <Enabled>false</Enabled> 不是任务被禁用——
    只认 <Settings> 块里的任务级 Enabled。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(
        boot_mod.shutil, "which", lambda name: "schtasks" if name == "schtasks" else None
    )
    xml = (
        "<Task><Settings><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>"
        "<Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers></Task>"
    )
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args: (True, xml))
    assert boot_mod.task_enabled() is True


def test_task_enabled_falls_back_to_powershell_state(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-9：XML 读不到时退到 PowerShell 的 Get-ScheduledTask.State
    （固定英文枚举名）；连它也拿不到可识别结果时返回 None，不猜「启用」。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(
        boot_mod.shutil, "which", lambda name: "schtasks" if name == "schtasks" else None
    )
    # 德语 schtasks /V 输出：旧版只认中英文标签会解析失败；现在 XML 也失败后走 PowerShell
    german = "Status des geplanten Tasks:        Deaktiviert\n"
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args: (False, german))
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: "powershell")

    monkeypatch.setattr(
        boot_mod, "_run_powershell_script", lambda script: (True, "STATE=Disabled")
    )
    assert boot_mod.task_enabled() is False
    monkeypatch.setattr(
        boot_mod, "_run_powershell_script", lambda script: (True, "STATE=Ready")
    )
    assert boot_mod.task_enabled() is True

    monkeypatch.setattr(
        boot_mod,
        "_run_powershell_script",
        lambda script: (True, "Status des geplanten Tasks: Deaktiviert"),
    )
    assert boot_mod.task_enabled() is None

    # 没有 PowerShell 可退、schtasks 也失败：返回 None
    monkeypatch.setattr(boot_mod, "powershell_exe", lambda: None)
    assert boot_mod.task_enabled() is None


def test_ps_quote_escapes_curly_single_quotes() -> None:
    """审查 security-surface-5：PowerShell 把 U+2018–U+201B 也当单引号定界符。"""
    for quote in ("\u2018", "\u2019", "\u201a", "\u201b"):
        assert boot_mod.ps_quote("a" + quote + "b") == "'a" + quote * 2 + "b'"
    assert boot_mod.ps_quote("it's") == "'it''s'"


def test_uninstall_removes_registered_task(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    deleted: list[bool] = []
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(
        boot_mod, "delete_task", lambda: (deleted.append(True) or (True, ""))
    )

    result = boot_mod.uninstall()

    assert deleted == [True]
    assert result.success is True
    assert result.installed is False
    assert "计划任务" in result.detail


def test_cli_bootstart_task_install_asks_password(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(
        boot_mod, "register_task", lambda host, port, password: (True, "")
    )
    import getpass

    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "secret")

    assert cli_mod.main(["bootstart", "install", "--mode", "task", "--port", "2268"]) == 0


# ---------- verify（自证无需登录自启是否生效） ----------


def _ps_returns(monkeypatch: pytest.MonkeyPatch, output: str) -> None:
    """让 verify() 的 PowerShell 查询返回指定输出。"""
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(
        boot_mod, "_run_powershell_script", lambda script: (True, output)
    )


def test_verify_task_ran_after_boot_is_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:05Z\n"
        "RESULT=41301\n"
        "STATE=Running\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:30Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is True
    assert "生效" in detail


def test_verify_task_not_run_yet_is_not_confirmed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """第一次装完还没经历过开机，不能假装「已验证」。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(monkeypatch, "NOT_RUN")

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "尚未运行" in detail


def test_verify_task_never_run_1999_timestamp_is_not_confirmed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-7：真实 PowerShell 对从未运行过的任务给出的是
    RUN=1999-11-30…（非空），不是 NOT_RUN；Python 侧也要报「尚未运行」，
    不能误导成「很可能没有按预期触发，请重新安装」。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00.0000000Z\n"
        "RUN=1999-11-30T00:00:00.0000000+08:00",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "尚未运行" in detail
    assert "重新安装" not in detail


def test_verify_windows_script_guards_pre_2000_last_run_time(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-7：PowerShell 侧要按 Year 判断「从未运行」，不能再对
    DateTime 直接做真值判断（恒真，NOT_RUN 分支不可达）。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    scripts: list[str] = []
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(
        boot_mod,
        "_run_powershell_script",
        lambda script: (scripts.append(script) or (True, "NOT_RUN")),
    )

    ok, detail = boot_mod.verify()

    assert ok is False and "尚未运行" in detail
    assert "LastRunTime.Year" in scripts[0]


def test_verify_task_ran_before_boot_is_not_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """任务上次运行早于本次开机——说明没在开机时触发，不能算生效。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-11T20:00:00Z\n"
        "RESULT=0\n"
        "STATE=Ready\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:30Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "重新安装" in detail


# ---------- 审查 ops-platform-3：verify 要看 LastTaskResult / 触发器归因 ----------


def test_verify_task_result_failure_is_not_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """启动失败（0x80070002 路径失效 / 0x8007052E 凭据错误）同样刷新 LastRunTime，
    光比时间会误判成已生效；现在按 LastTaskResult 拒绝。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:05Z\n"
        "RESULT=80070002\n"
        "STATE=Ready\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:30Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "80070002" in detail
    assert "启动失败" in detail


def test_verify_task_started_in_boot_second_is_not_before_boot(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LastRunTime 截到整秒、开机时间带亚秒：同一秒内启动不能被说成「早于开机」。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00.5000000Z\n"
        "RUN=2026-10-12T08:00:00.0000000Z\n"
        "RESULT=41301\n"
        "STATE=Running\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:20Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is True
    assert "生效" in detail


def test_verify_task_disabled_is_not_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:05Z\n"
        "RESULT=0\n"
        "STATE=Disabled\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:30Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "禁用" in detail


def test_verify_task_without_enabled_boot_trigger_is_not_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AtStartup 触发器缺失/被禁用时，登录触发同样会刷新 LastRunTime，不能算开机自启。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:20Z\n"
        "RESULT=41301\n"
        "STATE=Running\n"
        "BOOTTRIG=0\n"
        "LOGON=2026-10-12T08:00:20Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "开机（AtStartup）触发器" in detail


def test_verify_task_started_at_logon_is_not_attributed_to_boot(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """任务运行时间不早于最近一次登录：可能是登录触发或手动启动拉起的，不能自证。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:20Z\n"
        "RESULT=41301\n"
        "STATE=Running\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:20Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "登录" in detail
    assert "生效" not in detail


def test_verify_same_second_logon_trigger_is_not_attributed_to_boot(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LastRunTime 只精确到秒（.0000000），登录时间带亚秒：同一秒内的登录触发
    不能被当成「早于登录」而误判成开机触发。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00.5000000Z\n"
        "RUN=2026-10-12T08:00:20.0000000Z\n"
        "RESULT=41301\n"
        "STATE=Running\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:20.0476590Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "登录" in detail


def test_verify_task_refused_trigger_while_running_is_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """实测 Windows 11：开机触发拉起后，登录触发被 MultipleInstances=IgnoreNew 拒绝，
    LastTaskResult 写成 0x800710E0、LastRunTime 刷新为登录时刻、状态仍是 Running。
    这种「触发被拒」恰恰说明登录前已有实例在跑，要判生效而不是失败。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:20Z\n"
        "RESULT=800710E0\n"
        "STATE=Running\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:20Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is True
    assert "生效" in detail
    assert "已有实例" in detail


def test_verify_task_refused_trigger_not_running_is_not_effective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """同样是 0x800710E0，但任务当前并没有在运行：不能当成功。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:20Z\n"
        "RESULT=800710E0\n"
        "STATE=Ready\n"
        "BOOTTRIG=1\n"
        "LOGON=2026-10-12T08:00:20Z",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "800710E0" in detail


def test_verify_windows_script_reads_result_and_boot_trigger(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """脚本要把 LastTaskResult、任务状态、开机触发器与登录时间都带回来。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    scripts: list[str] = []
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: "powershell")
    monkeypatch.setattr(
        boot_mod,
        "_run_powershell_script",
        lambda script: (scripts.append(script) or (True, "NOT_RUN")),
    )

    boot_mod.verify()

    script = scripts[0]
    assert "LastTaskResult" in script
    assert "MSFT_TaskBootTrigger" in script
    assert "BOOTTRIG=" in script
    assert "LOGON=" in script
    assert "$t.State" in script


def test_verify_task_missing_result_is_not_confirmed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """读不到 LastTaskResult 宁可说未证实，不退回旧口径直接判成功。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    _ps_returns(
        monkeypatch,
        "BOOT=2026-10-12T08:00:00Z\n"
        "RUN=2026-10-12T08:00:05Z\n"
        "STATE=Running\n"
        "BOOTTRIG=1",
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "LastTaskResult" in detail


def test_verify_without_task_is_not_confirmed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "mode task" in detail


# ---------- 平台推断、打包形态与容错分支（F2）----------


def test_platform_name_falls_back_to_sys_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """没有 CAMPUSNET_FORCE_PLATFORM 时按 os.name / sys.platform 判断。

    伪装 os.name 是为了让 darwin / 未知平台两条分支在 Windows 上也能走到，
    否则覆盖率会随跑测平台漂移。
    """
    monkeypatch.delenv("CAMPUSNET_FORCE_PLATFORM", raising=False)
    monkeypatch.setattr(boot_mod.os, "name", "posix")

    monkeypatch.setattr(boot_mod.sys, "platform", "darwin")
    assert boot_mod.platform_name() == "darwin"

    monkeypatch.setattr(boot_mod.sys, "platform", "linux5.15.0")
    assert boot_mod.platform_name() == "linux"

    monkeypatch.setattr(boot_mod.sys, "platform", "freebsd12")
    assert boot_mod.platform_name() == "freebsd12"


def test_is_wsl_reads_proc_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """没有 WSL_DISTRO_NAME 时要看 /proc/version 里有没有 microsoft 字样。"""
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    monkeypatch.setattr(boot_mod.sys, "platform", "linux")
    fake = tmp_path / "version"
    real_path = boot_mod.Path

    def patched(value):  # noqa: ANN001, ANN202
        return fake if value == "/proc/version" else real_path(value)

    monkeypatch.setattr(boot_mod, "Path", patched)

    fake.write_text("Linux version 5.15.0-microsoft-standard-WSL2\n", encoding="utf-8")
    assert boot_mod.is_wsl() is True

    fake.write_text("Linux version 5.15.0-generic\n", encoding="utf-8")
    assert boot_mod.is_wsl() is False

    fake.unlink()  # 读不到 /proc/version（非 Linux 或沙箱里）也当不是 WSL
    assert boot_mod.is_wsl() is False


def test_verify_launch_uses_frozen_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    """打包成单文件后没有解释器可用，直接问可执行文件 --version。"""
    monkeypatch.setattr(boot_mod, "frozen_prefix", lambda: ["/opt/campusnet"])
    calls: list[list[str]] = []
    monkeypatch.setattr(
        boot_mod, "_run_quiet", lambda args: (calls.append(list(args)) or (True, ""))
    )

    assert boot_mod.verify_launch() == (True, "")
    assert calls == [["/opt/campusnet", "--version"]]

    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args: (False, ""))
    ok, detail = boot_mod.verify_launch()
    assert ok is False
    assert "无法运行" in detail


def test_task_action_uses_frozen_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(boot_mod, "frozen_prefix", lambda: ["C:/opt/campusnet.exe"])

    exe, args = boot_mod.task_action(port=2268)

    assert exe == "C:/opt/campusnet.exe"
    assert args


def test_run_powershell_script_without_exe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    ok, detail = boot_mod._run_powershell_script("echo 1")

    assert ok is False
    assert "找不到 powershell" in detail


def test_run_powershell_script_merges_output_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """两条流都要收，并把 PowerShell 自带模块目录补进子进程环境。"""
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    seen: dict = {}

    class Result:
        stdout = "已注册\n".encode("utf-8")
        stderr = "警告".encode("utf-8")

        def __init__(self, code: int) -> None:
            self.returncode = code

    def run(args, **kwargs):  # noqa: ANN001, ANN202
        seen["args"] = list(args)
        seen["env"] = kwargs["env"]
        seen["timeout"] = kwargs["timeout"]
        return Result(seen.get("code", 0))

    monkeypatch.setattr(boot_mod.subprocess, "run", run)

    ok, output = boot_mod._run_powershell_script("Get-Date")

    assert ok is True
    assert "已注册" in output and "警告" in output
    assert seen["args"][1] == "-NoProfile"
    assert seen["args"][3] == "-Command"
    # 审查 ops-platform-1：Windows 上环境变量键是大写 PSMODULEPATH，子进程环境里
    # 只能有一个大小写无关的 PSModulePath 键，值里要含补上的自带模块目录。
    ps_keys = [k for k in seen["env"] if k.lower() == "psmodulepath"]
    assert len(ps_keys) == 1
    # 本机原值里可能已经含系统模块目录（大小写不同），按大小写无关比较
    assert boot_mod.WINDOWS_PS_MODULES.lower() in seen["env"][ps_keys[0]].lower()
    assert seen["timeout"] == 60  # 不能无限等，否则自启动会卡死

    seen["code"] = 1
    ok, _ = boot_mod._run_powershell_script("Get-Date")
    assert ok is False


def test_run_powershell_script_wraps_spawn_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise OSError("spawn failed")

    monkeypatch.setattr(boot_mod.subprocess, "run", boom)

    ok, detail = boot_mod._run_powershell_script("echo 1")

    assert ok is False
    assert "OSError" in detail


def test_task_registered_false_without_schtasks(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    assert boot_mod.task_registered() is False


def test_register_task_without_username(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("USERNAME", raising=False)

    ok, detail = boot_mod.register_task("127.0.0.1", 2268, "pw")

    assert ok is False
    assert "用户名" in detail


def test_delete_task_invokes_schtasks(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(
        boot_mod, "_run_quiet", lambda args: (calls.append(list(args)) or (True, ""))
    )

    assert boot_mod.delete_task() == (True, "")
    assert calls[0][:2] == ["schtasks", "/Delete"]
    assert "/F" in calls[0]  # 不交互确认，否则无人值守时永远删不掉


def test_run_quiet_wraps_spawn_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise OSError("找不到可执行文件")

    monkeypatch.setattr(boot_mod.subprocess, "run", boom)

    ok, detail = boot_mod._run_quiet(["nope"])

    assert ok is False
    assert "OSError" in detail


def test_linux_install_reports_enable_failure_after_reload(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """daemon-reload 成功但 enable 失败：单元文件已落盘却没生效，必须如实说。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(
        boot_mod,
        "_run_quiet",
        lambda args, **kwargs: (False, "无法连接 bus") if "enable" in args else (True, ""),
    )

    result = boot_mod.install(port=2268)

    assert result.installed is False
    assert result.path is not None  # 单元文件确实写下去了
    assert "enable 失败" in result.detail


def test_linux_install_on_wsl_with_systemd_mentions_linger(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WSL 里 systemd 要手动开、还要 linger 才无人登录启动，必须提示。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (True, ""))
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "is_wsl", lambda: True)

    result = boot_mod.install(port=2268)

    assert result.success and result.installed
    assert "linger" in result.detail


def test_linux_install_wraps_write_error(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """磁盘满 / 权限不足时给出可读原因，而不是抛栈。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise OSError("磁盘已满")

    monkeypatch.setattr(boot_mod, "_write_entry", boom)

    result = boot_mod.install(port=2268)

    assert result.success is False
    assert "写入失败" in result.detail


def test_windows_uninstall_reports_task_delete_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "delete_task", lambda: (False, "拒绝访问"))

    result = boot_mod.uninstall()

    assert result.installed is True  # 没删掉就不能说卸干净了
    assert "删除计划任务失败" in result.detail


def test_linux_uninstall_reports_disable_failure(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 P3-86：无用户 bus 时 disable 会失败，但不能卡住不删 unit 文件。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (False, "bus 挂了"))

    result = boot_mod.uninstall()

    assert result.installed is False
    assert not unit.exists()
    assert "disable 失败" in result.detail
    assert "systemctl --user disable campusnet.service" in result.detail


def test_linux_uninstall_reports_delete_failure(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    desktop = boot_mod._linux_desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    def boom(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        raise OSError("文件被占用")

    monkeypatch.setattr(Path, "unlink", boom)

    result = boot_mod.uninstall()

    assert result.installed is True
    assert "删除失败" in result.detail


def test_linux_status_without_systemctl_reports_unknown(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """有单元却问不到状态时不能说「已安装」，只能说无法确认。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    result = boot_mod.status()

    assert result.installed is False
    assert result.effective is False
    assert "未找到 systemctl" in result.detail


def test_verify_windows_without_powershell(monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "找不到 powershell" in detail


def test_verify_windows_reports_unreadable_history(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """读不到运行记录就说没证实，不能默认成功。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        boot_mod, "_run_powershell_script", lambda script, env=None: (True, "")
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "读取运行记录失败" in detail


def test_verify_windows_reports_unparsable_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        boot_mod,
        "_run_powershell_script",
        lambda script, env=None: (True, "BOOT=2026-10-13T01:00:00Z"),
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "时间格式不对" in detail


def test_verify_linux_without_unit(fake_home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _force(monkeypatch, "linux")

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "未安装 systemd 单元" in detail


def test_verify_linux_without_loginctl(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    # 审查 ops-platform-1：先过 systemctl 的 is-enabled / is-active，再找 loginctl
    monkeypatch.setattr(
        boot_mod.shutil,
        "which",
        lambda name: "/usr/bin/systemctl" if name == "systemctl" else None,
    )
    monkeypatch.setattr(
        boot_mod,
        "_run_quiet",
        lambda args: (True, "enabled" if "is-enabled" in args else "active"),
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "loginctl" in detail


def _linux_verify_runner(enabled: bool, active: bool, linger: bool, calls: list):
    """构造按命令分派的 _run_quiet 桩：is-enabled / is-active / loginctl 各给各的答案。"""

    def fake(args):
        calls.append(list(args))
        if "is-enabled" in args:
            return enabled, "enabled" if enabled else "disabled"
        if "is-active" in args:
            return active, "active" if active else "inactive"
        if "show-user" in args:
            return linger, "Linger=yes" if linger else "Linger=no"
        return False, ""

    return fake


def test_verify_linux_reads_linger_state(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """linger 才是「未登录也运行」的前提，开着和没开着必须分开报。
    审查 ops-platform-1：unit 还得已启用并在运行，verify 与 status 同口径。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        boot_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("systemctl", "loginctl") else None,
    )
    monkeypatch.setenv("USER", "dorm")

    monkeypatch.setattr(
        boot_mod, "_run_quiet", _linux_verify_runner(True, True, True, [])
    )
    ok, detail = boot_mod.verify()
    assert ok is True
    assert "linger" in detail

    monkeypatch.setattr(
        boot_mod, "_run_quiet", _linux_verify_runner(True, True, False, [])
    )
    ok, detail = boot_mod.verify()
    assert ok is False
    assert "enable-linger" in detail


def test_verify_linux_user_unit_disabled_is_not_confirmed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-1：linger=yes 但 unit 被 disable 时，verify 不能报「已验证生效」
    （旧实现只看 linger，与 status 的「单元未确认启用」结论互相矛盾）。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        boot_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("systemctl", "loginctl") else None,
    )
    monkeypatch.setenv("USER", "dorm")
    calls: list[list[str]] = []
    monkeypatch.setattr(
        boot_mod, "_run_quiet", _linux_verify_runner(False, False, True, calls)
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "未启用" in detail and "disabled" in detail
    assert any("is-enabled" in args for args in calls)
    # 未启用就停在这里，不拿 linger=yes 充数
    assert not any("show-user" in args for args in calls)


def test_verify_linux_user_unit_enabled_but_inactive_is_not_confirmed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-1：unit 已启用、linger 已开，但进程没跑起来也要如实报。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        boot_mod.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in ("systemctl", "loginctl") else None,
    )
    monkeypatch.setenv("USER", "dorm")
    monkeypatch.setattr(
        boot_mod, "_run_quiet", _linux_verify_runner(True, False, True, [])
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "未在运行" in detail and "inactive" in detail


def test_verify_linux_user_unit_without_systemctl_is_not_confirmed(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(
        boot_mod.shutil,
        "which",
        lambda name: "/usr/bin/loginctl" if name == "loginctl" else None,
    )

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "systemctl" in detail


def test_verify_darwin_reports_launchagent_limits(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LaunchAgent 只活在图形会话里，不能假装等同于 LaunchDaemon。"""
    _force(monkeypatch, "darwin")
    plist = boot_mod._macos_plist_path()
    plist.parent.mkdir(parents=True, exist_ok=True)
    plist.write_text("<plist/>", encoding="utf-8")

    ok, detail = boot_mod.verify()
    assert ok is False
    assert "LaunchDaemon" in detail

    plist.unlink()
    ok, detail = boot_mod.verify()
    assert ok is False
    assert "未安装自启动" in detail


def test_verify_unknown_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(boot_mod, "platform_name", lambda: "freebsd")

    ok, detail = boot_mod.verify()

    assert ok is False
    assert "freebsd" in detail


def test_activate_without_path_omits_the_hint() -> None:
    """没装过时没有路径可给，不能拼出一个空括号。"""
    result = boot_mod.BootStatus(True, False, None, "未安装开机自启动", True)

    assert boot_mod.activate(result) == "开机自启动未开启：未安装开机自启动"


def test_launch_command_uses_frozen_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    """冻结成单文件后没有 utils/run.py，让 exe 自己 serve。"""
    monkeypatch.setattr(boot_mod, "frozen_prefix", lambda: ["/opt/campusnet"])

    command = boot_mod.launch_command(port=2268)

    assert command[:2] == ["/opt/campusnet", "serve"]
    assert command[-1] == "2268"


def test_launch_command_line_prefers_frozen_binary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """自启动脚本与快捷方式共用同一段命令拼接。"""
    monkeypatch.setattr(boot_mod, "frozen_prefix", lambda: ["/opt/campusnet"])
    frozen_line = boot_mod.launch_command_line(["serve", "--port", "2268"])
    assert frozen_line.split()[0] == "/opt/campusnet"
    assert "2268" in frozen_line

    monkeypatch.setattr(boot_mod, "frozen_prefix", lambda: None)
    source_line = boot_mod.launch_command_line(["serve", "--port", "2268"])
    assert "run.py" in source_line
    assert source_line != frozen_line


# ---------- 「登录后」还是「无需登录」：三平台都得说清楚 ----------


@pytest.mark.parametrize(
    ("platform", "expect"),
    [
        ("windows", "--mode task"),
        ("linux", "packaging/campusnet.service"),
        ("darwin", "packaging/com.campusnet.daemon.plist"),
    ],
)
def test_unattended_hint_points_at_this_platform_way(
    monkeypatch: pytest.MonkeyPatch, platform: str, expect: str
) -> None:
    """用户级载体做不到「无需登录」，每个平台的替代路径不一样，不能张冠李戴。"""
    _force(monkeypatch, platform)

    hint = boot_mod.unattended_hint()

    assert expect in hint
    assert "无需登录" in hint


def test_unattended_hint_empty_on_unsupported_platform(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(boot_mod, "platform_name", lambda: "freebsd")

    assert boot_mod.unattended_hint() == ""


def test_linux_install_says_login_only(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """systemd 用户单元装上只等于「登录后启动」，不能报成光秃秃的「已注册」。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (True, ""))
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "is_wsl", lambda: False)

    result = boot_mod.install(port=2268)

    assert result.installed
    assert "登录后才会拉起" in result.detail
    assert "packaging/campusnet.service" in result.detail


def test_darwin_install_says_login_only(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LaunchAgent 只在图形会话里跑，install 也必须这么讲（原来它什么都不说）。"""
    _force(monkeypatch, "darwin")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))

    result = boot_mod.install(port=2268)

    assert result.installed
    assert "登录后才会拉起" in result.detail
    assert "LaunchDaemon" in result.detail


def test_darwin_status_says_login_only(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """status 与 verify 的口径必须一致，否则用户按 status 判断就会以为无人登录也生效。"""
    _force(monkeypatch, "darwin")
    plist = boot_mod._macos_plist_path()
    plist.parent.mkdir(parents=True, exist_ok=True)
    plist.write_text("<plist/>", encoding="utf-8")

    result = boot_mod.status()

    assert result.installed
    assert "登录后才会运行" in result.detail
    assert "LaunchDaemon" in result.detail


def test_linux_status_points_at_no_login_alternative(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (True, "enabled"))

    result = boot_mod.status()

    assert result.installed
    assert "packaging/campusnet.service" in result.detail


def test_cli_bootstart_install_prints_login_only_detail(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    """CLI 上 `activate()` 只会说「已开启」，detail 不补打出来就等于没说。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    # 审查 ops-platform-8：本机可能已注册同名计划任务，这里固定成干净机器
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)

    assert cli_mod.main(["bootstart", "install", "--port", "2268"]) == 0

    out = capsys.readouterr().out
    assert "说明: " in out
    assert "--mode task" in out


# ---------- 审查 P2-54：README 的系统级单元 / LaunchDaemon 也要认 ----------


def test_linux_status_and_verify_recognise_system_unit(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_system_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Service]\nExecStart=/usr/bin/python3 /opt/campusnet/utils/run.py\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN201
        return (True, "enabled" if "is-enabled" in args else "active")

    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)

    st = boot_mod.status()
    assert st.installed is True and st.effective is True
    assert st.path == unit
    assert "系统级" in st.detail and "无需登录" in st.detail

    ok, detail = boot_mod.verify()
    assert ok is True and "系统级" in detail


def test_verify_linux_system_unit_enabled_but_inactive(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_system_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN201
        if "is-enabled" in args:
            return (True, "enabled")
        return (False, "inactive")

    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)

    ok, detail = boot_mod.verify()
    assert ok is False and "未在运行" in detail


def test_linux_system_unit_disabled_is_not_reported_missing(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_system_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        boot_mod,
        "_run_quiet",
        lambda args, **kwargs: (False, "disabled" if "is-enabled" in args else "inactive"),
    )

    st = boot_mod.status()
    assert st.installed is False
    assert st.path == unit
    assert "系统级单元存在但未确认启用" in st.detail

    ok, detail = boot_mod.verify()
    assert ok is False and "systemctl enable" in detail


def test_linux_system_unit_without_systemctl(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_system_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    st = boot_mod.status()
    assert st.installed is False and st.path == unit
    assert "未找到 systemctl" in st.detail

    ok, detail = boot_mod.verify()
    assert ok is False and "未找到 systemctl" in detail


def test_darwin_status_and_verify_recognise_launchdaemon(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "darwin")
    daemon = boot_mod._macos_daemon_plist_path()
    daemon.parent.mkdir(parents=True, exist_ok=True)
    daemon.write_text("<plist/>", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/bin/{name}")
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN201
        calls.append(list(args))
        return (True, "system/com.campusnet.daemon = {state = running}")

    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)

    st = boot_mod.status()
    assert st.installed is True and st.effective is True
    assert st.path == daemon and "LaunchDaemon" in st.detail

    ok, detail = boot_mod.verify()
    assert ok is True and "LaunchDaemon" in detail
    assert any(
        call[:2] == ["/bin/launchctl", "print"]
        and "system/com.campusnet.daemon" in call
        for call in calls
    )


def test_darwin_launchdaemon_not_loaded_is_installed_but_ineffective(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "darwin")
    daemon = boot_mod._macos_daemon_plist_path()
    daemon.parent.mkdir(parents=True, exist_ok=True)
    daemon.write_text("<plist/>", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(
        boot_mod, "_run_quiet", lambda args, **kwargs: (False, "Could not find service")
    )

    st = boot_mod.status()
    assert st.installed is True and st.effective is False
    assert "未加载" in st.detail

    ok, detail = boot_mod.verify()
    assert ok is False and "未加载" in detail


def test_darwin_launchdaemon_without_launchctl(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "darwin")
    daemon = boot_mod._macos_daemon_plist_path()
    daemon.parent.mkdir(parents=True, exist_ok=True)
    daemon.write_text("<plist/>", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    st = boot_mod.status()
    assert st.installed is True and st.effective is False
    assert "未找到 launchctl" in st.detail

    ok, detail = boot_mod.verify()
    assert ok is False and "launchctl" in detail


# ---------- 审查 P2-55：PowerShell 输出按控制台代码页解码 ----------


def test_run_powershell_script_decodes_gbk_error_output(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    class Result:
        returncode = 1
        stdout = b""
        stderr = "Register-ScheduledTask : 拒绝访问".encode("gbk")

    monkeypatch.setattr(boot_mod.subprocess, "run", lambda *a, **k: Result())

    ok, output = boot_mod._run_powershell_script("Register-ScheduledTask")

    assert ok is False
    assert "拒绝访问" in output
    assert "\ufffd" not in output
    assert boot_mod._looks_like_permission_denied(output) is True


# ---------- 审查 P3-86：Linux 无 user bus（root/SSH）----------


def test_linux_install_probes_user_bus_before_writing_unit(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """连不上 systemd 用户总线时要先报错，不能在失败前就把 unit 写下去。"""
    _force(monkeypatch, "linux")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN201
        calls.append(list(args))
        return False, "Failed to connect to bus: No medium found"

    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)

    result = boot_mod.install(port=2268)

    assert result.installed is False and result.success is False
    assert "用户总线" in result.detail and "Failed to connect to bus" in result.detail
    assert not boot_mod._linux_unit_path().exists()
    assert len(calls) == 1 and calls[0][-1] == "show-environment"


def test_linux_uninstall_disable_failure_still_removes_unit(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """disable 失败只记警告；文件照样删掉并提示手动清理启用链接。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN201
        if "disable" in args:
            return False, "Failed to connect to bus"
        return True, ""

    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)

    result = boot_mod.uninstall()

    assert result.installed is False and result.success is True
    assert not unit.exists()
    assert "disable 失败" in result.detail
    assert "systemctl --user disable campusnet.service" in result.detail


# ---------- 审查 ops-platform-9：系统级载体 uninstall 要如实提示需 root ----------
# ---------- 审查 ops-platform-10：Linux 用户级双载体同步 ----------


def test_linux_uninstall_reports_system_unit_leftover(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """系统级单元 uninstall 删不掉（需 root），不能报成「未安装开机自启动」。"""
    _force(monkeypatch, "linux")
    system_unit = boot_mod._linux_system_unit_path()
    system_unit.parent.mkdir(parents=True, exist_ok=True)
    system_unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    result = boot_mod.uninstall()

    assert result.success is False
    assert result.installed is True
    assert result.path == system_unit
    assert "root" in result.detail and "systemctl disable --now" in result.detail
    assert "未安装" not in result.detail
    assert system_unit.exists()

    # 用户级载体照常清掉，且提示里说明用户级已移除、系统级仍在
    desktop = boot_mod._linux_desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
    result2 = boot_mod.uninstall()
    assert not desktop.exists()
    assert "已移除用户级自启动" in result2.detail
    assert result2.installed is True and result2.success is False


def test_darwin_uninstall_reports_launchdaemon_leftover(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LaunchDaemon 同理：uninstall 只删 LaunchAgent，系统级要提示需 root。"""
    _force(monkeypatch, "darwin")
    daemon = boot_mod._macos_daemon_plist_path()
    daemon.parent.mkdir(parents=True, exist_ok=True)
    daemon.write_text("<plist/>", encoding="utf-8")

    result = boot_mod.uninstall()

    assert result.success is False and result.installed is True
    assert result.path == daemon
    assert "root" in result.detail and "launchctl bootout" in result.detail
    assert "未安装" not in result.detail


def test_linux_install_with_systemctl_cleans_old_desktop_carrier(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """从 XDG 退路切到 systemd 用户单元后，旧的 .desktop 要清掉，避免登录时拉起两份。"""
    _force(monkeypatch, "linux")
    desktop = boot_mod._linux_desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (True, ""))
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))

    result = boot_mod.install(port=2268)

    assert result.installed and boot_mod._linux_unit_path().exists()
    assert not desktop.exists()
    assert "清理" in result.detail


def test_linux_status_prefers_enabled_user_unit_over_desktop(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """双载体并存且 user unit 已启用：SSH（无桌面会话）下不能被 desktop 分支
    截胡报成「登录时不会被执行」，要报已启用的 user unit 并点出旧载体。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    desktop = boot_mod._linux_desktop_path()
    for path in (unit, desktop):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
    _clear_desktop_env(monkeypatch)
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    calls: list[list[str]] = []

    def run(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        calls.append(list(args))
        if "is-enabled" in args:
            return True, "enabled"
        return True, "active"

    monkeypatch.setattr(boot_mod, "_run_quiet", run)

    result = boot_mod.status()

    assert result.installed is True and result.effective is True
    assert result.path == unit
    assert "已启用 systemd" in result.detail
    assert "XDG" in result.detail
    assert calls == [["/usr/bin/systemctl", "--user", "is-enabled", "campusnet.service"]]


def test_linux_status_falls_back_to_desktop_when_unit_not_enabled(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """unit 存在但没启用、旧 XDG 还在时，如实报 XDG 载体。"""
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    desktop = boot_mod._linux_desktop_path()
    for path in (unit, desktop):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x", encoding="utf-8")
    _clear_desktop_env(monkeypatch)
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (False, "disabled"))

    result = boot_mod.status()

    assert result.installed is True and result.path == desktop
    assert result.effective is False
    assert "XDG" in result.detail


# ---------- 审查 P3-87：自启动载体不再双写/无限写 autostart.log ----------


def test_windows_launcher_does_not_redirect_to_autostart_log(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force(monkeypatch, "windows")
    text = boot_mod.windows_launcher_text(port=2268)
    assert "autostart.log" not in text
    assert ">>" not in text and "2>&1" not in text
    assert 'start "" ' in text


def test_macos_plist_does_not_point_at_autostart_log(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _force(monkeypatch, "darwin")
    text = boot_mod.macos_plist_text(port=2268)
    assert "autostart.log" not in text
    assert "<key>StandardOutPath</key>\n    <string>/dev/null</string>" in text
    assert "<key>StandardErrorPath</key>\n    <string>/dev/null</string>" in text
    assert "campusnet-YYYY-MM-DD.log" in text  # 注明真实日志位置


# ---------- 审查 P3-90：两种 Windows 载体不并存 ----------


def test_task_install_cleans_old_windows_launcher(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "register_task", lambda host, port, password: (True, ""))
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off\r\n", encoding="utf-8")

    result = boot_mod.install(port=2268, mode="task", password="")

    assert result.installed and result.success
    assert not launcher.exists()
    assert "清理" in result.detail


def test_status_mentions_residual_windows_launcher(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off\r\n", encoding="utf-8")

    result = boot_mod.status()

    assert result.installed is True
    assert "计划任务" in result.detail
    assert "启动文件夹" in result.detail and "重复" in result.detail
    assert "None" not in boot_mod.activate(result)


def test_windows_auto_install_keeps_task_and_skips_launcher(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-8：已有「无需登录」计划任务时，auto 重装不能再写启动文件夹
    .cmd（否则自己制造重复载体），也不能提示「uninstall 再重装」（会把计划任务删掉）。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    # 审查 ops-platform-5：沿用前会核对已注册任务的启动参数；这里固定成本次参数。
    monkeypatch.setattr(
        boot_mod, "task_action_args", lambda: boot_mod.task_action(boot_mod.API_HOST, 2268)
    )

    result = boot_mod.install(port=2268)

    assert result.installed is True
    assert result.effective is True
    assert "计划任务" in result.detail
    assert "不再写启动文件夹" in result.detail
    assert "uninstall" not in result.detail
    assert not boot_mod._windows_launcher_path().exists()


def test_windows_auto_install_cleans_existing_launcher_when_task_exists(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-8：auto 重装遇到旧启动文件夹 .cmd 时顺手清掉，只留计划任务。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    monkeypatch.setattr(
        boot_mod, "task_action_args", lambda: boot_mod.task_action(boot_mod.API_HOST, 2268)
    )
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off\r\n", encoding="utf-8")

    result = boot_mod.install(port=2268)

    assert result.installed is True and result.effective is True
    assert "清理" in result.detail
    assert not launcher.exists()


def test_windows_auto_install_disabled_task_still_effective_via_launcher(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 ops-platform-6：沿用的计划任务被禁用时，启动文件夹 .cmd 已成功写入，
    effective 应为 True（与无计划任务分支同口径）——「开机即用」不成立但「登录后仍会
    拉起」是本机真实会生效的载体；审查 fix-regressions-4：此时必须保留/补写 .cmd。"""
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: False)
    monkeypatch.setattr(
        boot_mod, "task_action_args", lambda: boot_mod.task_action(boot_mod.API_HOST, 2268)
    )

    result = boot_mod.install(port=2268)

    assert result.installed is True
    assert result.effective is True
    assert "禁用" in result.detail
    launcher = boot_mod._windows_launcher_path()
    assert launcher.exists()
    assert "2268" in launcher.read_text(encoding="utf-8")
    assert "启动文件夹" in result.detail


# ---------- 审查 P3-92：公共 PowerShell 探测/环境 ----------


def test_powershell_exe_prefers_powershell_then_pwsh(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def which(name: str) -> str | None:
        seen.append(name)
        return "/usr/bin/pwsh" if name == "pwsh" else None

    monkeypatch.setattr(boot_mod.shutil, "which", which)
    assert boot_mod.powershell_exe() == "/usr/bin/pwsh"
    assert seen == ["powershell", "pwsh"]

    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)
    assert boot_mod.powershell_exe() is None


def test_is_powershell_command_recognises_full_paths() -> None:
    assert boot_mod.is_powershell_command("powershell") is True
    assert boot_mod.is_powershell_command("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe") is True
    assert boot_mod.is_powershell_command("/usr/local/bin/pwsh") is True
    assert boot_mod.is_powershell_command("reg.exe") is False
    assert boot_mod.is_powershell_command("netsh") is False


def test_powershell_env_adds_modules_dir() -> None:
    env = boot_mod.powershell_env({"PSModulePath": "C:\\bad\\path"})
    assert env["PSModulePath"].endswith(boot_mod.WINDOWS_PS_MODULES)
    assert env["PSModulePath"].startswith("C:\\bad\\path")


# ---------- 审查 ops-platform-1：-Password 是 [string]，不能传 SecureString ----------


def test_task_password_branch_passes_env_plaintext_not_secure_string(
    fake_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Register-ScheduledTask 的 -Password 参数是 [string]（TaskScheduler CDXML）。

    PowerShell 把 SecureString 绑到 [string] 参数上会调 ToString()，得到字面量
    "System.Security.SecureString"——任务计划程序存下的就是这串字，开机登录必失败。
    给了账户密码的分支必须把子进程环境变量里的明文直接交给 -Password。
    """
    _force(monkeypatch, "windows")
    monkeypatch.setenv("USERNAME", "tester")
    monkeypatch.setenv("USERDOMAIN", "TESTBOX")
    captured: dict[str, str] = {}

    def fake_run(script: str, env: dict[str, str] | None = None):
        captured["script"] = script
        captured["env"] = dict(env or {})
        return True, ""

    monkeypatch.setattr(boot_mod, "_run_powershell_script", fake_run)

    ok, _ = boot_mod.register_task("127.0.0.1", 2268, "pw")

    assert ok is True
    script = captured["script"]
    assert "-Password $env:CAMPUSNET_TASK_PASSWORD -Force | Out-Null;" in script
    assert "New-Object SecureString" not in script
    assert "$sec" not in script
    assert captured["env"].get("CAMPUSNET_TASK_PASSWORD") == "pw"
