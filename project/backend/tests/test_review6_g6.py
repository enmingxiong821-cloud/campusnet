"""review6 G6_ops 回归：bootstart 环境/启动脚本/自动安装，updater 平台键，install 脚本。

覆盖发现：ops-platform-1 / ops-platform-2 / ops-platform-3 / ops-platform-4 /
ops-platform-5 / fix-regressions-4。
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from campusnet import bootstart as boot_mod
from campusnet import updater

REPO_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture()
def fake_home(tmp_path: Path, monkeypatch) -> Path:  # noqa: ANN001
    """把三平台的家目录类路径全部改到临时目录，避免触碰真实用户目录。"""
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


def _force_windows(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "windows")


# ------- ops-platform-1：PSModulePath 大小写无关匹配 -------


def test_child_env_appends_modules_to_uppercase_key_without_duplicate() -> None:
    base = {"PSMODULEPATH": r"C:\custom\modules", "PATH": r"C:\Windows"}
    env = boot_mod._child_env_with_modules(base)
    keys = [k for k in env if k.lower() == "psmodulepath"]
    assert keys == ["PSModulePath"]
    assert env["PSModulePath"].startswith(r"C:\custom\modules")
    assert env["PSModulePath"].endswith(boot_mod.WINDOWS_PS_MODULES)
    assert "PSMODULEPATH" not in env


def test_child_env_does_not_duplicate_when_modules_already_present() -> None:
    original = f"C:\\a;{boot_mod.WINDOWS_PS_MODULES}"
    env = boot_mod._child_env_with_modules({"PSModulePath": original})
    assert [k for k in env if k.lower() == "psmodulepath"] == ["PSModulePath"]
    assert env["PSModulePath"] == original


def test_child_env_creates_key_when_missing() -> None:
    env = boot_mod._child_env_with_modules({"PATH": "x"})
    assert env["PSModulePath"] == boot_mod.WINDOWS_PS_MODULES
    assert [k for k in env if k.lower() == "psmodulepath"] == ["PSModulePath"]


def test_child_env_collapses_mixed_case_duplicates() -> None:
    env = boot_mod._child_env_with_modules({"PSModulePath": r"C:\a", "PSMODULEPATH": r"C:\b"})
    keys = [k for k in env if k.lower() == "psmodulepath"]
    assert len(keys) == 1
    assert keys[0] == "PSModulePath"
    value = env[keys[0]]
    assert value.startswith(r"C:\a")
    assert r"C:\b" in value
    assert value.endswith(boot_mod.WINDOWS_PS_MODULES)


def test_child_env_real_environ_shape_has_single_key() -> None:
    """真实 Windows 的 dict(os.environ) 键全大写；结果里只能有一个 PSModulePath 键。"""
    base = dict(os.environ)
    for key in [k for k in base if k.lower() == "psmodulepath"]:
        del base[key]
    base["PSMODULEPATH"] = r"C:\custom\modules"
    env = boot_mod.powershell_env(base)
    keys = [k for k in env if k.lower() == "psmodulepath"]
    assert keys == ["PSModulePath"]
    assert env["PSModulePath"].startswith(r"C:\custom\modules")
    assert env["PSModulePath"].endswith(boot_mod.WINDOWS_PS_MODULES)


# ------- ops-platform-2：启动 .cmd 的 cd 行也要转义 % -------


def test_windows_launcher_escapes_percent_in_cd_line(monkeypatch, tmp_path) -> None:  # noqa: ANN001
    _force_windows(monkeypatch)
    root = tmp_path / "a b" / "100%TEMP%"
    monkeypatch.setattr(boot_mod, "ROOT", root)
    text = boot_mod.windows_launcher_text("127.0.0.1", 2268)
    expected_root = str(root).replace("%", "%%")
    assert f'cd /d "{expected_root}"' in text
    # 所有 % 都必须成对（批处理 %% 还原为 %），不能有落单的 %；含 cd 行在内
    assert "%" not in text.replace("%%", "")


# ------- ops-platform-3：platform_key 按真实架构区分 -------


def test_platform_key_is_arch_aware() -> None:
    assert updater.platform_key("darwin", "arm64") == "macos-arm64"
    assert updater.platform_key("darwin", "x86_64") == "macos-x64"
    assert updater.platform_key("darwin", "i386") == "macos-x64"
    assert updater.platform_key("linux", "x86_64") == "linux-x64"
    assert updater.platform_key("linux", "amd64") == "linux-x64"
    assert updater.platform_key("linux", "aarch64") == "linux-arm64"
    assert updater.platform_key("linux", "i686") == "linux-i686"
    assert updater.platform_key("win32", "AMD64") == "windows-x64"
    assert updater.platform_key("win32", "ARM64") == "windows-arm64"


def test_intel_mac_does_not_pick_arm_asset() -> None:
    assets = [
        {"name": "campusnet-1.0-macos-arm64"},
        {"name": "campusnet-1.0-windows-x64.exe"},
        {"name": "campusnet-1.0-linux-x64"},
        {"name": "campusnet-1.0-linux-arm64"},
    ]
    assert updater.pick_asset(assets, updater.platform_key("darwin", "x86_64")) is None
    assert updater.pick_asset(assets, updater.platform_key("linux", "i686")) is None
    assert updater.pick_asset(assets, updater.platform_key("win32", "ARM64")) is None
    picked = updater.pick_asset(assets, updater.platform_key("darwin", "arm64"))
    assert picked is not None and picked["name"].endswith("macos-arm64")


def test_asset_platform_key_knows_macos_x64_and_windows_arm64() -> None:
    assert updater.asset_platform_key("campusnet-1.0-macos-x64") == "macos-x64"
    assert updater.asset_platform_key("campusnet-1.0-windows-arm64.exe") == "windows-arm64"


# ------- ops-platform-4：安装脚本目录与 data_home 分开、非空目录可合并 -------


def test_install_scripts_separate_source_dir_from_data_home() -> None:
    ps1 = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8-sig")
    sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    assert "campusnet-src" in ps1 and "campusnet-src" in sh
    # 旧默认目录里已有源码安装（utils/run.py）时继续沿用，走升级分支
    assert "utils\\run.py" in ps1 and "$LegacyDir" in ps1
    assert "utils/run.py" in sh and "$LEGACY_DIR" in sh


def test_install_scripts_handle_non_empty_install_dir() -> None:
    ps1 = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8-sig")
    sh = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    assert "Merge-Tree" in ps1 and "Test-DirNonEmpty" in ps1
    assert "git clone --depth 1 --branch $Branch $Repo $TmpClone" in ps1
    assert "DIR_NONEMPTY" in sh
    assert 'ls -A "$INSTALL_DIR"' in sh
    assert 'git clone --depth 1 --branch "$BRANCH" "$REPO" "$TMP_CLONE/repo"' in sh


def test_install_sh_dry_run_uses_src_dir_when_data_dir_exists(tmp_path) -> None:  # noqa: ANN001
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行 install.sh 预演检查")
    script = tmp_path / "bin" / "install.sh"
    script.parent.mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "install.sh", script)
    home = tmp_path / "home"
    legacy = home / ".local" / "share" / "campusnet"
    (legacy / "database").mkdir(parents=True)
    (legacy / "database" / "campusnet.db").write_text("db", encoding="utf-8")
    env = dict(os.environ, HOME=str(home), PYTHONIOENCODING="utf-8")
    env.pop("XDG_DATA_HOME", None)
    env.pop("CAMPUSNET_INSTALL_DIR", None)
    proc = subprocess.run(
        [sh, str(script), "--dry-run"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert "检测到已有数据目录" in out
    assert "campusnet-src" in out

    # 非空安装目录（显式指向单文件版数据目录）：不直接 clone，走临时目录合并
    env["CAMPUSNET_INSTALL_DIR"] = legacy.as_posix()
    proc2 = subprocess.run(
        [sh, str(script), "--dry-run"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )
    assert proc2.returncode == 0, proc2.stderr
    assert "合并进" in proc2.stdout

    # 旧默认目录里已有源码安装（utils/run.py）：沿用旧目录走升级分支
    (legacy / "utils").mkdir()
    (legacy / "utils" / "run.py").write_text("print('x')\n", encoding="utf-8")
    env.pop("CAMPUSNET_INSTALL_DIR", None)
    proc3 = subprocess.run(
        [sh, str(script), "--dry-run"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )
    assert proc3.returncode == 0, proc3.stderr
    assert "走升级分支" in proc3.stdout


def test_install_ps1_dry_run_uses_src_dir_when_data_dir_exists(tmp_path) -> None:  # noqa: ANN001
    if os.name != "nt":
        pytest.skip("install.ps1 预演需要 Windows PowerShell")
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        pytest.skip("没有 PowerShell")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "python.cmd").write_text(
        "@echo off\r\necho Python 3.12.4\r\nexit /b 0\r\n", encoding="ascii"
    )
    localappdata = tmp_path / "LocalAppData"
    legacy = localappdata / "campusnet"
    (legacy / "database").mkdir(parents=True)
    (legacy / "database" / "campusnet.db").write_text("db", encoding="utf-8")
    wrapper = tmp_path / "run.ps1"
    out_file = tmp_path / "out.txt"
    script = REPO_ROOT / "install.ps1"
    wrapper.write_text(
        f"$env:PATH = '{bindir}'\n"
        f"$env:LOCALAPPDATA = '{localappdata}'\n"
        f"$out = & '{script}' -DryRun *>&1 | Out-String\n"
        f"[IO.File]::WriteAllText('{out_file}', $out, [Text.Encoding]::UTF8)\n",
        encoding="utf-8-sig",
    )
    proc = subprocess.run(
        [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(wrapper)],
        capture_output=True,
        timeout=120,
    )
    assert proc.returncode == 0, (proc.stdout or b"") + (proc.stderr or b"")
    text = out_file.read_text(encoding="utf-8-sig", errors="replace")
    assert "检测到已有数据目录" in text
    assert "campusnet-src" in text
    assert "目标安装目录" in text


# ------- ops-platform-5 / fix-regressions-4：计划任务参数核对与载体保留 -------


def test_task_action_xml_parse_and_escape() -> None:
    xml = (
        '<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
        '<Actions Context="Author"><Exec>'
        "<Command>C:\\Python\\pythonw.exe</Command>"
        "<Arguments>C:\\a b\\run.py serve --host 127.0.0.1 --port 2268 &amp;&amp; x</Arguments>"
        "</Exec></Actions></Task>"
    )
    assert boot_mod._task_action_from_xml(xml) == (
        "C:\\Python\\pythonw.exe",
        "C:\\a b\\run.py serve --host 127.0.0.1 --port 2268 && x",
    )
    assert boot_mod._task_action_from_xml("<Task/>") is None


def test_task_action_args_reads_schtasks_xml(monkeypatch) -> None:  # noqa: ANN001
    xml = (
        "<Task><Actions><Exec><Command>py.exe</Command>"
        "<Arguments>run.py --port 2268</Arguments></Exec></Actions></Task>"
    )
    calls: list[list[str]] = []

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN002, ANN003
        calls.append(list(args))
        return True, xml

    monkeypatch.setattr(boot_mod, "platform_name", lambda: "windows")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: "/usr/bin/schtasks")
    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)

    assert boot_mod.task_action_args() == ("py.exe", "run.py --port 2268")
    assert calls and calls[0][0] == "schtasks" and "/XML" in calls[0]


def test_auto_install_reregisters_task_when_args_differ(fake_home, monkeypatch) -> None:  # noqa: ANN001
    """ops-platform-5：改了端口重装，旧计划任务参数不一致时必须重注册而不是假装沿用。"""
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    old = ("C:\\old\\pythonw.exe", '"run.py" serve --host 127.0.0.1 --port 1111')
    monkeypatch.setattr(boot_mod, "task_action_args", lambda: old)
    registered: list[tuple[str, int, str]] = []

    def fake_register(host, port, password):  # noqa: ANN001
        registered.append((host, port, password))
        return True, ""

    monkeypatch.setattr(boot_mod, "register_task", fake_register)
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off\r\n", encoding="utf-8")

    result = boot_mod.install(host="127.0.0.1", port=2268)

    assert registered == [("127.0.0.1", 2268, "")]
    assert result.installed is True and result.success is True and result.effective is True
    assert "重新注册" in result.detail
    assert not launcher.exists()


def test_auto_install_mismatch_reports_failure_when_reregister_fails(
    fake_home, monkeypatch  # noqa: ANN001
) -> None:
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    old = ("C:\\old\\pythonw.exe", '"run.py" serve --host 127.0.0.1 --port 1111')
    monkeypatch.setattr(boot_mod, "task_action_args", lambda: old)
    monkeypatch.setattr(boot_mod, "register_task", lambda h, p, pw: (False, "拒绝访问"))
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off\r\n", encoding="utf-8")

    result = boot_mod.install(host="127.0.0.1", port=2268)

    assert result.success is False
    assert result.installed is False
    assert result.effective is False
    assert "不一致" in result.detail
    assert "拒绝访问" in result.detail
    assert "--mode task" in result.detail
    assert launcher.exists()  # 重注册失败时不动旧的登录载体


def test_auto_install_reuses_task_when_args_match(fake_home, monkeypatch) -> None:  # noqa: ANN001
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    expected = boot_mod.task_action("127.0.0.1", 2268)
    monkeypatch.setattr(boot_mod, "task_action_args", lambda: expected)

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise AssertionError("参数一致时不应重新注册")

    monkeypatch.setattr(boot_mod, "register_task", boom)

    result = boot_mod.install(host="127.0.0.1", port=2268)

    assert result.installed is True and result.effective is True and result.success is True
    assert "沿用" in result.detail
    assert "无法读取" not in result.detail


def test_auto_install_unreadable_task_args_keeps_legacy_reuse_and_warns(
    fake_home, monkeypatch  # noqa: ANN001
) -> None:
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    monkeypatch.setattr(boot_mod, "task_action_args", lambda: None)

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise AssertionError("读不到参数时不应贸然重新注册")

    monkeypatch.setattr(boot_mod, "register_task", boom)

    result = boot_mod.install(host="127.0.0.1", port=2268)

    assert result.installed is True and result.effective is True
    assert "沿用" in result.detail
    assert "无法读取" in result.detail


def test_auto_install_disabled_task_keeps_and_rewrites_launcher(
    fake_home, monkeypatch  # noqa: ANN001
) -> None:
    """fix-regressions-4：任务被禁用时旧启动文件夹 .cmd 是唯一可用载体，必须保留。"""
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: False)
    monkeypatch.setattr(
        boot_mod, "task_action_args", lambda: boot_mod.task_action("127.0.0.1", 2268)
    )
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off old\r\n", encoding="utf-8")

    result = boot_mod.install(host="127.0.0.1", port=2268)

    assert result.installed is True
    # 审查 ops-platform-6：启动文件夹脚本写入成功 → 登录后仍会拉起，effective=True
    assert result.effective is True
    assert "禁用" in result.detail
    assert "保留" in result.detail
    assert launcher.exists()
    assert "2268" in launcher.read_text(encoding="utf-8")


def test_auto_install_disabled_task_creates_launcher_when_missing(
    fake_home, monkeypatch  # noqa: ANN001
) -> None:
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: False)
    monkeypatch.setattr(
        boot_mod, "task_action_args", lambda: boot_mod.task_action("127.0.0.1", 2268)
    )

    result = boot_mod.install(host="127.0.0.1", port=2268)

    assert result.installed is True
    # 审查 ops-platform-6：启动文件夹脚本写入成功 → 登录后仍会拉起，effective=True
    assert result.effective is True
    assert "禁用" in result.detail
    assert "补写" in result.detail
    launcher = boot_mod._windows_launcher_path()
    assert launcher.exists()
    assert "2268" in launcher.read_text(encoding="utf-8")


def test_auto_install_unknown_task_state_keeps_launcher(
    fake_home, monkeypatch  # noqa: ANN001
) -> None:
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: None)
    monkeypatch.setattr(
        boot_mod, "task_action_args", lambda: boot_mod.task_action("127.0.0.1", 2268)
    )
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off old\r\n", encoding="utf-8")

    result = boot_mod.install(host="127.0.0.1", port=2268)

    assert result.installed is True
    # 审查 ops-platform-6：启动文件夹脚本写入成功 → 登录后仍会拉起，effective=True
    assert result.effective is True
    assert "无法确认" in result.detail
    assert launcher.exists()
    assert "2268" in launcher.read_text(encoding="utf-8")


def test_status_disabled_task_with_launcher_does_not_suggest_deleting_it(
    fake_home, monkeypatch  # noqa: ANN001
) -> None:
    _force_windows(monkeypatch)
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: False)
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off\r\n", encoding="utf-8")

    result = boot_mod.status()

    assert result.installed is True
    assert result.effective is False
    assert "建议删除" not in result.detail
    assert "登录后" in result.detail
