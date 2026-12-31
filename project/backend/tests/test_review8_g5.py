"""review8 G5_ops 修复回归：ops-platform-1 .. ops-platform-7。

覆盖：冻结版数据目录缺失时载体工作目录（1）、start.bat/start.sh 走 run.py 抗
路径分隔符（2）、install.ps1 不再无条件宣称快捷方式已生成（3）、boot-acceptance
只认「无需登录」载体（4）、pre-commit 候选补 py（5）、auto 模式禁用任务 + 启动
文件夹脚本生效时 effective=True（6）、verify 的 Linux XDG 回退与 status 对齐（7）。
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from campusnet import bootstart as boot_mod
from campusnet import shortcuts as shortcuts_mod

REPO_ROOT = Path(__file__).resolve().parents[3]
HOOK = REPO_ROOT / "utils" / "pre-commit"
SCANNER = REPO_ROOT / "utils" / "check_distribution.py"


def _force(monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", platform)


def _fake_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """把三平台的家目录类路径与系统级载体全指到临时目录。"""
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


# ============================================================ ops-platform-1：数据目录


def test_linux_install_creates_missing_data_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """冻结版新机上 data_home 还不存在：install 写单元前必须把它建出来，
    否则 WorkingDirectory 指向缺失目录，systemd 开机 CHDIR 失败。"""
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "linux")
    data_root = tmp_path / "data-home" / "campusnet"
    assert not data_root.exists()
    monkeypatch.setattr(boot_mod, "ROOT", data_root)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "is_wsl", lambda: False)
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: "/usr/bin/systemctl")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (True, ""))

    result = boot_mod.install(port=2268)

    assert result.installed is True and result.success is True
    assert data_root.is_dir()
    text = boot_mod._linux_unit_path().read_text(encoding="utf-8")
    assert f"WorkingDirectory={data_root}" in text


def test_darwin_install_creates_missing_data_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "darwin")
    data_root = tmp_path / "Application Support" / "campusnet"
    assert not data_root.exists()
    monkeypatch.setattr(boot_mod, "ROOT", data_root)
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))

    result = boot_mod.install(port=2268)

    assert result.installed is True and result.success is True
    assert data_root.is_dir()
    text = boot_mod._macos_plist_path().read_text(encoding="utf-8")
    assert "<key>WorkingDirectory</key>" in text
    assert f"<string>{data_root}</string>" in text


def test_install_fails_cleanly_when_data_root_cannot_be_created(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """数据目录建不出来（父路径是文件）时必须 success=False，不能写一个必定
    起不来的载体。用「父路径是文件」制造 OSError，跨平台不依赖权限/文件锁。"""
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "linux")
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setattr(boot_mod, "ROOT", blocker / "data")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod.shutil, "which", lambda _name: None)

    result = boot_mod.install(port=2268)

    assert result.installed is False
    assert result.success is False
    assert "无法创建数据目录" in result.detail
    assert not boot_mod._linux_desktop_path().exists()


def test_create_posix_ensures_root_dir_for_desktop_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """shortcuts.create_posix 的 .desktop 写了 Path={ROOT}，同样要先建目录。"""
    data_root = tmp_path / "data-root"
    monkeypatch.setattr(shortcuts_mod, "ROOT", data_root)

    ok, message = shortcuts_mod.create_posix(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path / "desk", darwin=False
    )

    assert ok is True, message
    assert data_root.is_dir()
    entry = tmp_path / "desk" / f"{shortcuts_mod.DEFAULT_SHORTCUTS[0].name}.desktop"
    assert f"Path={data_root}" in entry.read_text(encoding="utf-8")


def test_create_posix_reports_uncreatable_root_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setattr(shortcuts_mod, "ROOT", blocker / "data")

    ok, message = shortcuts_mod.create_posix(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path / "desk", darwin=False
    )

    assert ok is False
    assert "无法创建工作目录" in message
    assert not list((tmp_path / "desk").glob("*.desktop"))


# ============================================================ ops-platform-2：start 脚本


def test_start_scripts_call_run_py_not_pythonpath() -> None:
    """start.bat / start.sh 必须走 utils/run.py（自带 sys.path），不再依赖
    PYTHONPATH 的目录拼接；start.bat 仍须 ASCII + CRLF。"""
    bat = (REPO_ROOT / "utils" / "start.bat").read_bytes()
    assert all(byte < 128 for byte in bat)
    assert bat.count(b"\n") == bat.count(b"\r\n")
    assert "utils\\run.py serve" in bat.decode("ascii")

    sh_text = (REPO_ROOT / "utils" / "start.sh").read_text(encoding="utf-8")
    assert "utils/run.py serve" in sh_text
    assert "export PYTHONPATH" not in sh_text


def _write_fake_campusnet(work: Path, mark: Path) -> None:
    """在复制的仓库里造一个最小 campusnet 包：cli.main 记录参数并返回可控退出码。"""
    pkg = work / "project" / "backend" / "campusnet"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "cli.py").write_text(
        "import os, sys\n"
        "\n"
        "def main(*_args, **_kwargs):\n"
        "    path = os.environ.get('CAMPUSNET_FAKE_MARK')\n"
        "    if path:\n"
        "        with open(path, 'a', encoding='utf-8') as fh:\n"
        "            fh.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "    return int(os.environ.get('CAMPUSNET_FAKE_RC', '0'))\n",
        encoding="utf-8",
    )
    (pkg / "__main__.py").write_text(
        "import os, sys\n"
        "path = os.environ.get('CAMPUSNET_FAKE_MARK')\n"
        "if path:\n"
        "    with open(path, 'a', encoding='utf-8') as fh:\n"
        "        fh.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "raise SystemExit(int(os.environ.get('CAMPUSNET_FAKE_RC', '0')))\n",
        encoding="utf-8",
    )


@pytest.mark.skipif(os.name != "nt", reason="需要 cmd.exe 才能执行 start.bat")
def test_start_bat_runs_from_directory_with_semicolon(tmp_path: Path) -> None:
    """目录名含 ';'（Windows 的路径分隔符）时 PYTHONPATH 会被拆散，
    走 run.py 后仍能启动并把退出码带回来。"""
    pydir = Path(sys.executable).parent
    if not (pydir / "python.exe").exists():
        pytest.skip("找不到 python.exe，无法构造候选解释器")
    work = tmp_path / "a;b" / "repo"
    (work / "utils").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "utils" / "start.bat", work / "utils" / "start.bat")
    shutil.copyfile(REPO_ROOT / "utils" / "run.py", work / "utils" / "run.py")
    mark = tmp_path / "mark.txt"
    _write_fake_campusnet(work, mark)
    env = dict(os.environ)
    env["PATH"] = str(pydir) + os.pathsep + r"C:\Windows\System32"
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["CAMPUSNET_FAKE_MARK"] = str(mark)
    env["CAMPUSNET_FAKE_RC"] = "0"

    def run() -> subprocess.CompletedProcess:
        return subprocess.run(
            ["cmd.exe", "/c", "utils\\start.bat"],
            cwd=str(work),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=120,
        )

    proc = run()
    assert proc.returncode == 0, (proc.stdout + proc.stderr).decode("utf-8", "replace")
    assert "serve" in mark.read_text(encoding="utf-8")

    env["CAMPUSNET_FAKE_RC"] = "7"
    proc = run()
    assert proc.returncode == 7, (proc.stdout + proc.stderr).decode("utf-8", "replace")


@pytest.mark.skipif(os.name != "nt", reason="需要 cmd.exe 才能执行 start.bat")
def test_start_bat_legacy_copy_without_runpy_survives_semicolon(tmp_path: Path) -> None:
    """没有 utils/run.py 的旧拷贝走进退分支：cd 进 project\\backend 后用
    `-m campusnet` 从当前目录导入，不再依赖会被 ';' 拆散的 PYTHONPATH。"""
    pydir = Path(sys.executable).parent
    if not (pydir / "python.exe").exists():
        pytest.skip("找不到 python.exe，无法构造候选解释器")
    work = tmp_path / "x;y" / "repo"
    (work / "utils").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "utils" / "start.bat", work / "utils" / "start.bat")
    mark = tmp_path / "mark.txt"
    _write_fake_campusnet(work, mark)
    env = dict(os.environ)
    env["PATH"] = str(pydir) + os.pathsep + r"C:\Windows\System32"
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["CAMPUSNET_FAKE_MARK"] = str(mark)
    env["CAMPUSNET_FAKE_RC"] = "0"

    proc = subprocess.run(
        ["cmd.exe", "/c", "utils\\start.bat"],
        cwd=str(work),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=120,
    )
    assert proc.returncode == 0, (proc.stdout + proc.stderr).decode("utf-8", "replace")
    assert "serve" in mark.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="POSIX 上用 sh 实跑 start.sh")
def test_start_sh_runs_from_directory_with_colon(tmp_path: Path) -> None:
    """目录名含 ':'（POSIX 的路径分隔符）时旧 PYTHONPATH 注入会拆散，
    走 run.py 后仍能启动。"""
    sh = shutil.which("sh") or shutil.which("bash")
    if sh is None:
        pytest.skip("没有 sh，无法执行 start.sh")
    work = tmp_path / "a:b" / "repo"
    (work / "utils").mkdir(parents=True)
    shutil.copyfile(REPO_ROOT / "utils" / "start.sh", work / "utils" / "start.sh")
    shutil.copyfile(REPO_ROOT / "utils" / "run.py", work / "utils" / "run.py")
    mark = tmp_path / "mark.txt"
    _write_fake_campusnet(work, mark)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    wrapper = bindir / "python3"
    wrapper.write_text(
        '#!/bin/sh\nexec "{}" "$@"\n'.format(Path(sys.executable).as_posix()),
        encoding="utf-8",
        newline="\n",
    )
    wrapper.chmod(0o755)
    env = dict(os.environ)
    env["PATH"] = os.pathsep.join([str(bindir), env.get("PATH", "")])
    env.pop("PYTHONPATH", None)
    env["CAMPUSNET_FAKE_MARK"] = str(mark)
    env["CAMPUSNET_FAKE_RC"] = "0"

    proc = subprocess.run(
        [sh, "utils/start.sh"],
        cwd=str(work),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=120,
    )
    assert proc.returncode == 0, (proc.stdout + proc.stderr).decode("utf-8", "replace")
    assert "serve" in mark.read_text(encoding="utf-8")


# ============================================================ ops-platform-3：install.ps1


def test_install_ps1_no_longer_unconditionally_claims_shortcut() -> None:
    """setup 对快捷方式失败只记非阻塞提示且退出码 0；install.ps1 不能再无条件
    宣称「桌面已生成」，应把结果指向第 2 步输出。"""
    text = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8-sig")
    section = text.split("# ---- 3.", 1)[1]
    dry_run_branch, sep, else_branch = section.partition("} else {")
    assert sep, "install.ps1 第 3 步应保持 if ($DryRun) { ... } else { ... } 结构"
    assert "桌面已生成" not in else_branch
    assert "快捷方式是否已生成" in else_branch
    assert "第 2 步" in else_branch
    # 既有约定不变：预演分支不报完成，真实分支仍报「安装流程结束」
    assert "安装流程结束" in else_branch
    assert "安装流程结束" not in dry_run_branch


def test_setup_shortcut_failure_keeps_exit_zero_and_prints_warning(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """setup 快捷方式失败是「非阻塞提示」：report.ok 仍 True、退出码 0——
    所以 install.ps1 不能拿退出码当快捷方式已生成的证据（文案改中性已由上一例守住）。"""
    from campusnet import cli as cli_mod
    from campusnet import doctor as doctor_mod
    from campusnet import setup_flow

    monkeypatch.setattr(
        setup_flow.shortcuts_mod,
        "create",
        lambda *a, **k: (False, "找不到 powershell，无法创建 Windows 快捷方式"),
    )
    monkeypatch.setattr(
        setup_flow.doctor_mod,
        "run",
        lambda **k: [doctor_mod.Check("运行环境", doctor_mod.OK, "ok")],
    )
    monkeypatch.setattr(setup_flow, "browser_ready", lambda: True)

    report = setup_flow.run_setup()
    assert report.ok is True
    assert "找不到 powershell" in report.render()

    code = cli_mod.main(["setup"])
    out = capsys.readouterr().out
    assert code == 0
    assert "找不到 powershell" in out


# ============================================================ ops-platform-4：boot-acceptance


def _load_boot_acceptance():
    path = REPO_ROOT / "utils" / "boot-acceptance.py"
    name = "campusnet_boot_acceptance_g5"
    cached = sys.modules.get(name)
    if cached is not None:
        return cached
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def test_check_boot_entry_rejects_login_only_carrier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """只装了启动文件夹/XDG/LaunchAgent 这类「登录后」载体时，验收必须判 FAIL
    并给出改用「无需登录」载体的指引，不能给假绿。"""
    mod = _load_boot_acceptance()
    login_detail = (
        "已注册开机自启动（启动文件夹，登录后才会拉起；要「有电就连接、无需登录」，"
        "用 bootstart install --mode task 注册计划任务）"
    )
    st = boot_mod.BootStatus(
        True, True, Path("/tmp/campusnet-autostart.cmd"), login_detail, True, effective=True
    )
    monkeypatch.setattr(mod.bootstart_mod, "status", lambda: st)

    ok, detail = mod.check_boot_entry()

    assert ok is False
    assert "登录后" in detail and "无需登录" in detail
    assert mod.bootstart_mod.unattended_hint() in detail


def test_check_boot_entry_accepts_no_login_carriers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mod = _load_boot_acceptance()
    task = boot_mod.BootStatus(
        True,
        True,
        None,
        "已注册计划任务「campusnet」（开机触发，无需登录）",
        True,
        effective=True,
        no_login=True,
    )
    monkeypatch.setattr(mod.bootstart_mod, "status", lambda: task)
    ok, _detail = mod.check_boot_entry()
    assert ok is True

    system = boot_mod.BootStatus(
        True,
        True,
        Path("/etc/systemd/system/campusnet.service"),
        "已启用系统级 systemd 单元（开机即运行，无需登录）",
        True,
        effective=True,
        no_login=True,
    )
    monkeypatch.setattr(mod.bootstart_mod, "status", lambda: system)
    ok, _detail = mod.check_boot_entry()
    assert ok is True


def test_status_marks_windows_carriers_no_login(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "windows")
    launcher = boot_mod._windows_launcher_path()
    launcher.parent.mkdir(parents=True, exist_ok=True)
    launcher.write_text("@echo off\r\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod, "task_registered", lambda: False)

    st = boot_mod.status()
    assert st.installed is True and st.effective is True
    assert st.no_login is False

    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: True)
    st = boot_mod.status()
    assert st.installed is True and st.effective is True
    assert st.no_login is True


def test_status_marks_linux_and_darwin_carriers_no_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "linux")
    system = boot_mod._linux_system_unit_path()
    system.parent.mkdir(parents=True, exist_ok=True)
    system.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        boot_mod,
        "_run_quiet",
        lambda args, **kwargs: (True, "enabled" if "is-enabled" in args else "active"),
    )
    st = boot_mod.status()
    assert st.installed is True and st.effective is True and st.no_login is True

    # 只有启用的用户级单元：登录后才会拉起，不是「无需登录」载体
    system.unlink()
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (True, "enabled"))
    st = boot_mod.status()
    assert st.installed is True and st.effective is True and st.no_login is False

    _force(monkeypatch, "darwin")
    agent = boot_mod._macos_plist_path()
    agent.parent.mkdir(parents=True, exist_ok=True)
    agent.write_text("<plist/>", encoding="utf-8")
    st = boot_mod.status()
    assert st.installed is True and st.no_login is False

    daemon = boot_mod._macos_daemon_plist_path()
    daemon.parent.mkdir(parents=True, exist_ok=True)
    daemon.write_text("<plist/>", encoding="utf-8")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (True, "running"))
    st = boot_mod.status()
    assert st.installed is True and st.effective is True and st.no_login is True


# ============================================================ ops-platform-5：pre-commit py


def _write_shim(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def _precommit_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(SCANNER, repo / "utils" / "check_distribution.py")
    shutil.copy2(HOOK, repo / "utils" / "pre-commit")
    (repo / "README.md").write_text("干净的说明\n", encoding="utf-8")
    for args in (["init", "-q"], ["add", "README.md"]):
        init = subprocess.run(
            ["git", *args], cwd=repo, capture_output=True, text=True, timeout=30
        )
        assert init.returncode == 0, init.stderr
    return repo


def _py_only_env(tmp_path: Path, py_body: str) -> dict[str, str]:
    broken = tmp_path / "broken"
    broken.mkdir(exist_ok=True)
    for name in ("python3", "python"):
        _write_shim(
            broken / name,
            '#!/bin/sh\necho "Python was not found; install from the Microsoft Store" >&2\nexit 127\n',
        )
    pybin = tmp_path / "pybin"
    pybin.mkdir(exist_ok=True)
    _write_shim(pybin / "py", py_body)
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join([str(broken), str(pybin), env.get("PATH", "")])
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def test_precommit_hook_uses_py_launcher_when_python3_and_python_absent(
    tmp_path: Path,
) -> None:
    """Windows 只装 py 启动器（没勾 Add to PATH）时，候选补 py 后钩子仍能扫描并拦下
    暂存区的敏感内容，而不是静默跳过。"""
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行钩子（Windows 上装了 Git Bash 才有）")
    repo = _precommit_repo(tmp_path)
    env = _py_only_env(
        tmp_path,
        '#!/bin/sh\nexec "{}" "$@"\n'.format(Path(sys.executable).as_posix()),
    )

    proc = subprocess.run(
        [sh, "utils/pre-commit"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert "跳过敏感内容扫描" not in proc.stderr

    leak_rel = "project/backend/campusnet/leak.py"
    leak = repo / leak_rel
    leak.parent.mkdir(parents=True)
    leak.write_text("phone=13800000000\n", encoding="utf-8")
    staged = subprocess.run(
        ["git", "add", leak_rel], cwd=repo, capture_output=True, text=True, timeout=30
    )
    assert staged.returncode == 0, staged.stderr
    proc = subprocess.run(
        [sh, "utils/pre-commit"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode != 0, "py 候选必须让钩子真正跑起扫描并拦下暂存区敏感内容"
    assert "提交被拦截" in proc.stderr


def test_precommit_reports_py_in_candidate_message(tmp_path: Path) -> None:
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行钩子")
    repo = _precommit_repo(tmp_path)
    env = _py_only_env(tmp_path, "#!/bin/sh\nexit 1\n")

    proc = subprocess.run(
        [sh, "utils/pre-commit"],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0
    assert "python3 / python / py" in proc.stderr


# ============================================================ ops-platform-6：auto 模式 effective


@pytest.mark.parametrize("state", [False, None])
def test_windows_auto_install_with_launcher_is_effective(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: bool | None
) -> None:
    """计划任务被禁用/状态未知，但启动文件夹脚本写成功：登录后仍会拉起，
    effective 应为 True（与无任务分支一致），activate 不能再报「不会生效」。"""
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "windows")
    monkeypatch.setattr(boot_mod, "verify_launch", lambda: (True, ""))
    monkeypatch.setattr(boot_mod, "task_registered", lambda: True)
    monkeypatch.setattr(boot_mod, "task_enabled", lambda: state)
    monkeypatch.setattr(
        boot_mod, "task_action_args", lambda: boot_mod.task_action(boot_mod.API_HOST, 2268)
    )

    result = boot_mod.install(port=2268)

    assert result.installed is True and result.success is True
    assert result.effective is True
    assert "登录后仍会拉起" in result.detail
    assert boot_mod._windows_launcher_path().exists()
    assert "不会生效" not in boot_mod.activate(result)


# ============================================================ ops-platform-7：verify XDG 回退


def test_verify_linux_recognises_xdg_when_system_unit_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """系统级单元存在但 disabled、无用户级 unit、XDG autostart 在：status 报
    XDG 已注册生效，verify 也必须报 XDG（登录后）而不是劝人启用系统单元。"""
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "linux")
    system = boot_mod._linux_system_unit_path()
    system.parent.mkdir(parents=True, exist_ok=True)
    system.write_text("[Unit]\n", encoding="utf-8")
    desktop = boot_mod._linux_desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        if "is-enabled" in args:
            return False, "disabled"
        if "is-active" in args:
            return False, "inactive"
        return False, ""

    monkeypatch.setattr(boot_mod, "_run_quiet", fake_run)

    st = boot_mod.status()
    assert st.installed is True and st.effective is True
    assert st.path == desktop
    assert "XDG" in st.detail

    ok, detail = boot_mod.verify()
    assert ok is False
    assert "XDG" in detail and "登录后" in detail
    assert "systemctl enable" not in detail


def test_verify_linux_recognises_xdg_when_user_unit_not_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_home(tmp_path, monkeypatch)
    _force(monkeypatch, "linux")
    unit = boot_mod._linux_unit_path()
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("[Unit]\n", encoding="utf-8")
    desktop = boot_mod._linux_desktop_path()
    desktop.parent.mkdir(parents=True, exist_ok=True)
    desktop.write_text("[Desktop Entry]\n", encoding="utf-8")
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(boot_mod, "_run_quiet", lambda args, **kwargs: (False, "disabled"))

    st = boot_mod.status()
    assert st.installed is True and st.path == desktop

    ok, detail = boot_mod.verify()
    assert ok is False
    assert "XDG" in detail and "登录后" in detail
    assert "未启用" not in detail
