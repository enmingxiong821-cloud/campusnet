"""ops-platform 组 P3 回归：跨文件的小项（boot-acceptance 用法、安装脚本退出码/预演）。"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest


def test_failover_powershell_uses_bootstart_fallback_and_env(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-8：failover 不再写死 "powershell" 且补回 PSModulePath。"""
    from types import SimpleNamespace

    from campusnet import bootstart as boot_mod
    from campusnet import failover

    seen: dict = {}

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen["args"] = args
        seen["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout=b"[]", stderr=b"")

    monkeypatch.setattr(failover.subprocess, "run", fake_run)
    monkeypatch.setattr(
        boot_mod.shutil, "which", lambda name: "/usr/bin/pwsh" if name == "pwsh" else None
    )

    assert failover._powershell_json("Get-NetIPConfiguration") == []
    assert seen["args"][0] == "/usr/bin/pwsh"
    env = seen["kwargs"]["env"]
    ps_values = [v for k, v in env.items() if k.lower() == "psmodulepath"]
    assert len(ps_values) == 1 and "PowerShell\\v1.0\\Modules" in ps_values[0]

    # 没有 PowerShell 时返回 None，不去启动子进程
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: None)
    calls: list = []
    monkeypatch.setattr(failover.subprocess, "run", lambda *a, **k: calls.append(a))
    assert failover._powershell_json("x") is None
    assert calls == []

    # 非 PowerShell 命令（netsh / ip）不被塞 env
    monkeypatch.setattr(failover.subprocess, "run", fake_run)
    monkeypatch.setattr(boot_mod.shutil, "which", lambda name: "powershell")
    seen.clear()
    failover._run(["netsh", "interface", "show"])
    assert "env" not in seen["kwargs"]
    seen.clear()
    failover._run(["powershell", "-NoProfile", "-Command", "x"])
    assert any(k.lower() == "psmodulepath" for k in seen["kwargs"]["env"])


def test_boot_acceptance_usage_matches_argparse_flags() -> None:
    """审查 P3-88：头部用法不能再提不存在的 --wait，实际参数是 --timeout。"""
    script = Path(__file__).resolve().parents[3] / "utils" / "boot-acceptance.py"
    text = script.read_text(encoding="utf-8")
    docstring = ast.get_docstring(ast.parse(text)) or ""

    assert "--wait" not in docstring
    assert "parser.add_argument(\"--timeout\"" in text
    assert "python utils/boot-acceptance.py --timeout 180" in docstring


# ------- 审查 ops-platform-2 / ops-platform-12：install.ps1 候选探测与 -DryRun


def test_install_ps1_dryrun_does_not_claim_completion() -> None:
    """审查 ops-platform-12：-DryRun 预演没做任何改动，不能再打印「[完成]…已生成快捷方式」。"""
    root = Path(__file__).resolve().parents[3]
    text = (root / "install.ps1").read_text(encoding="utf-8-sig")
    section = text.split("# ---- 3.", 1)[1]
    dry_run_branch, sep, else_branch = section.partition("} else {")
    assert sep, "install.ps1 第 3 步应保持 if ($DryRun) { ... } else { ... } 结构"
    assert "以上步骤未实际执行" in dry_run_branch
    assert "安装流程结束" not in dry_run_branch
    assert "安装流程结束" in else_branch


def test_install_ps1_skips_stderr_writing_candidate(install_ps1_dryruns) -> None:  # noqa: ANN001
    """审查 ops-platform-2：Windows PowerShell 5.1 下候选往 stderr 写且退出码非 0 时
    （Store 占位 python / 没装解释器的 py）不再抛 NativeCommandError 打断循环，
    而是跳过它继续探测 python3；全不行时走可读的中文 Die 提示。

    真 PowerShell 预演与 ops-platform-7 用例共用 session 级 fixture
    install_ps1_dryruns：一次 powershell 进程跑完三组候选场景，不再各起一份
    几乎相同的 run_two.ps1（两例原来合计约 4.5 秒）。
    """
    runs = install_ps1_dryruns
    if runs is None:
        pytest.skip("需要 Windows PowerShell 才能执行 install.ps1 预演")
    # good：写 stderr 的 python（9009）被跳过，选到 python3；预演不报「完成」
    text1 = runs["outputs"]["good"]
    # broken：只有写 stderr 的 py（103），走可读的中文 Die 提示而非原生异常
    text2 = runs["outputs"]["broken"]
    assert runs["codes"]["good"] == 0, text1
    assert "[OK]  Python：Python 3.12.4" in text1
    assert "NativeCommandError" not in text1
    assert "以上步骤未实际执行" in text1
    assert "安装流程结束" not in text1
    # 全部候选都写 stderr 失败：走可读的中文 Die 提示，而不是原生 PowerShell 异常
    assert runs["codes"]["broken"] == 1, text2
    assert "没找到 Python 3.10+" in text2
    assert "NativeCommandError" not in text2


# ------- 审查 ops-platform-6：install.bat 保留 setup 的退出码


def test_install_bat_static_exit_code_wiring() -> None:
    """审查 ops-platform-6：setup 后先存 errorlevel，pause 之后原样返回。"""
    root = Path(__file__).resolve().parents[3]
    text = (root / "install.bat").read_bytes().decode("gbk", errors="replace")
    tail = text.split("utils\\run.py setup", 1)[1]
    assert 'set "RC=%ERRORLEVEL%"' in tail
    assert (
        tail.index('set "RC=%ERRORLEVEL%"')
        < tail.index("\r\npause\r\n")
        < tail.index("\r\nexit /b %RC%")
    )


def test_install_bat_stays_gbk_crlf_and_editorconfig_preserves_bytes() -> None:
    """dev-process-5：install.bat 必须是 GBK(cp936)+CRLF，不能是 UTF-8 或混入 LF。

    旧断言按 gbk(errors="replace") 解码后只查 ASCII 片段，把文件转成 UTF-8 时中文
    全乱码但断言照样通过，.editorconfig 的全局 charset=utf-8 还会主动把编辑器推向
    转 UTF-8（cmd.exe 按字节解析会吃掉换行、for/if 块错乱）。这里直接守原字节。
    """
    root = Path(__file__).resolve().parents[3]
    raw = (root / "install.bat").read_bytes()
    assert raw.count(b"\n") == raw.count(b"\r\n"), "install.bat 必须全为 CRLF，不能混入裸 LF"
    with pytest.raises(UnicodeDecodeError):
        raw.decode("utf-8")
    text = raw.decode("gbk")
    assert "没找到 Python 3.10 或更高版本" in text, "GBK 解码后应能读到完整中文提示"
    assert "\ufffd" not in text, "install.bat 不是合法 GBK 文本"
    # .editorconfig 必须为它单列字节保持例外，否则遵循 EditorConfig 的编辑器会按
    # 全局 charset=utf-8 打开/保存，把 GBK 中文改写成 UTF-8。
    editorconfig = (root / ".editorconfig").read_text(encoding="utf-8")
    assert "[install.bat]" in editorconfig
    install_block = editorconfig.split("[install.bat]", 1)[1].split("[", 1)[0]
    assert "charset = latin1" in install_block, "install.bat 在 .editorconfig 里要按原字节（latin1）保持"


def test_install_bat_returns_setup_exit_code(tmp_path: Path) -> None:
    """审查 ops-platform-6：pause 会把 errorlevel 重置为 0，旧脚本 setup 失败也以 0 结束。"""
    import os
    import shutil
    import subprocess
    import sys

    if os.name != "nt":
        pytest.skip("需要 cmd.exe 才能执行 install.bat")
    pydir = Path(sys.executable).parent
    if not (pydir / "python.exe").exists():
        pytest.skip("找不到 python.exe，无法构造候选解释器")
    root = Path(__file__).resolve().parents[3]
    work = tmp_path / "bat"
    (work / "utils").mkdir(parents=True)
    shutil.copyfile(root / "install.bat", work / "install.bat")
    env = dict(os.environ)
    # 只留 Python 目录和 System32：候选固定落到 python.exe，不依赖本机 py 启动器
    env["PATH"] = str(pydir) + os.pathsep + r"C:\Windows\System32"

    def run_bat(code: int) -> int:
        (work / "utils" / "run.py").write_text(
            f"import sys\nsys.exit({code})\n", encoding="utf-8"
        )
        proc = subprocess.run(
            ["cmd.exe", "/c", str(work / "install.bat")],
            cwd=str(work),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
        )
        return proc.returncode

    assert run_bat(5) == 5
    assert run_bat(0) == 0


# ------- 审查 ops-platform-7：utils/start.bat 的引号与退出码


def test_start_bat_static_quoting_and_exit_code() -> None:
    """审查 ops-platform-7：set 要加引号（路径含 & 不被拆成两条命令），
    失败分支 pause 后要把 serve 的退出码带出去（pause 会把 errorlevel 归零）。"""
    root = Path(__file__).resolve().parents[3]
    text = (root / "utils" / "start.bat").read_bytes().decode("ascii")
    assert 'set "PYTHONPATH=%CD%\\project\\backend"' in text
    assert "set PYTHONPATH=%CD%" not in text
    assert 'set "PYTHONIOENCODING=utf-8"' in text
    assert 'set "RC=%ERRORLEVEL%"' in text
    tail = text.split('set "RC=%ERRORLEVEL%"', 1)[1]
    assert "pause" in tail
    assert tail.index("pause") < tail.index("exit /b %RC%")
    # 末尾不能再被 endlocal 把退出码归零
    assert not tail.rstrip().endswith("endlocal")


def test_start_bat_keeps_ampersand_path_and_propagates_failure(tmp_path: Path) -> None:
    """审查 ops-platform-7：安装路径含 & 时仍能启动（PYTHONPATH 的引号保护），
    且 serve 失败时 start.bat 返回 serve 的退出码而不是 0。"""
    import os
    import shutil
    import subprocess
    import sys

    if os.name != "nt":
        pytest.skip("需要 cmd.exe 才能执行 start.bat")
    pydir = Path(sys.executable).parent
    if not (pydir / "python.exe").exists():
        pytest.skip("找不到 python.exe，无法构造候选解释器")
    root = Path(__file__).resolve().parents[3]
    work = tmp_path / "a&b" / "repo"
    (work / "utils").mkdir(parents=True)
    shutil.copyfile(root / "utils" / "start.bat", work / "utils" / "start.bat")
    pkg = work / "project" / "backend" / "campusnet"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    env = dict(os.environ)
    env["PATH"] = str(pydir) + os.pathsep + r"C:\Windows\System32"
    env.pop("PYTHONPATH", None)
    # 不让子进程写 .pyc：下面会两次覆盖写等长的 __main__.py，而 pyc 校验只比
    # 「mtime 整秒 + 文件大小」——同一秒内写完会继续加载旧字节码，CI 上第二次
    # 调用 run_bat(0) 仍跑出 5；本地环境开着 PYTHONDONTWRITEBYTECODE 不会暴露。
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    def run_bat(code: int) -> int:
        shutil.rmtree(pkg / "__pycache__", ignore_errors=True)
        (pkg / "__main__.py").write_text(
            f"import sys\nsys.exit({code})\n", encoding="utf-8"
        )
        proc = subprocess.run(
            ["cmd.exe", "/c", "utils\\start.bat"],
            cwd=str(work),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=60,
        )
        return proc.returncode

    assert run_bat(5) == 5
    assert run_bat(0) == 0


# ------- 审查 ops-platform-2：LaunchDaemon 的密钥文件与可写家目录


def test_launchdaemon_pins_key_file_inside_writable_home() -> None:
    """审查 ops-platform-2：plist 不设 CAMPUSNET_KEY_FILE、dscl 也不给可写家目录时，
    crypto 会落回进程内临时密钥，进程一重启账号密文就解不开。"""
    import plistlib

    root = Path(__file__).resolve().parents[3]
    plist_path = root / "packaging" / "com.campusnet.daemon.plist"
    raw = plist_path.read_bytes()
    data = plistlib.loads(raw)
    env = data["EnvironmentVariables"]
    assert env["CAMPUSNET_KEY_FILE"] == "/opt/campusnet/database/.campusnet_obf.key"
    # 密钥文件所在目录必须落在安装步骤 chown 归 campusnet 的 /opt/campusnet 里
    text = raw.decode("utf-8")
    assert "NFSHomeDirectory /opt/campusnet" in text
    assert "chown -R campusnet:campusnet /opt/campusnet" in text
    assert b"\r" not in raw


# ------- 审查 ops-platform-5：冻结版不能报「浏览器登录模式可用」


def test_install_browser_deps_frozen_never_claims_success(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-5：冻结版把 playwright 排除在包外（campusnet.spec），
    portal 又是进程内 import——设了 CAMPUSNET_PYTHON 也不能报「已安装…可用」，
    否则先白下几百 MB Chromium，浏览器登录仍报「未安装 playwright」。"""
    from campusnet import setup_flow

    calls: list = []
    monkeypatch.setattr(setup_flow.subprocess, "run", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(setup_flow.sys, "frozen", True, raising=False)
    monkeypatch.setenv("CAMPUSNET_PYTHON", r"C:\Py313\python.exe")

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert "冻结版" in message
    assert "浏览器登录模式可用" not in message
    assert "不支持浏览器登录" in message
    assert calls == []
