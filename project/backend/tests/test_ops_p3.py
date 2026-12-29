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
    assert "PowerShell\\v1.0\\Modules" in seen["kwargs"]["env"]["PSModulePath"]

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
    assert "PSModulePath" in seen["kwargs"]["env"]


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


def test_install_ps1_skips_stderr_writing_candidate(tmp_path: Path) -> None:
    """审查 ops-platform-2：Windows PowerShell 5.1 下候选往 stderr 写且退出码非 0 时
    （Store 占位 python / 没装解释器的 py）不再抛 NativeCommandError 打断循环，
    而是跳过它继续探测 python3；全不行时走可读的中文 Die 提示。"""
    import os
    import shutil
    import subprocess

    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe or os.name != "nt":
        pytest.skip("需要 Windows PowerShell 才能执行 install.ps1 预演")
    root = Path(__file__).resolve().parents[3]
    script = root / "install.ps1"

    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "py.cmd").write_text(
        "@echo off\r\necho Python 3.9.7\r\nexit /b 0\r\n", encoding="ascii"
    )
    # 模拟 Store 占位的 python：往 stderr 写「Python was not found」并返回 9009
    (bindir / "python.cmd").write_text(
        "@echo off\r\necho Python was not found 1>&2\r\nexit /b 9009\r\n", encoding="ascii"
    )
    (bindir / "python3.cmd").write_text(
        "@echo off\r\necho Python 3.12.4\r\nexit /b 0\r\n", encoding="ascii"
    )
    bad = tmp_path / "bad"
    bad.mkdir()
    # 模拟没装解释器的 py 启动器：写 stderr、退出码 103
    (bad / "py.cmd").write_text(
        "@echo off\r\necho No Python installed 1>&2\r\nexit /b 103\r\n", encoding="ascii"
    )

    def ps_sq(value: Path | str) -> str:
        return str(value).replace("'", "''")

    out1 = tmp_path / "good.txt"
    out2 = tmp_path / "bad.txt"
    wrapper = tmp_path / "run_two.ps1"
    wrapper.write_text(
        "$ErrorActionPreference = 'Continue'\n"
        f"$env:PATH = '{ps_sq(bindir)}'\n"
        f"$out1 = & '{ps_sq(script)}' -DryRun -InstallDir '{ps_sq(tmp_path / 'inst1')}' *>&1 | Out-String\n"
        "$code1 = $LASTEXITCODE\n"
        f"[IO.File]::WriteAllText('{ps_sq(out1)}', $out1, [Text.Encoding]::UTF8)\n"
        f"$env:PATH = '{ps_sq(bad)}'\n"
        f"$out2 = & '{ps_sq(script)}' -DryRun -InstallDir '{ps_sq(tmp_path / 'inst2')}' *>&1 | Out-String\n"
        "$code2 = $LASTEXITCODE\n"
        f"[IO.File]::WriteAllText('{ps_sq(out2)}', $out2, [Text.Encoding]::UTF8)\n"
        "Write-Output ('CODES|' + $code1 + '|' + $code2)\n",
        encoding="utf-8-sig",
    )
    proc = subprocess.run(
        [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(wrapper)],
        capture_output=True,
        timeout=120,
    )
    assert proc.returncode == 0, (proc.stdout or b"") + (proc.stderr or b"")
    codes = [
        line.decode("utf-8", errors="replace").strip()
        for line in (proc.stdout or b"").splitlines()
    ]
    code_line = next(line for line in codes if line.startswith("CODES|"))
    rc1, rc2 = (int(part) for part in code_line.split("|")[1:3])
    text1 = out1.read_text(encoding="utf-8-sig", errors="replace")
    text2 = out2.read_text(encoding="utf-8-sig", errors="replace")

    # 跳过写 stderr 的 python，选到 python3；预演不报「完成」
    assert rc1 == 0, text1
    assert "[OK]  Python：Python 3.12.4" in text1
    assert "NativeCommandError" not in text1
    assert "以上步骤未实际执行" in text1
    assert "安装流程结束" not in text1
    # 全部候选都写 stderr 失败：走可读的中文 Die 提示，而不是原生 PowerShell 异常
    assert rc2 == 1, text2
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
