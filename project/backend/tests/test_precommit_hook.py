"""提交前钩子（F5）：锁住「本地扫敏感串」这条防线。

钩子脚本只是薄封装，真正的规则在 utils/check_distribution.py（那边已有单测）。
这里锁两件事：钩子确实调用了分发扫描、且当前仓库扫描干净——避免有人把钩子
改成空跑，或随手把敏感文件混进仓库后钩子形同虚设。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
HOOK = ROOT / "utils" / "pre-commit"
SCANNER = ROOT / "utils" / "check_distribution.py"


def test_hook_invokes_distribution_scanner() -> None:
    text = HOOK.read_text(encoding="utf-8")
    assert "check_distribution.py" in text
    assert "--repo" in text
    # 钩子必须拦下命中（非零退出），而不是扫完就放行。
    assert "exit 1" in text
    # round5 ops-platform-4：候选必须真的可运行且是 Python 3.10+ 才收下。
    assert "sys.version_info" in text


def test_hook_actually_runs_clean() -> None:
    """钩子得真能跑通，不是文本里有那几行字就算数。

    上面那条只读脚本文本：把钩子换成一句 `echo` 也能过，而这正是「本地放过、
    CI 才炸」的入口。这里真跑一遍——先 `sh -n` 过语法，再在仓库里执行，
    退出码必须是 0（仓库本身扫描干净，见下一个用例）。
    """
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行钩子（Windows 上装了 Git Bash 才有）")

    syntax = subprocess.run(
        [sh, "-n", str(HOOK)], capture_output=True, text=True, timeout=30
    )
    assert syntax.returncode == 0, f"钩子语法错误：\n{syntax.stderr}"

    env = os.environ.copy()
    # 钩子里的 python 会往 stdout 打中文；不设这个，Windows 下可能直接编码报错。
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sh, str(HOOK)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0, (
        f"钩子在干净仓库上退出码 {proc.returncode}\n"
        f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-1500:]}"
    )


def test_hook_skips_unusable_python3_candidate(tmp_path: Path) -> None:
    """round5 ops-platform-4：只有 command -v 存在不够——占位 python3 一跑就退出 9009。

    Windows 上 WindowsApps 里的 Microsoft Store 占位 python3 也过得了 command -v，
    旧钩子会选它当扫描器，每次提交都误报「疑似敏感内容」；修复后候选必须真的跑得
    起来（Python 3.10+）才收下，否则继续试下一个候选。
    """
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行钩子（Windows 上装了 Git Bash 才有）")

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

    fake = tmp_path / "fakebin"
    fake.mkdir()
    # 模拟 Microsoft Store 占位 python3：command -v 找得到，一跑就退出非 0。
    fake_python3 = fake / "python3"
    fake_python3.write_text(
        "#!/bin/sh\n"
        'echo "Python was not found; run without arguments to install from the Microsoft Store" >&2\n'
        "exit 49\n",
        encoding="utf-8",
        newline="\n",
    )
    fake_python3.chmod(0o755)

    real = tmp_path / "realbin"
    real.mkdir()
    real_python = real / "python"
    real_python.write_text(
        '#!/bin/sh\nexec "{}" "$@"\n'.format(Path(sys.executable).as_posix()),
        encoding="utf-8",
        newline="\n",
    )
    real_python.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = os.pathsep.join([str(fake), str(real), env.get("PATH", "")])
    env["PYTHONIOENCODING"] = "utf-8"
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
    assert proc.returncode == 0, (
        f"占位 python3 排在 PATH 前面时钩子应跳过它并继续试 python，退出码 {proc.returncode}\n"
        f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-1500:]}"
    )
    assert "提交被拦截" not in proc.stderr


def test_repo_is_clean_under_distribution_scan() -> None:
    """当前仓库扫描必须干净：钩子才能在本地与 CI 上一致放行。"""
    proc = subprocess.run(
        [sys.executable, str(SCANNER), "--repo", str(ROOT)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, (
        f"check_distribution.py --repo 退出码 {proc.returncode}\n"
        f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-1500:]}"
    )
