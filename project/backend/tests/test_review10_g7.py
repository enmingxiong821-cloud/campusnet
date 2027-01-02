"""review10 G7_ops 回归：部署入口的 Python 3.10+ 探测（ops-platform-2）与
pre-commit scan 钩子在索引干净时的全仓扫描（dev-process-1）。
"""

from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
START_SH = ROOT / "utils" / "start.sh"
HOOK = ROOT / "utils" / "pre-commit"
SCANNER = ROOT / "utils" / "check_distribution.py"
SERVICE = ROOT / "packaging" / "campusnet.service"
PLIST = ROOT / "packaging" / "com.campusnet.daemon.plist"


def _sh() -> str:
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh（Windows 上装了 Git Bash 才有）")
    return sh


def _bash() -> str:
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("没有 bash，无法执行 start.sh")
    return bash


def _python_env(tmp_path: Path, tag: str) -> dict[str, str]:
    """PATH 前面放一个 python3 包装，确保钩子探测到 >=3.10 的当前解释器。"""
    bindir = tmp_path / f"bin_{tag}"
    bindir.mkdir()
    wrapper = bindir / "python3"
    wrapper.write_text(
        '#!/bin/sh\nexec "{}" "$@"\n'.format(Path(sys.executable).as_posix()),
        encoding="utf-8",
        newline="\n",
    )
    wrapper.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = os.pathsep.join([str(bindir), env.get("PATH", "")])
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _git(repo: Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "git",
            "-c", "user.name=test",
            "-c", "user.email=test@example.com",
            "-c", "commit.gpgsign=false",
            "-c", "core.autocrlf=false",
            *args,
        ],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )


# ── ops-platform-2：部署入口的 3.10+ 探测 ────────────────────────────────


def test_start_sh_probes_python_version() -> None:
    """start.sh 不得再裸 exec python3，要像 install.sh 那样逐个候选校验 >=3.10。"""
    text = START_SH.read_text(encoding="utf-8")
    assert "exec python3 " not in text
    assert "for candidate in python3 python py" in text
    assert "sys.version_info >= (3,10)" in text
    assert "3.10" in text


def test_start_sh_rejects_low_version_interpreters(tmp_path: Path) -> None:
    """候选全是 3.9 时必须给出 3.10+ 提示并 exit 1，不能 exec 到 run.py。"""
    bash = _bash()
    repo = tmp_path / "repo"
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(START_SH, repo / "utils" / "start.sh")
    marker = tmp_path / "executed.txt"
    (repo / "utils" / "run.py").write_text(
        f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n",
        encoding="utf-8",
    )

    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    for name in ("python3", "python", "py"):
        wrapper = fakebin / name
        wrapper.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "--version" ]; then echo "Python 3.9.6"; exit 0; fi\n'
            "exit 1\n",
            encoding="utf-8",
            newline="\n",
        )
        wrapper.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = os.pathsep.join([str(fakebin), env.get("PATH", "")])
    proc = subprocess.run(
        [bash, "utils/start.sh"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )
    assert proc.returncode == 1, (
        f"全候选低于 3.10 应 exit 1，实际 {proc.returncode}\n"
        f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    )
    assert "3.10" in proc.stderr
    assert not marker.exists(), "低于 3.10 时不得继续 exec utils/run.py"


def test_service_has_python_version_gate_and_install_step() -> None:
    text = SERVICE.read_text(encoding="utf-8")
    assert "ExecStartPre=/usr/bin/python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'" in text
    assert "python3 -c 'import sys;print(sys.version_info[:2])'" in text
    assert ">= (3, 10)" in text or ">=3.10" in text or "3.10+" in text


def test_plist_is_valid_and_mentions_version_requirement() -> None:
    raw = PLIST.read_bytes()
    parsed = plistlib.loads(raw)
    args = parsed["ProgramArguments"]
    assert args[0].startswith("/"), "解释器必须是绝对路径（launchd 不做 PATH 查找）"
    assert args[1] == "/opt/campusnet/utils/run.py"
    text = raw.decode("utf-8")
    assert "3.10" in text
    assert "sys.version_info" in text
    assert "command -v python3" in text


# ── dev-process-1：scan 钩子在索引干净时扫全仓 ─────────────────────────────


def test_scan_blocks_committed_sensitive_file_when_index_clean(tmp_path: Path) -> None:
    """索引干净（pre-commit run --all-files 场景）时 scan 必须扫全仓并拦下历史敏感文件。"""
    sh = _sh()
    repo = tmp_path / "repo"
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(SCANNER, repo / "utils" / "check_distribution.py")
    shutil.copy2(HOOK, repo / "utils" / "pre-commit")
    (repo / "utils" / "pre-commit").chmod(0o755)
    (repo / "README.md").write_text("干净的说明\n", encoding="utf-8")
    (repo / "config.json").write_text('{"note": "not secret"}\n', encoding="utf-8")
    env = _python_env(tmp_path, "scan")

    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "base"]):
        step = _git(repo, env, *args)
        assert step.returncode == 0, step.stderr
    # 索引保持干净：没有任何暂存改动
    assert _git(repo, env, "diff", "--cached", "--quiet").returncode == 0

    proc = subprocess.run(
        [sh, "utils/pre-commit", "scan"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode != 0, (
        f"索引干净但仓库已提交 config.json，scan 必须 rc!=0（不能只扫 0 个文件），"
        f"退出码 {proc.returncode}\nstdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-500:]}"
    )
    assert "敏感文件名" in proc.stdout, proc.stdout


def test_scan_still_checks_staged_content_when_index_dirty(tmp_path: Path) -> None:
    """正常提交路径不变：有暂存改动时 scan 读 index，放过工作区已改干净的情况。"""
    sh = _sh()
    repo = tmp_path / "repo"
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(SCANNER, repo / "utils" / "check_distribution.py")
    shutil.copy2(HOOK, repo / "utils" / "pre-commit")
    (repo / "utils" / "pre-commit").chmod(0o755)
    (repo / "README.md").write_text("干净的说明\n", encoding="utf-8")
    env = _python_env(tmp_path, "staged")

    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "base"]):
        step = _git(repo, env, *args)
        assert step.returncode == 0, step.stderr
    leak_rel = "project/backend/campusnet/leak.py"
    leak = repo / leak_rel
    leak.parent.mkdir(parents=True)
    leak.write_text("phone=13800000000\n", encoding="utf-8")
    assert _git(repo, env, "add", leak_rel).returncode == 0
    leak.write_text("clean text\n", encoding="utf-8")

    proc = subprocess.run(
        [sh, "utils/pre-commit", "scan"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode != 0, (
        f"index 含手机号时 scan 必须拦下，退出码 {proc.returncode}\n"
        f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-500:]}"
    )
    assert "疑似手机号" in proc.stdout, proc.stdout


def test_scan_allows_clean_when_index_clean(tmp_path: Path) -> None:
    """干净仓库上 scan 必须放行（rc=0），避免修复后变成永远拦截。"""
    sh = _sh()
    repo = tmp_path / "repo"
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(SCANNER, repo / "utils" / "check_distribution.py")
    shutil.copy2(HOOK, repo / "utils" / "pre-commit")
    (repo / "utils" / "pre-commit").chmod(0o755)
    (repo / "README.md").write_text("干净的说明\n", encoding="utf-8")
    env = _python_env(tmp_path, "clean")

    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "base"]):
        step = _git(repo, env, *args)
        assert step.returncode == 0, step.stderr

    proc = subprocess.run(
        [sh, "utils/pre-commit", "scan"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0, (
        f"干净仓库 scan 应 rc=0，实际 {proc.returncode}\n"
        f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-500:]}"
    )
