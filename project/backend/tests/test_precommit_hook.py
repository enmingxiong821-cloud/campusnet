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


def test_hook_actually_runs_clean(tmp_path: Path) -> None:
    """钩子得真能跑通，不是文本里有那几行字就算数。

    上面那条只读脚本文本：把钩子换成一句 `echo` 也能过，而这正是「本地放过、
    CI 才炸」的入口。这里在 tmp_path 的临时 git 仓库里真跑一遍——先 `sh -n`
    过语法，再执行钩子，退出码必须是 0。

    tests-quality-3：不碰开发者真实仓库的索引。旧版在 cwd=ROOT 直接跑钩子，
    暂存区里但凡有尾随空格/冲突标记或红线路径文件（与本次改动无关），钩子就会
    走 staged 分支 exit 1，让本用例假红；真实仓库的干净度由
    test_repo_is_clean_under_distribution_scan 负责。
    """
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行钩子（Windows 上装了 Git Bash 才有）")

    syntax = subprocess.run(
        [sh, "-n", str(HOOK)], capture_output=True, text=True, timeout=30
    )
    assert syntax.returncode == 0, f"钩子语法错误：\n{syntax.stderr}"

    repo = tmp_path / "repo"
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(SCANNER, repo / "utils" / "check_distribution.py")
    shutil.copy2(HOOK, repo / "utils" / "pre-commit")
    (repo / "README.md").write_text("干净的说明\n", encoding="utf-8")

    # 保证钩子探测解释器时一定能找到可用的 python3（Linux CI 可能只有 python3）
    bindir = tmp_path / "bin"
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
    # 钩子里的 python 会往 stdout 打中文；不设这个，Windows 下可能直接编码报错。
    env["PYTHONIOENCODING"] = "utf-8"

    def git(*args: str) -> subprocess.CompletedProcess:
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

    # 建一个有 HEAD、工作区与暂存区都干净的临时仓库
    for args in (["init", "-q"], ["add", "README.md"], ["commit", "-q", "-m", "base"]):
        step = git(*args)
        assert step.returncode == 0, step.stderr

    proc = subprocess.run(
        [sh, "utils/pre-commit"],
        cwd=str(repo),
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
    assert "提交被拦截" not in proc.stderr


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


def test_hook_blocks_staged_secret_even_when_worktree_is_clean(tmp_path: Path) -> None:
    """dev-process-4：钩子扫的必须是暂存区（index）内容，不是工作区。

    修复前钩子调 `--repo`，check_distribution 读的是工作区文件：`git add` 含手机号的
    文件后把工作区改回干净文本，钩子 rc=0 放行，但提交里的 blob 仍含手机号。现在
    有暂存改动时走 `--staged`（git cat-file -p :path 读 index），这里在临时仓库
    复现该流程：钩子必须 rc!=0，装上 .git/hooks/pre-commit 后 git commit 要被拦下。
    """
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行钩子（Windows 上装了 Git Bash 才有）")

    repo = tmp_path / "repo"
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(SCANNER, repo / "utils" / "check_distribution.py")
    shutil.copy2(HOOK, repo / "utils" / "pre-commit")
    (repo / "utils" / "pre-commit").chmod(0o755)
    (repo / "README.md").write_text("干净的说明\n", encoding="utf-8")

    # 保证钩子探测解释器时一定能找到可用的 python3（Linux CI 可能只有 python3）
    bindir = tmp_path / "bin"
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

    def git(*args: str) -> subprocess.CompletedProcess:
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

    assert git("init", "-q").returncode == 0
    assert git("add", "README.md").returncode == 0
    assert git("commit", "-q", "-m", "base").returncode == 0
    base_head = git("rev-parse", "HEAD").stdout.strip()

    leak_rel = "project/backend/campusnet/leak.py"
    leak = repo / leak_rel
    leak.parent.mkdir(parents=True)
    leak.write_text("phone=13800000000\n", encoding="utf-8")
    staged = git("add", leak_rel)
    assert staged.returncode == 0, staged.stderr
    # 工作区改回干净文本，但 index（即将提交的内容）仍含手机号
    leak.write_text("clean text\n", encoding="utf-8")

    in_index = git("cat-file", "-p", f":{leak_rel}")
    assert in_index.returncode == 0 and "13800000000" in in_index.stdout

    proc = subprocess.run(
        [sh, "utils/pre-commit"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env,
    )
    assert proc.returncode != 0, (
        f"staged 含手机号时钩子必须拦下（工作区干净不算数），退出码 {proc.returncode}\n"
        f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-500:]}"
    )
    assert "提交被拦截" in proc.stderr
    assert "疑似手机号" in proc.stdout

    # 装成真正的 git hook：git commit 也必须被拦下，HEAD 不动
    hook_path = repo / ".git" / "hooks" / "pre-commit"
    hook_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(HOOK, hook_path)
    hook_path.chmod(0o755)
    commit = git("commit", "-q", "-m", "should be blocked")
    assert commit.returncode != 0, f"git commit 应被 pre-commit 钩子拦下：{commit.stdout}{commit.stderr}"
    assert git("rev-parse", "HEAD").stdout.strip() == base_head
    tracked = git("ls-tree", "-r", "--name-only", "HEAD").stdout
    assert leak_rel not in tracked, "被拦下的提交不应把含手机号的文件写进 HEAD"


def test_hook_blocks_force_added_redline_files(tmp_path: Path) -> None:
    """dev-process-1：git add -f 的红线路径（交付文件/、_tmp/、database/*.db）必须被钩子拦下。

    main() 的 --staged/--repo 过滤原来只认 is_distribution_source：这三类路径不在分发面
    里却被 _name_rules 判为「敏感文件名」，过滤把它整条丢掉后扫描器报「已检查 0 个
    文件」并 rc=0，钩子阶段静默放行、提交直接落进公开历史。
    """
    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行钩子（Windows 上装了 Git Bash 才有）")

    def prepare(name: str) -> tuple[Path, dict[str, str]]:
        repo = tmp_path / name
        (repo / "utils").mkdir(parents=True)
        shutil.copy2(SCANNER, repo / "utils" / "check_distribution.py")
        shutil.copy2(HOOK, repo / "utils" / "pre-commit")
        (repo / "utils" / "pre-commit").chmod(0o755)
        (repo / "README.md").write_text("干净的说明\n", encoding="utf-8")
        bindir = tmp_path / f"bin_{name}"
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
        for args in (["init", "-q"], ["add", "README.md"], ["commit", "-q", "-m", "base"]):
            proc = subprocess.run(
                ["git", "-c", "user.name=test", "-c", "user.email=test@example.com",
                 "-c", "commit.gpgsign=false", *args],
                cwd=str(repo), capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=60, env=env,
            )
            assert proc.returncode == 0, proc.stderr
        return repo, env

    cases = [
        ("交付文件/note.md", "内部资料\n"),
        ("_tmp/x.txt", "抓包工作区\n"),
        ("database/x.db", "not a real sqlite file\n"),
    ]
    for index, (rel, content) in enumerate(cases):
        repo, env = prepare(f"repo{index}")
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        staged = subprocess.run(
            ["git", "add", "-f", rel], cwd=str(repo), capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60,
        )
        assert staged.returncode == 0, staged.stderr
        proc = subprocess.run(
            [sh, "utils/pre-commit"],
            cwd=str(repo), capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=120, env=env,
        )
        assert proc.returncode != 0, (
            f"staged 红线文件 {rel} 必须被钩子拦下，退出码 {proc.returncode}\n"
            f"stdout:\n{proc.stdout[-1500:]}\nstderr:\n{proc.stderr[-500:]}"
        )
        assert "提交被拦截" in proc.stderr
        assert "敏感文件名" in proc.stdout, proc.stdout
