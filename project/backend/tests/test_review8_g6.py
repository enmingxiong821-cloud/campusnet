"""review8 G6_devdocs 回归：分发/钩子门禁补洞、文档口径与 workflow 同步。

每条用例对应 fix brief 的一个 finding id：
- dev-process-1：--staged/--repo 过滤改为 is_distribution_source or _name_rules，
  红线目录（交付文件/、_tmp/）与 database/*.db 必须进扫描面；
- dev-process-3：local_sensitive.txt 进 SENSITIVE_NAMES 与 workflow 门禁；
- storage-config-4：database/logs/ 与 *-fail-*.png 进 .gitignore、门禁与扫描器；
- docs-consistency-1/2/3/5/6：检测文档、研究底稿、README/CHANGELOG 与 v2.13 产物口径；
- tests-quality-1：浏览器步骤同时收集 test_review7_g8.py。
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"
CI = WORKFLOWS / "ci.yml"
RELEASE = WORKFLOWS / "release.yml"
V213_REPORT = ROOT / "doc" / "审查报告-2026-12-27-v2.13.0全量深度.md"
V213_JSON = ROOT / "doc" / "审查报告-2026-12-27-v2.13.0发现明细.json"


def _scanner():
    spec = importlib.util.spec_from_file_location(
        "distribution_check_review8_g6", ROOT / "utils" / "check_distribution.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_workflow(name: str) -> dict:
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict), name
    return data


def _step(workflow: str, job: str, name: str) -> dict:
    for step in _load_workflow(workflow)["jobs"][job]["steps"]:
        if step.get("name") == name:
            return step
    raise AssertionError(f"{workflow} 的 {job} 缺步骤：{name}")


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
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
        timeout=120,
    )
    assert proc.returncode == 0, f"git {' '.join(args)} 失败: {proc.stderr}"
    return proc.stdout


def _run_sh(script: str, cwd: Path) -> subprocess.CompletedProcess:
    sh = shutil.which("sh")
    assert sh is not None, "需要 sh（Git Bash / POSIX shell）才能实跑 workflow 脚本"
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sh, "-c", script],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
        env=env,
    )


def _replace_python_command(script: str) -> str:
    return script.replace(
        "python utils/check_distribution.py",
        f'"{Path(sys.executable).as_posix()}" "utils/check_distribution.py"',
    )


def _make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(
        ROOT / "utils" / "check_distribution.py",
        repo / "utils" / "check_distribution.py",
    )
    _git(repo, "init", "-q")
    (repo / "README.md").write_text("clean readme\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "base")
    return repo


def _scan(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "utils/check_distribution.py", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


# ---------------------------------------------------------------- dev-process-1


def test_dev_process_1_redline_names_enter_staged_and_repo_scan(tmp_path: Path) -> None:
    """dev-process-1：git add -f 的 交付文件/、_tmp/、database/*.db 不再被过滤成 0 个文件。"""
    scanner = _scanner()
    redlines = {
        "交付文件/note.md": "内部资料\n",
        "_tmp/x.txt": "抓包工作区\n",
        "database/x.db": "not a real sqlite file\n",
    }
    for rel in redlines:
        assert not scanner.is_distribution_source(Path(rel)), (
            f"前提：{rel} 不在分发面，正是旧过滤漏掉的那类"
        )
        assert scanner._name_rules(Path(rel)) == ["敏感文件名"], rel

    repo = _make_repo(tmp_path)
    for rel, content in redlines.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-f", *redlines)

    staged = _scan(repo, "--staged", ".")
    assert staged.returncode == 1, f"--staged 必须拦下红线文件：{staged.stdout}"
    assert "敏感文件名" in staged.stdout
    for rel in redlines:
        assert rel in staged.stdout, f"--staged 输出缺 {rel}"

    repo_scan = _scan(repo, "--repo", ".")
    assert repo_scan.returncode == 1, f"--repo 必须拦下红线文件：{repo_scan.stdout}"
    assert "敏感文件名" in repo_scan.stdout


# ---------------------------------------------------------------- dev-process-3


def test_dev_process_3_local_sensitive_txt_is_sensitive_name_and_blocked(tmp_path: Path) -> None:
    """dev-process-3：只写转义 IP 正则的 utils/local_sensitive.txt 也要按文件名拦下。"""
    scanner = _scanner()
    assert "local_sensitive.txt" in scanner.SENSITIVE_NAMES
    rel = Path("utils/local_sensitive.txt")
    assert scanner._name_rules(rel) == ["敏感文件名"]
    assert scanner.is_distribution_source(rel)

    for workflow, job in (("ci.yml", "secrets"), ("release.yml", "verify")):
        current = str(_step(workflow, job, "检查敏感文件是否被提交")["run"])
        history = str(_step(workflow, job, "检查数据库与密钥是否可恢复")["run"])
        pattern = r"(^|/)utils/local_sensitive\.txt$"
        assert f"'{pattern}'" in current, f"{workflow} 当前树检查缺 {pattern}"
        assert f"'{pattern}'" in history, f"{workflow} 历史检查缺 {pattern}"

    repo = _make_repo(tmp_path)
    target = repo / rel
    target.write_text(
        "# 只写转义 IP 正则（自匹配不到自己）\n172\\.26\\.1\\.1\n10\\.10\\.10\\.\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-f", rel.as_posix())

    repo_scan = _scan(repo, "--repo", ".")
    assert repo_scan.returncode == 1, f"--repo 必须按文件名拦下清单：{repo_scan.stdout}"
    assert "敏感文件名" in repo_scan.stdout

    current = str(_step("ci.yml", "secrets", "检查敏感文件是否被提交")["run"])
    proc = _run_sh(current, repo)
    assert proc.returncode == 1, f"CI 当前树门禁必须拦下：{proc.stdout}"
    assert "敏感文件被提交" in proc.stdout


# ---------------------------------------------------------------- storage-config-4


def test_storage_config_4_fail_screenshots_ignored_and_flagged(tmp_path: Path) -> None:
    """storage-config-4：database/logs/*-fail-*.png 进 .gitignore、门禁与扫描器。"""
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "database/logs/" in gitignore
    assert "*-fail-*.png" in gitignore
    git = shutil.which("git")
    if git is not None:
        for rel in (
            "database/logs/browser-fail-20261231-120000.png",
            "browser-fail-20261231-120000.png",
        ):
            proc = subprocess.run(
                [git, "check-ignore", "--no-index", "--quiet", "--", rel],
                cwd=str(ROOT),
                capture_output=True,
                timeout=30,
            )
            assert proc.returncode == 0, f"{rel} 未被 .gitignore 忽略"

    scanner = _scanner()
    # review9 dev-process-1：实跑夹具改放仓库根级 *-fail-*.png（不在 database/logs/ 下），
    # 否则会被同组的 (^|/)database/logs/ 模式掩盖——旧 grep -Eq 把 '-fail-...' 模式
    # 当 -f 选项报错判假，这条门禁实际上从未生效。
    shot = Path("browser-fail-20261231-120000.png")
    assert not str(shot).startswith("database/logs/")
    assert scanner._name_rules(shot) == ["敏感文件名"]
    assert scanner.is_distribution_source(shot)

    repo = _make_repo(tmp_path)
    target = repo / shot
    target.write_bytes(b"\x89PNG\r\n\x1a\n")
    _git(repo, "add", "-f", shot.as_posix())

    repo_scan = _scan(repo, "--repo", ".")
    assert repo_scan.returncode == 1, f"--repo 必须拦下失败截图：{repo_scan.stdout}"
    assert "敏感文件名" in repo_scan.stdout

    for workflow, job in (("ci.yml", "secrets"), ("release.yml", "verify")):
        current = str(_step(workflow, job, "检查敏感文件是否被提交")["run"])
        history = str(_step(workflow, job, "检查数据库与密钥是否可恢复")["run"])
        for pattern in (r"(^|/)database/logs/", r"-fail-.*\.png$"):
            assert f"'{pattern}'" in current, f"{workflow} 当前树检查缺 {pattern}"
            assert f"'{pattern}'" in history, f"{workflow} 历史检查缺 {pattern}"
        # review9 dev-process-1：模式以 '-' 开头，grep 必须带 --（或 -e），否则被当选项。
        assert 'grep -Eq -- "$pattern"' in current, f"{workflow} 当前树 grep 缺 --"
        assert 'grep -Eq -- "$pattern"' in history, f"{workflow} 历史 grep 缺 --"
    proc = _run_sh(
        str(_step("ci.yml", "secrets", "检查敏感文件是否被提交")["run"]), repo
    )
    assert proc.returncode == 1, f"CI 当前树门禁必须拦下失败截图：{proc.stdout}"
    assert "敏感文件被提交" in proc.stdout
    assert r"-fail-.*\.png$" in proc.stdout, f"应由 -fail- 模式命中：{proc.stdout}"
    assert "No such file or directory" not in proc.stderr


# ---------------------------------------------------------------- docs-consistency-1


def test_docs_consistency_1_det_s5_01_screenshot_branch_documented() -> None:
    """docs-consistency-1：DET-S5-01 的 selection_screenshot 分支写进规则清单与底稿。"""
    yaml = pytest.importorskip("yaml")
    rule = yaml.safe_load(
        (ROOT / "detection" / "rules" / "DET-S5-01.yml").read_text(encoding="utf-8")
    )
    assert "selection_screenshot" in rule["detection"]
    detection_readme = (ROOT / "detection" / "README.md").read_text(encoding="utf-8")
    assert "或删除 `*-fail-*.png`" in detection_readme
    assert "过期浏览器失败截图，任意目录" in detection_readme

    intel = (ROOT / "doc/威胁情报-隐身层技术拆解与检测特征.md").read_text(encoding="utf-8")
    assert "selection_screenshot" in intel
    assert "TargetFilename 含 `-fail-` 且以 `.png` 结尾" in intel
    assert "若只关心 `database\\logs\\browser-fail-*.png` 可再收紧" in intel
    assert "建议只在 `\\Temp\\` 且文件名含 `campusnet`/`tmp` 时升级" in intel
    assert "路径白名单可减少误报" not in intel


# ---------------------------------------------------------------- docs-consistency-2


def test_docs_consistency_2_research_doc_lists_wipe_file_call_sites() -> None:
    """docs-consistency-2：研究底稿不得再写 wipe_file「当前无生产调用点」。"""
    research = (ROOT / "doc/深度研究-隐身反检测与门户协议.md").read_text(encoding="utf-8")
    assert "当前无生产调用点" not in research
    row = next(
        line for line in research.splitlines() if line.startswith("| 临时文件擦除 |")
    )
    assert "dot1x._run_with_temp_xml" in row
    assert "logging_setup._DailySink._prune_screenshots" in row
    assert "wipe_file" in row and "wipe_files" in row


# ---------------------------------------------------------------- docs-consistency-3


def test_docs_consistency_3_readme_and_changelog_document_db_backup() -> None:
    """docs-consistency-3：README CLI/换机 FAQ 与 CHANGELOG 补记 db-backup/db-restore。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "python utils/run.py db-backup --out campusnet-backup.db" in readme
    assert "python utils/run.py db-restore campusnet-backup.db" in readme
    faq = readme.split("**换了电脑 / 重装了系统", 1)[1].split("**怎么用手机", 1)[0]
    assert "db-backup" in faq and "db-restore" in faq
    assert "PRAGMA quick_check" in faq
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    head = changelog.split("## [2.21.0]", 1)[0]
    assert "db-backup" in head and "db-restore" in head
    assert "PRAGMA quick_check" in head


# ---------------------------------------------------------------- docs-consistency-5


def test_docs_consistency_5_v213_severity_counts_have_clear_basis() -> None:
    """docs-consistency-5：186 确认与 178 拆分的口径不再混用。"""
    report = V213_REPORT.read_text(encoding="utf-8")
    assert "**186 条确认**（P0" not in report
    assert "严重度拆分按去重后 178 条独立确认统计" in report
    data = json.loads(V213_JSON.read_text(encoding="utf-8"))
    assert data["stats"]["confirmed"] == 186
    assert data["stats"]["independent"] == 178
    counts = data["severity_counts"]
    unique = data["severity_counts_unique"]
    assert sum(counts.values()) == 178 == sum(unique.values())
    assert unique == counts
    assert set(unique) == {"P0", "P1", "P2", "P3", "info"}
    assert "severity_counts_note" in data


# ---------------------------------------------------------------- docs-consistency-6


def test_docs_consistency_6_v213_info2_backfilled_as_fixed() -> None:
    """docs-consistency-6：v2.13 INFO-2 已由 v2.18.0 storage-config-11 修复，旧产物回填。"""
    data = json.loads(V213_JSON.read_text(encoding="utf-8"))
    info2 = next(item for item in data["items"] if item.get("id") == "INFO-2")
    assert info2["status"] == "fixed"
    assert info2["commit"] == "34b7bd8"
    assert "storage-config-11" in info2["notes"]
    assert "34b7bd8" in info2["notes"]
    from collections import Counter

    statuses = Counter(item["status"] for item in data["items"])
    assert data["disposition"]["counts"] == {
        "fixed": statuses["fixed"],
        "partial": statuses["partial"],
        "not_done": statuses["not_done"],
    }
    assert statuses["not_done"] == 0

    report = V213_REPORT.read_text(encoding="utf-8")
    assert "INFO-2 的 db-backup / quick_check 未做代码改动" not in report
    assert "| INFO-2 | not_done |" not in report
    assert "34b7bd8" in report
    storage = (ROOT / "project/backend/campusnet/storage.py").read_text(encoding="utf-8")
    for marker in ("def integrity_check", "def backup_database", "def restore_database"):
        assert marker in storage, f"storage.py 缺 {marker}"
    cli = (ROOT / "project/backend/campusnet/cli/__init__.py").read_text(encoding="utf-8")
    assert '"db-backup"' in cli and '"db-restore"' in cli


# ---------------------------------------------------------------- tests-quality-1


def test_tests_quality_1_browser_step_collects_review7_g8() -> None:
    """tests-quality-1：console-browser 步骤必须同时跑 test_review7_g8.py。"""
    expected = (
        "python -m pytest project/backend/tests/test_console_browser.py "
        "project/backend/tests/test_review7_g8.py -q"
    )
    for workflow, job in (("ci.yml", "console-browser"), ("release.yml", "verify")):
        steps = _load_workflow(workflow)["jobs"][job]["steps"]
        browser = [
            step
            for step in steps
            if "test_console_browser.py" in str(step.get("run", ""))
        ]
        assert browser, f"{workflow} 缺浏览器步骤"
        assert any(expected in str(step.get("run", "")) for step in browser), (
            f"{workflow} 的浏览器步骤命令未同步 test_review7_g8.py"
        )
        assert all(
            str(step.get("env", {}).get("CAMPUSNET_BROWSER_CHANNEL")) == "chromium"
            for step in browser
        )
    for text in (CI.read_text(encoding="utf-8"), RELEASE.read_text(encoding="utf-8")):
        assert "run: python -m pytest project/backend/tests/test_console_browser.py -q" not in text
