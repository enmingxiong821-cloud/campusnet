"""review6 G7_docs_process 回归：分发扫描面、workflow 门禁、文档口径与 CHANGELOG 链接。

每条用例对应 fix brief 的一个 finding id（dev-process-1…7、docs-consistency-1…6）。
"""

from __future__ import annotations

import importlib.util
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"
THREAT_INTEL_DOC = ROOT / "doc/威胁情报-隐身层技术拆解与检测特征.md"


def _load_workflow(name: str) -> dict:
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict), name
    return data


def _step(workflow: str, job: str, name: str) -> dict:
    steps = _load_workflow(workflow)["jobs"][job]["steps"]
    for step in steps:
        if step.get("name") == name:
            return step
    raise AssertionError(f"{workflow} 的 {job} 缺步骤：{name}")


def _scanner():
    spec = importlib.util.spec_from_file_location(
        "distribution_check_review6_g7", ROOT / "utils" / "check_distribution.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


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


def _run_script(script: str, cwd: Path) -> subprocess.CompletedProcess:
    sh = shutil.which("sh")
    assert sh is not None, "需要 sh（Git Bash / POSIX shell）才能实跑 workflow 脚本"
    return subprocess.run(
        [sh, "-c", script],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


# ---------------------------------------------------------------- dev-process-1


def _shipped_files_from_release_collect() -> set[str]:
    """按 release.yml「收集分发文件」的 cp / rm 清单，从 git ls-files 推导随包文件。"""
    run = str(_step("release.yml", "verify", "收集分发文件")["run"])
    sources: list[str] = []
    removes: list[str] = []
    for raw in run.splitlines():
        line = raw.strip()
        if line.startswith("cp "):
            tokens = [token for token in shlex.split(line) if token not in {"cp", "-r"}]
            sources.extend(token for token in tokens if not token.startswith("dist/"))
        elif line.startswith("rm -"):
            for token in shlex.split(line):
                rel = token.replace("dist/${NAME}/", "")
                if rel != token:
                    removes.append(rel)
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=str(ROOT), check=True, capture_output=True
    ).stdout
    tracked = [raw.decode("utf-8", errors="surrogateescape") for raw in out.split(b"\0") if raw]
    shipped: set[str] = set()
    for rel in tracked:
        if not any(rel == src or rel.startswith(src + "/") for src in sources):
            continue
        if any(rel == rem or rel.startswith(rem + "/") for rem in removes):
            continue
        if rel.endswith((".log", ".db", ".db-wal", ".db-shm", ".key")):
            continue
        if "__pycache__" in rel.split("/"):
            continue
        shipped.add(rel)
    return shipped


def test_dev_process_1_every_shipped_file_is_in_repo_scan() -> None:
    """dev-process-1：随包随发的每个文件都必须在 --repo 扫描面内（171/171，含 mock_portal）。"""
    scanner = _scanner()
    shipped = _shipped_files_from_release_collect()
    assert shipped, "release.yml 的 cp 清单应能推导出随包文件集合"
    assert "utils/mock_portal.py" in shipped, "utils/mock_portal.py 确随源码 zip 发（cp -r utils）"
    missed = sorted(rel for rel in shipped if not scanner.is_distribution_source(Path(rel)))
    assert not missed, f"随包文件被 --repo 扫描面漏掉：{missed}"
    # 留在仓库里的东西仍不白扫
    assert not scanner.is_distribution_source(Path("project/backend/tests/test_probe.py"))
    assert not scanner.is_distribution_source(Path("utils/_tmp/portal.js"))


def test_dev_process_1_mock_portal_still_flagged_for_real_numbers(tmp_path: Path) -> None:
    """dev-process-1：mock_portal 只豁免明文凭据（fixture=True），学号/手机号照报。"""
    scanner = _scanner()
    relative = Path("utils/mock_portal.py")
    (tmp_path / "utils").mkdir()
    (tmp_path / relative).write_text(
        'password="example-secret-value"\nstudent=2012345678\nphone=13800000000\n',
        encoding="utf-8",
    )
    assert scanner.is_distribution_source(relative)
    rules = [rule for _, rule in scanner.scan(tmp_path, [relative])]
    assert "疑似学号" in rules and "疑似手机号" in rules
    assert "疑似明文凭据" not in rules

    # 走 repository_files + is_distribution_source 过滤后它真的会被扫到
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "utils").mkdir()
    (repo / "utils" / "mock_portal.py").write_text("phone=13800000000\n", encoding="utf-8")
    _git(repo, "add", ".")
    files = [
        item
        for item in scanner.repository_files(repo)
        if scanner.is_distribution_source(item)
    ]
    assert Path("utils/mock_portal.py") in files


# ---------------------------------------------------------------- dev-process-2/3


def test_dev_process_2_nested_secret_paths_are_caught_by_workflow(tmp_path: Path) -> None:
    """dev-process-2：当前树检查与历史同口径，嵌套 a/b/.env、key.properties 必须命中。"""
    script = str(_step("ci.yml", "secrets", "检查敏感文件是否被提交")["run"])
    assert "git ls-files --error-unmatch" not in script, "不能退回只认仓库根的 pathspec 匹配"
    for pattern in [
        r"(^|/)\.env$",
        r"(^|/)config\.json$",
        r"(^|/)\.coverage$",
        r"(^|/)key\.properties$",
    ]:
        assert f"'{pattern}'" in script, f"当前树检查缺模式 {pattern}"
    if shutil.which("sh") is None:
        pytest.skip("没有 sh，跳过临时仓库实跑")

    clean = tmp_path / "clean"
    clean.mkdir()
    _git(clean, "init", "-q")
    (clean / "README.md").write_text("clean\n", encoding="utf-8")
    _git(clean, "add", ".")
    assert _run_script(script, clean).returncode == 0, "干净仓库不应误报"

    for index, rel in enumerate(
        ("a/b/.env", "a/b/config.json", "a/b/.coverage", "a/b/key.properties")
    ):
        repo = tmp_path / f"nested{index}"
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / "README.md").write_text("clean\n", encoding="utf-8")
        target = repo / rel
        target.parent.mkdir(parents=True)
        target.write_text("x\n", encoding="utf-8")
        _git(repo, "add", "-f", rel)
        proc = _run_script(script, repo)
        assert proc.returncode == 1, f"嵌套 {rel} 应被拦下：{proc.stdout}"
        assert "::error::敏感文件被提交" in proc.stdout


def test_dev_process_3_redline_dirs_blocked_in_workflow_and_scanner(tmp_path: Path) -> None:
    """dev-process-3：_tmp/、交付文件/、协作记忆/ 入库红线有门禁（当前树 + 历史 + 扫描器）。"""
    scanner = _scanner()
    for rel in ("_tmp/portal.html", "交付文件/note.md", "协作记忆/mem.md"):
        assert not scanner.is_distribution_source(Path(rel))
        assert scanner.scan_file(ROOT, Path(rel)) == ["敏感文件名"], rel

    current = str(_step("ci.yml", "secrets", "检查敏感文件是否被提交")["run"])
    history = str(_step("ci.yml", "secrets", "检查数据库与密钥是否可恢复")["run"])
    for block in (current, history):
        assert "(^|/)(_tmp|交付文件|协作记忆)/" in block, "红线目录模式缺失"
        assert "git config core.quotepath false" in block, "中文目录名会被 git 转义成八进制"
    if shutil.which("sh") is None:
        pytest.skip("没有 sh，跳过临时仓库实跑")

    repo = tmp_path / "redline"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "README.md").write_text("clean\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "base")
    (repo / "交付文件").mkdir()
    (repo / "交付文件" / "note.md").write_text("x\n", encoding="utf-8")
    _git(repo, "add", "-f", "交付文件/note.md")
    proc = _run_script(current, repo)
    assert proc.returncode == 1, f"git add -f 的 交付文件/ 应被当前树检查拦下：{proc.stdout}"
    assert "::error::敏感文件被提交" in proc.stdout
    _git(repo, "commit", "-qm", "leak")
    proc = _run_script(history, repo)
    assert proc.returncode == 1, f"进入历史的 交付文件/ 应被历史扫描拦下：{proc.stdout}"
    assert "历史中存在匹配" in proc.stdout

    other = tmp_path / "redline2"
    other.mkdir()
    _git(other, "init", "-q")
    (other / "README.md").write_text("clean\n", encoding="utf-8")
    (other / "协作记忆").mkdir()
    (other / "协作记忆" / "mem.md").write_text("x\n", encoding="utf-8")
    _git(other, "add", "-f", "协作记忆/mem.md")
    proc = _run_script(current, other)
    assert proc.returncode == 1, f"git add -f 的 协作记忆/ 应被当前树检查拦下：{proc.stdout}"
    assert "::error::敏感文件被提交" in proc.stdout


# ---------------------------------------------------------------- dev-process-4


def test_dev_process_4_gate_guard_checks_ci_side_too() -> None:
    """dev-process-4：守卫必须同时核对 ci.yml 侧门禁，且 ci 本身保有覆盖率/ruff/浏览器 env。"""
    source = (ROOT / "project/backend/tests/test_workflows.py").read_text(encoding="utf-8")
    start = source.index("def test_release_verify_covers_every_ci_job_gate")
    end = source.find("\ndef ", start + 1)
    body = source[start : end if end != -1 else len(source)]
    assert "ci_runs" in body and "in ci_runs" in body, "守卫必须断言 ci.yml 侧同样存在这些门禁"
    ci_text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert "--cov-fail-under=90" in ci_text
    assert "python -m ruff check project/backend/campusnet utils detection audit" in ci_text
    assert "CAMPUSNET_BROWSER_CHANNEL: chromium" in ci_text


# ---------------------------------------------------------------- dev-process-5


def test_dev_process_5_release_zip_docs_caveat_and_assertion() -> None:
    """dev-process-5：随包 README 写明源码 zip 不含测试/pyproject，release 打包时断言。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    caveat = "Release 页的源码 zip 不含"
    assert caveat in readme, "README 开发段要写明 Release 源码 zip 不含测试目录与 pyproject.toml"
    assert readme.index(caveat) < readme.index(
        "python -m pytest project/backend/tests detection audit -q"
    ), "说明必须出现在那条在 Release 包里跑不通的命令之前"
    collect = str(_step("release.yml", "verify", "收集分发文件")["run"])
    assert 'test ! -d "dist/${NAME}/project/backend/tests"' in collect
    assert 'test ! -e "dist/${NAME}/pyproject.toml"' in collect
    assert "grep -q 'Release 页的源码 zip 不含' \"dist/${NAME}/README.md\"" in collect


# ---------------------------------------------------------------- dev-process-6


def test_dev_process_6_doc_whitelist_rejects_internal_docs(tmp_path: Path) -> None:
    """dev-process-6：doc/ 白名单只放行截图、自测指南与研究底稿，cp -r doc 会被拦。"""
    run = str(_step("release.yml", "verify", "收集分发文件")["run"])
    match = re.search(r"allowed_doc='([^']+)'", run)
    assert match, "收集分发文件应使用 doc/ 白名单"
    allowed = re.compile(match.group(1))
    for ok in (
        "doc/images/console.png",
        "doc/自测指南.md",
        "doc/深度研究-隐身反检测与门户协议.md",
    ):
        assert allowed.search(ok), f"{ok} 应在白名单内"
    internal = [
        "doc/审查报告-2026-12-30-v2.19.0发现明细.json",
        "doc/审查报告-2026-12-30-v2.19.0.md",
        "doc/威胁情报-隐身层技术拆解与检测特征.md",
        "doc/会话保持与免重登.md",
        "doc/差距分析与补齐-整合提示词.md",
        "doc/远程开机-UU与WOL中继.md",
        "doc/实施方案.md",
        "doc/工作状态存档.md",
    ]
    for rel in internal:
        assert not allowed.search(rel), f"内部文档 {rel} 不能被白名单放行"
    assert "for internal in 工作状态存档" not in run, "旧的黑名单循环不能再当唯一守卫"

    if shutil.which("sh") is None:
        pytest.skip("没有 sh，跳过临时 dist 树实跑")
    lines = run.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip().startswith("allowed_doc="))
    end = start
    while lines[end].strip() != "fi":
        end += 1
    block = "\n".join(
        line[10:] if line.startswith(" " * 10) else line for line in lines[start : end + 1]
    )
    script = "set -e\nNAME=campusnet-x\n" + block
    dist_doc = tmp_path / "dist" / "campusnet-x" / "doc"
    (dist_doc / "images").mkdir(parents=True)
    (dist_doc / "images" / "console.png").write_text("x", encoding="utf-8")
    (dist_doc / "自测指南.md").write_text("x", encoding="utf-8")
    (dist_doc / "深度研究-隐身反检测与门户协议.md").write_text("x", encoding="utf-8")
    assert _run_script(script, tmp_path).returncode == 0
    (dist_doc / "审查报告-2026-12-30-v2.19.0发现明细.json").write_text("x", encoding="utf-8")
    proc = _run_script(script, tmp_path)
    assert proc.returncode == 1, f"白名单之外的内部文档必须被拦下：{proc.stdout}"
    assert "审查报告-2026-12-30-v2.19.0发现明细.json" in proc.stdout


# ---------------------------------------------------------------- dev-process-7


def test_dev_process_7_version_slug_for_slash_branch() -> None:
    """dev-process-7：workflow_dispatch 的分支名含 '/' 时，产物路径用 '-' slug。"""
    collect = str(_step("release.yml", "verify", "收集分发文件")["run"])
    binary = str(_step("release.yml", "build-binary", "收拢产物")["run"])
    slug_line = 'VERSION="${VERSION//\\//-}"'
    for label, text in (("收集分发文件", collect), ("收拢产物", binary)):
        assert 'VERSION="${GITHUB_REF_NAME#v}"' in text, label
        assert slug_line in text, f"{label} 缺斜杠替换行"
    # 两步在 workflow 里都由 bash 执行（verify 在 ubuntu 默认 bash，收拢产物显式
    # shell: bash）；${VAR//x/y} 是 bash 扩展，Linux 的 /bin/sh（dash）不支持。
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("没有 bash，跳过 slug 实跑")
    snippet = 'VERSION="${GITHUB_REF_NAME#v}"\n' + slug_line + '\nprintf "%s" "$VERSION"'
    for ref, expected in (
        ("feature/x", "feature-x"),
        ("v2.19.0-rc1", "2.19.0-rc1"),
        ("v2.19.0", "2.19.0"),
    ):
        env = dict(os.environ)
        env["GITHUB_REF_NAME"] = ref
        proc = subprocess.run(
            [bash, "-c", snippet],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr
        assert proc.stdout == expected, f"{ref} → {proc.stdout!r}，期望 {expected!r}"


# ---------------------------------------------------------------- docs-consistency


def test_docs_consistency_1_readme_fail_semantics_and_unauth_flow() -> None:
    """docs-consistency-1：README 不能把 FAIL 说成「网络是通的」，也不能让人拔网线/Wi-Fi。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "显示 `FAIL` 或 `logged_in` 说明网络是通的" not in readme
    assert "拔网线 / 退出 Wi-Fi" not in readme
    assert "显示 `online`（或本次 `logged_in`）说明网络已通" in readme
    assert "不能当成功信号" in readme
    assert "不要拔网线" in readme


def test_docs_consistency_2_wipe_file_production_call_sites_documented() -> None:
    """docs-consistency-2：两处生产调用点已接线，文档不得再写「无生产调用点」。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    detection_readme = (ROOT / "detection/README.md").read_text(encoding="utf-8")
    rule = (ROOT / "detection/rules/DET-S5-01.yml").read_text(encoding="utf-8")
    intel = THREAT_INTEL_DOC.read_text(encoding="utf-8")
    for name, text in (
        ("README.md", readme),
        ("detection/README.md", detection_readme),
        ("DET-S5-01.yml", rule),
        ("威胁情报底稿", intel),
    ):
        assert "无生产调用点" not in text, f"{name} 仍写「无生产调用点」"
    assert "两条覆写删除调用点" in detection_readme
    assert "802.1X 临时 EAP 用户数据 XML" in rule
    assert "有一处「能力已实现但未接线」（`stealth.playwright_launch_args()`）" in intel
    assert "有两处「能力已实现但未接线」" not in intel
    # 调用点确实在代码里
    dot1x = (ROOT / "project/backend/campusnet/dot1x.py").read_text(encoding="utf-8")
    logging_setup = (ROOT / "project/backend/campusnet/logging_setup.py").read_text(encoding="utf-8")
    assert "stealth.wipe_file(path)" in dot1x
    assert "stealth.wipe_file(item)" in logging_setup


def test_docs_consistency_3_jitter_doc_matches_console_and_server() -> None:
    """docs-consistency-3：README 的 stealth_jitter_pct 口径要与控制台/服务端实际行为一致。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "控制台保存时已夹到 0–50" not in readme
    assert "API 与控制台都放行 0–100" in readme
    index = (ROOT / "project/frontend/index.html").read_text(encoding="utf-8")
    assert "intVal(stealthJitterText, '轮询抖动', 0, 0, 100)" in index, (
        "README 按当前控制台行为（0–100 原样保存）写；若控制台改回夹 0–50，README 也要改回"
    )
    server = (ROOT / "project/backend/campusnet/server.py").read_text(encoding="utf-8")
    assert '"stealth_jitter_pct": (0, 100)' in server


def test_docs_consistency_4_bootstart_startup_folder_wording() -> None:
    """docs-consistency-4：底稿的启动文件夹载体描述与 P3-87 后的 bootstart 实现一致。"""
    intel = THREAT_INTEL_DOC.read_text(encoding="utf-8")
    assert "非管理员 / `mode=\"auto\"`" not in intel
    assert "并把输出追加到日志" not in intel
    assert "不再把输出追加到 `database/autostart.log`" in intel
    assert "优先 `pythonw.exe`" in intel
    from campusnet import bootstart

    launcher = bootstart.windows_launcher_text("127.0.0.1", 2268)
    assert "autostart.log" not in launcher
    assert ">>" not in launcher


def test_docs_consistency_5_key_file_location_matches_crypto() -> None:
    """docs-consistency-5：非 Windows 密钥默认在 ~/.campusnet_obf.key，不与库同目录。"""
    intel = THREAT_INTEL_DOC.read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "非 Windows 上密钥文件与库同目录" not in intel
    assert "~/.campusnet_obf.key" in intel
    assert "CAMPUSNET_KEY_FILE" in intel
    assert "~/.campusnet_obf.key" in readme
    from campusnet import crypto

    assert crypto._key_file_path().endswith(".campusnet_obf.key")


def test_docs_consistency_6_changelog_compare_links_defined() -> None:
    """docs-consistency-6：每个 ## [x.y.z] 段都有引用链接定义（含 2.16.0–2.19.0）。"""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", text, re.M)
    assert {"2.16.0", "2.17.0", "2.18.0", "2.19.0"} <= set(versions)
    for version in versions:
        assert f"[{version}]:" in text, f"CHANGELOG 的 ## [{version}] 缺引用链接定义"
    for newer, older in (
        ("2.19.0", "2.18.0"),
        ("2.18.0", "2.17.0"),
        ("2.17.0", "2.16.0"),
        ("2.16.0", "2.15.0"),
    ):
        expected = (
            f"[{newer}]: https://github.com/enmingxiong821-cloud/campusnet"
            f"/compare/v{older}...v{newer}"
        )
        assert expected in text, f"缺少 compare 链接：{expected}"
