"""review7 G7_docs_process 回归：凭据门禁补洞、pre-commit 暂存区/解释器、文档口径。

每条用例对应 fix brief 的一个 finding id（dev-process-1…11、docs-consistency-1/3/4/5/6/7、
storage-config-5）。既有测试文件（test_workflows.py 等）已锁定静态清单，这里补齐
「实跑一次必须拦下 / 跨语言逐字节比对 / 文档与规则同源」这类行为守卫。
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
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
        "distribution_check_review7_g7", ROOT / "utils" / "check_distribution.py"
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


def _run_sh(script: str, cwd: Path, *, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    sh = shutil.which("sh")
    assert sh is not None, "需要 sh（Git Bash / POSIX shell）才能实跑 workflow 脚本"
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    if extra_env:
        env.update(extra_env)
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
    """把 workflow 里的裸 `python utils/check_distribution.py` 换成当前解释器 + 相对路径。"""
    return script.replace(
        "python utils/check_distribution.py",
        f'"{Path(sys.executable).as_posix()}" "utils/check_distribution.py"',
    )


def _make_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    (repo / "utils").mkdir(parents=True)
    shutil.copy2(ROOT / "utils" / "check_distribution.py", repo / "utils" / "check_distribution.py")
    _git(repo, "init", "-q")
    (repo / "README.md").write_text("clean readme\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "base")
    return repo


# ---------------------------------------------------------------- dev-process-1


def test_dev_process_1_secrets_job_rejects_force_added_tls_key_and_snapshot(tmp_path: Path) -> None:
    """dev-process-1：git add -f 塞进 database/tls 私钥与 doc/网络详情-* 快照，门禁必须红。

    修复前这两类文件既不命中当前树/历史文件名正则，`is_distribution_source` 也返回
    False（--repo 扫描不到），四步 secrets 全绿；现在补了模式与扫描面，这里在临时
    仓库里 git add -f 后实跑那几段 workflow shell：当前树、历史、内容扫描都必须非零退出。
    """
    scanner = _scanner()
    assert ".pem" in scanner.SENSITIVE_SUFFIXES
    assert "nul" in scanner.SENSITIVE_NAMES
    for rel in ("database/tls/key.pem", "doc/网络详情-2026-12-30.md", "nul"):
        path = Path(rel)
        assert scanner.is_distribution_source(path), f"{rel} 应进 --repo 扫描面"
        assert scanner._name_rules(path) == ["敏感文件名"], rel

    current = str(_step("ci.yml", "secrets", "检查敏感文件是否被提交")["run"])
    history = str(_step("ci.yml", "secrets", "检查数据库与密钥是否可恢复")["run"])
    content = str(_step("ci.yml", "secrets", "扫描拟分发源码中的敏感内容")["run"])
    for pattern in (r"(^|/)database/tls/", r"\.pem$", r"(^|/)doc/网络详情-.*\.md$", r"(^|/)nul$"):
        assert pattern in current, f"当前树检查缺模式 {pattern}"
    assert r"(^|/)doc/网络详情-.*\.md$" in history
    assert r"(^|/)database/tls/" in history and r"\.pem$" in history

    repo = _make_repo(tmp_path)
    key = repo / "database" / "tls" / "key.pem"
    key.parent.mkdir(parents=True, exist_ok=True)
    key.write_text("-----BEGIN RSA PRIVATE KEY-----\nplaceholder\n", encoding="utf-8")
    snapshot = repo / "doc" / "网络详情-2026-12-30.md"
    snapshot.parent.mkdir(parents=True, exist_ok=True)
    snapshot.write_text(
        "- SSID: CampusWiFi\n- MAC: AA-BB-CC-DD-EE-FF\n- 网关: 10.110.0.1\n", encoding="utf-8"
    )
    _git(repo, "add", "-f", "database/tls/key.pem", "doc/网络详情-2026-12-30.md")
    _git(repo, "commit", "-q", "-m", "force add sensitive files")

    proc = _run_sh(current, repo)
    assert proc.returncode != 0, f"当前树敏感文件检查应拦下：{proc.stdout}"
    assert "敏感文件被提交" in proc.stdout

    proc = _run_sh(history, repo)
    assert proc.returncode != 0, f"历史敏感文件检查应拦下：{proc.stdout}"
    assert "database/tls" in proc.stdout or "敏感文件" in proc.stdout

    proc = _run_sh(_replace_python_command(content), repo)
    assert proc.returncode == 1, f"--repo 内容扫描应拦下 git add -f 的敏感路径：{proc.stdout}"
    assert "敏感文件名" in proc.stdout


# ---------------------------------------------------------------- dev-process-2


def test_dev_process_2_history_scan_catches_deleted_sensitive_content(tmp_path: Path) -> None:
    """dev-process-2：手机号先加进 README 再删掉，当前树扫描为 0，--history 必须命中。

    修复前逐提交扫描只认 SID/UserId，内容规则只在当前树扫；含泄漏的 blob 永久留在
    历史里而门禁全绿。这里复现「加手机号 → 改回 clean」，断言 --repo 绿、--history 红；
    再补一条历史新增的明文凭据确认凭据规则也接进了逐提交扫描。
    """
    scanner_rel = "utils/check_distribution.py"
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()

    readme = repo / "README.md"
    readme.write_text("clean readme\n联系人手机 13800000000\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "add phone")
    readme.write_text("clean readme\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-q", "-m", "remove phone")

    repo_scan = subprocess.run(
        [sys.executable, scanner_rel, "--repo", "."],
        cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=120,
    )
    assert repo_scan.returncode == 0, f"前提核对：当前树已改干净，--repo 应为 0：{repo_scan.stdout}"

    hist = subprocess.run(
        [sys.executable, scanner_rel, "--history", f"{base}..HEAD"],
        cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=120,
    )
    assert hist.returncode == 1, f"逐提交历史扫描必须命中已删除的手机号：{hist.stdout}"
    assert "疑似手机号" in hist.stdout
    assert "README.md" in hist.stdout

    # 明文凭据同样要进逐提交扫描（学号/手机号/凭据三类都要覆盖）
    cred_file = repo / "project" / "backend" / "campusnet" / "leak_cred.py"
    cred_file.parent.mkdir(parents=True, exist_ok=True)
    cred_file.write_text('password = "synthetic-value-123"\n', encoding="utf-8")
    _git(repo, "add", str(cred_file.relative_to(repo)))
    _git(repo, "commit", "-q", "-m", "add credential")
    cred_file.unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "drop credential")

    hist2 = subprocess.run(
        [sys.executable, scanner_rel, "--history", f"{base}..HEAD"],
        cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=120,
    )
    assert hist2.returncode == 1
    assert "疑似明文凭据" in hist2.stdout

    # 两个 workflow 的 secrets 块都要真的接上 --history 步骤
    for workflow, job in (("ci.yml", "secrets"), ("release.yml", "verify")):
        run = str(_step(workflow, job, "扫描历史新增内容中的敏感串")["run"])
        assert "check_distribution.py --history" in run
        assert "legacy_base='9e00518'" in run


def test_dev_process_2_history_scan_catches_deleted_local_user_path(tmp_path: Path) -> None:
    """dev-process-2：本机用户路径先加进分发文件再删掉，--history 必须命中。

    当前树扫描 _content_rules 有 LOCAL_USER_PATH，逐提交扫描 _history_line_rules
    却只复刻了学号/手机号/凭据三类：提交后再删的本机路径永久留在公开历史而门禁全绿。
    """
    scanner_rel = "utils/check_distribution.py"
    repo = _make_repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD").strip()

    leak_rel = "project/backend/campusnet/leak_path.py"
    leak = repo / leak_rel
    leak.parent.mkdir(parents=True, exist_ok=True)
    leak.write_text(
        'path = r"C:\\Users\\alice\\Desktop\\campusnet"\n', encoding="utf-8"
    )
    _git(repo, "add", leak_rel)
    _git(repo, "commit", "-q", "-m", "add local user path")
    leak.unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "drop local user path")

    repo_scan = subprocess.run(
        [sys.executable, scanner_rel, "--repo", "."],
        cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=120,
    )
    assert repo_scan.returncode == 0, f"前提核对：当前树已改干净，--repo 应为 0：{repo_scan.stdout}"

    hist = subprocess.run(
        [sys.executable, scanner_rel, "--history", f"{base}..HEAD"],
        cwd=str(repo), capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=120,
    )
    assert hist.returncode == 1, f"逐提交历史扫描必须命中已删除的本机用户路径：{hist.stdout}"
    assert "疑似本机用户路径" in hist.stdout
    assert leak_rel in hist.stdout


# ---------------------------------------------------------------- dev-process-3


def test_dev_process_3_image_tag_step_slugs_slash_branch(tmp_path: Path) -> None:
    """dev-process-3：build-image 的「生成镜像标签」也要把分支名的 '/' slug 成 '-'。"""
    run = str(_step("release.yml", "build-image", "生成镜像标签")["run"])
    slug_line = 'REF_NAME="${REF_NAME//\\//-}"'
    assert slug_line in run, "生成镜像标签缺斜杠替换行"
    assert slug_line in run.split("tags=", 1)[0], "slug 必须在拼 tags 之前执行"

    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("没有 bash，跳过镜像标签实跑")
    out_file = tmp_path / "gh_output.txt"
    cases = {
        "feature/x": "tags=ghcr.io/owner/campusnet:feature-x",
        "release/2.21.0": "tags=ghcr.io/owner/campusnet:release-2.21.0",
        "v2.20.0": "tags=ghcr.io/owner/campusnet:v2.20.0,ghcr.io/owner/campusnet:latest",
        "main": "tags=ghcr.io/owner/campusnet:main,ghcr.io/owner/campusnet:latest",
    }
    for ref, expected in cases.items():
        if out_file.exists():
            out_file.unlink()
        env = os.environ.copy()
        env["GITHUB_REPOSITORY"] = "owner/campusnet"
        env["REF_NAME"] = ref
        env["GITHUB_OUTPUT"] = out_file.as_posix()
        proc = subprocess.run(
            [bash, "-c", run],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
        assert proc.returncode == 0, proc.stderr
        written = out_file.read_text(encoding="utf-8").strip()
        assert written == expected, f"{ref} → {written!r}，期望 {expected!r}"
        for tag in expected.split("tags=", 1)[1].split(","):
            name = tag.rsplit(":", 1)[1]
            assert re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", name), (
                f"Docker tag 非法：{name!r}"
            )


# ---------------------------------------------------------------- dev-process-4


# 独立用例见 test_precommit_hook.py（同文件放暂存区用例更贴近钩子测试）。


# ---------------------------------------------------------------- dev-process-6


def test_dev_process_6_ci_builds_docker_image_on_pr_and_main() -> None:
    """dev-process-6：ci.yml 要真的构建并冒烟镜像，不能只在 tag 的 release 里跑。"""
    ci = _load_workflow("ci.yml")
    assert "docker-build" in ci["jobs"], "ci.yml 缺 docker-build 作业"
    steps = ci["jobs"]["docker-build"]["steps"]
    runs = "\n".join(str(step.get("run", "")) for step in steps)
    assert "docker build -t campusnet-ci ." in runs
    assert "docker run --rm campusnet-ci --version" in runs
    assert "docker run --rm campusnet-ci profiles --validate" in runs
    assert "grep -q '^\\[OK  \\]'" in runs
    # release verify 同样要有构建+冒烟（tag 推上去不触发 ci.yml）
    rel_steps = _load_workflow("release.yml")["jobs"]["verify"]["steps"]
    rel_runs = "\n".join(str(step.get("run", "")) for step in rel_steps)
    assert "docker build -t campusnet-ci ." in rel_runs
    assert "docker run --rm campusnet-ci profiles --validate" in rel_runs


# ---------------------------------------------------------------- dev-process-7


def test_dev_process_7_bundled_plugin_and_packaging_are_compiled_and_run(
    tmp_path: Path,
) -> None:
    """dev-process-7：随包分发的 plugins/notify_echo/main.py 与 packaging/entry.py 进检查面。"""
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    for label, text in (("ci.yml", ci), ("release.yml", release)):
        assert "ruff check project/backend/campusnet utils detection audit plugins packaging" in text, (
            f"{label} 的 ruff 未覆盖 plugins/ packaging/"
        )
        assert "compileall -q project/backend/campusnet utils plugins packaging" in text, (
            f"{label} 的 compileall 未覆盖 plugins/ packaging/"
        )

    for rel in ("plugins/notify_echo/main.py", "packaging/entry.py"):
        source = (ROOT / rel).read_text(encoding="utf-8")
        compile(source, rel, "exec")

    from campusnet import plugins as plugins_mod

    plugin_root = tmp_path / "plugins"
    plugin_root.mkdir()
    shutil.copytree(ROOT / "plugins" / "notify_echo", plugin_root / "notify_echo")
    manifest_path = plugin_root / "notify_echo" / "plugin.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["enabled"] is False, "随包样例默认应禁用（README 教用户先启用）"
    manifest["enabled"] = True
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False), encoding="utf-8")

    results = plugins_mod.run_kind("notify", {"message": "hi"}, directory=plugin_root)
    assert len(results) == 1, "启用后的 notify_echo 应被执行一次"
    result = results[0]
    assert result.name == "notify_echo" and result.kind == "notify"
    assert result.ok, f"notify_echo 执行失败：{result.error}"
    assert result.data.get("ok") is True
    assert result.data.get("echo", {}).get("payload") == {"message": "hi"}


# ---------------------------------------------------------------- dev-process-8


def test_dev_process_8_precommit_config_does_not_use_bare_python() -> None:
    """dev-process-8：.pre-commit-config.yaml 的 system hook 不能写死裸 `python`。"""
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    hooks = [
        hook
        for repo in data.get("repos", [])
        if repo.get("repo") == "local"
        for hook in repo.get("hooks", [])
    ]
    assert len(hooks) == 3, "本地 hook 应为敏感扫描 / ruff / profiles 三条"
    allowed = {"scan", "ruff", "profiles"}
    for hook in hooks:
        entry = str(hook.get("entry", "")).strip()
        assert not entry.startswith("python "), f"hook {hook.get('id')} 仍写死裸 python：{entry}"
        assert entry.startswith("sh utils/pre-commit "), entry
        assert entry.split()[-1] in allowed, f"未知子命令：{entry}"
        assert hook.get("language") == "system"

    wrapper = (ROOT / "utils" / "pre-commit").read_text(encoding="utf-8")
    for marker in ("python3 python", "ruff)", "profiles)", "hook|scan"):
        assert marker in wrapper, f"utils/pre-commit 缺子命令/解释器探测：{marker}"
    sh = shutil.which("sh")
    if sh is not None:
        syntax = subprocess.run(
            [sh, "-n", str(ROOT / "utils" / "pre-commit")],
            capture_output=True, text=True, timeout=30,
        )
        assert syntax.returncode == 0, f"utils/pre-commit 语法错误：{syntax.stderr}"


# ---------------------------------------------------------------- dev-process-11


def test_dev_process_11_wol_vector_matches_backend_power() -> None:
    """dev-process-11：wol_test.dart 的 _backendVector 必须与后端 magic_packet 逐字节相同。

    Dart 侧只拿硬编码常量跟自己的 magicPacket 比，后端改 power.py 不会红；
    这里从 Dart 测试源码抽出向量与端口，直接跟后端 power 模块对比，跨语言钉死。
    """
    from campusnet import power

    dart = (ROOT / "project" / "mobile" / "test" / "wol_test.dart").read_text(encoding="utf-8")
    vector_match = re.search(r"_backendVector\s*=\s*\[(.*?)\];", dart, re.S)
    assert vector_match, "wol_test.dart 里找不到 _backendVector 常量"
    dart_vector = [int(token) for token in re.findall(r"\d+", vector_match.group(1))]
    backend = list(power.magic_packet("AA:BB:CC:DD:EE:FF"))
    assert len(dart_vector) == 102, f"Dart 向量应是 102 字节，实际 {len(dart_vector)}"
    assert dart_vector == backend, "wol_test.dart 的 _backendVector 与后端 magic_packet() 不一致"

    port_match = re.search(r"expect\(\s*wolPort\s*,\s*(\d+)\s*\)", dart)
    assert port_match, "wol_test.dart 里找不到 expect(wolPort, N)"
    assert int(port_match.group(1)) == power.WOL_PORT, "Dart wolPort 与后端 power.WOL_PORT 不一致"
    assert "expect(magicPacket('AA:BB:CC:DD:EE:FF'), _backendVector)" in dart


# ---------------------------------------------------------------- docs-consistency-3


def test_docs_consistency_3_sigma_table_covers_atomic_tmp_and_program_index() -> None:
    """docs-consistency-3：底稿 Sigma 逻辑表要跟规则 yml 的 .tmp 原子名 / program_index 同步。"""
    yaml = pytest.importorskip("yaml")
    doc = THREAT_INTEL_DOC.read_text(encoding="utf-8")

    def rule(rule_id: str) -> dict:
        path = ROOT / "detection" / "rules" / f"{rule_id}.yml"
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        return data

    for rule_id in ("DET-S1-03", "DET-S1-05", "DET-S1-06"):
        detection = rule(rule_id)["detection"]
        tmp_suffixes: list[str] = []
        for selection in detection.values():
            if not isinstance(selection, dict):
                continue
            endswith = selection.get("TargetFilename|endswith")
            values = endswith if isinstance(endswith, list) else [endswith]
            tmp_suffixes += [str(v) for v in values if v and str(v).endswith(".tmp")]
        assert tmp_suffixes, f"{rule_id}.yml 应有 .tmp 原子临时名"
        for suffix in tmp_suffixes:
            assert suffix in doc, f"底稿未同步 {rule_id} 的原子临时名 {suffix}"

    # S5-03：正则同时匹配最终名与 12 位 hex 的 .tmp 原子名
    s5_03 = rule("DET-S5-03")["detection"]
    regex_text = str(s5_03["selection"]["TargetFilename|re"])
    assert r"\.[0-9a-f]{12}\.tmp" in regex_text
    assert "campusnet-credentials.json" in doc
    assert "12 位 hex" in doc and ".tmp" in doc

    # S3-01：loadConfig GET 必须带 program_index=
    s3_01 = rule("DET-S3-01")["detection"]["selection_config"]
    query = str(s3_01["query|contains"])
    assert query == "program_index="
    assert "`loadConfig` GET 且 query 含 `program_index=`" in doc
    assert "`loadConfig` GET，或" not in doc


# ---------------------------------------------------------------- docs-consistency-4/5/6/7


def test_docs_consistency_4_readme_upload_url_semantics_matches_server() -> None:
    """docs-consistency-4：API upload:true 带 url 时与 CLI 一样把 url 当上传端点。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "API 的 `both`/`upload` 不使用 `url`" not in readme
    assert "`upload: true` 与 CLI 的 `--upload --url` 一致：给了 `url` 就作为上传端点" in readme
    assert "`both: true` 的下行可带 `url`、上行固定用默认上传端点" in readme
    server = (ROOT / "project" / "backend" / "campusnet" / "server.py").read_text(encoding="utf-8")
    assert "elif upload_flag:" in server
    upload_branch = server.split("elif upload_flag:", 1)[1].split("elif ", 1)[0]
    assert "speedtest_upload(" in upload_branch
    assert "urls=[explicit_url] if explicit_url else None" in upload_branch, (
        "server.py 的 upload 分支应把非空显式 url 作为上传端点（与 README 口径一致）"
    )


def test_docs_consistency_5_6_7_threat_intel_bootstart_and_s5_row() -> None:
    """docs-consistency-5/6/7：bootstart 安装分支、pythonw 动作名、S5 覆盖矩阵都要与代码一致。"""
    doc = THREAT_INTEL_DOC.read_text(encoding="utf-8")
    # docs-consistency-5：auto 模式下已有任务参数不一致会重新 register_task，任务被禁用会补写 .cmd
    assert "只有 `mode=\"task\"` 才走 `register_task`，且已存在计划任务时沿用而不写启动文件夹" not in doc
    assert "已有任务参数与本次 host/port 不一致时会重新 `register_task`" in doc
    assert "任务被禁用或状态未知时会保留或补写启动文件夹" in doc
    # docs-consistency-6：计划任务动作在 Windows 优先 pythonw.exe
    assert "任务动作是 `python.exe` 带" not in doc
    assert "`pythonw.exe`（同目录无 pythonw.exe 才退回 `python.exe`）" in doc
    assert "`pythonw.exe utils\\run.py serve`（无 pythonw 时 `python.exe`）" in doc
    # docs-consistency-7：S5 行不再写「部分能力未接线」
    assert "中（部分能力未接线）" not in doc
    assert "中（文件擦除仅两处调用点；其余一次性产物尚未接线）" in doc


# ---------------------------------------------------------------- storage-config-5


def test_storage_config_5_restore_artifacts_are_ignored_and_flagged() -> None:
    """storage-config-5：pre-restore 备份与 -wal.old-*/.db-journal 必须进 .gitignore 与门禁。"""
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in (
        "*.pre-restore-*.bak",
        "*.db-journal",
        "*.db-wal.old-*",
        "*.db-shm.old-*",
        "*.db-journal.old-*",
    ):
        assert pattern in gitignore, f".gitignore 缺 {pattern}"

    artifacts = [
        "database/campusnet.db.pre-restore-20261230-160000-123456.bak",
        "database/campusnet.db-wal.old-abc123",
        "database/campusnet.db-shm.old-abc123",
        "database/campusnet.db-journal",
        "database/campusnet.db-journal.old-abc123",
    ]
    for rel in artifacts:
        proc = subprocess.run(
            ["git", "check-ignore", "-q", "--no-index", "--", rel],
            cwd=str(ROOT),
            capture_output=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"{rel} 未被 .gitignore 忽略"

    scanner = _scanner()
    for suffix in (".bak", ".db-journal", ".pem"):
        assert suffix in scanner.SENSITIVE_SUFFIXES, f"扫描器缺后缀 {suffix}"
    for rel in artifacts:
        assert scanner._name_rules(Path(rel)) == ["敏感文件名"], rel

    # workflow 当前树 / 历史模式也覆盖这些形态
    for workflow, job in (("ci.yml", "secrets"), ("release.yml", "verify")):
        current = str(_step(workflow, job, "检查敏感文件是否被提交")["run"])
        history = str(_step(workflow, job, "检查数据库与密钥是否可恢复")["run"])
        for pattern in (
            r"\.db-journal$",
            r"\.pre-restore-.*\.bak$",
            r"\.db-(wal|shm|journal)\.old-",
        ):
            assert pattern in current, f"{workflow} 当前树检查缺 {pattern}"
            assert pattern in history, f"{workflow} 历史检查缺 {pattern}"
