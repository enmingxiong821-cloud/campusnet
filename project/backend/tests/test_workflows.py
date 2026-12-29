"""CI 供应链：workflow 里的 action 必须固定到 commit SHA，依赖与镜像基础层 likewise。"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"
_USES = re.compile(r"uses:\s*([^\s#]+)")


def test_all_workflow_actions_are_pinned_to_sha() -> None:
    offenders: list[str] = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            match = _USES.search(line)
            if not match:
                continue
            action = match.group(1)
            _, _, ref = action.partition("@")
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                offenders.append(f"{path.name}:{number} {action}")
    assert not offenders, "以下 action 未固定到 40 位 commit SHA：\n" + "\n".join(offenders)


def test_dockerfile_base_python_matches_ci_matrix() -> None:
    """审查 P2-43：镜像里的解释器必须在 CI 测试矩阵里跑过，且基础镜像按摘要钉死。

    dependabot 曾把 3.12-slim 连跨两级升到 3.15-slim，矩阵却仍是 3.10/3.12/3.13：
    对外发布的容器跑在 CI 从未执行过的解释器上。以后改 Dockerfile 的 Python
    版本而不同步矩阵，这条用例会先红。
    """
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    from_line = re.search(r"^FROM\s+python:([0-9]+\.[0-9]+)(\S*)", dockerfile, re.M)
    assert from_line, "Dockerfile 应有 FROM python:X.Y-slim..."
    version, suffix = from_line.group(1), from_line.group(2)
    assert re.fullmatch(r"-slim@sha256:[0-9a-f]{64}", suffix), (
        f"基础镜像要按摘要钉死（python:{version}-slim@sha256:<64 位 hex>），当前后缀 {suffix!r}"
    )
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    matrix = re.search(r"python-version:\s*\[([^\]]*)\]", ci)
    assert matrix, "ci.yml 的 python 作业应有 python-version 矩阵"
    versions = re.findall(r"[0-9]+\.[0-9]+", matrix.group(1))
    assert version in versions, f"Dockerfile 的 Python {version} 不在 CI 矩阵 {versions} 里"


def test_workflow_pip_installs_are_pinned() -> None:
    """审查 P2-44：workflow 里不许有未钉版本的 pip install，统一走 requirements-dev.txt。"""
    offenders: list[str] = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#") or "pip install" not in stripped:
                continue
            body = stripped.split("pip install", 1)[1]
            # --upgrade pip 是升级 pip 自身，不算依赖
            body = re.sub(r"--upgrade\s+pip\b", "", body)
            if "-r utils/requirements-dev.txt" in body:
                continue
            for token in body.split():
                if token.startswith("-"):
                    continue
                if "==" not in token:
                    offenders.append(f"{path.name}:{number} {token}")
    assert not offenders, (
        "以下 pip 依赖未钉版本（应写入 utils/requirements-dev.txt 并用 == 钉死）：\n"
        + "\n".join(offenders)
    )


def test_requirements_dev_pins_every_package() -> None:
    """审查 P2-44：requirements-dev 每条依赖都钉精确版本，且覆盖发布用的 pyinstaller。"""
    lines: list[str] = []
    text = (ROOT / "utils" / "requirements-dev.txt").read_text(encoding="utf-8")
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            lines.append(line)
    assert lines
    for line in lines:
        assert re.fullmatch(r"[A-Za-z0-9_.\-]+==[0-9][^\s;]*", line), f"未钉精确版本：{line}"
    names = {line.split("==", 1)[0].lower().replace("_", "-") for line in lines}
    assert {"pytest", "pytest-cov", "pyyaml", "pyinstaller", "ruff", "playwright"} <= names


def test_release_is_drafted_then_published_after_upload() -> None:
    """复核员补充：先 --draft 建 Release → 传齐资产 → 才 --draft=false 公开。

    原来 gh release create 直接建公开 Release 再逐个传资产，中途失败会留下对外
    可见的半成品；顺序反了就等于没修。
    """
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    lines = text.splitlines()

    def command_line(prefix: str) -> int:
        for number, line in enumerate(lines):
            if line.strip().startswith(prefix):
                return number
        raise AssertionError(f"release.yml 里找不到命令：{prefix}")

    create = command_line("gh release create")
    upload = command_line("gh release upload")
    publish = command_line("gh release edit")
    assert create < upload < publish, "必须先建 draft、再传资产、最后才公开"
    assert "--draft" in lines[create] and "--draft=false" not in lines[create]
    assert "--draft=false" in lines[publish]
    assert "concurrency:" in text  # 同一 tag 的重跑要排队，不并发传资产


def test_container_image_is_smoke_tested() -> None:
    """审查 P2-43：build-image 构建完要在镜像里真跑一次解释器，而不是只看构建绿。"""
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "冒烟验证镜像" in text
    assert "docker run --rm campusnet-smoke:ci --version" in text


def test_release_accepts_prerelease_tag_and_marks_prerelease() -> None:
    """审查 P3-63：rc/beta/alpha 后缀先剥掉再与 __version__ 比对，且 Release 标 prerelease。"""
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "s/[-.](alpha|beta|rc)[-.0-9]*$//" in text
    assert "--prerelease" in text
    # 与 workflow 里的 sed 规则等价：带后缀的 tag 剥成主干，正式版原样
    for tag, base in [
        ("2.13.0-rc1", "2.13.0"),
        ("2.13.0-beta.2", "2.13.0"),
        ("2.13.0-alpha", "2.13.0"),
        ("2.13.0", "2.13.0"),
    ]:
        assert re.sub(r"[-.](alpha|beta|rc)[-.0-9]*$", "", tag) == base


def test_download_artifact_comment_matches_pinned_v8() -> None:
    """审查 P3-57：注释不能再说「故意留在 v4」——三处 pin 实际都是 v8。"""
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "故意留在 v4" not in text
    assert "download-artifact" in text and "# v8" in text


def test_secrets_history_scan_covers_same_patterns_as_current_check() -> None:
    """审查 P3-61：历史扫描要覆盖当前文件检查的同一组敏感模式。"""
    text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    for pattern in [
        r"(^|/)\.env$",
        r"(^|/)config\.json$",
        r"\.key$",
        r"\.api-token$",
        r"\.db$",
        r"\.db-wal$",
        r"\.db-shm$",
        r"(^|/)database/backup/",
    ]:
        assert pattern in text, f"历史扫描缺少模式 {pattern}"


def test_secrets_workflow_blocks_audit_artifacts_and_host_identifiers() -> None:
    """dev-process-3/4：历史扫描补上审计产物文件名与主机标识内容模式。

    原来只认凭据类文件名，audit/evidence.json、audit/workpaper.md（已在历史里）
    与主机名/SID 内容全部永远放行。模式必须是通用形态，不能把真实主机名/SID
    字面量写进 workflow。
    """
    text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    for pattern in [r"(^|/)audit/evidence\.json$", r"(^|/)audit/workpaper\.md$"]:
        assert pattern in text, f"历史扫描缺少审计产物模式 {pattern}"
    assert "S-1-5-21-[0-9-]" in text, "缺少 SID 形态的通用正则"
    assert "<UserId>" in text, "缺少 <UserId> 域账号形态的通用正则"
    # 合成夹具（脱敏器单测）走豁免路径，其余文件一律扫描
    assert "audit/test_audit_verify.py" in text
    assert not re.search(r"S-1-5-21-\d", text), "workflow 不得嵌入具体 SID 字面量"


def test_release_verify_matrix_matches_ci_matrix() -> None:
    """dev-process-1：发布前校验必须覆盖与 ci.yml 相同的 OS × Python 六格矩阵。

    原先 verify 只有 ubuntu-latest + 3.12 一格（1/6 矩阵）：tag 提交 ad8ab4b 的
    Windows Python 3.10 在 CI 是红的，verify 却绿着放行了 v2.15.0 Release。
    """
    yaml = pytest.importorskip("yaml")
    ci = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    release = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
    ci_matrix = ci["jobs"]["python"]["strategy"]["matrix"]
    verify = release["jobs"]["verify"]
    assert verify["strategy"]["matrix"] == ci_matrix
    assert verify["runs-on"] == "${{ matrix.os }}"
    steps = verify["steps"]
    setup_python = [
        step
        for step in steps
        if str(step.get("uses", "")).startswith("actions/setup-python@")
    ]
    assert setup_python
    assert setup_python[0]["with"]["python-version"] == "${{ matrix.python-version }}"
    # 收集/校验/打包/上传只能跑一格，否则六格互相覆盖同名 artifact
    guarded = [
        step
        for step in steps
        if str(step.get("uses", "")).startswith("actions/upload-artifact@")
        or step.get("name") in {"收集分发文件", "校验包内无凭据", "打包"}
    ]
    assert guarded
    for step in guarded:
        assert "matrix.os == 'ubuntu-latest'" in str(step.get("if", "")), step.get("name")
        assert "matrix.python-version == '3.12'" in str(step.get("if", "")), step.get("name")
    # needs 关系不能断：矩阵任意一格红都不放行下游
    assert release["jobs"]["build-binary"]["needs"] == "verify"
    assert {"verify", "build-binary", "build-image", "build-apk"} <= set(
        release["jobs"]["release"]["needs"]
    )


def test_release_tag_sha_is_verified_and_post_publish_check_is_non_fatal() -> None:
    """dev-process-2：公开前核对远端 tag 仍指向触发提交；公开后的回读只告警不判败。

    v2.15.0 的 tag 被挪过两次，已公开的 Release 又因末行回读报错把成功的一轮
    标成 failure，只能删 Release 再挪 tag 重来。
    """
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    lines = text.splitlines()
    publish = next(
        index
        for index, line in enumerate(lines)
        if line.strip().startswith("gh release edit") and "--draft=false" in line
    )
    guards = [
        index
        for index, line in enumerate(lines)
        if "repos/${GITHUB_REPOSITORY}/commits/${TAG}" in line and "gh api" in line
    ]
    assert guards, "release.yml 应比对远端 tag 指向的提交与 GITHUB_SHA"
    assert max(guards) < publish, "tag sha 核对必须在 --draft=false 之前"
    assert "GITHUB_SHA" in text
    post_lines = [
        line for line in lines[publish + 1 :] if "gh release view" in line
    ]
    assert post_lines, "公开后应保留一次回读记录"
    assert any("||" in line and "::warning::" in line for line in post_lines), (
        "公开后的回读必须是非致命告警，不能把已成功发布的一轮标成 failure"
    )


def test_tailscale_sidecar_image_is_pinned() -> None:
    """审查 P3-55：高权限 sidecar 不能跟可动 :latest，必须钉版本 + 摘要。"""
    text = (ROOT / "docker-compose.tailscale.yml").read_text(encoding="utf-8")
    assert "tailscale/tailscale:latest" not in text
    match = re.search(r"image:\s*tailscale/tailscale:(v[0-9.]+)@sha256:([0-9a-f]{64})", text)
    assert match, "tailscale 镜像应写成 tailscale/tailscale:vX.Y.Z@sha256:<64 位 hex>"


def test_docs_test_commands_match_ci() -> None:
    """dev-process-6：AGENTS.md / PR 模板 / CONTRIBUTING 的测试命令必须与 ci.yml 一致。

    上一轮只改了 CONTRIBUTING，AGENTS.md 与 PR 模板仍写缺 detection/audit 的旧命令；
    三处文档与 ci.yml 从此由这条用例一起钉住。
    """
    full = "python -m pytest project/backend/tests detection audit -q"
    stale = "python -m pytest project/backend/tests -q"
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert full in ci, "ci.yml 的 Python 测试步骤应带 detection audit 两个目录"
    for rel in ("AGENTS.md", ".github/pull_request_template.md", "CONTRIBUTING.md", "README.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert full in text, f"{rel} 的测试命令缺 detection/audit 目录"
        assert stale not in text, f"{rel} 仍是缺 detection/audit 的旧测试命令"
    # dev-process-3：公开文档不再以本机 _tmp/ 参考项目为理由；通用措辞扩到 CONTRIBUTING/README
    for rel in ("AGENTS.md", "CONTRIBUTING.md", "README.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "参考项目源码" not in text, f"{rel} 仍以本机 _tmp/ 参考项目源码为理由"
        assert "请显式列出测试目录" in text, f"{rel} 缺少通用的测试目录说明"


def test_release_notes_come_from_changelog_section() -> None:
    """dev-process-9：Release 说明取 CHANGELOG.md 的本版本段，--generate-notes 只作兜底。

    v2.15.0 的 Release 正文只有 Full Changelog 链接：--generate-notes 依赖 PR label，
    而本仓直推 main 没有 PR。改为 awk 截取 ^## [version] 段传 --notes-file。
    """
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "--notes-file" in text, "Release 说明应传 --notes-file"
    assert "CHANGELOG.md" in text
    assert 'index($0, "## [" ver "]") == 1' in text, "截取应按版本段头锚定"
    assert 'index($0, "## [") == 1' in text, "截取应到下一个 ## [ 段头为止"
    lines = text.splitlines()
    create = next(line for line in lines if line.strip().startswith("gh release create"))
    assert "--generate-notes" not in create, "gh release create 不应再无条件 --generate-notes"
    assert "--draft" in create
    # 与 workflow 的 awk 规则等价：对 CHANGELOG 的最新已发布段做同一截取，结果非空
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    versions = re.findall(r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]", changelog, re.M)
    assert versions, "CHANGELOG.md 应有已发布版本段"
    header = f"## [{versions[0]}]"
    section: list[str] = []
    active = False
    for line in changelog.splitlines():
        if line.startswith(header):
            active = True
            continue
        if active and line.startswith("## ["):
            break
        if active:
            section.append(line)
    assert "\n".join(section).strip(), f"CHANGELOG.md 的 {header} 段截出来是空的"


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
    )
    assert proc.returncode == 0, f"git {' '.join(args)} 失败: {proc.stderr}"
    return proc.stdout


def test_host_identifier_history_scan_is_per_commit_not_net_diff(tmp_path: Path) -> None:
    """dev-process-1 回归：主机标识历史扫描必须逐提交看 `+` 行，不能只比两端净 diff。

    净 diff 的盲区：提交 A 加入含 SID 形态串的文件、提交 B 再删掉，`git diff A..B`
    的 `+` 行命中 0，但泄漏 blob 仍留在公开历史里。这里先在临时仓库复现该场景，
    再断言 ci.yml（以及 release.yml 同款步骤）不再用净 diff、基线已推到 9e00518。
    """
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert 'git diff "${legacy_base}..HEAD"' not in ci, "主机标识历史扫描不能退回两端净 diff"
    assert "legacy_base='9e00518'" in ci, "基线应推到 9e00518（避开 32259e8 的已知假阳性）"
    assert 'git log -p --format= "${legacy_base}..HEAD"' in ci, "应按提交扫 git log -p 的新增行"
    release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    if "扫描当前树与历史中的主机标识" in release:
        assert 'git diff "${legacy_base}..HEAD"' not in release
        assert 'git log -p --format= "${legacy_base}..HEAD"' in release

    pattern = r"S-1-5-21-[0-9-]{6,}|<UserId>[^<]*\\user</UserId>"
    leak = "-".join(["S-1-5-21", "1001", "1002", "1003", "500"])  # 合成值，不落整串字面量
    repo = tmp_path / "hostscan_repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD").strip()
    leak_file = repo / "leak.txt"
    leak_file.write_text(leak + "\n", encoding="utf-8")
    _git(repo, "add", "leak.txt")
    _git(repo, "commit", "-q", "-m", "add leak")
    leak_file.unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "remove leak")

    def plus_hits(patch: str) -> int:
        return sum(1 for line in patch.splitlines() if line.startswith("+") and re.search(pattern, line))

    net = _git(repo, "diff", f"{base}..HEAD", "--", ".", ":!audit/test_audit_verify.py")
    per_commit = _git(repo, "log", "-p", "--format=", f"{base}..HEAD", "--", ".", ":!audit/test_audit_verify.py")
    assert plus_hits(net) == 0, "前提核对：净 diff 本来就看不见先加后删"
    assert plus_hits(per_commit) >= 1, "逐提交 git log -p 必须仍能看到后来被删掉的 `+` 行"


def test_release_verify_covers_every_ci_job_gate() -> None:
    """dev-process-2：发布前 verify 必须覆盖 ci.yml 每个作业的门禁，不只是六格矩阵。

    上次只同步了 python 矩阵：tag 推上去不触发 ci.yml（只监听 push main），
    ruff lint 与 console-browser 真浏览器交互就成了发布门禁的缺口。
    """
    yaml = pytest.importorskip("yaml")
    ci = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    release = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
    steps = release["jobs"]["verify"]["steps"]
    runs = "\n".join(str(step.get("run", "")) for step in steps)
    names = "\n".join(str(step.get("name", "")) for step in steps)
    gates = {
        "lint": [
            "python -m ruff check project/backend/campusnet utils detection audit",
            "python utils/run.py profiles --validate",
        ],
        "python": [
            "python -m compileall -q project/backend/campusnet utils",
            "python -m pytest project/backend/tests detection audit -q",
            "--cov-fail-under=90",
        ],
        "console-browser": [
            "python -m playwright install --with-deps chromium",
            "python -m pytest project/backend/tests/test_console_browser.py -q",
        ],
        "extension": [
            "node --check project/frontend/extension/background.js",
            "project/frontend/extension/manifest.json",
            "node project/frontend/extension/test-background.js",
        ],
        "secrets": [
            "git ls-files --error-unmatch",
            "legacy_base='9e00518'",
            "python utils/check_distribution.py --repo .",
        ],
    }
    assert set(gates) == set(ci["jobs"]), "ci.yml 新增作业时，release verify 要补上对应门禁并更新本表"
    for job, commands in gates.items():
        for command in commands:
            assert command in runs, f"release.yml 的 verify 缺 ci.yml {job} 作业的门禁：{command}"
    assert "扫描当前树与历史中的主机标识" in names
    # 控制台浏览器交互那步必须显式设 CAMPUSNET_BROWSER_CHANNEL，否则 4 个用例全 skip
    browser = [step for step in steps if "test_console_browser.py" in str(step.get("run", ""))]
    assert browser, "release verify 缺 test_console_browser.py 步骤"
    assert any(str(step.get("env", {}).get("CAMPUSNET_BROWSER_CHANNEL")) == "chromium" for step in browser)


def test_contributing_redline_lists_collab_memory_like_agents() -> None:
    """docs-consistency-4：CONTRIBUTING 的入库红线要与 AGENTS.md/.gitignore 同口径。"""
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    for item in ("`_tmp/`", "`交付文件/`", "`协作记忆/`"):
        assert item in agents, f"AGENTS.md 红线清单缺 {item}"
        assert item in contributing, f"CONTRIBUTING 入库红线缺 {item}"
    assert "协作记忆/" in gitignore


def test_readme_changelog_unreleased_wording_matches_changelog() -> None:
    """dev-process-3：README 不能指向 CHANGELOG 里不存在的 `## 未发布` 段头。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "`## 未发布`" not in readme, "README 仍指向不存在的 `## 未发布` 段头"
    assert "「未发布」一节" in readme, "README 应使用 CHANGELOG 开头的「未发布」一节口径"
    assert "**未发布**" in changelog, "CHANGELOG 开头的口径应与 README 一致"
