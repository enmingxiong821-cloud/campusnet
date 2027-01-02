"""CI 供应链：workflow 里的 action 必须固定到 commit SHA，依赖与镜像基础层 likewise。"""

from __future__ import annotations

import json
import os
import re
import shutil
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


def test_apk_artifact_name_matches_release_expectation_for_prerelease_tags() -> None:
    """round5 dev-process-1：build-apk 的 APK 命名必须与 release job 的期望同源。

    原来 build-apk 用 campusnet.__version__（verify 只接受纯 x.y.z）命名 APK，
    release job 却按带 rc/beta 后缀的 GITHUB_REF_NAME#v 去找 campusnet-${VERSION}.apk：
    任何预发布 tag 都必卡在「缺少安卓安装包」，工作流自己推荐的 rc 演练链路走不通。
    """
    release = _load_workflow("release.yml")["jobs"]
    apk_step = next(
        step for step in release["build-apk"]["steps"] if step.get("name") == "构建 APK"
    )
    run = str(apk_step["run"])
    lines = [line.strip() for line in run.splitlines()]
    # tag 触发用 ${GITHUB_REF_NAME#v}（含 rc/beta 后缀）；只有 workflow_dispatch
    # 干跑（GITHUB_REF_TYPE 不是 tag）才回退到代码里的 __version__。
    tag_branch = lines.index('if [ "$GITHUB_REF_TYPE" = "tag" ]; then')
    assert lines[tag_branch + 1] == 'VERSION="${GITHUB_REF_NAME#v}"', (
        "build-apk 在 tag 触发时必须用 tag 版本（含预发布后缀）命名 APK"
    )
    else_index = lines.index("else", tag_branch)
    assert "campusnet.__version__" in lines[else_index + 1], (
        "只有非 tag（workflow_dispatch 干跑）才回退到 __version__"
    )
    assert lines[else_index + 2] == "fi"
    assert '"../../out/campusnet-${VERSION}.apk"' in run

    publish_step = next(
        step for step in release["release"]["steps"] if step.get("name") == "发布"
    )
    publish_run = str(publish_step["run"])
    assert 'VERSION="${GITHUB_REF_NAME#v}"' in publish_run
    assert "dist/apk/campusnet-${VERSION}.apk" in publish_run
    assert '"campusnet-${VERSION}.apk"' in publish_run

    # 在真实 sh 里跑一遍 build-apk 的版本解析分支：预发布 tag 下产出名必须与
    # release job 的期望名一致（旧实现产出 2.19.0，期望 2.19.0-rc1，必挂）。
    sh = shutil.which("sh")
    if sh is not None:
        block = "\n".join(lines[tag_branch : else_index + 3])
        for tag in ("v2.19.0", "v2.19.0-rc1", "v2.19.0-beta.2"):
            env = dict(os.environ)
            env.update({"GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": tag})
            proc = subprocess.run(
                [sh, "-c", block + '\nprintf "%s" "$VERSION"'],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            assert proc.returncode == 0, proc.stderr
            version = proc.stdout.strip()
            assert version == tag[1:], f"{tag} 应直接剥掉 v 前缀作为 APK 版本"
            assert f"campusnet-{version}.apk" == f"campusnet-{tag[1:]}.apk"


def test_release_jobs_wait_for_verify_and_only_publish_on_tags() -> None:
    """round5 dev-process-5：verify 不过不放行下游；镜像只在 tag 时推送。

    原来只有 build-binary 的 needs 与 release 的 needs 集合被断言：build-apk /
    build-image 的 needs: verify 与 release 的 if 条件删掉时守卫仍全绿。
    """
    jobs = _load_workflow("release.yml")["jobs"]
    for name in ("build-binary", "build-apk", "build-image"):
        assert jobs[name]["needs"] == "verify", f"{name} 必须 needs: verify，verify 红时不能跑"
        cond = str(jobs[name].get("if", ""))
        assert "startsWith(github.ref, 'refs/tags/v')" in cond, f"{name} 缺 tag 条件"
        assert "workflow_dispatch" in cond, f"{name} 应保留 workflow_dispatch 干跑入口"
    assert set(jobs["release"]["needs"]) == {
        "verify",
        "build-binary",
        "build-image",
        "build-apk",
    }
    release_if = str(jobs["release"].get("if", ""))
    assert release_if.strip() == "startsWith(github.ref, 'refs/tags/v')", (
        "release job 只能在 tag 上跑：删掉条件后 workflow_dispatch 干跑会拿分支名去 gh release create"
    )
    image_steps = jobs["build-image"]["steps"]
    push_steps = [
        step
        for step in image_steps
        if str(step.get("uses", "")).startswith("docker/build-push-action@")
    ]
    assert push_steps, "build-image 缺 docker/build-push-action 步骤"
    push = str(push_steps[0].get("with", {}).get("push", "")).strip()
    assert push == "${{ startsWith(github.ref, 'refs/tags/v') }}", (
        "镜像 push 开关必须绑 tag：写死 true 会在 workflow_dispatch 干跑时把镜像推到 GHCR"
    )
    login_steps = [step for step in image_steps if step.get("name") == "登录 GHCR"]
    assert login_steps, "build-image 缺登录 GHCR 步骤"
    assert str(login_steps[0].get("if", "")).strip() == "startsWith(github.ref, 'refs/tags/v')", (
        "登录 GHCR 只能在 tag 上进行"
    )


def test_release_source_zip_ships_plugins_referenced_by_readme() -> None:
    """round5 dev-process-4：README 指向的 plugins/ 必须随源码 zip 发。"""
    verify_steps = _load_workflow("release.yml")["jobs"]["verify"]["steps"]
    collect = next(step for step in verify_steps if step.get("name") == "收集分发文件")
    run = str(collect["run"])
    cp_lines = [line for line in run.splitlines() if line.strip().startswith("cp -r ")]
    assert any(" plugins " in f" {line} " for line in cp_lines), (
        "收集分发文件的 cp -r 清单里缺 plugins（README 让用户看 plugins/README.md）"
    )
    assert 'test -f "dist/${NAME}/plugins/README.md"' in run, (
        "收集后应断言 plugins/README.md 真的在包里"
    )
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "plugins/README.md" in readme
    assert (ROOT / "plugins" / "README.md").is_file()


def test_pr_template_relative_links_resolve_from_repo_root() -> None:
    """round5 dev-process-7：PR 正文里的相对链接以仓库根解析，不能写 ../。"""
    template = (ROOT / ".github" / "pull_request_template.md").read_text(encoding="utf-8")
    assert "](../" not in template, "PR 正文里的 ../ 相对链接会指向仓库外（404）"
    assert "[CONTRIBUTING.md](CONTRIBUTING.md)" in template
    assert (ROOT / "CONTRIBUTING.md").is_file()


def _top_level_commands(script: str) -> list[str]:
    lines = [
        line
        for line in script.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not lines:
        return []
    indent = min(len(line) - len(line.lstrip()) for line in lines)
    return [line for line in lines if len(line) - len(line.lstrip()) == indent]


def test_release_verify_multi_command_steps_do_not_swallow_failures() -> None:
    """round5 dev-process-8：verify 的多命令 run 块不能依赖 Windows pwsh 的末命令退出码。

    GitHub 在 pwsh 上只在脚本末尾附加 `exit $LASTEXITCODE`——只按最后一条原生
    命令判定成败，前面失败会被后面成功的命令盖掉（manifest.json 非法 JSON、
    pip install 失败在 Windows 三格曾因此被吞）。口径：全矩阵都跑的步骤要么只有
    一条命令，要么显式 shell: bash（bash 模板带 -eo pipefail）；只在 ubuntu 3.12
    单格跑的门禁走默认 bash，不受 pwsh 语义影响。
    """
    steps = _load_workflow("release.yml")["jobs"]["verify"]["steps"]
    offenders = []
    for step in steps:
        run = step.get("run")
        if not run:
            continue
        if "matrix.os ==" in str(step.get("if", "")):
            continue
        if str(step.get("shell", "")).strip() == "bash":
            continue
        commands = _top_level_commands(str(run))
        if len(commands) > 1:
            offenders.append(f"{step.get('name')}: {len(commands)} 条命令无 shell: bash")
    assert not offenders, (
        "以下 verify 步骤在 Windows 格走默认 pwsh，多命令 run 块只认最后一条的退出码：\n"
        + "\n".join(offenders)
    )
    # 扩展三条命令必须各占独立 step（与 ci.yml 的 extension 作业同款）
    names = [step.get("name") for step in steps]
    for expected in ("扩展：后台脚本语法检查", "扩展：manifest JSON 合法性", "扩展：逻辑测试"):
        assert expected in names, f"release verify 缺独立步骤：{expected}"


def test_download_artifact_comment_matches_pinned_v8() -> None:
    """审查 P3-57：注释不能再说「故意留在 v4」——三处 pin 实际都是 v8。"""
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    assert "故意留在 v4" not in text
    assert "download-artifact" in text and "# v8" in text


def test_secrets_history_scan_covers_same_patterns_as_current_check() -> None:
    """审查 P3-61 + round5 dev-process-6 + review6 dev-process-2/3：当前树与历史同一套口径。

    签名材料（*.jks / *.keystore / key.properties）、移动端构建产物（*.apk /
    *.aab）、本地运行产物（*.log / .coverage）与入库红线目录（_tmp/、交付文件/、
    协作记忆/）与 release 的包内检查同口径：只有把它们放进 PR/main 门禁，才能避免
    被 git add -f 的凭据先进入公开历史。

    dev-process-2：当前树逐个 `git ls-files --error-unmatch <pathspec>` 时，无通配
    且无斜杠的 pathspec 只按仓库根匹配（a/b/.env 之类嵌套路径永远漏判）；现改为对
    git ls-files 全量路径做与历史扫描相同的 (^|/) 正则匹配，两段循环必须同步。
    """
    text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert "git ls-files --error-unmatch" not in text, "当前树检查不能退回只认仓库根的 pathspec 匹配"
    patterns = [
        r"(^|/)\.env$",
        r"(^|/)config\.json$",
        r"\.key$",
        r"\.api-token$",
        r"\.db$",
        r"\.db-wal$",
        r"\.db-shm$",
        r"\.db-journal$",
        r"(^|/)database/backup/",
        # dev-process-1：.gitignore 声明只留本地的 TLS 私钥目录、*.pem 与门户网络快照。
        r"(^|/)database/tls/",
        r"\.pem$",
        r"(^|/)doc/网络详情-.*\.md$",
        # dev-process-1：.gitignore:36 的 nul。
        r"(^|/)nul$",
        # storage-config-5：db-restore 的整库备份与还原时改名的旧旁挂文件。
        r"\.pre-restore-.*\.bak$",
        r"\.db-(wal|shm|journal)\.old-",
        r"\.log$",
        r"(^|/)\.coverage$",
        r"(^|/)key\.properties$",
        r"\.jks$",
        r"\.keystore$",
        r"\.apk$",
        r"\.aab$",
        r"(^|/)(_tmp|交付文件|协作记忆)/",
        # dev-process-3：本机私有敏感标识清单只留本地，git add -f 也要拦下。
        r"(^|/)utils/local_sensitive\.txt$",
        # storage-config-4：浏览器登录失败截图（database/logs/ 与 *-fail-*.png）。
        r"(^|/)database/logs/",
        r"-fail-.*\.png$",
    ]
    current_start = text.index("检查敏感文件是否被提交")
    history_start = text.index("检查数据库与密钥是否可恢复")
    host_start = text.index("扫描当前树与历史中的主机标识")
    current_block = text[current_start:history_start]
    history_block = text[history_start:host_start]
    for pattern in patterns:
        assert pattern in text, f"敏感文件扫描缺少模式 {pattern}"
        assert f"'{pattern}'" in current_block, f"当前树检查缺少模式 {pattern}"
        assert f"'{pattern}'" in history_block, f"历史扫描缺少模式 {pattern}"
    # 中文目录名不被 git 八进制转义，红线目录正则才匹配得到（两个步骤都要设）。
    assert "git config core.quotepath false" in current_block
    assert "git config core.quotepath false" in history_block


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
    """dev-process-6：AGENTS.md / PR 模板 / CONTRIBUTING / README / 自测指南 的命令须与 ci.yml 一致。

    上一轮只改了 CONTRIBUTING，AGENTS.md 与 PR 模板仍写缺 detection/audit 的旧命令；
    docs-consistency-1：doc/自测指南.md 也漏了 detection/audit，补进同一份清单由这条用例钉住。
    """
    full = "python -m pytest project/backend/tests detection audit -q"
    stale = "python -m pytest project/backend/tests -q"
    stale_backslash = "python -m pytest project\\backend\\tests -q"
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    assert full in ci, "ci.yml 的 Python 测试步骤应带 detection audit 两个目录"
    for rel in (
        "AGENTS.md",
        ".github/pull_request_template.md",
        "CONTRIBUTING.md",
        "README.md",
        "doc/自测指南.md",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert full in text, f"{rel} 的测试命令缺 detection/audit 目录"
        assert stale not in text, f"{rel} 仍是缺 detection/audit 的旧测试命令"
        assert stale_backslash not in text, f"{rel} 仍是缺 detection/audit 的旧测试命令（反斜杠写法）"
    # dev-process-5：pyproject 的 testpaths 已把裸 pytest 限定到这三个目录，
    # 文档改成如实口径，不再说不存在的「临时目录/子模块」失败模式。
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'testpaths = ["project/backend/tests", "detection", "audit"]' in pyproject
    for rel in ("AGENTS.md", "CONTRIBUTING.md", "README.md"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert "参考项目源码" not in text, f"{rel} 仍以本机 _tmp/ 参考项目源码为理由"
        assert "testpaths" in text, f"{rel} 缺少 testpaths 口径的说明"
        assert "请显式列出测试目录" not in text, f"{rel} 仍把不成立的裸 pytest 警告钉死"
        assert "临时目录/子模块" not in text, f"{rel} 仍说不存在的临时目录/子模块问题"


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
    """dev-process-2 + review6 dev-process-4：发布前 verify 与 ci.yml 互相覆盖每个作业的门禁。

    上次只同步了 python 矩阵：tag 推上去不触发 ci.yml（只监听 push main），
    ruff lint 与 console-browser 真浏览器交互就成了发布门禁的缺口。
    review6 dev-process-4：旧实现只拿 release 的 verify steps 比对命令，ci.yml 自己
    删掉 --cov-fail-under=90、ruff 或浏览器 env 时本测试仍全绿——现在两个方向都断言：
    每条门禁命令必须同时出现在 ci.yml 对应作业与 release verify 里，且两侧的
    test_console_browser.py 步骤都必须显式设 CAMPUSNET_BROWSER_CHANNEL=chromium。
    """
    yaml = pytest.importorskip("yaml")
    ci = yaml.safe_load((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
    release = yaml.safe_load((WORKFLOWS / "release.yml").read_text(encoding="utf-8"))
    steps = release["jobs"]["verify"]["steps"]
    runs = "\n".join(str(step.get("run", "")) for step in steps)
    names = "\n".join(str(step.get("name", "")) for step in steps)
    ci_runs = "\n".join(
        str(step.get("run", ""))
        for job in ci["jobs"].values()
        for step in job.get("steps", [])
    )
    gates = {
        "lint": [
            # dev-process-7：随包分发的 plugins/ 与 packaging/ 也进 ruff。
            "python -m ruff check project/backend/campusnet utils detection audit plugins packaging",
            "python utils/run.py profiles --validate",
        ],
        "python": [
            "python -m compileall -q project/backend/campusnet utils plugins packaging",
            "python -m pytest project/backend/tests detection audit -q",
            "--cov-fail-under=90",
        ],
        "console-browser": [
            "python -m playwright install --with-deps chromium",
            # tests-quality-1：同一步已装 Chromium 且设 CAMPUSNET_BROWSER_CHANNEL，
            # 一并收集 test_review7_g8.py（768px 浏览器回归不再永远 skip）。
            "python -m pytest project/backend/tests/test_console_browser.py project/backend/tests/test_review7_g8.py -q",
        ],
        "extension": [
            "node --check project/frontend/extension/background.js",
            "project/frontend/extension/manifest.json",
            "node project/frontend/extension/test-background.js",
        ],
        "secrets": [
            "(^|/)(_tmp|交付文件|协作记忆)/",
            "legacy_base='9e00518'",
            "python utils/check_distribution.py --repo .",
            # dev-process-2：内容型规则也要逐提交扫历史新增行。
            "python utils/check_distribution.py --history",
            # dev-process-1：database/tls、*.pem、日志快照与 nul 文件名门禁。
            "(^|/)database/tls/",
            "(^|/)doc/网络详情-.*\\.md$",
        ],
        # dev-process-6：Dockerfile/.dockerignore/compose 改动在 PR/main 真的构建并冒烟。
        "docker-build": [
            "docker build -t campusnet-ci .",
            "docker run --rm campusnet-ci --version",
            "docker run --rm campusnet-ci profiles --validate",
        ],
    }
    assert set(gates) == set(ci["jobs"]), "ci.yml 新增作业时，release verify 要补上对应门禁并更新本表"
    for job, commands in gates.items():
        for command in commands:
            assert command in ci_runs, f"ci.yml 的 {job} 作业缺门禁：{command}"
            assert command in runs, f"release.yml 的 verify 缺 ci.yml {job} 作业的门禁：{command}"
    assert "扫描当前树与历史中的主机标识" in names
    # 控制台浏览器交互那步必须显式设 CAMPUSNET_BROWSER_CHANNEL，否则 4 个用例全 skip。
    # review6 dev-process-4：ci.yml 与 release.yml 两侧都要钉住，不能只查 release。
    for label, workflow in (("ci.yml", ci), ("release.yml", release)):
        browser = [
            step
            for job in workflow["jobs"].values()
            for step in job.get("steps", [])
            if "test_console_browser.py" in str(step.get("run", ""))
        ]
        assert browser, f"{label} 缺 test_console_browser.py 步骤"
        assert any(
            str(step.get("env", {}).get("CAMPUSNET_BROWSER_CHANNEL")) == "chromium"
            for step in browser
        ), f"{label} 的 test_console_browser.py 步骤缺 CAMPUSNET_BROWSER_CHANNEL=chromium"
        # tests-quality-1：test_review7_g8.py 的浏览器回归依赖同一环境变量，
        # 必须与 test_console_browser.py 在同一步里收集，否则缺变量永远 skip。
        assert any(
            "project/backend/tests/test_review7_g8.py" in str(step.get("run", ""))
            for step in browser
        ), f"{label} 的浏览器步骤缺 test_review7_g8.py"


def test_contributing_redline_lists_collab_memory_like_agents() -> None:
    """docs-consistency-4 + review9/review10 dev-process-2：入库红线要与 AGENTS/.gitignore/CI 同口径。"""
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    agents = (ROOT / "AGENTS.md").read_text(encoding="utf-8")
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    template = (ROOT / ".github" / "pull_request_template.md").read_text(encoding="utf-8")
    for item in ("`_tmp/`", "`交付文件/`", "`协作记忆/`"):
        assert item in agents, f"AGENTS.md 红线清单缺 {item}"
        assert item in contributing, f"CONTRIBUTING 入库红线缺 {item}"
    assert "协作记忆/" in gitignore
    # review10 dev-process-2：CI 当前树门禁（ci.yml 的 `for pattern in ...; do` +
    # `if git ls-files | grep -Eq`）里的每一条模式都要在三份文档里有对应写法，映射
    # 表与门禁模式清单双向一一对应：门禁加模式而文档没跟（或反过来映射表留了门禁
    # 已删的旧项）这里都会红。旧用例只列了 11 个词，audit/evidence.json、*.db-wal、
    # *.pre-restore-*.bak、*.db-*.old-* 等 7 项漏了也不红。
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    gate = re.search(
        r"for pattern in ([^\n]+?); do\s*\n\s*if git ls-files \| grep -Eq", ci
    )
    assert gate, "ci.yml 里找不到当前树敏感文件名门禁（for pattern in ... 后接 git ls-files）"
    patterns = re.findall(r"'([^']*)'", gate.group(1))
    assert len(patterns) >= 20, f"从 ci.yml 抽出的门禁模式太少：{patterns}"
    aligned: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
        r"\.db$": (("database/*.db",), ("database/campusnet.db",)),
        r"\.db-wal$": (("*.db-wal",), ("database/campusnet.db-wal",)),
        r"\.db-shm$": (("*.db-shm",), ("database/campusnet.db-shm",)),
        r"\.db-journal$": (("*.db-journal",), ("database/campusnet.db-journal",)),
        r"(^|/)\.env$": ((".env",), ("project/.env",)),
        r"\.key$": (("*.key",), ("project/backend/campusnet/api.key",)),
        r"\.pem$": (("*.pem",), ("database/tls/server.pem",)),
        r"\.api-token$": (("*.api-token",), ("utils/campus.api-token",)),
        r"(^|/)config\.json$": (("config.json",), ("config.json",)),
        r"(^|/)audit/evidence\.json$": (("audit/evidence.json",), ("audit/evidence.json",)),
        r"(^|/)audit/workpaper\.md$": (("audit/workpaper.md",), ("audit/workpaper.md",)),
        r"(^|/)database/backup/": (
            ("database/backup/",),
            ("database/backup/campusnet.db",),
        ),
        r"(^|/)database/tls/": (("database/tls/",), ("database/tls/cert.pem",)),
        r"\.log$": (("*.log",), ("database/logs/serve.log",)),
        r"(^|/)\.coverage$": ((".coverage",), ("project/.coverage",)),
        r"(^|/)key\.properties$": (
            ("key.properties",),
            ("project/mobile/android/key.properties",),
        ),
        r"\.jks$": (("*.jks",), ("project/mobile/release.jks",)),
        r"\.keystore$": (("*.keystore",), ("project/mobile/release.keystore",)),
        r"\.apk$": (("*.apk",), ("project/mobile/app.apk",)),
        r"\.aab$": (("*.aab",), ("project/mobile/app.aab",)),
        r"\.pre-restore-.*\.bak$": (
            ("*.pre-restore-*.bak",),
            ("database/campusnet.db.pre-restore-20270101.bak",),
        ),
        r"\.db-(wal|shm|journal)\.old-": (
            ("*.db-*.old-*",),
            ("database/campusnet.db-wal.old-1",),
        ),
        r"(^|/)doc/网络详情-.*\.md$": (
            ("doc/网络详情-*.md",),
            ("doc/网络详情-2027-01-01.md",),
        ),
        r"(^|/)nul$": (("nul",), ("nul",)),
        r"(^|/)(_tmp|交付文件|协作记忆)/": (
            ("_tmp/", "交付文件/", "协作记忆/"),
            ("_tmp/review10/fix/x.json", "交付文件/x.txt", "协作记忆/x.md"),
        ),
        r"(^|/)utils/local_sensitive\.txt$": (
            ("utils/local_sensitive.txt",),
            ("utils/local_sensitive.txt",),
        ),
        r"(^|/)database/logs/": (("database/logs/",), ("database/logs/serve.log",)),
        r"-fail-.*\.png$": (("*-fail-*.png",), ("login-fail-20270101-120000.png",)),
    }
    assert set(aligned) == set(patterns), (
        "ci.yml 敏感文件名门禁与测试映射表不同口径；"
        f"仅在门禁：{sorted(set(patterns) - set(aligned))}；"
        f"仅在映射表：{sorted(set(aligned) - set(patterns))}"
    )
    for pattern in patterns:
        tokens, samples = aligned[pattern]
        for sample in samples:
            assert re.search(pattern, sample), (
                f"示例文件名 {sample!r} 没被 ci.yml 模式 {pattern!r} 命中"
            )
        for token in tokens:
            assert f"`{token}`" in agents, f"AGENTS.md 红线清单缺 `{token}`（门禁 {pattern}）"
            assert f"`{token}`" in contributing, (
                f"CONTRIBUTING 入库红线缺 `{token}`（门禁 {pattern}）"
            )
            assert token in template, f"PR 模板自查项缺 {token}（门禁 {pattern}）"
    # .gitignore 与红线清单同口径（.env 由 review9 dev-process-2 补齐）
    for item in (
        "*.pem",
        "database/tls/",
        "database/logs/",
        "*-fail-*.png",
        ".env",
        "key.properties",
        "*.jks",
        "*.keystore",
        "*.apk",
        "*.aab",
        "doc/网络详情-*.md",
    ):
        assert item in gitignore, f".gitignore 缺 {item}"


def test_review_detail_disposition_updated_not_before_baseline() -> None:
    """review10 dev-process-3：明细 JSON 的 disposition.updated 不能早于基线的 Release 日期。"""
    checked = 0
    for path in sorted((ROOT / "doc").glob("审查报告-*发现明细.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        disposition = data.get("disposition")
        if not isinstance(disposition, dict):
            continue
        baseline = str((data.get("baseline") or {}).get("release_published_at") or "")
        updated = str(disposition.get("updated") or "")
        base_date = re.match(r"(\d{4}-\d{2}-\d{2})", baseline)
        upd_date = re.match(r"(\d{4}-\d{2}-\d{2})", updated)
        if not (base_date and upd_date):
            continue
        assert upd_date.group(1) >= base_date.group(1), (
            f"{path.name}: disposition.updated={updated!r} 早于基线 "
            f"release_published_at={baseline!r}"
        )
        checked += 1
    assert checked >= 5, f"只核对了 {checked} 份明细 JSON，路径或字段口径可能已变"


def test_readme_changelog_unreleased_wording_matches_changelog() -> None:
    """dev-process-3：README 不能指向 CHANGELOG 里不存在的 `## 未发布` 段头。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "`## 未发布`" not in readme, "README 仍指向不存在的 `## 未发布` 段头"
    assert "「未发布」一节" in readme, "README 应使用 CHANGELOG 开头的「未发布」一节口径"
    assert "**未发布**" in changelog, "CHANGELOG 开头的口径应与 README 一致"


def _load_workflow(name: str) -> dict:
    yaml = pytest.importorskip("yaml")
    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict), name
    return data


def _triggers(workflow: dict) -> dict:
    # PyYAML 按 YAML 1.1 把 on: 解析成布尔 True，两种键名都认。
    keys = [key for key in workflow if str(key).lower() in {"on", "true"}]
    assert keys, "workflow 缺少 on: 触发定义"
    triggers = workflow[keys[0]]
    assert isinstance(triggers, dict), "on: 应为映射"
    return triggers


def test_concurrency_does_not_cancel_latest_run_on_rerun() -> None:
    """dev-process-3：重跑旧 run 不能取消同分支最新提交的 run。

    v2.17.0 发布当天实测：rerun-failed-jobs 沿用同一 concurrency group，把同分支
    eef46c6 的 CI run 取消掉。修复口径：只有 pull_request 的新推送才取消；rerun
    （run_attempt > 1）的 group 带上 run_id，不参与取消/排队。
    round5 dev-process-2：release.yml 同样缺 run_attempt/run_id 分支，v2.18.0 的
    macos-arm64 被 watcher 的 rerun 反复顶掉（attempt 1/2 各排队整 15 分钟被取消）。
    """
    for name in ("ci.yml", "mobile.yml"):
        conc = _load_workflow(name)["concurrency"]
        group = str(conc["group"])
        cancel = str(conc["cancel-in-progress"]).strip()
        assert "github.ref" in group, name
        assert "run_attempt" in group and "run_id" in group, (
            f"{name} 的 group 没让 rerun（run_attempt > 1）用独立 run_id"
        )
        assert cancel == "${{ github.event_name == 'pull_request' }}", (
            f"{name} 的 cancel-in-progress 应收窄为只在 pull_request 新推送时取消，当前 {cancel!r}"
        )
    release = _load_workflow("release.yml")["concurrency"]
    group = str(release["group"])
    assert "github.ref" in group
    assert "run_attempt" in group and "run_id" in group, (
        "release.yml 的 group 没让 rerun（run_attempt > 1）用独立 run_id"
    )
    assert str(release["cancel-in-progress"]).strip() in {"False", "false"}, (
        "release.yml 不能 cancel-in-progress：发到一半被砍会留下残缺的 draft"
    )


def test_push_main_runs_never_share_a_pending_queue_group() -> None:
    """round5 dev-process-3：push main 不能靠「排队」承诺每个提交都拿到完整 CI。

    GitHub 的并发语义里同一 group 只保留一个 running 与一个 pending，
    新进入者（第三次 push 或 workflow_dispatch）会取消前一个 pending run。
    所以 ci.yml / mobile.yml 只有 pull_request 的首次触发才共用 ...-live 组；
    push main / workflow_dispatch / rerun(attempt>1) 一律按 run_id 独立成组。
    """
    suffix = (
        "${{ github.event_name == 'pull_request' && github.run_attempt == 1 "
        "&& 'live' || github.run_id }}"
    )
    for name in ("ci.yml", "mobile.yml"):
        group = str(_load_workflow(name)["concurrency"]["group"])
        prefix = name.split(".")[0] + "-${{ github.ref }}-"
        assert group.startswith(prefix), f"{name} 的 group 前缀变了：{group!r}"
        assert group[len(prefix) :] == suffix, (
            f"{name} 只有 pull_request 的首次触发才能共用 ...-live；"
            f"push main / workflow_dispatch 必须按 run_id 独立成组，当前 {group!r}"
        )


def test_path_filtered_push_workflows_have_workflow_dispatch() -> None:
    """dev-process-7：按路径触发的 push 工作流丢 run 时要有手动补跑入口。

    ci.yml 已记录 push 事件偶尔会丢；mobile.yml 只靠 run 状态（不进必过列表），
    丢了 run 连红点都没有。release.yml 是 tag 触发的手动/发布入口，ci.yml 也一并核。
    """
    found_path_filtered = False
    for path in sorted(WORKFLOWS.glob("*.yml")):
        triggers = _triggers(_load_workflow(path.name))
        push = triggers.get("push")
        if isinstance(push, dict) and "paths" in push:
            found_path_filtered = True
            assert "workflow_dispatch" in triggers, f"{path.name} 按路径触发却没有 workflow_dispatch"
    assert found_path_filtered, "应至少有一个按路径触发的 push 工作流（mobile.yml）"
    assert "workflow_dispatch" in _triggers(_load_workflow("ci.yml")), "ci.yml 丢了手动入口"


def test_history_scan_jobs_checkout_full_history() -> None:
    """dev-process-6①：跑 git log --all / git log -p 的作业必须 fetch-depth: 0。

    actions/checkout 默认 depth=1，浅克隆时 git log --all 只剩一个提交，四项历史
    扫描退化成只看当前树，而测试仍全绿。
    """
    for name in ("ci.yml", "release.yml"):
        workflow = _load_workflow(name)
        for job_name, job in workflow["jobs"].items():
            runs = "\n".join(str(step.get("run", "")) for step in job.get("steps", []))
            if "git log --all" not in runs and "git log -p" not in runs:
                continue
            checkouts = [
                step
                for step in job.get("steps", [])
                if str(step.get("uses", "")).startswith("actions/checkout@")
            ]
            assert checkouts, f"{name} 的 {job_name} 没有 checkout"
            for step in checkouts:
                assert step.get("with", {}).get("fetch-depth") == 0, (
                    f"{name} 的 {job_name} 跑历史扫描，checkout 必须 fetch-depth: 0"
                )


def test_release_verify_matrix_gate_steps_keep_their_if() -> None:
    """dev-process-6②：发布门禁步骤的 if 被改坏/删掉时不能静默跳过。

    lint / browser / secrets / 分发扫描这些只在 ubuntu 3.12 单格跑的门禁，
    if 条件必须同时钉住 matrix.os == 'ubuntu-latest' 与 matrix.python-version == '3.12'，
    且该组合确实在矩阵里。
    """
    verify = _load_workflow("release.yml")["jobs"]["verify"]
    matrix = verify["strategy"]["matrix"]
    assert "ubuntu-latest" in matrix["os"]
    assert "3.12" in [str(item) for item in matrix["python-version"]]
    expected_if = "matrix.os == 'ubuntu-latest' && matrix.python-version == '3.12'"
    gates = [step for step in verify["steps"] if "matrix.os" in str(step.get("if", ""))]
    assert gates, "verify 应有带矩阵 if 的门禁步骤"
    for step in gates:
        assert str(step.get("if", "")).strip() == expected_if, step.get("name")
    gate_keywords = [
        "python -m ruff check",
        "test_console_browser.py",
        "(^|/)(_tmp|交付文件|协作记忆)/",
        "legacy_base='fe67d9b'",
        "S-1-5-21-",
        "check_distribution.py --repo .",
    ]
    for keyword in gate_keywords:
        assert any(keyword in str(step.get("run", "")) for step in gates), (
            f"verify 里带矩阵 if 的门禁步骤缺少内容：{keyword}"
        )


def test_ci_and_release_secret_scan_steps_do_not_drift() -> None:
    """dev-process-6③：ci.yml secrets 与 release.yml verify 的复制块必须逐字一致。

    release.yml 的三段扫描是从 ci.yml 逐字复制的；只改一边不会被任何用例发现。
    """
    ci_steps = {str(step.get("name")): step for step in _load_workflow("ci.yml")["jobs"]["secrets"]["steps"]}
    rel_steps = {str(step.get("name")): step for step in _load_workflow("release.yml")["jobs"]["verify"]["steps"]}
    shared = [
        "检查敏感文件是否被提交",
        "检查数据库与密钥是否可恢复",
        "扫描当前树与历史中的主机标识",
        "扫描历史新增内容中的敏感串",
        "扫描拟分发源码中的敏感内容",
    ]
    for name in shared:
        assert name in ci_steps, f"ci.yml secrets 作业缺步骤 {name}"
        assert name in rel_steps, f"release.yml verify 缺步骤 {name}"
        assert str(ci_steps[name].get("run", "")).strip() == str(rel_steps[name].get("run", "")).strip(), (
            f"ci.yml 与 release.yml 的「{name}」run 文本已漂移，两份复制块必须同步（或抽成共享脚本）"
        )


def test_release_verify_reports_failed_case_names() -> None:
    """dev-process-8：release verify 也要把失败用例名写成公开可读的注解。"""
    steps = _load_workflow("release.yml")["jobs"]["verify"]["steps"]
    pytest_steps = [
        step for step in steps if "python -m pytest project/backend/tests detection audit -q" in str(step.get("run", ""))
    ]
    assert pytest_steps, "verify 缺全量 pytest 步骤"
    assert "--junitxml=pytest-report.xml" in str(pytest_steps[0]["run"]), "verify 的 pytest 应写 junit 报告"
    annotate = [step for step in steps if step.get("name") == "失败用例名写成注解"]
    assert annotate, "verify 缺「失败用例名写成注解」步骤"
    assert str(annotate[0].get("if", "")).strip() == "failure()"
    assert "::error::FAILED" in str(annotate[0].get("run", ""))


def test_release_collect_step_keeps_database_directory_layout() -> None:
    """ops-platform-1：分发包里 database/schema.sql 必须保留 database/ 层级。

    多源 cp 只取 basename，平铺到包根后 paths.SCHEMA_PATH 找不到建表脚本，
    首次 doctor/serve 直接 FileNotFoundError。
    """
    from campusnet import paths

    schema_rel = paths.SCHEMA_PATH.relative_to(paths.RESOURCE_ROOT).as_posix()
    assert schema_rel == "database/schema.sql"
    steps = _load_workflow("release.yml")["jobs"]["verify"]["steps"]
    collect = [step for step in steps if step.get("name") == "收集分发文件"]
    assert collect, "release.yml verify 缺「收集分发文件」步骤"
    run = str(collect[0].get("run", ""))
    assert 'mkdir -p "dist/${NAME}/database"' in run
    assert 'cp database/schema.sql database/config.example.yml "dist/${NAME}/database/"' in run
    assert 'test -f "dist/${NAME}/database/schema.sql"' in run
    assert 'test -f "dist/${NAME}/database/config.example.yml"' in run
    for line in run.splitlines():
        if line.strip().startswith("cp ") and "database/schema.sql" in line:
            assert '"dist/${NAME}/database/"' in line, "database/ 两个文件不能再平铺进包根"


def test_image_is_smoke_tested_before_push() -> None:
    """ops-platform-9：镜像必须先冒烟验证，通过后再构建并推送 GHCR。"""
    text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
    smoke = text.index("冒烟验证镜像（amd64）")
    push = text.index("- name: 构建并推送")
    assert smoke < push, "先推 GHCR 后冒烟会让冒烟失败时的坏镜像已经可被拉走"


def test_precommit_hook_prefers_python3() -> None:
    """ops-platform-10：只有 python3 的机器上敏感内容扫描不能整段跳过。"""
    text = (ROOT / "utils" / "pre-commit").read_text(encoding="utf-8")
    assert "for candidate in python3 python" in text
    assert 'command -v "$candidate"' in text
    assert '"$python_bin" "$repo_root/utils/check_distribution.py"' in text


def test_issue_templates_and_contributing_cover_doctor_redaction() -> None:
    """dev-process-2：故障报告模板与 CONTRIBUTING 要提示先脱敏 doctor 输出。"""
    template = (ROOT / ".github/ISSUE_TEMPLATE/bug_report.yml").read_text(encoding="utf-8")
    contributing = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert "粘贴完整输出" not in template, "模板不能再要求原样粘贴完整输出"
    for name, text in (("bug_report.yml", template), ("CONTRIBUTING.md", contributing)):
        assert "脱敏" in text, name
        assert "doctor" in text and "bundle" in text, name
        assert "绝对路径" in text, name


def test_feature_request_template_points_to_existing_readme_section() -> None:
    """dev-process-4：功能建议模板引用的 README 小节必须真实存在。"""
    template = (ROOT / ".github/ISSUE_TEMPLATE/feature_request.yml").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "能力对照表" not in template
    assert "它能做什么、不能做什么" in template
    assert "## 它能做什么、不能做什么" in readme


def test_plugin_run_example_notes_disabled_sample_plugin() -> None:
    """docs-consistency-4：示例插件默认 enabled=false，文档要写明先启用再 run。"""
    manifest = json.loads((ROOT / "plugins/notify_echo/plugin.json").read_text(encoding="utf-8"))
    for rel in ("README.md", "plugins/README.md"):
        lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
        hits = [index for index, line in enumerate(lines) if "plugin run notify_echo" in line]
        assert hits, f"{rel} 缺 notify_echo 示例命令"
        window = "\n".join(lines[max(0, hits[0] - 4) : hits[0] + 1])
        if not manifest.get("enabled", True):
            assert "enabled" in window, f"{rel} 的 notify_echo 示例没提示先启用（默认 enabled=false）"


def test_readme_auto_candidate_order_matches_portal(monkeypatch) -> None:  # noqa: ANN001
    """docs-consistency-5：README 的 auto 候选顺序要与 _auto_mode_candidates 一致。"""
    from campusnet import portal
    from campusnet import profiles as profiles_mod
    from campusnet.storage import Account

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "srun / ruijie / eportal / drcom / http" in readme
    assert "srun / eportal / drcom / ruijie / http" not in readme
    monkeypatch.setattr(profiles_mod, "identify", lambda page, url: (None, ""))
    account = Account(
        name="auto-order",
        portal_url="http://10.0.0.1/x",
        username="u",
        password="p",
        login_mode="auto",
    )
    page = "srun_portal get_challenge InterFace.do acsetting DDDDD upass loadConfig"
    modes = portal._auto_mode_candidates(account, page, account.portal_url)
    assert modes == ["srun", "ruijie", "eportal"], "实际顺序为 srun → ruijie → eportal → drcom → http，最多 3 个"


def test_threat_intel_doc_matches_current_behaviour() -> None:
    """docs-consistency-3/6/10：底稿的 S1 运行身份、S6 浏览器回退链、S5 检测笔记与代码一致。"""
    text = (ROOT / "doc/威胁情报-隐身层技术拆解与检测特征.md").read_text(encoding="utf-8")
    # S1：-Password 是 [string] 参数，密码只经子进程环境变量传入，不再构造 SecureString
    assert "$env:CAMPUSNET_TASK_" in text
    assert "-Password <SecureString>" not in text
    assert "不是 SecureString" in text
    # S6：chrome → msedge → 自带 Chromium 依次回退
    assert "`chrome` → `msedge` → Playwright 自带 Chromium" in text
    assert 'chromium.launch(channel="chrome"' not in text
    # S5：检测笔记要覆盖冻结 exe 形态
    assert "python/冻结 exe（`campusnet.exe`、`campusnet-*.exe`）" in text
    assert "`Image` 为 python 且" not in text
    assert "Sysmon 11：python 创建" not in text


def test_implementation_plan_is_marked_historical_and_facts_updated() -> None:
    """docs-consistency-7：实施方案标历史稿；能力边界/规则数/测试基线不再与现状相反。"""
    text = (ROOT / "doc/实施方案.md").read_text(encoding="utf-8")
    assert "历史设计稿（2026-10-12）" in text
    assert "802.1X / EAPoL（需驱动、证书、管理员权限）" not in text
    assert "PPPoE 拨号（需 root 或系统拨号配置）" not in text
    assert "当前 647 passed" not in text
    profiles = sorted((ROOT / "project/backend/campusnet/profiles").glob("*.json"))
    assert f"现已有 {len(profiles)} 条" in text


def test_session_doc_python_snippets_work_from_repo_root() -> None:
    """docs-consistency-8：会话保持文档的 python -c 片段要先加 sys.path，否则 ModuleNotFoundError。"""
    text = (ROOT / "doc/会话保持与免重登.md").read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if "from campusnet" in line]
    assert lines, "会话保持文档应保留验证片段"
    for line in lines:
        assert "sys.path.insert" in line or "PYTHONPATH" in line, f"仓库根直接跑会 ModuleNotFoundError：{line}"


def test_readme_api_section_does_not_claim_cli_uses_http() -> None:
    """docs-consistency-9：命令行直接调用后端模块，不走 HTTP 接口。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "网页控制台、命令行与浏览器扩展都走同一套 HTTP 接口" not in readme
    assert "命令行（`utils/run.py`）直接调用同一套后端" in readme


def test_release_verify_package_credential_step_is_guarded(tmp_path: Path) -> None:
    """dev-process-9：release「校验包内无凭据」步骤要有静态守卫 + 临时 dist 实跑。

    原来这只是 tag 发布的包内凭据最终门禁之一，却只有 matrix if 被断言：删掉
    check_distribution.py --root 或两段 find 模式循环，全套测试仍然全绿。
    """
    steps = _load_workflow("release.yml")["jobs"]["verify"]["steps"]
    step = next((item for item in steps if item.get("name") == "校验包内无凭据"), None)
    assert step is not None, "release verify 缺「校验包内无凭据」步骤"
    run = str(step.get("run", ""))
    assert 'python utils/check_distribution.py --root "dist/${NAME}"' in run
    for pattern in ("'*.db'", "'*.db-wal'", "'*.key'", "'config.json'", "'*.log'"):
        assert pattern in run, f"包内检查缺敏感文件模式 {pattern}"
    for pattern in ("'*.jks'", "'*.keystore'", "'key.properties'", "'*.apk'", "'*.aab'"):
        assert pattern in run, f"包内检查缺签名材料/移动端产物模式 {pattern}"

    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，跳过临时 dist 树实跑")
    import sys

    scanner = (ROOT / "utils" / "check_distribution.py").as_posix()
    script = "export NAME=campusnet-x\n" + run.replace(
        "python utils/check_distribution.py",
        f'"{Path(sys.executable).as_posix()}" "{scanner}"',
    )

    def run_in(case: str) -> subprocess.CompletedProcess:
        base = tmp_path / case
        dist = base / "dist" / "campusnet-x"
        dist.mkdir(parents=True)
        (dist / "README.md").write_text("干净的发布说明\n", encoding="utf-8")
        return subprocess.run(
            [sh, "-c", script],
            cwd=str(base),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )

    # 干净分发包放行
    clean = run_in("clean")
    assert clean.returncode == 0, f"干净 dist 不应失败：{clean.stdout}\n{clean.stderr}"

    # 包内 .coverage 只能靠 check_distribution.py --root 兜底（find 两段循环都不认它）
    base = tmp_path / "coverage"
    dist = base / "dist" / "campusnet-x"
    dist.mkdir(parents=True)
    (dist / "README.md").write_text("干净的发布说明\n", encoding="utf-8")
    (dist / ".coverage").write_text("x\n", encoding="utf-8")
    proc = subprocess.run(
        [sh, "-c", script],
        cwd=str(base),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, f".coverage 必须被 --root 扫描拦下：{proc.stdout}"
    assert ".coverage" in proc.stdout and "敏感文件名" in proc.stdout

    # 包内 .apk 由 find 模式循环直接拦下
    base = tmp_path / "apk"
    dist = base / "dist" / "campusnet-x"
    dist.mkdir(parents=True)
    (dist / "README.md").write_text("干净的发布说明\n", encoding="utf-8")
    (dist / "app-release.apk").write_bytes(b"apk")
    proc = subprocess.run(
        [sh, "-c", script],
        cwd=str(base),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 1, f"包内 .apk 必须被 find 循环拦下：{proc.stdout}"
    assert "*.apk" in proc.stdout


def test_ci_coverage_comment_matches_recorded_measurement_not_stale_snapshot() -> None:
    """dev-process-10：ci.yml 覆盖率注释不能写死过期快照（90.75% / 14980 语句）。

    旧注释的 14980/1385 是 v2.14 时代的数，实际 .coverage 早已是 20867/1517（92.73%，
    见存档第六十一节 review6 验证行）。改成不随时间漂的「约 92.7%、以 CI 汇总为准」，
    并锁住旧数字不再出现。
    """
    ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
    for stale in ("90.75%", "14980 语句", "1385 未覆盖", "余量不到 1 个点"):
        assert stale not in ci, f"ci.yml 覆盖率注释仍留着过期快照：{stale}"
    assert "--cov-fail-under=90" in ci
    assert "未开 --cov-branch" in ci, "仍需说明 90% 是行覆盖率"
    assert "约 92.7%" in ci
    archive = (ROOT / "doc/工作状态存档.md").read_text(encoding="utf-8")
    assert "92.73%（20867 语句 / 1517 未覆盖）" in archive, "存档 review6 记录应与注释口径一致"



def test_archive_header_updated_date_matches_last_numbered_section() -> None:
    """docs-consistency-4：工作状态存档头部「更新时间」必须等于最后一节标题里的日期。

    头部曾停在 2026-12-23（2.3.0 轮），文件末尾却已有 2026-12-31 的第 66 节；
    读者按头部判断新鲜度会误以为 v2.4.0–v2.21.0 都不在档。
    """
    text = (ROOT / "doc/工作状态存档.md").read_text(encoding="utf-8")
    header = re.search(r"^更新时间：(\d{4}-\d{2}-\d{2})\s*$", text, re.M)
    assert header, "存档头部缺「更新时间：YYYY-MM-DD」"
    dates = re.findall(r"^## [零一二三四五六七八九十百]+、(\d{4}-\d{2}-\d{2})", text, re.M)
    assert dates, "存档里找不到编号章节标题"
    assert header.group(1) == dates[-1], (
        f"头部更新时间 {header.group(1)} 与最后一节日期 {dates[-1]} 不一致"
    )


def test_gitignore_ignores_pem_files_like_ci_gate() -> None:
    """dev-process-4：.gitignore 必须忽略 *.pem，与 CI 的 \\.pem$ 门禁同口径。"""
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    lines = [line.strip() for line in gitignore.splitlines()]
    assert "*.pem" in lines, ".gitignore 密钥段缺 *.pem"
    assert not any(line.startswith("!") and "pem" in line for line in lines), (
        "*.pem 不能被反选"
    )
    git = shutil.which("git")
    if git is None:
        pytest.skip("没有 git，跳过 git check-ignore 实跑")
    for name in ("foo.pem", "release.pem"):
        proc = subprocess.run(
            [git, "check-ignore", "--no-index", "--quiet", "--", name],
            cwd=str(ROOT),
            capture_output=True,
            timeout=30,
        )
        assert proc.returncode == 0, f"{name} 应被 .gitignore 忽略"
