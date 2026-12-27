"""CI 供应链：workflow 里的 action 必须固定到 commit SHA，依赖与镜像基础层 likewise。"""

from __future__ import annotations

import re
from pathlib import Path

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
