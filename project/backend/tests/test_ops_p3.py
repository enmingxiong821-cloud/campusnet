"""ops-platform 组 P3 回归：跨文件的小项（当前：boot-acceptance 用法说明）。"""

from __future__ import annotations

import ast
from pathlib import Path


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
