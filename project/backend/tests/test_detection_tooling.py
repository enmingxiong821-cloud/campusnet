"""隐身层检测工装的回归入口：规则与夹具必须持续可回放。"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


def test_detection_verifiers_pass() -> None:
    pytest.importorskip("yaml")
    for script in ("detection/verify_signatures.py", "detection/network/verify_network.py"):
        proc = subprocess.run(
            [sys.executable, script],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
        assert proc.returncode == 0, (proc.stdout or "") + (proc.stderr or "")
