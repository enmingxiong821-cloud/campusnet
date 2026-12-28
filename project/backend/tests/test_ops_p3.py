"""ops-platform 组 P3 回归：跨文件的小项（当前：boot-acceptance 用法说明）。"""

from __future__ import annotations

import ast
from pathlib import Path


def test_boot_acceptance_usage_matches_argparse_flags() -> None:
    """审查 P3-88：头部用法不能再提不存在的 --wait，实际参数是 --timeout。"""
    script = Path(__file__).resolve().parents[3] / "utils" / "boot-acceptance.py"
    text = script.read_text(encoding="utf-8")
    docstring = ast.get_docstring(ast.parse(text)) or ""

    assert "--wait" not in docstring
    assert "parser.add_argument(\"--timeout\"" in text
    assert "python utils/boot-acceptance.py --timeout 180" in docstring
