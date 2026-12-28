"""database/config.example.yml 的注释语义要与代码一致（审查 storage-config-9）。"""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]


def test_usage_alert_used_gb_comment_matches_session_cumulative_semantics() -> None:
    """usage.evaluate_alerts 比较的是门户会话累计 sum_bytes，不是「今日已用」。"""
    pytest.importorskip("yaml")
    text = (ROOT / "database" / "config.example.yml").read_text(encoding="utf-8")
    line = next(
        raw for raw in text.splitlines() if raw.strip().startswith("usage_alert_used_gb:")
    )
    comment = line.split("#", 1)[1] if "#" in line else ""
    assert "当前会话累计" in comment
    assert "今日" not in comment
