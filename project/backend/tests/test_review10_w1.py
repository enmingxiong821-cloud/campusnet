"""review10 W1_tests_quality 新增回归用例。

覆盖 tests-quality-2 的 sigma_lite 部分（只钉行为，不改生产代码）：
- condition 用通配 selection 名（如 select*）触发 _ConditionParser._resolve 的
  fnmatch 分支（detection/sigma_lite.py:554），校验与求值都要按命中的那个 selection 走；
- 通配命中多个 selection 时校验报错、求值器抛 RuleError（不是静默取第一个）。

sigma_lite 用例按 detection/test_detection.py 的方式把 detection 目录插入 sys.path，
不改 detection/test_detection.py（G9 在改）。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DETECTION_DIR = ROOT / "detection"
if str(DETECTION_DIR) not in sys.path:
    sys.path.insert(0, str(DETECTION_DIR))

import sigma_lite  # noqa: E402


def _rule(condition: str, selections: dict | None = None) -> dict:
    return {
        "id": "DET-W1-01",
        "title": "wildcard selection name resolves via fnmatch",
        "description": "condition 用通配 selection 名触发 _resolve 的 fnmatch 分支",
        "logsource": {"product": "windows", "service": "security"},
        "detection": dict(
            selections
            or {"selection_alpha": {"EventID": 4688}, "filter_other": {"EventID": 1}},
            condition=condition,
        ),
        "level": "low",
        "tags": ["attack.t1059"],
        "falsepositives": ["none"],
    }


def test_condition_wildcard_selection_name_resolves_via_fnmatch() -> None:
    """通配 selection 名恰好命中一个时，校验通过、求值按该 selection 命中。"""
    rule = _rule("select*")
    assert sigma_lite.validate_rule(rule) == []

    logsource = {"product": "windows", "service": "security"}
    events = [
        {"logsource": logsource, "fields": {"EventID": 4688}},
        {"logsource": logsource, "fields": {"EventID": 1}},
        {"logsource": logsource, "fields": {"EventID": 999}},
    ]
    assert sigma_lite.evaluate_rule(rule, events) == {0}


def test_condition_wildcard_selection_name_multiple_matches_rejected() -> None:
    """通配命中多个 selection 时校验报错、直接求值抛 RuleError（不是静默取第一个）。"""
    selections = {"sel_a": {"EventID": 4688}, "sel_b": {"EventID": 1}}
    rule = _rule("sel_*", selections)
    issues = sigma_lite.validate_rule(rule)
    assert any("sel_*" in issue for issue in issues), issues

    event = {
        "logsource": {"product": "windows", "service": "security"},
        "fields": {"EventID": 4688},
    }
    with pytest.raises(sigma_lite.RuleError):
        sigma_lite.evaluate_rule(rule, [event])
