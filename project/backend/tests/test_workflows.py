"""CI 供应链：workflow 里的 action 必须固定到 commit SHA。"""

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
