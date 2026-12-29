"""审查报告产物：发现明细 JSON 的每条 item 必须带逐条处置状态。

dev-process-4 的教训：v2.13.0 明细补齐了 status/commit，v2.15.0 明细又漏了——
处置只写进报告散文里，脚本与下一轮复核无法逐条核对。这里钉死：
doc/审查报告-*发现明细.json 的每条 item 都要有 status 与 commit 字段。
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
DOC = ROOT / "doc"

# fixed/partial/not_done = 确认项的处置；refuted = 复核驳回；duplicate = 同根因合并（并入根条目）
VALID_STATUS = {"fixed", "partial", "not_done", "refuted", "duplicate"}


def test_review_detail_jsons_carry_per_item_disposition() -> None:
    files = sorted(DOC.glob("审查报告-*发现明细.json"))
    assert files, "doc/ 下没有审查报告发现明细 JSON"

    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        items = data["items"]
        assert items, path.name
        for it in items:
            assert it.get("status") in VALID_STATUS, (path.name, it.get("id"), it.get("status"))
            assert isinstance(it.get("commit"), str), (path.name, it.get("id"))
