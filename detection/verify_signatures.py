#!/usr/bin/env python3
"""离线回放 Sigma 规则：规则结构校验 + 事件夹具逐条比对 + 覆盖检查。

用法:
  python detection/verify_signatures.py            # 回放并打印结果表
  python detection/verify_signatures.py --list     # 只列规则
  python detection/verify_signatures.py --json     # 机器可读输出

退出码: 0 全部通过；1 有夹具比对/覆盖失败；
        2 输入或规则有问题（规则目录/夹具缺失、坏 JSON、规则结构校验失败）。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from sigma_lite import (  # noqa: E402
    RuleError,
    evaluate_all,
    load_events,
    load_rules,
)

DEFAULT_RULES = HERE / "rules"
DEFAULT_FIXTURES = HERE / "fixtures" / "events.jsonl"


def attack_techniques(rule: dict) -> list[str]:
    return sorted(
        tag.split(".", 1)[1].upper()
        for tag in rule.get("tags", [])
        if str(tag).startswith("attack.t")
    )


def run(rules_dir: Path, fixtures: Path) -> dict:
    rules = load_rules(rules_dir)
    events = load_events(fixtures)
    hits = evaluate_all(rules, events)

    event_failures: list[dict] = []
    for idx, event in enumerate(events):
        actual = sorted(rule_id for rule_id, matched in hits.items() if idx in matched)
        expected = sorted(event.get("expect") or [])
        if actual != expected:
            event_failures.append(
                {
                    "line": idx + 1,
                    "case": event.get("_case", ""),
                    "expected": expected,
                    "actual": actual,
                }
            )

    coverage: list[dict] = []
    for rule in rules:
        rid = rule["id"]
        positives = sum(1 for event in events if rid in (event.get("expect") or []))
        matched = hits.get(rid, [])
        # 同 logsource 范围内没命中的事件才算「反例」
        scoped = [
            idx
            for idx, event in enumerate(events)
            if idx not in matched and _scoped(rule, event)
        ]
        coverage.append(
            {
                "id": rid,
                "title": rule["title"],
                "level": rule["level"],
                "attack": attack_techniques(rule),
                "positives": positives,
                "matched": len(matched),
                "negatives_in_scope": len(scoped),
                "ok": positives >= 1 and len(scoped) >= 1 and len(matched) == positives,
            }
        )

    ok = not event_failures and all(item["ok"] for item in coverage)
    return {
        "ok": ok,
        "rules": len(rules),
        "events": len(events),
        "event_failures": event_failures,
        "coverage": coverage,
    }


def _scoped(rule: dict, event: dict) -> bool:
    want = rule.get("logsource") or {}
    have = {str(k).casefold(): str(v).casefold() for k, v in (event.get("logsource") or {}).items()}
    return all(have.get(str(k).casefold()) == str(v).casefold() for k, v in want.items())


def main(argv: list[str] | None = None) -> int:
    # 审查 detection-audit-12：西文代码页/重定向输出下中文 print 不能 UnicodeEncodeError
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    parser = argparse.ArgumentParser(description="Sigma 规则离线回放")
    parser.add_argument("--rules", default=str(DEFAULT_RULES))
    parser.add_argument("--fixtures", default=str(DEFAULT_FIXTURES))
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.list:
            for rule in load_rules(args.rules):
                print(
                    f"{rule['id']}  {rule['level']:<13} "
                    f"{','.join(attack_techniques(rule)) or '-':<28} {rule['title']}"
                )
            return 0
        result = run(Path(args.rules), Path(args.fixtures))
    except RuleError as exc:
        print(f"[规则错误] {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError, AttributeError) as exc:
        # 审查 P3-99：坏 JSON 夹具 / 夹具缺失按 docstring 返回 2，不抛 traceback
        # 审查 detection-audit-1/2：TypeError/AttributeError 兜底映射为输入错误 2，
        # 不再以 traceback 退出 1 被误读成夹具比对失败
        print(f"[输入错误] {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1

    print(f"规则 {result['rules']} 条 / 夹具事件 {result['events']} 条")
    print(f"{'规则':<10} {'级别':<13} {'ATT&CK':<30} {'正例':>4} {'命中':>4} {'负例':>4}  状态")
    for item in result["coverage"]:
        status = "OK" if item["ok"] else "FAIL"
        attack = ",".join(item["attack"]) or "-"
        print(
            f"{item['id']:<10} {item['level']:<13} {attack:<30} "
            f"{item['positives']:>4} {item['matched']:>4} {item['negatives_in_scope']:>4}  {status}"
        )
    if result["event_failures"]:
        print("\n夹具比对失败：")
        for fail in result["event_failures"]:
            print(
                f"  line {fail['line']} [{fail['case']}] "
                f"expected={fail['expected']} actual={fail['actual']}"
            )
    else:
        print("\n夹具比对：全部匹配")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
