#!/usr/bin/env python3
"""网络侧检测特征回放：HTTP 语义签名 / 轮询节律（beacon CV）/ TLS JA3 分类。

用法:
  python detection/network/verify_network.py             # 三组全跑
  python detection/network/verify_network.py --list      # 列出 HTTP 签名
  python detection/network/verify_network.py --json

退出码: 0 全部通过；1 有比对失败；2 输入有问题。
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ja3 as ja3_mod  # noqa: E402

SIGNATURES = HERE / "signatures.json"
HTTP_FIXTURES = HERE / "http_fixtures.jsonl"
BEACON_FIXTURES = HERE / "beacon_fixtures.jsonl"
TLS_FIXTURES = HERE / "tls_fixtures.jsonl"

BEACON_MIN_SAMPLES = 8
BEACON_MAX_CV = 0.35
BEACON_MIN_MEDIAN = 2.0
BEACON_MAX_MEDIAN = 1800.0


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name}:{lineno}: {exc}") from exc
    return rows


def _any_endswith(value: str, suffixes: list[str]) -> bool:
    return any(value.casefold().endswith(s.casefold()) for s in suffixes)


def match_request(match: dict[str, Any], request: dict[str, Any]) -> bool:
    method = str(request.get("method", "")).upper()
    host = str(request.get("host", "")).casefold()
    path = str(request.get("path", ""))
    query = str(request.get("query", ""))
    body = str(request.get("body", ""))
    headers = {str(k).casefold(): str(v) for k, v in (request.get("headers") or {}).items()}
    ua = str(request.get("user_agent") or headers.get("user-agent", ""))
    enc = str(request.get("accept_encoding") or headers.get("accept-encoding", ""))

    if "method" in match and method not in [m.upper() for m in match["method"]]:
        return False
    if "host" in match and host not in [h.casefold() for h in match["host"]]:
        return False
    if "host_suffix" in match and not _any_endswith(host, match["host_suffix"]):
        return False
    if "path_suffix" in match and not _any_endswith(path, match["path_suffix"]):
        return False
    if "path_re" in match:
        import re

        if not re.search(match["path_re"], path):
            return False
    if "query_contains_all" in match:
        if not all(s.casefold() in query.casefold() for s in match["query_contains_all"]):
            return False
    if "query_contains_any" in match:
        if not any(s.casefold() in query.casefold() for s in match["query_contains_any"]):
            return False
    if "body_contains_all" in match:
        if not all(s.casefold() in body.casefold() for s in match["body_contains_all"]):
            return False
    if "body_contains_any" in match:
        if not any(s.casefold() in body.casefold() for s in match["body_contains_any"]):
            return False
    if "user_agent_contains" in match:
        if not any(s.casefold() in ua.casefold() for s in match["user_agent_contains"]):
            return False
    if "accept_encoding" in match:
        if enc.casefold() not in [e.casefold() for e in match["accept_encoding"]]:
            return False
    for name, needles in (match.get("headers_contains") or {}).items():
        value = headers.get(name.casefold(), "").casefold()
        if not any(str(n).casefold() in value for n in needles):
            return False
    for name in match.get("headers_absent") or []:
        if name.casefold() in headers:
            return False
    return True


def evaluate_http(signatures: list[dict[str, Any]], fixtures: list[dict[str, Any]]) -> list[dict]:
    failures = []
    for idx, row in enumerate(fixtures, 1):
        request = row.get("request") or {}
        actual = sorted(
            {sig["id"] for sig in signatures if match_request(sig.get("match") or {}, request)}
        )
        expected = sorted(row.get("expect") or [])
        if actual != expected:
            failures.append(
                {"line": idx, "case": row.get("_case", ""), "expected": expected, "actual": actual}
            )
    # 每条签名至少要被一个正例夹具触发；否则规则写错/字段拼错也不会被发现。
    covered = {sid for row in fixtures for sid in (row.get("expect") or [])}
    for sig in signatures:
        if sig["id"] not in covered:
            failures.append(
                {"line": 0, "case": f"coverage: {sig['id']} 没有正例夹具",
                 "expected": [sig["id"]], "actual": []}
            )
    return failures


def beacon_analysis(timestamps: list[float]) -> dict[str, Any]:
    """按间隔变异系数判定周期轮询；抖动 ±15% 的 CV≈0.087，±30% 的 CV≈0.173。"""
    ts = sorted(float(t) for t in timestamps)
    intervals = [b - a for a, b in zip(ts, ts[1:]) if b > a]
    if len(intervals) < BEACON_MIN_SAMPLES - 1:
        return {"is_beacon": False, "samples": len(intervals), "reason": "样本不足"}
    mean = statistics.fmean(intervals)
    stdev = statistics.stdev(intervals)
    cv = stdev / mean if mean else float("inf")
    median = statistics.median(intervals)
    is_beacon = (
        BEACON_MIN_MEDIAN <= median <= BEACON_MAX_MEDIAN and cv < BEACON_MAX_CV
    )
    return {
        "is_beacon": is_beacon,
        "samples": len(intervals),
        "median": round(median, 3),
        "cv": round(cv, 4),
    }


def evaluate_beacon(fixtures: list[dict[str, Any]]) -> list[dict]:
    failures = []
    for idx, row in enumerate(fixtures, 1):
        result = beacon_analysis(row.get("timestamps") or [])
        expected = bool(row.get("expect"))
        if result["is_beacon"] != expected:
            failures.append(
                {
                    "line": idx,
                    "case": row.get("_case", ""),
                    "expected": expected,
                    "actual": result,
                }
            )
    return failures


def synth_browser_ja3() -> str:
    """夹具用的合成浏览器基线：交换前两个密码套件，保证与 Python 指纹不同。"""
    hello = ja3_mod.parse_client_hello(ja3_mod.python_client_hello())
    ciphers = list(hello["ciphers"])
    ciphers[0], ciphers[1] = ciphers[1], ciphers[0]
    hello["ciphers"] = ciphers
    return ja3_mod.ja3_hash(hello)


def _resolve_token(value: str, tokens: dict[str, str]) -> str:
    return tokens.get(value, value)


def evaluate_tls(fixtures: list[dict[str, Any]], baseline: dict[str, list[str]]) -> list[dict]:
    tokens = {
        "$PYTHON_JA3": ja3_mod.python_ja3(),
        "$SYNTH_BROWSER_JA3": synth_browser_ja3(),
    }
    # 用基线里的真实浏览器指纹做正例；三档都空时由 main 报缺基线
    for name in ("chrome", "edge", "firefox"):
        values = baseline.get(name) or []
        if values:
            tokens[f"${name.upper()}_JA3"] = values[0]
    failures = []
    for idx, row in enumerate(fixtures, 1):
        digest = _resolve_token(str(row.get("ja3", "")), tokens)
        ua = str(row.get("user_agent", ""))
        cls = ja3_mod.classify(digest, baseline=baseline, python=tokens["$PYTHON_JA3"])
        browser_ua = any(s in ua for s in ("Chrome/", "Firefox/", "Edg/"))
        flagged = browser_ua and cls == "python-ssl"
        if cls != row.get("expect_class") or flagged != bool(row.get("expect_flagged")):
            failures.append(
                {
                    "line": idx,
                    "case": row.get("_case", ""),
                    "expected": [row.get("expect_class"), bool(row.get("expect_flagged"))],
                    "actual": [cls, flagged],
                }
            )
    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="网络侧检测特征回放")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    signatures = json.loads(SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    ids = [sig["id"] for sig in signatures]
    duplicates = sorted({sid for sid in ids if ids.count(sid) > 1})
    if duplicates:
        print(f"signatures.json 存在重复 id：{', '.join(duplicates)}", file=sys.stderr)
        return 2
    if args.list:
        for sig in signatures:
            print(f"{sig['id']}  {sig['level']:<8} {','.join(sig.get('attack', [])):<12} {sig['title']}")
        return 0

    http_failures = evaluate_http(signatures, load_jsonl(HTTP_FIXTURES))
    beacon_failures = evaluate_beacon(load_jsonl(BEACON_FIXTURES))
    baseline = ja3_mod.load_baseline()
    tls_failures = evaluate_tls(load_jsonl(TLS_FIXTURES), baseline)
    missing_baseline = [name for name in ("chrome", "edge", "firefox") if not baseline.get(name)]
    if missing_baseline:
        tls_failures.append(
            {"line": 0, "case": f"browser_baseline.json 缺少基线：{','.join(missing_baseline)}",
             "expected": ["non-empty"], "actual": []}
        )

    report = {
        "ok": not (http_failures or beacon_failures or tls_failures),
        "http": {"signatures": len(signatures), "fixtures": len(load_jsonl(HTTP_FIXTURES)),
                 "failures": http_failures},
        "beacon": {"fixtures": len(load_jsonl(BEACON_FIXTURES)), "failures": beacon_failures},
        "tls": {"fixtures": len(load_jsonl(TLS_FIXTURES)), "failures": tls_failures,
                "python_ja3": ja3_mod.python_ja3()},
    }
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"HTTP 签名 {report['http']['signatures']} 条 / 夹具 {report['http']['fixtures']} 条："
              f"{'全部通过' if not http_failures else f'{len(http_failures)} 条失败'}")
        print(f"beacon 夹具 {report['beacon']['fixtures']} 条："
              f"{'全部通过' if not beacon_failures else f'{len(beacon_failures)} 条失败'}")
        print(f"TLS 夹具 {report['tls']['fixtures']} 条（Python JA3={report['tls']['python_ja3']}）："
              f"{'全部通过' if not tls_failures else f'{len(tls_failures)} 条失败'}")
        for label, failures in (("http", http_failures), ("beacon", beacon_failures), ("tls", tls_failures)):
            for fail in failures:
                print(f"  [{label}] line {fail['line']} {fail['case']} expected={fail['expected']} actual={fail['actual']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
