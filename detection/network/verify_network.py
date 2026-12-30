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
import re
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
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path.name}:{lineno}: {exc}") from exc
        # 审查 detection-audit-12：合法 JSON 但不是对象（如 [1,2]）也是坏夹具
        if not isinstance(row, dict):
            raise ValueError(f"{path.name}:{lineno}: 每行必须是 JSON 对象")
        rows.append(row)
    return rows


def _any_endswith_host(value: str, suffixes: list[str]) -> bool:
    """DNS 主机名大小写不敏感（RFC 4343）。"""
    return any(value.casefold().endswith(s.casefold()) for s in suffixes)


def _any_endswith_path(path: str, suffixes: list[str]) -> bool:
    """HTTP 路径大小写敏感（RFC 3986），与 portal.rules 的 content/pcre 一致。

    审查 detection-audit-7：旧实现与 host_suffix 共用 casefold 比较，
    /Eportal/Portal/Login 这类大小写变体会被 Python 签名命中而 Suricata 规则不命中。
    """
    return any(path.endswith(s) for s in suffixes)


# 审查 P2（复核 9）：match 只认这些键；拼错的键（如 path_sufix）静默忽略会
# 让签名悄悄放宽成恒真，必须在加载/调用时直接报错。
MATCH_KEYS = frozenset({
    "method",
    "host",
    "host_suffix",
    "path_suffix",
    "path_re",
    "query_contains_all",
    "query_contains_any",
    "body_contains_all",
    "body_contains_any",
    "user_agent_contains",
    "accept_encoding",
    "headers_contains",
    "headers_absent",
})
# 审查 detection-audit-3：这些键的值必须是字符串数组——字符串会被逐字符迭代，
# 把 `path_suffix: "/login"` 悄悄放宽成「命中任一字符即算后缀匹配」。
STRING_LIST_KEYS = (
    "method",
    "host",
    "host_suffix",
    "path_suffix",
    "query_contains_all",
    "query_contains_any",
    "body_contains_all",
    "body_contains_any",
    "user_agent_contains",
    "accept_encoding",
)


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def validate_match(match: dict[str, Any]) -> None:
    if not isinstance(match, dict):
        raise ValueError("match 必须是对象")
    # 审查 detection-audit-11：空 match 所有条件都跳过，match_request 恒返回 True
    if not match:
        raise ValueError("match 不能为空对象（会变成恒真签名）")
    unknown = sorted(str(k) for k in match if k not in MATCH_KEYS)
    if unknown:
        raise ValueError(
            f"match 含未知键：{', '.join(unknown)}"
            f"（可用：{', '.join(sorted(MATCH_KEYS))}）"
        )
    for key in STRING_LIST_KEYS:
        if key not in match:
            continue
        value = match[key]
        if not _is_str_list(value):
            raise ValueError(f"match.{key} 必须是字符串数组")
        # 审查 detection-audit-8：空列表没有约束力，空字符串 needle 会让
        # in / endswith 恒真（`"" in x`、`x.endswith("")`），签名静默退化成 catch-all。
        if not value:
            raise ValueError(f"match.{key} 不能为空数组")
        if any(not item.strip() for item in value):
            raise ValueError(f"match.{key} 不能含空字符串（会让条件恒真匹配任意请求）")
    if "path_re" in match:
        pattern = match["path_re"]
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("match.path_re 必须是非空字符串")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"match.path_re 不是合法正则：{exc}") from exc
    if "headers_contains" in match:
        headers_contains = match["headers_contains"]
        if not isinstance(headers_contains, dict) or not all(
            isinstance(name, str) and _is_str_list(needles)
            for name, needles in headers_contains.items()
        ):
            raise ValueError("match.headers_contains 必须是 {header: [字符串...]} 对象")
        if not headers_contains:
            raise ValueError("match.headers_contains 不能为空对象")
        for name, needles in headers_contains.items():
            if not name.strip():
                raise ValueError("match.headers_contains 不能含空 header 名")
            if not needles:
                raise ValueError(f"match.headers_contains.{name} 不能为空数组")
            if any(not str(n).strip() for n in needles):
                raise ValueError(f"match.headers_contains.{name} 不能含空字符串")
    if "headers_absent" in match:
        if not _is_str_list(match["headers_absent"]):
            raise ValueError("match.headers_absent 必须是字符串数组")
        if not match["headers_absent"]:
            raise ValueError("match.headers_absent 不能为空数组")
        if any(not name.strip() for name in match["headers_absent"]):
            raise ValueError("match.headers_absent 不能含空字符串")


def match_request(match: dict[str, Any], request: dict[str, Any]) -> bool:
    validate_match(match)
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
    if "host_suffix" in match and not _any_endswith_host(host, match["host_suffix"]):
        return False
    if "path_suffix" in match and not _any_endswith_path(path, match["path_suffix"]):
        return False
    if "path_re" in match:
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
        request = row.get("request")
        # 审查 detection-audit-4：request/headers/expect 类型错按输入错误抛出，由 main 映射为退出 2
        if not isinstance(request, dict):
            raise ValueError(f"http_fixtures.jsonl:{idx}: request 必须是对象")
        headers = request.get("headers")
        if headers is not None and not isinstance(headers, dict):
            raise ValueError(f"http_fixtures.jsonl:{idx}: request.headers 必须是对象")
        expect_raw = row.get("expect")
        if expect_raw is not None and (
            not isinstance(expect_raw, list)
            or not all(isinstance(item, str) for item in expect_raw)
        ):
            raise ValueError(f"http_fixtures.jsonl:{idx}: expect 必须是字符串数组")
        actual = sorted(
            {sig["id"] for sig in signatures if match_request(sig.get("match") or {}, request)}
        )
        expected = sorted(expect_raw or [])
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
        timestamps = row.get("timestamps")
        # 审查 detection-audit-4：timestamps 非数值数组按输入错误抛出，由 main 映射为退出 2
        if not isinstance(timestamps, list) or not all(
            isinstance(t, (int, float)) and not isinstance(t, bool) for t in timestamps
        ):
            raise ValueError(f"beacon_fixtures.jsonl:{idx}: timestamps 必须是数值数组")
        result = beacon_analysis(timestamps)
        # 审查 detection-audit-10：expect 必须是布尔值，字符串 "false" 不能按 bool() 当 True
        expected = row.get("expect")
        if not isinstance(expected, bool):
            raise ValueError(
                f"beacon_fixtures.jsonl:{idx}: expect 必须是布尔值（true/false），"
                f"不能是 {type(expected).__name__}"
            )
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


def evaluate_tls(fixtures: list[dict[str, Any]], baseline: dict[str, list[str]]) -> list[dict]:
    """回放 TLS 夹具（审查 P2-63）。

    两类行：
    - 黄金向量：固定 ClientHello 十六进制捕获 + 期望 JA3 string/hash/SNI，
      直接断言 parse_client_hello → ja3_string → ja3_hash 整条计算链；
    - 分类行：夹具里写死 JA3 哈希字面量，只用记录在案的基线（python_baseline
      + browser_baseline）判定，不再把运行时当前解释器的指纹当答案（自证循环）。
    """
    failures = []
    for idx, row in enumerate(fixtures, 1):
        case = row.get("_case", "")
        if "client_hello_hex" in row:
            try:
                hello = ja3_mod.parse_client_hello(bytes.fromhex(str(row["client_hello_hex"])))
            except ValueError as exc:
                failures.append(
                    {"line": idx, "case": case,
                     "expected": "可解析的 ClientHello", "actual": f"{type(exc).__name__}: {exc}"}
                )
                continue
            actual = {
                "sni": hello["sni"],
                "ja3_string": ja3_mod.ja3_string(hello),
                "ja3_hash": ja3_mod.ja3_hash(hello),
            }
            expected = {
                "sni": row.get("expect_sni", ""),
                "ja3_string": row.get("expect_ja3_string", ""),
                "ja3_hash": row.get("expect_ja3_hash", ""),
            }
            if actual != expected:
                failures.append(
                    {"line": idx, "case": case, "expected": expected, "actual": actual}
                )
            continue
        digest = str(row.get("ja3", ""))
        ua = str(row.get("user_agent", ""))
        # 审查 detection-audit-10：expect_class/expect_flagged 类型严格校验，
        # bool("false") 会把错误夹具当 True 通过；缺字段同样按输入错误拦下。
        expect_class = row.get("expect_class")
        if not isinstance(expect_class, str) or not expect_class:
            raise ValueError(f"tls_fixtures.jsonl:{idx}: expect_class 必须是非空字符串")
        expect_flagged = row.get("expect_flagged")
        if not isinstance(expect_flagged, bool):
            raise ValueError(
                f"tls_fixtures.jsonl:{idx}: expect_flagged 必须是布尔值（true/false），"
                f"不能是 {type(expect_flagged).__name__}"
            )
        # python=[]：只用记录在案的 python_baseline 列表，不掺本机解释器指纹
        cls = ja3_mod.classify(digest, baseline=baseline, python=[])
        # 审查 detection-audit-13：与 DET-S6-01 的 user_agent|contains（casefold）一致，
        # browser_ua 不再大小写敏感，小写 UA 变体不再漏判。
        browser_ua = any(
            s.casefold() in ua.casefold() for s in ("Chrome/", "Firefox/", "Edg/")
        )
        flagged = browser_ua and cls == "python-ssl"
        if cls != expect_class or flagged != expect_flagged:
            failures.append(
                {
                    "line": idx,
                    "case": case,
                    "expected": [expect_class, expect_flagged],
                    "actual": [cls, flagged],
                }
            )
    return failures


def main(argv: list[str] | None = None) -> int:
    # 审查 detection-audit-12：西文代码页/重定向输出下中文 print 不能 UnicodeEncodeError
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    parser = argparse.ArgumentParser(description="网络侧检测特征回放")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        payload = json.loads(SIGNATURES.read_text(encoding="utf-8"))
        signatures = payload["signatures"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        # 审查 P3-99：signatures.json 缺失/坏 JSON/结构不对按 docstring 返回 2
        print(f"[输入错误] signatures.json: {exc}", file=sys.stderr)
        return 2
    # 审查 detection-audit-4：签名条目结构在入口校验，坏条目不再抛
    # KeyError/AttributeError/TypeError traceback（退出码 1 被误读成比对失败）
    if not isinstance(signatures, list):
        print("[输入错误] signatures.json: signatures 必须是数组", file=sys.stderr)
        return 2
    for sig in signatures:
        if not isinstance(sig, dict):
            print("[输入错误] signatures.json: 每条签名必须是对象", file=sys.stderr)
            return 2
        bad_fields = [
            key for key in ("id", "title", "level")
            if not isinstance(sig.get(key), str) or not sig[key].strip()
        ]
        if not isinstance(sig.get("match"), dict):
            bad_fields.append("match")
        if bad_fields:
            print(
                f"[输入错误] signatures.json: 签名条目缺少/非法字段：{', '.join(bad_fields)}",
                file=sys.stderr,
            )
            return 2
        try:
            validate_match(sig["match"])
        except ValueError as exc:
            print(f"signatures.json {sig['id']}: {exc}", file=sys.stderr)
            return 2
    ids = [sig["id"] for sig in signatures]
    duplicates = sorted({sid for sid in ids if ids.count(sid) > 1})
    if duplicates:
        print(f"signatures.json 存在重复 id：{', '.join(duplicates)}", file=sys.stderr)
        return 2
    if args.list:
        for sig in signatures:
            print(f"{sig['id']}  {sig['level']:<8} {','.join(sig.get('attack', [])):<12} {sig['title']}")
        return 0

    try:
        http_rows = load_jsonl(HTTP_FIXTURES)
        beacon_rows = load_jsonl(BEACON_FIXTURES)
        tls_rows = load_jsonl(TLS_FIXTURES)
        baseline = ja3_mod.load_baseline()
        # 审查 detection-audit-7：python_baseline 与 browser_baseline 一起严格加载，
        # 损坏/缺失/_fixture_only 统一按「输入有问题」返回 2，不再静默吞成空表
        python_baseline = ja3_mod.load_python_baseline()
    except (OSError, ValueError) as exc:
        # 审查 P3-99：夹具缺失/坏 JSON 行、基线文件损坏均按「输入有问题」返回 2
        print(f"[输入错误] {exc}", file=sys.stderr)
        return 2
    try:
        http_failures = evaluate_http(signatures, http_rows)
        beacon_failures = evaluate_beacon(beacon_rows)
        tls_failures = evaluate_tls(tls_rows, baseline)
    except (ValueError, TypeError, AttributeError, KeyError, re.error) as exc:
        # 审查 detection-audit-4：夹具结构/类型错按「输入有问题」返回 2，不抛 traceback
        print(f"[输入错误] {exc}", file=sys.stderr)
        return 2
    missing_baseline = [name for name in ("chrome", "edge", "firefox") if not baseline.get(name)]
    if missing_baseline:
        tls_failures.append(
            {"line": 0, "case": f"browser_baseline.json 缺少基线：{','.join(missing_baseline)}",
             "expected": ["non-empty"], "actual": []}
        )
    if not python_baseline:
        tls_failures.append(
            {"line": 0, "case": "python_baseline.json 缺少 Python/OpenSSL 基线（异机部署会漏报 python-ssl）",
             "expected": ["non-empty"], "actual": []}
        )

    report = {
        "ok": not (http_failures or beacon_failures or tls_failures),
        "http": {"signatures": len(signatures), "fixtures": len(http_rows),
                 "failures": http_failures},
        "beacon": {"fixtures": len(beacon_rows), "failures": beacon_failures},
        "tls": {"fixtures": len(tls_rows), "failures": tls_failures,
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
