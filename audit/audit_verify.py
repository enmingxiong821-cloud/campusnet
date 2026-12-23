#!/usr/bin/env python3
"""通用防护能力审计工装：模板 + 目标档案 → 校验 → 证据 → 底稿。

引擎本身不含任何产品专属逻辑。一个被测产品的取值全部是 {{VAR}} 占位符：

  checks.spec.json   技术类别模板：机理 / 影响面 / 命令 / 判据，命令里写 {{VAR}}
  target.json        当前被测目标的取值：engagement、vars、workdir、out_dir
  --target <file>    换被测产品只换 target，不改引擎
  --var KEY=VALUE    命令行临时覆盖占位符（可重复）

用法:
  python audit/audit_verify.py --dry-run            # 只渲染底稿，不执行命令（默认）
  python audit/audit_verify.py --run                # 执行全部适用检查，写 evidence.json
  python audit/audit_verify.py --run --skip C2-01   # 跳过 ID 前缀匹配的检查
  python audit/audit_verify.py --list               # 列出检查项与本机适用性

判定语义（按顺序）:
  PASS         输出命中 pass_on
  FAIL         输出命中 fail_on
  INCONCLUSIVE 两者都没命中
  ERROR        命令起不来 / 超时
  SKIPPED      检查项声明了 platforms，且本机不在其中

退出码: 0 全部 PASS（或 dry-run / --list）; 1 有 FAIL/INCONCLUSIVE/ERROR; 2 配置错误。
"""

from __future__ import annotations

import argparse
import json
import locale
import os
import re
import shlex
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_SPEC = HERE / "checks.spec.json"
DEFAULT_TARGET = HERE / "target.json"

REQUIRED = (
    "id", "name", "mechanism", "impact", "command",
    "pass_on", "fail_on", "pass_criteria", "fail_criteria",
)
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
PLATFORM_TOKENS = {"windows", "win32", "linux", "darwin", "macos", "posix", "any"}
BAD_STATUSES = ("FAIL", "INCONCLUSIVE", "ERROR")


# ---------------------------------------------------------------- 模板 / 目标档案


def builtin_vars() -> dict[str, str]:
    """任何目标档案都能用、且不需要写进档案的内置占位符。"""
    return {
        "PYTHON": sys.executable,
        "AUDIT_DIR": HERE.as_posix(),
        "REPO_ROOT": HERE.parent.as_posix(),
        "PLATFORM": sys.platform,
    }


def substitute(value, mapping: dict[str, str]):
    """递归替换 {{VAR}}；找不到的占位符原样保留（如 {{CONTRACT_ID}} 由委托方填写）。"""
    if isinstance(value, str):
        return PLACEHOLDER.sub(
            lambda m: str(mapping.get(m.group(1), m.group(0))), value
        )
    if isinstance(value, list):
        return [substitute(v, mapping) for v in value]
    if isinstance(value, dict):
        return {k: substitute(v, mapping) for k, v in value.items()}
    return value


def unresolved_names(value) -> list[str]:
    """列出仍留在字符串里的占位符名（去重、按出现顺序）。"""
    found: list[str] = []
    if isinstance(value, str):
        for m in PLACEHOLDER.finditer(value):
            if m.group(1) not in found:
                found.append(m.group(1))
    elif isinstance(value, list):
        for v in value:
            for name in unresolved_names(v):
                if name not in found:
                    found.append(name)
    elif isinstance(value, dict):
        for v in value.values():
            for name in unresolved_names(v):
                if name not in found:
                    found.append(name)
    return found


def load_target(path: Path) -> dict:
    """读目标档案。文件不存在时返回空档案（此时模板里的占位符原样保留）。"""
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SystemExit(f"目标档案不是合法 JSON: {path}: {exc}")
    if not isinstance(data, dict):
        raise SystemExit(f"目标档案顶层必须是对象: {path}")
    for key in ("vars", "engagement"):
        if key in data and not isinstance(data[key], dict):
            raise SystemExit(f"目标档案 {key} 必须是对象: {path}")
    return data


def load_spec(path: Path) -> dict:
    """读并校验模板。空壳或坏正则在这里就拦下，别等到执行到一半才炸。"""
    spec = json.loads(path.read_text(encoding="utf-8"))
    errors: list[str] = []
    seen: set[str] = set()
    for cat in spec.get("categories", []):
        for ck in cat.get("checks", []):
            for key in REQUIRED:
                if key not in ck:
                    errors.append(f"{ck.get('id', '?')}: 缺字段 {key}")
            if ck["id"] in seen:
                errors.append(f"{ck['id']}: 检查项 ID 重复")
            seen.add(ck["id"])
            if not isinstance(ck["command"], list) or not ck["command"]:
                errors.append(f"{ck['id']}: command 需为非空数组")
            for pat in (ck["pass_on"], ck["fail_on"]):
                try:
                    re.compile(pat)
                except re.error as exc:
                    errors.append(f"{ck['id']}: 判据正则非法 {pat!r} ({exc})")
            platforms = ck.get("platforms")
            if platforms is not None:
                if not isinstance(platforms, list) or not platforms:
                    errors.append(f"{ck['id']}: platforms 需为非空数组")
                else:
                    unknown = [p for p in platforms if str(p).lower() not in PLATFORM_TOKENS]
                    if unknown:
                        errors.append(
                            f"{ck['id']}: platforms 含未知取值 {unknown}，"
                            f"可选 {sorted(PLATFORM_TOKENS)}"
                        )
    if not spec.get("categories"):
        errors.append("没有类别")
    if errors:
        raise SystemExit("配置校验失败:\n- " + "\n- ".join(errors))
    return spec


# ---------------------------------------------------------------- 平台


def current_platforms() -> set[str]:
    tokens = {sys.platform.lower()}
    if os.name == "nt":
        tokens |= {"windows", "win32"}
    if sys.platform == "darwin":
        tokens |= {"darwin", "macos"}
    if sys.platform.startswith("linux"):
        tokens.add("linux")
    if os.name == "posix":
        tokens.add("posix")
    return tokens


def platform_applies(ck: dict) -> bool:
    """检查项没写 platforms 就处处适用；写了就只在本机命中其中之一时适用。"""
    tokens = [str(t).lower() for t in (ck.get("platforms") or [])]
    if not tokens or "any" in tokens:
        return True
    return bool(set(tokens) & current_platforms())


# ---------------------------------------------------------------- 执行


def decode_output(raw: bytes) -> str:
    """子进程输出解码：先 UTF-8（本项目 CLI 统一 stdout_ready 成 UTF-8），
    再本地代码页（schtasks / reg 中文 Windows 回 GBK），最后兜底。"""
    if not raw:
        return ""
    # 顺序有讲究：西文 Windows 的 locale 是 cp1252 这种单字节编码，什么都解得开，
    # 排在 gb18030 前面就会把 GBK 中文解成「ÄãºÃ」还一路成功。只有 locale 本身
    # 是中文字符集时才让它先试；否则先试 gb18030，再落到 locale。
    preferred = locale.getpreferredencoding(False) or ""
    cjk_locale = preferred.lower().replace("-", "").startswith(("gb", "cp936"))
    if preferred and cjk_locale:
        candidates = ["utf-8", preferred, "gb18030"]
    else:
        candidates = ["utf-8", "gb18030", preferred]
    for enc in candidates:
        if not enc:
            continue
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def run_check(ck: dict, timeout: float, cwd: Path | None) -> dict:
    cmd = list(ck["command"])
    started = datetime.now().astimezone()
    t0 = time.monotonic()
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    rc: int | None = None
    out = ""
    try:
        proc = subprocess.run(
            cmd, capture_output=True, timeout=timeout,
            cwd=str(cwd) if cwd else None, env=env,
        )
        rc = proc.returncode
        out = decode_output(proc.stdout or b"") + decode_output(proc.stderr or b"")
        if re.search(ck["pass_on"], out, re.S):
            status, note = "PASS", "命中 pass_on"
        elif re.search(ck["fail_on"], out, re.S):
            status, note = "FAIL", "命中 fail_on"
        else:
            status, note = "INCONCLUSIVE", f"无命中（exit={rc}）"
    except subprocess.TimeoutExpired as exc:
        raw = (exc.stdout or b"") + (exc.stderr or b"")
        out = decode_output(raw) if isinstance(raw, bytes) else str(raw)
        status, note = "ERROR", f"超时（>{timeout}s）"
    except (OSError, ValueError) as exc:
        status, note = "ERROR", f"执行失败: {type(exc).__name__}: {exc}"
    return {
        "id": ck["id"],
        "status": status,
        "note": note,
        "command": shlex.join(cmd),
        "returncode": rc,
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "run_at": started.isoformat(timespec="seconds"),
        "output_tail": out[-4000:],
    }


# ---------------------------------------------------------------- 渲染


def render(
    spec: dict,
    results: dict[str, dict],
    engagement: dict,
    *,
    target_name: str = "",
    generated_at: str = "",
) -> str:
    lines = [
        "# 审计工作底稿：防护能力验证",
        "",
        f"- 合同：{engagement.get('contract_ref', '—')}　NDA：{engagement.get('nda_ref', '—')}",
        f"- 被测：{engagement.get('target_product', '—')}（{engagement.get('target_build', '—')}）"
        f"　基线：{engagement.get('baseline_date', '—')}",
    ]
    if target_name or generated_at:
        lines.append(f"- 目标档案：{target_name or '—'}　生成：{generated_at or '—'}")
    lines += ["", "## 实测汇总", "", "| 检查项 | 判定 | 说明 |", "|---|---|---|"]
    tally: list[str] = []
    for cat in spec["categories"]:
        for ck in cat["checks"]:
            res = results.get(ck["id"])
            st = res["status"] if res else "待执行"
            note = res["note"] if res else "本次未执行"
            tally.append(st)
            lines.append(f"| {ck['id']} {ck['name']} | {st} | {note} |")
    counts = Counter(tally)
    order = ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED", "待执行")
    summary = " · ".join(f"{k} {counts[k]}" for k in order if counts[k])
    lines.append(f"| **合计** | {summary} | 共 {len(tally)} 项 |")
    lines.append("")

    for cat in spec["categories"]:
        lines += [f"## {cat['id']}　{cat['name']}", f"- 供应商声称：{cat.get('vendor_claim', '—')}", ""]
        for ck in cat["checks"]:
            res = results.get(ck["id"])
            if res:
                st = f"**{res['status']}**　{res['note']}"
                if res.get("run_at"):
                    st += f"（{res['run_at']}）"
            else:
                st = "待执行"
            lines += [
                f"### {ck['id']}　{ck['name']}",
                f"- 技术机理：{ck['mechanism']}",
                f"- 影响面：{ck['impact']}",
                f"- 验证命令：`{shlex.join(ck['command'])}`",
            ]
            if ck.get("platforms"):
                lines.append(f"- 适用平台：{', '.join(ck['platforms'])}")
            if ck.get("remediation"):
                lines.append(f"- 补救：{ck['remediation']}")
            lines += [
                f"- 通过判据：{ck['pass_criteria']}",
                f"- 失败判据：{ck['fail_criteria']}",
                f"- 实测：{st}",
                "",
            ]
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------- 入口


def _split_ids(text: str) -> list[str]:
    return [p.strip() for p in text.split(",") if p.strip()]


def _parse_overrides(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise SystemExit(f"--var 需要 KEY=VALUE 形式: {item!r}")
        key, value = item.split("=", 1)
        out[key.strip()] = value
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="通用防护能力审计工装：模板 + 目标档案 → 校验 → 证据 → 底稿"
    )
    ap.add_argument("--spec", default=str(DEFAULT_SPEC), help="技术类别模板（默认 audit/checks.spec.json）")
    ap.add_argument(
        "--target", default=os.environ.get("AUDIT_TARGET", str(DEFAULT_TARGET)),
        help="目标档案（默认 audit/target.json，或环境变量 AUDIT_TARGET）",
    )
    ap.add_argument("--out-dir", default="", help="底稿/证据输出目录（默认取目标档案 out_dir，否则模板所在目录）")
    ap.add_argument("--var", action="append", default=[], metavar="KEY=VALUE", help="覆盖/补充占位符，可重复")
    ap.add_argument("--dry-run", action="store_true", help="只渲染底稿，不执行命令（默认行为）")
    ap.add_argument("--run", action="store_true", help="执行检查并写 evidence.json")
    ap.add_argument("--only", default="", help="只跑 ID 前缀匹配的检查项，逗号分隔")
    ap.add_argument("--skip", default="", help="跳过 ID 前缀匹配的检查项，逗号分隔")
    ap.add_argument("--timeout", type=float, default=30.0, help="单条命令超时秒数")
    ap.add_argument("--fresh", action="store_true", help="忽略已有 evidence.json，从头记录")
    ap.add_argument("--list", action="store_true", help="列出检查项与本机适用性后退出")
    args = ap.parse_args(argv)

    spec_path = Path(args.spec).resolve()
    target_path = Path(args.target).resolve()
    target = load_target(target_path)
    spec = load_spec(spec_path)

    mapping = {
        **builtin_vars(),
        **{k: str(v) for k, v in (target.get("vars") or {}).items()},
        **_parse_overrides(args.var),
    }
    spec = substitute(spec, mapping)
    engagement = substitute(
        {**spec.get("engagement", {}), **(target.get("engagement") or {})}, mapping
    )

    if args.out_dir:
        out_dir = Path(args.out_dir).resolve()
    elif target.get("out_dir"):
        out_dir = (target_path.parent / str(target["out_dir"])).resolve()
    else:
        out_dir = spec_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)
    evidence_path = out_dir / "evidence.json"
    workpaper_path = out_dir / "workpaper.md"

    workdir = Path(target.get("workdir", "."))
    if not workdir.is_absolute():
        workdir = (target_path.parent / workdir).resolve()
    if not workdir.is_dir():
        workdir = Path.cwd()

    checks = [(cat, ck) for cat in spec["categories"] for ck in cat["checks"]]

    if args.list:
        for _cat, ck in checks:
            ok = platform_applies(ck)
            tag = "适用" if ok else f"不适用（需 {','.join(ck.get('platforms') or [])}）"
            print(f"{ck['id']:<8} {tag:<24} {ck['name']}")
        return 0

    previous: dict[str, dict] = {}
    if not args.fresh and evidence_path.is_file():
        try:
            raw = json.loads(evidence_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                previous = {k: v for k, v in raw.items() if not k.startswith("_")}
        except (json.JSONDecodeError, OSError):
            previous = {}

    results = dict(previous)
    if args.run:
        only = _split_ids(args.only)
        skip = _split_ids(args.skip)
        for _cat, ck in checks:
            cid = ck["id"]
            if only and not any(cid.startswith(p) for p in only):
                continue
            if any(cid.startswith(p) for p in skip):
                continue
            if not platform_applies(ck):
                results[cid] = {
                    "id": cid,
                    "status": "SKIPPED",
                    "note": f"平台不匹配（需 {','.join(ck['platforms'])}，当前 {sys.platform}）",
                }
                continue
            results[cid] = run_check(ck, args.timeout, workdir)
        meta = {
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": target.get("name", target_path.name),
            "platform": sys.platform,
            "spec": spec_path.name,
            "workdir": str(workdir),
        }
        payload = dict(results)
        payload["_meta"] = meta
        evidence_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    generated_at = ""
    if evidence_path.is_file() and args.run:
        generated_at = json.loads(evidence_path.read_text(encoding="utf-8")).get("_meta", {}).get("generated_at", "")
    out = render(
        spec, results, engagement,
        target_name=str(target.get("name", target_path.name if target_path.is_file() else "")),
        generated_at=generated_at,
    )
    workpaper_path.write_text(out, encoding="utf-8")
    print(out)
    print(f"[artifact] 底稿 {workpaper_path}")
    print(f"[artifact] 证据 {evidence_path if args.run else '(未执行，--run 生成)'}")
    left = unresolved_names(spec)
    if left:
        print(f"[占位符] 未解析（保留原样）：{', '.join(left)}")
    if args.run:
        bad = [k for k, v in results.items() if v.get("status") in BAD_STATUSES]
        passed = sum(1 for v in results.values() if v.get("status") == "PASS")
        print(f"[结论] PASS {passed}/{len(results)}，未通过：{bad or '无'}")
        return 0 if not bad else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
