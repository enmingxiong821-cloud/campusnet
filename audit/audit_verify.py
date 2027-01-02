#!/usr/bin/env python3
"""通用防护能力审计工装：模板 + 目标档案 → 校验 → 证据 → 底稿。

引擎本身不含产品专属逻辑；但随仓库分发的 checks.spec.json 与 probes/ 是 campusnet
专用模板（直接查 accounts 表、解析 srun.py、驱动 campusnet Monitor 状态机）。
换不同产品需要另写模板与探针（参考 examples/ 的无产品示例）；同一产品换目标档案
或换机器才只需换 --target。占位符约定：

  checks.spec.json   技术类别模板：机理 / 影响面 / 命令 / 判据，命令里写 {{VAR}}
  target.json        当前被测目标的取值：engagement、vars、workdir、out_dir
  --target <file>    同一产品换目标/换机器只换 target；换产品还需换模板与探针
  --var KEY=VALUE    命令行临时覆盖占位符（可重复）

用法:
  python audit/audit_verify.py --dry-run            # 只渲染底稿，不执行命令（默认）
  python audit/audit_verify.py --run                # 执行全部无副作用检查，写 evidence.json
  python audit/audit_verify.py --run --only C2-01   # 显式执行带 side_effects 的检查（会触网/读生产库）
  python audit/audit_verify.py --run --skip C2-01   # 跳过 ID 前缀匹配的检查
  python audit/audit_verify.py --list               # 列出检查项与本机适用性

安全默认（审查 P2-66 / 复核 8）:
  - 带 side_effects 的检查（触网、读/写生产库）默认记为 SKIPPED，只有 --only 显式点名
    或 --allow-side-effects 才执行；
  - 默认输出目录是系统临时目录下的 audit-verify（不写仓库），用 --out-dir 指定存档目录；
  - 写 evidence.json 前对 output_tail / command / _meta.workdir / _meta.vars 做脱敏
    （SID、主机名、Users 路径），并在 _meta 记录 git commit/version、模板 sha256、
    目标档案 sha256、platform、解析后的 workdir 与 --var 覆盖；另存 workdir_sha256 /
    vars_sha256（原始值的 sha256，只存哈希不存明文）作为合并比较用的指纹——脱敏串只用于
    展示，两个用户/主机脱敏后同形也不会误合并；--only 合并旧 evidence 时校验这些指纹，
    任一不匹配即丢弃（审查 P3-97 / detection-audit-6）。

判定语义（按顺序）:
  FAIL         输出命中 fail_on（优先于 pass_on，不论退出码）
  ERROR        退出码非 0 且未命中 fail_on / 命令起不来 / 超时
  PASS         退出码 0 且输出命中 pass_on
  INCONCLUSIVE 退出码 0 且两者都没命中
  SKIPPED      检查项声明了 platforms 且本机不在其中，或 side_effects 未显式启用，或 --skip 跳过
  MANUAL       模板声明 manual（现场人工确认项，无法软件验证）：不执行命令、记「待人工确认」，
               不进入 PASS/结论汇总（审查 detection-audit-9）

退出码: 0 全部 PASS（或 dry-run / --list）; 1 有 FAIL/INCONCLUSIVE/ERROR;
2 配置错误（参数、模板/目标档案校验失败、--target 非文件、输出目录不可写、
--timeout 非正数或非有限值、--only/--skip 前缀未匹配任何检查项、--only/--skip 合并后无可执行项，
含 --skip 单独排空全部检查项；以及判据占位符替换后正则非法或为空/line_re 非法；--run 时没有任何自动检查项真正执行
——全部 SKIPPED（平台不匹配 / --skip / side_effects 默认跳过）也按 2 处理，不再报 PASS 0/N 退出 0）。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import locale
import math
import os
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from functools import lru_cache
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_SPEC = HERE / "checks.spec.json"
DEFAULT_TARGET = HERE / "target.json"

REQUIRED = (
    "id", "name", "mechanism", "impact", "command",
    "pass_on", "fail_on", "pass_criteria", "fail_criteria",
)
# 审查 detection-audit-9：manual 检查项（现场人工确认，如 BIOS 固件项）没有可执行
# 命令与自动判据，只要求机理/影响面/人话判据与 manual 说明。
MANUAL_REQUIRED = (
    "id", "name", "mechanism", "impact", "pass_criteria", "fail_criteria", "manual",
)
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
PLATFORM_TOKENS = {"windows", "win32", "linux", "darwin", "macos", "posix", "any"}
# 审查 detection-audit-3（review10）：evidence 条目的 status 只认这六种；未知状态
# （如被外部编辑成 OK）视为形状非法丢弃，不能既进分母又不算未通过。结论段也不再
# 依赖旧的 BAD_STATUSES 枚举，executed 中非 PASS 一律记未通过。
VALID_STATUSES = ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED", "MANUAL")
SID_RE = re.compile(r"\bS-1-\d+(?:-\d+){2,}\b")
# 审查 detection-audit-4：用户名段允许空格，必须匹配到下一个路径分隔符为止
# （旧实现 [^\s] 遇到 `C:\Users\Alice Smith\` 只脱掉 Alice，Smith 原样泄露）。
# 审查 detection-audit-2（review8）：空格分段加终止约束（`(?!\S*[:：])` 后面跟字段
# 标签 `状态:` 的分段不吞），账号后必须是路径分隔符/行尾/标点，不再把行内后续文本
# （`C:\Users\alice 状态: 就绪` 的 `状态`）一并当用户名吃掉。
_USERS_TAIL = r"(?=$|[\\/\s\"'<>.,;:!?()\[\]{}，。；：！？）])"
WINDOWS_USERS_RE = re.compile(
    r"(?i)([A-Za-z]:[\\/]+Users[\\/]+)"
    r"[^\\/\r\n\"'<>:：\s,;]+(?: (?!\S*[:：])[^\\/\r\n\"'<>:：\s,;]+)*"
    + _USERS_TAIL
)
UNIX_USERS_RE = re.compile(r"(?i)(/home/|/Users/)[^/\r\n\"'<>]+")
# 审查 detection-audit-4：schtasks XML 的 <User_Id>/<UserId>/<Author> 里是 HOST\user，
# 路径规则不覆盖；显式脱敏反斜杠后的账号名（用户名允许空格，到标签结束）。
WINDOWS_ACCOUNT_XML_RE = re.compile(
    r"(?i)(<(?:User_?Id|Author)>[^\s<>\\]+\\)([^<>\\]+?)(?=</)"
)
# /RU "DOMAIN\user" 与「运行身份: DOMAIN\user」上下文里的账号名。
# 审查 detection-audit-4（review7）：账号名允许空格——/RU "DOMAIN\Alice Smith" 的
# 账号到引号为止，未加引号时到空白/引号/斜杠/行尾分隔符为止（旧实现在空格处截断，
# 后半段 Smith 原样泄露）。
# 审查 detection-audit-2（review8）：空格分段只吃到「后面跟字段标签
# （`状态:` 等）」之前，`运行身份: CORP\Alice 状态: 就绪` 不再吞掉后续字段。
WINDOWS_ACCOUNT_CONTEXT_RE = re.compile(
    r"(?i)((?:/RU\s+|\u8fd0\u884c\u8eab\u4efd[:\uff1a]?\s*)[\"']?[^\s<>\\\"']+\\)"
    r"([^\s<>\"'\\/:：,;]+(?: (?!\S*[:：])[^\s<>\"'\\/:：,;]+)*)"
)
# 审查 detection-audit-6（review8）：schtasks /query /v /fo list 把账号名写在
# 「作为用户运行: <user>」「Run As User: <user>」「登录身份: <user>」行（S4U 任务
# 只有裸用户名、没有 DOMAIN\ 前缀），旧规则要求账号前有 \ 或 /，裸账号名原样泄露。
# 带域（DOMAIN\user）时连域一起脱敏；后面的 `状态:` 等字段不吞。
WINDOWS_RUNAS_USER_RE = re.compile(
    r"(?i)((?:\u4f5c\u4e3a\u7528\u6237\u8fd0\u884c|Run As User|\u767b\u5f55\u8eab\u4efd)"
    r"\s*[:：]\s*[\"']?)"
    r"(?:[^\s<>\"'\\/:：,;]+[\\/]+)?"
    r"([^\s<>\"'\\/:：,;]+(?: (?!\S*[:：])[^\s<>\"'\\/:：,;]+)*)"
)
# 通用 DOMAIN\user：全大写域名 + 含小写字母的账号名，仅匹配独立的单段反斜杠对，
# 不碰注册表/路径（HKLM\SYSTEM 全大写且多段反斜杠、C:\Windows\System32\... 多段）。
# 审查 detection-audit-4（review7）：账号允许单个空格分段（DOMAIN\Alice Smith 整体
# 脱敏）。
# 审查 detection-audit-2（review8）：尾随边界收回归负向——账号名后不得紧跟反斜杠
# 或单词字符（`Windows NT\CurrentVersion\...`、`SYSTEM\CurrentControlSet\Control`
# 这类多段注册表路径不再命中），也不得在半截账号处停下（空格后仍接
# `单词\` 时回退）；`Windows NT\` 产品键名显式排除（行尾也不误伤）。
WINDOWS_DOMAIN_ACCOUNT_RE = re.compile(
    r"(?<!(?i:Windows) )(?<![\\A-Za-z0-9_])([A-Z][A-Z0-9_-]*\\)"
    r"([A-Za-z](?=[A-Za-z0-9_.-]*(?: [A-Za-z0-9_.-]+)*[a-z])[A-Za-z0-9_.-]*(?: (?!\S*[:：])[A-Za-z0-9_.-]+)*)"
    r"(?![\\A-Za-z0-9_.-])(?! [A-Za-z0-9_.-]+[\\/])"
)


def _config_error(message: str):
    """配置错误统一退出码 2（审查 P2-67）。"""
    print(f"配置错误: {message}", file=sys.stderr)
    raise SystemExit(2)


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


def build_mapping(target: dict | None, overrides: dict[str, str] | None = None) -> dict[str, str]:
    """内置占位符 + 目标档案 vars + 命令行覆盖；vars 里可以引用内置占位符（如 {{REPO_ROOT}}）。"""
    builtin = builtin_vars()
    target_vars = {
        str(key): substitute(str(value), builtin)
        for key, value in ((target or {}).get("vars") or {}).items()
    }
    return {**builtin, **target_vars, **(overrides or {})}


def resolve_workdir(target: dict | None, target_path: Path, mapping: dict[str, str]) -> Path:
    """解析目标档案 workdir：支持占位符，缺失目录按配置错误退出 2（不回退 cwd）。"""
    configured = str((target or {}).get("workdir", "."))
    resolved = substitute(configured, mapping)
    workdir = Path(resolved)
    if workdir.is_absolute():
        workdir = workdir.resolve()
    else:
        workdir = (target_path.parent / workdir).resolve()
    if not workdir.is_dir():
        _config_error(
            f"目标档案 workdir 不存在或不是目录：{configured!r}"
            f"（相对路径以目标档案所在目录为基准）"
        )
    return workdir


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


class Redactor:
    """写证据前脱敏：SID、主机名、Users 路径、Windows 账号名（HOST\\user / DOMAIN\\user）
    + 目标档案 redact.extra 自定义规则。

    目标档案写 `"redact": false` 可关闭；`"redact": {"extra": [["regex", "repl"]]}`
    可追加规则（审查 P2-66）。
    """

    def __init__(self, target: dict | None = None):
        cfg = (target or {}).get("redact")
        self.enabled = not (
            cfg is False or (isinstance(cfg, dict) and cfg.get("enabled") is False)
        )
        extra = cfg.get("extra") if isinstance(cfg, dict) else None
        # 审查 detection-audit-2（review10）：extra 形状必须先显式校验——旧实现把
        # 迭代放在 try 之外，非可迭代值（5/true）抛裸 TypeError 不按配置错误退出 2；
        # dict / 2 字符串会被当 (pattern, repl) 静默解包安装规则，空正则 '' 还会在
        # 每个字符间插替换把证据内容改坏。
        if extra is None:
            extra = []
        if not isinstance(extra, list):
            _config_error(
                f"目标档案 redact.extra 非法：必须是 [pattern, repl] 列表，收到 {extra!r}"
            )
        for item in extra:
            if (
                not isinstance(item, (list, tuple))
                or len(item) != 2
                or not str(item[0]).strip()
            ):
                _config_error(
                    "目标档案 redact.extra 非法：每项必须是长度 2 的 [pattern, repl]，"
                    f"且 pattern 非空：{item!r}"
                )
        hostnames: set[str] = set()
        try:
            hostnames.add(socket.gethostname())
        except OSError:  # pragma: no cover - 极端环境取不到主机名
            pass
        for env in ("COMPUTERNAME", "HOSTNAME"):
            if os.environ.get(env):
                hostnames.add(os.environ[env])
        self.patterns: list[tuple[re.Pattern[str], str]] = []
        if not self.enabled:
            return
        # 审查 detection-audit-4：schtasks 输出里的 <User_Id>HOST\user</User_Id>、DOMAIN\user、
        # /RU "HOST\user" 带着本机账号名，旧脱敏表只认 C:\Users 与 /home 路径。
        self.patterns = [
            (SID_RE, "<SID>"),
            (WINDOWS_USERS_RE, r"\1<user>"),
            (UNIX_USERS_RE, r"\1<user>"),
            (WINDOWS_ACCOUNT_XML_RE, r"\1<user>"),
            (WINDOWS_ACCOUNT_CONTEXT_RE, r"\1<user>"),
            (WINDOWS_RUNAS_USER_RE, r"\1<user>"),
            (WINDOWS_DOMAIN_ACCOUNT_RE, r"\1<user>"),
        ]
        # 用环境里的真实账号名兜住裸 DOMAIN\user / HOST\user：仅替换紧跟在 \ 或 /
        # 之后、边界完整的账号名，不会误伤注册表键（HKLM\SYSTEM）或普通路径。
        usernames: set[str] = set()
        for env in ("USERNAME", "USER", "LOGNAME"):
            value = os.environ.get(env, "").strip()
            if value:
                usernames.add(value)
        for username in sorted(usernames):
            if len(username) >= 2:
                self.patterns.append((
                    re.compile(
                        r"(?i)(?<=[\\/])" + re.escape(username) + r"(?=[\\/\s\"'<>]|$)"
                    ),
                    "<user>",
                ))
        for host in sorted(hostnames):
            if host and len(host) >= 3:
                self.patterns.append((re.compile(re.escape(host), re.I), "<HOST>"))
        for pattern, repl in extra:
            try:
                compiled = re.compile(str(pattern))
                repl_text = str(repl)
                # 审查 detection-audit-5（review7）：替换模板（如 \9 引用不存在的分组）
                # 只在 sub() 时才抛 re.error，必须在配置加载期试跑一次拦成配置错误退出 2。
                # 审查 detection-audit-1（review8）：`\g<name>` 引用不存在的命名组时
                # CPython 抛的是 IndexError（不是 re.error），同样要拦成配置错误。
                compiled.sub(repl_text, "")
            except (TypeError, ValueError, re.error, IndexError) as exc:
                _config_error(
                    f"目标档案 redact.extra 非法：{[pattern, repl]!r} ({exc})"
                )
            self.patterns.append((compiled, repl_text))

    def __call__(self, text: str) -> str:
        if not self.enabled or not text:
            return text
        for pattern, repl in self.patterns:
            try:
                text = pattern.sub(repl, text)
            except (re.error, IndexError):
                # 审查 detection-audit-5（review7）：__init__ 已校验 repl 模板，这里只做
                # 兜底，不让坏模板在写证据/底稿中途抛 traceback。
                # 审查 detection-audit-1（review8）：\g<name> 的 IndexError 同样兜底。
                continue
        return text


def _valid_evidence_entry(entry) -> bool:
    """审查 detection-audit-6：evidence 条目必须是含字符串 status/note 的对象。

    审查 detection-audit-3（review10）：status 限定 VALID_STATUSES 白名单，未知状态
    （如 OK / 拼错）视为形状非法丢弃；旧实现只查 str，未知状态计入分母却不算未通过，
    结论输出「PASS 1/2、未通过：无」并退出 0。
    """
    return (
        isinstance(entry, dict)
        and entry.get("status") in VALID_STATUSES
        and isinstance(entry.get("note"), str)
    )


def side_effects_of(ck: dict) -> list[str]:
    raw = ck.get("side_effects")
    if not raw:
        return []
    if isinstance(raw, str):
        return [raw]
    return [str(item) for item in raw]


def load_target(path: Path) -> dict:
    """读目标档案。文件不存在时返回空档案（此时模板里的占位符原样保留）。"""
    # 审查 detection-audit-7：路径存在但不是文件（如目录）按配置错误退出 2
    if path.exists() and not path.is_file():
        _config_error(f"目标档案存在但不是文件: {path}")
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, UnicodeDecodeError) as exc:
        # 审查 detection-audit-7：GBK/ANSI 另存的档案抛 UnicodeDecodeError（不是
        # JSONDecodeError），按同类输入错误退出 2，不抛 traceback。
        _config_error(f"目标档案不是合法 JSON: {path}: {exc}")
    if not isinstance(data, dict):
        _config_error(f"目标档案顶层必须是对象: {path}")
    for key in ("vars", "engagement"):
        if key in data and not isinstance(data[key], dict):
            _config_error(f"目标档案 {key} 必须是对象: {path}")
    return data


def load_spec(path: Path) -> dict:
    """读并校验模板。空壳、缺字段、坏正则或空判据在这里就拦下，别等到执行到一半才炸。"""
    try:
        spec = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        # 审查 detection-audit-7：非 UTF-8 模板同样按配置错误退出 2
        _config_error(f"模板不是合法 JSON: {path}: {exc}")
    if not isinstance(spec, dict):
        _config_error(f"模板顶层必须是对象: {path}")
    errors: list[str] = []
    seen: set[str] = set()
    # 审查 detection-audit-4：spec.engagement 存在时必须是映射且值为字符串——
    # 否则 main 的 {**engagement} 与 render 的 f-string 会抛 TypeError/KeyError
    engagement = spec.get("engagement")
    if engagement is not None:
        if not isinstance(engagement, dict):
            errors.append("engagement 必须是对象")
        else:
            bad_engagement = [str(k) for k, v in engagement.items() if not isinstance(v, str)]
            if bad_engagement:
                errors.append(
                    f"engagement 的值必须是字符串：{', '.join(bad_engagement)}"
                )
    categories = spec.get("categories")
    total_checks = 0
    # 审查 detection-audit-6：categories 非数组、类别缺 checks 或 checks 为空/非数组
    # 都在这里拦下，不留到 main 抛 TypeError/KeyError 或静默 0 检查项 PASS
    if not isinstance(categories, list):
        errors.append("categories 必须是数组")
        categories = []
    elif not categories:
        errors.append("没有类别")
    for cat in categories:
        if not isinstance(cat, dict):
            errors.append("类别必须是对象")
            continue
        # 审查 detection-audit-4：类别 id/name 非字符串会在 render 抛 KeyError/TypeError
        cat_id = cat.get("id")
        cat_name = cat.get("name")
        if not isinstance(cat_id, str) or not cat_id.strip():
            errors.append("类别 id 需为非空字符串")
        if not isinstance(cat_name, str) or not cat_name.strip():
            errors.append(f"类别 {cat.get('id', '?')}: name 需为非空字符串")
        cat_checks = cat.get("checks")
        if not isinstance(cat_checks, list) or not cat_checks:
            errors.append(f"类别 {cat.get('id', '?')}: checks 必须是非空数组")
            continue
        total_checks += len(cat_checks)
        for ck in cat_checks:
            if not isinstance(ck, dict):
                errors.append("检查项必须是对象")
                continue
            cid = ck.get("id", "?")
            # 审查 detection-audit-9：manual 是现场人工确认项，不执行命令，
            # 不要求 command/pass_on/fail_on，也不能与它们同时声明
            is_manual = "manual" in ck
            if is_manual:
                manual = ck["manual"]
                if not isinstance(manual, str) or not manual.strip():
                    errors.append(f"{cid}: manual 需为非空字符串")
                stray = [key for key in ("command", "pass_on", "fail_on") if key in ck]
                if stray:
                    errors.append(f"{cid}: manual 检查项不能同时声明 {', '.join(stray)}")
                missing = [key for key in MANUAL_REQUIRED if key not in ck]
            else:
                missing = [key for key in REQUIRED if key not in ck]
            for key in missing:
                errors.append(f"{cid}: 缺字段 {key}")
            # 审查 P2-67：缺必填键时跳过后续索引，别再抛 KeyError traceback
            if missing:
                continue
            if not isinstance(cid, str) or not cid.strip():
                errors.append(f"{cid!r}: id 需为非空字符串")
                continue
            if cid in seen:
                errors.append(f"{cid}: 检查项 ID 重复")
            seen.add(cid)
            if not is_manual:
                if not isinstance(ck["command"], list) or not ck["command"]:
                    errors.append(f"{cid}: command 需为非空数组")
                elif not all(isinstance(part, str) for part in ck["command"]):
                    errors.append(f"{cid}: command 元素必须都是字符串")
                for label, pat in (("pass_on", ck["pass_on"]), ("fail_on", ck["fail_on"])):
                    if not isinstance(pat, str):
                        errors.append(f"{cid}: {label} 必须是字符串")
                        continue
                    if not pat.strip():
                        errors.append(f"{cid}: {label} 判据正则不能为空")
                        continue
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        errors.append(f"{cid}: 判据正则非法 {pat!r} ({exc})")
                # 审查 detection-audit-3：可选的结构化判据 pass_on_groups（多阶段同组判定）
                groups_cfg = ck.get("pass_on_groups")
                if groups_cfg is not None:
                    _validate_groups_config(cid, groups_cfg, errors)
            platforms = ck.get("platforms")
            if platforms is not None:
                if not isinstance(platforms, list) or not platforms:
                    errors.append(f"{cid}: platforms 需为非空数组")
                else:
                    unknown = [p for p in platforms if str(p).lower() not in PLATFORM_TOKENS]
                    if unknown:
                        errors.append(
                            f"{cid}: platforms 含未知取值 {unknown}，"
                            f"可选 {sorted(PLATFORM_TOKENS)}"
                        )
            effects = ck.get("side_effects")
            if effects is not None and not isinstance(effects, (str, list)):
                errors.append(f"{cid}: side_effects 需为字符串或数组")
    if categories and total_checks == 0:
        errors.append("没有任何检查项")
    if errors:
        _config_error("配置校验失败:\n- " + "\n- ".join(errors))
    return spec


def _validate_groups_config(
    cid: str, groups_cfg, errors: list[str], *, suffix: str = ""
) -> None:
    """校验 pass_on_groups 配置；load_spec 与 validate_substituted_criteria 共用。

    审查 detection-audit-1（review7）：stages 是必需的同组阶段，optional_stages
    是可选阶段（窗口内出现时要求与必需阶段同组）。
    审查 detection-audit-6（review7）：占位符替换后同样复用该函数校验 line_re 与命名分组。
    """
    if not isinstance(groups_cfg, dict):
        errors.append(f"{cid}: pass_on_groups 必须是对象{suffix}")
        return
    line_re = groups_cfg.get("line_re")
    compiled = None
    if not isinstance(line_re, str) or not line_re.strip():
        errors.append(f"{cid}: pass_on_groups.line_re 必须是非空字符串{suffix}")
    else:
        try:
            compiled = re.compile(line_re)
        except re.error as exc:
            errors.append(f"{cid}: pass_on_groups.line_re 正则非法{suffix} ({exc})")
    stages = groups_cfg.get("stages")
    if (
        not isinstance(stages, list)
        or not stages
        or not all(isinstance(s, str) and s.strip() for s in stages)
    ):
        errors.append(f"{cid}: pass_on_groups.stages 必须是非空字符串数组{suffix}")
        stages = []
    optional_stages = groups_cfg.get("optional_stages")
    if optional_stages is not None:
        if not isinstance(optional_stages, list) or not all(
            isinstance(s, str) and s.strip() for s in optional_stages
        ):
            errors.append(
                f"{cid}: pass_on_groups.optional_stages 必须是非空字符串数组{suffix}"
            )
        elif set(optional_stages) & set(stages):
            errors.append(
                f"{cid}: pass_on_groups.optional_stages 不能与 stages 重叠{suffix}"
            )
    group_by = groups_cfg.get("group_by", [])
    if not isinstance(group_by, list) or not all(
        isinstance(g, str) and g for g in group_by
    ):
        errors.append(f"{cid}: pass_on_groups.group_by 必须是字符串数组{suffix}")
    elif compiled is not None:
        missing_groups = [
            g for g in group_by + ["stage"]
            if g not in compiled.groupindex
        ]
        if missing_groups:
            errors.append(
                f"{cid}: pass_on_groups.line_re 缺少命名分组："
                f"{', '.join(missing_groups)}{suffix}"
            )


def validate_substituted_criteria(spec: dict) -> None:
    """审查 detection-audit-6：占位符替换后再编译一次 pass_on/fail_on/line_re。

    load_spec 编译的是含 {{VAR}} 的原样模板；--var / 目标档案的值带正则元字符
    （如 `(unclosed`、Windows 路径里的 `\\U`）时替换后的判据可能非法，或者
    `--var P=` 把 pass_on 变成空串（re.search('') 恒真 → 无条件 PASS），必须在这里
    按配置错误退出 2，不能等 judge 抛 re.PatternError 中途崩溃（无证据/底稿）。
    """
    errors: list[str] = []
    for cat in spec.get("categories") or []:
        for ck in cat.get("checks") or []:
            if not isinstance(ck, dict) or "manual" in ck:
                continue
            cid = ck.get("id", "?")
            for label in ("pass_on", "fail_on"):
                pattern = ck.get(label)
                if not isinstance(pattern, str):
                    continue
                if not pattern.strip():
                    errors.append(
                        f"{cid}: {label} 替换占位符后为空（会让判据恒真/恒假）"
                    )
                    continue
                try:
                    re.compile(pattern)
                except re.error as exc:
                    errors.append(
                        f"{cid}: {label} 替换占位符后正则非法 {pattern!r} ({exc})"
                    )
            groups_cfg = ck.get("pass_on_groups")
            if groups_cfg is not None:
                _validate_groups_config(
                    cid, groups_cfg, errors, suffix="（占位符替换后）"
                )
    if errors:
        _config_error("配置校验失败（占位符替换后）:\n- " + "\n- ".join(errors))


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


def _match_pass_groups(ck: dict, out: str) -> bool | None:
    """审查 detection-audit-3：可选的结构化判据 `pass_on_groups`。

    行格式由 line_re 解析出命名分组（date/stage/account 等）；同一 group_by 组合
    下出现 stages 列出的全部 stage 即通过（不看行序、不要求相邻）。C5-01 用它在
    2000 条保留事件里找「同一账号同一天」的记录，避免在 15s 探活节奏下只盯最近
    50 条造成假阴性。未配置该键时返回 None。

    审查 detection-audit-1（review7）：`stages` 降为实际必有的阶段（健康在线账号
    每轮只写 probe）；可选 `optional_stages` 列出「出现才约束」的阶段——窗口内
    若出现这些阶段的记录，其账号/日期必须可解析（分组字段非空）且与该 probe 同
    组（同账号同日），跨天/跨账号/解析不出的可选记录都不算通过。
    """
    cfg = ck.get("pass_on_groups")
    if cfg is None:
        return None
    if not isinstance(cfg, dict):
        return False
    try:
        line_re = re.compile(str(cfg["line_re"]))
    except (KeyError, re.error):
        return False
    stages = [str(s) for s in (cfg.get("stages") or [])]
    optional_raw = cfg.get("optional_stages") or []
    if not isinstance(optional_raw, list) or not all(
        isinstance(s, str) and s.strip() for s in optional_raw
    ):
        return False
    optional = {s.strip() for s in optional_raw}
    group_by = [str(name) for name in (cfg.get("group_by") or [])]
    if not stages:
        return False
    required = set(stages)
    wanted = required | optional
    seen: dict[tuple[str, ...], set[str]] = {}
    # 可选的粗匹配：line_re 解析失败的 events 行若 stage 属于 optional_stages，
    # 说明该可选记录账号/日期不可解析，直接判不一致（不能当无关行忽略）。
    loose_re = None
    if optional:
        loose_re = re.compile(
            r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \[[^\]]+\]\s+(?P<stage>\S+)"
        )
    for line in out.splitlines():
        match = line_re.match(line)
        if not match:
            if loose_re is not None:
                loose = loose_re.match(line)
                if loose and loose.group("stage") in optional:
                    return False
            continue
        parts = match.groupdict()
        stage = parts.get("stage")
        if stage not in wanted:
            continue
        key = tuple(str(parts.get(name) or "") for name in group_by)
        if any(not value for value in key):
            # 账号/日期等分组字段解析为空：可选阶段记录不可解析视为不一致
            if stage in optional:
                return False
            continue
        seen.setdefault(key, set()).add(stage)
    passing = {key for key, found in seen.items() if required <= found}
    if not passing:
        return False
    if optional:
        # 窗口内出现 optional_stages 记录时，要求它落在通过组（同账号同日）里
        for key, found in seen.items():
            if found & optional and key not in passing:
                return False
    return True


def judge(ck: dict, out: str, rc: int | None) -> tuple[str, str]:
    """判定语义（审查 P2-65）：fail_on 优先于 pass_on；PASS 必须以 rc==0 为前提；
    非零退出且未命中 fail_on 记为 ERROR，命令崩溃时输出里带 pass 关键字也不再误判 PASS。"""
    if re.search(ck["fail_on"], out, re.S):
        return "FAIL", f"命中 fail_on（exit={rc}）"
    if rc != 0:
        return "ERROR", f"非零退出（exit={rc}）"
    grouped = _match_pass_groups(ck, out)
    if grouped is None:
        matched = re.search(ck["pass_on"], out, re.S) is not None
    else:
        matched = grouped
    if matched:
        return "PASS", "命中 pass_on"
    return "INCONCLUSIVE", f"无命中（exit={rc}）"


def _join_streams(stdout_text: str, stderr_text: str) -> str:
    """拼接 stdout 与 stderr（审查 detection-audit-12）。

    旧实现直接首尾相接：stdout 末尾没有换行时，stderr 首行会粘在同一行，
    按行锚定的判据（如 `^ERROR `）可能漏判/误判。两段都非空且前段未以换行
    结尾时补一个换行，其余情况保持原样。
    """
    if not stderr_text:
        return stdout_text
    if stdout_text and not stdout_text.endswith("\n"):
        return stdout_text + "\n" + stderr_text
    return stdout_text + stderr_text


def run_check(
    ck: dict,
    timeout: float,
    cwd: Path | None,
    redact=None,
) -> dict:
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
        out = _join_streams(
            decode_output(proc.stdout or b""), decode_output(proc.stderr or b"")
        )
        status, note = judge(ck, out, rc)
    except subprocess.TimeoutExpired as exc:
        raw_out, raw_err = exc.stdout or b"", exc.stderr or b""
        text_out = decode_output(raw_out) if isinstance(raw_out, bytes) else str(raw_out)
        text_err = decode_output(raw_err) if isinstance(raw_err, bytes) else str(raw_err)
        out = _join_streams(text_out, text_err)
        status, note = "ERROR", f"超时（>{timeout}s）"
    except (OSError, ValueError, OverflowError, re.error) as exc:
        # 审查 detection-audit-11：timeout=inf/nan 等非法值由 main 提前拦下，
        # OverflowError 兜底仍记 ERROR，不把未捕获 traceback 抛给调用方
        # 审查 detection-audit-6：re.error/re.PatternError 不是 ValueError，
        # 判据正则替换后才非法时也映射为 ERROR 兜底
        status, note = "ERROR", f"执行失败: {type(exc).__name__}: {exc}"
    command = shlex.join(cmd)
    tail = out[-4000:]
    if redact is not None:
        command = redact(command)
        tail = redact(tail)
        # 审查 detection-audit-5：POSIX 的 OSError 文本带可执行路径/用户名，note 同样要脱敏
        note = redact(note)
    return {
        "id": ck["id"],
        "status": status,
        "note": note,
        "command": command,
        "returncode": rc,
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "run_at": started.isoformat(timespec="seconds"),
        "output_tail": tail,
    }


@lru_cache(maxsize=1)
def _git_version() -> tuple[str, str]:
    """best-effort 取仓库 commit 与 describe 版本，写进 evidence._meta 便于溯源。"""
    def run(*args: str) -> str:
        try:
            proc = subprocess.run(
                ["git", *args], cwd=str(HERE.parent),
                capture_output=True, text=True, timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return proc.stdout.strip() if proc.returncode == 0 else ""

    commit = run("rev-parse", "--short", "HEAD")
    version = run("describe", "--tags", "--always", "--dirty") if commit else ""
    return commit, version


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
            if isinstance(res, dict):
                # 审查 detection-audit-9：MANUAL 是待人工确认，不冒充 PASS/FAIL
                # 审查 detection-audit-6：旧证据形状不完整时安全取值，不抛 KeyError/TypeError
                st = "待人工确认" if res.get("status") == "MANUAL" else str(res.get("status", "?"))
                note = str(res.get("note", ""))
            elif ck.get("manual"):
                st, note = "待人工确认", ck["manual"]
            else:
                st, note = "待执行", "本次未执行"
            tally.append(st)
            lines.append(f"| {ck['id']} {ck['name']} | {st} | {note} |")
    counts = Counter(tally)
    order = ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED", "待人工确认", "待执行")
    summary = " · ".join(f"{k} {counts[k]}" for k in order if counts[k])
    lines.append(f"| **合计** | {summary} | 共 {len(tally)} 项 |")
    lines.append("")

    for cat in spec["categories"]:
        lines += [f"## {cat['id']}　{cat['name']}", f"- 供应商声称：{cat.get('vendor_claim', '—')}", ""]
        for ck in cat["checks"]:
            res = results.get(ck["id"])
            if isinstance(res, dict):
                status = "待人工确认" if res.get("status") == "MANUAL" else str(res.get("status", "?"))
                st = f"**{status}**　{res.get('note', '')}"
                if res.get("run_at"):
                    st += f"（{res['run_at']}）"
            elif ck.get("manual"):
                st = "待人工确认"
            else:
                st = "待执行"
            lines += [
                f"### {ck['id']}　{ck['name']}",
                f"- 技术机理：{ck['mechanism']}",
                f"- 影响面：{ck['impact']}",
            ]
            if ck.get("manual"):
                lines.append(f"- 人工确认：{ck['manual']}")
            else:
                lines.append(f"- 验证命令：`{shlex.join(ck['command'])}`")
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
            _config_error(f"--var 需要 KEY=VALUE 形式: {item!r}")
        key, value = item.split("=", 1)
        out[key.strip()] = value
    return out


def main(argv: list[str] | None = None) -> int:
    # 审查 detection-audit-12：西文代码页/重定向输出下中文 print 不能 UnicodeEncodeError
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    ap = argparse.ArgumentParser(
        description="通用防护能力审计工装：模板 + 目标档案 → 校验 → 证据 → 底稿"
    )
    ap.add_argument("--spec", default=str(DEFAULT_SPEC), help="技术类别模板（默认 audit/checks.spec.json）")
    ap.add_argument(
        "--target", default=os.environ.get("AUDIT_TARGET", str(DEFAULT_TARGET)),
        help="目标档案（默认 audit/target.json，或环境变量 AUDIT_TARGET）",
    )
    ap.add_argument("--out-dir", default="", help="底稿/证据输出目录（默认取目标档案 out_dir，否则系统临时目录 audit-verify）")
    ap.add_argument("--var", action="append", default=[], metavar="KEY=VALUE", help="覆盖/补充占位符，可重复")
    ap.add_argument("--dry-run", action="store_true", help="只渲染底稿，不执行命令（默认行为）")
    ap.add_argument("--run", action="store_true", help="执行检查并写 evidence.json")
    ap.add_argument("--allow-side-effects", action="store_true", help="执行带 side_effects 的检查（触网/读写生产库，默认跳过）")
    ap.add_argument("--only", default="", help="只跑 ID 前缀匹配的检查项，逗号分隔（点名即视为显式启用）")
    ap.add_argument("--skip", default="", help="跳过 ID 前缀匹配的检查项，逗号分隔")
    ap.add_argument("--timeout", type=float, default=30.0, help="单条命令超时秒数")
    ap.add_argument("--fresh", action="store_true", help="忽略已有 evidence.json，从头记录")
    ap.add_argument("--list", action="store_true", help="列出检查项与本机适用性后退出")
    args = ap.parse_args(argv)
    # 审查 detection-audit-11：argparse 的 float 接受 inf/nan，subprocess.run 会抛
    # OverflowError；非正数超时同样无意义，统一按配置错误退出 2
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        _config_error(
            f"--timeout 必须是大于 0 的有限秒数: {args.timeout!r}"
        )

    spec_path = Path(args.spec).resolve()
    target_path = Path(args.target).resolve()
    target = load_target(target_path)
    spec = load_spec(spec_path)
    # 审查 P3-97：模板/目标档案指纹写进 _meta，合并旧证据前先比对
    spec_sha256 = hashlib.sha256(spec_path.read_bytes()).hexdigest()
    target_sha256 = (
        hashlib.sha256(target_path.read_bytes()).hexdigest()
        if target_path.is_file() else ""
    )

    overrides = _parse_overrides(args.var)
    mapping = build_mapping(target, overrides)
    spec = substitute(spec, mapping)
    # 审查 detection-audit-6：判据里引用 {{VAR}} 时替换后的正则可能非法，先按配置错误拦下
    validate_substituted_criteria(spec)
    engagement = substitute(
        {**spec.get("engagement", {}), **(target.get("engagement") or {})}, mapping
    )

    if args.out_dir:
        out_dir = Path(args.out_dir).resolve()
    elif target.get("out_dir"):
        out_dir = (target_path.parent / str(target["out_dir"])).resolve()
    else:
        # 审查 P2-66 / 复核 8：默认输出不落仓库，避免 evidence/workpaper 被误提交
        out_dir = Path(tempfile.gettempdir()) / "audit-verify"
    evidence_path = out_dir / "evidence.json"
    workpaper_path = out_dir / "workpaper.md"
    redactor = Redactor(target)

    workdir = resolve_workdir(target, target_path, mapping)
    workdir_display = redactor(str(workdir))
    # 审查 detection-audit-6：脱敏串只用于展示——C:\Users\alice 与 C:\Users\bob
    # 都脱敏成 C:\Users\<user>，拿它当指纹会把两个用户/主机的证据误合并。
    # 比较用不可逆哈希（只存哈希，不存原始明文）。
    workdir_sha256 = hashlib.sha256(str(workdir).encode("utf-8")).hexdigest()
    var_fingerprint = {
        str(key): redactor(str(value)) for key, value in sorted(overrides.items())
    }
    var_sha256 = {
        str(key): hashlib.sha256(str(value).encode("utf-8")).hexdigest()
        for key, value in sorted(overrides.items())
    }

    checks = [(cat, ck) for cat in spec["categories"] for ck in cat["checks"]]
    only = _split_ids(args.only)
    skip = _split_ids(args.skip)

    def _matches(cid: str, prefixes: list[str]) -> bool:
        return any(cid.startswith(prefix) for prefix in prefixes)

    # 审查 detection-audit-8 / detection-audit-5：--only（以及 --skip）前缀一个都
    # 匹配不到时按配置错误退出 2，不能静默输出 PASS 0/0 并照常重写 evidence/_meta；
    # 校验在 args.run 判断之前，dry-run / 默认模式同样生效。
    if only:
        unmatched = [
            prefix for prefix in only
            if not any(ck["id"].startswith(prefix) for _cat, ck in checks)
        ]
        if unmatched:
            _config_error(f"--only 前缀未匹配任何检查项: {', '.join(unmatched)}")
    if skip:
        unmatched_skip = [
            prefix for prefix in skip
            if not any(ck["id"].startswith(prefix) for _cat, ck in checks)
        ]
        if unmatched_skip:
            _config_error(f"--skip 前缀未匹配任何检查项: {', '.join(unmatched_skip)}")
    # 审查 detection-audit-5：--only 与 --skip 命中同一批检查项时，旧实现静默
    # continue 丢弃，--run 仍输出「PASS 0/0」并重写只有 _meta 的 evidence；
    # 合并后没有任何可执行项按配置错误退出 2（不写 evidence / workpaper）。
    # 审查 detection-audit-5（review6）：manual 项不执行命令、平台不适用与
    # side_effects 默认跳过的项都只会记 SKIPPED，不算「可执行项」——否则
    # [自动项 A-01 + manual M-01] 跑 `--skip A-01` 仍会报 PASS 0/1 退出 0。
    def _will_execute(ck: dict) -> bool:
        if ck.get("manual"):
            return False
        if not platform_applies(ck):
            return False
        effects = side_effects_of(ck)
        if effects and not (_matches(ck["id"], only) or args.allow_side_effects):
            return False
        return True

    effective = [
        ck for _cat, ck in checks
        if (not only or _matches(ck["id"], only)) and not _matches(ck["id"], skip)
        and _will_execute(ck)
    ]
    # 审查 detection-audit-4：--skip 单独把全部检查项排掉时同样没有可执行项，
    # 旧守卫只在 only 非空时触发，会输出「PASS 0/9，未通过：无」并返回 0。
    if (only or skip) and not effective:
        detail = []
        if only:
            detail.append(f"--only {','.join(only)}")
        if skip:
            detail.append(f"--skip {','.join(skip)}")
        _config_error(
            f"合并后没有可执行的检查项: {' '.join(detail)}"
        )

    if args.list:
        for _cat, ck in checks:
            ok = platform_applies(ck)
            tag = "适用" if ok else f"不适用（需 {','.join(ck.get('platforms') or [])}）"
            print(f"{ck['id']:<8} {tag:<24} {ck['name']}")
        return 0

    # 审查 detection-audit-7：--out-dir 指向已存在文件/不可写时按配置错误退出 2
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _config_error(f"输出目录不可用: {out_dir}: {exc}")

    previous: dict[str, dict] = {}
    if not args.fresh and evidence_path.is_file():
        try:
            raw = json.loads(evidence_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            # 审查 detection-audit-7：非 UTF-8 旧证据（外部编辑器改成 GBK）视为无旧证据，
            # 不阻塞 --run / --dry-run
            raw = {}
        if isinstance(raw, dict):
            # 审查 P3-97：模板或目标档案换了（指纹不匹配）就丢弃旧证据，
            # 不能把上一个产品的 PASS/FAIL 带进新底稿。
            old_meta = raw.get("_meta") if isinstance(raw.get("_meta"), dict) else {}
            same_spec = old_meta.get("spec_sha256") == spec_sha256
            same_target = old_meta.get("target_sha256") == target_sha256
            # 审查 detection-audit-6：平台 / 解析后的 workdir / --var 覆盖也参与指纹比较；
            # workdir/vars 比哈希指纹（不同用户脱敏后同形也不合并），脱敏串只用于展示
            same_platform = old_meta.get("platform") == sys.platform
            same_workdir = old_meta.get("workdir_sha256") == workdir_sha256
            same_vars = old_meta.get("vars_sha256") == var_sha256
            if same_spec and same_target and same_platform and same_workdir and same_vars:
                # 审查 detection-audit-6：旧 evidence 条目形状不合法（非对象/缺 status/note）
                # 一律丢弃，避免后续 render/结论抛 TypeError/KeyError traceback（退出 1）
                previous = {
                    k: v for k, v in raw.items()
                    if not k.startswith("_") and _valid_evidence_entry(v)
                }
    valid_ids = {ck["id"] for _cat, ck in checks}
    # 审查 P3-97：已删除/改名的检查项不进 results，避免陈旧 FAIL 卡退出码
    previous = {k: v for k, v in previous.items() if k in valid_ids}

    results = dict(previous)
    if args.run:
        # 审查 P2-66：全量 --run 整份重生成，不把旧 commit 的条目混写进来；
        # 只有 --only 局部执行才合并已有 evidence（--fresh 强制清空）。
        if not only and not args.fresh:
            results = {}
        for _cat, ck in checks:
            cid = ck["id"]
            explicitly_selected = _matches(cid, only)
            if only and not explicitly_selected:
                continue
            if not platform_applies(ck):
                results[cid] = {
                    "id": cid,
                    "status": "SKIPPED",
                    "note": f"平台不匹配（需 {','.join(ck['platforms'])}，当前 {sys.platform}）",
                }
                continue
            if ck.get("manual"):
                # 审查 detection-audit-9：人工确认项不执行命令，单列「待人工确认」；
                # 审查 detection-audit-4：manual 判断放在 --skip 之前，人工项不被记成 SKIPPED。
                results[cid] = {
                    "id": cid,
                    "status": "MANUAL",
                    "note": f"待人工确认：{ck['manual']}",
                }
                continue
            if _matches(cid, skip):
                # 审查 detection-audit-5：--skip 命中的检查项显式记 SKIPPED（带原因），
                # 不再静默 continue 让该 ID 从 results 里消失
                matched_prefix = next(p for p in skip if cid.startswith(p))
                results[cid] = {
                    "id": cid,
                    "status": "SKIPPED",
                    "note": f"按 --skip {matched_prefix} 跳过",
                }
                continue
            effects = side_effects_of(ck)
            if effects and not (explicitly_selected or args.allow_side_effects):
                results[cid] = {
                    "id": cid,
                    "status": "SKIPPED",
                    "note": (
                        f"默认跳过（side_effects={','.join(effects)}；"
                        f"用 --only {cid} 或 --allow-side-effects 显式启用）"
                    ),
                }
                continue
            results[cid] = run_check(ck, args.timeout, workdir, redact=redactor)
        commit, version = _git_version()
        meta = {
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "target": target.get("name", target_path.name),
            "platform": sys.platform,
            "spec": spec_path.name,
            "spec_sha256": spec_sha256,
            "target_sha256": target_sha256,
            "commit": commit,
            "version": version,
            # workdir/vars 是脱敏后的展示串；合并比较只看下面的哈希指纹
            "workdir": workdir_display,
            "vars": var_fingerprint,
            "workdir_sha256": workdir_sha256,
            "vars_sha256": var_sha256,
            "redacted": redactor.enabled,
        }
        payload = dict(results)
        payload["_meta"] = meta
        try:
            evidence_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        except OSError as exc:
            _config_error(f"写入证据失败: {evidence_path}: {exc}")

    generated_at = ""
    if evidence_path.is_file() and args.run:
        generated_at = json.loads(evidence_path.read_text(encoding="utf-8")).get("_meta", {}).get("generated_at", "")
    out = render(
        spec, results, engagement,
        target_name=str(target.get("name", target_path.name if target_path.is_file() else "")),
        generated_at=generated_at,
    )
    out = redactor(out)
    try:
        workpaper_path.write_text(out, encoding="utf-8")
    except OSError as exc:
        _config_error(f"写入底稿失败: {workpaper_path}: {exc}")
    print(out)
    print(f"[artifact] 底稿 {workpaper_path}")
    print(f"[artifact] 证据 {evidence_path if args.run else '(未执行，--run 生成)'}")
    # 审查 detection-audit-5：模板之外，engagement（含目标档案里的合同/产品字段）也要扫
    left = unresolved_names({"spec": spec, "engagement": engagement})
    if left:
        print(f"[占位符] 未解析（保留原样）：{', '.join(left)}")
    if args.run:
        # 审查 P3-97：结论与退出码只按当前模板的检查项统计；
        # 审查 detection-audit-9：manual 人工确认项不进入 PASS/结论汇总（单列在底稿）
        current_ids = [
            ck["id"] for _cat, ck in checks
            if ck["id"] in results and not ck.get("manual")
        ]
        if not current_ids:
            print("[结论] 无自动检查项（人工确认项见底稿「待人工确认」）")
            return 0
        # 审查 detection-audit-6：旧证据/异常条目形状不完整时安全取 status
        statuses = {
            cid: (results[cid].get("status") if isinstance(results[cid], dict) else None)
            for cid in current_ids
        }
        # 审查 detection-audit-5（review6）：SKIPPED（平台不匹配 / --skip / side_effects
        # 默认跳过）不是 PASS，也不该进分母；真正执行过的自动项为空时不能输出
        # 「PASS 0/N，未通过：无」并退出 0 —— 按无操作/配置错误返回 2。
        executed = [cid for cid in current_ids if statuses[cid] != "SKIPPED"]
        skipped = [cid for cid in current_ids if statuses[cid] == "SKIPPED"]
        if not executed:
            print(
                f"[错误] 没有实际执行的自动检查项（SKIPPED {len(skipped)}；"
                "请检查 --only/--skip/platforms/side_effects，"
                "或加 --only <ID> / --allow-side-effects 显式启用）",
                file=sys.stderr,
            )
            print(f"[结论] 未执行任何自动检查项（SKIPPED {len(skipped)}）")
            return 2
        # 审查 detection-audit-3（review10）：executed 里除 PASS 外一律记为未通过，
        # 不再依赖 BAD_STATUSES 枚举——白名单外的状态已被 _valid_evidence_entry 丢弃，
        # 仍可能出现非 PASS 状态（FAIL/INCONCLUSIVE/ERROR/MANUAL），漏算就是门禁漏判。
        bad = [cid for cid in executed if statuses[cid] != "PASS"]
        passed = sum(1 for cid in executed if statuses[cid] == "PASS")
        suffix = f"（SKIPPED {len(skipped)}）" if skipped else ""
        print(f"[结论] PASS {passed}/{len(executed)}，未通过：{bad or '无'}{suffix}")
        return 0 if not bad else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
