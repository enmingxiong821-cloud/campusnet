"""Sigma 子集评估器：只做检测规则校验与离线回放，不依赖 sigma-cli。

支持的范围刻意很小，够覆盖 `detection/rules/*.yml` 里的规则即可：

- logsource：`product` / `service` / `category` 全等匹配；
- 字段条件：等值、`|contains`、`|startswith`、`|endswith`（支持 `*` / `?` 通配）、`|re`、`|all`、
  以及未加修饰符时的 `*` / `?` 通配；
- 条件表达式：`and` / `or` / `not` / 括号、`1 of x*`、`all of them`；
- 聚合：`selection | count() by Field > N`（时间窗由回放输入保证，规则里
  `detection.timeframe` 只作文档字段：Sigma 规范中它与 selection/condition 同级，
  写在规则顶层是无效的，validate_rule 按未知顶层字段拒绝）。

判定语义向 Sigma 靠拢：字符串比较大小写不敏感；列表默认是 OR，`|all` 是 AND。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError as exc:  # pragma: no cover - 环境检查
    raise SystemExit("需要 PyYAML：pip install pyyaml") from exc

LEVELS = ("informational", "low", "medium", "high", "critical")
REQUIRED_FIELDS = ("id", "title", "description", "logsource", "detection", "level")
# Sigma 规则顶层允许的键（timeframe 属于 detection 段，不在此列）；含 pySigma
# 规则的标准可选顶层属性（modified/fields/related/correlation/taxonomy/license），
# 避免合法 Sigma 规则被「未知顶层字段」误拒。
TOP_LEVEL_FIELDS = frozenset(REQUIRED_FIELDS) | {
    "status", "author", "date", "modified", "references", "tags",
    "falsepositives", "fields", "related", "correlation", "taxonomy", "license",
}
DETECTION_META_KEYS = frozenset({"condition", "timeframe"})
ATTACK_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")
CONDITION_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_*]*|\d+)\s*")
AGG_RE = re.compile(
    r"^\s*count\(\)\s*(?:by\s+([A-Za-z0-9_,\s]+?))?\s*(>=|<=|==|=|>|<)\s*(\d+)\s*$",
    re.I,
)
QUANTIFIER_RE = re.compile(r"\b(1|all)\s+of\s+([A-Za-z_][A-Za-z0-9_*]*)", re.I)
ALLOWED_MODIFIERS = frozenset({"all", "contains", "startswith", "endswith", "re"})
CONDITION_KEYWORDS = frozenset({"and", "or", "not", "of", "all", "them", "count", "by"})


class RuleError(ValueError):
    """规则文件结构不合法。"""


# ---------------------------------------------------------------- 加载与校验


def load_rule(path: Path | str) -> dict[str, Any]:
    source = Path(path)
    try:
        data = yaml.safe_load(source.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RuleError(f"{source.name}: 读取失败：{exc}") from exc
    if not isinstance(data, dict):
        raise RuleError(f"{source.name}: 顶层必须是映射")
    data["_path"] = str(source)
    try:
        issues = validate_rule(data)
    except TypeError as exc:
        # 审查 detection-audit-1：校验器兜底——任何意外类型（如非字符串 selection 名）
        # 都按结构错误报 RuleError，不再以裸 TypeError 穿透 load_rule/load_rules。
        raise RuleError(f"{source.name}: 规则结构非法：{exc}") from exc
    if issues:
        raise RuleError(f"{source.name}: " + "；".join(issues))
    return data


def validate_rule(rule: dict[str, Any]) -> list[str]:
    if not isinstance(rule, dict):
        return ["规则顶层必须是映射"]
    issues: list[str] = []
    # 审查 detection-audit-2：timeframe 是 detection 段的属性；写在顶层会被真实
    # Sigma 后端忽略（聚合窗口丢失）。顶层未知键一律报错，防止再写错位置。
    unknown_top = sorted(
        str(k) for k in rule
        if k not in TOP_LEVEL_FIELDS and not str(k).startswith("_")
    )
    if unknown_top:
        hint = "（timeframe 属于 detection 段，请缩进到 detection 内）" if "timeframe" in unknown_top else ""
        issues.append(f"未知顶层字段：{', '.join(unknown_top)}{hint}")
    missing_required = [
        key for key in REQUIRED_FIELDS if key not in rule or rule[key] in (None, "", {})
    ]
    for key in missing_required:
        issues.append(f"缺少 {key}")
    if missing_required:
        return issues
    # 审查 detection-audit-1：id/title/level 必须为字符串——id 会被当 dict key
    #（list/dict 不可哈希，evaluate_all 会抛 TypeError），level 要能查 LEVELS。
    for key in ("id", "title", "level"):
        if not isinstance(rule[key], str) or not rule[key].strip():
            issues.append(f"{key} 必须是字符串")
    if isinstance(rule["level"], str) and rule["level"] not in LEVELS:
        issues.append(f"level 非法：{rule['level']}")
    tags = rule.get("tags")
    if tags is None:
        tags = []
    if not isinstance(tags, list) or not all(isinstance(tag, str) for tag in tags):
        issues.append("tags 必须是字符串列表")
        tags = [tag for tag in tags if isinstance(tag, str)] if isinstance(tags, list) else []
    if not any(ATTACK_TAG.match(tag) for tag in tags):
        issues.append("tags 至少包含一个 attack.tXXXX[.XXX]")
    if not isinstance(rule["logsource"], dict) or not rule["logsource"]:
        issues.append("logsource 必须是非空映射")
    detection = rule["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        issues.append("detection 缺少 condition")
        return issues
    # 审查 detection-audit-2：timeframe 与 condition 一样是 detection 段的元数据，
    # 不是 selection；否则规范写法（detection 下缩进 timeframe）会被当成坏 selection。
    if "timeframe" in detection:
        timeframe = detection["timeframe"]
        if not isinstance(timeframe, str) or not timeframe.strip():
            issues.append("detection.timeframe 必须是非空字符串")
    selections = {k: v for k, v in detection.items() if k not in DETECTION_META_KEYS}
    if not selections:
        issues.append("detection 没有任何 selection")
    # 审查 detection-audit-1：YAML 会把 `1:` / `true:` / `2026-12-22:` 这类标量键解析成
    # int/bool/date，selection 名必须是字符串——否则后面 fnmatch/sorted/join 直接抛
    # TypeError：validate_rule 契约破坏、load_rule 穿透裸异常、CLI 误报为输入错误。
    for key in selections:
        if not isinstance(key, str) or not key.strip():
            issues.append(f"selection 名必须是字符串：{key!r}")
    names = {k for k in selections if isinstance(k, str) and k.strip()}
    for name, body in selections.items():
        if not isinstance(body, (dict, list)):
            issues.append(f"selection {name} 必须是映射或列表")
            continue
        # 审查 detection-audit-15：字段修饰符与聚合子句在校验阶段就拦下，
        # 不能等到求值（甚至日志里没有同 logsource 事件时静默跳过）才炸。
        _validate_selection(name, body, issues)
    # 审查 detection-audit-2：condition 必须是字符串（数字/列表会被 str 化后
    # 当恒真常量或怪 token 解析），与求值器/校验器语义保持一致。
    raw_condition = detection["condition"]
    if not isinstance(raw_condition, str):
        issues.append("condition 必须是字符串")
    else:
        condition_text = raw_condition
        base_condition, has_agg, agg_clause = condition_text.partition("|")
        # 审查 detection-audit-3：只要含 "|" 就必须有合法聚合子句，悬空竖线不能过校验
        if has_agg:
            if not agg_clause.strip():
                issues.append("不支持的聚合条件：(空)")
            elif not AGG_RE.match(agg_clause):
                issues.append(f"不支持的聚合条件：{agg_clause.strip()}")
        # 审查 detection-audit-3：空 condition 求值时静默不命中，校验阶段必须拦下
        base_text = base_condition.strip()
        if not base_text:
            issues.append("condition 条件不能为空")
        else:
            try:
                tokens = _tokenize(base_text)
            except RuleError as exc:
                issues.append(str(exc))
            else:
                if not tokens:
                    issues.append("condition 条件不能为空")
                else:
                    _validate_condition_tokens(tokens, names, issues)
                    _validate_condition_syntax(base_text, selections, issues)
    if rule.get("falsepositives") in (None, []):
        issues.append("缺少 falsepositives")
    return issues


def _validate_condition_tokens(
    tokens: list[str], names: set[str], issues: list[str]
) -> None:
    """校验 condition 的 selection 引用，与求值器 _resolve/_expand_quantifiers 对齐。

    审查 detection-audit-1：
    - `1 of pat` / `all of pat` 的 pat 是量词模式，允许命中多个 selection（至少 1 个）；
    - 其余裸通配 token 在 _resolve 里要求恰好命中一个 selection，校验阶段同样拦下多命中，
      否则规则过校验、回放时才抛 RuleError。
    """
    index = 0
    while index < len(tokens):
        token = tokens[index]
        lowered = token.casefold()
        if (
            lowered in ("1", "all")
            and index + 1 < len(tokens)
            and tokens[index + 1].casefold() == "of"
        ):
            if index + 2 >= len(tokens):
                issues.append("condition 的量词缺少 selection 模式")
                break
            pattern = tokens[index + 2]
            if pattern.casefold() != "them" and not any(
                fnmatch(name, pattern) for name in names
            ):
                issues.append(f"condition 引用了不存在的 selection：{pattern}")
            index += 3
            continue
        index += 1
        if token in ("(", ")") or token.isdigit() or lowered in CONDITION_KEYWORDS:
            continue
        if token in names:
            continue
        matches = [name for name in names if fnmatch(name, token)]
        if len(matches) == 1:
            continue
        if len(matches) > 1:
            issues.append(
                f"condition 的裸通配 {token} 命中多个 selection（{', '.join(sorted(matches))}）："
                "请写成 1 of / all of 或改成无歧义名称"
            )
        else:
            issues.append(f"condition 引用了不存在的 selection：{token}")


def _validate_condition_syntax(
    base_text: str, selections: dict[str, Any], issues: list[str]
) -> None:
    """审查 detection-audit-2：按求值器同一套语法校验布尔 condition。

    旧校验只核对 selection 名引用，`selection and` / `(selection` / `not` 等
    坏表达式能过校验、回放到 evaluate_rule 才抛 RuleError；`condition: 1` 更会
    被求值器当恒真常量（命中该 logsource 下全部事件）。这里先展开量词，再用
    与 _ConditionParser 同构的纯语法分析器检查括号配对、运算符两侧与常量数字，
    不依赖具体事件与 selection 内容。
    """
    try:
        expanded = _expand_quantifiers(base_text, selections)
        tokens = _tokenize(expanded)
    except RuleError as exc:
        issues.append(f"condition 语法错误：{exc}")
        return
    checker = _ConditionSyntax(tokens)
    try:
        checker.parse()
    except RuleError as exc:
        issues.append(f"condition 语法错误：{exc}")


class _ConditionSyntax:
    """_ConditionParser 的纯语法骨架：只查结构，不求值。"""

    def __init__(self, tokens: list[str]):
        self.tokens = tokens
        self.pos = 0

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise RuleError("condition 提前结束")
        self.pos += 1
        return token

    def parse(self) -> None:
        self._or()
        if self._peek() is not None:
            raise RuleError(f"condition 多余 token：{self._peek()}")

    def _or(self) -> None:
        self._and()
        while self._peek() and self._peek().lower() == "or":
            self._take()
            self._and()

    def _and(self) -> None:
        self._not()
        while self._peek() and self._peek().lower() == "and":
            self._take()
            self._not()

    def _not(self) -> None:
        token = self._peek()
        if token and token.lower() == "not":
            self._take()
            self._not()
            return
        self._atom()

    def _atom(self) -> None:
        token = self._take()
        if token == "(":
            self._or()
            if self._take() != ")":
                raise RuleError("condition 括号不匹配")
            return
        if token.isdigit():
            # Sigma 不接受常量条件（旧实现把 1 当恒真 catch-all）
            raise RuleError(f"condition 不接受常量数字：{token}")
        if token == ")" or token.casefold() in CONDITION_KEYWORDS:
            raise RuleError(f"condition 运算符位置不合法：{token}")


def _validate_selection(name: str, body: Any, issues: list[str]) -> None:
    # 审查 detection-audit-3：空映射 {} / 空列表 [] / [{}] / [[]] 求值恒真（all([])），
    # 写坏一条规则就会命中该 logsource 下全部事件，必须在结构校验阶段拦下。
    if isinstance(body, list):
        if not body:
            issues.append(f"selection {name} 列表为空（会恒真）")
            return
        for item in body:
            if isinstance(item, (dict, list)):
                _validate_selection(name, item, issues)
            else:
                issues.append(f"selection {name} 列表元素必须是映射")
        return
    if not isinstance(body, dict):
        return
    if not body:
        issues.append(f"selection {name} 为空映射（会恒真）")
        return
    for spec in body:
        # 审查 detection-audit-1（review10）：YAML 会把 `1:` / `true:` / `2026-12-22:`
        # 这类字段键解析成 int/bool/date；旧实现 str(spec) 后放行，求值时 _match_field
        # 对原键调 spec.split 抛裸 AttributeError，verify_signatures 误报为输入错误。
        if not isinstance(spec, str):
            issues.append(f"selection {name} 字段名必须是字符串：{spec!r}")
            continue
        if not spec.strip():
            issues.append(f"selection {name} 字段名不能为空：{spec!r}")
            continue
        spec_str = spec
        bits = spec_str.split("|")
        field, modifiers = bits[0], bits[1:]
        if not field:
            issues.append(f"selection {name} 字段名不能为空：{spec_str!r}")
            continue
        unknown = [m for m in modifiers if m not in ALLOWED_MODIFIERS]
        if unknown:
            issues.append(
                f"selection {name} 字段 {spec_str} 含不支持的修饰符：{', '.join(unknown)}"
            )
        if len([m for m in modifiers if m != "all"]) > 1:
            issues.append(f"selection {name} 字段 {spec_str} 修饰符过多")
        # 审查 detection-audit-9：空字符串 / 空列表值会让条件恒真（`contains: ""` 的
        # `"" in a`、`endswith: ""` 的 `a.endswith("")`、`|all: []` 的 `all([])`），
        # 写坏一条规则就会命中该 logsource 的全部事件，必须在结构校验阶段拦下。
        expected = body[spec]
        if isinstance(expected, (list, tuple)):
            if not expected:
                issues.append(f"selection {name} 字段 {spec_str} 的值为空列表（会恒真/无效）")
                continue
            values = list(expected)
        else:
            values = [expected]
        bad_empty = [
            value for value in values
            if isinstance(value, str) and value.strip() == ""
        ]
        if bad_empty:
            issues.append(f"selection {name} 字段 {spec_str} 的值不能为空字符串")
        bad_type = [
            value for value in values if isinstance(value, (list, dict))
        ]
        if bad_type:
            issues.append(f"selection {name} 字段 {spec_str} 的值不能是嵌套列表/对象")
        if "re" in modifiers:
            # 审查 detection-audit-1：|re 求值走 re.search，坏正则必须在结构校验
            # 阶段就编译拦下，不能等回放时抛 re.PatternError traceback
            for value in values:
                if isinstance(value, (list, dict)):
                    continue
                try:
                    re.compile(str(value))
                except re.error as exc:
                    issues.append(
                        f"selection {name} 字段 {spec_str} 的 |re 正则非法：{value!r} ({exc})"
                    )


def fnmatch(name: str, pattern: str) -> bool:
    regex = "^" + re.escape(pattern).replace(r"\*", ".*") + "$"
    return re.match(regex, name) is not None


# ---------------------------------------------------------------- 匹配原语


def _fold(value: Any) -> str:
    return str(value).casefold()


def _field_values(fields: dict[str, Any], name: str) -> list[Any]:
    if name in fields:
        value = fields[name]
    else:
        lowered = {k.casefold(): v for k, v in fields.items()}
        if name.casefold() not in lowered:
            return []
        value = lowered[name.casefold()]
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _wildcard_regex(pattern: str) -> re.Pattern[str]:
    parts = []
    for chunk in re.split(r"(\*|\?)", pattern):
        if chunk == "*":
            parts.append(".*")
        elif chunk == "?":
            parts.append(".")
        else:
            parts.append(re.escape(chunk))
    return re.compile("^" + "".join(parts) + "$", re.I | re.S)


def _match_one(actual: Any, expected: Any, modifier: str) -> bool:
    if expected is None:
        return actual is None
    if isinstance(actual, bool) or isinstance(expected, bool):
        return str(actual).casefold() == str(expected).casefold()
    # 审查 detection-audit-9：空字符串 needle 会让 contains/endswith/re 恒真，
    # 校验阶段已拦下；这里再兜底，绕过 validate_rule 的规则也不能静默变成 catch-all。
    if isinstance(expected, str) and expected == "":
        raise RuleError(f"字段值的字符串 needle 不能为空（修饰符：{modifier or '等值'}）")
    if modifier == "re":
        # 审查 P3-98：|re 与其余字符串修饰符一致，大小写不敏感（Sigma 默认语义）
        return re.search(str(expected), str(actual), re.I) is not None
    a, e = _fold(actual), _fold(expected)
    if modifier == "contains":
        return e in a
    if modifier == "startswith":
        return a.startswith(e)
    if modifier == "endswith":
        # 审查 detection-audit-1：|endswith 支持 * / ? 通配（如 \campusnet-*.exe
        # 匹配冻结单文件 exe 的带版本号文件名），与 Sigma 语义一致。
        if "*" in e or "?" in e:
            return _wildcard_regex("*" + e).match(a) is not None
        return a.endswith(e)
    if modifier == "":
        if "*" in e or "?" in e:
            return _wildcard_regex(e).match(a) is not None
        return a == e
    raise RuleError(f"不支持的修饰符：{modifier}")


def _match_field(fields: dict[str, Any], spec: str, expected: Any) -> bool:
    # 审查 detection-audit-1（review10）：绕过 validate_rule 的规则也不能以裸
    # AttributeError 崩，应与其它坏结构一样抛 RuleError。
    if not isinstance(spec, str):
        raise RuleError(f"selection 字段名必须是字符串：{spec!r}")
    bits = spec.split("|")
    field, modifiers = bits[0], bits[1:]
    want_all = "all" in modifiers
    modifiers = [m for m in modifiers if m != "all"]
    modifier = modifiers[0] if modifiers else ""
    if len(modifiers) > 1:
        raise RuleError(f"字段 {spec} 修饰符过多")
    expectations = list(expected) if isinstance(expected, (list, tuple)) else [expected]
    # 审查 detection-audit-9：`|all: []` 的 expectations 为空时 all([]) 恒为 True，
    # 空列表的字段条件必须视为坏规则（RuleError），不能静默命中全部事件。
    if not expectations:
        raise RuleError(f"字段 {spec} 的期望值为空列表")
    actuals = _field_values(fields, field)
    if not actuals:
        return False
    results = [
        any(_match_one(actual, exp, modifier) for actual in actuals)
        for exp in expectations
    ]
    return all(results) if want_all else any(results)


def _match_selection(body: Any, fields: dict[str, Any]) -> bool:
    if isinstance(body, list):
        return any(_match_selection(item, fields) for item in body)
    if isinstance(body, dict):
        # 审查 detection-audit-3：空映射 all([]) 恒真，必须视为不命中（兜底绕过校验的规则）
        if not body:
            return False
        return all(_match_field(fields, spec, exp) for spec, exp in body.items())
    raise RuleError("selection 只能是映射或列表")


def _logsource_match(rule: dict[str, Any], event: dict[str, Any]) -> bool:
    want = rule.get("logsource") or {}
    have = event.get("logsource") or {}
    have_folded = {str(k).casefold(): _fold(v) for k, v in have.items()}
    for key, value in want.items():
        if have_folded.get(str(key).casefold()) != _fold(value):
            return False
    return True


# ---------------------------------------------------------------- 条件表达式


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(condition):
        match = CONDITION_TOKEN.match(condition, pos)
        if not match:
            if condition[pos:].strip() == "":
                break
            raise RuleError(f"condition 无法解析：{condition[pos:]!r}")
        tokens.append(match.group(1))
        pos = match.end()
    return tokens


class _ConditionParser:
    def __init__(self, tokens: list[str], selections: dict[str, Any], event: dict[str, Any]):
        self.tokens = tokens
        self.pos = 0
        self.selections = selections
        self.event = event

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise RuleError("condition 提前结束")
        self.pos += 1
        return token

    def parse(self) -> bool:
        value = self._or()
        if self._peek() is not None:
            raise RuleError(f"condition 多余 token：{self._peek()}")
        return value

    def _or(self) -> bool:
        value = self._and()
        while self._peek() and self._peek().lower() == "or":
            self._take()
            rhs = self._and()
            value = value or rhs
        return value

    def _and(self) -> bool:
        value = self._not()
        while self._peek() and self._peek().lower() == "and":
            self._take()
            rhs = self._not()
            value = value and rhs
        return value

    def _not(self) -> bool:
        token = self._peek()
        if token and token.lower() == "not":
            self._take()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        token = self._take()
        if token == "(":
            value = self._or()
            if self._take() != ")":
                raise RuleError("condition 括号不匹配")
            return value
        if token.isdigit():
            return bool(int(token))
        name = self._resolve(token)
        return _match_selection(self.selections[name], self.event)

    def _resolve(self, token: str) -> str:
        if token in self.selections:
            return token
        matches = [
            name for name in self.selections
            if isinstance(name, str) and fnmatch(name, token)
        ]
        if len(matches) == 1:
            return matches[0]
        raise RuleError(f"condition 引用了未知 selection：{token}")


def _expand_quantifiers(condition: str, selections: dict[str, Any]) -> str:
    def repl(match: re.Match[str]) -> str:
        how, pattern = match.group(1).lower(), match.group(2)
        # 审查 detection-audit-1：只对字符串 selection 名做 fnmatch/sorted/join；
        # 非字符串键（YAML 整数/布尔/日期）已由 validate_rule 单独报契约错误。
        string_names = [name for name in selections if isinstance(name, str)]
        if pattern.lower() == "them":
            names = sorted(string_names)
        else:
            names = sorted(name for name in string_names if fnmatch(name, pattern))
        if not names:
            return "(0)"
        joiner = " or " if how == "1" else " and "
        return "(" + joiner.join(names) + ")"

    return QUANTIFIER_RE.sub(repl, condition)


def _eval_condition(
    condition: str,
    selections: dict[str, Any],
    event: dict[str, Any],
) -> bool:
    expanded = _expand_quantifiers(condition, selections)
    tokens = _tokenize(expanded)
    if not tokens:
        return False
    return _ConditionParser(tokens, selections, event).parse()


# ---------------------------------------------------------------- 规则求值


def evaluate_rule(rule: dict[str, Any], events: list[dict[str, Any]]) -> set[int]:
    """返回规则命中的事件下标集合；聚合规则按组阈值返回整组。"""
    detection = rule["detection"]
    condition = str(detection["condition"])
    # 审查 detection-audit-2：timeframe 是文档字段，不参与 selection 求值
    selections = {k: v for k, v in detection.items() if k not in DETECTION_META_KEYS}
    candidates = [
        idx for idx, event in enumerate(events) if _logsource_match(rule, event)
    ]
    fields_of = lambda idx: events[idx].get("fields") or {}  # noqa: E731
    if "|" not in condition:
        return {
            idx
            for idx in candidates
            if _eval_condition(condition, selections, fields_of(idx))
        }
    base, agg = condition.split("|", 1)
    match = AGG_RE.match(agg)
    if not match:
        raise RuleError(f"不支持的聚合条件：{agg.strip()}")
    fields_raw, op, threshold_raw = match.groups()
    threshold = int(threshold_raw)
    base_matched = {
        idx
        for idx in candidates
        if _eval_condition(base, selections, fields_of(idx))
    }
    group_fields = [f.strip() for f in (fields_raw or "").split(",") if f.strip()]
    # 审查 P3-98：分组字段名走 _field_values 做大小写不敏感取值，避免
    # 规则写 `by host` 而事件是 `Host` 时全部落进空串桶被错误合并。
    groups: dict[tuple[tuple[str, ...], ...], list[int]] = {}
    for idx in base_matched:
        fields = fields_of(idx)
        key = tuple(
            tuple(_fold(v) for v in _field_values(fields, name)) or ("",)
            for name in group_fields
        )
        groups.setdefault(key, []).append(idx)
    hits: set[int] = set()
    for members in groups.values():
        count = len(members)
        ok = {
            ">": count > threshold,
            ">=": count >= threshold,
            "<": count < threshold,
            "<=": count <= threshold,
            "=": count == threshold,
            "==": count == threshold,
        }[op]
        if ok:
            hits.update(members)
    return hits


def load_rules(directory: Path | str) -> list[dict[str, Any]]:
    root = Path(directory)
    # 审查 detection-audit-11：--rules 拼错/指向普通文件时不能静默当成 0 条规则
    if not root.is_dir():
        raise OSError(f"规则目录不存在或不是目录：{root}")
    rules = [load_rule(path) for path in sorted(root.glob("*.yml"))]
    rules += [load_rule(path) for path in sorted(root.glob("*.yaml"))]
    if not rules:
        raise ValueError(f"规则目录里没有任何 .yml/.yaml 规则：{root}")
    ids = [rule["id"] for rule in rules]
    duplicates = {rid for rid in ids if ids.count(rid) > 1}
    if duplicates:
        raise RuleError(f"规则 ID 重复：{sorted(duplicates)}")
    return rules


def load_events(path: Path | str) -> list[dict[str, Any]]:
    import json

    events: list[dict[str, Any]] = []
    for lineno, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{lineno} 不是合法 JSON：{exc}") from exc
        # 审查 detection-audit-12：合法 JSON 但不是对象（如 [1,2]）也是坏夹具
        if not isinstance(event, dict):
            raise ValueError(f"{path}:{lineno} 每行必须是 JSON 对象")
        # 审查 detection-audit-2：logsource/fields/expect 类型在这里就拦下，
        # 不能等求值或覆盖统计抛 AttributeError / TypeError traceback（退出 1）
        logsource = event.get("logsource")
        if logsource is not None and not isinstance(logsource, dict):
            raise ValueError(f"{path}:{lineno} logsource 必须是 JSON 对象")
        fields = event.get("fields")
        if fields is not None and not isinstance(fields, dict):
            raise ValueError(f"{path}:{lineno} fields 必须是 JSON 对象")
        expect = event.get("expect")
        if expect is not None and (
            not isinstance(expect, list)
            or not all(isinstance(item, str) for item in expect)
        ):
            raise ValueError(f"{path}:{lineno} expect 必须是字符串数组")
        events.append(event)
    return events


def evaluate_all(
    rules: Iterable[dict[str, Any]], events: list[dict[str, Any]]
) -> dict[str, list[int]]:
    return {rule["id"]: sorted(evaluate_rule(rule, events)) for rule in rules}
