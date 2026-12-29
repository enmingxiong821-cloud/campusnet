#!/usr/bin/env python3
"""解析 srun 登录参数构造处，打印 double_stack / captchaVal 实际取值。

支持两种写法（审查 P2-64）：
- 字典里的字面量：`"double_stack": "0"`；
- 字典引用配置字段：`"double_stack": config.double_stack`，取值从
  `SrunConfig` dataclass 的字段默认值解析（例如 `double_stack: str = "0"`）。

用法: python audit/probes/srun_params.py <srun.py 路径>

只做源码 AST 静态解析，不导入被测模块、不发任何网络请求——审计命令应当可重复、无副作用。
结果只反映源码里的字面量 / SrunConfig 字段默认值（审查 detection-audit-10）：
portal.py 会用账号 extra_fields 覆盖 double_stack，门户是否开启验证码校验也无法静态判定，
这两项由 checks.spec.json 的 C2-03 人工/实登确认，不应把本探针输出当作已经覆盖。
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

KEYS = ("double_stack", "captchaVal")


def _const_str(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def parse_params(src: str) -> dict[str, str]:
    """从 srun.py 源码里解析 KEYS 的取值；解析不到或取值冲突的键缺席。"""
    tree = ast.parse(src)
    class_defaults: dict[str, dict[str, str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            fields: dict[str, str] = {}
            for stmt in node.body:
                if (
                    isinstance(stmt, ast.AnnAssign)
                    and isinstance(stmt.target, ast.Name)
                    and stmt.value is not None
                ):
                    value = _const_str(stmt.value)
                    if value is not None:
                        fields[stmt.target.id] = value
            class_defaults[node.name] = fields
    module_consts: dict[str, str] = {}
    for stmt in tree.body:
        if (
            isinstance(stmt, ast.Assign)
            and len(stmt.targets) == 1
            and isinstance(stmt.targets[0], ast.Name)
        ):
            value = _const_str(stmt.value)
            if value is not None:
                module_consts[stmt.targets[0].id] = value

    def resolve(node: ast.AST) -> str | None:
        literal = _const_str(node)
        if literal is not None:
            return literal
        if isinstance(node, ast.Name):
            return module_consts.get(node.id)
        if isinstance(node, ast.Attribute):
            for fields in class_defaults.values():
                if node.attr in fields:
                    return fields[node.attr]
        return None

    found: dict[str, set[str]] = {key: set() for key in KEYS}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Dict):
            continue
        for key_node, value_node in zip(node.keys, node.values):
            key = _const_str(key_node) if key_node is not None else None
            if key not in found:
                continue
            value = resolve(value_node)
            if value is not None:
                found[key].add(value)
    return {key: next(iter(values)) for key, values in found.items() if len(values) == 1}


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("用法: srun_params.py <srun.py>", file=sys.stderr)
        return 2
    try:
        values = parse_params(Path(argv[0]).read_text(encoding="utf-8"))
    except (OSError, SyntaxError) as exc:
        print(f"ERROR 读取/解析失败: {type(exc).__name__}: {exc}")
        return 1
    print(
        f"double_stack={values.get('double_stack', '?')} "
        f"captchaVal={values.get('captchaVal', '?')}"
    )
    return 0 if all(key in values for key in KEYS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
