"""插件命令：列出扩展点与手动执行单个插件。"""

from __future__ import annotations

import argparse
import json
import sys

from ..paths import stdout_ready


def cmd_plugin(args: argparse.Namespace) -> int:
    stdout_ready()
    from .. import plugins as plugins_mod

    action = getattr(args, "plugin_action", "list")
    if action == "list":
        plugins, errors = plugins_mod.scan()
        if args.json:
            print(json.dumps(
                {"plugins": [p.as_dict() for p in plugins], "errors": errors},
                ensure_ascii=False, indent=2,
            ))
            return 0
        if not plugins and not errors:
            print(f"没有插件。目录：{plugins_mod.plugin_dir()}")
        for item in plugins:
            flag = "on " if item.enabled else "off"
            print(f"[{flag}] {item.name:<24} kind={item.kind:<9} timeout={item.timeout:g}s  {item.description}")
        for err in errors:
            print(f"[skip] {err}")
        return 0

    try:
        payload = json.loads(args.payload or "{}")
    except json.JSONDecodeError as exc:
        # 审查 cli-api-17：参数错误走 stderr，--json 时 stdout 保持空，不混进数据通道。
        print(f"--payload 不是合法 JSON：{exc}", file=sys.stderr)
        return 2
    if not isinstance(payload, dict):
        print("--payload 必须是 JSON 对象", file=sys.stderr)
        return 2
    result = plugins_mod.run_named(args.name, payload)
    if result is None:
        print(f"找不到插件：{args.name}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"[{'OK' if result.ok else 'FAIL'}] {result.name} ({result.kind}) {result.elapsed:.2f}s")
        if result.error:
            print(f"  error: {result.error}")
        if result.data:
            print("  data: " + json.dumps(result.data, ensure_ascii=False))
    return 0 if result.ok else 1
