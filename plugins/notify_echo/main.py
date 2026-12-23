"""示例插件：读 stdin 的 JSON，原样回显到 stderr，stdout 输出 ok。"""

import json
import sys

request = json.loads(sys.stdin.read() or "{}")
sys.stderr.write(json.dumps(request, ensure_ascii=False) + "\n")
print(json.dumps({"ok": True, "echo": request}, ensure_ascii=False))
