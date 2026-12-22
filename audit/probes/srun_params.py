#!/usr/bin/env python3
"""读 srun 登录参数构造处的字面量，打印 double_stack / captchaVal 实际取值。

用法: python audit/probes/srun_params.py <srun.py 路径>

只做源码文本匹配，不发任何网络请求——审计命令应当可重复、无副作用。
"""

from __future__ import annotations

import re
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) < 2:
        print("用法: srun_params.py <srun.py>", file=sys.stderr)
        return 2
    src = Path(sys.argv[1]).read_text(encoding="utf-8")
    ds = re.search(r'"double_stack"\s*:\s*"([^"]*)"', src)
    cv = re.search(r'"captchaVal"\s*:\s*"([^"]*)"', src)
    print(
        f"double_stack={ds.group(1) if ds else '?'} "
        f"captchaVal={cv.group(1) if cv else '?'}"
    )
    return 0 if (ds and cv) else 1


if __name__ == "__main__":
    raise SystemExit(main())
