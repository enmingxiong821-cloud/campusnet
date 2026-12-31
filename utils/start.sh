#!/usr/bin/env bash
# 校园网自连 - Linux/macOS 启动脚本
set -e
cd "$(dirname "$0")/.."

export PYTHONIOENCODING=utf-8

# 审查 ops-platform-2：改走 utils/run.py（它自己把 project/backend 插进 sys.path）。
# 不再靠环境变量注入后端路径——仓库所在目录含 ':'（POSIX 的路径分隔符，也是合法
# 目录名字符）时会被拆成多条，旧的 campusnet serve 写法会报 No module named campusnet。
# 审查 ops-platform-4：不写死 --port 2268——serve 默认读 CAMPUSNET_API_PORT。
exec python3 utils/run.py serve  # 等价于旧写法 campusnet serve
