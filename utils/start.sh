#!/usr/bin/env bash
# 校园网自连 - Linux/macOS 启动脚本
set -e
cd "$(dirname "$0")/.."

export PYTHONIOENCODING=utf-8
export PYTHONPATH="$PWD/project/backend"

# 审查 ops-platform-4：不写死 --port 2268——serve 的默认端口是 API_PORT
# （读 CAMPUSNET_API_PORT，未设置时 2268），与 README 及 bootstart install 同口径。
exec python3 -m campusnet serve