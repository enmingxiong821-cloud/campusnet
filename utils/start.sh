#!/usr/bin/env bash
# 校园网自连 - Linux/macOS 启动脚本
set -e
cd "$(dirname "$0")/.."

export PYTHONIOENCODING=utf-8

# 审查 ops-platform-2：与 install.sh:69-101 / utils/pre-commit:32-41 同口径地探测
# 解释器——macOS 上 /usr/bin/python3（CLT 自带）是 3.9，而项目最低要求 3.10+
# （doctor / setup_flow 都把它判 FAIL / blocker）。旧写法裸 exec python3，用户另装
# 3.12 在 python 名下也不回落，按 README 方式二部署就跑在项目自判失败的解释器上。
# 对 python3 / python / py 逐个做版本校验，取第一个 >= 3.10 的；全不通过则给出与
# install.sh 相同的提示并 exit 1。
PY=""
VER_OUT=""
NOT_FOUND=0
for candidate in python3 python py; do
    if ! command -v "$candidate" >/dev/null 2>&1; then
        continue
    fi
    NOT_FOUND=1
    ver=$("$candidate" --version 2>&1 || true)
    if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' >/dev/null 2>&1; then
        PY=$candidate
        VER_OUT=$ver
        break
    fi
    VER_OUT=$ver
done
if [ -z "$PY" ]; then
    if [ "$NOT_FOUND" -eq 0 ]; then
        printf '[错误] 没找到 python3 / python / py。请先安装 Python 3.10+：https://www.python.org/downloads/\n' >&2
    else
        printf '[错误] 没找到 Python 3.10+（已探测 python3 / python / py，最后一个输出：%s）\n' "${VER_OUT:-无}" >&2
    fi
    printf '        需要 Python 3.10+：请先安装 Python 3.10 或更高版本，再重新运行 ./utils/start.sh。\n' >&2
    exit 1
fi

# 审查 ops-platform-2：改走 utils/run.py（它自己把 project/backend 插进 sys.path）。
# 不再靠环境变量注入后端路径——仓库所在目录含 ':'（POSIX 的路径分隔符，也是合法
# 目录名字符）时会被拆成多条，旧的 campusnet serve 写法会报 No module named campusnet。
# 审查 ops-platform-4：不写死 --port 2268——serve 默认读 CAMPUSNET_API_PORT。
exec "$PY" utils/run.py serve  # 等价于旧写法 campusnet serve
