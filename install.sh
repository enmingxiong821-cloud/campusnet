#!/bin/sh
# 校园网自连 · 一行命令安装（Linux / macOS）
# 用法：
#   curl -fsSL https://raw.githubusercontent.com/enmingxiong821-cloud/campusnet/main/install.sh | sh
# 也可以下载后 ./install.sh；支持 --dry-run。
# 设计原则：幂等、断点续跑（已有目录走升级）、密码不进命令行、中文输出。

set -e
REPO="https://github.com/enmingxiong821-cloud/campusnet.git"
BRANCH="${CAMPUSNET_BRANCH:-main}"
INSTALL_DIR="${CAMPUSNET_INSTALL_DIR:-}"

# 就地运行（仓库已解压好、直接从 install.sh 所在目录跑）时，不需要下载。
IN_PLACE=0
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ -f "$SCRIPT_DIR/utils/run.py" ]; then
  IN_PLACE=1
  INSTALL_DIR="$SCRIPT_DIR"
fi

# 只认 --dry-run 这一个开关，其余参数原样透传给 setup（例如 --with-browser）。
# DRY_RUN 必须先给个默认值：只在 --dry-run 分支里赋值的话，普通安装时它是空的，
# 下面那些 `[ "$DRY_RUN" -eq 1 ]` 会往 stderr 吐 `[: : integer expected`。
# 审查 P3-59：透传参数改用位置参数累积（逐个 shift 后 set -- "$@" 追加），
# 不再用空格拼字符串——那样会丢掉原始引用，之后不加引号展开还会被再次分词和
# 通配符展开，带空格或 * 的参数会送错。
DRY_RUN=0
_arg_total=$#
_arg_index=0
while [ "$_arg_index" -lt "$_arg_total" ]; do
  _arg=$1
  shift
  case "$_arg" in
    --dry-run) DRY_RUN=1 ;;
    *) set -- "$@" "$_arg" ;;
  esac
  _arg_index=$((_arg_index + 1))
done

if [ -z "$INSTALL_DIR" ]; then
  if [ "$(uname -s)" = "Darwin" ]; then
    INSTALL_DIR="$HOME/Library/Application Support/campusnet"
  else
    INSTALL_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/campusnet"
  fi
fi

say() { printf '%s\n' "$*"; }
die() {
  printf '[错误] %s\n' "$*" >&2
  printf '        手动兜底：先装 Python 3.10+，再从 %s 下载仓库，解压后运行 ./install.sh。\n' "$REPO" >&2
  exit 1
}

# ---- 1. 找 Python ----
# 审查 P3-58：依次探测 python3 / python / py，对每个候选都做同一段版本校验，
# 取第一个 >= 3.10 的。原来只要 python3 存在就定死它：macOS 自带 3.9 而用户另装
# 3.12（命令名 python）时，Linux/macOS 直接 die，Windows（install.ps1 会遍历
# 候选）同场景却能过。
PY=""
VER_OUT=""
NOT_FOUND=0
for candidate in python3 python py; do
  if ! command -v "$candidate" >/dev/null 2>&1; then
    continue
  fi
  NOT_FOUND=1
  ver=$("$candidate" --version 2>&1 || true)
  case "$ver" in
    "Python 3."*) ;;
    *) VER_OUT="$ver"; continue ;;
  esac
  MAJOR=$(printf '%s' "$ver" | sed -E 's/^Python ([0-9]+)\.([0-9]+).*/\1/')
  MINOR=$(printf '%s' "$ver" | sed -E 's/^Python ([0-9]+)\.([0-9]+).*/\2/')
  if [ "$MAJOR" -lt 3 ] || { [ "$MAJOR" -eq 3 ] && [ "$MINOR" -lt 10 ]; }; then
    VER_OUT="$ver"
    continue
  fi
  PY=$candidate
  VER_OUT=$ver
  break
done
if [ -z "$PY" ]; then
  if [ "$NOT_FOUND" -eq 0 ]; then
    die "没找到 python3 / python / py。请先安装 Python 3.10+：https://www.python.org/downloads/"
  fi
  die "没找到 Python 3.10+（已探测 python3 / python / py，最后一个输出：${VER_OUT:-无}）"
fi
say "[OK]  Python：$VER_OUT"

# ---- 2. 取仓库（已有则升级）----
RUN_PY="$INSTALL_DIR/utils/run.py"
if [ -f "$RUN_PY" ]; then
  say "[信息] 已存在安装目录 $INSTALL_DIR，走升级分支"
  if [ -d "$INSTALL_DIR/.git" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      say "[预演] 会执行：git -C $INSTALL_DIR pull --ff-only"
    else
      git -C "$INSTALL_DIR" pull --ff-only
      say "[OK]  已升级到最新"
    fi
  else
    say "[信息] 目录存在但非 git 仓库，跳过升级，直接复用现有文件"
  fi
elif [ "$IN_PLACE" -eq 0 ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    say "[预演] 会执行：git clone --depth 1 --branch $BRANCH $REPO $INSTALL_DIR"
  else
    # clone 会建出目标目录本身，但不会建它的父目录：默认安装目录在
    # ~/.local/share/campusnet，而 ~/.local/share 在最小化系统上并不存在，
    # 那时 git clone 直接报 "could not create leading directories"。
    # 归档分支下面本来就有 mkdir -p，这里是补上另一条路。
    mkdir -p "$(dirname "$INSTALL_DIR")"
    if command -v git >/dev/null 2>&1; then
      say "[信息] 正在 git clone --depth 1（约几 MB）……"
      git clone --depth 1 --branch "$BRANCH" "$REPO" "$INSTALL_DIR"
    else
      # 没 git：拉分支归档兜底。raw.githubusercontent.com 只发单个文件，
      # 取分支要用 codeload 的归档地址；这里的归档没有随附校验和，
      # 完整性靠 HTTPS 传输本身（Release 分发包才有 sha256）。
      ARCHIVE_URL="https://github.com/enmingxiong821-cloud/campusnet/archive/refs/heads/$BRANCH.tar.gz"
      TMP_DIR=$(mktemp -d)
      say "[信息] 没找到 git，改用归档下载……"
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$ARCHIVE_URL" -o "$TMP_DIR/repo.tar.gz"
      elif command -v wget >/dev/null 2>&1; then
        wget -qO "$TMP_DIR/repo.tar.gz" "$ARCHIVE_URL"
      else
        die "没找到 git / curl / wget，装一个再跑，或手动下载仓库归档"
      fi
      tar -xzf "$TMP_DIR/repo.tar.gz" -C "$TMP_DIR"
      # 归档里套着一层 campusnet-<分支>/，把它里面的东西平铺进安装目录
      INNER=$(find "$TMP_DIR" -maxdepth 1 -type d -name 'campusnet-*' | head -n 1)
      [ -n "$INNER" ] || die "归档解出来的目录结构不认识，请手动下载仓库归档"
      mkdir -p "$INSTALL_DIR"
      cp -R "$INNER"/. "$INSTALL_DIR"/
      rm -rf "$TMP_DIR"
      say "[OK]  已获取仓库文件"
    fi
  fi
fi

# ---- 3. 委托给 setup ----
if [ "$DRY_RUN" -eq 1 ]; then
  say "[预演] 会执行：$PY $RUN_PY setup $*"
else
  say "[信息] 正在运行一键配置……"
  exec "$PY" "$RUN_PY" setup "$@"
fi
