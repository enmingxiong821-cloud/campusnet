"""路径与运行时常量。"""

from __future__ import annotations

import os
import sys
import warnings
from pathlib import Path


def _repo_root() -> Path:
    # campusnet/paths.py -> campusnet -> backend -> project -> 仓库根
    return Path(__file__).resolve().parents[3]


def data_home(home: Path) -> Path:
    """冻结运行时的数据目录（数据库、日志、API 令牌都落这里）。

    注意：本机加密密钥不在这个目录里——它固定在 ~/.campusnet_obf.key，只有
    显式设置 CAMPUSNET_KEY_FILE（或 CAMPUSNET_OBF_KEY）才换位置
    （见 crypto._key_file_path）。备份/迁移数据根目录时要把那把密钥单独带上，
    否则 v2 密文（账号密码、门户 Cookie、DDNS token）换机后解不开
    （审查 storage-config-7）。

    开发时不需要它：仓库目录本身就是可写的。之所以单独一份逻辑，是因为
    PyInstaller 单文件运行时资源在临时解包目录里——把数据库写在那儿，
    每次运行都会丢配置。
    """
    override = os.environ.get("CAMPUSNET_HOME", "").strip()
    if override:
        return Path(override).expanduser()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "").strip()
        return (Path(base) if base else home / "AppData" / "Local") / "campusnet"
    if sys.platform == "darwin":
        return home / "Library" / "Application Support" / "campusnet"
    return home / ".local" / "share" / "campusnet"


def resolve_roots(
    *, frozen: bool, bundle: Path, source: Path, home: Path | None = None
) -> tuple[Path, Path]:
    """返回 (资源根, 数据根)，抽成纯函数便于直接测冻结模式。"""
    if not frozen:
        return source, source
    return bundle, data_home(home or Path.home())


IS_FROZEN = bool(getattr(sys, "frozen", False))
RESOURCE_ROOT, ROOT = resolve_roots(
    frozen=IS_FROZEN,
    bundle=Path(getattr(sys, "_MEIPASS", _repo_root())),
    source=_repo_root(),
)
BACKEND_DIR = RESOURCE_ROOT / "project" / "backend"
FRONTEND_DIR = RESOURCE_ROOT / "project" / "frontend"
UTILS_DIR = RESOURCE_ROOT / "utils"
DOC_DIR = RESOURCE_ROOT / "doc"
DATABASE_DIR = ROOT / "database"
def db_path() -> Path:
    """解析数据库路径。

    必须在调用时读环境变量：如果在模块导入时求值成常量，
    之后设置的 CAMPUSNET_DB 就完全失效，测试与多实例隔离都做不到。
    """
    # 审查 P3-25：与 data_home 一致做 strip + expanduser。否则
    # CAMPUSNET_DB=~/campusnet.db 会在当前工作目录下建出字面名为 `~` 的目录，
    # 计划任务/开机脚本的 cwd 与交互 shell 不同时就「配置丢失」了。
    override = os.environ.get("CAMPUSNET_DB", "").strip()
    if override:
        return Path(override).expanduser()
    return DATABASE_DIR / "campusnet.db"


def api_token_path() -> Path:
    """局域网控制台令牌路径；与数据库同目录，便于备份与权限管理。"""
    override = os.environ.get("CAMPUSNET_API_TOKEN_FILE", "").strip()
    return Path(override).expanduser() if override else db_path().with_suffix(".api-token")


def instance_lock_path() -> Path:
    """服务单实例锁路径；默认与当前数据库放在同一目录。"""
    override = os.environ.get("CAMPUSNET_INSTANCE_LOCK_FILE", "").strip()
    return Path(override).expanduser() if override else db_path().with_suffix(".lock")


# 兼容旧引用：导入时的快照，仅供不便改动调用方时使用。
# 新代码请调 db_path()，否则环境变量改不动。
DB_PATH = db_path()
# 建表脚本是只读资源：冻结后它在解包目录里，而数据库在数据目录里。
SCHEMA_PATH = RESOURCE_ROOT / "database" / "schema.sql"

def _env_port(name: str, default: int, limits: tuple[int, int]) -> int:
    """从环境变量读端口：strip 后解析，空串 / 非数字 / 越界都回退默认值。

    审查 storage-config-6：模块级直接 int() 会在 CAMPUSNET_API_PORT= 或 =abc
    时让 import campusnet.paths 抛 ValueError，所有命令连 --help 都起不来。
    """
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        warnings.warn(
            f"{name}={raw!r} 不是有效端口，已回退默认 {default}",
            RuntimeWarning,
            stacklevel=2,
        )
        return default
    low, high = limits
    if not low <= value <= high:
        warnings.warn(
            f"{name}={value} 超出有效范围 {low}-{high}，已回退默认 {default}",
            RuntimeWarning,
            stacklevel=2,
        )
        return default
    return value


# 后端 API 端口（常用 2001-3000），前端静态端口曾用 1001-2000。
# WEB_PORT / WEB_HOST 从未被任何代码引用，保留只会误导排障，已删除。
API_PORT = _env_port("CAMPUSNET_API_PORT", 2268, (1, 65535))
API_HOST = os.environ.get("CAMPUSNET_API_HOST", "").strip() or "127.0.0.1"

def frozen_prefix() -> list[str] | None:
    """冻结运行时返回 [exe]；开发环境返回 None（调用方回落到解释器 + run.py）。"""
    return [sys.executable] if IS_FROZEN else None


def stdout_ready() -> None:
    """Windows 控制台默认可能是 GBK，这里统一成 UTF-8 容错输出。"""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            pass
