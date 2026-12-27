"""pytest 共享夹具：隔离数据库、临时目录。"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

from campusnet import stealth  # noqa: E402
from campusnet.storage import Account, Store  # noqa: E402


@pytest.fixture()
def tmp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db = tmp_path / "test.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "unit-test-obf-key")
    return db


@pytest.fixture()
def store(tmp_db: Path) -> Store:
    return Store(tmp_db)


@pytest.fixture(autouse=True)
def isolated_log_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """日志默认落在仓库 database/logs；测试一律改到临时目录，避免污染工作区。"""
    logs = tmp_path / "logs"
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(logs))
    return logs


@pytest.fixture(autouse=True)
def _isolate_default_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """默认把数据库指到用例自己的临时文件。

    个别用例（没申请 tmp_db / store 却经 CLI 构造 Store()）以前会落到仓库真实的
    database/campusnet.db 并执行写事务（审查 P2）。autouse 先设好，需要别的路径的
    用例（tmp_db 等）照常 monkeypatch.setenv 覆盖。"""
    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "default.db"))
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "unit-test-obf-key")


@pytest.fixture()
def account() -> Account:
    return Account(
        name="宿舍",
        portal_url="http://10.0.0.1/eportal/portal/login",
        username="20240001",
        password="p@ssw0rd",
    )


@pytest.fixture(autouse=True)
def _reset_stealth_config():
    """隐身配置是进程级全局状态，每个用例前后都复位，避免串味。"""
    stealth.reset()
    yield
    stealth.reset()
