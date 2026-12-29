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


class _PortalDefaults:
    """monitor.portal 的按用例代理：默认桩掉通用会话复核。

    monitor 在探活失败后会调 ``portal.session_state(account, store=..., timeout=1.5)``
    复核门户会话。单元测试里账号门户指向 http://10.0.0.1，不桩的话每个离线用例
    都真发一次 HTTP 等满 1.5s 超时（且结果随宿主网络里 10.0.0.1 上有没有门户而变）。
    这里只替换 monitor 看到的 portal 对象，不碰 campusnet.portal 模块本身：
    - 用例 monkeypatch ``monitor.portal.session_state`` 时落在代理实例上，照常生效；
    - 用例 monkeypatch 真实 ``portal.session_state`` 时，代理检测到它已变化并转调；
    - test_session / test_portal_p2 等直接测 portal.session_state 的用例不受影响。
    """

    def __init__(self, real, original_session_state):  # noqa: ANN001
        self._real = real
        self._original_session_state = original_session_state

    def __getattr__(self, name: str):  # noqa: ANN204
        return getattr(self._real, name)

    def session_state(self, account, store=None, timeout: float = 1.5):  # noqa: ANN001, ANN201
        current = self._real.session_state
        if current is not self._original_session_state:
            return current(account, store=store, timeout=timeout)
        return False, "无会话"


@pytest.fixture(autouse=True)
def _default_portal_session_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    """离线路径默认不真连门户：需要真实会话复核语义的用例自行 monkeypatch 覆盖。"""
    from campusnet import monitor as monitor_mod

    real = monitor_mod.portal
    monkeypatch.setattr(
        monitor_mod, "portal", _PortalDefaults(real, real.session_state)
    )
