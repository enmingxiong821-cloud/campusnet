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

    def session_state(self, account, store=None, timeout: float = 1.5, stop=None):  # noqa: ANN001, ANN201
        current = self._real.session_state
        if current is not self._original_session_state:
            return current(account, store=store, timeout=timeout, stop=stop)
        return False, "无会话"


@pytest.fixture(autouse=True)
def _default_portal_session_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    """离线路径默认不真连门户：需要真实会话复核语义的用例自行 monkeypatch 覆盖。"""
    from campusnet import monitor as monitor_mod

    real = monitor_mod.portal
    monkeypatch.setattr(
        monitor_mod, "portal", _PortalDefaults(real, real.session_state)
    )


@pytest.fixture(scope="session")
def install_ps1_dryruns(tmp_path_factory: pytest.TempPathFactory) -> dict | None:
    """一次 PowerShell 进程跑完 install.ps1 -DryRun 的三组候选探测预演。

    ops-platform-7（旧版/9009 候选跳过后选中 python3、全不行时 Die）与
    ops-platform-2（写 stderr 的候选不触发 NativeCommandError、预演不报完成）
    原来各起一个 powershell.exe 跑近乎相同的 run_two.ps1（两例合计约 4.5 秒）。
    两边需要的输入只差「候选往 stdout 还是 stderr 写」，合并成一个进程三次调用：
      good  ：py 3.9.7（stdout, 0）→ python 写 stderr 且 9009 → python3 3.12.4
      old   ：只有 py 3.8.1（stdout, 0），所有候选都低于 3.10
      broken：只有 py 写 stderr 且退出 103（模拟没装解释器的 py 启动器）

    返回 {"codes": {name: rc}, "outputs": {name: text}}；没装 PowerShell 或非
    Windows 时返回 None，由用例 skip。
    """
    import os
    import shutil
    import subprocess

    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe or os.name != "nt":
        return None

    root = Path(__file__).resolve().parents[3]
    script = root / "install.ps1"
    tmp = tmp_path_factory.mktemp("install_ps1_dryrun")

    good = tmp / "good"
    good.mkdir()
    (good / "py.cmd").write_text("@echo off\r\necho Python 3.9.7\r\nexit /b 0\r\n", encoding="ascii")
    # 模拟 Store 占位的 python：往 stderr 写「Python was not found」并返回 9009
    (good / "python.cmd").write_text(
        "@echo off\r\necho Python was not found 1>&2\r\nexit /b 9009\r\n", encoding="ascii"
    )
    (good / "python3.cmd").write_text(
        "@echo off\r\necho Python 3.12.4\r\nexit /b 0\r\n", encoding="ascii"
    )
    old = tmp / "old"
    old.mkdir()
    (old / "py.cmd").write_text(
        "@echo off\r\necho Python 3.8.1\r\nexit /b 0\r\n", encoding="ascii"
    )
    broken = tmp / "broken"
    broken.mkdir()
    # 模拟没装解释器的 py 启动器：写 stderr、退出码 103
    (broken / "py.cmd").write_text(
        "@echo off\r\necho No Python installed 1>&2\r\nexit /b 103\r\n", encoding="ascii"
    )

    def ps_sq(value: Path | str) -> str:
        return str(value).replace("'", "''")

    cases = [("good", good), ("old", old), ("broken", broken)]
    lines = ["$ErrorActionPreference = 'Continue'"]
    for name, bindir in cases:
        out = tmp / f"{name}.txt"
        lines.extend(
            [
                f"$env:PATH = '{ps_sq(bindir)}'",
                (
                    f"$out = & '{ps_sq(script)}' -DryRun "
                    f"-InstallDir '{ps_sq(tmp / ('inst-' + name))}' *>&1 | Out-String"
                ),
                "$code = $LASTEXITCODE",
                f"[IO.File]::WriteAllText('{ps_sq(out)}', $out, [Text.Encoding]::UTF8)",
                f"Write-Output ('CODE|{name}|' + $code)",
            ]
        )
    wrapper = tmp / "run_three.ps1"
    wrapper.write_text("\n".join(lines) + "\n", encoding="utf-8-sig")

    proc = subprocess.run(
        [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(wrapper)],
        capture_output=True,
        timeout=120,
    )
    assert proc.returncode == 0, (proc.stdout or b"") + (proc.stderr or b"")
    codes: dict[str, int] = {}
    for raw in (proc.stdout or b"").decode("utf-8", errors="replace").splitlines():
        line = raw.strip()
        if line.startswith("CODE|"):
            _, name, code = line.split("|", 2)
            codes[name] = int(code)
    outputs = {
        name: (tmp / f"{name}.txt").read_text(encoding="utf-8-sig", errors="replace")
        for name, _ in cases
    }
    return {"codes": codes, "outputs": outputs}


@pytest.fixture(scope="session")
def shared_self_signed_cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """整个测试会话共享一份 2048 位自签证书（review7 tests-quality-8）。

    以前 test_review6_g2 / test_server 各自在用例里现场 generate_self_signed(bits=2048)，
    每格 CI 每轮白耗 2–4 秒；这里只生成一次。需要「损坏 / 重生成 / 默认落盘」语义的
    用例仍自行调用 selfcert（如 test_server_tls 走生产 serve(tls=True)）。
    """
    from campusnet import selfcert

    cert_pem, key_pem = selfcert.generate_self_signed(bits=2048)
    folder = tmp_path_factory.mktemp("campusnet_shared_tls")
    cert = folder / "cert.pem"
    key = folder / "key.pem"
    cert.write_text(cert_pem, encoding="ascii")
    key.write_text(key_pem, encoding="ascii")
    return cert, key
