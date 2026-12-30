"""一键配置流程：环境检查、可选依赖、自检汇总与退出码。"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from campusnet import cli as cli_mod
from campusnet import doctor as doctor_mod
from campusnet import setup_flow


@pytest.fixture(autouse=True)
def _clear_campusnet_python(monkeypatch):  # noqa: ANN001, ANN201
    """隔离宿主环境里的 CAMPUSNET_PYTHON，解释器选择由各用例自己钉。"""
    monkeypatch.delenv("CAMPUSNET_PYTHON", raising=False)
    return None


def _fake_doctor(**_kwargs: object) -> list[doctor_mod.Check]:
    return [
        doctor_mod.Check("运行环境", doctor_mod.OK, "ok"),
        doctor_mod.Check("账号", doctor_mod.WARN, "还没有账号"),
    ]


def test_python_check_blocks_old_version(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(setup_flow, "MIN_PYTHON", (99, 0))

    report = setup_flow.run_setup(make_shortcuts=False, check=False)

    assert report.ok is False
    assert any("需要 Python" in item for item in report.blockers)
    assert "✗" in report.render()


def test_setup_reports_shortcuts_and_doctor(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        setup_flow.shortcuts_mod,
        "create",
        lambda *a, **k: (True, "已创建 9 个快捷方式"),
    )
    monkeypatch.setattr(setup_flow.doctor_mod, "run", _fake_doctor)
    monkeypatch.setattr(setup_flow, "browser_ready", lambda: True)

    report = setup_flow.run_setup()

    text = report.render()
    assert "已创建 9 个快捷方式" in text
    assert "提示 1 项" in text
    assert "下一步" in text
    assert report.ok is True


def test_setup_blocks_on_doctor_failure(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(setup_flow.shortcuts_mod, "create", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(
        setup_flow.doctor_mod,
        "run",
        lambda **k: [doctor_mod.Check("数据库", doctor_mod.FAIL, "无法打开")],
    )

    report = setup_flow.run_setup()

    assert report.ok is False
    assert any("数据库" in item for item in report.blockers)


def test_shortcut_failure_is_not_blocking(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        setup_flow.shortcuts_mod, "create", lambda *a, **k: (False, "找不到 powershell")
    )
    monkeypatch.setattr(setup_flow.doctor_mod, "run", _fake_doctor)

    report = setup_flow.run_setup()

    assert report.ok is True
    assert "不影响使用" in report.render()


def test_browser_install_only_when_requested(monkeypatch) -> None:  # noqa: ANN001
    called: list[str] = []
    monkeypatch.setattr(setup_flow, "browser_ready", lambda: False)
    monkeypatch.setattr(
        setup_flow,
        "install_browser_deps",
        lambda: (called.append("x") or (True, "已安装")),
    )
    monkeypatch.setattr(setup_flow.shortcuts_mod, "create", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(setup_flow.doctor_mod, "run", _fake_doctor)

    setup_flow.run_setup()
    assert called == []

    setup_flow.run_setup(with_browser=True)
    assert called == ["x"]


class _FakeProc:
    def __init__(self, returncode: int = 0, stderr: bytes | None = b"") -> None:
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = b""


def test_install_browser_deps_runs_pip_then_chromium(monkeypatch) -> None:  # noqa: ANN001
    """审查 P3-69：真实安装子进程两条命令、超时与参数此前整段被 mock 掉。"""
    calls: list[tuple[list[str], dict]] = []

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        calls.append((list(args), kwargs))
        return _FakeProc()

    monkeypatch.setattr(setup_flow.subprocess, "run", fake_run)

    ok, message = setup_flow.install_browser_deps()

    assert ok is True
    assert "Playwright" in message and "Chromium" in message
    assert [args for args, _ in calls] == [
        [sys.executable, "-m", "pip", "install", "playwright"],
        [sys.executable, "-m", "playwright", "install", "chromium"],
    ]
    assert all(kw.get("capture_output") is True for _, kw in calls)
    assert [kw.get("timeout") for _, kw in calls] == [600, 900]
    # 审查 ops-platform-3：pip 与 chromium 都不能弹控制台黑窗（仅 Windows）
    flags = 0x08000000 if os.name == "nt" else 0
    assert [kw.get("creationflags") for _, kw in calls] == [flags, flags]


def test_install_browser_deps_pip_failure_keeps_stderr_tail(monkeypatch) -> None:  # noqa: ANN001
    stderr = b"X" * 300 + b"END: no matching distribution"
    monkeypatch.setattr(
        setup_flow.subprocess,
        "run",
        lambda *a, **k: _FakeProc(returncode=1, stderr=stderr),
    )

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert message.startswith("pip 安装 playwright 失败：")
    assert message.endswith("no matching distribution")
    assert "X" * 201 not in message  # 只保留最后 200 字节


def test_install_browser_deps_failure_without_stderr(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        setup_flow.subprocess,
        "run",
        lambda *a, **k: _FakeProc(returncode=1, stderr=None),
    )

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert message == "pip 安装 playwright 失败："


def test_install_browser_deps_chromium_failure(monkeypatch) -> None:  # noqa: ANN001
    results = iter(
        [_FakeProc(), _FakeProc(returncode=2, stderr=b"SSL certificate problem")]
    )
    monkeypatch.setattr(setup_flow.subprocess, "run", lambda *a, **k: next(results))

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert message.startswith("下载 chromium 失败：")
    assert "SSL certificate problem" in message


def test_install_browser_deps_frozen_without_override_fails_clearly(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-5：冻结版 sys.executable 是 campusnet.exe，不能拿它跑
    -m pip；没配 CAMPUSNET_PYTHON 时直接给出明确提示，不启动子进程。"""
    calls: list = []
    monkeypatch.setattr(setup_flow.subprocess, "run", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(setup_flow.sys, "frozen", True, raising=False)

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert "冻结版" in message and "CAMPUSNET_PYTHON" in message
    assert calls == []


def test_install_browser_deps_frozen_uses_campusnet_python(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-5：冻结版即使设了 CAMPUSNET_PYTHON 也不能报「浏览器登录可用」。

    单文件冻结版把 playwright 排除在包外（portal.py 是进程内 import），外部
    解释器装了依赖冻结进程也 import 不到；应直接返回 (False, 说明)，不启动
    任何 pip/chromium 子进程。
    """
    monkeypatch.setattr(setup_flow.sys, "frozen", True, raising=False)
    monkeypatch.setenv("CAMPUSNET_PYTHON", r"C:\Py313\python.exe")
    calls: list[tuple[list[str], dict]] = []

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        calls.append((list(args), kwargs))
        return _FakeProc()

    monkeypatch.setattr(setup_flow.subprocess, "run", fake_run)

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert "冻结版" in message and "不支持" in message
    assert calls == []


def test_install_browser_deps_avoids_pythonw(monkeypatch, tmp_path) -> None:  # noqa: ANN001
    """审查 ops-platform-5：非冻结时 pythonw 宿主改用同目录 python.exe。"""
    pythonw = tmp_path / "pythonw.exe"
    pythonw.write_bytes(b"")
    (tmp_path / "python.exe").write_bytes(b"")
    monkeypatch.setattr(setup_flow.sys, "executable", str(pythonw))
    calls: list[list[str]] = []
    monkeypatch.setattr(
        setup_flow.subprocess,
        "run",
        lambda args, **k: calls.append(list(args)) or _FakeProc(),
    )

    ok, _ = setup_flow.install_browser_deps()

    assert ok is True
    assert calls[0][0] == str(tmp_path / "python.exe")


def test_install_browser_deps_decodes_gbk_stderr_before_tail(monkeypatch) -> None:  # noqa: ANN001
    """审查 ops-platform-6：中文 Windows 上 pip 按 GBK 写 stderr，先整段解码再
    按字符截尾；不能按字节截 [-200:] 后硬解 UTF-8（会乱码/切半个字）。"""
    text = "错误" * 120 + "网络超时"
    stderr = text.encode("gbk")
    monkeypatch.setattr(
        setup_flow.subprocess,
        "run",
        lambda *a, **k: _FakeProc(returncode=1, stderr=stderr),
    )

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert "\ufffd" not in message
    assert message.endswith("网络超时")
    assert message == "pip 安装 playwright 失败：" + text[-200:]


def test_install_browser_deps_chromium_decodes_gbk_tail(monkeypatch) -> None:  # noqa: ANN001
    results = iter(
        [_FakeProc(), _FakeProc(returncode=2, stderr="证书校验失败".encode("gbk"))]
    )
    monkeypatch.setattr(setup_flow.subprocess, "run", lambda *a, **k: next(results))

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert message == "下载 chromium 失败：证书校验失败"


@pytest.mark.parametrize(
    "exc",
    [
        subprocess.TimeoutExpired(cmd="pip", timeout=600),
        OSError("找不到 python"),
    ],
    ids=["timeout", "oserror"],
)
def test_install_browser_deps_exception_paths(monkeypatch, exc) -> None:  # noqa: ANN001
    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise exc

    monkeypatch.setattr(setup_flow.subprocess, "run", boom)

    ok, message = setup_flow.install_browser_deps()

    assert ok is False
    assert message.startswith(f"{type(exc).__name__}: ")


def test_browser_install_failure_blocks_setup(monkeypatch) -> None:  # noqa: ANN001
    """审查 P3-69：--with-browser 安装失败要进 blockers，而不是只打一行提示。"""
    monkeypatch.setattr(setup_flow, "browser_ready", lambda: False)
    monkeypatch.setattr(
        setup_flow,
        "install_browser_deps",
        lambda: (False, "pip 安装 playwright 失败：boom"),
    )
    monkeypatch.setattr(setup_flow.shortcuts_mod, "create", lambda *a, **k: (True, "ok"))
    monkeypatch.setattr(setup_flow.doctor_mod, "run", _fake_doctor)

    report = setup_flow.run_setup(with_browser=True)

    assert report.ok is False
    assert any("pip 安装 playwright 失败" in item for item in report.blockers)


def test_cli_setup_prints_report(monkeypatch, capsys) -> None:  # noqa: ANN001
    monkeypatch.setattr(setup_flow.doctor_mod, "run", _fake_doctor)

    code = cli_mod.main(["setup", "--no-shortcut"])

    out = capsys.readouterr().out
    assert code == 0
    assert "Python 环境" in out
    assert "下一步" in out


@pytest.mark.parametrize(
    ("platform", "expected"),
    [
        ("windows", "同意 UAC 并输入密码"),
        ("linux", "packaging/campusnet.service"),
        ("darwin", "com.campusnet.daemon.plist"),
    ],
)
def test_setup_next_step_matches_platform(
    monkeypatch,  # noqa: ANN001
    platform: str,
    expected: str,
) -> None:
    """下一步里的第一步，三个平台做的是不同的事。

    Windows 注册计划任务（要 UAC 与账户密码，换来「通电即认证」），另外两个平台
    只能注册用户级载体。原来两种平台共用一句话，等于给 Linux / macOS 用户承诺了
    「不需要任何人登录」——那正是这一轮要修的说法。
    """
    monkeypatch.setattr(setup_flow.doctor_mod, "run", _fake_doctor)
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", platform)

    text = setup_flow.run_setup(make_shortcuts=False).render()

    assert expected in text
    if platform != "windows":
        assert "同意 UAC" not in text
