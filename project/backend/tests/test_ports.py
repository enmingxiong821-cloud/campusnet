"""端口预检测试：占用了要说人话，而不是抛 traceback。"""

from __future__ import annotations

import socket

import pytest

from campusnet import ports


@pytest.fixture()
def occupied():
    """占住一个端口，测试完自动释放。

    端口后面必须留得出可试探的空位：Windows 上动态端口范围（本机 1024 起）
    可能紧挨着 Hyper-V/WinNAT 的排除区间（本机 3540-3639、3640-3739…）。
    系统派号恰好落在排除区间前一格时，find_free_port(span=30) 会全数扑空——
    那不是被测逻辑错，是选址撞墙。找不到带空位的端口就换一个再试。
    """
    held: list[socket.socket] = []

    def grab() -> int:
        for _ in range(50):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            port = sock.getsockname()[1]
            try:
                ports.find_free_port(port, span=30)
            except OSError:
                # 留着占位（收尾统一关），否则系统下一把可能又把这个端口派回来
                held.append(sock)
                continue
            held.append(sock)
            return port
        raise RuntimeError("找不到后面带 30 个空位的测试端口")

    yield grab
    for sock in held:
        sock.close()


# ---------- is_port_free ----------


def test_free_port_detected_as_free() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    # socket 已关闭，端口应重新可用
    assert ports.is_port_free(port) is True


def test_listening_port_detected_as_busy(occupied) -> None:  # noqa: ANN001
    assert ports.is_port_free(occupied()) is False


@pytest.mark.parametrize("port", [0, -1, 70000, 65536])
def test_invalid_ports_treated_as_unavailable(port: int) -> None:
    assert ports.is_port_free(port) is False


# ---------- find_free_port ----------


def test_find_free_port_returns_preferred_when_available() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    probe.close()
    assert ports.find_free_port(free) == free


def test_find_free_port_shifts_past_occupied(occupied) -> None:  # noqa: ANN001
    busy = occupied()
    found = ports.find_free_port(busy, span=30)
    assert found != busy
    assert busy < found <= busy + 30


def test_find_free_port_raises_when_span_exhausted(occupied) -> None:  # noqa: ANN001
    busy = occupied()
    # span=1 意味着只能试 busy 本身，必然失败
    with pytest.raises(OSError, match="都被占用"):
        ports.find_free_port(busy, span=1)


# ---------- resolve_ports ----------


def test_resolve_ports_passes_through_free() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    probe.close()

    got = ports.resolve_ports({free: "服务"})
    assert got == {free: free}


def test_resolve_ports_raises_on_conflict_by_default(occupied) -> None:  # noqa: ANN001
    busy = occupied()
    with pytest.raises(OSError) as exc:
        ports.resolve_ports({busy: "门户"})
    assert "已被占用" in str(exc.value)
    assert "门户" in str(exc.value)


def test_resolve_ports_auto_shift_avoids_conflict(occupied) -> None:  # noqa: ANN001
    busy = occupied()
    got = ports.resolve_ports({busy: "门户"}, auto_shift=True, span=30)
    assert got[busy] != busy
    assert ports.is_port_free(got[busy]) is True


def test_resolve_ports_auto_shift_handles_two_ports(occupied) -> None:  # noqa: ANN001
    """两个端口同时被占时要各自错开，不能挤到同一个上。"""
    first, second = occupied(), occupied()
    got = ports.resolve_ports({first: "门户", second: "探测"}, auto_shift=True, span=30)
    assert len(set(got.values())) == 2, f"两个端口不能解析到同一个：{got}"
    for assigned in got.values():
        assert ports.is_port_free(assigned) is True


def test_resolve_ports_conflict_message_names_role(occupied) -> None:  # noqa: ANN001
    busy = occupied()
    with pytest.raises(OSError, match="探测"):
        ports.resolve_ports({busy: "探测"})


# ---------- describe_conflict ----------


def test_describe_conflict_lists_every_port(occupied) -> None:  # noqa: ANN001
    a, b = occupied(), occupied()
    text = ports.describe_conflict({a: "门户", b: "探测"})
    assert "门户" in text and "探测" in text
    assert str(a) in text and str(b) in text


def test_describe_conflict_never_raises() -> None:
    assert isinstance(ports.describe_conflict({}), str)


# ---------- 与 serve 的衔接 ----------


def test_serve_reports_conflict_instead_of_hanging(api_port: int) -> None:
    """主服务端口被占时要退出，不能静默挂着。"""
    from campusnet import server

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", api_port))
        sock.listen(1)
        with pytest.raises(SystemExit) as exc:
            server.serve(port=api_port, autostart=False, blocking=False)
        assert exc.value.code == 1


def test_serve_auto_shift_starts_on_next_port(api_port: int) -> None:
    """auto_shift=True 时应自动落到空闲端口并真正起服务。"""
    from campusnet import server

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", api_port))
        sock.listen(1)
        httpd = server.serve(
            port=api_port, autostart=False, blocking=False, auto_shift=True
        )
        try:
            assert httpd.server_address[1] != api_port
            assert ports.is_port_free(httpd.server_address[1]) is False
        finally:
            httpd.shutdown()
            httpd.server_close()


@pytest.fixture(autouse=True)
def isolated_instance_lock(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    """端口专项使用临时锁，不能碰本机运行服务的锁文件。"""
    monkeypatch.setenv("CAMPUSNET_INSTANCE_LOCK_FILE", str(tmp_path / "service.lock"))


def test_serve_rejects_second_instance_and_releases_lock(
    api_port: int, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """实际服务入口必须互斥，停止后才允许再次启动。"""
    import os
    import subprocess
    import sys

    from campusnet import ports, server

    lock_path = tmp_path / "service.lock"
    monkeypatch.setenv("CAMPUSNET_INSTANCE_LOCK_FILE", str(lock_path))
    first = server.serve(port=api_port, autostart=False, blocking=False)
    try:
        helper = (
            "from campusnet import server\n"
            "import sys\n"
            "try:\n"
            "    server.serve(port=int(sys.argv[1]), autostart=False, blocking=False)\n"
            "except SystemExit as exc:\n"
            "    print(f'EXIT:{exc.code}', flush=True)\n"
            "    raise\n"
        )
        env = dict(os.environ)
        env["CAMPUSNET_INSTANCE_LOCK_FILE"] = str(lock_path)
        env["PYTHONPATH"] = str(
            __import__("pathlib").Path(__file__).resolve().parents[1]
        )
        result = subprocess.run(
            [sys.executable, "-c", helper, str(api_port + 1)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=30,
        )
        assert result.returncode == 1
        assert "EXIT:1" in result.stdout
    finally:
        first.shutdown()
        first.server_close()

    # 不能直接用 api_port + 1：临时端口是顺序发放的，那个号正是系统下一个最
    # 可能分出去的，机器上任何进程发出站连接都可能在这两句之间抢走它。
    second_port = ports.find_free_port(api_port + 1)
    second = server.serve(port=second_port, autostart=False, blocking=False)
    second.shutdown()
    second.server_close()


@pytest.fixture()
def api_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _run_mock_portal(extra_args: list[str], busy: int, probe: int | None = None):
    """启动 mock_portal 并强制 UTF-8 输出。

    Windows 控制台默认 GBK，不指定 PYTHONIOENCODING 时
    中文提示会被编码成 GBK 字节，测试按 UTF-8 解码直接崩。
    """
    import os
    import subprocess
    import sys
    from pathlib import Path

    utils_dir = Path(__file__).resolve().parents[3] / "utils"
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [
            sys.executable,
            str(utils_dir / "mock_portal.py"),
            "--portal-port",
            str(busy),
            "--probe-port",
            str(probe if probe is not None else busy),
            *extra_args,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=30,
    )


def test_mock_portal_reports_conflict_instead_of_hanging() -> None:
    """模拟门户端口被占时也要退出并给出提示。"""
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        busy = sock.getsockname()[1]
        sock.listen(1)
        proc = _run_mock_portal(["--drop"], busy)

    assert proc.returncode == 1
    assert "已被占用" in proc.stderr
    assert "python" in proc.stderr, "提示里应给出可直接复制的命令"


def test_mock_portal_auto_shift_survives_conflict() -> None:
    """auto_shift 时端口冲突也不该死。"""
    import os
    import socket
    import subprocess
    import sys
    import threading
    import time
    from pathlib import Path

    utils_dir = Path(__file__).resolve().parents[3] / "utils"
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        busy = sock.getsockname()[1]
        sock.listen(1)

        proc = subprocess.Popen(
            [
                sys.executable,
                str(utils_dir / "mock_portal.py"),
                "--portal-port",
                str(busy),
                "--probe-port",
                str(busy + 1),
                "--auto-shift",
                "--drop",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=env,
        )
        # 等到它打印「自动改用」就收工，不再固定睡 4 秒：慢机上 python 冷启动
        # 4 秒内没打印会被 terminate 后断言假红，快的时候又白等。两个 pipe 一直
        # 有人读，失败时把已读到的输出带进断言信息，便于看出卡在哪个阶段。
        chunks: list[str] = []
        found = threading.Event()

        def _pump(stream) -> None:  # noqa: ANN001
            for line in iter(stream.readline, ""):
                chunks.append(line)
                if "自动改用" in line:
                    found.set()

        readers = [
            threading.Thread(target=_pump, args=(proc.stdout,), daemon=True),
            threading.Thread(target=_pump, args=(proc.stderr,), daemon=True),
        ]
        for reader in readers:
            reader.start()
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                if found.wait(0.05):
                    break
                if proc.poll() is not None:
                    break
            seen = "".join(chunks)
            assert found.is_set(), "等 10 秒仍未打印「自动改用」；已读到：" + seen[-500:]
            assert proc.poll() is None, "auto_shift 后应持续运行而不是退出；已读到：" + seen[-500:]
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            for reader in readers:
                reader.join(timeout=5)
    assert "自动改用" in "".join(chunks)


# ---------- review4 G3_monitor：IPv6 监听地址 ----------


def test_ipv6_loopback_free_port_detected_as_free() -> None:
    """审查 monitor-concurrency-4/5：is_port_free 对 IPv6 地址的 bind 试探是准确的；
    但审查 monitor-concurrency-3：serve 的 _QuietServer 只支持 IPv4，resolve_ports
    要明确拒绝 IPv6 监听地址并给出清晰错误，而不是放行后 bind 抛 gaierror。"""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
            port = probe.getsockname()[1]
    except OSError:
        pytest.skip("本机不支持 IPv6 回环")
    assert ports.is_port_free(port, "::1") is True
    with pytest.raises(OSError, match="IPv6"):
        ports.resolve_ports({port: "服务"}, host="::1")
    with pytest.raises(OSError, match="IPv4"):
        ports.resolve_ports({port: "服务"}, host="::")


def test_ipv6_listening_port_detected_as_busy() -> None:
    """审查 monitor-concurrency-4：IPv6 地址上真的被占用时 is_port_free 判占用。"""
    try:
        sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock.bind(("::1", 0))
    except OSError:
        pytest.skip("本机不支持 IPv6 回环")
    sock.listen(1)
    try:
        port = sock.getsockname()[1]
        assert ports.is_port_free(port, "::1") is False
    finally:
        sock.close()


def test_who_holds_queries_matching_address_family(monkeypatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-4：IPv6 监听地址查 TCPv6，不报无关 IPv4 进程 PID。"""
    import subprocess

    calls: list[list[str]] = []

    class _Done:
        def __init__(self, stdout: bytes) -> None:
            self.stdout = stdout

    def fake_run(argv, **kwargs):  # noqa: ANN001, ANN003, ANN202
        calls.append(list(argv))
        if "TCPv6" in argv:
            return _Done(b"  TCP    [::1]:2268    [::]:0    LISTENING    4321\r\n")
        return _Done(b"  TCP    127.0.0.1:2268    0.0.0.0:0    LISTENING    1111\r\n")

    monkeypatch.setattr(socket, "SO_EXCLUSIVEADDRUSE", 4, raising=False)
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert ports._who_holds(2268, "::1") == "PID 4321（多半是上一个没关掉的实例）"  # noqa: SLF001
    assert "TCPv6" in calls[0]
    assert ports._who_holds(2268, "127.0.0.1") == "PID 1111（多半是上一个没关掉的实例）"  # noqa: SLF001
    assert "TCP" in calls[1] and "TCPv6" not in calls[1]


def test_serve_rejects_ipv6_host_with_clear_error(api_port: int, capsys) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-3：serve --host ::1 在预检阶段就给出清晰的
    IPv4-only 错误并退出 1，不再放行后在 bind 阶段抛不透明的 getaddrinfo failed。"""
    from campusnet import server

    with pytest.raises(SystemExit) as exc:
        server.serve(host="::1", port=api_port, autostart=False, blocking=False)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "IPv6" in captured.err and "IPv4" in captured.err
