"""端口预检：占用了就换，或至少说清为什么起不来。

新手第一次跑 `mock_portal.py` 时若 2270 已被占用，看到的是一个
永远不返回的命令 —— 既不报错也不提示。新手只能干等，
根本不知道「端口被占」这四个字。

同一个问题也存在于主服务 `--port 2268`。两处都预检。
"""

from __future__ import annotations

import os
import socket

# 预检时要跳过的保留/保留端口
_RESERVED = {0}


def _family_for_host(host: str) -> int:
    """按监听地址选地址族：IPv6 字面量（含冒号）用 AF_INET6。

    审查 monitor-concurrency-4：旧实现固定 AF_INET，`::1` / `::` 这类 IPv6
    监听地址 bind 必抛 OSError 被当成「已被占用」，IPv6 监听实际不可用。
    """
    return socket.AF_INET6 if ":" in str(host or "") else socket.AF_INET


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    """端口当前是否可用。

    用 bind 试探而不是 connect —— connect 只能说明「有人在听」，
    区分不出 TIME_WAIT 与真实占用。
    """
    if port in _RESERVED or not (0 < port < 65536):
        return False
    try:
        with socket.socket(_family_for_host(host), socket.SOCK_STREAM) as sock:
            try:
                sock.bind((host, port))
            except OSError:
                return False
    except OSError:
        # 本机没有对应地址族（例如关闭了 IPv6）：按不可用处理，不向上抛。
        return False
    return True


def find_free_port(
    preferred: int,
    host: str = "127.0.0.1",
    span: int = 20,
    taken: set[int] | None = None,
) -> int:
    """从 preferred 起往后找一个空闲端口。

    往后找而不是随机挑：同一台机器上端口号有规律地聚集，
    随机很可能又撞上另一个服务。

    taken 是本轮已经分配出去的端口。两个相邻端口同时被占时，
    各自独立往后找会撞到同一个空位（实测 56388/56389 都落到 56390），
    后绑的那个直接失败。必须把已分配的排除掉。
    """
    reserved = taken or set()
    for offset in range(span):
        candidate = preferred + offset
        if candidate > 65535:
            break
        if candidate in reserved:
            continue
        if is_port_free(candidate, host):
            return candidate
    raise OSError(f"从 {preferred} 开始的 {span} 个端口都被占用")


def describe_conflict(ports: dict[int, str], host: str = "127.0.0.1") -> str:
    """把冲突端口整理成一句人话，直接给用户看。"""
    lines = []
    for port, role in ports.items():
        holder = _who_holds(port, host)
        lines.append(
            f"  端口 {port}（{role}）已被占用"
            + (f"，占用者：{holder}" if holder else "")
        )
    return "\n".join(lines)


def _who_holds(port: int, host: str) -> str:
    """尽量查出是谁占着端口，查不到就说查不到，不编。"""
    try:
        if not hasattr(socket, "SO_EXCLUSIVEADDRUSE"):  # pragma: no cover - 非 Windows
            return ""
        import subprocess

        out = subprocess.run(
            # 审查 monitor-concurrency-4：按监听地址的地址族查 TCP / TCPv6，
            # 否则 IPv6 端口冲突会报出无关 IPv4 进程的 PID。
            ["netstat", "-ano", "-p", "TCPv6" if _family_for_host(host) == socket.AF_INET6 else "TCP"],
            capture_output=True,
            timeout=5,
            check=False,
            creationflags=0x08000000 if os.name == "nt" else 0,
        ).stdout
    except Exception:  # noqa: BLE001 - 诊断失败不能影响主流程
        return ""

    # 刻意不写成 text=True：那用的是本地编码，而 netstat 写的是控制台代码页
    # （中文 Windows 上是 GBK）。Python 处于 UTF-8 模式（PYTHONUTF8=1，本项目的
    # Dockerfile 就设了）时两者对不上，解码在 subprocess 的读线程里失败，stdout
    # 直接变成 None——于是本意是「告诉用户端口被谁占了」的诊断自己抛 AttributeError。
    # 这一行里真正用到的只有 ASCII 部分（TCP / 地址 / LISTENING / PID），
    # 所以宽松解码即可，解不出来的字节替换掉不影响判定。
    text = (out or b"").decode("utf-8", errors="replace")
    for line in text.splitlines():
        if f":{port}" not in line:
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        if parts[1].endswith(f":{port}") and parts[3] == "LISTENING":
            pid = parts[4]
            return f"PID {pid}（多半是上一个没关掉的实例）"
    return ""


def resolve_ports(
    requested: dict[int, str],
    host: str = "127.0.0.1",
    auto_shift: bool = False,
    span: int = 20,
) -> dict[int, int]:
    """检查一组端口，返回实际使用的端口号。

    auto_shift 为 True 时自动往后找空闲端口；为 False 时冲突直接抛错。
    抛 OSError 而不是返回 None，调用方一眼能看出是异常路径。
    """
    resolved: dict[int, int] = {}
    conflicts: dict[int, str] = {}

    for port, role in requested.items():
        if is_port_free(port, host):
            resolved[port] = port
        else:
            conflicts[port] = role

    if not conflicts:
        return resolved

    if not auto_shift:
        raise OSError(describe_conflict(conflicts, host))

    for port, role in conflicts.items():
        found = find_free_port(port, host, span, taken=set(resolved.values()))
        resolved[port] = found
        # flush=True：stdout 被重定向到管道时是块缓冲的，
        # 提示要等攒满 8KB 才吐，用户看不到这条「已换端口」。
        print(f"[提示] 端口 {port}（{role}）被占用，已自动改用 {found}", flush=True)

    return resolved
