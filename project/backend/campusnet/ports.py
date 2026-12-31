"""端口预检：占用了就换，或至少说清为什么起不来。

新手第一次跑 `mock_portal.py` 时若 2270 已被占用，看到的是一个
永远不返回的命令 —— 既不报错也不提示。新手只能干等，
根本不知道「端口被占」这四个字。

同一个问题也存在于主服务 `--port 2268`。两处都预检。
"""

from __future__ import annotations

import ipaddress
import os
import socket

# 预检时要跳过的保留/保留端口
_RESERVED = {0}


class PortConfigError(OSError):
    """监听地址/端口参数本身不合法，不是「端口被占用」（审查 cli-api-5）。

    与端口冲突不同：换端口或关掉占用者都解决不了这类问题。serve 捕获它时只打印
    错误原因，不再追加「换个端口启动 / 先关掉占用它的程序」的误导提示。
    继承 OSError 以兼容既有调用方与测试的 `pytest.raises(OSError)`。
    """


def _family_for_host(host: str) -> int:
    """按监听地址选地址族：IPv6 字面量（含冒号）用 AF_INET6。

    审查 monitor-concurrency-4：旧实现固定 AF_INET，`::1` / `::` 这类 IPv6
    监听地址 bind 必抛 OSError 被当成「已被占用」。
    审查 monitor-concurrency-3：probe 的地址族判断是准确的，但服务端
    `server._QuietServer`（ThreadingHTTPServer）默认只绑 AF_INET，`serve --host ::1`
    过了预检仍会在 bind 阶段以 gaierror 失败——因此 resolve_ports（serve 的
    预检入口）明确拒绝 IPv6 监听地址并给出清晰错误（见 resolve_ports）。
    """
    return socket.AF_INET6 if ":" in str(host or "") else socket.AF_INET


def is_port_free(port: int, host: str = "127.0.0.1") -> bool:
    """端口当前是否可用（按 host 的地址族做 bind 试探）。

    用 bind 试探而不是 connect —— connect 只能说明「有人在听」，
    区分不出 TIME_WAIT 与真实占用。
    审查 monitor-concurrency-3：这里只回答「该地址族上这个端口能不能 bind」，
    不代表本服务能监听该地址——serve 监听只支持 IPv4，见 resolve_ports。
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


def _validate_listen_host(host: str) -> str:
    """校验监听地址（审查 review8 cli-api-6）：只接受 localhost 与本机可绑定的 IPv4。

    旧实现把 bind 的 gaierror / EADDRNOTAVAIL 在 is_port_free 里统统当成「已被
    占用」，于是 `--host 'not a host'`、拼错的主机名或不属于本机的 IP 都被报成
    「端口已被占用」并建议换端口/关程序。这类参数错误换端口解决不了，直接按
    PortConfigError 说清原因。IPv6 监听地址同样在这里拦（只支持 IPv4）。
    """
    text = str(host or "")
    if _family_for_host(text) == socket.AF_INET6:
        raise PortConfigError(
            f"不支持 IPv6 监听地址 {text}：服务目前只支持 IPv4 监听"
            "（本机用 127.0.0.1，局域网用 0.0.0.0）"
        )
    if not text or text.strip() != text:
        raise PortConfigError(f"监听地址不合法：{host!r}")
    if text.lower() != "localhost":
        try:
            ipaddress.IPv4Address(text)
        except ValueError:
            raise PortConfigError(
                f"不支持的监听地址 {text!r}：只接受 IPv4 地址（如 127.0.0.1 / 0.0.0.0）或 localhost"
            ) from None
    # 临时 bind 一次确认这个地址确实属于本机（非本机 IP 会 EADDRNOTAVAIL）；
    # 这是地址本身不可用，不是「端口被占用」，不能落进 is_port_free 的 False 分支。
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((text, 0))
    except OSError as exc:
        raise PortConfigError(
            f"监听地址 {text} 不是本机可用的 IPv4 地址：{exc}"
        ) from exc
    return text


def resolve_ports(
    requested: dict[int, str],
    host: str = "127.0.0.1",
    auto_shift: bool = False,
    span: int = 20,
) -> dict[int, int]:
    """检查一组端口，返回实际使用的端口号。

    auto_shift 为 True 时自动往后找空闲端口；为 False 时冲突直接抛错。
    抛 OSError 而不是返回 None，调用方一眼能看出是异常路径。

    审查 monitor-concurrency-3：服务端 _QuietServer 是 IPv4 专用（默认 AF_INET），
    `::1` / `::` 这类 IPv6 监听地址在预检能过、bind 阶段却以不透明的
    getaddrinfo failed 退出。resolve_ports 是 serve 的预检入口：遇到 IPv6 监听
    地址直接抛清晰的 OSError（serve 打印 [错误] 后退出 1），明确只支持 IPv4。
    审查 review8 cli-api-6：非法主机名 / 不属于本机的地址同样属 PortConfigError
    （不再是 is_port_free 吞错后的「端口已被占用」）。
    """
    _validate_listen_host(host)
    # 审查 cli-api-10：越界端口在此之前会被 is_port_free 判成「已被占用」，
    # 报出「端口 -1 已被占用，建议 --port 19」这种误导信息；入口先按范围拦住。
    for port in requested:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise PortConfigError(f"端口必须在 1–65535 之间：{port!r}")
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
