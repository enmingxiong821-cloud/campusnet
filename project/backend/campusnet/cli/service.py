"""服务进程：启动控制台服务、打开控制台、查看运行日志、导出 OpenAPI。"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys

from ..paths import stdout_ready


def _port_error(port: int) -> str | None:
    """审查 cli-api-10：越界端口在 ports.is_port_free 里被当成「已被占用」，
    serve 会给出「端口 -1 已被占用，建议 --port 19」这种误导推荐；console 会把
    它原样拼进 URL。入口先按 1–65535 拦住（argparse 的 --port 也走同一约束）。
    """
    if not 1 <= port <= 65535:
        return f"--port 必须在 1–65535 之间：{port}"
    return None


def cmd_serve(args: argparse.Namespace) -> int:
    # 参数校验必须在 setup_logging / 实例锁 / Store 之前：非法端口不该产生任何副作用。
    port_err = _port_error(int(args.port))
    if port_err:
        print(port_err, file=sys.stderr)
        return 2
    from ..logging_setup import setup_logging
    from ..server import serve

    target = setup_logging()
    if target is not None:
        print(f"运行日志：{target}")
    try:
        serve(
            host=args.host,
            port=args.port,
            autostart=not args.no_autostart,
            blocking=True,
            auto_shift=args.auto_shift,
            tls=bool(getattr(args, "tls", False)),
            tls_cert=str(getattr(args, "tls_cert", "") or ""),
            tls_key=str(getattr(args, "tls_key", "") or ""),
        )
    except SystemExit:
        raise
    return 0


def cmd_console(args: argparse.Namespace) -> int:
    """在默认浏览器里打开控制台。"""
    stdout_ready()
    import webbrowser

    port_err = _port_error(int(args.port))
    if port_err:
        print(port_err, file=sys.stderr)
        return 2
    scheme = "https" if getattr(args, "tls", False) else "http"
    # 审查 cli-api-2：--host 可以为 IPv6 字面量（如 ::1，serve 的 LOOPBACK_HOSTS
    # 显式接受它），RFC 3986 要求 URL 中 IPv6 字面量加方括号；以前直接拼成
    # http://::1:2268，浏览器解析不了却还回报「已在浏览器打开」。
    host = str(args.host)
    host_part = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    url = f"{scheme}://{host_part}:{args.port}"
    opened = webbrowser.open(url)
    print(f"已在浏览器打开 {url}" if opened else f"未能自动打开，请手动访问 {url}")
    return 0


def cmd_logs(args: argparse.Namespace) -> int:
    """打印运行日志的位置与最近若干行。"""
    stdout_ready()
    from ..logging_setup import log_path

    target = log_path()
    print(f"日志文件：{target}")
    if not target.exists():
        print("还没有日志文件；跑过 serve 之后才会有。")
        return 0
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        # 审查 cli-api-7：日志文件被锁、无权限、或同名路径其实是个目录时，
        # read_text 抛 PermissionError / IsADirectoryError——给一行错误退 1，
        # 不把 traceback 甩给用户。
        print(f"读不了日志文件 {target}：{exc}", file=sys.stderr)
        return 1
    print("\n".join(lines[-max(1, int(args.lines)) :]))
    return 0


def cmd_db_backup(args: argparse.Namespace) -> int:
    """把数据库完整备份到指定文件（审查 storage-config-11）。

    用 sqlite3 backup API，WAL 里未 checkpoint 的改动也一并带走；POSIX 上备份
    以 0600 落盘。库损坏时 backup 会抛 DatabaseError，这里给一行错误退 1。
    """
    stdout_ready()
    from .. import storage as storage_mod

    try:
        path = storage_mod.backup_database(args.out, source=args.source or None)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"备份失败：{exc}", file=sys.stderr)
        return 1
    print(f"已备份数据库到：{path}")
    return 0


def cmd_db_restore(args: argparse.Namespace) -> int:
    """用备份文件恢复数据库（审查 storage-config-11）。

    先对备份做 quick_check 并拒绝高于当前结构版本的备份，再原子替换并清掉旧库
    遗留的 -wal / -shm / -journal。恢复前请先停止服务进程。
    """
    stdout_ready()
    from .. import storage as storage_mod

    try:
        path = storage_mod.restore_database(args.file, target=args.target or None)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"恢复失败：{exc}", file=sys.stderr)
        return 1
    print(f"已从备份恢复数据库：{path}")
    return 0


def cmd_openapi(args: argparse.Namespace) -> int:
    """打印（或写出）控制台 API 的 OpenAPI 契约。"""
    stdout_ready()
    from pathlib import Path

    from .. import openapi as openapi_mod
    from .. import server as server_mod
    from ..monitor import MonitorManager

    # 审查 cli-api-5：契约只是路由表的视图，不需要数据库。以前先 Store() 再
    # build_handler：数据库损坏/只读时 openapi 直接崩，正常调用也会 mkdir + init_db
    # 产生建库副作用。build_handler 只在闭包里引用 store，传 None 即可（体检/列表
    # 路由仍齐全），不碰磁盘。
    handler = server_mod.build_handler(None, MonitorManager())
    spec = openapi_mod.build(handler.routes.keys())
    text = json.dumps(spec, ensure_ascii=False, indent=2, sort_keys=True)
    if args.out:
        target = Path(args.out)
        # 用户会把文档里的 `--out doc/openapi.json` 原样复制执行；
        # 父目录不存在时不能只抛 FileNotFoundError（仓里其余写盘处都建了父目录）。
        # 审查 cli-api-16：--out 指向目录 / 只读位置时给一行错误 + 退出码 2，
        # 不把 PermissionError / IsADirectoryError 的 traceback 甩给用户。
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"写不了 {target}：{exc}", file=sys.stderr)
            return 2
        print(f"已写出契约：{target}（{len(spec['paths'])} 条路径）")
        return 0
    print(text)
    return 0
