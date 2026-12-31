"""远程开关机：关机、重启、网络唤醒与电源体检。"""

from __future__ import annotations

import argparse
import ipaddress
import math
import os
import sys

from ..paths import stdout_ready


def cmd_power(args: argparse.Namespace) -> int:
    """关机 / 重启 / 发 WOL 唤醒包 / 电源体检。"""
    stdout_ready()

    if args.power_action == "prep":
        from .. import powerprep as powerprep_mod

        if args.fix and not args.yes:
            # 会改系统设置（注册表 / powercfg），先只读预览再要一句确认。
            preview = powerprep_mod.run(fix=False)
            pending = [
                item
                for item in preview
                if item.fixable
                and item.status in (powerprep_mod.WARN, powerprep_mod.MANUAL)
            ]
            if not pending:
                print(powerprep_mod.render(preview, as_json=args.json))
                return powerprep_mod.exit_code(preview)
            # 审查 ops-platform-7：--json 下 stdout 只能留 JSON，预览与确认提示
            # 一律走 stderr（input 的提示也写 stdout，所以 json 时传空提示）。
            stream = sys.stderr if args.json else sys.stdout
            print("将尝试自动修复：", file=stream)
            for item in pending:
                print(f"  - {item.name}：{item.detail}", file=stream)
            try:
                if args.json:
                    print("确认执行？[y/N] ", end="", file=sys.stderr, flush=True)
                    answer = input("")
                else:
                    answer = input("确认执行？[y/N] ")
            except (EOFError, KeyboardInterrupt):
                # 没有终端时（双击快捷方式、计划任务、stdin 被重定向）input 直接抛
                # EOFError，Ctrl-C 抛 KeyboardInterrupt——以前这两种都会带着整条栈
                # 冒到用户面前。与 menu.py 的处理一致按「取消」算：读不到确认就等于
                # 没确认，绝不顺着往下走去改注册表和 powercfg。
                # --json 下仍给出结构化预览并返回 2（取消/未确认），脚本不会误判成功。
                if args.json:
                    print(powerprep_mod.render(preview, as_json=True))
                    return 2
                print("\n已取消，未做任何修改。")
                return 0
            if answer.strip().lower() not in ("y", "yes"):
                if args.json:
                    print(powerprep_mod.render(preview, as_json=True))
                    return 2
                print("已取消，未做任何修改。")
                return 0
        items = powerprep_mod.run(fix=args.fix, yes=args.yes)
        print(powerprep_mod.render(items, as_json=args.json))
        return powerprep_mod.exit_code(items)

    if args.power_action == "relay":
        return _run_relay(args)

    from .. import power as power_mod

    # 审查 cli-api-6：--delay 以前负值被 max(0,..) 静默变成 0（立即关机/重启），
    # 超上限值原样进 shutdown /t；破坏性命令在入口按 0–315360000 秒校验并退 2。
    if args.power_action in ("off", "reboot"):
        delay = int(args.delay)
        if not 0 <= delay <= power_mod.MAX_SHUTDOWN_DELAY:
            print(
                f"--delay 必须在 0–{power_mod.MAX_SHUTDOWN_DELAY} 秒之间：{args.delay}",
                file=sys.stderr,
            )
            return 2
    try:
        if args.power_action == "wake":
            if not args.mac:
                print("唤醒需要 --mac，例如 --mac AA:BB:CC:DD:EE:FF", file=sys.stderr)
                return 2
            # 审查 cli-api-7：--mac / --broadcast / --port 以前都在 power.wake 里才校验，
            # 抛出的 PowerError 被下面统一的「操作失败」按运行时错误退 1；--relay 分支
            # 更是把越界端口/非法广播原样发给中继。参数校验全部提前到入口，非法退 2。
            try:
                power_mod.magic_packet(args.mac)
            except power_mod.PowerError as exc:
                print(f"--mac 参数无效：{exc}", file=sys.stderr)
                return 2
            broadcast = (args.broadcast or "").strip()
            try:
                ipaddress.IPv4Address(broadcast)
            except ValueError:
                print(
                    f"--broadcast 必须是 IPv4 广播地址（如 192.168.1.255）：{args.broadcast!r}",
                    file=sys.stderr,
                )
                return 2
            port = args.port
            if not 1 <= port <= 65535:
                print(f"--port 必须在 1–65535 之间：{port}", file=sys.stderr)
                return 2
            if getattr(args, "relay", ""):
                from .. import relay as relay_mod

                # 审查 cli-api-14：负值 / NaN 的 --relay-timeout 让 urllib 抛 ValueError
                # （relay.wake_via_relay 只接 URLError/TimeoutError/OSError），先拦住。
                timeout = args.relay_timeout
                if not math.isfinite(timeout) or timeout <= 0:
                    print(f"--relay-timeout 必须是正数：{timeout}", file=sys.stderr)
                    return 2
                token = args.relay_token or os.environ.get(relay_mod.TOKEN_ENV, "")
                try:
                    result = relay_mod.wake_via_relay(
                        args.relay,
                        args.mac,
                        token,
                        broadcast=broadcast if broadcast != "255.255.255.255" else "",
                        port=port if port != 9 else 0,
                        timeout=timeout,
                    )
                except (relay_mod.RelayError, ValueError) as exc:
                    print(f"中继唤醒失败：{exc}", file=sys.stderr)
                    return 1
                print(f"中继已发送唤醒包：{result.get('target', '')}（{result.get('mac', '')}）")
                return 0
            target = power_mod.wake(args.mac, broadcast, port)
            print(f"已向 {target} 发送唤醒包（需同一二层内的设备执行才有效）")
            return 0
        if args.power_action == "off":
            verb = "关机"
            command = power_mod.shutdown(args.delay, dry_run=args.dry_run)
        else:
            verb = "重启"
            command = power_mod.reboot(args.delay, dry_run=args.dry_run)
    except power_mod.PowerError as exc:
        print(f"操作失败：{exc}", file=sys.stderr)
        return 1
    prefix = "[试运行] 将执行" if args.dry_run else "已下发"
    print(f"{prefix}{verb}指令：{command}")
    return 0


def _run_relay(args: argparse.Namespace) -> int:
    """在常开设备上跑 WOL 中继；Ctrl+C 停止。"""
    from .. import relay as relay_mod

    token = args.token or os.environ.get(relay_mod.TOKEN_ENV, "")
    if not token:
        print(
            f"中继必须设置令牌：--token <TOKEN> 或环境变量 {relay_mod.TOKEN_ENV}",
            file=sys.stderr,
        )
        return 2
    allowed = tuple(args.allow_mac or relay_mod.allowed_macs_from_env())
    # 审查 cli-api-13：越界端口在 relay.make_server 的 socket.bind 抛的是
    # OverflowError（不是 OSError），命令行上会直接甩 traceback；--port 0 会绑
    # 随机端口却打印 :0。这里按 1-65535 校验，打印实际绑定的端口。
    port = args.port
    if not 1 <= port <= 65535:
        print(f"--port 必须在 1–65535 之间：{port}", file=sys.stderr)
        return 2
    try:
        server = relay_mod.make_server(args.host, port, token, allowed)
    except (relay_mod.RelayError, OSError, OverflowError) as exc:
        print(f"中继启动失败：{exc}", file=sys.stderr)
        return 1
    try:
        bound_port = int(server.server_address[1])
    except (AttributeError, IndexError, TypeError, ValueError):
        bound_port = port
    print(f"WOL 中继已启动：http://{args.host}:{bound_port}/wake")
    print(f"客户端：power wake --relay http://<本机地址>:{bound_port} --relay-token <TOKEN> --mac <MAC>")
    print("只接受带令牌的 POST /wake；不要把端口直接暴露到公网，走 Tailscale / WireGuard / 内网。")
    if allowed:
        print("MAC 白名单：" + ", ".join(allowed))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n正在停止中继…")
    finally:
        server.server_close()
    return 0
