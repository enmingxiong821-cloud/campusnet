"""系统集成：事件查询、开机自启、通知、多端访问、快捷方式、交互菜单。"""

from __future__ import annotations

import argparse
import sys

from ..paths import stdout_ready
from ..storage import Store


def cmd_events(args: argparse.Namespace) -> int:
    stdout_ready()
    # 审查 cli-api-3：--limit 以前原样传给 storage.list_events，被它的
    # max(1, min(limit, 2000)) 静默夹取（--limit 0 / -5 都得 1 条）。越界与非法值
    # 按参数错给一行 stderr 退 2；校验放在 Store() 之前，参数错不产生建库副作用。
    raw_limit = getattr(args, "limit", 50)
    try:
        limit = int(50 if raw_limit is None else raw_limit)
    except (TypeError, ValueError):
        limit = 0
    if not 1 <= limit <= 2000:
        print(f"--limit 必须在 1–2000 之间：{raw_limit}", file=sys.stderr)
        return 2
    store = Store()
    for event in store.list_events(limit=limit):
        print(f"{event['ts']} [{event['level']:<7}] {event['stage']:<12} {event['message']}")
    return 0


def cmd_bootstart(args: argparse.Namespace) -> int:
    """开机自启动的查看 / 安装 / 卸载。

    安装或卸载操作失败返回 1；未安装时卸载为幂等成功，返回 0。
    状态查询只展示当前结果，不触发系统安装或卸载操作。
    """
    stdout_ready()
    from .. import bootstart as bootstart_mod

    if args.bootstart_action == "status":
        result = bootstart_mod.status()
        print(bootstart_mod.activate(result))
        if result.detail:
            print(f"说明: {result.detail}")
        if result.path:
            print(f"启动项位置: {result.path}")
        return 0

    if args.bootstart_action == "verify":
        ok, detail = bootstart_mod.verify()
        print(("已验证生效：" if ok else "未证实生效：") + detail)
        return 0 if ok else 1

    if args.bootstart_action == "install":
        password = ""
        # 审查 cli-api-14：参数校验必须在 getpass 索要 Windows 账户密码之前——
        # 以前端口/主机非法时要等用户输完密码、install() 里 launch_args 才报错。
        try:
            bootstart_mod.launch_args(args.host, args.port)
        except ValueError as exc:
            print(f"启动参数无效：{exc}", file=sys.stderr)
            return 2
        # 先确认平台再要密码：`--mode task` 在非 Windows 上本来就装不了，
        # 在这里先拦一下，别让 Linux 用户对着「Windows 账户密码」输一遍再被告知不支持。
        if args.mode == "task" and bootstart_mod.platform_name() == "windows":
            from getpass import getpass

            try:
                password = getpass(
                    "输入当前 Windows 账户密码（只交给任务计划程序保存；直接回车 = 不保存密码，用 S4U 方式）："
                )
            except (EOFError, KeyboardInterrupt):
                # 审查 P2-31：重定向 stdin、计划任务、无控制台宿主下 getpass 抛
                # EOFError，Ctrl+C 抛 KeyboardInterrupt——以前整条 traceback 直出。
                # 读不到密码不等于「回车 = 不保存密码」，按取消算，退出码 2。
                print("\n已取消：没有读到账户密码，未做任何改动。", file=sys.stderr)
                return 2
        result = bootstart_mod.install(
            host=args.host, port=args.port, mode=args.mode, password=password
        )
        print(bootstart_mod.activate(result))
        if not result.installed:
            return 1
        # activate() 只会说「已开启」。载体是「登录后」还是「无需登录」这个差别就在
        # detail 里，不补打出来，用户在「重启后停在登录界面」的场景里会以为已经生效。
        if result.detail:
            print(f"说明: {result.detail}")
        if args.mode == "task":
            if password:
                print("提示：任务会在开机时运行，不需要任何人登录；密码只由任务计划程序保存。")
            else:
                print("提示：任务会在开机时运行，不需要任何人登录；未保存账户密码（S4U 方式）。")
        return 0

    result = bootstart_mod.uninstall()
    print(bootstart_mod.activate(result))
    return 0 if result.success else 1


def cmd_notify(args: argparse.Namespace) -> int:
    """发一条测试通知，用来确认 webhook 配置真的能通。"""
    stdout_ready()
    from ..notify import CHANNELS, Notifier, build_channel_request, is_http_url, send_test

    notifier = Notifier.from_store(Store())
    if args.url:
        candidate = args.url.strip()
        # 审查 cli-api-1：裸 notaurl 旧代码把 Request() 抛出的 ValueError 直接甩成
        # traceback。参数在入口按 http(s) 完整地址校验，非法按用法错退 2。
        if not is_http_url(candidate):
            print(
                f"--url 必须是 http:// 或 https:// 开头的完整地址：{args.url!r}",
                file=sys.stderr,
            )
            return 2
        notifier.url = candidate
    if not notifier.enabled:
        print(
            "未配置 webhook：请设置 notify_url（Web 控制台设置页），"
            "或用 --url / CAMPUSNET_NOTIFY_URL 临时指定。"
        )
        return 2
    if notifier.channel == "generic":
        if not is_http_url(notifier.url):
            print(
                f"webhook 地址无效（需 http:// 或 https:// 开头的完整地址）：{notifier.url!r}",
                file=sys.stderr,
            )
            return 2
    elif notifier.channel != "toast":
        # 渠道 key 拼不出完整地址（如 gotify 缺 host 或 token）同样是配置错误，
        # 在发请求之前按参数错退 2，而不是报成「测试通知发送失败」。
        channel_target, _, _ = build_channel_request(
            notifier.channel, notifier.key, ""
        )
        if not is_http_url(channel_target):
            print(
                f"通知渠道 {notifier.channel} 的 key 无法拼出有效地址，请检查配置。",
                file=sys.stderr,
            )
            return 2
    ok = send_test(notifier)
    label = (
        notifier.url
        if notifier.channel == "generic"
        else CHANNELS.get(notifier.channel, notifier.channel)
    )
    print(("测试通知已发送：" if ok else "测试通知发送失败：") + label)
    return 0 if ok else 1


def cmd_access(args: argparse.Namespace) -> int:
    """打印手机 / 平板访问控制台需要的信息，或输出远程接入三步向导。"""
    stdout_ready()
    from .. import access as access_mod

    if args.guide:
        for line in access_mod.guide(host=args.host, port=args.port):
            print(line)
        return 0
    for line in access_mod.report(host=args.host, port=args.port):
        print(line)
    return 0


def cmd_shortcut(args: argparse.Namespace) -> int:
    """在桌面生成每种用法的快捷方式。"""
    stdout_ready()
    from .. import shortcuts as shortcuts_mod

    ok, message = shortcuts_mod.create(
        args.dir or None, platform=args.platform or None
    )
    if ok:
        print(message)
        return 0
    print(f"创建快捷方式失败：{message}", file=sys.stderr)
    return 1


def cmd_menu(_: argparse.Namespace) -> int:
    """交互式主菜单：桌面快捷方式指向这里。"""
    if sys.stdin is None or sys.stdout is None:
        # 被 pythonw 之类无控制台宿主拉起时 sys.std* 是 None，input() 会抛
        # RuntimeError。换带控制台的 python.exe 新开窗口重跑；再不行尝试接回
        # CONIN$/CONOUT$，最后才报错。
        from pathlib import Path

        exe = Path(sys.executable)
        console = exe.with_name("python.exe") if exe.name.lower() == "pythonw.exe" else None
        if console is not None and console.exists():
            import subprocess

            from ..bootstart import run_script

            flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0)
            subprocess.Popen([str(console), str(run_script()), "menu"], creationflags=flags)
            return 0
        for name, mode in (("CONIN$", "r"), ("CONOUT$", "w")):
            try:
                stream = open(name, mode, encoding="utf-8", errors="replace")
            except OSError:
                continue
            if mode == "r":
                sys.stdin = stream
            else:
                sys.stdout = stream
        if sys.stdin is None or sys.stdout is None:
            print("当前宿主没有控制台输入，请用 python.exe 运行：python utils/run.py menu", file=sys.stderr)
            return 1
    stdout_ready()
    from ..menu import run_menu

    return run_menu()
