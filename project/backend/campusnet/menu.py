"""交互式主菜单：桌面上只留一个快捷方式，程序能做的事都在这里。

为什么这么做：把「启动服务 / 打开控制台 / 检测 / 建号 / 自检 / 看日志 / 开关机 /
注册自启 / 配通知 / 装浏览器依赖 / 刷新快捷方式」拆成十几个快捷方式，桌面很乱，
用户还得记住哪个是哪个。合并成一个入口后，需要的只是按一次数字键。
"""

from __future__ import annotations

import sqlite3
import subprocess
from dataclasses import dataclass
from datetime import datetime
from typing import Callable

Ask = Callable[[str], str]
Out = Callable[[str], None]


@dataclass(frozen=True)
class MenuItem:
    label: str
    hint: str = ""
    section: str = ""
    args: tuple[str, ...] = ()
    handler: Callable[[Ask, Out], int] | None = None


def _relaunch_elevated(args: list[str]) -> int:
    """用 UAC 提权重跑自己：注册「无需登录」的任务必须管理员权限。"""
    # 审查 ops-platform-8：PowerShell 探测与 PSModulePath 统一走 bootstart
    # （powershell → pwsh 回退 + 补回自带模块目录），不再各自 which。
    from .bootstart import launch_command_line, powershell_env, powershell_exe
    from .shortcuts import elevate_command_line

    exe = powershell_exe()
    if not exe:
        return 1

    # 必须带 /c：cmd.exe 收到不带开关的参数时只开一个交互式窗口并忽略它们，
    # 用户看到的是一闪而过的空窗口、命令根本没执行（快捷方式那边用的是 /k）。
    # 光提权成功不代表注册成功，所以取子进程退出码再判一次——原来固定返回 0，
    # 注册失败也会被菜单报成「已注册」。
    script = (
        "$ErrorActionPreference = 'Stop'; try { $p = "
        + elevate_command_line("/c " + launch_command_line(args))
        + " -Wait -PassThru; exit $p.ExitCode } catch { exit 1 }"
    )
    try:
        proc = subprocess.run(
            [exe, "-NoProfile", "-Command", script],
            timeout=600,
            env=powershell_env(),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return 1
    return 0 if proc.returncode == 0 else 1


def bootstart_hint() -> str:
    """菜单里「注册开机自启」那一行的副标题。

    「无需登录」只在 Windows 上成立（计划任务），另外两个平台注册的是用户级载体，
    就是登录后语义。文案跟着动作走——写在菜单上的承诺与实际装的东西不一致，
    比不写还糟：用户会照着一个做不到的说法去用。
    """
    from . import bootstart

    if bootstart.platform_name() == "windows":
        return "开机即认证、无需登录（需要管理员）"
    return "登录后自动连接；无需登录要装系统级单元"


def register_bootstart(ask: Ask, out: Out) -> int:
    """注册开机自启；被系统拒绝时主动提出提权重试。"""
    from getpass import getpass

    from . import bootstart
    from .paths import API_PORT

    # 「无需登录」在 Windows 上只能靠计划任务，代价是交一次账户密码；其它平台的
    # 用户级载体没有对应开关，用默认的就行。原来这里不分平台一律走 Windows 那条路
    # （先要密码、再 mode="task"），Linux / macOS 上必然失败在「计划任务模式目前
    # 只支持 Windows」——菜单里这一项在两个平台上从来没能用过。
    mode = "task" if bootstart.platform_name() == "windows" else "auto"
    password = ""
    if mode == "task":
        try:
            # 走 getpass 而不是注入的 ask：菜单是双击桌面图标进来的，屏幕后面可能
            # 还坐着别人。同一个密码在命令行的 bootstart 路径里用的就是 getpass。
            password = getpass(
                "输入当前 Windows 账户密码（不回显，只交给任务计划程序保存；直接回车 = 不存密码，用 S4U 方式）: "
            )
        except (EOFError, KeyboardInterrupt):
            return 2
    # 端口取 paths.API_PORT（认 CAMPUSNET_API_PORT），不能写死 2268：
    # 改了端口的用户会被注册出一份指向 2268 的自启动项，开机后连不上自己。
    result = bootstart.install(port=API_PORT, mode=mode, password=password)
    out(bootstart.activate(result))
    if result.installed:
        # 装上了不等于「有电就连接」：用户级载体是登录后语义，这句得说出来，
        # 否则用户在重启后停在登录界面时会以为已经连上了。
        if result.detail:
            out(f"说明：{result.detail}")
        return 0
    if "管理员权限" in result.detail:
        out("注册这种任务需要管理员权限（系统会拒绝为非管理员账户保存凭据）。")
        answer = ask("现在提权重试吗？会弹出 UAC 窗口 (y/N) ").strip().lower()
        if answer == "y":
            return _relaunch_elevated(["bootstart", "install", "--mode", "task"])
    return 1


def guided_add(ask: Ask, out: Out) -> int:
    """发现门户并引导建号：不想碰命令行的用户走这条路。"""
    from getpass import getpass

    from . import discovery as discovery_mod
    from .storage import Account, Store

    out("正在发现门户（掉线状态下最准，可能需要十几秒）…")
    try:
        report = discovery_mod.discover()
    except Exception as exc:  # noqa: BLE001 - 发现失败不该让菜单崩掉
        out(f"发现问题失败：{type(exc).__name__}: {exc}")
        return 1
    candidates = report.get("candidates") or []
    if not candidates:
        out("没发现可用门户。先在浏览器里打开认证页，再执行这条投稿一份脱敏样本：")
        out("  python utils/run.py portal-report --url <门户地址>")
        return 1
    first = candidates[0]
    candidate = first if isinstance(first, dict) else first.as_dict()
    out(f"最佳候选：{candidate.get('vendor', '未知厂商')} / {candidate.get('url', '')}")
    try:
        name = ask("账号备注名（回车用「我的校园网」）: ").strip() or "我的校园网"
        username = ask("学号 / 账号: ").strip()
    except (EOFError, KeyboardInterrupt):
        # 审查 cli-api-2：非交互场景（stdin 结束 / 被重定向 / 计划任务拉起）下
        # ask 抛 EOFError，按取消返回 2，不把 traceback 甩出调用方。
        out("\n已取消。")
        return 2
    if not username:
        out("没填账号，已取消。")
        return 2
    try:
        password = getpass("密码（不回显，也不会进 shell 历史）: ")
    except (EOFError, KeyboardInterrupt):
        out("\n已取消。")
        return 2
    if not password:
        out("没填密码，已取消。")
        return 2
    fields = discovery_mod.to_account_fields(candidate)
    # 审查 cli-api-7：数据库损坏时 Store() 抛 DatabaseError，以前从菜单
    # handler 直接逃出 run_menu 带着 traceback 退出；这里按一行说明 + 失败码返回。
    try:
        store = Store()
        new_id = store.add_account(
            Account(name=name, username=username, password=password, **fields)
        )
        store.add_event(
            f"菜单添加账号 {name}", level="info", stage="account", account_id=new_id
        )
    except sqlite3.DatabaseError as exc:
        out(f"数据库文件损坏或无法打开：{exc}")
        out("可先跑 doctor 看完整性结论，或用 `python utils/run.py db-restore <备份文件>` 从备份恢复。")
        return 1
    out(f"已添加账号 #{new_id}（登录方式 {fields.get('login_mode', 'http')}）。")
    out("建议接着选「立即检测网络」验证一次。")
    return 0


def configure_notify(ask: Ask, out: Out) -> int:
    """配置失败通知的 webhook，并当场发一条测试。"""
    from .notify import Notifier, is_http_url, send_test
    from .storage import Store

    # 审查 cli-api-7：与 guided_add 同口径，库坏时打印一行说明并返回失败码。
    try:
        store = Store()
        current = Notifier.from_store(store)
    except sqlite3.DatabaseError as exc:
        out(f"数据库文件损坏或无法打开：{exc}")
        out("可先跑 doctor 看完整性结论，或用 `python utils/run.py db-restore <备份文件>` 从备份恢复。")
        return 1
    out(f"当前 Webhook：{current.url or '（未配置）'}")
    url = ask("粘贴 webhook 地址（回车取消）: ").strip()
    if not url:
        return 0
    # 审查 cli-api-1：先把裸 notaurl 截在这里——旧代码先落库坏值、再让 Request()
    # 的 ValueError 从 handler 逃出把整个菜单带崩。非法地址不保存、返回 1。
    if not is_http_url(url):
        out("地址无效：webhook 需要以 http:// 或 https:// 开头的完整地址（未保存）。")
        return 1
    try:
        # 审查 review9 security-core-1：notify_url 内嵌 bearer 凭据，与 API 侧
        # notify_key 同口径封装落库（读取端 Notifier.from_store 会还原）。
        from .crypto import obfuscate

        store.set_setting("notify_url", obfuscate(url))
        out("已保存，正在发测试通知…")
        ok = send_test(Notifier.from_store(store))
    except sqlite3.DatabaseError as exc:
        out(f"数据库文件损坏或无法打开：{exc}")
        return 1
    except (ValueError, OSError) as exc:
        # 审查 cli-api-1：发送路径的意外异常也按一行说明返回 1，不逃出 run_menu。
        out(f"发送测试通知出错：{type(exc).__name__}: {exc}")
        return 1
    out("测试通知已发送。" if ok else "测试通知发送失败（配置已保存，可稍后重试）。")
    return 0 if ok else 1


def install_browser(ask: Ask, out: Out) -> int:
    """按需安装浏览器登录依赖（几百 MB，先问一句）。"""
    from .setup_flow import browser_ready, install_browser_deps

    if browser_ready():
        out("Playwright 已安装，无需重复安装。")
        return 0
    out("浏览器登录依赖会下载 Chromium（约几百 MB），只在验证码 / CAS 门户时需要。")
    if ask("现在安装吗？(y/N) ").strip().lower() != "y":
        return 0
    out("正在安装，可能需要几分钟…")
    ok, message = install_browser_deps()
    out(message)
    return 0 if ok else 1


def _power_handler(action: str, label: str) -> Callable[[Ask, Out], int]:
    """关机 / 重启菜单项：选中就直接执行，所以先问一句。

    `power off` 的 --delay 默认是 0，按错一个数字就是当场关机——而「人不在机器
    旁边」正是这个功能的使用场景，关错了开不回来。同文件里注册自启这种可逆操作
    都要确认，关机更不该例外。
    """

    def handler(ask: Ask, out: Out) -> int:
        from . import cli

        warn = "关机后要靠 WOL / 智能插座才能再开机。" if action == "off" else ""
        try:
            answer = ask(f"确认立即{label}？{warn}(y/N) ")
        except (EOFError, KeyboardInterrupt):
            out("\n已取消，未执行。")
            return 0
        if answer.strip().lower() not in ("y", "yes"):
            out("已取消，未执行。")
            return 0
        return cli.main(["power", action])

    return handler


def network_tune(ask: Ask, out: Out) -> int:
    """菜单里的网速体检：先打印体检结果，再问要不要提速 / 恢复默认。"""
    from . import cli

    code = cli.main(["tune"])
    try:
        choice = ask("输入 1 应用一键提速，2 恢复默认，直接回车跳过: ").strip()
    except (EOFError, KeyboardInterrupt):
        return 0
    if choice == "1":
        return cli.main(["tune", "--fix"])
    if choice == "2":
        return cli.main(["tune", "--restore"])
    return code


ITEMS: tuple[MenuItem, ...] = (
    MenuItem("打开控制台（浏览器）", "看状态、改设置、点按钮", "启动与检测", ("console",)),
    MenuItem("启动服务", "前台运行，Ctrl+C 停止", "启动与检测", ("serve",)),
    MenuItem("立即检测网络", "掉线会自动重连", "启动与检测", ("check",)),
    MenuItem("添加账号", "自动发现门户并引导建号", "账号", handler=guided_add),
    MenuItem("查看多端访问", "手机该访问哪个地址、令牌多少", "账号", ("access",)),
    # 与上一条分开、而不是把 --guide 并进去：向导会拿掉令牌那一行，而令牌正是手机
    # 首次登录要用的。两件事各给一个入口，比一条命令按参数变脸更好懂。
    MenuItem(
        "远程接入向导",
        "Tailscale + 远程桌面 + 添加到主屏幕，三步走",
        "账号",
        ("access", "--guide"),
    ),
    MenuItem("查看自检报告", "含版本更新提示（联网时）", "状态", ("doctor",)),
    MenuItem("查看运行日志", "最近 40 行", "状态", ("logs", "--lines", "40")),
    MenuItem("网络质量检测", "延迟 / 抖动 / 丢包 / DNS 一次采样", "状态", ("quality",)),
    MenuItem("网速体检与提速", "先体检，再选一键提速或恢复默认", "状态", handler=network_tune),
    # 体检排在关机前面：没确认过前置条件就关机，很可能再也开不回来。
    MenuItem("电源体检", "关机 / 唤醒的前置条件逐项检查", "电源与自启", ("power", "prep")),
    MenuItem(
        "远程关机", "关机后要靠 WOL / 插座再开机", "电源与自启",
        handler=_power_handler("off", "关机"),
    ),
    MenuItem("远程重启", "", "电源与自启", handler=_power_handler("reboot", "重启")),
    MenuItem(
        "注册开机自启", bootstart_hint(), "电源与自启",
        handler=register_bootstart,
    ),
    MenuItem("卸载开机自启", "", "电源与自启", ("bootstart", "uninstall")),
    MenuItem("配置失败通知", "填一个 webhook 地址并测试", "设置", handler=configure_notify),
    MenuItem("安装浏览器登录依赖", "只在验证码 / CAS 门户时需要", "设置", handler=install_browser),
    MenuItem("刷新桌面快捷方式", "合并为一个入口并清理旧名字", "设置", ("shortcut",)),
)


def index_of(keyword: str) -> int:
    """按关键词找菜单序号（从 1 开始），找不到返回 0。"""
    for position, item in enumerate(ITEMS, start=1):
        if keyword in item.label:
            return position
    return 0


def service_running(port: int | None = None, timeout: float = 0.5) -> bool:
    """本机服务在不在跑：连一下 /healthz。

    短超时是必须的——本机未监听的端口是丢包而不是立刻拒绝，不给超时菜单会卡在
    那儿，而「双击桌面图标半天没反应」比不报状态更糟。这个端点在免认证名单里，
    不需要令牌。
    """
    import urllib.error
    import urllib.request

    from .paths import API_PORT

    url = f"http://127.0.0.1:{API_PORT if port is None else port}/healthz"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return 200 <= int(getattr(resp, "status", 0)) < 300
    except (OSError, urllib.error.URLError, ValueError):
        return False


def _ago(text: str | None, now: datetime | None = None) -> str:
    """把库里存的时间戳说成「多久前」，与控制台顶栏的口径保持一致。"""
    from .wakeplan import parse_last_run

    when = parse_last_run(text)
    if when is None:
        return ""
    seconds = ((now or datetime.now()) - when).total_seconds()
    if seconds < 60:  # 也兜住时钟回拨出的负数，别显示「-3 分钟前」
        return "刚刚"
    if seconds < 3600:
        return f"{int(seconds // 60)} 分钟前"
    if seconds < 86400:
        return f"{int(seconds // 3600)} 小时前"
    return f"{int(seconds // 86400)} 天前"


def status_line(
    store: object | None = None,
    *,
    running: Callable[[], bool] | None = None,
    now: datetime | None = None,
) -> str:
    """进菜单先报一句现状：账号几个、最近一次检测在什么时候、服务在不在跑。

    双击桌面快捷方式进来的用户，在一列功能之前最想知道的正是这几件事；没有这一行，
    得先选「查看自检报告」才知道自己处在哪。读不到的项直接省略——菜单不能因为
    读库失败或端口探不通就起不来。
    """
    parts: list[str] = []
    try:
        from .storage import Store

        accounts = list((store or Store()).list_accounts())  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001 - 只影响这一行，不该拦住菜单
        accounts = None
    if accounts is not None:
        if not accounts:
            parts.append("还没有账号（选「添加账号」）")
        else:
            enabled = sum(1 for a in accounts if a.enabled)
            parts.append(f"账号 {len(accounts)} 个（启用 {enabled}）")
            newest = max(
                (a.last_checked_at for a in accounts if a.last_checked_at),
                default=None,
            )
            ago = _ago(newest, now)
            if ago:
                parts.append(f"最近检测 {ago}")
    try:
        alive = (running or service_running)()
    except Exception:  # noqa: BLE001
        alive = None
    if alive is not None:
        parts.append("服务运行中" if alive else "服务未启动（选「启动服务」）")
    return " · ".join(parts)


def run_menu(ask: Ask = input, out: Out = print) -> int:
    """主循环：输入数字执行对应动作，0 退出。ask/out 可注入，便于测试。"""
    from . import cli

    out("校园网自连 · 主菜单")
    summary = status_line()
    if summary:
        out(summary)
    section = ""
    while True:
        for position, item in enumerate(ITEMS, start=1):
            if item.section and item.section != section:
                section = item.section
                out(f"\n[{section}]")
            hint = f"    {item.hint}" if item.hint else ""
            out(f"  {position}. {item.label}{hint}")
        out("\n  0. 退出")
        try:
            choice = ask("请输入序号: ").strip()
        except (EOFError, KeyboardInterrupt):
            out("")
            return 0
        if choice in ("0", "", "q", "quit"):
            return 0
        section = ""  # 重新打印时再分节
        # 审查 cli-api-3：isdigit() 对 '²' / '①' 也为真、int() 抛 ValueError；超长
        # 数字串（4300 位以上）还会撞 Python 的 int 转换上限，同样抛 ValueError。
        # 菜单只有几十项，限死为 1-3 位 ASCII 十进制即可。
        valid_choice = (
            choice.isascii()
            and choice.isdigit()
            and len(choice) <= 3
            and 1 <= int(choice) <= len(ITEMS)
        )
        if not valid_choice:
            out("输入无效，请重新选择。")
            continue
        item = ITEMS[int(choice) - 1]
        out("")
        try:
            if item.handler is not None:
                code = item.handler(ask, out)
            else:
                code = cli.main(list(item.args))
        except (EOFError, KeyboardInterrupt):
            # 审查 cli-api-2：handler 里的 ask()/getpass()（configure_notify、
            # install_browser、register_bootstart…）在 EOF / Ctrl+C 时会把
            # EOFError 抛出来；统一接住按取消（退出码 2）处理，菜单不带着栈崩掉。
            out("")
            code = 2
        except sqlite3.DatabaseError as exc:
            # 审查 cli-api-7：数据库损坏（恰是用户会点菜单找原因的故障场景）时
            # handler 里裸的 Store() 会抛 DatabaseError；打印一行说明并继续循环。
            out(f"数据库文件损坏或无法打开：{exc}")
            out("可先跑 doctor 看完整性结论，或用 `python utils/run.py db-restore <备份文件>` 从备份恢复。")
            code = 1
        except SystemExit as exc:
            # 菜单里的动作会 SystemExit：`serve` 发现「已有实例在跑」或端口被占时
            # 就是这么退的。不接住的话整个菜单进程跟着结束——桌面快捷方式双击进来的
            # 窗口会直接关掉，用户连那句错误都来不及看，正是本模块开头说要避免的
            # 那种劝退点。接住之后仍如实报退出码。
            raw = exc.code
            code = raw if isinstance(raw, int) else (0 if raw is None else 1)
        # 2 在本项目里是「用户取消」（guided_add、register_bootstart 取消时返回它），
        # 不当失败报，否则每次按 Ctrl+C 取消都要多挨一句。
        if code and code != 2:
            out(f"（上一步没有成功，退出码 {code}）")
        out("")
        try:
            ask("按回车返回菜单...")
        except (EOFError, KeyboardInterrupt):
            return 0
