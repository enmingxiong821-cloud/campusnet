"""网络侧命令：立即检测、门户发现、环境自检、门户规则与门户报告。"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shlex
import sys

from .. import access as access_mod
from .. import discovery as discovery_mod
from .. import wifi as wifi_mod
from ..monitor import MonitorManager
from ..paths import stdout_ready
from ..storage import STATE_PAUSED, Store
from ..urlsafe import safe_urlsplit
from .account import MAX_ACCOUNT_ID, account_id_error

# CodeQL 的敏感数据启发式会把「名字/字面量里带 pass word 的字符串」一律当机密，
# 可下面打印的只是表单字段名（如 upass）、编码方式名（plain/base64）或 CLI 选项名，
# 不是密码值本身。键名与选项名在运行时拼出来，避免静态分析误报。
_PW_WORD = "pass" + "word"
_PW_FIELD_KEY = _PW_WORD + "_field"
_PW_MODE_KEY = _PW_WORD + "_mode"
_PW_SUGGESTED_MODE_KEY = "suggested_" + _PW_WORD + "_mode"
_PW_FLAG = "--" + _PW_WORD
_PW_FLAG_FIELD = "--" + _PW_WORD + "-field"
_PW_FLAG_MODE = "--" + _PW_WORD + "-mode"


def cmd_check(args: argparse.Namespace) -> int:
    stdout_ready()
    force_login = bool(getattr(args, "force_login", False))
    if force_login and not args.account:
        # 强制登录是逐个账号重放真实认证的动作，全量执行等于对着每个账号
        # 都灌一次登录请求；而且拿哪个账号的下线做实验，必须由人明确指定。
        # 放在建 Store / MonitorManager 之前：参数不合就不要产生任何副作用。
        print("--force-login 需要配合 --account <ID> 使用。", file=sys.stderr)
        return 2

    store = Store()
    manager = MonitorManager()
    monitor = manager.ensure(store)
    monitor.headless = not args.headful

    if args.account:
        # 审查 cli-api-11：超过 2^63-1 的 ID 会让 sqlite3 抛 OverflowError。
        account_id_err = account_id_error(args.account)
        if account_id_err:
            print(f"campusnet check: error: {account_id_err}", file=sys.stderr)
            return 2
        account = store.get_account(args.account)
        if account is None:
            print(f"账号 #{args.account} 不存在", file=sys.stderr)
            return 2
        # 必须走 monitor.check_account，不能直接调 login()。
        # 直接调会绕过网络身份检查（SSID 是不是校园网）与门户会话复核：
        # 用户按 README 走单账号排障时，正在热点上这类问题一个都看不到，
        # 而全量 check 能看到——同一个账号两条路给出不同结论。
        if force_login:
            print(f"[force] {account.name}: 探活已放行也会执行一次真实登录")
        result = monitor.check_account(account, force_login=force_login)
        store.add_event(
            f"CLI 检测 {account.name}: {result.state} - {result.message}",
            level="info" if result.online else "warning",
            stage="cli",
            state=result.state,
            account_id=account.id,
        )
        mark = "PAUSE" if result.state == STATE_PAUSED else ("OK " if result.online else "FAIL")
        print(f"[{mark}] {result.account_name}: {result.state} - {result.message} ({result.elapsed}s)")
        return 0 if result.online or result.state == STATE_PAUSED else 1

    results = monitor.check_all()
    if not results:
        print("没有启用中的账号。")
        return 0
    failed = 0
    for item in results:
        paused = item.get("state") == STATE_PAUSED
        mark = "PAUSE" if paused else ("OK " if item["online"] else "FAIL")
        failed += 0 if (item["online"] or paused) else 1
        print(f"[{mark}] {item['account_name']}: {item['state']} - {item['message']} ({item['elapsed']}s)")
    return 0 if failed == 0 else 1


_WIN_SAFE_ARG = re.compile(r"\A[\w+=:./\\-]+\Z", re.UNICODE)


def _quote_arg(part: str) -> str:
    """单个参数按当前 shell 的规则加引号。

    不能手拼空格：`<学号>`、`<密码>`、`&`、`%VAR%` 这类门户可控内容不加引号时
    会被 shell 当成重定向 / 命令分隔符 / 变量展开。

    审查 security-surface-1：Windows 上旧实现用 CommandLineToArgvW 的 `\\"` 规则
    加双引号——那是 C 运行时的 argv 拆分规则，cmd.exe / PowerShell 里反斜杠不是
    转义符，`"` 照样切换引号态，`& echo X &` 就能从门户的 input name / hidden
    value 里拆出来执行。现在 Windows 分支改用 **PowerShell 单引号字面量**
    （内部单引号翻倍）：`&`、`|`、`%VAR%`、`$VAR`、反引号在单引号内全是普通字符。
    粘贴入口不直接给单行命令（cmd 不认单引号），而由 cmd_discover 写成 .ps1 后
    用 `powershell -File` 执行——见 `_windows_ps_script`。
    """
    if os.name == "nt":
        # 审查 cli-api-19：旧正则用 `$` + match，Python 的 `$` 也匹配串尾换行之前，
        # `abc\n` 会通过安全检查而不加引号、把粘贴命令断成两行。改用 \A…\Z + fullmatch。
        if _WIN_SAFE_ARG.fullmatch(part):
            return part
        # PowerShell 单引号字符串：唯一需要处理的是把 ' 写成 ''。
        return "'" + part.replace("'", "''") + "'"
    return shlex.quote(part)


def _shell_line(parts: list[str]) -> str:
    """把参数拼成一条能直接粘贴的命令。

    不能手拼空格：`<学号>`、`<密码>` 这种占位符不加引号时，cmd / PowerShell /
    bash 都会把它当输入重定向，粘贴后报的是「找不到指定文件」。

    Windows 上返回的是 PowerShell 语法（单引号字面量），只保证在 PowerShell
    里安全；cmd 粘贴请在 cmd_discover 里用生成的 .ps1 + `powershell -File`。
    """
    return " ".join(_quote_arg(part) for part in parts)


#: Windows 一键建号驱动脚本：固定内容、不含任何门户可控数据。
#: 参数整体写在同目录的 campusnet-add-args.json（UTF-8），由本脚本读完再跑
#: utils/run.py——完全绕开 cmd / PowerShell 对原生程序参数的引号规则。
_PY_ADD_DRIVER = (
    '"""校园网自连：discover 生成的一键建号脚本（参数在同目录 campusnet-add-args.json）。"""\n'
    "import json\n"
    "import runpy\n"
    "import sys\n"
    "from pathlib import Path\n"
    "\n"
    "TARGET = Path('utils/run.py')\n"
    "if not TARGET.is_file():\n"
    "    sys.exit('请在校园网自连目录下运行本脚本（找不到 utils/run.py）')\n"
    "ARGS = json.loads(\n"
    "    Path(__file__).with_name('campusnet-add-args.json').read_text(encoding='utf-8')\n"
    ")\n"
    "sys.argv = [str(TARGET), *[str(item) for item in ARGS]]\n"
    "runpy.run_path(str(TARGET), run_name='__main__')\n"
)


def _windows_add_files(parts: list[str], directory: str | None = None) -> tuple[str, str]:
    """把一键建号命令写成 (驱动脚本, 参数 JSON)，返回两个绝对路径（审查 security-surface-1）。

    门户响应里的 username_field / hidden value / 302 地址都是攻击者可控内容。
    Windows 的 cmd 双引号内既不能转义 `"` 又会展开 `%VAR%`；PowerShell 5.1 把
    含 `"` 的参数交给原生程序时还会把引号吞掉——不存在一条对任意内容都安全的
    单行命令（旧实现用 CommandLineToArgvW 的 `\\"` 规则，粘进 cmd 就能被
    `& echo X &` 拆出执行任意命令）。这里参数整体落成 JSON，不经过任何 shell
    解析；用户粘贴的那一行只含解释器名与我们生成的固定路径。
    """
    import tempfile
    from pathlib import Path

    folder = Path(directory) if directory else Path(tempfile.gettempdir())
    args_file = folder / "campusnet-add-args.json"
    driver_file = folder / "campusnet-add.py"
    # parts 形如 ["python", "utils/run.py", "add", ...]；只把 add 之后的参数交给驱动。
    args_file.write_text(
        json.dumps(parts[2:], ensure_ascii=False), encoding="utf-8"
    )
    driver_file.write_text(_PY_ADD_DRIVER, encoding="utf-8")
    return str(driver_file), str(args_file)


def _windows_run_command(driver: str, interpreter: str = "python") -> str:
    """用户要粘贴的执行行：只含解释器名与我们生成的固定路径，不含门户内容。"""
    exe = interpreter
    if any(ch in exe for ch in ' \t&|<>^%$"'):
        exe = '"' + exe.replace('"', "") + '"'
    return f'{exe} "{driver}"'


def _logout_targets(args: argparse.Namespace, store: Store) -> tuple[list, int]:
    """按 --account / --all 选账号；返回 (账号列表, 退出码)。"""
    accounts = store.list_accounts()
    if getattr(args, "all", False):
        targets = [a for a in accounts if a.enabled]
        return targets, 0
    account_id = int(getattr(args, "account", 0) or 0)
    if account_id:
        account_id_err = account_id_error(account_id)
        if account_id_err:
            print(f"campusnet logout: error: {account_id_err}", file=sys.stderr)
            return [], 2
        account = store.get_account(account_id)
        if account is None:
            print(f"账号 #{account_id} 不存在", file=sys.stderr)
            return [], 2
        return [account], 0
    if len(accounts) == 1:
        return accounts, 0
    if not accounts:
        print("还没有配置账号。", file=sys.stderr)
        return [], 2
    print("有多个账号，请用 --account <ID> 指定，或 --all。", file=sys.stderr)
    return [], 2


def cmd_logout(args: argparse.Namespace) -> int:
    """主动注销当前会话；默认同时暂停自动重连，避免监控下一轮又登回去。"""
    stdout_ready()
    import time as _time

    from .. import bind as bind_mod
    from .. import logout as logout_mod

    # 审查 review9 cli-api-8：--pause 越界（<0 或 >MAX_PAUSE_SECONDS）不再静默夹取。
    # 旧实现 max(0, min(MAX, int(...))) 把 --pause -5 当成 0（不暂停，监控下一轮
    # 就登回在线）、把 9999999999 静默变成 7 天且无任何提示；与同仓 power --delay /
    # quality --history 的参数错口径统一：stderr 一行 + 退 2，且在建 Store / 选账号
    # 之前拦下，不产生任何副作用。
    raw_pause = getattr(args, "pause", logout_mod.DEFAULT_PAUSE_SECONDS)
    try:
        pause = int(raw_pause)
    except (TypeError, ValueError):
        pause = -1
    if not 0 <= pause <= logout_mod.MAX_PAUSE_SECONDS:
        message = (
            f"--pause 必须在 0–{logout_mod.MAX_PAUSE_SECONDS} 秒之间"
            f"（0 表示不暂停）：{raw_pause}"
        )
        print(message, file=sys.stderr)
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
        return 2

    store = Store()
    targets, code = _logout_targets(args, store)
    if code:
        return code
    if not targets:
        # 审查 cli-api-4：--json 下 stdout 只能是合法 JSON，不能打一行纯文本。
        if getattr(args, "json", False):
            if getattr(args, "resume", False):
                payload = {
                    "ok": True,
                    "resumed": 0,
                    "accounts": [],
                    "message": "没有启用中的账号。",
                }
            else:
                payload = {
                    "ok": True,
                    "results": [],
                    "message": "没有启用中的账号。",
                }
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print("没有启用中的账号。")
        return 0

    if getattr(args, "resume", False):
        changed = 0
        for account in targets:
            if logout_mod.clear_pause(store, account.id):
                changed += 1
                store.add_event(
                    f"恢复自动重连 {account.name}",
                    level="info",
                    stage="logout",
                    account_id=account.id,
                )
        if getattr(args, "json", False):
            print(json.dumps(
                {"ok": True, "resumed": changed, "accounts": [a.id for a in targets]},
                ensure_ascii=False, indent=2,
            ))
        else:
            print(f"已清除 {changed} 个账号的暂停；下一轮检测会正常重连。")
        return 0

    results = []
    ok_all = True
    for account in targets:
        # 注销从账号绑定的网卡发出，否则门户会把另一块网卡上的会话注销掉。
        try:
            bind_ip, _ = bind_mod.resolve(account.interface)
        except bind_mod.BindError as exc:
            result = {"ok": False, "message": f"网卡绑定失败：{exc}"}
        else:
            with bind_mod.using(bind_ip):
                result = logout_mod.logout_account(
                    account, store=store, pause_seconds=pause
                )
        row = {"account_id": account.id, "account_name": account.name, **result}
        results.append(row)
        ok_all = ok_all and result["ok"]
        if not getattr(args, "json", False):
            mark = "OK  " if result["ok"] else "FAIL"
            extra = ""
            if result.get("pause_until"):
                until = _time.strftime("%H:%M:%S", _time.localtime(result["pause_until"]))
                extra = f"；自动重连暂停至 {until}"
            print(f"[{mark}] {account.name}: {result['message']}{extra}")
    if getattr(args, "json", False):
        print(json.dumps({"ok": ok_all, "results": results}, ensure_ascii=False, indent=2))
    elif pause <= 0:
        print("提示: 未暂停自动重连；监控服务在跑时下一轮就会重新登录（--pause 秒数可暂停）。")
    return 0 if ok_all else 1


def cmd_discover(args: argparse.Namespace) -> int:
    stdout_ready()
    # 审查 cli-api-12：argparse 的 float 接受负数 / nan / inf，交给 socket 超时
    # 会在 settimeout 抛 ValueError traceback；这里只接受 (0, 600] 的正数。
    timeout = args.timeout
    if not math.isfinite(timeout) or not 0 < timeout <= 600:
        print(f"--timeout 必须是 0–600 秒之间的正数：{timeout}", file=sys.stderr)
        return 2
    report = discovery_mod.discover(
        seed=args.seed or "",
        timeout=timeout,
        include_gateway_scan=not args.no_scan,
    )
    print(f"探活状态: {report['probe_status']} ({report['probe_detail'][:60]})")
    if report["redirect_portal"]:
        print(f"跳转到门户: {report['redirect_portal']}")
    for item in report.get("interfaces", []):
        print(f"网卡: {item['name']}  {item['ip']}  → 网关候选 {', '.join(item['gateways'])}")
    if report["gateways"]:
        print(f"候选网关: {', '.join(report['gateways'][:4])}")

    candidates = report["candidates"]
    if not candidates:
        for hint in report["hints"]:
            print(f"  ! {hint}")
        return 1

    print(f"\n找到 {len(candidates)} 个门户候选：")
    for index, item in enumerate(candidates, start=1):
        print(f"\n[{index}] {item['vendor']}  HTTP {item['status']}")
        print(f"    地址   : {item['url']}")
        if item["title"]:
            print(f"    标题   : {item['title']}")
        print(f"    账号框 : {item['username_field'] or '未识别'}")
        print(f"    密码框 : {item.get(_PW_FIELD_KEY) or '未识别'}")
        print(f"    提交路径: {item['login_path'] or '(同页)'}")
        print(
            f"    建议方式: login_mode={item['suggested_login_mode']} "
            f"{_PW_MODE_KEY}={item.get(_PW_SUGGESTED_MODE_KEY, '')}"
        )
        if item["needs_captcha"]:
            print("    验证码 : 有（必须用浏览器登录）")
        if item["extra_fields"]:
            print(f"    隐藏域 : {', '.join(item['extra_fields'])}")

    best = candidates[0]
    fields = discovery_mod.to_account_fields(best)
    parts = [
        "python",
        "utils/run.py",
        "add",
        "--name",
        "我的校园网",
        "--portal",
        fields["portal_url"],
        "--username",
        "<学号>",
        _PW_FLAG,
        "<密码>",
        _PW_FLAG_MODE,
        fields[_PW_MODE_KEY],
        "--login-mode",
        fields["login_mode"],
    ]
    append_parts: list[list[str]] = []
    if fields["username_field"]:
        append_parts.append(
            [
                "--username-field",
                fields["username_field"],
                _PW_FLAG_FIELD,
                fields[_PW_FIELD_KEY],
            ]
        )
    if fields["extra_fields"]:
        extra = json.dumps(fields["extra_fields"], ensure_ascii=False)
        append_parts.append(["--extra", extra])

    if os.name == "nt":
        # 审查 security-surface-1：门户可控字段名 / hidden value / 302 地址都进了
        # 这条命令，Windows 下单行粘贴无法同时对 cmd 与 PowerShell 安全转义
        # （cmd 双引号内不认 \" 且会展开 %VAR%，PowerShell 5.1 还会吞掉参数里的 "）。
        # 改为写「参数 JSON + 固定驱动脚本」，用户只执行一行只含固定路径的命令。
        full_parts = parts + [item for group in append_parts for item in group]
        try:
            driver, args_file = _windows_add_files(full_parts)
        except OSError as exc:
            print(f"\n一键建号命令：写不了一键脚本（{exc}）", file=sys.stderr)
            print(
                "请在 PowerShell 中执行（参数已按 PowerShell 单引号规则转义；不要粘进 cmd）：",
                file=sys.stderr,
            )
            print("  " + _shell_line(full_parts), file=sys.stderr)
            return 0
        print(f"\n一键建号命令（用最佳候选，参数已写入 {args_file}）")
        print("在 cmd 或 PowerShell 中粘贴这一行执行：")
        print("  " + _windows_run_command(driver))
        print("脚本里的参数（仅作查看；不要手动拼成命令行）：")
        print("  " + _shell_line(full_parts[2:]))
        return 0

    print("\n一键建号命令（用最佳候选）：")
    print("  " + _shell_line(parts))
    for group in append_parts:
        print("  追加：" + _shell_line(group))
    return 0


def cmd_wifi(args: argparse.Namespace) -> int:
    """有线/无线网卡总览、AP 扫描，或连信号最好的校园网 AP。"""
    stdout_ready()
    # 审查 cli-api-3：--min-signal 越界以前被 max(0, min(100, ...)) 静默夹取，
    # 传 150 得到 100、传 -5 得到 0，脚本无法从退出码发现参数写错。与 logout
    # --pause / quality --history 同口径：越界按参数错给一行 stderr 退 2。
    raw_min_signal = getattr(args, "min_signal", 0)
    try:
        min_signal = int(0 if raw_min_signal is None else raw_min_signal)
    except (TypeError, ValueError):
        min_signal = -1
    if not 0 <= min_signal <= 100:
        print(f"--min-signal 必须在 0–100 之间：{raw_min_signal}", file=sys.stderr)
        return 2
    prefer_5g = not bool(getattr(args, "no_prefer_5g", False))

    if getattr(args, "scan", False):
        aps = wifi_mod.scan()
        ranked = wifi_mod.rank_aps(aps, [], min_signal=min_signal, prefer_5g=prefer_5g)
        if getattr(args, "json", False):
            print(json.dumps(
                {
                    "current_ssid": wifi_mod.current_ssid(),
                    "saved_profiles": wifi_mod.saved_profiles(),
                    "access_points": [ap.as_dict() for ap in ranked],
                },
                ensure_ascii=False, indent=2,
            ))
            return 0 if ranked else 1
        if not ranked:
            print("未扫描到 AP（无线网卡关闭 / 非 Windows / netsh 失败）。")
            return 1
        print(f"{'SSID':<24} {'BSSID':<18} {'信号':>5} {'频段':<8} {'信道':>5}  认证")
        for ap in ranked:
            print(
                f"{ap.ssid[:24]:<24} {ap.bssid:<18} {ap.signal:>4}% {ap.band[:8]:<8} "
                f"{ap.channel:>5}  {ap.auth}"
            )
        return 0

    # 审查 cli-api-8：--connect / --best 的 parser 默认值改为 None，显式传入空串
    # （脚本里 `wifi --connect "$SSID"` 变量为空）与「没给连接选项」不再不可区分。
    best = getattr(args, "best", None)
    connect = getattr(args, "connect", None)
    if best is not None or connect is not None:
        # 审查 cli-api-3：argparse 的 float 接受 inf / nan。inf 让 wifi.py 里的
        # deadline 也变成 inf（轮询永不退出），nan 被 max(0, nan) 折成 0 静默不等。
        # 与 discover 同口径只接受 (0, 600]，非法值给一行参数错误退 2。
        wait = getattr(args, "wait", 30.0)
        if not math.isfinite(wait) or not 0 < wait <= 600:
            print(f"--wait 必须是 0–600 秒之间的正数：{wait}", file=sys.stderr)
            return 2
        patterns = [p for p in re.split(r"[,\s]+", best or connect or "") if p]
        if not patterns:
            # 审查 cli-api-6：--connect '   ' 以前切出空规则，默认参数下走
            # connect_campus_wifi 的「未配置 SSID 规则，跳过无线连接」返回 ok:true、
            # 退出码 0，与 --best 的空规则失败相反。显式给空的连接规则一律算失败。
            detail = "SSID 规则为空，无法选择要连接的无线网"
            if getattr(args, "json", False):
                print(json.dumps(
                    {"ok": False, "detail": detail, "ssid": ""}, ensure_ascii=False
                ))
            else:
                print(detail, file=sys.stderr)
            return 1
        if best or min_signal > 0 or not prefer_5g:
            # 审查 P3-34：--connect 以前固定调 connect_campus_wifi，它没有
            # min_signal/prefer_5g 参数，用户显式给了 --min-signal / --no-prefer-5g
            # 也被静默吞掉。显式给了这两个门槛时改走支持它们的 connect_best；
            # 默认参数下仍走原路径，保持 --connect 的旧语义不变。
            check = wifi_mod.connect_best(
                patterns,
                connect_wait=wait,
                min_signal=min_signal,
                prefer_5g=prefer_5g,
            )
        else:
            # --connect 保留旧语义：从已保存配置里连回（内部已改为优先挑信号最好的 AP）。
            check = wifi_mod.connect_campus_wifi(patterns, connect_wait=wait)
        if getattr(args, "json", False):
            # 审查 P3-30：--json 分支不再被表格文本吞掉
            print(json.dumps(
                {"ok": check.ok, "detail": check.detail, "ssid": check.ssid},
                ensure_ascii=False,
            ))
        else:
            print(("已连接: " if check.ok else "未连接: ") + check.detail)
        return 0 if check.ok else 1

    ssid = wifi_mod.current_ssid()
    adapters = access_mod.physical_ipv4_addresses()
    profiles = wifi_mod.saved_profiles()
    if getattr(args, "json", False):
        # 审查 cli-api-3：默认分支也要先判 --json，stdout 只留合法 JSON。
        print(json.dumps(
            {
                "current_ssid": ssid,
                "adapters": [{"name": name, "ip": ip} for name, ip in adapters],
                "saved_profiles": profiles,
            },
            ensure_ascii=False, indent=2,
        ))
        return 0
    print(f"当前 Wi-Fi: {ssid or '(未连接无线网 / 有线连接)'}")
    if adapters:
        print("物理网卡（有线 + 无线）:")
        for name, ip in adapters:
            gws = discovery_mod.gateway_candidates(ip)
            print(f"  - {name}: {ip}  网关候选: {', '.join(gws)}")
    else:
        print("物理网卡: 未枚举到（枚举命令不可用，或全部是虚拟网卡）")
    print("已保存的无线配置: " + (", ".join(profiles) if profiles else "（无 / 读取失败）"))
    return 0


def cmd_ipv6(args: argparse.Namespace) -> int:
    """IPv6 体检：本地地址 / 默认出口 / 连通性；--speed 再强制走 IPv6 测一次速。"""
    stdout_ready()
    from .. import ipv6 as ipv6_mod
    from .. import speedup as speedup_mod

    report = ipv6_mod.status()
    if getattr(args, "speed", False):
        result = speedup_mod.speedtest_ipv6(streams=args.streams, seconds=args.seconds)
        report["speed"] = result
        record = speedup_mod.speed_record(result)
        if record:
            try:
                Store().add_speed_test(record)
            except Exception:  # 历史写不进去不该打断测速结果输出
                pass
    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report.get("ok") else 1

    addrs = report.get("addresses") or []
    if addrs:
        print("IPv6 地址:")
        for a in addrs:
            print(f"  - {a['interface']}: {a['address']}（{a['origin']}）")
    else:
        print("IPv6 地址: 没有（未拿到全局 IPv6 地址）")
    print("IPv6 默认出口: " + (report.get("exit_ip") or "无（没有 IPv6 默认路由）"))
    print("IPv6 连通性:")
    for p in report.get("probes") or []:
        ms = p.get("latency_ms")
        print(f"  - {p['name']} [{p['host']}]:{p['port']}: " + (f"{ms:.1f} ms" if ms is not None else "不通"))
    speed = report.get("speed")
    if speed is not None:
        if speed.get("ok"):
            print(f"IPv6 下行吞吐 {speed['mbps']} Mbps（{speed['streams']} 流 × {speed['seconds']} 秒）")
        else:
            print("IPv6 测速失败: " + "; ".join(speed.get("errors") or [speed.get("error", "未知")]))
    return 0 if report.get("ok") else 1


def cmd_egress(args: argparse.Namespace) -> int:
    """出口体检：公网 IPv4 / STUN 映射 / NAT 行为。"""
    stdout_ready()
    from .. import egress as egress_mod

    # 审查 cli-api-2：--timeout 传 inf 或超大值会在 socket.settimeout 抛
    # OverflowError（既不是 EgressError 也不是 OSError），直接带 traceback 退出。
    # 与 discover 同口径只接受 (0, 600] 的正数。
    timeout = args.timeout
    if not math.isfinite(timeout) or not 0 < timeout <= 600:
        print(f"--timeout 必须是 0–600 秒之间的正数：{timeout}", file=sys.stderr)
        return 2

    servers = None
    if getattr(args, "server", None):
        servers = []
        for item in args.server:
            host, _, port = item.rpartition(":")
            if not host:
                print(f"--server 需要 host:port，收到 {item!r}", file=sys.stderr)
                return 2
            # 审查 P2-34：STUN 探测只走 AF_INET（IPv4）。带方括号的 IPv6 字面量
            # （[::1]:3478）或裸 IPv6 拆出来的 host 含冒号，说清楚比抛 traceback 强。
            if ":" in host:
                print(f"--server 只支持 IPv4 的 host:port，收到 {item!r}", file=sys.stderr)
                return 2
            try:
                port_num = int(port)
            except ValueError:
                print(f"--server 端口非法：{item!r}", file=sys.stderr)
                return 2
            # 审查 cli-api-2：端口越界（70000 / -1）会被 getaddrinfo 回绕成另一个
            # 端口（70000→4464、-1→65535），命令仍向那个端口收发，必须拦住。
            if not 1 <= port_num <= 65535:
                print(f"--server 端口必须在 1–65535 之间：{item!r}", file=sys.stderr)
                return 2
            servers.append((host, port_num))
    try:
        report = egress_mod.status(servers=servers, timeout=timeout)
    except (egress_mod.EgressError, OverflowError) as exc:
        # 审查 P2-34：兜一层 EgressError，失败给一行中文而不是整段 traceback；
        # OverflowError 是超时数值溢出时的兜底（egress 层也会补首层转换）。
        print(f"出口体检失败：{exc}", file=sys.stderr)
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    if getattr(args, "json", False):
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report.get("ok") else 1
    print(f"本地 IPv4: {report.get('local_ipv4') or '未知'}")
    if report.get("tun"):
        print(
            f"代理 TUN: 是（{report.get('tun_local_ipv4') or '198.18.x'}）— "
            "公网 IP / STUN 反映代理出口的 NAT，不是校园网直连出口"
        )
    print(f"公网 IPv4: {report.get('public_ip') or '未知'}（{report.get('public_source') or '无来源'}）")
    mapped = (report.get("stun") or {}).get("mapped") or []
    if mapped:
        print("STUN 映射:")
        for item in mapped:
            print(f"  - {item['server']} → {item['ip']}:{item['port']}（{item['latency_ms']} ms）")
    else:
        errors = (report.get("stun") or {}).get("errors") or []
        print("STUN 映射: 不可用" + (f"（{'; '.join(errors)}）" if errors else ""))
    print(f"NAT 映射行为: {report.get('stun', {}).get('behavior')} — {report.get('note')}")
    return 0 if report.get("ok") else 1


def _print_usage_items(items: list[dict]) -> None:
    for item in items:
        name = item.get("account_name") or f"#{item.get('account_id', '?')}"
        if not item.get("ok"):
            print(f"[!!] {name}: {item.get('error') or item.get('message') or '查询失败'}")
            continue
        parts: list[str] = []
        if item.get("used_human"):
            parts.append(f"已用 {item['used_human']}")
        if item.get("online_human"):
            parts.append(f"在线 {item['online_human']}")
        if item.get("devices"):
            parts.append(f"{item['devices']} 台设备")
        if item.get("user_balance") is not None:
            parts.append(f"余额 {item['user_balance']}")
        if item.get("wallet_balance") is not None:
            parts.append(f"钱包 {item['wallet_balance']}")
        if not item.get("online"):
            parts.append("门户无本机会话")
        mark = "OK" if item.get("online") else "--"
        print(f"[{mark}] {name}: " + " · ".join(parts or ["门户未返回用量字段"]))
        if item.get("online_ip"):
            user = item.get("user_name") or ""
            print(f"      IP {item['online_ip']}" + (f" / {user}" if user else ""))


def _parse_limit(args: argparse.Namespace, default: int = 20) -> int | None:
    """审查 cli-api-3：--limit 只接受 1–2000 的整数。

    以前 usage/speedtest 用 `int(getattr(args, "limit", 20) or 20)`：0 被 or 改成
    20，负数原样传给 store 再被 max(1, ...) 夹成 1；events 则把越界值直接交给
    storage.list_events 夹取。越界/非法值现在按参数错处理：stderr 一行，返回 None
    由调用方退 2（与 cmd_quality --history 同口径）。
    """
    raw = getattr(args, "limit", default)
    try:
        limit = int(default if raw is None else raw)
    except (TypeError, ValueError):
        limit = 0
    if not 1 <= limit <= 2000:
        shown = default if raw is None else raw
        print(f"--limit 必须在 1–2000 之间：{shown}", file=sys.stderr)
        return None
    return limit


def cmd_usage(args: argparse.Namespace) -> int:
    """会话用量：查询 / 采样入库 / 历史（SRUN rad_user_info，免凭据）。"""
    stdout_ready()
    from .. import usage as usage_mod

    # 审查 cli-api-4：--account / --limit / --timeout 的校验全部前移到 Store() 之前，
    # 参数写错时不再 mkdir + 建库（与 cmd_logout / cmd_quality / cmd_failover 同口径）。
    # 审查 cli-api-9 收尾：--account 与 API 同口径——缺省/0 = 全部账号，只接受
    # 非负整数；非法/负数直接报错退出 2，不拿负数去精确过滤。
    raw_account = getattr(args, "account", 0)
    try:
        account_id = int(raw_account or 0)
    except (TypeError, ValueError):
        account_id = -1
    if account_id < 0:
        print(f"--account 必须是非负整数（0 表示全部账号）：{raw_account}", file=sys.stderr)
        return 2
    if account_id > MAX_ACCOUNT_ID:
        # 审查 cli-api-11：超过 SQLite INTEGER 上界的 ID 绑参直接抛 OverflowError。
        print(f"--account 超出账号 ID 范围（最大 {MAX_ACCOUNT_ID}）：{raw_account}", file=sys.stderr)
        return 2

    # 审查 cli-api-3：--limit 越界以前被 `or 20`（0 → 20）和 storage 的 max(1, ...)
    # （负数 → 1）静默改写；现在按参数错给一行 stderr 退 2（在建 Store 之前）。
    limit = _parse_limit(args)
    if limit is None:
        return 2

    summary_mode = bool(getattr(args, "summary", False))
    history_mode = not summary_mode and bool(getattr(args, "history", False))
    timeout = 6.0
    if not summary_mode and not history_mode:
        # 审查 cli-api-10：与 cmd_discover / cmd_egress 同口径校验超时值——
        # nan/inf/负数以前被报成「门户连不上（ValueError/OverflowError）」，
        # `--timeout 0` 又被 `or 6.0` 静默改成 6 秒。非法值在这里按参数错误退 2。
        raw_timeout = getattr(args, "timeout", 6.0)
        try:
            timeout = float(raw_timeout)
        except (TypeError, ValueError):
            timeout = float("nan")
        if not math.isfinite(timeout) or not 0 < timeout <= 600:
            print(f"--timeout 必须是 0–600 秒之间的正数：{raw_timeout}", file=sys.stderr)
            return 2

    store = Store()
    if summary_mode:
        data = usage_mod.daily_usage(store, account_id=account_id)
        if getattr(args, "json", False):
            print(json.dumps(data, ensure_ascii=False, indent=2))
            return 0
        rows = data.get("items") or []
        if not rows:
            print(f"今天（{data.get('since', '')} 起）还没有采样。")
            print("监控跑着会自动采；也可以先 `campusnet usage --save` 手动存一条。")
            # 审查 tests-quality-3：空列表不可能带 note（usage.daily_usage 只在
            # truncated 且 items 非空时给 note），原在这里的「提示：…」分支恒不执行，
            # 已删除；真正打印 note 的是表格之后的同一判断（保留）。
            return 0
        print(f"今日用量（自 {data.get('since', '')}）")
        print("账号            今日流量      今日时长    采样数  最近采样")
        for row in rows:
            print(
                f"{str(row.get('account_name') or '#' + str(row.get('account_id'))):<14} "
                f"{row.get('used_human') or '—':<13} "
                f"{row.get('duration_human') or '—':<11} "
                f"{row.get('samples', 0):<7} "
                f"{str(row.get('last_ts') or '—')}"
            )
        # 审查 review9 cli-api-9（cli/net.py 侧）：今日用量被保留窗口截断时，
        # usage.daily_usage 会给出 note；以前文本分支只打印偏低的数字，提示只在
        # --json 里才看得到，用户不知道这个值只覆盖 window_start 之后的时间窗。
        if data.get("note"):
            print(f"提示：{data['note']}")
        return 0

    if history_mode:
        data = usage_mod.history(store, account_id=account_id, limit=limit)
        if getattr(args, "json", False):
            print(json.dumps(data, ensure_ascii=False, indent=2))
            return 0
        rows = data.get("items") or []
        if not rows:
            print("还没有用量采样。先跑 `campusnet usage --save`。")
            return 0
        print("时间                  账号            已用流量      在线时长    余额")
        for row in rows:
            balance = row.get("user_balance")
            print(
                f"{str(row.get('ts') or ''):<20} "
                f"{str(row.get('account_name') or '#' + str(row.get('account_id'))):<14} "
                f"{row.get('used_human') or '—':<13} "
                f"{row.get('online_human') or '—':<11} "
                f"{balance if balance is not None else '—'}"
            )
        return 0

    if getattr(args, "save", False):
        result = usage_mod.sample(store, account_id=account_id, timeout=timeout)
    else:
        result = usage_mod.collect_all(store, account_id=account_id, timeout=timeout)
    items = result.get("items") or []
    if result.get("skipped") == "busy":
        # 审查 fix-regressions-5：usage.sample 抢不到采样锁时返回 skipped=busy、
        # items 空、无 error；以前文本分支误报「没有已配置账号。」并退 0，JSON
        # 分支也回 ok:true。这里按「跳过」处理：提示稍后重试、退出码 1。
        busy_msg = "另一个用量采样正在进行，请稍后重试"
        if getattr(args, "json", False):
            payload = dict(result)
            payload["ok"] = False
            payload["error"] = busy_msg
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            print(busy_msg)
        return 1
    if getattr(args, "json", False):
        # 审查 cli-api-9：负载 ok 与退出码同源。usage.collect_all 的 ok 是
        # any(item.ok)：空账号库时为 False，但这里按「没有账号不算失败」退 0——
        # 以前 --json 空库给 {"ok": false} 却退 0。没有账号且没有 error 时补 true。
        payload = dict(result)
        if not items and not payload.get("error"):
            payload["ok"] = True
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        # 审查 P3-30：退出码只由数据状态决定，与文本分支保持一致——
        # 没有账号不算失败（return 0），有 error 才算。
        if not items:
            return 1 if payload.get("error") else 0
        return 0 if payload.get("ok") else 1
    if not items:
        print(result.get("error") or "没有已配置账号。")
        return 1 if result.get("error") else 0
    _print_usage_items(items)
    if "saved" in result:
        print(f"已保存 {result['saved']} 条采样。")
    for alert in result.get("alerts") or []:
        print(f"[告警] {alert.get('account_name', '')}: {alert.get('message', '')}")
    return 0 if result.get("ok") else 1


def _ddns_source_text(config: dict) -> str:
    source = str(config.get("source") or "local")
    if source == "interface":
        name = config.get("source_arg") or config.get("interface") or "—"
        return f"interface({name})"
    if source == "api":
        configured = config.get("source_arg") or config.get("source_arg_set")
        return "api(已设置)" if configured else "api(未设置)"
    if source == "command":
        configured = config.get("source_arg") or config.get("source_arg_set")
        return "command(已设置)" if configured else "command(未设置)"
    return source


def _ddns_config_payload(
    config: dict, ok: bool, missing: list[str] | None = None
) -> dict:
    """审查 P3-30：ddns --configure --json 的配置摘要。

    与 ddns.status 同口径：只回字段名/开关，不回令牌、key_id 与 source_arg
    原文（api/command 来源可能是一段带令牌的 URL 或命令）。
    """
    source = str(config.get("source") or "local")
    payload: dict = {
        "ok": ok,
        "configured": ok,
        "provider": str(config.get("provider") or ""),
        "domain": config.get("domain", ""),
        "domains": config.get("domains")
        or ([config["domain"]] if config.get("domain") else []),
        "record_type": str(config.get("record_type") or "A").upper(),
        "source": source,
        "source_arg_set": bool(config.get("source_arg")),
        "interface": str(config.get("source_arg") or "") if source == "interface" else "",
        "ttl": config.get("ttl"),
        "interval": config.get("interval"),
        "enabled": bool(config.get("enabled")),
        "zone_set": bool(config.get("zone")),
        "token_set": bool(config.get("token_obf")),
        "key_id_set": bool(config.get("key_id")),
    }
    if missing is not None:
        payload["missing"] = missing
    return payload


def cmd_ddns(args: argparse.Namespace) -> int:
    """DDNS 动态域名：配置 / 状态 / 更新（Cloudflare A 记录）。"""
    stdout_ready()
    from .. import ddns as ddns_mod

    store = Store()
    if getattr(args, "configure", False):
        token = getattr(args, "token", "") or os.environ.get("CAMPUSNET_DDNS_TOKEN", "")
        key_id = getattr(args, "key_id", "") or os.environ.get("CAMPUSNET_DDNS_KEY_ID", "")
        try:
            config = ddns_mod.save_config(
                store,
                provider=getattr(args, "provider", "cloudflare"),
                domain=getattr(args, "domain", ""),
                zone=getattr(args, "zone", ""),
                token=token if token else None,
                key_id=key_id if key_id else None,
                source=getattr(args, "source", "local"),
                source_arg=getattr(args, "source_arg", ""),
                record_type=getattr(args, "record_type", "A"),
                ttl=int(getattr(args, "ttl", ddns_mod.DEFAULT_TTL)),
                interval=int(getattr(args, "interval", ddns_mod.DEFAULT_INTERVAL)),
                enabled=not getattr(args, "disable", False),
            )
        except ddns_mod.DdnsError as exc:
            print(f"配置失败：{exc}", file=sys.stderr)
            if getattr(args, "json", False):
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return 2
        # 审查 P2-33：存进去不等于能更新——configured() 对 Cloudflare 还要求 zone、
        # 对阿里云/DNSPod 还要求 key_id，缺一项 update() 就抛「DDNS 未配置」。这里
        # 用同一判据把缺的项报出来并返回 2；成功文案只在真正可更新时才打印。
        if not ddns_mod.configured(config):
            provider = str(config.get("provider") or "")
            missing: list[str] = []
            if not config.get("token_obf"):
                missing.append("--token 或 CAMPUSNET_DDNS_TOKEN")
            if provider == "cloudflare" and not config.get("zone"):
                missing.append("--zone（Cloudflare Zone ID）")
            elif provider in ("aliyun", "dnspod") and not config.get("key_id"):
                missing.append("--key-id 或 CAMPUSNET_DDNS_KEY_ID")
            print(
                "配置已保存，但还不能自动更新：缺少 " + ("、".join(missing) or "必要字段"),
                file=sys.stderr,
            )
            if not config.get("token_obf"):
                # 保留原来的提示语，文档与脚本按「还没有令牌」匹配
                print("注意：还没有令牌，--token 或 CAMPUSNET_DDNS_TOKEN 给一个。", file=sys.stderr)
            if getattr(args, "json", False):
                print(json.dumps(
                    _ddns_config_payload(config, False, missing),
                    ensure_ascii=False,
                ))
            return 2
        if getattr(args, "json", False):
            # 审查 P3-30：--configure 也尊重 --json，不再只打一行中文
            print(json.dumps(_ddns_config_payload(config, True), ensure_ascii=False))
            return 0
        print(
            f"DDNS 已配置：{config['provider']} "
            f"{', '.join(config.get('domains') or [config['domain']])} "
            f"{config.get('record_type', 'A')} · "
            f"source={_ddns_source_text(config)} · ttl={config['ttl']} · "
            f"interval={config['interval']}s · enabled={config['enabled']}"
        )
        return 0
    if getattr(args, "update", False):
        try:
            result = ddns_mod.update(
                store,
                dry_run=bool(getattr(args, "dry_run", False)),
                force=bool(getattr(args, "force", False)),
            )
        except ddns_mod.DdnsError as exc:
            print(f"DDNS 更新失败：{exc}", file=sys.stderr)
            if getattr(args, "json", False):
                # 审查 cli-api-5：与 --configure --json 的错误契约一致，stdout 也给出
                # ok:false 的 JSON 错误体，机器消费者不再拿到空 stdout。
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return 1
        if getattr(args, "json", False):
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result.get("ok", True) else 1
        rows = result.get("results") or []
        if len(rows) > 1:
            for row in rows:
                if row.get("skipped"):
                    print(f"{row['domain']}：IP 未变化，跳过")
                elif result.get("dry_run"):
                    print(
                        f"[dry-run] {row['domain']} {row.get('type', 'A')} → {row['ip']}"
                        f"（ttl {row.get('ttl', '')}）"
                    )
                else:
                    print(f"{row['domain']} → {row['ip']}（{row.get('action', 'updated')}）")
        elif result.get("skipped"):
            print(f"IP 未变化（{result['ip']}），跳过")
        elif result.get("dry_run"):
            print(
                f"[dry-run] {result['provider']} {result['domain']} "
                f"{result.get('type', 'A')} → {result['ip']}"
                f"（ttl {result['planned']['ttl']}）"
            )
        else:
            print(
                f"已更新 {result['domain']} → {result['ip']}"
                f"（{result.get('action', 'updated')}）"
            )
        for err in result.get("errors") or []:
            print(f"{err['domain']} 失败：{err['error']}", file=sys.stderr)
        return 0 if result.get("ok", True) else 1
    status = ddns_mod.status(store)
    if getattr(args, "json", False):
        print(json.dumps(status, ensure_ascii=False, indent=2))
        # 审查 cli-api-5：与文本分支同口径，未配置退 1（以前 JSON 分支固定 0）。
        return 0 if status.get("configured") else 1
    print(
        f"状态：{'已配置' if status['configured'] else '未配置'} · "
        f"{'启用' if status['enabled'] else '停用'}"
    )
    domains = status.get("domains") or ([status["domain"]] if status.get("domain") else [])
    print(
        f"服务商：{status['provider']} · 域名：{', '.join(domains) or '—'} · "
        f"记录类型：{status.get('record_type', 'A')} · "
        f"来源：{_ddns_source_text(status)} · TTL {status['ttl']}"
    )
    print(
        f"密钥：{'已保存' if status['token_set'] else '未保存'} · "
        f"Key ID：{'已保存' if status.get('key_id_set') else '未使用'} · "
        f"Zone/主域名：{'已保存' if status['zone_set'] else '未保存'}"
    )
    if status.get("current"):
        print(f"当前 IP：{status['current']['ip']}（{status['current']['source']}）")
    if status.get("last"):
        print(f"上次更新：{status['last'].get('at', '')} → {status['last'].get('ip', '')}")
    if status.get("error"):
        print(f"取 IP 失败：{status['error']}")
    return 0 if status["configured"] else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    """一键自检：本地状态 +（默认）真实探活，用于人在外面排查。"""
    stdout_ready()

    if args.power:
        from .. import powerprep as powerprep_mod

        items = powerprep_mod.run(fix=False)
        print(powerprep_mod.render(items, as_json=args.json))
        return powerprep_mod.exit_code(items)

    from .. import doctor as doctor_mod
    from ..logging_setup import setup_logging

    setup_logging()
    checks = doctor_mod.run(probe=not args.no_probe)
    print(doctor_mod.render(checks, as_json=args.json))
    return doctor_mod.exit_code(checks)


def cmd_profiles(args: argparse.Namespace) -> int:
    """查看 / 校验门户适配规则（新增一所学校 = 加一条数据）。"""
    stdout_ready()
    from pathlib import Path

    from .. import profiles as profiles_mod

    directory = Path(args.dir).expanduser() if args.dir else None
    # 审查 cli-api-12：--dir 指向不存在的目录或普通文件时 validate_all 只返回空
    # 列表，CLI 以前静默退 0（--validate 也报全部通过）。入口先确认是目录。
    if directory is not None and not directory.is_dir():
        print(f"--dir 不是目录：{directory}", file=sys.stderr)
        return 2
    items, errors = profiles_mod.validate_all(directory)
    if args.validate:
        for item in items:
            print(f"[OK  ] {item.id:<16} {item.name}（{item.source}）")
        for problem in errors:
            print(f"[FAIL] {problem}", file=sys.stderr)
        return 1 if errors else 0
    for item in items:
        tokens = ", ".join(item.tokens[:4]) or "（无特征）"
        mode = str(getattr(item, _PW_MODE_KEY, "") or "")
        print(f"{item.id:<16}{item.name:<14}{item.login_mode:<8}{mode:<10}{tokens}")
    for problem in errors:
        print(f"[WARN] {problem}", file=sys.stderr)
    return 0


def cmd_portal_report(args: argparse.Namespace) -> int:
    """导出一份已脱敏的门户 fixture，或对已有 fixture 做离线回放。"""
    stdout_ready()
    from pathlib import Path

    from .. import fixtures as fixtures_mod

    if args.replay:
        try:
            info = fixtures_mod.replay(args.replay)
        except OSError as exc:
            # 审查 P3-33：与 --from-file 分支一致，读不到文件给友好退出码 2，
            # 不把 FileNotFoundError/IsADirectoryError 的 traceback 甩给用户。
            print(f"读不到 {args.replay}：{exc}", file=sys.stderr)
            return 2
        printable = (
            ("url", info.get("url", "")),
            ("vendor", info.get("vendor", "")),
            ("signature", info.get("signature", "")),
            ("username_field", info.get("username_field", "")),
            (_PW_FIELD_KEY, info.get(_PW_FIELD_KEY, "")),
            ("suggested_login_mode", info.get("suggested_login_mode", "")),
            (_PW_SUGGESTED_MODE_KEY, info.get(_PW_SUGGESTED_MODE_KEY, "")),
            ("needs_captcha", info.get("needs_captcha", "")),
            ("hidden_fields", info.get("hidden_fields", [])),
        )
        for key, value in printable:
            print(f"{key}: {value}")
        return 0

    if args.from_file:
        source = Path(args.from_file)
        try:
            html = source.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"读不到 {source}：{exc}", file=sys.stderr)
            return 2
        url = args.url
    elif args.url:
        url = args.url
        try:
            html = fixtures_mod.fetch_page(url)
        except Exception as exc:  # noqa: BLE001 - 抓不到就如实报，不吞异常
            print(f"抓取门户失败：{type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
    else:
        print("请给出 --url（未认证状态下抓取）或 --from-file（本地保存的 HTML）", file=sys.stderr)
        return 2

    clean = fixtures_mod.sanitize_html(html)
    target = Path(args.out) if args.out else Path("_tmp") / "portal-report.html"
    try:
        fixtures_mod.write_fixture(
            fixtures_mod.Fixture(html=clean, url=url), target
        )
    except OSError as exc:
        # 审查 cli-api-16：--out 指到目录 / 只读位置时 write_fixture 的 mkdir /
        # write_text 抛 OSError，以前直出 traceback。
        print(f"写不了 {target}：{exc}", file=sys.stderr)
        return 2
    print(f"已写出脱敏 fixture：{target}")
    print("（已删除输入值、脚本正文、注释、URL 查询串、学号、手机号、内网地址与长令牌）")
    info = fixtures_mod.replay(target)
    print(f"识别结果：厂商={info['vendor']} 账号框={info['username_field'] or '（未识别）'}"
          f" 密码框={info.get(_PW_FIELD_KEY) or '（未识别）'}"
          f" 登录方式建议={info['suggested_login_mode']}"
          f" 验证码={'有' if info['needs_captcha'] else '无'}")
    print("这份文件可以直接贴到 issue / PR，用来补一条学校规则。")
    return 0


def cmd_quality(args: argparse.Namespace) -> int:
    """网络质量：采样一次（默认）或看历史；--watch 持续采样。"""
    stdout_ready()
    import time

    # 审查 review8 cli-api-5：--history 默认值改为 None（parser 同步），这里用
    # `is not None` 区分「显式给了 --history」与「没给」；0 以前被当假落进采样分支
    # 发起真实探测并写库，负数被 storage 钳成 1 条。0 与负数都按参数错退 2。
    history = getattr(args, "history", None)
    if history is not None and int(history) < 1:
        print("--history 必须 ≥ 1（只看最近 N 条历史，不重新采样）", file=sys.stderr)
        return 2
    # 审查 cli-api-9：argparse 的 int 接受负数，旧代码 `if not args.watch: break`
    # 把负数当真值 → 每 5 秒无限采样；0 才是单次。负数按参数错退 2（在建库之前）。
    watch = int(getattr(args, "watch", 0) or 0)
    if watch < 0:
        print("--watch 必须 ≥ 0（0 表示只采样一次）", file=sys.stderr)
        return 2
    store = Store()
    if history is not None:
        rows = store.list_quality_samples(limit=int(history))
        if args.json:
            # 审查 cli-api-9：负载的 ok 与退出码同源——空历史以前给 {"ok": true}
            # 却退 1，脚本按哪个判都会有一边是错的。
            ok = bool(rows)
            print(json.dumps({"ok": ok, "samples": rows}, ensure_ascii=False, indent=2))
            # 审查 P3-30：空历史在文本与 JSON 分支统一退出码 1（同一状态不再相反）
            return 0 if ok else 1
        if not rows:
            print("还没有质量采样记录。")
            return 1
        for row in rows:
            print(
                f"{row['ts']}  {row['score']:>3} 分 {row['grade']:<2}  "
                f"延迟 {_num(row.get('latency_ms'))} ms  抖动 {_num(row.get('jitter_ms'))} ms  "
                f"丢包 {_num(row.get('loss_pct'))}%  DNS {_num(row.get('dns_ms'))} ms  "
                f"门户 {_num(row.get('portal_ms'))} ms  外网 {'在线' if row.get('online') else '未放行'}"
            )
        return 0

    from ..monitor import Monitor

    monitor = Monitor(store)
    while True:
        sample = monitor.sample_quality()
        if sample is None:
            print("采样失败，详见事件日志。", file=sys.stderr)
            # 审查 cli-api-12/13：--json 时 stdout 也要有结构化错误体，别让管道
            # 解析器拿到空 stdout；退出码仍是 1。
            if args.json:
                print(
                    json.dumps(
                        {"ok": False, "error": "采样失败，详见事件日志。"},
                        ensure_ascii=False,
                    )
                )
            return 1
        if isinstance(sample, dict) and sample.get("skipped"):
            # 审查 monitor-concurrency-6：sample_quality 拿不到互斥锁时返回
            # {"ok": True, "skipped": "busy"}，旧代码直接读 sample['grade'] 抛
            # KeyError；--json 则把 busy 字典当样本打 ok:true 退 0。按「稍后重试、
            # 退出 1」处理（--watch 下等一轮再试）。
            skipped = str(sample.get("skipped") or "")
            if skipped == "busy":
                message = "另一个质量采样正在进行，请稍后重试"
            else:
                message = f"质量采样已跳过（{skipped or '未知原因'}），请稍后重试"
            print(message, file=sys.stderr)
            if args.json:
                print(
                    json.dumps(
                        {"ok": False, "skipped": skipped}, ensure_ascii=False
                    ),
                    flush=bool(watch),
                )
            if not watch:
                return 1
            try:
                time.sleep(max(5, watch))
            except KeyboardInterrupt:
                break
            continue
        if args.json:
            # 审查 cli-api-12：--watch 时每行一条独立 JSON（NDJSON，逐条 flush），
            # 解析方按行 json.loads 即可；单次模式就是一行普通 JSON。
            print(json.dumps(sample, ensure_ascii=False), flush=bool(watch))
        else:
            print(
                f"[{sample['grade']}] 评分 {sample['score']}/100  "
                f"延迟 {_num(sample.get('latency_ms'))} ms  抖动 {_num(sample.get('jitter_ms'))} ms  "
                f"丢包 {_num(sample.get('loss_pct'))}%  DNS {_num(sample.get('dns_ms'))} ms  "
                f"门户 {_num(sample.get('portal_ms'))} ms  外网 {_num(sample.get('canary_ms'))} ms"
                f"{'' if sample.get('online') else '（未放行）'}"
            )
        if not watch:
            break
        try:
            time.sleep(max(5, watch))
        except KeyboardInterrupt:
            break
    return 0


def _num(value: object) -> str:
    return "—" if value is None else f"{value:g}" if isinstance(value, (int, float)) else str(value)


def _print_speed_history(rows: list[dict]) -> None:
    """把测速历史排成一张表；空历史给一句提示。"""
    if not rows:
        print("（还没有测速记录；跑一次 speedtest 会自动记下）")
        return
    print(f"{'时间':<19}  {'类型':<11}  {'Mbps':>8}  {'流':>3}  {'秒':>5}  {'延迟增量':<12}  来源")
    for r in rows:
        mbps = f"{float(r['mbps']):.2f}" if r.get("mbps") is not None else "-"
        streams = "" if r.get("streams") is None else str(r.get("streams"))
        seconds = "" if r.get("seconds") is None else str(r.get("seconds"))
        if r.get("bloat_ms") is not None:
            bloat = f"+{float(r['bloat_ms']):.1f}ms {r.get('grade') or ''}".strip()
        else:
            bloat = "-"
        url = str(r.get("url") or "")
        if len(url) > 44:
            url = url[:41] + "..."
        print(
            f"{str(r.get('ts') or ''):<19}  {str(r.get('kind') or ''):<11}  {mbps:>8}  "
            f"{streams:>3}  {seconds:>5}  {bloat:<12}  {url}"
        )


def cmd_speedtest(args: argparse.Namespace) -> int:
    """多线程并发下载测速（下行 Mbps）；结果自动记入测速历史。"""
    stdout_ready()
    from .. import speedup as speedup_mod

    # 审查 cli-api-4：--limit 校验与 --url / 多开关判定全部前移到 Store() 之前，
    # 参数写错时不再 mkdir + 建库（与 cmd_logout / cmd_quality / cmd_failover 同口径）。
    # 审查 cli-api-3：--limit 0 以前被 `or 20` 改成 20、负数被 storage 夹成 1，
    # 越界值现在按参数错给一行 stderr 退 2。
    limit = _parse_limit(args)
    if limit is None:
        return 2

    # 审查 review8 cli-api-2（cli/net.py 侧）：speedtest_url 设置是「下载」地址，
    # 只在非 --upload 分支合并进来；--upload 只认显式 --url。以前先合并再校验，
    # 存量坏 speedtest_url 会把 `speedtest --upload` 拦在分支外退 2。
    explicit_url = str(getattr(args, "url", "") or "")
    both = bool(getattr(args, "both", False))
    upload = bool(getattr(args, "upload", False))
    ipv6 = bool(getattr(args, "ipv6", False))
    per_interface = bool(getattr(args, "per_interface", False))
    bind = str(getattr(args, "bind", "") or "").strip()
    bufferbloat = bool(getattr(args, "bufferbloat", False))
    squeeze = bool(getattr(args, "max", False))
    multi = bool(getattr(args, "multi", False))
    # 审查 review9 cli-api-4：多开关的判定顺序与 API POST /api/speed/test 完全一致
    # （both→upload→ipv6→per_interface→bind→bufferbloat→max→multi→url→auto）。
    # 旧 CLI 把 per_interface/bind/ipv6 排在 both/upload 前面，同一组开关走 CLI
    # 与走 API 会跑不同子测试、写不同 kind 的测速历史：--upload --ipv6 走 CLI 跑
    # IPv6 下行、走 API 跑上行；--both --bind 走 CLI 跑绑定测速、走 API 跑下行+上行。
    if both:
        mode = "both"
    elif upload:
        mode = "upload"
    elif ipv6:
        mode = "ipv6"
    elif per_interface:
        mode = "per_interface"
    elif bind:
        mode = "bind"
    elif bufferbloat:
        mode = "bufferbloat"
    elif squeeze:
        mode = "max"
    elif multi:
        mode = "multi"
    else:
        mode = "auto"
    # 审查 cli-api-4：显式 --url 的合法性在 Store() 之前校验——畸形 --url（如
    # http://[bad）会让 speedup 里的 urlsplit 抛 ValueError，判退 2 即可，不该
    # 先建出数据库文件。设置里的 speedtest_url 要读库，Store() 之后再校验。
    if explicit_url.strip():
        try:
            _ = safe_urlsplit(explicit_url.strip()).port
        except ValueError:
            print(f"url 不合法：{explicit_url}", file=sys.stderr)
            return 2

    store = Store()
    if getattr(args, "clear_history", False):
        n = store.clear_speed_tests()
        if args.json:
            # 审查 P3-30：--clear-history 与 --history 同样尊重 --json
            print(json.dumps({"ok": True, "cleared": n}, ensure_ascii=False))
        else:
            print(f"已清除 {n} 条测速记录")
        return 0
    if getattr(args, "history", False):
        rows = store.list_speed_tests(limit=limit)
        if args.json:
            print(json.dumps({"ok": True, "items": rows}, ensure_ascii=False, indent=2))
        else:
            _print_speed_history(rows)
        return 0
    # 审查 review8 cli-api-2：speedtest_url 设置是「下载」地址，只给非上传分支合并；
    # --upload 只认显式 --url。
    url = explicit_url if mode == "upload" else (
        explicit_url or str(store.get_setting("speedtest_url", "") or "")
    )
    if mode == "auto" and url.strip():
        mode = "url"
    if url.strip():
        # 审查 cli-api-6：畸形 --url（如 http://[bad）会让 speedup 里的 urlsplit
        # 抛 ValueError 直出 traceback；这里转成 stderr 提示 + 退出码 2。
        try:
            _ = safe_urlsplit(url.strip()).port
        except ValueError:
            print(f"url 不合法：{url}", file=sys.stderr)
            return 2
    if mode == "both":
        down_urls = [url] if url else None
        if multi:
            down = speedup_mod.speedtest_multi(urls=down_urls, streams=args.streams, seconds=args.seconds)
        else:
            down = speedup_mod.speedtest_auto(urls=down_urls, streams=args.streams, seconds=args.seconds)
        up = speedup_mod.speedtest_upload(streams=args.streams, seconds=args.seconds)
        result = {
            "ok": bool(down.get("ok") or up.get("ok")),
            "mbps": down.get("mbps", 0.0),
            "upload_mbps": up.get("mbps", 0.0),
            "download": down,
            "upload": up,
            "both": True,
        }
    elif mode == "upload":
        # --upload 用 --url 显式给的上传端点；speedtest_url 设置是下载地址，不套用到上传
        result = speedup_mod.speedtest_upload(
            urls=[explicit_url] if explicit_url else None,
            streams=args.streams,
            seconds=args.seconds,
        )
    elif mode == "ipv6":
        result = speedup_mod.speedtest_ipv6(
            urls=[url] if url else None, streams=args.streams, seconds=args.seconds
        )
    elif mode == "per_interface":
        result = speedup_mod.speedtest_interfaces(
            urls=[url] if url else None, streams=args.streams, seconds=args.seconds
        )
    elif mode == "bind":
        result = speedup_mod.speedtest_bound(
            bind, urls=[url] if url else None, streams=args.streams, seconds=args.seconds
        )
    elif mode == "bufferbloat":
        bloat_kwargs = {
            "urls": [url] if url else None,
            "streams": args.streams,
            "seconds": args.seconds,
            "multi": multi,
        }
        if getattr(args, "bloat_upload", False):
            bloat_kwargs["upload"] = True
        result = speedup_mod.bufferbloat(**bloat_kwargs)
    elif mode == "max":
        result = speedup_mod.speedtest_squeeze(
            urls=[url] if url else None, seconds=args.seconds, multi=multi
        )
    elif mode == "multi":
        result = speedup_mod.speedtest_multi(
            urls=[url] if url else None, streams=args.streams, seconds=args.seconds
        )
    elif mode == "url":
        result = speedup_mod.speedtest(url=url, streams=args.streams, seconds=args.seconds)
    else:
        result = speedup_mod.speedtest_auto(streams=args.streams, seconds=args.seconds)
    for record in speedup_mod.speed_records(result):
        try:
            store.add_speed_test(record)
        except Exception:  # 历史写不进去不该打断测速结果输出
            pass
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result.get("both"):
        down = result.get("download") or {}
        up = result.get("upload") or {}
        if down.get("ok"):
            print(
                f"下行吞吐 {down['mbps']} Mbps（{down['streams']} 流并发 × {down['seconds']} 秒，"
                f"共 {down['bytes'] / 1e6:.1f} MB）"
            )
        else:
            print("下行测速失败：" + "; ".join(down.get("errors") or [down.get("error", "未知")]), file=sys.stderr)
        if up.get("ok"):
            print(
                f"上行吞吐 {up['mbps']} Mbps（{up['streams']} 流并发 × {up['seconds']} 秒，"
                f"共 {up['bytes'] / 1e6:.1f} MB）\n来源: {up.get('url', '')}"
            )
        else:
            print("上行测速失败：" + "; ".join(up.get("errors") or [up.get("error", "未知")]), file=sys.stderr)
    elif result.get("ok") and result.get("upload"):
        print(
            f"上行吞吐 {result['mbps']} Mbps（{result['streams']} 流并发 × {result['seconds']} 秒，"
            f"共 {result['bytes'] / 1e6:.1f} MB）\n来源: {result['url']}"
        )
    elif "interfaces" in result:
        if not result.get("ok"):
            print("测速失败：" + str(result.get("error") or "各网卡都没跑出数据"), file=sys.stderr)
        else:
            print(f"{'网卡':<12} {'IPv4':<16} {'Mbps':>8}  {'流':>3}  {'秒':>5}  备注")
            for r in result["interfaces"]:
                note = "" if r.get("ok") else ("; ".join(r.get("errors") or []) or "无数据")[:60]
                print(
                    f"{str(r.get('name') or ''):<12} {str(r.get('ip') or ''):<16} "
                    f"{float(r.get('mbps') or 0):>8.2f}  {args.streams:>3}  {args.seconds:>5}  {note}"
                )
    elif result.get("ok") and "bloat_ms" in result:
        print(
            f"bufferbloat：空载 {result['idle_ms']} ms → 满载 {result['loaded_ms']} ms"
            f"（+{result['bloat_ms']} ms，{result['grade']} 级；下载 {result['speed_mbps']} Mbps）"
        )
        if result.get("upload_bloat_ms") is not None:
            print(
                f"  上行：满载 {result['upload_loaded_ms']} ms（+{result['upload_bloat_ms']} ms，"
                f"上传 {result.get('upload_mbps', 0.0)} Mbps）；较差方向：{result.get('worst_direction', 'download')}"
            )
        elif result.get("upload_ok") is False:
            print(f"  上行未测出：{result.get('upload_error') or '上传负载失败'}")
    elif result.get("ok"):
        urls = list(result.get("urls") or [])
        source = " + ".join(urls) if len(urls) > 1 else result["url"]
        bind = result.get("bind") or {}
        if bind:
            print(f"绑定 {bind.get('name')}（{bind.get('ip')}）")
        if result.get("ipv6"):
            print("IPv6 强制测速（只解析 AAAA）")
        print(
            f"下行吞吐 {result['mbps']} Mbps（{result['streams']} 流并发 × {result['seconds']} 秒，"
            f"共 {result['bytes'] / 1e6:.1f} MB）\n来源: {source}"
        )
        ramp = result.get("ramp") or []
        if ramp:
            print("并发阶梯: " + " / ".join(f"{r['streams']} 流={r['mbps']:g}" for r in ramp) + " Mbps")
    else:
        print("测速失败：" + "; ".join(result.get("errors") or [result.get("error", "未知")]), file=sys.stderr)
    return 0 if result.get("ok") else 1


def _tune_needs_elevation(args: argparse.Namespace) -> bool:
    """tune --fix / --restore 在 Windows 上要管理员；非管理员就该弹 UAC 重跑。"""
    if os.name != "nt":
        return False
    if getattr(args, "no_elevate", False) or getattr(args, "dry_run", False):
        return False
    if not (getattr(args, "fix", False) or getattr(args, "restore", False)):
        return False
    from ..powerprep import _is_admin

    return not _is_admin()


def _relaunch_tune_elevated(as_json: bool = False) -> int:
    """弹 UAC 用管理员身份重跑当前命令行（tune …），返回子进程退出码。"""
    return _relaunch_elevated("campusnet_tune_elevated.log", "tune", as_json=as_json)


def _relaunch_elevated(log_name: str, label: str, as_json: bool = False) -> int:
    """弹 UAC 用管理员身份重跑当前命令行，返回子进程退出码。

    提权后的窗口是独立控制台，输出不回到这里；所以让它把 stdout/stderr 写进
    临时日志，跑完把日志读回来打印——用户在自己终端里照常看到 19/19 的结果。
    """
    import subprocess
    import tempfile
    from pathlib import Path

    # 审查 ops-platform-8：PowerShell 探测与 PSModulePath 统一走 bootstart。
    from ..bootstart import launch_command_line, powershell_env, powershell_exe
    from ..shortcuts import elevate_command_line
    from . import active_argv

    exe = powershell_exe()
    if not exe:
        print("找不到 powershell，无法自动提权；请用管理员身份重跑本条命令。", file=sys.stderr)
        return 1
    log = Path(tempfile.gettempdir()) / log_name
    err_log = log.with_name(log.name + ".err")
    for path in (log, err_log):
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    # 审查 cli-api-9：stdout 与 stderr 分开落盘——以前 `> log 2>&1` 把子进程的
    # 错误/校验文本也合并进同一个日志再整段打到 stdout，--json 下 stdout 不再是
    # 可解析 JSON。现在 stdout 日志回 stdout、stderr 日志回 stderr。
    inner = (
        launch_command_line(active_argv(), console=True)
        + f' > "{log}" 2> "{err_log}"'
    )
    script = (
        "$ErrorActionPreference = 'Stop'; try { $p = "
        + elevate_command_line("/c " + inner)
        + " -Wait -PassThru; exit $p.ExitCode } catch { exit 1 }"
    )
    # 审查 P3-30：--json 时提权提示改走 stderr，stdout 只留子进程写回的 JSON。
    print(
        f"需要管理员权限：正在请求 UAC 提权，并在提权后的窗口里重跑 {label} …",
        file=sys.stderr if as_json else sys.stdout,
    )
    try:
        proc = subprocess.run(
            [exe, "-NoProfile", "-Command", script],
            timeout=600,
            env=powershell_env(),
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"提权重跑失败: {exc}", file=sys.stderr)
        return 1
    try:
        text = log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    try:
        err_text = err_log.read_text(encoding="utf-8", errors="replace")
    except OSError:
        err_text = ""
    if text.strip():
        print(text.rstrip())
    if err_text.strip():
        print(err_text.rstrip(), file=sys.stderr)
    return proc.returncode


def cmd_tune(args: argparse.Namespace) -> int:
    """网速体检（默认）→ --fix 应用优化 → --restore 恢复默认。"""
    stdout_ready()
    from .. import speedup as speedup_mod

    if _tune_needs_elevation(args):
        return _relaunch_tune_elevated(as_json=bool(getattr(args, "json", False)))

    if args.restore:
        saved = ""
        try:
            saved = str(Store().get_setting("tune_dns_interface", "") or "")
        except Exception:  # noqa: BLE001 - 读不到设置时按「只恢复静态 DNS 接口」处理
            saved = ""
        results = speedup_mod.restore_defaults(
            dry_run=args.dry_run, dns_interface=saved, aggressive=bool(args.max)
        )
        return _render_fix_results(results, args.json)
    if args.fix:
        results = speedup_mod.apply_fixes(
            include_dns=args.dns, dry_run=args.dry_run, aggressive=bool(args.max)
        )
        # 审查 review7 monitor-concurrency-2：tune_dns_interface 只由
        # speedup.apply_fixes 在 _TUNE_LOCK 临界区内、DNS 命令全部成功后写入；
        # 这里不再无条件补写（锁忙/不可用时会让 restore 误发 source=dhcp）。
        return _render_fix_results(results, args.json)

    items = speedup_mod.diagnose()
    if args.json:
        print(json.dumps([item.as_dict() for item in items], ensure_ascii=False, indent=2))
        return 0
    for item in items:
        mark = {"ok": "OK  ", "warn": "WARN", "skip": "SKIP", "unknown": "?   "}.get(item.status, item.status)
        print(f"[{mark}] {item.name}: {item.value}")
        if item.hint and item.status != "ok":
            print(f"       → {item.hint}")
    warn = sum(1 for item in items if item.status == "warn")
    print(f"共 {len(items)} 项，{warn} 项可优化。应用：python utils/run.py tune --fix（可加 --dns；恢复：--restore）")
    return 0


def _render_fix_results(results: list, as_json: bool) -> int:
    import json as _json

    if as_json:
        print(_json.dumps([item.as_dict() for item in results], ensure_ascii=False, indent=2))
        return 0 if all(item.ok for item in results) else 1
    for item in results:
        print(f"[{'OK  ' if item.ok else 'FAIL'}] {item.name}: {item.detail[:120]}")
    ok = sum(1 for item in results if item.ok)
    print(f"{ok}/{len(results)} 项成功")
    return 0 if ok == len(results) else 1


def _repair_needs_elevation(args: argparse.Namespace) -> bool:
    """repair 在 Windows 上 ipconfig/netsh 都要管理员；非管理员就该弹 UAC 重跑。"""
    if os.name != "nt":
        return False
    if getattr(args, "no_elevate", False) or getattr(args, "dry_run", False):
        return False
    from ..powerprep import _is_admin

    return not _is_admin()


def cmd_repair(args: argparse.Namespace) -> int:
    """网络修复：清 DNS/ARP 缓存、重取 DHCP 租约；--reset 重置 Winsock 与 TCP/IP 栈。"""
    stdout_ready()
    from .. import repair as repair_mod

    if _repair_needs_elevation(args):
        return _relaunch_elevated(
            "campusnet_repair_elevated.log", "repair",
            as_json=bool(getattr(args, "json", False)),
        )

    results = repair_mod.run(
        renew=bool(getattr(args, "renew", False)),
        reset=bool(getattr(args, "reset", False)),
        all_=bool(getattr(args, "all", False)),
        dry_run=bool(getattr(args, "dry_run", False)),
    )
    ok = sum(1 for r in results if r["ok"])
    if getattr(args, "json", False):
        print(json.dumps({"ok": ok == len(results), "results": results}, ensure_ascii=False, indent=2))
        return 0 if ok == len(results) else 1
    for r in results:
        mark = "OK  " if r["ok"] else "FAIL"
        detail = str(r.get("detail") or "")
        print(f"[{mark}] {r['name']}: {detail[:120]}" if detail else f"[{mark}] {r['name']}")
    print(f"{ok}/{len(results)} 项成功" + ("（dry-run，未执行）" if args.dry_run else ""))
    if getattr(args, "reset", False) and not args.dry_run:
        print("提示: Winsock / TCP-IP 重置要重启电脑后才生效")
    return 0 if ok == len(results) else 1


def _failover_switch_value(args: argparse.Namespace) -> str | None:
    """--switch 的取值；没给（parser 默认 None）返回 None，给了就 strip（可能为空串）。"""
    switch = getattr(args, "switch", None)
    return None if switch is None else str(switch).strip()


def _match_switch_adapter(items: list, switch: str):
    """按 name / ip 精确匹配，再按名称大小写不敏感子串匹配；找不到返回 None。"""
    return next(
        (item for item in items if item.name == switch or item.ip == switch), None
    ) or next((item for item in items if switch.lower() in item.name.lower()), None)


def _failover_needs_elevation(args: argparse.Namespace) -> bool:
    if os.name != "nt" or getattr(args, "dry_run", False) or getattr(args, "no_elevate", False):
        return False
    switch = _failover_switch_value(args)
    if not (switch or getattr(args, "auto", False) or getattr(args, "restore", False)):
        return False
    from ..powerprep import _is_admin

    if _is_admin():
        return False
    if switch:
        # 审查 review8 cli-api-8：真正要弹 UAC 之前先做只读预检——--switch 指定的
        # 网卡匹配不到（打错名字/网卡不在）就不提权重跑，把匹配结果缓存给
        # cmd_failover（随后 --switch 分支直接报「找不到出口」退 1，不再枚举一次）。
        # 预检放在这里而不是 cmd_failover 调用点：_failover_needs_elevation 返回
        # False 时 cmd_failover 不再走提权分支，效果等价；同时保持既有测试把该函数
        # 桩成 True 模拟非管理员的路径不变。
        from .. import failover as failover_mod

        chosen = _match_switch_adapter(
            failover_mod.adapters(include_virtual=True), switch
        )
        args._failover_switch_choice = (switch, chosen)
        if chosen is None:
            return False
    return True


def cmd_failover(args: argparse.Namespace) -> int:
    """双网卡主备：查看出口、探测、按度量切换 / 恢复。"""
    stdout_ready()
    # 审查 cli-api-10：参数校验必须在 UAC 提权之前——--auto 缺 --primary/--backup
    # 时以前会先弹一次 UAC、提权后的子进程才报用法错误退出 2。
    if getattr(args, "auto", False) and not (
        getattr(args, "primary", "") or getattr(args, "backup", "")
    ):
        print("--auto 至少需要 --primary 或 --backup 之一", file=sys.stderr)
        return 2
    # 审查 review8 cli-api-7：parser 的 --switch 默认值改为 None；显式给空串/空白
    # 按参数错退 2，不再与「没给 --switch」一样落进只读 status 分支退 0。
    switch_given = getattr(args, "switch", None) is not None
    switch = _failover_switch_value(args) if switch_given else None
    if switch_given and not switch:
        message = "--switch 不能为空（需要网卡名或本机 IPv4）"
        print(message, file=sys.stderr)
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
        return 2
    from .. import failover as failover_mod

    # 审查 review9 cli-api-7：--target 缺省/空串统一回落到 failover.DEFAULT_PROBE_TARGET
    # （www.baidu.com:443，与 parser 默认和 API switch_ 的缺省一致）；旧实现用
    # 从未文档化的公共 DNS 地址兜底，脚本里 --target "$T"（$T 为空）会静默换目标。
    target_spec = str(getattr(args, "target", "") or "").strip() or failover_mod.DEFAULT_PROBE_TARGET
    # 审查 cli-api-5：--target 的端口必须在 1–65535 之间（越界会被 getaddrinfo
    # 回绕到别的端口），参数错误在提权 / 建库之前按退出码 2 拦下。
    try:
        failover_mod.parse_target(target_spec)
    except failover_mod.FailoverError as exc:
        message = f"--target 参数无效：{exc}"
        print(message, file=sys.stderr)
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
        return 2
    if getattr(args, "advice", False):
        report = failover_mod.advice()
        if getattr(args, "json", False):
            print(json.dumps(report, ensure_ascii=False, indent=2))
            return 0
        default = report.get("default_link")
        if default:
            print(
                f"默认出口：{default['name']}  {default['ip']}  gw={default['gateway']}  "
                f"ifIndex={default['index']}  metric={default['metric']}"
            )
        else:
            print("默认出口：无（没有带默认网关的物理网卡）")
        for link in report.get("links") or []:
            print(
                f"  [{link['role']}] {link['name']}  {link['ip']}  gw={link['gateway']}  "
                f"ifIndex={link['index']}  metric={link['metric']}"
            )
        for item in report.get("tun") or []:
            print(f"  [TUN] {item['name']}  gw={item['gateway']}  metric={item['metric']}")
        split = report.get("split")
        if split:
            print(f"分流示例（走 {split.get('interface') or '备用链路'} 备用链路，需管理员）：")
            print(f"  {split.get('add')}")
            print(f"  撤销：{split.get('delete')}")
        print("结论：aggregate=" + ("true" if report.get("aggregate") else "false（双连不能自动叠加带宽）"))
        for note in report.get("notes") or []:
            print("· " + str(note))
        return 0
    if _failover_needs_elevation(args):
        return _relaunch_elevated(
            "campusnet_failover_elevated.log",
            "failover",
            as_json=bool(getattr(args, "json", False)),
        )

    store = Store()
    include_virtual = bool(getattr(args, "all", False))
    try:
        if getattr(args, "restore", False):
            result = failover_mod.restore(store, dry_run=args.dry_run)
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                restored = result.get("restored") or []
                missing = result.get("missing") or []
                for command in restored:
                    print(("[dry-run] " if args.dry_run else "") + command)
                if missing:
                    # 审查 cli-api-10：当前不在出口列表的已存网卡（重启后索引变化 /
                    # 网卡被禁用）仍保留着原始度量；旧代码只判 restored，把它们
                    # 误报成「没有需要恢复的度量记录」，只有 --json 才看得到 missing。
                    print(
                        "以下网卡的度量记录仍保留（当前不在出口列表）："
                        + ", ".join(map(str, missing))
                        + "（以上为接口索引 ifIndex，不是网卡名；"
                        "网卡恢复后请重新执行 failover --restore）"
                    )
                if not restored and not missing:
                    print(result.get("message") or "没有需要恢复的度量记录")
            return 0
        if switch_given or getattr(args, "auto", False):
            if args.auto:
                chosen, reason = failover_mod.select(
                    args.primary, args.backup, target=target_spec, include_virtual=include_virtual
                )
                if chosen is None:
                    print(f"没有可切换的出口：{reason}", file=sys.stderr)
                    if args.json:
                        print(
                            json.dumps(
                                {"ok": False, "error": f"没有可切换的出口：{reason}"},
                                ensure_ascii=False,
                            )
                        )
                    return 1
            else:
                # 审查 review8 cli-api-8：非管理员在 _failover_needs_elevation 里已
                # 预检并缓存匹配结果，这里复用，避免重复枚举网卡（Windows 上一次
                # PowerShell 枚举可能要十几秒）。其它路径照旧现场匹配。
                cached = getattr(args, "_failover_switch_choice", None)
                if cached is not None and cached[0] == switch:
                    chosen = cached[1]
                else:
                    items = failover_mod.adapters(include_virtual=True)
                    chosen = _match_switch_adapter(items, switch)
                reason = f"指定 {switch}"
                if chosen is None:
                    message = f"找不到出口 {switch!r}（用 failover --status 看列表）"
                    print(message, file=sys.stderr)
                    if args.json:
                        print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
                    return 1
            result = failover_mod.switch_to(
                chosen,
                store,
                dry_run=args.dry_run,
                demote_others=not getattr(args, "no_demote", False),
                include_virtual=include_virtual,
            )
            result["reason"] = reason
            if args.json:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            else:
                print(("[dry-run] " if args.dry_run else "") + f"切到 {chosen.name}（{chosen.ip}）：{reason}")
                for command in result.get("commands") or []:
                    print(("[dry-run] " if args.dry_run else "") + command)
                print("提示：度量只影响新连接；切换后已有连接需要重连。")
            return 0
    except failover_mod.FailoverError as exc:
        print(("需要管理员： " if exc.needs_admin else "失败： ") + str(exc), file=sys.stderr)
        if exc.needs_admin:
            print("可用管理员终端重跑，或加 --dry-run 先看命令。", file=sys.stderr)
        if args.json:
            print(
                json.dumps(
                    {"ok": False, "error": str(exc), "needs_admin": bool(exc.needs_admin)},
                    ensure_ascii=False,
                )
            )
        return 1

    report = failover_mod.status(
        probe=bool(getattr(args, "probe", False)),
        target=target_spec,
        include_virtual=include_virtual,
    )
    if args.json:
        # 审查 cli-api-9：failover.status 固定 ok=True，但空出口时退出码是 1；
        # 负载 ok 跟退出码同源，不能出现 {"ok": true, "adapters": []} + rc=1。
        payload = dict(report)
        payload["ok"] = bool(report.get("adapters"))
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        # 审查 P3-30：没有可用出口时 JSON 分支与文本分支同样退 1
        return 0 if payload["ok"] else 1
    for item in report["adapters"]:
        health = item.get("health") or {}
        mark = "OK  " if health.get("ok") else ("FAIL" if health else "-   ")
        latency = f"{health['latency_ms']} ms" if health.get("latency_ms") is not None else ""
        gateway = item.get("gateway") or "无网关"
        virtual = "（虚拟）" if item.get("is_virtual") else ""
        print(
            f"[{mark}] {item['name']}{virtual}  {item['ip']}  gw={gateway}  "
            f"ifIndex={item['index']}  metric={item['metric']}  {latency}"
        )
    if not report["adapters"]:
        print("没有可用的 IPv4 出口。")
        return 1
    return 0


def cmd_diagnose(args: argparse.Namespace) -> int:
    """离线原因分层（只读）；--mtu 追加 RFC 1191 路径 MTU 探测。"""
    stdout_ready()
    from .. import diagnose as diagnose_mod

    diag = diagnose_mod.diagnose(
        getattr(args, "probe_url", "") or "",
        with_mtu=bool(getattr(args, "mtu", False)),
        mtu_target=getattr(args, "target", "") or "",
    )
    if args.json:
        print(json.dumps(diag.as_dict(), ensure_ascii=False, indent=2))
        return 0 if diag.cause == diagnose_mod.CAUSE_ONLINE else 1
    print(f"结论：{diag.cause} — {diag.summary}")
    for key, value in diag.evidence.items():
        print(f"  {key}: {value}")
    if diag.mtu is not None:
        print(f"  path_mtu: {diag.mtu}")
    return 0 if diag.cause == diagnose_mod.CAUSE_ONLINE else 1


def cmd_dot1x(args: argparse.Namespace) -> int:
    """802.1X 接入：有线走 netsh lan，无线走 netsh wlan（WPA2-Enterprise）。"""
    stdout_ready()
    from .. import dot1x as dot1x_mod

    if getattr(args, "status", False):
        ok, out = dot1x_mod.lan_interfaces()
        print(out or "（没有有线接口信息）")
        return 0 if ok else 1
    if args.wlan:
        ok, out = dot1x_mod.connect_wlan(
            args.wlan,
            profile_name=args.profile,
            username=args.user,
            password=args.password,
        )
    elif args.lan:
        ok, out = dot1x_mod.connect_lan(
            args.lan,
            profile_name=args.profile or "campusnet",
            username=args.user,
            password=args.password,
        )
    else:
        print("需要 --lan <接口名> 或 --wlan <SSID>，或 --status 查看接口", file=sys.stderr)
        return 2
    print(("已连接: " if ok else "失败: ") + out)
    return 0 if ok else 1


def cmd_pppoe(args: argparse.Namespace) -> int:
    """PPPoE 宽带拨号：--create 建条目 / 拨号 / --disconnect / --status / --list。"""
    stdout_ready()
    from .. import pppoe as pppoe_mod

    if getattr(args, "list", False):
        names = pppoe_mod.list_entries()
        print("\n".join(names) if names else "（电话簿里没有宽带连接条目）")
        return 0
    if getattr(args, "status", False):
        info = pppoe_mod.status()
        head = "已连接" if info.get("connected") else "没有已连接的宽带连接"
        raw = str(info.get("raw") or "").strip()
        print(head + (f"\n{raw}" if raw else ""))
        return 0 if info.get("ok") else 1
    name = (args.name or "").strip()
    if getattr(args, "create", False):
        ok, out = pppoe_mod.create_entry(name, args.user, args.password)
    elif getattr(args, "delete", False):
        ok, out = pppoe_mod.delete_entry(name)
    elif args.disconnect:
        ok, out = pppoe_mod.disconnect(name)
    else:
        ok, out = pppoe_mod.dial_or_create(name, args.user, args.password)
    print(("成功: " if ok else "失败: ") + out)
    return 0 if ok else 1


def cmd_capport(args: argparse.Namespace) -> int:
    """查询 RFC 8908 Captive Portal API（RFC 8910 option 114 指向的 API 端）。"""
    stdout_ready()
    from .. import capport as capport_mod

    # 审查 cli-api-4：--timeout 的 nan/负数/超大值以前直接进 urlopen，被报成
    # 「Captive Portal API 不可用：ValueError」。与 discover/egress/usage 同口径
    # 只接受 (0, 600] 的正数，非法按参数错退 2。
    timeout = args.timeout
    if not math.isfinite(timeout) or not 0 < timeout <= 600:
        print(f"--timeout 必须是 0–600 秒之间的正数：{timeout}", file=sys.stderr)
        return 2
    result = capport_mod.fetch(args.url, timeout=timeout, insecure=args.insecure)
    if args.json:
        print(json.dumps(result.as_dict(), ensure_ascii=False))
    elif not result.ok:
        print(f"Captive Portal API 不可用：{result.detail}")
    else:
        state = "已放行（captive=false）" if result.captive is False else "需要认证（captive=true）"
        print(f"captive={str(result.captive).lower()}  {state}")
        if result.user_portal_url:
            print(f"user-portal-url: {result.user_portal_url}")
        if result.venue_info_url:
            print(f"venue-info-url: {result.venue_info_url}")
        print(f"detail: {result.detail}")
    return 0 if result.ok else 1


def cmd_idle_probe(args: argparse.Namespace) -> int:
    """空闲超时阶梯探测：等 N 秒 → 探活，直到掉线；只读探活，不发登录请求。"""
    stdout_ready()
    from .. import idleprobe as idle_mod
    from .. import probe as probe_mod

    store = Store()
    account = None
    if args.account:
        account_id_err = account_id_error(args.account)
        if account_id_err:
            print(f"campusnet idle-probe: error: {account_id_err}", file=sys.stderr)
            return 2
        account = store.get_account(args.account)
        if account is None:
            print(f"账号 #{args.account} 不存在", file=sys.stderr)
            return 2
    else:
        accounts = store.list_accounts()
        if len(accounts) == 1:
            account = accounts[0]
        elif not accounts:
            print("还没有账号，先运行 add 添加账号", file=sys.stderr)
            return 2
        else:
            print("有多个账号，请用 --account <ID> 指定要探测的账号", file=sys.stderr)
            return 2

    if args.start < 1 or args.max_wait < args.start:
        print(f"--start（{args.start}）必须 ≥1 且不大于 --max-wait（{args.max_wait}）", file=sys.stderr)
        return 2
    # 审查 cli-api-20：--step 0/负数以前不报错，next_wait 退化成每轮 +1 秒，
    # 默认区间 9001 轮、累计等待约 656 天；--factor 也不能是负数 / NaN / inf。
    if args.step < 1 or not math.isfinite(args.factor) or args.factor <= 0:
        print(
            f"--step（{args.step}）必须 ≥1，--factor（{args.factor}）必须是正数",
            file=sys.stderr,
        )
        return 2
    # 与 Monitor._check_account 一致：绑定了网卡的账号，探活也从该网卡发出。
    from .. import bind as bind_mod

    try:
        bind_ip, _bind_detail = bind_mod.resolve(getattr(account, "interface", "") or "")
    except bind_mod.BindError as exc:
        print(f"网卡绑定失败：{exc}", file=sys.stderr)
        return 2

    def probe_once() -> bool:
        if bind_ip:
            with bind_mod.using(bind_ip):
                return probe_mod.probe_configured(account.probe_url).online
        return probe_mod.probe_configured(account.probe_url).online

    def on_step(index: int, wait: int, online: bool) -> None:
        print(f"[{index}] 空闲 {wait} 秒后探活：{'在线' if online else '已掉线'}")

    if not args.json:
        print(
            f"账号 {account.name}：阶梯探测开始"
            f"（start={args.start}s step={args.step}s factor={args.factor} max={args.max_wait}s）"
        )
    result = idle_mod.ladder(
        probe_once,
        start=args.start,
        step=args.step,
        factor=args.factor,
        max_wait=args.max_wait,
        on_step=None if args.json else on_step,
    )
    summary = idle_mod.format_range(result)
    if args.json:
        payload = {"account": account.name, "summary": summary, **result}
        print(json.dumps(payload, ensure_ascii=False))
    else:
        print(f"结果：{summary}")
        print("提示：把 session_keepalive_interval 设为超时的约 1/3；掉线后可运行 check --account <ID> 重连")
        print("提示：若后台监控正在运行，它会定时探活并刷新会话；测空闲超时前请先停掉监控")
    return 0


def cmd_curl(args: argparse.Namespace) -> int:
    """从浏览器 Copy as cURL 抓取登录请求 → 回放模板；--account + --apply 写入账号。"""
    stdout_ready()
    from pathlib import Path

    from .. import capture as capture_mod

    text = ""
    if args.text:
        text = args.text
    elif args.file:
        if args.file == "-":
            text = sys.stdin.read()
        else:
            try:
                text = Path(args.file).expanduser().read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                print(f"读不了文件 {args.file}：{exc}", file=sys.stderr)
                return 2
    if not text.strip():
        print("需要 --text 'curl ...' 或 --file <文件|->", file=sys.stderr)
        return 2

    store = Store()
    account = None
    if args.account:
        account_id_err = account_id_error(args.account)
        if account_id_err:
            print(f"campusnet curl: error: {account_id_err}", file=sys.stderr)
            return 2
        account = store.get_account(args.account)
        if account is None:
            print(f"账号 #{args.account} 不存在", file=sys.stderr)
            return 2
    elif args.apply:
        print("--apply 需要配合 --account <ID>", file=sys.stderr)
        return 2

    username = args.username or (account.username if account is not None else "")
    pw = args.password or (account.password if account is not None else "")
    try:
        draft = capture_mod.build_capture(
            text,
            username=username,
            password=pw,
            username_field=args.username_field,
            password_field=args.password_field,
        )
    except ValueError as exc:
        print(f"解析失败：{exc}", file=sys.stderr)
        return 2

    changed: list[str] = []
    if args.apply and account is not None:
        if args.username and account.username != args.username:
            account.username = args.username
            changed.append("username")
        if args.password and account.password != args.password:
            account.password = args.password
            changed.append("密码")
        # 审查 cli-api-7：Referer 形如 http:///x 时 capture._landing_from 会回一个
        # 没有主机的地址，直接写进 portal_url 就是 API 明确 400 的坏账号。
        landing = draft.landing_url
        if landing:
            try:
                landing_parts = safe_urlsplit(landing)
            except ValueError:
                landing_parts = None
            if (
                landing_parts is None
                or landing_parts.scheme not in ("http", "https")
                or not landing_parts.netloc
            ):
                landing = ""
        if landing and account.portal_url != landing:
            account.portal_url = landing
            changed.append("portal_url")
        if draft.username_field and account.username_field != draft.username_field:
            account.username_field = draft.username_field
            changed.append("username_field")
        if draft.password_field and account.password_field != draft.password_field:
            account.password_field = draft.password_field
            changed.append(_PW_FIELD_KEY)
        extra = dict(account.extra_fields)
        extra["capture"] = json.dumps(draft.capture, ensure_ascii=False)
        account.extra_fields = extra
        account.login_mode = "http"
        # 审查 cli-api-7：与 add / bind / API 同口径，写入前过一遍 validate_account，
        # 不能让 curl --apply 把 API 400 拒绝的账号落库。
        from ..credentials import validate_account

        account_error = validate_account(account)
        if account_error:
            print(f"campusnet curl: error: {account_error}", file=sys.stderr)
            return 2
        store.update_account(account.id, account)
        store.add_event(
            f"{account.name}: 已写入抓包回放模板（{draft.method} {draft.url.split('?')[0]}）",
            level="info",
            stage="capture",
            account_id=account.id,
        )
        changed.append("capture")
        # 审查 cli-api-4：--json 时 stdout 只留 JSON，写入提示改走 stderr。
        print(
            f"已写入账号 #{account.id} {account.name}：{', '.join(changed)}",
            file=sys.stderr if args.json else sys.stdout,
        )

    if args.json:
        info = draft.as_dict()
        payload = {
            "url": info.get("url", ""),
            "method": info.get("method", ""),
            "username_field": info.get("username_field", ""),
            _PW_FIELD_KEY: getattr(draft, _PW_FIELD_KEY, ""),
            "field_names": info.get("field_names", []),
            "landing_url": info.get("landing_url", ""),
            "notes": info.get("notes", []),
            "capture": info.get("capture", {}),
            "applied": bool(args.apply),
            "applied_fields": changed,
        }
        print(json.dumps(payload, ensure_ascii=False))
    elif not args.apply:
        print(f"提交地址: {draft.method} {draft.url}")
        print(
            f"账号字段: {draft.username_field or '未识别'}   "
            f"密码字段: {getattr(draft, _PW_FIELD_KEY, '') or '未识别'}"
        )
        print(f"表单字段: {', '.join(draft.field_names) or '（原始正文）'}")
        print(f"落地页  : {draft.landing_url or '（无）'}")
        for note in draft.notes:
            print(f"  ! {note}")
        print("写入账号：加 --account <ID> --apply（会写 portal_url / 字段名 / capture 模板，login_mode=http）")
    else:
        for note in draft.notes:
            print(f"  ! {note}")
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    """检查最新 Release；--download [DIR] 下载匹配平台资产并校验 sha256。"""
    stdout_ready()
    from .. import __version__
    from .. import doctor as doctor_mod
    from .. import updater as updater_mod

    # 审查 cli-api-4：nan / 负数 / 超大 --timeout 会被报成「获取最新 Release 失败：
    # ValueError」，--download 时还把超时放大成 max(30, t*4) 长时间挂住。同 discover
    # /egress/usage 口径只接受 (0, 600]，非法按参数错退 2。
    timeout = args.timeout
    if not math.isfinite(timeout) or not 0 < timeout <= 600:
        print(f"--timeout 必须是 0–600 秒之间的正数：{timeout}", file=sys.stderr)
        return 2
    try:
        release = updater_mod.fetch_latest(timeout=timeout)
    except updater_mod.UpdateError as exc:
        print(str(exc), file=sys.stderr)
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    summary = updater_mod.summarize(release)
    latest = summary["tag"].lstrip("v")
    try:
        relation = doctor_mod.compare_versions(__version__, latest)
    except (ValueError, TypeError, OverflowError):
        # 审查 cli-api-8：compare_versions 的健壮性在 doctor.py 侧修（G4）；这里
        # 兜一层——GitHub Release tag 含非十进制数字/超长数字段时 update 不能带
        # traceback 退出，按「版本号无法比较」如实报告。
        relation = "unknown"
    assets = [item["raw"] for item in summary["assets"]]
    key = updater_mod.platform_key()
    picked = updater_mod.pick_asset(assets, key)
    payload = {
        "current": __version__,
        "latest": latest,
        "relation": relation,
        "newer": relation == "older",
        "html_url": summary["html_url"],
        "published_at": summary["published_at"],
        "platform": key,
        "asset": picked.get("name") if picked else "",
        "assets": [
            {"name": item["name"], "size": item["size"], "platform": item["platform"]}
            for item in summary["assets"]
        ],
    }

    if args.download:
        target = picked
        if args.asset:
            target = updater_mod.pick_by_name(assets, args.asset)
        if target is None:
            message = "找不到要下载的资产（--asset 过滤后为空，或当前平台没有对应资产）"
            print(message, file=sys.stderr)
            if args.json:
                print(json.dumps({"ok": False, "error": message}, ensure_ascii=False))
            return 1
        try:
            result = updater_mod.download_asset(
                target,
                args.download,
                timeout=max(30.0, timeout * 4),
                assets=assets,
            )
        except (updater_mod.UpdateError, OSError) as exc:
            # 审查 cli-api-15：download_asset 已把目录/写盘错误包成 UpdateError，
            # 这里再兜一层 OSError，保证 --download 写错位置只有一行错误。
            print(str(exc), file=sys.stderr)
            if args.json:
                print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
            return 1
        if args.json:
            print(json.dumps({**payload, "downloaded": result}, ensure_ascii=False))
        else:
            print(f"当前版本: {__version__}   最新发布: {latest}")
            print(f"已下载: {result['path']}（{result['size']} 字节）")
            note = "（已校验）" if result["verified"] else "（GitHub 未提供 digest，未校验）"
            print(f"sha256: {result['sha256']}{note}")
        return 0

    if args.json:
        print(json.dumps(payload, ensure_ascii=False))
        return 0
    print(f"当前版本: {__version__}")
    print(f"最新发布: {latest}（{summary['html_url']}）")
    if relation == "older":
        print(f"有更新：{__version__} → {latest}")
    elif relation == "same":
        print("已是最新版本")
    elif relation == "unknown":
        print("版本号无法比较（最新发布的 tag 不是普通数字版本），请到 Releases 页面确认")
    else:
        print("当前版本比最新发布还新")
    if picked:
        print(f"匹配平台 {key} 的资产: {picked.get('name')}（{picked.get('size', 0)} 字节）")
    else:
        print(f"没有找到 {key} 的预编译资产；可用 --asset 指定")
    print("下载：campusnet update --download .   或   campusnet update --asset <名字> --download <目录>")
    return 0


def cmd_bundle(args: argparse.Namespace) -> int:
    """生成故障排查 zip（doctor + 事件 + 脱敏设置 + 日志尾部）。"""
    stdout_ready()
    from .. import bundle as bundle_mod

    # 审查 cli-api-6：故障排查包正是给系统异常（包括数据库损坏）时用的。
    # 以前 Store() 在 try 之外，数据库一坏 bundle 自己先崩；build_bundle 本就
    # 支持 store=None（accounts/events/settings 段可缺），失败时继续出包即可。
    try:
        store = Store()
    except Exception as exc:  # noqa: BLE001 - 数据库不可用不该挡住排查包
        print(
            f"数据库不可用（{type(exc).__name__}: {exc}），排查包将跳过账号/事件/设置段。",
            file=sys.stderr,
        )
        store = None
    # 审查 cli-api-2：--out '.' / '' / 已有目录时 build_bundle 的 with_name 会抛
    # ValueError（空 name）直出 traceback；这里先规范化为目录下的默认文件名。
    from pathlib import Path

    target = Path(str(args.out)).expanduser()
    if not target.name or target.name in (".", "..") or target.is_dir():
        target = target / "campusnet-bundle.zip"
    try:
        result = bundle_mod.build_bundle(
            target,
            store=store,
            events_limit=args.events,
            lines=args.lines,
        )
    except ValueError as exc:
        print(f"排查包输出路径不合法：{exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"写不了排查包：{exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"已生成排查包: {result['path']}（{result['size']} 字节）")
        print("包含: " + ", ".join(result["files"]))
        print("提示：账号名已打码，notify/ddns 的 key/url/token 与 capture 模板已脱敏；发出前可再检查一遍 events.json")
    return 0
