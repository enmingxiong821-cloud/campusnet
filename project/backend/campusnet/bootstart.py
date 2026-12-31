"""开机自启动：把服务注册进各系统的用户级启动项。

Windows 使用启动文件夹中的 .cmd，Linux 使用 systemd 用户单元或
XDG .desktop，macOS 使用 LaunchAgent plist。生成、查询和卸载逻辑
独立于 CLI 与 HTTP 接口，只写用户级位置，操作结果交由调用方展示。

注册是否允许取决于系统策略；启动项存在不代表已完成重启验收。
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
import sys
import xml.sax.saxutils as saxutils
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

from .charset import decode_bytes
from .paths import API_HOST, API_PORT, ROOT, frozen_prefix

TASK_NAME = "campusnet"
LAUNCH_AGENT_LABEL = "com.campusnet.autostart"
LAUNCHDAEMON_LABEL = "com.campusnet.daemon"
SYSTEMD_UNIT = "campusnet.service"
WINDOWS_LAUNCHER = "campusnet-autostart.cmd"
LOG_NAME = "autostart.log"


@dataclass
class BootStatus:
    """开机自启动的当前状态。

    supported 区分「这套系统不支持」与「支持但没装」——
    前者是能力缺失，后者是用户没开，前端不该把它们显示成同一个东西。
    """

    supported: bool
    installed: bool
    path: Path | None
    detail: str
    success: bool = True
    #: 这个载体在本机是否真的会拉起服务。装了但不会生效（没有桌面会话的 XDG、
    #: 没开 systemd 的 WSL）必须和「已开启」区分开，否则用户重启后才发现没联网。
    effective: bool = True
    #: 载体是否是「无需登录」语义：只有 Windows 计划任务、/etc/systemd/system
    #: 系统单元、/Library/LaunchDaemons 的 LaunchDaemon 为 True；启动文件夹、
    #: XDG autostart、LaunchAgent 都是登录后才拉起（审查 ops-platform-4）。
    no_login: bool = False

    def as_dict(self) -> dict[str, object]:
        return {
            "supported": self.supported,
            "installed": self.installed,
            "path": str(self.path) if self.path else "",
            "detail": self.detail,
            "platform": platform_name(),
            "success": self.success,
            "effective": self.effective,
            "no_login": self.no_login,
        }


def platform_name() -> str:
    """当前平台标识。

    允许用 CAMPUSNET_FORCE_PLATFORM 覆盖，仅用于测试：三种分支的
    文件生成逻辑没法在同一台机器上真实跑一遍，只能靠注入平台名
    把每条分支都走通。
    """
    forced = os.environ.get("CAMPUSNET_FORCE_PLATFORM", "").strip().lower()
    if forced in ("windows", "linux", "darwin"):
        return forced
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    return "linux" if sys.platform.startswith("linux") else sys.platform


def is_wsl() -> bool:
    """是否跑在 WSL 里。

    WSL 的 os.name 是 posix、sys.platform 是 linux，但默认没有 systemd、
    也没有桌面会话：XDG autostart 永远不会被执行，用户却会看到「已开启」。
    WSL2 的 systemd 属于要手动开启的特性，所以这里必须显式识别。
    """
    if os.environ.get("WSL_DISTRO_NAME"):
        return True
    if sys.platform != "linux":
        return False
    try:
        version = Path("/proc/version").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return "microsoft" in version.lower()


def has_desktop_session() -> bool:
    """桌面会话线索：XDG autostart 只在桌面会话里被读取。"""
    return any(
        os.environ.get(name)
        for name in (
            "XDG_CURRENT_DESKTOP",
            "DESKTOP_SESSION",
            "DISPLAY",
            "WAYLAND_DISPLAY",
        )
    )


def unattended_hint() -> str:
    """「无需登录」在本机该怎么做到。

    用户级载体一律是「登录后」语义——这是刻意的取舍（不写系统级位置、不动账号级
    设置），不是没装好。替代路径每个平台都不一样，散在 install / status / CLI / 菜单
    里各写一遍必然走样，所以收在这一处。
    """
    name = platform_name()
    if name == "windows":
        return "要「有电就连接、无需登录」，用 bootstart install --mode task 注册计划任务"
    if name == "linux":
        return (
            "要「有电就连接、无需登录」，用 packaging/campusnet.service 装成系统级单元，"
            "需 root，步骤见 README「开机自启动」一节"
        )
    if name == "darwin":
        return (
            "要「有电就连接、无需登录」，用 packaging/com.campusnet.daemon.plist 装成 "
            "LaunchDaemon，需 root，步骤见 README「开机自启动」一节"
        )
    return ""


def verify_launch() -> tuple[bool, str]:
    """干跑一次「解释器 + 导入 campusnet」，确认自启动真要拉起时不会当场失败。

    只做导入、不启动服务：路径写错、虚拟环境被删、依赖缺失这类
    「重启后才发现」的问题，都能在这里提前暴露。
    """
    frozen = frozen_prefix()
    if frozen is not None:
        ok, message = _run_quiet([frozen[0], "--version"])
        return (True, "") if ok else (False, message or "可执行文件无法运行")

    backend = ROOT / "project" / "backend"
    script = (
        "import sys;"
        f"sys.path.insert(0, {str(backend)!r});"
        "import campusnet;"
        "print(campusnet.__version__)"
    )
    ok, message = _run_quiet([str(python_executable()), "-c", script])
    if ok:
        return True, ""
    return False, message or "解释器或模块导入失败"


def task_action(host: str = API_HOST, port: int = API_PORT) -> tuple[str, str]:
    """计划任务要执行的可执行文件与参数（分开给，PowerShell 需要两段）。"""
    frozen = frozen_prefix()
    if frozen is not None:
        return frozen[0], subprocess.list2cmdline(launch_args(host, port))
    exe = str(python_executable())
    args = subprocess.list2cmdline([str(run_script()), *launch_args(host, port)])
    return exe, args


#: PowerShell 当作单引号字符串定界符的字符：除 ASCII 单引号外，还有四个弯引号
#: U+2018–U+201B（审查 security-surface-5，Windows PowerShell 5.1 实测
#: `'a’ ; Write-Output PWNED ; 'b'` 会提前闭合字符串、后面的文本被当代码执行）。
#: 每个字符都双写成两个同字符——实测双写后还原出来的正是原字符，值不被改写。
_PS_SINGLE_QUOTE_ESCAPES: tuple[tuple[str, str], ...] = (
    ("'", "''"),
    ("\u2018", "\u2018\u2018"),
    ("\u2019", "\u2019\u2019"),
    ("\u201a", "\u201a\u201a"),
    ("\u201b", "\u201b\u201b"),
)


def ps_quote(text: str) -> str:
    """PowerShell 单引号字符串的转义：内部单引号（含弯引号）写成两个。

    shortcuts / powerprep 走这同一份实现，别再各写一个只 replace 直引号的版本。
    """
    value = str(text)
    for quote, escaped in _PS_SINGLE_QUOTE_ESCAPES:
        value = value.replace(quote, escaped)
    return "'" + value + "'"


def _ps_quote(text: str) -> str:
    """旧名（保留给内部调用）：等价于 ps_quote。"""
    return ps_quote(text)


WINDOWS_PS_MODULES = r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules"


def _child_env_with_modules(base: dict[str, str] | None = None) -> dict[str, str]:
    """补上 Windows PowerShell 自带的模块目录。

    执行环境（例如打包好的运行时、或某些 IDE 终端）可能把 PSModulePath
    指向别处，而 powershell.exe 不会再补自己的 $PSHOME\\Modules，
    于是 ScheduledTasks / Microsoft.PowerShell.Security 这些自带模块会加载失败。
    """
    env = dict(os.environ if base is None else base)
    # 审查 ops-platform-1：Windows 上环境变量名大小写不敏感，dict(os.environ) 的键
    # 全是大写（PSMODULEPATH）。原来用大小写敏感的 get("PSModulePath") 会落空，
    # 于是又新建一个仅大小写不同的 PSModulePath 键——子进程拿到重复变量，PowerShell
    # 取到的是新写的那条，父进程继承的 PSModulePath（含用户自定义模块目录）反而丢了。
    # 所以按大小写无关匹配现有键：写回同一个键并清掉其它大小写变体。
    keys = [k for k in env if k.lower() == "psmodulepath"]
    parts: list[str] = []
    for k in keys:
        value = env.get(k, "")
        if value and value not in parts:
            parts.append(value)
    current = ";".join(parts)
    if WINDOWS_PS_MODULES.lower() not in current.lower():
        current = f"{current};{WINDOWS_PS_MODULES}" if current else WINDOWS_PS_MODULES
    for k in keys:
        del env[k]
    # 统一写回规范大小写 PSModulePath：不同宿主传进来的键大小写不一样（cmd/PowerShell
    # 多为 PSModulePath，Git Bash 是 PSMODULEPATH），写回唯一规范键既避免重复变量，也
    # 让各端父进程继承的 PSModulePath 内容都保留在同一条里。
    env["PSModulePath"] = current
    return env


def powershell_exe() -> str | None:
    """找可用的 PowerShell：优先 Windows 自带的 powershell，其次跨平台的 pwsh。

    审查 P3-92：powerprep / speedup / shortcuts 都走这一处，别再各自写死 "powershell"。
    """
    return shutil.which("powershell") or shutil.which("pwsh")


def powershell_env(base: dict[str, str] | None = None) -> dict[str, str]:
    """PowerShell 子进程环境（补回自带模块目录，审查 P3-92）。"""
    return _child_env_with_modules(base)


def is_powershell_command(exe: str) -> bool:
    """命令名是否 PowerShell（powershell.exe / pwsh，含完整路径）。审查 P3-92。"""
    name = os.path.basename(str(exe).replace("\\", "/")).lower()
    return name.startswith("powershell") or name.startswith("pwsh")


def _run_powershell_script(
    script: str, env: dict[str, str] | None = None
) -> tuple[bool, str]:
    """跑一段 PowerShell 脚本。

    密码不走命令行（`-Command` 后面的字符串会出现在进程列表里），而是放进子进程
    环境变量；也因此不能用 `-Command -` 从 stdin 读脚本——PowerShell 会把 stdin
    整体当成脚本，密码那一行会被当成命令去执行（这里踩过一次）。
    """
    exe = powershell_exe()
    if not exe:
        return False, "找不到 powershell，无法注册计划任务"
    env = _child_env_with_modules(env)
    kwargs: dict[str, object] = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            timeout=60,
            env=env,
            **kwargs,
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    # 审查 P2-55：Windows PowerShell 5.1 写管道的是控制台代码页（中文机上是
    # GBK），UTF-8 硬解会把「拒绝访问」毁成 U+FFFD，权限判定永远不命中。
    output = (decode_bytes(proc.stdout or b"") + decode_bytes(proc.stderr or b"")).strip()
    return proc.returncode == 0, output


def task_registered() -> bool:
    """计划任务是否已注册。非 Windows 或没有 schtasks 时直接返回 False。"""
    if platform_name() != "windows" or not shutil.which("schtasks"):
        return False
    ok, _ = _run_quiet(["schtasks", "/Query", "/TN", TASK_NAME])
    return ok


def _task_enabled_from_xml(text: str) -> bool | None:
    """从 schtasks /Query /TN ... /XML 的 <Settings> 节点读任务级 Enabled。

    审查 ops-platform-9：XML 标签名不随系统语言变（不像 /V /FO LIST 的
    「计划任务状态 / Scheduled Task State」本地化文本）。启用的任务 <Enabled>
    被省略（Task Scheduler 的默认是 true），被禁用的任务在 <Settings> 里会有
    <Enabled>false</Enabled>。只认 <Settings> 块内的：<Triggers> 里每个触发器
    各自也有 <Enabled>，不能拿全文搜。找不到 <Settings> 返回 None。
    """
    start = text.find("<Settings>")
    end = text.find("</Settings>", start + 1)
    if start < 0 or end < 0:
        return None
    settings = "".join(text[start:end].split()).lower()
    return "<enabled>false</enabled>" not in settings


def _task_state_via_powershell() -> bool | None:
    """用 PowerShell 的 Get-ScheduledTask.State 判定启用状态（查不到返回 None）。

    审查 ops-platform-9 的兜底：TaskState 枚举名固定是英文（Ready / Running /
    Queued / Disabled），不受系统语言影响；与 verify() 读 $t.State 是同一口径。
    """
    if not powershell_exe():
        return None
    script = (
        "$ErrorActionPreference = 'Stop';"
        f"$t = Get-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -ErrorAction Stop;"
        "Write-Output ('STATE=' + $t.State)"
    )
    ok, output = _run_powershell_script(script)
    if not ok:
        return None
    state = _parse_task_facts(output).get("STATE", "").strip().lower()
    if state == "disabled":
        return False
    if state in ("ready", "running", "queued"):
        return True
    return None


def task_enabled() -> bool | None:
    """计划任务是否处于启用状态；查不到返回 None（非 Windows / 无 schtasks / 解析失败）。

    审查 ops-platform-8：schtasks /Query 对被禁用（schtasks /Change /DISABLE）的任务
    同样返回 0，只看「存在」会把被禁用的任务报成已生效。
    审查 ops-platform-9：上一版只认 /V /FO LIST 里的「计划任务状态 / Scheduled
    Task State」两个本地化标签——德语/法语/日语 Windows 上解析不到就返回 None，
    而 status() 又把 None 当启用，被禁用的任务仍报 effective=True。
    现在优先读 schtasks /Query /TN ... /XML 的 <Settings>：XML 标签名不随语言变，
    也不像 PowerShell 那样起一个 2 秒多的进程（status 会被控制台频繁调用）；
    XML 读不到时再退到 PowerShell 的 Get-ScheduledTask State（同样是固定英文枚举）。
    """
    if platform_name() != "windows" or not shutil.which("schtasks"):
        return None
    ok, text = _run_quiet(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"])
    if ok:
        parsed = _task_enabled_from_xml(text)
        if parsed is not None:
            return parsed
    return _task_state_via_powershell()


def _xml_field(block: str, tag: str) -> str | None:
    """从一小段任务计划 XML 里取某个标签的文本；标签缺失返回 None，空标签返回空串。"""
    match = re.search(rf"<{tag}>(.*?)</{tag}>", block, re.DOTALL)
    if not match:
        if re.search(rf"<{tag}\s*/>", block):
            return ""
        return None
    return saxutils.unescape(match.group(1).strip(), {"&quot;": '"', "&apos;": "'"})


def _task_action_from_xml(text: str) -> tuple[str, str] | None:
    """从 schtasks /Query /TN ... /XML 里读第一个 Exec 动作的 (Command, Arguments)。

    审查 ops-platform-5：XML 标签名不随系统语言变（和 task_enabled 读 <Settings>
    同一个理由）。读不到 Command 返回 None，由调用方按「无法核对」处理。
    """
    start = text.find("<Actions")
    end = text.find("</Actions>", start + 1)
    block = text[start:end] if start >= 0 and end > start else text
    exec_match = re.search(r"<Exec\b[^>]*>(.*?)</Exec>", block, re.DOTALL)
    body = exec_match.group(1) if exec_match else block
    command = _xml_field(body, "Command")
    if not command:
        return None
    arguments = _xml_field(body, "Arguments")
    return command, arguments or ""


def _task_action_via_powershell() -> tuple[str, str] | None:
    """schtasks XML 读不到时的兜底：用 Get-ScheduledTask 取 Actions[0]。"""
    if not powershell_exe():
        return None
    script = (
        "$ErrorActionPreference = 'Stop';"
        f"$a = (Get-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -ErrorAction Stop).Actions[0];"
        "Write-Output ('EXEC=' + $a.Execute);"
        "Write-Output ('ARGS=' + $a.Arguments)"
    )
    ok, output = _run_powershell_script(script)
    if not ok:
        return None
    facts = _parse_task_facts(output)
    exe = facts.get("EXEC", "").strip()
    if not exe:
        return None
    return exe, facts.get("ARGS", "").strip()


def task_action_args() -> tuple[str, str] | None:
    """读取已注册计划任务当前的动作 (Execute, Arguments)；读不到返回 None。

    审查 ops-platform-5：auto 重装沿用已有计划任务前要拿它的启动参数和本次
    task_action(host, port) 比对——否则改过端口后仍沿用旧任务，开机监听旧端口。
    优先用 schtasks /Query /TN ... /XML（标签名语言无关），失败再退 PowerShell。
    """
    if platform_name() != "windows" or not shutil.which("schtasks"):
        return None
    ok, text = _run_quiet(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"])
    if ok and text.strip():
        parsed = _task_action_from_xml(text)
        if parsed is not None:
            return parsed
    return _task_action_via_powershell()


def _task_action_matches(current: tuple[str, str], expected: tuple[str, str]) -> bool:
    """已注册任务的 (Execute, Arguments) 是否与本次要注册的一致。"""
    cur_exe, cur_args = current
    exp_exe, exp_args = expected
    left = os.path.normcase(cur_exe.strip().strip('"'))
    right = os.path.normcase(exp_exe.strip().strip('"'))
    return left == right and cur_args.strip() == exp_args.strip()


def _looks_like_permission_denied(message: str) -> bool:
    """判断 PowerShell 的报错是不是「权限不足」。

    不能只匹配英文 `access is denied`：中文 Windows 回的是「拒绝访问」，
    而项目面向的就是中文用户——那样 UAC 提权提示永远不会出现，
    用户只会看到一串原始报错。HRESULT 0x80070005 是 E_ACCESSDENIED，
    在各种语言下都一样，所以一并认。
    """
    low = (message or "").lower()
    return any(
        token in low
        for token in ("access is denied", "拒绝访问", "access denied", "0x80070005", "accessdenied")
    )


def register_task(host: str, port: int, password: str) -> tuple[bool, str]:
    """注册「开机触发、无论是否登录都运行」的计划任务。

    「不用登录就能跑」有两条路，按有没有给账户密码自动选：

    - 给了密码：把密码交给任务计划程序保存（它存进 LSA），任务以「用密码登录」
      方式运行，凭据最完整（可以访问需要域凭据的网络共享）。密码**不进命令行**
      （`-Command` 后面的字符串谁都能从进程列表里读到），只经子进程环境变量传给
      PowerShell；同机同用户的进程理论上仍能读到那个变量，但不走 stdin 是有原因的
      ——`-Command -` 会把 stdin 整体当脚本来执行，而 `[Console]::In.ReadLine()` 的
      输入编码在 Windows 上默认是 OEM 代码页，非 ASCII 密码会被转坏成错的密码。
      详见 `_run_powershell_script` 的说明。
    - 没给密码（空串）：走 S4U（`New-ScheduledTaskPrincipal -LogonType S4U`），
      不保存密码也不用输密码，Windows 用服务凭据代登录。实测（本机，2026-12-22）：
      S4U 任务在登录前启动服务，DPAPI 加密的账号密码能正常解密，SRUN 直登成功，
      外网探活放行。已知限制是访问需要凭据的远端共享不带凭据；对本产品
      （HTTP 认证 + 本机数据库）没有影响。

    三个容易踩的设置项，两条路都必须显式写死：
    - `-ExecutionTimeLimit 0`：默认上限是 **3 天**，到点任务会被直接终止——
      对一个常驻守护来说等于「跑三天后悄悄消失」，而且只在开机时触发过、
      任务计划程序也不会自己重启它（错误码停在 0x41306）。
    - `-MultipleInstances IgnoreNew`：避免计划任务和桌面快捷方式叠加起两份。
    - `-DontStopOnIdleEnd`：空闲/切电池时不因为默认策略被掐掉。
    """
    user = os.environ.get("USERNAME", "").strip()
    domain = os.environ.get("USERDOMAIN", "").strip()
    if not user:
        return False, "读不到当前 Windows 用户名，无法注册计划任务"
    account = f"{domain}\\{user}" if domain else user
    exe, args = task_action(host, port)
    child_env = _child_env_with_modules()
    shared = (
        "$ErrorActionPreference = 'Stop';"
        f"$act = New-ScheduledTaskAction -Execute {_ps_quote(exe)}"
        f" -Argument {_ps_quote(args)};"
        # 开机触发覆盖「有电就来」；登录触发是补网：开机那一刻网卡/无线驱动
        # 常常还没就绪，登录时再来一次能缩短用户的等待。
        "$trg = @("
        " (New-ScheduledTaskTrigger -AtStartup),"
        f" (New-ScheduledTaskTrigger -AtLogOn -User {_ps_quote(account)})"
        ");"
        "$set = New-ScheduledTaskSettingsSet -StartWhenAvailable"
        " -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)"
        " -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries"
        " -DontStopOnIdleEnd"
        " -ExecutionTimeLimit ([TimeSpan]::Zero)"
        " -MultipleInstances IgnoreNew;"
    )
    if password:
        child_env["CAMPUSNET_TASK_PASSWORD"] = password
        script = shared + (
            # Register-ScheduledTask 的 -Password 是 [string] 参数（TaskScheduler
            # CDXML），不是 SecureString：传 SecureString 过去时 PowerShell 会调它的
            # ToString() 得到字面量 "System.Security.SecureString" 存进任务（PS 5.1 / pwsh 7 实测），
            # 开机登录必失败（审查 ops-platform-1）。直接传子进程环境变量里的明文——
            # 它本来就不进命令行，只在环境里。
            f"Register-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -Action $act"
            # Windows PowerShell 5.1 的参数名是 -User（-UserId 属于 New-ScheduledTaskPrincipal）
            f" -Trigger $trg -Settings $set -User {_ps_quote(account)}"
            " -Password $env:CAMPUSNET_TASK_PASSWORD -Force | Out-Null;"
        )
    else:
        script = shared + (
            # S4U：不存密码、任务在登录前也能跑。
            f"$pr = New-ScheduledTaskPrincipal -UserId {_ps_quote(account)}"
            " -LogonType S4U -RunLevel Limited;"
            f"Register-ScheduledTask -TaskName {_ps_quote(TASK_NAME)} -Action $act"
            " -Trigger $trg -Settings $set -Principal $pr -Force | Out-Null;"
        )
    ok, message = _run_powershell_script(script, child_env)
    if not ok and _looks_like_permission_denied(message):
        return False, (
            "需要管理员权限才能注册「开机触发、无需登录」的任务"
            "（Windows 拒绝为该账户保存凭据）。在本机双击桌面上的「校园网自连」"
            "进菜单选「注册开机自启」，它会主动提出提权重试；也可以在管理员 "
            "PowerShell 里执行：python utils/run.py bootstart install --mode task"
        )
    return ok, message


def delete_task() -> tuple[bool, str]:
    return _run_quiet(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"])


def python_executable() -> Path:
    """自启动要用的解释器。

    Windows 优先 pythonw.exe：它没有控制台子系统，启动时不会闪一个
    黑窗口然后悬在那里。找不到才退回 python.exe，功能一样，只是
    每次开机多一个窗口。
    """
    exe = Path(sys.executable)
    if platform_name() == "windows":
        candidate = exe.with_name("pythonw.exe")
        if candidate.exists():
            return candidate
    return exe


def run_script() -> Path:
    """utils/run.py：自带 sys.path 处理，能扛住带中文的安装路径。"""
    return ROOT / "utils" / "run.py"


def launch_args(host: str = API_HOST, port: int = API_PORT) -> list[str]:
    """启动命令的参数部分（不含解释器与脚本）。

    不带 --no-autostart：开机自启动的目的就是让监控跑起来，
    如果这里把监控关掉，等于只起了个空壳服务。
    """
    host = str(host)
    if host != "localhost":
        ipaddress.ip_address(host)
    if not 1 <= int(port) <= 65535:
        raise ValueError("端口必须在 1 到 65535 之间")
    return ["serve", "--host", host, "--port", str(int(port))]


def launch_command(host: str = API_HOST, port: int = API_PORT) -> list[str]:
    frozen = frozen_prefix()
    if frozen is not None:
        # 冻结成单文件后没有 utils/run.py，让 exe 自己 serve。
        return [*frozen, *launch_args(host, port)]
    return [str(python_executable()), str(run_script()), *launch_args(host, port)]


def console_python_executable() -> Path:
    """带控制台的解释器：`cmd /k` 快捷方式与交互菜单用，stdin/stdout 必须在。

    pythonw.exe 没有控制台子系统，脱离控制台启动时 sys.std* 全是 None，
    菜单的 input() 会直接抛 RuntimeError。
    """
    exe = Path(sys.executable)
    if platform_name() == "windows" and exe.name.lower() == "pythonw.exe":
        candidate = exe.with_name("python.exe")
        if candidate.exists():
            return candidate
    return exe


def launch_command_line(args: Sequence[str], *, console: bool = False) -> str:
    """把一段子命令拼成命令行（自启动脚本与桌面快捷方式共用）。

    console=True 时用带控制台的 python.exe（快捷方式里要看输出、要读输入）。
    """
    frozen = frozen_prefix()
    if frozen is not None:
        prefix = frozen
    else:
        exe = console_python_executable() if console else python_executable()
        prefix = [str(exe), str(run_script())]
    return subprocess.list2cmdline([*prefix, *args])


def log_path() -> Path:
    """旧版自启动载体的重定向落点（database/autostart.log）。

    审查 P3-87：自启动载体已不再重定向到这里；运行日志统一由 logging_setup 写
    database/logs/campusnet-YYYY-MM-DD.log（按天轮转 + 保留天数）。保留该函数
    仅为兼容旧的排查脚本引用。
    """
    return ROOT / "database" / LOG_NAME


# ---------- 各平台路径 ----------


def _windows_startup_dir() -> Path:
    """当前用户的启动文件夹。

    读 APPDATA 而不是走 shell:startup：前者在测试里能直接改环境变量，
    后者要起一个 shell 才知道答案。
    """
    appdata = os.environ.get("APPDATA", "").strip()
    base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    return base / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def _linux_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    return Path(xdg) if xdg else Path.home() / ".config"


def _linux_unit_path() -> Path:
    return _linux_config_dir() / "systemd" / "user" / SYSTEMD_UNIT


def _linux_system_unit_path() -> Path:
    """系统级 systemd 单元落点（README「无需登录」装的 packaging/campusnet.service）。"""
    return Path("/etc/systemd/system") / SYSTEMD_UNIT


def _linux_desktop_path() -> Path:
    return _linux_config_dir() / "autostart" / f"{TASK_NAME}.desktop"


def _macos_plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LAUNCH_AGENT_LABEL}.plist"


def _macos_daemon_plist_path() -> Path:
    """系统级 LaunchDaemon 落点（README「无需登录」装的 packaging 里的 plist）。"""
    return Path("/Library/LaunchDaemons") / f"{LAUNCHDAEMON_LABEL}.plist"


def _windows_launcher_path() -> Path:
    return _windows_startup_dir() / WINDOWS_LAUNCHER


def entry_path() -> Path:
    """当前平台上自启动项的落点。"""
    name = platform_name()
    if name == "windows":
        return _windows_launcher_path()
    if name == "darwin":
        return _macos_plist_path()
    return _linux_unit_path()


# ---------- 文件内容生成 ----------


def windows_launcher_text(host: str = API_HOST, port: int = API_PORT) -> str:
    """Windows 启动项内容。

    用 start 把服务摘出去后台跑：不摘的话这个 .cmd 会一直挂着，
    开机时那个窗口就永远关不掉。

    cd 到仓库根再跑，和用户手动执行 utils\\start.bat 的行为保持一致；
    run.py 自己处理 sys.path，所以这里不需要再设 PYTHONPATH。

    审查 P3-87：不再把输出追加到 database/autostart.log——serve 启动后
    logging_setup 会把 print 双写进 database/logs/ 的按天文件（有保留策略），
    这里再重定向既让每条输出写两遍，又留下一个永不轮转的 autostart.log。
    """
    # 审查 ops-platform-2：cd 的路径里如果有 `%`（目录名带 % 或字面量 %TEMP%），
    # 批处理同样会展开——不转义的话 cd 失败、服务从调用方目录启动，和下面 start
    # 行一样按 .cmd 规则把 % 写成 %%。
    root_literal = str(ROOT).replace("%", "%%")
    # cmd 的 .cmd 里 `%` 在双引号内照样展开（要写 %%）；
    # `& | < > ^` 在双引号内安全。所以每个参数都加引号，并转义 %。
    command = " ".join(
        '"' + item.replace("%", "%%") + '"' for item in launch_command(host, port)
    )
    return (
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        f'cd /d "{root_literal}"\r\n'
        "set PYTHONIOENCODING=utf-8\r\n"
        "set PYTHONUTF8=1\r\n"
        f'start "" {command}\r\n'
    )


def systemd_unit_text(host: str = API_HOST, port: int = API_PORT) -> str:
    """systemd 用户单元内容。

    WantedBy=default.target 而不是 multi-user.target：用户级 systemd
    里 default.target 才对应「这个用户登录后拉起全部服务」。

    Restart=on-failure 负责进程异常退出后的重新拉起；门户登录重试
    由监控循环处理，不把单次认证失败当成进程退出。
    """
    return (
        "[Unit]\n"
        "Description=campusnet auto connect\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"WorkingDirectory={str(ROOT).replace('%', '%%')}\n"
        "Environment=PYTHONIOENCODING=utf-8\n"
        "Environment=PYTHONUTF8=1\n"
        f"ExecStart={' '.join(_systemd_arg(arg) for arg in launch_command(host, port))}\n"
        "Restart=on-failure\n"
        "RestartSec=10\n"
        "\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def _systemd_arg(value: str) -> str:
    """Quote one systemd ExecStart argument, including specifier expansion."""
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    escaped = escaped.replace('%', '%%').replace('$', '$$')
    escaped = escaped.replace('\n', '\\n').replace('\r', '\\r')
    return f'"{escaped}"'


def xdg_desktop_text(host: str = API_HOST, port: int = API_PORT) -> str:
    """没有 systemd 时的退路：XDG autostart。

    桌面环境（GNOME/KDE/XFCE）都会读这个目录，比强依赖 systemd 稳。
    代价是没有失败自动重启，所以只当退路用。
    """
    return (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=campusnet\n"
        "Comment=校园网自动重连\n"
        f"Exec={' '.join(desktop_arg(arg) for arg in launch_command(host, port))}\n"
        f"Path={ROOT}\n"
        "Terminal=false\n"
        "X-GNOME-Autostart-enabled=true\n"
    )


def desktop_arg(value: str) -> str:
    """把一个命令行参数按 Desktop Entry 启动项的规则包成 Exec 里的双引号形式。

    与 shlex.quote 不能互换：Desktop Entry 只认双引号（单引号会被当成参数内容的
    一部分），而 shlex.quote 优先给单引号；反过来这里的 `%%` 在 sh 里又是原样。
    shortcuts.py 生成 .desktop 时用的也是这个函数，两边必须是同一份实现。

    转义只做一层。Exec 是 string 类型的值，读的一方按通用规则解一次转义，
    所以参数里字面的一个反斜杠在文件里写成两个；再套一层就变成四个，解出来
    是两个，路径里平白多出一个反斜杠。
    """
    escaped = value.replace('\\', '\\\\').replace('"', '\\"')
    escaped = escaped.replace('`', '\\`').replace('$', '\\$').replace('%', '%%')
    return '"' + escaped + '"'


def macos_plist_text(host: str = API_HOST, port: int = API_PORT) -> str:
    """LaunchAgent plist 内容。

    RunAtLoad=true 表示用户登录时拉起。当前不配置 KeepAlive；
    网络重连由程序自己的监控循环负责，进程重启策略独立处理。

    审查 P3-87：不再是 StandardOutPath/StandardErrorPath 指向永不轮转的
    database/autostart.log（会与 logging_setup 的按天日志双写），改指 /dev/null；
    运行日志由 logging_setup 写入 database/logs/campusnet-YYYY-MM-DD.log。
    """
    args = "".join(
        f"        <string>{saxutils.escape(item)}</string>\n"
        for item in launch_command(host, port)
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<!-- 运行日志：database/logs/campusnet-YYYY-MM-DD.log（logging_setup 按天写入） -->\n"
        "<dict>\n"
        "    <key>Label</key>\n"
        f"    <string>{LAUNCH_AGENT_LABEL}</string>\n"
        "    <key>ProgramArguments</key>\n"
        "    <array>\n"
        f"{args}"
        "    </array>\n"
        "    <key>WorkingDirectory</key>\n"
        f"    <string>{saxutils.escape(str(ROOT))}</string>\n"
        "    <key>RunAtLoad</key>\n"
        "    <true/>\n"
        "    <key>StandardOutPath</key>\n"
        "    <string>/dev/null</string>\n"
        "    <key>StandardErrorPath</key>\n"
        "    <string>/dev/null</string>\n"
        "    <key>EnvironmentVariables</key>\n"
        "    <dict>\n"
        "        <key>PYTHONIOENCODING</key>\n"
        "        <string>utf-8</string>\n"
        "        <key>PYTHONUTF8</key>\n"
        "        <string>1</string>\n"
        "    </dict>\n"
        "</dict>\n"
        "</plist>\n"
    )


# ---------- 安装 / 卸载 / 状态 ----------


def _write_entry(path: Path, text: str) -> None:
    """原子写入启动项文件。

    先写临时文件再 replace：启动项在下次登录时会被系统读取，
    半截文件会让自启动直接失效，而且失败得毫无提示。
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp")
    try:
        temp.write_text(text, encoding="utf-8", newline="")
        temp.replace(path)
    finally:
        try:
            temp.unlink()
        except OSError:
            pass


def _ensure_data_root() -> str | None:
    """写 Linux/macOS 载体前确保数据目录 ROOT 存在（审查 ops-platform-1）。

    单文件冻结版的 ROOT 是 data_home()（Linux ~/.local/share/campusnet、
    macOS ~/Library/Application Support/campusnet），新机器上还没跑过 setup/serve
    时它并不存在；而 systemd 单元的 WorkingDirectory、plist 的 WorkingDirectory
    只带路径不负责创建目录，目录缺失时 systemd 直接 CHDIR 失败、launchd 报
    EX_CONFIG，开机自启会静默失效。失败返回错误字符串，成功（含已存在）返回 None。
    """
    try:
        ROOT.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return f"{type(exc).__name__}: {exc}"
    return None


def _run_quiet(args: list[str]) -> tuple[bool, str]:
    """跑一条系统命令并合并输出；失败不抛，交给调用方决定怎么报。"""
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        proc = subprocess.run(args, capture_output=True, timeout=20, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    # 调用方按中文关键词判定失败原因（「拒绝访问」「找不到」），必须按控制台
    # 代码页解码；UTF-8 硬解会把这些词全毁掉，判据永远不成立。
    out = decode_bytes(proc.stdout or b"")
    err = decode_bytes(proc.stderr or b"")
    return proc.returncode == 0, (out + err).strip()


def install(
    host: str = API_HOST,
    port: int = API_PORT,
    mode: str = "auto",
    password: str = "",
) -> BootStatus:
    """注册开机自启动。已存在则覆盖，不报错。

    mode="auto" 用各平台的默认载体（Windows 是启动文件夹，属「登录后」语义）；
    mode="task" 在 Windows 上注册计划任务，做到「开机即运行、无需登录」，
    代价是要把当前账户密码交给任务计划程序保存一次。
    """
    name = platform_name()
    if name not in ("windows", "linux", "darwin"):
        return BootStatus(False, False, None, f"不支持的平台：{name}", False)
    if mode != "task" and password:
        # 审查 review8 security-core-1：只有计划任务模式（mode="task"）的 register_task
        # 才会把账户密码交给任务计划程序；auto 模式（及默认载体）用不到密码，
        # 但 auto 重注册分支会把传入的密码经 register_task → Register-ScheduledTask
        # -Password 消费掉。这里直接拒绝，别让密码在非 task 模式下被静默使用。
        return BootStatus(
            True, False, None, "auto 模式不接受账户密码（仅 --mode task 使用）", False
        )
    path = entry_path()
    try:
        launch_args(host, port)
    except ValueError as exc:
        return BootStatus(True, False, path, f"启动参数无效：{exc}", False)
    ok, message = verify_launch()
    if not ok:
        # 装了也起不来：宁可现在报失败，也别让用户重启后才发现没连上。
        return BootStatus(True, False, path, f"启动自检失败：{message}", False)
    if mode == "task":
        if name != "windows":
            return BootStatus(
                True,
                False,
                None,
                "计划任务模式目前只支持 Windows，其它平台请用默认载体",
                False,
            )
        ok, message = register_task(host, port, password)
        if not ok:
            return BootStatus(True, False, None, f"注册计划任务失败：{message}", False)
        # 审查 P3-90：计划任务与启动文件夹 .cmd 并存会让登录时各拉一份服务
        # （第二个进程靠 SingleInstance 锁退出）；任务注册成功后顺手清掉旧 .cmd。
        detail = "已注册计划任务（开机触发，无需登录即运行）"
        launcher = _windows_launcher_path()
        if launcher.exists():
            try:
                launcher.unlink()
                detail += "，已清理启动文件夹里的旧脚本"
            except OSError:
                detail += f"（启动文件夹里还有旧脚本删不掉：{launcher}，请手动删除）"
        return BootStatus(
            True,
            True,
            None,
            detail,
            True,
            effective=True,
        )
    if name == "windows" and task_registered():
        # 审查 ops-platform-8：auto 模式在已有「无需登录」计划任务时不能再写启动文件夹
        # .cmd——那正是旧代码自己随后会警告的「两种载体并存、登录时各拉一份」；
        # 而且旧提示让人「先 bootstart uninstall 再重装」，uninstall 会把计划任务
        # 一起删掉，等于把无需登录的载体换成登录后载体。
        # 审查 ops-platform-5：沿用前必须核对已注册任务的启动参数是不是本次的
        # host/port——改过端口后旧任务仍指向旧端口，不能退 0 说「沿用」。
        # 审查 fix-regressions-4：先查任务启用状态；只有确认任务启用（会运行）时才删
        # 旧 .cmd，被禁用/查不清时保留（或补写）启动文件夹载体，别把唯一能工作的也删了。
        launcher = _windows_launcher_path()
        state = task_enabled()
        expected = task_action(host, port)
        current = task_action_args()
        if current is not None and not _task_action_matches(current, expected):
            # 参数不一致：按本次参数重新注册（auto 没给密码时走 S4U）。
            ok, message = register_task(host, port, password)
            if ok:
                detail = (
                    f"检测到已注册计划任务「{TASK_NAME}」的启动参数与本次 host/port "
                    "不一致，已按本次参数重新注册计划任务（开机触发，无需登录即运行）"
                )
                if launcher.exists():
                    try:
                        launcher.unlink()
                        detail += "；已清理启动文件夹里的旧脚本"
                    except OSError:
                        detail += f"；启动文件夹里还有旧脚本删不掉：{launcher}，请手动删除"
                return BootStatus(True, True, None, detail, True, effective=True)
            detail = (
                f"已注册计划任务「{TASK_NAME}」的启动参数指向旧的 host/port"
                f"（与本次 {host}:{port} 不一致），自动重新注册失败：{message}；"
                "请用管理员权限执行 bootstart install --mode task 按新参数重注册"
                f"（或先 schtasks /Delete /TN {TASK_NAME} /F 再重装）"
            )
            return BootStatus(True, False, None, detail, False, effective=False)
        detail = (
            f"已注册计划任务「{TASK_NAME}」（开机触发，无需登录即运行），"
            "沿用现有计划任务"
        )
        if current is None:
            detail += "（无法读取该计划任务的启动参数，未能核对 host/port 是否与本次一致）"
        if state is True:
            # 审查 ops-platform-8：只有确认任务启用（真的会运行）时才说「不再写启动
            # 文件夹载体」；state 为 False/None 的分支下面还会写入/保留 .cmd，
            # 提前写这句会让同一条 detail 前后矛盾。
            detail += "，不再写启动文件夹载体"
            if launcher.exists():
                try:
                    launcher.unlink()
                    detail += "；已清理启动文件夹里的旧脚本"
                except OSError:
                    detail += f"；启动文件夹里还有旧脚本删不掉：{launcher}，请手动删除"
            return BootStatus(True, True, None, detail, True, effective=True)
        # state 为 False（任务被禁用）或 None（无法确认是否启用）：任务不会/不确定会
        # 运行，不能把启动文件夹载体删掉——保留并按本次 host/port 补写（或改写），
        # 登录后仍能拉起服务（审查 fix-regressions-4）。
        launcher_ok = True
        try:
            existed = launcher.exists()
            _write_entry(launcher, windows_launcher_text(host, port))
            launcher_note = (
                "；保留了启动文件夹里的登录脚本（登录后仍会拉起）"
                if existed
                else "；已补写启动文件夹登录脚本（登录后仍会拉起）"
            )
        except OSError as exc:
            # 审查 ops-platform-3：任务被禁用/状态未知 + 启动文件夹也写不进去，两个载体
            # 都不会拉起服务——必须报失败（installed/success=False，CLI 退出码 1），
            # 不能退回「已写入」。
            launcher_ok = False
            launcher_note = (
                f"；启动文件夹脚本写入失败：{type(exc).__name__}: {exc}，"
                "登录后不会自启，请手动检查该目录权限"
            )
        if state is False:
            # 计划任务被禁用时沿用不等于生效：如实报，别再把「已注册」说成会运行。
            detail += (
                "；但该计划任务已被禁用——开机时不会运行，"
                f"用 schtasks /Change /TN {TASK_NAME} /ENABLE 启用，"
                "或重新执行 bootstart install --mode task"
            )
        else:
            detail += "；但无法确认该计划任务是否已启用，请在任务计划程序里确认"
        if not launcher_ok:
            return BootStatus(
                True, False, launcher, detail + launcher_note, False, effective=False
            )
        # 审查 ops-platform-6：启动文件夹登录脚本写入成功时它在本机确实会拉起服务
        # （登录后），与「无计划任务」分支（上面的启动文件夹路径）口径一致；
        # 计划任务被禁用/状态未知只是「开机即用」不成立，不等于不会生效。
        return BootStatus(True, True, None, detail + launcher_note, True, effective=True)
    systemctl = shutil.which("systemctl") if name == "linux" else None
    desktop_note = ""
    if name in ("linux", "darwin"):
        # 审查 ops-platform-1：载体里的 WorkingDirectory / Path 指向 ROOT，写之前
        # 先把它建出来，否则冻结版新机上开机自启会静默失效。
        root_error = _ensure_data_root()
        if root_error is not None:
            return BootStatus(
                True,
                False,
                path,
                f"无法创建数据目录 {ROOT}：{root_error}；未写入自启动载体"
                "（载体里的工作目录指向该目录，目录不存在时开机启动会失败）",
                False,
            )
    try:
        if name == "windows":
            _write_entry(path, windows_launcher_text(host, port))
        elif name == "darwin":
            _write_entry(path, macos_plist_text(host, port))
        else:
            if systemctl:
                # 审查 P3-86：root / SSH 会话常没有用户级 systemd 总线（缺
                # XDG_RUNTIME_DIR），systemctl --user 会报 Failed to connect to bus。
                # 先探测，别先写文件留下「失败却已落盘」的半截 unit。
                ok, message = _run_quiet([systemctl, "--user", "show-environment"])
                if not ok:
                    return BootStatus(
                        True,
                        False,
                        path,
                        f"无法连接 systemd 用户总线：{message}；未写入单元文件。"
                        "root/SSH 会话请改在桌面会话里安装，或用系统级单元 "
                        "packaging/campusnet.service",
                        False,
                    )
                _write_entry(path, systemd_unit_text(host, port))
                ok, message = _run_quiet([systemctl, "--user", "daemon-reload"])
                if not ok:
                    return BootStatus(True, False, path, f"daemon-reload 失败：{message}", False)
                ok, message = _run_quiet([systemctl, "--user", "enable", SYSTEMD_UNIT])
                if not ok:
                    # 单元文件写成了但 enable 失败：把状态如实带出去，
                    # 不能让用户以为已经装好。
                    return BootStatus(
                        True, False, path, f"单元已写入但 enable 失败：{message}", False
                    )
                # 审查 ops-platform-10：以前无 systemd 时的退路载体（XDG autostart）
                # 不清理，登录时会被 desktop 与 user unit 各拉起一份服务；status 又
                # 先查 desktop，SSH 下会把已启用的 unit 误报成「不会被执行」。
                old_desktop = _linux_desktop_path()
                if old_desktop.exists():
                    try:
                        old_desktop.unlink()
                        desktop_note = "；已清理旧的 XDG 登录自启动"
                    except OSError as exc:
                        desktop_note = (
                            f"；旧的 XDG 登录自启动删不掉：{old_desktop}"
                            f"（{type(exc).__name__}: {exc}），"
                            "请手动删除，否则登录时会重复拉起"
                        )
            elif is_wsl():
                # WSL 没有桌面会话，XDG autostart 不会被读取：写了等于没写。
                return BootStatus(
                    True,
                    False,
                    _linux_desktop_path(),
                    "WSL 环境既没有 systemd 也没有桌面会话，自启动项不会被执行；"
                    "如确需自启，请先开启 WSL 的 systemd，再用 systemd --user + linger",
                    False,
                )
            else:
                path = _linux_desktop_path()
                _write_entry(path, xdg_desktop_text(host, port))
    except OSError as exc:
        return BootStatus(True, False, path, f"写入失败：{type(exc).__name__}: {exc}", False)
    effective, note = True, ""
    if name == "linux":
        if systemctl:
            if is_wsl():
                note = "（WSL 的 systemd 需手动开启，且要 linger 才能无人登录启动）"
            else:
                # 用户级单元的天花板就是「登录后启动」，不是没装好。不说清楚，
                # 用户在「重启后停在登录界面」这个场景里会以为已经生效了。
                note = f"（登录后才会拉起；{unattended_hint()}）"
            note = f"{note}{desktop_note}"
        else:
            effective = has_desktop_session()
            if effective:
                note = f"（登录后才会拉起；{unattended_hint()}）"
            else:
                note = "（当前没有桌面会话，XDG autostart 不会被读取）"
    elif name in ("windows", "darwin"):
        # macOS 原来这里什么都不加：LaunchAgent 明明是登录后才跑，却报成光秃秃的
        # 「已注册开机自启动」，与 verify() 的说法对不上。
        login_note = f"（登录后才会拉起；{unattended_hint()}）"
        note = f"{note}{login_note}" if note else login_note
    return BootStatus(
        True, True, path, f"已注册开机自启动{note}", True, effective=effective
    )


def _system_carrier_leftover(name: str) -> tuple[Path, str] | None:
    """系统级载体是否还在，以及需 root 的手动移除命令（审查 ops-platform-9）。

    status()/verify() 认 /etc/systemd/system 的单元与 /Library/LaunchDaemons 的
    LaunchDaemon（审查 P2-54），但 uninstall 只能删用户级位置。系统级载体存在时
    必须明确说「还需 root 手动移除」，不能报成「未安装开机自启动」。
    """
    if name == "linux":
        unit = _linux_system_unit_path()
        if unit.exists():
            return unit, (
                f"系统级 systemd 单元仍在（{unit}），需 root 手动移除："
                f"sudo systemctl disable --now {SYSTEMD_UNIT} && "
                f"sudo rm {unit} && sudo systemctl daemon-reload"
            )
    if name == "darwin":
        daemon = _macos_daemon_plist_path()
        if daemon.exists():
            return daemon, (
                f"系统级 LaunchDaemon 仍在（{daemon}），需 root 手动移除："
                f"sudo launchctl bootout system/{LAUNCHDAEMON_LABEL}; "
                f"sudo rm {daemon}"
            )
    return None


def uninstall() -> BootStatus:
    """移除开机自启动。没装过也算成功——幂等比报错更符合预期。"""
    name = platform_name()
    if name not in ("windows", "linux", "darwin"):
        return BootStatus(False, False, None, f"不支持的平台：{name}", False)
    task_removed = False
    if name == "windows" and task_registered():
        ok, message = delete_task()
        if not ok:
            return BootStatus(True, True, None, f"删除计划任务失败：{message}", False)
        task_removed = True
    paths = [entry_path()]
    if name == "linux":
        # 两种载体都清掉：用户可能先用 systemd 装、后来环境没了退到 desktop，
        # 只删一个会留下另一份在暗处继续拉起服务。
        paths = [_linux_unit_path(), _linux_desktop_path()]

    warnings: list[str] = []
    unit_path = _linux_unit_path()
    unit_existed = name == "linux" and unit_path.exists()
    if unit_existed:
        systemctl = shutil.which("systemctl")
        if systemctl:
            ok, message = _run_quiet([systemctl, "--user", "disable", SYSTEMD_UNIT])
            if not ok:
                # 审查 P3-86：无用户 bus 时 disable 必失败，但不能卡在这里不删文件；
                # 记下警告继续清理载体，并给出手动清理启用链接的命令。
                warnings.append(
                    f"disable 失败：{message}（可稍后手动执行 "
                    f"systemctl --user disable {SYSTEMD_UNIT}）"
                )

    removed: list[Path] = []
    for path in paths:
        try:
            if path.exists():
                path.unlink()
                removed.append(path)
        except OSError as exc:
            return BootStatus(True, True, path, f"删除失败：{type(exc).__name__}: {exc}", False)

    if unit_existed:
        systemctl = shutil.which("systemctl")
        if systemctl and not unit_path.exists():
            ok, message = _run_quiet([systemctl, "--user", "daemon-reload"])
            if not ok:
                detail = f"启动项已删除，但 daemon-reload 失败：{message}"
                if warnings:
                    detail += "；" + "；".join(warnings)
                return BootStatus(True, False, unit_path, detail, False)

    suffix = ("；" + "；".join(warnings)) if warnings else ""
    leftover = _system_carrier_leftover(name)
    if leftover is not None:
        # 审查 ops-platform-9：系统级载体删不掉（需 root），但也不能报「未安装」。
        leftover_path, hint = leftover
        prior = "已移除用户级自启动；" if (removed or task_removed) else ""
        return BootStatus(True, True, leftover_path, f"{prior}{hint}{suffix}", False)
    if removed:
        return BootStatus(True, False, removed[0], "已移除开机自启动" + suffix)
    if task_removed:
        return BootStatus(True, False, None, "已移除开机自启动的计划任务")
    return BootStatus(True, False, None, "未安装开机自启动")


def _linux_system_unit_status() -> BootStatus | None:
    """探测系统级单元 /etc/systemd/system/campusnet.service（审查 P2-54）。

    README 的「无需登录」路径装的是它（packaging/campusnet.service），不是
    用户级载体。只认用户级位置会把已经生效的系统级部署报成「未安装」。
    文件不存在返回 None。
    """
    unit = _linux_system_unit_path()
    if not unit.exists():
        return None
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return BootStatus(
            True,
            False,
            unit,
            "系统级单元存在，但无法确认启用状态：未找到 systemctl",
            True,
            effective=False,
            no_login=True,
        )
    ok, message = _run_quiet([systemctl, "is-enabled", SYSTEMD_UNIT])
    enabled = ok and message.strip() == "enabled"
    active_ok, active_message = _run_quiet([systemctl, "is-active", SYSTEMD_UNIT])
    active = active_ok and active_message.strip() == "active"
    if enabled:
        detail = (
            "已启用系统级 systemd 单元（开机即运行，无需登录）"
            if active
            else "系统级 systemd 单元已启用，但当前未在运行（systemctl status campusnet.service 查看）"
        )
    elif active:
        detail = "系统级 systemd 单元正在运行，但未设为开机启用（sudo systemctl enable campusnet）"
    else:
        detail = f"系统级单元存在但未确认启用：{message or active_message}"
    return BootStatus(
        True, enabled or active, unit, detail, True, effective=enabled, no_login=True
    )


def _macos_daemon_status() -> BootStatus | None:
    """探测系统级 LaunchDaemon（审查 P2-54）；文件不存在返回 None。"""
    path = _macos_daemon_plist_path()
    if not path.exists():
        return None
    launchctl = shutil.which("launchctl")
    if not launchctl:
        return BootStatus(
            True,
            True,
            path,
            "已安装系统级 LaunchDaemon，但未找到 launchctl，无法确认加载状态",
            True,
            effective=False,
            no_login=True,
        )
    ok, message = _run_quiet([launchctl, "print", f"system/{LAUNCHDAEMON_LABEL}"])
    if ok:
        return BootStatus(
            True,
            True,
            path,
            "已启用系统级 LaunchDaemon（开机即运行，无需登录）",
            True,
            effective=True,
            no_login=True,
        )
    return BootStatus(
        True,
        True,
        path,
        f"已安装系统级 LaunchDaemon，但当前未加载：{message or 'launchctl print 失败'}",
        True,
        effective=False,
        no_login=True,
    )


def status() -> BootStatus:
    """查询当前是否已注册。"""
    name = platform_name()
    if name not in ("windows", "linux", "darwin"):
        return BootStatus(False, False, None, f"不支持的平台：{name}")
    if name == "windows" and task_registered():
        detail = f"已注册计划任务「{TASK_NAME}」（开机触发，无需登录）"
        effective = True
        # 审查 ops-platform-8：被禁用的计划任务 schtasks /Query 同样返回 0，
        # 不能只看存在性——禁用后开机不会运行，installed 仍是 True 但 effective 为 False。
        # 审查 ops-platform-9：查不到启用状态（None）时按「未知」处理，不能默认已生效。
        enabled_state = task_enabled()
        if enabled_state is False:
            effective = False
            detail = (
                f"已注册计划任务「{TASK_NAME}」，但已被禁用——开机时不会运行；"
                f"用 schtasks /Change /TN {TASK_NAME} /ENABLE 启用，"
                "或重新执行 bootstart install --mode task"
            )
        elif enabled_state is None:
            effective = False
            detail = (
                f"已注册计划任务「{TASK_NAME}」（开机触发，无需登录），"
                "但无法确认启用状态（schtasks / PowerShell 都没给出可识别结果）——"
                "请在任务计划程序里确认它没有被禁用"
            )
        # 审查 P3-90：两种载体并存时不能只报任务，启动文件夹里的旧脚本也要点出来。
        # 审查 fix-regressions-4：任务被禁用/状态未知时，启动文件夹脚本不是「多余的
        # 重复载体」，而是当前唯一会在登录后拉起服务的载体，别再建议删它。
        launcher = _windows_launcher_path()
        if launcher.exists():
            if enabled_state is True:
                detail += (
                    f"；启动文件夹里还有旧的登录脚本（{launcher}），"
                    "登录后会重复拉起，建议删除它，或重跑 bootstart install"
                    "（会保留计划任务并清理旧脚本）"
                )
            else:
                detail += (
                    f"；启动文件夹里的登录脚本（{launcher}）仍会在登录后拉起服务"
                )
        return BootStatus(
            True,
            True,
            None,
            detail,
            True,
            effective=effective,
            no_login=True,
        )
    if name == "linux":
        # 审查 P2-54：系统级单元（开机即运行）优先于用户级载体。
        system = _linux_system_unit_status()
        if system is not None and system.installed and system.effective:
            return system
        desktop = _linux_desktop_path()
        unit = _linux_unit_path()
        # 审查 ops-platform-10：用户单元与 XDG 并存时先看 user unit（与系统级
        # 优先一致）；旧顺序先查 desktop，SSH 下会把已启用的 unit 报成不会执行。
        if unit.exists():
            systemctl = shutil.which("systemctl")
            if not systemctl:
                return BootStatus(
                    True,
                    False,
                    unit,
                    "单元存在，但无法确认启用状态：未找到 systemctl",
                    True,
                    effective=False,
                )
            ok, message = _run_quiet([systemctl, "--user", "is-enabled", SYSTEMD_UNIT])
            enabled = ok and message.strip() == "enabled"
            if enabled:
                detail = f"已启用 systemd 登录自启动；{unattended_hint()}"
                if desktop.exists():
                    detail += (
                        f"；另外还有旧的 XDG 登录自启动（{desktop}），"
                        "登录时会重复拉起，建议删除或重装"
                    )
                return BootStatus(True, True, unit, detail, True, effective=True)
            # 单元未启用但旧的 XDG 载体还在：退到下面如实报 desktop，别一处都不认。
            if not desktop.exists():
                return BootStatus(
                    True, False, unit, f"单元未确认启用：{message}", True, effective=False
                )
        if desktop.exists():
            effective = has_desktop_session()
            detail = (
                "已注册 XDG 登录自启动"
                if effective
                else "已写入 XDG autostart，但当前环境没有桌面会话，登录时不会被执行"
            )
            return BootStatus(True, True, desktop, detail, True, effective=effective)
        if system is not None:
            # 系统级单元存在但未启用/未在运行：如实报它的状态，别说「未安装」。
            return system
        hint = "未安装开机自启动"
        if is_wsl() and not shutil.which("systemctl"):
            hint = (
                "未安装；且当前是 WSL 环境（没有 systemd 与桌面会话），"
                "装 XDG autostart 也不会被执行"
            )
        return BootStatus(True, False, _linux_unit_path(), hint, True, effective=False)
    daemon = _macos_daemon_status() if name == "darwin" else None
    if daemon is not None and daemon.effective:
        return daemon
    path = entry_path()
    if path.exists():
        detail = "已注册开机自启动"
        if name == "windows":
            detail = f"已注册开机自启动（启动文件夹，登录后才会拉起；{unattended_hint()}）"
        elif name == "darwin":
            # 原来这里只说「已注册开机自启动」，而 verify() 明说 LaunchAgent 只在
            # 图形会话里跑——两处口径不一致，用户会以为重启后无人登录也能连上。
            detail = f"已注册 LaunchAgent（登录后才会运行；{unattended_hint()}）"
        return BootStatus(True, True, path, detail)
    if daemon is not None:
        return daemon
    return BootStatus(True, False, path, "未安装开机自启动", True, effective=False)


def _verify_linux_system_unit() -> tuple[bool, str]:
    """用运行事实验证系统级单元是否真的在开机后拉起（审查 P2-54）。"""
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False, "系统级单元已安装，但未找到 systemctl，暂无法确认是否生效"
    ok_enabled, enabled_out = _run_quiet([systemctl, "is-enabled", SYSTEMD_UNIT])
    enabled = ok_enabled and enabled_out.strip() == "enabled"
    ok_active, active_out = _run_quiet([systemctl, "is-active", SYSTEMD_UNIT])
    active = ok_active and active_out.strip() == "active"
    if enabled and active:
        return True, "系统级 systemd 单元已启用并在运行——无需登录自启已生效"
    if enabled:
        return False, "系统级单元已启用，但当前未在运行（systemctl status campusnet.service）——排查进程为何退出"
    if active:
        return False, "系统级单元在运行，但未设为开机启用——执行 sudo systemctl enable campusnet"
    tail = enabled_out or active_out
    return False, (
        "系统级单元存在但未启用也未运行——执行 sudo systemctl enable --now campusnet"
        + (f"（{tail}）" if tail else "")
    )


def _last_run_is_never(run: str) -> bool:
    """计划任务的 LastRunTime 是否表示「从未运行过」。

    审查 ops-platform-7：从未运行过的任务返回 1999-11-30T00:00:00（不是空值），
    部分环境还可能是 [datetime]::MinValue（0001-01-01）。2000 年以前一律当未运行。
    """
    year = (run or "").strip()[:4]
    return year.isdigit() and int(year) < 2000


#: 计划任务上次运行结果里表示「运行中」与「已有实例在跑、新触发被拒」的码。
#: 审查 ops-platform-3：实测 Windows 11 + MultipleInstances=IgnoreNew 下，开机触发
#: 拉起任务后，登录触发再来会被任务计划程序拒绝（0x800710E0），而 LastRunTime 会
#: 被更新成那一次触发的时间、状态仍是 Running——只看 RUN>=BOOT 会把它当成普通运行。
TASK_RESULT_RUNNING = 0x41301
TASK_RESULT_REFUSED = 0x800710E0


def _parse_task_facts(output: str) -> dict[str, str]:
    """把 verify 的 PowerShell 脚本输出的 KEY=VALUE 行解析成字典。"""
    facts: dict[str, str] = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().upper()
        if key:
            facts[key] = value.strip()
    return facts


def _utc_second(stamp: str) -> str:
    """把 ISO-8601 UTC 时间戳截到秒，供字符串比较用。

    PowerShell 输出的时间戳带 7 位小数，而任务计划的 LastRunTime 精度只到秒
    （小数部分恒为 .0000000）。直接比完整字符串时，同一秒内发生的登录触发会
    因为 .0000000 小于登录时间的 .0476590 被误判成「早于登录」；截到秒再比，
    同一秒一律按「不早于」处理，宁可说未证实。
    """
    return (stamp or "").strip()[:19]


def verify() -> tuple[bool, str]:
    """自证「无需登录即运行」到底有没有真的生效。

    「已写入」不等于「会生效」——这正是 status() 里 effective 字段要表达的差异，
    但它只能靠静态判断。这里拿运行事实说话：

    - Windows task 模式：同时看计划任务的「上次运行时间」「上次运行结果」
      「任务状态」「有没有启用的开机（AtStartup）触发器」和「最近一次交互登录时间」。
      光比 LastRunTime 与开机时间不够（审查 ops-platform-3）：任务同时注册了
      AtLogOn 触发器，登录触发也会刷新 LastRunTime；启动失败（0x80070002 路径失效、
      0x8007052E 凭据保存错误）同样会刷新 LastRunTime。所以还要求 LastTaskResult
      正常、开机触发器存在且启用，并且能归因到开机触发而不是登录触发。
    - Linux systemd：linger 打开后 user 管理器才会在开机时启动并常驻，
      这是「未登录也运行」的前提；否则只是登录时启动。用户单元本身还必须
      已启用并在运行（systemctl --user is-enabled / is-active，审查 ops-platform-1），
      只看 linger 会把被 disable 的单元错报成已生效。系统级单元本身就是
      开机启动，看 is-enabled / is-active 即可（审查 P2-54）。
    - macOS：LaunchDaemon（system 域）才不依赖图形会话，LaunchAgent 做不到。

    返回 (是否已验证生效, 一句话结论)。查不到事实时宁可说「未证实」，不假装成功。
    """
    name = platform_name()
    if name == "windows":
        if not task_registered():
            return False, "未安装「无需登录」的计划任务（先跑 bootstart install --mode task）"
        exe = powershell_exe()
        if not exe:
            return False, "找不到 powershell，无法读取任务运行时间"
        script = (
            "$b = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime;"
            f"$t = Get-ScheduledTask -TaskName {_ps_quote(TASK_NAME)}"
            " -ErrorAction SilentlyContinue;"
            f"$i = Get-ScheduledTaskInfo -TaskName {_ps_quote(TASK_NAME)}"
            " -ErrorAction SilentlyContinue;"
            # 审查 ops-platform-7：从未运行过的任务 LastRunTime 不是 $null，而是
            # 1999-11-30T00:00:00（COM 时间零点附近），旧写法会走 RUN 分支被误判成
            # 「运行早于开机，请重新安装」。2000 年以前一律当「尚未运行」。
            "if ($i -and $i.LastRunTime -and $i.LastRunTime.Year -ge 2000) {"
            "  Write-Output ('BOOT=' + $b.ToUniversalTime().ToString('o'));"
            "  Write-Output ('RUN=' + $i.LastRunTime.ToUniversalTime().ToString('o'));"
            # 审查 ops-platform-3：把归因所需的事实一并带回来——上次运行结果
            # （0/0x41301 正常，0x80070002/0x8007052E 等是启动失败）、任务状态
            # （Disabled 已禁用 / Running 运行中）、启用的开机触发器数量、最近一次
            # 交互登录时间（用来说明任务是不是开机触发而不是登录触发拉起的）。
            "  Write-Output ('RESULT=' + ('{0:X8}' -f $i.LastTaskResult));"
            "  if ($t) { Write-Output ('STATE=' + $t.State) } else { Write-Output 'STATE=' };"
            "  $bt = 0;"
            "  if ($t) {"
            "    $bt = @($t.Triggers | Where-Object {"
            "      $_.CimClass.CimClassName -eq 'MSFT_TaskBootTrigger'"
            "      -and $_.Enabled -ne $false }).Count"
            "  };"
            "  Write-Output ('BOOTTRIG=' + $bt);"
            "  $lg = Get-CimInstance Win32_LogonSession -ErrorAction SilentlyContinue |"
            "    Where-Object { $_.LogonType -in 2,10,11 -and $_.StartTime } |"
            "    Sort-Object StartTime -Descending | Select-Object -First 1;"
            "  if ($lg) {"
            "    Write-Output ('LOGON=' + $lg.StartTime.ToUniversalTime().ToString('o'))"
            "  } else { Write-Output 'LOGON=' }"
            "} else { Write-Output 'NOT_RUN' }"
        )
        ok, output = _run_powershell_script(script)
        if not ok or not output.strip():
            return False, "任务已注册，但读取运行记录失败，暂无法自证"
        if "NOT_RUN" in output:
            return False, "任务已注册，但开机后尚未运行过——重启一次后再跑本命令验证"
        facts = _parse_task_facts(output)
        boot = facts.get("BOOT", "")
        run = facts.get("RUN", "")
        if not boot or not run:
            return False, "读取到的时间格式不对，暂无法自证"
        # 审查 ops-platform-7 的 Python 兜底：旧脚本/其它来源可能直接把 1999-11-30
        # 当作 RUN 传回来，同样按「尚未运行」而不是「请重新安装」。
        if _last_run_is_never(run):
            return False, "任务已注册，但开机后尚未运行过——重启一次后再跑本命令验证"
        state = facts.get("STATE", "").strip().lower()
        if state == "disabled":
            return False, (
                f"计划任务「{TASK_NAME}」已被禁用，开机时不会运行——"
                f"用 schtasks /Change /TN {TASK_NAME} /ENABLE 启用，"
                "或重新执行 bootstart install --mode task"
            )
        result_text = facts.get("RESULT", "").strip()
        if not result_text:
            return False, "任务已注册，但读不到上次运行结果（LastTaskResult），暂无法自证"
        try:
            result = int(result_text, 16)
        except ValueError:
            return False, "读到的上次运行结果格式不对，暂无法自证"
        if result == TASK_RESULT_REFUSED:
            # 这个码是任务已在运行时又来了一个触发请求、被 IgnoreNew 拒绝（实测见
            # TASK_RESULT_REFUSED 注释）。只有状态确实是运行中才算「仍在跑」；
            # 不在运行却收到拒绝，不能当成功。
            if state not in ("running", "queued"):
                return False, (
                    f"上次运行结果 0x{result:08X}（触发被拒）且任务当前未在运行——"
                    "未生效，请重新安装或查看任务计划程序历史"
                )
        elif result not in (0, TASK_RESULT_RUNNING):
            return False, (
                f"上次运行结果 0x{result:08X}（启动失败，常见 0x80070002 路径失效、"
                "0x8007052E 凭据保存错误）——任务虽被触发过但没跑起来，请重新安装"
            )
        boottrig_text = facts.get("BOOTTRIG", "").strip()
        if not boottrig_text:
            return False, "读不到任务的开机触发器信息，暂无法确认是不是开机触发"
        try:
            boottrig = int(boottrig_text)
        except ValueError:
            boottrig = 0
        if boottrig < 1:
            return False, (
                "任务没有启用的开机（AtStartup）触发器——只剩登录触发，"
                "重启后不登录不会运行，请重新安装"
            )
        # 时间戳同为 ISO-8601 UTC，截到秒后的字符串比较等价于时间比较。
        if _utc_second(run) < _utc_second(boot):
            return False, "任务上一次运行早于本次开机——很可能没有按预期触发，请重新安装"
        if result == TASK_RESULT_REFUSED:
            # 登录时那次触发被拒 ⇒ 那一瞬间已有实例在跑 ⇒ 实例早于登录（开机触发拉起的）。
            return True, (
                "任务在本次开机后持续运行（上次触发因已有实例在运行被忽略）"
                "——无需登录自启已生效"
            )
        logon = facts.get("LOGON", "").strip()
        if logon and _utc_second(run) >= _utc_second(logon):
            return False, (
                "任务上次运行不早于最近一次交互登录——可能是登录触发或手动启动拉起的，"
                "无法证明开机即运行；重启后先不要登录再跑本命令验证"
            )
        return True, "任务在本次开机后已运行且结果正常——无需登录自启已生效"

    if name == "linux":
        # 审查 P2-54：README 装的是系统级单元，先认它（不依赖 linger）。
        # 审查 ops-platform-5：系统级单元存在但未启用/未运行时不能就此打住——
        # status() 会继续看用户级单元 / desktop，verify 也必须同优先级：系统单元
        # 确实生效才提前返回；否则存在用户级单元就继续验证它，别在双载体机器上
        # 报出与 status 相反、还劝人启用系统单元（会与用户单元抢实例锁）的结论。
        system_unit_exists = _linux_system_unit_path().exists()
        system_verify: tuple[bool, str] | None = None
        if system_unit_exists:
            system_verify = _verify_linux_system_unit()
            if system_verify[0]:
                return system_verify
        unit = _linux_unit_path()
        desktop = _linux_desktop_path()
        xdg_verify = (
            False,
            "已写入 XDG 登录自启动（登录后才会运行），不能证明无需登录；"
            f"{unattended_hint()}",
        )
        if not unit.exists():
            # 审查 ops-platform-7：与 status() 对齐——系统单元没生效、用户单元也没装，
            # 但 XDG autostart 在时 status 报「已注册 XDG 登录自启动」；verify 不能
            # 反过来劝人启用系统单元（会和 XDG 双载体抢实例锁）。
            if desktop.exists():
                return xdg_verify
            if system_verify is not None:
                # 只有系统级载体：如实报它的验证结论（与以前一致）。
                return system_verify
            return False, "未安装 systemd 单元（先跑 bootstart install）"
        # 审查 ops-platform-1：以前只看 linger=yes 就报「已验证生效」，可 unit 被
        # disable（或根本没跑起来）时开机根本不会拉起；同一状态下 status() 会先查
        # systemctl --user is-enabled 报「单元未确认启用」，verify 却说已生效。这里与
        # status 同口径：先 is-enabled，再 is-active，最后才看 linger。
        systemctl = shutil.which("systemctl")
        if not systemctl:
            return False, "单元已装，但未找到 systemctl，无法确认是否已启用"
        ok_enabled, enabled_out = _run_quiet(
            [systemctl, "--user", "is-enabled", SYSTEMD_UNIT]
        )
        enabled = ok_enabled and enabled_out.strip() == "enabled"
        if not enabled:
            # status() 在用户单元未启用、旧 XDG 载体还在时如实报 desktop（1330-1337 行），
            # verify 同口径：别让用户去启用 unit 与 XDG 双载体并存、各拉一份服务。
            if desktop.exists():
                return xdg_verify
            tail = enabled_out.strip() or "未确认"
            return False, (
                f"systemd 用户单元未启用：{tail}——执行 "
                f"systemctl --user enable {SYSTEMD_UNIT}（或重跑 bootstart install）"
            )
        ok_active, active_out = _run_quiet(
            [systemctl, "--user", "is-active", SYSTEMD_UNIT]
        )
        active = ok_active and active_out.strip() == "active"
        loginctl = shutil.which("loginctl")
        if not loginctl:
            return False, "未找到 loginctl，无法确认 linger 状态"
        user = os.environ.get("USER", "") or os.environ.get("USERNAME", "")
        ok, out = _run_quiet([loginctl, "show-user", user, "-p", "Linger"])
        linger_on = ok and "Linger=yes" in out
        if not linger_on:
            return False, "systemd 单元已启用，但 linger 未开启（登录后才启动）——用 loginctl enable-linger 开启"
        if not active:
            return False, (
                "systemd 用户单元已启用且 linger 已开，但当前未在运行"
                f"（{active_out.strip() or 'inactive'}）——"
                f"systemctl --user status {SYSTEMD_UNIT} 查看"
            )
        return True, "systemd user 单元已启用、linger 已开且正在运行——未登录时也会在开机后启动"

    if name == "darwin":
        # 审查 P2-54：README 装的是系统级 LaunchDaemon，先认它。
        daemon = _macos_daemon_plist_path()
        if daemon.exists():
            launchctl = shutil.which("launchctl")
            if not launchctl:
                return False, "已安装 LaunchDaemon，但未找到 launchctl，暂无法自证"
            ok, _output = _run_quiet([launchctl, "print", f"system/{LAUNCHDAEMON_LABEL}"])
            if ok:
                return True, "系统级 LaunchDaemon 已加载——无需登录自启已生效"
            return False, (
                "已安装 LaunchDaemon，但当前未加载——执行 "
                "sudo launchctl load -w /Library/LaunchDaemons/com.campusnet.daemon.plist"
            )
        plist = _macos_plist_path()
        if plist.exists():
            # LaunchAgent 写在 ~/Library/LaunchAgents，只在图形会话里跑；
            # 真正的「未登录也运行」要 /Library/LaunchDaemons + root。这里如实说明差异。
            return False, (
                "已安装 LaunchAgent（登录后才会运行）；"
                "要做到未登录也运行需改用 LaunchDaemon 并以 root 安装"
            )
        return False, "未安装自启动（先跑 bootstart install）"

    return False, f"不支持的平台：{name}"


def activate(status_result: BootStatus) -> str:
    """把结果翻成一句给用户看的话，避免调用方各写一遍。"""
    suffix = f"（{status_result.path}）" if status_result.path else ""
    if not status_result.success:
        return f"开机自启动操作失败：{status_result.detail}{suffix}"
    if not status_result.supported:
        return f"当前系统不支持自动配置开机自启动：{status_result.detail}"
    if status_result.installed:
        if not status_result.effective:
            return (
                f"开机自启动已写入，但在本机不会生效：{status_result.detail}{suffix}"
            )
        return f"开机自启动已开启{suffix}"
    if status_result.path:
        return f"开机自启动未开启：{status_result.detail}{suffix}"
    return f"开机自启动未开启：{status_result.detail}"
