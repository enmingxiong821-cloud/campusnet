"""为每种用法生成桌面快捷方式，省掉记命令。

Windows 生成 .lnk（PowerShell + WScript.Shell），macOS/Linux 生成可执行脚本。
交互式命令一律包一层「保留窗口」：双击后窗口一闪而过、看不到报错，
是这类工具最常见的劝退点。
"""

from __future__ import annotations

import base64
import os
import shlex
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .bootstart import (
    desktop_arg,
    launch_command_line,
    platform_name,
    powershell_env,
    ps_quote,
    python_executable,
)
from .charset import decode_bytes
from .paths import ROOT, frozen_prefix


@dataclass(frozen=True)
class Shortcut:
    name: str
    args: tuple[str, ...]
    hint: str = ""


#: 覆盖现在的每一种用法；新增子命令后在这里加一行即可。
#: 桌面只留一个入口：打开菜单，其余操作在里面选。
#: 注册开机自启需要管理员权限，菜单会主动提出提权重试，所以不必再单独开一个快捷方式。
DEFAULT_SHORTCUTS: tuple[Shortcut, ...] = (
    Shortcut("校园网自连", ("menu",), "启动服务、打开控制台、检测、自检、开关机都在里面"),
)

#: 早期版本生成过的快捷方式，重新生成时顺手清掉，避免桌面越攒越多。
LEGACY_NAMES: tuple[str, ...] = (
    "启动校园网服务",
    "打开控制台",
    "立即检测网络",
    "查看自检报告",
    "查看多端访问",
    "查看运行日志",
    "远程关机",
    "远程重启",
    "注册开机自启-无需登录",
    "注册开机自启-无需登录(需管理员)",
)


def run_script() -> Path:
    return ROOT / "utils" / "run.py"


def _windows_desktop() -> Path | None:
    """桌面真实位置：OneDrive 开了「备份桌面」后它会挪到 OneDrive\\Desktop。

    `USERPROFILE\\Desktop` 那时多半已不存在，照着拼出来的快捷方式会落在
    一个没人看得见的新目录里。注册表里这个值是 shell 自己用的那份。
    """
    try:
        import winreg
    except ImportError:  # 非 Windows 上跑测试
        return None
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            raw = str(winreg.QueryValueEx(key, "Desktop")[0])
    except OSError:
        return None
    # 值是 REG_EXPAND_SZ，里面可能还是 %USERPROFILE% 这样的变量。
    path = os.path.expandvars(raw).strip()
    if not path:
        return None
    candidate = Path(path)
    return candidate if candidate.is_dir() else None


def _xdg_desktop() -> Path | None:
    """按 XDG 配置取桌面目录：中文系统上它常是「桌面」而不是 Desktop。"""
    config_home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(config_home) if config_home else Path.home() / ".config"
    try:
        text = (base / "user-dirs.dirs").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("XDG_DESKTOP_DIR="):
            continue
        value = line.split("=", 1)[1].strip().strip('"').replace("$HOME", str(Path.home()))
        # `XDG_DESKTOP_DIR="$HOME/"` 是「关掉桌面目录」的标准写法，
        # 照它拼出来会把快捷方式丢到家目录根部。
        if not value or Path(value) == Path.home():
            return None
        return Path(value)
    return None


def desktop_dir(platform: str | None = None) -> Path:
    """桌面目录；platform 参数供测试注入，避免为了测试去改全局的 os.name。"""
    if platform is None:
        # 只有真正在跑的时候才去问系统：注入平台时（测试）只验拼路径的兜底。
        platform = platform_name()
        resolved = (
            _windows_desktop()
            if platform == "windows"
            else _xdg_desktop()
            if platform == "linux"
            else None
        )
        if resolved is not None:
            return resolved
    if platform == "windows":
        profile = os.environ.get("USERPROFILE", "").strip()
        base = Path(profile) if profile else Path.home()
        return base / "Desktop"
    return Path.home() / "Desktop"


def _remove_legacy(directory: Path) -> list[str]:
    """删掉早期版本留下的快捷方式（只删我们自己生成的那几个名字）。"""
    removed: list[str] = []
    for name in LEGACY_NAMES:
        for suffix in (".lnk", ".desktop", ".command"):
            target = directory / f"{name}{suffix}"
            if target.exists():
                try:
                    target.unlink()
                    removed.append(target.name)
                except OSError:
                    pass
    return removed


def _ps_quote(text: str) -> str:
    """PowerShell 单引号字符串的转义（与 bootstart.ps_quote 同一份实现，含弯引号）。"""
    return ps_quote(text)


def _encoded_command(script: str) -> str:
    """把 PowerShell 脚本编码成 -EncodedCommand 的参数（UTF-16LE + base64）。

    审查 ops-platform-3：.lnk 的 Arguments 由 Shell 原样拼到 powershell.exe 命令行
    后面，不经过 list2cmdline 转义；脚本里 cmd /k 需要的双引号会在 powershell.exe
    的命令行解析里被剥掉，带空格路径的提权命令被打散。-EncodedCommand 的参数只有
    base64 字符，没有引号可剥。
    """
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


def elevated_powershell_arguments(script: str) -> str:
    """自我提权快捷方式里 powershell.exe 的命令行参数（-EncodedCommand 载荷）。"""
    return "-NoProfile -EncodedCommand " + _encoded_command(script)


def _escape_cmd_command_line(command: str) -> str:
    """转义一条 cmd.exe 命令行里的 %（以及引号外会被吃掉的 ^）。

    审查 ops-platform-3：上一版（security-surface-6）按批处理文件的规则把 % 写成
    %%——那是 .bat 的转义，而 .lnk 的 cmd /k、elevate_command_line 的 cmd /c 接的是
    **命令行**，%% 不会被还原成 %：含单个 % 的路径（100%）被改成 100%%，含 %TEMP%
    的路径照旧被展开。命令行的转义符是脱字符 ^：
    - 引号外：% 写成 ^%，^ 本身双写；
    - 引号内：cmd 的 ^ 是字面量（实测 `echo "a^%X^%b"` 原样把 ^ 打出来），
      必须先闭合引号、写 ^%，再重新打开引号。
    实测 cmd.exe：`"C:\\100"^%"TEMP"^%` 到达子进程的正是字面量 `C:\\100%TEMP%`；
    配合 _cmd_command 外层再包的一对引号（cmd /? 规则 2 会先剥掉它们）成立。

    审查 ops-platform-1：引号外的 & 也必须转义成 ^&。仓库放在含 &（无空格）的
    路径下（如 C:\\a&b\\repo）时，list2cmdline 不会给它加引号；外层引号被
    cmd /? 规则 2 剥掉后，& 变成命令分隔符，路径被截成半截命令
    （C:\\...\\python.exe: can't open file ...\\a）。引号内的 & 是字面量，保持原样。
    `2>&1` / `>&2` 这类句柄复制里的 & 紧跟 >，属于重定向语法，也要原样保留，
    否则 stderr 会被重定向到名为「&1」的文件。
    引号外的 | > < 不在这里转义：调用方（cli/net.py 的提权）本来就靠这些
    重定向符把输出写入日志文件（Windows 文件名也不允许 | < >）。
    """
    escaped: list[str] = []
    in_quotes = False
    previous = ""
    for char in str(command):
        if char == '"':
            in_quotes = not in_quotes
            escaped.append(char)
        elif char == "%":
            escaped.append('"^%"' if in_quotes else "^%")
        elif char == "^" and not in_quotes:
            escaped.append("^^")
        elif char == "&" and not in_quotes:
            # 紧跟 > 的 & 是句柄复制（2>&1），不转义；其余引号外的 &（路径里的
            # 目录名、或被当命令分隔符的 &）一律 ^& 转成字面量。
            escaped.append(char if previous == ">" else "^&")
        else:
            escaped.append(char)
        previous = char
    return "".join(escaped)


def _cmd_command(switch: str, command: str) -> str:
    """把一条命令拼成 cmd.exe 的 /c 或 /k 参数，并再包一层双引号。

    审查 ops-platform-1 / ops-platform-2：cmd.exe 的引号规则（cmd /? 规则 2）
    规定 /C、/K 后面的剩余串如果以引号开头且不止两个引号，会无条件剥掉首尾
    一对引号。list2cmdline 生成的两条路径都含空格时正好有 4 个引号，剥完
    "C:\\Program Files\\..." 就被截成 C:\\Program，命令根本起不来。外层再包
    一对引号后，cmd 剥掉的正好是这层壳，里面的命令行原样保留。

    审查 ops-platform-3（security-surface-6 / security-surface-13 的回归）：
    命令行里的 % 不能用 %% 转义（那是批处理规则，命令行里 %% 原样留存），
    改用 _escape_cmd_command_line 的脱字符写法，实测 cmd.exe 还原出原始参数。
    """
    return switch + ' "' + _escape_cmd_command_line(command) + '"'


def _wrap_cmd_switch(arguments: str) -> str:
    """给 /c、/k 后面的命令补上 cmd.exe 需要的外层引号（其它参数原样返回）。"""
    stripped = str(arguments).strip()
    low = stripped.lower()
    if low.startswith("/c "):
        return _cmd_command(stripped[:2], stripped[3:])
    if low.startswith("/k "):
        return _cmd_command(stripped[:2], stripped[3:])
    return str(arguments)


def elevate_command_line(arguments: str) -> str:
    """把一条命令行包成「以管理员身份运行」的 PowerShell 片段（执行时弹 UAC）。

    两处要用：生成自我提权的快捷方式（写成 .lnk 的参数），以及菜单里当场提权重跑。
    引号转义只留这一份——两边各转一次，就容易有一边悄悄转错，
    而转错的后果是提权之后跑的不是原来那条命令，在界面上很难看出来。
    这里顺带处理 cmd /c、cmd /k 的引号剥除规则：调用方照旧传 "/c " +
    命令行，含空格路径的那一层引号由这里统一补上（审查 ops-platform-2）。
    """
    return (
        "Start-Process -Verb RunAs -FilePath 'cmd.exe' -ArgumentList "
        + _ps_quote(_wrap_cmd_switch(arguments))
    )


def _run_powershell(script: str) -> tuple[bool, str]:
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe:
        return False, "找不到 powershell，无法创建 Windows 快捷方式"
    kwargs: dict[str, object] = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        # 审查 P3-92：补回 PowerShell 自带模块目录，避免 PSModulePath 被改坏时
        # WScript.Shell / New-Item 等加载失败。
        proc = subprocess.run(
            [exe, "-NoProfile", "-NonInteractive", "-Command", script],
            capture_output=True,
            timeout=60,
            env=powershell_env(),
            **kwargs,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    output = decode_bytes((proc.stdout or b"") + (proc.stderr or b""))
    if proc.returncode != 0:
        return False, output.strip() or f"powershell 退出码 {proc.returncode}"
    return True, ""


def create_windows(shortcuts: tuple[Shortcut, ...], directory: Path) -> tuple[bool, str]:
    """在当前用户桌面生成 .lnk；用 cmd /k 包一层，双击后能看到输出。"""
    python = str(python_executable())
    script = [
        "$ErrorActionPreference = 'Stop';",
        "$W = New-Object -ComObject WScript.Shell;",
        f"$dir = {_ps_quote(str(directory))};",
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null;",
    ]
    for item in shortcuts:
        # cmd /k 里要能看输出、能敲菜单：用带控制台的 python.exe 而不是 pythonw
        command = launch_command_line(item.args, console=True)
        script.append(
            "$s = $W.CreateShortcut([IO.Path]::Combine($dir, "
            + _ps_quote(item.name + ".lnk")
            + "));"
            + "$s.TargetPath = "
            + _ps_quote("cmd.exe")
            + ";$s.Arguments = "
            + _ps_quote(_cmd_command("/k", command))
            + ";$s.WorkingDirectory = "
            + _ps_quote(str(ROOT))
            + ";$s.Description = "
            + _ps_quote(item.hint or item.name)
            + ";$s.IconLocation = "
            + _ps_quote(python)
            + ";$s.Save();"
        )
    ok, message = _run_powershell("".join(script))
    if not ok:
        return False, message
    return True, f"已创建 {len(shortcuts)} 个快捷方式：{directory}"


def create_windows_elevated(
    shortcuts: tuple[Shortcut, ...], directory: Path
) -> tuple[bool, str]:
    """生成会自我提权的快捷方式（双击弹 UAC），用于必须管理员权限的动作。"""
    script = [
        "$ErrorActionPreference = 'Stop';",
        "$W = New-Object -ComObject WScript.Shell;",
        f"$dir = {_ps_quote(str(directory))};",
        "New-Item -ItemType Directory -Force -Path $dir | Out-Null;",
    ]
    for item in shortcuts:
        command = launch_command_line(item.args, console=True)
        inner = elevate_command_line("/k " + command)
        script.append(
            "$s = $W.CreateShortcut([IO.Path]::Combine($dir, "
            + _ps_quote(item.name + ".lnk")
            + "));"
            + "$s.TargetPath = "
            + _ps_quote("powershell.exe")
            + ";$s.Arguments = "
            + _ps_quote(elevated_powershell_arguments(inner))
            + ";$s.WorkingDirectory = "
            + _ps_quote(str(ROOT))
            + ";$s.Description = "
            + _ps_quote(item.hint or item.name)
            + ";$s.Save();"
        )
    ok, message = _run_powershell("".join(script))
    if not ok:
        return False, message
    return True, f"已创建 {len(shortcuts)} 个需管理员的快捷方式：{directory}"


def create_posix(
    shortcuts: tuple[Shortcut, ...], directory: Path, *, darwin: bool
) -> tuple[bool, str]:
    # 审查 P2-56：Linux/macOS 桌面不可写（sudo 运行、只读 home、XDG 指向不可写
    # 路径）时 mkdir/write_text/chmod 会抛 OSError；这里逐个接住并返回
    # (False, 原因)，别让 setup / 菜单直接 traceback 中断后续自检步骤。
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return False, f"无法创建快捷方式目录（{directory}）：{type(exc).__name__}: {exc}"
    # 审查 ops-platform-1：Linux 的 .desktop 写了 Path={ROOT}（macOS 的 .command
    # 也 cd 到 ROOT），单文件冻结版新机上 data_home 还没被 Store 创建，桌面环境
    # 启动时工作目录不存在会直接起不来。与 bootstart.install 同口径先把它建出来。
    try:
        ROOT.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return False, f"无法创建工作目录（{ROOT}）：{type(exc).__name__}: {exc}"
    created: list[str] = []
    for item in shortcuts:
        # 冻结运行时没有 utils/run.py 可指，前缀必须走 frozen_prefix()（= 单文件自身）。
        # 也不能复用 launch_command_line：它按 Windows 规则加引号（list2cmdline），
        # 在 sh 里碰上带空格的路径会解析错，所以要自己 shlex.quote。
        prefix = frozen_prefix() or [str(python_executable()), str(run_script())]
        command = " ".join(shlex.quote(part) for part in [*prefix, *item.args])
        if darwin:
            path = directory / f"{item.name}.command"
            body = f"#!/bin/sh\ncd {shlex.quote(str(ROOT))}\n{command}\n"
        else:
            path = directory / f"{item.name}.desktop"
            body = (
                "[Desktop Entry]\n"
                "Type=Application\n"
                f"Name={item.name}\n"
                f"Comment={item.hint or item.name}\n"
                # Exec 不能用上面那份 shlex 引号：Desktop Entry 只认双引号，
                # 单引号会被当成参数内容的一部分，于是安装路径一带空格，
                # 桌面环境就会拿着一个带单引号的路径去启动，双击毫无反应。
                f"Exec={' '.join(desktop_arg(part) for part in [*prefix, *item.args])}\n"
                f"Path={ROOT}\n"
                "Terminal=true\n"
            )
        try:
            path.write_text(body, encoding="utf-8")
            path.chmod(0o755)
        except OSError as exc:
            return False, (
                f"创建快捷方式 {item.name} 失败（{directory}）：{type(exc).__name__}: {exc}"
            )
        created.append(path.name)
    return True, f"已创建 {len(created)} 个快捷方式：{directory}"


def create(
    directory: Path | str | None = None, *, platform: str | None = None
) -> tuple[bool, str]:
    """生成快捷方式；platform 参数供测试注入。"""
    name = platform or platform_name()
    # 传 platform 而不是 name：后者永远非空，desktop_dir 会以为这是测试注入、
    # 跳过注册表/XDG 查询，OneDrive 备份桌面那条修复就永远不生效。
    target = Path(directory).expanduser() if directory else desktop_dir(platform)
    removed = _remove_legacy(target)
    if name == "windows":
        ok, message = create_windows(DEFAULT_SHORTCUTS, target)
        if ok and removed:
            message += f"（顺手清理了 {len(removed)} 个旧快捷方式）"
        return ok, message
    if name in ("darwin", "linux"):
        try:
            ok, message = create_posix(DEFAULT_SHORTCUTS, target, darwin=name == "darwin")
        except OSError as exc:
            # 审查 P2-56：create() 对外契约是 (bool, str)，再兜最后一层。
            return False, f"创建快捷方式失败：{type(exc).__name__}: {exc}"
        if ok and removed:
            message += f"（顺手清理了 {len(removed)} 个旧快捷方式）"
        return ok, message
    return False, f"不支持的平台：{name}"


def _selftest() -> None:  # pragma: no cover - 仅用于人工确认
    print(create(None))


if __name__ == "__main__":  # pragma: no cover
    _selftest()
    sys.exit(0)
