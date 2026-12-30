"""快捷方式生成与多端访问信息。"""

from __future__ import annotations

import json
import os
import re
import subprocess
import webbrowser
from pathlib import Path

import pytest
from campusnet import access as access_mod
from campusnet import cli as cli_mod
from campusnet import shortcuts as shortcuts_mod

# ---------- 快捷方式 ----------


def test_desktop_has_exactly_one_shortcut() -> None:
    """桌面只留一个入口：其余操作都在菜单里选。"""
    assert len(shortcuts_mod.DEFAULT_SHORTCUTS) == 1
    entry = shortcuts_mod.DEFAULT_SHORTCUTS[0]
    assert entry.name == "校园网自连"
    assert entry.args == ("menu",)


def test_legacy_names_cover_old_shortcuts() -> None:
    """旧版本生成过的名字要留下来，才能在重新生成时清掉。"""
    for legacy in ("启动校园网服务", "打开控制台", "远程关机"):
        assert legacy in shortcuts_mod.LEGACY_NAMES


def test_create_linux_writes_desktop_entries(tmp_path: Path) -> None:
    ok, message = shortcuts_mod.create(tmp_path, platform="linux")

    assert ok is True
    assert "快捷方式" in message
    files = sorted(item.name for item in tmp_path.iterdir())
    assert len(files) == len(shortcuts_mod.DEFAULT_SHORTCUTS)
    entry = tmp_path / "校园网自连.desktop"
    text = entry.read_text(encoding="utf-8")
    assert "Type=Application" in text
    assert "menu" in text
    assert "Terminal=true" in text
    if os.name == "posix":
        assert entry.stat().st_mode & 0o111


def test_create_macos_writes_command_scripts(tmp_path: Path) -> None:
    ok, _ = shortcuts_mod.create(tmp_path, platform="darwin")

    assert ok is True
    script = (tmp_path / "校园网自连.command").read_text(encoding="utf-8")
    assert script.startswith("#!/bin/sh")
    assert "menu" in script


def test_create_windows_calls_powershell(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scripts: list[str] = []
    monkeypatch.setattr(
        shortcuts_mod,
        "_run_powershell",
        lambda script: (scripts.append(script) or (True, "")),
    )

    ok, message = shortcuts_mod.create(tmp_path, platform="windows")

    assert ok is True
    assert "快捷方式" in message
    assert len(scripts) == 1
    assert "WScript.Shell" in scripts[0]
    for item in shortcuts_mod.DEFAULT_SHORTCUTS:
        assert item.name + ".lnk" in scripts[0]
    # 交互式命令要包一层 cmd /k，否则双击后窗口一闪而过看不到报错
    assert "/k " in scripts[0]


def test_create_cleans_up_legacy_shortcuts(tmp_path: Path) -> None:
    """桌面上的旧快捷方式要在重新生成时被清掉，不能越攒越多。"""
    for legacy in ("启动校园网服务", "远程关机"):
        (tmp_path / f"{legacy}.desktop").write_text("old", encoding="utf-8")

    ok, message = shortcuts_mod.create(tmp_path, platform="linux")

    assert ok is True
    assert "清理了 2 个旧快捷方式" in message
    assert not (tmp_path / "启动校园网服务.desktop").exists()
    assert not (tmp_path / "远程关机.desktop").exists()


def test_create_rejects_unknown_platform(tmp_path: Path) -> None:
    ok, message = shortcuts_mod.create(tmp_path, platform="plan9")

    assert ok is False
    assert "plan9" in message


# ---------- 平台与失败分支（F2）----------


def test_desktop_dir_uses_userprofile_on_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    assert shortcuts_mod.desktop_dir(platform="windows") == tmp_path / "Desktop"


def test_desktop_dir_falls_back_to_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """USERPROFILE 没设（或被清空）时回落到 home，不能拼出相对路径。"""
    monkeypatch.setenv("USERPROFILE", "")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    fallback = shortcuts_mod.desktop_dir(platform="windows")

    assert fallback.name == "Desktop"
    assert fallback.is_absolute()


def test_xdg_desktop_dir_reads_user_dirs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """中文 Linux 的桌面目录叫「桌面」，写死 Desktop 会落到看不见的目录。"""
    config = tmp_path / "config"
    config.mkdir()
    (config / "user-dirs.dirs").write_text(
        'XDG_DESKTOP_DIR="$HOME/桌面"\n', encoding="utf-8"
    )
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))

    assert shortcuts_mod._xdg_desktop() == Path.home() / "桌面"


def test_xdg_desktop_dir_disabled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    config = tmp_path / "config"
    config.mkdir()
    (config / "user-dirs.dirs").write_text('XDG_DESKTOP_DIR="$HOME/"\n', encoding="utf-8")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(config))

    assert shortcuts_mod._xdg_desktop() is None


def test_remove_legacy_skips_unremovable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """删不掉的旧快捷方式只是跳过，不能让整次生成失败。"""
    target = tmp_path / "启动校园网服务.lnk"
    target.write_text("old", encoding="utf-8")

    def boom(self, *args, **kwargs):
        raise OSError("文件被占用")

    monkeypatch.setattr(Path, "unlink", boom)

    assert shortcuts_mod._remove_legacy(tmp_path) == []


def test_ps_quote_escapes_single_quotes() -> None:
    assert shortcuts_mod._ps_quote("it's") == "'it''s'"


def test_ps_quote_escapes_curly_single_quotes() -> None:
    """审查 security-surface-5：PowerShell 把 U+2018–U+201B 也当单引号定界符，
    不双写的话值里的弯引号会提前闭合字符串，后面的文本被当代码执行。"""
    for quote in ("\u2018", "\u2019", "\u201a", "\u201b"):
        assert shortcuts_mod._ps_quote("a" + quote + "b") == "'a" + quote * 2 + "b'"


def test_cmd_command_escapes_percent_for_command_line() -> None:
    """审查 ops-platform-3：.lnk 的 cmd /k 是命令行不是批处理——%% 不会被还原成 %
    （旧 security-surface-6 的修法把含单个 % 的路径改成 100%%，%VAR% 也照旧展开）。
    命令行的转义符是 ^：引号内先闭合引号写 ^%、再重新打开引号。"""
    single = '"C:\\100%\\python.exe" "C:\\repo\\utils\\run.py" menu'
    escaped = shortcuts_mod._cmd_command("/k", single)
    assert escaped == '/k ""C:\\100"^%"\\python.exe" "C:\\repo\\utils\\run.py" menu"'
    assert "%%" not in escaped

    var = '"C:\\100%TEMP%\\python.exe" "C:\\repo\\utils\\run.py" menu'
    assert shortcuts_mod._cmd_command("/k", var) == (
        '/k ""C:\\100"^%"TEMP"^%"\\python.exe" "C:\\repo\\utils\\run.py" menu"'
    )


def test_create_windows_escapes_percent_in_lnk_arguments(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """审查 ops-platform-3：安装/解释器路径含 %VAR% 形态时，写进 .lnk 的
    cmd /k 参数要用命令行转义（^%），不能按批处理规则写 %%。"""
    command = '"C:\\100%TEMP%\\python.exe" "C:\\repo\\utils\\run.py" menu'
    scripts: list[str] = []
    monkeypatch.setattr(
        shortcuts_mod,
        "_run_powershell",
        lambda script: (scripts.append(script) or (True, "")),
    )
    monkeypatch.setattr(
        shortcuts_mod, "launch_command_line", lambda args, console=False: command
    )

    ok, _ = shortcuts_mod.create_windows(shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path)

    assert ok is True
    arguments = _extract_lnk_arguments(scripts[0])
    assert "%%" not in arguments
    assert '\\100"^%"TEMP"^%' in arguments
    assert arguments == shortcuts_mod._cmd_command("/k", command)


def test_cmd_escaped_command_line_reaches_child_literally(tmp_path: Path) -> None:
    """审查 ops-platform-3 的实测回归：把 _cmd_command 的输出原样交给真实 cmd.exe，
    含单个 % 与 %TEMP% 形态的路径必须原样（逐字符）到达子进程，不能被展开或改写。"""
    if os.name != "nt":
        pytest.skip("需要 cmd.exe 才能验证命令行转义")
    import json
    import sys

    # tests-quality-10：用 pytest 的 tmp_path（自动回收），别用 mkdtemp 在 %TEMP% 留垃圾。
    work = tmp_path / "work"
    work.mkdir()
    helper = work / "argv.py"
    out = work / "out.json"
    helper.write_text(
        "import json, pathlib, sys\n"
        f"pathlib.Path({str(out)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n",
        encoding="utf-8",
    )
    argv = [
        r"C:\Program Files\100%\python.exe",
        r"C:\Program Files\100%TEMP%\a%b%PATH%c\x.exe",
        "plain%",
        "%TEMP%",
    ]
    inner = subprocess.list2cmdline([sys.executable, str(helper), *argv])
    arguments = shortcuts_mod._cmd_command("/c", inner)
    assert arguments.startswith('/c "')
    # .lnk 的 Arguments 就是 switch + 外层引号包住的命令行，原样交给 cmd.exe
    proc = subprocess.run("cmd.exe /d " + arguments, capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode("mbcs", errors="replace")
    assert json.loads(out.read_text(encoding="utf-8")) == argv


def test_run_powershell_without_exe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shortcuts_mod.shutil, "which", lambda _name: None)

    ok, message = shortcuts_mod._run_powershell("echo 1")

    assert ok is False
    assert "找不到 powershell" in message


def test_run_powershell_reports_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shortcuts_mod.shutil, "which", lambda _name: "powershell")

    def boom(*args, **kwargs):
        raise OSError("spawn failed")

    monkeypatch.setattr(shortcuts_mod.subprocess, "run", boom)

    ok, message = shortcuts_mod._run_powershell("echo 1")

    assert ok is False
    assert "OSError" in message


def test_run_powershell_reports_nonzero_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shortcuts_mod.shutil, "which", lambda _name: "powershell")
    monkeypatch.setattr(
        shortcuts_mod.subprocess,
        "run",
        lambda *a, **k: _proc(1, "拒绝访问"),
    )

    ok, message = shortcuts_mod._run_powershell("echo 1")

    assert ok is False
    assert "拒绝访问" in message


def test_create_windows_wraps_cmd_k_command_in_quotes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """审查 ops-platform-1：python 与仓库路径同时含空格时 cmd /k 要再包一层引号。

    否则 cmd.exe 按规则 2 剥掉首尾引号，第一条路径被截成 C:\\Program，
    双击快捷方式直接报「不是内部或外部命令」。
    """
    command = subprocess.list2cmdline(
        [
            r"C:\Program Files\Python312\python.exe",
            r"C:\Users\A B\Desktop\校园网自连\utils\run.py",
            "menu",
        ]
    )
    assert command.count('"') == 4
    scripts: list[str] = []
    monkeypatch.setattr(
        shortcuts_mod,
        "_run_powershell",
        lambda script: (scripts.append(script) or (True, "")),
    )
    monkeypatch.setattr(
        shortcuts_mod,
        "python_executable",
        lambda: Path(r"C:\Program Files\Python312\python.exe"),
    )
    monkeypatch.setattr(
        shortcuts_mod, "launch_command_line", lambda args, console=False: command
    )

    ok, _ = shortcuts_mod.create_windows(shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path)

    assert ok is True
    arguments = _extract_lnk_arguments(scripts[0])
    assert arguments == '/k "' + command + '"'
    assert arguments.startswith('/k ""C:\\Program Files')


def test_create_windows_elevated_wraps_cmd_k_command(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    command = subprocess.list2cmdline(
        [
            r"C:\Program Files\Python312\python.exe",
            r"C:\Users\A B\Desktop\校园网自连\utils\run.py",
            "menu",
        ]
    )
    scripts: list[str] = []
    monkeypatch.setattr(
        shortcuts_mod,
        "_run_powershell",
        lambda script: (scripts.append(script) or (True, "")),
    )
    monkeypatch.setattr(
        shortcuts_mod, "launch_command_line", lambda args, console=False: command
    )

    ok, _ = shortcuts_mod.create_windows_elevated(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path
    )

    assert ok is True
    arguments = _extract_lnk_arguments(scripts[0])
    # 审查 ops-platform-3：.lnk 的 Arguments 改走 -EncodedCommand，解码后要还是
    # 同一条提权脚本（内层 cmd /k 的双引号不能经 Shell 命令行解析丢一次）。
    decoded = _decode_encoded_arguments(arguments)
    assert decoded == shortcuts_mod.elevate_command_line("/k " + command)
    assert '""C:\\Program Files' in decoded


def test_elevate_command_line_wraps_c_cmd_with_spaces() -> None:
    """审查 ops-platform-2：/c 后带重定向的含空格命令行必须再包一层引号。"""
    inner = (
        r'"C:\Program Files\Python312\python.exe" '
        r'"C:\Users\A B\Desktop\校园网自连\utils\run.py" tune --fix '
        r'> "C:\Temp\campusnet_tune_elevated.log" 2>&1'
    )

    line = shortcuts_mod.elevate_command_line("/c " + inner)

    wrapped = '/c "' + inner + '"'
    assert line == (
        "Start-Process -Verb RunAs -FilePath 'cmd.exe' -ArgumentList "
        + shortcuts_mod._ps_quote(wrapped)
    )
    assert wrapped.startswith('/c ""C:\\Program Files')
    assert wrapped.endswith('2>&1"')


def test_elevate_command_line_wraps_k_and_leaves_other_arguments() -> None:
    command = subprocess.list2cmdline(
        [
            r"C:\Program Files\Python312\python.exe",
            r"C:\Users\A B\run.py",
            "menu",
        ]
    )

    line = shortcuts_mod.elevate_command_line("/k " + command)

    assert shortcuts_mod._ps_quote('/k "' + command + '"') in line
    plain = "Start-Process foo"
    assert shortcuts_mod._ps_quote(plain) in shortcuts_mod.elevate_command_line(plain)
    # 审查 ops-platform-3：走这条路的 cmd 命令同样按命令行规则转义 %（^% 而不是 %%）
    percent = shortcuts_mod.elevate_command_line("/k cmd %TEMP%")
    assert "^%TEMP^%" in percent
    assert "%%TEMP%%" not in percent


def _extract_lnk_arguments(script: str) -> str:
    match = re.search(r"\$s\.Arguments = '((?:[^']|'')*)'", script)
    assert match is not None
    return match.group(1).replace("''", "'")


def _decode_encoded_arguments(arguments: str) -> str:
    """把 -NoProfile -EncodedCommand <base64> 还原成 PowerShell 脚本文本。"""
    import base64

    prefix = "-NoProfile -EncodedCommand "
    assert arguments.startswith(prefix), arguments[:60]
    return base64.b64decode(arguments[len(prefix):].strip()).decode("utf-16-le")


def test_elevated_shortcut_arguments_survive_raw_powershell_command_line(
    tmp_path: Path,
) -> None:
    """审查 ops-platform-3：Shell 启动 .lnk 的 powershell.exe 时把 Arguments 原样
    拼到命令行（不经 list2cmdline 转义），旧的 -Command 写法会把脚本里的双引号剥掉。
    用真实 powershell.exe 以原始命令行跑 -EncodedCommand，验证含空格路径的双引号
    原样到达脚本。"""
    import shutil

    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe or os.name != "nt":
        pytest.skip("需要 Windows PowerShell 才能复现原始命令行解析")
    out = tmp_path / "parsed.txt"
    expected = (
        "Start-Process -Verb RunAs -FilePath 'cmd.exe' -ArgumentList "
        "'/k \"\"C:\\Program Files\\Python312\\python.exe\"\" "
        "\"\"C:\\Users\\A B\\Desktop\\校园网自连\\utils\\run.py\"\" menu\"'"
    )
    script = (
        "$x = '" + expected.replace("'", "''") + "'; [IO.File]::WriteAllText('"
        + str(out).replace("'", "''") + "', $x, [Text.Encoding]::UTF8)"
    )
    arguments = shortcuts_mod.elevated_powershell_arguments(script)
    assert " " not in arguments.split(" ", 2)[2]  # 载荷只有 base64，没有可被剥的引号

    proc = subprocess.run(f'"{exe}" {arguments}', capture_output=True, timeout=60)

    assert proc.returncode == 0, proc.stderr.decode("mbcs", errors="replace")
    assert out.read_text(encoding="utf-8-sig").strip() == expected


def test_run_powershell_reports_empty_output_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(shortcuts_mod.shutil, "which", lambda _name: "powershell")
    monkeypatch.setattr(shortcuts_mod.subprocess, "run", lambda *a, **k: _proc(2, ""))

    ok, message = shortcuts_mod._run_powershell("echo 1")

    assert ok is False
    assert "退出码 2" in message


def test_create_windows_propagates_failure(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        shortcuts_mod, "_run_powershell", lambda script: (False, "需要管理员")
    )

    ok, message = shortcuts_mod.create(tmp_path, platform="windows")

    assert ok is False
    assert message == "需要管理员"


def test_create_windows_elevated_uses_runas(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scripts: list[str] = []
    monkeypatch.setattr(
        shortcuts_mod,
        "_run_powershell",
        lambda script: (scripts.append(script) or (True, "")),
    )

    ok, message = shortcuts_mod.create_windows_elevated(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path
    )

    assert ok is True
    assert "管理员" in message
    assert "-EncodedCommand" in scripts[0]
    arguments = _extract_lnk_arguments(scripts[0])
    assert "RunAs" in _decode_encoded_arguments(arguments)


def test_create_windows_elevated_propagates_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(shortcuts_mod, "_run_powershell", lambda script: (False, "被拒绝"))

    ok, message = shortcuts_mod.create_windows_elevated(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path
    )

    assert ok is False
    assert message == "被拒绝"


def test_create_posix_cleans_legacy(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """macOS/Linux 分支也要报告清理结果，不能只有 Windows 报。"""
    (tmp_path / "打开控制台.command").write_text("old", encoding="utf-8")

    ok, message = shortcuts_mod.create(tmp_path, platform="darwin")

    assert ok is True
    assert "清理了 1 个旧快捷方式" in message


def _proc(returncode: int, text: str):  # noqa: ANN202
    from types import SimpleNamespace

    return SimpleNamespace(
        returncode=returncode, stdout=text.encode(), stderr=b""
    )


def test_cli_shortcut_prints_result(tmp_path: Path, capsys) -> None:  # noqa: ANN001
    code = cli_mod.main(["shortcut", "--dir", str(tmp_path), "--platform", "linux"])

    assert code == 0
    assert "快捷方式" in capsys.readouterr().out


def test_cli_shortcut_reports_failure(capsys) -> None:  # noqa: ANN001
    code = cli_mod.main(["shortcut", "--platform", "plan9"])

    assert code == 1
    assert "失败" in capsys.readouterr().err


# ---------- 多端访问 ----------


def test_access_report_lists_addresses_and_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(access_mod, "lan_ip", lambda: "192.168.1.23")
    monkeypatch.setattr(access_mod, "tailscale_ip", lambda: "100.64.0.9")
    monkeypatch.setattr(access_mod, "token_text", lambda: "TESTTOKEN")

    text = "\n".join(access_mod.report(host="0.0.0.0", port=2268))

    assert "http://127.0.0.1:2268" in text
    assert "http://192.168.1.23:2268" in text
    assert "http://100.64.0.9:2268" in text
    assert "TESTTOKEN" in text


def test_access_report_warns_when_loopback_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(access_mod, "lan_ip", lambda: "")
    monkeypatch.setattr(access_mod, "tailscale_ip", lambda: "")
    monkeypatch.setattr(access_mod, "token_text", lambda: "T")

    text = "\n".join(access_mod.report(host="127.0.0.1", port=2268))

    assert "只监听本机" in text


def test_cli_access_prints_report(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    monkeypatch.setattr(access_mod, "lan_ip", lambda: "")
    monkeypatch.setattr(access_mod, "tailscale_ip", lambda: "")
    monkeypatch.setattr(access_mod, "token_text", lambda: "T")

    assert cli_mod.main(["access"]) == 0

    assert "控制台令牌" in capsys.readouterr().out


def test_tailscale_status_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(access_mod.shutil, "which", lambda _name: None)

    assert access_mod.tailscale_status()["installed"] is False


def test_tailscale_status_parses_json(monkeypatch: pytest.MonkeyPatch) -> None:
    class Result:
        returncode = 0
        stdout = json.dumps(
            {
                "Self": {
                    "HostName": "dorm-pc",
                    "DNSName": "dorm-pc.tail12345.ts.net",
                    "TailscaleIPs": ["100.64.0.9", "fd7a::1"],
                },
                "CurrentTailnet": {"Name": "tail12345.ts.net"},
                "Peer": {"node1": {}, "node2": {}},
            }
        ).encode()

    monkeypatch.setattr(access_mod.shutil, "which", lambda _name: "tailscale")
    monkeypatch.setattr(access_mod.subprocess, "run", lambda *a, **k: Result())

    status = access_mod.tailscale_status()

    assert status["installed"] is True
    assert status["logged_in"] is True
    assert status["tailnet"] == "tail12345"
    assert status["ip"] == "100.64.0.9"
    assert status["peers"] == 2


def _fake_status(**overrides):  # noqa: ANN003
    base = {
        "installed": False,
        "running": False,
        "logged_in": False,
        "tailnet": "",
        "hostname": "",
        "ip": "",
        "peers": 0,
    }
    base.update(overrides)
    return base


def test_guide_missing_tailscale(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(access_mod, "tailscale_status", lambda: _fake_status())
    monkeypatch.setattr(access_mod, "lan_ip", lambda: "")

    text = "\n".join(access_mod.guide())

    assert "缺这一步" in text
    assert "winget" in text


def test_guide_logged_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        access_mod,
        "tailscale_status",
        lambda: _fake_status(installed=True, running=True, logged_in=True,
                             tailnet="tail12345", ip="100.64.0.9", peers=3),
    )
    monkeypatch.setattr(access_mod, "lan_ip", lambda: "192.168.1.23")

    text = "\n".join(access_mod.guide())

    assert "tailnet=tail12345" in text
    assert "对端 3 台" in text
    assert "http://100.64.0.9:2268" in text


def test_cli_access_guide(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        access_mod, "guide", lambda host="127.0.0.1", port=2268: ["三步走"]
    )

    assert cli_mod.main(["access", "--guide"]) == 0

    assert "三步走" in capsys.readouterr().out


# ---------- console / logs ----------


def test_cli_console_opens_browser(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    opened: list[str] = []
    monkeypatch.setattr(webbrowser, "open", lambda url: opened.append(url) or True)

    assert cli_mod.main(["console", "--port", "2268"]) == 0

    assert opened == ["http://127.0.0.1:2268"]
    assert "已在浏览器打开" in capsys.readouterr().out


def test_cli_logs_prints_tail(capsys) -> None:  # noqa: ANN001
    # conftest 的 autouse 夹具已把 CAMPUSNET_LOG_DIR 指到临时目录
    from campusnet import logging_setup

    target = logging_setup.log_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("第一行\n第二行\n", encoding="utf-8")

    assert cli_mod.main(["logs", "--lines", "1"]) == 0

    out = capsys.readouterr().out
    assert str(target) in out
    assert "第二行" in out
    assert "第一行" not in out


def test_cli_logs_without_file(capsys) -> None:  # noqa: ANN001
    assert cli_mod.main(["logs"]) == 0

    assert "还没有日志文件" in capsys.readouterr().out


# ---------- 审查 P2-56：桌面不可写时返回 (False, 原因) ----------


def test_create_posix_mkdir_oserror_returns_false(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def boom(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        raise PermissionError("只读桌面")

    monkeypatch.setattr(Path, "mkdir", boom)

    ok, message = shortcuts_mod.create_posix(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path / "desk", darwin=False
    )

    assert ok is False and "PermissionError" in message


def test_create_posix_write_oserror_returns_false(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def boom(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        raise PermissionError("只读桌面")

    monkeypatch.setattr(Path, "write_text", boom)

    ok, message = shortcuts_mod.create_posix(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path, darwin=False
    )

    assert ok is False and "创建快捷方式" in message


def test_create_posix_chmod_oserror_returns_false(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def boom(self, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        raise PermissionError("只读桌面")

    monkeypatch.setattr(Path, "chmod", boom)

    ok, message = shortcuts_mod.create_posix(
        shortcuts_mod.DEFAULT_SHORTCUTS, tmp_path, darwin=True
    )

    assert ok is False and "创建快捷方式" in message


def test_create_catches_oserror_from_create_posix(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise OSError("桌面不可写")

    monkeypatch.setattr(shortcuts_mod, "create_posix", boom)

    ok, message = shortcuts_mod.create(tmp_path, platform="linux")

    assert ok is False and "OSError" in message


# ---------- 审查 P3-66：桌面真实路径解析与 PowerShell 成功分支 ----------

_MISSING = object()


def _install_fake_winreg(monkeypatch, raw=_MISSING, error=None):  # noqa: ANN001, ANN202
    """把 winreg 注入 sys.modules（跨平台可用），模拟 OpenKey / QueryValueEx。"""
    import types

    class _Key:
        def __enter__(self):  # noqa: ANN204
            return self

        def __exit__(self, *args):  # noqa: ANN002, ANN204
            return False

    def open_key(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        if error is not None:
            raise error
        return _Key()

    def query_value(_key, name):  # noqa: ANN001, ANN202
        if raw is _MISSING:
            raise FileNotFoundError(name)
        return raw, 2

    fake = types.SimpleNamespace(
        HKEY_CURRENT_USER=object(),
        OpenKey=open_key,
        QueryValueEx=query_value,
    )
    monkeypatch.setitem(__import__("sys").modules, "winreg", fake)


def test_windows_desktop_expands_registry_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """REG_EXPAND_SZ 里的变量要展开，返回存在的那份桌面（OneDrive 场景）。"""
    desktop = tmp_path / "OneDrive Desktop"
    desktop.mkdir()
    monkeypatch.setenv("CAMPUSNET_TEST_DESKTOP", str(desktop))
    _install_fake_winreg(monkeypatch, "${CAMPUSNET_TEST_DESKTOP}")

    assert shortcuts_mod._windows_desktop() == desktop


def test_windows_desktop_requires_existing_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = tmp_path / "不存在"
    monkeypatch.setenv("CAMPUSNET_TEST_DESKTOP", str(missing))
    _install_fake_winreg(monkeypatch, "${CAMPUSNET_TEST_DESKTOP}")

    assert shortcuts_mod._windows_desktop() is None


def test_windows_desktop_handles_empty_missing_and_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_winreg(monkeypatch, "")
    assert shortcuts_mod._windows_desktop() is None

    _install_fake_winreg(monkeypatch)  # QueryValueEx 抛 FileNotFoundError
    assert shortcuts_mod._windows_desktop() is None

    _install_fake_winreg(monkeypatch, error=OSError("无权限"))
    assert shortcuts_mod._windows_desktop() is None

    monkeypatch.setitem(__import__("sys").modules, "winreg", None)
    assert shortcuts_mod._windows_desktop() is None


def test_desktop_dir_live_branch_uses_registry_on_windows(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """platform=None 时才走实况解析；注入 platform 会跳过它。"""
    resolved = tmp_path / "RealDesktop"
    monkeypatch.setattr(shortcuts_mod, "platform_name", lambda: "windows")
    monkeypatch.setattr(shortcuts_mod, "_windows_desktop", lambda: resolved)

    assert shortcuts_mod.desktop_dir() == resolved


def test_desktop_dir_live_branch_windows_falls_back(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(shortcuts_mod, "platform_name", lambda: "windows")
    monkeypatch.setattr(shortcuts_mod, "_windows_desktop", lambda: None)
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    assert shortcuts_mod.desktop_dir() == tmp_path / "Desktop"


def test_desktop_dir_live_branch_uses_xdg_on_linux(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    resolved = tmp_path / "桌面"
    monkeypatch.setattr(shortcuts_mod, "platform_name", lambda: "linux")
    monkeypatch.setattr(shortcuts_mod, "_xdg_desktop", lambda: resolved)

    assert shortcuts_mod.desktop_dir() == resolved


def test_desktop_dir_live_branch_darwin_falls_back_to_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(shortcuts_mod, "platform_name", lambda: "darwin")
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

    assert shortcuts_mod.desktop_dir() == tmp_path / "Desktop"


def test_xdg_desktop_missing_file_returns_none(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "nope"))

    assert shortcuts_mod._xdg_desktop() is None


def test_run_powershell_success_and_pwsh_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """成功退出 0 要返回 (True, "")，并给子进程补 PSModulePath（审查 P3-92）。"""
    from campusnet import bootstart as boot_mod

    seen: dict = {}

    def fake_run(args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        seen["args"] = list(args)
        seen["env"] = kwargs.get("env")
        return _proc(0, "")

    monkeypatch.setattr(
        shortcuts_mod.shutil,
        "which",
        lambda name: "/usr/bin/pwsh" if name == "pwsh" else None,
    )
    monkeypatch.setattr(shortcuts_mod.subprocess, "run", fake_run)

    ok, message = shortcuts_mod._run_powershell("echo 1")

    assert ok is True and message == ""
    assert seen["args"][0] == "/usr/bin/pwsh"
    assert boot_mod.WINDOWS_PS_MODULES.lower() in seen["env"]["PSModulePath"].lower()
