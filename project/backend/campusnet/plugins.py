"""插件扩展层：自定义探测 / 登录 / 通知 / 测速脚本。

约定很简单：每个插件一个目录，目录里有 `plugin.json` 与入口脚本。
宿主把 `{plugin, kind, payload}` 的 JSON 写进子进程 stdin，从 stdout 读回
一个 JSON 对象；`ok: false` 或非零退出码视为失败。

隔离是「够用级」而不是安全沙箱：`python -I`（忽略环境变量与用户 site）、
最小环境变量、固定工作目录、超时、输出上限、入口必须落在插件目录内。
插件本身仍是同用户权限的普通进程——只装自己信得过的脚本。
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .paths import ROOT

KINDS = ("probe", "login", "notify", "speedtest")
ENV_DIR = "CAMPUSNET_PLUGIN_DIR"
MANIFEST = "plugin.json"
MAX_TIMEOUT = 30.0
MAX_OUTPUT_BYTES = 64 * 1024
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class PluginError(ValueError):
    """插件清单不合法。"""


@dataclass(frozen=True)
class Plugin:
    name: str
    kind: str
    entry: Path
    directory: Path
    timeout: float = 10.0
    enabled: bool = True
    description: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "entry": str(self.entry),
            "directory": str(self.directory),
            "timeout": self.timeout,
            "enabled": self.enabled,
            "description": self.description,
        }


@dataclass
class PluginResult:
    name: str
    kind: str
    ok: bool
    data: dict[str, Any]
    error: str = ""
    elapsed: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "ok": self.ok,
            "data": self.data,
            "error": self.error,
            "elapsed": round(self.elapsed, 3),
        }


def plugin_dir() -> Path:
    override = os.environ.get(ENV_DIR, "").strip()
    return Path(override).expanduser() if override else ROOT / "plugins"


def load_manifest(path: Path | str) -> Plugin:
    manifest = Path(path)
    try:
        # 审查 storage-config-10：用记事本以 ANSI/GBK 保存的 plugin.json 会让
        # read_text(utf-8) 抛 UnicodeDecodeError（ValueError 子类）逃出 PluginError；
        # 深度嵌套的 JSON 还可能抛 RecursionError。这里统一按清单读取失败报。
        raw = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError) as exc:
        raise PluginError(f"{manifest}: 读取失败：{exc}") from exc
    if not isinstance(raw, dict):
        raise PluginError(f"{manifest}: 清单必须是 JSON 对象")
    name = str(raw.get("name") or manifest.parent.name).strip()
    if not _NAME_RE.match(name):
        raise PluginError(f"{manifest}: name 只能是小写字母/数字/下划线/连字符")
    kind = str(raw.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise PluginError(f"{manifest}: kind 必须是 {'/'.join(KINDS)}")
    entry_rel = str(raw.get("entry") or "main.py").strip()
    entry = (manifest.parent / entry_rel).resolve()
    base = manifest.parent.resolve()
    if base not in entry.parents:
        raise PluginError(f"{manifest}: entry 必须位于插件目录内")
    if not entry.is_file():
        raise PluginError(f"{manifest}: 入口不存在：{entry_rel}")
    try:
        timeout = float(raw.get("timeout", 10.0))
    except (TypeError, ValueError, OverflowError):
        # 审查 storage-config-10：10**400 这类超大整数 float() 抛 OverflowError，
        # 不是 ValueError；脏值一律退回默认超时。
        timeout = 10.0
    timeout = max(0.1, min(MAX_TIMEOUT, timeout))
    return Plugin(
        name=name,
        kind=kind,
        entry=entry,
        directory=base,
        timeout=timeout,
        enabled=bool(raw.get("enabled", True)),
        description=str(raw.get("description") or ""),
    )


def scan(directory: Path | str | None = None) -> tuple[list[Plugin], list[str]]:
    """扫描插件目录；返回 (有效插件, 无效清单的错误信息)。"""
    root = Path(directory) if directory is not None else plugin_dir()
    if not root.is_dir():
        return [], []
    plugins: list[Plugin] = []
    errors: list[str] = []
    for manifest in sorted(root.glob(f"*/{MANIFEST}")):
        try:
            plugins.append(load_manifest(manifest))
        except PluginError as exc:
            errors.append(str(exc))
        except Exception as exc:  # noqa: BLE001 - 审查 storage-config-10：单个坏清单
            # 不能把 scan()/plugin list/GET /api/plugins/每次探活带崩，记进 errors 跳过。
            errors.append(f"{manifest}: 读取失败：{type(exc).__name__}: {exc}")
    names = [item.name for item in plugins]
    for name in sorted({n for n in names if names.count(n) > 1}):
        errors.append(f"插件名重复：{name}")
    return [p for p in plugins if names.count(p.name) == 1], errors


def discover(directory: Path | str | None = None) -> list[Plugin]:
    return scan(directory)[0]


def _child_env() -> dict[str, str]:
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "HOME")
    env = {key: os.environ[key] for key in keep if key in os.environ}
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _plugin_interpreter() -> str:
    """插件子进程用的 Python 解释器。

    单文件冻结版里 sys.executable 是打包出来的 exe，不是解释器——拿它去跑
    `-I main.py` 只会再起一个主程序。冻结版用 CAMPUSNET_PYTHON 指定外部解释器；
    没配时返回空串，由 run_plugin 给出错误。"""
    override = os.environ.get("CAMPUSNET_PYTHON", "").strip()
    if getattr(sys, "frozen", False):
        return override
    return override or sys.executable


def _no_window_flags() -> int:
    """审查 P2-61：pythonw 宿主没有控制台，子进程不传 CREATE_NO_WINDOW 会弹黑窗。"""
    return 0x08000000 if os.name == "nt" else 0


def _stop_requested(stop: Any) -> bool:
    """stop（threading.Event 或 None）是否已请求停止（审查 login-protocols-4）。"""
    return stop is not None and bool(stop.is_set())


def _wait_with_stop(proc: subprocess.Popen[bytes], limit: float, stop: Any) -> str:
    """等子进程结束：返回 "exited" / "timeout" / "cancelled"。

    stop 置位后不再傻等子进程自然超时（审查 login-protocols-4）：把 wait
    切成 ~50ms 的小片，每片之间检查停止事件。
    """
    deadline = time.perf_counter() + limit
    while True:
        if _stop_requested(stop):
            return "cancelled"
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            return "timeout"
        try:
            proc.wait(timeout=min(0.05, remaining))
            return "exited"
        except subprocess.TimeoutExpired:
            continue


def run_plugin(
    plugin: Plugin,
    payload: dict[str, Any] | None = None,
    *,
    timeout: float | None = None,
    stop: Any = None,
) -> PluginResult:
    payload = payload if isinstance(payload, dict) else {}
    limit = min(float(timeout if timeout is not None else plugin.timeout), MAX_TIMEOUT)
    message = json.dumps(
        {"plugin": plugin.name, "kind": plugin.kind, "payload": payload},
        ensure_ascii=False,
    ).encode("utf-8")
    started = time.perf_counter()
    interpreter = _plugin_interpreter()
    if not interpreter:
        return PluginResult(
            plugin.name,
            plugin.kind,
            False,
            {},
            "单文件冻结版无法启动 Python 插件；请安装 Python 并用 CAMPUSNET_PYTHON 指定解释器",
            0.0,
        )
    try:
        proc = subprocess.Popen(
            # -I 会忽略 PYTHONIOENCODING/PYTHONUTF8，所以 UTF-8 模式用 -X utf8
            # 显式打开（3.7+；不受 -E/-I 影响），否则中文 Windows 上 JSON 协议乱码。
            [interpreter, "-I", "-X", "utf8", str(plugin.entry)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(plugin.directory),
            env=_child_env(),
            creationflags=_no_window_flags(),
        )
    except OSError as exc:
        return PluginResult(
            plugin.name, plugin.kind, False, {}, f"启动失败：{exc}",
            time.perf_counter() - started,
        )

    # 边读边限流：subprocess.run(capture_output=True) 要等子进程结束才看得到
    # 输出长度，一个刷 stdout 的插件在超时前就能把内存吃光。
    out_buf = bytearray()
    err_buf = bytearray()
    overflow = threading.Event()

    def _pump(stream, buf) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                if len(buf) + len(chunk) > MAX_OUTPUT_BYTES:
                    overflow.set()
                else:
                    buf.extend(chunk)
        except (OSError, ValueError):
            pass

    def _feed() -> None:
        try:
            proc.stdin.write(message)
        except (OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    readers = [
        threading.Thread(target=_pump, args=(proc.stdout, out_buf), daemon=True),
        threading.Thread(target=_pump, args=(proc.stderr, err_buf), daemon=True),
    ]
    for reader in readers:
        reader.start()
    threading.Thread(target=_feed, daemon=True).start()
    outcome = _wait_with_stop(proc, limit, stop)
    if outcome == "cancelled":
        # 收到停止指令：不等子进程自然结束（审查 login-protocols-4）。插件会拿
        # 当前账号/密码干活，stop() 的等待不能被它的执行时间顶穿。
        proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        for reader in readers:
            reader.join(timeout=1)
        return PluginResult(
            plugin.name, plugin.kind, False, {}, "已取消（收到停止指令）",
            time.perf_counter() - started,
        )
    if outcome == "timeout":
        proc.kill()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        for reader in readers:
            reader.join(timeout=1)
        return PluginResult(
            plugin.name, plugin.kind, False, {}, f"超时（{limit:g}s）",
            time.perf_counter() - started,
        )
    for reader in readers:
        reader.join(timeout=2)
    elapsed = time.perf_counter() - started
    if overflow.is_set():
        return PluginResult(
            plugin.name, plugin.kind, False, {}, f"输出超过 {MAX_OUTPUT_BYTES // 1024}KB", elapsed
        )
    stderr = bytes(err_buf).decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        return PluginResult(
            plugin.name, plugin.kind, False, {},
            f"退出码 {proc.returncode}：{stderr[:200]}", elapsed,
        )
    text = bytes(out_buf).decode("utf-8", "replace").strip()
    if not text:
        return PluginResult(plugin.name, plugin.kind, True, {}, "", elapsed)
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return PluginResult(
            plugin.name, plugin.kind, False, {}, f"stdout 不是 JSON：{exc}", elapsed
        )
    if not isinstance(data, dict):
        return PluginResult(plugin.name, plugin.kind, False, {}, "插件必须输出 JSON 对象", elapsed)
    ok = data.get("ok", True) is not False
    error = "" if ok else str(data.get("error") or data.get("message") or "插件返回 ok=false")
    return PluginResult(plugin.name, plugin.kind, ok, data, error, elapsed)


def run_kind(
    kind: str,
    payload: dict[str, Any] | None = None,
    *,
    directory: Path | str | None = None,
    stop: Any = None,
) -> list[PluginResult]:
    results = []
    for plugin in discover(directory):
        if not (plugin.enabled and plugin.kind == kind):
            continue
        if _stop_requested(stop):
            # 停止指令已下达：剩下的插件一个都不再启动（审查 login-protocols-4）
            break
        results.append(run_plugin(plugin, payload, stop=stop))
    return results


def run_named(
    name: str,
    payload: dict[str, Any] | None = None,
    *,
    directory: Path | str | None = None,
) -> PluginResult | None:
    for plugin in discover(directory):
        if plugin.name == name:
            # 审查 P3-2：enabled=false 的插件和 run_kind 一样不执行；返回明确的
            # 失败结果（而不是 None），让 API/CLI 能看出是「已禁用」而非「找不到」。
            if not plugin.enabled:
                return PluginResult(
                    plugin.name, plugin.kind, False, {}, "插件已禁用（enabled=false）"
                )
            return run_plugin(plugin, payload)
    return None
