"""网络身份：确认连的是校园网，而不是手机热点。

借鉴 demo133/campusnet 的失败模型 A。它那句结论值得抄在门口：
「不能问有没有网络，而要问连上的网络是不是校园网。」

开机自连场景下这个模型很致命：手机热点也有「自动连接」，开机瞬间
程序就切到热点并连上，此时探测 canary 一路绿灯，程序认为「已联网，
无需认证」，于是永远不会去碰认证接口。用户在热点上却以为自己已经
在校园网内，什么都想干不了。

判断依据是 SSID 文本匹配，所以它只能是配置驱动的软提示：
留空即关闭，一个 netsh 都不会发——有线用户与多网卡环境零影响。
"""

from __future__ import annotations

import inspect
import math
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any

from .charset import decode_bytes

#: 连接后等待秒数的上限（审查 cli-api-3）。inf 会让 deadline 也变成 inf、
#: 轮询循环永不退出；nan 会被 max(0, nan) 折成 0 静默不等。入口校验之外再兜一层。
MAX_CONNECT_WAIT = 600.0


def _safe_connect_wait(value: float) -> float:
    """把 connect_wait 规整到 [0, MAX_CONNECT_WAIT] 的有限值（审查 cli-api-3）。"""
    try:
        wait = float(value)
    except (TypeError, ValueError):
        return 30.0
    if math.isnan(wait):
        return 30.0
    if wait == math.inf:
        return MAX_CONNECT_WAIT
    if wait == -math.inf:
        return 0.0
    return max(0.0, min(wait, MAX_CONNECT_WAIT))

CREATE_NO_WINDOW = 0x08000000
NETSH_TIMEOUT = 8.0
CONNECT_WAIT = 30.0

#: probe_ssid() 的状态：读到 SSID / 确认没有无线连接 / 平台或工具不支持 / 查询失败。
SSID_CONNECTED = "connected"
SSID_NO_WIRELESS = "no_wireless"
SSID_UNSUPPORTED = "unsupported"
SSID_ERROR = "error"

# macOS 较新版本把 airport 从 PATH 拿掉了，但文件还留在框架目录里。
_AIRPORT_PATHS = (
    "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
)


@dataclass
class WifiCheck:
    """一次身份检查的结果。ok 为 False 时 detail 说明原因。"""

    ok: bool
    detail: str
    ssid: str = ""


@dataclass
class SsidProbe:
    """一次当前 SSID 探测的结果。

    审查 ops-platform-4：status 用来区分「确实没有无线连接 / 没有无线网卡」
    与「这个平台（或缺少工具）根本读不到 SSID」。前者按有线放行是合理语义，
    后者要让 match_ssid / wifi_ssid 给出明确的跳过原因，而不是悄悄判成
    不匹配（账号永远被跳过）或当成有线（热点保护静默失效）。
    """

    ssid: str = ""
    status: str = SSID_ERROR
    detail: str = ""


@dataclass
class AccessPoint:
    """一次扫描到的一个 BSSID（同一 SSID 可能有多个 AP）。"""

    ssid: str
    bssid: str
    signal: int = 0
    band: str = ""
    channel: str = ""
    radio: str = ""
    auth: str = ""
    encryption: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "ssid": self.ssid,
            "bssid": self.bssid,
            "signal": self.signal,
            "band": self.band,
            "channel": self.channel,
            "radio": self.radio,
            "auth": self.auth,
            "encryption": self.encryption,
        }

    @property
    def secure(self) -> bool:
        low = f"{self.auth} {self.encryption}".lower()
        return not any(token in low for token in ("开放", "open", "none", "无"))


def _accepts_stop(func: Any) -> bool:
    """func 是否接受 stop 关键字参数（兼容旧打桩签名）。"""
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return False
    return "stop" in params or any(
        param.kind is inspect.Parameter.VAR_KEYWORD for param in params.values()
    )


def _with_stop(func: Any, *args: Any, stop: Any = None, **kwargs: Any) -> Any:
    """把 stop 传给支持它的内部步骤；旧打桩签名不接受时不传（保持兼容）。"""
    if stop is not None and _accepts_stop(func):
        return func(*args, stop=stop, **kwargs)
    return func(*args, **kwargs)


def _stop_requested(stop: Any) -> bool:
    return stop is not None and bool(stop.is_set())


def _run_netsh(args: list[str], timeout: float = NETSH_TIMEOUT, stop: Any = None) -> tuple[bool, str]:
    """跑一条系统命令并返回 (成功, 合并输出)。

    名字是历史沿用（Windows 上调用的是 netsh）；macOS / Linux 的
    iwgetid、nmcli、networksetup、airport 也走这里，保持超时、编码与
    CREATE_NO_WINDOW 的处理只有一份。刻意不接受环境里的代理配置：
    这是本机系统调用，与 http_proxy 无关。

    stop（审查 monitor-concurrency-2）：threading.Event 之类。置位后不再发起
    新命令，且运行中的子进程会被杀掉（Popen + 分片轮询等待），不会让一个卡住的
    netsh 拖穿 stop() 的 15 秒等待。
    """
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        # 只在 Windows 传。CPython 在 POSIX 分支遇到非零 creationflags
        # 会直接 raise ValueError，而那个 ValueError 不属于
        # (OSError, SubprocessError)，会漏出这个 except。
        kwargs["creationflags"] = CREATE_NO_WINDOW
    if stop is None:
        try:
            proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return False, f"{type(exc).__name__}: {exc}"
        # netsh 按控制台代码页（中文 Windows 上是 GBK）写管道，UTF-8 硬解会把
        # SSID 里和「媒体已断开连接」这类中文全部变成 U+FFFD。
        out = decode_bytes(proc.stdout or b"")
        err = decode_bytes(proc.stderr or b"")
        return proc.returncode == 0, (out + err).strip()
    if stop.is_set():
        return False, "收到停止指令，未执行命令"
    try:
        popen = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    deadline = time.monotonic() + timeout
    out_bytes, err_bytes = b"", b""
    try:
        while True:
            if stop.is_set():
                popen.kill()
                try:
                    popen.communicate(timeout=1.0)
                except Exception:  # noqa: BLE001 - 已杀掉的进程收尾失败不影响结果
                    pass
                return False, "收到停止指令，已终止命令"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                popen.kill()
                try:
                    popen.communicate(timeout=1.0)
                except Exception:  # noqa: BLE001 - 已杀掉的进程收尾失败不影响结果
                    pass
                return False, f"TimeoutExpired: 命令超过 {timeout:.1f} 秒"
            try:
                out_bytes, err_bytes = popen.communicate(timeout=min(0.1, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
    finally:
        if popen.poll() is None:
            popen.kill()
    out = decode_bytes(out_bytes or b"")
    err = decode_bytes(err_bytes or b"")
    return popen.returncode == 0, (out + err).strip()


def _run_netsh_stop(
    args: list[str], timeout: float = NETSH_TIMEOUT, stop: Any = None
) -> tuple[bool, str]:
    """带 stop 的 _run_netsh 调用；旧打桩签名没有 stop 参数时按原样调用。"""
    if stop is not None and _accepts_stop(_run_netsh):
        return _run_netsh(args, timeout=timeout, stop=stop)
    return _run_netsh(args, timeout=timeout)


def _platform() -> str:
    """当前平台标识（windows / darwin / linux / 其它）。测试可 monkeypatch。"""
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform or "posix"


def _parse_netsh_ssid(out: str) -> str:
    """从 netsh show interfaces 输出里取 SSID；跳过 BSSID 行。

    审查 ops-platform-12：多块无线网卡时 netsh 按接口分块输出，未连接的那块是
    空的「SSID :」行。第一版正则对空值行也会命中并返回 ''，于是后面已连接网卡
    的 SSID 永远读不到；这里改成空值继续找，直到找到非空 SSID 为止。
    """
    for line in out.splitlines():
        if "BSSID" in line.upper():
            continue
        m = re.match(r"\s*SSID\s*:\s*(.*?)\s*$", line, re.IGNORECASE)
        if m:
            # 必须 strip：无线网卡开着但 SSID 段为空时，旧正则 `\s*(.+?)\s*$`
            # 会回溯匹配到那一个空格并返回 ' '（truthy，会让调用方跳过「有线」分支）。
            ssid = m.group(1).strip()
            if ssid:
                return ssid
    return ""


def _windows_ssid_probe(stop: Any = None) -> SsidProbe:
    ok, out = _run_netsh_stop(["netsh", "wlan", "show", "interfaces"], stop=stop)
    if not ok:
        return SsidProbe(status=SSID_ERROR, detail=out)
    ssid = _parse_netsh_ssid(out)
    if ssid:
        return SsidProbe(ssid=ssid, status=SSID_CONNECTED)
    return SsidProbe(status=SSID_NO_WIRELESS, detail="未连接无线网（有线或无线网卡已关闭）")


def _tool_missing(out: str) -> bool:
    """_run_netsh 把 FileNotFoundError 包成 "FileNotFoundError: ..." 字符串。"""
    return (out or "").lstrip().startswith("FileNotFoundError")


def _linux_ssid_probe(stop: Any = None) -> SsidProbe:
    """Linux：优先 iwgetid（wireless-tools），其次 NetworkManager 的 nmcli。"""
    ran = False
    ok, out = _run_netsh_stop(["iwgetid", "-r"], stop=stop)
    if not _tool_missing(out):
        ran = True
        if ok and out.strip():
            ssid = out.strip().splitlines()[0].strip()
            if ssid:
                return SsidProbe(ssid=ssid, status=SSID_CONNECTED)
    ok, out = _run_netsh_stop(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"], stop=stop)
    if not _tool_missing(out):
        ran = True
        if ok:
            for line in out.splitlines():
                if ":" not in line:
                    continue
                active, _, name = line.partition(":")
                if active.strip().lower() not in ("yes", "是"):
                    continue
                # nmcli -t 把 SSID 里的冒号转义成 \:，反斜杠转义成 \\
                name = re.sub(r"\\(.)", r"\1", name).strip()
                if name:
                    return SsidProbe(ssid=name, status=SSID_CONNECTED)
    if not ran:
        return SsidProbe(
            status=SSID_UNSUPPORTED,
            detail="缺少 iwgetid / nmcli，无法读取 Wi-Fi SSID",
        )
    return SsidProbe(
        status=SSID_NO_WIRELESS, detail="未连接无线网（有线或无线网卡关闭）"
    )


def _parse_darwin_wifi_devices(out: str) -> list[str]:
    """解析 networksetup -listallhardwareports：Wi-Fi 端口对应的 Device。"""
    devices: list[str] = []
    lines = (out or "").splitlines()
    for index, line in enumerate(lines):
        low = line.lower()
        if not any(token in low for token in ("wi-fi", "airport")) and "无线" not in line:
            continue
        for follow in lines[index + 1 : index + 3]:
            if follow.strip().lower().startswith("device:"):
                device = follow.split(":", 1)[1].strip()
                if device:
                    devices.append(device)
    return devices


def _airport_binary() -> str | None:
    found = shutil.which("airport")
    if found:
        return found
    for candidate in _AIRPORT_PATHS:
        if os.path.exists(candidate):
            return candidate
    return None


def _darwin_ssid_probe(stop: Any = None) -> SsidProbe:
    """macOS：networksetup 走系统自带，airport -I 作为兜底。"""
    tool_found = False
    ok, out = _run_netsh_stop(["networksetup", "-listallhardwareports"], stop=stop)
    if _tool_missing(out):
        networksetup_missing = True
    else:
        networksetup_missing = False
        if ok:
            tool_found = True
            text = out or ""
            devices = _parse_darwin_wifi_devices(text)
            if not devices and (
                "hardware port" in text.lower() or "device:" in text.lower()
            ):
                # networksetup 正常应答但列表里没有 Wi-Fi 端口：确实没有无线网卡
                return SsidProbe(status=SSID_NO_WIRELESS, detail="未发现 Wi-Fi 网卡")
            for device in devices:
                ok_dev, out_dev = _run_netsh_stop(
                    ["networksetup", "-getairportnetwork", device], stop=stop
                )
                answer = (out_dev or "").strip()
                if not ok_dev or not answer:
                    continue
                low = answer.lower()
                if "not associated" in low or "未与" in answer or "未关联" in answer:
                    continue
                parts = re.split(r"[:：]", answer, maxsplit=1)
                if len(parts) != 2:
                    continue
                label, name = parts[0], parts[1].strip()
                low_label = label.lower()
                if not name:
                    continue
                if "wi-fi" in low_label or "airport" in low_label or "网络" in label:
                    return SsidProbe(ssid=name, status=SSID_CONNECTED)
        elif not networksetup_missing:
            tool_found = True
    airport = _airport_binary()
    if airport:
        tool_found = True
        ok, out = _run_netsh_stop([airport, "-I"], stop=stop)
        if ok:
            match = re.search(r"^\s*SSID:\s*(.+?)\s*$", out or "", re.M)
            if match and match.group(1).strip():
                return SsidProbe(ssid=match.group(1).strip(), status=SSID_CONNECTED)
    if not tool_found:
        return SsidProbe(
            status=SSID_UNSUPPORTED,
            detail="缺少 networksetup / airport，无法读取 Wi-Fi SSID",
        )
    return SsidProbe(
        status=SSID_NO_WIRELESS, detail="未连接无线网（有线或无线网卡关闭）"
    )


def probe_ssid(stop: Any = None) -> SsidProbe:
    """探测当前 SSID 并带回状态：读到了 / 没有无线连接 / 平台不支持 / 查询失败。

    stop（审查 monitor-concurrency-2）：置位后不再发起新的系统查询。
    """
    if _stop_requested(stop):
        return SsidProbe(status=SSID_ERROR, detail="收到停止指令，跳过 SSID 探测")
    name = _platform()
    try:
        if name == "windows":
            return _with_stop(_windows_ssid_probe, stop=stop)
        if name == "darwin":
            return _with_stop(_darwin_ssid_probe, stop=stop)
        if name == "linux":
            return _with_stop(_linux_ssid_probe, stop=stop)
    except Exception as exc:  # noqa: BLE001 - 探测失败按读不到 SSID 处理
        return SsidProbe(status=SSID_ERROR, detail=f"{type(exc).__name__}: {exc}")
    return SsidProbe(
        status=SSID_UNSUPPORTED,
        detail=f"当前平台（{name}）不支持读取 Wi-Fi SSID",
    )


def current_ssid(stop: Any = None) -> str:
    """当前连上的无线网 SSID；有线连接、网卡关闭或平台读不到时返回空串。

    Windows 走 netsh，输出是本地化的（中英文标签不同），所以按 `SSID :`
    的形状取值而不写死关键词，并跳过 BSSID 行。macOS / Linux 走各自的
    系统工具（审查 ops-platform-4）；需要区分「读不到」的原因时用 probe_ssid()。
    """
    return _with_stop(probe_ssid, stop=stop).ssid


def ensure_campus_wifi(
    ssid_patterns: list[str], connect_wait: float = CONNECT_WAIT, stop: Any = None
) -> WifiCheck:
    """确保连上校园网；ssid_patterns 为空时直接放行，不发任何命令。

    pattern 列表是「或」关系，全部不匹配才算走到别的网。
    大小写不敏感——校园网 SSID 常写作 CAMPUS / campus 两种。
    stop（审查 monitor-concurrency-2）：每一步系统查询前检查，置位后立即返回。

    连不上不抛错也不阻断登录：调用方拿到 ok=False 后应记一条 warning
    再照常走认证流程。热点下认证必然失败，但那是门户该报的错，
    不该由这里提前抛一个含糊的异常。
    """
    wanted = [p.strip() for p in ssid_patterns if p and p.strip()]
    if not wanted:
        # 空白项等价于未配置。判断放到 strip 之后而不是只判列表非空：
        # 用户从配置文件读出 ["", ""] 时不该被算成「配了规则且不匹配」。
        return WifiCheck(True, "未配置 SSID 规则，跳过网络身份检查")
    if _stop_requested(stop):
        return WifiCheck(False, "收到停止指令，放弃无线身份检查")

    probe = _with_stop(probe_ssid, stop=stop)
    if _stop_requested(stop):
        return WifiCheck(False, "收到停止指令，放弃无线身份检查", probe.ssid)
    ssid = probe.ssid
    if not ssid:
        # 有线连接是常态，不能因为读不到 SSID 就判定「不在校园网」；
        # 但平台/工具读不到时要把原因说清楚，不再一律说成「有线」。
        if probe.status == SSID_UNSUPPORTED:
            return WifiCheck(
                True,
                f"当前平台无法读取 Wi-Fi SSID（{probe.detail}），跳过身份检查",
            )
        if probe.status == SSID_NO_WIRELESS:
            return WifiCheck(True, "未连接无线网（有线或网卡关闭），跳过身份检查")
        return WifiCheck(True, "读不到当前 Wi-Fi SSID（查询失败或超时），跳过身份检查")

    if any(p.lower() in ssid.lower() for p in wanted):
        return WifiCheck(True, f"已连接校园网（{ssid}）", ssid)

    return WifiCheck(
        False,
        f"当前连接的是「{ssid}」，不属于配置的校园网（{', '.join(wanted)}）；"
        f"热点下探测会一直通过，程序会误以为已联网、永远不会去认证",
        ssid,
    )


def connect_to(ssid: str, stop: Any = None) -> tuple[bool, str]:
    """切到指定 SSID（按无线配置名发 `netsh wlan connect`）。"""
    return _run_netsh_stop(["netsh", "wlan", "connect", f"name={ssid}"], stop=stop)


def saved_profiles(stop: Any = None) -> list[str]:
    """已保存的无线网络配置名（`netsh wlan show profiles`），读不到返回空列表。

    中英文输出字段名不同（「所有用户配置文件」/「All User Profile」），
    只认冒号后的名字并结合标签判断，不写死整段文案。
    """
    ok, out = _run_netsh_stop(["netsh", "wlan", "show", "profiles"], stop=stop)
    if not ok:
        return []
    names: list[str] = []
    for line in out.splitlines():
        if ":" not in line:
            continue
        label, _, value = line.partition(":")
        low = label.lower()
        # 只收「所有用户配置文件」/「All User Profile」清单行；「当前用户配置文件」
        # 这类摘要行（个别系统版本会打）不是清单项，混进来会被当成可连的配置名。
        if "所有用户配置文件" not in label and "all user profile" not in low:
            continue
        name = value.strip()
        if name and name not in names:
            names.append(name)
    return names


def connect_campus_wifi(
    ssid_patterns: list[str], connect_wait: float = CONNECT_WAIT, stop: Any = None
) -> WifiCheck:
    """当前不在校园网 SSID 上时，从已保存的 WLAN 配置里挑匹配的连过去。

    给「无线断线自动连回」用（monitor 里由 wifi_auto_connect 开关控制，
    默认关闭，保持开机瞬间不折腾网卡）。流程：已在匹配 SSID 上 → 直接 ok；
    否则在 saved_profiles() 里找第一个与任一 pattern 包含匹配（大小写不敏感）
    的配置，`netsh wlan connect name=<配置名>`，然后最多等 connect_wait 秒
    轮询 current_ssid()。找不到匹配配置或 netsh 失败返回 ok=False，不抛异常。
    审查 monitor-concurrency-2：每一步系统调用（current_ssid / saved_profiles /
    _best_saved_ssid(scan) / connect_to）之前都检查 stop，置位后不再发新的 netsh。
    """
    wanted = [p.strip() for p in ssid_patterns if p and p.strip()]
    if not wanted:
        return WifiCheck(True, "未配置 SSID 规则，跳过无线连接")
    if stop is not None and stop.is_set():
        return WifiCheck(False, "收到停止指令，放弃等待无线连回")

    current = _with_stop(current_ssid, stop=stop)
    if _stop_requested(stop):
        return WifiCheck(False, "收到停止指令，放弃等待无线连回", current)
    if current and any(p.lower() in current.lower() for p in wanted):
        return WifiCheck(True, f"已连接校园网（{current}）", current)

    profiles = _with_stop(saved_profiles, stop=stop)
    if _stop_requested(stop):
        return WifiCheck(False, "收到停止指令，放弃等待无线连回", current)
    # 同一 SSID 常有 2.4G/5G 多个 BSSID：先扫描一次挑信号最好的已保存 AP，
    # 扫描不可用时退回「第一个匹配配置」，保持旧行为。
    target = _with_stop(_best_saved_ssid, wanted, profiles, stop=stop)
    if _stop_requested(stop):
        return WifiCheck(False, "收到停止指令，放弃等待无线连回", current)
    if not target:
        return WifiCheck(
            False,
            f"已保存的无线配置里没有匹配「{', '.join(wanted)}」的 SSID",
            current,
        )

    ok, output = _with_stop(connect_to, target, stop=stop)
    if _stop_requested(stop):
        return WifiCheck(False, "收到停止指令，放弃等待无线连回", current)
    if not ok:
        return WifiCheck(False, f"连接无线网「{target}」失败：{output[:80]}", current)

    wait_seconds = _safe_connect_wait(connect_wait)
    deadline = time.monotonic() + wait_seconds
    ssid = current
    while True:
        if stop is not None and stop.is_set():
            # 审查 monitor-concurrency-1：停止指令置位后不再等满 connect_wait。
            return WifiCheck(False, "收到停止指令，放弃等待无线连回", ssid)
        ssid = _with_stop(current_ssid, stop=stop)
        if ssid and any(p.lower() in ssid.lower() for p in wanted):
            return WifiCheck(True, f"已连接校园网（{ssid}）", ssid)
        if time.monotonic() >= deadline:
            break
        if stop is not None:
            if stop.wait(1.0):
                return WifiCheck(False, "收到停止指令，放弃等待无线连回", ssid)
        else:
            time.sleep(1.0)
    return WifiCheck(False, f"已发起连接「{target}」，{wait_seconds:.0f} 秒内未连上", ssid)


# ---------------------------------------------------------------- 扫描与 AP 优选

_SSID_LINE = re.compile(r"^\s*SSID\s+\d+\s*[:：]\s*(.*?)\s*$", re.I)
_BSSID_LINE = re.compile(
    r"^\s*BSSID\s+\d+\s*[:：]\s*([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})", re.I
)
_FIELD_LINE = re.compile(r"^\s*([^:：]+?)\s*[:：]\s*(.*?)\s*$")
_FIELD_KEYS = {
    "信号": "signal",
    "信号强度": "signal",
    "signal": "signal",
    "频带": "band",
    "band": "band",
    "信道": "channel",
    "channel": "channel",
    "无线电类型": "radio",
    "radio type": "radio",
    "身份验证": "auth",
    "认证": "auth",
    "authentication": "auth",
    "加密": "encryption",
    "encryption": "encryption",
}


def parse_networks(text: str) -> list[AccessPoint]:
    """解析 `netsh wlan show networks mode=bssid`，兼容中英文标签。

    一个 SSID 下可能有多个 BSSID；每个 BSSID 单独成项，信号/频带/信道各自
    跟随最近的 BSSID 行。标签按冒号前的文字识别，不写死整段本地化文案。
    """
    aps: list[AccessPoint] = []
    ssid = ""
    pending_auth = ""
    pending_encryption = ""
    current: AccessPoint | None = None
    for line in (text or "").splitlines():
        match = _SSID_LINE.match(line)
        if match:
            ssid = match.group(1).strip()
            pending_auth = ""
            pending_encryption = ""
            current = None
            continue
        match = _BSSID_LINE.match(line)
        if match:
            bssid = match.group(1).upper().replace("-", ":")
            current = AccessPoint(
                ssid=ssid,
                bssid=bssid,
                auth=pending_auth,
                encryption=pending_encryption,
            )
            aps.append(current)
            continue
        match = _FIELD_LINE.match(line)
        if not match:
            continue
        key = _FIELD_KEYS.get(match.group(1).strip().lower())
        if key is None:
            continue
        value = match.group(2).strip()
        if current is None:
            # 认证/加密是 SSID 级字段，出现在第一个 BSSID 之前；先攒着，
            # 等 BSSID 行建对象时带上。
            if key == "auth":
                pending_auth = value
            elif key == "encryption":
                pending_encryption = value
            continue
        if key == "signal":
            digits = re.search(r"\d+", value)
            current.signal = max(0, min(100, int(digits.group(0)))) if digits else 0
        elif key == "band":
            current.band = value
        elif key == "channel":
            current.channel = value
        elif key == "radio":
            current.radio = value
        elif key == "auth":
            current.auth = value
        elif key == "encryption":
            current.encryption = value
    return aps


def scan(interface: str = "", stop: Any = None) -> list[AccessPoint]:
    """扫描附近 AP；非 Windows 或无线关闭时返回空列表。"""
    if os.name != "nt":
        return []
    args = ["netsh", "wlan", "show", "networks", "mode=bssid"]
    if interface.strip():
        args.append(f"interface={interface.strip()}")
    ok, out = _run_netsh_stop(args, timeout=12.0, stop=stop)
    return parse_networks(out) if ok else []


def _matches(ssid: str, patterns: list[str]) -> bool:
    return any(pattern.lower() in (ssid or "").lower() for pattern in patterns)


def rank_aps(
    aps: list[AccessPoint],
    patterns: list[str],
    min_signal: int = 0,
    prefer_5g: bool = True,
) -> list[AccessPoint]:
    """按信号强度排序；5GHz 给一点加权（同信号下优先 5GHz）。"""
    wanted = [p.strip() for p in patterns if p and p.strip()]
    filtered = [
        ap
        for ap in aps
        if ap.ssid
        and (not wanted or _matches(ap.ssid, wanted))
        and ap.signal >= max(0, min(100, int(min_signal)))
    ]
    def score(ap: AccessPoint) -> int:
        bonus = 5 if prefer_5g and "5" in (ap.band or "") else 0
        return ap.signal * 10 + bonus
    return sorted(filtered, key=score, reverse=True)


def best_ap(
    patterns: list[str],
    min_signal: int = 0,
    prefer_5g: bool = True,
    interface: str = "",
) -> AccessPoint | None:
    ranked = rank_aps(scan(interface), patterns, min_signal=min_signal, prefer_5g=prefer_5g)
    return ranked[0] if ranked else None


def _best_saved_ssid(wanted: list[str], profiles: list[str], stop: Any = None) -> str:
    """在「已保存配置」范围内挑信号最好的 SSID；扫描不到就退回首个匹配配置。"""
    names = {name.lower() for name in profiles}
    ranked = [
        ap
        for ap in rank_aps(_with_stop(scan, stop=stop), wanted)
        if ap.ssid.lower() in names
    ]
    if ranked:
        return ranked[0].ssid
    return next(
        (name for name in profiles if _matches(name, wanted)),
        "",
    )


def connect_best(
    patterns: list[str],
    connect_wait: float = CONNECT_WAIT,
    min_signal: int = 0,
    prefer_5g: bool = True,
) -> WifiCheck:
    """扫描后连到信号最好的已保存 AP；没有扫描结果时退回旧逻辑。"""
    wanted = [p.strip() for p in patterns if p and p.strip()]
    if not wanted:
        # 审查 cli-api-10 收尾：显式传入的空规则不是「跳过」，返回失败；跳过语义
        # 只留给内部未配置规则的路径（如 connect_campus_wifi）。
        return WifiCheck(False, "SSID 规则为空，无法选择要连接的无线网")
    current = current_ssid()
    if current and _matches(current, wanted):
        return WifiCheck(True, f"已连接校园网（{current}）", current)
    profiles = saved_profiles()
    if not profiles:
        return WifiCheck(False, "没有已保存的无线配置，无法自动连接", current)
    ranked = [
        ap for ap in rank_aps(scan(), wanted, min_signal=min_signal, prefer_5g=prefer_5g)
        if ap.ssid.lower() in {p.lower() for p in profiles}
    ]
    target = (
        ranked[0].ssid
        if ranked
        else next((name for name in profiles if _matches(name, wanted)), "")
    )
    if not target:
        return WifiCheck(False, f"已保存的无线配置里没有匹配「{', '.join(wanted)}」的 SSID", current)
    profile = next((name for name in profiles if name.lower() == target.lower()), target)
    ok, output = connect_to(profile)
    if not ok:
        return WifiCheck(False, f"连接无线网「{target}」失败：{output[:80]}", current)
    wait_seconds = _safe_connect_wait(connect_wait)
    deadline = time.monotonic() + wait_seconds
    ssid = current
    while True:
        ssid = current_ssid()
        if ssid and _matches(ssid, wanted):
            return WifiCheck(True, f"已连接校园网（{ssid}）", ssid)
        if time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    return WifiCheck(False, f"已发起连接「{target}」，{wait_seconds:.0f} 秒内未连上", ssid)
