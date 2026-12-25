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

import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Any

from .charset import decode_bytes

CREATE_NO_WINDOW = 0x08000000
NETSH_TIMEOUT = 8.0
CONNECT_WAIT = 30.0


@dataclass
class WifiCheck:
    """一次身份检查的结果。ok 为 False 时 detail 说明原因。"""

    ok: bool
    detail: str
    ssid: str = ""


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


def _run_netsh(args: list[str], timeout: float = NETSH_TIMEOUT) -> tuple[bool, str]:
    """跑 netsh 并返回 (成功, 合并输出)。

    刻意不接受环境里的代理配置：这是本机系统调用，与 http_proxy 无关。
    """
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        # 只在 Windows 传。CPython 在 POSIX 分支遇到非零 creationflags
        # 会直接 raise ValueError，而那个 ValueError 不属于
        # (OSError, SubprocessError)，会漏出这个 except。
        kwargs["creationflags"] = CREATE_NO_WINDOW
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    # netsh 按控制台代码页（中文 Windows 上是 GBK）写管道，UTF-8 硬解会把
    # SSID 里和「媒体已断开连接」这类中文全部变成 U+FFFD。
    out = decode_bytes(proc.stdout or b"")
    err = decode_bytes(proc.stderr or b"")
    return proc.returncode == 0, (out + err).strip()


def current_ssid() -> str:
    """当前连上的无线网 SSID；有线连接或网卡关闭时返回空串。

    netsh 输出是本地化的，中英文的字段名不同，所以按 `SSID :` 的形状
    取值而不写死关键词。顺带跳过 BSSID 行——它也叫 SSID 段的邻居，
    误读会拿到一串 MAC 地址。
    """
    ok, out = _run_netsh(["netsh", "wlan", "show", "interfaces"])
    if not ok:
        return ""
    for line in out.splitlines():
        if "BSSID" in line.upper():
            continue
        m = re.match(r"\s*SSID\s*:\s*(.+?)\s*$", line, re.IGNORECASE)
        if m:
            # 必须 strip：无线网卡开着但 SSID 段为空时，正则会回溯匹配到
            # 那一个空格并返回 ' '。它是 truthy，会让调用方跳过「有线」分支，
            # 于是空 SSID 反而被判成「连着别的网」。
            return m.group(1).strip()
    return ""


def ensure_campus_wifi(ssid_patterns: list[str], connect_wait: float = CONNECT_WAIT) -> WifiCheck:
    """确保连上校园网；ssid_patterns 为空时直接放行，不发任何命令。

    pattern 列表是「或」关系，全部不匹配才算走到别的网。
    大小写不敏感——校园网 SSID 常写作 CAMPUS / campus 两种。

    连不上不抛错也不阻断登录：调用方拿到 ok=False 后应记一条 warning
    再照常走认证流程。热点下认证必然失败，但那是门户该报的错，
    不该由这里提前抛一个含糊的异常。
    """
    wanted = [p.strip() for p in ssid_patterns if p and p.strip()]
    if not wanted:
        # 空白项等价于未配置。判断放到 strip 之后而不是只判列表非空：
        # 用户从配置文件读出 ["", ""] 时不该被算成「配了规则且不匹配」。
        return WifiCheck(True, "未配置 SSID 规则，跳过网络身份检查")

    ssid = current_ssid()
    if not ssid:
        # 有线连接是常态，不能因为读不到 SSID 就判定「不在校园网」
        return WifiCheck(True, "未连接无线网（有线或网卡关闭），跳过身份检查")

    if any(p.lower() in ssid.lower() for p in wanted):
        return WifiCheck(True, f"已连接校园网（{ssid}）", ssid)

    return WifiCheck(
        False,
        f"当前连接的是「{ssid}」，不属于配置的校园网（{', '.join(wanted)}）；"
        f"热点下探测会一直通过，程序会误以为已联网、永远不会去认证",
        ssid,
    )


def connect_to(ssid: str) -> tuple[bool, str]:
    """切到指定 SSID（按无线配置名发 `netsh wlan connect`）。"""
    return _run_netsh(["netsh", "wlan", "connect", f"name={ssid}"])


def saved_profiles() -> list[str]:
    """已保存的无线网络配置名（`netsh wlan show profiles`），读不到返回空列表。

    中英文输出字段名不同（「所有用户配置文件」/「All User Profile」），
    只认冒号后的名字并结合标签判断，不写死整段文案。
    """
    ok, out = _run_netsh(["netsh", "wlan", "show", "profiles"])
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
    ssid_patterns: list[str], connect_wait: float = CONNECT_WAIT
) -> WifiCheck:
    """当前不在校园网 SSID 上时，从已保存的 WLAN 配置里挑匹配的连过去。

    给「无线断线自动连回」用（monitor 里由 wifi_auto_connect 开关控制，
    默认关闭，保持开机瞬间不折腾网卡）。流程：已在匹配 SSID 上 → 直接 ok；
    否则在 saved_profiles() 里找第一个与任一 pattern 包含匹配（大小写不敏感）
    的配置，`netsh wlan connect name=<配置名>`，然后最多等 connect_wait 秒
    轮询 current_ssid()。找不到匹配配置或 netsh 失败返回 ok=False，不抛异常。
    """
    wanted = [p.strip() for p in ssid_patterns if p and p.strip()]
    if not wanted:
        return WifiCheck(True, "未配置 SSID 规则，跳过无线连接")

    current = current_ssid()
    if current and any(p.lower() in current.lower() for p in wanted):
        return WifiCheck(True, f"已连接校园网（{current}）", current)

    profiles = saved_profiles()
    # 同一 SSID 常有 2.4G/5G 多个 BSSID：先扫描一次挑信号最好的已保存 AP，
    # 扫描不可用时退回「第一个匹配配置」，保持旧行为。
    target = _best_saved_ssid(wanted, profiles)
    if not target:
        return WifiCheck(
            False,
            f"已保存的无线配置里没有匹配「{', '.join(wanted)}」的 SSID",
            current,
        )

    ok, output = connect_to(target)
    if not ok:
        return WifiCheck(False, f"连接无线网「{target}」失败：{output[:80]}", current)

    deadline = time.monotonic() + max(0.0, connect_wait)
    ssid = current
    while True:
        ssid = current_ssid()
        if ssid and any(p.lower() in ssid.lower() for p in wanted):
            return WifiCheck(True, f"已连接校园网（{ssid}）", ssid)
        if time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    return WifiCheck(False, f"已发起连接「{target}」，{connect_wait:.0f} 秒内未连上", ssid)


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


def scan(interface: str = "") -> list[AccessPoint]:
    """扫描附近 AP；非 Windows 或无线关闭时返回空列表。"""
    if os.name != "nt":
        return []
    args = ["netsh", "wlan", "show", "networks", "mode=bssid"]
    if interface.strip():
        args.append(f"interface={interface.strip()}")
    ok, out = _run_netsh(args, timeout=12.0)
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


def _best_saved_ssid(wanted: list[str], profiles: list[str]) -> str:
    """在「已保存配置」范围内挑信号最好的 SSID；扫描不到就退回首个匹配配置。"""
    names = {name.lower() for name in profiles}
    ranked = [
        ap
        for ap in rank_aps(scan(), wanted)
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
        return WifiCheck(True, "未配置 SSID 规则，跳过无线连接")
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
    deadline = time.monotonic() + max(0.0, connect_wait)
    ssid = current
    while True:
        ssid = current_ssid()
        if ssid and _matches(ssid, wanted):
            return WifiCheck(True, f"已连接校园网（{ssid}）", ssid)
        if time.monotonic() >= deadline:
            break
        time.sleep(1.0)
    return WifiCheck(False, f"已发起连接「{target}」，{connect_wait:.0f} 秒内未连上", ssid)
