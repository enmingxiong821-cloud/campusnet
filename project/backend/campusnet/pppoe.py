"""PPPoE 宽带拨号：调用 Windows 自带的 rasdial 完成拨号 / 断开 / 状态。

有些校园网（宿舍口、运营商合作宽带）没有 Web 门户，认证在 PPPoE 层：
账号是学号 / 手机号 + 宽带密码，由系统的宽带连接条目拨出去。条目名放在
账号附加字段 `pppoe_name`，不填就用账号名。条目本身走 rasapi32 自动创建
（RasSetEntryPropertiesW / RasSetCredentialsW，per-user 电话簿，不需要管理员），
拨号时条目不存在会先建再拨，也可以 `pppoe --create` 单独建、`--delete` 删。
拨号优先用 RasSetCredentialsW 把凭据写进条目后执行不带口令的 `rasdial <条目>`，
明文密码不进子进程命令行；只有条目尚不存在时的首次探测会退回带口令的 argv（审查 P3-12）。
"""

from __future__ import annotations

import os
import subprocess
import time
from typing import Any

from .charset import decode_bytes

CREATE_NO_WINDOW = 0x08000000
DIAL_TIMEOUT = 25.0
DISCONNECT_TIMEOUT = 10.0
STATUS_TIMEOUT = 8.0

# rasdial 自己报「用户名或密码错」时的错误码：再试也是白试，调用方据此收手。
ERROR_BAD_CREDENTIALS = "691"
_NO_CONNECTION_MARKERS = ("没有连接", "no connections", "no connection")
# 条目不存在（错误 623）：此时先自动建条目再拨一次。
_ENTRY_MISSING_MARKERS = (
    "623",
    "电话簿项目",
    "电话簿条目",
    "phone book entry",
    "找不到该连接",
    "找不到此连接",
    "could not find the phone book",
)


def _stop_set(stop: Any) -> bool:
    """stop（threading.Event 或 None）是否已请求停止（审查 login-protocols-3）。"""
    return stop is not None and bool(stop.is_set())


def _run(args: list[str], timeout: float, stop: Any = None) -> tuple[bool, str]:
    """跑 rasdial 并返回 (成功, 合并输出)。本机系统调用，不走代理。

    stop 置位时立刻结束子进程并返回中断（审查 login-protocols-3）：subprocess.run
    要等满 25 秒，stop() 的 15 秒 join 会被顶穿。传了 stop 时改用 Popen 轮询，
    stop 置位即 kill；没传 stop 时仍走 subprocess.run。
    """
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    if stop is None:
        try:
            proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return False, f"{type(exc).__name__}: {exc}"
        out = decode_bytes(proc.stdout or b"")
        err = decode_bytes(proc.stderr or b"")
        return proc.returncode == 0, (out + err).strip()
    try:
        proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        try:
            out, err = proc.communicate(timeout=0.2)
            text = (decode_bytes(out or b"") + decode_bytes(err or b"")).strip()
            return proc.returncode == 0, text
        except subprocess.TimeoutExpired:
            if _stop_set(stop):
                proc.kill()
                try:
                    proc.communicate(timeout=1.0)
                except Exception:  # noqa: BLE001 - 子进程已 kill，收尾失败不再管
                    pass
                return False, "收到停止指令，已结束子进程"
            if time.monotonic() >= deadline:
                proc.kill()
                try:
                    proc.communicate(timeout=1.0)
                except Exception:  # noqa: BLE001
                    pass
                return False, f"TimeoutExpired: 命令超过 {timeout:g} 秒未返回"
        except (OSError, ValueError) as exc:
            return False, f"{type(exc).__name__}: {exc}"


def _windows_only() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "PPPoE 通过 Windows rasdial 拨号，仅支持 Windows"
    return True, ""


def _run_with_stop(args: list[str], timeout: float, stop: Any = None) -> tuple[bool, str]:
    """带 stop 调 _run；没传 stop 时保持旧调用形态（兼容 (args, timeout) 打桩）。"""
    if stop is None:
        return _run(args, timeout=timeout)
    return _run(args, timeout=timeout, stop=stop)


def dial(
    name: str,
    username: str,
    password: str,
    timeout: float = DIAL_TIMEOUT,
    stop: Any = None,
) -> tuple[bool, str]:
    """用已建好的宽带连接条目拨号。

    审查 P3-12：优先把凭据写进条目（RasSetCredentialsW）后用不带口令的
    `rasdial <条目>` 拨号，明文密码不出现在子进程命令行（同机其他进程可见）；
    条目还不存在（凭据写不进去）时才退回带口令的 rasdial 参数形式，交给
    dial_or_create 的 623 自动建条目流程。
    审查 login-protocols-3：stop 传进子进程等待，置位即结束 rasdial。
    """
    ok, err = _windows_only()
    if not ok:
        return False, err
    if not name.strip():
        return False, "缺少宽带连接名"
    if not username:
        return False, "缺少宽带账号"
    clean = name.strip()
    if password:
        saved, _msg = _ras_set_credentials(clean, username, password)
        if saved:
            return _run_with_stop(["rasdial", clean], timeout, stop)
    return _run_with_stop(["rasdial", clean, username, password], timeout, stop)


def _entry_missing(output: str) -> bool:
    low = (output or "").lower()
    return any(marker in low for marker in _ENTRY_MISSING_MARKERS)


def dial_or_create(
    name: str,
    username: str,
    password: str,
    timeout: float = DIAL_TIMEOUT,
    stop: Any = None,
) -> tuple[bool, str]:
    """拨号；电话簿里没有该条目（rasdial 623）时先建条目再拨一次。

    stop 置位后不再拨第二次、也不再自动建条目（审查 login-protocols-3）。
    """
    ok, err = _windows_only()
    if not ok:
        return False, err
    clean = (name or "").strip()
    if not clean:
        return False, "缺少宽带连接名"
    if not username:
        return False, "缺少宽带账号"
    if _stop_set(stop):
        return False, "收到停止指令，已中断 PPPoE 拨号"
    ok, out = (
        dial(clean, username, password, stop=stop)
        if stop is not None
        else dial(clean, username, password)
    )
    if _stop_set(stop):
        return False, "收到停止指令，已中断 PPPoE 拨号"
    if ok or not _entry_missing(out):
        return ok, out
    created, msg = create_entry(clean, username, password)
    if not created:
        return False, f"宽带条目不存在，自动创建失败: {msg}"
    if _stop_set(stop):
        return False, "收到停止指令，已中断 PPPoE 拨号"
    return (
        dial(clean, username, password, stop=stop)
        if stop is not None
        else dial(clean, username, password)
    )


def disconnect(name: str, timeout: float = DISCONNECT_TIMEOUT) -> tuple[bool, str]:
    """断开指定宽带连接条目。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    if not name.strip():
        return False, "缺少宽带连接名"
    return _run(["rasdial", name.strip(), "/disconnect"], timeout=timeout)


def parse_status(output: str) -> bool:
    """判断 `rasdial`（无参数）输出里是否有已连接的条目。"""
    text = (output or "").strip()
    if not text:
        return False
    low = text.lower()
    if any(marker in low for marker in _NO_CONNECTION_MARKERS):
        return False
    return True


def status(timeout: float = STATUS_TIMEOUT) -> dict[str, Any]:
    """当前是否有已连上的宽带连接（附 rasdial 原文）。"""
    ok, err = _windows_only()
    if not ok:
        return {"ok": False, "connected": False, "raw": err, "error": err}
    ok, out = _run(["rasdial"], timeout=timeout)
    return {"ok": ok, "connected": bool(ok and parse_status(out)), "raw": out}


# ---------------------------------------------------------------- 建 / 删宽带条目（rasapi32）

RASEO_PREVIEW_USER_PW = 0x01000000
RASEO_REQUIRE_MSCHAP2 = 0x20000000
RASEO_MODEM_LIGHTS = 0x00000100
RASNP_IP = 0x00000004
RASCM_USERNAME = 0x00000001
RASCM_PASSWORD = 0x00000002

_RAS: Any = None


def default_phonebook() -> str:
    """当前用户的 RAS 电话簿路径（%APPDATA%\\Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk）。"""
    from pathlib import Path

    appdata = os.environ.get("APPDATA", "").strip()
    base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    return str(base / "Microsoft" / "Network" / "Connections" / "Pbk" / "rasphone.pbk")


def _load_ras() -> Any:  # pragma: no cover - 只在 Windows 上能加载 rasapi32
    """懒加载 rasapi32 的结构体与函数原型；非 Windows 返回 None。"""
    global _RAS
    if _RAS is not None:
        return _RAS
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes
    from types import SimpleNamespace

    class RASIPADDR(ctypes.Structure):
        _fields_ = [("a", ctypes.c_ubyte), ("b", ctypes.c_ubyte), ("c", ctypes.c_ubyte), ("d", ctypes.c_ubyte)]

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class RASIPV6ADDR(ctypes.Structure):
        _fields_ = [("bytes", ctypes.c_ubyte * 16)]

    class RASENTRYW(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("dwfOptions", wintypes.DWORD),
            ("dwCountryID", wintypes.DWORD),
            ("dwCountryCode", wintypes.DWORD),
            ("szAreaCode", wintypes.WCHAR * 11),
            ("szLocalPhoneNumber", wintypes.WCHAR * 129),
            ("dwAlternateOffset", wintypes.DWORD),
            ("ipaddr", RASIPADDR),
            ("ipaddrDns", RASIPADDR),
            ("ipaddrDnsAlt", RASIPADDR),
            ("ipaddrWins", RASIPADDR),
            ("ipaddrWinsAlt", RASIPADDR),
            ("dwFrameSize", wintypes.DWORD),
            ("dwfNetProtocols", wintypes.DWORD),
            ("dwFramingProtocol", wintypes.DWORD),
            ("szScript", wintypes.WCHAR * 260),
            ("szAutodialDll", wintypes.WCHAR * 260),
            ("szAutodialFunc", wintypes.WCHAR * 260),
            ("szDeviceType", wintypes.WCHAR * 17),
            ("szDeviceName", wintypes.WCHAR * 129),
            ("szX25PadType", wintypes.WCHAR * 33),
            ("szX25Address", wintypes.WCHAR * 201),
            ("szX25Facilities", wintypes.WCHAR * 201),
            ("szX25UserData", wintypes.WCHAR * 201),
            ("dwChannels", wintypes.DWORD),
            ("dwReserved1", wintypes.DWORD),
            ("dwReserved2", wintypes.DWORD),
            ("dwSubEntries", wintypes.DWORD),
            ("dwDialMode", wintypes.DWORD),
            ("dwDialExtraPercent", wintypes.DWORD),
            ("dwDialExtraSampleSeconds", wintypes.DWORD),
            ("dwHangUpExtraPercent", wintypes.DWORD),
            ("dwHangUpExtraSampleSeconds", wintypes.DWORD),
            ("dwIdleDisconnectSeconds", wintypes.DWORD),
            ("dwType", wintypes.DWORD),
            ("dwEncryptionType", wintypes.DWORD),
            ("dwCustomAuthKey", wintypes.DWORD),
            ("guidId", GUID),
            ("szCustomDialDll", wintypes.WCHAR * 260),
            ("dwVpnStrategy", wintypes.DWORD),
            ("dwfOptions2", wintypes.DWORD),
            ("dwfOptions3", wintypes.DWORD),
            ("szDnsSuffix", wintypes.WCHAR * 256),
            ("dwTcpWindowSize", wintypes.DWORD),
            ("szPrerequisitePbk", wintypes.WCHAR * 260),
            ("szPrerequisiteEntry", wintypes.WCHAR * 257),
            ("dwRedialCount", wintypes.DWORD),
            ("dwRedialPause", wintypes.DWORD),
            ("ipv6addrDns", RASIPV6ADDR),
            ("ipv6addrDnsAlt", RASIPV6ADDR),
            ("dwIPv4InterfaceMetric", wintypes.DWORD),
            ("dwIPv6InterfaceMetric", wintypes.DWORD),
            ("ipv6addr", RASIPV6ADDR),
            ("dwIPv6PrefixLength", wintypes.DWORD),
            ("dwNetworkOutageTime", wintypes.DWORD),
        ]

    class RASDEVINFOW(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("szDeviceType", wintypes.WCHAR * 17),
            ("szDeviceName", wintypes.WCHAR * 129),
        ]

    class RASCREDENTIALSW(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("dwMask", wintypes.DWORD),
            ("szUserName", wintypes.WCHAR * 257),
            ("szPassword", wintypes.WCHAR * 257),
            ("szDomain", wintypes.WCHAR * 16),
        ]

    class RASENTRYNAMEW(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("szEntryName", wintypes.WCHAR * 257),
            ("dwFlags", wintypes.DWORD),
        ]

    api = ctypes.WinDLL("rasapi32")
    api.RasSetEntryPropertiesW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
    ]
    api.RasSetEntryPropertiesW.restype = wintypes.DWORD
    api.RasSetCredentialsW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.BOOL]
    api.RasSetCredentialsW.restype = wintypes.DWORD
    api.RasDeleteEntryW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    api.RasDeleteEntryW.restype = wintypes.DWORD
    api.RasEnumDevicesW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ]
    api.RasEnumDevicesW.restype = wintypes.DWORD
    api.RasEnumEntriesW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ]
    api.RasEnumEntriesW.restype = wintypes.DWORD
    api.RasGetErrorStringW.argtypes = [wintypes.UINT, wintypes.LPWSTR, wintypes.DWORD]
    api.RasGetErrorStringW.restype = wintypes.DWORD

    _RAS = SimpleNamespace(
        ctypes=ctypes,
        wintypes=wintypes,
        api=api,
        RASENTRYW=RASENTRYW,
        RASDEVINFOW=RASDEVINFOW,
        RASCREDENTIALSW=RASCREDENTIALSW,
        RASENTRYNAMEW=RASENTRYNAMEW,
    )
    return _RAS


def _ras_error_text(ras: Any, code: int) -> str:
    buf = ras.ctypes.create_unicode_buffer(512)
    if ras.api.RasGetErrorStringW(code, buf, 512) == 0 and buf.value:
        return f"{code} {buf.value}"
    return f"RAS 错误 {code}"


def _pppoe_device(ras: Any) -> tuple[str, str]:
    """枚举 RAS 设备，返回本机 PPPoE 设备的 (类型, 名称)；没有就返回空串。"""
    ct = ras.ctypes
    wintypes = ras.wintypes
    size = wintypes.DWORD(0)
    count = wintypes.DWORD(0)
    ras.api.RasEnumDevicesW(None, ct.byref(size), ct.byref(count))
    if size.value == 0:
        return "", ""
    buf = ct.create_string_buffer(size.value)
    stride = size.value // max(1, count.value)
    for i in range(count.value):
        ras.RASDEVINFOW.from_buffer(buf, i * stride).dwSize = stride
    if ras.api.RasEnumDevicesW(buf, ct.byref(size), ct.byref(count)) != 0:
        return "", ""
    for i in range(count.value):
        slot = ras.RASDEVINFOW.from_buffer(buf, i * stride)
        if slot.szDeviceType.lower() == "pppoe":
            return slot.szDeviceType, slot.szDeviceName
    return "", ""


def _ras_create(name: str, username: str, password: str, phonebook: str) -> tuple[bool, str]:
    ras = _load_ras()
    if ras is None:
        return False, "加载 rasapi32 失败（仅支持 Windows）"
    ct = ras.ctypes
    dev_type, dev_name = _pppoe_device(ras)
    if not dev_type:
        return False, "本机没有 PPPoE 设备（WAN Miniport (PPPOE)）"
    pbk = (phonebook or default_phonebook()).strip()
    entry = ras.RASENTRYW()
    entry.dwSize = ct.sizeof(ras.RASENTRYW)
    entry.dwfOptions = RASEO_PREVIEW_USER_PW | RASEO_REQUIRE_MSCHAP2 | RASEO_MODEM_LIGHTS
    entry.dwfNetProtocols = RASNP_IP
    entry.szDeviceType = dev_type
    entry.szDeviceName = dev_name
    rc = ras.api.RasSetEntryPropertiesW(pbk, name, ct.byref(entry), entry.dwSize, None, 0)
    if rc != 0:
        return False, f"创建宽带条目失败: {_ras_error_text(ras, rc)}"
    if username:
        cred = ras.RASCREDENTIALSW()
        cred.dwSize = ct.sizeof(ras.RASCREDENTIALSW)
        cred.dwMask = RASCM_USERNAME | RASCM_PASSWORD
        cred.szUserName = username
        cred.szPassword = password
        rc = ras.api.RasSetCredentialsW(pbk, name, ct.byref(cred), False)
        if rc != 0:
            return True, f"条目已创建，但凭据未保存: {_ras_error_text(ras, rc)}"
        return True, f"已创建宽带条目 {name} 并保存凭据"
    return True, f"已创建宽带条目 {name}"


def _ras_set_credentials(
    name: str, username: str, password: str, phonebook: str = ""
) -> tuple[bool, str]:
    """把账号密码写进已有宽带条目的凭据区（RasSetCredentialsW）。

    审查 P3-12：写成功后拨号走不带口令的 `rasdial <条目>`。条目不存在
    （RasSetCredentialsW 返回 623 等）或非 Windows 时返回 False，由调用方兜底。
    """
    ras = _load_ras()
    if ras is None:
        return False, "加载 rasapi32 失败（仅支持 Windows）"
    ct = ras.ctypes
    cred = ras.RASCREDENTIALSW()
    cred.dwSize = ct.sizeof(ras.RASCREDENTIALSW)
    cred.dwMask = RASCM_USERNAME | RASCM_PASSWORD
    cred.szUserName = username
    cred.szPassword = password
    pbk = (phonebook or default_phonebook()).strip()
    rc = ras.api.RasSetCredentialsW(pbk, name, ct.byref(cred), False)
    if rc != 0:
        return False, _ras_error_text(ras, rc)
    return True, f"已保存宽带条目 {name} 的凭据"


def create_entry(name: str, username: str = "", password: str = "", phonebook: str = "") -> tuple[bool, str]:
    """在当前用户电话簿里建一个 PPPoE 宽带条目（不用先去系统设置手建）。

    走 rasapi32：RasSetEntryPropertiesW 写条目（设备 pppoe + MSCHAPv2），
    RasSetCredentialsW 存账号密码；条目落在 per-user 电话簿，不需要管理员。
    """
    ok, err = _windows_only()
    if not ok:
        return False, err
    clean = (name or "").strip()
    if not clean:
        return False, "缺少宽带连接名"
    return _ras_create(clean, username, password, phonebook)


def _ras_delete(name: str, phonebook: str) -> tuple[bool, str]:
    ras = _load_ras()
    if ras is None:
        return False, "加载 rasapi32 失败（仅支持 Windows）"
    pbk = (phonebook or default_phonebook()).strip()
    rc = ras.api.RasDeleteEntryW(pbk, name)
    if rc != 0:
        return False, f"删除宽带条目失败: {_ras_error_text(ras, rc)}"
    return True, f"已删除宽带条目 {name}"


def delete_entry(name: str, phonebook: str = "") -> tuple[bool, str]:
    """从当前用户电话簿里删除一个宽带条目。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    clean = (name or "").strip()
    if not clean:
        return False, "缺少宽带连接名"
    return _ras_delete(clean, phonebook)


def _ras_list(phonebook: str) -> list[str]:
    ras = _load_ras()
    if ras is None:
        return []
    ct = ras.ctypes
    wintypes = ras.wintypes
    pbk = phonebook.strip() or default_phonebook()
    size = wintypes.DWORD(0)
    count = wintypes.DWORD(0)
    # 第一次调用返回 ERROR_BUFFER_TOO_SMALL（603）并给出所需缓冲区大小，属正常
    ras.api.RasEnumEntriesW(None, pbk, None, ct.byref(size), ct.byref(count))
    if size.value == 0 or count.value == 0:
        return []
    buf = ct.create_string_buffer(size.value)
    stride = size.value // max(1, count.value)
    for i in range(count.value):
        ras.RASENTRYNAMEW.from_buffer(buf, i * stride).dwSize = stride
    if ras.api.RasEnumEntriesW(None, pbk, buf, ct.byref(size), ct.byref(count)) != 0:
        return []
    return [ras.RASENTRYNAMEW.from_buffer(buf, i * stride).szEntryName for i in range(count.value)]


def list_entries(phonebook: str = "") -> list[str]:
    """列出电话簿里的宽带连接条目名；非 Windows 或读不到返回空列表。"""
    if os.name != "nt":
        return []
    return _ras_list(phonebook)
