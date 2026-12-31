"""802.1X 接入：用 Windows 自带的 802.1X 客户端完成链路层认证。

不少校园网（宿舍有线口、eduroam 类无线）没有 Web 门户：认证发生在链路层，
账号密码直接送进交换机 / AP 背后的 RADIUS。本模块负责两件事：

1. 生成系统需要的两份 XML：配置文件（LANProfile / WLANProfile，PEAP +
   MSCHAPv2）与 EAP 用户数据（EapHostUserCredentials，只用于有线）。
2. 调 `netsh lan` / `netsh wlan` 把配置装进系统，再触发重连。

凭据不落盘：XML 只写进临时目录，调用完立刻删；输出里不回显密码。
"""

from __future__ import annotations

import ctypes
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from . import stealth
from .charset import decode_bytes

CREATE_NO_WINDOW = 0x08000000
NETSH_TIMEOUT = 15.0

# PEAP 外层 25，内层 MSCHAPv2 26；两个数字是 EAP 方法注册的官方类型号。
PEAP_TYPE = 25
MSCHAPV2_TYPE = 26

_NS_EAP_HOST_CONFIG = "http://www.microsoft.com/provisioning/EapHostConfig"
_NS_EAP_COMMON = "http://www.microsoft.com/provisioning/EapCommon"
_NS_BASE_EAP_METHOD = "http://www.microsoft.com/provisioning/BaseEapMethodConfig"
_NS_BASE_EAP = "http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1"
_NS_PEAP_V1 = "http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1"
_NS_MSCHAPV2 = "http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1"
_NS_ONE_X = "http://www.microsoft.com/networking/OneX/v1"


def _stop_set(stop: Any) -> bool:
    """stop（threading.Event 或 None）是否已请求停止（审查 login-protocols-3）。"""
    return stop is not None and bool(stop.is_set())


def _call_with_stop(fn: Any, *args: Any, stop: Any = None, **kwargs: Any) -> tuple[bool, str]:
    """把 stop 传给下层；没传 stop 时保持旧调用形态（兼容只有固定形参的打桩）。"""
    if stop is not None:
        kwargs["stop"] = stop
    return fn(*args, **kwargs)


def _run_netsh(
    args: list[str], timeout: float = NETSH_TIMEOUT, stop: Any = None
) -> tuple[bool, str]:
    """跑 netsh 并返回 (成功, 合并输出)。本机系统调用，不走代理。

    stop 置位时立刻结束子进程并返回中断（审查 login-protocols-3）：有线 802.1X
    三次 netsh 各 15 秒，stop() 的等待会被顶穿。传了 stop 时改用 Popen 轮询，
    没传 stop 时仍走 subprocess.run（兼容 (args, timeout) 打桩）。
    """
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    if stop is not None:
        try:
            proc = subprocess.Popen(
                args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return False, f"{type(exc).__name__}: {exc}"
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            try:
                out_b, err_b = proc.communicate(timeout=0.2)
                break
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
        returncode = proc.returncode
    else:
        try:
            completed = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return False, f"{type(exc).__name__}: {exc}"
        returncode = completed.returncode
        out_b, err_b = completed.stdout, completed.stderr
    out = decode_bytes(out_b or b"")
    err = decode_bytes(err_b or b"")
    text = (out + err).strip()
    if returncode != 0 and any(k in text for k in ("dot3svc", "Wired AutoConfig", "有线自动配置服务")):
        text += "（提示：先以管理员运行 net start dot3svc 启动有线自动配置服务）"
    return returncode == 0, text


def _eap_config_xml(trust_any: bool = True) -> str:
    """PEAP（外层 25）+ MSCHAPv2（内层 26）的 EAPConfig 片段。

    结构照抄微软 WPA2-Enterprise with PEAP-MSCHAPv2 样例（前缀 + http://
    provisioning 命名空间）：Win11 的 netsh 按这套命名空间校验，用默认命名
    空间或 https:// 会报 0x80001/0x80002 配置文件无效。
    trust_any=True 时关掉服务器证书校验提示（校园网 RADIUS 常用私签证书）。
    """
    disable_prompt = "true" if trust_any else "false"
    return (
        "<EAPConfig>"
        f'<EapHostConfig xmlns="{_NS_EAP_HOST_CONFIG}" xmlns:eapCommon="{_NS_EAP_COMMON}" '
        f'xmlns:baseEap="{_NS_BASE_EAP_METHOD}">'
        "<EapMethod>"
        f"<eapCommon:Type>{PEAP_TYPE}</eapCommon:Type>"
        "<eapCommon:AuthorId>0</eapCommon:AuthorId>"
        "</EapMethod>"
        f'<Config xmlns:baseEap="{_NS_BASE_EAP}" xmlns:msPeap="{_NS_PEAP_V1}" '
        f'xmlns:msChapV2="{_NS_MSCHAPV2}">'
        "<baseEap:Eap>"
        f"<baseEap:Type>{PEAP_TYPE}</baseEap:Type>"
        "<msPeap:EapType>"
        "<msPeap:ServerValidation>"
        f"<msPeap:DisableUserPromptForServerValidation>{disable_prompt}</msPeap:DisableUserPromptForServerValidation>"
        "<msPeap:TrustedRootCA/>"
        "</msPeap:ServerValidation>"
        "<msPeap:FastReconnect>true</msPeap:FastReconnect>"
        "<msPeap:InnerEapOptional>0</msPeap:InnerEapOptional>"
        "<baseEap:Eap>"
        f"<baseEap:Type>{MSCHAPV2_TYPE}</baseEap:Type>"
        "<msChapV2:EapType>"
        "<msChapV2:UseWinLogonCredentials>false</msChapV2:UseWinLogonCredentials>"
        "</msChapV2:EapType>"
        "</baseEap:Eap>"
        "<msPeap:EnableQuarantineChecks>false</msPeap:EnableQuarantineChecks>"
        "<msPeap:RequireCryptoBinding>false</msPeap:RequireCryptoBinding>"
        "<msPeap:PeapExtensions/>"
        "</msPeap:EapType>"
        "</baseEap:Eap>"
        "</Config>"
        "</EapHostConfig>"
        "</EAPConfig>"
    )


def lan_profile_xml(auth_mode: str = "user", trust_any: bool = True) -> str:
    """有线 802.1X 配置文件（LANProfile v1）。

    没有 <name> 元素：有线配置名取自 XML 文件名，所以落盘时文件名要用
    期望的配置名（见 _run_with_temp_xml 的 filename 参数）。
    """
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<LANProfile xmlns="http://www.microsoft.com/networking/LAN/profile/v1">'
        "<MSM>"
        "<security>"
        "<OneXEnforced>false</OneXEnforced>"
        "<OneXEnabled>true</OneXEnabled>"
        f'<OneX xmlns="{_NS_ONE_X}">'
        f"<authMode>{escape(auth_mode)}</authMode>"
        f"{_eap_config_xml(trust_any=trust_any)}"
        "</OneX>"
        "</security>"
        "</MSM>"
        "</LANProfile>"
    )


def wlan_profile_xml(
    ssid: str,
    connection_mode: str = "auto",
    auth_mode: str = "user",
    trust_any: bool = True,
    profile_name: str = "",
) -> str:
    """无线 WPA2-Enterprise 配置文件（WLANProfile v1，PEAP + MSCHAPv2）。

    注意 <authentication> 写的是 WPA2 而不是 WPA2-Enterprise：后者是
    netsh 界面里的叫法，写进 XML 会被判 0x80001 架构无效；企业模式由
    <useOneX>true</useOneX> 标志。SSID 同时写 hex 与 name 两份，中文 /
    特殊字符的 SSID 在部分无线网卡上只认 hex。凭据不在这里——无线 EAP
    用户数据由系统在首次连接时提示，或已由系统凭据管理器保存。

    profile_name 是 WLANProfile 的 <name>（系统里的配置名），缺省用 SSID；
    connect_wlan 后续拿它调 set_wlan_userdata / netsh wlan connect，必须与
    这里写的一致，否则报 Win32 1168 / 找不到配置（审查 login-protocols-10）。
    """
    clean = ssid.strip()
    if not clean:
        raise ValueError("SSID 不能为空")
    profile = (profile_name or "").strip() or clean
    name = escape(clean)
    profile_xml_name = escape(profile)
    hex_name = clean.encode("utf-8").hex().upper()
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">'
        f"<name>{profile_xml_name}</name>"
        "<SSIDConfig>"
        f"<SSID><hex>{hex_name}</hex><name>{name}</name></SSID>"
        "</SSIDConfig>"
        "<connectionType>ESS</connectionType>"
        f"<connectionMode>{escape(connection_mode)}</connectionMode>"
        "<MSM>"
        "<security>"
        "<authEncryption>"
        "<authentication>WPA2</authentication>"
        "<encryption>AES</encryption>"
        "<useOneX>true</useOneX>"
        "</authEncryption>"
        f'<OneX xmlns="{_NS_ONE_X}">'
        f"<authMode>{escape(auth_mode)}</authMode>"
        f"{_eap_config_xml(trust_any=trust_any)}"
        "</OneX>"
        "</security>"
        "</MSM>"
        "</WLANProfile>"
    )


def eap_userdata_xml(username: str, password: str, domain: str = "") -> str:
    """EAP 用户数据（EapHostUserCredentials）：PEAP + MSCHAPv2 的账号密码。

    给 `netsh lan set eapuserdata` 用；有线 802.1X 的凭据靠它注入。
    结构照微软 PEAP MS-CHAPv2 User Properties 样例：外层 EapMethod 写 PEAP
    (25)，Credentials 里再嵌一层 PEAP → MSCHAPv2 (26) 的 Username / Password。
    """
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<EapHostUserCredentials xmlns="http://www.microsoft.com/provisioning/EapHostUserCredentials" '
        'xmlns:eapCommon="http://www.microsoft.com/provisioning/EapCommon" '
        'xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapMethodUserCredentials">'
        "<EapMethod>"
        f"<eapCommon:Type>{PEAP_TYPE}</eapCommon:Type>"
        "<eapCommon:AuthorId>0</eapCommon:AuthorId>"
        "</EapMethod>"
        '<Credentials xmlns:baseEap="http://www.microsoft.com/provisioning/BaseEapUserPropertiesV1" '
        'xmlns:MsPeap="http://www.microsoft.com/provisioning/MsPeapUserPropertiesV1" '
        'xmlns:msChapV2="http://www.microsoft.com/provisioning/MsChapV2UserPropertiesV1">'
        "<baseEap:Eap>"
        f"<baseEap:Type>{PEAP_TYPE}</baseEap:Type>"
        "<MsPeap:EapType>"
        f"<MsPeap:RoutingIdentity>{escape(username)}</MsPeap:RoutingIdentity>"
        "<baseEap:Eap>"
        f"<baseEap:Type>{MSCHAPV2_TYPE}</baseEap:Type>"
        "<msChapV2:EapType>"
        f"<msChapV2:Username>{escape(username)}</msChapV2:Username>"
        f"<msChapV2:Password>{escape(password)}</msChapV2:Password>"
        f"<msChapV2:LogonDomain>{escape(domain)}</msChapV2:LogonDomain>"
        "</msChapV2:EapType>"
        "</baseEap:Eap>"
        "</MsPeap:EapType>"
        "</baseEap:Eap>"
        "</Credentials>"
        "</EapHostUserCredentials>"
    )


def _windows_only() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "802.1X 通过 Windows 自带客户端（netsh lan/wlan）实现，仅支持 Windows"
    return True, ""


_UNSAFE_FILENAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def _safe_profile_filename(name: str, default: str = "campusnet") -> str:
    """把配置名清洗成可作 Windows 文件名的安全串（审查 login-protocols-11）。

    无线配置的临时文件已改用固定名；有线 LANProfile 没有 <name> 元素，
    netsh lan 用文件名当配置名，不能换成固定名，只能把 / \\ : 等 Windows
    文件名非法字符与 .. 替换掉，避免 SSID/配置名含这些字符时写文件失败或
    写进临时目录之外。
    """
    cleaned = _UNSAFE_FILENAME_CHARS_RE.sub("_", (name or "").strip())
    cleaned = cleaned.replace("..", "_").strip(" .")
    return cleaned or default


_DOT1X_TMP_PREFIX = "campusnet_dot1x_"
_DOT1X_STALE_SECONDS = 86400
# 审查 security-surface-4：临时 XML 清不掉时 _run_with_temp_xml 会把这条警告拼进返回
# 消息；connect_lan / connect_wlan 收尾时据此把告警写进 warning 日志，并保证成功
# 返回的消息里仍带着未清理路径（外层 portal.dot1x_login 成功分支只回报固定文案）。
TEMP_XML_WARNING_MARK = "警告：含明文凭据的 802.1X 临时文件未能清理"


def _temp_xml_warning_parts(message: str) -> list[str]:
    """从返回消息里拆出「临时 EAP XML 未清理」告警段（审查 security-surface-4）。"""
    return [
        part.strip()
        for part in str(message or "").split(" | ")
        if TEMP_XML_WARNING_MARK in part
    ]


def _log_temp_xml_warning(message: str) -> bool:
    """把临时 EAP XML 未清理的告警写进 warning 日志（审查 security-surface-4）。

    成功路径下外层只取 ok 不看 out，含明文凭据的文件留在 %TEMP% 就没有任何
    用户可见提示；这里统一落一条 warning 日志（经 logging_setup 进日志文件），
    也供排查包/日志事后发现未清理路径。
    """
    parts = _temp_xml_warning_parts(message)
    for part in parts:
        logging.getLogger(__name__).warning("%s", part)
    return bool(parts)


def _steps_result(steps: list[str], suffix: str = "") -> str:
    """拼 connect_lan / connect_wlan 的返回消息，收尾时消费未清理警告。"""
    message = " | ".join(steps)
    if suffix:
        message = f"{message} | {suffix}" if message else suffix
    _log_temp_xml_warning(message)
    return message


def _make_writable(path: Path) -> None:
    """清掉只读位，让 wipe_file / rmtree 能处理只读临时文件（审查 security-surface-7）。

    公共实现收在 stealth.make_writable，与 logging_setup 的过期截图清理共用一份。
    """
    stealth.make_writable(path)


def _wipe_temp_xml(path: Path) -> bool:
    """零覆盖删除临时 XML；wipe_file 失败（只读/占用）时先清只读位再重试。"""
    if not path.exists():
        return True
    if stealth.wipe_file(path):
        return True
    _make_writable(path)
    return stealth.wipe_file(path)


def _remove_tree(tmpdir: Path) -> list[str]:
    """删临时目录并返回仍未清理掉的路径；删前逐项清只读位，不再 ignore_errors 吞失败。"""
    if not tmpdir.exists():
        return []
    for root, dirs, files in os.walk(tmpdir):
        for name in files:
            _make_writable(Path(root) / name)
        for name in dirs:
            _make_writable(Path(root) / name)
    try:
        shutil.rmtree(tmpdir)
    except OSError:
        pass
    if not tmpdir.exists():
        return []
    leftovers = [str(item) for item in tmpdir.rglob("*") if item.exists()]
    if not leftovers and tmpdir.exists():
        leftovers = [str(tmpdir)]
    return leftovers


def _sweep_stale_temp_dirs(max_age: float = _DOT1X_STALE_SECONDS) -> int:
    """清理崩溃/被强杀后残留超龄的 campusnet_dot1x_* 临时目录（审查 security-surface-7）。

    进程在 netsh 执行期间被强杀时 finally 不会执行，含明文凭据的 XML 会留在
    %TEMP%；每次进入 _run_with_temp_xml 前按 mtime 清掉超过 1 天的残留。
    """
    base = Path(tempfile.gettempdir())
    try:
        entries = list(base.glob(f"{_DOT1X_TMP_PREFIX}*"))
    except OSError:
        return 0
    now = time.time()
    removed = 0
    for entry in entries:
        try:
            if not entry.is_dir():
                continue
            if now - entry.stat().st_mtime < max_age:
                continue
        except OSError:
            continue
        if not _remove_tree(entry):
            removed += 1
    return removed


def _run_with_temp_xml(
    xml_text: str,
    filename: str,
    build_args: Any,
    timeout: float = NETSH_TIMEOUT,
    stop: Any = None,
) -> tuple[bool, str]:
    """把 XML 写进独立临时目录 → 让 build_args(路径) 给出命令 → 跑完删目录。

    stop 透传给 _run_netsh，置位即结束 netsh 子进程（审查 login-protocols-3）。
    审查 security-surface-7：检查 wipe_file 返回值、失败先清只读位重试；仍清不掉
    时把未清理路径写进返回消息，不能让含明文密码的 XML 无声留在 %TEMP%。
    """
    try:
        _sweep_stale_temp_dirs()
    except Exception:  # noqa: BLE001 - 清扫旧残留失败不该影响本次调用
        pass
    tmpdir = Path(tempfile.mkdtemp(prefix=_DOT1X_TMP_PREFIX))
    path = tmpdir / filename
    ok, message = False, ""
    leftovers: list[str] = []
    try:
        # 审查 security-surface-12：XML 里带明文密码（PEAP/MSCHAPv2），文件用
        # 0600 建；删前先 stealth.wipe_file 零覆盖，再删临时目录，不留可恢复副本。
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(xml_text)
        ok, message = _call_with_stop(
            _run_netsh, build_args(str(path)), timeout=timeout, stop=stop
        )
    except OSError as exc:
        ok, message = False, f"{type(exc).__name__}: {exc}"
    finally:
        wiped = _wipe_temp_xml(path)
        leftovers = _remove_tree(tmpdir)
        if not wiped and path.exists() and str(path) not in leftovers:
            leftovers.append(str(path))
    if leftovers:
        warning = (
            "警告：含明文凭据的 802.1X 临时文件未能清理，请手工删除："
            + "、".join(leftovers)
        )
        message = f"{message} | {warning}" if message else warning
    return ok, message


def add_lan_profile(
    interface: str, profile_name: str = "campusnet", stop: Any = None
) -> tuple[bool, str]:
    """给指定有线接口装一份 802.1X 配置（PEAP/MSCHAPv2）。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    if not interface.strip():
        return False, "缺少有线接口名（netsh lan show interfaces 可查）"
    name = (profile_name or "campusnet").strip() or "campusnet"
    xml_text = lan_profile_xml()
    return _call_with_stop(
        _run_with_temp_xml,
        xml_text,
        f"{_safe_profile_filename(name)}.xml",
        lambda path: ["netsh", "lan", "add", "profile", f"filename={path}", f"interface={interface}"],
        stop=stop,
    )


def set_lan_userdata(
    interface: str,
    username: str,
    password: str,
    domain: str = "",
    all_users: bool = False,
    stop: Any = None,
) -> tuple[bool, str]:
    """把 MSCHAPv2 凭据写进有线接口的 EAP 用户数据。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    if not username:
        return False, "缺少 802.1X 账号"
    xml_text = eap_userdata_xml(username, password, domain)
    flag = "yes" if all_users else "no"
    return _call_with_stop(
        _run_with_temp_xml,
        xml_text,
        "eapuserdata.xml",
        lambda path: [
            "netsh",
            "lan",
            "set",
            "eapuserdata",
            f"filename={path}",
            f"allusers={flag}",
            f"interface={interface}",
        ],
        stop=stop,
    )


def reconnect_lan(interface: str = "", stop: Any = None) -> tuple[bool, str]:
    """让有线接口重新走一遍 802.1X（不指定接口则全部重连）。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    args = ["netsh", "lan", "reconnect"]
    if interface.strip():
        args.append(f"interface={interface}")
    return _call_with_stop(_run_netsh, args, stop=stop)


def connect_lan(
    interface: str,
    profile_name: str = "campusnet",
    username: str = "",
    password: str = "",
    domain: str = "",
    all_users: bool = False,
    stop: Any = None,
) -> tuple[bool, str]:
    """有线 802.1X 一条龙：装配置 →（给了账号就）写凭据 → 重连。

    任何一步失败立刻停：后面的步骤依赖前一步装好的配置。
    stop 置位后不再走下一步（审查 login-protocols-3）。
    """
    steps: list[str] = []
    if _stop_set(stop):
        return False, "收到停止指令，已中断 802.1X"
    ok, out = _call_with_stop(add_lan_profile, interface, profile_name, stop=stop)
    steps.append(f"添加配置: {out}")
    if _stop_set(stop):
        return False, _steps_result(steps, "收到停止指令，已中断 802.1X")
    if not ok:
        return False, _steps_result(steps)
    if username:
        ok, out = _call_with_stop(
            set_lan_userdata, interface, username, password, domain, all_users, stop=stop
        )
        steps.append(f"写入凭据: {out}")
        if _stop_set(stop):
            return False, _steps_result(steps, "收到停止指令，已中断 802.1X")
        if not ok:
            return False, _steps_result(steps)
    ok, out = _call_with_stop(reconnect_lan, interface, stop=stop)
    steps.append(f"重连: {out or '已触发'}")
    return ok, _steps_result(steps)


WLAN_SET_EAPHOST_DATA_ALL_USERS = 0x00000001


# 审查 P2-45：WLAN API 结构体提到模块级，测试可以用假 wlanapi 填充接口列表。
class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", _GUID),
        ("strInterfaceDescription", wintypes.WCHAR * 256),
        ("isState", wintypes.DWORD),
    ]


class _WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("InterfaceInfo", _WLAN_INTERFACE_INFO * 1),
    ]


def _bind_wlanapi(wlanapi: Any) -> bool:
    """给 wlanapi 的五个函数钉上 ctypes 签名（审查 P2-45）。

    缺少导出函数返回 False；测试假对象（绑定方法）设不了 argtypes 就跳过——
    Python 假函数本身不做 ctypes 类型校验，不影响调用。
    """
    try:
        open_handle = wlanapi.WlanOpenHandle
        close_handle = wlanapi.WlanCloseHandle
        enum_interfaces = wlanapi.WlanEnumInterfaces
        set_userdata = wlanapi.WlanSetProfileEapXmlUserData
        free_memory = wlanapi.WlanFreeMemory
    except AttributeError:
        return False
    try:
        open_handle.argtypes = [
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.HANDLE),
        ]
        open_handle.restype = wintypes.DWORD
        close_handle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        close_handle.restype = wintypes.DWORD
        enum_interfaces.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)),
        ]
        enum_interfaces.restype = wintypes.DWORD
        set_userdata.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_GUID),
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.LPCWSTR,
            ctypes.c_void_p,
        ]
        set_userdata.restype = wintypes.DWORD
        free_memory.argtypes = [ctypes.c_void_p]
        free_memory.restype = None
    except (AttributeError, TypeError):
        pass
    return True


def _wlan_set_eap_userdata(
    profile: str,
    xml_text: str,
    all_users: bool = False,
    wlanapi: Any = None,
) -> tuple[bool, str]:
    """调 wlanapi 的 WlanSetProfileEapXmlUserData，把 EAP 用户数据绑到无线配置。

    netsh wlan 没有写 EAP 凭据的子命令，只能走 WLAN API。返回 (成功, 说明)；
    失败时带 Win32 错误码（87=XML 不合法，1168=配置不存在，5=权限不足）。
    wlanapi 参数供测试注入假 API（照 netwatch.start(iphlpapi=...)），正常调用不用传。
    """
    if os.name != "nt":
        return False, "仅支持 Windows"
    if wlanapi is None:
        try:
            wlanapi = ctypes.WinDLL("wlanapi")  # type: ignore[attr-defined]
        except (OSError, AttributeError) as exc:
            return False, f"加载 wlanapi 失败: {exc}"
    if not _bind_wlanapi(wlanapi):  # 审查 P2-45
        return False, "加载 wlanapi 失败: 缺少导出函数"

    negotiated = wintypes.DWORD()
    handle = wintypes.HANDLE()
    rc = wlanapi.WlanOpenHandle(2, None, ctypes.byref(negotiated), ctypes.byref(handle))
    if rc != 0:
        return False, f"WlanOpenHandle 失败: Win32 错误 {rc}"
    try:
        iface_list = ctypes.POINTER(_WLAN_INTERFACE_INFO_LIST)()
        rc = wlanapi.WlanEnumInterfaces(handle, None, ctypes.byref(iface_list))
        if rc != 0:
            return False, f"WlanEnumInterfaces 失败: Win32 错误 {rc}"
        try:
            if iface_list.contents.dwNumberOfItems < 1:
                return False, "没有无线接口"
            guid = iface_list.contents.InterfaceInfo[0].InterfaceGuid
            flags = WLAN_SET_EAPHOST_DATA_ALL_USERS if all_users else 0
            rc = wlanapi.WlanSetProfileEapXmlUserData(
                handle, ctypes.byref(guid), profile, flags, xml_text, None
            )
            if rc != 0:
                hint = {
                    5: "（权限不足，试试管理员运行）",
                    87: "（EAP 用户数据 XML 不合法）",
                    1168: "（找不到该无线配置）",
                }.get(rc, "")
                return False, f"WlanSetProfileEapXmlUserData 失败: Win32 错误 {rc}{hint}"
            return True, f"已写入 {profile} 的 EAP 用户数据"
        finally:
            wlanapi.WlanFreeMemory(iface_list)
    finally:
        wlanapi.WlanCloseHandle(handle, None)


def set_wlan_userdata(
    profile_name: str,
    username: str,
    password: str,
    domain: str = "",
    all_users: bool = False,
    stop: Any = None,
) -> tuple[bool, str]:
    """把 PEAP-MSCHAPv2 凭据写进无线配置（WlanSetProfileEapXmlUserData）。

    配置必须先存在（connect_wlan 先 add profile 再调这个）；写完 Windows
    连接该 SSID 时就不再弹账号密码框。stop 置位时不再写（审查 login-protocols-3）。
    """
    ok, err = _windows_only()
    if not ok:
        return False, err
    if _stop_set(stop):
        return False, "收到停止指令，已中断 802.1X"
    name = (profile_name or "").strip()
    if not name:
        return False, "缺少无线配置名"
    if not username:
        return False, "缺少 802.1X 账号"
    return _wlan_set_eap_userdata(name, eap_userdata_xml(username, password, domain), all_users)


def connect_wlan(
    ssid: str,
    profile_name: str = "",
    connection_mode: str = "auto",
    auth_mode: str = "user",
    trust_any: bool = True,
    username: str = "",
    password: str = "",
    domain: str = "",
    all_users: bool = False,
    stop: Any = None,
) -> tuple[bool, str]:
    """无线 WPA2-Enterprise：装配置（配置名取 profile_name，缺省 SSID）→（给了账号就）写凭据 → 发起连接。

    无线 EAP 凭据 netsh 没有入口，走 wlanapi 的 WlanSetProfileEapXmlUserData；
    不写的话 Windows 会在首次连接时弹窗要账号密码。
    stop 置位后不再走下一步（审查 login-protocols-3）。
    """
    ok, err = _windows_only()
    if not ok:
        return False, err
    clean = (ssid or "").strip()
    if not clean:
        return False, "缺少无线 SSID"
    if _stop_set(stop):
        return False, "收到停止指令，已中断 802.1X"
    name = (profile_name or "").strip() or clean
    try:
        xml_text = wlan_profile_xml(
            clean,
            connection_mode=connection_mode,
            auth_mode=auth_mode,
            trust_any=trust_any,
            profile_name=name,
        )
    except ValueError as exc:
        return False, str(exc)
    # 审查 login-protocols-11：临时文件用固定安全名，配置名只写进 XML <name>
    ok, out = _call_with_stop(
        _run_with_temp_xml,
        xml_text,
        "wlanprofile.xml",
        lambda path: ["netsh", "wlan", "add", "profile", f"filename={path}", "user=current"],
        stop=stop,
    )
    if _stop_set(stop):
        return False, _steps_result([f"添加配置: {out}", "收到停止指令，已中断 802.1X"])
    if not ok:
        return False, _steps_result([f"添加配置失败: {out}"])
    # 审查 security-surface-4：添加配置成功也消费 out 里可能带的「临时 XML 未清理」
    # 警告，不能因成功分支丢弃 out 而让含明文凭据的残留路径无声消失。
    steps = ["配置已添加", *_temp_xml_warning_parts(out)]
    if username:
        ok, out = _call_with_stop(
            set_wlan_userdata, name, username, password, domain, all_users, stop=stop
        )
        steps.append(f"写入凭据: {out}")
        if _stop_set(stop):
            return False, _steps_result(steps, "收到停止指令，已中断 802.1X")
        if not ok:
            return False, _steps_result(steps)
    ok, out = _call_with_stop(
        _run_netsh, ["netsh", "wlan", "connect", f"name={name}", f"ssid={clean}"], stop=stop
    )
    steps.append(f"连接: {out or '已发起'}")
    return ok, _steps_result(steps)


def disconnect_wlan(ssid: str = "") -> tuple[bool, str]:
    """断开当前无线连接（802.1X 无线注销用）。

    有线 802.1X 没有等价的软注销命令，只有禁用网卡；那条路破坏性太大，
    留给用户自己决定，这里只处理无线。
    """
    ok, err = _windows_only()
    if not ok:
        return False, err
    args = ["netsh", "wlan", "disconnect"]
    if ssid.strip():
        args.append(f"ssid={ssid.strip()}")
    return _run_netsh(args)


def lan_interfaces() -> tuple[bool, str]:
    """当前有线接口列表（netsh lan show interfaces 原文）。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    return _run_netsh(["netsh", "lan", "show", "interfaces"])
