"""主动下线：按 login_mode 调对应门户的注销接口，并暂停自动重连。

为什么要有「暂停」：本项目默认 15 秒一轮探活，掉线就重登。只发一次注销请求，
下一轮监控会把会话立刻建回来——用户看到的「已注销」两分钟后就失效了。
注销后把 (账号 → 截止时间) 写进 settings 的 logout_pauses，Monitor 在截止
前跳过该账号，到点自动恢复检测与重连。暂停只影响本程序，不动账号的 enabled
配置：用户随时可以点「恢复」，也不必记得去改配置。

注销按门户类型分派：

- srun    ：`action=logout`（bitsrun / luci-app-srun-login 同款参数），
            再用 `rad_user_info` 确认会话是否真的消失；
- drcom   ：新版 ePortal `/portal/logout`（guet-drcom 的参数表），
            失败时退回固定 drcom/123 的通用参数；
- ruijie  ：`InterFace.do?method=logout`；
- http    ：打开门户页，找「注销 / 下线 / logout」链接或表单，逐个尝试；
- pppoe   ：`rasdial <条目> /disconnect`；
- dot1x   ：无线走 `netsh wlan disconnect`，有线没有软注销接口，如实报不支持；
- browser / manual：不做自动化，只暂停（用户自己在浏览器里点注销）。

结果统一为 dict，字段见 `logout_account()`。
"""

from __future__ import annotations

import html
import json
import re
import threading
import time
import urllib.parse
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable

from . import dot1x as dot1x_mod
from . import drcom as drcom_mod
from . import portal as portal_mod
from . import pppoe as pppoe_mod
from . import probe as probe_mod
from . import ruijie as ruijie_mod
from . import session as session_mod
from . import srun as srun_mod
from . import wifi as wifi_mod
from .storage import STATE_OFFLINE, STATE_ONLINE, STATE_UNKNOWN, Account, Store

ProgressCallback = Callable[[str, str], None]

#: settings 表里存暂停表的键：{"<account_id>": <unix 截止时间>}
PAUSE_SETTING_KEY = "logout_pauses"
DEFAULT_PAUSE_SECONDS = 600
MAX_PAUSE_SECONDS = 7 * 24 * 3600

STATE_SUCCESS = "success"
STATE_OFFLINE_ALREADY = "offline"
STATE_FAILED = "failed"
STATE_UNSUPPORTED = "unsupported"
STATE_ERROR = "error"

_OK_STATES = (STATE_SUCCESS, STATE_OFFLINE_ALREADY)

# 暂停表是「读—改—写」，两个并发注销/恢复会互相覆盖（后写的把先写的账号抹掉）。
# Store 只保证单条 SQL 串行，管不到这个 JSON 字段的复合更新，所以在这里加锁。
_PAUSE_LOCK = threading.RLock()
# 审查 storage-config-3：进程内 RLock 挡不住 CLI 与服务端两个进程同时读改写
# logout_pauses（后写进程拿旧快照覆盖，刚暂停的账号被抹回、或刚恢复的又冒出来）。
# 照 failover/ddns 的做法，再用 lockfile 的跨进程文件锁（与数据库同目录）串行化。
# 等锁超时/锁路径不可用时退回进程内锁：暂停是尽力而为，不能把注销拖死。
PAUSE_LOCK_TIMEOUT = 10.0
_PAUSE_LOCK_STATE = threading.local()


def _pause_lock_path(store: Any) -> Path | None:
    """跨进程锁文件路径：跟 store 的数据库放一起；无数据库路径时只在进程内加锁。"""
    db = getattr(store, "db_path", None) if store is not None else None
    if not db:
        return None
    path = Path(str(db))
    return path.with_name(path.name + ".logout.lock")


def _acquire_pause_process_lock(store: Any) -> Any:
    """拿跨进程暂停表锁；锁路径不可用或等锁超时返回 None（调用方退回进程内锁）。"""
    path = _pause_lock_path(store)
    if path is None:
        return None
    from .lockfile import SingleInstance

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None
    if path.is_dir():
        return None
    lock = SingleInstance(path)
    deadline = time.monotonic() + max(0.0, float(PAUSE_LOCK_TIMEOUT))
    missing = 0
    while not lock.acquire():
        if path.exists():
            missing = 0
        else:
            missing += 1
            if missing >= 4:
                return None
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.05)
    return lock


@contextmanager
def _pause_guard(store: Any):
    """暂停表读改写临界区：进程内 RLock + 跨进程文件锁（审查 storage-config-3）。

    同线程重入（例如测试/上层在已持锁时再调 set_pause）直接放行，不重复抢文件锁。
    """
    depth = getattr(_PAUSE_LOCK_STATE, "depth", 0)
    if depth:
        _PAUSE_LOCK_STATE.depth = depth + 1
        try:
            yield
        finally:
            _PAUSE_LOCK_STATE.depth = depth
        return
    lock = _acquire_pause_process_lock(store)
    try:
        with _PAUSE_LOCK:
            _PAUSE_LOCK_STATE.depth = 1
            try:
                yield
            finally:
                _PAUSE_LOCK_STATE.depth = 0
    finally:
        if lock is not None:
            try:
                lock.release()
            except OSError:
                pass


# ---------------------------------------------------------------- 暂停表


def _read_pauses(store: Any) -> dict[str, float]:
    """读暂停表；脏数据（非 JSON、非 dict、非数字）一律忽略。"""
    if store is None:
        return {}
    try:
        raw = store.get_setting(PAUSE_SETTING_KEY, {})
    except Exception:  # noqa: BLE001 - 读设置失败不能把注销一起拖死
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            return {}
    if not isinstance(raw, dict):
        return {}
    out: dict[str, float] = {}
    for key, value in raw.items():
        try:
            until = float(value)
        except (TypeError, ValueError, OverflowError):
            continue
        if until > 0:
            out[str(key)] = until
    return out


def _write_pauses(store: Any, pauses: dict[str, float]) -> bool:
    """写回暂停表；写不进去返回 False（调用方按「没暂停」处理）。"""
    if store is None:
        return False
    try:
        store.set_setting(PAUSE_SETTING_KEY, pauses)
        return True
    except Exception:  # noqa: BLE001 - 暂停是尽力而为，不能把注销/恢复拖成异常
        return False


def paused_until(store: Any, account_id: int) -> float:
    """该账号的暂停截止时间（unix 秒）；没有暂停返回 0。"""
    try:
        key = str(int(account_id))
    except (TypeError, ValueError):
        return 0.0
    with _PAUSE_LOCK:
        return float(_read_pauses(store).get(key, 0.0) or 0.0)


def set_pause(store: Any, account_id: int, seconds: int) -> float:
    """写入暂停；seconds<=0 等价于清除。返回截止时间（0 表示未暂停）。"""
    if store is None:
        return 0.0
    try:
        key = str(int(account_id))
    except (TypeError, ValueError):
        return 0.0
    seconds = max(0, min(MAX_PAUSE_SECONDS, int(seconds or 0)))
    now = time.time()
    with _pause_guard(store):
        pauses = {k: v for k, v in _read_pauses(store).items() if v > now}
        if seconds <= 0:
            pauses.pop(key, None)
            _write_pauses(store, pauses)
            return 0.0
        until = now + seconds
        pauses[key] = until
        return until if _write_pauses(store, pauses) else 0.0


def clear_pause(store: Any, account_id: int) -> bool:
    """清除暂停；之前确实处于暂停中才返回 True。"""
    if store is None:
        return False
    try:
        key = str(int(account_id))
    except (TypeError, ValueError):
        return False
    with _pause_guard(store):
        pauses = _read_pauses(store)
        if key not in pauses:
            return False
        pauses.pop(key, None)
        return _write_pauses(store, pauses)


def pause_remaining(store: Any, account_id: int) -> int:
    """剩余暂停秒数；已过期或未暂停返回 0。"""
    until = paused_until(store, account_id)
    return max(0, int(until - time.time())) if until else 0


# ---------------------------------------------------------------- 各门户注销


def _logout_srun(
    account: Account, store: Any, emit: ProgressCallback
) -> tuple[str, str, str]:
    config = portal_mod.srun_config_for(account, timeout=10.0, guess_ip=True)
    ok, reason = srun_mod.srun_logout(config, on_progress=emit)
    if not ok:
        return STATE_FAILED, reason, f"ac_id={config.ac_id} ip={config.ip}"
    try:
        state, detail = srun_mod.auth_state(config)
    except Exception as exc:  # noqa: BLE001 - 注销已受理，复核失败只降级说明
        return STATE_SUCCESS, reason, f"会话复核失败：{type(exc).__name__}: {exc}"
    if state is False:
        return STATE_SUCCESS, f"{reason}，门户确认会话已消失", detail
    if state is True:
        return STATE_SUCCESS, f"{reason}，但门户仍显示在线（{detail}）", detail
    return STATE_SUCCESS, reason, detail


def _logout_drcom(
    account: Account, store: Any, emit: ProgressCallback
) -> tuple[str, str, str]:
    base = (account.portal_url or "").strip()
    if not base:
        return STATE_ERROR, "未配置门户地址", ""
    cookies = session_mod.load(store, base, account.username)
    extra = account.extra_fields or {}
    # 审查 login-protocols-9：与 Dr.COM 登录同口径解析 user_ip / user_mac 等别名，
    # 否则 discovery 写回的隐藏域原名字段被忽略，drcom.logout 回落猜 IP/MAC。
    ip, mac = portal_mod._login_ip_mac(extra)
    return drcom_mod.logout(
        base,
        account.username,
        ip=ip,
        mac=mac,
        timeout=10.0,
        on_progress=emit,
        cookies=cookies,
    )


def _logout_ruijie(
    account: Account, store: Any, emit: ProgressCallback
) -> tuple[str, str, str]:
    base = (account.portal_url or "").strip()
    if not base:
        return STATE_ERROR, "未配置门户地址", ""
    cookies = session_mod.load(store, base, account.username)
    extra = account.extra_fields or {}
    return ruijie_mod.logout(
        base,
        username=account.username,
        query_string=str(extra.get("queryString") or extra.get("query_string") or ""),
        insecure=base.lower().startswith("https"),
        timeout=10.0,
        on_progress=emit,
        cookies=cookies,
    )


def _logout_pppoe(
    account: Account, store: Any, emit: ProgressCallback
) -> tuple[str, str, str]:
    extra = account.extra_fields or {}
    name = str(extra.get("pppoe_name") or account.name or "campusnet").strip()
    emit("submit", f"断开宽带连接：{name}")
    ok, out = pppoe_mod.disconnect(name)
    return (
        STATE_SUCCESS if ok else STATE_FAILED,
        out or ("已断开" if ok else "断开失败"),
        f"entry={name}",
    )


def _logout_dot1x(
    account: Account, store: Any, emit: ProgressCallback
) -> tuple[str, str, str]:
    extra = account.extra_fields or {}
    kind = str(extra.get("dot1x_kind") or ("wlan" if extra.get("dot1x_ssid") else "lan")).lower()
    if kind != "wlan":
        return (
            STATE_UNSUPPORTED,
            "有线 802.1X 没有可用的软注销接口；"
            '要下线请禁用再启用网卡：netsh interface set interface "<接口名>" admin=disable',
            "",
        )
    ssid = str(extra.get("dot1x_ssid") or "").strip()
    current = wifi_mod.current_ssid()
    if ssid and current and ssid.lower() != current.lower():
        return STATE_UNSUPPORTED, f"当前无线是 {current}，不是 {ssid}，未断开", ""
    emit("submit", "断开当前无线连接")
    ok, out = dot1x_mod.disconnect_wlan()
    return (
        STATE_SUCCESS if ok else STATE_FAILED,
        out or ("已断开无线连接" if ok else "断开无线连接失败"),
        f"ssid={ssid or current}",
    )


# ---------------------------------------------------------------- 通用表单注销

_A_TAG_RE = re.compile(r"<a\b([^>]*)>(.*?)</a>", re.I | re.S)
_HREF_ATTR_RE = re.compile(
    r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I
)
_LOGOUT_WORD_RE = re.compile(
    r"注销|下线|退出登录|登出|退出|log\s*-?\s*out|logout|logoff|sign\s*-?\s*out", re.I
)
_LOGOUT_OK_MARKERS = (
    "注销成功",
    "已注销",
    "下线成功",
    "退出成功",
    "成功退出",
    "已退出",
    "logout success",
    "logged out",
    "signed out",
    "successfully logged out",
)
_LOGOUT_OFFLINE_MARKERS = (
    "未登录",
    "不在线",
    "没有登录",
    "already logged out",
    "not logged in",
    "not online",
)


def _strip_tags(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).strip()


def _same_host(url: str, base_url: str) -> bool:
    """注销入口是否与门户同一端点（host:port，审查 login-protocols-10）。

    门户页是不可信输入：一个被篡改的门户（或劫持页）可以塞一条
    `<a href="http://192.168.1.1/reboot">注销</a>`，让本机替它去打内网
    设备的未授权接口。通用注销只处理门户自己端点内的入口，跨站入口跳过；
    同主机换端口也算另一端点（与 capture_login / server._endpoint_of 同口径，
    否则门户页能借通用注销打到同一主机的其他端口服务）；
    真需要跨站的复杂门户用 browser 模式人工点。
    """
    target = portal_mod._endpoint_of(url)
    base = portal_mod._endpoint_of(base_url)
    return bool(target) and target == base


def _find_logout_targets(
    page: str, base_url: str
) -> list[tuple[str, str, bytes | None, str]]:
    """从门户页里找注销入口，返回 (url, method, body, 标签)。

    只认两类：文字/链接里带注销词的 `<a>`，以及 action 或隐藏字段里带注销词的
    `<form>`。不猜路径、不枚举 /logout——对着门户乱打请求比「找不到入口」更糟。
    """
    targets: list[tuple[str, str, bytes | None, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(url: str, method: str, body: bytes | None, label: str) -> None:
        key = (url, method)
        if key in seen:
            return
        seen.add(key)
        targets.append((url, method, body, label))

    for match in _A_TAG_RE.finditer(page or ""):
        attrs, inner = match.group(1), match.group(2)
        href_match = _HREF_ATTR_RE.search(attrs)
        if not href_match:
            continue
        href = html.unescape(href_match.group(1) or href_match.group(2) or href_match.group(3) or "")
        text = _strip_tags(inner)
        if not href or href.lower().startswith(("javascript:", "#")):
            continue
        if not _LOGOUT_WORD_RE.search(f"{text} {href}"):
            continue
        try:
            url = urllib.parse.urljoin(base_url, href)
        except ValueError:
            # 门户页里的 href 是不可信输入：畸形 URL（如非法 IPv6 方括号）
            # 只跳过这一条候选，不能终止整个通用注销（审查 login-protocols-3）。
            continue
        if url.lower().startswith(("http://", "https://")) and _same_host(url, base_url):
            add(url, "GET", None, text or href)

    for form in portal_mod.parse_forms(page or ""):
        action = (form.action or "").strip()
        hay = " ".join([action, *[str(v) for v in form.fields.values()]])
        if not _LOGOUT_WORD_RE.search(hay):
            continue
        try:
            url = urllib.parse.urljoin(base_url, action or base_url)
        except ValueError:
            # 同 href：单个畸形表单 action 只跳过该候选（审查 login-protocols-3）。
            continue
        if not url.lower().startswith(("http://", "https://")):
            continue
        if not _same_host(url, base_url):
            continue
        method = (form.method or "GET").upper()
        data = dict(form.fields)
        if method == "POST":
            add(url, "POST", urllib.parse.urlencode(data).encode("utf-8"), action or "注销表单")
        else:
            sep = "&" if "?" in url else "?"
            add(url + sep + urllib.parse.urlencode(data), "GET", None, action or "注销表单")
    return targets


def _looks_logged_out(status: int, body: str, final_url: str) -> bool:
    low = (body or "").lower()
    if any(marker.lower() in low for marker in _LOGOUT_OK_MARKERS):
        return True
    if any(marker.lower() in low for marker in _LOGOUT_OFFLINE_MARKERS):
        return True
    final_low = (final_url or "").lower()
    # 审查 login-protocols-7：门户最常见的注销应答是 302 回登录页；_fetch 不跟随
    # 重定向，此时 body 基本为空，final_url 已是 urljoin 后的 Location。
    # 3xx 且落到登录/注销页就算已注销，不再要求 body 里有密码框表单。
    if status in (301, 302, 303, 307, 308) and any(
        token in final_low for token in ("login", "logon", "signin", "logout", "logoff")
    ):
        return True
    # 跳到登录页且页面里确实有密码框：会话已经结束
    if "login" in final_low:
        form = portal_mod.pick_login_form(portal_mod.parse_forms(body or ""))
        if form is not None and form.password_field:
            return True
    return False


def _logout_generic(
    account: Account, store: Any, emit: ProgressCallback
) -> tuple[str, str, str]:
    base = (account.portal_url or "").strip()
    if not base:
        return STATE_ERROR, "未配置门户地址", ""
    cookies = session_mod.load(store, base, account.username)
    insecure = base.lower().startswith("https")
    opener = portal_mod._opener(cookies, insecure=insecure)
    emit("connect", f"打开门户查找注销入口（{portal_mod._detail_url(base)}）")
    status, page, final_url, hdrs = portal_mod._fetch_follow(opener, base, timeout=8.0)
    if (
        status == 0
        and portal_mod._redirected_to_https(final_url, insecure)
        and portal_mod._is_tls_verify_error(hdrs)
    ):
        # 审查 login-protocols-3：http 门户 302 到 https 自签（校园网关常见），
        # insecure 只看配置的 portal_url scheme 时会卡在证书校验上；照 http_login
        # 1383-1398 的模式跳过校验重试一次，后面提交注销入口也沿用新 opener。
        emit("connect", "门户跳转到 https，跳过证书校验重试")
        insecure = True
        opener = portal_mod._opener(cookies, insecure=True)
        status, page, final_url, hdrs = portal_mod._fetch_follow(
            opener, base, timeout=8.0
        )
    if status == 0:
        return STATE_ERROR, f"连不上门户（{hdrs.get('error', '未知原因')}）", ""
    targets = _find_logout_targets(page, final_url or base)
    if not targets:
        return (
            STATE_UNSUPPORTED,
            "门户页面里没有找到注销链接或注销表单，可在浏览器里手动注销",
            f"final={portal_mod._detail_url(final_url)}",
        )
    for index, (url, method, body, label) in enumerate(targets[:6], start=1):
        emit("submit", f"尝试注销入口 #{index}（{label[:40]}）")
        status2, body2, final2, hdrs2 = portal_mod._fetch(
            opener, url, data=body, referer=final_url or base, timeout=8.0
        )
        if status2 == 0:
            continue
        if _looks_logged_out(status2, body2, final2):
            return STATE_SUCCESS, "门户注销入口已受理", f"url={portal_mod._detail_url(url)}"
    return (
        STATE_FAILED,
        "已找到注销入口，但门户没有返回成功标记",
        f"candidates={len(targets)}",
    )


def _logout_auto(
    account: Account, store: Any, emit: ProgressCallback
) -> tuple[str, str, str]:
    """自动模式注销：按门户地址特征挑协议，失败再退回通用「找注销入口」。"""
    base = (account.portal_url or "").strip()
    low = base.lower()
    guessed: list[tuple[str, Any]] = []
    if "srun" in low or srun_mod.is_srun_portal(base):
        guessed.append(("srun", _logout_srun))
    ruijie_markers = ("ruijie", "wlanlogin", "interface.do")
    if "eportal/portal" in low or "drcom" in low or "dr1003" in low or (
        "eportal" in low and not any(marker in low for marker in ruijie_markers)
    ):
        guessed.append(("drcom", _logout_drcom))
    if "ruijie" in low or "wlanlogin" in low or "interface.do" in low:
        guessed.append(("ruijie", _logout_ruijie))
    generic = ("http", _logout_generic)
    sequence: list[tuple[str, Any]] = []
    for item in guessed + [generic]:
        if all(name != item[0] for name, _ in sequence):
            sequence.append(item)

    last = (STATE_ERROR, "没有可用的注销方式", "")
    tried: list[str] = []
    for name, fn in sequence:
        tried.append(name)
        emit("logout", f"自动模式尝试 {name} 注销")
        try:
            state, message, detail = fn(account, store, emit)
        except Exception as exc:  # noqa: BLE001 - 单个协议失败继续下一个
            state, message, detail = STATE_ERROR, f"{type(exc).__name__}: {exc}", ""
        if state in _OK_STATES:
            return state, message, f"auto={name} {detail}".strip()
        last = (state, message, detail)
    return last[0], last[1], f"auto={'/'.join(tried)} {last[2]}".strip()


# ---------------------------------------------------------------- 统一入口


def logout_account(
    account: Account,
    store: Store | None = None,
    pause_seconds: int = DEFAULT_PAUSE_SECONDS,
    on_progress: ProgressCallback | None = None,
    verify: bool = True,
) -> dict[str, Any]:
    """注销一个账号，并（默认）暂停自动重连；返回结构化结果。

    - `state=success`    门户受理了注销（是否真离线看 verified）
    - `state=offline`    门户没给出确认，但探活已经不通（等价于成功）
    - `state=failed`     门户明确拒绝或所有入口都没成功
    - `state=unsupported` 该登录方式没有可自动化的注销接口
    - `state=error`      门户不可达 / 参数缺失
    """
    emit = on_progress or (lambda _stage, _message: None)
    started = time.perf_counter()
    mode = (account.login_mode or "http").strip().lower()
    try:
        pause_seconds = max(0, min(MAX_PAUSE_SECONDS, int(pause_seconds or 0)))
    except (TypeError, ValueError):
        pause_seconds = DEFAULT_PAUSE_SECONDS

    emit("logout", f"注销 {account.name}（{mode}）")
    try:
        if mode == "srun":
            state, message, detail = _logout_srun(account, store, emit)
        elif mode == "drcom":
            state, message, detail = _logout_drcom(account, store, emit)
        elif mode == "ruijie":
            state, message, detail = _logout_ruijie(account, store, emit)
        elif mode == "pppoe":
            state, message, detail = _logout_pppoe(account, store, emit)
        elif mode == "dot1x":
            state, message, detail = _logout_dot1x(account, store, emit)
        elif mode == "http":
            state, message, detail = _logout_generic(account, store, emit)
        elif mode == "eportal":
            state, message, detail = _logout_generic(account, store, emit)
        elif mode == "auto":
            state, message, detail = _logout_auto(account, store, emit)
        else:
            state, message, detail = (
                STATE_UNSUPPORTED,
                f"{mode} 模式没有自动注销接口，可暂停后手动下线",
                "",
            )
    except Exception as exc:  # noqa: BLE001 - 注销失败要变成结果，不能炸掉调用方
        state, message, detail = STATE_ERROR, f"{type(exc).__name__}: {exc}", ""

    # 注销之后本地不该再带着旧 Cookie：否则下次登录前「会话复核」可能拿到
    # 一个已经失效的 JSESSIONID，白白多一次往返。
    if store is not None and account.portal_url:
        try:
            session_mod.clear(store, account.portal_url, account.username)
        except Exception:  # noqa: BLE001
            pass

    online: bool | None = None
    check_detail = ""
    if verify:
        try:
            check = probe_mod.probe_configured(account.probe_url)
            online = bool(check.online)
            check_detail = check.detail
        except Exception as exc:  # noqa: BLE001 - 复核失败只影响 verified
            online = None
            check_detail = f"{type(exc).__name__}: {exc}"

    if state in _OK_STATES and online is True:
        message = f"{message}；但探活仍放行（可能有其他会话占用了这个出口 IP）"
    if state not in _OK_STATES and online is False:
        state = STATE_OFFLINE_ALREADY
        message = f"探活显示已离线（门户注销未确认：{message}）"
    ok = state in _OK_STATES

    pause_until = 0.0
    if pause_seconds > 0 and store is not None:
        try:
            pause_until = set_pause(store, account.id, pause_seconds)
        except Exception:  # noqa: BLE001 - 暂停写不进去不影响注销本身
            pause_until = 0.0

    if store is not None and account.id:
        try:
            if online is False:
                store.set_state(account.id, STATE_OFFLINE)
            elif online is True:
                store.set_state(account.id, STATE_ONLINE)
            elif ok:
                store.set_state(account.id, STATE_UNKNOWN)
            store.add_event(
                f"手动注销 {account.name}: {state} - {message}",
                level="info" if ok else "warning",
                stage="logout",
                state=state,
                account_id=account.id,
            )
        except Exception:  # noqa: BLE001
            pass

    emit("done" if ok else "fail", message)
    return {
        "ok": ok,
        "state": state,
        "mode": mode,
        "message": message,
        "detail": detail,
        "verified": None if online is None else (not online),
        "online": online,
        "probe_detail": check_detail,
        "pause_seconds": pause_seconds,
        "pause_until": pause_until,
        "elapsed": round(time.perf_counter() - started, 3),
    }
