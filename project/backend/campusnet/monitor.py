"""监控调度：周期探活 → 掉线触发重连 → 事件落库。"""

from __future__ import annotations

import inspect
import random
import re
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from dataclasses import replace as dataclasses_replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from . import bind as bind_mod
from . import capport as capport_mod
from . import netmatch as netmatch_mod
from . import portal, stealth
from . import probe as probe_mod
from . import quiethours as quiet_mod
from . import wifi as wifi_mod
from .storage import (
    STATE_FAILED,
    STATE_LOGGED_IN,
    STATE_OFFLINE,
    STATE_ONLINE,
    STATE_PAUSED,
    STATE_UNKNOWN,
    Account,
    Store,
)
from .urlsafe import safe_urlsplit, strip_url_userinfo

# 常规检测间隔。掉线检测的延迟上限就是这个值：15 秒一轮，一轮一次小请求，
# 比早先的 60 秒少等 45 秒——「断了自动重连」的体感全在这里。
DEFAULT_INTERVAL = 15
MIN_INTERVAL = 10
MAX_INTERVAL = 3600


def _endpoint_key(url: str) -> str:
    """URL 的比较键：host:port（默认端口按 scheme 补齐）；解析失败返回空串。

    与 server._endpoint_of 同一口径（审查 P1，security-surface-2）：capport 的
    user-portal-url 只有和账号已配门户同 host:port 才采用。

    审查 review6 security-core-1：含反斜杠/空白/控制字符的地址按无效端点处理
    （Chromium 遇反斜杠会截断 authority，同 server._endpoint_of 口径）；普通
    userinfo 先摘掉再解析 host。
    """
    raw = str(url or "").strip()
    if not raw:
        return ""
    if any(ch == "\\" or ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return ""
    try:
        parts = safe_urlsplit(strip_url_userinfo(raw))
        host = (parts.hostname or "").lower()
        if not host:
            return ""
        port = parts.port
    except ValueError:
        return ""
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return f"{host}:{port}"
DEFAULT_MAX_EVENTS = 2000
DEFAULT_PROGRESS_CAP = 300
PRUNE_LOG_INTERVAL = 300.0
# 事件之外三张只增表（quality_samples 默认 60 秒一行 / speed_tests 每次测速一行 /
# login_attempts 每次登录尝试一行）的裁剪配置；此前 prune_* 三个函数定义了却没被调用。
DEFAULT_MAX_QUALITY_SAMPLES = 2000
DEFAULT_MAX_SPEED_TESTS = 2000
DEFAULT_MAX_USAGE_SAMPLES = 2000
DEFAULT_LOGIN_ATTEMPTS_KEEP_DAYS = 7
# 辅助表裁剪的节流间隔：不必每轮（15 秒）都跑三条 DELETE
AUX_PRUNE_INTERVAL = 3600.0

# 裁剪统计存这张 settings 表的行键：单行覆盖，不增长、不参与 events 裁剪
PRUNE_STATS_KEY = "prune_stats"

# 审查 monitor-concurrency-2：质量采样（后台定时 + 手动 HTTP/CLI）共用一把
# 进程内互斥锁，与 usage._SAMPLE_LOCK 同形；被占用时后到者返回 skipped=busy，
# 不再并发采同一低质量窗口、把 _quality_low_streak 双计与 quality_samples 双写。
_QUALITY_SAMPLE_LOCK = threading.Lock()
# 审查 monitor-concurrency-6：进程内锁对独立进程（CLI `quality --watch` 与服务端）
# 无效，再叠一把基于 store.db_path 的跨进程文件锁（等锁超时同样返回 skipped=busy）。
QUALITY_LOCK_TIMEOUT = 30.0
# 连续低分计数与已告警标志落 settings，让 CLI/服务端两个进程共享同一 streak
# （per-Monitor 内存字段会让告警阈值被拆成两份，审查 monitor-concurrency-6）。
QUALITY_LOW_STREAK_KEY = "quality_low_streak"
QUALITY_ALERTED_KEY = "quality_alerted"
# 审查 monitor-concurrency-7：后台质量采样的节流时刻（epoch 秒）落 settings，
# 供服务端/CLI 两个进程共享同一「最近一次采样」基准；拿到采样锁后再复查，
# 未到期返回 skipped=throttled，不重复采样、不双计 streak。
QUALITY_LAST_KEY = "quality_sample_last"


def _accepts_kwarg(fn: Any, name: str) -> bool:
    """fn 是否接受关键字参数 name（含 **kwargs）；注入的旧测试桩常没新参数。"""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.name == name or p.kind is inspect.Parameter.VAR_KEYWORD for p in params
    )


def _quality_last_sample_at(store: Any) -> float:
    """读最近一次质量采样时刻（epoch 秒）；缺失 / 脏值按 0（从未采过）。"""
    try:
        raw = store.get_setting(QUALITY_LAST_KEY, 0)
    except Exception:  # noqa: BLE001 - 读不到设置按从未采过处理
        return 0.0
    if isinstance(raw, bool):
        return 0.0
    try:
        return float(raw or 0)
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _quality_throttled(last: float, gap: int, now: float | None = None) -> bool:
    """距上次质量采样 last 是否还在 gap 秒的节流窗口内；墙钟回拨按已过期。"""
    if not last or gap <= 0:
        return False
    stamp = time.time() if now is None else now
    return 0 <= stamp - last < gap


# 门户会话查询的超时。比登录短：它只是给「探活失败」补一个判据，
# 卡太久会拖住整轮检测。
AUTH_STATE_TIMEOUT = 5.0

# 开机热身窗口：守护进程启动后的这段时间内按 warmup_interval 密集重试。
#
# 为什么需要：开机那一刻无线驱动、WlanSvc、SSID 广播往往还没就绪，
# 第一轮必然失败。早先固定按 interval（默认 60 秒）等，失败一次就干等一整轮，
# 而错过的窗口往往只有十几秒。开机自连的用户体感就是「开机后要等很久才联网」。
DEFAULT_WARMUP_SECONDS = 180
DEFAULT_WARMUP_INTERVAL = 15
# 常规期某轮失败后的快速重试间隔，不等满整个 interval。
# 掉线是分钟级事件，失败后 5 秒就再试一轮，不等整轮 interval。
DEFAULT_RETRY_INTERVAL = 5

# 网络质量采样（quality.py）：默认跟常规轮次同一个节奏采样一次。
# quality_enabled / quality_interval / quality_alert_score / quality_alert_after
# 都能在设置里改；关闭后后台不采样，手动接口仍可用。
DEFAULT_QUALITY_ENABLED = True
DEFAULT_QUALITY_INTERVAL = 60
DEFAULT_QUALITY_ALERT_SCORE = 50
DEFAULT_QUALITY_ALERT_AFTER = 3

# 凭据被门户拒绝后的冷却时长：密码错、账号被停用这类「重试不会改结果」的失败，
# 再试也只是在给门户送无效请求（有些学校 5 次就锁号）。冷却期内跳过登录、
# 只保留探活，改对密码后随下一轮自然恢复。
CREDENTIAL_BACKOFF_SECONDS = 600
# 单账号每日登录尝试硬上限（0 表示不限制）；防止异常循环把登录请求灌给门户。
DEFAULT_DAILY_LOGIN_LIMIT = 60
# 在线时周期碰一下门户会话（带持久化 Cookie）；默认开启，间隔 300 秒。
DEFAULT_SESSION_KEEPALIVE = True
DEFAULT_SESSION_KEEPALIVE_INTERVAL = 300
UNKNOWN_ESCALATE_AFTER = 3
# stop() 等待监控线程退出的默认上限。旧值固定 5 秒，小于单个阻塞步骤的最坏
# 时长（多目标探活 5s/目标、Captive Portal API 6s、质量采样 ipconfig 10s），
# join 超时就误报「没停下来」，restart 随之拒绝重启（审查 P2-26）。
DEFAULT_STOP_TIMEOUT = 15.0

# CheckOutcome.reason 取值：区分 STATE_UNKNOWN 的不同来源，避免静默时段/检测
# 异常被当成「门户有会话但连通未确认」而触发 5 秒轮询升级（审查 P2-25）。
UNKNOWN_REASON_PORTAL_SESSION = "portal_session"
UNKNOWN_REASON_QUIET_HOURS = "quiet_hours"
UNKNOWN_REASON_CHECK_ERROR = "check_error"
UNKNOWN_REASON_MATCH_SKIP = "match_skip"
# 后台循环收到停止指令、还没开始探活就跳过的轮次（不算失败、不改状态）。
UNKNOWN_REASON_INTERRUPTED = "interrupted"
# 本轮不登录、只等待的离线来源（审查 monitor-concurrency-3/4）：凭据冷却 /
# 每日登录上限。带 deferred=True 的结果让 _loop 按常规间隔或冷却剩余时间等待，
# 而不是 retry_interval 空转。
OFFLINE_REASON_COOLDOWN = "credential_cooldown"
OFFLINE_REASON_DAILY_LIMIT = "daily_limit"
# review11：本机还没拿到可用 IPv4（开机网卡/DHCP 未就绪）导致的登录 error，以及
# 门户侧非终止登录失败（如 SRUN E2901 ldap_first_entry）的退避等待。
OFFLINE_REASON_LINK_NOT_READY = "link_not_ready"
OFFLINE_REASON_PORTAL_BACKOFF = "portal_backoff"
# 门户侧非终止失败的指数退避：连续失败 15 → 30 → 60 → 120 → 240 → 300 秒封顶；
# 登录成功或探活放行清零。没有它，一次门户临时故障按 5–15 秒节奏重试，一次开机
# 故障就能把每日登录尝试上限（默认 60）烧掉九成。
PORTAL_BACKOFF_BASE_SECONDS = 15.0
PORTAL_BACKOFF_MAX_SECONDS = 300.0
# 退避再加 ±20% 抖动：多账号/多实例不会在同一拍重试，也避免固定节奏；
# 下限仍是标称值的 0.8 倍，不会一抖就退回秒级空转。
PORTAL_BACKOFF_JITTER = 0.2


def portal_backoff_delay(count: int) -> float:
    """第 count 次连续门户侧失败的退避秒数：指数增长 × ±20% 抖动，封顶 MAX。"""
    nominal = min(
        PORTAL_BACKOFF_BASE_SECONDS * (2 ** (max(1, int(count)) - 1)),
        PORTAL_BACKOFF_MAX_SECONDS,
    )
    spread = PORTAL_BACKOFF_JITTER * (2.0 * random.random() - 1.0)
    return max(1.0, min(nominal * (1.0 + spread), PORTAL_BACKOFF_MAX_SECONDS))


@dataclass
class ProgressItem:
    """一条实时进度：谁、在干什么、什么时候。"""

    account_id: int
    account_name: str
    stage: str
    message: str
    ts: float
    seq: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "account_name": self.account_name,
            "stage": self.stage,
            "message": self.message,
            "ts": round(self.ts, 3),
            "seq": self.seq,
        }


def _is_local_network_not_ready(last: Any) -> bool:
    """登录返回的是「本机还没有可用 IPv4」而不是门户的答复（review11）。

    开机早期网卡还没拿到 DHCP 地址时，portal.login 会直接返回 state=error +
    「无法确定本机 IPv4，SRUN 认证必须带上 ip 参数」——根本没发出过登录请求。
    把它计入每日登录尝试预算（实测一次开机故障烧掉 54/60）并把 warning 刷进
    事件表没有意义；调用方据此跳过计费与轮内重试。
    """
    return (
        str(getattr(last, "state", "")) == "error"
        and "无法确定本机 IPv4" in str(getattr(last, "message", "") or "")
    )


@dataclass
class CheckOutcome:
    account_id: int
    account_name: str
    online: bool
    state: str
    message: str
    probe_detail: str = ""
    attempts: int = 0
    elapsed: float = 0.0
    # 按 match_ssid / match_gateway 跳过（不算失败，也不参与「连通未确认」升级）。
    skipped: bool = False
    # 状态来源标记（见 UNKNOWN_REASON_*）；升级判定只看门户会话导致的 UNKNOWN。
    reason: str = ""
    # 审查 monitor-concurrency-3：冷却 / 每日登录上限期间「本轮只等待、不登录」。
    # _loop 据此按常规间隔等待（defer_seconds 为剩余冷却秒数，0 表示不提前唤醒），
    # 不再按 retry_interval 空转刷事件。
    deferred: bool = False
    defer_seconds: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "account_id": self.account_id,
            "account_name": self.account_name,
            "online": self.online,
            "state": self.state,
            "message": self.message,
            "probe_detail": self.probe_detail,
            "attempts": self.attempts,
            "elapsed": round(self.elapsed, 3),
            "skipped": self.skipped,
            "reason": self.reason,
            "deferred": self.deferred,
            "defer_seconds": round(self.defer_seconds, 1),
        }


def _all_unknown(results: list[dict[str, Any]]) -> bool:
    """这一轮是否全是「门户会话存在导致的连通未确认」（唯一触发升级的情形）。

    按网络规则跳过的行不参与统计（也不能一票否决其它真正的 UNKNOWN 行）；
    静默时段（quiet_hours）与单账号检测异常（check_error）构造的 UNKNOWN 不是
    连通未确认，排除后不再误触发 5 秒轮询升级（审查 P2-25）。
    """
    relevant = [
        r
        for r in results
        if not r.get("skipped")
        and r.get("reason")
        not in (UNKNOWN_REASON_QUIET_HOURS, UNKNOWN_REASON_CHECK_ERROR)
    ]
    return bool(relevant) and all(
        r.get("state") == STATE_UNKNOWN
        and not r.get("online")
        and (r.get("reason") or "") in ("", UNKNOWN_REASON_PORTAL_SESSION)
        for r in relevant
    )


_SQLITE_INT_MAX = 2**63 - 1
_SQLITE_INT_MIN = -(2**63)


def _int_setting(store: Any, key: str, default: int) -> int:
    """读一个整数设置，库里是脏值时退回默认值。

    旧版 /api/settings 不校验类型，一条 {"interval": "abc"} 就能落库，
    此后 MonitorManager.ensure() 每次 int() 都抛异常、服务再也起不来。
    校验已在 API 边界补上，这里兜的是存量数据。

    审查 P3-29：不再用 `or default` 吞掉 0——0 在 daily_login_limit（不限制）
    这类键上是合法语义，旧写法把 0 悄悄换成默认值。
    审查 storage-config-1：1e19 这类有限但超出 SQLite INTEGER 上界的值 int()
    不会抛异常，绑参给 prune_* 时才抛 OverflowError（_prune_events 每轮写一条
    「事件裁剪失败」、events 反而永不裁剪）。越界按脏值处理，退回默认值。
    """
    try:
        raw = store.get_setting(key, default)
        if raw is None:
            return default
        # 审查 storage-config-9：bool 是 int 的子类，旧写法只排除了 isinstance(int)
        # 那一支，True 反而落进 else 分支 int(float(True))→1，存量脏值 true 会变成
        # 最小合法值（max_events=true 把事件裁到只剩 1 条）而不是退回默认值。
        if isinstance(raw, bool):
            return default
        # 审查 storage-config-3：存量 Infinity/NaN 这类脏值 int() 会抛
        # OverflowError/ValueError，与类型错误一样退回默认值。
        # 整数原样用（不经过 float 的 2^53 精度截断），字符串/浮点照旧换算。
        if isinstance(raw, int):
            value = raw
        else:
            value = int(float(raw))
        return value if _SQLITE_INT_MIN <= value <= _SQLITE_INT_MAX else default
    except (TypeError, ValueError, OverflowError):
        return default


def _keep_setting(store: Any, key: str, default: int) -> int:
    """读裁剪「保留量」设置；<=0 是存量脏值，退回默认（审查 P3-29）。

    storage 的 prune_* 都是 keep=max(1, int(keep))，直接传 0/负数会把整张表
    清到只剩 1 条——API 边界已用范围拦截，这里兜旧库里已有的脏值。
    审查 storage-config-1：超出 SQLite INTEGER 的存量值（如 1e19）在
    _int_setting 里已退回 default，不会把 OverflowError 带进 prune_*。
    """
    value = _int_setting(store, key, default)
    return default if value <= 0 else value


def _quality_lock_path(store: Any) -> Path | None:
    """跨进程质量采样锁文件路径：与 store 的数据库放在一起；无数据库路径时不加锁。"""
    db = getattr(store, "db_path", None) if store is not None else None
    if not db:
        return None
    path = Path(str(db))
    return path.with_name(path.name + ".quality.lock")


@contextmanager
def _quality_sample_guard(store: Any, stop: Any = None):
    """质量采样的进程内锁 + 跨进程文件锁（审查 monitor-concurrency-6）。

    CLI `quality --watch` 与服务端后台/HTTP 是两个进程，只有进程内锁时两边会
    双写 quality_samples、双计 streak、双发同一条告警。跨进程锁与 usage 同形：
    等锁超时返回 "busy"（调用方回 skipped=busy）；等锁期间 stop 置位返回
    "stopped"（被打断的采样不入库）；锁路径不可用时降级为仅进程内互斥，不阻塞采样。
    """
    if not _QUALITY_SAMPLE_LOCK.acquire(blocking=False):
        yield "busy"
        return
    try:
        path = _quality_lock_path(store)
        if path is None:
            yield "ok"
            return
        from .lockfile import SingleInstance

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            yield "ok"
            return
        if path.is_dir():
            yield "ok"
            return
        lock = SingleInstance(path)
        deadline = time.monotonic() + max(0.0, float(QUALITY_LOCK_TIMEOUT))
        missing = 0
        acquired = lock.acquire()
        while not acquired:
            if stop is not None and stop.is_set():
                yield "stopped"
                return
            if path.exists():
                missing = 0
            else:
                missing += 1
                if missing >= 4:
                    yield "ok"
                    return
            if time.monotonic() >= deadline:
                yield "busy"
                return
            time.sleep(0.05)
            acquired = lock.acquire()
        if stop is not None and stop.is_set():
            lock.release()
            yield "stopped"
            return
        try:
            yield "ok"
        finally:
            lock.release()
    finally:
        _QUALITY_SAMPLE_LOCK.release()


class Monitor:
    """后台线程循环器；同一时刻只允许一个 check_all 在跑。"""

    def __init__(
        self,
        store: Store,
        interval: int = DEFAULT_INTERVAL,
        headless: bool = True,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        on_progress: Callable[[dict[str, Any]], None] | None = None,
        progress_cap: int = DEFAULT_PROGRESS_CAP,
        prune_log_interval: float = PRUNE_LOG_INTERVAL,
        warmup_seconds: float = DEFAULT_WARMUP_SECONDS,
        warmup_interval: int = DEFAULT_WARMUP_INTERVAL,
        retry_interval: int = DEFAULT_RETRY_INTERVAL,
    ) -> None:
        self.store = store
        try:
            stealth.configure_from_store(store)
        except Exception:  # noqa: BLE001 - 配置读取失败退回环境变量默认值
            pass
        self.interval = self._clamp(interval)
        # 热身间隔不套 _clamp：它要的是「短」，而 _clamp 的下界是
        # MIN_INTERVAL=10，套上去会把 15 秒抬到 15（恰好相同）但也会
        # 把用户想要的 5 秒抬成 10，违背「密集重试」的意图。
        # 这里只兜一个下限 1 秒，防止 0 或负数把守护进程变成忙等。
        self.warmup_seconds = max(0.0, float(warmup_seconds))
        self.warmup_interval = max(1, int(warmup_interval))
        self.retry_interval = max(1, int(retry_interval))
        self.headless = headless
        self.on_event = on_event
        self.on_progress = on_progress
        self.progress_cap = max(10, int(progress_cap))
        self.prune_log_interval = max(0.0, float(prune_log_interval))
        self._stop = threading.Event()
        # 叫醒事件：Windows 接口变化监听（netwatch）set 它，等待阶段立刻返回；
        # stop() 也 set 它，保证任何等待都能被停止指令打断。
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        # 按账号的操作互斥锁：手动登录/注销（HTTP 线程）与自动检测（监控线程）
        # 对同一账号串行执行，避免并发向门户认证互相顶掉会话（审查 P2-28）。
        # 与 self._lock 分开：_lock 是 check_all 的非阻塞重入保护，复用会死锁。
        self._account_locks: dict[int, threading.RLock] = {}
        self._account_locks_guard = threading.Lock()
        self._progress: list[ProgressItem] = []
        self._progress_seq = 0
        self._progress_lock = threading.Lock()
        self._last_pruned_at: float | None = None
        self._last_aux_pruned_at: float = 0.0
        self._prune_log_suppressed = 0
        self._prune_total_removed = 0
        self._prune_announced = False
        # 暂停时段通知去重：(账号, 规则, 日期)。同一天同一规则只写一条事件，避免
        # 15 秒一轮把「暂停时段内不登录」刷满事件表。
        self._quiet_announced: set[tuple[int, str, str]] = set()
        # 网络匹配跳过事件去重：(账号, 当前网络指纹)。同一网络状态下只写一条。
        self._match_announced: set[tuple[int, str]] = set()
        # Wi-Fi 身份告警去重：(账号, 状态指纹)。热点下每轮都写同一条 warning
        # 会刷满事件表，只有状态变化时才写（审查 monitor-concurrency-10）。
        self._wifi_announced: set[tuple[int, str]] = set()
        # check_all 的新鲜标志按线程存放：_loop 走 check_all（保留测试注入
        # 入口），try_check_all 把「本轮是否真正跑了检测」记在调用线程上，
        # 避免其它线程并发尝试抢锁污染循环线程的判断（审查 monitor-concurrency-5）。
        self._fresh_local = threading.local()
        # 已发送 WOL 的进程内去重：(plan_id, 日期)。mark_wake_plan_run 写库失败时
        # last_run_at 没更新，下一轮 should_fire 仍为 True，靠它避免重复发魔术包
        # （审查 P3-20）。
        self._wake_sent: set[tuple[int, str]] = set()
        self.last_results: list[dict[str, Any]] = []
        # 最近一轮真实检测完成的时间（time.time）；抢锁失败复用 last_results 时
        # 不更新，供 /api/check 标 checked_at 与判断结果新旧（审查 P3-18）。
        self.last_results_at: float | None = None
        self.running = False
        # 只有后台循环里的检测才该被 stop() 打断。
        # 手动「立即检测」走的是同一条路径，但监控线程通常没在跑，
        # 若不分开会话，用户点一次检测就被自己的 stop 打断成假失败。
        self.running_loop = False
        # 通知出口：未配置 webhook 时 observe() 立刻返回，等于零开销。
        from .notify import Notifier

        self.notifier = Notifier.from_store(store)
        # 凭据失败冷却：account_id -> 冷却截止时刻（monotonic 秒）。
        # 只在「认证被门户明确拒绝」时写入，网络类失败不进这里，照常退避重试。
        self._credential_cooldown: dict[int, float] = {}
        # 门户侧临时失败退避（review11）：account_id -> (连续失败次数, 退避截止 monotonic 秒)。
        # 与凭据冷却分开：这里是可以自己恢复的门户临时异常，退避走指数曲线而不是 10 分钟。
        self._portal_backoff: dict[int, tuple[int, float]] = {}
        self._last_session_check: dict[int, float] = {}
        # 冷却字典要自己的锁：self._lock 是 check_all 的可重入保护，
        # 在 check_account 期间一直被持有，复用它会死锁。
        self._cooldown_lock = threading.Lock()
        # 生命周期锁：HTTP 服务是多线程的，start() / stop() 可能并发进来，
        # 「判 is_alive()」与「重新赋值 _thread」两步之间必须原子，
        # 否则两个调用会各起一个循环线程（与 MonitorManager._lock 同一类竞态）。
        self._lifecycle_lock = threading.Lock()
        # 网络质量采样状态：上次采样时刻（monotonic，0 表示还没采过）、
        # 连续低分次数、最近一次样本（status() 里回给界面）。
        self._quality_last_at = 0.0
        self._quality_low_streak = 0
        self._quality_alerted = False
        self._quality_lock = threading.Lock()
        self.last_quality: dict[str, Any] | None = None
        # 冷却 / 每日登录上限期间的事件去重：account_id -> (kind, bucket)。
        # 同一状态同一档位只写一次 warning（审查 monitor-concurrency-3）。
        self._deferred_announced: dict[int, tuple[str, int]] = {}
        # 门户会话存在但探活失败（portal_session UNKNOWN）的告警去重：
        # (account_id, 状态指纹, 日期)。该状态可持续多轮（升级后 5 秒一轮），
        # 同一状态每天只写一条 warning，避免刷满事件表（审查 monitor-concurrency-3）。
        self._portal_session_announced: set[tuple[int, str, str]] = set()
        # 连续 UNKNOWN 轮数：门户说「有会话」但连通一直没确认时，
        # 超过阈值切到 retry_interval 复核，避免长期停在常规节奏里干等。
        self._unknown_rounds = 0

    # ---------- 实时进度 ----------
    def emit_progress(self, account: Account, stage: str, message: str) -> None:
        """记录一条进度并推给订阅者。

        环形缓冲 + seq 单调递增：前端拿 seq 增量拉取，
        断线重连也不会漏消息或重复。
        """
        with self._progress_lock:
            self._progress_seq += 1
            item = ProgressItem(
                account_id=account.id,
                account_name=account.name,
                stage=stage,
                message=message,
                ts=time.time(),
                seq=self._progress_seq,
            )
            self._progress.append(item)
            if len(self._progress) > self.progress_cap:
                del self._progress[: len(self._progress) - self.progress_cap]
        if self.on_progress:
            try:
                self.on_progress(item.as_dict())
            except Exception:  # noqa: BLE001 - 订阅者异常不能影响检测
                pass

    def progress_since(
        self, seq: int = 0, account_id: int | None = None
    ) -> dict[str, Any]:
        with self._progress_lock:
            items = [p for p in self._progress if p.seq > seq]
            if account_id is not None:
                items = [p for p in items if p.account_id == account_id]
            return {
                "items": [p.as_dict() for p in items],
                "seq": self._progress_seq,
            }

    def latest_progress(self, limit: int = 30) -> dict[str, Any]:
        with self._progress_lock:
            items = self._progress[-max(1, min(limit, self.progress_cap)) :]
            return {
                "items": [p.as_dict() for p in items],
                "seq": self._progress_seq,
            }

    @staticmethod
    def _clamp(value: int) -> int:
        return max(MIN_INTERVAL, min(MAX_INTERVAL, int(value)))

    # ---------- 生命周期 ----------
    def start(self) -> bool:
        with self._lifecycle_lock:
            if self._thread and self._thread.is_alive():
                if not self._stop.is_set():
                    return False
                # 审查 monitor-concurrency-1：stop() 超时后旧线程仍在收尾时，
                # 不能静默返回 False 让调用方以为「已在运行」（旧线程其实
                # 已收到停止指令、马上会退出）。等旧线程退出后再起新线程。
                self._thread.join(timeout=DEFAULT_STOP_TIMEOUT)
                if self._thread.is_alive():
                    return False
                self._thread = None
            # 审查 monitor-concurrency-1：不要复用一个仍被在途 worker 引用的 Event。
            # stop() 给 _run_stoppable 的 worker 只留 0.5s 宽限期，超时后旧 worker
            # 还持有旧 Event；旧写法 clear() 会把它的停止标志一并抹掉，旧 worker
            # 复活与新监控线程并发写库。每次 start() 换一个新 Event，旧 worker
            # 持有的旧 Event 保持 set，在下一个检查点自行退出。
            self._stop = threading.Event()
            self._wake.clear()
            self._thread = threading.Thread(
                target=self._loop, name="campusnet-monitor", daemon=True
            )
            self._thread.start()
            return True

    def stop(self, timeout: float = DEFAULT_STOP_TIMEOUT) -> bool:
        """请求停止并等待循环线程退出（审查 P2-26）。

        默认等待上限按最坏单步取 15 秒（探活 5s/目标、Captive Portal API 6s、
        质量采样 ipconfig 10s），不再用固定 5 秒 join 误报「没停下来」；
        正常停在 _wake.wait / 退避里的线程会被立刻叫醒，不会真的等满。
        """
        with self._lifecycle_lock:
            self._stop.set()
            self._wake.set()  # 叫醒还在 sleep 的循环，尽快退出
            if self._thread:
                self._thread.join(timeout=timeout)
                alive = self._thread.is_alive()
                if not alive:
                    self._thread = None
                return not alive
            return True

    def clear_credential_cooldown(self, account_id: int) -> bool:
        """清掉某账号的凭据失败冷却，返回此前是否处于冷却中。

        用户在界面上改对密码后应当立刻重试，而不是干等冷却走完——那条提示
        本来就写着「改对密码请更新账号」，不清冷却就等于提示说了不算。
        """
        with self._cooldown_lock:
            self._portal_backoff.pop(account_id, None)
            return self._credential_cooldown.pop(account_id, None) is not None

    def _safe_add_event(self, message: str, **kwargs: Any) -> None:
        """写事件失败不能反过来杀掉监控线程。

        _loop 的异常分支本身要靠写事件留痕，而异常高发期（磁盘满、数据库被锁）
        恰恰就是写事件也会失败的时候——直接调用会让「处理异常」这一步抛出
        第二个异常，穿出线程体把整个监控循环带走。
        """
        try:
            self.store.add_event(message, **kwargs)
        except Exception:  # noqa: BLE001 - 留痕失败只能放弃，不能再抛
            pass

    def is_alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ---------- 检查逻辑 ----------
    def _loop(self) -> None:
        """两阶段调度循环。

        借鉴 demo133/campusnet 对「开机连不上」的两个失败模型：

        1. 连得太早 —— 开机瞬间无线驱动 / WlanSvc / SSID 广播还没就绪，
           第一轮必然失败。所以启动后先走热身窗口（默认 180 秒内每
           warmup_interval 秒一轮），一轮成功就立刻转常规节奏，
           不把用户按在「开机后等很久才联网」的状态里。
        2. 掉线了干等 —— 常规期某轮失败后不该等满整个 interval，
           掉线是分钟级事件，用户要的是尽快重连，所以下一轮提前到
           retry_interval。

        节奏只由 _next_delay 决定，_stop.wait 保证 stop() 仍能立刻
        打断——这是守护进程唯一的中断路径，不能被 sleep 占住。
        """
        self.running_loop = True
        started_at = time.monotonic()
        watcher = None
        try:
            from . import netwatch as netwatch_mod

            watcher = netwatch_mod.start(self._wake.set)
        except Exception:  # noqa: BLE001 - 监听装不上就退回纯定时轮询
            watcher = None
        try:
            while not self._stop.is_set():
                # 先清叫醒标志再检测：检测期间到来的接口变化会留在标志上，
                # 本轮结束时 wait 立即返回，下一轮马上再查，不会被清掉。
                self._wake.clear()
                # while 判断与 clear 之间可能有 stop() 置位：clear 会把停止时
                # set 的叫醒标志一并清掉，不复查就会完整再跑一轮（审查 P2-26）。
                if self._stop.is_set():
                    break
                ok = True
                fresh = True
                deferred_wait = 0.0
                try:
                    results, fresh = self._check_round()
                    if fresh:
                        # 任一账号还没放行就继续留在热身窗口里密集重试。
                        # 键名必须是 online —— CheckOutcome.as_dict() 出的就是它。
                        # 这里曾写成 r.get("ok")，而 as_dict 里根本没有 ok 这个键，
                        # 于是 all() 恒为 False，热身窗口永远退不出去：
                        # interval 配 300 秒也只能每 15 秒跑一轮，
                        # 「一轮成功即转常规」这个核心承诺整个落空。
                        # 已有门户会话但连通未确认时不重复认证，按常规间隔复核，
                        # 避免密集空转；这不代表 online=True，CLI 仍返回失败码。
                        # 暂停中的账号既不算失败也不算恢复：用户主动下线后，
                        # 不该因为「没网」被拉回 retry_interval 密集重试。
                        # 审查 P3-22：没有启用账号时 results 为空，按 all_ok 处理——
                        # 旧写法空结果恒为 False，会让 daemon 按 retry_interval（~5 秒）
                        # 永久空转，而不是按 interval 等待。
                        # 审查 monitor-concurrency-3：凭据冷却 / 每日登录上限这类
                        # 「本轮只等待、不登录」的 deferred 结果同样按常规间隔等待，
                        # 不再按 retry_interval 空转。
                        ok = all(
                            r.get("online")
                            or r.get("deferred")
                            or r.get("state") in (STATE_UNKNOWN, STATE_PAUSED)
                            for r in results
                        )
                        deferred_wait = min(
                            (
                                float(r.get("defer_seconds") or 0.0)
                                for r in results
                                if r.get("deferred")
                                and float(r.get("defer_seconds") or 0.0) > 0
                            ),
                            default=0.0,
                        )
                        all_unknown = _all_unknown(results)
                        self._unknown_rounds = (
                            self._unknown_rounds + 1 if all_unknown else 0
                        )
                        if self._unknown_rounds >= UNKNOWN_ESCALATE_AFTER:
                            # 连续几轮都只是「门户说有会话、连通未确认」：不再按常规
                            # 间隔干等，切 retry_interval 复核，并留一条事件说明。
                            ok = False
                            if self._unknown_rounds == UNKNOWN_ESCALATE_AFTER:
                                self._safe_add_event(
                                    f"连续 {self._unknown_rounds} 轮连通未确认（STATE_UNKNOWN），"
                                    "改为按重试间隔复核",
                                    level="warning",
                                    stage="monitor",
                                    state=STATE_UNKNOWN,
                                )
                    # fresh=False：锁被手动检测等占着，拿到的是上一轮的陈旧
                    # last_results。不能拿它推进 _unknown_rounds、写假事件或
                    # 触发收尾任务，短等后再试（审查 monitor-concurrency-5）。
                except Exception as exc:  # noqa: BLE001 - 循环线程不能因单次异常退出
                    self._safe_add_event(
                        f"监控循环异常: {exc}", level="error", stage="monitor"
                    )
                    ok = False
                if fresh:
                    try:
                        if not self._stop.is_set():
                            self._dispatch_wake_plans()
                    except Exception as exc:  # noqa: BLE001 - 唤醒调度异常不污染重连节奏
                        self._safe_add_event(
                            f"唤醒计划调度异常: {exc}", level="error", stage="wake"
                        )
                    try:
                        # 网络质量采样：按 quality_interval 节流，失败只记事件，
                        # 绝不打断探活/重连节奏。
                        if not self._stop.is_set():
                            self._maybe_sample_quality()
                    except Exception as exc:  # noqa: BLE001
                        self._safe_add_event(
                            f"网络质量采样异常: {exc}", level="error", stage="quality"
                        )
                try:
                    if not fresh:
                        # 短等后重试：不按常规/重试间隔干等，也不叠加陈旧结果的影响。
                        delay = min(1.0, float(self.retry_interval))
                    else:
                        delay = self._next_delay(started_at, ok, deferred_wait)
                except Exception as exc:  # noqa: BLE001 - 读设置失败不能让循环停摆
                    self._safe_add_event(
                        f"计算下一轮间隔异常: {exc}", level="error", stage="monitor"
                    )
                    delay = float(MIN_INTERVAL)
                # 固定节奏是脚本最容易留下的特征：叠加 ±jitter 的随机扰动
                delay = stealth.jitter_delay(delay)
                # 等叫醒事件而不是裸等：接口 up/down（netwatch）或 stop() 都会
                # 立刻 set 它，断网重连不用干等一轮 interval。
                # 本轮检测期间已叫停就不再等：stop() 可能刚在 check_all 里被调用，
                # 此时再等只会拖住线程退出。
                if not self._stop.is_set():
                    self._wake.wait(delay)
        except Exception as exc:  # noqa: BLE001 - 兜底：异常绝不允许穿出线程体
            self._safe_add_event(
                f"监控循环意外终止: {exc}", level="error", stage="monitor"
            )
        finally:
            if watcher is not None:
                watcher.close()
            self.running_loop = False

    def _maybe_sample_quality(self) -> dict[str, Any] | None:
        """按 quality_interval 节流采样网络质量；关闭时什么都不做。

        审查 monitor-concurrency-7：节流判断与写入都要在采样锁内完成——下面只是
        锁外快路径（本进程内存里的 monotonic 节流），真正的跨进程复查在
        sample_quality 的 _quality_sample_guard 临界区里读 settings 的
        quality_sample_last；另一进程刚采过时返回 skipped=throttled。
        """
        if not bool(self.store.get_setting("quality_enabled", DEFAULT_QUALITY_ENABLED)):
            return None
        # 审查 P3-22：没有启用账号时不做后台质量采样（默认网关/canary 采样
        # 对空配置没有意义，只是定期白耗 ipconfig/HTTP 开销）。
        if not self.store.list_accounts(enabled_only=True):
            return None
        gap = max(5, _int_setting(self.store, "quality_interval", DEFAULT_QUALITY_INTERVAL))
        now = time.monotonic()
        if self._quality_last_at and now - self._quality_last_at < gap:
            return None
        if self._stop.is_set():
            return None
        kwargs: dict[str, Any] = {"stop": self._stop}
        # 旧测试桩可能只收 stop：仅当真实方法签名接受 throttle 时才传。
        if _accepts_kwarg(self.sample_quality, "throttle"):
            kwargs["throttle"] = True
        result = self.sample_quality(**kwargs)
        # 审查 monitor-concurrency-2：采样被 stop 打断（返回 None 且停止标志已置位）
        # 时不推进节流时间，否则停止→启动后质量采样会被白挡一个 quality_interval。
        if result is not None or not self._stop.is_set():
            self._quality_last_at = now
        return result

    def sample_quality(
        self, stop: Any = None, *, throttle: bool = False
    ) -> dict[str, Any] | None:
        """采样一次网络质量：入库、更新 last_quality、按阈值写告警事件与通知。

        手动调用（POST /api/quality/sample、campusnet quality）不受节流与
        quality_enabled 限制：throttle 默认 False；后台循环 _maybe_sample_quality
        传 throttle=True，拿到采样锁后再按共享节流键复查（审查 monitor-concurrency-7）。
        审查 monitor-concurrency-2：与后台定时采样共用一把进程内互斥锁
        （_QUALITY_SAMPLE_LOCK，与 usage._SAMPLE_LOCK 同形）；并发触发时后到者
        直接返回 skipped=busy，不再并行采同一低质量窗口、把 streak 双计与
        quality_samples 双写（quality_alert_after=2 时一次并发即误报）。
        审查 monitor-concurrency-6：外层再叠基于 store.db_path 的跨进程文件锁
        （db.quality.lock），CLI `quality --watch` 与服务端并发时同样互斥，
        等锁超时返回 skipped=busy；连续低分计数落 settings，两进程共享同一 streak。
        """
        with _quality_sample_guard(self.store, stop) as status:
            if status == "busy":
                return {"ok": True, "skipped": "busy"}
            if status == "stopped":
                return None
            # 审查 monitor-concurrency-7：等跨进程锁期间另一进程可能刚采完并写了
            # 共享节流键——拿到锁后、采样前再复查一次，未到期直接 skipped=throttled。
            if throttle:
                gap = max(
                    5, _int_setting(self.store, "quality_interval", DEFAULT_QUALITY_INTERVAL)
                )
                if _quality_throttled(
                    _quality_last_sample_at(self.store), gap, time.time()
                ):
                    return {"ok": True, "skipped": "throttled"}
            try:
                from . import quality as quality_mod

                accounts = self.store.list_accounts(enabled_only=True)
                portal_url = accounts[0].portal_url if accounts else ""
                probe_url = accounts[0].probe_url if accounts else ""
                sample = quality_mod.sample(
                    portal_url=portal_url,
                    canary_url=probe_url or quality_mod.DEFAULT_CANARY,
                    stop=stop,
                )
                if stop is not None and stop.is_set():
                    # 采样被 stop() 打断：半截样本（score 0 / online=False）不入库，
                    # 否则 history 与连续低分告警计数都被假数据推进（审查 P2）。
                    return None
                data = sample.as_dict()
                self.store.add_quality_sample(data)
                self.last_quality = data
                self._handle_quality_alert(data)
                self._mark_quality_sampled()
                return data
            except Exception as exc:  # noqa: BLE001 - 质量采样失败不能拖垮监控
                self._safe_add_event(
                    f"网络质量采样失败: {type(exc).__name__}: {exc}",
                    level="error",
                    stage="quality",
                )
                # 审查 monitor-concurrency-7：失败尝试也记入共享节流时刻，避免
                # 另一进程/下一轮立刻重试把异常路径变成高频打点。
                self._mark_quality_sampled()
                return None

    def _mark_quality_sampled(self) -> None:
        """记录最近一次质量采样完成时刻（epoch 秒）供两进程共享节流。

        审查 monitor-concurrency-7：写在 _quality_sample_guard 临界区内（由
        sample_quality 调用），成功与失败都更新；被 stop 打断不更新。
        """
        try:
            self.store.set_setting(QUALITY_LAST_KEY, float(time.time()))
        except Exception:  # noqa: BLE001 - 写节流键失败不影响本次采样
            pass

    def _load_quality_state(self) -> tuple[int, bool]:
        """读共享的连续低分计数与已告警标志（审查 monitor-concurrency-6）。

        落 settings 而不是 per-Monitor 内存字段：CLI 与服务端各起一个 Monitor
        时才能共享同一个 streak，不会把告警阈值拆成两份、双发告警。
        设置读不到时退回本实例缓存值（保持同进程旧行为）。
        """
        try:
            raw_streak = self.store.get_setting(QUALITY_LOW_STREAK_KEY, None)
            raw_alerted = self.store.get_setting(QUALITY_ALERTED_KEY, None)
        except Exception:  # noqa: BLE001 - 读设置失败退回内存字段
            return self._quality_low_streak, self._quality_alerted
        streak = 0
        if isinstance(raw_streak, (int, float)) and not isinstance(raw_streak, bool):
            streak = max(0, int(raw_streak))
        return streak, bool(raw_alerted)

    def _save_quality_state(self, streak: int, alerted: bool) -> None:
        try:
            self.store.set_setting(QUALITY_LOW_STREAK_KEY, int(streak))
            self.store.set_setting(QUALITY_ALERTED_KEY, bool(alerted))
        except Exception:  # noqa: BLE001 - 写设置失败只丢跨进程共享，不打断告警
            pass

    def _handle_quality_alert(self, sample: dict[str, Any]) -> None:
        """连续 quality_alert_after 次低于 quality_alert_score 时写告警事件。"""
        threshold = _int_setting(
            self.store, "quality_alert_score", DEFAULT_QUALITY_ALERT_SCORE
        )
        after = max(
            1, _int_setting(self.store, "quality_alert_after", DEFAULT_QUALITY_ALERT_AFTER)
        )
        score = int(sample.get("score", 100))
        alert = recover = False
        with self._quality_lock:
            streak, alerted = self._load_quality_state()
            if score < threshold:
                streak += 1
                if streak >= after and not alerted:
                    alerted = True
                    alert = True
            else:
                recover = alerted
                streak = 0
                alerted = False
            self._quality_low_streak = streak
            self._quality_alerted = alerted
            self._save_quality_state(streak, alerted)
        # 通知可能走网络，放在锁外发；标志位已经一次性置好，不会双发。
        if alert:
            text = (
                f"网络质量持续偏低：评分 {score}（{sample.get('grade')}），"
                f"延迟 {sample.get('latency_ms')} ms，丢包 {sample.get('loss_pct')} %，"
                f"已连续 {after} 次"
            )
            self._safe_add_event(text, level="warning", stage="quality", state="degraded")
            self._send_quality_notify(text, "degraded")
        elif recover:
            text = f"网络质量恢复正常：评分 {score}（{sample.get('grade')}）"
            self._safe_add_event(text, level="info", stage="quality", state="online")
            self._send_quality_notify(text, "online")

    def _send_quality_notify(self, text: str, state: str) -> None:
        if self._loop_stop_requested():
            return
        try:
            from .notify import refresh

            self.notifier = refresh(self.notifier, self.store)
            self.notifier.send_event("quality", f"📶 {text}", state=state)
        except Exception:  # noqa: BLE001 - 通知失败不影响质量监控
            pass

    def _next_delay(
        self, started_at: float, all_ok: bool, deferred_wait: float = 0.0
    ) -> float:
        """下一轮前的等待秒数。

        热身窗口内一律用 warmup_interval，不管上一轮成不成功——
        此刻网络还没稳，失败的唯一合理解释就是「太早了」，加密重试才对。
        窗口内一旦全部放行就退回 interval。
        审查 monitor-concurrency-3：deferred_wait>0 表示本轮有账号在凭据冷却里
        等待（剩余秒数），按常规间隔等待，冷却快到期时提前醒来重试。
        审查 monitor-concurrency-4：deferred_wait 只在「整轮都放行（含 deferred /
        未确认 / 暂停）」时按常规节奏等；本轮同时有失败账号（all_ok=False）时
        仍按 retry_interval（热身期 warmup_interval）尽快重试，deferred_wait 只
        作为上限（冷却更早到期时提前醒来），不再把掉线重试拉长成整个 interval。
        """
        in_warmup = (time.monotonic() - started_at) < self.warmup_seconds
        if not all_ok:
            base = float(self.warmup_interval) if in_warmup else float(self.retry_interval)
            if deferred_wait > 0:
                base = min(base, float(deferred_wait))
            return max(1.0, base)
        if deferred_wait > 0:
            base = float(self.warmup_interval) if in_warmup else float(self.interval)
            return max(1.0, min(base, float(deferred_wait)))
        return float(self.interval)

    def _dispatch_wake_plans(self) -> None:
        """到点的唤醒计划发 WOL；每天每档最多一次，单条失败只记事件不打断监控。

        由 _loop 每轮顺带调用；与 check_all 的 self._lock 无关，不共享锁，
        这样唤醒调度再慢也不会阻塞或死锁掉探活/重连。
        """
        from . import wakeplan

        plans = self.store.list_wake_plans(enabled_only=True)
        if not plans:
            return
        now = datetime.now()
        today = now.strftime("%Y-%m-%d")
        for plan in plans:
            # 审查 P3-20：单条计划的任何异常（解析、发送、标记、写事件）都只影响
            # 它自己，不能让本轮其它计划被跳过，更不能穿出 _loop。
            try:
                schedule = wakeplan.parse_schedule(plan.schedule)
                if schedule is None:
                    continue
                last_run = wakeplan.parse_last_run(plan.last_run_at)
                if not wakeplan.should_fire(schedule, now, last_run):
                    continue
                dedupe_key = (plan.id, today)
                if dedupe_key in self._wake_sent:
                    continue
                try:
                    wakeplan.send_wol(plan.mac, plan.broadcast, plan.port)
                except Exception as exc:  # noqa: BLE001 - 单条失败不影响其它计划
                    self._safe_add_event(
                        f"唤醒计划 {plan.name} 发送失败：{type(exc).__name__}: {exc}",
                        level="warning",
                        stage="wake",
                    )
                    continue
                self._wake_sent.add(dedupe_key)
                if len(self._wake_sent) > 256:
                    self._wake_sent = {
                        key for key in self._wake_sent if key[1] == today
                    }
                try:
                    self.store.mark_wake_plan_run(plan.id, now)
                except Exception as exc:  # noqa: BLE001 - 写库失败不再重发魔术包
                    self._safe_add_event(
                        f"唤醒计划 {plan.name} 已发送，但记录运行时间失败："
                        f"{type(exc).__name__}: {exc}",
                        level="warning",
                        stage="wake",
                    )
                    continue
                self._safe_add_event(
                    f"唤醒计划 {plan.name} 已发送 WOL 到 {plan.mac}",
                    level="info",
                    stage="wake",
                )
            except Exception as exc:  # noqa: BLE001 - 单条计划异常隔离
                self._safe_add_event(
                    f"唤醒计划 {plan.name} 调度异常：{type(exc).__name__}: {exc}",
                    level="warning",
                    stage="wake",
                )

    def _wifi_warn_once(
        self, account: Account, fingerprint: str, message: str
    ) -> None:
        """Wi-Fi 身份告警按 (账号, 状态指纹) 去重，只在状态变化时写事件。

        审查 monitor-concurrency-10：热点下每轮检测都会失败，无条件写 warning
        会以默认 15 秒一轮刷满 2000 条事件表并持续触发裁剪。重复轮次仍由调用方
        emit_progress，只是不再写事件。
        """
        key = (account.id, fingerprint)
        if key in self._wifi_announced:
            return
        if len(self._wifi_announced) > 256:
            self._wifi_announced.clear()
        self._wifi_announced.add(key)
        self._safe_add_event(
            message, level="warning", stage="wifi", account_id=account.id
        )

    def _wifi_clear_announced(self, account_id: int) -> None:
        """账号回到校园网（或连回成功）后清掉旧告警指纹，下次故障重新告警一次。"""
        if self._wifi_announced:
            self._wifi_announced = {
                key for key in self._wifi_announced if key[0] != account_id
            }

    def _check_network_identity(self, account: Account) -> None:
        """SSID 身份检查，结果只记事件，不阻断流程。

        不阻断是刻意的：热点下认证必然失败，但失败原因该由门户报，
        这里提前抛异常只会把真因盖掉。检查的价值在于事后能解释
        「为什么程序一直没登录」——那正是这个失败模型最难查的地方。

        配置项放在 extra_fields 里而不是新增字段：Account 的 schema
        已经定型，加字段要动建表与迁移，而 wifi_ssid 天然属于
        「按学校各自不同的零散配置」。

        wifi_auto_connect 打开时（默认关，留空即零影响）：不在校园网
        SSID 上（连了热点，或无线没连）就从已保存的 WLAN 配置里连回
        匹配的校园网；失败也只告警，不阻断后续探活/认证。
        """
        patterns = account.extra_fields.get("wifi_ssid") or ""
        wanted = [p for p in re.split(r"[,\s]+", patterns) if p]
        if not wanted:
            return
        auto_connect = str(
            account.extra_fields.get("wifi_auto_connect") or ""
        ).strip().lower() in ("1", "true", "yes", "on")
        try:
            # 审查 monitor-concurrency-2：身份检查与自动连回的每一步子进程（probe_ssid /
            # current_ssid / saved_profiles / scan / connect_to）都传同一个 stop，
            # 置位后不再发出后续 netsh；旧打桩签名没有 stop 参数时不传。
            stop = self._loop_stop_event()
            if stop is not None and stop.is_set():
                return
            ensure_kwargs: dict[str, Any] = {}
            if stop is not None and probe_mod._accepts_stop(wifi_mod.ensure_campus_wifi):
                ensure_kwargs["stop"] = stop
            check = wifi_mod.ensure_campus_wifi(wanted, **ensure_kwargs)
            if stop is not None and stop.is_set():
                return
            if auto_connect and (not check.ok or not check.ssid):
                self.emit_progress(
                    account, "wifi", f"尝试连回校园网 Wi-Fi：{check.detail}"
                )
                if stop is not None:
                    check = wifi_mod.connect_campus_wifi(wanted, stop=stop)
                    if stop.is_set():
                        return
                else:
                    check = wifi_mod.connect_campus_wifi(wanted)
                if check.ok:
                    # 审查 P3-21：身份检查里的写事件全部走 _safe_add_event，
                    # 写库失败也不能把异常抛进检测主流程。
                    self._wifi_clear_announced(account.id)
                    self._safe_add_event(
                        f"{account.name}: 无线已自动连回 - {check.detail}",
                        level="info",
                        stage="wifi",
                        account_id=account.id,
                    )
                    self.emit_progress(account, "wifi", check.detail)
                    return
                self._wifi_warn_once(
                    account,
                    f"connect:{check.detail}|{check.ssid}",
                    f"{account.name}: 无线自动连回失败 - {check.detail}",
                )
                self.emit_progress(account, "warn", check.detail)
                return
        except Exception as exc:  # noqa: BLE001 - 身份检查失败绝不能打断检测
            self._wifi_warn_once(
                account,
                f"error:{type(exc).__name__}:{exc}",
                f"{account.name}: 网络身份检查异常 - {type(exc).__name__}: {exc}",
            )
            return
        if check.ok:
            self._wifi_clear_announced(account.id)
            self.emit_progress(account, "wifi", check.detail)
            return
        self.emit_progress(account, "warn", check.detail)
        self._wifi_warn_once(
            account,
            f"mismatch:{check.detail}|{check.ssid}",
            f"{account.name}: {check.detail}",
        )

    def _portal_recheck(self, account: Account) -> tuple[bool | None, str]:
        """向门户复核本机会话是否存在。

        返回 (True, 说明) = 门户说在线；False = 门户说没会话；
        None = 问不出来，调用方按探活结论处理。

        非 SRUN 门户直接短路返回 None，不发任何请求 ——
        Dr.COM 这类门户没有 /cgi-bin/rad_user_info，白打一次必然 404。
        """
        base = (account.portal_url or "").strip()
        if not base:
            return None, "未配置门户地址"
        # 后台循环已被要求停止时不再发起任何门户复核请求（SRUN 5 秒 /
        # 通用会话复核 1.5 秒都可能把 stop() 拖过等待上限，审查 P2-26）。
        if self._loop_stop_requested():
            return None, "收到停止指令，跳过门户复核"
        try:
            from . import srun as srun_mod
        except ImportError:  # pragma: no cover - 同包模块，正常不会缺
            return None, "srun 模块不可用"
        if not (account.login_mode == "srun" or srun_mod.is_srun_portal(base)):
            # 非 SRUN：带持久化 Cookie 打开门户页看是否仍返回登录表单。
            try:
                return portal.session_state(
                    account, store=self.store, timeout=1.5, stop=self._loop_stop_event()
                )
            except Exception as exc:  # noqa: BLE001 - 判据查询失败绝不能打断检测
                return None, f"{type(exc).__name__}: {exc}"

        try:
            # srun_config_for 也可能抛错（门户地址畸形等），与 auth_state 一起
            # 收进异常隔离，不能穿出 check_account 把在线结果改判成 check_error
            # （审查 monitor-concurrency-6）。
            config = portal.srun_config_for(account, timeout=AUTH_STATE_TIMEOUT)
            return srun_mod.auth_state(config)
        except Exception as exc:  # noqa: BLE001 - 判据查询失败绝不能打断检测
            return None, f"{type(exc).__name__}: {exc}"

    def _session_keepalive(self, account: Account) -> bool | None:
        """在线时的周期会话保活：带持久化 Cookie 碰一下门户。

        探活已放行时调用；返回 True/False/None（未到期或关闭）。
        门户说无会话也只记 warning，不因一次复核把在线判成掉线。
        """
        try:
            enabled = bool(self.store.get_setting("session_keepalive", DEFAULT_SESSION_KEEPALIVE))
        except Exception:  # noqa: BLE001
            enabled = DEFAULT_SESSION_KEEPALIVE
        if not enabled:
            return None
        interval = max(
            30,
            _int_setting(self.store, "session_keepalive_interval", DEFAULT_SESSION_KEEPALIVE_INTERVAL),
        )
        # 审查 monitor-concurrency-1：停止指令置位时直接返回、不推进节流时间戳——与
        # _maybe_sample_quality（stop 置位不推进节流）同口径。后台循环在途请求返回
        # online / capport captive=false 时 stop() 可能已经置位；若先写时间戳，
        # 停止→启动后首个 session_keepalive_interval 内的会话保活会被白挡。
        if self._loop_stop_requested():
            return None
        now = time.monotonic()
        last = self._last_session_check.get(account.id)
        if last is not None and now - last < interval:
            return None
        ok, detail = self._portal_recheck(account)
        # 审查 monitor-concurrency-1：时间戳只在复核真正发起（没有被停止指令提前
        # 跳过）后才写。_portal_recheck 入口的停止短路返回 (None, "收到停止指令，
        # 跳过门户复核")，portal.session_state 被 stop 中断也是同前缀的
        # (None, "收到停止指令，已中断门户复核")；这两种情况不推进节流，清 stop 后
        # 再调能立即真正发起复核。
        if not (ok is None and detail and "收到停止指令" in detail):
            self._last_session_check[account.id] = now
        if ok is False:
            # 审查 monitor-concurrency-6：这里原先直接 store.add_event，它在
            # 在线放行分支里先于 set_state/构造 outcome 执行，一次 DB 写失败
            # 就会把在线结果改判成 check_error UNKNOWN。统一走 _safe_add_event。
            self._safe_add_event(
                f"{account.name}: 会话保活复核：门户暂未列出会话（{detail}），探活仍放行，不重复登录",
                level="warning",
                stage="session",
                state=STATE_ONLINE,
                account_id=account.id,
            )
        return ok

    def account_lock(self, account_id: int) -> threading.RLock:
        """某账号的手动操作/自动检测共用互斥锁（可重入，审查 P2-28）。"""
        with self._account_locks_guard:
            lock = self._account_locks.get(account_id)
            if lock is None:
                lock = threading.RLock()
                self._account_locks[account_id] = lock
            return lock

    def _is_loop_thread(self) -> bool:
        """当前线程是不是后台监控循环线程。

        旧实现用实例级 running_loop 代表「本次检测属于后台循环」，但 HTTP
        线程手动检测时后台线程可能还活着（例如正在质量采样、不持 _lock），
        同一个 _stop 会把手动检测也打断成假失败（审查 monitor-concurrency-1）。
        有 _thread 时按线程身份判断；未真正启动线程的测试/嵌入场景退回
        running_loop，兼容直接驱动 _loop 或模拟后台的既有用法。
        """
        thread = self._thread
        if thread is not None:
            return threading.current_thread() is thread
        return self.running_loop

    def _loop_stop_event(self) -> threading.Event | None:
        """后台循环线程可用的停止事件；手动操作线程拿到 None。"""
        return self._stop if self._is_loop_thread() else None

    def _loop_stop_requested(self) -> bool:
        return self._loop_stop_event() is not None and self._stop.is_set()

    def _acquire_account_lock(self, lock: threading.RLock) -> bool:
        """取得账号锁；后台循环里等待时能被 stop() 打断（审查 monitor-concurrency-3）。

        手动登录/注销（browser 模式 30s+）持锁期间，后台监控线程原先在
        RLock.acquire() 上无超时阻塞，stop() 的 join 只能等到超时。这里改成分片
        等待并复查停止标志，叫停后立即放弃等待、按「跳过」处理。
        """
        stop = self._loop_stop_event()
        if stop is None:
            lock.acquire()
            return True
        if stop.is_set():
            return False
        while not lock.acquire(timeout=0.2):
            if stop.is_set():
                return False
        return True

    def check_account(self, account: Account, force_login: bool = False) -> CheckOutcome:
        """探活一次并把结果喂给通知出口；真正的检测在 _check_account。

        force_login=True 时无视「探活已放行」的短路与手动下线暂停，
        强制走一遍真实登录，用于在不拔网线的条件下验证门户登录链路
        （CLI 的 check --force-login）。
        与手动登录/注销共用按账号互斥锁（审查 P2-28）：同一账号不会同时被
        后台检测与人工操作打门户。
        """
        started = time.perf_counter()
        lock = self.account_lock(account.id)
        if not self._acquire_account_lock(lock):
            self.emit_progress(account, "abort", "收到停止指令，放弃等待账号锁")
            return self._skip_interrupted(account, started)
        try:
            outcome = self._check_account_serialized(
                account, force_login=force_login
            )
        finally:
            lock.release()
        # 通知（可能是网络请求）放在账号锁外，别让慢 webhook 拖住手动登录/注销。
        self._notify(account, outcome)
        return outcome

    def _check_account_serialized(
        self, account: Account, force_login: bool = False
    ) -> CheckOutcome:
        try:
            from . import logout as logout_mod
        except Exception:  # noqa: BLE001 - 暂停表模块坏了按未暂停处理
            logout_mod = None  # type: ignore[assignment]
        if force_login and logout_mod is not None:
            # --force-login 是「我现在就要重连」的人工指令：暂停必须一并解除，
            # 否则登录成功了监控仍会跳过这个账号，界面也继续显示「已下线」。
            try:
                if logout_mod.clear_pause(self.store, account.id):
                    self._safe_add_event(
                        f"{account.name}: --force-login 清除手动下线暂停",
                        level="info",
                        stage="logout",
                        account_id=account.id,
                    )
            except Exception:  # noqa: BLE001
                pass
        elif not force_login and logout_mod is not None:
            # 手动注销后的暂停期：不探活、不重登、不发通知。
            # 放在这里而不是 _check_account：后者会写 offline 状态、发掉线通知，
            # 而「用户主动下线」不是故障。
            try:
                remaining = logout_mod.pause_remaining(self.store, account.id)
            except Exception:  # noqa: BLE001 - 暂停表坏了按未暂停处理
                remaining = 0
            if remaining > 0:
                self.emit_progress(
                    account, "wait", f"手动下线暂停中（{remaining} 秒后恢复检测）"
                )
                return CheckOutcome(
                    account.id,
                    account.name,
                    False,
                    STATE_PAUSED,
                    f"手动下线暂停中（{remaining} 秒后恢复检测）",
                )
        return self._check_account(account, force_login=force_login)

    def _notify(self, account: Account, outcome: CheckOutcome) -> None:
        """按结果发通知；通知出任何问题都不能影响检测本身。"""
        if outcome.skipped:
            # 因停止指令/网络匹配而跳过的轮次不是失败：不推进连续失败计数，
            # 也不给用户发「连续 N 次未连上」的假通知（审查 monitor-concurrency-1）。
            return
        if self._loop_stop_requested():
            # 后台循环已收到停止指令：发送前再判一次，别让 webhook / Toast
            # 的同步等待拖住 stop()（审查 monitor-concurrency-2）。
            return
        from .notify import refresh

        self.notifier = refresh(self.notifier, self.store)
        if outcome.state == STATE_PAUSED:
            # 用户主动下线：不计失败、不发通知、也不用清零既有计数。
            return
        if outcome.state == STATE_UNKNOWN:
            # 「门户会话还在、只是探活没放行」这一轮我们对连通性其实一无所知，
            # 而门户自己说会话仍然活着。把它按失败计数，人不在机器旁边会先收到
            # 一条「连续 3 次未连上」、下一轮又收到「已恢复在线」，而期间什么都没发生。
            # 不计入也不清零，保持计数原样等下一轮的真结论——与 _loop 里
            # 「STATE_UNKNOWN 不算失败」是同一套口径。每轮都有一条
            # stage=portal_state 的 warning 事件可查，不是把它藏起来。
            return
        try:
            kind = self.notifier.observe(
                account.id, account.name, outcome.online, outcome.state, outcome.message
            )
        except Exception as exc:  # noqa: BLE001 - 通知失败绝不打断检测
            # 审查 P3-21：异常路径的写事件不能再抛（否则检测结果被改判异常）。
            self._safe_add_event(
                f"{account.name}: 通知发送异常 - {type(exc).__name__}: {exc}",
                level="warning",
                stage="notify",
                account_id=account.id,
            )
            return
        if kind:
            label = "恢复" if kind == "recovered" else "连续失败"
            self._safe_add_event(
                f"{account.name}: 已发送{label}通知",
                level="info",
                stage="notify",
                state=outcome.state,
                account_id=account.id,
            )

    def _check_account(self, account: Account, force_login: bool = False) -> CheckOutcome:
        """按账号绑定的网卡执行一次检测；绑定失败就不登录。

        多网卡多拨的关键：账号绑定了网卡，但网卡当前没有 IPv4（拔线、禁用、
        名字写错）时，绝不能退回默认路由去登录——那会把 B 账号从 A 网卡登出去，
        门户按源 IP 判定会话，结果是 A 的会话被顶掉、B 仍然没网。这里直接报
        绑定失败，让用户看到明确原因。
        """
        interface = getattr(account, "interface", "") or ""
        identity_checked = False
        if not force_login:
            # 配了无线自动连回就先切回校园网 Wi-Fi，再评估 match_* 规则：否则
            # 热点/无线断线时 match_ssid 永远不匹配，自动连回也轮不到。
            # 匹配必须在网卡解析之前：在不属于这个账号的网络上，绑定网卡可能
            # 本来就没有 IPv4，那时该「跳过」而不是报绑定失败、发失败通知。
            auto_connect = str(
                account.extra_fields.get("wifi_auto_connect") or ""
            ).strip().lower() in ("1", "true", "yes", "on")
            if auto_connect:
                self._check_network_identity(account)
                identity_checked = True
                if self._loop_stop_requested():
                    self.emit_progress(account, "abort", "收到停止指令，跳过本轮检测")
                    return self._skip_interrupted(account, time.perf_counter())
            verdict = netmatch_mod.evaluate(
                account.extra_fields,
                portal_url=account.portal_url,
                interface=interface,
            )
            if not verdict.matched:
                return self._match_skip(account, verdict)
        try:
            bind_ip, _detail = bind_mod.resolve(interface)
        except bind_mod.BindError as exc:
            message = f"网卡绑定失败：{exc}"
            self.store.set_state(account.id, STATE_FAILED)
            self._safe_add_event(
                f"{account.name}: {message}",
                level="error",
                stage="bind",
                state=STATE_FAILED,
                account_id=account.id,
            )
            self.emit_progress(account, "fail", message)
            return CheckOutcome(
                account.id,
                account.name,
                False,
                STATE_FAILED,
                message,
                str(exc),
            )
        if not bind_ip:
            return self._check_account_inner(account, force_login, identity_checked)
        with bind_mod.using(bind_ip):
            return self._check_account_inner(account, force_login, identity_checked)

    def _match_skip(self, account: Account, verdict: Any) -> CheckOutcome:
        """按 match_ssid / match_gateway 跳过本轮；同一网络状态只写一条事件。"""
        message = f"当前网络不匹配账号规则（{verdict.reason}），跳过检测"
        outcome = CheckOutcome(
            account.id,
            account.name,
            False,
            STATE_UNKNOWN,
            message,
            verdict.fingerprint,
            0,
            0.0,
            skipped=True,
            reason=UNKNOWN_REASON_MATCH_SKIP,
        )
        self.store.set_state(account.id, STATE_UNKNOWN)
        self.emit_progress(account, "wait", message)
        key = (account.id, verdict.fingerprint)
        if key not in self._match_announced:
            if len(self._match_announced) > 256:
                self._match_announced.clear()
            self._match_announced.add(key)
            self._safe_add_event(
                f"{account.name}: {message}",
                level="info",
                stage="match",
                state=STATE_UNKNOWN,
                account_id=account.id,
            )
        return outcome

    def _quiet_hours_outcome(
        self, account: Account, check: Any, started: float
    ) -> CheckOutcome | None:
        """暂停时段窗口内返回 UNKNOWN（reason=quiet_hours）；否则 None。

        前移到探活失败之后、写 offline 告警与门户复核之前（审查 P2-25）：
        窗口内每轮只探活，不再打门户、也不刷「探活失败」warning 事件。
        """
        try:
            quiet_spec = self.store.get_setting("quiet_hours", "")
        except Exception:  # noqa: BLE001 - 设置读不到按未设置处理
            quiet_spec = ""
        if not (
            isinstance(quiet_spec, str)
            and quiet_spec.strip()
            and quiet_mod.in_window(quiet_spec)
        ):
            return None
        quiet_spec = quiet_spec.strip()
        remain = quiet_mod.remaining_seconds(quiet_spec)
        minutes = max(1, (remain + 59) // 60)
        message = f"暂停时段（{quiet_spec}）内不自动登录，约 {minutes} 分钟后恢复"
        outcome = CheckOutcome(
            account.id,
            account.name,
            False,
            STATE_UNKNOWN,
            message,
            check.detail,
            0,
            time.perf_counter() - started,
            reason=UNKNOWN_REASON_QUIET_HOURS,
        )
        self.store.set_state(account.id, STATE_UNKNOWN)
        self.emit_progress(account, "wait", message)
        today = time.strftime("%Y-%m-%d")
        key = (account.id, quiet_spec, today)
        if key not in self._quiet_announced:
            self._quiet_announced.add(key)
            # 审查 monitor-concurrency-6：写事件失败不能覆盖静默时段结果。
            self._safe_add_event(
                f"{account.name}: {message}",
                level="info",
                stage="quiet_hours",
                state=STATE_UNKNOWN,
                account_id=account.id,
            )
        return outcome

    def _skip_interrupted(
        self, account: Account, started: float, detail: str = ""
    ) -> CheckOutcome:
        """后台循环提前中断（停止落在探活之前/等锁期间）的跳过结果。

        不调用 set_state(OFFLINE)、不写 warning 事件、不让 _notify 计失败：
        还没检测过的在线账号不能被用户点一次「停止」改判成掉线
        （审查 monitor-concurrency-1）。
        """
        return CheckOutcome(
            account.id,
            account.name,
            False,
            STATE_UNKNOWN,
            "检测已中断：收到停止指令",
            detail,
            0,
            time.perf_counter() - started,
            skipped=True,
            reason=UNKNOWN_REASON_INTERRUPTED,
        )

    def _abort_interrupted(
        self, account: Account, started: float, detail: str = "", attempts: int = 0
    ) -> CheckOutcome:
        """探活确实失败后、登录重试途中收到停止指令的统一结果（审查 P2-26）。

        此时探活已明确未放行，沿用 offline 状态与中断事件；skipped=True 让
        _notify 不把这轮算进「连续失败」计数（审查 monitor-concurrency-1）。
        审查 monitor-concurrency-4：事件文案按 attempts 区分——已尝试过登录
        （停止落在退避等待里）时不能写成「未执行登录」。
        """
        self.store.set_state(account.id, STATE_OFFLINE)
        if attempts > 0:
            event_text = (
                f"{account.name}: 检测已中断（收到停止指令），已尝试登录 {attempts} 次，重连未完成"
            )
        else:
            event_text = f"{account.name}: 检测已中断（收到停止指令），未执行登录"
        # 审查 monitor-concurrency-6：中断事件写失败也不能把中断结果改判成异常。
        self._safe_add_event(
            event_text,
            level="warning",
            stage="login",
            state=STATE_OFFLINE,
            account_id=account.id,
        )
        return CheckOutcome(
            account.id,
            account.name,
            False,
            STATE_OFFLINE,
            "检测已中断：收到停止指令",
            detail,
            attempts,
            time.perf_counter() - started,
            skipped=True,
            reason=UNKNOWN_REASON_INTERRUPTED,
        )

    def _deferred_gate(self, account: Account) -> tuple[str, int, float] | None:
        """本轮是否因「凭据冷却 / 每日登录上限」而不登录（审查 monitor-concurrency-3）。

        返回 (kind, bucket, defer_seconds)；不在等待状态返回 None。
        bucket 用于事件去重：冷却按剩余分钟数分档、每日上限按当日已用次数分档。
        """
        with self._cooldown_lock:
            cooldown_until = self._credential_cooldown.get(account.id)
            backoff = self._portal_backoff.get(account.id)
        now = time.monotonic()
        if cooldown_until and now < cooldown_until:
            remaining = max(1.0, cooldown_until - now)
            return ("cooldown", int(remaining) // 60, float(remaining))
        if backoff and now < backoff[1]:
            remaining = max(1.0, backoff[1] - now)
            return ("portal_backoff", int(remaining) // 30, float(remaining))
        daily_limit = _int_setting(
            self.store, "daily_login_limit", DEFAULT_DAILY_LOGIN_LIMIT
        )
        if daily_limit > 0:
            try:
                used_today = self.store.count_login_attempts_today(account.id)
            except Exception:  # noqa: BLE001 - 计数读不到按未触顶处理
                return None
            if used_today >= daily_limit:
                return ("daily_limit", int(used_today), 0.0)
        return None

    def _deferred_event_needed(self, account_id: int, kind: str, bucket: int) -> bool:
        """冷却/每日上限期间同一状态同一档位只写一次 warning 事件。"""
        key = (kind, int(bucket))
        if self._deferred_announced.get(account_id) == key:
            return False
        if len(self._deferred_announced) > 256:
            self._deferred_announced.clear()
        self._deferred_announced[account_id] = key
        return True

    def _portal_session_event_needed(
        self, account_id: int, check: Any, auth_detail: str
    ) -> bool:
        """门户会话存在但探活失败（portal_session UNKNOWN）的 warning 去重。

        审查 monitor-concurrency-3：该状态会持续多轮（连续 UNKNOWN_ESCALATE_AFTER
        轮后还升级成 retry_interval 轮询），每轮两条 warning 会把 2000 条事件表
        很快刷满。按 (账号, 探活 status/detail + 门户复核说明组成的指纹, 日期)
        去重，只在状态变化或每天首次写一条（同 _wifi_announced / _quiet_announced）。
        """
        fingerprint = (
            f"{getattr(check, 'status', '')}|{getattr(check, 'detail', '')}|{auth_detail}"
        )[:200]
        key = (int(account_id), fingerprint, time.strftime("%Y-%m-%d"))
        if key in self._portal_session_announced:
            return False
        if len(self._portal_session_announced) > 256:
            self._portal_session_announced.clear()
        self._portal_session_announced.add(key)
        return True

    def _portal_session_clear_announced(self, account_id: int) -> None:
        """账号恢复在线或门户确认无会话后清掉旧指纹，下次故障重新告警一次。"""
        if self._portal_session_announced:
            self._portal_session_announced = {
                key for key in self._portal_session_announced if key[0] != account_id
            }

    def _probe_account(self, probe_url: str, timeout: float = 5.0) -> Any:
        """按账号配置探活；后台循环里把停止事件传进多目标探活循环。"""
        stop = self._loop_stop_event()
        if stop is None:
            return probe_mod.probe_configured(probe_url, timeout=timeout)
        return probe_mod.probe_configured(probe_url, timeout=timeout, stop=stop)

    def _run_stoppable(self, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """在后台循环里执行可能多轮网络 IO 的收尾任务，stop 置位即返回。

        ddns.maybe_update / usage.maybe_sample 这类任务内部按域名/账号串行
        发请求且不感知停止事件，最坏耗时能超过 stop() 的等待上限
        （审查 monitor-concurrency-2）。放到守护线程里跑、监控线程只等它
        结束或停止标志置位，stop() 就能按时返回；非循环线程（手动检测）
        仍同步执行，行为不变。
        """
        stop = self._loop_stop_event()
        if stop is None:
            return fn(*args, **kwargs)
        if stop.is_set():
            return None
        holder: dict[str, Any] = {}

        def _runner() -> None:
            try:
                holder["value"] = fn(*args, **kwargs)
            except BaseException as exc:  # noqa: BLE001 - 转交给调用线程原样抛出
                holder["error"] = exc

        worker = threading.Thread(
            target=_runner, name="campusnet-bg-task", daemon=True
        )
        worker.start()
        while worker.is_alive():
            if stop.is_set():
                # 审查 monitor-concurrency-3：stop 置位后给 worker 一个短宽限期
                # （ddns/usage 收到同一个 stop 会在下一个域名/账号前自行退出，
                # 不再写库），超时仍不退出就放弃等待，不能拖住 stop()。
                worker.join(0.5)
                return None
            worker.join(0.1)
        if stop.is_set():
            # worker 恰好在 stop 置位的同时跑完：结果同样丢弃，不当作完成。
            return None
        if "error" in holder:
            raise holder["error"]
        return holder.get("value")

    def _check_account_inner(
        self, account: Account, force_login: bool = False, identity_checked: bool = False
    ) -> CheckOutcome:
        """探活一次；离线则按 max_retries 重试登录。

        每个阶段都 emit_progress，调用方能实时看到「卡在哪一步」。
        """
        started = time.perf_counter()
        self.emit_progress(account, "start", f"开始检测 {account.name}")
        forced = bool(force_login)

        # 后台循环已被要求停止：别再发起探活/门户请求。stop() 的等待上限有限，
        # 卡在 5~6 秒的探活或门户复核里会让它误报「没停下来」（审查 P2-26）。
        # 提前跳过不能改判在线账号为 offline（审查 monitor-concurrency-1）。
        if self._loop_stop_requested():
            self.emit_progress(account, "abort", "收到停止指令，跳过本轮检测")
            return self._skip_interrupted(account, started)

        # 先问「连的是不是校园网」，再问「有没有网」。
        # 顺序反了会在热点上误判：手机热点同样放行 canary，
        # probe 会一路绿灯，程序从此认定已联网、再也不碰认证接口。
        # 配了 wifi_ssid 才查；没配就是零成本的有线/多网卡零影响。
        # _check_account 为 match_* 提前跑过自动连回时不再重复。
        if not identity_checked:
            self._check_network_identity(account)
            if self._loop_stop_requested():
                self.emit_progress(account, "abort", "收到停止指令，跳过本轮检测")
                return self._skip_interrupted(account, started)

        # Captive Portal API（RFC 8908；RFC 8910 option 114 指向的就是它）：
        # 配了 captive_api 就先问它。captive=false 是权威的「已放行」；captive=true
        # 直接按掉线处理，user-portal-url 可替代账号里的门户地址（账号没填门户，
        # 或显式开了 capport_prefer_user_url）。API 不可用退回普通探活。
        capport_captive = False
        login_account = account
        capport_url = capport_mod.from_extra(account.extra_fields)
        if capport_url and not forced:
            self.emit_progress(
                account,
                "capport",
                f"查询 Captive Portal API：{portal._detail_url(capport_url)}",
            )
            # 审查 monitor-concurrency-1：把后台循环的停止事件传下去，capport 慢跳转
            # 链上 stop 能逐跳收手；旧打桩签名没有 stop 参数时不传，保持兼容。
            fetch_kwargs: dict[str, Any] = {}
            if probe_mod._accepts_stop(capport_mod.fetch):
                fetch_kwargs["stop"] = self._loop_stop_event()
            cp = capport_mod.fetch(
                capport_url,
                timeout=6.0,
                insecure=capport_mod.truthy(account.extra_fields.get("capport_insecure")),
                **fetch_kwargs,
            )
            if cp.ok and cp.captive is False:
                if self._is_loop_thread():
                    self._session_keepalive(account)
                self.emit_progress(account, "done", "Captive Portal API 报告网络已放行")
                self.store.set_state(account.id, STATE_ONLINE)
                self._safe_add_event(
                    f"{account.name}: Captive Portal API 报告已放行（captive=false）",
                    level="info",
                    stage="capport",
                    state=STATE_ONLINE,
                    account_id=account.id,
                )
                return CheckOutcome(
                    account.id,
                    account.name,
                    True,
                    STATE_ONLINE,
                    "Captive Portal API 报告已放行",
                    cp.detail,
                    0,
                    time.perf_counter() - started,
                )
            if cp.ok and cp.captive is True:
                capport_captive = True
                portal_note = (
                    f"，门户 {portal._detail_url(cp.user_portal_url)}"
                    if cp.user_portal_url
                    else ""
                )
                self.emit_progress(
                    account, "capport", f"Captive Portal API：captive=true{portal_note}"
                )
                if cp.user_portal_url:
                    # user-portal-url 常带 wlanuserip/wlanacip 等参数，先记下来给 ePortal 用。
                    try:
                        portal.remember_redirect_hints(cp.user_portal_url)
                    except Exception:  # noqa: BLE001 - 记提示失败不影响检测
                        pass
                if cp.user_portal_url and (
                    not account.portal_url.strip()
                    or capport_mod.truthy(account.extra_fields.get("capport_prefer_user_url"))
                ):
                    # 审查 P1（security-surface-2）：user-portal-url 来自网络应答。账号已配
                    # 门户时只接受同 host:port 的地址——否则 captive API 被篡改或被中间人
                    # 掉包时，会把已存密码提交到任意主机。账号没填门户时按设计照用。
                    same_host = bool(account.portal_url.strip()) and (
                        _endpoint_key(cp.user_portal_url) == _endpoint_key(account.portal_url)
                    )
                    if not account.portal_url.strip() or same_host:
                        login_account = dataclasses_replace(account, portal_url=cp.user_portal_url)
                    else:
                        self.emit_progress(
                            account,
                            "warn",
                            f"user-portal-url（{portal._detail_url(cp.user_portal_url)}）与账号门户不同主机，已忽略",
                        )
            else:
                self.emit_progress(
                    account, "warn", f"Captive Portal API 不可用（{cp.detail}），按普通探活"
                )

        if self._loop_stop_requested():
            self.emit_progress(account, "abort", "收到停止指令，跳过本轮检测")
            return self._skip_interrupted(account, started)

        if capport_captive:
            check = probe_mod.ProbeResult(
                False,
                "capport_captive",
                "Captive Portal API 报告 captive=true",
                login_account.portal_url,
            )
        else:
            self.emit_progress(
                account, "probe", f"正在探测 {portal._detail_url(account.probe_url)}"
            )
            check = self._probe_account(account.probe_url)
            if not check.online and self._loop_stop_requested():
                # 探活循环被停止指令打断（多目标逐个探测途中）：按提前跳过处理，
                # 不能把还没得出结论的账号写 offline（审查 monitor-concurrency-1/2）。
                self.emit_progress(account, "abort", "收到停止指令，中止本轮检测")
                return self._skip_interrupted(account, started, detail=check.detail)
            if not check.online and check.final_url:
                # 302 跳转地址里的 wlanuserip/wlanacip/wlanacname/mac 记下来给 ePortal 用。
                try:
                    portal.remember_redirect_hints(check.final_url)
                except Exception:  # noqa: BLE001 - 记提示失败不影响检测
                    pass

        # --force-login：探活已放行也照样走一遍真实登录。
        #
        # 真实门户按 IP 判定会话，人在线时 check 必然短路成「已在线」，
        # 登录代码一次都执行不到——于是「门户登录到底通不通」这条链
        # 从来没被验证过，只有拔网线才能测。强制分支就是为了让这条链
        # 在不拔线的条件下可达：它是一次显式的人工验证，不是自动重登。

        if check.online and not forced:
            if self._is_loop_thread():
                self._session_keepalive(account)
            self._deferred_announced.pop(account.id, None)
            self._portal_session_clear_announced(account.id)
            with self._cooldown_lock:
                self._portal_backoff.pop(account.id, None)
            self.emit_progress(account, "done", "网络已放行，无需登录")
            outcome = CheckOutcome(
                account.id, account.name, True, STATE_ONLINE, "网络已放行", check.detail
            )
            self.store.set_state(account.id, STATE_ONLINE)
            self._safe_add_event(
                f"{account.name}: 网络已放行（{check.status}）",
                level="info",
                stage="probe",
                state=STATE_ONLINE,
                account_id=account.id,
            )
            return outcome

        if forced and check.online:
            self.store.set_state(account.id, STATE_ONLINE)
            self._safe_add_event(
                f"{account.name}: 探活已放行，按 --force-login 强制验证登录链路",
                level="info",
                stage="probe",
                state=STATE_ONLINE,
                account_id=account.id,
            )
            self.emit_progress(
                account, "warn", "探活已放行；--force-login 指定，仍执行一次真实登录"
            )
        else:
            # 暂停时段判定前移到探活失败之后、写 offline 告警与门户复核之前
            # （审查 P2-25）：窗口内直接返回 UNKNOWN，跳过门户复核，也不再每轮
            # 写一条「探活失败」warning。--force-login 是人工动作，不受限。
            if not forced:
                quiet_outcome = self._quiet_hours_outcome(account, check, started)
                if quiet_outcome is not None:
                    return quiet_outcome
            # 审查 monitor-concurrency-3：冷却 / 每日登录上限期间每轮本来就不登录，
            # 不能每轮再刷一条「探活失败」warning（5 秒一轮会把 2000 条事件表刷满）。
            # 这两类等待状态的事件统一在下面的冷却/上限分支按档位去重写一次。
            deferred_gate = None if forced else self._deferred_gate(account)
            self.store.set_state(account.id, STATE_OFFLINE)

            # 探活失败先别急着认定掉线。canary 地址在校园网里常年被墙、被 CDN 拦，
            # 拿门户自己的会话表复核一次，能挡掉绝大多数假掉线 ——
            # 否则一轮 60 秒的监控会对着根本没掉线的账号反复重登。
            #
            # 只在探活失败时查：在线时门户查询纯属多余的一次网络往返。
            # 强制验证更要把这步跳开：门户说「有会话」会把流程截成 UNKNOWN，
            # 登录照样不可达，强制分支就白加了。
            if capport_captive:
                # Captive Portal API 已经明确说需要认证，不用再问门户「有没有会话」。
                auth_ok, auth_detail = None, "Captive Portal API 报告 captive=true"
            else:
                self.emit_progress(account, "verify", "探活未放行，正在向门户复核会话状态")
                auth_ok, auth_detail = self._portal_recheck(account)
            if auth_ok is True:
                self.emit_progress(
                    account, "warn", f"门户会话存在，但网络探活失败（{auth_detail}）"
                )
                outcome = CheckOutcome(
                    account.id,
                    account.name,
                    False,
                    STATE_UNKNOWN,
                    f"门户会话存在，但网络连通未确认：{auth_detail}",
                    check.detail,
                    reason=UNKNOWN_REASON_PORTAL_SESSION,
                )
                self.store.set_state(account.id, STATE_UNKNOWN)
                # 审查 monitor-concurrency-3：同一 portal_session 状态可能持续多轮
                # （连续 3 轮后升级成 5 秒轮询），按 (账号, 状态指纹, 日期) 去重后
                # 只写一条；探活失败 warning 也延后到确认不是 portal_session 再写，
                # 避免同一轮连写两条。
                if self._portal_session_event_needed(account.id, check, auth_detail):
                    self._safe_add_event(
                        f"{account.name}: 门户会话存在，跳过重复登录；探活失败（{check.status}）— {auth_detail}",
                        level="warning",
                        stage="portal_state",
                        state=STATE_UNKNOWN,
                        account_id=account.id,
                    )
                return outcome
            # 审查 monitor-concurrency-3：确定不走 portal_session 分支后，再写
            # 「探活失败」warning（冷却/日限等待仍由后面的分支按档位去重写一次）。
            if deferred_gate is None:
                # 审查 security-surface-6：探活 detail（如 'HTTP 302 -> ...'）里的
                # URL 统一过 portal._detail_url，查询串票据不落进事件表。
                self._safe_add_event(
                    f"{account.name}: 探活失败 {check.status} - {portal._sanitize_exception(check.detail)}",
                    level="warning",
                    stage="probe",
                    state=STATE_OFFLINE,
                    account_id=account.id,
                )
            if auth_ok is False:
                # 门户确认没有会话：portal_session 状态已结束，清掉旧指纹，
                # 下次再遭遇「门户有会话但探活失败」重新告警一次。
                self._portal_session_clear_announced(account.id)
                self.emit_progress(account, "offline", f"门户确认无会话（{auth_detail}）")
            else:
                self.emit_progress(
                    account, "warn", f"门户状态问不出来（{auth_detail}），按探活结果处理"
                )

            self.emit_progress(
                account, "offline", f"检测到掉线（{check.status}），准备登录重连"
            )

        # 凭据被门户拒绝后进入冷却：再试也是同样的结果，只会把无效请求灌给门户
        # （有些学校 5 次就锁号）。冷却期内跳过登录、只保留探活，改对密码后随
        # 下一轮自然恢复。冷却只拦「登录」，不拦探活——网络真的通了照样报在线。
        #
        # --force-login 是人工单次动作，冷却不拦它：刚把密码改对又要等冷却结束
        # 才能验证，等于把这条验证路径也堵死。绕过时写一条 warning 事件留痕。
        with self._cooldown_lock:
            cooldown_until = self._credential_cooldown.get(account.id)
        now = time.monotonic()
        if forced and cooldown_until and now < cooldown_until:
            self._safe_add_event(
                f"{account.name}: --force-login 绕过凭据冷却（剩 {int(cooldown_until - now)} 秒）",
                level="warning",
                stage="login",
                state=STATE_ONLINE,
                account_id=account.id,
            )
        if cooldown_until and now < cooldown_until and not forced:
            remaining = int(cooldown_until - now)
            outcome = CheckOutcome(
                account.id,
                account.name,
                False,
                STATE_OFFLINE,
                f"认证被门户拒绝，冷却中（{remaining} 秒后自动重试；改对密码请更新账号）",
                check.detail,
                0,
                time.perf_counter() - started,
                reason=OFFLINE_REASON_COOLDOWN,
                deferred=True,
                defer_seconds=max(1.0, cooldown_until - now),
            )
            self.store.set_state(account.id, STATE_OFFLINE)
            self.emit_progress(account, "wait", outcome.message)
            # 审查 monitor-concurrency-3：进入/档位变化时才写事件（剩余分钟数分档）。
            if self._deferred_event_needed(account.id, "cooldown", max(0, remaining) // 60):
                self._safe_add_event(
                    f"{account.name}: 凭据失败冷却中，跳过登录（{remaining} 秒后重试）",
                    level="warning",
                    stage="login",
                    state=STATE_OFFLINE,
                    account_id=account.id,
                )
            return outcome

        # 门户侧临时失败退避（review11）：退避期内跳过登录、只保留探活——网络真的
        # 通了照样报在线；退避到期自然恢复。--force-login 是人工动作，不受它限制。
        with self._cooldown_lock:
            backoff = self._portal_backoff.get(account.id)
        now = time.monotonic()
        if backoff and now < backoff[1] and not forced:
            remaining = int(backoff[1] - now)
            outcome = CheckOutcome(
                account.id,
                account.name,
                False,
                STATE_OFFLINE,
                f"门户侧临时失败，退避中（{remaining} 秒后自动重试）",
                check.detail,
                0,
                time.perf_counter() - started,
                reason=OFFLINE_REASON_PORTAL_BACKOFF,
                deferred=True,
                defer_seconds=max(1.0, backoff[1] - now),
            )
            self.store.set_state(account.id, STATE_OFFLINE)
            self.emit_progress(account, "wait", outcome.message)
            if self._deferred_event_needed(
                account.id, "portal_backoff", max(0, remaining) // 30
            ):
                self._safe_add_event(
                    f"{account.name}: 门户侧临时失败退避中，跳过登录（{remaining} 秒后重试）",
                    level="warning",
                    stage="login",
                    state=STATE_OFFLINE,
                    account_id=account.id,
                )
            return outcome

        daily_limit = _int_setting(self.store, "daily_login_limit", DEFAULT_DAILY_LOGIN_LIMIT)
        remaining_budget: int | None = None
        if daily_limit > 0 and not forced:
            used_today = self.store.count_login_attempts_today(account.id)
            remaining_budget = max(0, daily_limit - used_today)
            if used_today >= daily_limit:
                outcome = CheckOutcome(
                    account.id,
                    account.name,
                    False,
                    STATE_OFFLINE,
                    f"今日登录尝试已达上限（{used_today}/{daily_limit}），明日自动恢复；可用 --force-login 人工放行",
                    check.detail,
                    0,
                    time.perf_counter() - started,
                    reason=OFFLINE_REASON_DAILY_LIMIT,
                    deferred=True,
                )
                self.store.set_state(account.id, STATE_OFFLINE)
                self.emit_progress(account, "wait", outcome.message)
                if self._deferred_event_needed(account.id, "daily_limit", int(used_today)):
                    self._safe_add_event(
                        f"{account.name}: 今日登录尝试已达上限（{used_today}/{daily_limit}），跳过登录",
                        level="warning",
                        stage="login",
                        state=STATE_OFFLINE,
                        account_id=account.id,
                    )
                return outcome

        attempts = 0
        network_confirmed = False
        last = portal.LoginResult("failed", "未执行登录", "")
        aborted = False
        budget_exhausted = False
        local_not_ready = False
        # 导入的凭据文件/手工改库可能塞进一个巨大或非整数的 max_retries：
        # 不夹取的话一轮检测能发几千次登录请求（还把门户锁号风险拉满），
        # 重试退避最长 8 秒，看起来就是「卡在重试里不动」。
        try:
            max_retries = max(1, min(int(account.max_retries or 3), 20))
        except (TypeError, ValueError):
            max_retries = 3
        try:
            from . import logout as logout_mod
        except Exception:  # noqa: BLE001 - 暂停表模块坏了按未暂停处理
            logout_mod = None  # type: ignore[assignment]
        for attempt in range(1, max_retries + 1):
            if self._loop_stop_requested():
                # 只在后台循环里才响应停止指令。
                # 手动点「立即检测」时监控本来就没开，
                # 若也在这里中断，用户会看到 attempts=0 的假失败。
                self.emit_progress(account, "abort", "收到停止指令，中断重连")
                aborted = True
                break
            if not forced and logout_mod is not None:
                # 手动下线暂停可能在探活/复核途中才写入（审查 P2-28）：发登录前
                # 再查一次，避免在途轮次把刚注销的账号又登回去。
                try:
                    paused_now = logout_mod.pause_remaining(self.store, account.id) > 0
                except Exception:  # noqa: BLE001 - 暂停表坏了按未暂停处理
                    paused_now = False
                if paused_now:
                    self.emit_progress(account, "wait", "检测期间账号被手动下线，放弃登录")
                    return CheckOutcome(
                        account.id,
                        account.name,
                        False,
                        STATE_PAUSED,
                        "手动下线暂停中，已放弃本轮登录",
                        check.detail,
                        0,
                        time.perf_counter() - started,
                    )
            if remaining_budget is not None:
                if remaining_budget <= 0:
                    # 上限是「硬」的：进循环前查过一次，循环里每发一次请求前再扣预算，
                    # 否则 used==limit-1 时一轮重试还能多打 max_retries-1 次。
                    # 审查 monitor-concurrency-4：预算耗尽不是「收到停止指令」中断，
                    # 单用 budget_exhausted 标记，不再复用 aborted 的中断文案。
                    self.emit_progress(account, "wait", "今日登录尝试已达上限，停止本轮重试")
                    self._safe_add_event(
                        f"{account.name}: 本轮重试已达今日上限（{daily_limit}），停止重试",
                        level="warning",
                        stage="login",
                        account_id=account.id,
                    )
                    budget_exhausted = True
                    break
            attempts = attempt
            total = max_retries
            self.emit_progress(account, "retry", f"第 {attempt}/{total} 次尝试登录")

            def _progress(stage: str, message: str, _acc: Account = account) -> None:
                self.emit_progress(_acc, stage, message)

            login_kwargs: dict[str, Any] = {
                "headless": self.headless,
                "on_progress": _progress,
                "store": self.store,
            }
            stop = self._loop_stop_event()
            if stop is not None:
                login_kwargs["stop"] = stop
            last = portal.login(login_account, **login_kwargs)
            if _is_local_network_not_ready(last):
                # 本机还没有可用 IPv4（开机网卡/DHCP 未就绪，review11）：这不是门户
                # 的答复，不计登录尝试也不占每日预算；轮内重试没有意义，立刻收手。
                local_not_ready = True
                break
            if remaining_budget is not None:
                remaining_budget -= 1
            self.store.record_login_attempt(account.id)
            self._safe_add_event(
                f"{account.name}: 第 {attempt} 次登录 -> {last.state} ({last.message})",
                level="info" if last.ok else "warning",
                stage="login",
                state=last.state,
                account_id=account.id,
            )
            if not last.ok and self._loop_stop_requested():
                # 审查 monitor-concurrency-1：登录在途收到停止指令，按已中断处理，
                # 不再走后续重试/失败分支。
                self.emit_progress(account, "abort", "收到停止指令，中断重连")
                aborted = True
                break
            if last.ok:
                self.emit_progress(account, "verify", "门户已受理，复检网络状态")
                confirm = self._probe_account(account.probe_url)
                if confirm.online:
                    network_confirmed = True
                    self.emit_progress(account, "done", f"重连成功（{last.message}）")
                    break
                self.emit_progress(account, "warn", "门户说成功，但复检仍未放行")
            else:
                self.emit_progress(account, "warn", f"登录未成功：{last.message}")
                if last.terminal:
                    # 凭据被门户明确拒绝：这一轮剩下的重试都是白送请求，立刻收手。
                    # 冷却写进 _credential_cooldown，下一轮起跳过登录直到冷却结束。
                    self.emit_progress(
                        account, "wait", "凭据被门户拒绝，本轮停止重试并进入冷却"
                    )
                    break

            if attempt < max_retries:
                wait = min(3 * attempt, 8)
                self.emit_progress(account, "wait", f"{wait} 秒后重试")
                # 用 _stop.wait 而不是 time.sleep：这是重试退避，最长 8 秒，
                # 而 stop() 只 join 5 秒——sleep 会把停止指令挡在门外，
                # stop() 报「没停下来」，退出还得陪着它睡完。
                # 手动「立即检测」时监控本来就没开（判断同上），那时 _stop 可能
                # 早已置位，不能拿它打断退避，否则用户会看到重试次数凭空变少。
                if self._is_loop_thread():
                    if self._stop.wait(wait):
                        # 被打断就回到循环顶部——那里有「收到停止指令」的完整处理
                        # （上报 abort、置 aborted）。就地 break 会跳过它，一路落到
                        # 下面的失败分支，等于用户主动停一次监控就凭空多一个红标。
                        continue
                else:
                    time.sleep(wait)

        if last.terminal:
            with self._cooldown_lock:
                self._credential_cooldown[account.id] = (
                    time.monotonic() + CREDENTIAL_BACKOFF_SECONDS
                )
            self._safe_add_event(
                f"{account.name}: 凭据被门户拒绝（{last.message}），"
                f"进入 {CREDENTIAL_BACKOFF_SECONDS} 秒冷却，不再反复提交登录",
                level="warning",
                stage="login",
                state=STATE_OFFLINE,
                account_id=account.id,
            )

        elapsed = time.perf_counter() - started
        # 审查 monitor-concurrency-4：登录已受理但复检探活被停止指令打断时，
        # 不能落到「门户已受理，但网络复检仍未放行」的 OFFLINE 结果——按中断
        # 跳过返回（保留前态、不计失败）。
        if last.ok and not network_confirmed and self._loop_stop_requested():
            return self._skip_interrupted(account, started, detail=last.detail)
        if last.ok:
            # 登录成功即清掉冷却：可能是用户改了密码，也可能是上次的拒绝已过期。
            with self._cooldown_lock:
                self._credential_cooldown.pop(account.id, None)
                self._portal_backoff.pop(account.id, None)
            self._deferred_announced.pop(account.id, None)
            self._portal_session_clear_announced(account.id)
            state = STATE_LOGGED_IN if network_confirmed else STATE_OFFLINE
            self.store.set_state(account.id, state)
            return CheckOutcome(
                account.id,
                account.name,
                network_confirmed,
                state,
                last.message if network_confirmed else "门户已受理，但网络复检仍未放行",
                last.detail,
                attempts,
                elapsed,
            )

        if local_not_ready:
            # review11：开机早期网卡还没拿到 DHCP 地址 / 还没可用 IPv4——不是门户
            # 拒绝，不记登录尝试、不占每日预算，按「网络未就绪」等待下一轮快速重试。
            message = (
                "本机尚未获得可用的 IPv4（网络未就绪），本轮不记登录尝试，等网卡就绪后自动重试"
            )
            self.store.set_state(account.id, STATE_OFFLINE)
            self.emit_progress(account, "wait", message)
            if self._deferred_event_needed(account.id, "link_not_ready", 0):
                self._safe_add_event(
                    f"{account.name}: {message}",
                    level="warning",
                    stage="login",
                    state=STATE_OFFLINE,
                    account_id=account.id,
                )
            return CheckOutcome(
                account.id,
                account.name,
                False,
                STATE_OFFLINE,
                message,
                "",
                0,
                time.perf_counter() - started,
                reason=OFFLINE_REASON_LINK_NOT_READY,
            )

        if budget_exhausted:
            # 审查 monitor-concurrency-4：重试途中触发每日上限，与入口分支同一口径
            # 返回（STATE_OFFLINE + 今日上限文案 + 专用 reason），不再借用
            # _abort_interrupted 报出并不存在的「收到停止指令」警告。
            used_now = self.store.count_login_attempts_today(account.id)
            message = (
                f"今日登录尝试已达上限（{used_now}/{daily_limit}），明日自动恢复；"
                "可用 --force-login 人工放行"
            )
            self.store.set_state(account.id, STATE_OFFLINE)
            self.emit_progress(account, "wait", message)
            if self._deferred_event_needed(account.id, "daily_limit", int(used_now)):
                self._safe_add_event(
                    f"{account.name}: 今日登录尝试已达上限（{used_now}/{daily_limit}），跳过登录",
                    level="warning",
                    stage="login",
                    state=STATE_OFFLINE,
                    account_id=account.id,
                )
            return CheckOutcome(
                account.id,
                account.name,
                False,
                STATE_OFFLINE,
                message,
                last.detail,
                attempts,
                elapsed,
                reason=OFFLINE_REASON_DAILY_LIMIT,
                deferred=True,
            )

        if aborted:
            # 是我们自己叫停的，不是重连失败。
            # 落到下面那条 error 分支会有两个后果：事件日志出现一条
            # 「重连未成功 - 未执行登录」的假错误（根本没登录过），
            # 而状态被置成 failed，前端把 offline/failed 一起算进「需要关注」，
            # 于是用户主动停一次监控，账号就凭空多出一个红标。
            # 状态保持 offline：探活确实没放行，这是事实，不该掩盖。
            return self._abort_interrupted(
                account, started, detail=last.detail, attempts=attempts
            )

        state = STATE_FAILED if last.state == "failed" else STATE_OFFLINE
        backoff_note = ""
        if last.state == "failed":
            # 门户侧临时失败（非凭据错误，如 SRUN E2901 ldap_first_entry）：指数退避，
            # 不再按 5–15 秒节奏重试把每日登录尝试预算烧光（review11）。
            with self._cooldown_lock:
                prev_count = (self._portal_backoff.get(account.id) or (0, 0.0))[0]
                count = prev_count + 1
                delay = portal_backoff_delay(count)
                self._portal_backoff[account.id] = (count, time.monotonic() + delay)
            backoff_note = f"，进入 {int(delay)} 秒退避（连续第 {count} 次）"
        self.store.set_state(account.id, state)
        self.emit_progress(account, "fail", f"重连未成功：{last.message}")
        self._safe_add_event(
            f"{account.name}: 重连未成功 - {last.message}{backoff_note}",
            level="error",
            stage="login",
            state=state,
            account_id=account.id,
        )
        return CheckOutcome(
            account.id,
            account.name,
            False,
            state,
            last.message,
            last.detail,
            attempts,
            elapsed,
            reason=OFFLINE_REASON_PORTAL_BACKOFF if last.state == "failed" else "",
        )

    def check_all(self) -> list[dict[str, Any]]:
        """跑一轮检测；抢不到锁时返回上一轮结果（兼容旧调用方）。"""
        results, _fresh = self.try_check_all()
        return results

    def _check_round(self) -> tuple[list[dict[str, Any]], bool]:
        """_loop 的一轮：走 check_all，同时拿到本轮结果是否新鲜。

        check_all 是既有入口（测试会直接注入替换），必须继续经过它；
        try_check_all 把新鲜标志写进调用线程的 thread-local，循环线程读回
        自己的那一份，不会被并发抢锁的其它线程干扰（审查 monitor-concurrency-5）。
        """
        self._fresh_local.fresh = True
        results = self.check_all()
        return results, bool(getattr(self._fresh_local, "fresh", True))

    def try_check_all(self) -> tuple[list[dict[str, Any]], bool]:
        """跑一轮检测，返回 (结果, 是否本轮新鲜结果)（审查 P3-18）。

        HTTP 手动检测要区分「这次真跑了一轮」和「后台正在跑、只能拿到上一轮
        甚至空结果」——后者不该当成检测结论展示。
        """
        if not self._lock.acquire(blocking=False):
            self._fresh_local.fresh = False
            return self.last_results, False
        self._fresh_local.fresh = True
        self.running = True
        try:
            accounts = self.store.list_accounts(enabled_only=True)
            results: list[dict[str, Any]] = []
            for account in accounts:
                if self._loop_stop_requested():
                    # 停止落在轮次中间：还没轮到的账号按「跳过」结果返回，
                    # 不改状态、不写事件、不计失败（审查 monitor-concurrency-1）。
                    outcome = self._skip_interrupted(account, time.perf_counter())
                    results.append(outcome.as_dict())
                    if self.on_event:
                        self.on_event(outcome.as_dict())
                    continue
                try:
                    outcome = self.check_account(account)
                except Exception as exc:  # noqa: BLE001 - 单个账号崩了不能带走这一轮
                    # 一个账号配置坏掉（门户地址畸形、WiFi 查询抛错、库里字段是
                    # 脏值）会让异常穿到 _loop，那一轮剩下的账号一个都不检测——
                    # 用户看到的是「其它账号也一起掉线」，而真相只是其中一个炸了。
                    # 这里按「本轮未知」记：不写 offline（_check_account 可能在
                    # 任何一步抛，我们并不知道它到底在不在线），也就不进连续失败
                    # 计数、不误发掉线通知。
                    # 审查 P3-21：异常处理路径自身写事件也可能失败（磁盘满/库锁），
                    # 必须走 _safe_add_event，否则剩余账号全部不再检测。
                    self._safe_add_event(
                        f"{account.name}: 本轮检测异常 - {type(exc).__name__}: {exc}",
                        level="error",
                        stage="monitor",
                        state=STATE_UNKNOWN,
                        account_id=account.id,
                    )
                    outcome = CheckOutcome(
                        account.id,
                        account.name,
                        False,
                        STATE_UNKNOWN,
                        f"检测异常：{type(exc).__name__}: {exc}",
                        reason=UNKNOWN_REASON_CHECK_ERROR,
                    )
                results.append(outcome.as_dict())
                if self.on_event:
                    self.on_event(outcome.as_dict())
            self.last_results = results
            self.last_results_at = time.time()
            if self._loop_stop_requested():
                # 收尾任务（裁剪/DDNS/用量）都不该在停止后继续占住监控线程，
                # 让 stop() 能尽早返回（审查 monitor-concurrency-2）。
                return results, True
            self._prune_events()
            self._prune_aux_tables()
            # DDNS 自己会按 interval 节流；这里只负责给自动更新一个驱动力，
            # 失败已经在 maybe_update 内落 warning 事件，不影响本轮检测。
            # 用 _run_stoppable 包住：循环里按域名串行发网络请求，stop() 置位
            # 后监控线程立刻收尾，不再被它拖过等待上限（审查 monitor-concurrency-2）。
            try:
                from . import ddns as ddns_mod

                stop = self._loop_stop_event()
                if stop is not None:
                    self._run_stoppable(ddns_mod.maybe_update, self.store, stop=stop)
                else:
                    self._run_stoppable(ddns_mod.maybe_update, self.store)
            except Exception:  # noqa: BLE001
                pass
            if self._loop_stop_requested():
                return results, True
            # 用量采样同理：按 usage_sample_interval 自节流（默认 30 分钟），
            # 只采启用账号；失败已在 maybe_sample 内落 warning 事件。
            # 整轮全掉线时不采：门户多半也连不上，采样只会把 6 秒超时
            # 叠加到 5 秒重试节奏上，拖慢恢复。
            if any(item.get("online") for item in results):
                try:
                    from . import usage as usage_mod

                    stop = self._loop_stop_event()
                    if stop is not None:
                        self._run_stoppable(usage_mod.maybe_sample, self.store, stop=stop)
                    else:
                        self._run_stoppable(usage_mod.maybe_sample, self.store)
                except Exception:  # noqa: BLE001
                    pass
            return results, True
        finally:
            self.running = False
            self._lock.release()

    def _prune_events(self) -> None:
        """每轮检查后裁剪历史事件。

        默认 15 秒一轮、每轮至少一条事件，不裁剪的话库会一直涨。
        裁剪本身出错只记事件，不影响本轮检测结果。

        裁剪统计必须放在 settings 表，不能放events：
        公告一旦写进 events，下一轮裁剪就会把它删掉，
        于是"限频计数器认为已记录、实际记录已消失"，
        长跑下来 2000 条里塞满裁剪公告（实测 341 条）。
        settings 是单行覆盖，不增长也不参与裁剪。
        """
        try:
            keep = _keep_setting(self.store, "max_events", DEFAULT_MAX_EVENTS)
            removed = self.store.prune_events(keep)
            if not removed:
                return

            now = time.time()
            self._last_pruned_at = now
            self._prune_log_suppressed += 1
            # 累计值要从 settings 续接：重启后新建的 Monitor 计数器是 0，
            # 直接用实例字段会把上一段进程的累计覆盖掉。
            previous = self.store.get_setting(PRUNE_STATS_KEY, None)
            carried = (
                int(previous.get("total_removed", 0))
                if isinstance(previous, dict)
                else 0
            )
            self._prune_total_removed = carried + removed
            self.store.set_setting(
                PRUNE_STATS_KEY,
                {
                    "last_removed": removed,
                    "last_at": now,
                    "total_removed": self._prune_total_removed,
                    "keep": keep,
                    "suppressed": self._prune_log_suppressed - 1,
                },
            )

            # 只在裁剪首次生效时留一条事件，之后靠 settings 查统计
            if not self._prune_announced:
                self._prune_announced = True
                self._safe_add_event(
                    f"事件日志已启用自动裁剪（保留最近 {keep} 条），"
                    f"本次裁掉 {removed} 条；后续统计见 settings.{PRUNE_STATS_KEY}",
                    level="info",
                    stage="maintenance",
                )
        except Exception as exc:  # noqa: BLE001
            # 审查 P3-21：异常处理路径写事件失败不能再抛出去带走本轮 check_all。
            self._safe_add_event(
                f"事件裁剪失败: {exc}", level="error", stage="maintenance"
            )

    def _prune_aux_tables(self) -> None:
        """联动裁剪质量样本 / 测速历史 / 登录尝试三张只增表（每小时最多一次）。

        events 有 _prune_events 每轮剪；这三张表原先只有 storage 层的 prune_* 函数、
        没有任何调用方，quality_samples 按默认 60 秒采样约 1440 行/天无限涨。
        裁剪失败静默吞掉：修表不是本轮检测的主业，更不能让它把检测带崩；
        也不写事件（每轮写会把 events 刷满）。
        """
        # 审查 monitor-concurrency-5：改用单调时钟记录节流时刻，系统墙钟回拨后
        # 差值不再为负（旧写法 `now - last < 3600` 在回拨后恒成立、裁剪长期停摆）。
        now = time.monotonic()
        if self._last_aux_pruned_at and now - self._last_aux_pruned_at < AUX_PRUNE_INTERVAL:
            return
        self._last_aux_pruned_at = now
        for fn, key, default in (
            (self.store.prune_quality_samples, "max_quality_samples", DEFAULT_MAX_QUALITY_SAMPLES),
            (self.store.prune_speed_tests, "max_speed_tests", DEFAULT_MAX_SPEED_TESTS),
            (self.store.prune_usage_samples, "max_usage_samples", DEFAULT_MAX_USAGE_SAMPLES),
            (self.store.prune_login_attempts, "login_attempts_keep_days", DEFAULT_LOGIN_ATTEMPTS_KEEP_DAYS),
        ):
            try:
                fn(_keep_setting(self.store, key, default))
            except Exception:  # noqa: BLE001 - 单张表裁剪失败不影响其它表
                pass
        # 审查 P3-26：portal_sessions 原先没有裁剪入口（session_key 算法升级留下的
        # 孤儿行只能靠 updated_at 兜底）；按 30 天清一次。
        try:
            self.store.prune_portal_sessions(30)
        except Exception:  # noqa: BLE001 - 同上，裁剪失败不影响检测
            pass

    def prune_stats(self) -> dict[str, Any]:
        """裁剪统计，从 settings 读，不受 events 裁剪影响。"""
        data = self.store.get_setting(PRUNE_STATS_KEY, None)
        if isinstance(data, dict):
            return data
        return {
            "last_removed": 0,
            "last_at": None,
            "total_removed": self._prune_total_removed,
            "keep": _keep_setting(self.store, "max_events", DEFAULT_MAX_EVENTS),
            "suppressed": self._prune_log_suppressed,
        }

    def status(self) -> dict[str, Any]:
        return {
            "alive": self.is_alive(),
            "interval": self.interval,
            "headless": self.headless,
            "checking": self.running,
            "last_results": self.last_results,
            # 审查 review7 frontend-web-3：内容相同的连续轮次靠时间戳区分；
            # 前端 refresh() 见到它变化就推进结果代数。
            "last_results_at": self.last_results_at,
            "last_quality": self.last_quality,
        }


@dataclass
class MonitorManager:
    """管理单个 Monitor 实例，支持热更新间隔。"""

    monitor: Monitor | None = None
    store: Store | None = None
    _saved: dict[str, Any] = field(default_factory=dict)
    # HTTP 服务是多线程的：两个请求同时进来，可能都看到 monitor is None，
    # 于是各建一个 Monitor 并各自 start()——两个循环线程轮流检测，
    # 事件和通知都翻倍。建实例这一步必须串行。
    _lock: Any = field(default_factory=threading.Lock, compare=False, repr=False)

    def ensure(self, store: Store) -> Monitor:
        with self._lock:
            if self.monitor is None:
                interval = _int_setting(store, "interval", DEFAULT_INTERVAL)
                headless = bool(store.get_setting("headless", True))
                self.monitor = Monitor(store, interval=interval, headless=headless)
                self.store = store
            return self.monitor

    def start(self, store: Store) -> Monitor:
        monitor = self.ensure(store)
        monitor.start()
        return monitor

    def stop(self) -> bool:
        if self.monitor:
            return self.monitor.stop()
        return True

    def clear_credential_cooldown(self, account_id: int) -> bool:
        """账号凭据被改动后清掉登录冷却，让改对密码能立刻重试。

        这里**不调 ensure()**：监控没在跑就没有冷却状态可言，而 ensure()
        会把监控线程拉起来——改个账号不该有「顺手启动监控」这种副作用。
        """
        monitor = self.monitor
        if monitor is None:
            return False
        return monitor.clear_credential_cooldown(account_id)

    def restart(self, store: Store, interval: int | None = None) -> Monitor:
        if not self.stop():
            raise RuntimeError("监控线程未能在超时时间内停止，拒绝启动第二个监控线程")
        monitor = self.ensure(store)
        if interval is not None:
            monitor.interval = Monitor._clamp(interval)
            store.set_setting("interval", monitor.interval)
        monitor.start()
        return monitor
