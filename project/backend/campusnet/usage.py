"""会话用量：已用流量、在线时长与余额。

只读门户的免凭据接口（SRUN `rad_user_info`），不触发登录、不改系统设置。
登录与监控已经在轮询同一个接口，这里把被丢弃的用量字段取出来给用户看。

其他门户（Dr.COM / 锐捷 / 通用 HTTP / PPPoE / 802.1X）没有统一的用量
字段，明确返回 supported=False，不猜、不伪造 0。
"""

from __future__ import annotations

import inspect
import math
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from . import portal, srun
from .storage import Account, Store

_UNITS = ("B", "KB", "MB", "GB", "TB", "PB")
# 监控侧定时采样：默认 30 分钟一条，关闭用 0；低于 60 秒没有意义，
# 只会把门户接口和采样表刷爆。
DEFAULT_SAMPLE_INTERVAL = 1800
MIN_SAMPLE_INTERVAL = 60
SAMPLE_LAST_KEY = "usage_sample_last_attempt"
# 审查 storage-config-2：SQLite INTEGER 是有符号 64 位，越界整数绑定直接抛
# OverflowError 把整批采样带崩。落库前把越界值清成 NULL（不伪造 0）。
_SQLITE_INT_MAX = 2**63 - 1
_SQLITE_INT_MIN = -(2**63)
_SAMPLE_INT_FIELDS = ("sum_bytes", "sum_seconds", "user_balance", "wallet_balance", "devices")
# 审查 storage-config-4：daily_usage 改为按账号分别查询，每个账号各自留足
# 配额（storage.usage_samples_since 上限 50000），不再被全局 20000 条截掉。
DAILY_SAMPLE_LIMIT = 50000
# 手动采样（HTTP/CLI）与后台定时采样共用一把进程内可重入锁（审查
# monitor-concurrency-8）：并发触发时后到者返回 skipped=busy，不再重复采样。
# 审查 fix-regressions-1：进程内 RLock 对独立进程（CLI `usage --save` 与服务端）
# 无效，照 ddns/speedup 再加一把基于 store.db_path 的跨进程文件锁。
_SAMPLE_LOCK = threading.RLock()
_SAMPLE_LOCK_STATE = threading.local()
CROSS_PROCESS_LOCK_TIMEOUT = 30.0


def _sample_lock_path(store: Any) -> Path | None:
    """跨进程采样锁文件路径：与 store 的数据库放在一起；无数据库路径时不加锁。"""
    db = getattr(store, "db_path", None) if store is not None else None
    if not db:
        return None
    path = Path(str(db))
    return path.with_name(path.name + ".usage.lock")


def _accepts_kwarg(fn: Any, name: str) -> bool:
    """fn 是否接受关键字参数 name（含 **kwargs）；注入的旧测试桩常没新参数。"""
    try:
        params = inspect.signature(fn).parameters.values()
    except (TypeError, ValueError):
        return False
    return any(
        p.name == name or p.kind is inspect.Parameter.VAR_KEYWORD for p in params
    )


def _last_sample_at(store: Store) -> float:
    """读后台用量采样的节流键（epoch 秒）；缺失 / 脏值按 0（从未采过）。

    审查 storage-config-7 / monitor-concurrency-9 的口径保持：bool、超大整数
    （10**400，float() 抛 OverflowError）等脏值一律按 0 处理，不抛异常。
    """
    try:
        raw = store.get_setting(SAMPLE_LAST_KEY, 0)
    except Exception:  # noqa: BLE001 - 读不到设置按从未采过处理
        return 0.0
    if isinstance(raw, bool):
        return 0.0
    try:
        return float(raw or 0)
    except (TypeError, ValueError, OverflowError):
        return 0.0


def _throttled(last: float, interval: int, now: float | None = None) -> bool:
    """距上次采样 last 是否还在 interval 秒的节流窗口内；墙钟回拨按已过期。"""
    if not last or interval <= 0:
        return False
    stamp = time.time() if now is None else now
    return 0 <= stamp - last < interval


@contextmanager
def _sample_guard(store: Any, stop: Any = None):
    """进程内 RLock + 跨进程文件锁；拿不到锁时 yield 状态（调用方回 skipped）。

    审查 fix-regressions-1：CLI `usage --save` 跑在独立进程里，旧实现只有进程内
    RLock，与服务端后台/手动采样互不阻塞（同轮 ddns/speedup 都已加跨进程锁）。
    同线程重入（depth>0）直接放行；等跨进程锁最长 CROSS_PROCESS_LOCK_TIMEOUT 秒。
    审查 monitor-concurrency-11：照 ddns._ddns_lock 重写——等锁循环感知 stop
    （置位即放弃等待，yield "stopped"），锁路径不可用（路径是目录/父目录建不起来/
    锁文件始终建不出来）时立即 yield ("unavailable", 原因)，不再把 SingleInstance
    的 False 一律当成「另一个进程持锁」白等满 30 秒再误报 busy。

    yield: ("ok", "") / ("busy", "") / ("stopped", "") / ("unavailable", 原因)。
    """
    if not _SAMPLE_LOCK.acquire(blocking=False):
        yield ("busy", "")
        return
    try:
        depth = getattr(_SAMPLE_LOCK_STATE, "depth", 0)
        if depth:
            _SAMPLE_LOCK_STATE.depth = depth + 1
            try:
                yield ("ok", "")
            finally:
                _SAMPLE_LOCK_STATE.depth = depth
            return
        path = _sample_lock_path(store)
        if path is None:
            _SAMPLE_LOCK_STATE.depth = 1
            try:
                yield ("ok", "")
            finally:
                _SAMPLE_LOCK_STATE.depth = 0
            return
        from .lockfile import SingleInstance

        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            yield ("unavailable", f"用量采样锁路径不可用：{exc}")
            return
        if path.is_dir():
            yield ("unavailable", f"用量采样锁路径不可用：{path} 是一个目录")
            return
        lock = SingleInstance(path)
        deadline = time.monotonic() + max(0.0, float(CROSS_PROCESS_LOCK_TIMEOUT))
        missing = 0
        acquired = lock.acquire()
        while not acquired:
            if stop is not None and stop.is_set():
                yield ("stopped", "")
                return
            if path.exists():
                missing = 0
            else:
                # 真正的持锁者一定已经把锁文件建出来了；始终看不到文件说明
                # acquire 失败在 open 一步（目录不可写/ACL/只读盘），不是有人在用。
                missing += 1
                if missing >= 4:
                    yield ("unavailable", f"用量采样锁路径不可用：无法创建锁文件 {path}")
                    return
            if time.monotonic() >= deadline:
                yield ("busy", "")
                return
            time.sleep(0.05)
            acquired = lock.acquire()
        if stop is not None and stop.is_set():
            lock.release()
            yield ("stopped", "")
            return
        _SAMPLE_LOCK_STATE.depth = 1
        try:
            yield ("ok", "")
        finally:
            _SAMPLE_LOCK_STATE.depth = 0
            lock.release()
    finally:
        _SAMPLE_LOCK.release()


def human_bytes(value: Any) -> str:
    """字节数转可读字符串；解析失败返回空串。"""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return ""
    if number < 0:
        return ""
    unit = 0
    while number >= 1024 and unit < len(_UNITS) - 1:
        number /= 1024.0
        unit += 1
    if unit == 0:
        return f"{int(number)} {_UNITS[unit]}"
    return f"{number:.2f} {_UNITS[unit]}"


def human_duration(value: Any) -> str:
    """秒数转「3h 12m」/「12m 5s」/「9s」；解析失败返回空串。"""
    try:
        total = max(0, int(value))
    except (TypeError, ValueError):
        return ""
    hours, rest = divmod(total, 3600)
    minutes, seconds = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {seconds}s"
    return f"{seconds}s"


def supported(account: Account) -> bool:
    """SRUN 门户有通用用量接口；其余门户没有。"""
    mode = (account.login_mode or "").strip().lower()
    return mode == "srun" or srun.is_srun_portal(account.portal_url or "")


def _sqlite_safe(item: dict[str, Any]) -> dict[str, Any]:
    """把 SQLite 装不下的超大整数字段清成 None（审查 storage-config-2）。

    门户返回异常 JSON（或被劫持页）时 sum_bytes 等可能是 10**20 之类的整数，
    直接绑进 INTEGER 列会抛 OverflowError，把整批采样打断。越界按「未知」处理，
    落 NULL——与同函数其它缺失字段的语义一致，不伪造 0。
    """
    safe = dict(item)
    for key in _SAMPLE_INT_FIELDS:
        value = safe.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int) and not (-_SQLITE_INT_MAX - 1 <= value <= _SQLITE_INT_MAX):
            safe[key] = None
        elif isinstance(value, float) and not math.isfinite(value):
            safe[key] = None
        elif key == "devices" and value == _SQLITE_INT_MAX:
            # 审查 fix-regressions-4：srun._positive_int 把超出 SQLite INTEGER 上界的
            # online_device_total 夹到恰好合法的 2**63-1（而不是返回 None），上面的
            # 越界清洗对 devices 永远看不到它，库里会落下约 92 亿亿的假设备数。
            # 恰好等于上界的 devices 只可能是夹出来的哨兵值，按未知（NULL）处理；
            # srun 侧改为越界返回 None 后这一步自然不再触发。
            safe[key] = None
    return safe


def collect(account: Account, timeout: float = 6.0) -> dict[str, Any]:
    """查一个账号的会话用量；网络错误也转成结构化结果，不向上抛。"""
    base: dict[str, Any] = {
        "account_id": account.id,
        "account_name": account.name,
        "login_mode": (account.login_mode or "http").strip().lower(),
    }
    if not supported(account):
        return {
            **base,
            "ok": False,
            "supported": False,
            "message": f"登录方式 {base['login_mode']} 没有通用用量接口（目前支持 SRUN）",
        }
    try:
        config = portal.srun_config_for(account, timeout=timeout)
        info = srun.session_info(config)
    except (srun.SrunError, ValueError) as exc:
        return {**base, "ok": False, "supported": True, "error": str(exc)}
    out: dict[str, Any] = _sqlite_safe({**base, "ok": True, "supported": True, **info})
    if out.get("sum_bytes") is not None:
        out["used_human"] = human_bytes(out["sum_bytes"])
    if out.get("sum_seconds") is not None:
        out["online_human"] = human_duration(out["sum_seconds"])
    if not info.get("online"):
        out["message"] = "门户在线表中没有本机会话"
    return out


def collect_all(store: Store, account_id: int = 0, timeout: float = 6.0) -> dict[str, Any]:
    """查全部账号或指定账号；items 顺序与账号列表一致。"""
    if account_id:
        account = store.get_account(account_id)
        if account is None:
            return {"ok": False, "items": [], "error": f"账号 #{account_id} 不存在"}
        items = [collect(account, timeout=timeout)]
    else:
        items = [collect(account, timeout=timeout) for account in store.list_accounts()]
    return {"ok": any(item.get("ok") for item in items), "items": items}


def _int_setting(store: Store, key: str, default: int) -> int:
    # 0 是合法值（阈值/间隔都拿 0 表示关闭），不能走 `or default`：
    # 那会把「关掉采样」读成默认的 1800，用户怎么设都关不掉。
    raw = store.get_setting(key, default)
    if raw is None:
        return default
    # 审查 storage-config-9：bool 是 int 的子类，旧写法把 True 落进 else 分支
    # int(float(True))→1，存量脏值 true 会变成最小合法值而不是退回默认值。
    if isinstance(raw, bool):
        return default
    try:
        if isinstance(raw, int):
            value = raw
        else:
            value = int(float(raw))
    except (TypeError, ValueError, OverflowError):
        # 审查 storage-config-3：存量 Infinity/NaN 这类非有限值 int() 会抛
        # OverflowError/ValueError，与类型错误一样退回默认值。
        return default
    # 审查 storage-config-1：1e19 这类有限但超出 SQLite INTEGER 上界的存量值
    # 会让 prune_* 绑参抛 OverflowError，越界按脏值处理、退回默认值。
    return value if _SQLITE_INT_MIN <= value <= _SQLITE_INT_MAX else default


def _float_setting(store: Store, key: str, default: float) -> float:
    raw = store.get_setting(key, default)
    if raw is None:
        return default
    # 审查 storage-config-9：bool 脏值不能 float(True)=1.0 当阈值用。
    if isinstance(raw, bool):
        return default
    try:
        return float(raw)
    except (TypeError, ValueError, OverflowError):
        return default


def thresholds(store: Store) -> dict[str, float]:
    """告警阈值：余额原始值、已用字节。0 表示关闭。"""
    # 审查 storage-config-4 收尾：存量脏值（Infinity/NaN/超大数）也要能安全换算——
    # 非有限按 0（关闭）处理，超过 1e6 GB 夹到上限，避免 int(inf) 抛 OverflowError。
    raw_gb = _float_setting(store, "usage_alert_used_gb", 0.0)
    if not math.isfinite(raw_gb):
        raw_gb = 0.0
    used_gb = min(max(0.0, raw_gb), 1_000_000.0)
    return {
        "balance": max(0, _int_setting(store, "usage_alert_balance", 0)),
        "used_bytes": int(used_gb * 1024**3),
    }


def _previous_int(previous: dict[str, Any] | None, key: str) -> int | None:
    """上一条采样里某字段的整数值；字段缺失或为 NULL 时返回 None。

    审查 monitor-concurrency-5：``_finish_sample`` 传进来的基准由
    ``_previous_baseline`` 回扫最近一条该字段非 NULL 的样本拼出，所以正常
    落库路径不会再拿到 NULL；这里对显式传入的 NULL 字段仍按「无值」返回 None
    （evaluate_alerts 不拿它做越界比较）。
    """
    if not isinstance(previous, dict):
        return None
    value = previous.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


#: _previous_baseline 的占位：历史样本里该字段从未有过非 NULL 值（审查 monitor-concurrency-3）。
#: 与「显式给 NULL」（一直 NULL 的离线样本/直接调用）区分开：前者按该字段首次有值
#: 照样触发一次告警，后者维持 storage-config-3 的「不当成首次再触发」语义。
_NO_BASELINE = object()


def _previous_baseline(
    store: Store, account_id: int, limit: int = 2000
) -> dict[str, Any] | None:
    """取该账号的告警基准：每个字段各自回扫最近一条非 NULL 的值（审查 monitor-concurrency-5）。

    上一条采样若是离线样本，user_balance / sum_bytes 落的是 NULL：旧实现直接拿
    这一行当基准，evaluate_alerts 跳过跨阈值判断；而紧接着的下一轮前值已经是
    当前低值（不再满足跨越条件），「高 → 离线 → 低」这次跨越就永久丢失了。
    这里逐字段往更早的样本回扫，离线样本不打断基线；账号没有可用基线时返回 None
    （等同首次采样，照旧触发一次）。历史上某字段从未有过非 NULL 值时记
    ``_NO_BASELINE``（审查 monitor-concurrency-3）：调用方按「该字段首次出现值」
    照样触发一次，而不是把这个低值/高值当成「上一条就是它」静默吞掉。
    存储层的 latest_usage_sample 不在本组可改范围，等价语义落在这里。
    """
    try:
        rows = store.list_usage_samples(account_id=account_id, limit=limit)
    except Exception:  # noqa: BLE001 - 基准读不到按首次处理
        return None
    if not rows:
        return None
    baseline: dict[str, Any] = {}
    for key in ("user_balance", "sum_bytes"):
        for row in rows:
            value = row.get(key)
            if isinstance(value, bool) or not isinstance(value, int):
                continue
            baseline[key] = value
            break
        else:
            baseline[key] = _NO_BASELINE
    return baseline


def _is_first_sample(previous: dict[str, Any] | None, key: str) -> bool:
    """该字段是不是首次有值：没有上一条采样，或历史里从未有过该字段的有效值。"""
    if previous is None:
        return True
    if not isinstance(previous, dict):
        return False
    return previous.get(key) is _NO_BASELINE


def evaluate_alerts(
    store: Store, item: dict[str, Any], previous: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """阈值告警只在「跨过阈值」时触发一次：上次高于、这次不高于。

    没有上一条采样时视为首次，照样触发一次；否则第一次采样永远不告警，
    用户可能一直不知道余额见底。审查 monitor-concurrency-5：``_finish_sample``
    用 ``_previous_baseline`` 逐字段回扫最近一条非 NULL 的样本作 previous，
    离线样本（NULL）不再吞掉「高 → 离线 → 低」这次跨越；直接调用时 previous
    里显式给 NULL 的字段仍按无基准处理，不触发。审查 monitor-concurrency-3：
    ``_previous_baseline`` 对历史上从未有值的字段记 ``_NO_BASELINE``，这里按
    「该字段首次出现值」照样触发一次（previous 非 None 但缺该字段也一样）。
    """
    if not item.get("ok") or not item.get("online"):
        return []
    limits = thresholds(store)
    alerts: list[dict[str, Any]] = []
    balance = item.get("user_balance")
    if limits["balance"] > 0 and isinstance(balance, int):
        if balance <= limits["balance"]:
            prev = _previous_int(previous, "user_balance")
            if _is_first_sample(previous, "user_balance") or (
                prev is not None and prev > limits["balance"]
            ):
                alerts.append(
                    {
                        "kind": "balance",
                        "value": balance,
                        "threshold": limits["balance"],
                        "message": f"余额 {balance} 已低于阈值 {limits['balance']}",
                    }
                )
    used = item.get("sum_bytes")
    if limits["used_bytes"] > 0 and isinstance(used, int):
        if used >= limits["used_bytes"]:
            prev = _previous_int(previous, "sum_bytes")
            if _is_first_sample(previous, "sum_bytes") or (
                prev is not None and prev < limits["used_bytes"]
            ):
                alerts.append(
                    {
                        "kind": "used",
                        "value": used,
                        "threshold": limits["used_bytes"],
                        "message": f"已用 {human_bytes(used)} 超过阈值 {human_bytes(limits['used_bytes'])}",
                    }
                )
    return alerts


def _finish_sample(store: Store, items: list[dict[str, Any]]) -> dict[str, Any]:
    """已采集的结果 → 落库 + 跨阈值告警，sample 与 sample_enabled 共用。

    审查 P3-69：原 save_samples 与这里的落库循环重复且全仓库无调用方，已删除；
    落库只走这里（必须先取上一条采样再写，告警才能判断是否跨阈值）。
    审查 storage-config-2：每个账号的落库各自 try + 越界整数清洗，单账号坏数据
    不拖垮其它账号，失败原因汇总进 error。
    """
    result: dict[str, Any] = {
        "ok": any(item.get("ok") for item in items),
        "items": items,
    }
    safe_items = [
        _sqlite_safe(item) if isinstance(item, dict) else item for item in items
    ]
    previous: dict[int, dict[str, Any] | None] = {}
    saved = 0
    save_errors: list[str] = []
    for index, item in enumerate(safe_items):
        if not item.get("ok") or not item.get("supported"):
            continue
        aid = int(item.get("account_id") or 0)
        if not aid:
            continue
        try:
            # 审查 monitor-concurrency-5：基准逐字段回扫最近一条非 NULL 的样本，
            # 上一条是离线样本（NULL）时不再吞掉「高 → 离线 → 低」这次跨越。
            previous[aid] = _previous_baseline(store, aid)
            store.add_usage_sample(aid, item)
            saved += 1
        except Exception as exc:  # noqa: BLE001 - 单账号坏数据不能拖垮整批
            name = str(item.get("account_name") or f"#{aid}")
            detail = f"{type(exc).__name__}: {exc}"
            save_errors.append(f"{name}: {detail}")
            # 没落库的账号不参与跨阈值告警（没有基准可比）。
            previous.pop(aid, None)
            # 审查 storage-config-4：落库失败的账号在 result['items'] 里也要
            # ok=False/save_error=True（旧写法只改 safe_items 副本，调用方拿到的
            # result['items'] 仍是 ok=True），并带上可读的失败原因。
            safe_items[index] = {
                **item,
                "ok": False,
                "save_error": True,
                "error": f"用量样本落库失败：{detail}",
            }
    # 审查 storage-config-4：result['items'] 指向清洗+落库标记后的 safe_items，
    # HTTP 响应与 CLI 才能看到 save_error/ok=False。
    result["items"] = safe_items
    alerts: list[dict[str, Any]] = []
    for item in safe_items:
        if item.get("save_error"):
            continue
        aid = int(item.get("account_id") or 0)
        for alert in evaluate_alerts(store, item, previous.get(aid)):
            entry = {**alert, "account_id": aid, "account_name": item.get("account_name", "")}
            alerts.append(entry)
            try:
                store.add_event(
                    f"用量告警（{item.get('account_name', '')}）：{alert['message']}",
                    level="warning",
                    stage="usage",
                    account_id=aid,
                )
            except Exception:  # noqa: BLE001 - 写事件失败不影响采样
                pass
    result["alerts"] = alerts
    result["saved"] = saved
    # 审查 storage-config-4：result['ok'] 以落库后的状态为准——查询成功但落库
    # 失败的账号不能还报 ok=True（CLI 退出码据此判）。
    result["ok"] = any(item.get("ok") for item in safe_items)
    # 审查 storage-config-2：supported=False（登录方式 http 等没有通用用量接口）
    # 是「不支持」而不是「采样失败」，不能汇总成 error 让 maybe_sample 每 30 分钟
    # 写一条误报 warning。只有 supported 项全部失败且至少有一个 supported 项时才算失败。
    # 审查 storage-config-4：落库失败不算「查询失败」，只有查询阶段全失败时才写
    # 「N 个账号查询失败」，落库失败只走 save_errors 汇总。
    supported_items = [item for item in safe_items if item.get("supported", True)]
    query_failed = [
        item
        for item in supported_items
        if not item.get("ok") and not item.get("save_error")
    ]
    if supported_items and not any(item.get("ok") for item in supported_items):
        if query_failed:
            errors = [
                str(item.get("error") or item.get("message") or "").strip()
                for item in query_failed
            ]
            first = next((text for text in errors if text), "")
            result["error"] = first or f"{len(query_failed)} 个账号查询失败"
    if save_errors:
        text = "用量样本落库失败：" + "；".join(save_errors)
        result["errors"] = save_errors
        result["error"] = f"{result['error']}；{text}" if result.get("error") else text
    return result


def sample(
    store: Store, account_id: int = 0, timeout: float = 6.0, stop: Any = None
) -> dict[str, Any]:
    """查询 + 落库 + 阈值告警（跨阈值时写一条 warning 事件）。

    审查 monitor-concurrency-8：与后台定时采样共用 _SAMPLE_LOCK；并发触发时
    后到者直接返回 skipped=busy，不再重复采一次、重复写样本与告警。
    审查 fix-regressions-1：再叠一把基于 store.db_path 的跨进程文件锁，
    CLI `usage --save` 与服务端采样也互斥（等锁超时同样按 skipped=busy 返回）。
    审查 monitor-concurrency-11：等锁可被 stop 打断（skipped=stopped），锁路径
    不可用时快速返回 error（不再白等 30 秒）。
    """
    with _sample_guard(store, stop) as (status, detail):
        if status == "stopped":
            return {"ok": True, "skipped": "stopped", "items": []}
        if status == "busy":
            return {"ok": True, "skipped": "busy", "items": []}
        if status == "unavailable":
            return {"ok": False, "skipped": "unavailable", "items": [], "error": detail}
        result = collect_all(store, account_id=account_id, timeout=timeout)
        if not result.get("items"):
            return {"ok": bool(result.get("ok")), "items": [], "error": result.get("error", "")}
        return _finish_sample(store, result["items"])


def sample_enabled(
    store: Store, timeout: float = 6.0, stop: Any = None
) -> dict[str, Any]:
    """只采启用中的账号：监控线程不该为停用账号去敲门户。

    stop（threading.Event 或 None）置位后不再采后续账号、也不落库
    （审查 monitor-concurrency-3）。
    审查 monitor-concurrency-8：与手动 sample 共用 _SAMPLE_LOCK，并发时后到者
    返回 skipped=busy（不落库、不写节流键）。
    审查 fix-regressions-1：同样走跨进程文件锁，与 CLI 采样进程互斥。
    审查 monitor-concurrency-11：等跨进程锁时 stop 置位即放弃等待
    （skipped=stopped）；锁路径不可用快速返回 error。
    """
    with _sample_guard(store, stop) as (status, detail):
        if status == "stopped":
            return {"ok": True, "skipped": "stopped", "items": []}
        if status == "busy":
            return {"ok": True, "skipped": "busy", "items": []}
        if status == "unavailable":
            return {"ok": False, "skipped": "unavailable", "items": [], "error": detail}
        items: list[dict[str, Any]] = []
        for account in store.list_accounts(enabled_only=True):
            if stop is not None and stop.is_set():
                return {"ok": True, "skipped": "stopped", "items": []}
            items.append(collect(account, timeout=timeout))
        if stop is not None and stop.is_set():
            return {"ok": True, "skipped": "stopped", "items": []}
        return _finish_sample(store, items)


def sample_interval(store: Store) -> int:
    """自动采样间隔（秒）；0 表示关闭，正数不低于 60。"""
    value = _int_setting(store, "usage_sample_interval", DEFAULT_SAMPLE_INTERVAL)
    if value <= 0:
        return 0
    return max(MIN_SAMPLE_INTERVAL, value)


def maybe_sample(
    store: Store, timeout: float = 6.0, stop: Any = None
) -> dict[str, Any]:
    """监控每轮调用；按 usage_sample_interval 节流。

    采样被中止（stop 置位 / 并发 busy）时不写节流键，其余情况（含门户不通的
    失败尝试）在采样返回后记账：门户不通时如果只在成功后记账，每一轮检测都会
    再等一个 6 秒超时，检测循环被拖垮，采样也永远等不到「成功」。
    stop（threading.Event 或 None）置位后不再采样、不写节流键和事件
    （审查 monitor-concurrency-3）。
    审查 monitor-concurrency-7：节流判断原先在跨进程锁之外，两进程同时到期时
    后到者等锁成功后会再采一次、双写样本并覆写节流键。现在拿锁后再读一次
    节流键（锁内复查），未到期直接返回 skipped=throttled；节流键也在锁内写。
    """
    interval = sample_interval(store)
    if interval <= 0:
        return {"ok": True, "skipped": "disabled", "items": []}
    if stop is not None and stop.is_set():
        return {"ok": True, "skipped": "stopped", "items": []}
    # 锁外快路径：绝大多数轮次在这里就被节流挡住，不必进锁。
    now = time.time()
    # 审查 monitor-concurrency-9：墙钟被 NTP/手动回拨后 now - last 为负，旧写法
    # `< interval` 恒成立，采样会静默停摆到时钟追上。负差值视为已过期立即放行。
    if _throttled(_last_sample_at(store), interval, now):
        return {"ok": True, "skipped": "throttled", "items": []}
    with _sample_guard(store, stop) as (status, detail):
        if status == "stopped":
            return {"ok": True, "skipped": "stopped", "items": []}
        if status == "busy":
            return {"ok": True, "skipped": "busy", "items": []}
        if status == "unavailable":
            return {"ok": False, "skipped": "unavailable", "items": [], "error": detail}
        # 审查 monitor-concurrency-7：等待跨进程锁期间另一进程可能刚好采完并
        # 写了节流键——拿到锁后必须复查，未到期就不再采一次。
        now = time.time()
        if _throttled(_last_sample_at(store), interval, now):
            return {"ok": True, "skipped": "throttled", "items": []}
        # 同线程重入 _sample_guard 由 depth 放行；旧测试桩可能没收 stop 关键字。
        if stop is not None and _accepts_kwarg(sample_enabled, "stop"):
            result = sample_enabled(store, timeout=timeout, stop=stop)
        else:
            result = sample_enabled(store, timeout=timeout)
        # 审查 monitor-concurrency-2：节流键等采样真正执行后再写。采样被 stop 打断
        # （skipped=stopped）或另一个采样正在进行（skipped=busy）时若已记账，停止→启动
        # 后自动用量采样会被白挡整整一个周期（默认 30 分钟）。
        # 审查 monitor-concurrency-7：写入移到锁内，等锁的另一个进程不会在
        # 「采样完 → 写节流键」的窗口里抢先再采一次。
        if result.get("skipped") not in ("stopped", "busy", "throttled"):
            try:
                store.set_setting(SAMPLE_LAST_KEY, now)
            except Exception:  # noqa: BLE001 - 写节流时间失败也要继续这一次采样
                pass
        if result.get("error"):
            try:
                store.add_event(
                    f"定时用量采样失败：{result['error']}",
                    level="warning",
                    stage="usage",
                )
            except Exception:  # noqa: BLE001 - 写事件失败不影响检测
                pass
        return result


def _today_start(now: float | None = None) -> str:
    """本地时区当天 00:00:00，格式与 usage_samples.ts 一致。"""
    stamp = time.time() if now is None else float(now)
    return time.strftime("%Y-%m-%d 00:00:00", time.localtime(stamp))


def daily_usage(
    store: Store, account_id: int = 0, now: float | None = None
) -> dict[str, Any]:
    """今天的增量：相邻采样的正差值累加。

    门户的 sum_bytes / sum_seconds 是当前会话累计值，重连后会归零。
    「最新 - 最早」在重连当天会算成负数或一个大跳变；按相邻两条只累加
    正差，重连只丢掉那一次差值，不污染全天数字。
    """
    since = _today_start(now)
    accounts = store.list_accounts()
    names = {int(account.id): account.name for account in accounts}
    # 审查 storage-config-4：storage.usage_samples_since 默认全局只取最近 20000 条，
    # 14 个账号按 60 秒采样一天就有 20160 条，最早被采账号的样本会被静默截掉。
    # 改为按账号逐个查询，每个账号各自留足 DAILY_SAMPLE_LIMIT 条配额。
    if account_id:
        account_ids = [int(account_id)]
    else:
        account_ids = sorted(names)
    rows: list[dict[str, Any]] = []
    for aid in account_ids:
        rows.extend(
            store.usage_samples_since(
                since=since, account_id=aid, limit=DAILY_SAMPLE_LIMIT
            )
        )
    # 审查 storage-config-9：max_usage_samples 可设到 50，裁剪后今日增量只剩
    # 保留窗口内的部分。响应里明确标出保留窗口与是否截断（对齐 /api/quality 的
    # truncated 口径），不再静默给出偏低数字。
    keep = max(1, _int_setting(store, "max_usage_samples", 2000))
    per: dict[int, dict[str, Any]] = {}
    for row in rows:
        aid = int(row.get("account_id") or 0)
        item = per.setdefault(
            aid,
            {
                "account_id": aid,
                "samples": 0,
                "used_bytes": 0,
                "seconds": 0,
                "first_ts": row.get("ts"),
                "last": None,
            },
        )
        prev = item["last"]
        cur_bytes = row.get("sum_bytes")
        cur_seconds = row.get("sum_seconds")
        if prev is not None:
            prev_bytes = prev.get("sum_bytes")
            prev_seconds = prev.get("sum_seconds")
            if (
                isinstance(prev_bytes, int)
                and isinstance(cur_bytes, int)
                and cur_bytes >= prev_bytes
            ):
                item["used_bytes"] += cur_bytes - prev_bytes
            if (
                isinstance(prev_seconds, int)
                and isinstance(cur_seconds, int)
                and cur_seconds >= prev_seconds
            ):
                item["seconds"] += cur_seconds - prev_seconds
        item["last"] = row
        item["samples"] += 1
    items: list[dict[str, Any]] = []
    for aid in sorted(per):
        item = per[aid]
        last = item["last"] or {}
        # 返回的样本条数撞到保留上限（或单账号查询配额）说明更早的样本可能已被
        # 裁掉，今日增量只覆盖 window_start 之后的时间窗。
        truncated = item["samples"] >= keep or item["samples"] >= DAILY_SAMPLE_LIMIT
        items.append(
            {
                "account_id": aid,
                "account_name": names.get(aid, ""),
                "samples": item["samples"],
                "used_bytes": item["used_bytes"],
                "used_human": human_bytes(item["used_bytes"]),
                "seconds": item["seconds"],
                "duration_human": human_duration(item["seconds"]),
                "balance": last.get("user_balance"),
                "online": bool(last.get("online")),
                "first_ts": item["first_ts"],
                "last_ts": last.get("ts"),
                "window_start": item["first_ts"],
                "truncated": truncated,
                "retention_samples": keep,
            }
        )
    out: dict[str, Any] = {
        "ok": True,
        "since": since,
        "retention_samples": keep,
        "truncated": any(item["truncated"] for item in items),
        "items": items,
    }
    if out["truncated"]:
        out["note"] = (
            f"每账号只保留最近 {keep} 条用量样本，今日增量只覆盖 window_start 之后；"
            "调大 max_usage_samples 可保留更早基线"
        )
    return out


def history(store: Store, account_id: int = 0, limit: int = 50) -> dict[str, Any]:
    """最近的用量采样，补上账号名与可读单位。"""
    names = {int(account.id): account.name for account in store.list_accounts()}
    rows = store.list_usage_samples(account_id=account_id, limit=limit)
    for row in rows:
        row["account_name"] = names.get(int(row.get("account_id") or 0), "")
        row["used_human"] = (
            human_bytes(row["sum_bytes"]) if row.get("sum_bytes") is not None else ""
        )
        row["online_human"] = (
            human_duration(row["sum_seconds"]) if row.get("sum_seconds") is not None else ""
        )
    return {"ok": True, "items": rows}
