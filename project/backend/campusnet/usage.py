"""会话用量：已用流量、在线时长与余额。

只读门户的免凭据接口（SRUN `rad_user_info`），不触发登录、不改系统设置。
登录与监控已经在轮询同一个接口，这里把被丢弃的用量字段取出来给用户看。

其他门户（Dr.COM / 锐捷 / 通用 HTTP / PPPoE / 802.1X）没有统一的用量
字段，明确返回 supported=False，不猜、不伪造 0。
"""

from __future__ import annotations

from typing import Any

from . import portal, srun
from .storage import Account, Store

_UNITS = ("B", "KB", "MB", "GB", "TB", "PB")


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
    out: dict[str, Any] = {**base, "ok": True, "supported": True, **info}
    if info.get("sum_bytes") is not None:
        out["used_human"] = human_bytes(info["sum_bytes"])
    if info.get("sum_seconds") is not None:
        out["online_human"] = human_duration(info["sum_seconds"])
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
    try:
        return int(float(store.get_setting(key, default) or default))
    except (TypeError, ValueError):
        return default


def _float_setting(store: Store, key: str, default: float) -> float:
    try:
        return float(store.get_setting(key, default) or default)
    except (TypeError, ValueError):
        return default


def thresholds(store: Store) -> dict[str, float]:
    """告警阈值：余额原始值、已用字节。0 表示关闭。"""
    used_gb = max(0.0, _float_setting(store, "usage_alert_used_gb", 0.0))
    return {
        "balance": max(0, _int_setting(store, "usage_alert_balance", 0)),
        "used_bytes": int(used_gb * 1024**3),
    }


def evaluate_alerts(
    store: Store, item: dict[str, Any], previous: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """阈值告警只在「跨过阈值」时触发一次：上次高于、这次不高于。

    没有上一条采样时视为首次，照样触发一次；否则第一次采样永远不告警，
    用户可能一直不知道余额见底。
    """
    if not item.get("ok") or not item.get("online"):
        return []
    limits = thresholds(store)
    alerts: list[dict[str, Any]] = []
    balance = item.get("user_balance")
    if limits["balance"] > 0 and isinstance(balance, int):
        prev = previous.get("user_balance") if previous else None
        if balance <= limits["balance"] and (prev is None or prev > limits["balance"]):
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
        prev = previous.get("sum_bytes") if previous else None
        if used >= limits["used_bytes"] and (prev is None or prev < limits["used_bytes"]):
            alerts.append(
                {
                    "kind": "used",
                    "value": used,
                    "threshold": limits["used_bytes"],
                    "message": f"已用 {human_bytes(used)} 超过阈值 {human_bytes(limits['used_bytes'])}",
                }
            )
    return alerts


def save_samples(store: Store, items: list[dict[str, Any]]) -> int:
    """把成功的查询结果写入采样表；不支持/失败的账号不落库。"""
    saved = 0
    for item in items:
        if not item.get("ok") or not item.get("supported"):
            continue
        account_id = int(item.get("account_id") or 0)
        if not account_id:
            continue
        store.add_usage_sample(account_id, item)
        saved += 1
    return saved


def sample(store: Store, account_id: int = 0, timeout: float = 6.0) -> dict[str, Any]:
    """查询 + 落库 + 阈值告警（跨阈值时写一条 warning 事件）。"""
    result = collect_all(store, account_id=account_id, timeout=timeout)
    previous: dict[int, dict[str, Any] | None] = {}
    saved = 0
    for item in result["items"]:
        if not item.get("ok") or not item.get("supported"):
            continue
        aid = int(item.get("account_id") or 0)
        if not aid:
            continue
        previous[aid] = store.latest_usage_sample(aid)
        store.add_usage_sample(aid, item)
        saved += 1
    alerts: list[dict[str, Any]] = []
    for item in result["items"]:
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
    return result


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
