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
