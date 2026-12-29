"""空闲超时阶梯探测：测出校园网会话在无流量下能撑多久。

探活与登录都会刷新门户会话，所以每轮只做「等 N 秒 → 探活」：
N 从 start 开始，每轮按 ``N = N * factor + step`` 增长，直到探活失败或超过 max_wait。
第一次失败时，真实空闲超时落在「上一轮仍在线」和「这一轮已掉线」之间。
拿到范围后把 ``session_keepalive_interval`` 设成超时的 1/3 左右即可。

只读探活，不发登录请求；探测结束后用 ``campusnet check --account ID`` 重新登录。
"""

from __future__ import annotations

import time
from typing import Any, Callable

DEFAULT_START = 1800
DEFAULT_STEP = 900
DEFAULT_MAX = 10800


def next_wait(current: int, *, step: int, factor: float) -> int:
    """下一轮等待秒数：严格大于当前值，否则返回当前值表示到达上限。"""
    candidate = int(round(current * max(1.0, factor))) + max(0, step)
    if candidate <= current:
        # 审查 cli-api-20：step<=0 且 factor<=1 时无法再增长。旧实现回退成
        # current + 1（与 docstring「否则视为到达上限」不符），默认区间会被拖成
        # 9001 轮、累计等待约 656 天；现在原样返回 current，由 ladder 判定到达上限。
        return current
    return candidate


def ladder(
    probe_once: Callable[[], bool],
    *,
    start: int = DEFAULT_START,
    step: int = DEFAULT_STEP,
    factor: float = 1.0,
    max_wait: int = DEFAULT_MAX,
    sleep: Callable[[float], None] | None = None,
    on_step: Callable[[int, int, bool], None] | None = None,
) -> dict[str, Any]:
    """执行阶梯探测。

    probe_once() 返回 True 表示仍在放行（会话还在）。
    返回 dict：``timeout_between=(上次在线, 本次掉线)`` 或 ``timeout_false``
    （到 max_wait 仍在线）；``rounds`` 是每轮的 {wait, online} 列表。
    """
    sleeper = sleep or time.sleep
    wait = max(1, int(start))
    rounds: list[dict[str, Any]] = []
    last_ok = 0
    if int(max_wait) < wait:
        # 起始等待就超过上限：一次探测都不跑，不能谎报「达到最大等待仍未掉线」。
        return {"timeout_between": None, "timeout_false": False, "rounds": [], "no_probe": True}
    while wait <= max_wait:
        sleeper(wait)
        try:
            online = bool(probe_once())
        except Exception:  # noqa: BLE001 - 探测异常按掉线算，继续上报范围
            online = False
        rounds.append({"wait": wait, "online": online})
        if on_step is not None:
            on_step(len(rounds), wait, online)
        if not online:
            return {
                "timeout_between": (last_ok, wait),
                "timeout_false": False,
                "rounds": rounds,
            }
        last_ok = wait
        nxt = next_wait(wait, step=step, factor=factor)
        if nxt <= wait:
            # step<=0 且 factor<=1：阶梯无法继续增长，按到达上限处理，绝不无限循环。
            return {
                "timeout_between": None,
                "timeout_false": True,
                "capped": True,
                "rounds": rounds,
            }
        wait = nxt
    return {"timeout_between": None, "timeout_false": True, "rounds": rounds}


def format_range(result: dict[str, Any]) -> str:
    """把 ladder 结果折成一句人话。"""
    if result.get("no_probe"):
        return "未执行任何探测（起始等待超过上限）"
    if result.get("capped"):
        return "阶梯无法继续增长（step / factor 过小），已停止探测"
    if result.get("timeout_false"):
        return "达到最大等待仍未掉线：空闲超时更长或不存在"
    pair = result.get("timeout_between")
    if not pair:
        return "未得到有效结果"
    low, high = pair
    return f"空闲超时在 {low}~{high} 秒之间（约 {low // 60}~{high // 60} 分钟）"
