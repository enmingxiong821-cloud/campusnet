"""暂停时段：在指定时间窗内跳过自动登录（探活照常）。

设置项 `quiet_hours` 形如 `23:30-07:00`（可跨午夜）。窗口内账号掉线时监控不做
登录重试，避免深夜反复敲门户 / 触发锁号；窗口一过下一轮自动恢复。手动
`--force-login` 与手动登录接口是显式动作，不受此限制。
"""

from __future__ import annotations

import re
from datetime import datetime

_SPEC_RE = re.compile(r"^\s*(\d{1,2}):(\d{2})\s*[-~—–]\s*(\d{1,2}):(\d{2})\s*$")


def parse(spec: str) -> tuple[int, int] | None:
    """解析 `HH:MM-HH:MM`，返回 (开始分钟数, 结束分钟数)。

    空串返回 None（关闭）；格式或取值非法抛 ValueError。开始与结束相同视为非法，
    否则会变成「全天暂停」或者「永不暂停」两种都说不清的含义。
    """
    if not (spec or "").strip():
        return None
    match = _SPEC_RE.match(spec)
    if not match:
        raise ValueError("暂停时段格式应为 HH:MM-HH:MM，例如 23:30-07:00")
    start_h, start_m, end_h, end_m = (int(part) for part in match.groups())
    if start_h > 23 or end_h > 23 or start_m > 59 or end_m > 59:
        raise ValueError("暂停时段的小时/分钟超出范围")
    start = start_h * 60 + start_m
    end = end_h * 60 + end_m
    if start == end:
        raise ValueError("暂停时段的开始与结束不能相同")
    return start, end


def in_window(spec: str, now: datetime | None = None) -> bool:
    """当前是否落在暂停时段内；空串或非法值一律视为不在时段内。"""
    try:
        window = parse(spec)
    except ValueError:
        return False
    if window is None:
        return False
    moment = now or datetime.now()
    current = moment.hour * 60 + moment.minute
    start, end = window
    if start < end:
        return start <= current < end
    return current >= start or current < end


def remaining_seconds(spec: str, now: datetime | None = None) -> int:
    """距离暂停时段结束还有多少秒；不在时段内返回 0。"""
    try:
        window = parse(spec)
    except ValueError:
        return 0
    if window is None:
        return 0
    moment = now or datetime.now()
    current = moment.hour * 3600 + moment.minute * 60 + moment.second
    start, end = window
    start_sec, end_sec = start * 60, end * 60
    inside = (
        start_sec <= current < end_sec
        if start_sec < end_sec
        else current >= start_sec or current < end_sec
    )
    if not inside:
        return 0
    delta = end_sec - current
    if delta <= 0:
        delta += 86400
    return delta
