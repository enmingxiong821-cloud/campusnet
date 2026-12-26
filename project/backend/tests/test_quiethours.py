"""暂停时段：HH:MM-HH:MM 解析、跨午夜判断与剩余时间。"""

from __future__ import annotations

from datetime import datetime

import pytest

from campusnet import quiethours


def test_parse_empty_is_disabled() -> None:
    assert quiethours.parse("") is None
    assert quiethours.parse("   ") is None


def test_parse_valid_formats() -> None:
    assert quiethours.parse("23:30-07:00") == (23 * 60 + 30, 7 * 60)
    assert quiethours.parse(" 8:05 - 9:00 ") == (8 * 60 + 5, 9 * 60)
    assert quiethours.parse("00:00–23:59") == (0, 23 * 60 + 59)


@pytest.mark.parametrize(
    "spec",
    ["25:00-07:00", "23:60-07:00", "23:30-24:00", "12:00-12:00", "2330-0700", "abc", "23:30"],
)
def test_parse_invalid_raises(spec: str) -> None:
    with pytest.raises(ValueError):
        quiethours.parse(spec)


def test_in_window_daytime() -> None:
    spec = "09:00-12:00"
    assert quiethours.in_window(spec, datetime(2026, 12, 27, 9, 0)) is True
    assert quiethours.in_window(spec, datetime(2026, 12, 27, 11, 59)) is True
    assert quiethours.in_window(spec, datetime(2026, 12, 27, 12, 0)) is False
    assert quiethours.in_window(spec, datetime(2026, 12, 27, 8, 59)) is False


def test_in_window_cross_midnight() -> None:
    spec = "23:30-07:00"
    assert quiethours.in_window(spec, datetime(2026, 12, 27, 23, 29)) is False
    assert quiethours.in_window(spec, datetime(2026, 12, 27, 23, 30)) is True
    assert quiethours.in_window(spec, datetime(2026, 12, 28, 0, 30)) is True
    assert quiethours.in_window(spec, datetime(2026, 12, 28, 6, 59)) is True
    assert quiethours.in_window(spec, datetime(2026, 12, 28, 7, 0)) is False


def test_in_window_invalid_or_empty_is_false() -> None:
    assert quiethours.in_window("", datetime(2026, 12, 27, 12, 0)) is False
    assert quiethours.in_window("garbage", datetime(2026, 12, 27, 12, 0)) is False


def test_remaining_seconds_daytime() -> None:
    spec = "09:00-12:00"
    assert quiethours.remaining_seconds(spec, datetime(2026, 12, 27, 11, 30, 0)) == 1800
    assert quiethours.remaining_seconds(spec, datetime(2026, 12, 27, 8, 0, 0)) == 0
    assert quiethours.remaining_seconds(spec, datetime(2026, 12, 27, 12, 0, 0)) == 0


def test_remaining_seconds_cross_midnight() -> None:
    spec = "23:30-07:00"
    assert quiethours.remaining_seconds(spec, datetime(2026, 12, 27, 23, 30, 0)) == 7 * 3600 + 1800
    assert quiethours.remaining_seconds(spec, datetime(2026, 12, 28, 6, 0, 0)) == 3600
    assert quiethours.remaining_seconds(spec, datetime(2026, 12, 28, 12, 0, 0)) == 0
    assert quiethours.remaining_seconds("bad", datetime(2026, 12, 28, 12, 0, 0)) == 0
