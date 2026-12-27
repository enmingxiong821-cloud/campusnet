"""Windows 接口变化监听 netwatch：注入假 iphlpapi 验证注册/回调/注销。"""

from __future__ import annotations

import time

import pytest

from campusnet import monitor as monitor_mod
from campusnet import netwatch
from campusnet.monitor import Monitor


class _FakeApi:
    def __init__(self, rc: int = 0) -> None:
        self.rc = rc
        self.calls: list[tuple] = []
        self.cancelled: list = []
        self.NotifyIpInterfaceChange = self._notify
        self.CancelMibChangeNotify2 = self._cancel

    def _notify(self, family, callback, context, initial, handle_ref):  # noqa: ANN001
        self.calls.append((family, callback, context, initial))
        if self.rc == 0:
            handle_ref._obj.value = 4321
        return self.rc

    def _cancel(self, handle):  # noqa: ANN001
        self.cancelled.append(getattr(handle, "value", handle))
        return 0


def test_start_skips_non_windows() -> None:
    assert netwatch.start(lambda: None, platform="linux") is None
    assert netwatch.start(lambda: None, platform="darwin") is None


def test_start_registers_callback_and_close_cancels() -> None:
    api = _FakeApi()
    hits: list[int] = []
    watch = netwatch.start(lambda: hits.append(1), platform="win32", iphlpapi=api)
    assert watch is not None and watch.closed is False
    family, callback, context, initial = api.calls[0]
    assert family == netwatch.AF_INET and context is None and initial == 0
    callback(None, None, 1, 0)
    assert hits == [1]
    watch.close()
    watch.close()  # 幂等
    assert watch.closed is True and api.cancelled == [4321]


def test_callback_exception_is_swallowed() -> None:
    api = _FakeApi()

    def boom() -> None:
        raise RuntimeError("cb")

    watch = netwatch.start(boom, platform="win32", iphlpapi=api)
    assert watch is not None
    api.calls[0][1](None, None, 1, 0)  # 不抛
    watch.close()


def test_start_failure_returns_none() -> None:
    assert netwatch.start(lambda: None, platform="win32", iphlpapi=_FakeApi(rc=87)) is None
    assert netwatch.start(lambda: None, platform="win32", iphlpapi=object()) is None


def test_start_with_default_api_is_safe() -> None:
    watch = netwatch.start(lambda: None)
    if watch is not None:
        watch.close()


# ---------- Monitor 叫醒接线 ----------


def test_monitor_stop_wakes_from_long_wait(store, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    mon = Monitor(store, interval=3600)
    monkeypatch.setattr(mon, "check_all", lambda: [])
    monkeypatch.setattr(mon, "_next_delay", lambda *a: 3600.0)
    monkeypatch.setattr(monitor_mod.stealth, "jitter_delay", lambda d: d)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    assert mon.start() is True
    time.sleep(0.15)
    started = time.monotonic()
    assert mon.stop(timeout=2.0) is True
    assert time.monotonic() - started < 1.5


def test_monitor_wake_event_triggers_extra_round(store, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    rounds: list[int] = []
    mon = Monitor(store, interval=3600)
    monkeypatch.setattr(mon, "check_all", lambda: rounds.append(1) or [])
    monkeypatch.setattr(mon, "_next_delay", lambda *a: 3600.0)
    monkeypatch.setattr(monitor_mod.stealth, "jitter_delay", lambda d: d)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    assert mon.start() is True
    deadline = time.monotonic() + 2.0
    while not rounds and time.monotonic() < deadline:
        time.sleep(0.01)
    assert rounds == [1]
    mon._wake.set()  # 模拟接口 up/down 回调
    deadline = time.monotonic() + 2.0
    while len(rounds) < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert len(rounds) >= 2
    assert mon.stop(timeout=2.0) is True


def test_monitor_loop_starts_and_closes_watcher(store, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    import campusnet.netwatch as nw

    calls = {"start": 0, "close": 0}

    class _Watcher:
        def close(self) -> None:
            calls["close"] += 1

    def fake_start(on_change, **kwargs):  # noqa: ANN001, ARG001
        calls["start"] += 1
        assert callable(on_change)
        return _Watcher()

    monkeypatch.setattr(nw, "start", fake_start)
    mon = Monitor(store, interval=3600)
    monkeypatch.setattr(mon, "check_all", lambda: [])
    monkeypatch.setattr(mon, "_next_delay", lambda *a: 3600.0)
    monkeypatch.setattr(monitor_mod.stealth, "jitter_delay", lambda d: d)
    monkeypatch.setattr(mon, "_maybe_sample_quality", lambda: None)
    monkeypatch.setattr(mon, "_dispatch_wake_plans", lambda: None)
    assert mon.start() is True
    time.sleep(0.15)
    assert mon.stop(timeout=2.0) is True
    assert calls == {"start": 1, "close": 1}
