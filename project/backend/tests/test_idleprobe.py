"""空闲超时阶梯探测：纯函数 ladder + CLI 接线。"""

from __future__ import annotations

import json

import pytest

from campusnet import cli, idleprobe
from campusnet.probe import ProbeResult
from campusnet.storage import Account


def test_next_wait_linear_and_geometric() -> None:
    assert idleprobe.next_wait(1800, step=900, factor=1.0) == 2700
    assert idleprobe.next_wait(1800, step=0, factor=2.0) == 3600
    # 审查 cli-api-20：零步长 + 不变乘数无法再增长，按 docstring「视为到达上限」
    # 原样返回当前值（旧实现回退成 +1 秒，默认区间会拖成 9001 轮 / 约 656 天）。
    assert idleprobe.next_wait(1800, step=0, factor=1.0) == 1800
    assert idleprobe.next_wait(1800, step=-900, factor=1.0) == 1800


def test_ladder_zero_step_stops_at_cap_instead_of_slow_loop() -> None:
    """审查 cli-api-20：step<=0 且 factor<=1 时 ladder 判定到达上限、不会每轮 +1 秒。"""
    waits: list[float] = []
    result = idleprobe.ladder(
        lambda: True,
        start=1800,
        step=0,
        factor=1.0,
        max_wait=10800,
        sleep=waits.append,
    )
    assert waits == [1800]
    assert result["capped"] is True and result["timeout_false"] is True
    assert "无法继续增长" in idleprobe.format_range(result)


def test_cli_idle_probe_rejects_non_positive_step_and_factor(
    store, account, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    """审查 cli-api-20：--step<=0 / --factor<=0 / NaN 在 CLI 入口就退 2。"""
    _add_account(store)
    for argv in (
        ["idle-probe", "--step", "0"],
        ["idle-probe", "--step", "-900"],
        ["idle-probe", "--factor", "0"],
        ["idle-probe", "--factor", "-1"],
        ["idle-probe", "--factor", "nan"],
    ):
        assert cli.main(argv) == 2, argv
        assert "--step" in capsys.readouterr().err


def test_ladder_first_round_offline() -> None:
    waits: list[float] = []

    def probe() -> bool:
        return False

    result = idleprobe.ladder(
        probe, start=600, step=300, max_wait=3000, sleep=waits.append
    )
    assert result["timeout_between"] == (0, 600)
    assert result["timeout_false"] is False
    assert waits == [600]
    assert "0~600" in idleprobe.format_range(result)


def test_ladder_stops_at_first_offline() -> None:
    waits: list[float] = []
    answers = iter([True, True, False])
    steps: list[tuple[int, int, bool]] = []

    result = idleprobe.ladder(
        lambda: next(answers),
        start=600,
        step=600,
        max_wait=3600,
        sleep=waits.append,
        on_step=lambda i, w, ok: steps.append((i, w, ok)),
    )
    assert waits == [600, 1200, 1800]
    assert result["timeout_between"] == (1200, 1800)
    assert steps == [(1, 600, True), (2, 1200, True), (3, 1800, False)]
    assert "1200~1800" in idleprobe.format_range(result)


def test_ladder_never_drops_reports_timeout_false() -> None:
    result = idleprobe.ladder(
        lambda: True, start=600, step=600, max_wait=1800, sleep=lambda _s: None
    )
    assert result["timeout_false"] is True
    assert [r["wait"] for r in result["rounds"]] == [600, 1200, 1800]
    assert "仍未掉线" in idleprobe.format_range(result)


def test_ladder_probe_exception_counts_as_offline() -> None:
    def boom() -> bool:
        raise RuntimeError("probe failed")

    result = idleprobe.ladder(boom, start=300, step=300, max_wait=900, sleep=lambda _s: None)
    assert result["timeout_between"] == (0, 300)


def test_format_range_handles_empty() -> None:
    assert "未得到" in idleprobe.format_range({})


# ---------- CLI ----------


def _add_account(store, **kwargs) -> int:  # noqa: ANN001
    base = dict(name="空闲探测", portal_url="http://10.0.0.1/eportal/", username="u", password="p")
    base.update(kwargs)
    return store.add_account(Account(**base))


def test_cli_idle_probe_prints_steps(
    store, account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    _add_account(store)
    seen: dict = {}

    def fake_ladder(probe_once, *, start, step, factor, max_wait, on_step=None):  # noqa: ANN001
        seen.update(start=start, step=step, max_wait=max_wait)
        on_step(1, start, True)
        on_step(2, start + step, False)
        return {"timeout_between": (start, start + step), "timeout_false": False, "rounds": []}

    monkeypatch.setattr(idleprobe, "ladder", fake_ladder)
    assert cli.main(["idle-probe", "--account", "1", "--start", "600", "--step", "300"]) == 0
    out = capsys.readouterr().out
    assert "空闲 600 秒后探活：在线" in out
    assert "空闲 900 秒后探活：已掉线" in out
    assert "600~900" in out
    assert seen == {"start": 600, "step": 300, "max_wait": 10800}


def test_cli_idle_probe_json(store, account, monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    _add_account(store)
    monkeypatch.setattr(
        idleprobe,
        "ladder",
        lambda *a, **k: {"timeout_between": (1800, 2700), "timeout_false": False, "rounds": []},
    )
    assert cli.main(["idle-probe", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["timeout_between"] == [1800, 2700]
    assert data["account"] == "空闲探测"


def test_cli_idle_probe_requires_single_account(
    store, capsys: pytest.CaptureFixture
) -> None:
    assert cli.main(["idle-probe"]) == 2
    assert "还没有账号" in capsys.readouterr().err
    _add_account(store)
    _add_account(store, name="第二个")
    assert cli.main(["idle-probe"]) == 2
    assert "多个账号" in capsys.readouterr().err
    assert cli.main(["idle-probe", "--account", "999"]) == 2
    assert "不存在" in capsys.readouterr().err


def test_cli_idle_probe_probe_once_uses_account_probe_url(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:
    acc_id = _add_account(store, probe_url="http://probe.example/check")
    seen: list[str] = []

    def fake_probe(url, timeout=5.0, insecure=False):  # noqa: ANN001, ARG001
        seen.append(url)
        return ProbeResult(True, "online", "ok", url)

    monkeypatch.setattr("campusnet.probe.probe_configured", fake_probe)

    def fake_ladder(probe_once, **kwargs):  # noqa: ANN001
        assert probe_once() is True
        return {"timeout_between": None, "timeout_false": True, "rounds": []}

    monkeypatch.setattr(idleprobe, "ladder", fake_ladder)
    assert cli.main(["idle-probe", "--account", str(acc_id)]) == 0
    assert seen == ["http://probe.example/check"]


def test_ladder_start_beyond_max_returns_no_probe() -> None:
    called: list[int] = []

    def sleep(_seconds: float) -> None:
        called.append(1)

    result = idleprobe.ladder(
        lambda: called.append(2) or True, start=600, max_wait=300, sleep=sleep
    )
    assert result["no_probe"] is True and result["rounds"] == []
    assert result["timeout_false"] is False and called == []
    assert "未执行" in idleprobe.format_range(result)


def test_cli_idle_probe_validates_wait_range(
    store, account, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    _add_account(store)
    assert cli.main(["idle-probe", "--start", "600", "--max-wait", "300"]) == 2
    assert "max-wait" in capsys.readouterr().err
    assert cli.main(["idle-probe", "--start", "0"]) == 2
    assert "max-wait" in capsys.readouterr().err


def test_cli_idle_probe_wraps_bound_interface(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    from campusnet import bind as bind_mod

    acc_id = _add_account(store, interface="以太网 2")
    monkeypatch.setattr(bind_mod, "resolve", lambda interface, platform=None: ("10.1.2.3", "ok"))
    seen: list[str] = []
    monkeypatch.setattr(
        "campusnet.probe.probe_configured",
        lambda url, **k: (seen.append(bind_mod.current()), ProbeResult(True, "online", "ok", url))[1],
    )

    def fake_ladder(probe_once, **kwargs):  # noqa: ANN001
        probe_once()
        return {"timeout_between": None, "timeout_false": True, "rounds": []}

    monkeypatch.setattr(idleprobe, "ladder", fake_ladder)
    assert cli.main(["idle-probe", "--account", str(acc_id)]) == 0
    assert seen == ["10.1.2.3"]
    assert bind_mod.current() == ""


def test_cli_idle_probe_bind_failure(
    store, account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import bind as bind_mod

    acc_id = _add_account(store, interface="坏网卡")

    def boom(interface, platform=None):  # noqa: ANN001
        raise bind_mod.BindError(f"找不到网卡 {interface}")

    monkeypatch.setattr(bind_mod, "resolve", boom)
    assert cli.main(["idle-probe", "--account", str(acc_id)]) == 2
    assert "网卡绑定失败" in capsys.readouterr().err
