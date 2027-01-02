"""review10 G3_cli 回归测试。

覆盖 cli-api-2（console --host IPv6 字面量在 URL 里加方括号）/ cli-api-3
（wifi --min-signal、usage/speedtest/events --limit 越界不再静默夹取，按参数错退 2）/
cli-api-4（usage --timeout、speedtest --url 等参数错发生在 Store() 之前，不产生
建库副作用）/ tests-quality-3（usage --summary 带 note 时文本打印「提示：…」，
空列表分支的死代码已删）。全部用临时目录与桩，不依赖真实网络、固定端口或
Windows 文件锁。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from campusnet import cli
from campusnet import usage as usage_mod
from campusnet import wifi as wifi_mod
from campusnet.storage import Store

# ───────────────────────── cli-api-2：console IPv6 字面量加方括号 ─────────────────────────


def _capture_opened(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    import webbrowser

    opened: list[str] = []
    monkeypatch.setattr(
        webbrowser, "open", lambda url, *a, **k: opened.append(url) or True
    )
    return opened


def test_console_ipv6_host_is_bracketed_in_url(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    opened = _capture_opened(monkeypatch)
    rc = cli.main(["console", "--host", "::1", "--port", "2268"])
    out = capsys.readouterr().out
    assert rc == 0
    assert opened == ["http://[::1]:2268"]
    assert "http://[::1]:2268" in out


def test_console_ipv4_host_unchanged(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    opened = _capture_opened(monkeypatch)
    rc = cli.main(["console", "--host", "127.0.0.1", "--port", "8787"])
    capsys.readouterr()
    assert rc == 0
    assert opened == ["http://127.0.0.1:8787"]


def test_console_already_bracketed_ipv6_not_doubled(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    opened = _capture_opened(monkeypatch)
    rc = cli.main(["console", "--host", "[::1]", "--port", "2268"])
    capsys.readouterr()
    assert rc == 0
    assert opened == ["http://[::1]:2268"]


# ───────────────────────── cli-api-3：数值参数越界退 2 ─────────────────────────


@pytest.mark.parametrize("bad", ["150", "-5", "101"])
def test_wifi_min_signal_out_of_range_exits_2(
    bad: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    calls: list[int] = []
    monkeypatch.setattr(wifi_mod, "scan", lambda *a, **k: calls.append(1) or [])
    rc = cli.main(["wifi", "--scan", "--min-signal", bad])
    err = capsys.readouterr().err
    assert rc == 2
    assert "--min-signal" in err
    assert calls == [], "参数错时不应扫描无线网卡"


@pytest.mark.parametrize("value", ["0", "100"])
def test_wifi_min_signal_boundaries_accepted(
    value: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(wifi_mod, "scan", lambda *a, **k: [])
    rc = cli.main(["wifi", "--scan", "--min-signal", value])
    capsys.readouterr()
    # 通过参数校验后走到「未扫描到 AP」的空扫描分支（退 1），而不是参数错的 2。
    assert rc == 1


@pytest.mark.parametrize("bad", ["0", "-5", "2001"])
def test_usage_history_limit_out_of_range_exits_2(
    bad: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    called: list[int] = []
    monkeypatch.setattr(
        usage_mod,
        "history",
        lambda store, account_id=0, limit=20: called.append(limit) or {"items": []},
    )
    rc = cli.main(["usage", "--history", "--limit", bad])
    err = capsys.readouterr().err
    assert rc == 2
    assert "--limit" in err
    assert called == []


def test_usage_history_limit_valid_passed_through(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    seen: list[int] = []
    monkeypatch.setattr(
        usage_mod,
        "history",
        lambda store, account_id=0, limit=20: seen.append(limit) or {"items": []},
    )
    rc = cli.main(["usage", "--history", "--limit", "2000"])
    out = capsys.readouterr().out
    assert rc == 0
    assert seen == [2000]
    assert "还没有用量采样" in out


@pytest.mark.parametrize("bad", ["0", "-5", "2001"])
def test_speedtest_history_limit_out_of_range_exits_2(
    bad: str, capsys: pytest.CaptureFixture
) -> None:
    rc = cli.main(["speedtest", "--history", "--limit", bad])
    err = capsys.readouterr().err
    assert rc == 2
    assert "--limit" in err


def test_speedtest_history_limit_valid(capsys: pytest.CaptureFixture) -> None:
    rc = cli.main(["speedtest", "--history", "--limit", "2000", "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["ok"] is True and payload["items"] == []


@pytest.mark.parametrize("bad", ["0", "-5", "2001"])
def test_events_limit_out_of_range_exits_2(
    bad: str, capsys: pytest.CaptureFixture
) -> None:
    rc = cli.main(["events", "--limit", bad])
    err = capsys.readouterr().err
    assert rc == 2
    assert "--limit" in err


def test_events_limit_2000_accepted(capsys: pytest.CaptureFixture) -> None:
    Store().add_event("边界内事件", level="info", stage="test")
    rc = cli.main(["events", "--limit", "2000"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "边界内事件" in out


# ───────────────────────── cli-api-4：参数错发生在 Store() 之前 ─────────────────────────


def _fresh_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> Path:
    db = tmp_path / "fresh" / name
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    return db


@pytest.mark.parametrize(
    "argv",
    [
        ["usage", "--timeout", "nan"],
        ["usage", "--account", "-1"],
        ["usage", "--history", "--limit", "0"],
    ],
)
def test_usage_bad_args_create_no_db(
    argv: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    db = _fresh_db(tmp_path, monkeypatch, "usage.db")
    rc = cli.main(argv)
    capsys.readouterr()
    assert rc == 2
    assert not db.exists(), "参数错不能在 Store() 里先把库建出来"
    assert not db.parent.exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["speedtest", "--url", "http://[bad"],
        ["speedtest", "--limit", "0", "--history"],
    ],
)
def test_speedtest_bad_args_create_no_db(
    argv: list[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
) -> None:
    db = _fresh_db(tmp_path, monkeypatch, "speed.db")
    rc = cli.main(argv)
    capsys.readouterr()
    assert rc == 2
    assert not db.exists(), "参数错不能在 Store() 里先把库建出来"
    assert not db.parent.exists()


# ───────────────────────── tests-quality-3：usage --summary note 文本路径 ─────────────────────────


def _fake_summary(note: str, items: list[dict]) -> dict:
    return {
        "ok": True,
        "since": "2027-01-01 00:00:00",
        "truncated": bool(items),
        "retention_samples": 2,
        "note": note,
        "items": items,
    }


def test_usage_summary_text_note_uses_tip_prefix(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    note = "每账号只保留最近 2 条用量样本，今日增量只覆盖 window_start 之后"
    item = {
        "account_id": 1,
        "account_name": "宿舍",
        "samples": 2,
        "used_bytes": 1024,
        "used_human": "1.0 KB",
        "seconds": 60,
        "duration_human": "1 分钟",
        "balance": None,
        "online": True,
        "first_ts": "2027-01-01 00:10:00",
        "last_ts": "2027-01-01 00:20:00",
    }
    monkeypatch.setattr(
        usage_mod, "daily_usage", lambda store, account_id=0: _fake_summary(note, [item])
    )
    rc = cli.main(["usage", "--summary"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "宿舍" in out
    assert f"提示：{note}" in out, "表格之后要打印带「提示：」前缀的截断说明"


def test_usage_summary_empty_rows_has_no_note_branch(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """空 items 永远拿不到 note（usage.daily_usage 只在 truncated 时给 note），
    原空列表分支里打印「提示：…」的死代码已删除（tests-quality-3）。"""
    monkeypatch.setattr(
        usage_mod,
        "daily_usage",
        lambda store, account_id=0: _fake_summary("空列表不该有的提示", []),
    )
    rc = cli.main(["usage", "--summary"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "还没有采样" in out
    assert "提示：" not in out
