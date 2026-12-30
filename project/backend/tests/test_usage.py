"""会话用量：字段格式化、SRUN 支持判定、错误收敛与账号遍历。"""

from __future__ import annotations

import sqlite3
import threading
import time

import pytest
from campusnet import portal, srun, usage
from campusnet.storage import Account, Store


def _account(**kw) -> Account:
    base = {
        "id": 1,
        "name": "A",
        "portal_url": "http://10.0.0.55/srun_portal_pc?ac_id=8",
        "username": "u",
        "login_mode": "srun",
    }
    base.update(kw)
    return Account(**base)


def test_human_bytes_and_duration() -> None:
    assert usage.human_bytes(0) == "0 B"
    assert usage.human_bytes(1024) == "1.00 KB"
    assert usage.human_bytes(1536) == "1.50 KB"
    assert usage.human_bytes(5 * 1024**3) == "5.00 GB"
    assert usage.human_bytes("bad") == ""
    assert usage.human_bytes(-1) == ""

    assert usage.human_duration(0) == "0s"
    assert usage.human_duration(59) == "59s"
    assert usage.human_duration(65) == "1m 5s"
    assert usage.human_duration(3660) == "1h 1m"
    assert usage.human_duration(None) == ""


def test_supported_modes() -> None:
    assert usage.supported(_account()) is True
    assert usage.supported(_account(login_mode="http", portal_url="http://x/srun_portal_pc")) is True
    assert usage.supported(_account(login_mode="http", portal_url="http://x/login")) is False
    assert usage.supported(_account(login_mode="drcom", portal_url="http://x/eportal")) is False


def test_collect_unsupported_is_explicit() -> None:
    out = usage.collect(_account(login_mode="drcom", portal_url="http://x/eportal"))
    assert out["ok"] is False and out["supported"] is False
    assert "SRUN" in out["message"]


def test_collect_srun_parses_fields(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(portal, "srun_config_for", lambda account, timeout=10.0: object())
    monkeypatch.setattr(
        srun,
        "session_info",
        lambda config: {
            "online": True,
            "user_name": "u",
            "online_ip": "10.1.2.3",
            "client_ip": "",
            "devices": 2,
            "sum_bytes": 5 * 1024**3,
            "sum_seconds": 3660,
            "user_balance": 1234,
            "wallet_balance": 0,
        },
    )
    out = usage.collect(_account())
    assert out["ok"] is True and out["online"] is True
    assert out["used_human"] == "5.00 GB"
    assert out["online_human"] == "1h 1m"
    assert out["user_balance"] == 1234


def test_collect_offline_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(portal, "srun_config_for", lambda account, timeout=10.0: object())
    monkeypatch.setattr(
        srun,
        "session_info",
        lambda config: {
            "online": False,
            "user_name": "",
            "online_ip": "10.1.2.3",
            "client_ip": "",
            "devices": 0,
        },
    )
    out = usage.collect(_account())
    assert out["ok"] is True and out["online"] is False
    assert "没有本机会话" in out["message"]

    def boom(config):  # noqa: ANN001
        raise srun.SrunError("门户超时")

    monkeypatch.setattr(srun, "session_info", boom)
    out = usage.collect(_account())
    assert out["ok"] is False and out["supported"] is True
    assert "门户超时" in out["error"]


def test_collect_all_missing_and_all(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # noqa: ANN001
    store = Store(tmp_path / "u.db")
    store.add_account(_account(name="A"))
    store.add_account(_account(id=0, name="B", login_mode="drcom", portal_url="http://x/eportal"))
    monkeypatch.setattr(portal, "srun_config_for", lambda account, timeout=10.0: object())
    monkeypatch.setattr(
        srun,
        "session_info",
        lambda config: {"online": False, "user_name": "", "devices": 0},
    )
    result = usage.collect_all(store)
    assert len(result["items"]) == 2
    assert result["items"][0]["account_name"] == "A"
    assert result["items"][1]["supported"] is False

    missing = usage.collect_all(store, account_id=999)
    assert missing["ok"] is False and "不存在" in missing["error"]


def test_evaluate_alerts_only_on_crossing(store: Store) -> None:
    store.set_setting("usage_alert_balance", 10)
    store.set_setting("usage_alert_used_gb", 1)
    item = {"ok": True, "online": True, "user_balance": 5, "sum_bytes": int(1.5 * 1024**3)}
    alerts = usage.evaluate_alerts(store, item)
    assert {a["kind"] for a in alerts} == {"balance", "used"}

    same = usage.evaluate_alerts(
        store, item, {"user_balance": 5, "sum_bytes": item["sum_bytes"]}
    )
    assert same == []

    crossed = usage.evaluate_alerts(store, item, {"user_balance": 50, "sum_bytes": 0})
    assert len(crossed) == 2
    assert usage.evaluate_alerts(store, {**item, "online": False}) == []


def test_thresholds_defaults_and_bad_values(store: Store) -> None:
    assert usage.thresholds(store) == {"balance": 0, "used_bytes": 0}
    store.set_setting("usage_alert_balance", "bad")
    store.set_setting("usage_alert_used_gb", "2.5")
    assert usage.thresholds(store) == {
        "balance": 0,
        "used_bytes": int(2.5 * 1024**3),
    }


def test_thresholds_clamps_non_finite_and_huge_values(store: Store) -> None:
    """storage-config-4 收尾：存量脏值 Infinity/NaN/超大数不能让 int(inf) 抛 OverflowError。"""
    store.set_setting("usage_alert_used_gb", "inf")
    assert usage.thresholds(store) == {"balance": 0, "used_bytes": 0}
    store.set_setting("usage_alert_used_gb", "nan")
    assert usage.thresholds(store) == {"balance": 0, "used_bytes": 0}
    store.set_setting("usage_alert_used_gb", "1e308")
    assert usage.thresholds(store) == {"balance": 0, "used_bytes": 1_000_000 * 1024**3}
    store.set_setting("usage_alert_used_gb", "1e400")
    assert usage.thresholds(store) == {"balance": 0, "used_bytes": 0}


def test_sample_saves_and_writes_alert(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    aid = store.add_account(_account(name="A"))
    store.set_setting("usage_alert_balance", 10)
    monkeypatch.setattr(
        usage,
        "collect_all",
        lambda store, account_id=0, timeout=6.0: {
            "ok": True,
            "items": [
                {
                    "account_id": aid,
                    "account_name": "A",
                    "ok": True,
                    "supported": True,
                    "online": True,
                    "user_balance": 5,
                    "sum_bytes": 100,
                    "devices": 1,
                }
            ],
        },
    )
    result = usage.sample(store)
    assert result["saved"] == 1
    assert result["alerts"][0]["kind"] == "balance"
    latest = store.latest_usage_sample(aid)
    assert latest is not None and latest["user_balance"] == 5
    events = store.list_events(limit=5)
    assert any("用量告警" in event["message"] for event in events)


def test_history_enriches_rows(store: Store) -> None:
    account_id = store.add_account(_account(name="A"))
    store.add_usage_sample(
        account_id,
        {"online": True, "sum_bytes": 5 * 1024**3, "sum_seconds": 3660, "user_balance": 5},
    )
    data = usage.history(store, limit=5)
    row = data["items"][0]
    assert row["account_name"] == "A"
    assert row["used_human"] == "5.00 GB"
    assert row["online_human"] == "1h 1m"


def test_sample_interval_bounds(store: Store) -> None:
    assert usage.sample_interval(store) == usage.DEFAULT_SAMPLE_INTERVAL
    store.set_setting("usage_sample_interval", 5)
    assert usage.sample_interval(store) == usage.MIN_SAMPLE_INTERVAL
    store.set_setting("usage_sample_interval", 900)
    assert usage.sample_interval(store) == 900
    store.set_setting("usage_sample_interval", 0)
    assert usage.sample_interval(store) == 0
    store.set_setting("usage_sample_interval", "bad")
    assert usage.sample_interval(store) == usage.DEFAULT_SAMPLE_INTERVAL


def test_maybe_sample_enabled_only_and_throttle(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    enabled_id = store.add_account(_account(name="开"))
    store.add_account(_account(id=0, name="关", enabled=False))
    calls: list[str] = []

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        calls.append(account.name)
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
            "online": True,
            "sum_bytes": 100,
            "sum_seconds": 10,
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    store.set_setting("usage_sample_interval", 900)
    first = usage.maybe_sample(store)
    assert first["saved"] == 1
    assert calls == ["开"]
    assert store.latest_usage_sample(enabled_id) is not None

    second = usage.maybe_sample(store)
    assert second["skipped"] == "throttled"
    assert calls == ["开"]

    store.set_setting("usage_sample_interval", 0)
    third = usage.maybe_sample(store)
    assert third["skipped"] == "disabled"
    assert calls == ["开"]


def test_maybe_sample_failure_writes_event(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    store.set_setting("usage_sample_interval", 900)
    monkeypatch.setattr(
        usage,
        "sample_enabled",
        lambda store, timeout=6.0: {"ok": False, "items": [], "error": "门户超时"},
    )
    result = usage.maybe_sample(store)
    assert result["ok"] is False
    events = store.list_events(limit=5)
    assert any("定时用量采样失败" in event["message"] for event in events)


def test_daily_usage_accumulates_positive_deltas(store: Store) -> None:
    account_id = store.add_account(_account(name="A"))
    for payload in (
        {"online": True, "sum_bytes": 1000, "sum_seconds": 100},
        {"online": True, "sum_bytes": 1600, "sum_seconds": 160},
        # 重连：会话累计归零，不能把全天算成负数
        {"online": True, "sum_bytes": 100, "sum_seconds": 10},
        {"online": True, "sum_bytes": 500, "sum_seconds": 60},
    ):
        store.add_usage_sample(account_id, payload)
    data = usage.daily_usage(store)
    assert data["since"].endswith("00:00:00")
    item = data["items"][0]
    assert item["samples"] == 4
    assert item["used_bytes"] == 1000  # 600 + 400
    assert item["seconds"] == 110  # 60 + 50
    assert item["used_human"] == usage.human_bytes(1000)
    assert item["duration_human"] == usage.human_duration(110)


def test_daily_usage_empty_and_filtered(store: Store) -> None:
    assert usage.daily_usage(store)["items"] == []
    first = store.add_account(_account(name="A"))
    second = store.add_account(_account(id=0, name="B"))
    store.add_usage_sample(first, {"online": True, "sum_bytes": 10, "sum_seconds": 1})
    store.add_usage_sample(second, {"online": True, "sum_bytes": 20, "sum_seconds": 2})
    data = usage.daily_usage(store, account_id=second)
    assert [item["account_id"] for item in data["items"]] == [second]


def test_maybe_sample_all_failed_writes_event_from_real_path(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """所有启用账号查询失败时 maybe_sample 要落 warning 事件（storage-config-2）。"""
    store.add_account(_account(name="A"))
    store.set_setting("usage_sample_interval", 900)

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": False,
            "supported": True,
            "error": "门户超时",
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    result = usage.maybe_sample(store)

    assert result["ok"] is False
    assert "门户超时" in result["error"]
    events = store.list_events(limit=10)
    assert any("定时用量采样失败" in e["message"] for e in events)


def test_maybe_sample_without_enabled_accounts_silent(
    store: Store
) -> None:
    """没有启用账号不算采样失败，不写失败事件（storage-config-2）。"""
    store.set_setting("usage_sample_interval", 900)
    result = usage.maybe_sample(store)
    assert "error" not in result
    assert store.list_events(limit=10) == []


def test_maybe_sample_not_throttled_after_clock_rollback(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """墙钟回拨后上次时间戳落在未来，应视为已过期立即采样（monitor-concurrency-9）。"""
    import time

    store.add_account(_account(name="A"))
    store.set_setting("usage_sample_interval", 900)
    store.set_setting(usage.SAMPLE_LAST_KEY, time.time() + 3600)
    calls: list[int] = []

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        calls.append(account.id)
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
            "online": True,
            "sum_bytes": 100,
            "sum_seconds": 10,
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    result = usage.maybe_sample(store)

    assert calls, "时钟回拨后不能被节流"
    assert result["saved"] == 1 and "skipped" not in result


def test_evaluate_alerts_null_previous_field_is_not_first(store: Store) -> None:
    """上一条采样该字段为 NULL（离线样本）时不当成首次再触发（storage-config-3）。"""
    store.set_setting("usage_alert_balance", 10)
    store.set_setting("usage_alert_used_gb", 1)
    item = {"ok": True, "online": True, "user_balance": 5, "sum_bytes": int(1.5 * 1024**3)}
    assert usage.evaluate_alerts(store, item, {"user_balance": None, "sum_bytes": None}) == []
    assert usage.evaluate_alerts(store, item, {"user_balance": None}) == []


def test_offline_sample_does_not_retrigger_balance_alert(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """在线低余额 → 离线空样本 → 在线低余额，不应重复告警（storage-config-3）。"""
    aid = store.add_account(_account(name="A"))
    store.set_setting("usage_alert_balance", 10)
    state = {"online": True}

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        base = {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
        }
        if state["online"]:
            return {**base, "online": True, "user_balance": 5, "sum_bytes": 100}
        return {**base, "online": False}

    monkeypatch.setattr(usage, "collect", fake_collect)
    first = usage.sample(store)
    assert [a["kind"] for a in first["alerts"]] == ["balance"]
    state["online"] = False
    usage.sample(store)
    state["online"] = True
    third = usage.sample(store)
    assert third["alerts"] == []
    assert store.latest_usage_sample(aid)["user_balance"] == 5
    events = store.list_events(limit=50)
    assert sum("用量告警" in e["message"] for e in events) == 1


# ---------- review4 G3_monitor：采样互斥、节流与超大全量 ----------


def test_maybe_sample_interrupted_by_stop_does_not_write_throttle_key(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-2：stop 打断采样时不能先写节流键，重启后立刻能采。"""
    aid = store.add_account(_account(name="A"))
    store.set_setting("usage_sample_interval", 900)
    stop = threading.Event()

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        stop.set()
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
            "online": True,
            "sum_bytes": 100,
            "sum_seconds": 10,
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    interrupted = usage.maybe_sample(store, stop=stop)
    assert interrupted.get("skipped") == "stopped"
    assert store.get_setting(usage.SAMPLE_LAST_KEY, None) is None

    resumed = usage.maybe_sample(store)
    assert resumed.get("saved") == 1
    assert store.latest_usage_sample(aid) is not None


def test_sample_and_sample_enabled_are_mutually_exclusive(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-8：并发采样时后到者返回 skipped=busy，不重复落库。"""
    aid = store.add_account(_account(name="A"))
    held = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with usage._SAMPLE_LOCK:  # noqa: SLF001 - 模拟另一路采样正在途
            held.set()
            release.wait(5)

    thread = threading.Thread(target=holder)
    thread.start()
    try:
        assert held.wait(2)
        calls: list[int] = []

        def fake_collect(account: Account, timeout: float = 6.0) -> dict:
            calls.append(account.id)
            return {
                "account_id": account.id,
                "account_name": account.name,
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 100,
                "sum_seconds": 10,
            }

        monkeypatch.setattr(usage, "collect", fake_collect)
        store.set_setting("usage_sample_interval", 900)
        assert usage.sample(store).get("skipped") == "busy"
        assert usage.sample_enabled(store).get("skipped") == "busy"
        assert usage.maybe_sample(store).get("skipped") == "busy"
        assert calls == []
        assert store.get_setting(usage.SAMPLE_LAST_KEY, None) is None
        assert store.list_usage_samples(limit=10) == []
    finally:
        release.set()
        thread.join(timeout=2)

    saved = usage.sample(store)
    assert saved["saved"] == 1
    assert store.latest_usage_sample(aid) is not None


def test_finish_sample_sanitizes_sqlite_overflow_values(store: Store) -> None:
    """审查 storage-config-2：超过 SQLite INTEGER 上限的字段清成 NULL，不再抛 OverflowError。"""
    aid = store.add_account(_account(name="A"))
    result = usage._finish_sample(
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 10**20,
                "sum_seconds": 30,
                "user_balance": 5,
                "wallet_balance": 6,
                "devices": 2**70,
            }
        ],
    )
    assert result["saved"] == 1
    assert not result.get("error")
    latest = store.latest_usage_sample(aid)
    assert latest["sum_bytes"] is None and latest["devices"] is None
    assert latest["sum_seconds"] == 30 and latest["user_balance"] == 5


def test_finish_sample_isolates_single_account_write_failure(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 storage-config-2：单账号落库异常不拖垮其它账号，错误汇总进 error。"""
    first = store.add_account(_account(name="A"))
    second = store.add_account(_account(id=0, name="B"))
    real_add = store.add_usage_sample

    def flaky(account_id: int, sample: dict) -> int:
        if account_id == first:
            raise OverflowError("Python int too large to convert to SQLite INTEGER")
        return real_add(account_id, sample)

    monkeypatch.setattr(store, "add_usage_sample", flaky)
    result = usage._finish_sample(
        store,
        [
            {
                "account_id": first,
                "account_name": "A",
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 1,
            },
            {
                "account_id": second,
                "account_name": "B",
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 2,
            },
        ],
    )
    assert result["saved"] == 1
    assert "落库失败" in result["error"] and "OverflowError" in result["error"]
    assert store.latest_usage_sample(first) is None
    assert store.latest_usage_sample(second)["sum_bytes"] == 2


def test_daily_usage_not_truncated_by_global_row_limit(store: Store) -> None:
    """审查 storage-config-4：14 个账号各 1440 条今日样本（>20000）也要全量计入。"""
    accounts = 14
    rows_per_account = 1440
    for index in range(accounts):
        store.add_account(_account(id=0, name=f"A{index}"))
    ids = [int(account.id) for account in store.list_accounts()]
    ts = f"{time.strftime('%Y-%m-%d')} 12:00:00"
    conn = sqlite3.connect(store.db_path)
    try:
        payload = [
            (aid, ts, 1, i * 1000, i * 10)
            for aid in ids
            for i in range(rows_per_account)
        ]
        conn.executemany(
            "INSERT INTO usage_samples (account_id, ts, online, sum_bytes, sum_seconds) "
            "VALUES (?, ?, ?, ?, ?)",
            payload,
        )
        conn.commit()
    finally:
        conn.close()

    data = usage.daily_usage(store)
    assert len(data["items"]) == accounts
    for item in data["items"]:
        assert item["samples"] == rows_per_account
        assert item["used_bytes"] == (rows_per_account - 1) * 1000


def test_daily_usage_marks_truncated_when_retention_window_small(store: Store) -> None:
    """审查 storage-config-9：max_usage_samples 很小时响应要标明截断与覆盖窗口。"""
    aid = store.add_account(_account(name="A"))
    for i in range(10):
        store.add_usage_sample(
            aid, {"online": True, "sum_bytes": i * 1000, "sum_seconds": i * 10}
        )
    full = usage.daily_usage(store)
    item = full["items"][0]
    assert item["samples"] == 10 and item["used_bytes"] == 9000
    assert item["truncated"] is False and full["truncated"] is False
    assert item["retention_samples"] == 2000

    store.set_setting("max_usage_samples", 5)
    store.prune_usage_samples(5)
    trimmed = usage.daily_usage(store)
    item = trimmed["items"][0]
    assert item["samples"] == 5 and item["used_bytes"] == 4000
    assert item["truncated"] is True and trimmed["truncated"] is True
    assert item["retention_samples"] == 5
    assert item["window_start"] == item["first_ts"]
    assert "保留" in trimmed["note"]


def test_collect_sanitizes_overflow_int_from_portal(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 storage-config-2：collect 层就把越界整数清成 None，可读单位也不乱算。"""
    account = _account(name="A")
    monkeypatch.setattr(
        usage.portal,
        "srun_config_for",
        lambda account, timeout=6.0: object(),
    )
    monkeypatch.setattr(
        usage.srun,
        "session_info",
        lambda config: {
            "online": True,
            "user_name": "u",
            "online_ip": "10.0.0.2",
            "client_ip": "10.0.0.2",
            "devices": 2**70,
            "sum_bytes": 10**20,
            "sum_seconds": 1,
            "user_balance": 5,
            "wallet_balance": 6,
        },
    )
    item = usage.collect(account)
    assert item["ok"] is True
    assert item["sum_bytes"] is None and item["devices"] is None
    assert "used_human" not in item
    assert item["sum_seconds"] == 1 and item["user_balance"] == 5


# ---------- review5 G3_monitor：落库失败可见性、跨进程锁、脏值与越界 devices ----------


def test_finish_sample_marks_failed_items_in_result(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 storage-config-4：落库失败要反映到 result['items'] 与 result['ok']。"""
    aid = store.add_account(_account(name="A"))

    def boom(account_id: int, sample: dict) -> int:
        raise RuntimeError("disk full")

    monkeypatch.setattr(store, "add_usage_sample", boom)
    result = usage._finish_sample(  # noqa: SLF001
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 1,
            }
        ],
    )
    assert result["saved"] == 0
    assert result["ok"] is False
    item = result["items"][0]
    assert item["ok"] is False and item.get("save_error") is True
    assert "落库失败" in item["error"] and "disk full" in item["error"]
    assert "落库失败" in result["error"] and "disk full" in result["error"]
    assert "账号查询失败" not in result["error"]


def test_finish_sample_query_failure_message_not_mixed_with_save_failure(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 storage-config-4：查询失败仍给出原查询错误文案。"""
    aid = store.add_account(_account(name="A"))
    result = usage._finish_sample(  # noqa: SLF001
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": False,
                "supported": True,
                "error": "门户超时",
            }
        ],
    )
    assert result["ok"] is False
    assert result["error"] == "门户超时"
    assert result["items"][0]["error"] == "门户超时"


def test_finish_sample_sanitized_values_are_returned(store: Store) -> None:
    """审查 storage-config-4：result['items'] 指向清洗后的样本，与落库一致。"""
    aid = store.add_account(_account(name="A"))
    result = usage._finish_sample(  # noqa: SLF001
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 10**20,
                "sum_seconds": 5,
            }
        ],
    )
    assert result["saved"] == 1 and result["ok"] is True
    assert result["items"][0]["sum_bytes"] is None
    assert result["items"][0]["sum_seconds"] == 5


def test_sample_uses_cross_process_lock(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 fix-regressions-1：CLI 独立进程与服务端采样共用跨进程文件锁。"""
    from campusnet.lockfile import SingleInstance

    aid = store.add_account(_account(name="A"))
    path = usage._sample_lock_path(store)  # noqa: SLF001
    assert path is not None and path.name.endswith(".usage.lock")
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        monkeypatch.setattr(usage, "CROSS_PROCESS_LOCK_TIMEOUT", 0.15)
        calls: list[int] = []

        def fake_collect(account: Account, timeout: float = 6.0) -> dict:
            calls.append(account.id)
            return {
                "account_id": account.id,
                "account_name": account.name,
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 100,
                "sum_seconds": 10,
            }

        monkeypatch.setattr(usage, "collect", fake_collect)
        store.set_setting("usage_sample_interval", 900)
        assert usage.sample(store).get("skipped") == "busy"
        assert usage.sample_enabled(store).get("skipped") == "busy"
        assert usage.maybe_sample(store).get("skipped") == "busy"
        assert calls == []
        assert store.list_usage_samples(limit=10) == []
    finally:
        holder.release()

    saved = usage.sample(store)
    assert saved["saved"] == 1
    assert store.latest_usage_sample(aid) is not None


def test_maybe_sample_ignores_overflow_throttle_key_from_old_db(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """审查 storage-config-7：存量超大整数节流键不能抛 OverflowError、不能挡住采样。"""
    aid = store.add_account(_account(name="A"))
    store.set_setting(usage.SAMPLE_LAST_KEY, 10**400)
    store.set_setting("max_usage_samples", 1e19)

    def fake_collect(account: Account, timeout: float = 6.0) -> dict:
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
            "online": True,
            "sum_bytes": 100,
            "sum_seconds": 10,
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    result = usage.maybe_sample(store)

    assert result["saved"] == 1
    assert isinstance(store.get_setting(usage.SAMPLE_LAST_KEY), float)
    assert store.latest_usage_sample(aid) is not None
    # 越界的 max_usage_samples 退回默认值（审查 storage-config-1）。
    assert usage.daily_usage(store)["retention_samples"] == 2000


def test_devices_clamped_to_sqlite_max_treated_as_unknown(store: Store) -> None:
    """审查 fix-regressions-4：srun 夹到 2**63-1 的 devices 不能原样落库。"""
    aid = store.add_account(_account(name="A"))
    result = usage._finish_sample(  # noqa: SLF001
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": True,
                "supported": True,
                "online": True,
                "sum_bytes": 1,
                "devices": 2**63 - 1,
            }
        ],
    )
    assert result["saved"] == 1
    assert result["items"][0]["devices"] is None
    assert store.latest_usage_sample(aid)["devices"] is None
