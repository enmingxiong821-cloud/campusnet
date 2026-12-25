"""会话用量：字段格式化、SRUN 支持判定、错误收敛与账号遍历。"""

from __future__ import annotations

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
