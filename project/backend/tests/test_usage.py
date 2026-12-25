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
