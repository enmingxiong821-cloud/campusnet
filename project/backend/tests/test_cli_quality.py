"""quality / tune 的 CLI 分支回归（审查 P2-50）。

这两条命令以前 CLI 层零覆盖 / 只测了提权触发：--history、--json、采样循环、
--watch 单轮、诊断输出、--fix / --restore 的文本与 JSON 都没有回归保护，
改坏了 CI 照样绿，用户敲下去才发现 traceback 或退出码不对。
"""

from __future__ import annotations

import json
import time as time_mod

import pytest

from campusnet import cli
from campusnet.storage import Store

_SAMPLE = {
    "score": 88,
    "grade": "A",
    "latency_ms": 12.5,
    "jitter_ms": 1.5,
    "loss_pct": 0.0,
    "dns_ms": 8.0,
    "portal_ms": 20.0,
    "canary_ms": 40.0,
    "online": True,
    "detail": "",
}


# ---------- quality ----------


def test_quality_history_json_and_text(capsys) -> None:  # noqa: ANN001
    store = Store()
    store.add_quality_sample(_SAMPLE)
    store.add_quality_sample({**_SAMPLE, "score": 42, "grade": "D", "online": False})

    rc = cli.main(["quality", "--history", "5", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["ok"] is True
    assert len(payload["samples"]) == 2
    assert payload["samples"][0]["score"] == 42  # 倒序：最新的一条在前
    assert payload["samples"][0]["ts"]

    rc = cli.main(["quality", "--history", "5"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "分 A" in out and "延迟 12.5 ms" in out
    assert "外网 在线" in out
    assert "外网 未放行" in out  # 第二条 online=False


def test_quality_history_empty_returns_one(capsys) -> None:  # noqa: ANN001
    rc = cli.main(["quality", "--history", "5"])
    assert rc == 1
    assert "还没有质量采样记录" in capsys.readouterr().out


def test_quality_sample_text_json_and_failure(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import monitor as monitor_mod

    monkeypatch.setattr(
        monitor_mod.Monitor, "sample_quality", lambda self, stop=None: dict(_SAMPLE)
    )
    rc = cli.main(["quality"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[A] 评分 88/100" in out and "外网 40 ms" in out

    rc = cli.main(["quality", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["score"] == 88 and payload["grade"] == "A"

    # 采样失败（sample_quality 返回 None）→ 退出码 1 且有 stderr 提示
    monkeypatch.setattr(monitor_mod.Monitor, "sample_quality", lambda self, stop=None: None)
    rc = cli.main(["quality"])
    captured = capsys.readouterr()
    assert rc == 1 and "采样失败" in captured.err


def test_quality_sample_marks_not_online(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import monitor as monitor_mod

    monkeypatch.setattr(
        monitor_mod.Monitor,
        "sample_quality",
        lambda self, stop=None: {**_SAMPLE, "online": False, "canary_ms": None},
    )
    rc = cli.main(["quality"])
    out = capsys.readouterr().out
    assert rc == 0 and "（未放行）" in out and "外网 — ms" in out


def test_quality_watch_samples_until_interrupted(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    from campusnet import monitor as monitor_mod

    calls: list[float] = []

    def fake_sample(self, stop=None):  # noqa: ANN001, ANN202
        calls.append(1)
        return dict(_SAMPLE)

    def fake_sleep(seconds):  # noqa: ANN001
        calls.append(seconds)
        raise KeyboardInterrupt  # 模拟用户在等待期间按 Ctrl+C

    monkeypatch.setattr(monitor_mod.Monitor, "sample_quality", fake_sample)
    monkeypatch.setattr(time_mod, "sleep", fake_sleep)
    rc = cli.main(["quality", "--watch", "1"])
    out = capsys.readouterr().out
    assert rc == 0
    assert calls[0] == 1 and calls[1] == 5  # sleep(max(5, watch))
    assert out.count("评分 88/100") == 1


# ---------- tune ----------


def test_tune_diagnose_text_and_json(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import speedup

    items = [
        speedup.TuneItem(
            key="tcp_autotuning",
            name="TCP 自动调优",
            status="warn",
            value="normal",
            hint="建议改回 normal",
            fixable=True,
        ),
        speedup.TuneItem(key="dns", name="DNS 服务器", status="ok", value="223.5.5.5"),
    ]
    monkeypatch.setattr(speedup, "diagnose", lambda: items)
    rc = cli.main(["tune"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[WARN] TCP 自动调优: normal" in out
    assert "→ 建议改回 normal" in out
    assert "[OK  ] DNS 服务器: 223.5.5.5" in out
    assert "共 2 项，1 项可优化" in out

    rc = cli.main(["tune", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and [item["key"] for item in payload] == ["tcp_autotuning", "dns"]
    assert payload[0]["status"] == "warn" and payload[0]["hint"] == "建议改回 normal"


def test_tune_fix_dry_run_text_json_and_dns_setting(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    from campusnet import speedup

    results = [
        speedup.FixResult(key="a", name="项一", command="netsh ...", ok=True, detail="已设置"),
        speedup.FixResult(key="b", name="项二", command="netsh ...", ok=False, detail="权限不足" * 40),
    ]
    calls: list[dict] = []

    def fake_apply(include_dns=False, dry_run=False, aggressive=False):  # noqa: ANN001, ANN202
        calls.append({"include_dns": include_dns, "dry_run": dry_run, "aggressive": aggressive})
        return results

    monkeypatch.setattr(speedup, "apply_fixes", fake_apply)
    rc = cli.main(["tune", "--fix", "--dry-run", "--max", "--no-elevate"])
    out = capsys.readouterr().out
    assert rc == 1  # 有一项失败
    assert "[OK  ] 项一: 已设置" in out
    assert "[FAIL] 项二:" in out
    assert "1/2 项成功" in out
    assert calls == [{"include_dns": False, "dry_run": True, "aggressive": True}]

    rc = cli.main(["tune", "--fix", "--dry-run", "--no-elevate", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and [item["ok"] for item in payload] == [True, False]

    # 审查 review7 monitor-concurrency-2：tune_dns_interface 只由 speedup.apply_fixes
    # 在 tune 锁临界区内、DNS 全部成功后写入；CLI 自己不再无条件补写（锁 busy /
    # unavailable 时写标记会让 restore 误发 source=dhcp）。这里验证 CLI 只把
    # --dns 透传下去、不直接落 settings。
    monkeypatch.setattr(speedup, "dns_target_interface", lambda: "以太网")
    monkeypatch.setattr(
        speedup,
        "apply_fixes",
        lambda **kwargs: [speedup.FixResult(key="a", name="项一", command="", ok=True, detail="ok")],
    )
    rc = cli.main(["tune", "--fix", "--dns", "--no-elevate"])
    assert rc == 0
    assert Store().get_setting("tune_dns_interface", "") == ""


def test_tune_restore_uses_saved_dns_interface_and_json(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    from campusnet import speedup

    Store().set_setting("tune_dns_interface", "WLAN")
    seen: dict = {}

    def fake_restore(dry_run=False, dns_interface="", aggressive=False):  # noqa: ANN001, ANN202
        seen.update(dry_run=dry_run, dns_interface=dns_interface, aggressive=aggressive)
        return [speedup.FixResult(key="dns", name="恢复 DNS", command="", ok=True, detail="已恢复")]

    monkeypatch.setattr(speedup, "restore_defaults", fake_restore)
    rc = cli.main(["tune", "--restore", "--dry-run", "--max", "--no-elevate"])
    out = capsys.readouterr().out
    assert rc == 0 and "1/1 项成功" in out
    assert seen == {"dry_run": True, "dns_interface": "WLAN", "aggressive": True}

    rc = cli.main(["tune", "--restore", "--dry-run", "--no-elevate", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload[0]["name"] == "恢复 DNS"
