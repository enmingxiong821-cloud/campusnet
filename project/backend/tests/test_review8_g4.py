"""review8 G4_cli 修复回归：cli-api-5 / cli-api-7 / cli-api-8 / storage-config-3（+ cli-api-2 cli/net.py 侧）。

覆盖发现：
- cli-api-5：quality --history 默认 None；显式 0 / 负数按参数错退 2，绝不进采样分支
- cli-api-7：failover --switch 默认 None；显式空串/空白退 2，不再落 status 分支退 0
- cli-api-8：--switch 未匹配到任何出口网卡时先只读预检报错，不先弹 UAC 提权重跑
- storage-config-3：credentials.read_export / import_accounts 捕 RecursionError 转 CredentialFileError
- cli-api-2（cli/net.py 侧）：speedtest_url 设置只影响下载分支，--upload 只认 --url
"""

from __future__ import annotations

import argparse
import json
import types
from pathlib import Path

import pytest
from campusnet import cli
from campusnet import credentials as cred_mod
from campusnet import crypto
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


def _forbid_sampling(monkeypatch: pytest.MonkeyPatch) -> list:
    """把 Monitor.sample_quality 换成只计数的桩：真被调用到就能从 calls 看出来。"""
    from campusnet import monitor as monitor_mod

    calls: list = []

    def fake_sample(self, stop=None):  # noqa: ANN001, ANN202
        calls.append(1)
        return dict(_SAMPLE)

    monkeypatch.setattr(monitor_mod.Monitor, "sample_quality", fake_sample)
    return calls


# ───────────── cli-api-5：quality --history 的 N 校验 ─────────────


def test_quality_parser_history_default_is_none() -> None:
    """parser 的 --history 默认必须是 None（不是 0），显式 0 才解析成 0。"""
    parser = cli.build_parser()
    assert parser.parse_args(["quality"]).history is None
    assert parser.parse_args(["quality", "--history", "0"]).history == 0
    assert parser.parse_args(["quality", "--history", "5"]).history == 5


@pytest.mark.parametrize("value", ["0", "-1", "-5"])
def test_quality_history_rejects_non_positive_without_sampling(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, value: str
) -> None:
    """显式 --history 0 / 负数按参数错退 2；绝不进入采样分支（sample_quality 0 次）。"""
    calls = _forbid_sampling(monkeypatch)
    rc = cli.main(["quality", "--history", value])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--history" in captured.err and "≥ 1" in captured.err
    assert calls == []


def test_quality_history_zero_json_does_not_sample(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """--history 0 --json 同样退 2，不发真实采样、不写库。"""
    calls = _forbid_sampling(monkeypatch)
    store = Store()
    rc = cli.main(["quality", "--history", "0", "--json"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--history" in captured.err
    assert calls == []
    assert store.list_quality_samples(limit=5) == []


def test_quality_history_positive_lists_rows_without_sampling(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """正数 --history 照旧只读历史、不采样。"""
    calls = _forbid_sampling(monkeypatch)
    Store().add_quality_sample(dict(_SAMPLE))
    rc = cli.main(["quality", "--history", "5"])
    out = capsys.readouterr().out
    assert rc == 0 and "分 A" in out
    assert calls == []


# ───────────── cli-api-7：failover --switch 显式空串/空白退 2 ─────────────


def test_failover_parser_switch_default_is_none() -> None:
    """--switch 未给是 None，显式 '' 是 ''——两者必须可分。"""
    parser = cli.build_parser()
    assert parser.parse_args(["failover"]).switch is None
    assert parser.parse_args(["failover", "--switch", ""]).switch == ""
    assert parser.parse_args(["failover", "--switch", "WLAN"]).switch == "WLAN"


@pytest.mark.parametrize("value", ["", "   ", "\t "])
def test_failover_empty_switch_is_argument_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, value: str
) -> None:
    """显式空串/空白 --switch 退 2，不再落到只读 status 分支退 0。"""
    from campusnet import failover as failover_mod

    status_calls: list = []
    monkeypatch.setattr(
        failover_mod,
        "status",
        lambda **kw: status_calls.append(kw) or {"adapters": []},
    )
    monkeypatch.setattr(
        failover_mod,
        "adapters",
        lambda *a, **k: pytest.fail("空/空白 --switch 不应枚举网卡"),
    )
    rc = cli.main(["failover", "--switch", value, "--no-elevate"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--switch" in captured.err and "不能为空" in captured.err
    assert status_calls == []


def test_failover_empty_switch_json_error_body(capsys: pytest.CaptureFixture) -> None:
    """--switch 空白 + --json 时 stdout 给结构化错误体，退出码 2。"""
    rc = cli.main(["failover", "--switch", "  ", "--json", "--no-elevate"])
    captured = capsys.readouterr()
    assert rc == 2
    payload = json.loads(captured.out)
    assert payload["ok"] is False and "--switch" in payload["error"]
    assert "不能为空" in captured.err


def _elevation_args(**over: object) -> argparse.Namespace:
    base: dict = {
        "switch": None,
        "auto": False,
        "restore": False,
        "dry_run": False,
        "no_elevate": False,
        "primary": "",
        "backup": "",
    }
    base.update(over)
    return argparse.Namespace(**base)


def test_failover_needs_elevation_treats_missing_or_blank_switch_as_no_switch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_failover_needs_elevation 同步 None 默认：没给/空白 --switch 不触发提权判定。"""
    from campusnet.cli import net as net_mod

    monkeypatch.setattr(net_mod, "os", types.SimpleNamespace(name="nt"))
    monkeypatch.setattr("campusnet.powerprep._is_admin", lambda: False)
    monkeypatch.setattr(
        "campusnet.failover.adapters",
        lambda *a, **k: pytest.fail("没有有效 --switch 不应枚举网卡"),
    )
    assert net_mod._failover_needs_elevation(_elevation_args(switch=None)) is False
    assert net_mod._failover_needs_elevation(_elevation_args(switch="   ")) is False


# ───────────── cli-api-8：--switch 未匹配出口时不先弹 UAC ─────────────


def test_failover_unknown_switch_reports_error_without_elevating(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """--switch 打错网卡名：只读预检先报「找不到出口」退 1，不调用 _relaunch_elevated。"""
    from campusnet import failover as failover_mod
    from campusnet.cli import net as net_mod

    eth = failover_mod.Adapter(name="以太网", ip="10.0.0.5", index=1, metric=25)
    monkeypatch.setattr(net_mod, "os", types.SimpleNamespace(name="nt"))
    monkeypatch.setattr("campusnet.powerprep._is_admin", lambda: False)
    enum_calls: list = []
    monkeypatch.setattr(
        failover_mod,
        "adapters",
        lambda include_virtual=False: enum_calls.append(include_virtual) or [eth],
    )
    relaunches: list = []
    monkeypatch.setattr(
        net_mod,
        "_relaunch_elevated",
        lambda *a, **k: relaunches.append((a, k)) or 0,
    )

    rc = cli.main(["failover", "--switch", "不存在的网卡"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "找不到出口" in captured.err
    assert relaunches == []
    # 只枚举一次（预检结果缓存给 switch 分支复用）
    assert enum_calls == [True]


def test_failover_unknown_switch_json_reports_error_without_elevating(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """同样的预检路径在 --json 下也先退 1 并输出错误体，不弹 UAC。"""
    from campusnet import failover as failover_mod
    from campusnet.cli import net as net_mod

    monkeypatch.setattr(net_mod, "os", types.SimpleNamespace(name="nt"))
    monkeypatch.setattr("campusnet.powerprep._is_admin", lambda: False)
    monkeypatch.setattr(failover_mod, "adapters", lambda include_virtual=False: [])
    relaunches: list = []
    monkeypatch.setattr(
        net_mod, "_relaunch_elevated", lambda *a, **k: relaunches.append((a, k)) or 0
    )

    rc = cli.main(["failover", "--switch", "不存在的网卡", "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    payload = json.loads(captured.out)
    assert payload["ok"] is False and "找不到出口" in payload["error"]
    assert relaunches == []


def test_failover_matched_switch_still_elevates_and_caches_match(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """网卡存在时照旧走提权重放（as_json 透传），预检结果缓存在 args 上。"""
    from campusnet import failover as failover_mod
    from campusnet.cli import net as net_mod

    eth = failover_mod.Adapter(name="以太网", ip="10.0.0.5", index=1, metric=25)
    wlan = failover_mod.Adapter(name="WLAN", ip="10.0.1.5", index=2, metric=50)
    monkeypatch.setattr(net_mod, "os", types.SimpleNamespace(name="nt"))
    monkeypatch.setattr("campusnet.powerprep._is_admin", lambda: False)
    enum_calls: list = []
    monkeypatch.setattr(
        failover_mod,
        "adapters",
        lambda include_virtual=False: enum_calls.append(include_virtual) or [eth, wlan],
    )
    relaunches: list = []
    monkeypatch.setattr(
        net_mod,
        "_relaunch_elevated",
        lambda *a, **k: relaunches.append((a, k)) or 0,
    )

    rc = cli.main(["failover", "--switch", "WLAN", "--json"])
    assert rc == 0
    assert len(relaunches) == 1
    assert relaunches[0][1]["as_json"] is True
    assert relaunches[0][0][1] == "failover"
    assert enum_calls == [True]

    # 直接调 _failover_needs_elevation 也能看到预检缓存（未匹配 → False + 缓存 None）
    args = _elevation_args(switch="WLAN")
    assert net_mod._failover_needs_elevation(args) is True
    assert args._failover_switch_choice[0] == "WLAN"
    assert args._failover_switch_choice[1] is wlan

    args = _elevation_args(switch=" 以太 ")
    assert net_mod._failover_needs_elevation(args) is True
    assert args._failover_switch_choice[1] is eth

    args = _elevation_args(switch="不存在的网卡")
    assert net_mod._failover_needs_elevation(args) is False
    assert args._failover_switch_choice == ("不存在的网卡", None)


# ───────────── storage-config-3：超深嵌套 JSON 不再裸抛 RecursionError ─────────────

_DEEP = 200_000


def test_read_export_deep_nested_json_raises_credential_file_error(tmp_path: Path) -> None:
    """200000 层嵌套的 JSON：read_export 抛 CredentialFileError（ExportError 子类）。"""
    deep = tmp_path / "deep.json"
    deep.write_text("[" * _DEEP + "]" * _DEEP, encoding="utf-8")

    with pytest.raises(cred_mod.CredentialFileError) as excinfo:
        cred_mod.read_export(deep)
    assert isinstance(excinfo.value, cred_mod.ExportError)
    assert "不是合法 JSON" in str(excinfo.value)
    assert "嵌套过深" in str(excinfo.value)


def test_cred_import_deep_nested_json_exits_2_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    """CLI：超深嵌套的凭据导出文件 → 「导入失败：…嵌套过深」退 2，无 traceback。"""
    deep = tmp_path / "deep.json"
    deep.write_text("[" * _DEEP + "]" * _DEEP, encoding="utf-8")

    rc = cli.main(["cred", "import", "--file", str(deep)])
    captured = capsys.readouterr()
    assert rc == 2
    assert "导入失败" in captured.err and "嵌套过深" in captured.err
    assert "RecursionError" not in captured.err
    assert "Traceback" not in captured.err + captured.out


def test_import_accounts_deep_nested_plaintext_raises_export_error(tmp_path: Path) -> None:
    """能解出明文但明文是超深嵌套 JSON 的封套：import_accounts 抛 CredentialFileError。

    深度用 _DEEP（200000）：5000 层在 Windows 1MB 线程栈上会触发 RecursionError，
    Linux 8MB 栈上 json.loads 能解析成功（返回 list → 「导出内容里没有账号列表」），
    必须有足够深度才会在两种栈大小上都进 RecursionError 分支。
    """
    depth = _DEEP
    plain = ("[" * depth + "]" * depth).encode("utf-8")
    envelope = crypto.encrypt_blob(plain, "pw", iterations=1000)
    envelope["kind"] = cred_mod.KIND

    store = Store(tmp_path / "import.db")
    with pytest.raises(cred_mod.CredentialFileError) as excinfo:
        cred_mod.import_accounts(store, envelope, "pw")
    assert isinstance(excinfo.value, cred_mod.ExportError)
    assert "解析失败" in str(excinfo.value)
    assert "嵌套过深" in str(excinfo.value)
    assert store.list_accounts() == []


# ───────────── cli-api-2（cli/net.py 侧）：--upload 不受 speedtest_url 设置影响 ─────────────


def test_speedtest_upload_ignores_bad_stored_speedtest_url(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """存量坏 speedtest_url 不再把 --upload 拦在分支外；下载分支照旧校验退 2。"""
    from campusnet import speedup as speedup_mod

    Store().set_setting("speedtest_url", "http://[bad")
    seen: list = []

    def fake_upload(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN202
        seen.append({"urls": urls, "streams": streams, "seconds": seconds})
        return {
            "ok": True,
            "mbps": 66.0,
            "bytes": 20_000_000,
            "seconds": 1.0,
            "streams": streams,
            "url": "https://speed.cloudflare.com/__up",
            "urls": ["https://speed.cloudflare.com/__up"],
            "errors": [],
            "upload": True,
        }

    monkeypatch.setattr(speedup_mod, "speedtest_upload", fake_upload)

    # --upload：不读 speedtest_url 设置，直接进上传分支
    rc = cli.main(["speedtest", "--upload", "--seconds", "1"])
    out = capsys.readouterr().out
    assert rc == 0 and "上行吞吐 66.0 Mbps" in out
    assert seen == [{"urls": None, "streams": 4, "seconds": 1.0}]

    # --upload 显式 --url 仍然生效
    rc = cli.main(["speedtest", "--upload", "--url", "https://up.example/__up", "--seconds", "1"])
    capsys.readouterr()
    assert rc == 0 and seen[-1]["urls"] == ["https://up.example/__up"]

    # 显式 --url 畸形仍按 cli-api-6 退 2
    rc = cli.main(["speedtest", "--upload", "--url", "http://[bad"])
    captured = capsys.readouterr()
    assert rc == 2 and "url 不合法" in captured.err
    assert len(seen) == 2

    # 纯下载 / --both 仍合并并校验 speedtest_url 设置 → 退 2
    for argv in (["speedtest", "--seconds", "1"], ["speedtest", "--both", "--seconds", "1"]):
        rc = cli.main(argv)
        captured = capsys.readouterr()
        assert rc == 2 and "url 不合法" in captured.err
    assert len(seen) == 2
