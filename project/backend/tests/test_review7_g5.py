"""review7 G5_cli 修复回归：CLI 参数校验、通知 URL、口令空白、菜单/主入口错误文案。

覆盖发现（10 条）：
- cli-api-1：notify URL 校验 + Request 移入 try；CLI/菜单不再抛 ValueError（菜单崩 / API 500）
- cli-api-3：cred --passphrase-file 只去行尾换行，与 getpass 一样保留首尾空格
- cli-api-4：capport / update 的 --timeout 有限正数 (0, 600] 校验退 2
- cli-api-7：power wake 的 --mac/--broadcast/--port 入口校验退 2（含 --relay 分支）
- cli-api-8：wifi --connect '' 显式空串走空规则失败退 1（parser 默认 None 区分未给）
- cli-api-9：quality --watch 负数按参数错退 2
- cli-api-10：failover --restore 文本分支显示 missing 网卡
- monitor-concurrency-6：quality 处理 sample_quality 的 skipped=busy/stopped 字典
- storage-config-9：notify.from_store 的 bool 脏值退回默认阈值
- fix-regressions-5：CLI main() 收窄捕获，非 DatabaseError 不再报「数据库文件损坏」
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from campusnet import cli
from campusnet import menu as menu_mod
from campusnet import notify as notify_mod
from campusnet import power as power_mod
from campusnet.cli import account as account_cli
from campusnet.storage import Account, Store

# ───────────── cli-api-1：notify URL 校验 / Request 移入 try ─────────────


def test_notify_invalid_url_is_rejected_and_returns_false() -> None:
    """裸 URL / 空串 / 非 http(s) 都判无效；_post/_send 返回 False 而不是抛 ValueError。"""
    assert notify_mod.is_http_url("https://hook.test/x") is True
    assert notify_mod.is_http_url(" http://127.0.0.1:8080/x ") is True
    assert notify_mod.is_http_url("") is False
    assert notify_mod.is_http_url("notaurl") is False
    assert notify_mod.is_http_url("ftp://x/y") is False
    assert notify_mod.is_http_url("http://") is False
    assert notify_mod.is_http_url("http://host:abc/x") is False

    payload = notify_mod.build_payload("测试", "test")
    assert notify_mod._post("notaurl", payload) is False
    assert notify_mod._post("", payload) is False
    assert notify_mod._send("notaurl") is False
    assert notify_mod._send("") is False

    # Notifier.send 走同一路径：坏 URL / 拼不出地址的渠道一律返回 False（API 502 契约）
    assert notify_mod.Notifier("notaurl").send("test", "你好") is False
    assert notify_mod.send_test(notify_mod.Notifier("notaurl")) is False
    assert (
        notify_mod.Notifier("", channel="gotify", key="nohost").send("test", "你好")
        is False
    )


def test_cli_notify_bad_url_exits_two_without_traceback(store, capsys) -> None:  # noqa: ANN001
    rc = cli.main(["notify", "--url", "notaurl"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--url" in captured.err
    assert "Traceback" not in captured.err + captured.out

    # 存量脏值（旧版接口落库的裸 URL）同样给一行错误退 2，不再甩 traceback
    store.set_setting("notify_url", "notaurl")
    rc = cli.main(["notify"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "webhook 地址无效" in captured.err
    assert "Traceback" not in captured.err + captured.out


def test_cli_notify_channel_key_without_url_exits_two(
    store: Store, capsys: pytest.CaptureFixture
) -> None:
    """gotify 缺 host/token 时 channel_url 拼出空串：入口按配置错退 2，不发请求。"""
    store.set_setting("notify_channel", "gotify")
    store.set_setting("notify_key", "nohost")
    rc = cli.main(["notify"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "无法拼出有效地址" in captured.err
    assert "Traceback" not in captured.err + captured.out


def test_menu_configure_notify_send_exception_returns_one(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """发送路径若仍抛 ValueError/OSError，菜单按一行说明返回 1，不崩出 run_menu。"""
    from campusnet import notify as notify_mod

    def boom(_notifier):  # noqa: ANN001, ANN202
        raise ValueError("unknown url type: 'notaurl'")

    monkeypatch.setattr(notify_mod, "send_test", boom)
    lines: list[str] = []
    rc = menu_mod.configure_notify(
        lambda prompt="": "https://hook.test/x", lines.append
    )
    text = "\n".join(lines)
    assert rc == 1
    assert "发送测试通知出错" in text
    assert "ValueError" in text
    assert "Traceback" not in text


def test_menu_configure_notify_rejects_bare_url_and_keeps_menu_alive(store) -> None:  # noqa: ANN001
    lines: list[str] = []
    rc = menu_mod.configure_notify(lambda prompt="": "notaurl", lines.append)
    text = "\n".join(lines)
    assert rc == 1
    assert "地址无效" in text
    assert "Traceback" not in text
    # 非法地址不再先落库
    assert store.get_setting("notify_url") is None

    # 经 run_menu 走一遍：handler 返回 1，菜单继续循环并正常退出 0
    position = menu_mod.index_of("配置失败通知")
    assert position > 0
    choices = iter([str(position), "notaurl", "", "0"])
    lines = []
    rc = menu_mod.run_menu(lambda prompt="": next(choices), lines.append)
    text = "\n".join(lines)
    assert rc == 0
    assert "地址无效" in text
    assert "Traceback" not in text


# ───────────── cli-api-3：口令文件与 getpass 的空白口径一致 ─────────────


def test_read_passphrase_file_keeps_leading_and_trailing_spaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "pf.txt"
    path.write_bytes(b"  secret pw  \n")
    assert account_cli._read_passphrase(str(path), "口令：") == "  secret pw  "
    path.write_bytes(b"  secret pw  \r\n")
    assert account_cli._read_passphrase(str(path), "口令：") == "  secret pw  "

    monkeypatch.setattr("getpass.getpass", lambda prompt="": "  secret pw  ")
    assert account_cli._read_passphrase("", "口令：") == "  secret pw  "


def test_cred_passphrase_file_and_getpass_agree_on_spaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
    store: Store,
) -> None:
    """用 --passphrase-file 导出（带首尾空格口令），改用交互 getpass 输入同一文本能导入。"""
    store.add_account(
        Account(name="a", portal_url="http://x/", username="u", password="p")
    )
    passfile = tmp_path / "pf.txt"
    passfile.write_bytes(b"  secret pw  \n")
    exported = tmp_path / "creds.json"
    rc = cli.main(
        ["cred", "export", "--out", str(exported), "--passphrase-file", str(passfile)]
    )
    assert rc == 0, capsys.readouterr().err

    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "other.db"))
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "  secret pw  ")
    rc = cli.main(["cred", "import", "--file", str(exported)])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert len(Store().list_accounts()) == 1


# ───────────── cli-api-4：capport / update 的 --timeout 校验 ─────────────


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "0", "601"])
def test_capport_rejects_bad_timeout(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, value: str
) -> None:
    from campusnet import capport as capport_mod

    called: list = []
    monkeypatch.setattr(capport_mod, "fetch", lambda *a, **k: called.append(1))
    rc = cli.main(["capport", "--url", "http://127.0.0.1:9/api", "--timeout", value])
    err = capsys.readouterr().err
    assert rc == 2, value
    assert "--timeout" in err and "Traceback" not in err
    assert called == []


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "0", "601"])
def test_update_rejects_bad_timeout(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, value: str
) -> None:
    from campusnet import updater as updater_mod

    called: list = []
    monkeypatch.setattr(updater_mod, "fetch_latest", lambda *a, **k: called.append(1))
    rc = cli.main(["update", "--timeout", value])
    err = capsys.readouterr().err
    assert rc == 2, value
    assert "--timeout" in err and "Traceback" not in err
    assert called == []


# ───────────── cli-api-7：power wake 参数入口校验退 2 ─────────────


@pytest.mark.parametrize(
    ("argv", "needle"),
    [
        (["power", "wake", "--mac", "AA:BB:CC:DD:EE:FF", "--port", "70000"], "--port"),
        (["power", "wake", "--mac", "AA:BB:CC:DD:EE:FF", "--port", "0"], "--port"),
        (["power", "wake", "--mac", "not-a-mac"], "--mac"),
        (
            ["power", "wake", "--mac", "AA:BB:CC:DD:EE:FF", "--broadcast", "not-an-ip"],
            "--broadcast",
        ),
        (
            [
                "power", "wake", "--mac", "AA:BB:CC:DD:EE:FF",
                "--relay", "http://127.0.0.1:9", "--relay-token", "tok",
                "--port", "70000",
            ],
            "--port",
        ),
        (
            [
                "power", "wake", "--mac", "not-a-mac",
                "--relay", "http://127.0.0.1:9", "--relay-token", "tok",
            ],
            "--mac",
        ),
        (
            [
                "power", "wake", "--mac", "AA:BB:CC:DD:EE:FF",
                "--relay", "http://127.0.0.1:9", "--relay-token", "tok",
                "--broadcast", "not-an-ip",
            ],
            "--broadcast",
        ),
    ],
)
def test_power_wake_rejects_bad_args_with_exit_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
    argv: list[str], needle: str,
) -> None:
    from campusnet import relay as relay_mod

    calls: list = []
    monkeypatch.setattr(
        power_mod, "wake", lambda *a, **k: calls.append(("wake", a, k)) or "t"
    )
    monkeypatch.setattr(
        relay_mod, "wake_via_relay",
        lambda *a, **k: calls.append(("relay", a, k)) or {},
    )
    rc = cli.main(argv)
    err = capsys.readouterr().err
    assert rc == 2, argv
    assert needle in err and "Traceback" not in err
    assert calls == []


def test_power_wake_relay_passes_validated_port_and_broadcast(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import relay as relay_mod

    seen: dict = {}

    def fake(url: str, mac: str, token: str, **kwargs: object) -> dict:
        seen.update(url=url, mac=mac, token=token, **kwargs)
        return {"ok": True, "mac": mac, "target": "192.168.1.255:7"}

    monkeypatch.setattr(relay_mod, "wake_via_relay", fake)
    rc = cli.main(
        [
            "power", "wake", "--mac", "AA:BB:CC:DD:EE:FF",
            "--relay", "http://nas:8787", "--relay-token", "tok",
            "--port", "7", "--broadcast", "192.168.1.255",
        ]
    )
    assert rc == 0
    assert seen["port"] == 7
    assert seen["broadcast"] == "192.168.1.255"
    assert "中继已发送" in capsys.readouterr().out


# ───────────── cli-api-8：wifi --connect '' 显式空串 ─────────────


def test_wifi_parser_distinguishes_missing_connect_from_empty() -> None:
    parser = cli.build_parser()
    assert parser.parse_args(["wifi"]).connect is None
    assert parser.parse_args(["wifi"]).best is None
    assert parser.parse_args(["wifi", "--connect", ""]).connect == ""
    assert parser.parse_args(["wifi", "--best", ""]).best == ""


def test_wifi_explicit_empty_connect_is_rejected(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import wifi as wifi_mod

    calls: list = []
    monkeypatch.setattr(
        wifi_mod, "connect_campus_wifi", lambda *a, **k: calls.append(1)
    )
    monkeypatch.setattr(wifi_mod, "connect_best", lambda *a, **k: calls.append(2))

    rc = cli.main(["wifi", "--connect", ""])
    captured = capsys.readouterr()
    assert rc == 1
    assert "SSID 规则为空" in captured.err
    assert "当前 Wi-Fi" not in captured.out
    assert calls == []

    rc = cli.main(["wifi", "--connect", "", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["ok"] is False and "SSID 规则为空" in payload["detail"]

    rc = cli.main(["wifi", "--best", ""])
    captured = capsys.readouterr()
    assert rc == 1 and "SSID 规则为空" in captured.err
    assert calls == []


# ───────────── cli-api-9 / monitor-concurrency-6：quality 参数与 busy ─────────────


def test_quality_watch_negative_rejected_before_sampling(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import monitor as monitor_mod

    calls: list = []
    monkeypatch.setattr(
        monitor_mod.Monitor, "sample_quality", lambda self, stop=None: calls.append(1)
    )
    rc = cli.main(["quality", "--watch", "-1"])
    err = capsys.readouterr().err
    assert rc == 2
    assert "--watch" in err and "Traceback" not in err
    assert calls == []


def test_quality_busy_skipped_dict_text_and_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import monitor as monitor_mod

    monkeypatch.setattr(
        monitor_mod.Monitor,
        "sample_quality",
        lambda self, stop=None: {"ok": True, "skipped": "busy"},
    )
    rc = cli.main(["quality"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "另一个质量采样正在进行" in captured.err
    assert "Traceback" not in captured.err + captured.out
    assert "评分" not in captured.out

    rc = cli.main(["quality", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload == {"ok": False, "skipped": "busy"}
    assert "另一个质量采样正在进行" in captured.err


def test_quality_stopped_skipped_dict_does_not_crash(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import monitor as monitor_mod

    monkeypatch.setattr(
        monitor_mod.Monitor,
        "sample_quality",
        lambda self, stop=None: {"ok": True, "skipped": "stopped"},
    )
    rc = cli.main(["quality", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload == {"ok": False, "skipped": "stopped"}


def test_quality_watch_busy_sleeps_and_retries(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import monitor as monitor_mod

    sleeps: list[float] = []
    samples = iter(
        [
            {"ok": True, "skipped": "busy"},
            {"score": 88, "grade": "A", "online": True},
        ]
    )

    def fake_sample(self, stop=None):  # noqa: ANN001, ANN202
        return next(samples)

    def fake_sleep(seconds):  # noqa: ANN001
        sleeps.append(seconds)
        if len(sleeps) >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(monitor_mod.Monitor, "sample_quality", fake_sample)
    monkeypatch.setattr(time, "sleep", fake_sleep)
    rc = cli.main(["quality", "--watch", "5"])
    captured = capsys.readouterr()
    assert rc == 0
    assert sleeps == [5, 5]
    assert "另一个质量采样正在进行" in captured.err
    assert "[A] 评分 88/100" in captured.out


# ───────────── cli-api-10：failover --restore 文本分支显示 missing ─────────────


def test_failover_restore_text_reports_missing_adapters(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, store: Store
) -> None:
    from campusnet import failover as failover_mod

    monkeypatch.setattr(
        failover_mod,
        "restore",
        lambda store, dry_run=False: {"ok": True, "restored": [], "missing": ["7"]},
    )
    rc = cli.main(["failover", "--restore", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "仍保留" in out and "7" in out
    assert "没有需要恢复的度量记录" not in out

    monkeypatch.setattr(
        failover_mod,
        "restore",
        lambda store, dry_run=False: {
            "ok": True,
            "restored": ["netsh metric=auto"],
            "missing": ["7"],
        },
    )
    rc = cli.main(["failover", "--restore", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[dry-run] netsh metric=auto" in out
    assert "仍保留" in out and "7" in out

    monkeypatch.setattr(
        failover_mod,
        "restore",
        lambda store, dry_run=False: {"ok": True, "restored": [], "missing": []},
    )
    rc = cli.main(["failover", "--restore", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0 and "没有需要恢复的度量记录" in out


# ───────────── storage-config-9：notify.from_store 的 bool 脏值 ─────────────


@pytest.mark.parametrize("dirty", [True, False, "true", ""])
def test_notify_from_store_bool_dirty_value_falls_back_to_default(
    store: Store, dirty: object
) -> None:
    store.set_setting("notify_after_failures", dirty)
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.after_failures == notify_mod.DEFAULT_AFTER_FAILURES


def test_notify_from_store_numeric_threshold_still_parsed(store: Store) -> None:
    store.set_setting("notify_after_failures", 5)
    assert notify_mod.Notifier.from_store(store).after_failures == 5
    store.set_setting("notify_after_failures", "4")
    assert notify_mod.Notifier.from_store(store).after_failures == 4


# ───────────── fix-regressions-5：main() 收窄捕获 ─────────────


def test_main_sqlite_database_error_still_reports_corruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    db = tmp_path / "corrupt.db"
    db.write_bytes(b"this is not a sqlite database file")
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    rc = cli.main(["list"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "数据库文件损坏或无法打开" in err
    assert "Traceback" not in err


def test_main_restore_cleanup_runtime_error_not_reported_as_corruption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture,
    store: Store,
) -> None:
    """还原已成功但清旧 WAL 失败抛 RuntimeError：不再套「数据库损坏」也不再推荐 db-restore。"""
    from campusnet import storage as storage_mod

    def boom(*args: object, **kwargs: object) -> Path:
        raise RuntimeError(
            "数据库已还原，但旧 WAL/日志残留文件删不掉，请手工删除：/tmp/x-wal.old"
        )

    monkeypatch.setattr(storage_mod, "restore_database", boom)
    rc = cli.main(["db-restore", str(tmp_path / "backup.db")])
    err = capsys.readouterr().err
    assert rc == 1
    assert "错误：RuntimeError:" in err
    assert "数据库已还原，但旧 WAL" in err
    assert "数据库文件损坏或无法打开" not in err
    assert "db-restore" not in err
    assert "Traceback" not in err


def test_main_key_permission_error_not_reported_as_db(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import cli as cli_mod
    from campusnet import crypto as crypto_mod

    def boom(_args):  # noqa: ANN001, ANN202
        raise crypto_mod.KeyPermissionError(
            "密钥文件 /x/.campusnet_obf.key 权限无法收紧到 0600：PermissionError"
        )

    monkeypatch.setattr(cli_mod, "cmd_list", boom)
    rc = cli.main(["list"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "错误：KeyPermissionError:" in err
    assert "密钥文件" in err
    assert "数据库文件损坏或无法打开" not in err
    assert "db-restore" not in err
    assert "Traceback" not in err


def test_main_unrelated_oserror_and_unwritable_db_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import cli as cli_mod

    with monkeypatch.context() as m:

        def boom(_args):  # noqa: ANN001, ANN202
            raise OSError("disk full")

        m.setattr(cli_mod, "cmd_list", boom)
        rc = cli.main(["list"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "错误：OSError: disk full" in err
        assert "数据库" not in err
        assert "Traceback" not in err

    # CAMPUSNET_DB 指向普通文件之下（mkdir 失败）：一行错误退 1，但不再说「数据库损坏」
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_DB", str(blocker / "sub" / "db.sqlite"))
    rc = cli.main(["list"])
    err = capsys.readouterr().err
    assert rc == 1
    assert "错误：" in err
    assert "数据库文件损坏或无法打开" not in err
    assert "数据库" in err
    assert "Traceback" not in err
