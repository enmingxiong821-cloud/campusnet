"""review9 G3_cli 回归测试。

覆盖 cli-api-4（speedtest 多开关顺序对齐 API）/ cli-api-7（failover --target
空串回落默认）/ cli-api-8（logout --pause 越界退 2）/ storage-config-2（cred
import 口令校验前移、--dry-run 只读），以及跨组顺手项 cli-api-9（usage --summary
文本打印 note）与 frontend-web-3（failover --restore 文案点明 missing 是接口
索引）。全部用临时目录与桩，不依赖真实网络、固定端口或 Windows 文件锁。
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from campusnet import cli, crypto
from campusnet import credentials as cred_mod
from campusnet.paths import SCHEMA_PATH
from campusnet.storage import Account, Store

# ───────────────────────── cli-api-4：speedtest 分支顺序对齐 API ─────────────────────────


def _install_speedtest_stubs(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, tuple, dict]]:
    from campusnet import speedup as sp

    calls: list[tuple[str, tuple, dict]] = []

    def _down(kwargs: dict, kind: str) -> dict:
        return {
            "ok": True,
            "mbps": 100.0,
            "bytes": 10_000_000,
            "seconds": kwargs.get("seconds", 1.0),
            "streams": kwargs.get("streams", 4),
            "url": "https://down.example/a",
            "urls": ["https://down.example/a"],
            "errors": [],
            "kind_hint": kind,
        }

    def download(kind: str):
        def fake(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
            calls.append((kind, args, kwargs))
            return _down(kwargs, kind)

        return fake

    def upload_result(kind: str):
        def fake(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
            calls.append((kind, args, kwargs))
            return {
                "ok": True,
                "mbps": 66.0,
                "bytes": 20_000_000,
                "seconds": kwargs.get("seconds", 1.0),
                "streams": kwargs.get("streams", 4),
                "url": "https://speed.cloudflare.com/__up",
                "urls": ["https://speed.cloudflare.com/__up"],
                "errors": [],
                "upload": True,
            }

        return fake

    def fake_ipv6(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        calls.append(("speedtest_ipv6", args, kwargs))
        result = _down(kwargs, "speedtest_ipv6")
        result["ipv6"] = True
        return result

    def fake_bound(bind, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append(("speedtest_bound", (bind, *args), kwargs))
        result = _down(kwargs, "speedtest_bound")
        result["bind"] = {"name": "以太网", "ip": "10.0.0.2"}
        return result

    def fake_interfaces(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        calls.append(("speedtest_interfaces", args, kwargs))
        return {
            "ok": True,
            "mbps": 120.0,
            "best": {"name": "WLAN", "ip": "10.1.0.2", "ok": True, "mbps": 120.0},
            "interfaces": [
                {"name": "WLAN", "ip": "10.1.0.2", "ok": True, "mbps": 120.0, "errors": []},
            ],
        }

    def fake_bloat(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        calls.append(("bufferbloat", args, kwargs))
        return {
            "ok": True,
            "idle_ms": 10.0,
            "loaded_ms": 30.0,
            "bloat_ms": 20.0,
            "grade": "B",
            "speed_mbps": 50.0,
            "errors": [],
        }

    def fake_squeeze(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        calls.append(("speedtest_squeeze", args, kwargs))
        result = _down(kwargs, "speedtest_squeeze")
        result["ramp"] = []
        return result

    monkeypatch.setattr(sp, "speedtest_upload", upload_result("speedtest_upload"))
    monkeypatch.setattr(sp, "speedtest_ipv6", fake_ipv6)
    monkeypatch.setattr(sp, "speedtest_bound", fake_bound)
    monkeypatch.setattr(sp, "speedtest_interfaces", fake_interfaces)
    monkeypatch.setattr(sp, "bufferbloat", fake_bloat)
    monkeypatch.setattr(sp, "speedtest_squeeze", fake_squeeze)
    for name in ("speedtest_auto", "speedtest_multi", "speedtest"):
        monkeypatch.setattr(sp, name, download(name))
    return calls


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (["--upload", "--ipv6"], ["speedtest_upload"]),
        (["--both", "--bind", "以太网"], ["speedtest_auto", "speedtest_upload"]),
        (["--per-interface", "--both"], ["speedtest_auto", "speedtest_upload"]),
        (["--bind", "以太网", "--upload"], ["speedtest_upload"]),
        (["--both", "--ipv6"], ["speedtest_auto", "speedtest_upload"]),
        (["--ipv6", "--per-interface"], ["speedtest_ipv6"]),
        (["--per-interface", "--bind", "以太网"], ["speedtest_interfaces"]),
        (["--bufferbloat", "--max"], ["bufferbloat"]),
        (["--max", "--multi"], ["speedtest_squeeze"]),
        (["--multi"], ["speedtest_multi"]),
    ],
)
def test_speedtest_flag_precedence_matches_api(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    flags: list[str],
    expected: list[str],
) -> None:
    """同样组合在 CLI 与 API（both→upload→ipv6→per_interface→bind→bufferbloat
    →max→multi→url→auto）跑同一个分支。"""
    calls = _install_speedtest_stubs(monkeypatch)
    rc = cli.main(["speedtest", "--seconds", "1", *flags])
    capsys.readouterr()
    assert rc == 0
    assert [name for name, _args, _kwargs in calls] == expected


# ───────────────────────── cli-api-7：failover --target 空串回落默认 ─────────────────────────


def _adapter_item() -> dict:
    return {
        "name": "以太网",
        "ip": "10.0.0.5",
        "gateway": "10.0.0.1",
        "index": 1,
        "metric": 25,
        "is_virtual": False,
        "health": {},
    }


def test_failover_target_empty_and_missing_fall_back_to_default(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import failover as failover_mod
    from campusnet.cli import net as net_mod

    seen: list[str] = []

    def fake_status(*, probe=False, target=failover_mod.DEFAULT_PROBE_TARGET, include_virtual=False):  # noqa: ANN001, ANN202
        seen.append(target)
        return {"adapters": [_adapter_item()], "target": target}

    monkeypatch.setattr(net_mod, "_failover_needs_elevation", lambda args: False)
    monkeypatch.setattr(failover_mod, "status", fake_status)

    for argv in (
        ["failover"],
        ["failover", "--target", ""],
        ["failover", "--target", "   "],
    ):
        rc = cli.main(argv)
        capsys.readouterr()
        assert rc == 0
        assert seen[-1] == failover_mod.DEFAULT_PROBE_TARGET
        assert "1.1.1.1" not in seen[-1]

    rc = cli.main(["failover", "--target", "example.com:8443"])
    capsys.readouterr()
    assert rc == 0 and seen[-1] == "example.com:8443"


def test_failover_default_probe_target_is_not_hardcoded_1111() -> None:
    """审查 review10 fix-regressions-4：只断言默认探测目标行为，不做全文件禁词 grep。

    旧用例对 cli/net.py 整个文件 `assert "1.1.1.1" not in source`——连解释「旧默认
    1.1.1.1 已删」的注释/文档串都会假红；真正的行为契约是默认探测目标不含 1.1.1.1。
    """
    from campusnet import failover as failover_mod

    assert failover_mod.DEFAULT_PROBE_TARGET != "1.1.1.1"
    assert "1.1.1.1" not in failover_mod.DEFAULT_PROBE_TARGET


# ───────────────────────── cli-api-8：logout --pause 越界退 2 ─────────────────────────


def _forbid_logout(monkeypatch: pytest.MonkeyPatch) -> list:
    from campusnet import logout as logout_mod

    calls: list = []

    def fake_logout(account, store=None, pause_seconds=logout_mod.DEFAULT_PAUSE_SECONDS, **kw):  # noqa: ANN001, ANN202
        calls.append(pause_seconds)
        return {"ok": True, "message": "已注销", "pause_until": None}

    monkeypatch.setattr(logout_mod, "logout_account", fake_logout)
    return calls


@pytest.mark.parametrize("value", ["-5", "-1", "604801", "9999999999"])
def test_logout_pause_out_of_range_exits_2_without_touching_store(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    tmp_path: Path,
    value: str,
) -> None:
    from campusnet import logout as logout_mod

    db = tmp_path / "no_store.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    calls = _forbid_logout(monkeypatch)

    rc = cli.main(["logout", "--account", "1", "--pause", value])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--pause" in captured.err and value in captured.err
    assert calls == []
    assert not db.exists(), "参数错误不应先建 Store / 数据库"
    assert 0 <= logout_mod.MAX_PAUSE_SECONDS


def test_logout_pause_out_of_range_json_outputs_ok_false(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, tmp_path: Path
) -> None:
    db = tmp_path / "no_store_json.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    calls = _forbid_logout(monkeypatch)

    rc = cli.main(["logout", "--account", "1", "--pause", "-5", "--json"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--pause" in captured.err
    payload = json.loads(captured.out)
    assert payload["ok"] is False and "--pause" in payload["error"]
    assert calls == [] and not db.exists()


def test_logout_pause_boundaries_still_accepted(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import bind as bind_mod
    from campusnet import logout as logout_mod

    store = Store()
    account = Account(
        name="宿舍",
        portal_url="http://10.0.0.1/eportal/portal/login",
        username="20240001",
        password="secret",
    )
    aid = store.add_account(account)
    calls = _forbid_logout(monkeypatch)
    monkeypatch.setattr(bind_mod, "resolve", lambda interface, platform=None: ("", "default"))

    rc = cli.main(["logout", "--account", str(aid), "--pause", "0"])
    capsys.readouterr()
    assert rc == 0 and calls[-1] == 0

    rc = cli.main(["logout", "--account", str(aid), "--pause", str(logout_mod.MAX_PAUSE_SECONDS)])
    captured = capsys.readouterr()
    assert rc == 0 and calls[-1] == logout_mod.MAX_PAUSE_SECONDS
    assert "未暂停自动重连" not in captured.out

    rc = cli.main(["logout", "--account", str(aid)])
    capsys.readouterr()
    assert rc == 0 and calls[-1] == logout_mod.DEFAULT_PAUSE_SECONDS


# ───────────────────────── storage-config-2：cred import 先验口令、dry-run 只读 ─────────────────────────


def _export_files(
    tmp_path: Path,
    records: list[dict],
    passphrase: str = "correct-pw",
) -> tuple[Path, Path]:
    plain = json.dumps({"accounts": records}, ensure_ascii=False).encode("utf-8")
    envelope = crypto.encrypt_blob(plain, passphrase, iterations=1000)
    envelope["kind"] = cred_mod.KIND
    export_path = tmp_path / "export.json"
    cred_mod.write_export(envelope, export_path)
    pw_path = tmp_path / "pw.txt"
    pw_path.write_text(passphrase + "\n", encoding="utf-8")
    return export_path, pw_path


def _record(name: str, username: str) -> dict:
    return {
        "name": name,
        "portal_url": "http://10.0.0.1/eportal/portal/login",
        "username": username,
        "password": "secret",
    }


def _make_old_db(path: Path) -> None:
    """按 schema.sql 建库但 user_version 保持 0（review8 之前的旧库形态）。"""
    conn = sqlite3.connect(path)
    schema = SCHEMA_PATH.read_text(encoding="utf-8")
    conn.executescript(schema.replace("PRAGMA journal_mode = WAL;", ""))
    conn.execute("INSERT INTO settings VALUES ('legacy', '42')")
    conn.commit()
    conn.close()


def test_cred_dry_run_zero_byte_db_reports_created_and_keeps_file_untouched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 review10 tests-quality-2：0 字节库走 existing_accounts 的 no-such-table 分支。

    空库上 --dry-run 要按「没有已有账号」比较出新增计数，且整个文件（字节/大小）
    一个字节都不能被写。
    """
    db = tmp_path / "zero.db"
    db.write_bytes(b"")
    before = db.read_bytes()
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, pw_path = _export_files(
        tmp_path, [_record("宿舍", "20240001"), _record("图书馆", "20240002")]
    )

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--dry-run", "--passphrase-file", str(pw_path)]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "试运行" in out and "新增 2 个" in out and "更新 0 个" in out
    assert db.read_bytes() == before, "--dry-run 不能写入 0 字节库"
    assert db.stat().st_size == 0
    for suffix in ("-wal", "-shm", "-journal"):
        assert not Path(f"{db}{suffix}").exists(), f"--dry-run 不应留下 {suffix} 旁挂文件"


def test_cred_dry_run_db_without_accounts_table_reports_created_and_keeps_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 review10 tests-quality-2：只有无关表的库同样按空映射比较，不改库内容。"""
    db = tmp_path / "unrelated.db"
    conn = sqlite3.connect(db)
    try:
        conn.execute("CREATE TABLE misc (k TEXT, v TEXT)")
        conn.execute("INSERT INTO misc VALUES ('a', 'b')")
        conn.commit()
    finally:
        conn.close()
    before = db.read_bytes()
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, pw_path = _export_files(tmp_path, [_record("宿舍", "20240001")])

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--dry-run", "--passphrase-file", str(pw_path)]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "试运行" in out and "新增 1 个" in out and "更新 0 个" in out
    assert db.read_bytes() == before, "--dry-run 不能改写无关表库"
    conn = sqlite3.connect(db)
    try:
        rows = conn.execute("SELECT k, v FROM misc").fetchall()
    finally:
        conn.close()
    assert rows == [("a", "b")]


def test_cred_dry_run_corrupt_db_fails_readably_without_touching_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 review10 tests-quality-2：损坏库上的 --dry-run 给出可读错误且不改文件。

    existing_accounts 目前只把 OperationalError 归为 ExportError；损坏库抛的是
    sqlite3.DatabaseError，由 cli.main 顶层兜成 exit=1 的「数据库文件损坏或无法打开」。
    这里允许两种可读出口（rc=2 导入失败 / rc=1 库损坏），只要求不甩 traceback、不动库。
    """
    db = tmp_path / "corrupt.db"
    db.write_bytes(b"this is not a sqlite database file" * 40)
    before = db.read_bytes()
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, pw_path = _export_files(tmp_path, [_record("宿舍", "20240001")])

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--dry-run", "--passphrase-file", str(pw_path)]
    )
    captured = capsys.readouterr()
    assert rc in (1, 2)
    err = captured.err
    assert (
        "导入失败" in err or "数据库文件损坏" in err or "读不到现有数据库" in err
    ), f"损坏库要给出可读错误：{err!r}"
    assert "Traceback" not in err
    assert db.read_bytes() == before


def test_cred_dry_run_missing_db_creates_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    db = tmp_path / "missing.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, pw_path = _export_files(tmp_path, [_record("宿舍", "20240001")])

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--dry-run", "--passphrase-file", str(pw_path)]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "试运行" in out and "新增 1 个" in out
    assert not db.exists(), "--dry-run 不应在磁盘上建库"


def test_cred_wrong_passphrase_missing_db_creates_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    db = tmp_path / "missing_wrong_pw.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, _ = _export_files(tmp_path, [_record("宿舍", "20240001")], passphrase="right-pw")
    wrong_pw = tmp_path / "wrong.txt"
    wrong_pw.write_text("wrong-pw\n", encoding="utf-8")

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--dry-run", "--passphrase-file", str(wrong_pw)]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "导入失败" in captured.err and "口令不对" in captured.err
    assert not db.exists(), "错误口令不应建库"


def test_cred_dry_run_on_old_db_keeps_user_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    db = tmp_path / "old.db"
    _make_old_db(db)
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, pw_path = _export_files(tmp_path, [_record("宿舍", "20240001")])

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--dry-run", "--passphrase-file", str(pw_path)]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "试运行" in out and "新增 1 个" in out

    conn = sqlite3.connect(db)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0
        assert conn.execute("SELECT value FROM settings WHERE key='legacy'").fetchone()[0] == "42"
    finally:
        conn.close()


def test_cred_wrong_passphrase_does_not_migrate_old_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    db = tmp_path / "old_wrong.db"
    _make_old_db(db)
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, _ = _export_files(tmp_path, [_record("宿舍", "20240001")], passphrase="right-pw")
    wrong_pw = tmp_path / "wrong.txt"
    wrong_pw.write_text("wrong-pw\n", encoding="utf-8")

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--passphrase-file", str(wrong_pw)]
    )
    captured = capsys.readouterr()
    assert rc == 2 and "口令不对" in captured.err

    conn = sqlite3.connect(db)
    try:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    finally:
        conn.close()


def test_cred_dry_run_existing_db_compares_without_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    db = tmp_path / "existing.db"
    existing = Store(db)
    existing.add_account(
        Account(
            name="宿舍",
            portal_url="http://10.0.0.1/eportal/portal/login",
            username="20240001",
            password="old",
        )
    )
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, pw_path = _export_files(
        tmp_path, [_record("宿舍", "20240001"), _record("图书馆", "20240002")]
    )

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--dry-run", "--passphrase-file", str(pw_path)]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "更新 1 个" in out and "新增 1 个" in out

    conn = sqlite3.connect(db)
    try:
        assert conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 1
        assert conn.execute("SELECT name FROM accounts").fetchone()[0] == "宿舍"
    finally:
        conn.close()


def test_cred_import_without_dry_run_still_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    db = tmp_path / "fresh.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    export_path, pw_path = _export_files(tmp_path, [_record("宿舍", "20240001")])

    rc = cli.main(
        ["cred", "import", "--file", str(export_path), "--passphrase-file", str(pw_path)]
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert "新增 1 个" in out and "试运行" not in out
    assert db.exists()
    names = [item.name for item in Store(db).list_accounts()]
    assert names == ["宿舍"]


# ───────────────────────── 跨组顺手：cli-api-9 usage --summary note ─────────────────────────


def test_usage_summary_text_prints_truncation_note(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import usage as usage_mod

    note = "每账号只保留最近 2 条用量样本，今日增量只覆盖 window_start 之后；调大 max_usage_samples 可保留更早基线"
    fake = {
        "ok": True,
        "since": "2027-01-01 00:00:00",
        "truncated": True,
        "retention_samples": 2,
        "note": note,
        "items": [
            {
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
        ],
    }
    monkeypatch.setattr(usage_mod, "daily_usage", lambda store, account_id=0: fake)

    rc = cli.main(["usage", "--summary"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "宿舍" in out
    assert note in out, "被保留窗口截断时文本输出也要给出 note 提示"


# ───────────────────────── 跨组顺手：frontend-web-3 restore 文案点明接口索引 ─────────────────────────


def test_failover_restore_text_clarifies_missing_are_interface_indices(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import failover as failover_mod
    from campusnet.cli import net as net_mod

    monkeypatch.setattr(net_mod, "_failover_needs_elevation", lambda args: False)
    monkeypatch.setattr(
        failover_mod,
        "restore",
        lambda store, dry_run=False: {"restored": [], "missing": ["12", "7"], "message": ""},
    )

    rc = cli.main(["failover", "--restore"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "12, 7" in out
    assert "接口索引" in out, "missing 的元素是 InterfaceIndex 字符串，不能称作网卡名"
    assert "网卡恢复后请重新执行 failover --restore" in out
