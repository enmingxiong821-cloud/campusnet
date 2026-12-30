"""review6 G5_cli 回归：CLI 入口校验、口令解码与菜单数据库损坏兜底。

覆盖本轮确认的 10 条：
- cli-api-1：含 emoji / 假名 / 谚文 / 西里尔的 UTF-8 口令不再被误按 UTF-16 解码
- cli-api-2：bundle --out . 与 cred export --out . --force 不再抛 with_name ValueError
- cli-api-3：令牌文件损坏时 token 命令给一行错误退 1，不甩 traceback
- cli-api-5：failover --target / status / select 端口 1–65535 校验，probe_adapter 兜 OverflowError
- cli-api-6：power off/reboot 的 --delay 负值/超上限按参数错误退 2
- cli-api-7：菜单 handler 在数据库损坏时打印一行说明并继续循环
- cli-api-10：usage --timeout nan/inf/负数/0/超上限按参数错误退 2
- cli-api-11：add --extra 的键和值必须是字符串（与 API 400 同口径）
- cli-api-12：profiles --dir 指向不存在目录 / 普通文件时报错退 2
- cli-api-14：bootstart install 在 getpass 索要密码之前校验 --host/--port
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from campusnet import cli
from campusnet import failover as failover_mod
from campusnet import menu as menu_mod
from campusnet import power as power_mod
from campusnet.cli import account as account_cli
from campusnet.storage import Account, Store

# ───────────── cli-api-1：UTF-8 非白名单字符口令解码 ─────────────


@pytest.mark.parametrize(
    "text",
    [
        "😀😀",
        "pw😀",
        "密码🔑",
        "abc😀",
        "パスワード",
        "비밀번호",
        "пароль",
        "café口令",
    ],
)
def test_decode_passphrase_accepts_non_whitelist_utf8(text: str) -> None:
    """审查 cli-api-1：合法 UTF-8（含 emoji/假名/谚文/西里尔）必须原样返回，
    不能先判『不像』再按无 NUL 的 UTF-16 猜成中文乱码。"""
    raw = text.encode("utf-8")
    assert account_cli._decode_passphrase_bytes(raw) == text


def test_decode_passphrase_utf8_file_read_path(tmp_path: Path) -> None:
    """口令文件入口：emoji 口令按 UTF-8 读回原值。"""
    path = tmp_path / "pf.txt"
    path.write_text("😀口令パス", encoding="utf-8")
    assert account_cli._read_passphrase(str(path), "口令：") == "😀口令パス"


def test_cred_export_import_roundtrip_with_emoji_passphrase(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture, store: Store
) -> None:
    """emoji 口令导出后用同一口令文件导入，账号能还原（往返一致）。"""
    store.add_account(
        Account(name="a", portal_url="http://x/", username="u", password="p")
    )
    passfile = tmp_path / "pf.txt"
    passfile.write_text("😀口令パス🔑", encoding="utf-8")
    exported = tmp_path / "creds.json"
    rc = cli.main(
        ["cred", "export", "--out", str(exported), "--passphrase-file", str(passfile)]
    )
    assert rc == 0, capsys.readouterr().err

    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "other.db"))
    rc = cli.main(
        ["cred", "import", "--file", str(exported), "--passphrase-file", str(passfile)]
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    accounts = Store().list_accounts()
    assert [item.name for item in accounts] == ["a"]


# ───────────── cli-api-2：--out . / '' 路径规范化 ─────────────


@pytest.mark.parametrize("out", [".", ""])
def test_bundle_out_dot_uses_default_zip_name(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture, out: str
) -> None:
    """审查 cli-api-2：--out '.' / '' 不再触发 Path.with_name 的 ValueError。"""
    monkeypatch.chdir(tmp_path)
    rc = cli.main(["bundle", "--out", out, "--events", "1", "--lines", "1"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "Traceback" not in captured.err
    assert (tmp_path / "campusnet-bundle.zip").exists()


@pytest.mark.parametrize("out", [".", ""])
def test_cred_export_out_dot_uses_default_name(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture, store: Store, out: str
) -> None:
    """审查 cli-api-2：cred export --out '.' / '' --force 落到默认文件名。"""
    store.add_account(
        Account(name="a", portal_url="http://x/", username="u", password="p")
    )
    monkeypatch.chdir(tmp_path)
    passfile = tmp_path / "pf.txt"
    passfile.write_text("passphrase-123", encoding="utf-8")
    rc = cli.main(
        [
            "cred",
            "export",
            "--out",
            out,
            "--force",
            "--passphrase-file",
            str(passfile),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert "Traceback" not in captured.err
    assert (tmp_path / "campusnet-credentials.json").exists()


def test_cred_export_out_existing_dir_uses_default_name(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture, store: Store
) -> None:
    """--out 指向已有目录时同样落到该目录下的默认文件名。"""
    store.add_account(
        Account(name="a", portal_url="http://x/", username="u", password="p")
    )
    target_dir = tmp_path / "outdir"
    target_dir.mkdir()
    passfile = tmp_path / "pf.txt"
    passfile.write_text("passphrase-123", encoding="utf-8")
    rc = cli.main(
        [
            "cred",
            "export",
            "--out",
            str(target_dir),
            "--force",
            "--passphrase-file",
            str(passfile),
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    assert (target_dir / "campusnet-credentials.json").exists()


# ───────────── cli-api-3：令牌文件损坏 ─────────────


def test_token_command_reports_broken_token_file_cleanly(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """令牌文件内容过短时 ApiAuth 抛 RuntimeError，token 命令按一行错误退 1。"""
    token_file = tmp_path / "api-token.txt"
    token_file.write_text("short", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_API_TOKEN_FILE", str(token_file))
    rc = cli.main(["token"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Traceback" not in captured.err
    assert "令牌" in captured.err
    assert captured.out.strip() == ""


# ───────────── cli-api-5：failover 探测目标端口校验 ─────────────


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("1.1.1.1:443", ("1.1.1.1", 443)),
        ("example.com", ("example.com", 443)),
        ("www.baidu.com:8443", ("www.baidu.com", 8443)),
        ("127.0.0.1:1", ("127.0.0.1", 1)),
        ("127.0.0.1:65535", ("127.0.0.1", 65535)),
    ],
)
def test_failover_parse_target_valid(target: str, expected: tuple[str, int]) -> None:
    assert failover_mod.parse_target(target) == expected


@pytest.mark.parametrize(
    "target",
    [
        "127.0.0.1:70000",
        "127.0.0.1:-1",
        "127.0.0.1:0",
        "host:abc",
        "host:",
        ":443",
        "",
    ],
)
def test_failover_parse_target_rejects_bad_port_or_host(target: str) -> None:
    """端口越界/非数字、主机为空都抛参数错，不再静默回绕到别的端口。"""
    with pytest.raises(failover_mod.FailoverError):
        failover_mod.parse_target(target)


def test_failover_probe_adapter_rejects_out_of_range_port(monkeypatch) -> None:
    """probe_adapter 直接调用时也拒绝越界端口，不把 70000 回绕成 4464。"""
    called: list = []
    monkeypatch.setattr(
        failover_mod.socket, "getaddrinfo", lambda *a, **k: called.append(a)
    )
    adapter = failover_mod.Adapter(name="loop", ip="127.0.0.1")
    for port in (70000, -1, 0):
        result = failover_mod.probe_adapter(adapter, host="127.0.0.1", port=port)
        assert result["ok"] is False and "1–65535" in result["error"]
    assert called == []


def test_failover_probe_adapter_catches_overflowerror(monkeypatch) -> None:
    """Linux 上超大端口 getaddrinfo 抛 OverflowError，probe_adapter 要兜住。"""

    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise OverflowError("port must be 0-65535")

    monkeypatch.setattr(failover_mod.socket, "getaddrinfo", boom)
    adapter = failover_mod.Adapter(name="loop", ip="127.0.0.1")
    result = failover_mod.probe_adapter(adapter, host="127.0.0.1", port=443)
    assert result["ok"] is False and "解析" in result["error"]


def test_failover_status_and_select_reject_bad_target(monkeypatch) -> None:
    monkeypatch.setattr(failover_mod, "adapters", lambda include_virtual=False: [])
    with pytest.raises(failover_mod.FailoverError):
        failover_mod.status(probe=True, target="127.0.0.1:70000")
    with pytest.raises(failover_mod.FailoverError):
        failover_mod.select(target="127.0.0.1:70000")


@pytest.mark.parametrize("target", ["127.0.0.1:70000", "127.0.0.1:-1", "host:abc"])
def test_failover_cli_rejects_bad_target_before_store(
    monkeypatch, capsys: pytest.CaptureFixture, target: str
) -> None:
    """CLI 入口在提权/建库之前按参数错误退 2，不把越界端口透传给探测。"""
    monkeypatch.setattr(
        failover_mod,
        "adapters",
        lambda *a, **k: pytest.fail("参数非法时不应探测出口"),
    )
    rc = cli.main(["failover", "--target", target])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--target" in captured.err and "1–65535" in captured.err
    assert "Traceback" not in captured.err


# ───────────── cli-api-6：power --delay 校验 ─────────────


@pytest.mark.parametrize("action", ["off", "reboot"])
@pytest.mark.parametrize("delay", ["-5", "-1", "315360001", "99999999999999999999"])
def test_power_rejects_bad_delay_before_command(
    capsys: pytest.CaptureFixture, action: str, delay: str
) -> None:
    """审查 cli-api-6：负延迟/超上限按参数错误退 2，dry-run 也不打印 /t 0。"""
    rc = cli.main(["power", action, "--delay", delay, "--dry-run"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--delay" in captured.err
    assert captured.out == ""
    assert "Traceback" not in captured.err


@pytest.mark.parametrize("action", ["off", "reboot"])
def test_power_accepts_boundary_delay_dry_run(
    capsys: pytest.CaptureFixture, action: str
) -> None:
    for delay in ("0", str(power_mod.MAX_SHUTDOWN_DELAY)):
        rc = cli.main(["power", action, "--delay", delay, "--dry-run"])
        captured = capsys.readouterr()
        assert rc == 0 and "[试运行]" in captured.out
        assert "Traceback" not in captured.err


# ───────────── cli-api-7：菜单数据库损坏兜底 ─────────────


def _corrupt_db(tmp_path: Path, monkeypatch) -> Path:
    db = tmp_path / "corrupt.db"
    db.write_bytes(b"this is not a sqlite database file")
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "unit-test-obf-key")
    return db


def test_menu_configure_notify_corrupt_db_reports_cleanly(
    tmp_path: Path, monkeypatch
) -> None:
    _corrupt_db(tmp_path, monkeypatch)
    lines: list[str] = []
    rc = menu_mod.configure_notify(lambda prompt="": "", lines.append)
    text = "\n".join(lines)
    assert rc == 1
    assert "数据库文件损坏或无法打开" in text


def test_menu_guided_add_corrupt_db_reports_cleanly(
    tmp_path: Path, monkeypatch
) -> None:
    _corrupt_db(tmp_path, monkeypatch)
    from campusnet import discovery as discovery_mod

    monkeypatch.setattr(
        discovery_mod,
        "discover",
        lambda *a, **k: {"candidates": [{"vendor": "x", "url": "http://x/"}]},
    )
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "pw")
    answers = iter(["我的号", "20240001"])
    lines: list[str] = []
    rc = menu_mod.guided_add(lambda prompt="": next(answers), lines.append)
    text = "\n".join(lines)
    assert rc == 1
    assert "数据库文件损坏或无法打开" in text


def test_menu_run_menu_survives_corrupt_db_handler(
    tmp_path: Path, monkeypatch
) -> None:
    """选「配置失败通知」时库坏不把菜单带崩成 traceback，回到循环后正常退出。"""
    _corrupt_db(tmp_path, monkeypatch)
    position = menu_mod.index_of("配置失败通知")
    assert position > 0
    choices = iter([str(position), "", "0"])
    lines: list[str] = []
    rc = menu_mod.run_menu(lambda prompt="": next(choices), lines.append)
    text = "\n".join(lines)
    assert rc == 0
    assert "数据库文件损坏或无法打开" in text
    assert "Traceback" not in text


# ───────────── cli-api-10：usage --timeout 校验 ─────────────


@pytest.mark.parametrize("value", ["nan", "inf", "-5", "0", "601"])
def test_usage_rejects_bad_timeout_before_network(
    monkeypatch, capsys: pytest.CaptureFixture, value: str
) -> None:
    """审查 cli-api-10：nan/inf/负数/0/超上限按参数错误退 2，不报成门户连不上。"""
    from campusnet import usage as usage_mod

    called: list = []
    monkeypatch.setattr(
        usage_mod,
        "collect_all",
        lambda *a, **k: called.append(("collect", a, k)) or {"ok": True, "items": []},
    )
    monkeypatch.setattr(
        usage_mod,
        "sample",
        lambda *a, **k: called.append(("sample", a, k)) or {"ok": True, "items": []},
    )
    rc = cli.main(["usage", "--timeout", value])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--timeout" in captured.err
    assert "Traceback" not in captured.err
    assert called == []


def test_usage_passes_valid_timeout_to_collect(
    monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import usage as usage_mod

    seen: dict = {}

    def fake_collect(store, account_id=0, timeout=6.0):  # noqa: ANN001, ANN202
        seen["timeout"] = timeout
        return {"ok": True, "items": []}

    monkeypatch.setattr(usage_mod, "collect_all", fake_collect)
    rc = cli.main(["usage", "--timeout", "2.5", "--json"])
    assert rc == 0 and seen["timeout"] == 2.5


# ───────────── cli-api-11：add --extra 值类型校验 ─────────────


@pytest.mark.parametrize(
    "extra",
    [
        '{"k": 1}',
        '{"k": true}',
        '{"k": null}',
        '{"k": ["a"]}',
        '{"v": {"a": 2}}',
    ],
)
def test_add_extra_rejects_non_string_values(
    capsys: pytest.CaptureFixture, extra: str
) -> None:
    """审查 cli-api-11：与 API 400 同口径，键和值必须是字符串；不落库。"""
    rc = cli.main(
        [
            "add",
            "--name",
            "n",
            "--portal",
            "http://x/",
            "--username",
            "u",
            "--password",
            "p",
            "--extra",
            extra,
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "--extra" in captured.err and "字符串" in captured.err
    assert Store().list_accounts() == []


def test_add_extra_accepts_string_values(
    capsys: pytest.CaptureFixture, tmp_db: Path
) -> None:
    rc = cli.main(
        [
            "add",
            "--name",
            "n",
            "--portal",
            "http://x/",
            "--username",
            "u",
            "--password",
            "p",
            "--extra",
            json.dumps({"k": "1", "v": "abc"}),
        ]
    )
    assert rc == 0, capsys.readouterr().err
    accounts = Store(tmp_db).list_accounts()
    assert accounts and accounts[0].extra_fields == {"k": "1", "v": "abc"}


# ───────────── cli-api-12：profiles --dir 校验 ─────────────


def test_profiles_rejects_missing_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    missing = tmp_path / "no_such_dir_xyz"
    rc = cli.main(["profiles", "--dir", str(missing), "--validate"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "--dir" in captured.err
    assert captured.out == ""


def test_profiles_rejects_file_as_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    afile = tmp_path / "rules.txt"
    afile.write_text("not a dir", encoding="utf-8")
    rc = cli.main(["profiles", "--dir", str(afile), "--validate"])
    captured = capsys.readouterr()
    assert rc == 2 and "--dir" in captured.err
    assert captured.out == ""


def test_profiles_accepts_existing_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    rc = cli.main(["profiles", "--dir", str(rules), "--validate"])
    assert rc == 0


# ───────────── cli-api-14：bootstart install 先校验参数再要密码 ─────────────


def test_bootstart_install_validates_port_before_getpass(
    monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-14：--port 70000 在索要 Windows 账户密码之前就按参数错误退 2。"""
    from campusnet import bootstart as bootstart_mod

    monkeypatch.setattr(bootstart_mod, "platform_name", lambda: "windows")

    def no_getpass(prompt: str = "") -> str:
        raise AssertionError("参数无效时不该索要密码")

    monkeypatch.setattr("getpass.getpass", no_getpass)
    monkeypatch.setattr(
        bootstart_mod,
        "install",
        lambda *a, **k: pytest.fail("参数无效时不该调用 install"),
    )
    rc = cli.main(["bootstart", "install", "--mode", "task", "--port", "70000"])
    captured = capsys.readouterr()
    assert rc == 2
    assert "启动参数无效" in captured.err
    assert "Traceback" not in captured.err


def test_bootstart_install_validates_host_before_getpass(
    monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import bootstart as bootstart_mod

    monkeypatch.setattr(bootstart_mod, "platform_name", lambda: "windows")
    monkeypatch.setattr(
        "getpass.getpass",
        lambda prompt="": pytest.fail("参数无效时不该索要密码"),
    )
    rc = cli.main(
        ["bootstart", "install", "--mode", "task", "--host", "not-an-ip", "--port", "2268"]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "启动参数无效" in captured.err


# ───────────── 既有无 BOM UTF-16 行为保持 ─────────────


def test_decode_passphrase_keeps_bomless_utf16_behavior() -> None:
    """回归护栏：修 cli-api-1 后，无 BOM UTF-16 与 GBK 仍按原样解对。"""
    decode = account_cli._decode_passphrase_bytes
    assert decode("口令".encode("utf-16-le")) == "口令"
    assert decode("口令".encode("utf-16-be")) == "口令"
    assert decode("口令".encode("gbk")) == "口令"
    assert decode("pw".encode("utf-16-le")) == "pw"
