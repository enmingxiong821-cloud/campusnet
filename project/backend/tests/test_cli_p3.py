"""审查 P3 回归：paths / CLI 的 --json 一致性、退出码与 add 校验（D 组）。

覆盖 P3-25（CAMPUSNET_DB 展开与去空白）、P3-30（--json 被忽略 / 分支退出码相反）、
P3-31（CLI add 与 HTTP 创建账号校验对齐）、P3-33（portal-report --replay 缺文件）、
P3-34（wifi --connect 透传 --min-signal / --no-prefer-5g）。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from campusnet import cli
from campusnet import paths as paths_mod
from campusnet.storage import Account, Store


def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Store:
    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "p3.db"))
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "unit-test-obf-key")
    return Store()


# ---------- P3-25 paths ----------


def test_db_path_expands_tilde_and_strips(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CAMPUSNET_DB", "  ~/campusnet-p3.db  ")
    path = paths_mod.db_path()
    assert path == Path.home() / "campusnet-p3.db"
    assert not str(path).startswith("~")


def test_token_and_lock_paths_strip_and_expand(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "x.db"))
    monkeypatch.setenv("CAMPUSNET_API_TOKEN_FILE", " ~/tok ")
    monkeypatch.setenv("CAMPUSNET_INSTANCE_LOCK_FILE", " ~/inst.lock ")
    assert paths_mod.api_token_path() == Path.home() / "tok"
    assert paths_mod.instance_lock_path() == Path.home() / "inst.lock"


# ---------- P3-30 speedtest --history / --clear-history 尊重 --json ----------


def test_speedtest_history_and_clear_respect_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    store = _isolated(tmp_path, monkeypatch)
    store.add_speed_test({"kind": "download", "mbps": 100.0, "url": "https://a"})

    rc = cli.main(["speedtest", "--history", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["ok"] is True
    assert payload["items"][0]["mbps"] == 100.0

    rc = cli.main(["speedtest", "--clear-history", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload == {"ok": True, "cleared": 1}
    assert Store().list_speed_tests() == []


# ---------- P3-30 ddns --configure --json ----------


def test_ddns_configure_respects_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import ddns as ddns_mod

    _isolated(tmp_path, monkeypatch)
    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")

    rc = cli.main(
        [
            "ddns", "--configure", "--domain", "home.example.com",
            "--zone", "zone1", "--json",
        ]
    )
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 0 and payload["ok"] is True and payload["configured"] is True
    assert payload["domains"] == ["home.example.com"] and payload["zone_set"] is True
    assert payload["token_set"] is True
    assert "tok-1" not in out and "obf:" not in out

    # 缺 zone：仍然退 2，stdout 给出结构化 missing，stderr 保留原来的中文提示。
    # 上次保存的令牌会保留（token 没传 = 不改），所以这里只缺 --zone。
    monkeypatch.delenv("CAMPUSNET_DDNS_TOKEN", raising=False)
    rc = cli.main(["ddns", "--configure", "--domain", "home.example.com", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 2 and payload["ok"] is False and payload["configured"] is False
    assert payload["token_set"] is True
    assert any("--zone" in item for item in payload["missing"])
    assert "缺少" in captured.err


# ---------- P3-30 / P3-34 wifi ----------


def test_wifi_connect_passes_min_signal_and_prefer_5g_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import wifi as wifi_mod

    seen: dict = {}

    def fake_best(patterns, connect_wait=30.0, min_signal=0, prefer_5g=True):  # noqa: ANN001, ANN202
        seen.update(
            patterns=list(patterns), min_signal=min_signal, prefer_5g=prefer_5g
        )
        return wifi_mod.WifiCheck(True, "已连接校园网（CAMPUS）", "CAMPUS")

    monkeypatch.setattr(wifi_mod, "connect_best", fake_best)
    rc = cli.main(
        ["wifi", "--connect", "CAMPUS", "--min-signal", "70", "--no-prefer-5g", "--json"]
    )
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["ok"] is True and payload["ssid"] == "CAMPUS"
    assert seen == {"patterns": ["CAMPUS"], "min_signal": 70, "prefer_5g": False}


def test_wifi_best_respects_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import wifi as wifi_mod

    monkeypatch.setattr(
        wifi_mod,
        "connect_best",
        lambda patterns, connect_wait=30.0, min_signal=0, prefer_5g=True: wifi_mod.WifiCheck(
            False, "没有已保存的无线配置，无法自动连接"
        ),
    )
    rc = cli.main(["wifi", "--best", "CAMPUS", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["ok"] is False
    assert "没有已保存的无线配置" in payload["detail"]


# ---------- P3-30 无数据分支退出码与 --json 一致 ----------


def test_usage_json_without_accounts_returns_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _isolated(tmp_path, monkeypatch)
    rc = cli.main(["usage", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["items"] == []

    rc = cli.main(["usage"])
    out = capsys.readouterr().out
    assert rc == 0 and "没有已配置账号" in out


def test_usage_rejects_negative_account(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """cli-api-9 收尾：--account 负数与 API 同口径拒绝（退出 2），不按负 ID 过滤。"""
    _isolated(tmp_path, monkeypatch)
    rc = cli.main(["usage", "--account", "-1"])
    err = capsys.readouterr().err
    assert rc == 2 and "--account" in err


def test_quality_history_json_empty_returns_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _isolated(tmp_path, monkeypatch)
    rc = cli.main(["quality", "--history", "5", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["ok"] is True and payload["samples"] == []


def test_failover_json_empty_returns_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import failover

    monkeypatch.setattr(failover, "status", lambda **kwargs: {"adapters": []})
    rc = cli.main(["failover", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["adapters"] == []


# ---------- P3-30 提权提示不污染 --json 的 stdout ----------


def test_relaunch_elevated_json_notice_goes_to_stderr(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    import subprocess as subprocess_mod
    import sys

    from campusnet.cli import net as net_mod

    log = tmp_path / "campusnet_tune_elevated.log"
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/powershell")
    monkeypatch.setattr(sys, "argv", ["run.py", "tune", "--fix", "--json"])

    class _Proc:
        returncode = 0

    def fake_run(cmd, timeout=None, **kwargs):  # noqa: ANN001, ANN003, ANN202
        log.write_text('[{"ok": true}]\n', encoding="utf-8")
        return _Proc()

    monkeypatch.setattr(subprocess_mod, "run", fake_run)
    rc = net_mod._relaunch_elevated("campusnet_tune_elevated.log", "tune", as_json=True)
    captured = capsys.readouterr()
    assert rc == 0
    assert "需要管理员权限" in captured.err and "需要管理员权限" not in captured.out
    assert json.loads(captured.out) == [{"ok": True}]


# ---------- P3-33 portal-report --replay 缺文件 ----------


def test_portal_report_replay_missing_file_returns_two(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    rc = cli.main(["portal-report", "--replay", str(tmp_path / "missing.html")])
    captured = capsys.readouterr()
    assert rc == 2
    assert "读不到" in captured.err
    assert "Traceback" not in captured.err + captured.out


# ---------- P3-31 add 字段校验与 API 对齐 ----------


def _add_argv(extra: list[str]) -> list[str]:
    return [
        "add", "--name", "x", "--portal", "http://10.0.0.1/login",
        "--username", "u", "--password", "p",
    ] + extra


@pytest.mark.parametrize(
    "extra,needle",
    [
        (["--portal", "example.com"], "http://"),
        # 审查 cli-api-7：只查 scheme 不查 netloc 会放行无主机的门户地址
        (["--portal", "http:"], "http://"),
        (["--portal", "http://"], "http://"),
        (["--probe", "ftp://x/probe"], "探活地址"),
        (["--probe", "http://"], "探活地址"),
        (["--iface", "a" * 65], "网卡名"),
        (["--iface", "eth0\nx"], "网卡名"),
        (["--max-retries", "0"], "max-retries"),
        (["--max-retries", "21"], "max-retries"),
    ],
)
def test_add_rejects_invalid_fields_like_api(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    extra: list[str],
    needle: str,
) -> None:
    import re

    _isolated(tmp_path, monkeypatch)
    rc = cli.main(_add_argv(extra))
    captured = capsys.readouterr()
    assert rc == 2
    assert re.search(needle, captured.err), captured.err
    # 参数不合法时不该先落库（甚至连库文件都不该建）
    assert Store().list_accounts() == []


def test_cred_import_infinity_max_retries_reports_error_without_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 security-core-6：导出记录里 max_retries=Infinity 不能甩 CLI traceback。

    credentials._account_from_record 的 int(float('inf')) 抛 OverflowError，
    cmd_cred 此前只接 ExportError/OSError；这里按导入失败退 2。
    """
    from campusnet import credentials as cred_mod

    _isolated(tmp_path, monkeypatch)
    blob = json.dumps(
        {
            "accounts": [
                {
                    "name": "坏数值",
                    "portal_url": "http://10.0.0.1/x",
                    "username": "u",
                    "password": "p",
                    "max_retries": float("inf"),
                }
            ]
        },
        ensure_ascii=False,
    ).encode("utf-8")
    # json.dumps 默认把 inf 写成非标准常量 Infinity；read_export 的 json.loads 会读回 inf
    assert b"Infinity" in blob
    envelope = cred_mod.crypto.encrypt_blob(blob, "pw", iterations=1000)
    envelope["kind"] = cred_mod.KIND
    path = cred_mod.write_export(envelope, tmp_path / "creds.json")
    passfile = tmp_path / "pass.txt"
    passfile.write_text("pw\n", encoding="utf-8")

    rc = cli.main(
        ["cred", "import", "--file", str(path), "--passphrase-file", str(passfile)]
    )
    captured = capsys.readouterr()
    # security-core-6 收尾：credentials 现在跳过 max_retries=Infinity 的单条记录
    # （不再抛 OverflowError）——整批不失败，那一条按 skipped 计数。
    assert rc == 0
    assert "跳过 1 个" in captured.out
    assert "Traceback" not in captured.err + captured.out


def test_add_rejects_whitespace_only_name_and_strips_valid_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    _isolated(tmp_path, monkeypatch)
    rc = cli.main(_add_argv(["--name", "   "]))
    assert rc == 2 and "名称不能为空" in capsys.readouterr().err
    assert Store().list_accounts() == []

    rc = cli.main(
        [
            "add", "--name", "  我的校园网  ",
            "--portal", "  http://10.0.0.1/login  ",
            "--username", " u123 ",
            "--password", "p",
        ]
    )
    assert rc == 0
    account = Store().list_accounts()[0]
    assert account.name == "我的校园网"
    assert account.portal_url == "http://10.0.0.1/login"
    assert account.username == "u123"


def test_add_rejects_whitespace_only_portal_and_validates_like_api(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-2：纯空白 --portal 不能混过必填（API 同值 400），CLI 退 2 且不落库。"""
    _isolated(tmp_path, monkeypatch)
    rc = cli.main(
        [
            "add", "--name", "t1", "--portal", "   ",
            "--username", "u1", "--password", "p1",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "门户地址不能为空" in captured.err
    assert Store().list_accounts() == []


def test_wifi_default_json_stdout_is_pure_json(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-3：wifi --json（不带 --scan/--connect/--best）stdout 只能是 JSON。"""
    _isolated(tmp_path, monkeypatch)
    from campusnet import access as access_mod
    from campusnet import discovery as discovery_mod
    from campusnet import wifi as wifi_mod

    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "CAMPUS")
    monkeypatch.setattr(
        access_mod, "physical_ipv4_addresses", lambda: [("WLAN", "10.0.0.9")]
    )
    monkeypatch.setattr(discovery_mod, "gateway_candidates", lambda ip: ["10.0.0.1"])
    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: ["CAMPUS"])

    rc = cli.main(["wifi", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 0
    assert payload == {
        "current_ssid": "CAMPUS",
        "adapters": [{"name": "WLAN", "ip": "10.0.0.9"}],
        "saved_profiles": ["CAMPUS"],
    }
    assert "当前 Wi-Fi" not in captured.out


def test_curl_apply_json_keeps_stdout_pure_json(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-4：curl --apply --json 时「已写入账号」提示走 stderr，stdout 是 JSON。"""
    _isolated(tmp_path, monkeypatch)
    assert cli.main(
        [
            "add", "--name", "c1", "--portal", "http://10.0.0.1/login",
            "--username", "u1", "--password", "p1",
        ]
    ) == 0
    capsys.readouterr()
    curl_text = (
        "curl 'http://10.0.0.1/eportal/InterFace.do?method=login' -X POST "
        "--data 'userId=u1&upass=p1'"
    )

    rc = cli.main(["curl", "--text", curl_text, "--account", "1", "--apply", "--json"])
    captured = capsys.readouterr()

    assert rc == 0
    payload = json.loads(captured.out)
    assert payload["applied"] is True and "capture" in payload["applied_fields"]
    assert "已写入账号" in captured.err
    assert "已写入账号" not in captured.out


def test_failover_elevation_propagates_json_to_relaunch(
    monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-6：failover --switch/--auto/--restore --json 提权重放要传 as_json。"""
    from campusnet.cli import net as net_mod

    seen: dict = {}
    monkeypatch.setattr(net_mod, "_failover_needs_elevation", lambda args: True)

    def fake_relaunch(log_name, label, as_json=False):  # noqa: ANN001, ANN202
        seen.update(log_name=log_name, label=label, as_json=as_json)
        return 0

    monkeypatch.setattr(net_mod, "_relaunch_elevated", fake_relaunch)

    assert cli.main(["failover", "--switch", "WLAN", "--json"]) == 0
    assert seen == {
        "log_name": "campusnet_failover_elevated.log",
        "label": "failover",
        "as_json": True,
    }

    assert cli.main(["failover", "--switch", "WLAN"]) == 0
    assert seen["as_json"] is False


def test_relaunch_elevated_uses_bootstart_powershell_env(
    monkeypatch, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    """审查 ops-platform-8：cli/net 提权重放走 bootstart 的 powershell → pwsh 回退，
    并给 PowerShell 子进程补回 PSModulePath。"""
    import subprocess as subprocess_mod
    import sys

    from campusnet.cli import net as net_mod

    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["run.py", "tune", "--fix"])
    monkeypatch.setattr(
        "shutil.which", lambda name: "/usr/bin/pwsh" if name == "pwsh" else None
    )
    seen: dict = {}

    class _Proc:
        returncode = 0

    def fake_run(cmd, timeout=None, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        return _Proc()

    monkeypatch.setattr(subprocess_mod, "run", fake_run)

    rc = net_mod._relaunch_elevated("campusnet_tune_elevated.log", "tune")
    capsys.readouterr()

    assert rc == 0
    assert seen["cmd"][0] == "/usr/bin/pwsh"
    assert "PowerShell\\v1.0\\Modules" in seen["kwargs"]["env"]["PSModulePath"]


# ---------- P3-58 / P3-59 install.sh ----------


def test_install_sh_python_candidates_and_arg_passthrough() -> None:
    import os
    import shutil
    import subprocess

    root = Path(__file__).resolve().parents[3]
    script = root / "install.sh"
    text = script.read_text(encoding="utf-8")
    # 审查 P3-58：按 python3 / python / py 顺序探测候选
    assert "for candidate in python3 python py" in text
    # 审查 P3-59：不再用空格拼接字符串透传参数
    assert "SETUP_ARGS" not in text
    assert 'setup "$@"' in text

    sh = shutil.which("sh")
    if sh is None:
        pytest.skip("没有 sh，无法执行 install.sh 语法/预演检查")
    syntax = subprocess.run(
        [sh, "-n", str(script)], capture_output=True, text=True, encoding="utf-8", timeout=30
    )
    assert syntax.returncode == 0, syntax.stderr

    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sh, str(script), "--dry-run", "--with-browser"],
        cwd=root,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    preview = proc.stdout.split("setup", 1)[-1]
    assert "--with-browser" in preview and "--dry-run" not in preview


def test_install_ps1_iterates_python_candidates(tmp_path: Path) -> None:
    """审查 ops-platform-7：install.ps1 像 install.sh 一样逐个候选验版本，第一个候选
    是旧版 / Store 占位时继续找后面的可用解释器，全部不行才 Die。"""
    import os
    import shutil
    import subprocess

    exe = shutil.which("powershell") or shutil.which("pwsh")
    if not exe or os.name != "nt":
        pytest.skip("需要 Windows PowerShell 才能执行 install.ps1 预演")
    root = Path(__file__).resolve().parents[3]
    script = root / "install.ps1"
    text = script.read_text(encoding="utf-8-sig")
    loop = text.split('foreach ($candidate in @("py", "python", "python3")) {', 1)[1].split(
        "\n}", 1
    )[0]
    assert "& $candidate --version" in loop
    assert "-ge 10" in loop

    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "py.cmd").write_text("@echo off\r\necho Python 3.9.7\r\nexit /b 0\r\n", encoding="ascii")
    (bindir / "python.cmd").write_text("@echo off\r\necho Python was not found\r\nexit /b 9009\r\n", encoding="ascii")
    (bindir / "python3.cmd").write_text("@echo off\r\necho Python 3.12.4\r\nexit /b 0\r\n", encoding="ascii")
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "py.cmd").write_text("@echo off\r\necho Python 3.8.1\r\nexit /b 0\r\n", encoding="ascii")

    # 两次预演塞进同一个 PowerShell 进程（原来各起一次 powershell.exe，冷启动占 4s+）。
    # install.ps1 的 exit 1 在 & 调用下只结束该脚本并设置 $LASTEXITCODE，外层继续。
    out1 = tmp_path / "good.txt"
    out2 = tmp_path / "bad.txt"

    def ps_sq(value: Path | str) -> str:
        return str(value).replace("'", "''")

    wrapper = tmp_path / "run_two.ps1"
    wrapper.write_text(
        "$ErrorActionPreference = 'Continue'\n"
        f"$env:PATH = '{ps_sq(bindir)}'\n"
        f"$out1 = & '{ps_sq(script)}' -DryRun -InstallDir '{ps_sq(tmp_path / 'inst1')}' *>&1 | Out-String\n"
        "$code1 = $LASTEXITCODE\n"
        f"[IO.File]::WriteAllText('{ps_sq(out1)}', $out1, [Text.Encoding]::UTF8)\n"
        f"$env:PATH = '{ps_sq(bad)}'\n"
        f"$out2 = & '{ps_sq(script)}' -DryRun -InstallDir '{ps_sq(tmp_path / 'inst2')}' *>&1 | Out-String\n"
        "$code2 = $LASTEXITCODE\n"
        f"[IO.File]::WriteAllText('{ps_sq(out2)}', $out2, [Text.Encoding]::UTF8)\n"
        "Write-Output ('CODES|' + $code1 + '|' + $code2)\n",
        encoding="utf-8-sig",
    )
    proc = subprocess.run(
        [exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(wrapper)],
        capture_output=True,
        timeout=120,
    )
    assert proc.returncode == 0, (proc.stdout or b"") + (proc.stderr or b"")
    codes = [
        line.decode("utf-8", errors="replace").strip()
        for line in (proc.stdout or b"").splitlines()
    ]
    code_line = next(line for line in codes if line.startswith("CODES|"))
    rc1, rc2 = (int(part) for part in code_line.split("|")[1:3])
    text1 = out1.read_text(encoding="utf-8-sig", errors="replace")
    text2 = out2.read_text(encoding="utf-8-sig", errors="replace")

    assert rc1 == 0, text1
    assert "[OK]  Python：Python 3.12.4" in text1
    assert rc2 == 1, text2
    assert "没找到 Python 3.10+" in text2


# ---------- review4 G5_cli：审查 cli-api-* 回归 ----------


def _add_account(store: Store, **kwargs) -> int:  # noqa: ANN003
    base = dict(
        name="账号",
        portal_url="http://10.0.0.1/login",
        username="u1",
        password="p1",
    )
    base.update(kwargs)
    return store.add_account(Account(**base))


# ---------- cli-api-1：口令文件编码 ----------


def test_cred_passphrase_file_accepts_gbk_and_utf16(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-1：GBK 与 PowerShell 5.1 默认的 UTF-16LE 口令文件都要能读。"""
    from campusnet import credentials as cred_mod
    from campusnet.cli.account import _decode_passphrase_bytes

    assert _decode_passphrase_bytes("口令".encode("gbk")) == "口令"
    assert _decode_passphrase_bytes("pw\n".encode("utf-16")) == "pw\n"
    assert _decode_passphrase_bytes("pw\n".encode("utf-8-sig")) == "pw\n"

    source = _isolated(tmp_path, monkeypatch)
    _add_account(source)
    envelope = cred_mod.export_accounts(source, "迁移口令", iterations=1000)
    creds = cred_mod.write_export(envelope, tmp_path / "creds.json")
    assert creds.exists()

    for name, encoding in (
        ("gbk.txt", "gbk"),
        ("utf16.txt", "utf-16"),
        ("utf8bom.txt", "utf-8-sig"),
    ):
        passfile = tmp_path / name
        passfile.write_bytes("迁移口令\n".encode(encoding))
        monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / f"target-{name}.db"))
        rc = cli.main(
            ["cred", "import", "--file", str(creds), "--passphrase-file", str(passfile)]
        )
        captured = capsys.readouterr()
        assert rc == 0, (name, captured.err)
        assert "Traceback" not in captured.err + captured.out
        assert len(Store().list_accounts()) == 1


# ---------- cli-api-4：logout --all --json 空集 ----------


def test_logout_all_json_without_enabled_accounts_is_pure_json(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-4：没有启用账号时 logout --all --json 的 stdout 必须是合法 JSON。"""
    _isolated(tmp_path, monkeypatch)
    rc = cli.main(["logout", "--all", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload == {
        "ok": True,
        "results": [],
        "message": "没有启用中的账号。",
    }

    rc = cli.main(["logout", "--all", "--resume", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload == {
        "ok": True,
        "resumed": 0,
        "accounts": [],
        "message": "没有启用中的账号。",
    }

    store = Store()
    _add_account(store, name="停用", enabled=False)
    rc = cli.main(["logout", "--all", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["results"] == []


# ---------- cli-api-5：ddns --json 退出码与错误体 ----------


def test_ddns_status_json_exit_code_and_update_error_json(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-5：未配置时 ddns --json 退 1；--update --json 失败也输出 JSON 错误体。"""
    from campusnet import ddns as ddns_mod

    _isolated(tmp_path, monkeypatch)
    status_payload = {
        "ok": False,
        "enabled": True,
        "configured": False,
        "provider": "cloudflare",
        "domain": "",
        "domains": [],
        "record_type": "A",
        "zone_set": False,
        "token_set": False,
        "key_id_set": False,
        "source": "local",
        "source_arg_set": False,
        "interface": "",
        "ttl": 600,
        "interval": 300,
        "last": {},
        "current": None,
        "error": "",
    }
    monkeypatch.setattr(ddns_mod, "status", lambda store: dict(status_payload))
    rc = cli.main(["ddns", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["configured"] is False

    monkeypatch.setattr(
        ddns_mod, "status", lambda store: {**status_payload, "ok": True, "configured": True}
    )
    rc = cli.main(["ddns", "--json"])
    assert rc == 0
    capsys.readouterr()

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise ddns_mod.DdnsError("DDNS 未配置")

    monkeypatch.setattr(ddns_mod, "update", boom)
    rc = cli.main(["ddns", "--update", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload == {"ok": False, "error": "DDNS 未配置"}
    assert "DDNS 更新失败" in captured.err

    rc = cli.main(["ddns", "--update"])
    captured = capsys.readouterr()
    assert rc == 1 and captured.out == "" and "DDNS 更新失败" in captured.err


# ---------- cli-api-6：wifi --connect 空白规则 ----------


def test_wifi_connect_whitespace_rules_fail_like_best(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-6：--connect 纯空白规则不能走「跳过无线连接」的成功路径。"""
    from campusnet import wifi as wifi_mod

    _isolated(tmp_path, monkeypatch)
    called: list = []
    monkeypatch.setattr(wifi_mod, "connect_campus_wifi", lambda *a, **k: called.append(1))
    monkeypatch.setattr(wifi_mod, "connect_best", lambda *a, **k: called.append(2))

    rc = cli.main(["wifi", "--connect", "   ", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 1 and payload["ok"] is False
    assert "SSID 规则为空" in payload["detail"]

    rc = cli.main(["wifi", "--connect", "   "])
    captured = capsys.readouterr()
    assert rc == 1 and "SSID 规则为空" in captured.err and captured.out == ""
    assert called == []


# ---------- cli-api-7：curl --apply 校验对齐 ----------


def test_curl_apply_rejects_bad_landing_url_without_writing(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-7：Referer 无主机的落地页不能让 curl --apply 写入坏 portal_url。"""
    from campusnet.credentials import validate_account

    _isolated(tmp_path, monkeypatch)
    assert cli.main(_add_argv([])) == 0
    capsys.readouterr()
    curl_text = (
        "curl 'http://10.0.0.1/eportal/InterFace.do?method=login' -X POST "
        "-H 'Referer: http:///x' --data 'userId=u1&upass=p1'"
    )
    rc = cli.main(["curl", "--text", curl_text, "--account", "1", "--apply"])
    captured = capsys.readouterr()
    assert rc == 0, captured.err
    account = Store().list_accounts()[0]
    assert account.portal_url == "http://10.0.0.1/login"
    assert validate_account(account) is None

    # validate_account 拒绝时把错误写进 stderr 并退 2，库里的账号不被改坏
    monkeypatch.setattr(
        "campusnet.credentials.validate_account",
        lambda account: "门户地址必须是 http:// 或 https:// 开头的绝对地址",
    )
    rc = cli.main(["curl", "--text", curl_text, "--account", "1", "--apply"])
    captured = capsys.readouterr()
    assert rc == 2 and "campusnet curl: error" in captured.err
    assert Store().list_accounts()[0].portal_url == "http://10.0.0.1/login"


# ---------- cli-api-8：add 空白密码 ----------


def test_add_rejects_whitespace_only_password_like_api(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-8：纯空白 --密码 不能当真实密码入库；非空白保留原文。"""
    _isolated(tmp_path, monkeypatch)
    rc = cli.main(
        [
            "add", "--name", "a", "--portal", "http://10.0.0.1/login",
            "--username", "u", "--password", "   ",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2 and "认证密码不能为空" in captured.err
    assert Store().list_accounts() == []

    rc = cli.main(
        [
            "add", "--name", "a", "--portal", "http://10.0.0.1/login",
            "--username", "u", "--password", " p ",
        ]
    )
    assert rc == 0
    assert Store().list_accounts()[0].password == " p "


# ---------- cli-api-9：提权重放分路 stdout / stderr ----------


def test_relaunch_elevated_keeps_child_stderr_off_stdout_in_json(
    monkeypatch, tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-9：子进程 stdout/stderr 分开重定向，--json 下 stderr 文本不污染 stdout。"""
    import subprocess as subprocess_mod
    import sys

    from campusnet.cli import net as net_mod

    log = tmp_path / "campusnet_tune_elevated.log"
    err_log = tmp_path / "campusnet_tune_elevated.log.err"
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/powershell")
    monkeypatch.setattr(sys, "argv", ["run.py", "tune", "--fix", "--json"])
    seen: dict = {}

    class _Proc:
        returncode = 0

    def fake_run(cmd, timeout=None, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen["cmd"] = cmd
        log.write_text('{"ok": false}\n', encoding="utf-8")
        err_log.write_text("失败：需要管理员\n", encoding="utf-8")
        return _Proc()

    monkeypatch.setattr(subprocess_mod, "run", fake_run)
    rc = net_mod._relaunch_elevated("campusnet_tune_elevated.log", "tune", as_json=True)
    captured = capsys.readouterr()
    assert rc == 0
    assert json.loads(captured.out) == {"ok": False}
    assert "失败：需要管理员" not in captured.out
    assert "失败：需要管理员" in captured.err
    assert " 2> " in seen["cmd"][3]


# ---------- cli-api-10：failover --auto 校验先于提权 ----------


def test_failover_auto_missing_primary_backup_does_not_elevate(
    monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-10：--auto 缺 --primary/--backup 时先报参数错退 2，不触发 UAC 提权。"""
    from campusnet.cli import net as net_mod

    elevated: list = []
    monkeypatch.setattr(net_mod, "_failover_needs_elevation", lambda args: True)
    monkeypatch.setattr(
        net_mod, "_relaunch_elevated", lambda *a, **k: elevated.append((a, k)) or 0
    )
    rc = cli.main(["failover", "--auto", "--json"])
    err = capsys.readouterr().err
    assert rc == 2 and "--auto 至少需要 --primary 或 --backup 之一" in err
    assert elevated == []


# ---------- cli-api-11：账号 ID 溢出 ----------


@pytest.mark.parametrize(
    "argv",
    [
        ["check", "--account", "{huge}"],
        ["logout", "--account", "{huge}"],
        ["usage", "--account", "{huge}"],
        ["idle-probe", "--account", "{huge}"],
        ["curl", "--text", "curl 'http://10.0.0.1/login' --data 'a=b'", "--account", "{huge}"],
        ["bind", "{huge}"],
    ],
)
def test_cli_account_id_overflow_is_rejected_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture,
    argv: list[str],
) -> None:
    """审查 cli-api-11：超过 2^63-1 的账号 ID 退 2，不让 sqlite3 抛 OverflowError。"""
    store = _isolated(tmp_path, monkeypatch)
    _add_account(store)
    huge = str(2**63)
    rc = cli.main([part.format(huge=huge) for part in argv])
    captured = capsys.readouterr()
    assert rc == 2, (argv, captured.err)
    assert "Traceback" not in captured.err + captured.out
    assert "超出" in captured.err


# ---------- cli-api-12：discover --timeout 校验 ----------


@pytest.mark.parametrize("value", ["-1", "0", "nan", "inf", "601"])
def test_discover_rejects_bad_timeout(
    monkeypatch, capsys: pytest.CaptureFixture, value: str
) -> None:
    """审查 cli-api-12：discover --timeout 拒绝负值 / NaN / inf / 过大值，退 2。"""
    from campusnet import discovery as discovery_mod

    called: list = []
    monkeypatch.setattr(discovery_mod, "discover", lambda **k: called.append(k) or {})
    rc = cli.main(["discover", "--timeout", value])
    err = capsys.readouterr().err
    assert rc == 2 and "--timeout" in err
    assert called == []


# ---------- cli-api-16：--out 写盘失败 ----------


def test_portal_report_and_openapi_out_to_directory_fail_friendly(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-16：--out 指向已存在目录时给一行错误 + 退出码 2，无 traceback。"""
    _isolated(tmp_path, monkeypatch)
    source = tmp_path / "page.html"
    source.write_text(
        "<html><body><form><input name='username'></form></body></html>",
        encoding="utf-8",
    )
    outdir = tmp_path / "outdir"
    outdir.mkdir()

    rc = cli.main(["portal-report", "--from-file", str(source), "--out", str(outdir)])
    captured = capsys.readouterr()
    assert rc == 2 and "写不了" in captured.err
    assert "Traceback" not in captured.err + captured.out

    rc = cli.main(["openapi", "--out", str(outdir)])
    captured = capsys.readouterr()
    assert rc == 2 and "写不了" in captured.err
    assert "Traceback" not in captured.err + captured.out


# ---------- cli-api-17：plugin run 错误走 stderr ----------


def test_plugin_run_errors_go_to_stderr(capsys: pytest.CaptureFixture) -> None:
    """审查 cli-api-17：plugin run 的参数/查找错误走 stderr，--json 时 stdout 保持空。"""
    rc = cli.main(["plugin", "run", "foo", "--payload", "bad", "--json"])
    captured = capsys.readouterr()
    assert rc == 2 and captured.out == "" and "--payload 不是合法 JSON" in captured.err

    rc = cli.main(["plugin", "run", "foo", "--payload", "[1, 2]", "--json"])
    captured = capsys.readouterr()
    assert rc == 2 and captured.out == "" and "必须是 JSON 对象" in captured.err

    rc = cli.main(["plugin", "run", "nosuch-plugin-xyz", "--json"])
    captured = capsys.readouterr()
    assert rc == 2 and captured.out == "" and "找不到插件" in captured.err


# ---------- cli-api-19：_quote_arg 尾部换行 ----------


def test_quote_arg_quotes_trailing_newline() -> None:
    """审查 cli-api-19：以换行结尾的参数不能因为 `$` 匹配串尾换行而被跳过引号。"""
    import os

    from campusnet.cli.net import _WIN_SAFE_ARG, _quote_arg, _shell_line

    assert _WIN_SAFE_ARG.fullmatch("abc") is not None
    assert _WIN_SAFE_ARG.fullmatch("abc\n") is None
    assert _WIN_SAFE_ARG.fullmatch("abc\r") is None
    if os.name == "nt":
        assert _quote_arg("abc\n") == '"abc\n"'
    else:
        assert _quote_arg("abc\n") == "'abc\n'"
    assert "abc\ndef" in _shell_line(["--x", "abc\ndef"])
