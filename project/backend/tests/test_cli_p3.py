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
from campusnet.storage import Store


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
    from campusnet.charset import decode_bytes

    def probe(path_dir: Path) -> tuple[int, str]:
        proc = subprocess.run(
            [
                exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                "-DryRun", "-InstallDir", str(tmp_path / "inst"),
            ],
            capture_output=True,
            timeout=60,
            env=dict(os.environ, PATH=str(path_dir)),
        )
        return proc.returncode, decode_bytes((proc.stdout or b"") + (proc.stderr or b""))

    rc, out = probe(bindir)
    assert rc == 0, out
    assert "[OK]  Python：Python 3.12.4" in out

    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "py.cmd").write_text("@echo off\r\necho Python 3.8.1\r\nexit /b 0\r\n", encoding="ascii")
    rc, out = probe(bad)
    assert rc == 1, out
    assert "没找到 Python 3.10+" in out
