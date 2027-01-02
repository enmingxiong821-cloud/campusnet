"""CLI 命令测试：用户每天实际敲的那几条命令。

之前cli.py 覆盖率 0%，是全项目最低。子命令退出码一旦错，
用户看到的是「检测成功」而实际是失败 —— 这类 bug 靠读代码看不出来。
"""

from __future__ import annotations

import json
import re

import pytest
from campusnet import cli
from campusnet.storage import Account


@pytest.fixture()
def isolated_store(monkeypatch: pytest.MonkeyPatch, tmp_path) -> Account:  # noqa: ANN001
    """让 Store() 指向临时库，避免污染真实数据库。"""
    from campusnet.storage import Store

    db = tmp_path / "cli.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))

    store = Store(db)
    account = Account(
        name="模拟账号",
        portal_url="http://127.0.0.1:2270/eportal/portal/login",
        probe_url="http://127.0.0.1:2271/probe",
        username="20240001",
        password="campus@2024",
        password_mode="base64",
        login_mode="http",
    )
    store.add_account(account)
    return account


def run(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> int:
    return cli.main(argv)


# ---------- 参数解析 ----------


def test_parser_exposes_all_commands() -> None:
    parser = cli.build_parser()
    actions = [a for a in parser._actions if a.dest == "command"]
    assert actions, "应注册子命令"
    choices = actions[0].choices
    assert choices is not None
    assert set(choices) == {
        "serve",
        "add",
        "discover",
        "wifi",
        "ipv6",
        "egress",
        "usage",
        "ddns",
        "failover",
        "repair",
        "list",
        "bind",
        "check",
        "logout",
        "events",
        "token",
        "bootstart",
        "doctor",
        "notify",
        "cred",
        "power",
        "console",
        "logs",
        "access",
        "shortcut",
        "setup",
        "menu",
        "profiles",
        "portal-report",
        "openapi",
        "quality",
        "speedtest",
        "tune",
        "diagnose",
        "capport",
        "idle-probe",
        "curl",
        "update",
        "bundle",
        "db-backup",
        "db-restore",
        "plugin",
        "dot1x",
        "pppoe",
    }


def test_logout_command_invokes_logout_module(
    isolated_store, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    import time

    from campusnet import logout
    from campusnet.storage import Store

    account_id = Store().list_accounts()[0].id
    seen: dict = {}

    def fake_logout(account, store=None, pause_seconds=600, on_progress=None):  # noqa: ANN001, ANN202
        seen.update(id=account.id, pause=pause_seconds)
        return {
            "ok": True,
            "state": "success",
            "message": "已注销",
            "detail": "",
            "verified": True,
            "online": False,
            "pause_seconds": pause_seconds,
            "pause_until": time.time() + pause_seconds,
            "elapsed": 0.01,
        }

    monkeypatch.setattr(logout, "logout_account", fake_logout)
    rc = run(["logout", "--account", str(account_id), "--pause", "30"], monkeypatch)
    assert rc == 0
    assert seen == {"id": account_id, "pause": 30}
    assert "已注销" in capsys.readouterr().out


def test_logout_command_json_and_resume(
    isolated_store, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    from campusnet import logout
    from campusnet.storage import Store

    store = Store()
    account_id = store.list_accounts()[0].id
    logout.set_pause(store, account_id, 60)

    rc = run(["logout", "--account", str(account_id), "--resume"], monkeypatch)
    assert rc == 0
    assert logout.paused_until(store, account_id) == 0.0
    assert "暂停" in capsys.readouterr().out

    monkeypatch.setattr(
        logout,
        "logout_account",
        lambda *a, **k: {
            "ok": False,
            "state": "unsupported",
            "message": "无接口",
            "detail": "",
            "verified": None,
            "online": None,
            "pause_seconds": 0,
            "pause_until": 0.0,
            "elapsed": 0.01,
        },
    )
    rc = run(["logout", "--account", str(account_id), "--pause", "0", "--json"], monkeypatch)
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False and payload["results"][0]["state"] == "unsupported"


def test_logout_command_requires_disambiguation(
    isolated_store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    from campusnet.storage import Account, Store

    store = Store()
    store.add_account(
        Account(name="第二个", portal_url="http://b", username="u2", password="p")
    )
    rc = run(["logout"], monkeypatch)
    assert rc == 2


def test_logout_all_skips_disabled_and_reports_json(
    isolated_store, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    from campusnet import logout
    from campusnet.storage import Account, Store

    store = Store()
    store.add_account(
        Account(name="停用", portal_url="http://b", username="u2", password="p", enabled=False)
    )
    ids: list[int] = []

    def fake(account, store=None, pause_seconds=600, on_progress=None):  # noqa: ANN001, ANN202
        ids.append(account.id)
        return {
            "ok": True, "state": "success", "message": "已注销", "detail": "",
            "verified": True, "online": False, "pause_seconds": pause_seconds,
            "pause_until": 0.0, "elapsed": 0.01,
        }

    monkeypatch.setattr(logout, "logout_account", fake)
    rc = run(["logout", "--all", "--json", "--pause", "0"], monkeypatch)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and len(payload["results"]) == 1
    assert ids and ids[0] != 0


def test_logout_missing_and_ambiguous_accounts(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys
) -> None:  # noqa: ANN001
    from campusnet.storage import Store

    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "empty.db"))
    assert run(["logout"], monkeypatch) == 2
    assert "还没有配置账号" in capsys.readouterr().err

    store = Store()
    from campusnet.storage import Account

    store.add_account(Account(name="a", portal_url="http://a", username="u", password="p"))
    assert run(["logout", "--account", "999"], monkeypatch) == 2
    assert "不存在" in capsys.readouterr().err


def test_no_command_exits_nonzero() -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code != 0


def test_unknown_command_exits() -> None:
    with pytest.raises(SystemExit):
        cli.main(["teleport"])


def test_add_requires_mandatory_flags() -> None:
    """缺参必须退 2，和 argparse 自身的参数错误一致。

    必须断言 code 而不是只断言 SystemExit：必填校验被从 argparse 层
    下移到 cmd_add（为了让 --show-ssid 不用先凑齐账号密码），这条
    契约就只剩测试守着。写成 SystemExit(1) 测试照样绿，脚本里的
    set -e 却会把「参数写错」当成「执行失败」——两种错误的处置方式
    完全不同，不能混。
    """
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["add", "--name", "x"])
    assert excinfo.value.code == 2


def test_add_show_ssid_needs_no_mandatory_flags() -> None:
    """--show-ssid 是纯诊断开关，不该逼用户先填账号密码。"""
    assert cli.main(["add", "--show-ssid"]) == 0


def test_openapi_out_creates_parent_dir(
    isolated_store,  # noqa: ANN001
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,  # noqa: ANN001
) -> None:
    """README 里的 `openapi --out doc/openapi.json` 必须能原样复制执行。

    父目录不存在时曾经直接抛 FileNotFoundError。文档给的命令跑不通比命令写错更伤——
    用户会先怀疑自己的环境。仓里其余写盘处都建了父目录，这条守住一致性。
    """
    target = tmp_path / "doc" / "openapi.json"
    assert run(["openapi", "--out", str(target)], monkeypatch) == 0
    spec = json.loads(target.read_text(encoding="utf-8"))
    assert spec["openapi"].startswith("3.1")
    assert spec["paths"]


def test_password_mode_choices_are_enforced() -> None:
    with pytest.raises(SystemExit):
        cli.main(
            [
                "add", "--name", "x", "--portal", "http://a",
                "--username", "u", "--password", "p",
                "--password-mode", "rot13",
            ]
        )


def test_login_mode_choices_are_enforced() -> None:
    with pytest.raises(SystemExit):
        cli.main(
            [
                "add", "--name", "x", "--portal", "http://a",
                "--username", "u", "--password", "p",
                "--login-mode", "telepathy",
            ]
        )


# ---------- add ----------


def test_add_creates_account(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    code = cli.main(
        [
            "add", "--name", "新账号",
            "--portal", "http://10.0.0.1/eportal/portal/login",
            "--username", "20240002",
            "--password", "secret",
            "--password-mode", "base64",
            "--extra", '{"0MKKey":"1"}',
        ]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "已添加账号" in out

    from campusnet.storage import Store

    store = Store()
    names = {a.name for a in store.list_accounts()}
    assert "新账号" in names


def test_add_stores_extra_fields(isolated_store) -> None:  # noqa: ANN001
    cli.main(
        [
            "add", "--name", "带隐藏域",
            "--portal", "http://a/login",
            "--username", "u", "--password", "p",
            "--extra", '{"0MKKey":"1","user_ip":"1.1.1.1"}',
        ]
    )
    from campusnet.storage import Store

    store = Store()
    target = next(a for a in store.list_accounts() if a.name == "带隐藏域")
    assert target.extra_fields == {"0MKKey": "1", "user_ip": "1.1.1.1"}


def test_add_rejects_bad_json(capsys: pytest.CaptureFixture) -> None:
    code = cli.main(
        [
            "add", "--name", "x", "--portal", "http://a",
            "--username", "u", "--password", "p",
            "--extra", "{not json}",
        ]
    )
    assert code == 2
    assert "JSON" in capsys.readouterr().err

    code = cli.main(
        [
            "add", "--name", "x", "--portal", "http://a",
            "--username", "u", "--password", "p",
            "--extra", "[]",
        ]
    )
    assert code == 2
    assert "JSON 对象" in capsys.readouterr().err


def test_add_disabled_account(isolated_store) -> None:  # noqa: ANN001
    cli.main(
        [
            "add", "--name", "停用的",
            "--portal", "http://a/login",
            "--username", "u", "--password", "p",
            "--disabled",
        ]
    )
    from campusnet.storage import Store

    store = Store()
    target = next(a for a in store.list_accounts() if a.name == "停用的")
    assert target.enabled is False


def test_add_records_event(isolated_store) -> None:  # noqa: ANN001
    cli.main(
        ["add", "--name", "记日志", "--portal", "http://a", "--username", "u", "--password", "p"]
    )
    from campusnet.storage import Store

    events = Store().list_events(limit=10)
    assert any("新增账号" in e["message"] for e in events)


# ---------- list ----------


def test_list_shows_account(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    code = cli.main(["list"])
    assert code == 0
    out = capsys.readouterr().out
    assert "模拟账号" in out
    assert "门户地址" in out


def test_list_empty_gives_hint(capsys: pytest.CaptureFixture, tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "empty.db"))
    code = cli.main(["list"])
    assert code == 0
    assert "还没有账号" in capsys.readouterr().out


# ---------- check ----------


def test_check_all_online_returns_zero(
    isolated_store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    _patch_online(monkeypatch)
    code = cli.main(["check"])
    assert code == 0
    out = capsys.readouterr().out
    assert "[OK ] 模拟账号" in out


def test_check_all_offline_returns_one(
    isolated_store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    _patch_offline(monkeypatch)
    code = cli.main(["check"])
    assert code == 1
    assert "[FAIL]" in capsys.readouterr().out


def test_check_all_runs_exactly_one_round(
    isolated_store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    """全量 check 只能跑一轮检测。

    这里曾连续调两次 monitor.check_all()：check_all 的锁在 finally 里释放，
    所以第二次不是命中重入保护返回缓存，而是真的再跑一遍探活+复核+登录。
    单账号默认 max_retries=3，于是登录尝试翻成 6 次，事件表重复写入，
    而用户看到的输出还是 1 行——副作用发生了却没留痕迹。

    上面两条用例只断言输出文本，抓不到这个：第二轮结果被覆盖后
    输出长得一模一样。所以必须直接数调用次数。
    """
    from campusnet.monitor import Monitor

    calls: list[int] = []
    original = Monitor.check_all

    def counting(self) -> list:  # noqa: ANN001, ANN202
        calls.append(1)
        return original(self)

    monkeypatch.setattr(Monitor, "check_all", counting)
    _patch_online(monkeypatch)
    assert cli.main(["check"]) == 0
    assert len(calls) == 1, f"check_all 被调 {len(calls)} 次，应为 1"


def test_check_specific_account(isolated_store, monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    _patch_online(monkeypatch)
    code = cli.main(["check", "--account", "1"])
    assert code == 0
    assert "模拟账号" in capsys.readouterr().out


def test_check_missing_account_returns_two(capsys: pytest.CaptureFixture) -> None:
    code = cli.main(["check", "--account", "999"])
    assert code == 2
    assert "不存在" in capsys.readouterr().err


def test_check_no_enabled_accounts(monkeypatch: pytest.MonkeyPatch, tmp_path, capsys) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "none.db"))
    code = cli.main(["check"])
    assert code == 0
    assert "没有启用中的账号" in capsys.readouterr().out


def test_check_writes_event(isolated_store, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    _patch_online(monkeypatch)
    cli.main(["check", "--account", "1"])
    from campusnet.storage import Store

    events = Store().list_events(limit=20)
    assert any(e["stage"] == "cli" for e in events)


def test_check_headless_flag_propagates(isolated_store, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    """--headful 应让 monitor.headless 为 False。"""
    from campusnet.monitor import MonitorManager

    holders: list = []
    original = MonitorManager.ensure

    def spy(self, store):  # noqa: ANN001
        mon = original(self, store)
        holders.append(mon)
        return mon

    monkeypatch.setattr(MonitorManager, "ensure", spy)
    _patch_online(monkeypatch)
    cli.main(["check", "--account", "1", "--headful"])

    # headless 只影响 browser 模式，http 模式的检测结果里看不到，所以断言打在
    # monitor 实例上——cmd_check 拿到 ensure 的返回值之后就地把 headless 改了。
    assert holders, "没有走到 MonitorManager.ensure"
    assert holders[0].headless is False


# ---------- events ----------


def test_events_lists_entries(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    from campusnet.storage import Store

    Store().add_event("测试事件", level="warning", stage="probe")
    code = cli.main(["events", "--limit", "10"])
    assert code == 0
    out = capsys.readouterr().out
    assert "测试事件" in out
    assert "warning" in out


def test_events_empty_is_silent(capsys: pytest.CaptureFixture, tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / "noev.db"))
    code = cli.main(["events"])
    assert code == 0
    assert capsys.readouterr().out.strip() == ""


def test_events_respects_limit(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    from campusnet.storage import Store

    store = Store()
    for i in range(10):
        store.add_event(f"事件 {i}")
    cli.main(["events", "--limit", "3"])
    out = capsys.readouterr().out.strip().splitlines()
    assert len(out) == 3


# ---------- discover ----------


def test_discover_no_candidate_returns_one(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        cli.discovery_mod,
        "discover",
        lambda **_k: {
            "probe_status": "redirected",
            "probe_detail": "HTTP 302 -> http://portal",
            "redirect_portal": "http://portal/login",
            "gateways": ["10.0.0.1"],
            "candidates": [],
            "hints": ["未能自动发现门户", "改用浏览器登录"],
        },
    )
    code = cli.main(["discover"])
    assert code == 1
    out = capsys.readouterr().out
    assert "redirected" in out
    assert "http://portal/login" in out
    assert "未能自动发现门户" in out


def test_discover_prints_candidate_and_command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        cli.discovery_mod,
        "discover",
        lambda **_k: {
            "probe_status": "redirected",
            "probe_detail": "HTTP 302",
            "redirect_portal": "",
            "gateways": ["10.110.0.1"],
            "candidates": [
                {
                    "vendor": "Dr.COM",
                    "status": 200,
                    "url": "http://10.0.0.1/eportal/portal/login",
                    "title": "Dr.COM 认证系统",
                    "username_field": "DDDDD",
                    "password_field": "upass",
                    "login_path": "/eportal/portal/login/",
                    "extra_fields": {"0MKKey": "", "user_ip": "1.1.1.1"},
                    "needs_captcha": False,
                    "suggested_login_mode": "http",
                    "suggested_password_mode": "base64",
                }
            ],
            "hints": ["最佳候选：Dr.COM"],
        },
    )
    code = cli.main(["discover"])
    assert code == 0
    out = capsys.readouterr().out
    assert re.search(r"Dr\.COM", out)
    assert "DDDDD" in out
    assert "upass" in out
    assert "0MKKey" in out
    assert "一键建号命令" in out
    assert "--password-mode base64" in out
    assert "--login-mode http" in out
    # 隐藏域应给出 --extra 追加提示
    assert "--extra" in out
    assert "0MKKey" in out


def test_shell_line_quotes_placeholders_and_ampersand() -> None:
    """生成的命令要能直接粘贴：占位符 `<学号>` 不加引号会被当成输入重定向，
    URL 里的 `&` 在 cmd 下会把命令截断。

    审查 security-surface-1：Windows 分支改为 PowerShell 单引号字面量（单行命令
    只保证 PowerShell 安全；cmd 粘贴走 discover 生成的 .ps1 + powershell -File）。
    """
    from campusnet.cli.net import _shell_line

    line = _shell_line(
        ["add", "--portal", "http://h/p?a=1&b=2", "--username", "<学号>"]
    )

    quote = "'"
    assert f"{quote}http://h/p?a=1&b=2{quote}" in line
    assert f"{quote}<学号>{quote}" in line


def test_discover_flags_captcha(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        cli.discovery_mod,
        "discover",
        lambda **_k: {
            "probe_status": "redirected",
            "probe_detail": "",
            "redirect_portal": "",
            "gateways": [],
            "candidates": [
                {
                    "vendor": "华为",
                    "status": 200,
                    "url": "http://x/portal/login",
                    "title": "",
                    "username_field": "username",
                    "password_field": "password",
                    "login_path": "",
                    "extra_fields": {},
                    "needs_captcha": True,
                    "suggested_login_mode": "browser",
                    "suggested_password_mode": "base64",
                }
            ],
            "hints": [],
        },
    )
    code = cli.main(["discover"])
    assert code == 0
    out = capsys.readouterr().out
    assert "验证码" in out
    assert "浏览器登录" in out
    assert "未识别" not in out  # 字段识别出来了就不该显示未识别


def test_discover_missing_fields_shows_placeholder(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        cli.discovery_mod,
        "discover",
        lambda **_k: {
            "probe_status": "redirected",
            "probe_detail": "",
            "redirect_portal": "",
            "gateways": [],
            "candidates": [
                {
                    "vendor": "未知厂商",
                    "status": 200,
                    "url": "http://x/",
                    "title": "",
                    "username_field": "",
                    "password_field": "",
                    "login_path": "",
                    "extra_fields": {},
                    "needs_captcha": False,
                    "suggested_login_mode": "browser",
                    "suggested_password_mode": "plain",
                }
            ],
            "hints": [],
        },
    )
    cli.main(["discover"])
    out = capsys.readouterr().out
    assert "未识别" in out
    assert "(同页)" in out


def test_discover_no_scan_flag_passed_through(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    captured = {}

    def fake(**kwargs):  # noqa: ANN003
        captured.update(kwargs)
        return {
            "probe_status": "online", "probe_detail": "", "redirect_portal": "",
            "gateways": [], "candidates": [], "hints": ["无"],
        }

    monkeypatch.setattr(cli.discovery_mod, "discover", fake)
    cli.main(["discover", "--seed", "http://x/", "--timeout", "2", "--no-scan"])

    assert captured["seed"] == "http://x/"
    assert captured["timeout"] == 2.0
    assert captured["include_gateway_scan"] is False


def test_discover_defaults_scan_enabled(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    captured = {}

    def fake(**kwargs):  # noqa: ANN003
        captured.update(kwargs)
        return {
            "probe_status": "online", "probe_detail": "", "redirect_portal": "",
            "gateways": [], "candidates": [], "hints": [],
        }

    monkeypatch.setattr(cli.discovery_mod, "discover", fake)
    cli.main(["discover"])

    assert captured["include_gateway_scan"] is True
    assert captured["seed"] == ""


# ---------- 辅助 ----------


def _patch_online(monkeypatch: pytest.MonkeyPatch) -> None:
    """让 probe 一律返回在线，login 也返回成功。"""
    from campusnet import monitor as monitor_mod
    from campusnet.portal import LoginResult

    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: monitor_mod.probe_mod.ProbeResult(
            True, "online", "ok", url
        ),
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("success", "登录成功")
    )
    # 不再 patch cli.login：cmd_check --account 已改走 Monitor.check_account，
    # cli 不再是登录的调用方。原先这里 patch 的是一层中转，真实调用点在
    # monitor.portal.login（上面已 patch），这份重复只是让它看起来有两处入口。


def _patch_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """让探活失败、登录也失败，用于验证退出码为 1。"""
    from campusnet import monitor as monitor_mod
    from campusnet.portal import LoginResult

    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: monitor_mod.probe_mod.ProbeResult(
            False, "redirected", "portal", url
        ),
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("failed", "密码错误")
    )
    monkeypatch.setattr(
        monitor_mod.portal, "session_state", lambda *a, **k: (False, "无会话")
    )
    monkeypatch.setattr("time.sleep", lambda *_a: None)


def test_speedtest_multi_flag_prints_joined_sources(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod

    seen: dict = {}

    def fake_multi(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.update(urls=urls, streams=streams, seconds=seconds)
        return {
            "ok": True, "mbps": 250.5, "bytes": 5_000_000, "seconds": 2.0, "streams": streams,
            "url": "https://a", "urls": ["https://a", "https://b"], "errors": [],
        }

    monkeypatch.setattr(speedup_mod, "speedtest_multi", fake_multi)
    rc = run(["speedtest", "--multi", "--streams", "8", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out

    assert rc == 0
    assert seen == {"urls": None, "streams": 8, "seconds": 2.0}
    assert "250.5 Mbps" in out
    assert "https://a + https://b" in out


def test_speedtest_single_source_prints_one_source(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod

    def fake_auto(streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        return {
            "ok": True, "mbps": 88.0, "bytes": 1_000_000, "seconds": 2.0, "streams": streams,
            "url": "https://solo", "errors": [],
        }

    monkeypatch.setattr(speedup_mod, "speedtest_auto", fake_auto)
    rc = run(["speedtest", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "来源: https://solo" in out and "+" not in out.split("来源: ", 1)[1]


def test_tune_elevation_conditions(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse

    from campusnet import powerprep
    from campusnet.cli import net as net_mod

    base = {"fix": True, "restore": False, "dry_run": False, "no_elevate": False}
    args = argparse.Namespace(**base)
    monkeypatch.setattr(net_mod.os, "name", "nt")
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    assert net_mod._tune_needs_elevation(args) is False

    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)
    assert net_mod._tune_needs_elevation(args) is True
    for kw in ({"dry_run": True}, {"no_elevate": True}, {"fix": False}):
        assert net_mod._tune_needs_elevation(argparse.Namespace(**{**base, **kw})) is False
    monkeypatch.setattr(net_mod.os, "name", "posix")
    assert net_mod._tune_needs_elevation(args) is False


def test_tune_fix_relaunches_elevated(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse

    from campusnet import powerprep
    from campusnet.cli import net as net_mod

    monkeypatch.setattr(net_mod.os, "name", "nt")
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)
    called: list[int] = []
    monkeypatch.setattr(
        net_mod, "_relaunch_tune_elevated", lambda as_json=False: (called.append(1), 7)[1]
    )
    args = argparse.Namespace(fix=True, restore=False, dry_run=False, no_elevate=False)
    rc = net_mod.cmd_tune(args)
    assert rc == 7 and called == [1]


def test_relaunch_tune_elevated_captures_log(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    import subprocess as subprocess_mod
    import sys

    from campusnet.cli import net as net_mod

    log = tmp_path / "campusnet_tune_elevated.log"
    log.write_text("19/19 项成功\n", encoding="utf-8")
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/powershell")
    monkeypatch.setattr(sys, "argv", ["run.py", "tune", "--fix", "--max"])
    seen: dict = {}

    class _Proc:
        returncode = 0

    def fake_run(cmd, timeout=None, **kwargs):  # noqa: ANN001, ANN003, ANN201
        seen["cmd"] = cmd
        log.write_text("19/19 项成功\n", encoding="utf-8")  # 模拟提权进程写完日志
        return _Proc()

    monkeypatch.setattr(subprocess_mod, "run", fake_run)
    rc = net_mod._relaunch_tune_elevated()
    out = capsys.readouterr().out
    assert rc == 0
    script = seen["cmd"][3]
    assert "Start-Process -Verb RunAs" in script
    assert "tune" in script and "--fix" in script
    assert "19/19 项成功" in out


def test_relaunch_elevated_replays_cli_main_argv_not_process_argv(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    """主菜单经 cli.main(["tune", "--fix"]) 进入时，提权重放的是 tune（P1-7）。

    进程的 sys.argv 还是 ["run.py", "menu"]；旧实现重放 sys.argv 会在 UAC 后
    又弹一次主菜单，tune 根本没执行。
    """
    import subprocess as subprocess_mod
    import sys

    from campusnet import cli
    from campusnet.cli import net as net_mod

    # 不直接 monkeypatch os.name="nt"：pathlib 在构造 Path 时会据此选 WindowsPath，
    # 在 Linux 上直接 NotImplementedError（CI 上这条用例就是因此红的）。
    monkeypatch.setattr(net_mod, "_tune_needs_elevation", lambda args: True)
    monkeypatch.setattr(sys, "argv", ["run.py", "menu"])
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/powershell")
    seen: dict = {}

    class _Proc:
        returncode = 0

    def fake_run(cmd, timeout=None, **kwargs):  # noqa: ANN001, ANN003, ANN201
        seen["cmd"] = cmd
        return _Proc()

    monkeypatch.setattr(subprocess_mod, "run", fake_run)
    rc = cli.main(["tune", "--fix"])
    assert rc == 0
    script = seen["cmd"][3]
    assert "tune" in script and "--fix" in script
    assert "menu" not in script
    assert cli._ACTIVE_ARGV == []
    assert cli.active_argv() == ["menu"]  # 没有 main() 在场时退回 sys.argv[1:]


def test_speedtest_bufferbloat_flag_prints_grade(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod

    seen: dict = {}

    def fake_bloat(urls=None, streams=4, seconds=6.0, multi=False):  # noqa: ANN001, ANN201
        seen.update(streams=streams, seconds=seconds, multi=multi)
        return {"ok": True, "idle_ms": 2.0, "loaded_ms": 42.0, "bloat_ms": 40.0, "grade": "C", "speed_mbps": 88.0}

    monkeypatch.setattr(speedup_mod, "bufferbloat", fake_bloat)
    rc = run(["speedtest", "--bufferbloat", "--streams", "6", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert seen == {"streams": 6, "seconds": 2.0, "multi": False}
    assert "bufferbloat" in out and "C 级" in out and "+40.0 ms" in out


def test_speedtest_bufferbloat_upload_flag_passes_upload_and_prints_direction(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod

    seen: dict = {}

    def fake_bloat(urls=None, streams=4, seconds=6.0, multi=False, upload=False):  # noqa: ANN001, ANN201
        seen.update(streams=streams, seconds=seconds, multi=multi, upload=upload)
        return {
            "ok": True, "idle_ms": 2.0, "loaded_ms": 80.0, "bloat_ms": 78.0, "grade": "D",
            "speed_mbps": 90.0, "upload_ok": True, "upload_loaded_ms": 80.0,
            "upload_bloat_ms": 78.0, "upload_mbps": 20.0, "worst_direction": "upload",
        }

    monkeypatch.setattr(speedup_mod, "bufferbloat", fake_bloat)
    rc = run(["speedtest", "--bufferbloat", "--bloat-upload", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert seen == {"streams": 4, "seconds": 2.0, "multi": False, "upload": True}
    assert "bufferbloat" in out and "D 级" in out
    assert "上行" in out and "+78.0 ms" in out and "upload" in out


def test_speedtest_bufferbloat_upload_failure_prints_note(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod

    def fake_bloat(urls=None, streams=4, seconds=6.0, multi=False, upload=False):  # noqa: ANN001, ANN201
        return {
            "ok": True, "idle_ms": 2.0, "loaded_ms": 42.0, "bloat_ms": 40.0, "grade": "C",
            "speed_mbps": 88.0, "upload_ok": False, "upload_error": "上传源不可用，未能制造负载",
        }

    monkeypatch.setattr(speedup_mod, "bufferbloat", fake_bloat)
    rc = run(["speedtest", "--bufferbloat", "--bloat-upload", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "上行未测出" in out and "上传源不可用" in out


def test_speedtest_saves_history_and_lists_it(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod
    from campusnet.storage import Store

    monkeypatch.setattr(
        speedup_mod,
        "speedtest_auto",
        lambda streams=4, seconds=6.0: {
            "ok": True, "mbps": 188.8, "bytes": 10, "seconds": 2.0, "streams": streams,
            "url": "https://solo", "urls": ["https://solo"], "errors": [],
        },
    )
    rc = run(["speedtest", "--seconds", "2"], monkeypatch)
    assert rc == 0 and "188.8 Mbps" in capsys.readouterr().out

    rows = Store().list_speed_tests()
    assert len(rows) == 1 and rows[0]["mbps"] == 188.8 and rows[0]["kind"] == "download"

    rc = run(["speedtest", "--history"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "188.80" in out and "download" in out and "https://solo" in out

    monkeypatch.setattr(
        speedup_mod,
        "bufferbloat",
        lambda urls=None, streams=4, seconds=6.0, multi=False: {
            "ok": True, "idle_ms": 2.0, "loaded_ms": 14.5, "bloat_ms": 12.5, "grade": "B",
            "speed_mbps": 90.0, "streams": 6, "seconds": 2.0,
        },
    )
    rc = run(["speedtest", "--bufferbloat", "--seconds", "2"], monkeypatch)
    assert rc == 0 and "B 级" in capsys.readouterr().out
    rows = Store().list_speed_tests()
    assert len(rows) == 2 and rows[0]["kind"] == "bufferbloat"
    assert rows[0]["bloat_ms"] == 12.5 and rows[0]["grade"] == "B" and rows[0]["mbps"] == 90.0

    rc = run(["speedtest", "--history", "--limit", "1"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "+12.5ms B" in out and "download" not in out

    rc = run(["speedtest", "--clear-history"], monkeypatch)
    assert rc == 0 and "已清除 2 条" in capsys.readouterr().out
    assert Store().list_speed_tests() == []

    rc = run(["speedtest", "--history"], monkeypatch)
    assert rc == 0 and "还没有测速记录" in capsys.readouterr().out


def test_speedtest_per_interface_and_bind_printers(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod
    from campusnet.storage import Store

    monkeypatch.setattr(
        speedup_mod,
        "speedtest_interfaces",
        lambda urls=None, streams=2, seconds=3.0: {
            "ok": True, "mbps": 120.0,
            "best": {"name": "WLAN", "ip": "10.1.0.2", "ok": True, "mbps": 120.0},
            "interfaces": [
                {"name": "以太网", "ip": "10.0.0.2", "ok": True, "mbps": 50.0, "errors": []},
                {"name": "WLAN", "ip": "10.1.0.2", "ok": False, "mbps": 0.0, "errors": ["timed out"]},
            ],
        },
    )
    rc = run(["speedtest", "--per-interface", "--streams", "2", "--seconds", "1"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "以太网" in out and "WLAN" in out and "50.00" in out and "timed out" in out
    rows = Store().list_speed_tests()
    assert rows[0]["kind"] == "interfaces" and rows[0]["mbps"] == 120.0

    monkeypatch.setattr(
        speedup_mod, "speedtest_interfaces",
        lambda urls=None, streams=2, seconds=3.0: {"ok": False, "error": "没有找到活动的物理网卡（IPv4）", "interfaces": []},
    )
    rc = run(["speedtest", "--per-interface"], monkeypatch)
    assert rc == 1 and "测速失败" in capsys.readouterr().err

    monkeypatch.setattr(
        speedup_mod,
        "speedtest_bound",
        lambda bind, urls=None, streams=4, seconds=6.0: {
            "ok": True, "mbps": 99.0, "bytes": 10, "seconds": 2.0, "streams": streams,
            "url": "https://a", "urls": ["https://a"], "errors": [],
            "bind": {"name": "以太网", "ip": "10.0.0.2"},
        },
    )
    rc = run(["speedtest", "--bind", "以太网", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "绑定 以太网（10.0.0.2）" in out and "99.0 Mbps" in out
    rows = Store().list_speed_tests()
    assert rows[0]["kind"] == "bind" and rows[0]["url"] == "以太网 (10.0.0.2)"


def test_speedtest_ipv6_flag_prints_and_records(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod
    from campusnet.storage import Store

    seen: dict = {}

    def fake_v6(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.update(urls=urls, streams=streams, seconds=seconds)
        return {"ok": True, "mbps": 300.0, "bytes": 10, "seconds": 2.0, "streams": streams,
                "url": "https://speed.cloudflare.com/__down", "urls": ["https://speed.cloudflare.com/__down"],
                "errors": [], "ipv6": True}

    monkeypatch.setattr(speedup_mod, "speedtest_ipv6", fake_v6)
    rc = run(["speedtest", "--ipv6", "--url", "https://speed.cloudflare.com/__down", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and seen == {"urls": ["https://speed.cloudflare.com/__down"], "streams": 4, "seconds": 2.0}
    assert "IPv6 强制测速" in out and "300.0 Mbps" in out
    rows = Store().list_speed_tests()
    assert rows[0]["kind"] == "ipv6" and rows[0]["mbps"] == 300.0


def test_speedtest_upload_and_both_flags(
    isolated_store: Account, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import speedup as speedup_mod
    from campusnet.storage import Store

    up_seen: dict = {}

    def fake_upload(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        up_seen.update(urls=urls, streams=streams, seconds=seconds)
        return {"ok": True, "mbps": 66.0, "bytes": 20_000_000, "seconds": 2.0, "streams": streams,
                "url": "https://speed.cloudflare.com/__up", "urls": ["https://speed.cloudflare.com/__up"],
                "errors": [], "upload": True}

    monkeypatch.setattr(speedup_mod, "speedtest_upload", fake_upload)
    rc = run(["speedtest", "--upload", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "上行吞吐 66.0 Mbps" in out and "speed.cloudflare.com/__up" in out
    assert up_seen == {"urls": None, "streams": 4, "seconds": 2.0}
    rows = Store().list_speed_tests()
    assert rows[0]["kind"] == "upload" and rows[0]["mbps"] == 66.0

    # --upload 不套用 speedtest_url 设置（那是下载地址），但显式 --url 会传给上传端点
    Store().set_setting("speedtest_url", "https://download.example/file")
    run(["speedtest", "--upload", "--seconds", "2"], monkeypatch)
    assert up_seen["urls"] is None
    run(["speedtest", "--upload", "--url", "https://up.example/__up", "--seconds", "2"], monkeypatch)
    assert up_seen["urls"] == ["https://up.example/__up"]
    Store().clear_speed_tests()

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        return {"ok": True, "mbps": 88.0, "bytes": 10_000_000, "seconds": 2.0, "streams": streams,
                "url": "https://down.example", "urls": ["https://down.example"], "errors": []}

    monkeypatch.setattr(speedup_mod, "speedtest_auto", fake_auto)
    rc = run(["speedtest", "--both", "--seconds", "2"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "下行吞吐 88.0 Mbps" in out and "上行吞吐 66.0 Mbps" in out
    rows = Store().list_speed_tests()
    assert [r["kind"] for r in rows] == ["upload", "download"]


def test_cli_repair_dry_run_and_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    from campusnet import repair as repair_mod
    from campusnet.cli import net as net_mod

    monkeypatch.setattr(net_mod, "_repair_needs_elevation", lambda args: False)
    rc = cli.main(["repair", "--dry-run"])
    out = capsys.readouterr().out
    assert rc == 0 and "2/2 项成功" in out and "dry-run" in out and "flushdns" in out

    rc = cli.main(["repair", "--dry-run", "--all", "--reset", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert rc == 0 and data["ok"] is True
    keys = [r["key"] for r in data["results"]]
    assert keys == ["flush_dns", "arp_cache", "renew_dhcp", "winsock_reset", "tcpip_reset"]
    assert all(r["ok"] and r["detail"] == "dry-run" for r in data["results"])

    monkeypatch.setattr(repair_mod, "run", lambda **kw: [
        {"key": "flush_dns", "name": "清空 DNS 缓存", "command": "ipconfig /flushdns", "ok": False,
         "detail": "请求的操作需要提升。", "needs_admin": True, "reboot": False},
    ])
    rc = cli.main(["repair", "--no-elevate"])
    out = capsys.readouterr().out
    assert rc == 1 and "[FAIL] 清空 DNS 缓存: 请求的操作需要提升。" in out and "0/1 项成功" in out


def test_repair_elevation_conditions_and_relaunch(monkeypatch: pytest.MonkeyPatch) -> None:
    import argparse

    from campusnet import powerprep
    from campusnet.cli import net as net_mod

    args = argparse.Namespace(no_elevate=False, dry_run=False)
    monkeypatch.setattr(net_mod.os, "name", "nt")
    monkeypatch.setattr(powerprep, "_is_admin", lambda: True)
    assert net_mod._repair_needs_elevation(args) is False
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)
    assert net_mod._repair_needs_elevation(args) is True
    assert net_mod._repair_needs_elevation(argparse.Namespace(no_elevate=True, dry_run=False)) is False
    assert net_mod._repair_needs_elevation(argparse.Namespace(no_elevate=False, dry_run=True)) is False
    monkeypatch.setattr(net_mod.os, "name", "posix")
    assert net_mod._repair_needs_elevation(args) is False

    monkeypatch.setattr(net_mod.os, "name", "nt")
    monkeypatch.setattr(powerprep, "_is_admin", lambda: False)
    seen: list[tuple] = []
    monkeypatch.setattr(
        net_mod,
        "_relaunch_elevated",
        lambda log_name, label, as_json=False: (seen.append((log_name, label, as_json)), 5)[1],
    )
    rc = net_mod.cmd_repair(args)
    assert rc == 5 and seen == [("campusnet_repair_elevated.log", "repair", False)]


def test_power_wake_via_relay(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import relay

    seen: dict = {}

    def fake(url, mac, token, **kwargs):  # noqa: ANN001, ANN202
        seen.update(url=url, mac=mac, token=token, **kwargs)
        return {"ok": True, "mac": "AA:BB:CC:DD:EE:FF", "target": "255.255.255.255:9"}

    monkeypatch.setattr(relay, "wake_via_relay", fake)
    rc = cli.main(
        [
            "power", "wake", "--mac", "AA:BB:CC:DD:EE:FF",
            "--relay", "http://nas:8787", "--relay-token", "tok",
        ]
    )
    assert rc == 0
    assert seen["url"] == "http://nas:8787" and seen["token"] == "tok"
    assert "中继已发送" in capsys.readouterr().out


def test_power_relay_requires_token(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    monkeypatch.delenv("CAMPUSNET_RELAY_TOKEN", raising=False)
    rc = cli.main(["power", "relay"])
    assert rc == 2
    assert "令牌" in capsys.readouterr().err


def test_usage_command_json(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import usage as usage_mod

    monkeypatch.setattr(
        usage_mod,
        "collect_all",
        lambda store, account_id=0, timeout=6.0: {
            "ok": True,
            "items": [
                {
                    "account_id": 1,
                    "account_name": "模拟账号",
                    "ok": True,
                    "online": True,
                    "used_human": "1.00 GB",
                    "online_human": "2m 0s",
                    "devices": 1,
                    "user_balance": 5,
                }
            ],
        },
    )
    rc = run(["usage", "--json"], monkeypatch)
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["items"][0]["used_human"] == "1.00 GB"


def test_usage_command_text_and_unsupported(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import usage as usage_mod

    monkeypatch.setattr(
        usage_mod,
        "collect_all",
        lambda store, account_id=0, timeout=6.0: {
            "ok": False,
            "items": [
                {
                    "account_id": 1,
                    "account_name": "模拟账号",
                    "ok": False,
                    "supported": False,
                    "message": "登录方式 http 没有通用用量接口",
                }
            ],
        },
    )
    rc = run(["usage"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 1
    assert "[!!]" in out and "没有通用用量接口" in out


def test_usage_save_and_history(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import usage as usage_mod

    monkeypatch.setattr(
        usage_mod,
        "sample",
        lambda store, account_id=0, timeout=6.0: {
            "ok": True,
            "saved": 1,
            "alerts": [{"account_name": "模拟账号", "message": "余额 5 已低于阈值 10"}],
            "items": [
                {
                    "account_id": 1,
                    "account_name": "模拟账号",
                    "ok": True,
                    "online": True,
                    "used_human": "1.00 GB",
                    "online_human": "2m 0s",
                }
            ],
        },
    )
    rc = run(["usage", "--save"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "已保存 1 条采样" in out and "[告警]" in out

    monkeypatch.setattr(
        usage_mod,
        "history",
        lambda store, account_id=0, limit=20: {
            "ok": True,
            "items": [
                {
                    "ts": "2026-12-25 12:00:00",
                    "account_id": 1,
                    "account_name": "模拟账号",
                    "used_human": "1.00 GB",
                    "online_human": "2m 0s",
                    "user_balance": 5,
                }
            ],
        },
    )
    rc = run(["usage", "--history"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "已用流量" in out and "1.00 GB" in out


def test_usage_summary_command(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import usage as usage_mod

    monkeypatch.setattr(
        usage_mod,
        "daily_usage",
        lambda store, account_id=0: {
            "ok": True,
            "since": "2026-12-26 00:00:00",
            "items": [
                {
                    "account_id": 1,
                    "account_name": "模拟账号",
                    "used_human": "1.00 GB",
                    "duration_human": "2m 0s",
                    "samples": 3,
                    "last_ts": "2026-12-26 08:00:00",
                }
            ],
        },
    )
    rc = run(["usage", "--summary"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "今日用量" in out and "1.00 GB" in out and "2026-12-26 08:00:00" in out

    monkeypatch.setattr(
        usage_mod,
        "daily_usage",
        lambda store, account_id=0: {
            "ok": True,
            "since": "2026-12-26 00:00:00",
            "items": [],
        },
    )
    rc = run(["usage", "--summary"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "还没有采样" in out


def test_ddns_configure_status_and_dry_run(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod
    from campusnet.storage import Store

    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")
    rc = run(
        [
            "ddns", "--configure", "--domain", "home.example.com",
            "--zone", "zone1", "--ttl", "300", "--interval", "120",
        ],
        monkeypatch,
    )
    out = capsys.readouterr()
    assert rc == 0 and "DDNS 已配置" in out.out
    cfg = ddns_mod.load_config(Store())
    assert cfg["domain"] == "home.example.com" and cfg["ttl"] == 300
    assert cfg["token_obf"] == "obf:tok-1" and cfg["enabled"] is True

    monkeypatch.setattr(
        ddns_mod, "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {"ip": "10.1.2.3", "source": source, "detail": "", "type": record_type},
    )
    rc = run(["ddns", "--update", "--dry-run"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "[dry-run]" in out and "10.1.2.3" in out

    rc = run(["ddns"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "已配置" in out


def test_ddns_multi_domain_configure_and_update(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod
    from campusnet.storage import Store

    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")
    rc = run(
        [
            "ddns", "--configure",
            "--domain", "a.example.com,b.example.com",
            "--zone", "zone1",
        ],
        monkeypatch,
    )
    out = capsys.readouterr().out
    assert rc == 0 and "a.example.com, b.example.com" in out
    cfg = ddns_mod.load_config(Store())
    assert cfg["domains"] == ["a.example.com", "b.example.com"]

    preview = {
        "ok": True,
        "dry_run": True,
        "provider": "cloudflare",
        "domain": "a.example.com",
        "domains": ["a.example.com", "b.example.com"],
        "ip": "10.1.2.3",
        "results": [
            {"domain": "a.example.com", "ip": "10.1.2.3", "type": "A", "ttl": 600},
            {"domain": "b.example.com", "ip": "10.1.2.3", "type": "A", "ttl": 600},
        ],
        "planned": {"ttl": 600},
    }
    monkeypatch.setattr(ddns_mod, "update", lambda *a, **k: preview)
    rc = run(["ddns", "--update", "--dry-run"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0
    assert "[dry-run] a.example.com A → 10.1.2.3" in out
    assert "[dry-run] b.example.com A → 10.1.2.3" in out

    partial = {
        **preview,
        "ok": False,
        "dry_run": False,
        "results": [
            {
                "domain": "a.example.com",
                "ip": "10.1.2.3",
                "action": "updated",
            }
        ],
        "errors": [{"domain": "b.example.com", "error": "bad zone"}],
    }
    monkeypatch.setattr(ddns_mod, "update", lambda *a, **k: partial)
    rc = run(["ddns", "--update"], monkeypatch)
    captured = capsys.readouterr()
    assert rc == 1
    assert "b.example.com 失败：bad zone" in captured.err


def test_ddns_source_interface_and_api(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod
    from campusnet.storage import Store

    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")
    monkeypatch.setattr(
        ddns_mod,
        "current_ip",
        lambda *a, **k: {"ip": "10.1.2.3", "source": "interface", "detail": "", "type": "A"},
    )
    rc = run(
        [
            "ddns", "--configure",
            "--domain", "home.example.com", "--zone", "zone1",
            "--source", "interface", "--source-arg", "以太网",
        ],
        monkeypatch,
    )
    out = capsys.readouterr().out
    assert rc == 0 and "source=interface(以太网)" in out
    cfg = ddns_mod.load_config(Store())
    assert cfg["source"] == "interface" and cfg["source_arg"] == "以太网"

    rc = run(["ddns"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "来源：interface(以太网)" in out

    rc = run(
        [
            "ddns", "--configure",
            "--domain", "home.example.com", "--zone", "zone1",
            "--source", "api", "--source-arg", "https://ip.example.com/get?token=demo-token",
        ],
        monkeypatch,
    )
    out = capsys.readouterr().out
    assert rc == 0 and "source=api(已设置)" in out
    assert "demo-token" not in out and "ip.example.com" not in out


def test_ddns_source_command_cli(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod
    from campusnet.storage import Store

    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")
    monkeypatch.setattr(
        ddns_mod,
        "current_ip",
        lambda *a, **k: {
            "ip": "203.0.113.9",
            "source": "command",
            "detail": "command",
            "type": "A",
        },
    )
    rc = run(
        [
            "ddns", "--configure",
            "--domain", "home.example.com", "--zone", "zone1",
            "--source", "command", "--source-arg", "echo 203.0.113.9",
        ],
        monkeypatch,
    )
    out = capsys.readouterr().out
    assert rc == 0 and "source=command(已设置)" in out
    assert "echo 203.0.113.9" not in out
    cfg = ddns_mod.load_config(Store())
    assert cfg["source"] == "command" and cfg["source_arg"] == "echo 203.0.113.9"

    rc = run(["ddns"], monkeypatch)
    out = capsys.readouterr().out
    assert rc == 0 and "来源：command(已设置)" in out
    assert "echo 203.0.113.9" not in out


def test_ddns_without_token_and_unconfigured_update(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    monkeypatch.delenv("CAMPUSNET_DDNS_TOKEN", raising=False)
    rc = run(
        ["ddns", "--configure", "--domain", "home.example.com", "--zone", "zone1"],
        monkeypatch,
    )
    captured = capsys.readouterr()
    assert rc == 2 and "还没有令牌" in captured.err

    rc = run(["ddns", "--update"], monkeypatch)
    captured = capsys.readouterr()
    assert rc == 1 and "未配置" in captured.err


def test_ddns_configure_aliyun(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod
    from campusnet.storage import Store

    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.delenv("CAMPUSNET_DDNS_TOKEN", raising=False)
    monkeypatch.delenv("CAMPUSNET_DDNS_KEY_ID", raising=False)
    rc = run(
        [
            "ddns", "--configure", "--provider", "aliyun",
            "--domain", "home.example.com", "--zone", "example.com",
            "--key-id", "ak", "--token", "sk",
        ],
        monkeypatch,
    )
    out = capsys.readouterr()
    assert rc == 0 and "DDNS 已配置" in out.out
    cfg = ddns_mod.load_config(Store())
    assert cfg["provider"] == "aliyun" and cfg["key_id"] == "ak"
    assert cfg["token_obf"] == "obf:sk"


def test_ddns_configure_aaaa(
    monkeypatch: pytest.MonkeyPatch, capsys, isolated_store: Account
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod
    from campusnet.storage import Store

    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")
    rc = run(
        [
            "ddns", "--configure", "--domain", "home.example.com",
            "--zone", "zone1", "--record-type", "AAAA",
        ],
        monkeypatch,
    )
    out = capsys.readouterr()
    assert rc == 0 and "AAAA" in out.out
    cfg = ddns_mod.load_config(Store())
    assert cfg["record_type"] == "AAAA"


def test_add_binds_interface(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    code = cli.main(
        [
            "add", "--name", "双拨-A",
            "--portal", "http://10.0.0.1/eportal/portal/login",
            "--username", "20240003",
            "--password", "secret",
            "--iface", "以太网 2",
        ]
    )
    assert code == 0
    assert "已添加账号" in capsys.readouterr().out
    from campusnet.storage import Store

    account = next(a for a in Store().list_accounts() if a.name == "双拨-A")
    assert account.interface == "以太网 2"


def test_bind_command_lists_and_sets(isolated_store, capsys: pytest.CaptureFixture, monkeypatch) -> None:  # noqa: ANN001
    from campusnet import bind as bind_mod
    from campusnet.storage import Store

    monkeypatch.setattr(
        bind_mod.access,
        "local_ipv4_addresses",
        lambda platform=None: [("以太网 2", "10.1.0.5"), ("WLAN", "10.2.0.5")],
    )
    acc_id = Store().list_accounts()[0].id

    assert cli.main(["bind"]) == 0
    assert "(默认路由)" in capsys.readouterr().out

    assert cli.main(["bind", str(acc_id), "以太网 2"]) == 0
    out = capsys.readouterr().out
    assert "10.1.0.5" in out
    assert Store().get_account(acc_id).interface == "以太网 2"

    assert cli.main(["bind", str(acc_id)]) == 0
    assert "10.1.0.5" in capsys.readouterr().out

    assert cli.main(["bind", str(acc_id), "--clear"]) == 0
    assert "(默认路由)" in capsys.readouterr().out
    assert Store().get_account(acc_id).interface == ""


def test_bind_command_rejects_missing_account(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    assert cli.main(["bind", "999", "WLAN"]) == 2
    assert "不存在" in capsys.readouterr().err


def test_bind_command_rejects_invalid_interface_like_api(
    isolated_store, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    """审查 cli-api-12：脏网卡名不能绕过 validate_account 写进库。"""
    from campusnet.storage import Store

    acc_id = Store().list_accounts()[0].id
    for bad in ("X" * 100, "eth0\nx", "eth\t0"):
        assert cli.main(["bind", str(acc_id), bad]) == 2
        assert "网卡名" in capsys.readouterr().err
        assert Store().get_account(acc_id).interface == ""
    # 正常名字照旧可写
    assert cli.main(["bind", str(acc_id), "WLAN"]) == 0
    capsys.readouterr()
    assert Store().get_account(acc_id).interface == "WLAN"


def test_add_auto_mode_and_option_escape_hatch(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    code = cli.main(
        [
            "add", "--name", "自动识别",
            "--portal", "http://10.0.0.1/eportal/portal/login",
            "--username", "20240004",
            "--password", "secret",
            "--login-mode", "auto",
            "--extra", '{"R1":"0","para":"00"}',
            "--option", "R3=1",
            "--option", "R1=1",
        ]
    )
    assert code == 0
    assert "已添加账号" in capsys.readouterr().out
    from campusnet.storage import Store

    account = next(a for a in Store().list_accounts() if a.name == "自动识别")
    assert account.login_mode == "auto"
    # --option 覆盖 --extra 里的同名键，并保留其余键
    assert account.extra_fields == {"R1": "1", "para": "00", "R3": "1"}


def test_add_option_rejects_malformed_value(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    code = cli.main(
        [
            "add", "--name", "坏选项",
            "--portal", "http://10.0.0.1/eportal/portal/login",
            "--username", "u", "--password", "p",
            "--option", "novalue",
        ]
    )
    assert code == 2
    assert "KEY=VALUE" in capsys.readouterr().err


def test_add_eportal_mode(isolated_store, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    code = cli.main(
        [
            "add", "--name", "ACSetting",
            "--portal", "http://10.0.0.1/eportal/?c=ACSetting&a=Login",
            "--username", "20240005",
            "--password", "secret",
            "--login-mode", "eportal",
        ]
    )
    assert code == 0
    assert "已添加账号" in capsys.readouterr().out
    from campusnet.storage import Store

    account = next(a for a in Store().list_accounts() if a.name == "ACSetting")
    assert account.login_mode == "eportal"


# ---------- P2-50：ddns / egress / failover 的用户可见分支 ----------


def test_ddns_configure_missing_zone_and_key_id_returns_two(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    """审查 P2-33：缺 zone/key-id 时 configured() 为 False，不能再报「DDNS 已配置」并退出 0。"""
    from campusnet import ddns as ddns_mod

    monkeypatch.setattr(ddns_mod.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")
    monkeypatch.delenv("CAMPUSNET_DDNS_KEY_ID", raising=False)

    rc = cli.main(["ddns", "--configure", "--domain", "home.example.com"])  # cloudflare 没给 --zone
    captured = capsys.readouterr()
    assert rc == 2
    assert "DDNS 已配置" not in captured.out
    assert "缺少 --zone" in captured.err

    rc = cli.main(
        [
            "ddns", "--configure", "--provider", "aliyun", "--domain", "home.example.com",
            "--zone", "example.com", "--token", "sk",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 2
    assert "DDNS 已配置" not in captured.out
    assert "缺少 --key-id" in captured.err

    # 补齐 --zone 后才打印成功文案并退出 0
    rc = cli.main(["ddns", "--configure", "--domain", "home.example.com", "--zone", "zone1"])
    captured = capsys.readouterr()
    assert rc == 0 and "DDNS 已配置" in captured.out and captured.err == ""


def test_ddns_configure_rejects_bad_domain(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setenv("CAMPUSNET_DDNS_TOKEN", "tok-1")
    rc = cli.main(["ddns", "--configure", "--domain", "nodot", "--zone", "z"])
    captured = capsys.readouterr()
    assert rc == 2 and "配置失败" in captured.err


def test_ddns_update_json_skipped_and_success_text(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod

    monkeypatch.setattr(
        ddns_mod,
        "update",
        lambda *a, **k: {
            "ok": True,
            "provider": "cloudflare",
            "domain": "home.example.com",
            "ip": "203.0.113.9",
            "action": "updated",
            "type": "A",
            "planned": {"ttl": 600},
        },
    )
    rc = cli.main(["ddns", "--update"])
    assert rc == 0
    assert "已更新 home.example.com → 203.0.113.9（updated）" in capsys.readouterr().out

    monkeypatch.setattr(
        ddns_mod,
        "update",
        lambda *a, **k: {"ok": True, "skipped": True, "ip": "203.0.113.9"},
    )
    rc = cli.main(["ddns", "--update"])
    assert rc == 0
    assert "IP 未变化（203.0.113.9），跳过" in capsys.readouterr().out

    monkeypatch.setattr(
        ddns_mod,
        "update",
        lambda *a, **k: {
            "ok": True,
            "results": [
                {"domain": "a.example.com", "ip": "203.0.113.9", "action": "updated"},
                {"domain": "b.example.com", "skipped": True},
            ],
        },
    )
    rc = cli.main(["ddns", "--update"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "a.example.com → 203.0.113.9（updated）" in out
    assert "b.example.com：IP 未变化，跳过" in out

    payload = {"ok": True, "domain": "home.example.com", "ip": "203.0.113.9"}
    monkeypatch.setattr(ddns_mod, "update", lambda *a, **k: payload)
    rc = cli.main(["ddns", "--update", "--json"])
    assert rc == 0 and json.loads(capsys.readouterr().out) == payload


def test_ddns_status_prints_current_last_and_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import ddns as ddns_mod

    monkeypatch.setattr(
        ddns_mod,
        "status",
        lambda store: {
            "ok": False,
            "enabled": True,
            "configured": False,
            "provider": "cloudflare",
            "domain": "home.example.com",
            "domains": [],
            "record_type": "A",
            "zone_set": False,
            "token_set": True,
            "key_id_set": False,
            "source": "local",
            "source_arg_set": False,
            "interface": "",
            "ttl": 600,
            "interval": 300,
            "last": {"at": "2026-12-26T08:00:00+08:00", "ip": "203.0.113.5"},
            "current": {"ip": "203.0.113.9", "source": "local"},
            "error": "取 IP 超时",
        },
    )
    rc = cli.main(["ddns"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "状态：未配置" in out and "域名：home.example.com" in out
    assert "当前 IP：203.0.113.9（local）" in out
    assert "上次更新：2026-12-26T08:00:00+08:00 → 203.0.113.5" in out
    assert "取 IP 失败：取 IP 超时" in out


def test_egress_text_output_and_server_parsing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import egress as egress_mod

    monkeypatch.setattr(
        egress_mod,
        "status",
        lambda **kwargs: {
            "ok": True,
            "local_ipv4": "10.0.0.9",
            "public_ip": "203.0.113.1",
            "public_source": "stun",
            "stun": {
                "behavior": "endpoint-independent",
                "mapped": [
                    {"server": "stun:a", "ip": "203.0.113.1", "port": 5000, "latency_ms": 12.5}
                ],
                "errors": [],
            },
            "note": "打洞成功率高",
        },
    )
    rc = cli.main(["egress"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "本地 IPv4: 10.0.0.9" in out
    assert "公网 IPv4: 203.0.113.1（stun）" in out
    assert "stun:a → 203.0.113.1:5000（12.5 ms）" in out
    assert "NAT 映射行为: endpoint-independent — 打洞成功率高" in out

    # 合法 --server 原样传给 status；非法格式返回 2
    seen: dict = {}

    def fake_status(servers=None, timeout=1.5):  # noqa: ANN001, ANN202
        seen.update(servers=servers, timeout=timeout)
        return {
            "ok": False, "local_ipv4": "", "public_ip": "", "public_source": "",
            "stun": {"behavior": "blocked", "mapped": [], "errors": ["超时"]},
            "note": "UDP 被拦截",
        }

    monkeypatch.setattr(egress_mod, "status", fake_status)
    rc = cli.main(["egress", "--server", "stun.example.test:3479", "--timeout", "0.5"])
    out = capsys.readouterr().out
    assert rc == 1 and seen == {"servers": [("stun.example.test", 3479)], "timeout": 0.5}
    assert "本地 IPv4: 未知" in out and "公网 IPv4: 未知（无来源）" in out
    assert "STUN 映射: 不可用（超时）" in out

    rc = cli.main(["egress", "--server", "只给主机"])
    captured = capsys.readouterr()
    assert rc == 2 and "--server 需要 host:port" in captured.err

    rc = cli.main(["egress", "--server", "host.example:notaport"])
    captured = capsys.readouterr()
    assert rc == 2 and "端口非法" in captured.err


def test_failover_status_text_json_and_empty(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import failover

    adapters = [
        failover.Adapter(
            name="以太网", ip="10.0.0.5", gateway="10.0.0.1", index=7, metric=25,
            health={"ok": True, "latency_ms": 12.0},
        ),
        failover.Adapter(
            name="WLAN", ip="10.0.1.5", gateway="", index=8, metric=50,
            is_virtual=True, health={"ok": False},
        ),
        failover.Adapter(name="蓝牙", ip="10.0.2.5", index=9, metric=999),
    ]
    monkeypatch.setattr(
        failover,
        "status",
        lambda probe=False, target="", include_virtual=False: {
            "adapters": [a.as_dict() for a in adapters]
        },
    )
    rc = cli.main(["failover"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[OK  ] 以太网  10.0.0.5  gw=10.0.0.1  ifIndex=7  metric=25  12.0 ms" in out
    assert "[FAIL] WLAN（虚拟）  10.0.1.5  gw=无网关" in out
    assert "[-   ] 蓝牙" in out

    rc = cli.main(["failover", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and [item["name"] for item in payload["adapters"]] == ["以太网", "WLAN", "蓝牙"]

    monkeypatch.setattr(
        failover, "status", lambda probe=False, target="", include_virtual=False: {"adapters": []}
    )
    rc = cli.main(["failover"])
    out = capsys.readouterr().out
    assert rc == 1 and "没有可用的 IPv4 出口" in out


def test_failover_switch_auto_restore_text(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import failover

    eth = failover.Adapter(name="以太网", ip="10.0.0.5", index=7, metric=25)
    wlan = failover.Adapter(name="WLAN", ip="10.0.1.5", index=8, metric=50)
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=False: [eth, wlan])
    switched: dict = {}

    def fake_switch(chosen, store, dry_run=False, demote_others=True, include_virtual=False):  # noqa: ANN001, ANN202
        switched.update(
            name=chosen.name, dry_run=dry_run, demote_others=demote_others,
            include_virtual=include_virtual,
        )
        return {"ok": True, "commands": ["netsh interface ipv4 set interface 8 metric=5"]}

    monkeypatch.setattr(failover, "switch_to", fake_switch)
    rc = cli.main(["failover", "--switch", "WLAN", "--dry-run", "--no-demote"])
    out = capsys.readouterr().out
    assert rc == 0
    assert switched == {"name": "WLAN", "dry_run": True, "demote_others": False, "include_virtual": False}
    assert "[dry-run] 切到 WLAN（10.0.1.5）：指定 WLAN" in out
    assert "[dry-run] netsh interface ipv4 set interface 8 metric=5" in out
    assert "度量只影响新连接" in out

    # 找不到出口 / --auto 缺参数 / 自动选择没有可用出口
    rc = cli.main(["failover", "--switch", "不存在的网卡", "--dry-run"])
    assert rc == 1 and "找不到出口" in capsys.readouterr().err

    rc = cli.main(["failover", "--auto", "--dry-run"])
    assert rc == 2 and "至少需要 --primary 或 --backup" in capsys.readouterr().err

    monkeypatch.setattr(
        failover,
        "select",
        lambda primary, backup, target="", include_virtual=False: (None, "都不通"),
    )
    rc = cli.main(["failover", "--auto", "--primary", "以太网", "--dry-run"])
    assert rc == 1 and "没有可切换的出口：都不通" in capsys.readouterr().err

    # --auto 选中后 --json 把 reason 一起带出
    monkeypatch.setattr(
        failover,
        "select",
        lambda primary, backup, target="", include_virtual=False: (eth, "主用可用"),
    )
    monkeypatch.setattr(failover, "switch_to", lambda chosen, store, **k: {"ok": True, "commands": ["cmd"]})
    rc = cli.main(["failover", "--auto", "--primary", "以太网", "--dry-run", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["reason"] == "主用可用"

    # restore：有恢复项打命令、空恢复项打提示、--json 输出结构化
    monkeypatch.setattr(
        failover,
        "restore",
        lambda store, dry_run=False: {"ok": True, "restored": ["netsh metric=auto"]},
    )
    rc = cli.main(["failover", "--restore", "--dry-run"])
    assert rc == 0 and "[dry-run] netsh metric=auto" in capsys.readouterr().out

    monkeypatch.setattr(
        failover,
        "restore",
        lambda store, dry_run=False: {"ok": True, "restored": [], "message": "没有需要恢复的度量记录"},
    )
    rc = cli.main(["failover", "--restore", "--dry-run"])
    assert rc == 0 and "没有需要恢复的度量记录" in capsys.readouterr().out

    monkeypatch.setattr(
        failover, "restore", lambda store, dry_run=False: {"ok": True, "restored": ["cmd"]}
    )
    rc = cli.main(["failover", "--restore", "--dry-run", "--json"])
    assert rc == 0 and json.loads(capsys.readouterr().out)["restored"] == ["cmd"]


def test_failover_error_paths(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    from campusnet import failover

    monkeypatch.setattr(
        failover, "adapters", lambda include_virtual=False: [failover.Adapter(name="以太网", ip="10.0.0.5")]
    )

    def need_admin(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise failover.FailoverError("需要管理员权限", needs_admin=True)

    monkeypatch.setattr(failover, "switch_to", need_admin)
    rc = cli.main(["failover", "--switch", "以太网", "--dry-run"])
    err = capsys.readouterr().err
    assert rc == 1 and "需要管理员： 需要管理员权限" in err
    assert "可用管理员终端重跑" in err

    monkeypatch.setattr(
        failover,
        "switch_to",
        lambda *a, **k: (_ for _ in ()).throw(failover.FailoverError("切换失败")),
    )
    rc = cli.main(["failover", "--switch", "以太网", "--dry-run"])
    err = capsys.readouterr().err
    assert rc == 1 and "失败： 切换失败" in err


def test_speedtest_malformed_url_exits_2_without_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    """审查 cli-api-6：speedtest --url 传畸形地址给 stderr 提示 + 退出码 2。"""
    from campusnet import speedup as speedup_mod

    called: list = []
    monkeypatch.setattr(
        speedup_mod, "speedtest", lambda **kwargs: called.append(kwargs)
    )
    rc = run(["speedtest", "--url", "http://[bad"], monkeypatch)
    captured = capsys.readouterr()
    assert rc == 2
    assert "url 不合法" in captured.err
    assert "Traceback" not in captured.err
    assert called == []
