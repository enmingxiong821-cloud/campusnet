"""故障排查包 bundle：zip 内容、脱敏与 CLI。"""

from __future__ import annotations

import json
import zipfile

import pytest
from campusnet import bundle, cli
from campusnet.storage import Account


def _read_zip(path) -> dict[str, str]:  # noqa: ANN001
    with zipfile.ZipFile(path) as archive:
        return {name: archive.read(name).decode("utf-8") for name in archive.namelist()}


def test_mask_username_and_redaction_helpers() -> None:
    assert bundle._mask_username("") == ""
    assert bundle._mask_username("ab") == "**"
    assert bundle._mask_username("abcd") == "a**d"
    assert bundle._mask_username("20240001") == "20****01"
    settings = bundle._redact_settings(
        {"interval": 15, "notify_key": "secret", "notify_url": "http://x", "quiet_hours": ""}
    )
    assert settings["interval"] == 15 and settings["quiet_hours"] == ""
    assert settings["notify_key"] == "***" and settings["notify_url"] == "***"
    # ddns_config 整体是一个 dict：token_obf / key_id / zone / 带令牌的 source_arg
    # 必须打码（P1-1），只有枚举与数值类子键露出。
    ddns = bundle._redact_settings(
        {
            "ddns_config": {
                "provider": "cloudflare",
                "domain": "home.example.com",
                "domains": ["home.example.com"],
                "source": "api",
                "source_arg": "https://ip.example.com/ip?token=abc",
                "zone": "zone123",
                "token_obf": "obf:tok",
                "key_id": "AKID123",
                "ttl": 600,
                "enabled": True,
            }
        }
    )["ddns_config"]
    assert ddns["provider"] == "cloudflare" and ddns["domain"] == "home.example.com"
    assert ddns["ttl"] == 600 and ddns["enabled"] is True
    assert ddns["source_arg"] == "***" and ddns["zone"] == "***"
    assert ddns["token_obf"] == "***" and ddns["key_id"] == "***"
    blob = json.dumps(ddns)
    assert "abc" not in blob and "AKID123" not in blob and "obf:tok" not in blob
    # interface 的 source_arg 是网卡名，保留
    iface = bundle._redact_settings(
        {"ddns_config": {"source": "interface", "source_arg": "以太网", "token_obf": "x"}}
    )["ddns_config"]
    assert iface["source_arg"] == "以太网" and iface["token_obf"] == "***"
    account = bundle._redact_account(
        {
            "username": "20240001",
            "extra_fields": {"capture": "json", "X-Token": "t", "match_ssid": "CAMPUS"},
        }
    )
    assert account["username"] == "20****01"
    assert account["extra_fields"]["capture"] == "***"
    assert account["extra_fields"]["X-Token"] == "***"
    assert account["extra_fields"]["match_ssid"] == "CAMPUS"


def test_redact_account_masks_name_and_url_query() -> None:
    """审查 P2-7：备注名与 username 同样打码；门户/探活 URL 去掉查询串与 userinfo。"""
    account = bundle._redact_account(
        {
            "name": "2023123456",
            "username": "2023123456",
            "portal_url": "http://10.0.0.1/eportal/?token=abc&x=1",
            "probe_url": "https://user:pw@example.com/check?key=secret#frag",
            "extra_fields": {"match_ssid": "CAMPUS"},
        }
    )
    blob = json.dumps(account, ensure_ascii=False)
    assert account["name"] == bundle._mask_username("2023123456")
    assert "2023123456" not in blob
    assert account["portal_url"] == "http://10.0.0.1/eportal/"
    assert account["probe_url"] == "https://example.com/check"
    assert "token" not in blob and "abc" not in blob
    assert "secret" not in blob and "frag" not in blob and "user:pw" not in blob
    assert account["extra_fields"]["match_ssid"] == "CAMPUS"
    # 畸形 URL 也不能让排查包生成失败
    broken = bundle._redact_account(
        {"username": "u1", "name": "x", "portal_url": "http://[::1", "probe_url": ""}
    )
    assert broken["portal_url"] == "***" and broken["probe_url"] == ""


def test_build_bundle_zips_redacted_files(store, tmp_path, monkeypatch) -> None:  # noqa: ANN001
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(logs))
    (logs / "campusnet-2026-12-26.log").write_text("\n".join(f"old {i}" for i in range(20)), encoding="utf-8")
    (logs / "campusnet-2026-12-27.log").write_text("\n".join(f"new {i}" for i in range(20)), encoding="utf-8")

    account = Account(
        name="宿舍",
        portal_url="http://10.0.0.1/eportal/",
        username="20240001",
        password="pw-secret",
        extra_fields={"capture": "{\"url\": \"http://10.0.0.1\"}", "match_ssid": "CAMPUS"},
    )
    store.add_account(account)
    store.set_setting("notify_key", "notify-secret")
    store.set_setting(
        "ddns_config",
        {
            "provider": "aliyun",
            "domain": "home.example.com",
            "zone": "zone-secret",
            "key_id": "AKID-SECRET",
            "token_obf": "obf:secret",
            "source": "command",
            "source_arg": "curl -H 'X-Token: ddns-secret' https://ip.example.com",
        },
    )
    store.set_setting("interval", 15)
    store.add_event("测试事件", level="info", stage="test")

    result = bundle.build_bundle(tmp_path / "diag", store=store, events_limit=5, lines=3)
    path = tmp_path / "diag.zip"
    assert result["path"] == str(path) and path.exists()
    files = _read_zip(path)
    assert {"info.json", "doctor.json", "accounts.json", "events.json", "settings.json"} <= set(files)
    assert "logs/campusnet-2026-12-27.log" in files and "logs/campusnet-2026-12-26.log" in files
    assert files["logs/campusnet-2026-12-27.log"].splitlines() == ["new 17", "new 18", "new 19"]

    info = json.loads(files["info.json"])
    assert info["version"]
    accounts = json.loads(files["accounts.json"])
    assert accounts[0]["username"] == "20****01"
    assert accounts[0]["name"] == "**"
    assert "token" not in accounts[0]["portal_url"]
    assert accounts[0]["extra_fields"]["capture"] == "***"
    assert accounts[0]["extra_fields"]["match_ssid"] == "CAMPUS"
    assert "pw-secret" not in files["accounts.json"] and "20240001" not in files["accounts.json"]
    settings = json.loads(files["settings.json"])
    assert settings["notify_key"] == "***" and settings["interval"] == 15
    assert settings["ddns_config"]["key_id"] == "***"
    assert settings["ddns_config"]["token_obf"] == "***"
    assert settings["ddns_config"]["zone"] == "***"
    assert settings["ddns_config"]["source_arg"] == "***"
    assert "AKID-SECRET" not in files["settings.json"] and "ddns-secret" not in files["settings.json"]
    events = json.loads(files["events.json"])
    assert events and events[0]["message"] == "测试事件"


def test_build_bundle_without_store(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path / "empty-logs"))
    result = bundle.build_bundle(tmp_path / "x.zip")
    files = _read_zip(result["path"])
    assert "info.json" in files and "doctor.json" in files
    assert "accounts.json" not in files and "settings.json" not in files
    assert result["size"] > 0


def test_build_bundle_survives_broken_store(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    class Broken:
        def list_accounts(self):
            raise RuntimeError("db gone")

        def list_events(self, limit=100):  # noqa: ANN001, ARG002
            raise RuntimeError("db gone")

        def all_settings(self):
            raise RuntimeError("db gone")

    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path / "none"))
    result = bundle.build_bundle(tmp_path / "b", store=Broken())
    files = _read_zip(result["path"])
    assert "error" in files["accounts.json"] and "error" in files["settings.json"]


def test_cli_bundle_writes_zip(store, tmp_path, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    out = tmp_path / "cli-bundle.zip"
    assert cli.main(["bundle", "--out", str(out), "--events", "10", "--lines", "5"]) == 0
    text = capsys.readouterr().out
    assert "已生成排查包" in text and "events.json" in text
    assert out.exists()
    assert cli.main(["bundle", "--out", str(tmp_path / "j.zip"), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["path"].endswith("j.zip") and "info.json" in payload["files"]


def test_build_bundle_redacts_events_account_name_and_url_secrets(store, tmp_path) -> None:  # noqa: ANN001
    """security-surface-4：events.json 同样脱敏——账号名打码、URL 去查询串、敏感 KV 打码。"""
    from campusnet import stealth

    stealth.configure(redact=False)  # 模拟入库时没被隐身脱敏处理过的历史事件
    account = Account(
        name="张三",
        portal_url="http://10.0.0.1/",
        username="2023123456",
        password="pw",
    )
    acc_id = store.add_account(account)
    store.add_event(
        "张三(2023123456): 登录失败 Location=http://10.0.0.1/eportal/login?token=tok-abc&x=1#frag",
        level="warning",
        stage="login",
        account_id=acc_id,
    )
    store.add_event(
        "2023123456 探活失败 detail=http://10.0.0.1/probe?key=probe-secret",
        level="warning",
        stage="probe",
        account_id=acc_id,
    )
    store.add_event(
        "2023123456 其它泄露 token=raw-tok-2&upwd=CIPHER-9",
        level="warning",
        stage="probe",
        account_id=acc_id,
    )
    result = bundle.build_bundle(tmp_path / "ev.zip", store=store, events_limit=10)
    files = _read_zip(result["path"])
    events = json.loads(files["events.json"])
    assert len(events) == 3
    blob = json.dumps(events, ensure_ascii=False)
    assert "张三" not in blob
    assert "2023123456" not in blob
    assert bundle._mask_username("2023123456") in blob
    assert "tok-abc" not in blob and "frag" not in blob
    assert "probe-secret" not in blob and "raw-tok-2" not in blob and "CIPHER-9" not in blob
    assert "eportal/login" in blob and "probe" in blob


def test_redact_event_text_masks_quoted_json_keys() -> None:
    """security-surface-1：事件正文里 JSON 片段的引号键同样打码。"""
    out = bundle._redact_event_text(
        'got {"passwd":"hunter2","access_token":"TK99"}', {}
    )
    assert "hunter2" not in out and "TK99" not in out
    assert '"passwd":"***"' in out and '"access_token":"***"' in out


def test_redact_account_scrubs_extra_fields_urls_and_query_tokens() -> None:
    """security-surface-7：extra_fields 里 URL/查询串值去查询串并打码敏感参数。"""
    account = bundle._redact_account(
        {
            "username": "u1",
            "extra_fields": {
                "captive_api": "https://cap.example/api?token=XXX",
                "landing_url": "http://p/?secret=1",
                "queryString": "wlanuserip=1&token=YYY",
                "nested": {"probe_url": "http://p/c?key=K"},
                "match_ssid": "CAMPUS",
                "retries": 3,
            },
        }
    )
    extra = account["extra_fields"]
    assert extra["captive_api"] == "https://cap.example/api"
    assert extra["landing_url"] == "http://p/"
    assert "YYY" not in extra["queryString"] and "token=***" in extra["queryString"]
    assert extra["nested"]["probe_url"] == "http://p/c"
    assert extra["match_ssid"] == "CAMPUS" and extra["retries"] == 3
    blob = json.dumps(account)
    assert "XXX" not in blob and "YYY" not in blob and "secret" not in blob


def test_build_bundle_scrubs_log_tail_secrets(store, tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-2：bundle 收录日志尾部前再脱敏，打印出来的令牌/口令不进包。"""
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(logs))
    (logs / "campusnet-2026-12-27.log").write_text(
        "portal http://1.2.3.4/eportal/index.jsp?token=tok-login-9\n"
        "print passwd=hunter2 ok=1\n",
        encoding="utf-8",
    )
    result = bundle.build_bundle(tmp_path / "logs.zip", store=store, lines=10)
    files = _read_zip(result["path"])
    tail = files["logs/campusnet-2026-12-27.log"]
    assert "tok-login-9" not in tail and "hunter2" not in tail
    assert "passwd=***" in tail
    assert "ok=1" in tail


# ------ review4 security-surface-2 / security-surface-4 / security-surface-7 ------


def test_redact_event_text_scrubs_non_url_secrets_and_short_keys() -> None:
    """security-surface-2：事件正文里非 URL 的 chksum/info/rcn/challenge/cookie 也要遮。"""
    out = bundle._redact_event_text(
        "chksum=deadbeef info={SRBX1}abcdef cookie=JSESSIONID=abc challenge=token123 rcn=abc123",
        {},
    )
    for leaked in ("deadbeef", "abcdef", "JSESSIONID", "token123", "abc123"):
        assert leaked not in out, leaked
    assert "chksum=***" in out and "info=***" in out


def test_bundle_doctor_json_redacts_home_paths(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-7：doctor.json 的 detail 也要脱敏（home → ~），不能漏主机路径。"""
    from pathlib import Path

    from campusnet import doctor as doctor_mod

    home = str(Path.home())
    fake_checks = [
        doctor_mod.Check("数据目录", doctor_mod.OK, f"{home}\\app\\data"),
        doctor_mod.Check("运行日志", doctor_mod.OK, f"{home}/app/logs/campusnet-2026-12-27.log"),
        doctor_mod.Check("其他", doctor_mod.OK, "正常"),
    ]
    monkeypatch.setattr(doctor_mod, "run", lambda probe=False: fake_checks)

    result = bundle.build_bundle(tmp_path / "doc.zip")
    doctor_text = _read_zip(result["path"])["doctor.json"]
    payload = json.loads(doctor_text)
    for item in payload:
        assert home not in item["detail"], item["detail"]
    assert payload[0]["detail"].startswith("~")
    assert payload[2]["detail"] == "正常"
    assert payload[0]["name"] == "数据目录" and payload[0]["status"] == doctor_mod.OK


def test_build_bundle_masks_orphan_event_account_prefixes(store, tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-4：删号后事件仍在表里；排查包要按 account_id 前缀补打码。"""
    from campusnet import stealth

    stealth.configure(redact=False)  # 模拟入库时没被脱敏处理过的历史事件
    account = Account(
        name="李四",
        portal_url="http://10.0.0.1/",
        username="20231234567",
        password="pw",
    )
    acc_id = store.add_account(account)
    store.add_event("李四: 探活失败 offline - x", level="warning", stage="probe", account_id=acc_id)
    assert store.delete_account(acc_id) is True
    # 历史/外部写入的孤儿事件：account_id 已不在 accounts 里，正文还带学号前缀
    with store._connection() as conn:
        conn.execute(
            "INSERT INTO events (account_id, level, stage, state, message) VALUES (?,?,?,?,?)",
            (9999, "warning", "probe", "offline", "20239999999: 探活失败 offline - x"),
        )

    result = bundle.build_bundle(tmp_path / "orphan.zip", store=store, events_limit=10)
    events_text = _read_zip(result["path"])["events.json"]
    assert "李四" not in events_text and "20231234567" not in events_text
    assert "20239999999" not in events_text
    assert bundle._mask_username("20239999999") in events_text


# ------ review5 security-surface-6 / security-surface-7 / security-surface-9 / security-surface-10 ------


def test_redact_extra_fields_uses_shared_sensitive_hints() -> None:
    """security-surface-6：extra_fields 的键名词表与 stealth 落盘/事件正文同口径。"""
    account = bundle._redact_account(
        {
            "username": "u1",
            "extra_fields": {
                "pass": "PW12345",
                "wlan_user_pass": "PW12345",
                "auth_ticket": "ST-999",
                "session_id": "SESS-999",
                "credential": "C-1",
                "user_account": "20231234567",
                "Authorization": "Bearer TOK",
                "chksum": "abc",
                "capture": "{}",
                "match_ssid": "CAMPUS",
            },
        }
    )
    extra = account["extra_fields"]
    for key in (
        "pass",
        "wlan_user_pass",
        "auth_ticket",
        "session_id",
        "credential",
        "user_account",
        "Authorization",
        "chksum",
        "capture",
    ):
        assert extra[key] == "***", key
    assert extra["match_ssid"] == "CAMPUS"
    blob = json.dumps(account, ensure_ascii=False)
    for leaked in ("PW12345", "ST-999", "SESS-999", "C-1", "20231234567", "Bearer TOK"):
        assert leaked not in blob, leaked


def test_bundle_redacts_even_when_stealth_redact_off(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-7：stealth_redact=false 时排查包/日志尾部仍然脱敏。"""
    from pathlib import Path

    from campusnet import stealth

    stealth.configure(redact=False)
    home = str(Path.home())
    text = (
        "门户返回 {MD5}deadbeef1234 来自 "
        f"{home}\\Desktop\\x\\campusnet.log token=TK99 http://1.2.3.4/login?ticket=ST-1"
    )
    for out in (bundle._redact_event_text(text, {}), bundle._redact_log_text(text)):
        assert "deadbeef1234" not in out and "TK99" not in out and "ST-1" not in out
        assert home not in out and "~" in out

    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(logs))
    (logs / "campusnet-2026-12-27.log").write_text(text + "\n", encoding="utf-8")
    result = bundle.build_bundle(tmp_path / "off.zip", lines=10)
    tail = _read_zip(result["path"])["logs/campusnet-2026-12-27.log"]
    assert "deadbeef1234" not in tail and "TK99" not in tail and home not in tail


def test_redact_log_text_masks_account_names_and_url_queries() -> None:
    """security-surface-9 / 10：日志尾部同样打码账号名、去掉 URL 查询串。"""
    name_map = {"20231234567": bundle._mask_username("20231234567")}
    out = bundle._redact_log_text(
        "[ OK ] 探活 20231234567: online - Microsoft Connect Test", name_map
    )
    assert "20231234567" not in out
    assert bundle._mask_username("20231234567") in out
    assert "探活" in out and "online" in out

    cases = (
        "[ OK ] 探活 x: redirected - HTTP 302 -> http://10.0.0.1/login?ticket=ST-12345&sign=abc",
        "门户 URL：http://10.0.0.1/portal?sessionid=SESS-123&code=CODE-9",
        "http://10.0.0.1/srun_portal_pc?ac_id=1&theme=pro",
    )
    for text in cases:
        out = bundle._redact_log_text(text)
        assert "?" not in out, out
        for leaked in ("ST-12345", "sign=abc", "CODE-9", "ac_id=1", "theme=pro"):
            assert leaked not in out, leaked


def test_bundle_logs_tail_masks_account_name_from_doctor_output(
    store, tmp_path, monkeypatch  # noqa: ANN001
) -> None:
    """security-surface-9：doctor 的「探活 学号」经 print 落进日志，bundle 日志尾部也要遮。"""
    logs = tmp_path / "logs"
    logs.mkdir()
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(logs))
    account = Account(
        name="宿舍",
        portal_url="http://10.0.0.1/",
        username="20231234567",
        password="pw",
    )
    store.add_account(account)
    (logs / "campusnet-2026-12-27.log").write_text(
        "[ OK ] 探活 20231234567: online - Microsoft Connect Test\n"
        "print token=LOGFILE-TOKEN\n",
        encoding="utf-8",
    )
    result = bundle.build_bundle(tmp_path / "doc-logs.zip", store=store, lines=10)
    tail = _read_zip(result["path"])["logs/campusnet-2026-12-27.log"]
    assert "20231234567" not in tail
    assert bundle._mask_username("20231234567") in tail
    assert "LOGFILE-TOKEN" not in tail
