"""检测工装自测：规则可加载、夹具正反例成立、聚合/beacon/JA3 边界正确。"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "network"))

import ja3 as ja3_mod  # noqa: E402
import sigma_lite  # noqa: E402
import verify_network as net  # noqa: E402
import verify_signatures as sig  # noqa: E402


def test_all_sigma_rules_pass_fixture_replay() -> None:
    result = sig.run(sig.DEFAULT_RULES, sig.DEFAULT_FIXTURES)
    assert result["ok"], result["event_failures"]
    assert result["rules"] == 21
    assert all(item["ok"] for item in result["coverage"])


def test_rule_inventory_has_attack_tags_and_known_levels() -> None:
    rules = sigma_lite.load_rules(sig.DEFAULT_RULES)
    for rule in rules:
        assert rule["id"].startswith("DET-S")
        assert rule["level"] in sigma_lite.LEVELS
        assert any(str(t).startswith("attack.t") for t in rule["tags"])
        assert rule["falsepositives"]


def test_negative_control_task_name_breaks_match() -> None:
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S1-01")
    events = [
        {"logsource": {"product": "windows", "service": "security"},
         "fields": {"EventID": 4698, "TaskName": "\\OneDrive Update"}},
    ]
    assert sigma_lite.evaluate_rule(rule, events) == set()
    events[0]["fields"]["TaskName"] = "\\campusnet"
    assert sigma_lite.evaluate_rule(rule, events) == {0}


def test_det_s5_02_covers_reg_exe_writes() -> None:
    """审查 detection-audit-1：powerprep 走 reg add，Sysmon 13 的 Image 是 reg.exe。"""
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S5-02")
    base = {"logsource": {"product": "windows", "category": "registry_set"}}

    def ev(image: str, target: str) -> dict:
        return dict(base, fields={"EventID": 13, "Image": image, "TargetObject": target})

    hiberboot = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled"
    rdp = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections"
    assert sigma_lite.evaluate_rule(rule, [ev(r"C:\Windows\System32\reg.exe", hiberboot)]) == {0}
    assert sigma_lite.evaluate_rule(rule, [ev(r"C:\Windows\System32\reg.exe", rdp)]) == {0}
    unrelated = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path"
    assert sigma_lite.evaluate_rule(rule, [ev(r"C:\Windows\System32\reg.exe", unrelated)]) == set()


def test_aggregation_threshold_is_strictly_greater() -> None:
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S2-03")
    base = {"logsource": {"category": "web", "product": "proxy"}}
    fields = {"src_ip": "10.0.0.5", "method": "GET", "host": "www.msftconnecttest.com"}
    twenty = [dict(base, fields=dict(fields)) for _ in range(20)]
    assert sigma_lite.evaluate_rule(rule, twenty) == set()
    twenty_one = twenty + [dict(base, fields=dict(fields))]
    assert sigma_lite.evaluate_rule(rule, twenty_one) == set(range(21))


def test_condition_parser_handles_quantifiers_and_not() -> None:
    selections = {"selection_a": {"x": "1"}, "selection_b": {"y": "2"}, "filter": {"z": "3"}}
    event = {"x": "1", "y": "2", "z": "9"}
    assert sigma_lite._eval_condition("1 of selection_*", selections, event)
    assert sigma_lite._eval_condition("all of selection_* and not filter", selections, event)
    assert not sigma_lite._eval_condition("selection_a and filter", selections, event)


def test_validate_rule_accepts_quantifier_wildcard() -> None:
    """审查 P2-68：校验器必须接受评估器支持的 `1 of selection_*` 语法。"""
    rule = {
        "id": "T-1",
        "title": "quantifier",
        "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "detection": {
            "selection_a": {"method": "GET"},
            "selection_b": {"method": "POST"},
            "filter": {"host": "ok.example"},
            "condition": "1 of selection_* and not filter",
        },
        "level": "low",
        "tags": ["attack.t1071.001"],
        "falsepositives": ["none"],
    }
    assert sigma_lite.validate_rule(rule) == []
    assert sigma_lite.validate_rule(
        dict(rule, detection=dict(rule["detection"], condition="all of selection_*"))
    ) == []
    events = [
        {"logsource": {"category": "web", "product": "proxy"},
         "fields": {"method": "GET", "host": "x.example"}},
    ]
    assert sigma_lite.evaluate_rule(rule, events) == {0}
    bad = dict(rule, detection=dict(rule["detection"], condition="1 of missing_*"))
    assert any("不存在的 selection" in msg for msg in sigma_lite.validate_rule(bad))


def test_http_signatures_pass_fixtures() -> None:
    """审查 P3-67：正例夹具全过，且篡改请求后必须报失败（防 evaluate_http 恒返回空）。"""
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    fixtures = net.load_jsonl(net.HTTP_FIXTURES)
    assert net.evaluate_http(signatures, fixtures) == []
    tampered = json.loads(json.dumps(fixtures))
    victim = next(row for row in tampered if "NET-S2-01" in (row.get("expect") or []))
    victim["request"]["accept_encoding"] = "gzip, deflate, br, zstd"
    failures = net.evaluate_http(signatures, tampered)
    assert failures
    hit = next(f for f in failures if f["case"] == victim["_case"])
    assert "NET-S2-01" in hit["expected"] and hit["actual"] == []


def test_http_match_requires_all_conditions() -> None:
    sig_row = {
        "method": ["POST"],
        "path_suffix": ["/eportal/portal/login"],
        "query_contains_all": ["callback=dr1003", "login_method=1", "rcn="],
    }
    good = {"method": "POST", "path": "/eportal/portal/login",
            "query": "callback=dr1003&login_method=1&rcn=abc"}
    assert net.match_request(sig_row, good)
    assert not net.match_request(sig_row, dict(good, method="GET"))
    assert not net.match_request(sig_row, dict(good, query="callback=dr1003&login_method=1"))
    assert not net.match_request(sig_row, dict(good, path="/eportal/portal/login/extra"))


def test_http_match_rejects_unknown_keys() -> None:
    """复核 9：拼错的 match 键（如 path_sufix）必须报错而不是静默忽略。"""
    bad = {"method": ["POST"], "path_sufix": ["/eportal/portal/login"]}
    with pytest.raises(ValueError, match="path_sufix"):
        net.match_request(bad, {"method": "POST", "path": "/eportal/portal/login"})
    with pytest.raises(ValueError, match="未知键"):
        net.validate_match({"query_contains_al": ["x"]})


def test_beacon_cv_boundaries() -> None:
    import random

    rng = random.Random(7)
    t = 1700000000.0
    steady = [t]
    for _ in range(15):
        t += 15 * (1 + rng.uniform(-0.15, 0.15))
        steady.append(t)
    result = net.beacon_analysis(steady)
    assert result["is_beacon"] and result["cv"] < 0.35
    assert net.beacon_analysis([t + i * 15 for i in range(4)])["is_beacon"] is False
    assert net.beacon_analysis([t + x for x in (0, 5, 60, 61, 200, 205, 400, 403)])["is_beacon"] is False
    # 固定 15s 间隔 CV=0，但 2 小时级间隔超出上限
    assert net.beacon_analysis([t + i * 7200 for i in range(10)])["is_beacon"] is False


def test_beacon_fixtures_pass() -> None:
    assert net.evaluate_beacon(net.load_jsonl(net.BEACON_FIXTURES)) == []


def test_ja3_parses_python_client_hello() -> None:
    hello = ja3_mod.parse_client_hello(ja3_mod.python_client_hello("portal.example.edu"))
    assert hello["sni"] == "portal.example.edu"
    assert hello["version"] == 771
    assert hello["ciphers"] and hello["extensions"]
    assert 0x000A in hello["extensions"] and 0x000B in hello["extensions"]
    text = ja3_mod.ja3_string(hello)
    assert len(text.split(",")) == 5
    assert len(ja3_mod.ja3_hash(hello)) == 32


def test_ja3_rejects_non_handshake() -> None:
    with pytest.raises(ja3_mod.ClientHelloError):
        ja3_mod.parse_client_hello(b"GET / HTTP/1.1\r\n\r\n")
    with pytest.raises(ja3_mod.ClientHelloError):
        ja3_mod.parse_client_hello(b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00")


def test_tls_classification_and_fixtures() -> None:
    baseline = ja3_mod.load_baseline()
    py = ja3_mod.python_ja3()
    assert ja3_mod.classify(py, baseline=baseline, python=py) == "python-ssl"
    assert ja3_mod.classify("deadbeef", baseline=baseline, python=py) == "unknown"
    assert net.evaluate_tls(net.load_jsonl(net.TLS_FIXTURES), baseline) == []


def test_ja3_golden_vectors_parse_to_fixed_string_and_hash() -> None:
    """审查 P2-63：固定 ClientHello 捕获必须算出写死的 JA3 string/hash（打破自证循环）。"""
    rows = [r for r in net.load_jsonl(net.TLS_FIXTURES) if "client_hello_hex" in r]
    assert len(rows) >= 2
    hashes = set()
    for row in rows:
        hello = ja3_mod.parse_client_hello(bytes.fromhex(row["client_hello_hex"]))
        assert hello["sni"] == row["expect_sni"]
        assert ja3_mod.ja3_string(hello) == row["expect_ja3_string"]
        assert ja3_mod.ja3_hash(hello) == row["expect_ja3_hash"]
        hashes.add(row["expect_ja3_hash"])
    assert "93c7d42c0df602fb91589311534831f5" in hashes


def test_python_ssl_uses_recorded_baseline_not_only_local_interpreter(monkeypatch) -> None:
    """审查 P2-63：分类不绑定当前解释器指纹；异机部署用 python_baseline 列表命中。"""
    baseline = ja3_mod.load_baseline()
    recorded = ja3_mod.load_python_baseline()
    assert len(recorded) >= 2
    monkeypatch.setattr(ja3_mod, "python_ja3", lambda *a, **k: "ffffffffffffffffffffffffffffffff")
    for digest in recorded:
        assert ja3_mod.classify(digest, baseline=baseline) == "python-ssl"
    # 夹具分类只认记录在案的基线（python=[]），不掺当前解释器指纹
    assert ja3_mod.classify(recorded[-1], baseline=baseline, python=[]) == "python-ssl"
    assert ja3_mod.classify(recorded[-1], baseline=baseline) == "python-ssl"


def test_cli_entrypoints_exit_zero(capsys: pytest.CaptureFixture[str]) -> None:
    assert sig.main(["--list"]) == 0
    assert sig.main(["--json"]) == 0
    assert net.main(["--list"]) == 0
    assert net.main(["--json"]) == 0
    out = capsys.readouterr().out
    assert "DET-S1-01" in out or "NET-S3-04" in out


def test_current_stealth_headers_hit_http_rules() -> None:
    """用当前 stealth.headers() 生成的事件必须命中 DET-S2-02 / DET-S3-04（防规则漂移）。

    v2.11 之前 stealth 不补 Accept-Encoding，urllib 发 identity；后来改成 gzip, deflate
    后两条规则的前提悄悄失效（2026-12-27 审查 P1-8）。这里把 stealth 的真实输出接进
    规则与签名回放：下次再改请求头导致漂移，这条用例会直接红。
    """
    sys.path.insert(0, str(HERE.parent / "project" / "backend"))
    from campusnet import stealth

    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    by_id = {s["id"]: s for s in signatures}
    logsource = {"category": "web", "product": "proxy"}
    for profile in ("chrome", "edge", "firefox"):
        header = stealth.headers(profile)
        probe = {
            "src_ip": "10.0.0.5",
            "method": "GET",
            "host": "connectivitycheck.gstatic.com",
            "path": "/generate_204",
            "query": "",
            "user_agent": header["User-Agent"],
            "accept_encoding": header["Accept-Encoding"],
        }
        assert sigma_lite.evaluate_rule(
            rules["DET-S2-02"], [{"logsource": logsource, "fields": probe}]
        ) == {0}, profile
        assert net.match_request(by_id["NET-S2-01"]["match"], probe), profile
        login = dict(probe, method="POST", host="10.0.0.1", path="/eportal/portal/login")
        assert sigma_lite.evaluate_rule(
            rules["DET-S3-04"], [{"logsource": logsource, "fields": login}]
        ) == {0}, profile
        assert net.match_request(by_id["NET-S3-04"]["match"], login), profile
        # 真浏览器会带 br / zstd：同一请求换成真浏览器的编码头后两条规则都不该命中
        browser = dict(login, accept_encoding="gzip, deflate, br, zstd")
        assert sigma_lite.evaluate_rule(
            rules["DET-S3-04"], [{"logsource": logsource, "fields": browser}]
        ) == set(), profile


def test_ja3_empty_fields_encode_as_empty_string() -> None:
    """审查 P3-94：空 curves/point_formats 按标准 JA3 编码为空串（与 tshark 一致）。"""
    hello = {
        "version": 771,
        "ciphers": [4865],
        "extensions": [],
        "curves": [],
        "point_formats": [],
    }
    assert ja3_mod.ja3_string(hello) == "771,4865,,,"
    assert len(ja3_mod.ja3_hash(hello)) == 32
    assert ja3_mod._decimal([0x0A0A, 0x1A1A]) == ""
    assert ja3_mod._decimal([0x0A0A, 0x1301]) == "4865"


def test_portal_rules_stay_in_sync_with_signatures() -> None:
    """审查 P3-95：Suricata portal.rules 与 signatures.json 的 id/域名/UA 不漂移。"""
    rules_text = (net.HERE / "portal.rules").read_text(encoding="utf-8")
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    by_id = {s["id"]: s for s in signatures}
    # msg 里的 NET-* 家族集合必须覆盖签名家族（NET-S3-01A/B 等同属 NET-S3-01）
    families = {re.sub(r"[A-Z]$", "", sid) for sid in by_id}
    msg_ids = set(re.findall(r"msg:\"DET (NET-S\d-\d+)", rules_text))
    assert families <= msg_ids, sorted(families - msg_ids)
    # sid 唯一且连续覆盖 9002001、9003001–9003009（9003009 = NET-S3-06 ACSetting）
    sids = re.findall(r"\bsid:(\d+);", rules_text)
    assert len(sids) == len(set(sids)) == 10
    assert set(sids) == {"9002001", *(str(n) for n in range(9003001, 9003010))}
    # NET-S2-01 的主机与 UA 集合必须完整出现在规则文本
    s2 = by_id["NET-S2-01"]["match"]
    for host in s2["host"]:
        assert host.replace(".", r"\.") in rules_text, host
    for ua in s2["user_agent_contains"]:
        assert ua.rstrip("/") in rules_text, ua
    # 夹具里 NET-S2-01 正例命中的主机也必须被规则覆盖
    fixtures = net.load_jsonl(net.HTTP_FIXTURES)
    fixture_hosts = {
        row["request"]["host"]
        for row in fixtures
        if "NET-S2-01" in (row.get("expect") or [])
    }
    assert fixture_hosts <= set(s2["host"])
    for host in fixture_hosts:
        assert host.replace(".", r"\.") in rules_text, host


def test_portal_rules_use_only_known_suricata_http_keywords() -> None:
    """审查 detection-audit-3：Suricata 的 Accept-Encoding sticky buffer 是 http.accept_enc。"""
    rules_text = (net.HERE / "portal.rules").read_text(encoding="utf-8")
    assert "http.accept_encoding" not in rules_text
    used = set(re.findall(r"\bhttp\.[a-z_]+", rules_text))
    allowed = {
        "http.method", "http.uri", "http.host", "http.user_agent",
        "http.accept_enc", "http.request_body", "http.header",
        "http.header_names",
    }
    assert used <= allowed, sorted(used - allowed)
    assert used & {"http.accept_enc", "http.header"}, "应使用 http.accept_enc 匹配 Accept-Encoding"
    assert rules_text.count("http.accept_enc;") == 2


def test_portal_rules_destination_is_not_home_net() -> None:
    """detection-audit-5（review8）：探测域名在线解析到公网，门户也可能在公网；规则目的地址
    不能写死 $HOME_NET，否则按默认 HOME_NET 部署时在线探测/登录场景不告警。"""
    rules_text = (net.HERE / "portal.rules").read_text(encoding="utf-8")
    alert_lines = [ln for ln in rules_text.splitlines() if ln.startswith("alert ")]
    assert alert_lines
    for ln in alert_lines:
        header = ln.split("(", 1)[0].strip()
        assert "-> $HOME_NET" not in ln, header
        assert header == "alert http $HOME_NET any -> any any", header
    assert "-> $HOME_NET" not in rules_text


def test_aggregation_group_fields_are_case_insensitive() -> None:
    """审查 P3-98：规则 `by host` 遇到事件字段 `Host` 仍按原值分组，不合并不同主机。"""
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S2-03")
    base = {"logsource": {"category": "web", "product": "proxy"}}

    def ev(host: str, ip: str = "10.0.0.5") -> dict:
        return dict(base, fields={"Host": host, "Src_Ip": ip, "Method": "GET"})

    split = (
        [ev("www.msftconnecttest.com") for _ in range(11)]
        + [ev("connectivitycheck.gstatic.com") for _ in range(11)]
    )
    assert sigma_lite.evaluate_rule(rule, split) == set()
    merged = [ev("www.msftconnecttest.com") for _ in range(21)]
    assert sigma_lite.evaluate_rule(rule, merged) == set(range(21))


def test_re_modifier_is_case_insensitive() -> None:
    """审查 P3-98：|re 与其余字符串修饰符一致，大小写不敏感。"""
    rule = {
        "id": "T-RE",
        "title": "re case",
        "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "detection": {"selection": {"Host|re": r"^www\.example\.com$"}, "condition": "selection"},
        "level": "low",
        "tags": ["attack.t1071.001"],
        "falsepositives": ["none"],
    }
    assert sigma_lite.validate_rule(rule) == []
    events = [
        {"logsource": {"category": "web", "product": "proxy"},
         "fields": {"Host": "WWW.Example.COM"}},
    ]
    assert sigma_lite.evaluate_rule(rule, events) == {0}


def test_cli_input_errors_exit_2(tmp_path, monkeypatch, capsys) -> None:
    """审查 P3-99：坏夹具/缺失文件/坏 signatures.json 返回 2 且给出可读错误。"""
    bad = tmp_path / "bad.jsonl"
    bad.write_text("{not json\n", encoding="utf-8")
    missing = tmp_path / "missing.jsonl"
    assert sig.main(["--fixtures", str(bad)]) == 2
    assert "输入错误" in capsys.readouterr().err
    assert sig.main(["--fixtures", str(missing)]) == 2
    assert "输入错误" in capsys.readouterr().err

    monkeypatch.setattr(net, "HTTP_FIXTURES", bad)
    assert net.main([]) == 2
    assert "输入错误" in capsys.readouterr().err
    monkeypatch.setattr(net, "HTTP_FIXTURES", missing)
    assert net.main([]) == 2
    assert "输入错误" in capsys.readouterr().err
    bad_sig = tmp_path / "signatures.json"
    bad_sig.write_text("{bad", encoding="utf-8")
    monkeypatch.setattr(net, "SIGNATURES", bad_sig)
    assert net.main([]) == 2
    assert "输入错误" in capsys.readouterr().err


# ---------------------------------------------------------------- E 组审查（detection-audit）


def test_det_s6_02_covers_node_driver_parent() -> None:
    """detection-audit-2：Playwright 由 driver/node.exe 拉起浏览器，父进程不能只认 python。"""
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S6-02")
    base = {"logsource": {"product": "windows", "category": "process_creation"}}

    def ev(parent: str) -> dict:
        return dict(base, fields={
            "Image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "ParentImage": parent,
            "CommandLine": "chrome.exe --remote-debugging-pipe --headless=new",
        })

    node = r"C:\Python313\Lib\site-packages\playwright\driver\node.exe"
    assert sigma_lite.evaluate_rule(rule, [ev(node)]) == {0}
    assert sigma_lite.evaluate_rule(rule, [ev(r"C:\Python313\python.exe")]) == {0}
    assert sigma_lite.evaluate_rule(rule, [ev(r"C:\Windows\explorer.exe")]) == set()


def test_det_s1_02_and_s1_03_cover_pwsh() -> None:
    """detection-audit-14：bootstart.powershell_exe() 会回退 pwsh，规则必须同时覆盖 pwsh.exe。"""
    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    pwsh = r"C:\Program Files\PowerShell\7\pwsh.exe"
    proc = {"logsource": {"product": "windows", "category": "process_creation"}, "fields": {
        "Image": pwsh,
        "CommandLine": "pwsh -Command New-ScheduledTaskTrigger -AtStartup; Register-ScheduledTask -TaskName x",
    }}
    assert sigma_lite.evaluate_rule(rules["DET-S1-02"], [proc]) == {0}
    file_ev = {"logsource": {"product": "windows", "category": "file_event"}, "fields": {
        "Image": pwsh,
        "TargetFilename": r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.cmd",
    }}
    assert sigma_lite.evaluate_rule(rules["DET-S1-03"], [file_ev]) == {0}


def test_det_s3_05_covers_plaintext_ruijie_branch() -> None:
    """detection-audit-16：pageInfo 无 RSA 公钥时 ruijie 以 passwordEncrypt=false 明文提交。"""
    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    base = {"logsource": {"category": "web", "product": "proxy"}}

    def ev(body: str) -> dict:
        return dict(base, fields={
            "method": "POST", "path": "/eportal/InterFace.do", "query": "method=login",
            "user_agent": "Mozilla/5.0 Chrome/131.0.0.0", "accept_encoding": "gzip, deflate",
            "body": body,
        })

    plain = ev("userId=bob&passwd=x&queryString=wlanuserip%3D10.0.0.5&passwordEncrypt=false")
    rsa = ev("userId=bob&passwd=x&queryString=wlanuserip%3D10.0.0.5&passwordEncrypt=true")
    assert sigma_lite.evaluate_rule(rules["DET-S3-05"], [plain]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S3-05"], [rsa]) == set()
    assert sigma_lite.evaluate_rule(rules["DET-S3-03"], [plain]) == set()
    assert sigma_lite.evaluate_rule(rules["DET-S3-03"], [rsa]) == {0}


def test_validate_rule_rejects_bad_aggregation_and_modifiers() -> None:
    """detection-audit-15：坏聚合子句与未知字段修饰符在 validate_rule 就报错。"""
    base = {
        "id": "T-BAD", "title": "bad", "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "level": "low", "tags": ["attack.t1071.001"], "falsepositives": ["none"],
    }
    bad_agg = dict(base, detection={
        "selection": {"host": "a.example"},
        "condition": "selection | count() ny host > 20",
    })
    assert any("聚合条件" in m for m in sigma_lite.validate_rule(bad_agg))
    bad_mod = dict(base, detection={
        "selection": {"method|contians": "GET"},
        "condition": "selection",
    })
    issues = sigma_lite.validate_rule(bad_mod)
    assert any("contians" in m and "修饰符" in m for m in issues)
    too_many = dict(base, detection={
        "selection": {"method|contains|endswith": "GET"},
        "condition": "selection",
    })
    assert any("修饰符过多" in m for m in sigma_lite.validate_rule(too_many))
    ok = dict(base, detection={
        "selection": {
            "method|contains|all": ["GET", "POST"],
            "host|re": r"^a\.example$",
            "path|endswith": "/x",
        },
        "condition": "selection",
    })
    assert sigma_lite.validate_rule(ok) == []


def test_verify_signatures_rule_and_input_errors_exit_2(tmp_path, capsys) -> None:
    """detection-audit-10/11/15：坏规则/缺失规则目录/空目录按输入或规则问题返回 2。"""
    bad_dir = tmp_path / "bad_rules"
    bad_dir.mkdir()
    (bad_dir / "bad.yml").write_text("id: T-1\ntitle: t\n", encoding="utf-8")
    assert sig.main(["--rules", str(bad_dir)]) == 2
    err = capsys.readouterr().err
    assert "规则错误" in err and "缺少" in err

    bad_mod = tmp_path / "bad_mod"
    bad_mod.mkdir()
    (bad_mod / "bad.yml").write_text(
        "id: T-2\ntitle: t\ndescription: d\nlogsource:\n  category: web\n"
        "detection:\n  selection:\n    method|contians: GET\n  condition: selection\n"
        "level: low\ntags: [attack.t1071.001]\nfalsepositives: [none]\n",
        encoding="utf-8",
    )
    assert sig.main(["--rules", str(bad_mod)]) == 2
    assert "修饰符" in capsys.readouterr().err

    missing = tmp_path / "no_such_rules"
    for argv in (
        ["--rules", str(missing)],
        ["--rules", str(missing), "--list"],
        ["--rules", str(missing), "--json"],
    ):
        assert sig.main(argv) == 2
        assert "输入错误" in capsys.readouterr().err
    empty = tmp_path / "empty_rules"
    empty.mkdir()
    assert sig.main(["--rules", str(empty), "--list"]) == 2
    assert "输入错误" in capsys.readouterr().err


def test_fixture_lines_must_be_json_objects(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-12：夹具行是合法 JSON 但不是对象时返回 2，不抛 AttributeError。"""
    bad = tmp_path / "bad_struct.jsonl"
    bad.write_text("[1, 2]\n", encoding="utf-8")
    assert sig.main(["--fixtures", str(bad)]) == 2
    assert "JSON 对象" in capsys.readouterr().err
    monkeypatch.setattr(net, "HTTP_FIXTURES", bad)
    assert net.main([]) == 2
    assert "JSON 对象" in capsys.readouterr().err


def test_browser_baseline_fixture_only_is_rejected(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-13：browser_baseline 的 _fixture_only=true 不能静默当真基线。"""
    data = json.loads((net.HERE / "browser_baseline.json").read_text(encoding="utf-8"))
    assert data.get("_fixture_only") is False
    bad = tmp_path / "baseline.json"
    bad.write_text(json.dumps({**data, "_fixture_only": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="_fixture_only"):
        ja3_mod.load_baseline(bad)
    orig = ja3_mod.load_baseline
    monkeypatch.setattr(ja3_mod, "load_baseline", lambda *a, **k: orig(bad))
    assert net.main(["--json"]) == 2
    assert "输入错误" in capsys.readouterr().err


def test_portal_rules_content_matches_signatures() -> None:
    """detection-audit-13：portal.rules 协议规则内容与 signatures.json 双向对齐。"""
    rules_text = (net.HERE / "portal.rules").read_text(encoding="utf-8")
    lines = [ln for ln in rules_text.splitlines() if ln.startswith("alert ")]
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    by_family: dict[str, list[dict]] = {}
    for item in signatures:
        fam = re.sub(r"[A-Z]$", "", item["id"])
        by_family.setdefault(fam, []).append(item)
    rule_lines: dict[str, list[str]] = {}
    for ln in lines:
        m = re.search(r'msg:"DET (NET-S\d-\d+)', ln)
        assert m, ln
        rule_lines.setdefault(m.group(1), []).append(ln)
    assert set(by_family) == set(rule_lines), (sorted(by_family), sorted(rule_lines))

    for fam in ("NET-S3-01", "NET-S3-02", "NET-S3-03", "NET-S3-05", "NET-S3-06"):
        sigs = by_family[fam]
        text = "\n".join(rule_lines[fam])
        sig_methods = {m for s in sigs for m in (s["match"].get("method") or [])}
        rule_methods = set(re.findall(r'http\.method;\s*content:"([A-Z]+)"', text))
        assert rule_methods == sig_methods, (fam, rule_methods, sig_methods)
        constraint_values: list[str] = []
        for s in sigs:
            for key in (
                "path_suffix", "query_contains_all", "query_contains_any",
                "body_contains_all", "body_contains_any",
            ):
                constraint_values.extend(str(v) for v in (s["match"].get(key) or []))
        # 审查 detection-audit-8：路径约束改写到 pcre 里（\/ 与 \. 转义），对齐比较按
        # 反转义后的文本查值；content 子串只用于 body（query 走锚定 pcre，见下方 audit-4）。
        normalized_text = text.replace("\\/", "/").replace("\\.", ".").casefold()
        for value in constraint_values:
            assert value.casefold() in normalized_text, (fam, value)
        # 反向：规则里每个 content（除 method）都必须由签名约束覆盖，防规则偷偷多要字段
        for content in re.findall(r'content:"([^"]+)"', text):
            if content in ("GET", "POST"):
                continue
            assert any(
                content.casefold() == v.casefold()
                or content.casefold() in v.casefold()
                or v.casefold() in content.casefold()
                for v in constraint_values
            ), (fam, content)

    # 编码条件：S2-01 与 S3-04 的 Accept-Encoding 约束必须两边一致
    # 审查 detection-audit-13：pcre 收紧为 /^gzip, deflate$/i，与 Python/Sigma 的
    # 精确（casefold）比较一致，不再放行 "gzip,deflate" / 多余空白。
    for fam in ("NET-S2-01", "NET-S3-04"):
        item = by_family[fam][0]
        text = "\n".join(rule_lines[fam])
        assert item["match"]["accept_encoding"] == ["gzip, deflate"]
        assert "http.accept_enc;" in text
        assert r'pcre:"/^gzip, deflate$/i"' in text
        # UA pcre 必须 /i：与 Python/Sigma 的 casefold 子串一致，小写 UA 变体不能只被
        # Sigma/Python 命中而 Suricata 漏告警
        assert r'http.user_agent; pcre:"/(Chrome|Firefox|Edg)\//i"' in text

    # 审查 detection-audit-4（review10）：query 约束必须限定在首个 ? 之后（http.uri 是
    # path+query，无边界 content 会被 path 里内嵌的查询串文本命中），且大小写口径与
    # Python query_contains_* / Sigma query|contains 的 casefold 一致——统一写成
    # http.uri; pcre:"/^[^?]*\?(?=[^#]*V1)(?=[^#]*V2)/i"。
    # 同时 http.method 的 content 必须带 nocase（Python str.upper / Sigma casefold 均大小写不敏感）。
    for fam in ("NET-S3-01", "NET-S3-02", "NET-S3-03", "NET-S3-05", "NET-S3-06"):
        text = "\n".join(rule_lines[fam])
        query_values = [
            str(v)
            for s in by_family[fam]
            for key in ("query_contains_all", "query_contains_any")
            for v in (s["match"].get(key) or [])
        ]
        assert query_values, fam
        query_pcres = re.findall(
            r'http\.uri;\s*pcre:"/\^\[\^\?\]\*\\\?((?:\(\?=\[\^#\]\*[^)]*\))+)/i"',
            text,
        )
        assert query_pcres, fam
        joined = "".join(query_pcres).casefold()
        for value in query_values:
            assert f"(?=[^#]*{value.casefold()})" in joined, (fam, value)
        # query 键不得再以无边界 content 出现在 http.uri 上
        assert "http.uri; content:" not in text, fam
        # http.method 的 content 一律 nocase
        methods = list(
            re.finditer(r'http\.method;\s*content:"[A-Z]+";(\s*nocase;)?', text)
        )
        assert methods, fam
        for m in methods:
            assert m.group(1), (fam, m.group(0))

    # 审查 detection-audit-12：Sigma DET-S3-* / DET-S2-02 各 selection 的关键约束
    # （method / path / query / body / UA / host / accept_encoding）必须与对应 NET-*
    # 网络签名同构——旧同步测试只比 NET-* 与 portal.rules，DET-S3-01 缺
    # program_index= 的漂移才发现不了。
    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    by_id = {item["id"]: item for item in signatures}

    def _sigma_values(sel: dict, field: str, want_all: bool | None = None) -> list[str]:
        for spec_key, expected in sel.items():
            bits = spec_key.split("|")
            if bits[0] != field:
                continue
            mods = bits[1:]
            if want_all is not None and want_all != ("all" in mods):
                continue
            vals = expected if isinstance(expected, list) else [expected]
            return [str(v) for v in vals]
        return []

    sigma_pairs = [
        ("DET-S3-01", "selection_config", "NET-S3-01A"),
        ("DET-S3-01", "selection_login", "NET-S3-01B"),
        ("DET-S3-02", "selection_challenge", "NET-S3-02A"),
        ("DET-S3-02", "selection_login", "NET-S3-02B"),
        ("DET-S3-03", "selection_pageinfo", "NET-S3-03A"),
        ("DET-S3-03", "selection_login", "NET-S3-03B"),
        ("DET-S3-04", "selection", "NET-S3-04"),
        ("DET-S3-05", "selection_login", "NET-S3-05"),
        ("DET-S3-06", "selection_login", "NET-S3-06"),
        ("DET-S2-02", "selection", "NET-S2-01"),
    ]
    for rid, sel_name, net_id in sigma_pairs:
        sel = rules[rid]["detection"][sel_name]
        match = by_id[net_id]["match"]
        sigma_methods = [str(sel["method"]).upper()] if "method" in sel else []
        assert sigma_methods == list(match.get("method") or []), (rid, sel_name)
        assert _sigma_values(sel, "path", want_all=False) == list(
            match.get("path_suffix") or []
        ), (rid, sel_name)
        for field in ("query", "body"):
            # Sigma 单值 `|contains` 与 NET 的 *_contains_all/*_contains_any 单元素写法
            # 语义等价（NET-S3-05 把单个 method=login 写在 all 键下），按值集合比对。
            sigma_all = sorted(
                v.casefold() for v in _sigma_values(sel, field, want_all=True)
            )
            sigma_single = sorted(
                v.casefold() for v in _sigma_values(sel, field, want_all=False)
            )
            net_all = sorted(
                str(v).casefold() for v in (match.get(f"{field}_contains_all") or [])
            )
            net_any = sorted(
                str(v).casefold() for v in (match.get(f"{field}_contains_any") or [])
            )
            assert sigma_all + sigma_single != [] or not (net_all + net_any), (
                rid, sel_name, field
            )
            assert sorted(sigma_all + sigma_single) == sorted(net_all + net_any), (
                rid, sel_name, field, sigma_all, sigma_single, net_all, net_any
            )
            if len(sigma_single) > 1:
                assert sigma_single == net_any, (rid, sel_name, field)
            if len(sigma_all) > 1:
                assert sigma_all == net_all, (rid, sel_name, field)
        assert sorted(
            v.casefold() for v in _sigma_values(sel, "user_agent")
        ) == sorted(str(v).casefold() for v in (match.get("user_agent_contains") or []))
        assert sorted(
            v.casefold() for v in _sigma_values(sel, "host")
        ) == sorted(str(v).casefold() for v in (match.get("host") or []))
        assert sorted(
            v.casefold() for v in _sigma_values(sel, "accept_encoding")
        ) == sorted(str(v).casefold() for v in (match.get("accept_encoding") or []))


class _FakeResponse:
    def __init__(self, status: int = 200, body: bytes = b"", headers=None, url: str = ""):
        self.status = status
        self._body = body
        self.headers = headers if headers is not None else {}
        self._url = url

    def read(self, n: int = -1) -> bytes:
        return self._body if n is None or n < 0 else self._body[:n]

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc) -> bool:
        return False


class _FakeOpener:
    def __init__(self, responses: list[_FakeResponse]):
        self._responses = list(responses)
        self.requests: list = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        if not self._responses:
            raise AssertionError(f"unexpected request: {request.full_url}")
        return self._responses.pop(0)


def _capture_request(request) -> dict:
    parts = urllib.parse.urlsplit(request.full_url)
    headers = {str(k).lower(): str(v) for k, v in request.header_items()}
    data = request.data or b""
    return {
        "method": request.get_method(),
        "host": parts.hostname or "",
        "path": parts.path,
        "query": parts.query,
        "body": data.decode("utf-8") if isinstance(data, bytes) else str(data),
        "user_agent": headers.get("user-agent", ""),
        "accept_encoding": headers.get("accept-encoding", ""),
        "src_ip": "10.0.0.5",
    }


def test_real_request_constructors_hit_rules_and_signatures(monkeypatch) -> None:
    """detection-audit-13：用真实 drcom/srun/ruijie/probe 请求构造器捕获实际发出
    的 method/url/headers，回放到 Sigma 规则与 HTTP 签名，防再次漂移。"""
    sys.path.insert(0, str(HERE.parent / "project" / "backend"))
    from campusnet import drcom, eportal, probe, ruijie, srun

    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    by_id = {s["id"]: s for s in signatures}
    logsource = {"category": "web", "product": "proxy"}

    def replay(request, expect_rules: list[str], expect_sigs: list[str]) -> None:
        norm = _capture_request(request)
        event = {"logsource": logsource, "fields": norm}
        hit_rules = {
            rid for rid in (
                "DET-S2-02", "DET-S3-01", "DET-S3-02", "DET-S3-03", "DET-S3-04", "DET-S3-05",
                "DET-S3-06",
            )
            if sigma_lite.evaluate_rule(rules[rid], [event])
        }
        hit_sigs = {sid for sid, s in by_id.items() if net.match_request(s["match"], norm)}
        assert hit_rules == set(expect_rules), (norm, hit_rules)
        assert hit_sigs == set(expect_sigs), (norm, hit_sigs)

    # 1) probe：真实 stealth.headers() 经 urllib Request 发出
    fake = _FakeOpener([
        _FakeResponse(status=204, url="http://connectivitycheck.gstatic.com/generate_204"),
    ])
    probe.probe("http://connectivitycheck.gstatic.com/generate_204", timeout=1.0, _opener=fake)
    replay(fake.requests[0], ["DET-S2-02"], ["NET-S2-01"])

    # 2) Dr.COM：loadConfig -> portal/login
    fake = _FakeOpener([
        _FakeResponse(body=b'dr1003({"result":1,"data":{"rcn":"tok123"}})'),
        _FakeResponse(body=b'dr1003({"result":1,"msg":"ok"})'),
    ])
    monkeypatch.setattr(drcom, "_opener", lambda *a, **k: fake)
    state, _msg, _detail = drcom.login(
        "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.0.0.5",
        "bob", "secret", ip="10.0.0.5", mac="aabbccddeeff", timeout=1.0,
    )
    assert state == "success"
    assert len(fake.requests) == 2
    replay(fake.requests[0], ["DET-S3-01"], ["NET-S3-01A"])
    replay(fake.requests[1], ["DET-S3-01", "DET-S3-04"], ["NET-S3-01B", "NET-S3-04"])

    # 3) 锐捷：pageInfo -> RSA login
    fake = _FakeOpener([
        _FakeResponse(body=b'{"publicKeyExponent":"10001","publicKeyModulus":"' + b"c" * 256 + b'"}'),
        _FakeResponse(body=b'{"result":"success","message":"ok"}'),
    ])
    monkeypatch.setattr(ruijie, "_opener", lambda *a, **k: fake)
    state, _msg, _detail = ruijie.login(
        "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.0.0.5",
        "bob", "secret", ip="10.0.0.5", mac="aabbccddeeff",
        query_string="wlanuserip%3D10.0.0.5&mac%3Daabbccddeeff", timeout=1.0,
    )
    assert state == "success"
    assert len(fake.requests) == 2
    replay(fake.requests[0], ["DET-S3-03", "DET-S3-04"], ["NET-S3-03A", "NET-S3-04"])
    replay(fake.requests[1], ["DET-S3-03", "DET-S3-04"], ["NET-S3-03B", "NET-S3-04"])

    # 4) SRUN：get_challenge -> srun_portal
    fake = _FakeOpener([
        _FakeResponse(body=b'callback({"challenge":"cafebabe01234567","error":"ok"})'),
        _FakeResponse(body=b'callback({"error":"ok","res":"ok"})'),
    ])
    monkeypatch.setattr(srun, "_opener", lambda *a, **k: fake)
    config = srun.SrunConfig(
        "http://10.0.0.1/srun_portal_pc?ac_id=1&theme=pro",
        "bob", "secret", "10.0.0.5", timeout=1.0,
    )
    ok, _reason = srun.srun_login(config)
    assert ok
    assert len(fake.requests) == 2
    replay(fake.requests[0], ["DET-S3-02"], ["NET-S3-02A"])
    replay(fake.requests[1], ["DET-S3-02", "DET-S3-04"], ["NET-S3-02B", "NET-S3-04"])

    # 5) ACSetting（华为 AC / 旧 Dr.COM）：POST /eportal/?c=ACSetting&a=Login + 表单 DDDDD
    fake = _FakeOpener([
        _FakeResponse(body=b"<script>Msg=00;time=0;msga=''</script>"),
    ])
    monkeypatch.setattr(eportal, "_opener", lambda *a, **k: fake)
    state, _msg, _detail = eportal.login(
        "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.0.0.5",
        "bob", "secret", ip="10.0.0.5", mac="aabbccddeeff", timeout=1.0,
    )
    assert state == "success"
    assert len(fake.requests) == 1
    replay(fake.requests[0], ["DET-S3-06"], ["NET-S3-06"])

# ---------------------------------------------------------------- G5 审查（detection-audit）


def test_det_frozen_exe_covers_host_rules() -> None:
    """detection-audit-1：PyInstaller 单文件发行时 Image/ParentImage 是 campusnet-<版本>-windows-x64.exe。"""
    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    frozen = r"C:\Tools\campusnet-2.16.0-windows-x64.exe"
    plain = r"C:\Tools\dist\campusnet.exe"
    similar = r"C:\Tools\notcampusnet-2.16.0-windows-x64.exe"

    def ev(category: str, fields: dict) -> dict:
        return {"logsource": {"product": "windows", "category": category}, "fields": fields}

    startup = (
        r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs"
        r"\Startup\campusnet-autostart.cmd"
    )
    assert sigma_lite.evaluate_rule(rules["DET-S1-03"], [
        ev("file_event", {"EventID": 11, "Image": frozen, "TargetFilename": startup}),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S1-03"], [
        ev("file_event", {"EventID": 11, "Image": similar, "TargetFilename": startup}),
    ]) == set()
    assert sigma_lite.evaluate_rule(rules["DET-S1-04"], [ev("process_creation", {
        "Image": r"C:\Windows\System32\schtasks.exe",
        "ParentImage": frozen,
        "CommandLine": "schtasks /Query /TN campusnet",
    })]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S2-01"], [ev("dns_query", {
        "EventID": 22, "Image": frozen, "QueryName": "www.msftconnecttest.com",
    })]) == {0}
    beacon_events = [
        ev("network_connection", {
            "EventID": 3, "Image": frozen, "DestinationIp": "10.9.9.9", "DestinationPort": 443,
        })
        for _ in range(16)
    ]
    assert sigma_lite.evaluate_rule(rules["DET-S4-01"], beacon_events) == set(range(16))
    temp_file = r"C:\Users\bob\AppData\Local\Temp\campusnet_tmp.log"
    assert sigma_lite.evaluate_rule(rules["DET-S5-01"], [
        ev("file_event", {"EventID": 23, "Image": frozen, "TargetFilename": temp_file}),
    ]) == {0}
    hiberboot = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled"
    assert sigma_lite.evaluate_rule(rules["DET-S5-02"], [
        ev("registry_set", {"EventID": 13, "Image": frozen, "TargetObject": hiberboot}),
    ]) == {0}
    creds = r"C:\Users\bob\Desktop\campusnet-credentials.json"
    assert sigma_lite.evaluate_rule(rules["DET-S5-03"], [
        ev("file_event", {"EventID": 11, "Image": frozen, "TargetFilename": creds}),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S5-03"], [
        ev("file_event", {"EventID": 11, "Image": plain, "TargetFilename": creds}),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S5-03"], [
        ev("file_event", {"EventID": 11, "Image": similar, "TargetFilename": creds}),
    ]) == set()


def test_endswith_modifier_supports_wildcards() -> None:
    """detection-audit-1：|endswith 支持 * / ? 通配，带版本号的冻结 exe 文件名可命中。"""
    assert sigma_lite._match_one(
        r"C:\Tools\campusnet-2.16.0-windows-x64.exe", r"\campusnet-*.exe", "endswith"
    )
    assert sigma_lite._match_one(r"C:\Tools\campusnet.exe", r"\campusnet.exe", "endswith")
    assert not sigma_lite._match_one(
        r"C:\Tools\notcampusnet-2.16.0-windows-x64.exe", r"\campusnet-*.exe", "endswith"
    )
    assert not sigma_lite._match_one(
        r"C:\Tools\campusnet-2.16.0-windows-x64.txt", r"\campusnet-*.exe", "endswith"
    )
    # 无通配时保持纯 endswith 语义
    assert sigma_lite._match_one(r"C:\Python313\python.exe", r"\python.exe", "endswith")
    assert not sigma_lite._match_one(r"C:\Python313\pythonw.exe", r"\python.exe", "endswith")


def test_det_s6_02_covers_msedge_and_headless_shell() -> None:
    """detection-audit-2：portal.browser_login 的 msedge 渠道与 Playwright 默认 headless_shell.exe。"""
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S6-02")
    base = {"logsource": {"product": "windows", "category": "process_creation"}}
    node = r"C:\Python313\Lib\site-packages\playwright\driver\node.exe"

    def ev(image: str, parent: str, cmd: str) -> dict:
        return dict(base, fields={"Image": image, "ParentImage": parent, "CommandLine": cmd})

    msedge = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
    headless = (
        r"C:\Users\bob\AppData\Local\ms-playwright\chromium_headless_shell-1148"
        r"\chrome-win\headless_shell.exe"
    )
    assert sigma_lite.evaluate_rule(rule, [
        ev(msedge, node, "msedge.exe --remote-debugging-pipe --headless=new"),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rule, [
        ev(headless, node, "headless_shell.exe --remote-debugging-pipe --headless"),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rule, [
        ev(msedge, r"C:\Windows\explorer.exe", "msedge.exe --restore-last-session"),
    ]) == set()


def test_validate_rule_rejects_empty_and_dangling_conditions() -> None:
    """detection-audit-3：空 condition、悬空竖线、空基条件与坏字符在校验阶段就拦下。"""
    base = {
        "id": "T-BAD", "title": "bad", "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "level": "low", "tags": ["attack.t1071.001"], "falsepositives": ["none"],
    }

    def issues(condition: str) -> list[str]:
        return sigma_lite.validate_rule(dict(base, detection={
            "selection": {"method": "GET"}, "filter": {"host": "blocked"},
            "condition": condition,
        }))

    assert any("聚合条件" in m for m in issues("selection |"))
    assert any("聚合条件" in m for m in issues("selection | count() ny host > 2"))
    assert any("不能为空" in m for m in issues("| count() by host > 2"))
    assert any("不能为空" in m for m in issues(""))
    assert any("不能为空" in m for m in issues("   "))
    assert any("无法解析" in m for m in issues("selection && filter"))
    assert issues("selection and not filter") == []


def test_validate_rule_condition_keywords_are_case_insensitive() -> None:
    """detection-audit-3：求值器接受大写 AND/OR/NOT，校验器不能把关键字报成不存在的 selection。"""
    rule = {
        "id": "T-CASE", "title": "case", "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "detection": {
            "selection": {"method": "GET"}, "filter": {"host": "blocked"},
            "condition": "selection AND NOT filter",
        },
        "level": "low", "tags": ["attack.t1071.001"], "falsepositives": ["none"],
    }
    assert sigma_lite.validate_rule(rule) == []
    events = [
        {"logsource": {"category": "web", "product": "proxy"},
         "fields": {"method": "GET", "host": "ok.example"}},
        {"logsource": {"category": "web", "product": "proxy"},
         "fields": {"method": "GET", "host": "blocked"}},
    ]
    assert sigma_lite.evaluate_rule(rule, events) == {0}
    with pytest.raises(sigma_lite.RuleError):
        sigma_lite.evaluate_rule(
            dict(rule, detection=dict(rule["detection"], condition="selection |")), events
        )


def test_verify_network_bad_structure_is_input_error(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-4：signatures.json 条目结构错返回 2 且给出可读 [输入错误]。"""
    bad_payloads = [
        '{"signatures":[{"title":"x","match":{}}]}',
        '{"signatures":["oops"]}',
        '{"signatures":5}',
        '{"signatures":[{"id":"X","title":"x","level":"low","match":"oops"}]}',
    ]
    for idx, payload in enumerate(bad_payloads):
        p = tmp_path / f"signatures_{idx}.json"
        p.write_text(payload, encoding="utf-8")
        monkeypatch.setattr(net, "SIGNATURES", p)
        assert net.main([]) == 2, payload
        assert "输入错误" in capsys.readouterr().err


def test_verify_network_bad_fixture_shapes_are_input_errors(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-4：http request 非对象、beacon timestamps 非数值返回 2，不抛 traceback。"""
    http_bad = tmp_path / "http_bad.jsonl"
    http_bad.write_text('{"_case": "bad", "request": [1, 2], "expect": []}\n', encoding="utf-8")
    monkeypatch.setattr(net, "HTTP_FIXTURES", http_bad)
    assert net.main([]) == 2
    err = capsys.readouterr().err
    assert "输入错误" in err and "request" in err

    monkeypatch.setattr(net, "HTTP_FIXTURES", net.HERE / "http_fixtures.jsonl")
    beacon_bad = tmp_path / "beacon_bad.jsonl"
    beacon_bad.write_text(
        '{"_case": "bad", "timestamps": ["a", "b"], "expect": true}\n', encoding="utf-8"
    )
    monkeypatch.setattr(net, "BEACON_FIXTURES", beacon_bad)
    assert net.main([]) == 2
    err = capsys.readouterr().err
    assert "输入错误" in err and "timestamps" in err


# ---------------------------------------------------------------- G9 审查（detection-audit）


def _base_rule(**over) -> dict:
    rule = {
        "id": "T-1",
        "title": "t",
        "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "detection": {"selection": {"method": "GET"}, "condition": "selection"},
        "level": "low",
        "tags": ["attack.t1071.001"],
        "falsepositives": ["none"],
    }
    rule.update(over)
    return rule


def test_validate_rule_rejects_bad_re_and_non_string_metadata() -> None:
    """detection-audit-1：|re 坏正则、非字符串 id/level、非字符串列表 tags 在校验阶段拦下。"""
    bad_re = _base_rule(detection={
        "selection": {"Host|re": "(unclosed"},
        "condition": "selection",
    })
    assert any("|re 正则非法" in m for m in sigma_lite.validate_rule(bad_re))
    bad_re_list = _base_rule(detection={
        "selection": {"Host|re": ["^ok$", "(bad"]},
        "condition": "selection",
    })
    assert any("|re 正则非法" in m for m in sigma_lite.validate_rule(bad_re_list))
    assert any("id 必须是字符串" in m for m in sigma_lite.validate_rule(_base_rule(id=["a", "b"])))
    assert any("level 必须是字符串" in m for m in sigma_lite.validate_rule(_base_rule(level=5)))
    assert any("tags 必须是字符串列表" in m for m in sigma_lite.validate_rule(
        _base_rule(tags=["attack.t1071.001", 5])
    ))
    ok = _base_rule(detection={
        "selection": {"Host|re": r"^www\.example\.com$"},
        "condition": "selection",
    })
    assert sigma_lite.validate_rule(ok) == []


def test_validate_rule_rejects_ambiguous_bare_wildcard() -> None:
    """detection-audit-1：裸通配命中多个 selection 在校验阶段拦下；量词仍允许 1+。"""
    rule = _base_rule(detection={
        "selection_a": {"method": "GET"},
        "selection_b": {"method": "POST"},
        "filter": {"host": "ok.example"},
        "condition": "selection_*",
    })
    assert any("命中多个 selection" in m for m in sigma_lite.validate_rule(rule))
    quantified = _base_rule(detection=dict(
        rule["detection"], condition="1 of selection_* and not filter"
    ))
    assert sigma_lite.validate_rule(quantified) == []
    # 只有一个匹配的裸通配仍合法（与 _resolve 一元匹配一致）
    single = _base_rule(detection={
        "selection_a": {"method": "GET"},
        "filter": {"host": "ok.example"},
        "condition": "selection_* and not filter",
    })
    assert sigma_lite.validate_rule(single) == []


def test_verify_signatures_bad_regex_rule_exits_2(tmp_path, capsys) -> None:
    """detection-audit-1：坏 |re 规则按 [规则错误] 退出 2，不再抛 PatternError traceback。"""
    bad_dir = tmp_path / "re_rules"
    bad_dir.mkdir()
    (bad_dir / "bad.yml").write_text(
        "id: T-1\ntitle: t\ndescription: d\nlogsource:\n  category: web\n"
        "detection:\n  selection:\n    Host|re: \"(unclosed\"\n  condition: selection\n"
        "level: low\ntags: [attack.t1071.001]\nfalsepositives: [none]\n",
        encoding="utf-8",
    )
    assert sig.main(["--rules", str(bad_dir)]) == 2
    err = capsys.readouterr().err
    assert "规则错误" in err and "|re 正则非法" in err


def test_non_string_selection_names_are_contract_errors_not_typeerror(tmp_path, capsys) -> None:
    """detection-audit-1：YAML 整数/布尔/日期键当 selection 名按契约报错，不抛 TypeError。

    旧实现 validate_rule 对非字符串键在 fnmatch（引用普通名）或 sorted/join
    （1 of them）处抛裸 TypeError，load_rule 穿透，verify_signatures 误报成 [输入错误]。
    """
    from datetime import date

    for key, cond in (
        (1, "1 of them"),
        (True, "selection"),
        (date(2026, 12, 22), "selection"),
    ):
        rule = _base_rule(detection={
            key: {"Image|endswith": "\\x.exe"},
            "selection": {"Host": "ok.example"},
            "condition": cond,
        })
        issues = sigma_lite.validate_rule(rule)
        assert any("selection 名必须是字符串" in m for m in issues), (key, issues)

    bad_dir = tmp_path / "int_key_rules"
    bad_dir.mkdir()
    (bad_dir / "bad.yml").write_text(
        "id: T-3\ntitle: t\ndescription: d\nlogsource:\n  category: web\n"
        "detection:\n  1:\n    Host: ok.example\n  condition: 1 of them\n"
        "level: low\ntags: [attack.t1071.001]\nfalsepositives: [none]\n",
        encoding="utf-8",
    )
    with pytest.raises(sigma_lite.RuleError, match="selection 名必须是字符串"):
        sigma_lite.load_rule(bad_dir / "bad.yml")
    assert sig.main(["--rules", str(bad_dir)]) == 2
    err = capsys.readouterr().err
    assert "规则错误" in err and "selection 名必须是字符串" in err
    assert "输入错误" not in err


def test_non_string_selection_field_names_are_rule_errors(tmp_path, capsys) -> None:
    """detection-audit-1（review10）：YAML 把 1:/true:/2026-12-22: 读成非字符串字段名时，
    validate_rule 记 issue、evaluate_rule 抛 RuleError（不抛 AttributeError），CLI 走 [规则错误]。"""
    from datetime import date

    for key in (1, True, date(2026, 12, 22)):
        rule = _base_rule(detection={"selection": {key: "x"}, "condition": "selection"})
        issues = sigma_lite.validate_rule(rule)
        assert any("字段名必须是字符串" in m for m in issues), (key, issues)
        assert not any("'int' object has no attribute" in m for m in issues), (key, issues)
    # 空串 / 纯空白字段名同样在校验阶段拦下
    for key in ("", "   "):
        rule = _base_rule(detection={"selection": {key: "x"}, "condition": "selection"})
        issues = sigma_lite.validate_rule(rule)
        assert any("字段名不能为空" in m for m in issues), (key, issues)
    # 绕过校验直接求值：坏字段名是 RuleError，不是裸 AttributeError
    rule = _base_rule(detection={"selection": {1: "x"}, "condition": "selection"})
    events = [
        {"logsource": {"category": "web", "product": "proxy"}, "fields": {"Host": "x"}},
    ]
    with pytest.raises(sigma_lite.RuleError, match="字段名必须是字符串"):
        sigma_lite.evaluate_rule(rule, events)

    bad_dir = tmp_path / "field_key_rules"
    bad_dir.mkdir()
    (bad_dir / "bad.yml").write_text(
        "id: T-4\ntitle: t\ndescription: d\nlogsource:\n  category: web\n"
        "detection:\n  selection:\n    1: x\n  condition: selection\n"
        "level: low\ntags: [attack.t1071.001]\nfalsepositives: [none]\n",
        encoding="utf-8",
    )
    with pytest.raises(sigma_lite.RuleError, match="字段名必须是字符串"):
        sigma_lite.load_rule(bad_dir / "bad.yml")
    assert sig.main(["--rules", str(bad_dir)]) == 2
    err = capsys.readouterr().err
    assert "规则错误" in err and "字段名必须是字符串" in err
    assert "输入错误" not in err


def test_load_events_rejects_bad_logsource_fields_and_expect(tmp_path) -> None:
    """detection-audit-2：logsource/fields 非对象、expect 非字符串数组抛 ValueError。"""
    bad_events = [
        {"logsource": ["linux"], "fields": {}},
        {"logsource": {"product": "windows"}, "fields": ["not", "dict"]},
        {"logsource": {"product": "windows"}, "fields": {}, "expect": "DET-S1-01"},
        {"logsource": {"product": "windows"}, "fields": {}, "expect": [1]},
    ]
    for idx, event in enumerate(bad_events):
        p = tmp_path / f"bad_{idx}.jsonl"
        p.write_text(json.dumps(event, ensure_ascii=False) + "\n", encoding="utf-8")
        with pytest.raises(
            ValueError, match="logsource 必须是 JSON 对象|fields 必须是 JSON 对象|expect 必须是字符串数组"
        ):
            sigma_lite.load_events(p)


def test_verify_signatures_bad_fixture_shape_exits_2(tmp_path, capsys) -> None:
    """detection-audit-2：夹具 logsource/fields/expect 类型错按 [输入错误] 退出 2。"""
    bad = tmp_path / "bad_shape.jsonl"
    bad.write_text(
        json.dumps({"logsource": ["x"], "fields": {}, "expect": []}) + "\n",
        encoding="utf-8",
    )
    assert sig.main(["--fixtures", str(bad)]) == 2
    err = capsys.readouterr().err
    assert "输入错误" in err and "logsource" in err


def test_validate_match_rejects_wrong_value_types_and_bad_regex() -> None:
    """detection-audit-3：字符串值不得被逐字符迭代，path_re 坏正则按输入错误报错。"""
    request = {"method": "POST", "path": "/eportal/portal/login"}
    with pytest.raises(ValueError, match="path_suffix 必须是字符串数组"):
        net.match_request({"path_suffix": "/login"}, request)
    with pytest.raises(ValueError, match="host_suffix 必须是字符串数组"):
        net.validate_match({"host_suffix": "example.com"})
    with pytest.raises(ValueError, match="headers_contains"):
        net.validate_match({"headers_contains": ["X-Foo"]})
    with pytest.raises(ValueError, match="headers_contains"):
        net.validate_match({"headers_contains": {"X-Foo": "bar"}})
    with pytest.raises(ValueError, match="headers_absent 必须是字符串数组"):
        net.validate_match({"headers_absent": "X-Foo"})
    with pytest.raises(ValueError, match="path_re 不是合法正则"):
        net.validate_match({"path_re": "(unclosed"})
    with pytest.raises(ValueError, match="path_re 必须是非空字符串"):
        net.validate_match({"path_re": 5})
    # 正常值仍通过
    net.validate_match({
        "method": ["POST"],
        "path_re": r"^/eportal/portal/login$",
        "headers_contains": {"X-Requested-With": ["XMLHttpRequest"]},
        "headers_absent": ["Cookie"],
    })


def test_verify_network_bad_match_value_is_input_error(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-3：signatures.json 的 match 值类型错/坏正则返回 2，不抛 traceback。"""
    payload = {"signatures": [{
        "id": "X-1", "title": "x", "level": "low",
        "match": {"path_re": "(unclosed"},
    }]}
    p = tmp_path / "sig_bad_re.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(net, "SIGNATURES", p)
    assert net.main([]) == 2
    assert "path_re" in capsys.readouterr().err

    payload2 = {"signatures": [{
        "id": "X-2", "title": "x", "level": "low",
        "match": {"path_suffix": "/login"},
    }]}
    p2 = tmp_path / "sig_bad_type.json"
    p2.write_text(json.dumps(payload2), encoding="utf-8")
    monkeypatch.setattr(net, "SIGNATURES", p2)
    assert net.main([]) == 2
    assert "path_suffix" in capsys.readouterr().err


def test_python_baseline_corrupt_or_fixture_only_is_input_error(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-7：python_baseline 损坏/_fixture_only 按输入错误 2，不静默吞成空表。"""
    corrupt = tmp_path / "py_corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        ja3_mod.load_python_baseline(corrupt)
    list_top = tmp_path / "py_list.json"
    list_top.write_text(json.dumps(["abc"]), encoding="utf-8")
    with pytest.raises(ValueError, match="顶层必须是对象"):
        ja3_mod.load_python_baseline(list_top)
    fixture_only = tmp_path / "py_fixture.json"
    fixture_only.write_text(
        json.dumps({"_fixture_only": True, "python": ["abc"]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="_fixture_only"):
        ja3_mod.load_python_baseline(fixture_only)
    monkeypatch.setattr(ja3_mod, "PYTHON_BASELINE_FILE", corrupt)
    assert net.main([]) == 2
    assert "输入错误" in capsys.readouterr().err


def test_empty_python_baseline_stays_coverage_failure(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-7：列表为空时保留退出 1 的覆盖失败提示（区别于输入错误 2）。"""
    empty = tmp_path / "py_empty.json"
    empty.write_text(json.dumps({"python": []}), encoding="utf-8")
    monkeypatch.setattr(ja3_mod, "PYTHON_BASELINE_FILE", empty)
    assert net.main(["--json"]) == 1
    out = capsys.readouterr().out
    assert "缺少 Python/OpenSSL 基线" in out


def test_det_linux_and_macos_autostart_rules_hit_carriers() -> None:
    """detection-audit-8/1：Linux systemd/XDG 与 macOS LaunchAgent/Daemon 自启载体有规则。

    detection-audit-1：Image 覆盖发行版单文件二进制带版本号的文件名
    （campusnet-2.18.0-linux-x64 / -linux-arm64 / -macos-arm64），近似名 notcampusnet 不得误命中。
    """
    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    assert "DET-S1-05" in rules and "DET-S1-06" in rules
    linux = {"logsource": {"product": "linux", "category": "file_event"}}

    def ev(base: dict, image: str, target: str) -> dict:
        return dict(base, fields={"EventID": 11, "Image": image, "TargetFilename": target})

    assert sigma_lite.evaluate_rule(rules["DET-S1-05"], [
        ev(linux, "/usr/bin/python3", "/home/bob/.config/systemd/user/campusnet.service"),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S1-05"], [
        ev(linux, "/usr/local/bin/python3.12", "/home/bob/.config/autostart/campusnet.desktop"),
    ]) == {0}
    for frozen in (
        "/home/bob/campusnet-2.18.0-linux-x64",
        "/home/bob/campusnet-2.18.0-linux-arm64",
    ):
        assert sigma_lite.evaluate_rule(rules["DET-S1-05"], [
            ev(linux, frozen, "/home/bob/.config/systemd/user/campusnet.service"),
        ]) == {0}, frozen
    assert sigma_lite.evaluate_rule(rules["DET-S1-05"], [
        ev(linux, "/usr/bin/vim", "/home/bob/.config/systemd/user/campusnet.service"),
    ]) == set()
    for similar in ("/home/bob/notcampusnet", "/home/bob/notcampusnet-2.18.0-linux-x64"):
        assert sigma_lite.evaluate_rule(rules["DET-S1-05"], [
            ev(linux, similar, "/home/bob/.config/systemd/user/campusnet.service"),
        ]) == set(), similar
    mac = {"logsource": {"product": "macos", "category": "file_event"}}
    assert sigma_lite.evaluate_rule(rules["DET-S1-06"], [
        ev(mac, "/usr/bin/python3", "/Users/bob/Library/LaunchAgents/com.campusnet.autostart.plist"),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S1-06"], [
        ev(mac, "/Applications/campusnet", "/Library/LaunchDaemons/com.campusnet.daemon.plist"),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S1-06"], [
        ev(mac, "/Applications/campusnet-2.18.0-macos-arm64",
           "/Users/bob/Library/LaunchAgents/com.campusnet.autostart.plist"),
    ]) == {0}
    assert sigma_lite.evaluate_rule(rules["DET-S1-06"], [
        ev(mac, "/usr/bin/plutil", "/Users/bob/Library/LaunchAgents/com.campusnet.autostart.plist"),
    ]) == set()
    assert sigma_lite.evaluate_rule(rules["DET-S1-06"], [
        ev(mac, "/Applications/notcampusnet", "/Users/bob/Library/LaunchAgents/com.campusnet.autostart.plist"),
    ]) == set()


def test_det_s2_01_description_matches_default_probes() -> None:
    """detection-audit-13：DET-S2-01 描述与 probe.py 的 DEFAULT_PROBES 一致（默认仅两条）。"""
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S2-01")
    desc = rule["description"]
    assert "DEFAULT_PROBES" in desc and "只有两条" in desc
    assert "msftconnecttest" in desc and "generate_204" in desc
    assert "额外覆盖" in desc and "captive.apple.com" in desc


def test_validate_rule_rejects_numeric_and_malformed_conditions() -> None:
    """detection-audit-2：condition 类型与布尔语法在校验阶段拦下，与求值器一致。"""
    for bad in (1, 0, ["selection"], None, {"a": 1}):
        rule = _base_rule(detection={"selection": {"method": "GET"}, "condition": bad})
        issues = sigma_lite.validate_rule(rule)
        assert any("condition 必须是字符串" in m for m in issues), bad
    # 常量 1 曾被当恒真 catch-all；坏语法过校验、回放才抛 RuleError
    for condition in (
        "1", "0", "selection and", "selection or", "(selection", "selection )",
        "not", "selection and and selection", "and selection", "()",
    ):
        rule = _base_rule(detection={
            "selection": {"method": "GET"}, "filter": {"host": "blocked"},
            "condition": condition,
        })
        issues = sigma_lite.validate_rule(rule)
        assert issues, condition
        assert any("condition" in m for m in issues), condition
    # 合法布尔表达式与量词仍通过校验
    assert sigma_lite.validate_rule(_base_rule()) == []
    complex_rule = _base_rule(detection={
        "selection_a": {"method": "GET"},
        "selection_b": {"method": "POST"},
        "filter": {"host": "ok.example"},
        "condition": "(selection_a or selection_b) and not filter",
    })
    assert sigma_lite.validate_rule(complex_rule) == []
    quantifier = _base_rule(detection=dict(
        selection_a={"method": "GET"}, filter={"host": "ok.example"},
        condition="1 of selection_* and not filter",
    ))
    assert sigma_lite.validate_rule(quantifier) == []


def test_browser_baseline_strict_types_and_fixture_only(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-3：chrome/edge/firefox 必须是 list[str]，_fixture_only 必须是布尔。"""
    def write(name: str, payload: object) -> Path:
        p = tmp_path / name
        p.write_text(json.dumps(payload), encoding="utf-8")
        return p

    with pytest.raises(ValueError, match="chrome 必须是字符串数组"):
        ja3_mod.load_baseline(write("b1.json", {"chrome": "deadbeef"}))
    with pytest.raises(ValueError, match="firefox 必须是字符串数组"):
        ja3_mod.load_baseline(write("b2.json", {"chrome": [], "edge": [], "firefox": {}}))
    with pytest.raises(ValueError, match="edge 必须是字符串数组"):
        ja3_mod.load_baseline(write("b3.json", {"chrome": [], "edge": ["ok", 5]}))
    with pytest.raises(ValueError, match="_fixture_only 必须是布尔值"):
        ja3_mod.load_baseline(write("b4.json", {
            "chrome": [], "edge": [], "firefox": [], "_fixture_only": "true",
        }))
    with pytest.raises(ValueError, match="_fixture_only"):
        ja3_mod.load_baseline(write("b5.json", {"chrome": ["a"], "_fixture_only": True}))
    good = write("b6.json", {
        "chrome": ["abc"], "edge": ["def"], "firefox": ["ghi"], "_fixture_only": False,
    })
    assert ja3_mod.load_baseline(good) == {
        "chrome": ["abc"], "edge": ["def"], "firefox": ["ghi"],
    }
    # 坏 browser_baseline 经 verify_network 入口按输入错误退出 2
    bad = write("b_bad.json", {"chrome": "deadbeef", "edge": [], "firefox": []})
    orig = ja3_mod.load_baseline
    monkeypatch.setattr(ja3_mod, "load_baseline", lambda path=None: orig(path or bad))
    assert net.main([]) == 2
    assert "输入错误" in capsys.readouterr().err


def test_path_suffix_is_case_sensitive_host_suffix_is_not() -> None:
    """detection-audit-7：path_suffix 大小写敏感（与 portal.rules 一致），host_suffix 不敏感。"""
    login = {
        "method": ["POST"],
        "path_suffix": ["/eportal/portal/login"],
        "query_contains_all": ["callback=dr1003", "login_method=1", "rcn="],
    }
    good = {
        "method": "POST",
        "path": "/eportal/portal/login",
        "query": "callback=dr1003&login_method=1&rcn=x",
    }
    assert net.match_request(login, good)
    for variant in ("/Eportal/Portal/Login", "/eportal/Portal/login"):
        assert not net.match_request(login, dict(good, path=variant)), variant
    srun = {"path_suffix": ["/cgi-bin/srun_portal"]}
    assert net.match_request(srun, {"path": "/cgi-bin/srun_portal"})
    assert not net.match_request(srun, {"path": "/cgi-bin/SRUN_PORTAL"})
    assert net.match_request(
        {"host_suffix": ["example.com"]},
        {"host": "Portal.EXAMPLE.com", "path": "/"},
    )


def test_validate_match_rejects_empty_match(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-11：空 match 所有条件都被跳过会变恒真签名，输入阶段拒绝。"""
    with pytest.raises(ValueError, match="不能为空"):
        net.validate_match({})
    with pytest.raises(ValueError, match="不能为空"):
        net.match_request({}, {"method": "DELETE", "path": "/x"})
    payload = {"signatures": [
        {"id": "X-1", "title": "x", "level": "low", "match": {}},
    ]}
    p = tmp_path / "sig_empty_match.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(net, "SIGNATURES", p)
    assert net.main([]) == 2
    assert "match 不能为空" in capsys.readouterr().err


def test_cli_entrypoints_force_utf8_stdout_under_western_codepage() -> None:
    """detection-audit-12：PYTHONIOENCODING=cp1252 重定向输出下中文 print 不再 traceback。"""
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    scripts = (
        (HERE / "verify_signatures.py", ["--list"]),
        (HERE / "verify_signatures.py", ["--json"]),
        (HERE / "network" / "verify_network.py", ["--list"]),
        (HERE / "network" / "verify_network.py", ["--json"]),
    )
    for script, args in scripts:
        proc = subprocess.run(
            [sys.executable, str(script), *args],
            capture_output=True, env=env, timeout=120,
        )
        assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")


# ---------------------------------------------------------------- review7 G10


def test_rule_timeframe_lives_in_detection_section() -> None:
    """detection-audit-2：timeframe 缩进到 detection 段（Sigma 规范），离线回放仍生效。"""
    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    for rid in ("DET-S2-03", "DET-S4-01"):
        rule = rules[rid]
        assert rule["detection"]["timeframe"] == "10m", rid
        assert "timeframe" not in rule, rid
        assert sigma_lite.validate_rule(rule) == [], rid
    events = [
        {"logsource": {"category": "web", "product": "proxy"},
         "fields": {"src_ip": "10.0.0.5", "method": "GET", "host": "www.msftconnecttest.com"}}
        for _ in range(21)
    ]
    assert sigma_lite.evaluate_rule(rules["DET-S2-03"], events) == set(range(21))


def test_validate_rule_rejects_top_level_timeframe_and_unknown_keys() -> None:
    """detection-audit-2：顶层 timeframe/未知键在校验阶段报错，detection.timeframe 合法。"""
    bad_top = _base_rule(timeframe="10m")
    issues = sigma_lite.validate_rule(bad_top)
    assert any("未知顶层字段" in m and "timeframe" in m for m in issues), issues
    unknown = _base_rule(not_a_sigma_field="x")
    assert any("未知顶层字段" in m and "not_a_sigma_field" in m for m in sigma_lite.validate_rule(unknown))
    # 标准 Sigma 可选顶层字段（modified/fields/related 等）仍被接受，不误伤合法规则
    standard = _base_rule(
        modified="2026/12/30",
        fields=["method"],
        related=[{"id": "x", "type": "derived"}],
    )
    assert sigma_lite.validate_rule(standard) == []
    ok = _base_rule(detection={
        "selection": {"method": "GET"},
        "condition": "selection",
        "timeframe": "10m",
    })
    assert sigma_lite.validate_rule(ok) == []
    assert sigma_lite.evaluate_rule(ok, [{
        "logsource": {"category": "web", "product": "proxy"},
        "fields": {"method": "GET"},
    }]) == {0}
    bad_tf = _base_rule(detection={
        "selection": {"method": "GET"}, "condition": "selection", "timeframe": "  ",
    })
    assert any("detection.timeframe" in m for m in sigma_lite.validate_rule(bad_tf))
    bad_tf_type = _base_rule(detection={
        "selection": {"method": "GET"}, "condition": "selection", "timeframe": 10,
    })
    assert any("detection.timeframe" in m for m in sigma_lite.validate_rule(bad_tf_type))


def test_validate_and_evaluate_reject_empty_selection_maps() -> None:
    """detection-audit-3：空映射 {} / 空列表 [] / [{}] / [[]] 不通过校验，求值不恒真。"""
    events = [{"logsource": {"category": "web", "product": "proxy"},
               "fields": {"method": "POST"}}]
    for body in ({}, [], [{}], [[]]):
        rule = _base_rule(detection={"selection": body, "condition": "selection"})
        issues = sigma_lite.validate_rule(rule)
        assert issues, body
        assert any("空" in m for m in issues), (body, issues)
        assert sigma_lite.evaluate_rule(rule, events) == set(), body
    mixed = _base_rule(detection={"selection": [{}, {"method": "GET"}], "condition": "selection"})
    assert any("空映射" in m for m in sigma_lite.validate_rule(mixed))
    assert sigma_lite.evaluate_rule(mixed, events) == set()
    # 绕过 validate_rule 直接求值：空 dict 不能再走 all([])=True 的恒真分支
    assert sigma_lite._match_selection({}, {"method": "GET"}) is False
    assert sigma_lite._match_selection([{}], {"method": "GET"}) is False
    assert sigma_lite.evaluate_rule(
        _base_rule(detection={"selection": {}, "condition": "selection"}), events
    ) == set()


def test_det_s5_01_covers_screenshot_wipe_in_logs_dir() -> None:
    """detection-audit-7：database/logs/browser-fail-*.png 的 wipe_file 删除轨迹命中 DET-S5-01。"""
    rule = next(r for r in sigma_lite.load_rules(sig.DEFAULT_RULES) if r["id"] == "DET-S5-01")
    base = {"logsource": {"product": "windows", "category": "file_event"}}

    def ev(image: str, target: str, event_id: int = 23) -> dict:
        return dict(base, fields={"EventID": event_id, "Image": image, "TargetFilename": target})

    py = r"C:\Python313\python.exe"
    frozen = r"C:\Tools\campusnet-2.16.0-windows-x64.exe"
    shot = r"C:\Users\bob\Desktop\campusnet\database\logs\browser-fail-20261220-101010.png"
    temp = r"C:\Users\bob\AppData\Local\Temp\campusnet_tmp.log"
    assert sigma_lite.evaluate_rule(rule, [ev(py, shot)]) == {0}
    assert sigma_lite.evaluate_rule(rule, [ev(frozen, shot, 26)]) == {0}
    assert sigma_lite.evaluate_rule(rule, [ev(py, temp)]) == {0}
    # 负例：扩展名不是 .png / 名字不带 -fail- / 删除者不是 python 或冻结 exe
    assert sigma_lite.evaluate_rule(rule, [ev(py, shot + ".bak")]) == set()
    assert sigma_lite.evaluate_rule(rule, [ev(py, shot.replace("-fail-", "-"))]) == set()
    assert sigma_lite.evaluate_rule(rule, [ev(r"C:\Windows\explorer.exe", shot)]) == set()


_PCRE_RULE_RE = r'pcre:"/(.*?)/([a-z]*)"'


def _portal_rule_lines() -> list[str]:
    text = (net.HERE / "portal.rules").read_text(encoding="utf-8")
    return [ln for ln in text.splitlines() if ln.startswith("alert ")]


def _pcres_after(line: str, keyword: str) -> list[re.Pattern[str]]:
    out = []
    for match in re.finditer(re.escape(keyword) + r";\s*" + _PCRE_RULE_RE, line):
        expr = match.group(1).replace(r"\/", "/")
        flags = re.I if "i" in match.group(2) else 0
        out.append(re.compile(expr, flags))
    return out


def _uri_path_pcres(line: str) -> list[re.Pattern[str]]:
    """只取 http.uri 上的路径 pcre；detection-audit-4 新增的 query pcre 以 ^[^?]*\\? 锚定，排除。"""
    return [
        p for p in _pcres_after(line, "http.uri")
        if not p.pattern.startswith("^[^?]*\\?")
    ]


def test_portal_rules_anchor_host_and_path_boundaries() -> None:
    """detection-audit-8：host 精确锚定 + 路径按 (?|$) 边界锚定，与 Python 签名同判定。

    detection-audit-5（review10）：家族循环覆盖 NET-S3-* 全家族（补上 review9 新增的
    NET-S3-06），路径 pcre 边界与 content-vs-path 断言不再漏掉 ACSetting 规则。
    """
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    by_id = {s["id"]: s for s in signatures}
    by_family: dict[str, list[str]] = {}
    for line in _portal_rule_lines():
        match = re.search(r'msg:"DET (NET-S\d-\d+)', line)
        assert match, line
        by_family.setdefault(match.group(1), []).append(line)

    # 1) NET-S2-01 的 host pcre 精确锚定：正例（含大小写变体）命中，后缀近似域名不命中
    host_pcres = [p for ln in by_family["NET-S2-01"] for p in _pcres_after(ln, "http.host")]
    assert host_pcres
    hosts = by_id["NET-S2-01"]["match"]["host"]
    for host in hosts:
        assert any(p.search(host) for p in host_pcres), host
        assert any(p.search(host.upper()) for p in host_pcres), host
        for approx in ("x" + host, "prefix." + host, host + ".evil.example"):
            assert not any(p.search(approx) for p in host_pcres), (host, approx)
            assert not net.match_request({"host": hosts}, {"host": approx})
    assert net.match_request({"host": hosts}, {"host": hosts[0].upper()})

    # 2) NET-S3-* 全家族的路径 pcre 与 Python path_suffix endswith 同判定（边界 (?|$) + 不跨查询串）
    for fam in ("NET-S3-01", "NET-S3-02", "NET-S3-03", "NET-S3-04", "NET-S3-05", "NET-S3-06"):
        lines = by_family[fam]
        uri_pcres = [p for ln in lines for p in _uri_path_pcres(ln)]
        assert uri_pcres, fam
        suffixes = sorted({
            str(value)
            for item in signatures
            if re.sub(r"[A-Z]$", "", item["id"]) == fam
            for value in (item["match"].get("path_suffix") or [])
        })
        assert suffixes, fam
        # 路径不再由无边界 content 子串匹配
        for ln in lines:
            for suffix in suffixes:
                assert f'content:"{suffix}"' not in ln, (fam, suffix)
        for suffix in suffixes:
            paths = [
                suffix,
                suffix + "X",
                suffix + "/extra",
                "/prefix" + suffix,
                "/prefix" + suffix + "X",
                suffix.upper(),  # path_suffix 大小写敏感，两侧都不命中
            ]
            for path in paths:
                py_match = any(path.endswith(s) for s in suffixes)
                assert net.match_request({"path_suffix": suffixes}, {"path": path}) == py_match
                for uri in (path, path + "?callback=dr1003&login_method=1"):
                    su_match = any(p.search(uri) for p in uri_pcres)
                    assert py_match == su_match, (fam, uri, py_match, su_match)
            # 查询串里出现路径文本不得让规则命中（Python 只看 ? 之前的 path）
            for uri in (
                "/other?next=" + suffix + "?x",
                "/other?u=" + suffix,
                "/other?path=" + suffix + "&x=1",
            ):
                assert not any(p.search(uri) for p in uri_pcres), (fam, suffix, uri)
                assert not net.match_request(
                    {"path_suffix": suffixes}, {"path": uri.split("?", 1)[0]}
                )

    # NET-S3-06 的 /eportal/ 后缀：带查询串正例 /eportal/?c=ACSetting&a=Login 命中，
    # 无边界/大小写变体不命中（与 Python path_suffix endswith 同判定）
    s306_pcres = [p for ln in by_family["NET-S3-06"] for p in _uri_path_pcres(ln)]
    assert s306_pcres
    assert any(p.search("/eportal/?c=ACSetting&a=Login") for p in s306_pcres)
    assert net.match_request({"path_suffix": ["/eportal/"]}, {"path": "/eportal/"})
    for bad_path in ("/eportal/X", "/eportal", "/eportal?c=ACSetting&a=Login", "/EPORTAL/"):
        py_match = bad_path.endswith("/eportal/")
        assert net.match_request({"path_suffix": ["/eportal/"]}, {"path": bad_path}) == py_match
        # path 上的 pcre 只看 ? 之前；/eportal?c=... 的 path 是 /eportal（不以 /eportal/ 结尾）
        assert any(p.search(bad_path) for p in s306_pcres) == py_match, bad_path


def _suricata_rule_clauses(line: str) -> list[tuple[str, str, str, bool]]:
    """极简 Suricata 子句解析：返回 (kind, buffer, value, flag) 列表。

    只支持 portal.rules 用到的 content / pcre 形式，用于在 pytest 里离线模拟
    Suricata 的 http.* 缓冲区匹配（content 默认大小写敏感、nocase 折叠；pcre 按 /i）。
    """
    body = line.split("(", 1)[1]
    clauses = [c.strip() for c in body.split(";")]
    checks: list[tuple[str, str, str, bool]] = []
    current = ""
    idx = 0
    while idx < len(clauses):
        clause = clauses[idx]
        if (
            not clause
            or clause.startswith(("msg:", "flow:", "classtype:", "metadata:", "sid:", "rev:"))
            or clause.endswith(")")
        ):
            idx += 1
            continue
        if re.fullmatch(r"http\.[a-z_]+", clause):
            current = clause
            idx += 1
            continue
        content_match = re.fullmatch(r'content:"([^"]*)"', clause)
        if content_match:
            nocase = idx + 1 < len(clauses) and clauses[idx + 1].strip() == "nocase"
            if nocase:
                idx += 1
            checks.append(("content", current, content_match.group(1), nocase))
            idx += 1
            continue
        pcre_match = re.fullmatch(r'pcre:"/(.*)/([a-z]*)"', clause)
        if pcre_match:
            checks.append(
                ("pcre", current, pcre_match.group(1), "i" in pcre_match.group(2))
            )
            idx += 1
            continue
        raise AssertionError(f"未支持的 Suricata 子句：{clause!r}")
    return checks


def _suricata_matches(line: str, request: dict) -> bool:
    path = str(request.get("path", ""))
    query = str(request.get("query", ""))
    headers = {str(k).lower(): str(v) for k, v in (request.get("headers") or {}).items()}
    buffers = {
        "http.method": str(request.get("method", "")),
        "http.uri": path + ("?" + query if query else ""),
        "http.host": str(request.get("host", "")),
        "http.user_agent": str(request.get("user_agent") or headers.get("user-agent", "")),
        "http.accept_enc": str(
            request.get("accept_encoding") or headers.get("accept-encoding", "")
        ),
        "http.request_body": str(request.get("body", "")),
    }
    for kind, buffer, value, flag in _suricata_rule_clauses(line):
        actual = buffers[buffer]
        if kind == "content":
            if flag:
                if value.casefold() not in actual.casefold():
                    return False
            elif value not in actual:
                return False
        else:
            flags = re.I if flag else 0
            if not re.search(value.replace(r"\/", "/"), actual, flags):
                return False
    return True


def test_portal_rules_query_limited_after_question_mark_and_method_nocase() -> None:
    """detection-audit-4（review10）：query 约束只看首个 ? 之后、method 大小写不敏感，
    与 Python match_request / Sigma 规则同判定。

    旧实现 query 键写成 http.uri 的无边界 content：path 里内嵌查询串文本即可让 Suricata
    单独告警（Python/Sigma 不命中）；http.method content 无 nocase：小写 get 时 Suricata
    漏报（Python/Sigma 命中）。
    """
    rules = {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    by_family: dict[str, list[str]] = {}
    for line in _portal_rule_lines():
        family = re.search(r'msg:"DET (NET-S\d-\d+)', line).group(1)
        by_family.setdefault(family, []).append(line)

    def suri_family_hits(request: dict) -> set[str]:
        return {
            family
            for family, lines in by_family.items()
            if any(_suricata_matches(line, request) for line in lines)
        }

    logsource = {"category": "web", "product": "proxy"}

    # 1) 查询串文本塞进 path、query 为空：Python / Sigma / Suricata-emu 都不命中
    sneaky = {
        "method": "POST",
        "host": "portal.example",
        "path": "/callback=dr1003&login_method=1&rcn=/eportal/portal/login",
        "query": "",
        "body": "user_account=a&rcn=x",
        "user_agent": "Mozilla/5.0 Chrome/120",
        "accept_encoding": "identity",
    }
    assert not any(net.match_request(s["match"], sneaky) for s in signatures)
    assert sigma_lite.evaluate_rule(rules["DET-S3-01"], [
        {"logsource": logsource, "fields": sneaky}
    ]) == set()
    assert suri_family_hits(sneaky) == set(), suri_family_hits(sneaky)

    # 2) 同样查询串文本在 path、但 query 是非空无关串：仍不命中（锚定到首个 ? 之后）
    sneaky_q = dict(sneaky, query="x=1")
    assert "NET-S3-01" not in suri_family_hits(sneaky_q), suri_family_hits(sneaky_q)

    # 3) 小写 method：Python / Sigma / Suricata-emu 都命中
    probe = {
        "method": "get",
        "host": "connectivitycheck.gstatic.com",
        "path": "/generate_204",
        "query": "",
        "user_agent": "Mozilla/5.0 (X11) Chrome/120.0",
        "accept_encoding": "gzip, deflate",
    }
    assert net.match_request(
        next(s for s in signatures if s["id"] == "NET-S2-01")["match"], probe
    )
    assert sigma_lite.evaluate_rule(rules["DET-S2-02"], [
        {"logsource": logsource, "fields": probe}
    ]) == {0}
    assert "NET-S2-01" in suri_family_hits(probe), suri_family_hits(probe)

    login = {
        "method": "post",
        "host": "10.0.0.1",
        "path": "/eportal/portal/login",
        "query": "callback=dr1003&login_method=1&rcn=x",
        "body": "user_account=a&rcn=x",
        "user_agent": "Mozilla/5.0 Chrome/120",
        "accept_encoding": "gzip, deflate",
    }
    assert sigma_lite.evaluate_rule(rules["DET-S3-01"], [
        {"logsource": logsource, "fields": login}
    ]) == {0}
    assert {"NET-S3-01", "NET-S3-04"} <= suri_family_hits(login), suri_family_hits(login)

    # 4) 现有全部 HTTP 夹具：Suricata-emu 家族集合与 Python 命中家族集合一致
    for row in net.load_jsonl(net.HTTP_FIXTURES):
        request = row["request"]
        py_fams = {
            re.sub(r"[A-Z]$", "", s["id"])
            for s in signatures
            if net.match_request(s["match"], request)
        }
        assert suri_family_hits(request) == py_fams, (
            row.get("_case"), suri_family_hits(request), py_fams
        )
