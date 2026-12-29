"""检测工装自测：规则可加载、夹具正反例成立、聚合/beacon/JA3 边界正确。"""

from __future__ import annotations

import json
import re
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
    assert result["rules"] == 18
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
    # sid 唯一且连续覆盖 9002001、9003001–9003008
    sids = re.findall(r"\bsid:(\d+);", rules_text)
    assert len(sids) == len(set(sids)) == 9
    assert set(sids) == {"9002001", *(str(n) for n in range(9003001, 9003009))}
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

    for fam in ("NET-S3-01", "NET-S3-02", "NET-S3-03", "NET-S3-05"):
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
        for value in constraint_values:
            assert value.casefold() in text.casefold(), (fam, value)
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
    for fam in ("NET-S2-01", "NET-S3-04"):
        item = by_family[fam][0]
        text = "\n".join(rule_lines[fam])
        assert item["match"]["accept_encoding"] == ["gzip, deflate"]
        assert "http.accept_enc;" in text
        assert r'pcre:"/^\s*gzip,\s*deflate\s*$/i"' in text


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
    from campusnet import drcom, probe, ruijie, srun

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
