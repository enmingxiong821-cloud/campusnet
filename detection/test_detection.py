"""检测工装自测：规则可加载、夹具正反例成立、聚合/beacon/JA3 边界正确。"""

from __future__ import annotations

import json
import re
import sys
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
    assert result["rules"] == 17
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
    # sid 唯一且连续覆盖 9002001–9003007
    sids = re.findall(r"\bsid:(\d+);", rules_text)
    assert len(sids) == len(set(sids)) == 8
    assert set(sids) == {"9002001", *(str(n) for n in range(9003001, 9003008))}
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
