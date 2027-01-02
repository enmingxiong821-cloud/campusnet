"""review6 G10_detection_audit 回归测试：detection 规则/夹具/脚本 + audit 工装。

每条用例对应修复简报里的一条 finding（detection-audit-1..13、tests-quality-9）。
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
DETECTION = ROOT / "detection"
AUDIT = ROOT / "audit"
for _p in (str(DETECTION), str(DETECTION / "network")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ja3 as ja3_mod  # noqa: E402
import sigma_lite  # noqa: E402
import verify_network as net  # noqa: E402
import verify_signatures as sig  # noqa: E402


def _load_audit():
    spec = importlib.util.spec_from_file_location("audit_verify_g10", AUDIT / "audit_verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


av = _load_audit()


def _rules() -> dict[str, dict]:
    return {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}


def _ev(category: str, fields: dict, product: str = "windows") -> dict:
    return {"logsource": {"product": product, "category": category}, "fields": fields}


# ---------------------------------------------------------------- detection-audit-1


def test_det_s1_rules_match_atomic_tmp_creation_names() -> None:
    """detection-audit-1：bootstart 原子写先建 .<name>.tmp，Sysmon 11 只记临时名。"""
    rules = _rules()
    py = r"C:\Python313\python.exe"
    startup = (
        r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    win_cases = [
        startup + r"\.campusnet-autostart.cmd.tmp",
        startup + r"\.campusnet-autostart.bat.tmp",
        startup + r"\.campusnet-autostart.lnk.tmp",
        startup + r"\.campusnet-autostart.vbs.tmp",
    ]
    for target in win_cases:
        assert sigma_lite.evaluate_rule(
            rules["DET-S1-03"],
            [_ev("file_event", {"EventID": 11, "Image": py, "TargetFilename": target})],
        ) == {0}, target
    # 最终名正例仍命中（保留）
    assert sigma_lite.evaluate_rule(rules["DET-S1-03"], [_ev("file_event", {
        "EventID": 11, "Image": py,
        "TargetFilename": startup + r"\campusnet-autostart.cmd",
    })]) == {0}
    # 临时名但后缀不对不命中
    assert sigma_lite.evaluate_rule(rules["DET-S1-03"], [_ev("file_event", {
        "EventID": 11, "Image": py, "TargetFilename": startup + r"\.campusnet-autostart.txt.tmp",
    })]) == set()

    for target in (
        "/home/bob/.config/systemd/user/.campusnet.service.tmp",
        "/home/bob/.config/autostart/.campusnet.desktop.tmp",
    ):
        assert sigma_lite.evaluate_rule(rules["DET-S1-05"], [
            _ev("file_event", {"EventID": 11, "Image": "/usr/bin/python3",
                               "TargetFilename": target}, product="linux"),
        ]) == {0}, target
    for target in (
        "/Users/bob/Library/LaunchAgents/.com.campusnet.autostart.plist.tmp",
        "/Library/LaunchDaemons/.com.campusnet.daemon.plist.tmp",
    ):
        assert sigma_lite.evaluate_rule(rules["DET-S1-06"], [
            _ev("file_event", {"EventID": 11, "Image": "/usr/bin/python3",
                               "TargetFilename": target}, product="macos"),
        ]) == {0}, target


# ---------------------------------------------------------------- detection-audit-2


def test_det_s5_03_matches_final_and_atomic_tmp_names() -> None:
    """detection-audit-2：cred export 原子临时名 .campusnet-credentials.json.<12hex>.tmp。"""
    rule = _rules()["DET-S5-03"]
    py = r"C:\Python313\python.exe"

    def hit(target: str) -> set[int]:
        return sigma_lite.evaluate_rule(rule, [_ev("file_event", {
            "EventID": 11, "Image": py, "TargetFilename": target,
        })])

    desktop = r"C:\Users\bob\Desktop"
    assert hit(desktop + r"\campusnet-credentials.json") == {0}
    assert hit(desktop + r"\.campusnet-credentials.json.a1b2c3d4e5f6.tmp") == {0}
    # 负例：.bak 后缀与不足 12 位的临时名不命中
    assert hit(desktop + r"\campusnet-credentials.json.bak") == set()
    assert hit(desktop + r"\.campusnet-credentials.json.deadbeef.tmp") == set()
    assert hit(desktop + r"\.campusnet-credentials.json.a1b2c3d4e5f6.tmp.bak") == set()


# ---------------------------------------------------------------- detection-audit-3


def test_audit_c5_01_window_covers_2000_retained_events() -> None:
    """detection-audit-3 / review7 detection-audit-1：2000 条窗口里同日 probe 即 PASS（健康在线只写 probe）。"""
    spec = av.load_spec(AUDIT / "checks.spec.json")
    ck = next(
        c for cat in spec["categories"] for c in cat["checks"] if c["id"] == "C5-01"
    )
    assert "2000" in ck["command"]
    assert "--limit" in ck["command"] and ck["command"][-1] == "2000"
    assert "2000" in ck["pass_criteria"]

    old_trio = (
        "2026-12-29 22:05:00 [info   ] probe        校园网账号: 探活已放行\n"
        "2026-12-29 22:06:00 [info   ] portal_state 校园网账号: 门户会话存在\n"
        "2026-12-29 22:06:27 [info   ] login        校园网账号: 第 1 次登录 -> success\n"
    )
    recent_probe = "".join(
        f"2026-12-30 13:{m:02d}:{(m * 13) % 60:02d} [info   ] probe        校园网账号: 探活已放行\n"
        for m in range(60)
    )
    assert av.judge(ck, old_trio + recent_probe, 0)[0] == "PASS"
    # review7 detection-audit-1：健康在线账号每轮只写 probe，只有 probe 也必须 PASS
    # （review6 写死的三阶段要求是假阴性来源：生产库 2000 条里没有 portal_state）
    assert av.judge(ck, recent_probe, 0)[0] == "PASS"
    # 跨天/跨账号的 login/portal_state 记录仍不得 PASS（optional_stages 一致性校验）
    mixed = (
        "2026-12-29 22:06:00 [info   ] portal_state 账号A: 门户会话存在\n"
        "2026-12-30 09:55:00 [info   ] login        账号B: 第 1 次登录 -> success\n"
        + recent_probe
    )
    assert av.judge(ck, mixed, 0)[0] == "INCONCLUSIVE"


# ---------------------------------------------------------------- detection-audit-4


def test_redactor_hides_windows_account_names_and_spaced_user_paths() -> None:
    """detection-audit-4：<User_Id>HOST\\user、DOMAIN\\user、含空格用户名路径全脱敏。"""
    red = av.Redactor({})
    out = red("<User_Id>MYPC\\alice</User_Id> <Author>MYPC\\alice</Author> DOMAIN\\alice")
    assert "alice" not in out
    assert out.count("<user>") == 3

    spaced = red(r"C:\Users\Alice Smith\Desktop\x.txt and /home/Alice Smith/y")
    assert "Alice Smith" not in spaced
    assert r"C:\Users\<user>\Desktop\x.txt" in spaced
    assert "/home/<user>/y" in spaced
    # 注册表/系统路径不能被误伤
    reg = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
    assert red(reg) == reg
    assert red(r"C:\Windows\System32\schtasks.exe") == r"C:\Windows\System32\schtasks.exe"

    # 真实 USERNAME 环境值：<User_Id>host\user 与 DOMAIN\user 都不得残留
    username = os.environ.get("USERNAME") or os.environ.get("USER") or os.environ.get("LOGNAME")
    if username:
        host = socket.gethostname()
        raw = (
            f"<User_Id>{host}\\{username}</User_Id> "
            f"<UserId>{host}\\{username}</UserId> "
            f"DOMAIN\\{username} /RU \"{host}\\{username}\""
        )
        clean = red(raw)
        assert username.casefold() not in clean.casefold()
        assert clean.count("<user>") >= 4


# ---------------------------------------------------------------- detection-audit-5


def _audit_check(**over) -> dict:
    base = {
        "id": "T-01",
        "name": "测试检查",
        "mechanism": "m",
        "impact": "i",
        "command": [sys.executable, "-c", "print('ok')"],
        "pass_on": "ok",
        "fail_on": "bad",
        "pass_criteria": "p",
        "fail_criteria": "f",
    }
    base.update(over)
    return base


def _audit_manual(**over) -> dict:
    base = {
        "id": "T-02",
        "name": "人工检查",
        "mechanism": "m",
        "impact": "i",
        "manual": "现场确认",
        "pass_criteria": "p",
        "fail_criteria": "f",
    }
    base.update(over)
    return base


def _audit_spec(*checks: dict) -> dict:
    return {"categories": [{"id": "T", "name": "测试类别", "vendor_claim": "x", "checks": list(checks)}]}


def _write_spec(tmp_path: Path, data: dict, name: str = "s.json") -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return p


def test_audit_zero_executed_skip_all_auto_leaving_manual_is_config_error(tmp_path, capsys) -> None:
    """detection-audit-5：--skip 全部自动项（剩 manual）不得 PASS 0/1 退出 0。"""
    spec_path = _write_spec(tmp_path, _audit_spec(_audit_check(id="A-01"), _audit_manual(id="M-01")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path)]
    with pytest.raises(SystemExit) as exc:
        av.main(base + ["--run", "--skip", "A-01"])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "没有可执行的检查项" in err and "--skip" in err
    assert not (tmp_path / "evidence.json").exists()


def test_audit_zero_executed_only_platform_mismatch_is_config_error(tmp_path, capsys) -> None:
    """detection-audit-5：--only 选中平台不匹配的项不得 PASS 0/1 退出 0。"""
    other = "linux" if os.name == "nt" else "windows"
    spec_path = _write_spec(
        tmp_path, _audit_spec(_audit_check(id="A-01", platforms=[other]))
    )
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run", "--only", "A-01",
        ])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "没有可执行的检查项" in err and "--only" in err
    assert not (tmp_path / "evidence.json").exists()


def test_audit_zero_executed_all_side_effects_default_skipped_returns_2(tmp_path, capsys) -> None:
    """detection-audit-5：全部检查项被 side_effects 默认跳过时不得报 PASS 0/N。"""
    spec_path = _write_spec(
        tmp_path, _audit_spec(_audit_check(id="A-01", side_effects=["network"]))
    )
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run",
    ])
    captured = capsys.readouterr()
    assert rc == 2
    assert "没有实际执行的自动检查项" in captured.err
    assert "PASS 0/" not in captured.out
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "SKIPPED"


def test_audit_conclusion_denominator_excludes_skipped(tmp_path, capsys) -> None:
    """detection-audit-5：结论分母只统计实际执行的项，另报 SKIPPED 数。"""
    spec_path = _write_spec(tmp_path, _audit_spec(
        _audit_check(id="A-01"), _audit_check(id="A-02", side_effects=["network"]),
    ))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run",
    ])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[结论] PASS 1/1" in out
    assert "SKIPPED 1" in out
    assert "PASS 1/2" not in out


# ---------------------------------------------------------------- detection-audit-6


def test_audit_substituted_criteria_bad_regex_is_config_error(tmp_path, capsys) -> None:
    """detection-audit-6：pass_on 引用 {{VAR}} 且值带正则元字符时配置错误退出 2。"""
    ck = _audit_check(id="A-01", pass_on="(?i){{TOKEN}}", command=[sys.executable, "-c", "print('x')"])
    spec_path = _write_spec(tmp_path, _audit_spec(ck))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run", "--var", "TOKEN=(unclosed",
        ])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "配置错误" in err and "A-01" in err and "pass_on" in err
    assert not (tmp_path / "evidence.json").exists()


def test_audit_run_check_maps_bad_regex_to_error_not_traceback(tmp_path) -> None:
    """detection-audit-6：judge 抛 PatternError 时 run_check 兜底记 ERROR。"""
    ck = _audit_check(pass_on="(unclosed")
    res = av.run_check(ck, 10, tmp_path)
    assert res["status"] == "ERROR"
    assert "PatternError" in res["note"] or "missing )" in res["note"]


# ---------------------------------------------------------------- detection-audit-7


def test_audit_non_utf8_target_spec_and_evidence_are_handled(tmp_path, capsys) -> None:
    """detection-audit-7：GBK/非 UTF-8 的 target/spec/evidence 退出 2 或忽略，不 traceback。"""
    gbk_target = tmp_path / "gbk_target.json"
    gbk_target.write_bytes('{"name": "中文"}'.encode("gbk"))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(AUDIT / "examples" / "minimal.spec.json"),
            "--target", str(gbk_target), "--out-dir", str(tmp_path), "--list",
        ])
    assert exc.value.code == 2
    assert "目标档案不是合法 JSON" in capsys.readouterr().err

    gbk_spec = tmp_path / "gbk_spec.json"
    gbk_spec.write_bytes('{"categories": [{"id": "C", "name": "中文"}]}'.encode("gbk"))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(gbk_spec), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--list",
        ])
    assert exc.value.code == 2
    assert "模板不是合法 JSON" in capsys.readouterr().err

    # 旧 evidence 是 GBK 时视为无旧证据，--dry-run 正常渲染且不崩溃
    spec_path = _write_spec(tmp_path, _audit_spec(_audit_check(id="A-01")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path)]
    assert av.main(base + ["--run"]) == 0
    (tmp_path / "evidence.json").write_bytes('{"A-01": "中文"}'.encode("gbk"))
    capsys.readouterr()
    assert av.main(base + ["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "待执行" in out


# ---------------------------------------------------------------- detection-audit-8


@pytest.mark.parametrize("match", [
    {"user_agent_contains": [""]},
    {"path_suffix": [""]},
    {"query_contains_all": [""]},
    {"query_contains_any": [""]},
    {"body_contains_all": [""]},
    {"body_contains_any": [""]},
    {"host_suffix": [""]},
    {"host": [""]},
    {"method": [""]},
    {"accept_encoding": [""]},
    {"headers_contains": {"X-Foo": [""]}},
    {"headers_absent": [""]},
    {"user_agent_contains": ["Chrome/", "   "]},
    {"path_suffix": []},
    {"query_contains_all": []},
    {"host_suffix": []},
    {"headers_contains": {"X-Foo": []}},
    {"headers_contains": {"X-Foo": ["ok"], "": ["ok"]}},
    {"headers_contains": {}},
    {"headers_absent": []},
])
def test_verify_network_validate_match_rejects_empty_needles(match) -> None:
    """detection-audit-8：空串/空列表 needle 不再让条件恒真，入口直接拒绝。"""
    with pytest.raises(ValueError):
        net.validate_match(match)
    request = {"method": "GET", "host": "x.example", "path": "/anything", "query": "a=1"}
    with pytest.raises(ValueError):
        net.match_request(match, request)


def test_verify_network_empty_needle_signature_is_input_error(tmp_path, monkeypatch, capsys) -> None:
    payload = {"signatures": [{
        "id": "X-1", "title": "x", "level": "low", "match": {"path_suffix": [""]},
    }]}
    p = tmp_path / "sig_empty_needle.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(net, "SIGNATURES", p)
    assert net.main([]) == 2
    assert "path_suffix" in capsys.readouterr().err


# ---------------------------------------------------------------- detection-audit-9


def test_sigma_lite_rejects_empty_values_and_empty_all_list() -> None:
    """detection-audit-9：空 pattern / 空 |all 列表校验报错，不会变成恒真 JSON 规则。"""
    base = {
        "id": "T-BAD", "title": "bad", "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "level": "low", "tags": ["attack.t1071.001"], "falsepositives": ["none"],
    }
    bad_selections = [
        {"CommandLine|contains": ""},
        {"CommandLine|contains|all": []},
        {"Image|endswith": ""},
        {"Image|endswith": [""]},
        {"Image|startswith": "ok", "CommandLine|contains|all": ["a", ""]},
        {"Image|re": ""},
        {"Image": []},
    ]
    for sel in bad_selections:
        rule = dict(base, detection={"selection": sel, "condition": "selection"})
        issues = sigma_lite.validate_rule(rule)
        assert issues, sel
        assert any("空" in m for m in issues), (sel, issues)

    # 绕过 validate_rule 直接求值：空列表期望值抛 RuleError，空字符串 needle 也抛
    events = [{"logsource": {"category": "web", "product": "proxy"},
               "fields": {"CommandLine": "anything", "Image": "x.exe"}}]
    empty_all = dict(base, detection={
        "selection": {"CommandLine|contains|all": []}, "condition": "selection",
    })
    with pytest.raises(sigma_lite.RuleError):
        sigma_lite.evaluate_rule(empty_all, events)
    empty_str = dict(base, detection={
        "selection": {"CommandLine|contains": ""}, "condition": "selection",
    })
    with pytest.raises(sigma_lite.RuleError):
        sigma_lite.evaluate_rule(empty_str, events)


# ---------------------------------------------------------------- detection-audit-10


def test_beacon_and_tls_fixture_expect_flags_must_be_booleans(tmp_path, monkeypatch, capsys) -> None:
    """detection-audit-10：expect/expect_flagged 用 bool() 强转会放行 "false" 错夹具。"""
    steady = {"_case": "bad bool", "timestamps": [0, 15, 30, 45, 60, 75, 90, 105, 120],
              "expect": "false"}
    with pytest.raises(ValueError, match="expect 必须是布尔值"):
        net.evaluate_beacon([steady])
    missing = {"_case": "missing", "timestamps": [0, 15, 30, 45, 60, 75, 90, 105, 120]}
    with pytest.raises(ValueError, match="expect 必须是布尔值"):
        net.evaluate_beacon([missing])

    baseline = ja3_mod.load_baseline()
    tls_row = {
        "_case": "bad bool", "user_agent": "Mozilla/5.0 Chrome/131",
        "ja3": "93c7d42c0df602fb91589311534831f5",
        "expect_class": "python-ssl", "expect_flagged": "false",
    }
    with pytest.raises(ValueError, match="expect_flagged 必须是布尔值"):
        net.evaluate_tls([tls_row], baseline)
    no_class = dict(tls_row, expect_flagged=True)
    no_class.pop("expect_class")
    with pytest.raises(ValueError, match="expect_class"):
        net.evaluate_tls([no_class], baseline)

    # 经 verify_network 入口同样按输入错误退出 2
    bad_beacon = tmp_path / "beacon_bad_bool.jsonl"
    bad_beacon.write_text(json.dumps(steady, ensure_ascii=False) + "\n", encoding="utf-8")
    monkeypatch.setattr(net, "BEACON_FIXTURES", bad_beacon)
    assert net.main([]) == 2
    assert "输入错误" in capsys.readouterr().err


# ---------------------------------------------------------------- detection-audit-12


def test_det_s3_01_requires_program_index_query() -> None:
    """detection-audit-12：DET-S3-01 的 loadConfig 选择器补 program_index=，与 NET 同构。"""
    rule = _rules()["DET-S3-01"]
    fields = {
        "method": "GET", "path": "/portal/page/loadConfig", "query": "",
        "user_agent": "Mozilla/5.0 Chrome/131", "accept_encoding": "identity",
    }
    event = {"logsource": {"category": "web", "product": "proxy"}, "fields": fields}
    assert sigma_lite.evaluate_rule(rule, [event]) == set()
    fields_with = dict(fields, query="program_index=0")
    assert sigma_lite.evaluate_rule(rule, [{"logsource": event["logsource"],
                                            "fields": fields_with}]) == {0}
    # 与网络签名一致：空 query 两边都不命中
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    net_sig = next(s for s in signatures if s["id"] == "NET-S3-01A")
    assert not net.match_request(net_sig["match"], fields)
    assert net.match_request(net_sig["match"], fields_with)


# ---------------------------------------------------------------- detection-audit-13


def test_case_and_whitespace_variants_align_across_carriers() -> None:
    """detection-audit-13：UA/query 大小写、Accept-Encoding 空白变体三套载体同口径。"""
    rules = _rules()
    signatures = {s["id"]: s for s in json.loads(
        net.SIGNATURES.read_text(encoding="utf-8")
    )["signatures"]}
    portal_rules = (DETECTION / "network" / "portal.rules").read_text(encoding="utf-8")

    # 1) 小写 UA：Sigma DET-S2-02、NET-S2-01 都命中；portal.rules 的 UA pcre 必须带 /i
    probe = {
        "method": "GET", "host": "connectivitycheck.gstatic.com", "path": "/generate_204",
        "query": "", "user_agent": "mozilla/5.0 chrome/131", "accept_encoding": "gzip, deflate",
    }
    logsource = {"category": "web", "product": "proxy"}
    assert sigma_lite.evaluate_rule(
        rules["DET-S2-02"], [{"logsource": logsource, "fields": probe}]
    ) == {0}
    assert net.match_request(signatures["NET-S2-01"]["match"], probe)
    assert r'http.user_agent; pcre:"/(Chrome|Firefox|Edg)\//i"' in portal_rules

    # 2) Accept-Encoding 大小写：Python/Sigma casefold 命中
    upper = dict(probe, accept_encoding="GZIP, DEFLATE")
    assert sigma_lite.evaluate_rule(
        rules["DET-S2-02"], [{"logsource": logsource, "fields": upper}]
    ) == {0}
    assert net.match_request(signatures["NET-S2-01"]["match"], upper)
    # 无空格变体三套载体都不命中（Suricata pcre 收紧为 ^gzip, deflate$）
    no_space = dict(probe, accept_encoding="gzip,deflate")
    assert sigma_lite.evaluate_rule(
        rules["DET-S2-02"], [{"logsource": logsource, "fields": no_space}]
    ) == set()
    assert not net.match_request(signatures["NET-S2-01"]["match"], no_space)
    assert r'pcre:"/^gzip, deflate$/i"' in portal_rules
    assert r"\s*gzip" not in portal_rules

    # 3) query 大小写：Python 命中；portal.rules 的 query 约束（review10 detection-audit-4）限定到首个 ?
    #    之后（http.uri; pcre:"/^[^?]*\?(?=[^#]*KEY).../i"），不再把 content 写在整条 http.uri 上
    login = {
        "method": "POST", "path": "/eportal/portal/login",
        "query": "CALLBACK=DR1003&LOGIN_METHOD=1&RCN=7f3a",
    }
    assert net.match_request(signatures["NET-S3-01B"]["match"], login)
    query_pcres = re.findall(r'http\.uri; pcre:"(/\^\[\^\?\]\*\\\?[^"]*)"', portal_rules)
    assert query_pcres, "缺少限定在首个 ? 之后的 query pcre"
    for value in ("callback=dr1003", "login_method=1", "rcn=", "program_index="):
        assert any(
            ("(?=[^#]*" + value + ")") in body and body.endswith("/i")
            for body in query_pcres
        ), value
    assert not re.search(
        r'http\.uri;\s*content:"(?:callback=|login_method=|rcn=|program_index=)', portal_rules, re.I
    ), "query 约束不能再挂在整条 http.uri 的 content 上（path 里有同文本会误中）"
    assert re.search(r'http\.uri; pcre:"/\^\[\^\?\]\*\\\?\(\?=[^"]+/i"', portal_rules), "query pcre 必须带 /i"

    # 4) evaluate_tls 的 browser_ua 改 casefold：小写 UA + python-ssl 指纹被标记
    baseline = ja3_mod.load_baseline()
    row = {
        "_case": "lower ua", "user_agent": "mozilla/5.0 chrome/131",
        "ja3": "93c7d42c0df602fb91589311534831f5",
        "expect_class": "python-ssl", "expect_flagged": True,
    }
    assert net.evaluate_tls([row], baseline) == []


# ---------------------------------------------------------------- tests-quality-9


def test_sigma_validate_rule_covers_condition_syntax_error_branches() -> None:
    """tests-quality-9：带连字符 selection 名与嵌套括号走两条 RuleError 分支。"""
    comma_rule = {
        "id": "T-HYPHEN", "title": "hyphen", "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "detection": {
            "selection-a": {"method": "GET"},
            "condition": "1 of selection*",
        },
        "level": "low", "tags": ["attack.t1071.001"], "falsepositives": ["none"],
    }
    issues = sigma_lite.validate_rule(comma_rule)
    assert any("condition 语法错误" in m and "无法解析" in m for m in issues), issues

    nested_rule = {
        "id": "T-NEST", "title": "nest", "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "detection": {
            "selection_a": {"method": "GET"},
            "selection_b": {"method": "POST"},
            "condition": "(selection_a (selection_b))",
        },
        "level": "low", "tags": ["attack.t1071.001"], "falsepositives": ["none"],
    }
    issues = sigma_lite.validate_rule(nested_rule)
    assert any("condition 括号不匹配" in m for m in issues), issues


def test_ja3_load_baseline_unreadable_or_bad_json_is_input_error(tmp_path, monkeypatch, capsys) -> None:
    """tests-quality-9：browser_baseline 缺失/坏 JSON 的 ValueError 路径覆盖（退出 2）。"""
    missing = tmp_path / "missing_baseline.json"
    with pytest.raises(ValueError, match="读取失败"):
        ja3_mod.load_baseline(missing)
    corrupt = tmp_path / "corrupt_baseline.json"
    corrupt.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="读取失败"):
        ja3_mod.load_baseline(corrupt)
    orig = ja3_mod.load_baseline
    for bad in (missing, corrupt):
        monkeypatch.setattr(ja3_mod, "load_baseline", lambda path=None, b=bad: orig(b))
        assert net.main([]) == 2
        assert "输入错误" in capsys.readouterr().err


class _PlainStream:
    """没有 reconfigure 的流：覆盖 verify_* / audit_verify 的 except 回退。"""

    def __init__(self) -> None:
        self.parts: list[str] = []

    def write(self, text: str) -> int:
        self.parts.append(text)
        return len(text)

    def flush(self) -> None:
        pass


def test_cli_mains_tolerate_streams_without_reconfigure(monkeypatch) -> None:
    """tests-quality-9：sys.stdout/stderr 没有 reconfigure 时主入口不崩溃。"""
    for main_call in (
        lambda: sig.main(["--list"]),
        lambda: net.main(["--list"]),
        lambda: av.main(["--list"]),
    ):
        out, err = _PlainStream(), _PlainStream()
        monkeypatch.setattr(sys, "stdout", out)
        monkeypatch.setattr(sys, "stderr", err)
        assert main_call() == 0
        assert "".join(out.parts)
