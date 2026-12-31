"""review7 G10_detection_audit 回归测试：detection-audit-1..8。

覆盖：C5-01 判据（probe 必需 + login/portal_state 可选一致性）、
Sigma timeframe 位置、空 selection 校验、Redactor 含空格账号/非法 repl、
占位符替换后判据校验、DET-S5-01 失败截图轨迹、portal.rules 边界锚定。
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[3]
DETECTION = ROOT / "detection"
AUDIT = ROOT / "audit"
for _p in (str(DETECTION), str(DETECTION / "network")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import sigma_lite  # noqa: E402
import verify_network as net  # noqa: E402
import verify_signatures as sig  # noqa: E402


def _load_audit():
    spec = importlib.util.spec_from_file_location(
        "audit_verify_review7_g10", AUDIT / "audit_verify.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


av = _load_audit()


def _rules() -> dict[str, dict]:
    return {r["id"]: r for r in sigma_lite.load_rules(sig.DEFAULT_RULES)}


def _check(**over) -> dict:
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


def _spec(*checks: dict) -> dict:
    return {"categories": [{"id": "T", "name": "测试类别", "checks": list(checks)}]}


def _write(tmp_path: Path, name: str, data) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return path


# ---------------------------------------------------------------- detection-audit-1


def test_c5_01_accepts_probe_only_online_account_and_checks_optional_stages() -> None:
    """detection-audit-1：健康在线账号只写 probe 也 PASS；login/portal_state 出现时须同账号同日。"""
    spec = av.load_spec(AUDIT / "checks.spec.json")
    ck = next(c for cat in spec["categories"] for c in cat["checks"] if c["id"] == "C5-01")
    groups = ck["pass_on_groups"]
    assert groups["stages"] == ["probe"]
    assert set(groups["optional_stages"]) == {"login", "portal_state"}

    probe = "2026-12-30 18:55:01 [info   ] probe        校园网账号: 网络已放行（online）\n"
    assert av.judge(ck, probe, 0)[0] == "PASS"
    # 生产 events 输出形状：2000 条窗口内 probe 占绝对多数 + 少量 login + server，无 portal_state
    production = "".join(
        f"2026-12-30 13:{m:02d}:{(m * 13) % 60:02d} [info   ] probe        校园网账号: 网络已放行（online）\n"
        for m in range(40)
    ) + (
        "2026-12-30 09:00:00 [info   ] login        校园网账号: 第 1 次登录 -> success (ok)\n"
        "2026-12-30 18:55:30 [info   ] server        server: 服务已启动\n"
    )
    assert av.judge(ck, production, 0)[0] == "PASS"
    # 可选阶段跨天或跨账号：不得 PASS
    cross_day = probe + "2026-12-31 09:00:00 [info   ] login        校园网账号: 第 1 次登录 -> success\n"
    assert av.judge(ck, cross_day, 0)[0] == "INCONCLUSIVE"
    cross_account = probe + "2026-12-30 09:00:00 [info   ] portal_state 账号B: 门户会话存在\n"
    assert av.judge(ck, cross_account, 0)[0] == "INCONCLUSIVE"
    # 没有任何 probe：INCONCLUSIVE
    login_only = "2026-12-30 09:00:00 [info   ] login        校园网账号: 第 1 次登录 -> success\n"
    assert av.judge(ck, login_only, 0)[0] == "INCONCLUSIVE"
    # 可选阶段记录解析不出账号（line_re 不匹配、loose_re 命中可选阶段）：不能当无关行忽略
    unparseable = probe + "2026-12-30 09:00:00 [info   ] login        缺账号名\n"
    assert av.judge(ck, unparseable, 0)[0] == "INCONCLUSIVE"
    assert av._match_pass_groups(ck, unparseable) is False
    # Traceback 仍 FAIL
    assert av.judge(ck, probe + "Traceback (most recent call last):\n", 0)[0] == "FAIL"


def test_match_pass_groups_rejects_unparseable_optional_stage_lines() -> None:
    """detection-audit-1：line_re 不匹配或分组字段为空的 optional_stages 行判不一致。"""
    # line_re 要求 account 至少 1 个非空白字符并跟冒号；没有冒号的行只被 loose_re 命中
    line_re = (
        r"^(?P<date>\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2} \[[^\]]+\]\s+"
        r"(?P<stage>\S+)\s+(?P<account>[^:\s]+):"
    )
    ck = _check(pass_on_groups={
        "line_re": line_re,
        "stages": ["probe"],
        "optional_stages": ["login"],
        "group_by": ["date", "account"],
    })
    probe = "2026-12-30 18:55:01 [info   ] probe        acct: online\n"
    assert av._match_pass_groups(ck, probe) is True
    # line_re 不匹配但 loose_re 命中可选阶段 → 直接 False（可选记录不可解析）
    no_colon = probe + "2026-12-30 09:00:00 [info   ] login        acct 缺冒号\n"
    assert av._match_pass_groups(ck, no_colon) is False

    # line_re 匹配但 account 分组为空 → 分组字段解析为空的可选记录判不一致
    lax_line_re = (
        r"^(?P<date>\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2} \[[^\]]+\]\s+"
        r"(?P<stage>\S+)\s*(?P<account>[^:]*):"
    )
    ck2 = _check(pass_on_groups={
        "line_re": lax_line_re,
        "stages": ["probe"],
        "optional_stages": ["login"],
        "group_by": ["date", "account"],
    })
    probe2 = "2026-12-30 18:55:01 [info   ] probe        acct: online\n"
    assert av._match_pass_groups(ck2, probe2) is True
    empty_account = probe2 + "2026-12-30 09:00:00 [info   ] login        : 缺账号名\n"
    assert av._match_pass_groups(ck2, empty_account) is False
    # 必选阶段的分组字段为空按忽略处理，不影响正常 probe 组通过
    required_empty = "2026-12-30 00:00:00 [info   ] probe        : 缺账号名\n"
    assert av._match_pass_groups(ck2, probe2 + required_empty) is True


def test_redactor_call_swallows_re_error_from_bad_replacement() -> None:
    """detection-audit-5：运行时 sub 抛 re.error 时跳过该规则原样继续，不写半截证据。"""
    import re as re_mod

    class _BoomPattern:
        def sub(self, repl, text):  # noqa: ANN001, ANN202
            raise re_mod.error("bad replacement template")

    red = object.__new__(av.Redactor)
    red.enabled = True
    red.patterns = [(_BoomPattern(), r"\9"), (re_mod.compile("SECRET"), "<masked>")]

    assert red("保留 SECRET 原文") == "保留 <masked> 原文"


def test_pass_on_groups_optional_stages_config_validation(tmp_path, capsys) -> None:
    """detection-audit-1：optional_stages 类型/重叠校验在 load_spec 退出 2。"""
    line_re = r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<stage>\S+) (?P<account>[^:]+):"
    bad = _spec(_check(pass_on_groups={
        "line_re": line_re, "stages": ["probe"], "optional_stages": "login",
    }))
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "bad.json", bad))
    assert exc.value.code == 2
    assert "optional_stages" in capsys.readouterr().err
    overlap = _spec(_check(pass_on_groups={
        "line_re": line_re, "stages": ["probe"], "optional_stages": ["probe"],
    }))
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "overlap.json", overlap))
    assert exc.value.code == 2
    assert "不能与 stages 重叠" in capsys.readouterr().err


# ---------------------------------------------------------------- detection-audit-2


def test_timeframe_is_inside_detection_and_validated() -> None:
    """detection-audit-2：DET-S2-03/DET-S4-01 的 timeframe 在 detection 段，顶层不得再出现。"""
    rules = _rules()
    for rid in ("DET-S2-03", "DET-S4-01"):
        raw = yaml.safe_load((DETECTION / "rules" / f"{rid}.yml").read_text(encoding="utf-8"))
        assert raw["detection"]["timeframe"] == "10m", rid
        assert "timeframe" not in raw, rid
        assert sigma_lite.validate_rule(rules[rid]) == [], rid
    # sigma_lite 把 timeframe 当文档字段：规范写法可正常校验/回放，不再报“必须是映射或列表”
    rule = rules["DET-S2-03"]
    events = [
        {"logsource": {"category": "web", "product": "proxy"},
         "fields": {"src_ip": "10.0.0.5", "method": "GET", "host": "www.msftconnecttest.com"}}
        for _ in range(21)
    ]
    assert sigma_lite.evaluate_rule(rule, events) == set(range(21))
    # 写回顶层必须被顶层未知字段校验拦下
    misplaced = {k: v for k, v in rule.items() if k not in ("_path", "detection")}
    misplaced["detection"] = {k: v for k, v in rule["detection"].items() if k != "timeframe"}
    misplaced["timeframe"] = "10m"
    issues = sigma_lite.validate_rule(misplaced)
    assert any("未知顶层字段" in m and "timeframe" in m for m in issues), issues
    bad_tf = dict(
        rule, detection=dict(rule["detection"], timeframe=""),
    )
    assert any("detection.timeframe" in m for m in sigma_lite.validate_rule(bad_tf))


# ---------------------------------------------------------------- detection-audit-3


def test_empty_selection_maps_are_rejected_and_never_match_all() -> None:
    """detection-audit-3：{} / [] / [{}] / [[]] 校验报错，求值恒不命中。"""
    base = {
        "id": "T-EMPTY", "title": "empty", "description": "d",
        "logsource": {"category": "web", "product": "proxy"},
        "level": "low", "tags": ["attack.t1071.001"], "falsepositives": ["none"],
    }
    events = [{"logsource": {"category": "web", "product": "proxy"},
               "fields": {"method": "GET", "host": "x.example"}}]
    for body in ({}, [], [{}], [[]]):
        rule = dict(base, detection={"selection": body, "condition": "selection"})
        issues = sigma_lite.validate_rule(rule)
        assert issues and any("空" in m for m in issues), (body, issues)
        assert sigma_lite.evaluate_rule(rule, events) == set(), body
    assert sigma_lite._match_selection({}, {"method": "GET"}) is False
    assert sigma_lite._match_selection([{}], {"method": "GET"}) is False


# ---------------------------------------------------------------- detection-audit-4


def test_redactor_masks_spaced_account_names_in_all_contexts() -> None:
    """detection-audit-4：DOMAIN\\Alice Smith、运行身份、/RU 含空格账号完整脱敏。"""
    red = av.Redactor({})
    cases = {
        r"DOMAIN\Alice Smith": r"DOMAIN\<user>",
        "运行身份: CORP\\Alice Smith": "运行身份: CORP\\<user>",
        '/RU "HOST\\Alice Smith"': '/RU "HOST\\<user>"',
        "/RU HOST\\Alice Smith /TR x": "/RU HOST\\<user> /TR x",
    }
    for raw, expected in cases.items():
        out = red(raw)
        assert out == expected, (raw, out)
        assert "Smith" not in out
    # 系统路径/注册表不误伤
    for safe in (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        r"C:\Windows\System32\schtasks.exe",
    ):
        assert red(safe) == safe


# ---------------------------------------------------------------- detection-audit-5


def test_redactor_invalid_extra_repl_is_config_error(tmp_path, capsys) -> None:
    """detection-audit-5：redact.extra 的 repl 非法（\\9）退出 2，无 traceback、不写底稿。"""
    with pytest.raises(SystemExit) as exc:
        av.Redactor({"redact": {"extra": [["abc", r"\9"]]}})
    assert exc.value.code == 2
    assert "redact.extra" in capsys.readouterr().err
    target = _write(tmp_path, "t.json", {
        "name": "bad-repl", "workdir": str(tmp_path),
        "redact": {"extra": [["abc", r"\9"]]},
    })
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(_write(tmp_path, "s.json", _spec(_check()))),
            "--target", str(target), "--out-dir", str(tmp_path), "--run",
        ])
    assert exc.value.code == 2
    assert "redact.extra" in capsys.readouterr().err
    assert not (tmp_path / "evidence.json").exists()
    assert not (tmp_path / "workpaper.md").exists()


# ---------------------------------------------------------------- detection-audit-6


def test_substituted_criteria_empty_var_and_bad_line_re_exit_2(tmp_path, capsys) -> None:
    """detection-audit-6：--var P= 空判据不会无条件 PASS；line_re 替换后非法退出 2。"""
    ck = _check(
        id="A-01",
        command=[sys.executable, "-c", "print('totally unrelated output')"],
        pass_on="{{P}}", fail_on="NOPE_NEVER",
    )
    spec_path = _write(tmp_path, "s.json", _spec(ck))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run", "--var", "P=", "--fresh",
        ])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "配置错误" in err and "A-01" in err and "pass_on" in err
    assert not (tmp_path / "evidence.json").exists()

    groups = {
        "line_re": r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<stage>\S+) (?P<account>[^:]+): {{AR}}$",
        "stages": ["probe"],
        "group_by": ["date", "account"],
    }
    spec2 = _write(tmp_path, "s2.json", _spec(_check(pass_on_groups=groups)))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec2), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run", "--var", "AR=(",
        ])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "line_re" in err and "配置错误" in err
    assert not (tmp_path / "evidence.json").exists()


# ---------------------------------------------------------------- detection-audit-7


def test_det_s5_01_hits_screenshot_wipe_and_rejects_near_misses() -> None:
    """detection-audit-7：database/logs/browser-fail-*.png 删除轨迹命中 DET-S5-01。"""
    rule = _rules()["DET-S5-01"]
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
    assert sigma_lite.evaluate_rule(rule, [ev(py, shot + ".bak")]) == set()
    assert sigma_lite.evaluate_rule(rule, [ev(py, shot.replace("-fail-", "-"))]) == set()
    assert sigma_lite.evaluate_rule(rule, [ev(r"C:\Windows\explorer.exe", shot)]) == set()


# ---------------------------------------------------------------- detection-audit-8


def _pcres_after(line: str, keyword: str) -> list[re.Pattern[str]]:
    out = []
    for match in re.finditer(
        re.escape(keyword) + r';\s*pcre:"/(.*?)/([a-z]*)"', line
    ):
        expr = match.group(1).replace(r"\/", "/")
        flags = re.I if "i" in match.group(2) else 0
        out.append(re.compile(expr, flags))
    return out


def test_portal_rules_anchor_host_and_path_boundaries() -> None:
    """detection-audit-8：Suricata host 精确锚定、路径按 (?|$) 边界锚定，与 Python 签名一致。"""
    lines = [
        ln for ln in (DETECTION / "network" / "portal.rules").read_text(encoding="utf-8").splitlines()
        if ln.startswith("alert ")
    ]
    by_family: dict[str, list[str]] = {}
    for line in lines:
        match = re.search(r'msg:"DET (NET-S\d-\d+)', line)
        assert match, line
        by_family.setdefault(match.group(1), []).append(line)
    signatures = json.loads(net.SIGNATURES.read_text(encoding="utf-8"))["signatures"]
    by_id = {s["id"]: s for s in signatures}

    host_pcres = [p for ln in by_family["NET-S2-01"] for p in _pcres_after(ln, "http.host")]
    assert host_pcres
    hosts = by_id["NET-S2-01"]["match"]["host"]
    for host in hosts:
        assert any(p.search(host) for p in host_pcres), host
        for approx in ("x" + host, "prefix." + host, host + ".evil.example"):
            assert not any(p.search(approx) for p in host_pcres), (host, approx)

    for fam in ("NET-S3-01", "NET-S3-02", "NET-S3-03", "NET-S3-04", "NET-S3-05"):
        fam_lines = by_family[fam]
        uri_pcres = [p for ln in fam_lines for p in _pcres_after(ln, "http.uri")]
        assert uri_pcres, fam
        suffixes = sorted({
            str(v)
            for item in signatures
            if re.sub(r"[A-Z]$", "", item["id"]) == fam
            for v in (item["match"].get("path_suffix") or [])
        })
        for ln in fam_lines:
            for suffix in suffixes:
                assert f'content:"{suffix}"' not in ln, (fam, suffix)
        for suffix in suffixes:
            for path in (
                suffix, suffix + "X", suffix + "/extra",
                "/prefix" + suffix, suffix.upper(),
            ):
                py_match = any(path.endswith(s) for s in suffixes)
                assert net.match_request({"path_suffix": suffixes}, {"path": path}) == py_match
                for uri in (path, path + "?callback=dr1003&login_method=1"):
                    assert any(p.search(uri) for p in uri_pcres) == py_match, (fam, uri)
            for uri in (
                "/other?next=" + suffix + "?x",
                "/other?u=" + suffix,
            ):
                assert not any(p.search(uri) for p in uri_pcres), (fam, suffix, uri)
