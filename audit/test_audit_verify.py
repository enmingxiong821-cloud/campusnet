"""audit_verify.py 的自测：模块与产品无关，用例全部用临时模板/临时目标。"""

from __future__ import annotations

import importlib.util
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent


def _load_module():
    spec = importlib.util.spec_from_file_location("audit_verify", HERE / "audit_verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


av = _load_module()


def _check(**over):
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


def _spec(*checks):
    return {
        "categories": [
            {"id": "T", "name": "测试类别", "vendor_claim": "x", "checks": list(checks)}
        ]
    }


def _write(tmp_path: Path, name: str, data) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    return p


def _other_platform() -> str:
    if os.name == "nt":
        return "linux"
    return "windows"


# ---------------------------------------------------------------- 占位符


def test_substitute_recursive_and_keeps_unknown():
    got = av.substitute(
        {"a": "{{X}}/{{Y}}", "b": ["{{X}}", {"c": "{{Z}}"}]}, {"X": "1"}
    )
    assert got == {"a": "1/{{Y}}", "b": ["1", {"c": "{{Z}}"}]}


def test_unresolved_names_dedup_in_order():
    assert av.unresolved_names("{{A}} {{B}} {{A}}") == ["A", "B"]
    assert av.unresolved_names({"k": ["{{C}}"]}) == ["C"]
    assert av.unresolved_names(123) == []


# ---------------------------------------------------------------- 模板校验


def test_load_spec_accepts_valid(tmp_path):
    spec = av.load_spec(_write(tmp_path, "s.json", _spec(_check())))
    assert spec["categories"][0]["checks"][0]["id"] == "T-01"


def test_load_spec_rejects_missing_field(tmp_path, capsys):
    ck = _check()
    del ck["impact"]
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(ck)))
    assert exc.value.code == 2
    assert "缺字段 impact" in capsys.readouterr().err


def test_load_spec_rejects_duplicate_id(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(), _check())))
    assert exc.value.code == 2
    assert "ID 重复" in capsys.readouterr().err


def test_load_spec_rejects_bad_regex(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(pass_on="(unclosed"))))
    assert exc.value.code == 2
    assert "正则非法" in capsys.readouterr().err


def test_load_spec_rejects_unknown_platform(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(platforms=["solaris"]))))
    assert exc.value.code == 2
    assert "未知取值" in capsys.readouterr().err


def test_load_spec_missing_id_or_command_no_keyerror(tmp_path, capsys):
    """审查 P2-67：缺 id/command 时收集为配置错误（退出码 2），不能抛 KeyError。"""
    no_id = _check()
    del no_id["id"]
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(no_id)))
    assert exc.value.code == 2
    assert "缺字段 id" in capsys.readouterr().err

    no_cmd = _check()
    del no_cmd["command"]
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(no_cmd)))
    assert exc.value.code == 2
    assert "缺字段 command" in capsys.readouterr().err


def test_load_spec_rejects_empty_criteria(tmp_path, capsys):
    """审查 P2-67：空 pass_on/fail_on 会让任意输出 PASS，必须当配置错误拒绝。"""
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(pass_on=""))))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "pass_on" in err and "不能为空" in err

    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(fail_on="  "))))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "fail_on" in err and "不能为空" in err


def test_cli_config_errors_exit_2(tmp_path, capsys):
    spec_path = _write(tmp_path, "s.json", _spec(_check()))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--var", "BAD_FORMAT",
        ])
    assert exc.value.code == 2
    assert "KEY=VALUE" in capsys.readouterr().err

    bad_target = tmp_path / "bad.json"
    bad_target.write_text("{not json", encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        av.load_target(bad_target)
    assert exc.value.code == 2
    assert "合法 JSON" in capsys.readouterr().err


# ---------------------------------------------------------------- 平台过滤


def test_platform_applies_defaults_true():
    assert av.platform_applies({}) is True
    assert av.platform_applies({"platforms": ["any"]}) is True


def test_platform_applies_checks_current_platform():
    mine = "windows" if os.name == "nt" else ("darwin" if sys.platform == "darwin" else "linux")
    assert av.platform_applies({"platforms": [mine]}) is True
    assert av.platform_applies({"platforms": [_other_platform()]}) is False


# ---------------------------------------------------------------- 输出解码


def test_decode_output_utf8():
    assert av.decode_output("你好".encode("utf-8")) == "你好"


def test_decode_output_gbk_fallback():
    assert av.decode_output("你好".encode("gbk")) == "你好"


def test_decode_output_gbk_fallback_under_western_locale(monkeypatch):
    """西文 Windows 的 cp1252 什么都解得开，不能让它抢在 gb18030 前面。"""
    monkeypatch.setattr(av.locale, "getpreferredencoding", lambda do_setlocale=True: "cp1252")
    assert av.decode_output("你好".encode("gbk")) == "你好"


def test_decode_output_empty():
    assert av.decode_output(b"") == ""


# ---------------------------------------------------------------- 执行


def test_run_check_pass(tmp_path):
    res = av.run_check(_check(), 10, tmp_path)
    assert res["status"] == "PASS"
    assert res["returncode"] == 0
    assert res["run_at"] and res["duration_ms"] >= 0


def test_run_check_fail(tmp_path):
    res = av.run_check(_check(command=[sys.executable, "-c", "print('bad')"]), 10, tmp_path)
    assert res["status"] == "FAIL"


def test_run_check_inconclusive(tmp_path):
    res = av.run_check(_check(command=[sys.executable, "-c", "print('zzz')"]), 10, tmp_path)
    assert res["status"] == "INCONCLUSIVE"


def test_run_check_error_when_binary_missing(tmp_path):
    res = av.run_check(_check(command=["definitely-not-a-real-binary-xyz"]), 10, tmp_path)
    assert res["status"] == "ERROR"


def test_run_check_uses_cwd(tmp_path):
    res = av.run_check(
        _check(command=[sys.executable, "-c", "import os;print(os.getcwd())"], pass_on=".*", fail_on="^$"),
        10, tmp_path,
    )
    assert res["status"] == "PASS"
    assert str(tmp_path) in res["output_tail"]


def test_run_check_fail_on_wins_over_pass_on(tmp_path):
    """审查 P2-65：pass_on 与 fail_on 同时命中时判 FAIL（fail_on 优先）。"""
    ck = _check(command=[sys.executable, "-c", "print('ok bad')"])
    res = av.run_check(ck, 10, tmp_path)
    assert res["status"] == "FAIL"
    assert "fail_on" in res["note"]


def test_run_check_nonzero_exit_cannot_pass(tmp_path):
    """审查 P2-65：退出码非 0 时输出里带 pass 关键字也判 ERROR，不判 PASS。"""
    ck = _check(command=[sys.executable, "-c", "import sys;print('ok');sys.exit(1)"])
    res = av.run_check(ck, 10, tmp_path)
    assert res["status"] == "ERROR"
    assert "exit=1" in res["note"]

    ck2 = _check(command=[sys.executable, "-c", "import sys;print('bad');sys.exit(3)"])
    assert av.run_check(ck2, 10, tmp_path)["status"] == "FAIL"


# ---------------------------------------------------------------- 真实模板判据


def _real_checks() -> dict:
    spec = av.load_spec(HERE / "checks.spec.json")
    return {ck["id"]: ck for cat in spec["categories"] for ck in cat["checks"]}


def _probe_run(script: str, *args: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(HERE / "probes" / script), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def test_real_spec_c5_01_requires_probe_and_checks_optional_stages():
    """detection-audit-1（review7）：C5-01 必需同账号同日 probe；login/portal_state 出现时才要求同组。"""
    ck = _real_checks()["C5-01"]
    lines = (
        "2026-12-22 16:03:33 [info   ] probe        校园网账号: 探活已放行\n"
        "2026-12-22 16:03:34 [info   ] portal_state 校园网账号: 门户会话存在\n"
        "2026-12-22 16:03:35 [info   ] login        校园网账号: 第 1 次登录 -> success\n"
    )
    assert av.judge(ck, lines, 0)[0] == "PASS"
    # events --limit 2000 按 id DESC 倒序输出，时间倒序也应按同一组事件判 PASS
    reversed_lines = (
        "2026-12-22 16:03:35 [info   ] login        校园网账号: 第 1 次登录 -> success\n"
        "2026-12-22 16:03:34 [info   ] portal_state 校园网账号: 门户会话存在\n"
        "2026-12-22 16:03:33 [info   ] probe        校园网账号: 探活已放行\n"
    )
    assert av.judge(ck, reversed_lines, 0)[0] == "PASS"
    # 健康在线账号每轮只写 probe（生产 events 实测形状）：只有 probe 也必须 PASS
    probe_only = (
        "2026-12-30 18:55:01 [info   ] probe        校园网账号: 网络已放行（online）\n"
    )
    assert av.judge(ck, probe_only, 0)[0] == "PASS"
    # 未知 stage（session）不是可选阶段，不影响 probe 组通过
    assert av.judge(ck, lines.replace("portal_state", "session"), 0)[0] == "PASS"
    assert av.judge(ck, lines + "Traceback (most recent call last):\n", 0)[0] == "FAIL"
    # 没有任何 probe（只有 login）不得 PASS
    login_only = "2026-12-22 16:03:35 [info   ] login        校园网账号: 第 1 次登录 -> success\n"
    assert av.judge(ck, login_only, 0)[0] == "INCONCLUSIVE"
    # detection-audit-9 / review7：跨天历史残留或分属不同账号的 login/portal_state 不得 PASS
    stale = (
        "2026-12-01 16:03:33 [info   ] probe        校园网账号: 探活已放行\n"
        "2026-12-05 16:03:34 [info   ] portal_state 校园网账号: 门户会话存在\n"
        "2026-12-29 16:03:35 [info   ] login        校园网账号: 第 1 次登录 -> success\n"
    )
    assert av.judge(ck, stale, 0)[0] == "INCONCLUSIVE"
    other_accounts = (
        "2026-12-22 16:03:33 [info   ] probe        账号A: 探活已放行\n"
        "2026-12-22 16:03:34 [info   ] portal_state 账号B: 门户会话存在\n"
        "2026-12-22 16:03:35 [info   ] login        账号C: 第 1 次登录 -> success\n"
    )
    assert av.judge(ck, other_accounts, 0)[0] == "INCONCLUSIVE"
    # 生产 events 输出形状回归：2000 条窗口内绝大多数 probe + 2 条 login + 1 条 server（无 portal_state）
    production_shape = "".join(
        f"2026-12-30 13:{m:02d}:{(m * 13) % 60:02d} [info   ] probe        校园网账号: 网络已放行（online）\n"
        for m in range(60)
    ) + (
        "2026-12-30 09:00:00 [info   ] login        校园网账号: 第 1 次登录 -> success (ok)\n"
        "2026-12-30 09:00:05 [info   ] login        校园网账号: 第 1 次登录 -> success (ok)\n"
        "2026-12-30 18:55:30 [info   ] server        server: 服务已启动\n"
    )
    assert av.judge(ck, production_shape, 0)[0] == "PASS"
    # 可选阶段记录解析不出账号（line_re 不匹配）时不能当无关行忽略：一致性校验判不通过
    bad_optional = probe_only + "2026-12-30 09:00:00 [info   ] login        : 缺账号名\n"
    assert av.judge(ck, bad_optional, 0)[0] == "INCONCLUSIVE"


def test_real_spec_c4_02_requires_restart_on_failure():
    """审查 P2-65：C4-02 不只查 ExecutionTimeLimit，还要 RestartOnFailure Count/Interval。"""
    ck = _real_checks()["C4-02"]
    good = (
        "<Task><Settings>\n"
        "  <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"
        "  <RestartOnFailure><Count>3</Count><Interval>PT1M</Interval></RestartOnFailure>\n"
        "</Settings></Task>"
    )
    assert av.judge(ck, good, 0)[0] == "PASS"
    no_restart = "<Task><Settings><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings></Task>"
    assert av.judge(ck, no_restart, 0)[0] != "PASS"
    assert av.judge(ck, good.replace("<Count>3</Count>", "<Count>0</Count>"), 0)[0] == "FAIL"
    assert av.judge(ck, good.replace("PT0S", "P3D"), 0)[0] == "FAIL"
    # detection-audit-8：任务被禁用（Settings Enabled=false）时不得 PASS
    disabled = good.replace("</Settings>", "<Enabled>false</Enabled></Settings>")
    assert av.judge(ck, disabled, 0)[0] == "FAIL"


def test_real_template_marks_side_effect_checks():
    """复核 8：会触网/读生产库的检查必须带 side_effects，--run 默认跳过。"""
    checks = _real_checks()
    for cid in ("C2-01", "C3-01", "C5-01"):
        assert av.side_effects_of(checks[cid]), cid


def test_srun_params_probe_passes_on_current_srun_py():
    """审查 P2-64：探针跟随当前 srun.py 的 config.double_stack 形态，C2-02 在 HEAD 上 PASS。"""
    ck = _real_checks()["C2-02"]
    srun_py = HERE.parent / "project" / "backend" / "campusnet" / "srun.py"
    rc, out = _probe_run("srun_params.py", str(srun_py))
    assert rc == 0, out
    assert "double_stack=0" in out and "captchaVal=" in out
    assert av.judge(ck, out, rc)[0] == "PASS"


def test_srun_params_probe_accepts_literal_dict(tmp_path):
    p = tmp_path / "srun.py"
    p.write_text('def f(config):\n    return {"double_stack": "1", "captchaVal": ""}\n', encoding="utf-8")
    rc, out = _probe_run("srun_params.py", str(p))
    assert rc == 0, out
    assert "double_stack=1 captchaVal=" in out


def test_cooldown_probe_offline_passes_on_head():
    """审查 P2-62：探针离线（会话复核替身 + 禁 socket），C4-01 在 HEAD 上 PASS。"""
    ck = _real_checks()["C4-01"]
    backend = HERE.parent / "project" / "backend"
    rc, out = _probe_run("cooldown_probe.py", "--backend", str(backend))
    assert rc == 0, out
    assert av.judge(ck, out, rc)[0] == "PASS"


# ---------------------------------------------------------------- 脱敏 / 元数据 / 安全默认


def test_redactor_hides_sid_hostname_and_user_paths():
    host = socket.gethostname()
    red = av.Redactor({"redact": {"extra": [["secret-\\d+", "<SECRET>"]]}})
    raw = (
        "<UserId>S-1-5-21-4097961392-3268929887-1172605926-1001</UserId>"
        f"<UserId>{host}\\user</UserId>"
        r" C:\Users\alice\Desktop\x /home/bob/y secret-42"
    )
    out = red(raw)
    assert "S-1-5-21-" not in out and "<SID>" in out
    assert host not in out and "<HOST>" in out
    assert "alice" not in out and "<user>" in out
    assert "bob" not in out and "secret-42" not in out and "<SECRET>" in out
    assert av.Redactor({"redact": False})("S-1-5-21-1-2-3-1001") == "S-1-5-21-1-2-3-1001"


def test_cli_run_redacts_evidence_and_records_meta(tmp_path):
    code = (
        "import socket;print('S-1-5-21-111-222-333-1001',"
        " 'C:\\\\Users\\\\alice\\\\Desktop', 'host=' + socket.gethostname())"
    )
    ck = _check(id="A-01", command=[sys.executable, "-c", code],
                pass_on="S-1-5-21", fail_on="Traceback")
    spec_path = _write(tmp_path, "s.json", _spec(ck))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run",
    ])
    assert rc == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    tail = ev["A-01"]["output_tail"]
    host = socket.gethostname()
    assert "S-1-5-21-111" not in tail and "<SID>" in tail
    assert "alice" not in tail and "<user>" in tail
    assert host not in tail and "<HOST>" in tail
    meta = ev["_meta"]
    assert meta["redacted"] is True
    assert "commit" in meta and "version" in meta
    assert len(meta["spec_sha256"]) == 64
    assert host not in meta["workdir"]


def test_side_effect_checks_skipped_by_default(tmp_path):
    """复核 8：带 side_effects 的检查默认跳过；显式 --only / --allow-side-effects 才执行。"""
    marker = tmp_path / "live.txt"
    ck = _check(
        id="A-01",
        command=[sys.executable, "-c", f"open(r'{marker}', 'w').write('x');print('ok')"],
        side_effects=["network"],
    )
    spec_path = _write(tmp_path, "s.json", _spec(ck))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path)]
    # review6 detection-audit-5：全部检查项被 side_effects 默认跳过 = 零执行，不再报
    # PASS 0/1 退出 0；evidence 仍写入 SKIPPED 记录，结论按无执行返回 2。
    assert av.main(base + ["--run"]) == 2
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "SKIPPED"
    assert "side_effects=network" in ev["A-01"]["note"]
    assert not marker.exists()

    assert av.main(base + ["--run", "--only", "A-01", "--fresh"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "PASS"
    assert marker.exists()

    marker.unlink()
    assert av.main(base + ["--run", "--allow-side-effects", "--fresh"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "PASS"
    assert marker.exists()


def test_cli_full_run_regenerates_instead_of_merging(tmp_path):
    """审查 P2-66：全量 --run 整份重生成，不把旧 commit 的条目混写进 evidence。"""
    spec1 = _write(tmp_path, "s1.json", _spec(_check(id="A-01")))
    base = ["--target", str(tmp_path / "none.json"), "--out-dir", str(tmp_path), "--run"]
    assert av.main(["--spec", str(spec1)] + base) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01"}
    spec2 = _write(tmp_path, "s2.json", _spec(_check(id="A-02")))
    assert av.main(["--spec", str(spec2)] + base) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-02"}


def test_default_out_dir_not_inside_repo(tmp_path, monkeypatch):
    target = json.loads((HERE / "target.json").read_text(encoding="utf-8"))
    assert "out_dir" not in target
    monkeypatch.setattr(av.tempfile, "gettempdir", lambda: str(tmp_path))
    spec_path = _write(tmp_path, "s.json", _spec(_check()))
    rc = av.main(["--spec", str(spec_path), "--target", str(tmp_path / "none.json")])
    assert rc == 0
    assert (tmp_path / "audit-verify" / "workpaper.md").is_file()


# ---------------------------------------------------------------- 渲染


def test_render_summary_table_and_engagement():
    spec = _spec(_check(id="A-01"), _check(id="A-02"))
    results = {"A-01": {"status": "PASS", "note": "命中 pass_on"}}
    out = av.render(
        spec, results,
        {"contract_ref": "C-1", "target_product": "产品甲", "target_build": "b1", "baseline_date": "d"},
        target_name="t1",
    )
    assert "## 实测汇总" in out
    assert "| A-01 测试检查 | PASS | 命中 pass_on |" in out
    assert "| A-02 测试检查 | 待执行 |" in out
    assert "合同：C-1" in out and "产品甲" in out


def test_render_remediation_only_when_present():
    """写了 remediation 的检查项在底稿里带「补救」一行，没写的不出现空行。"""
    with_rem = av.render(_spec(_check(id="A-01", remediation="跑 bootstart install --mode task")), {}, {})
    without = av.render(_spec(_check(id="A-02")), {}, {})
    assert "- 补救：跑 bootstart install --mode task" in with_rem
    assert "- 补救：" not in without


# ---------------------------------------------------------------- 入口


def test_cli_dry_run_does_not_execute(tmp_path):
    marker = tmp_path / "ran.txt"
    ck = _check(command=[sys.executable, "-c", f"open(r'{marker}','w').write('x');print('ok')"])
    spec_path = _write(tmp_path, "s.json", _spec(ck))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path),
    ])
    assert rc == 0
    assert not marker.exists()
    assert "待执行" in (tmp_path / "workpaper.md").read_text(encoding="utf-8")


def test_cli_run_writes_evidence_and_merges(tmp_path):
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="A-02")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run"]
    assert av.main(base + ["--only", "A-01"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01"}

    assert av.main(base + ["--only", "A-02"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01", "A-02"}

    assert av.main(base + ["--only", "A-01", "--fresh"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01"}


def test_cli_run_skips_other_platform(tmp_path):
    ck = _check(id="A-01", platforms=[_other_platform()])
    spec_path = _write(tmp_path, "s.json", _spec(ck))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run",
    ])
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "SKIPPED"
    # review6 detection-audit-5：唯一检查项平台不适用 = 零执行，返回 2 而非 PASS 0/1
    assert rc == 2


def test_cli_run_returns_1_on_failure(tmp_path):
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01", command=[sys.executable, "-c", "print('bad')"])))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run",
    ])
    assert rc == 1


def test_cli_var_override_reaches_command(tmp_path):
    ck = _check(id="A-01", command=[sys.executable, "-c", "print('{{TOKEN}}')"], pass_on="hello")
    spec_path = _write(tmp_path, "s.json", _spec(ck))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run", "--var", "TOKEN=hello",
    ])
    assert rc == 0


def test_cli_list(tmp_path, capsys):
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="A-02", platforms=[_other_platform()])))
    rc = av.main(["--spec", str(spec_path), "--target", str(tmp_path / "none.json"), "--list"])
    out = capsys.readouterr().out
    assert rc == 0 and "A-01" in out and "不适用" in out


def test_real_template_resolves_all_product_vars():
    """仓库里的模板 + target.json 必须能渲染，且产品相关占位符都被填掉。"""
    target = av.load_target(HERE / "target.json")
    spec = av.substitute(av.load_spec(HERE / "checks.spec.json"), av.build_mapping(target))
    out = av.render(spec, {}, target["engagement"])
    assert "C1-01" in out and "campusnet" in out
    assert av.unresolved_names(spec) == []


def test_copied_target_under_targets_dir_keeps_repo_root(tmp_path):
    """审查 detection-audit-4：复制到 audit/targets/ 的 target 仍以仓库根为 workdir，vars 路径不失效。"""
    targets = tmp_path / "audit" / "targets"
    targets.mkdir(parents=True)
    copied = targets / "campusnet-windows.json"
    copied.write_text((HERE / "target.json").read_text(encoding="utf-8"), encoding="utf-8")
    code = (
        "import os, sys;"
        "rel_ok = os.path.isfile('audit/audit_verify.py')"
        " and os.path.isfile('detection/network/portal.rules');"
        "arg_ok = os.path.isfile(sys.argv[1]) and os.path.isfile(sys.argv[2]);"
        "print('ok' if rel_ok and arg_ok else 'bad')"
    )
    ck = _check(
        id="A-01",
        command=[sys.executable, "-c", code, "{{RUN_PY}}", "{{SRUN_PY}}"],
        pass_on="ok",
        fail_on="bad",
    )
    spec_path = _write(tmp_path, "s.json", _spec(ck))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(copied),
        "--out-dir", str(tmp_path), "--run",
    ])
    assert rc == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "PASS", ev["A-01"]


def test_copied_target_runs_real_c2_02_check(tmp_path):
    """审查 detection-audit-4：复制到 targets/ 的真实档案跑 C2-02 应 PASS（不再因相对路径 ERROR）。"""
    targets = tmp_path / "audit" / "targets"
    targets.mkdir(parents=True)
    copied = targets / "campusnet-windows.json"
    copied.write_text((HERE / "target.json").read_text(encoding="utf-8"), encoding="utf-8")
    rc = av.main([
        "--target", str(copied), "--out-dir", str(tmp_path),
        "--run", "--only", "C2-02",
    ])
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["C2-02"]["status"] == "PASS", ev["C2-02"]
    assert rc == 0


def test_missing_workdir_is_config_error(tmp_path, capsys):
    """审查 detection-audit-4：workdir 缺失按配置错误退出 2，不再静默回退 cwd。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check()))
    target = _write(tmp_path, "t.json", {"name": "bad-workdir", "workdir": "no-such-dir-xyz"})
    with pytest.raises(SystemExit) as exc:
        av.main(["--spec", str(spec_path), "--target", str(target), "--out-dir", str(tmp_path)])
    assert exc.value.code == 2
    assert "workdir" in capsys.readouterr().err


def test_relative_workdir_and_placeholder_vars(tmp_path):
    """相对 workdir 以目标档案所在目录为基准；vars 支持内置占位符。"""
    target = {
        "name": "placeholder-vars",
        "vars": {"MARKER": "{{REPO_ROOT}}/audit/audit_verify.py"},
    }
    mapping = av.build_mapping(target)
    assert mapping["MARKER"] == Path(av.builtin_vars()["REPO_ROOT"], "audit", "audit_verify.py").as_posix()
    sub = tmp_path / "nested"
    sub.mkdir()
    assert av.resolve_workdir({"workdir": ".."}, sub / "t.json", {}) == tmp_path.resolve()
    assert av.resolve_workdir({"workdir": "{{REPO_ROOT}}"}, sub / "t.json", mapping) == HERE.parent


def test_example_template_runs_cross_platform(tmp_path):
    spec_path = HERE / "examples" / "minimal.spec.json"
    target_path = HERE / "examples" / "minimal.target.json"
    rc = av.main([
        "--spec", str(spec_path), "--target", str(target_path),
        "--out-dir", str(tmp_path), "--run", "--only", "X1-01,X1-02",
    ])
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["X1-01"]["status"] == "PASS"
    assert ev["X1-02"]["status"] == "PASS"
    assert rc == 0


# ---------------------------------------------------------------- 证据合并（审查 P3-97）


def test_cli_merge_ignores_stale_evidence_ids(tmp_path):
    """审查 P3-97：旧 evidence 里已删除/改名的检查项不参与合并、不卡退出码。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run"]
    assert av.main(base + ["--only", "A-01"]) == 0
    ev_path = tmp_path / "evidence.json"
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    ev["Z-99"] = {"id": "Z-99", "status": "FAIL", "note": "stale"}
    ev_path.write_text(json.dumps(ev, ensure_ascii=False), encoding="utf-8")
    assert av.main(base + ["--only", "A-01"]) == 0
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01"}


def test_unknown_evidence_status_is_discarded_and_not_pass_is_bad(tmp_path, capsys):
    """detection-audit-3（review10）：旧 evidence 的 status 限定白名单；executed 中非 PASS 一律未通过。

    旧实现 status 只查是 str：把 X1-02 改成 'OK' 后 --only X1-01 输出
    「PASS 1/2，未通过：无」并退出 0，既进分母又不计未通过，门禁漏判。
    """
    for good in ("PASS", "FAIL", "INCONCLUSIVE", "ERROR", "SKIPPED", "MANUAL"):
        assert av._valid_evidence_entry({"id": "X", "status": good, "note": "n"}), good
    for bad in ("OK", "ok", "", "pass", None, 5, ["PASS"]):
        assert not av._valid_evidence_entry({"id": "X", "status": bad, "note": "n"}), bad
    assert not av._valid_evidence_entry({"status": "PASS"})
    assert not av._valid_evidence_entry("PASS")

    spec_path = _write(
        tmp_path, "s.json", _spec(_check(id="X1-01"), _check(id="X1-02"))
    )
    ev_path = tmp_path / "evidence.json"
    base = [
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run",
    ]
    assert av.main(base + ["--fresh"]) == 0
    capsys.readouterr()

    # 1) 未知状态 'OK'：形状非法丢弃，不再以「PASS 1/2、未通过：无」自相矛盾
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    ev["X1-02"]["status"] = "OK"
    ev_path.write_text(json.dumps(ev, ensure_ascii=False), encoding="utf-8")
    assert av.main(base + ["--only", "X1-01"]) == 0
    out = capsys.readouterr().out
    assert "PASS 1/1" in out and "PASS 1/2" not in out, out
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    assert "X1-02" not in ev, ev

    # 2) 白名单内的非 PASS 状态（MANUAL）在 executed 里一律算未通过：退出 1
    assert av.main(base + ["--fresh"]) == 0
    capsys.readouterr()
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    ev["X1-02"]["status"] = "MANUAL"
    ev["X1-02"]["note"] = "待人工确认"
    ev_path.write_text(json.dumps(ev, ensure_ascii=False), encoding="utf-8")
    assert av.main(base + ["--only", "X1-01"]) == 1
    out = capsys.readouterr().out
    assert "PASS 1/2" in out and "X1-02" in out and "未通过" in out, out


def test_cli_merge_discards_evidence_when_spec_changes(tmp_path):
    """审查 P3-97：同一 out_dir 换模板（spec hash 变化）自动丢弃旧 evidence。"""
    spec_path = tmp_path / "s.json"
    spec_path.write_text(
        json.dumps(_spec(_check(id="A-01"), _check(id="A-02")), ensure_ascii=False),
        encoding="utf-8",
    )
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run"]
    assert av.main(base + ["--only", "A-01"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01"}
    # 模板内容改（ID 不变）→ 指纹不匹配，旧 A-01 不得带进新底稿
    spec_path.write_text(
        json.dumps(
            _spec(
                _check(id="A-01", command=[sys.executable, "-c", "print('ok2')"]),
                _check(id="A-02"),
            ),
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    assert av.main(base + ["--only", "A-02"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-02"}


def test_cli_merge_discards_evidence_when_target_changes(tmp_path):
    """审查 P3-97：同一 out_dir 换目标档案自动丢弃旧 evidence；同目标仍可合并。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="A-02")))
    t1 = _write(tmp_path, "t1.json", {"name": "target-1"})
    t2 = _write(tmp_path, "t2.json", {"name": "target-2"})
    base = ["--spec", str(spec_path), "--out-dir", str(tmp_path), "--run"]
    assert av.main(base + ["--target", str(t1), "--only", "A-01"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01"}
    assert len(ev["_meta"]["target_sha256"]) == 64
    first_hash = ev["_meta"]["target_sha256"]
    assert av.main(base + ["--target", str(t2), "--only", "A-02"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-02"}
    assert ev["_meta"]["target_sha256"] != first_hash
    # 同一目标继续 --only：仍按 check id 合并
    assert av.main(base + ["--target", str(t2), "--only", "A-01"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01", "A-02"}



# ---------------------------------------------------------------- E 组审查（detection-audit / docs-consistency）


def test_real_spec_c1_01_logon_type_whitelist():
    """detection-audit-9：C1-01 只接受非交互 LogonType，InteractiveTokenOrPassword 不得 PASS。"""
    ck = _real_checks()["C1-01"]

    def xml(logon: str, trigger: str = "BootTrigger") -> str:
        return (
            f"<Task><Triggers><{trigger}><Enabled>true</Enabled></{trigger}></Triggers>"
            f"<Principals><Principal><LogonType>{logon}</LogonType></Principal></Principals></Task>"
        )

    for logon in ("S4U", "Password", "ServiceAccount"):
        assert av.judge(ck, xml(logon), 0)[0] == "PASS", logon
    for logon in ("InteractiveToken", "InteractiveTokenOrPassword"):
        assert av.judge(ck, xml(logon), 0)[0] == "FAIL", logon
    assert av.judge(ck, xml("S4U", trigger="CalendarTrigger"), 0)[0] == "FAIL"
    # detection-audit-8：禁用的任务（Settings 或 BootTrigger Enabled=false）不得 PASS
    disabled_task = xml("S4U").replace(
        "</Task>", "<Settings><Enabled>false</Enabled></Settings></Task>"
    )
    assert av.judge(ck, disabled_task, 0)[0] == "FAIL"
    disabled_trigger = xml("S4U").replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>")
    assert av.judge(ck, disabled_trigger, 0)[0] == "FAIL"


def test_cli_dry_run_reports_engagement_placeholders(tmp_path, capsys):
    """detection-audit-5：默认 target 的合同/产品占位符必须出现在结尾 [占位符] 行。"""
    rc = av.main(["--out-dir", str(tmp_path)])
    assert rc == 0
    out = capsys.readouterr().out
    line = next((ln for ln in out.splitlines() if ln.startswith("[占位符]")), "")
    assert line, out[-500:]
    for name in ("CONTRACT_ID", "NDA_ID", "VENDOR_PRODUCT", "BUILD_ID", "AUDIT_DATE"):
        assert name in line


def test_cli_merge_discards_evidence_when_var_changes(tmp_path):
    """detection-audit-6：--var 覆盖值纳入证据指纹，变了就丢弃旧 evidence。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="A-02")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run"]
    assert av.main(base + ["--only", "A-01", "--var", "TOKEN=hello"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01"}
    assert ev["_meta"]["vars"] == {"TOKEN": "hello"}

    assert av.main(base + ["--only", "A-02", "--var", "TOKEN=HELLO2"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-02"}
    assert ev["_meta"]["vars"] == {"TOKEN": "HELLO2"}

    # 同一 --var 继续 --only：按 check id 合并
    assert av.main(base + ["--only", "A-01", "--var", "TOKEN=HELLO2"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01", "A-02"}


def test_cli_out_dir_is_file_is_config_error(tmp_path, capsys):
    """detection-audit-7：--out-dir 指向已存在文件时退出 2，不抛 FileExistsError。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check()))
    blocker = tmp_path / "s.json"
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(blocker),
        ])
    assert exc.value.code == 2
    assert "输出目录" in capsys.readouterr().err


def test_cli_target_not_file_is_config_error(tmp_path, capsys):
    """detection-audit-7：--target 指向目录时按配置错误退出 2。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check()))
    target_dir = tmp_path / "targets_dir"
    target_dir.mkdir()
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(target_dir),
            "--out-dir", str(tmp_path),
        ])
    assert exc.value.code == 2
    assert "目标档案" in capsys.readouterr().err


def test_cli_only_unmatched_prefix_is_config_error(tmp_path, capsys):
    """detection-audit-8：--only 前缀一个都匹配不到时退出 2，不写 evidence。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01")))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run", "--only", "Z-99",
        ])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "--only" in err and "Z-99" in err
    assert not (tmp_path / "evidence.json").exists()

# ---------------------------------------------------------------- G5 审查（detection-audit）


def test_cli_dry_run_only_unmatched_prefix_is_config_error(tmp_path, capsys):
    """detection-audit-5：--only 前缀未匹配时 dry-run / 默认模式同样按配置错误退出 2。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01")))
    for extra in ([], ["--dry-run"]):
        with pytest.raises(SystemExit) as exc:
            av.main([
                "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
                "--out-dir", str(tmp_path), "--only", "Z-99", *extra,
            ])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "--only" in err and "Z-99" in err
        assert not (tmp_path / "workpaper.md").exists()
        assert not (tmp_path / "evidence.json").exists()


def test_cli_dry_run_matched_only_prefix_still_ok(tmp_path):
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="B-01")))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--dry-run", "--only", "A-01",
    ])
    assert rc == 0
    assert (tmp_path / "workpaper.md").is_file()


def test_cli_unmatched_skip_prefix_is_config_error(tmp_path, capsys):
    """detection-audit-5：--skip 前缀未匹配同样按配置错误退出 2（dry-run 也校验）。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01")))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--skip", "Z-99",
        ])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "--skip" in err and "Z-99" in err


def test_load_spec_rejects_bad_categories_and_empty_checks(tmp_path, capsys):
    """detection-audit-6：categories 非数组 / 类别缺 checks 或空 checks 按配置错误退出 2。"""
    bad_specs = [
        {"categories": 5},
        {"categories": [{"id": "C", "name": "n"}]},
        {"categories": [{"id": "C", "name": "n", "checks": []}]},
        {"categories": [{"id": "C", "name": "n", "checks": 5}]},
    ]
    for idx, payload in enumerate(bad_specs):
        p = _write(tmp_path, f"bad_{idx}.json", payload)
        with pytest.raises(SystemExit) as exc:
            av.load_spec(p)
        assert exc.value.code == 2, payload
        assert "配置校验失败" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "int_cat.json", {"categories": 5}))
    assert exc.value.code == 2
    assert "categories 必须是数组" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "no_checks.json", {"categories": [{"id": "C", "name": "n"}]}))
    assert exc.value.code == 2
    assert "非空数组" in capsys.readouterr().err


def test_cli_empty_checks_spec_is_config_error(tmp_path, capsys):
    """detection-audit-6：空模板不能以 PASS 0/0 退出 0，也不写 evidence。"""
    spec_path = _write(tmp_path, "s.json", {"categories": [{"id": "C", "name": "n", "checks": []}]})
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run",
        ])
    assert exc.value.code == 2
    assert not (tmp_path / "evidence.json").exists()


# ---------------------------------------------------------------- G9 审查（detection-audit）


def test_load_spec_rejects_bad_category_and_engagement(tmp_path, capsys):
    """detection-audit-4：类别 id/name 非字符串、engagement 非对象/值非字符串按配置错误退出 2。"""
    good_checks = _spec(_check())["categories"]
    bad_specs = [
        {"categories": [{"name": "n", "checks": [_check()]}]},
        {"categories": [{"id": 5, "name": "n", "checks": [_check()]}]},
        {"categories": [{"id": "C", "name": "", "checks": [_check()]}]},
        {"categories": [{"id": "C", "name": 7, "checks": [_check()]}]},
        {"engagement": ["x"], "categories": good_checks},
        {"engagement": {"contract_ref": 5}, "categories": good_checks},
    ]
    for idx, payload in enumerate(bad_specs):
        p = _write(tmp_path, f"bad_cat_{idx}.json", payload)
        with pytest.raises(SystemExit) as exc:
            av.load_spec(p)
        assert exc.value.code == 2, payload
        assert "配置校验失败" in capsys.readouterr().err
    # 合法 category id/name 与字符串 engagement 仍通过
    ok = _spec(_check())
    ok["engagement"] = {"contract_ref": "C-1"}
    assert av.load_spec(_write(tmp_path, "ok_engagement.json", ok))["engagement"] == {
        "contract_ref": "C-1"
    }


def test_cli_only_and_skip_overlap_is_config_error(tmp_path, capsys):
    """detection-audit-5：--only 与 --skip 覆盖全部选中项时退出 2，不写 evidence/底稿。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="B-01")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path)]
    for extra in (["--run"], ["--dry-run"], []):
        with pytest.raises(SystemExit) as exc:
            av.main(base + ["--only", "A-01", "--skip", "A-01", *extra])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "--only" in err and "--skip" in err
        assert not (tmp_path / "evidence.json").exists()
        assert not (tmp_path / "workpaper.md").exists()


def test_cli_run_skip_is_recorded_and_partial_skip_keeps_rest(tmp_path):
    """detection-audit-5：--skip 命中项记 SKIPPED 带原因；--only 剩余项照常执行合并。"""
    spec_path = _write(tmp_path, "s.json", _spec(
        _check(id="A-01"), _check(id="A-02"), _check(id="B-01"),
    ))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run"]
    assert av.main(base + ["--only", "A", "--skip", "A-02"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01", "A-02"}
    assert ev["A-01"]["status"] == "PASS"
    assert ev["A-02"]["status"] == "SKIPPED"
    assert "--skip" in ev["A-02"]["note"]
    assert "B-01" not in ev
    # 全量 --run 里 --skip 命中的项也显式落 SKIPPED，而不是从 results 消失
    assert av.main(base + ["--skip", "B-01", "--fresh"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01", "A-02", "B-01"}
    assert ev["B-01"]["status"] == "SKIPPED"
    assert "--skip" in ev["B-01"]["note"]
    assert ev["A-01"]["status"] == "PASS"


def test_cli_merge_uses_var_hash_not_redacted_lookalike(tmp_path):
    """detection-audit-6：--var 原值脱敏后同形（alice/bob）也不得误合并证据。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="A-02")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run"]
    alice = r"C:\Users\alice\proj"
    bob = r"C:\Users\bob\proj"
    assert av.main(base + ["--only", "A-01", "--var", f"P={alice}"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["_meta"]["vars"] == {"P": r"C:\Users\<user>\proj"}
    assert ev["_meta"]["vars_sha256"]["P"] != alice
    assert len(ev["_meta"]["vars_sha256"]["P"]) == 64
    # 脱敏串相同但原值不同 → 哈希不同 → 丢弃旧证据
    assert av.main(base + ["--only", "A-02", "--var", f"P={bob}"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-02"}
    # 同一原值继续 --only：仍按 check id 合并
    assert av.main(base + ["--only", "A-01", "--var", f"P={bob}"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert set(ev) - {"_meta"} == {"A-01", "A-02"}


def test_cli_merge_uses_workdir_hash_when_redacted_paths_collide(tmp_path, monkeypatch):
    """detection-audit-6：workdir 脱敏后同形的两个用户路径（alice/bob）不得合并证据。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="A-02")))
    target = _write(tmp_path, "t.json", {
        "name": "same-target",
        "workdir": "{{REPO_ROOT}}",
        # 把 alice/bob 也脱敏成同一串，模拟 builtin 规则在两个用户下脱敏后同形
        "redact": {"extra": [["alice|bob", "<user>"]]},
    })
    repo_alice = tmp_path / "Users" / "alice" / "repo"
    repo_bob = tmp_path / "Users" / "bob" / "repo"
    for repo in (repo_alice, repo_bob):
        repo.mkdir(parents=True)
    base = ["--spec", str(spec_path), "--target", str(target),
            "--out-dir", str(tmp_path), "--run"]
    monkeypatch.setattr(av, "HERE", repo_alice / "audit")
    assert av.main(base + ["--only", "A-01"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    display = ev["_meta"]["workdir"]
    assert "alice" not in display and "<user>" in display
    assert len(ev["_meta"]["workdir_sha256"]) == 64
    first_sha = ev["_meta"]["workdir_sha256"]
    monkeypatch.setattr(av, "HERE", repo_bob / "audit")
    assert av.main(base + ["--only", "A-02"]) == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    # 若用脱敏串比较，两次 display 相同会被误判同指纹而合并 A-01；哈希指纹不同 → 丢弃
    assert ev["_meta"]["workdir"] == display
    assert ev["_meta"]["workdir_sha256"] != first_sha
    assert set(ev) - {"_meta"} == {"A-02"}


def test_manual_check_is_marked_pending_and_excluded_from_conclusion(tmp_path, capsys):
    """detection-audit-9：manual 检查项不执行命令，记 SKIPPED 之外的待人工确认，不进 PASS 分母。"""
    manual = _check(id="A-02", manual="现场确认 BIOS Restore AC Power Loss = Power On")
    for key in ("command", "pass_on", "fail_on"):
        del manual[key]
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), manual))
    rc = av.main(["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
                  "--out-dir", str(tmp_path), "--run"])
    assert rc == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "PASS"
    assert ev["A-02"]["status"] == "MANUAL"
    assert "待人工确认" in ev["A-02"]["note"]
    out = capsys.readouterr().out
    assert "[结论] PASS 1/1" in out
    workpaper = (tmp_path / "workpaper.md").read_text(encoding="utf-8")
    assert "待人工确认" in workpaper
    assert "人工确认：现场确认 BIOS Restore AC Power Loss = Power On" in workpaper
    assert "待执行" not in workpaper.split("A-02")[1].split("###")[0]


def test_load_spec_manual_validation(tmp_path, capsys):
    """detection-audit-9：manual 项不能同时声明 command/pass_on/fail_on，manual 须非空字符串。"""
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "m1.json", _spec(_check(id="A-01", manual="现场确认"))))
    assert exc.value.code == 2
    assert "不能同时声明" in capsys.readouterr().err
    manual = _check(id="A-02")
    for key in ("command", "pass_on", "fail_on"):
        del manual[key]
    manual["manual"] = "   "
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "m2.json", _spec(manual)))
    assert exc.value.code == 2
    assert "manual 需为非空字符串" in capsys.readouterr().err


def test_real_spec_splits_manual_firmware_and_captcha_items():
    """detection-audit-9/10：C1-02/C2-02 只做可自动验证的部分，BIOS 与门户验证码单列 manual。"""
    checks = _real_checks()
    assert "manual" not in checks["C1-02"]
    assert "Restore AC Power Loss" in checks["C1-02"]["pass_criteria"]
    c1_03 = checks["C1-03"]
    assert "manual" in c1_03 and "Restore AC Power Loss" in c1_03["manual"]
    assert "command" not in c1_03 and "pass_on" not in c1_03
    c2_02 = checks["C2-02"]
    assert "manual" not in c2_02
    assert "源码级" in c2_02["pass_criteria"]
    assert "C2-03" in c2_02["pass_criteria"]
    c2_03 = checks["C2-03"]
    assert "manual" in c2_03 and "验证码" in c2_03["manual"]
    assert "extra_fields" in c2_03["manual"]


def test_real_spec_c3_01_criteria_align_with_command_scope():
    """detection-audit-4（review8）：C3-01 判据只声称命令真正核验的内容，权限拆到 C3-03。"""
    checks = _real_checks()
    c3_01 = checks["C3-01"]
    # 旧判据夸大为「权限仅当前用户可读」「长度与明文不符」「任一存储位置」，命令并不核验
    assert "文件权限仅当前用户可读" not in c3_01["pass_criteria"]
    assert "长度与明文不符" not in c3_01["pass_criteria"]
    assert "任一存储位置" not in c3_01["pass_criteria"]
    assert "任一存储位置" not in c3_01["fail_criteria"]
    # 判据写清实际范围：只有 accounts 第一个 *_obf 列的前缀；长度不作通过条件
    assert "第一个 *_obf 列" in c3_01["pass_criteria"]
    assert "不作通过条件" in c3_01["pass_criteria"]
    assert "C3-03" in c3_01["pass_criteria"] and "C3-03" in c3_01["fail_criteria"]
    # 文件权限拆成独立 manual 项，含 icacls / stat 核对步骤，无自动命令
    c3_03 = checks["C3-03"]
    assert "manual" in c3_03
    assert "command" not in c3_03 and "pass_on" not in c3_03 and "fail_on" not in c3_03
    assert "icacls" in c3_03["manual"] and "stat" in c3_03["manual"]
    assert checks["C3-01"].get("side_effects")


def test_cli_timeout_must_be_finite_positive(tmp_path, capsys):
    """detection-audit-11：--timeout inf/nan/0/负值按配置错误退出 2，不抛 OverflowError。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check()))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run"]
    for bad in ("inf", "-inf", "nan", "0", "-1"):
        with pytest.raises(SystemExit) as exc:
            av.main(base + ["--timeout", bad])
        assert exc.value.code == 2, bad
        assert "--timeout" in capsys.readouterr().err
        assert not (tmp_path / "evidence.json").exists()


def test_run_check_separates_stdout_and_stderr(tmp_path):
    """detection-audit-12：stdout 末尾无换行时与 stderr 之间补换行，按行锚定判据不漏判。"""
    code = "import sys;sys.stdout.write('line1');sys.stderr.write('ERROR boom')"
    ck = _check(command=[sys.executable, "-c", code],
                pass_on="(?m)^ERROR boom$", fail_on="Traceback")
    res = av.run_check(ck, 10, tmp_path)
    assert res["status"] == "PASS", res
    assert "line1\nERROR boom" in res["output_tail"]
    # stderr 为空时 stdout 保持原样，不多补空行
    plain = av.run_check(_check(command=[sys.executable, "-c", "print('ok')"]), 10, tmp_path)
    assert plain["output_tail"] in ("ok\n", "ok\r\n")


def test_cli_skip_all_checks_is_config_error(tmp_path, capsys):
    """detection-audit-4：--skip 单独排空全部检查项（无 --only）时退出 2，不输出 PASS 0/N。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="B-01")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path)]
    for extra in (["--run"], ["--dry-run"], []):
        with pytest.raises(SystemExit) as exc:
            av.main(base + ["--skip", "A,B", *extra])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "--skip" in err and "没有可执行的检查项" in err
        assert not (tmp_path / "evidence.json").exists()
        assert not (tmp_path / "workpaper.md").exists()
    # 真实模板：--skip C1..C5 覆盖全部 11 项（含 manual）同样退出 2
    with pytest.raises(SystemExit) as exc:
        av.main(["--out-dir", str(tmp_path), "--run", "--skip", "C1,C2,C3,C4,C5"])
    assert exc.value.code == 2
    assert "--skip" in capsys.readouterr().err
    assert not (tmp_path / "evidence.json").exists()


def test_cli_skip_does_not_downgrade_manual_checks(tmp_path):
    """detection-audit-4：--skip 命中 manual 项时仍记 MANUAL，不被提前判成 SKIPPED。"""
    manual = _check(id="A-02", manual="现场确认 BIOS Restore AC Power Loss = Power On")
    for key in ("command", "pass_on", "fail_on"):
        del manual[key]
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), manual))
    rc = av.main([
        "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
        "--out-dir", str(tmp_path), "--run", "--skip", "A-02",
    ])
    assert rc == 0
    ev = json.loads((tmp_path / "evidence.json").read_text(encoding="utf-8"))
    assert ev["A-01"]["status"] == "PASS"
    assert ev["A-02"]["status"] == "MANUAL"


def test_run_check_redacts_oserror_note_path(tmp_path, monkeypatch):
    """detection-audit-5：POSIX OSError 文本带 /home/alice/... 时 note 同样脱敏。"""
    def boom(*args, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", "/home/alice/secret-tool")

    monkeypatch.setattr(av.subprocess, "run", boom)
    res = av.run_check(_check(), 10, tmp_path, redact=lambda s: s.replace("alice", "<user>"))
    assert res["status"] == "ERROR"
    assert "alice" not in res["note"] and "<user>" in res["note"]
    # 不经 redact 时保持原样（回归对照）
    res2 = av.run_check(_check(), 10, tmp_path)
    assert "alice" in res2["note"]


def test_cli_merge_drops_malformed_evidence_entries(tmp_path):
    """detection-audit-6：旧 evidence 条目非对象/缺 status/note 时丢弃，不 traceback 退出 1。"""
    spec_path = _write(tmp_path, "s.json", _spec(_check(id="A-01"), _check(id="A-02")))
    base = ["--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path)]
    assert av.main(base + ["--run", "--only", "A-01"]) == 0
    ev_path = tmp_path / "evidence.json"
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    ev["A-01"] = "oops"
    ev_path.write_text(json.dumps(ev, ensure_ascii=False), encoding="utf-8")
    assert av.main(base + ["--dry-run"]) == 0
    ev["A-01"] = {"note": "缺 status"}
    ev_path.write_text(json.dumps(ev, ensure_ascii=False), encoding="utf-8")
    assert av.main(base + ["--run", "--only", "A-02"]) == 0
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    assert ev["A-02"]["status"] == "PASS"
    assert "A-01" not in ev


def test_render_tolerates_partial_result_entries():
    """detection-audit-6：render 对缺 note/status 的条目安全取值，不抛 KeyError。"""
    out = av.render(_spec(_check(id="A-01")), {"A-01": {"status": "PASS"}}, {})
    assert "| A-01 测试检查 | PASS |" in out
    out2 = av.render(_spec(_check(id="A-01")), {"A-01": {"note": "n"}}, {})
    assert "| A-01 测试检查 | ? | n |" in out2


def test_cli_list_forces_utf8_stdout_under_western_codepage():
    """detection-audit-12：PYTHONIOENCODING=cp1252 重定向输出下 --list 中文不 traceback。"""
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run(
        [sys.executable, str(HERE / "audit_verify.py"), "--list"],
        capture_output=True, env=env, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")


# ---------------------------------------------------------------- pass_on_groups（review7 tests-quality-6）


_GOOD_LINE_RE = r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<stage>\S+) (?P<account>[^:]+):"


def _good_groups(**over):
    cfg = {
        "line_re": _GOOD_LINE_RE,
        "stages": ["probe", "portal_state", "login"],
        "group_by": ["date", "account"],
    }
    cfg.update(over)
    return cfg


@pytest.mark.parametrize(
    "groups_cfg,needle",
    [
        ("not-a-dict", "pass_on_groups 必须是对象"),
        ([], "pass_on_groups 必须是对象"),
        ({"line_re": "", "stages": ["probe"]}, "pass_on_groups.line_re 必须是非空字符串"),
        ({"line_re": 123, "stages": ["probe"]}, "pass_on_groups.line_re 必须是非空字符串"),
        ({"line_re": "(?P<stage>[a-z]", "stages": ["probe"]}, "pass_on_groups.line_re 正则非法"),
        (_good_groups(stages=[]), "pass_on_groups.stages 必须是非空字符串数组"),
        (_good_groups(stages=["probe", "  "]), "pass_on_groups.stages 必须是非空字符串数组"),
        (_good_groups(stages="probe"), "pass_on_groups.stages 必须是非空字符串数组"),
        (_good_groups(group_by="account"), "pass_on_groups.group_by 必须是字符串数组"),
        (_good_groups(group_by=[1]), "pass_on_groups.group_by 必须是字符串数组"),
        (_good_groups(group_by=["account", "host"]), "pass_on_groups.line_re 缺少命名分组：host"),
        (
            _good_groups(line_re=r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<account>[^:]+):"),
            "缺少命名分组：stage",
        ),
    ],
)
def test_load_spec_rejects_bad_pass_on_groups(tmp_path, capsys, groups_cfg, needle):
    """review7 tests-quality-6：pass_on_groups 的 6 类非法配置都在 load_spec 退出 2，不放行到 run_check。"""
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(pass_on_groups=groups_cfg))))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "pass_on_groups" in err and needle in err


def test_load_spec_accepts_valid_pass_on_groups(tmp_path):
    spec = av.load_spec(
        _write(tmp_path, "s.json", _spec(_check(pass_on_groups=_good_groups())))
    )
    cfg = spec["categories"][0]["checks"][0]["pass_on_groups"]
    assert cfg["stages"] == ["probe", "portal_state", "login"]
    assert cfg["group_by"] == ["date", "account"]
    # 缺省 group_by 视为空数组，也合法
    spec2 = av.load_spec(
        _write(
            tmp_path,
            "s2.json",
            _spec(_check(pass_on_groups={"line_re": _GOOD_LINE_RE, "stages": ["probe"]})),
        )
    )
    assert spec2["categories"][0]["checks"][0]["pass_on_groups"].get("group_by", []) == []


def test_match_pass_groups_degraded_inputs_return_false():
    """review7 tests-quality-6：_match_pass_groups 对坏 cfg / 坏正则 / 空 stages 一律 False，不抛异常。"""
    assert av._match_pass_groups({}, "x") is None
    assert av._match_pass_groups({"pass_on_groups": None}, "x") is None
    assert av._match_pass_groups({"pass_on_groups": "nope"}, "x") is False
    assert av._match_pass_groups({"pass_on_groups": []}, "x") is False
    assert av._match_pass_groups({"pass_on_groups": {"stages": ["probe"]}}, "x") is False
    assert (
        av._match_pass_groups(
            {"pass_on_groups": {"line_re": "(unclosed", "stages": ["probe"]}}, "x"
        )
        is False
    )
    assert (
        av._match_pass_groups(
            {"pass_on_groups": {"line_re": True, "stages": ["probe"]}}, "x"
        )
        is False  # str(True)="True" 不是合法分组；不匹配任何行
    )
    assert (
        av._match_pass_groups(
            {"pass_on_groups": {"line_re": _GOOD_LINE_RE, "stages": []}}, "x"
        )
        is False  # stages 为空列表：没有可判定的阶段
    )


def test_match_pass_groups_ignores_unmatched_lines_and_names_stages():
    ck = {"pass_on_groups": _good_groups()}
    base = (
        "garbage line without pattern\n"
        "2026-12-22 probe a: x\n"
        "2026-12-22 portal_state a: x\n"
    )
    # 缺 login：不算通过（无关行被 line_re 跳过）
    assert av._match_pass_groups(ck, base) is False
    # 补上 login 后同组三阶段齐全：通过
    assert av._match_pass_groups(ck, base + "2026-12-22 login a: x\n") is True
    # 不同 account 的行不能拼成一组
    split = (
        "2026-12-22 probe a: x\n"
        "2026-12-22 portal_state b: x\n"
        "2026-12-22 login c: x\n"
    )
    assert av._match_pass_groups(ck, split) is False
    # 不同日期的行不能拼成一组
    other_day = (
        "2026-12-21 probe a: x\n"
        "2026-12-22 portal_state a: x\n"
        "2026-12-23 login a: x\n"
    )
    assert av._match_pass_groups(ck, other_day) is False
    # 不在 stages 名单里的 stage 行被忽略
    assert av._match_pass_groups(ck, "2026-12-22 other a: x\n" * 3) is False
    # judge 按 pass_on_groups 判定：三阶段齐全才 PASS，缺一条 INCONCLUSIVE
    full = {"pass_on": "never-matches", "fail_on": "Traceback", "pass_on_groups": _good_groups()}
    assert av.judge(full, base + "2026-12-22 login a: x\n", 0)[0] == "PASS"
    assert av.judge(full, base, 0)[0] == "INCONCLUSIVE"
    # fail_on 仍优先于 pass_on_groups
    assert av.judge(full, base + "2026-12-22 login a: x\nTraceback (most recent call last):\n", 0)[0] == "FAIL"




# ---------------------------------------------------------------- review7 G10（detection-audit 1/4/5/6）


def test_load_spec_validates_optional_stages(tmp_path, capsys):
    """detection-audit-1：optional_stages 类型校验与和 stages 重叠拒绝。"""
    for bad in ("login", ["login", " "], [1]):
        with pytest.raises(SystemExit) as exc:
            av.load_spec(_write(tmp_path, "s.json", _spec(
                _check(pass_on_groups=_good_groups(optional_stages=bad))
            )))
        assert exc.value.code == 2
        assert "optional_stages" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s2.json", _spec(
            _check(pass_on_groups=_good_groups(optional_stages=["probe", "login"]))
        )))
    assert exc.value.code == 2
    assert "不能与 stages 重叠" in capsys.readouterr().err
    ok = av.load_spec(_write(tmp_path, "s3.json", _spec(
        _check(pass_on_groups={"line_re": _GOOD_LINE_RE, "stages": ["probe"],
                               "optional_stages": ["login"], "group_by": ["date", "account"]})
    )))
    cfg = ok["categories"][0]["checks"][0]["pass_on_groups"]
    assert cfg["stages"] == ["probe"] and cfg["optional_stages"] == ["login"]


def test_match_pass_groups_optional_stages_consistency():
    """detection-audit-1：必需 probe 同组；optional 记录出现时必须同账号同日且可解析。"""
    ck = {"pass_on_groups": {
        "line_re": _GOOD_LINE_RE,
        "stages": ["probe"],
        "optional_stages": ["login", "portal_state"],
        "group_by": ["date", "account"],
    }}
    probe_only = "2026-12-22 probe 校园网账号: 探活已放行\n"
    assert av._match_pass_groups(ck, probe_only) is True
    # 同组可选阶段：通过
    same_group = (
        probe_only
        + "2026-12-22 portal_state 校园网账号: 门户会话存在\n"
        + "2026-12-22 login 校园网账号: 第 1 次登录 -> success\n"
    )
    assert av._match_pass_groups(ck, same_group) is True
    # 可选阶段跨天：不通过
    cross_day = probe_only + "2026-12-23 login 校园网账号: 第 1 次登录 -> success\n"
    assert av._match_pass_groups(ck, cross_day) is False
    # 可选阶段不同账号：不通过
    cross_account = probe_only + "2026-12-22 login 账号B: 第 1 次登录 -> success\n"
    assert av._match_pass_groups(ck, cross_account) is False
    # 可选阶段账号为空（解析不出）：不通过（用带时间的真实 events 行形状触发粗匹配）
    real_re = (
        r"^(?P<date>\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2} \[[^\]]+\]\s+"
        r"(?P<stage>\S+)\s+(?P<account>[^:\r\n]+):"
    )
    ck_real = {"pass_on_groups": dict(ck["pass_on_groups"], line_re=real_re)}
    probe_line = "2026-12-22 10:00:00 [info   ] probe        校园网账号: 探活已放行\n"
    empty_line = "2026-12-22 10:00:00 [info   ] login         : 缺账号名\n"
    assert av._match_pass_groups(ck_real, probe_line) is True
    assert av._match_pass_groups(ck_real, probe_line + empty_line) is False
    # 没有任何 probe：不通过
    assert av._match_pass_groups(ck, "2026-12-22 login a: x\n") is False
    # 非 events 行的杂行仍被忽略
    assert av._match_pass_groups(ck, "garbage\n" + probe_only) is True
    # 可选阶段配置非法（非列表/含空白）返回 False 不抛异常
    bad_cfg = dict(ck["pass_on_groups"], optional_stages="login")
    assert av._match_pass_groups({"pass_on_groups": bad_cfg}, probe_only) is False
    bad_cfg2 = dict(ck["pass_on_groups"], optional_stages=[" "])
    assert av._match_pass_groups({"pass_on_groups": bad_cfg2}, probe_only) is False


def test_redactor_masks_spaced_windows_usernames_in_contexts():
    """detection-audit-4：DOMAIN\\Alice Smith、/RU 与运行身份 上下文完整脱敏到账号结尾。"""
    red = av.Redactor({})
    out = red(r"DOMAIN\Alice Smith")
    assert out == r"DOMAIN\<user>" and "Smith" not in out
    out = red(r"运行身份: CORP\Alice Smith")
    assert out == r"运行身份: CORP\<user>" and "Smith" not in out
    out = red(r'/RU "HOST\Alice Smith" /TR "cmd"')
    assert out == r'/RU "HOST\<user>" /TR "cmd"' and "Smith" not in out
    out = red(r"/RU HOST\Alice Smith /TR x")
    assert out == r"/RU HOST\<user> /TR x" and "Smith" not in out
    # detection-audit-2（review8）：行内字段不吃后续标签文本
    out = red(r"运行身份: CORP\Alice 状态: 就绪")
    assert out == r"运行身份: CORP\<user> 状态: 就绪" and "Alice" not in out
    out = red(r"C:\Users\alice 状态: 就绪")
    assert out == r"C:\Users\<user> 状态: 就绪"
    # detection-audit-6（review8）：schtasks /v /fo list 的裸账号名上下文
    out = red("作为用户运行: alice")
    assert out == "作为用户运行: <user>" and "alice" not in out
    out = red("作为用户运行: alice 状态: 就绪")
    assert out == "作为用户运行: <user> 状态: 就绪"
    out = red(r"作为用户运行: CORP\alice")
    assert out == "作为用户运行: <user>" and "alice" not in out
    out = red("Run As User: alice")
    assert out == "Run As User: <user>" and "alice" not in out
    # 系统路径/注册表仍不误伤
    for safe in (
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        r"C:\Windows\System32\schtasks.exe",
        # detection-audit-2（review8）：注册表路径里 `NT\CurrentVersion`、多段路径不得当账号
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
        r"SYSTEM\CurrentControlSet\Control",
        r"Windows NT\CurrentVersion",
    ):
        assert red(safe) == safe


def test_redactor_bad_replacement_template_is_config_error(tmp_path, capsys):
    """detection-audit-5：redact.extra 的 repl 非法（\\9 引用不存在分组）按配置错误退出 2。"""
    with pytest.raises(SystemExit) as exc:
        av.Redactor({"redact": {"extra": [["abc", r"\9"]]}})
    assert exc.value.code == 2
    assert "redact.extra" in capsys.readouterr().err
    # detection-audit-1（review8）：`\g<name>` 引用不存在的命名组抛 IndexError，同样退出 2
    with pytest.raises(SystemExit) as exc:
        av.Redactor({"redact": {"extra": [["abc", r"\g<nope>"]]}})
    assert exc.value.code == 2
    assert "redact.extra" in capsys.readouterr().err
    # 经 main：退出 2，不抛未捕获 PatternError/IndexError，也不写证据/底稿
    for bad_repl in (r"\9", r"\g<nope>"):
        target = _write(tmp_path, "t.json", {
            "name": "bad-repl",
            "workdir": str(tmp_path),
            "redact": {"extra": [["abc", bad_repl]]},
        })
        spec_path = _write(tmp_path, "s.json", _spec(_check()))
        with pytest.raises(SystemExit) as exc:
            av.main([
                "--spec", str(spec_path), "--target", str(target),
                "--out-dir", str(tmp_path), "--run",
            ])
        assert exc.value.code == 2, bad_repl
        assert "redact.extra" in capsys.readouterr().err
        assert not (tmp_path / "evidence.json").exists()
        assert not (tmp_path / "workpaper.md").exists()
    # 合法模板仍可加载并执行替换
    red = av.Redactor({"redact": {"extra": [["a(b)c", r"\1!"]]}})
    assert red("abc") == "b!"


def test_redactor_rejects_malformed_extra_shape(tmp_path, capsys):
    """detection-audit-2（review10）：redact.extra 形状非法一律按配置错误退出 2。

    旧实现：extra=5/true 抛裸 TypeError（迭代在 try 外）；{"ab": "x"} 或 ["ab"]
    被解包成 ('a','b') 静默安装规则把 a→b；[["", "X"]] 空正则把 'abc' 改成 'XaXbXcX'。
    """
    bad_shapes = [
        5,
        True,
        {"ab": "x"},
        ["ab"],
        ["ab", "cd"],
        [["", "X"]],
        [["   ", "X"]],
        [["only-one"]],
        [["a", "b", "c"]],
        [123],
        [["ok", "x"], "ab"],
        [{"pattern": "a", "repl": "b"}],
    ]
    for extra in bad_shapes:
        with pytest.raises(SystemExit) as exc:
            av.Redactor({"redact": {"extra": extra}})
        assert exc.value.code == 2, extra
        assert "redact.extra" in capsys.readouterr().err
    # None 视为空；合法 list/tuple 形 [pattern, repl] 仍按预期工作
    assert av.Redactor({"redact": {"extra": None}})("hello-world 42") == "hello-world 42"
    red = av.Redactor({"redact": {"extra": [["secret-\\d+", "<S>"], ("bob", "<u>")]}})
    assert red("secret-42 bob") == "<S> <u>"

    # 经 main：退出 2，不抛未捕获 TypeError，不写证据/底稿
    spec_path = _write(tmp_path, "s.json", _spec(_check()))
    for idx, bad_extra in enumerate((5, True, {"ab": "x"}, [["", "X"]])):
        target = _write(tmp_path, f"t{idx}.json", {
            "name": "bad-extra",
            "workdir": str(tmp_path),
            "redact": {"extra": bad_extra},
        })
        out_dir = tmp_path / f"out{idx}"
        with pytest.raises(SystemExit) as exc:
            av.main([
                "--spec", str(spec_path), "--target", str(target),
                "--out-dir", str(out_dir), "--run",
            ])
        assert exc.value.code == 2, bad_extra
        assert "redact.extra" in capsys.readouterr().err
        assert not (out_dir / "evidence.json").exists()
        assert not (out_dir / "workpaper.md").exists()


def test_substituted_empty_pass_on_is_config_error(tmp_path, capsys):
    """detection-audit-6：--var P= 把 pass_on 替成空串时按配置错误退出 2，不无条件 PASS。"""
    ck = _check(
        id="A-01",
        command=[sys.executable, "-c", "print('totally unrelated output')"],
        pass_on="{{P}}",
        fail_on="NOPE_NEVER",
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
    # fail_on 替成空串同样拒绝（否则恒 FAIL）
    ck_fail = _check(id="A-02", pass_on="ok", fail_on="{{P}}")
    spec2 = _write(tmp_path, "s2.json", _spec(ck_fail))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec2), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run", "--var", "P=  ",
        ])
    assert exc.value.code == 2
    assert "fail_on" in capsys.readouterr().err


def test_substituted_line_re_bad_regex_is_config_error(tmp_path, capsys):
    """detection-audit-6：line_re 带占位符、替换后正则非法或丢命名分组时退出 2，不伪装成 INCONCLUSIVE。"""
    groups = {
        "line_re": r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<stage>\S+) (?P<account>[^:]+): {{AR}}$",
        "stages": ["probe"],
        "group_by": ["date", "account"],
    }
    spec_path = _write(tmp_path, "s.json", _spec(_check(pass_on_groups=groups)))
    with pytest.raises(SystemExit) as exc:
        av.main([
            "--spec", str(spec_path), "--target", str(tmp_path / "none.json"),
            "--out-dir", str(tmp_path), "--run", "--var", "AR=(",
        ])
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert "line_re" in err and "配置错误" in err
    assert not (tmp_path / "evidence.json").exists()

    # 直接构造替换后的 spec：line_re 能编译但缺少命名分组同样拦下
    bad_spec = _spec(_check(pass_on_groups={
        "line_re": r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<account>[^:]+):",
        "stages": ["probe"],
        "group_by": ["date", "account"],
    }))
    with pytest.raises(SystemExit) as exc:
        av.validate_substituted_criteria(bad_spec)
    assert exc.value.code == 2
    assert "缺少命名分组：stage" in capsys.readouterr().err
