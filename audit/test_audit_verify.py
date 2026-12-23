"""audit_verify.py 的自测：模块与产品无关，用例全部用临时模板/临时目标。"""

from __future__ import annotations

import importlib.util
import json
import os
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


def test_load_spec_rejects_missing_field(tmp_path):
    ck = _check()
    del ck["impact"]
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(ck)))
    assert "缺字段 impact" in str(exc.value)


def test_load_spec_rejects_duplicate_id(tmp_path):
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(), _check())))
    assert "ID 重复" in str(exc.value)


def test_load_spec_rejects_bad_regex(tmp_path):
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(pass_on="(unclosed"))))
    assert "正则非法" in str(exc.value)


def test_load_spec_rejects_unknown_platform(tmp_path):
    with pytest.raises(SystemExit) as exc:
        av.load_spec(_write(tmp_path, "s.json", _spec(_check(platforms=["solaris"]))))
    assert "未知取值" in str(exc.value)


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
    assert rc == 0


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
    spec = av.substitute(av.load_spec(HERE / "checks.spec.json"), {
        **av.builtin_vars(),
        **av.load_target(HERE / "target.json")["vars"],
    })
    out = av.render(spec, {}, av.load_target(HERE / "target.json")["engagement"])
    assert "C1-01" in out and "campusnet" in out
    left = av.unresolved_names(spec)
    for name in ("TASK_NAME", "RUN_PY", "DB_PATH", "SRUN_PY", "PYTHON"):
        assert name not in left, f"{name} 未解析"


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
