"""插件扩展层：清单校验、隔离执行、probe/login 钩子。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from campusnet import plugins as plugins_mod
from campusnet import portal as portal_mod
from campusnet import probe as probe_mod


def _make_plugin(root: Path, name: str, kind: str, body: str, **manifest) -> Path:
    directory = root / name
    directory.mkdir(parents=True, exist_ok=True)
    data = {"name": name, "kind": kind, "entry": "main.py", "timeout": 5, **manifest}
    (directory / "plugin.json").write_text(json.dumps(data), encoding="utf-8")
    (directory / "main.py").write_text(body, encoding="utf-8")
    return directory


def _use_dir(monkeypatch: pytest.MonkeyPatch, directory: Path) -> None:
    monkeypatch.setenv(plugins_mod.ENV_DIR, str(directory))


ECHO = (
    "import json, sys\n"
    "req = json.loads(sys.stdin.read() or '{}')\n"
    "print(json.dumps({'ok': True, 'payload': req['payload']}))\n"
)


def test_discover_and_run_plugin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    _make_plugin(root, "echo", "notify", ECHO, description="echo")
    _use_dir(monkeypatch, root)
    found = plugins_mod.discover()
    assert [p.name for p in found] == ["echo"]
    assert found[0].timeout == 5 and found[0].enabled
    result = plugins_mod.run_plugin(found[0], {"text": "hi"})
    assert result.ok and result.data["payload"] == {"text": "hi"}
    assert plugins_mod.run_kind("notify", {"text": "hi"})[0].ok
    assert plugins_mod.run_kind("probe", {"text": "hi"}) == []
    assert plugins_mod.run_named("missing", {}) is None


def test_disabled_plugin_is_listed_but_not_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    _make_plugin(root, "off", "notify", ECHO, enabled=False)
    _use_dir(monkeypatch, root)
    assert plugins_mod.run_kind("notify", {}) == []
    listed = plugins_mod.discover()
    assert listed and listed[0].enabled is False


def test_plugin_ok_false_and_bad_output(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    _make_plugin(root, "nope", "notify", "import json;print(json.dumps({'ok': False, 'error': 'boom'}))\n")
    _make_plugin(root, "badjson", "notify", "print('not json')\n")
    _make_plugin(root, "crash", "notify", "import sys; sys.exit(3)\n")
    _use_dir(monkeypatch, root)
    results = {r.name: r for r in plugins_mod.run_kind("notify", {})}
    assert results["nope"].ok is False and "boom" in results["nope"].error
    assert results["badjson"].ok is False and "JSON" in results["badjson"].error
    assert results["crash"].ok is False and "退出码 3" in results["crash"].error


def test_plugin_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    _make_plugin(root, "slow", "notify", "import time; time.sleep(3)\n", timeout=0.2)
    _use_dir(monkeypatch, root)
    result = plugins_mod.run_kind("notify", {})[0]
    assert result.ok is False and "超时" in result.error


def test_manifest_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    good = _make_plugin(root, "good", "probe", ECHO)
    outside = tmp_path / "outside.py"
    outside.write_text("print('{}')\n", encoding="utf-8")
    bad_entry = root / "escape" / "plugin.json"
    bad_entry.parent.mkdir(parents=True)
    bad_entry.write_text(json.dumps({
        "name": "escape", "kind": "probe", "entry": "../../outside.py"
    }), encoding="utf-8")
    bad_kind = root / "kind" / "plugin.json"
    bad_kind.parent.mkdir(parents=True)
    bad_kind.write_text(json.dumps({"name": "kind", "kind": "shell", "entry": "x.py"}), encoding="utf-8")
    (bad_kind.parent / "x.py").write_text("print('{}')\n", encoding="utf-8")
    _use_dir(monkeypatch, root)
    found, errors = plugins_mod.scan()
    assert [p.name for p in found] == ["good"]
    assert any("entry 必须位于插件目录内" in e for e in errors)
    assert any("kind 必须是" in e for e in errors)
    assert found[0].entry == (good / "main.py").resolve()


def test_scan_missing_directory_is_empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _use_dir(monkeypatch, tmp_path / "nope")
    assert plugins_mod.scan() == ([], [])


def test_probe_hook_overrides_builtin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    body = (
        "import json, sys\n"
        "json.loads(sys.stdin.read())\n"
        "print(json.dumps({'ok': True, 'online': False, 'status': 'plugin_portal', 'detail': 'from plugin'}))\n"
    )
    _make_plugin(root, "probe_x", "probe", body)
    _use_dir(monkeypatch, root)

    def _boom(*_a, **_k):  # 内置探针不该被调用
        raise AssertionError("builtin probe should not run")

    monkeypatch.setattr(probe_mod, "probe", _boom)
    result = probe_mod.probe_configured("http://10.0.0.1/probe")
    assert result.online is False
    assert result.status == "plugin_portal" and result.detail == "from plugin"


def test_login_hook_overrides_builtin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, account) -> None:  # noqa: ANN001
    root = tmp_path / "plugins"
    body = (
        "import json, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "assert req['payload']['username'] == '20240001'\n"
        "print(json.dumps({'ok': True, 'state': 'success', 'message': 'plugin login', 'detail': 'ok'}))\n"
    )
    _make_plugin(root, "login_x", "login", body)
    _use_dir(monkeypatch, root)
    result = portal_mod.login(account)
    assert result.ok and result.message == "plugin login"
    assert result.state == "success"


def test_plugin_output_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    _make_plugin(root, "big", "notify", "print('x' * (70 * 1024))\n")
    _use_dir(monkeypatch, root)
    result = plugins_mod.run_kind("notify", {})[0]
    assert result.ok is False and "输出超过" in result.error


def test_cli_plugin_list_and_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from campusnet import cli

    root = tmp_path / "plugins"
    _make_plugin(root, "echo", "notify", ECHO)
    _use_dir(monkeypatch, root)
    assert cli.main(["plugin", "list", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["plugins"][0]["name"] == "echo"
    assert cli.main(["plugin", "run", "echo", "--payload", '{"a": 1}', "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["ok"] and result["data"]["payload"] == {"a": 1}
    assert cli.main(["plugin", "run", "echo", "--payload", "not-json"]) == 2
    assert cli.main(["plugin", "run", "missing"]) == 2


def test_manifest_parse_error_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    bad_json = root / "badjson" / "plugin.json"
    bad_json.parent.mkdir(parents=True)
    bad_json.write_text("{not json", encoding="utf-8")
    list_json = root / "listjson" / "plugin.json"
    list_json.parent.mkdir(parents=True)
    list_json.write_text("[1, 2]", encoding="utf-8")
    bad_name = root / "badname" / "plugin.json"
    bad_name.parent.mkdir(parents=True)
    bad_name.write_text(json.dumps({"name": "Bad Name", "kind": "probe"}), encoding="utf-8")
    missing_entry = root / "missing" / "plugin.json"
    missing_entry.parent.mkdir(parents=True)
    missing_entry.write_text(json.dumps({"name": "missing", "kind": "probe", "entry": "nope.py"}), encoding="utf-8")
    bad_timeout = _make_plugin(root, "timeout", "probe", ECHO, timeout="abc")
    dup_a = _make_plugin(root, "dup", "probe", ECHO)
    dup_b = root / "dup2"
    dup_b.mkdir()
    (dup_b / "plugin.json").write_text(json.dumps({"name": "dup", "kind": "probe", "entry": "main.py"}), encoding="utf-8")
    (dup_b / "main.py").write_text(ECHO, encoding="utf-8")
    _use_dir(monkeypatch, root)
    found, errors = plugins_mod.scan()
    names = {p.name for p in found}
    assert "dup" not in names, "重名插件不启用"
    assert any("读取失败" in e for e in errors)
    assert any("清单必须是 JSON 对象" in e for e in errors)
    assert any("name 只能是" in e for e in errors)
    assert any("入口不存在" in e for e in errors)
    assert any("插件名重复" in e for e in errors)
    assert any(p.name == "timeout" and p.timeout == 10.0 for p in found)


def test_plugin_empty_output_and_non_object(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    _make_plugin(root, "empty", "notify", "pass\n")
    _make_plugin(root, "array", "notify", "print('[]')\n")
    _use_dir(monkeypatch, root)
    results = {r.name: r for r in plugins_mod.run_kind("notify", {})}
    assert results["empty"].ok is True and results["empty"].data == {}
    assert results["array"].ok is False and "JSON 对象" in results["array"].error


def test_plugin_oserror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "plugins"
    _make_plugin(root, "echo", "notify", ECHO)
    _use_dir(monkeypatch, root)
    monkeypatch.setattr(plugins_mod.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("no python")))
    result = plugins_mod.run_kind("notify", {})[0]
    assert result.ok is False and "启动失败" in result.error


def test_cli_plugin_human_output_and_bad_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from campusnet import cli

    root = tmp_path / "plugins"
    _make_plugin(root, "echo", "notify", ECHO)
    _use_dir(monkeypatch, root)
    assert cli.main(["plugin", "list"]) == 0
    assert "echo" in capsys.readouterr().out
    assert cli.main(["plugin", "run", "echo", "--payload", '["x"]']) == 2
    assert cli.main(["plugin", "run", "echo", "--payload", '{"a": 1}']) == 0
    out = capsys.readouterr().out
    assert "[OK] echo" in out and "data:" in out


def test_cli_plugin_empty_dir_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from campusnet import cli

    _use_dir(monkeypatch, tmp_path / "empty")
    assert cli.main(["plugin", "list"]) == 0
    assert "没有插件" in capsys.readouterr().out

    root = tmp_path / "plugins"
    bad = root / "bad" / "plugin.json"
    bad.parent.mkdir(parents=True)
    bad.write_text("{oops", encoding="utf-8")
    _make_plugin(root, "fail", "notify", "import sys; sys.exit(4)\n")
    _use_dir(monkeypatch, root)
    assert cli.main(["plugin", "list"]) == 0
    assert "[skip]" in capsys.readouterr().out
    assert cli.main(["plugin", "run", "fail"]) == 1
    out = capsys.readouterr().out
    assert "[FAIL] fail" in out and "error:" in out


def test_run_plugin_passes_create_no_window_flags(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 P2-61：pythonw 宿主下插件子进程不能弹控制台窗口。"""
    root = tmp_path / "plugins"
    _make_plugin(root, "echo", "notify", ECHO)
    _use_dir(monkeypatch, root)
    seen: dict = {}

    def fake_popen(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen.update(kwargs)
        raise OSError("stop here")

    monkeypatch.setattr(plugins_mod, "_no_window_flags", lambda: 0x08000000)
    monkeypatch.setattr(plugins_mod.subprocess, "Popen", fake_popen)
    result = plugins_mod.run_kind("notify", {})[0]
    assert seen.get("creationflags") == 0x08000000
    assert result.ok is False


# ------------------------------------------- 审查 P3-2：enabled=false 不能被 run_named 绕过


def test_disabled_plugin_is_not_run_by_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """按名字运行（/api/plugins/run 与 CLI plugin run 的入口）同样不执行禁用插件。"""
    root = tmp_path / "plugins"
    _make_plugin(root, "off", "notify", "import sys; sys.exit(3)\n", enabled=False)
    _use_dir(monkeypatch, root)

    result = plugins_mod.run_named("off", {})

    assert result is not None
    assert result.ok is False
    assert "禁用" in result.error
    assert "退出码" not in result.error  # 子进程根本没启动


def test_cli_plugin_run_disabled_reports_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from campusnet import cli

    root = tmp_path / "plugins"
    _make_plugin(root, "off", "notify", ECHO, enabled=False)
    _use_dir(monkeypatch, root)

    assert cli.main(["plugin", "run", "off"]) == 1

    out = capsys.readouterr().out
    assert "[FAIL] off" in out and "禁用" in out


# ------ review5 storage-config-10 ------


def test_gbk_manifest_does_not_escape_plugin_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """storage-config-10：ANSI/GBK 保存的 plugin.json 不能让 scan()/load_manifest 崩溃。"""
    root = tmp_path / "plugins"
    directory = root / "gbk"
    directory.mkdir(parents=True)
    payload = '{"name": "gbk", "kind": "probe", "entry": "main.py", "description": "中文描述"}'
    (directory / "plugin.json").write_bytes(payload.encode("gbk"))
    (directory / "main.py").write_text(ECHO, encoding="utf-8")
    _use_dir(monkeypatch, root)

    found, errors = plugins_mod.scan()
    assert [p.name for p in found] == ["gbk"]
    assert errors == []
    assert "\ufffd" in found[0].description  # 非 UTF-8 字节按替换字符解码，不抛 UnicodeDecodeError

    # 连 JSON 结构都被 GBK 字节破坏的清单：报成 PluginError 并进 errors，不裸抛
    broken = root / "broken" / "plugin.json"
    broken.parent.mkdir(parents=True)
    broken.write_bytes(b'{"name": "broken", "kind": "probe", "entry": "main.py", \xff}')
    found, errors = plugins_mod.scan()
    assert [p.name for p in found] == ["gbk"]
    assert any("读取失败" in e for e in errors)


def test_huge_timeout_manifest_falls_back_to_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """storage-config-10：timeout 为 10**400 时 float() 抛 OverflowError，退回默认超时。"""
    root = tmp_path / "plugins"
    directory = root / "huge"
    directory.mkdir(parents=True)
    (directory / "plugin.json").write_text(
        '{"name": "huge", "kind": "probe", "entry": "main.py", "timeout": 1'
        + "0" * 400
        + "}",
        encoding="utf-8",
    )
    (directory / "main.py").write_text(ECHO, encoding="utf-8")
    _use_dir(monkeypatch, root)

    found, errors = plugins_mod.scan()
    assert [p.name for p in found] == ["huge"]
    assert errors == [] and found[0].timeout == 10.0
    assert plugins_mod.load_manifest(directory / "plugin.json").timeout == 10.0


def test_scan_contains_unexpected_manifest_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """storage-config-10：scan 对单个清单的意外异常兜底，记进 errors，不中断扫描。"""
    root = tmp_path / "plugins"
    _make_plugin(root, "good", "probe", ECHO)
    _use_dir(monkeypatch, root)
    real = plugins_mod.load_manifest

    def flaky(path):  # noqa: ANN001, ANN202
        if "boom" in str(path):
            raise RuntimeError("unexpected")
        return real(path)

    boom = root / "boom" / "plugin.json"
    boom.parent.mkdir(parents=True)
    boom.write_text(json.dumps({"name": "boom", "kind": "probe", "entry": "main.py"}), encoding="utf-8")
    (boom.parent / "main.py").write_text(ECHO, encoding="utf-8")
    monkeypatch.setattr(plugins_mod, "load_manifest", flaky)

    found, errors = plugins_mod.scan()
    assert [p.name for p in found] == ["good"]
    assert any("RuntimeError" in e and "boom" in e for e in errors)
