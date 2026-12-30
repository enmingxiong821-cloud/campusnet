"""review5 G5_cli 回归：CLI 入口校验、JSON 一致性、规则加载与 Windows 命令安全。

覆盖本轮确认的 15 条：
- cli-api-1：cred 口令输入兜 EOFError / KeyboardInterrupt，按取消退 2 不甩 traceback
- cli-api-2：egress --timeout 非有限值 / --server 端口越界在入口拦下
- cli-api-3：wifi --wait 非有限值在入口拦下，wifi.py 轮询等待再兜一层有限上界
- cli-api-4：OpenAPI 契约声明 query 参数、405、failover 的 403 管理员语义
- cli-api-5：openapi 命令不再构造 Store，数据库损坏也能出契约且无建库副作用
- cli-api-6：bundle 在数据库损坏时仍能出排查包
- cli-api-7：logs 读日志失败给一行错误，不甩 OSError traceback
- cli-api-8：update 的 compare_versions 异常兜底（doctor.py 侧由 G4 修）
- cli-api-9：quality / failover / usage 的 --json ok 与退出码同源
- cli-api-10：serve / console / access 的 --port 越界按参数错误退 2
- cli-api-11：无 BOM UTF-16 口令文件按 NUL 分布 + 可打印性判定，不再静默误判
- cli-api-12：quality --watch --json 输出 NDJSON；采样失败 --json 给结构化错误体
- cli-api-13：update / failover / egress 的 --json 失败分支也输出 {"ok": false, "error": ...}
- storage-config-3：用户规则 JSON 非 UTF-8 / 深层嵌套不再让 discovery 导入崩溃
- security-surface-1：Windows 一键建号命令不再用 \\" 转义，改为 .ps1 单引号字面量
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from campusnet import cli
from campusnet import profiles as profiles_mod
from campusnet.cli import account as account_cli
from campusnet.cli import net as net_cli
from campusnet.cli import service as service_cli
from campusnet.storage import Account, Store


def _isolated(tmp_path: Path, monkeypatch, name: str = "g5.db") -> Store:  # noqa: ANN001
    monkeypatch.setenv("CAMPUSNET_DB", str(tmp_path / name))
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "unit-test-obf-key")
    return Store()


# ---------- cli-api-1：cred 口令输入兜 EOFError / KeyboardInterrupt ----------


@pytest.mark.parametrize("exc_type", [EOFError, KeyboardInterrupt])
def test_cred_passphrase_prompt_eof_cancels_cleanly(  # noqa: ANN001
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture, exc_type: type[BaseException]
) -> None:
    """审查 cli-api-1：非 TTY 下 getpass 抛 EOFError / Ctrl+C 抛 KeyboardInterrupt，
    按取消退 2 并打印一行说明，不再带 traceback。"""
    _isolated(tmp_path, monkeypatch)

    def raiser(prompt: str = "") -> str:
        raise exc_type()

    monkeypatch.setattr("getpass.getpass", raiser)
    with pytest.raises(SystemExit) as excinfo:
        account_cli._read_passphrase("", "设置导出密码：", confirm=True)
    err = capsys.readouterr().err
    assert excinfo.value.code == 2
    assert "已取消" in err and "Traceback" not in err

    # 走完整 cred export 入口（export 有账号可导，才会走到口令输入）
    store = Store()
    store.add_account(
        Account(name="a", portal_url="http://x/", username="u", password="p")
    )
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["cred", "export", "--out", str(tmp_path / "c.json")])
    captured = capsys.readouterr()
    assert excinfo.value.code == 2
    assert "已取消" in captured.err and "Traceback" not in captured.err
    assert not (tmp_path / "c.json").exists()


# ---------- tests-quality-3：_read_passphrase(confirm=True) 的第二问/不一致/空串与可打印性判定 ----------


def test_read_passphrase_confirm_matching_returns_first(monkeypatch) -> None:  # noqa: ANN001
    """tests-quality-3：两次输入一致时返回第一问的口令，且第二问带「确认」提示。"""
    prompts: list[str] = []
    answers = iter(["s3cret", "s3cret"])

    def fake_getpass(prompt: str = "") -> str:
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("getpass.getpass", fake_getpass)
    assert account_cli._read_passphrase("", "设置导出密码：", confirm=True) == "s3cret"
    assert len(prompts) == 2 and "确认" in prompts[1]


@pytest.mark.parametrize("exc_type", [EOFError, KeyboardInterrupt])
def test_read_passphrase_confirm_second_prompt_eof_cancels_cleanly(
    monkeypatch, capsys: pytest.CaptureFixture, exc_type: type[BaseException]  # noqa: ANN001
) -> None:
    """tests-quality-3：确认问上 EOF / Ctrl+C 按取消退 2，无 traceback。"""
    answers = iter(["first-pass"])

    def fake_getpass(prompt: str = "") -> str:
        try:
            return next(answers)
        except StopIteration:
            raise exc_type() from None

    monkeypatch.setattr("getpass.getpass", fake_getpass)
    with pytest.raises(SystemExit) as excinfo:
        account_cli._read_passphrase("", "设置导出密码：", confirm=True)
    err = capsys.readouterr().err
    assert excinfo.value.code == 2
    assert "未读到确认口令" in err and "已取消" in err and "Traceback" not in err


def test_read_passphrase_confirm_mismatch_cancels_cleanly(
    monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """tests-quality-3：两次输入不一致退 2 并提示「两次输入不一致」。"""
    answers = iter(["first", "second"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    with pytest.raises(SystemExit) as excinfo:
        account_cli._read_passphrase("", "设置导出密码：", confirm=True)
    err = capsys.readouterr().err
    assert excinfo.value.code == 2
    assert "两次输入不一致" in err and "Traceback" not in err


def test_read_passphrase_empty_first_cancels_cleanly(
    monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """tests-quality-3：第一问返回空串退 2，不再去问确认。"""
    calls: list[str] = []
    monkeypatch.setattr(
        "getpass.getpass", lambda prompt="": (calls.append(prompt) or "")
    )
    with pytest.raises(SystemExit) as excinfo:
        account_cli._read_passphrase("", "设置导出密码：", confirm=True)
    err = capsys.readouterr().err
    assert excinfo.value.code == 2
    assert "口令不能为空" in err and "Traceback" not in err
    assert len(calls) == 1


def test_plausible_passphrase_text_boundaries() -> None:
    """tests-quality-3：空串/非白名单 Unicode 判假；中文标点、全角、Latin-1 判真。"""
    plausible = account_cli._plausible_passphrase_text
    assert plausible("") is False
    assert plausible("p@ss W0rd\t\r\n") is True
    assert plausible("口令、测试—！") is True  # CJK + 中文标点(3000-303F/2000-206F) + 全角
    assert plausible("ＡＢＣ１２３") is True  # 全角形式（FF00-FFEF）
    assert plausible("café") is True  # Latin-1 可打印
    assert plausible("가") is False  # 韩文音节（GBK 误按 UTF-16 解的典型落点）
    assert plausible("\ue000") is False  # 私用区
    assert plausible("\ua000") is False  # 彝文


# ---------- cli-api-2：egress 参数校验与 --json 错误体 ----------


@pytest.mark.parametrize("value", ["inf", "nan", "-1", "0", "601", "1e9"])
def test_egress_rejects_bad_timeout_before_network(
    monkeypatch, capsys: pytest.CaptureFixture, value: str  # noqa: ANN001
) -> None:
    """审查 cli-api-2：--timeout 传 inf / 1e9 以前在 socket.settimeout 抛 OverflowError。"""
    from campusnet import egress as egress_mod

    called: list = []
    monkeypatch.setattr(egress_mod, "status", lambda **k: called.append(k) or {"ok": True})
    rc = cli.main(["egress", "--timeout", value])
    err = capsys.readouterr().err
    assert rc == 2 and "--timeout" in err and "Traceback" not in err
    assert called == []


@pytest.mark.parametrize("server", ["127.0.0.1:70000", "127.0.0.1:-1", "127.0.0.1:0"])
def test_egress_rejects_out_of_range_server_port(
    monkeypatch, capsys: pytest.CaptureFixture, server: str  # noqa: ANN001
) -> None:
    """审查 cli-api-2：端口越界会被 getaddrinfo 回绕（70000→4464、-1→65535），必须拦下。"""
    from campusnet import egress as egress_mod

    called: list = []
    monkeypatch.setattr(egress_mod, "status", lambda **k: called.append(k) or {"ok": True})
    rc = cli.main(["egress", "--server", server])
    err = capsys.readouterr().err
    assert rc == 2 and "1–65535" in err and "Traceback" not in err
    assert called == []


def test_egress_json_error_body_on_egress_error(
    monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 cli-api-13：egress --json 失败时 stdout 也要有结构化错误体。"""
    from campusnet import egress as egress_mod

    def boom(**kwargs):  # noqa: ANN003, ANN202
        raise egress_mod.EgressError("STUN 被拦截")

    monkeypatch.setattr(egress_mod, "status", boom)
    rc = cli.main(["egress", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload == {"ok": False, "error": "STUN 被拦截"}
    assert "出口体检失败" in captured.err


# ---------- cli-api-3：wifi --wait 有限值校验与等待上界 ----------


@pytest.mark.parametrize("value", ["inf", "nan", "-1", "0", "601"])
def test_wifi_rejects_bad_wait(
    monkeypatch, capsys: pytest.CaptureFixture, value: str  # noqa: ANN001
) -> None:
    """审查 cli-api-3：--wait inf 会让轮询死循环、nan 会静默不等；入口退 2 不调用连接。"""
    from campusnet import wifi as wifi_mod

    called: list = []
    monkeypatch.setattr(
        wifi_mod,
        "connect_best",
        lambda *a, **k: called.append(("best", a, k)) or wifi_mod.WifiCheck(True, "ok"),
    )
    monkeypatch.setattr(
        wifi_mod,
        "connect_campus_wifi",
        lambda *a, **k: called.append(("connect", a, k)) or wifi_mod.WifiCheck(True, "ok"),
    )
    rc = cli.main(["wifi", "--best", "CAMPUS", "--wait", value])
    err = capsys.readouterr().err
    assert rc == 2 and "--wait" in err and "Traceback" not in err
    assert called == []


def test_wifi_internal_wait_clamp_is_finite(monkeypatch) -> None:  # noqa: ANN001
    """审查 cli-api-3：连接函数内部再兜一层上界——inf 折成 600s、nan 折回默认 30s，
    轮询能正常超时退出而不是永不结束。"""
    from campusnet import wifi as wifi_mod

    assert wifi_mod._safe_connect_wait(float("inf")) == wifi_mod.MAX_CONNECT_WAIT
    assert wifi_mod._safe_connect_wait(float("nan")) == 30.0
    assert wifi_mod._safe_connect_wait(float("-inf")) == 0.0
    assert wifi_mod._safe_connect_wait(5) == 5.0
    assert wifi_mod._safe_connect_wait(10_000) == wifi_mod.MAX_CONNECT_WAIT

    state = {"ticks": 0}

    class FakeTime:
        @staticmethod
        def monotonic() -> float:
            state["ticks"] += 1
            # 第一次给 deadline 起点，之后直接跳到很久以后：循环只走一轮就超时
            return 0.0 if state["ticks"] == 1 else 1_000_000.0

        @staticmethod
        def sleep(_seconds: float) -> None:
            pass

    monkeypatch.setattr(wifi_mod, "time", FakeTime)
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "MyPhone")
    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: ["CAMPUS"])
    monkeypatch.setattr(wifi_mod, "_best_saved_ssid", lambda wanted, profiles: "CAMPUS")
    monkeypatch.setattr(wifi_mod, "connect_to", lambda target: (True, "ok"))

    check_inf = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=float("inf"))
    assert check_inf.ok is False and "600 秒内未连上" in check_inf.detail

    state["ticks"] = 0
    check_nan = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=float("nan"))
    assert check_nan.ok is False and "30 秒内未连上" in check_nan.detail


# ---------- cli-api-4：OpenAPI query 参数 / 405 / failover 403 ----------


def test_openapi_declares_query_parameters(store) -> None:  # noqa: ANN001
    """审查 cli-api-4：server 实际读取的 query 参数必须在契约里声明。"""
    from campusnet import openapi
    from campusnet import server as server_mod
    from campusnet.monitor import MonitorManager

    routes = set(server_mod.build_handler(store, MonitorManager()).routes)
    spec = openapi.build(routes)

    expected = {
        "/api/v1/probe": {"url", "timeout"},
        "/api/v1/detect-portal": {"url"},
        "/api/v1/discover": {"seed", "timeout", "scan"},
        "/api/v1/progress": {"seq", "account_id", "latest", "limit"},
        "/api/v1/events": {"limit", "account_id"},
        "/api/v1/failover": {"target", "probe", "all"},
        "/api/v1/quality": {"limit", "minutes"},
        "/api/v1/speed/history": {"limit"},
        "/api/v1/egress": {"timeout"},
        "/api/v1/usage": {"account", "timeout"},
        "/api/v1/usage/history": {"account", "limit"},
        "/api/v1/usage/summary": {"account"},
        "/api/v1/diagnose": {"mtu", "mtu_target"},
    }
    for path, names in expected.items():
        params = spec["paths"][path]["get"].get("parameters", [])
        query = {p["name"]: p for p in params if p.get("in") == "query"}
        assert set(query) == names, path
        for p in query.values():
            assert p["required"] is False
            assert p["description"]
            assert p["schema"]["type"] in ("string", "integer", "number", "boolean")

    # 没有读 query 的路由不该凭空多出 query 参数
    assert "parameters" not in spec["paths"]["/api/v1/health"]["get"]
    assert "parameters" not in spec["paths"]["/api/v1/accounts"]["get"]


def test_openapi_declares_405_and_failover_admin_403(store) -> None:  # noqa: ANN001
    """审查 cli-api-4：方法不匹配是 405；failover 的 403 也含「需要管理员权限」。"""
    from campusnet import openapi
    from campusnet import server as server_mod
    from campusnet.monitor import MonitorManager

    routes = set(server_mod.build_handler(store, MonitorManager()).routes)
    spec = openapi.build(routes)

    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            assert "405" in operation["responses"], (method, path)

    for path in ("/api/v1/failover/switch", "/api/v1/failover/restore"):
        description = spec["paths"][path]["post"]["responses"]["403"]["description"]
        assert "管理员" in description and "跨来源" in description, path
    # 其它路由的 403 仍是通用跨来源说明
    assert spec["paths"]["/api/v1/accounts"]["post"]["responses"]["403"]["description"] == "跨来源请求被拒绝"


# ---------- cli-api-5：openapi 不碰数据库 ----------


def test_openapi_works_with_corrupt_db_and_creates_none(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 cli-api-5：数据库损坏 / 不存在时 openapi 都能出契约，且不建库。"""
    corrupt = tmp_path / "broken.db"
    corrupt.write_text("not a sqlite database", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_DB", str(corrupt))
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "unit-test-obf-key")

    rc = cli.main(["openapi"])
    captured = capsys.readouterr()
    assert rc == 0 and "Traceback" not in captured.err
    spec = json.loads(captured.out)
    assert spec["openapi"].startswith("3.1")
    assert "/api/v1/accounts" in spec["paths"]
    # 数据库文件原样没被碰过
    assert corrupt.read_text(encoding="utf-8") == "not a sqlite database"

    fresh = tmp_path / "never" / "created.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(fresh))
    rc = cli.main(["openapi", "--out", str(tmp_path / "openapi.json")])
    assert rc == 0
    assert json.loads((tmp_path / "openapi.json").read_text(encoding="utf-8"))["paths"]
    assert not fresh.exists()


# ---------- cli-api-6：bundle 在数据库损坏时仍能出包 ----------


def test_bundle_survives_corrupt_db(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 cli-api-6：数据库损坏时 bundle 不能跟着崩，仍要产出排查 zip。"""
    corrupt = tmp_path / "broken.db"
    corrupt.write_text("not a sqlite database", encoding="utf-8")
    monkeypatch.setenv("CAMPUSNET_DB", str(corrupt))
    monkeypatch.setenv("CAMPUSNET_OBF_KEY", "unit-test-obf-key")

    out = tmp_path / "bundle.zip"
    rc = cli.main(["bundle", "--out", str(out), "--json"])
    captured = capsys.readouterr()
    assert rc == 0 and "Traceback" not in captured.err
    payload = json.loads(captured.out)
    assert Path(payload["path"]).exists()
    assert "数据库不可用" in captured.err


# ---------- cli-api-7：logs 读取失败 ----------


def test_logs_read_failure_reports_without_traceback(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 cli-api-7：日志路径是目录 / 不可读时给一行错误退 1，不甩 OSError。"""
    from campusnet import logging_setup

    log_dir = tmp_path / "campusnet.log"
    log_dir.mkdir()
    monkeypatch.setattr(logging_setup, "log_path", lambda: log_dir)

    rc = cli.main(["logs"])
    captured = capsys.readouterr()
    assert rc == 1 and "读不了日志文件" in captured.err
    assert "Traceback" not in captured.err + captured.out


# ---------- cli-api-8：update 对 compare_versions 异常兜底 ----------


def test_update_handles_compare_versions_failure(
    monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 cli-api-8：doctor.py 侧（G4）修 compare_versions；CLI 调用点也兜一层。"""
    from campusnet import doctor as doctor_mod
    from campusnet import updater as updater_mod

    monkeypatch.setattr(
        updater_mod,
        "fetch_latest",
        lambda **kwargs: {"tag_name": "v9.9.9", "html_url": "https://x", "assets": []},
    )

    def boom(local, latest):  # noqa: ANN001, ANN202
        raise ValueError("invalid literal for int() with base 10: '2²'")

    monkeypatch.setattr(doctor_mod, "compare_versions", boom)

    rc = cli.main(["update"])
    captured = capsys.readouterr()
    assert rc == 0 and "Traceback" not in captured.err
    assert "版本号无法比较" in captured.out

    rc = cli.main(["update", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc == 0 and payload["relation"] == "unknown" and payload["newer"] is False


# ---------- cli-api-10：serve / console / access 的 --port 越界 ----------


@pytest.mark.parametrize(
    "argv",
    [
        ["serve", "--port", "-1", "--no-autostart"],
        ["serve", "--port", "70000"],
        ["serve", "--port", "0"],
        ["console", "--port", "-1"],
        ["console", "--port", "70000"],
        ["access", "--port", "-1"],
        ["access", "--port", "70000"],
    ],
)
def test_cli_port_out_of_range_is_argument_error(argv: list[str], capsys: pytest.CaptureFixture) -> None:
    """审查 cli-api-10：越界 --port 按参数错误退 2，不再报「已被占用」并建议越界端口。"""
    with pytest.raises(SystemExit) as excinfo:
        cli.main(argv)
    captured = capsys.readouterr()
    assert excinfo.value.code == 2
    assert "--port" in captured.err and "1–65535" in captured.err
    assert "已被占用" not in captured.err + captured.out
    assert "Traceback" not in captured.err


def test_cmd_serve_and_console_recheck_port_without_side_effects(
    monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """入口层再校验一次：直接调 cmd_serve / cmd_console 传越界端口也不该启动或拼 URL。"""
    import argparse

    called: list = []
    monkeypatch.setattr(service_cli, "cmd_serve", service_cli.cmd_serve)
    from campusnet import server as server_mod

    monkeypatch.setattr(server_mod, "serve", lambda **k: called.append(k))

    ns = argparse.Namespace(
        port=-1, host="127.0.0.1", no_autostart=True, auto_shift=False,
        tls=False, tls_cert="", tls_key="",
    )
    rc = service_cli.cmd_serve(ns)
    err = capsys.readouterr().err
    assert rc == 2 and "1–65535" in err and called == []

    import webbrowser

    monkeypatch.setattr(webbrowser, "open", lambda url: called.append(url) or True)
    ns2 = argparse.Namespace(port=70000, host="127.0.0.1", tls=False)
    rc = service_cli.cmd_console(ns2)
    captured = capsys.readouterr()
    assert rc == 2 and "1–65535" in captured.err and called == []
    assert "70000" not in captured.out


# ---------- cli-api-11：无 BOM UTF-16 口令文件解码 ----------


def test_passphrase_decode_detects_bomless_utf16_orders() -> None:
    """审查 cli-api-11：无 BOM UTF-16（中英文、LE/BE）都要解对，GBK/UTF-8 不误判。"""
    decode = account_cli._decode_passphrase_bytes

    assert decode("口令".encode("utf-16-le")) == "口令"
    assert decode("口令".encode("utf-16-be")) == "口令"
    assert decode("pw".encode("utf-16-le")) == "pw"
    assert decode("pw".encode("utf-16-be")) == "pw"
    assert decode("口令\n".encode("utf-16-le")) == "口令\n"
    # 既有格式保持不变
    assert decode("口令".encode("gbk")) == "口令"
    assert decode("口令".encode("utf-8")) == "口令"
    assert decode("pw\n".encode("utf-16")) == "pw\n"
    assert decode("pw\n".encode("utf-8-sig")) == "pw\n"


def test_passphrase_decode_rejects_undecidable_utf16_instead_of_gibberish(
    tmp_path: Path, capsys: pytest.CaptureFixture
) -> None:
    """审查 cli-api-11：有 NUL 但两侧都不像文本时给明确编码错误，不静默落 GB18030。"""
    raw = b"\x00\xd8\x00\x00"
    with pytest.raises(UnicodeDecodeError) as excinfo:
        account_cli._decode_passphrase_bytes(raw)
    assert "UTF-8" in str(excinfo.value) or "BOM" in str(excinfo.value)

    # 走口令文件入口：一行错误 + 退出码 2，无 traceback
    path = tmp_path / "pass.txt"
    path.write_bytes(raw)
    with pytest.raises(SystemExit) as excinfo:
        account_cli._read_passphrase(str(path), "口令：")
    err = capsys.readouterr().err
    assert excinfo.value.code == 2 and "编码不支持" in err
    assert "Traceback" not in err


# ---------- cli-api-12：quality --watch --json 的 NDJSON 与失败错误体 ----------


def test_quality_watch_json_is_ndjson(monkeypatch, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    """审查 cli-api-12：--watch --json 每行一条独立 JSON（NDJSON），逐行可解析。"""
    from campusnet import monitor as monitor_mod

    samples = iter(
        [
            {"score": 91, "grade": "A", "online": True},
            {"score": 92, "grade": "A", "online": True},
        ]
    )
    monkeypatch.setattr(
        monitor_mod.Monitor, "sample_quality", lambda self, stop=None: next(samples)
    )
    sleeps = {"n": 0}

    def fake_sleep(seconds):  # noqa: ANN001
        sleeps["n"] += 1
        if sleeps["n"] >= 2:
            raise KeyboardInterrupt

    monkeypatch.setattr("time.sleep", fake_sleep)

    rc = cli.main(["quality", "--watch", "1", "--json"])
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert rc == 0 and len(lines) == 2
    assert [json.loads(line)["score"] for line in lines] == [91, 92]
    with pytest.raises(json.JSONDecodeError):
        json.loads(out)  # 不是单个 JSON 文档，而是逐行 NDJSON


def test_quality_json_failure_outputs_structured_error(
    monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 cli-api-12/13：采样失败且 --json 时 stdout 给 {"ok": false, "error": ...}，退 1。"""
    from campusnet import monitor as monitor_mod

    monkeypatch.setattr(monitor_mod.Monitor, "sample_quality", lambda self, stop=None: None)
    rc = cli.main(["quality", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload["ok"] is False and "采样失败" in payload["error"]
    assert "采样失败" in captured.err


# ---------- cli-api-13：update / failover 的 --json 失败分支 ----------


def test_update_json_error_body_when_fetch_fails(
    monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 cli-api-13：update --json 抓取失败时 stdout 有结构化错误体。"""
    from campusnet import updater as updater_mod

    def boom(**kwargs):  # noqa: ANN003, ANN202
        raise updater_mod.UpdateError("GitHub API 超时")

    monkeypatch.setattr(updater_mod, "fetch_latest", boom)
    rc = cli.main(["update", "--json"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload == {"ok": False, "error": "GitHub API 超时"}
    assert "GitHub API 超时" in captured.err


def test_failover_json_error_bodies(monkeypatch, capsys: pytest.CaptureFixture) -> None:  # noqa: ANN001
    """审查 cli-api-13：failover --auto/--switch 找不到出口、FailoverError 时 --json 输出错误体。"""
    from campusnet import failover

    monkeypatch.setattr(failover, "select", lambda *a, **k: (None, "没有可用出口"))
    rc = cli.main(["failover", "--auto", "--primary", "eth0", "--json", "--no-elevate"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload["ok"] is False and "没有可切换的出口" in payload["error"]
    assert "没有可切换的出口" in captured.err

    monkeypatch.setattr(failover, "adapters", lambda **k: [])
    rc = cli.main(["failover", "--switch", "不存在", "--json", "--no-elevate"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload["ok"] is False and "找不到出口" in payload["error"]

    adapter = failover.Adapter(name="以太网", ip="10.0.0.5", index=1, metric=10)

    def deny(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise failover.FailoverError("需要管理员权限才能修改接口度量", needs_admin=True)

    monkeypatch.setattr(failover, "select", lambda *a, **k: (adapter, "主用"))
    monkeypatch.setattr(failover, "switch_to", deny)
    rc = cli.main(["failover", "--auto", "--primary", "eth0", "--json", "--no-elevate"])
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 1 and payload["ok"] is False and payload["needs_admin"] is True
    assert "需要管理员" in captured.err


# ---------- storage-config-3：用户规则 JSON 编码 / 嵌套深度容错 ----------


def _good_rule(identifier: str, name: str, **extra: object) -> dict:
    return {"id": identifier, "name": name, "match_url": ["x"], **extra}


def test_user_profile_gbk_json_is_skipped_not_crashing(
    tmp_path: Path, monkeypatch  # noqa: ANN001
) -> None:
    """审查 storage-config-3：用户目录里 GBK 保存的规则不应让 load_profiles 抛 UnicodeDecodeError。"""
    custom = tmp_path / "profiles"
    custom.mkdir()
    payload = json.dumps(_good_rule("srun", "本校 SRUN"), ensure_ascii=False)
    (custom / "x.json").write_bytes(payload.encode("gbk"))
    monkeypatch.setenv(profiles_mod.USER_DIR_ENV, str(custom))

    items = profiles_mod.load_profiles()  # 不抛
    assert all(item.source != "x.json" for item in items)
    assert any(item.id == "srun" for item in items)

    # 显式传目录仍按「打包问题」抛 ProfileError（既有语义）
    with pytest.raises(profiles_mod.ProfileError, match="读取失败"):
        profiles_mod.load_profiles(custom)


def test_user_profile_deep_nested_json_is_skipped(
    tmp_path: Path, monkeypatch  # noqa: ANN001
) -> None:
    """审查 storage-config-3：超深嵌套 JSON 的 RecursionError 同样归 ProfileError 并被跳过。"""
    custom = tmp_path / "profiles"
    custom.mkdir()
    deep = "[" * 100_000 + "]" * 100_000
    (custom / "deep.json").write_text(deep, encoding="utf-8")
    monkeypatch.setenv(profiles_mod.USER_DIR_ENV, str(custom))

    items = profiles_mod.load_profiles()
    assert items  # 内置规则照常加载

    with pytest.raises(profiles_mod.ProfileError, match="读取失败"):
        profiles_mod.load_profiles(custom)


def test_cli_help_starts_with_gbk_user_profile(tmp_path: Path) -> None:
    """审查 storage-config-3：discovery 在 import 阶段 load_profiles，坏规则不能让 --help 起不来。"""
    custom = tmp_path / "profiles"
    custom.mkdir()
    payload = json.dumps(_good_rule("srun", "本校 SRUN"), ensure_ascii=False)
    (custom / "gbk.json").write_bytes(payload.encode("gbk"))

    root = Path(__file__).resolve().parents[3]
    env = os.environ.copy()
    env["CAMPUSNET_PROFILES_DIR"] = str(custom)
    env["CAMPUSNET_DB"] = str(tmp_path / "cli.db")
    env["CAMPUSNET_OBF_KEY"] = "unit-test-obf-key"
    env["CAMPUSNET_LOG_DIR"] = str(tmp_path / "logs")
    proc = subprocess.run(
        [sys.executable, str(root / "utils" / "run.py"), "--help"],
        capture_output=True,
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0, (proc.stdout or b"") + (proc.stderr or b"")
    assert "UnicodeDecodeError" not in (proc.stderr or b"").decode("utf-8", "replace")


# ---------- security-surface-1：Windows 一键建号命令不再可注入 ----------

_MALICIOUS_FIELD = 'user" & echo INJECTED & "x'
_MALICIOUS_EXTRA = {"0MKKey": "100%TEMP%X", "user_ip": "a ^ b | c", "q": "it's"}


def _candidate(**overrides: object) -> dict:
    base = {
        "vendor": "Dr.COM",
        "status": 200,
        "url": "http://10.0.0.1/eportal/portal/login",
        "title": "",
        "username_field": "DDDDD",
        "password_field": "upass",
        "login_path": "",
        "extra_fields": {},
        "needs_captcha": False,
        "suggested_login_mode": "http",
        "suggested_password_mode": "base64",
    }
    base.update(overrides)
    return base


def test_windows_quote_rules_are_shell_literal() -> None:
    """审查 security-surface-1：Windows 参数用 PowerShell 单引号字面量，不再 `\\"` 转义。"""
    if os.name != "nt":
        pytest.skip("Windows 专用转义规则")
    assert net_cli._quote_arg(_MALICIOUS_FIELD) == "'user\" & echo INJECTED & \"x'"
    assert "\\\"" not in net_cli._quote_arg(_MALICIOUS_FIELD)
    assert net_cli._quote_arg("100%TEMP%X") == "'100%TEMP%X'"
    assert net_cli._quote_arg("a ^ b | c") == "'a ^ b | c'"
    assert net_cli._quote_arg("it's") == "'it''s'"
    # 含 @ / , 的参数不再当作安全裸词（PowerShell 里逗号会变数组）
    assert net_cli._WIN_SAFE_ARG.fullmatch("a,b") is None
    assert net_cli._WIN_SAFE_ARG.fullmatch("@foo") is None


def test_discover_on_windows_writes_safe_script(
    tmp_path: Path, monkeypatch, capsys: pytest.CaptureFixture  # noqa: ANN001
) -> None:
    """审查 security-surface-1：discover 在 Windows 上把参数写进 JSON + 驱动脚本，
    打印的执行行只含固定路径、不含门户内容。"""
    if os.name != "nt":
        pytest.skip("Windows 专用脚本生成")
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(
        cli.discovery_mod,
        "discover",
        lambda **_k: {
            "probe_status": "redirected",
            "probe_detail": "HTTP 302",
            "redirect_portal": "",
            "gateways": [],
            "candidates": [
                _candidate(
                    username_field=_MALICIOUS_FIELD,
                    extra_fields=_MALICIOUS_EXTRA,
                )
            ],
            "hints": [],
        },
    )
    rc = cli.main(["discover"])
    out = capsys.readouterr().out
    assert rc == 0

    driver = tmp_path / "campusnet-add.py"
    args_file = tmp_path / "campusnet-add-args.json"
    assert driver.exists() and args_file.exists()
    args = json.loads(args_file.read_text(encoding="utf-8"))
    # 恶意字段原样进 JSON（不经过任何 shell 解析）
    assert args[:3] == ["add", "--name", "我的校园网"]
    assert "--username-field" in args
    assert args[args.index("--username-field") + 1] == _MALICIOUS_FIELD
    extra_json = args[args.index("--extra") + 1]
    assert json.loads(extra_json) == _MALICIOUS_EXTRA

    # 用户粘贴的执行行只含我们生成的固定路径，不含恶意字段
    run_lines = [
        line.strip()
        for line in out.splitlines()
        if 'campusnet-add.py"' in line
    ]
    assert run_lines, out
    assert all("INJECTED" not in line and "%TEMP%" not in line for line in run_lines)
    assert str(driver) in run_lines[0]
    # 仅查看的参数清单里才出现恶意值（供核对），不进入可粘贴的执行行
    assert "--extra" in out and "0MKKey" in out
    # 驱动脚本是固定内容：不含任何门户数据
    assert "INJECTED" not in driver.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name != "nt", reason="需要真实 cmd / PowerShell")
def test_windows_generated_script_keeps_payloads_as_arguments(tmp_path: Path) -> None:
    """审查 security-surface-1：把生成的一键脚本粘到真实 cmd 与 PowerShell 里执行，
    含 `" & echo INJECTED &`、`%VAR%`、`^ |`、`$(...)` 的字段只作为参数出现。"""
    work = tmp_path / "work"
    (work / "utils").mkdir(parents=True)
    args_out = tmp_path / "args_out.json"
    # 用假的 utils/run.py 接住 sys.argv，验证驱动脚本把参数原样送到 add 命令
    (work / "utils" / "run.py").write_text(
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "Path(os.environ['ARGS_OUT']).write_text(\n"
        "    json.dumps(sys.argv[1:], ensure_ascii=False), encoding='utf-8')\n",
        encoding="utf-8",
    )
    payloads = [
        _MALICIOUS_FIELD,
        "100%TEMP%X",
        "a ^ b | c",
        "it's",
        "$(echo INJECTED)",
        "`echo INJECTED`",
    ]
    driver, _args_file = net_cli._windows_add_files(
        ["python", "utils/run.py", *payloads], directory=str(tmp_path)
    )
    run_line = net_cli._windows_run_command(driver, interpreter=sys.executable)
    env = os.environ.copy()
    env["ARGS_OUT"] = str(args_out)

    def check_run(proc: subprocess.CompletedProcess) -> None:
        stdout = (proc.stdout or b"").decode("utf-8", errors="replace")
        stderr = (proc.stderr or b"").decode("utf-8", errors="replace")
        assert proc.returncode == 0, stdout + stderr
        assert args_out.exists(), stdout + stderr
        got = json.loads(args_out.read_text(encoding="utf-8"))
        assert got == payloads, (got, payloads)
        assert "INJECTED" not in stdout, stdout

    # 1) 真实 cmd.exe（/c 粘贴执行行）
    args_out.unlink(missing_ok=True)
    # 传整串命令行（list 形式会被 subprocess 用 CommandLineToArgvW 规则重新加引号，
    # 那正是旧实现的坑，测不到真实 cmd 的解析）。
    proc = subprocess.run(
        f'cmd /c "{run_line}"',
        capture_output=True,
        timeout=120,
        cwd=work,
        env=env,
    )
    check_run(proc)

    # 2) 真实 PowerShell（-Command 粘贴同一执行行）
    exe = shutil.which("powershell") or shutil.which("pwsh")
    if exe:
        args_out.unlink(missing_ok=True)
        proc = subprocess.run(
            [exe, "-NoProfile", "-Command", run_line],
            capture_output=True,
            timeout=120,
            cwd=work,
            env=env,
        )
        check_run(proc)
