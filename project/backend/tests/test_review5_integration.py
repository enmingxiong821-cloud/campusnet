"""review5 整合阶段补完的跨组遗留回归测试。

覆盖主代理在整合阶段亲自补的跨组项：storage 权限/裁剪、srun 越界设备数、
logout 暂停表 OverflowError、plugins stop、monitor 门户复核 stop、
quality/sample skipped 透传、portal 截图脱敏、dot1x 临时 XML 覆写、
server 行号 400、CLI db-backup/db-restore、egress 超时溢出、
doctor 版本号、ports 越界端口、serve 越界端口入口校验。
"""

from __future__ import annotations

import json
import os
import socket
import stat
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import doctor, dot1x, egress, logout, portal, srun
from campusnet import monitor as monitor_mod
from campusnet import plugins as plugins_mod
from campusnet import ports as ports_mod
from campusnet import server as server_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Account, Store

# ---------------------------------------------------------------- helpers


class _Api(str):
    pass


def _start_api(store: Store) -> tuple[ThreadingHTTPServer, threading.Thread, _Api]:
    handler = server_mod.build_handler(
        store, MonitorManager(), auth=None, auth_required=False
    )
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, _Api(f"http://127.0.0.1:{httpd.server_address[1]}")


@pytest.fixture()
def api(store: Store):  # noqa: ANN201
    httpd, thread, base = _start_api(store)
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _call(
    url: str, method: str = "GET", body: dict | None = None
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


# ---------------------------------------------------------------- storage-config-1


def test_prune_keep_clamps_sqlite_integer_range(store: Store) -> None:
    """storage-config-1：直接调 prune_*(keep=10**20) 不再抛 OverflowError。"""
    store.add_event("一")
    store.add_event("二")
    assert store.prune_events(10**20) == 0
    assert store.prune_quality_samples(10**20) == 0
    assert store.prune_speed_tests(10**20) == 0
    assert store.prune_usage_samples(10**20) == 0
    assert len(store.list_events(limit=10)) == 2


# ---------------------------------------------------------------- storage-config-7


def test_logout_read_pauses_skips_overflowing_values(store: Store) -> None:
    """storage-config-7：暂停表里的 10**400 不再让 _read_pauses 抛 OverflowError。"""
    store.set_setting(logout.PAUSE_SETTING_KEY, {"1": 10**400, "2": "2.5", "3": "bad"})
    pauses = logout._read_pauses(store)
    assert pauses == {"2": 2.5}


# ---------------------------------------------------------------- fix-regressions-4


def test_positive_int_overflow_is_unknown_not_sentinel() -> None:
    """fix-regressions-4：越界设备数归 0，不再夹成 2**63-1 的合法假值。"""
    assert srun._positive_int(10**20) == 0
    assert srun._positive_int(2**63) == 0
    assert srun._positive_int(2**63 - 1) == 2**63 - 1


# ---------------------------------------------------------------- login-protocols-4


def test_run_kind_stop_cancels_plugin_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """login-protocols-4：stop 置位后 run_kind 杀掉慢插件并返回「已取消」。"""
    root = tmp_path / "plugins"
    d = root / "slow"
    d.mkdir(parents=True)
    (d / "plugin.json").write_text(
        json.dumps({"name": "slow", "kind": "login", "entry": "main.py", "timeout": 20}),
        encoding="utf-8",
    )
    (d / "main.py").write_text("import time\ntime.sleep(20)\n", encoding="utf-8")
    monkeypatch.setenv(plugins_mod.ENV_DIR, str(root))

    stop = threading.Event()
    out: dict[str, object] = {}

    def run() -> None:
        out["results"] = plugins_mod.run_kind("login", {}, stop=stop)

    started = time.monotonic()
    thread = threading.Thread(target=run)
    thread.start()
    time.sleep(0.3)
    stop.set()
    thread.join(timeout=5)
    elapsed = time.monotonic() - started
    assert not thread.is_alive(), "stop 置位后 run_kind 应立即返回"
    assert elapsed < 5
    results = out.get("results")
    assert isinstance(results, list) and len(results) == 1
    assert results[0].ok is False and "已取消" in results[0].error


# ---------------------------------------------------------------- login-protocols-6


def test_portal_recheck_forwards_stop_event(store: Store, monkeypatch) -> None:  # noqa: ANN001
    """login-protocols-6：monitor._portal_recheck 把后台循环的停止事件传进 session_state。"""
    account = Account(
        name="宿舍",
        portal_url="http://portal.example/login",
        username="u",
        password="p",
        login_mode="http",
    )
    mon = monitor_mod.Monitor(store)
    seen: dict[str, object] = {}

    def fake_session_state(account, store=None, timeout=1.5, stop=None):  # noqa: ANN001
        seen["stop"] = stop
        return False, "无会话"

    monkeypatch.setattr(monitor_mod.portal, "session_state", fake_session_state)
    ok, _detail = mon._portal_recheck(account)  # noqa: SLF001
    assert ok is False
    assert "stop" in seen and seen["stop"] is None  # 手动线程拿 None
    # 模拟后台循环线程：_loop_stop_event 应返回事件本身并传下去
    monkeypatch.setattr(mon, "_is_loop_thread", lambda: True)
    ok2, _detail2 = mon._portal_recheck(account)  # noqa: SLF001
    assert ok2 is False
    assert seen["stop"] is mon._stop  # noqa: SLF001


# ---------------------------------------------------------------- monitor-concurrency-2


def test_quality_sample_response_passes_through_skipped_busy(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """monitor-concurrency-2：锁被占用时 /api/quality/sample 透传 skipped=busy。"""
    monkeypatch.setattr(
        monitor_mod.Monitor, "sample_quality", lambda self: {"ok": True, "skipped": "busy"}
    )
    status, data = _call(f"{api}/api/quality/sample", "POST", {})
    assert status == 200 and data["ok"] is True
    assert data["skipped"] == "busy"
    assert "sample" not in data


# ---------------------------------------------------------------- security-surface-11


def test_browser_failure_shot_scrubs_inputs_before_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """security-surface-11：已填表分支截图前先清空输入框。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path / "logs"))
    seen: list[str] = []

    class Page:
        def evaluate(self, script):  # noqa: ANN001, ANN202
            seen.append(script)

        def screenshot(self, path, full_page=False):  # noqa: ANN001, ANN202
            Path(path).write_bytes(b"\x89PNG")

    shot = portal._browser_failure_shot(Page(), "scrub", scrub=True)
    assert shot and Path(shot).is_file()
    assert seen and "input" in seen[0] and "value" in seen[0]


def test_browser_failure_shot_skips_capture_when_scrub_impossible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """security-surface-11：清不掉输入框就不落盘截图，宁缺毋泄。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path / "logs"))
    called: list[str] = []

    class NoEvalPage:
        def screenshot(self, path, full_page=False):  # noqa: ANN001, ANN202
            called.append(path)
            Path(path).write_bytes(b"\x89PNG")

    assert portal._browser_failure_shot(NoEvalPage(), "nos", scrub=True) == ""
    assert called == []


# ---------------------------------------------------------------- security-surface-12


def test_run_with_temp_xml_wipes_and_removes_file(monkeypatch) -> None:  # noqa: ANN001
    """security-surface-12：EAP 临时 XML 0600 创建、删前覆写、目录清干净。"""
    captured: dict[str, object] = {}

    def fake_netsh(args, timeout=None, stop=None):  # noqa: ANN001, ANN003, ANN202
        path = Path(args[1])
        captured["path"] = path
        captured["content"] = path.read_text(encoding="utf-8")
        if os.name == "posix":
            captured["mode"] = stat.S_IMODE(path.stat().st_mode)
        return True, ""

    monkeypatch.setattr(dot1x, "_run_netsh", fake_netsh)
    ok, _out = dot1x._run_with_temp_xml(
        "<xml>secret</xml>", "eapuserdata.xml", lambda p: ["netsh", p], timeout=1.0
    )
    assert ok is True
    path = captured["path"]
    assert isinstance(path, Path)
    assert captured["content"] == "<xml>secret</xml>"
    assert not path.exists(), "finally 里应已 wipe 并删除临时 XML"
    assert not path.parent.exists(), "临时目录应已删除"
    if os.name == "posix":
        assert captured["mode"] == 0o600


# ---------------------------------------------------------------- storage-config-6


def test_api_rejects_out_of_range_row_ids_with_400(api: _Api) -> None:
    """storage-config-6：越界行号在入口被拦成 400，不再绑参 OverflowError → 500。"""
    huge = "9" * 30
    for method, path, body in (
        ("PUT", f"/api/accounts/{huge}", {}),
        ("DELETE", f"/api/accounts/{huge}", None),
        ("POST", f"/api/accounts/{huge}/login", {}),
        ("POST", f"/api/accounts/{huge}/logout", {}),
        ("POST", f"/api/accounts/{huge}/resume", {}),
        ("DELETE", f"/api/wake-plans/{huge}", None),
    ):
        status, data = _call(f"{api}{path}", method, body)
        assert status == 400, (path, status, data)
    status, _ = _call(f"{api}/api/events?account_id={huge}")
    assert status == 400
    status, _ = _call(f"{api}/api/progress?account_id={huge}")
    assert status == 400
    # 正常但不存在的小 id 仍是 404，不受影响
    status, _ = _call(f"{api}/api/accounts/999/login", "POST", {})
    assert status == 404


# ---------------------------------------------------------------- storage-config-11


def test_cli_db_backup_and_restore_roundtrip(
    store: Store, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """storage-config-11：campusnet db-backup / db-restore 能备份并还原数据库。"""
    from campusnet import cli

    store.add_event("备份前的事件", level="info", stage="test")
    backup = tmp_path / "backup.db"
    assert cli.main(["db-backup", "--out", str(backup)]) == 0
    assert backup.is_file()

    store.add_event("备份后的事件", level="info", stage="test")
    assert cli.main(["db-restore", str(backup)]) == 0

    reopened = Store(store.db_path)
    messages = [e["message"] for e in reopened.list_events(limit=50)]
    assert "备份前的事件" in messages
    assert "备份后的事件" not in messages

    # 备份文件不存在：一行错误 + 退出码 1，不抛 traceback
    assert cli.main(["db-restore", str(tmp_path / "missing.db")]) == 1


# ---------------------------------------------------------------- cli-api-2


def test_stun_exchange_rejects_non_finite_timeout() -> None:
    """cli-api-2：stun_exchange 收到 inf/nan 超时抛 EgressError，不是 OverflowError。"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for bad in (float("inf"), float("nan"), 1e300):
            with pytest.raises(egress.EgressError):
                egress.stun_exchange(sock, "127.0.0.1", 3478, timeout=bad)
    finally:
        sock.close()


# ---------------------------------------------------------------- cli-api-8


def test_compare_versions_tolerates_unicode_digits_and_long_strings() -> None:
    """cli-api-8：上标数字/超长数字串不再让 compare_versions 抛 ValueError。"""
    assert doctor.compare_versions("1.².3", "1.0.0") == "newer"
    assert doctor.compare_versions("1." + "9" * 5000, "1.2.3") == "newer"
    assert doctor.compare_versions("v2.18.0", "2.18.0") == "same"


# ---------------------------------------------------------------- cli-api-10


def test_resolve_ports_rejects_out_of_range_ports() -> None:
    """cli-api-10：越界端口给出「1–65535」错误，不再被当成「已被占用」。"""
    for bad in (70000, -1, 0):
        with pytest.raises(OSError, match="1–65535"):
            ports_mod.resolve_ports({bad: "服务"})


def test_serve_rejects_out_of_range_port_before_lock(monkeypatch) -> None:  # noqa: ANN001
    """cli-api-10：programmatic serve(port=70000) 在获取实例锁之前退 2。"""
    called: list[object] = []
    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", lambda p: called.append(p))
    with pytest.raises(SystemExit) as exc:
        server_mod.serve(port=70000, blocking=False)
    assert exc.value.code == 2
    assert called == []


# ---------------------------------------------------------------- fix-regressions-3


def test_bundle_orphan_prefix_mask_is_scoped_per_account(
    store: Store, tmp_path: Path
) -> None:
    """fix-regressions-3：孤儿事件的「前缀: 」只作用于该 account_id，不污染其它账号。"""
    from campusnet import bundle

    acc_id = store.add_account(
        Account(name="张同学", portal_url="http://10.0.0.1/", username="20231234567")
    )
    store.add_event(
        "张同学: 登录失败 原因为密码错误", level="warning", stage="login", account_id=acc_id
    )
    with store._connection() as conn:
        conn.execute(
            "INSERT INTO events (account_id, level, stage, state, message) VALUES (?,?,?,?,?)",
            (999, "warning", "login", "failed", "登录失败: 账号或密码错误"),
        )
        conn.execute(
            "INSERT INTO events (account_id, level, stage, state, message) VALUES (?,?,?,?,?)",
            (999, "warning", "quality", "low", "网络质量持续偏低: 评分 42"),
        )

    result = bundle.build_bundle(tmp_path / "scope.zip", store=store, events_limit=20)
    with zipfile.ZipFile(result["path"]) as archive:
        events_text = archive.read("events.json").decode("utf-8")

    # 正常账号事件的「登录失败」文案不被孤儿前缀打码污染
    assert "登录失败 原因为密码错误" in events_text
    # 孤儿事件自己的前缀仍打码
    assert "登录失败: 账号或密码错误" not in events_text
    assert "网络质量持续偏低: 评分 42" not in events_text


# ---------------------------------------------------------------- fix-regressions-5


def test_cli_usage_save_busy_reports_retry(
    store: Store, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """fix-regressions-5：usage --save 撞上 busy 不再误报「没有已配置账号」并退 0。"""
    from campusnet import cli
    from campusnet import usage as usage_mod

    monkeypatch.setattr(
        usage_mod, "sample", lambda store, account_id=0, timeout=6.0: {"ok": True, "skipped": "busy", "items": []}
    )

    rc = cli.main(["usage", "--save"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "稍后重试" in out
    assert "没有已配置账号" not in out

    rc_json = cli.main(["usage", "--save", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert rc_json == 1
    assert payload.get("skipped") == "busy"
    assert payload.get("ok") is False and "稍后重试" in payload.get("error", "")
