"""review7 整合阶段（主代理）补齐的跨组修复回归测试。

对应 5 条 partial 的跨组遗留：
- monitor-concurrency-2：server.speed_fix 不再无条件写 tune_dns_interface
  （只由 speedup.apply_fixes 在 tune 锁内、DNS 全部成功后写入）
- fix-regressions-6：serve() 把进程级 stop 事件登记为 failover/speedup 的默认
  stop，停机（shutdown/release/异常）时置位并清除登记
- security-surface-4：dot1x_login 成功但临时 EAP XML 未清理时，告警进 detail
  并 emit warn
- cli-api-1：PUT /api/settings 对 notify_url 做 http(s) 校验（空串可清除）
- frontend-web-3：Monitor.status() 下发 last_results_at
"""

from __future__ import annotations

import json
import socket
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from types import SimpleNamespace

import pytest
from campusnet import failover as failover_mod
from campusnet import server as server_mod
from campusnet import speedup as speedup_mod
from campusnet.monitor import Monitor, MonitorManager
from campusnet.storage import Account, Store

# ---------------------------------------------------------------- helpers


class _Api(str):
    pass


def _start_api(store: Store) -> tuple[ThreadingHTTPServer, threading.Thread, _Api, MonitorManager]:
    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager)
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, _Api(f"http://127.0.0.1:{httpd.server_address[1]}"), manager


@pytest.fixture()
def api_env(store: Store):  # noqa: ANN201
    httpd, thread, base, manager = _start_api(store)
    try:
        yield SimpleNamespace(base=base, manager=manager)
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=10)


def call(url: str, method: str = "GET", body: object = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# ---------------------------------------------------------------- monitor-concurrency-2


def test_server_speed_fix_does_not_write_dns_interface_directly(
    api_env, store: Store, monkeypatch: pytest.MonkeyPatch  # noqa: ANN001
) -> None:
    """server.speed_fix 不再无条件写 tune_dns_interface（只由 apply_fixes 锁内写）。"""
    monkeypatch.setattr(speedup_mod, "dns_target_interface", lambda: "以太网")
    monkeypatch.setattr(
        speedup_mod,
        "apply_fixes",
        lambda **kwargs: [
            speedup_mod.FixResult(key="dns", name="DNS", command="", ok=True, detail="ok")
        ],
    )
    status, data = call(
        f"{api_env.base}/api/speed/fix", "POST", {"confirm": True, "dns": True}
    )
    assert status == 200 and data["ok"] is True
    assert store.get_setting("tune_dns_interface", None) is None, (
        "server 不应在锁外补写 tune_dns_interface"
    )


# ---------------------------------------------------------------- fix-regressions-6


def test_serve_registers_default_stop_and_sets_it_on_release(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """serve() 启动时登记进程级 stop 事件，停机时置位并在释放后清除登记。"""
    monkeypatch.setenv("CAMPUSNET_INSTANCE_LOCK_FILE", str(tmp_path / "service.lock"))
    s_calls: list = []
    f_calls: list = []
    orig_s = speedup_mod.set_default_stop
    orig_f = failover_mod.set_default_stop
    monkeypatch.setattr(
        speedup_mod, "set_default_stop", lambda ev: (s_calls.append(ev), orig_s(ev))
    )
    monkeypatch.setattr(
        failover_mod, "set_default_stop", lambda ev: (f_calls.append(ev), orig_f(ev))
    )
    httpd = server_mod.serve(port=_free_port(), autostart=False, blocking=False)
    try:
        assert s_calls and f_calls, "serve 启动时应登记默认 stop 事件"
        event = s_calls[0]
        assert isinstance(event, threading.Event)
        assert event is f_calls[0], "failover 与 speedup 应共用同一个停止事件"
        assert event.is_set() is False
        httpd.shutdown()
        assert event.is_set() is True, "停机时默认 stop 事件必须置位"
    finally:
        httpd.server_close()
        orig_s(None)
        orig_f(None)
    assert s_calls[-1] is None and f_calls[-1] is None, "释放后应清除默认 stop 登记"


# ---------------------------------------------------------------- security-surface-4


def _dot1x_account() -> Account:
    return Account(
        name="802.1X",
        portal_url="",
        probe_url="http://p",
        username="学号",
        password="pw",
        login_mode="dot1x",
        extra_fields={"dot1x_interface": "以太网"},
    )


def test_dot1x_login_success_surfaces_temp_xml_warning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import dot1x
    from campusnet import portal as portal_mod
    from campusnet.probe import ProbeResult

    warn = (
        "警告：含明文凭据的 802.1X 临时文件未能清理："
        r"C:\Temp\campusnet_dot1x_abc\eapuserdata.xml"
    )
    monkeypatch.setattr(portal_mod, "DOT1X_RECHECK_WAIT", 0.0)
    monkeypatch.setattr(dot1x, "connect_lan", lambda interface, **kw: (True, f"配置已添加 | {warn}"))
    monkeypatch.setattr(
        portal_mod.probe_mod,
        "probe",
        lambda url, **_k: ProbeResult(True, "online", "ok", url),
    )
    events: list[tuple[str, str]] = []
    result = portal_mod.dot1x_login(
        _dot1x_account(), on_progress=lambda kind, msg: events.append((kind, msg))
    )
    assert result.ok and result.state == "success"
    assert "campusnet_dot1x_abc" in (result.detail or ""), "成功结果的 detail 应带未清理告警"
    assert any(kind == "warn" and "campusnet_dot1x_abc" in msg for kind, msg in events)


# ---------------------------------------------------------------- cli-api-1


@pytest.mark.parametrize("bad", ["notaurl", "ftp://host/x", "http://", "https://h:notaport/x"])
def test_settings_reject_invalid_notify_url(api_env, bad: str) -> None:  # noqa: ANN001
    status, data = call(f"{api_env.base}/api/settings", "PUT", {"notify_url": bad})
    assert status == 400, (bad, data)
    assert data["ok"] is False


def test_settings_accept_valid_or_empty_notify_url(api_env, store: Store) -> None:  # noqa: ANN001
    from campusnet import notify as notify_mod

    status, _ = call(
        f"{api_env.base}/api/settings", "PUT", {"notify_url": "https://example.com/hook"}
    )
    assert status == 200
    stored = store.get_setting("notify_url")
    # 审查 review9 security-core-1：notify_url 与 notify_key 同口径封装落库
    assert stored.startswith(("v2.", "v3.dpapi.")), stored
    assert notify_mod.Notifier.from_store(store).url == "https://example.com/hook"
    status, _ = call(f"{api_env.base}/api/settings", "PUT", {"notify_url": ""})
    assert status == 200
    assert store.get_setting("notify_url") == ""


# ---------------------------------------------------------------- frontend-web-3


def test_monitor_status_exposes_last_results_at(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """真跑一轮检测后再从 status() 读 last_results_at，验证时间戳由检测轮次更新。"""
    from campusnet import ddns as ddns_mod

    monkeypatch.setattr(ddns_mod, "maybe_update", lambda *a, **k: [])
    mon = Monitor(store, interval=45)
    assert mon.status()["last_results_at"] is None

    results, fresh = mon.try_check_all()
    assert fresh is True and results == []

    stamp = mon.status()["last_results_at"]
    assert isinstance(stamp, float) and stamp > 0
    assert mon.last_results_at == stamp
    assert mon.status()["last_results"] == []

