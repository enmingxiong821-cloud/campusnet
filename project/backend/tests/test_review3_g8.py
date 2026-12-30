"""v2.16.0 全量审查 G8（monitor / portal / login-protocols / storage / security-surface）回归测试。

覆盖：monitor-concurrency-1..5、login-protocols-2/3/4/5、security-surface-3、
storage-config-1/2/3。全部离线，不触网。
"""

from __future__ import annotations

import os
import threading
import time
import types

import pytest
from campusnet import capport as capport_mod
from campusnet import ddns, logout, portal, srun, usage
from campusnet import monitor as monitor_mod
from campusnet import notify as notify_mod
from campusnet import storage as storage_mod
from campusnet import wifi as wifi_mod
from campusnet.monitor import Monitor, MonitorManager
from campusnet.portal import LoginResult
from campusnet.storage import (
    STATE_ONLINE,
    STATE_UNKNOWN,
    Account,
    Store,
)


def _http_account(**kwargs) -> Account:  # noqa: ANN003
    base = dict(
        name="http",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.invalid/ok",
        username="u",
        password="p",
        login_mode="http",
    )
    base.update(kwargs)
    return Account(**base)


def _probe_result(online: bool, status: str = "", detail: str = "", url: str = ""):
    return monitor_mod.probe_mod.ProbeResult(online, status, detail, url)


def _patch_offline_probe(monkeypatch) -> None:  # noqa: ANN001
    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return _probe_result(False, "redirected", "portal", url)

    monkeypatch.setattr(monitor_mod.probe_mod, "probe", fake_probe)


# ---------------------------------------------------------------- monitor-concurrency-1


def test_http_login_stop_set_before_start_does_not_fetch(monkeypatch) -> None:  # noqa: ANN001
    called: list[int] = []
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: called.append(1) or (200, "", "", {})
    )
    stop = threading.Event()
    stop.set()
    result = portal.http_login(_http_account(), stop=stop)
    assert result.state == "error" and "中断" in result.message
    assert called == []


def test_http_login_stop_between_fetch_and_submit(monkeypatch) -> None:  # noqa: ANN001
    stop = threading.Event()
    page = (
        '<form action="/do" method="post"><input name="username" type="text">'
        '<input name="password" type="password"></form>'
    )

    def fake_follow(*_a, **_k):
        stop.set()
        return 200, page, "http://10.0.0.1/login", {}

    monkeypatch.setattr(portal, "_fetch_follow", fake_follow)
    monkeypatch.setattr(portal, "_fetch", lambda *a, **k: pytest.fail("停止后不应提交"))
    result = portal.http_login(_http_account(), stop=stop)
    assert result.state == "error" and "中断" in result.message


def test_auto_login_stop_after_fetch_skips_candidates(monkeypatch) -> None:  # noqa: ANN001
    stop = threading.Event()

    def fake_follow(*_a, **_k):
        stop.set()
        return 200, "<html>login</html>", "http://10.0.0.1/login", {}

    monkeypatch.setattr(portal, "_fetch_follow", fake_follow)
    monkeypatch.setattr(
        portal, "_login_by_mode", lambda *a, **k: pytest.fail("停止后不应尝试候选")
    )
    result = portal.auto_login(_http_account(), store=None, stop=stop)
    assert result.state == "error" and "中断" in result.message


def test_browser_login_stop_set_returns_interrupted_without_playwright() -> None:
    stop = threading.Event()
    stop.set()
    result = portal.browser_login(_http_account(), stop=stop)
    assert result.state == "error" and "中断" in result.message


def test_wifi_connect_campus_wifi_wait_honors_stop(monkeypatch) -> None:  # noqa: ANN001
    stop = threading.Event()
    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "MyPhone")
    monkeypatch.setattr(wifi_mod, "saved_profiles", lambda: ["CAMPUS"])
    monkeypatch.setattr(wifi_mod, "_best_saved_ssid", lambda wanted, profiles: "CAMPUS")
    monkeypatch.setattr(wifi_mod, "connect_to", lambda target: (True, "ok"))
    started = time.monotonic()
    timer = threading.Timer(0.1, stop.set)
    timer.start()
    try:
        check = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=30.0, stop=stop)
    finally:
        timer.cancel()
    assert check.ok is False and "停止指令" in check.detail
    assert time.monotonic() - started < 3.0, "stop 置位后不能继续等满 30 秒"


def test_stop_timeout_then_start_waits_for_old_thread(store: Store, monkeypatch) -> None:  # noqa: ANN001
    entered = threading.Event()
    release = threading.Event()
    release2 = threading.Event()
    second_started = threading.Event()
    calls = {"n": 0}

    def fake_loop() -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            entered.set()
            release.wait(5)
        else:
            second_started.set()
            release2.wait(5)

    mon = Monitor(store, interval=10)
    monkeypatch.setattr(mon, "_loop", fake_loop)
    try:
        assert mon.start() is True
        assert entered.wait(2)
        assert mon.stop(timeout=0.05) is False
        assert mon.is_alive() is True
        holder: dict[str, bool] = {}
        starter = threading.Thread(target=lambda: holder.setdefault("r", mon.start()))
        starter.start()
        time.sleep(0.15)
        assert starter.is_alive(), "start 应等旧线程退出，不能静默返回 False"
        release.set()
        starter.join(timeout=3)
        assert holder.get("r") is True
        assert second_started.wait(2)
    finally:
        release.set()
        release2.set()
        mon._stop.set()
        thread = mon._thread
        if thread is not None:
            thread.join(timeout=2)


def test_monitor_passes_stop_into_portal_login(store: Store, account: Account, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    _patch_offline_probe(monkeypatch)
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    monkeypatch.setattr(mon, "_portal_recheck", lambda acc: (False, "无会话"))
    seen: dict[str, object] = {}

    def fake_login(*_a, **kwargs):  # noqa: ANN002, ANN003
        seen.update(kwargs)
        mon._stop.set()
        return LoginResult("failed", "模拟失败")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    result = mon.check_account(store.get_account(acc_id))

    assert seen.get("stop") is mon._stop
    assert result.skipped is True
    assert result.reason == monitor_mod.UNKNOWN_REASON_INTERRUPTED


# ---------------------------------------------------------------- monitor-concurrency-2


def test_online_event_failure_keeps_online_result(store: Store, account: Account, monkeypatch) -> None:  # noqa: ANN001
    acc_id = store.add_account(account)
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: _probe_result(True, "online", "ok", url),
    )
    mon = Monitor(store, interval=10)
    real_add = mon.store.add_event

    def flaky_add_event(message, **kwargs):  # noqa: ANN001, ANN003
        if kwargs.get("stage") == "probe" and "网络已放行" in message:
            raise RuntimeError("database is locked")
        return real_add(message, **kwargs)

    monkeypatch.setattr(mon.store, "add_event", flaky_add_event)
    result = mon.check_account(store.get_account(acc_id))

    assert result.online is True and result.state == STATE_ONLINE
    assert result.reason == ""
    assert store.get_account(acc_id).last_state == STATE_ONLINE


def test_try_check_all_online_event_failure_not_check_error(store: Store, account: Account, monkeypatch) -> None:  # noqa: ANN001
    store.add_account(account)
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: _probe_result(True, "online", "ok", url),
    )
    mon = Monitor(store, interval=10)
    real_add = mon.store.add_event

    def flaky_add_event(message, **kwargs):  # noqa: ANN001, ANN003
        if "网络已放行" in message:
            raise RuntimeError("database is locked")
        return real_add(message, **kwargs)

    monkeypatch.setattr(mon.store, "add_event", flaky_add_event)
    results, fresh = mon.try_check_all()

    assert fresh is True
    assert results[0]["online"] is True
    assert results[0]["reason"] != monitor_mod.UNKNOWN_REASON_CHECK_ERROR


def test_capport_false_event_failure_keeps_online_result(store: Store, account: Account, monkeypatch) -> None:  # noqa: ANN001
    account.extra_fields = {"captive_api": "https://api.example/capport"}
    acc_id = store.add_account(account)
    monkeypatch.setattr(
        capport_mod,
        "fetch",
        lambda *a, **k: capport_mod.CapportResult(True, False, detail="HTTP 200"),
    )
    mon = Monitor(store, interval=10)
    real_add = mon.store.add_event

    def flaky_add_event(message, **kwargs):  # noqa: ANN001, ANN003
        if kwargs.get("stage") == "capport":
            raise RuntimeError("database is locked")
        return real_add(message, **kwargs)

    monkeypatch.setattr(mon.store, "add_event", flaky_add_event)
    result = mon.check_account(store.get_account(acc_id))

    assert result.online is True and result.state == STATE_ONLINE


# ---------------------------------------------------------------- monitor-concurrency-3


def test_ddns_maybe_update_stop_skips_request_and_throttle_key(store: Store, monkeypatch) -> None:  # noqa: ANN001
    ddns.save_config(
        store,
        provider="cloudflare",
        domain="home.example.com",
        zone="zone123",
        token="token-abc",
        source="local",
        ttl=600,
        interval=300,
        enabled=True,
    )
    called: list[int] = []
    monkeypatch.setattr(
        ddns, "update", lambda *a, **k: called.append(1) or {"ok": True}
    )
    stop = threading.Event()
    stop.set()
    assert ddns.maybe_update(store, stop=stop) is None
    assert called == []
    assert store.get_setting(ddns.ATTEMPT_KEY, 0) == 0


def test_ddns_update_stops_between_domains_without_writing(store: Store, monkeypatch) -> None:  # noqa: ANN001
    ddns.save_config(
        store,
        provider="cloudflare",
        domain="a.example.com,b.example.com",
        zone="zone123",
        token="token-abc",
        source="local",
        ttl=600,
        interval=300,
        enabled=True,
    )
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "x",
            "type": record_type,
        },
    )
    stop = threading.Event()
    calls: list[str] = []

    def fake_update(config, ip, timeout=10.0):  # noqa: ANN001
        calls.append(config["domain"])
        stop.set()
        return {"provider": "cloudflare", "action": "created", "domain": config["domain"], "ip": ip}

    monkeypatch.setattr(ddns, "cloudflare_update", fake_update)
    result = ddns.update(store, stop=stop)

    assert calls == ["a.example.com"]
    assert result.get("stopped") is True
    assert store.get_setting(ddns.LAST_KEY) is None
    assert store.list_events(limit=10) == []


def test_usage_maybe_sample_stop_skips_sampling_and_event(store: Store, monkeypatch) -> None:  # noqa: ANN001
    store.add_account(_http_account(name="h"))
    store.set_setting("usage_sample_interval", 1800)
    called: list[int] = []
    monkeypatch.setattr(
        usage, "sample_enabled", lambda *a, **k: called.append(1) or {"ok": True, "items": []}
    )
    stop = threading.Event()
    stop.set()
    result = usage.maybe_sample(store, stop=stop)
    assert result.get("skipped") == "stopped"
    assert called == []
    assert store.get_setting(usage.SAMPLE_LAST_KEY, None) is None


def test_usage_sample_enabled_stops_between_accounts(store: Store, monkeypatch) -> None:  # noqa: ANN001
    for name in ("a", "b"):
        store.add_account(
            Account(
                name=name,
                portal_url="http://10.0.0.1/srun_portal_pc",
                username="u",
                password="p",
                login_mode="srun",
            )
        )
    stop = threading.Event()
    calls: list[str] = []

    def fake_collect(account, timeout=6.0):  # noqa: ANN001
        calls.append(account.name)
        stop.set()
        return {
            "account_id": account.id,
            "account_name": account.name,
            "ok": True,
            "supported": True,
            "online": True,
            "sum_bytes": 1,
            "sum_seconds": 1,
        }

    monkeypatch.setattr(usage, "collect", fake_collect)
    result = usage.sample_enabled(store, stop=stop)

    assert result.get("skipped") == "stopped"
    assert calls == ["a"]
    assert store.list_usage_samples(limit=10) == []


def test_run_stoppable_passes_stop_and_worker_exits(store: Store) -> None:
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    done = threading.Event()

    def cooperative(stop=None) -> str:  # noqa: ANN001
        while stop is None or not stop.is_set():
            time.sleep(0.01)
        done.set()
        return "late"

    holder: dict[str, object] = {}

    def caller() -> None:
        holder["value"] = mon._run_stoppable(cooperative, stop=mon._stop)

    thread = threading.Thread(target=caller)
    thread.start()
    try:
        time.sleep(0.1)
        mon._stop.set()
        thread.join(timeout=2)
        assert not thread.is_alive()
        assert holder.get("value") is None
        assert done.wait(2), "worker 应收到 stop 并在宽限期内自行退出"
    finally:
        mon._stop.set()
        thread.join(timeout=1)


# ---------------------------------------------------------------- monitor-concurrency-4


@pytest.mark.parametrize("max_retries", [1, 3])
def test_stop_during_confirm_probe_is_interrupted_not_offline(
    store: Store, account: Account, monkeypatch, max_retries: int
) -> None:  # noqa: ANN001
    account.max_retries = max_retries
    acc_id = store.add_account(account)
    _patch_offline_probe(monkeypatch)
    mon = Monitor(store, interval=10)
    mon.running_loop = True
    monkeypatch.setattr(mon, "_portal_recheck", lambda acc: (False, "无会话"))

    def fake_login(*_a, **_k):  # noqa: ANN002, ANN003
        mon._stop.set()
        return LoginResult("success", "门户已受理")

    monkeypatch.setattr(monitor_mod.portal, "login", fake_login)
    result = mon.check_account(store.get_account(acc_id))

    assert result.skipped is True
    assert result.reason == monitor_mod.UNKNOWN_REASON_INTERRUPTED
    assert result.state == STATE_UNKNOWN
    assert "复检仍未放行" not in result.message


# ---------------------------------------------------------------- monitor-concurrency-5


def test_ddns_maybe_update_not_throttled_after_clock_rollback(store: Store, monkeypatch) -> None:  # noqa: ANN001
    ddns.save_config(
        store,
        provider="cloudflare",
        domain="home.example.com",
        zone="zone123",
        token="token-abc",
        source="local",
        ttl=600,
        interval=300,
        enabled=True,
    )
    calls: list[int] = []
    monkeypatch.setattr(
        ddns,
        "update",
        lambda store, dry_run=False, force=False, timeout=10.0: calls.append(1) or {"ok": True},
    )
    monkeypatch.setattr(ddns.time, "time", lambda: 1_000_000.0)
    # 墙钟回拨 1 小时：上次尝试时间落在未来
    store.set_setting(ddns.ATTEMPT_KEY, 1_003_600.0)
    result = ddns.maybe_update(store)
    assert result == {"ok": True} and calls == [1]


# ---------------------------------------------------------------- login-protocols-2


def test_http_login_already_authenticated_success_page(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (
            200,
            "<html>您已成功登录</html>",
            "http://10.0.0.1/srun_portal_success?ac_id=8",
            {},
        ),
    )
    result = portal.http_login(_http_account())
    assert result.state == "already_online" and result.ok
    assert "已认证" in result.message


# ---------------------------------------------------------------- login-protocols-3


def test_find_logout_targets_skips_malformed_urls() -> None:
    page = (
        '<a href="http://[bad">注销</a>'
        '<a href="/logout">注销</a>'
        '<form action="http://[bad" method="post">'
        '<input name="action" value="logout"></form>'
    )
    targets = logout._find_logout_targets(page, "http://10.0.0.1/login")
    urls = [item[0] for item in targets]
    assert urls == ["http://10.0.0.1/logout"]

    form_only = (
        '<form action="http://[bad" method="post">'
        '<input name="action" value="logout"></form>'
    )
    assert logout._find_logout_targets(form_only, "http://10.0.0.1/login") == []


# ---------------------------------------------------------------- login-protocols-4


@pytest.mark.parametrize(
    "payload",
    [
        {"error": "ok", "ecode": "E0000"},
        {"error": "ok", "ecode": "e0000"},
        {"ecode": "E0000"},
    ],
)
def test_interpret_e0000_success_case_insensitive(payload: dict) -> None:
    ok, reason = srun.interpret(payload)
    assert ok is True
    assert reason


def test_interpret_e0000_with_explicit_failure_is_failure() -> None:
    ok, _reason = srun.interpret({"error": "failed", "ecode": "E0000"})
    assert ok is False


# ---------------------------------------------------------------- login-protocols-5


def test_classify_response_detail_strips_query_with_password() -> None:
    result = portal.classify_response(
        "login page again", 200, "http://10.0.0.1/login?user=u1&password=secretpw"
    )
    assert result.detail == "status=200 url=http://10.0.0.1/login"
    assert "secretpw" not in result.detail and "?" not in result.detail


def test_http_login_get_failure_detail_does_not_echo_password(monkeypatch) -> None:  # noqa: ANN001
    acc = _http_account(username="u1", password="secretpw")
    page = (
        '<form action="/login" method="get"><input name="username" type="text">'
        '<input type="password" name="password"></form>'
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, "http://10.0.0.1/login", {})
    )
    submitted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        submitted["url"] = url
        return 200, "<html>login page again</html>", url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: portal.probe_mod.ProbeResult(False, "redirected", "", ""),
    )
    result = portal.http_login(acc)

    assert "secretpw" in submitted["url"], "GET 登录确实把密码拼进了提交 URL"
    assert "secretpw" not in result.detail
    assert "?" not in result.detail


# ---------------------------------------------------------------- security-surface-3


def test_capture_login_rejects_same_host_other_port(monkeypatch) -> None:  # noqa: ANN001
    acc = Account(
        name="cap",
        portal_url="http://127.0.0.1:8080/",
        username="u",
        password="secretpw",
    )
    called: list[int] = []
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: called.append(1) or (200, "", "", {})
    )
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: called.append(2) or (200, "", "", {})
    )
    result = portal.capture_login(
        acc,
        {
            "url": "http://127.0.0.1:9090/login",
            "method": "POST",
            "fields": {"u": "[[USER]]", "p": "[[PW]]"},
        },
        timeout=1,
    )
    assert result.state == "error" and "同一主机" in result.message
    assert called == []


def test_endpoint_of_normalizes_default_ports() -> None:
    assert portal._endpoint_of("http://a.example/x") == "a.example:80"
    assert portal._endpoint_of("http://a.example:80/x") == "a.example:80"
    assert portal._endpoint_of("https://a.example/x") == "a.example:443"
    assert portal._endpoint_of("http://a.example:8080/x") != portal._endpoint_of(
        "http://a.example:9090/x"
    )


# ---------------------------------------------------------------- storage-config-1


class _PosixOsProxy:
    """只把 name 伪装成 posix 的 os 代理，并伪造 stat/chmod。"""

    name = "posix"

    def __init__(self, modes: dict[str, int]) -> None:
        self._modes = modes
        self.calls: list[tuple[str, int]] = []

    def __getattr__(self, item: str):
        return getattr(os, item)

    def stat(self, path):  # noqa: ANN001, ANN201
        mode = self._modes.get(str(path))
        if mode is None:
            raise FileNotFoundError(str(path))
        return types.SimpleNamespace(st_mode=mode)

    def chmod(self, path, mode):  # noqa: ANN001
        self.calls.append((str(path), mode))


@pytest.mark.parametrize(
    "mode,expected",
    [
        # storage-config-9：只读但组/其他可读（0444/0440）不再整个跳过，
        # 只摘组/其他位（0444→0400、0440→0400）；本来就没有组/其他位的
        # 0400 原样保留，且任何情况下都不会冒出 0600 的写位。
        (0o100444, 0o400),
        (0o100440, 0o400),
        (0o100400, None),
    ],
)
def test_restrict_permissions_keeps_readonly_file_readonly(
    tmp_db, monkeypatch, mode: int, expected: int | None
) -> None:  # noqa: ANN001
    store = Store(tmp_db)
    proxy = _PosixOsProxy({str(tmp_db): mode})
    monkeypatch.setattr(storage_mod, "os", proxy)
    store._restrict_permissions()
    assert (str(tmp_db), 0o600) not in proxy.calls
    if expected is None:
        assert proxy.calls == []
    else:
        assert proxy.calls == [(str(tmp_db), expected)]


def test_restrict_permissions_tightens_writable_file(tmp_db, monkeypatch) -> None:  # noqa: ANN001
    store = Store(tmp_db)
    proxy = _PosixOsProxy({str(tmp_db): 0o100644})
    monkeypatch.setattr(storage_mod, "os", proxy)
    store._restrict_permissions()
    assert (str(tmp_db), 0o600) in proxy.calls


# ---------------------------------------------------------------- storage-config-2


def test_maybe_sample_http_unsupported_writes_no_failure_event(store: Store) -> None:
    store.add_account(_http_account(name="h"))
    store.set_setting("usage_sample_interval", 1800)
    result = usage.maybe_sample(store)
    assert not result.get("error")
    assert result["ok"] is False
    assert store.list_events(limit=10) == []


def test_finish_sample_ignores_unsupported_when_aggregating_error(store: Store) -> None:
    mixed = usage._finish_sample(
        store,
        [
            {"account_id": 0, "supported": False, "ok": False, "message": "没有通用用量接口"},
            {"account_id": 0, "supported": True, "ok": False, "error": "门户超时"},
        ],
    )
    assert mixed["error"] == "门户超时"
    unsupported_only = usage._finish_sample(
        store,
        [{"account_id": 0, "supported": False, "ok": False, "message": "没有通用用量接口"}],
    )
    assert "error" not in unsupported_only


# ---------------------------------------------------------------- storage-config-3


def test_infinite_settings_fall_back_to_defaults(store: Store) -> None:
    store.set_setting("interval", float("inf"))
    assert monitor_mod._int_setting(store, "interval", 15) == 15
    store.set_setting("interval", float("nan"))
    assert monitor_mod._int_setting(store, "interval", 15) == 15

    store.set_setting("usage_alert_balance", float("inf"))
    assert usage.thresholds(store)["balance"] == 0
    store.set_setting("usage_sample_interval", float("inf"))
    assert usage.sample_interval(store) == usage.DEFAULT_SAMPLE_INTERVAL

    store.set_setting("notify_after_failures", float("inf"))
    notifier = notify_mod.Notifier.from_store(store)
    assert notifier.after_failures == notify_mod.DEFAULT_AFTER_FAILURES

    store.set_setting("interval", float("inf"))
    mon = MonitorManager().ensure(store)
    assert mon.interval == monitor_mod.DEFAULT_INTERVAL
