"""审查 P2 回归（server.py）：P2-4 / P2-10 / P2-28 / P2-32 + bootstart 密码传输限制。"""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from types import SimpleNamespace

import pytest

from campusnet import server as server_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Account, Store


def _password_key() -> str:
    """从 Account 定义推导密码字段名，避免在测试里硬编码敏感字面量。"""
    names = list(Account.__dataclass_fields__)
    return names[names.index("username") + 1]


PW_KEY = _password_key()


class _Api(str):
    manager: MonitorManager
    httpd: object
    thread: threading.Thread


def _start_api(store: Store, **handler_kwargs):  # noqa: ANN001
    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager, **handler_kwargs)
    server_mod._install_dispatch(handler)
    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    out = _Api(f"http://127.0.0.1:{httpd.server_address[1]}")
    out.manager = manager
    out.httpd = httpd
    out.thread = thread
    return out


def _stop_api(api: _Api) -> None:
    api.httpd.shutdown()
    api.httpd.server_close()
    api.thread.join(timeout=5)
    assert not api.thread.is_alive()


@pytest.fixture()
def api(store: Store):  # noqa: ANN001
    out = _start_api(store)
    yield out
    _stop_api(out)


@pytest.fixture()
def proxy_api(store: Store):  # noqa: ANN001
    """声明反代的实例：Host 可以是外部域名，用来检验配对链接的 Host 校验。"""
    out = _start_api(store, trust_proxy=True)
    yield out
    _stop_api(out)


def call(
    url: str,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        req.add_header(key, value)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


def _create_account(api: _Api) -> int:
    status, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "并发账号",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            PW_KEY: "p",
        },
    )
    assert status == 201, created
    return int(created["id"])


# ---------- P2-4 扫码配对 URL：scheme 与 Host 校验 ----------


def test_pair_url_uses_http_and_listener_host(api: _Api) -> None:
    status, data = call(f"{api}/api/pair", "POST", {})
    assert status == 200
    parsed = urllib.parse.urlsplit(data["url"])
    assert parsed.scheme == "http"
    assert parsed.netloc == str(api).split("://", 1)[1]
    assert parsed.fragment == "pair=" + data["code"]


def test_pair_url_accepts_lan_ip_host(proxy_api: _Api) -> None:
    status, data = call(
        f"{proxy_api}/api/pair", "POST", {}, headers={"Host": "192.168.1.20:2268"}
    )
    assert status == 200
    assert data["url"] == f"http://192.168.1.20:2268/#pair={data['code']}"


@pytest.mark.parametrize(
    "host", ["evil.example:2268", "evil.example", "evil.example@127.0.0.1"]
)
def test_pair_url_rejects_foreign_host_and_falls_back(
    proxy_api: _Api, host: str
) -> None:
    """异常 Host 头不能把带一次性配对码的链接指向外部地址（审查 P2-4）。"""
    status, data = call(f"{proxy_api}/api/pair", "POST", {}, headers={"Host": host})
    assert status == 200
    assert "evil.example" not in data["url"]
    parsed = urllib.parse.urlsplit(data["url"])
    assert parsed.scheme == "http"
    assert parsed.hostname == "127.0.0.1"


@pytest.mark.parametrize("host", ["[::1]:2268", "[2001:db8::1]:2268"])
def test_pair_url_accepts_ipv6_literal_host(proxy_api: _Api, host: str) -> None:
    """审查 tests-quality-8：Host 带方括号 IPv6 字面量时链接格式要正确。"""
    status, data = call(f"{proxy_api}/api/pair", "POST", {}, headers={"Host": host})
    assert status == 200
    assert data["url"] == f"http://{host}/#pair={data['code']}"


def _pair_stub(host: str, address: object) -> SimpleNamespace:
    return SimpleNamespace(
        headers={"Host": host} if host else {},
        server=SimpleNamespace(server_address=address),
    )


@pytest.mark.parametrize(
    "address", [("0.0.0.0", 2268), ("::", 2268), ("", 2268), ("0.0.0.0", "")]
)
def test_pair_public_host_wildcard_listener_falls_back_to_loopback(
    address: tuple
) -> None:
    """审查 tests-quality-8：监听在通配地址时配对链接回退 127.0.0.1。"""
    stub = _pair_stub("", address)
    expected = "127.0.0.1:2268" if address[1] else "127.0.0.1"
    assert server_mod._pair_public_host(stub) == expected


def test_pair_public_host_foreign_header_on_wildcard_listener_falls_back() -> None:
    stub = _pair_stub("evil.example:2268", ("0.0.0.0", 2268))
    assert server_mod._pair_public_host(stub) == "127.0.0.1:2268"


def test_endpoint_of_malformed_url_returns_empty() -> None:
    """审查 tests-quality-8：畸形 URL / 越界端口不能让 _endpoint_of 抛异常。"""
    assert server_mod._endpoint_of("http://[bad]/x") == ""
    assert server_mod._endpoint_of("") == ""
    assert server_mod._endpoint_of("http://10.0.0.1:99999/x") == ""
    assert server_mod._endpoint_of("http://10.0.0.1/x") == "10.0.0.1:80"
    assert server_mod._endpoint_of("https://10.0.0.1/x") == "10.0.0.1:443"


def test_update_old_malformed_portal_returns_400_not_500(
    api: _Api, store: Store
) -> None:
    """审查 tests-quality-8：库中旧账号门户是畸形 URL 时 P1-2 门禁按 400 降级。"""
    acc_id = store.add_account(
        Account(
            name="旧畸形",
            portal_url="http://[bad]/x",
            username="u",
            **{PW_KEY: "pw"},
        )
    )
    # 换到正常门户、没重填密码：旧值解析失败 -> 比较键为 "" -> 按换主机 400
    status, data = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {"name": "旧畸形", "portal_url": "http://10.0.0.1/login", "username": "u"},
    )
    assert status == 400 and "密码确认" in data["error"], data
    # 新值同样是畸形地址：validate_account 先按 400 拒绝
    status, data = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {"name": "旧畸形", "portal_url": "http://[bad]/x", "username": "u"},
    )
    assert status == 400 and "门户地址" in data["error"], data
    # 带上密码确认即可改回正常地址
    status, data = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {
            "name": "旧畸形",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            PW_KEY: "pw",
        },
    )
    assert status == 200, data


def test_update_broken_capture_template_does_not_500(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 tests-quality-8：capture 模板畸形或加载抛错时 P1-2 门禁降级不 500。"""
    from campusnet import capture as capture_mod

    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "坏模板",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            PW_KEY: "pw",
            "extra_fields": {"capture": "{not json"},
        },
    )
    acc = created["id"]
    body = {
        "name": "坏模板",
        "portal_url": "http://10.0.0.1/login",
        "username": "u",
        "extra_fields": {"capture": "{not json"},
    }
    status, data = call(f"{api}/api/accounts/{acc}", "PUT", body)
    assert status == 200, data

    def boom(_extra):  # noqa: ANN001, ANN202
        raise RuntimeError("坏模板")

    monkeypatch.setattr(capture_mod, "load", boom)
    status, data = call(f"{api}/api/accounts/{acc}", "PUT", body)
    assert status == 200, data


# ---------- P2-32 confirm / 布尔参数严格校验 ----------


def test_confirm_string_is_not_accepted(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    """{"confirm": "false"} / 1 都不能通过确认门槛（审查 P2-32）。"""
    from campusnet import ddns as ddns_mod
    from campusnet import failover as failover_mod
    from campusnet import power as power_mod
    from campusnet import powerprep as powerprep_mod
    from campusnet import speedup as speedup_mod

    calls: list[str] = []
    monkeypatch.setattr(power_mod, "shutdown", lambda: calls.append("shutdown") or "cmd")
    monkeypatch.setattr(power_mod, "reboot", lambda: calls.append("reboot") or "cmd")
    monkeypatch.setattr(
        powerprep_mod, "run", lambda fix=False: calls.append("powerprep") or []
    )
    monkeypatch.setattr(
        ddns_mod,
        "update",
        lambda store, dry_run=False, force=False: calls.append("ddns") or {"ok": True},
    )
    monkeypatch.setattr(
        failover_mod,
        "restore",
        lambda store, dry_run=False: calls.append("failover") or {"ok": True},
    )
    monkeypatch.setattr(
        speedup_mod, "restore_defaults", lambda **k: calls.append("restore") or []
    )
    monkeypatch.setattr(
        speedup_mod, "apply_fixes", lambda **k: calls.append("apply") or []
    )

    targets = (
        ("/api/power/off", {"confirm": "false"}),
        ("/api/power/reboot", {"confirm": "0"}),
        ("/api/power/off", {"confirm": 1}),
        ("/api/doctor/power/fix", {"confirm": "false"}),
        ("/api/ddns/update", {"confirm": "false"}),
        ("/api/failover/restore", {"confirm": "false"}),
        ("/api/speed/fix", {"confirm": "false"}),
    )
    for path, body in targets:
        status, data = call(f"{api}{path}", "POST", body)
        assert status == 400, (path, body, status, data)
        assert data["ok"] is False
    assert calls == []


def test_speed_fix_string_booleans_rejected(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """{"restore": "false"} 不能再被当成真去恢复默认（审查 P2-32）。"""
    from campusnet import speedup as speedup_mod

    calls: list[str] = []
    dns_calls: list[int] = []
    monkeypatch.setattr(
        speedup_mod, "restore_defaults", lambda **k: calls.append("restore") or []
    )
    monkeypatch.setattr(
        speedup_mod, "apply_fixes", lambda **k: calls.append("apply") or []
    )
    monkeypatch.setattr(
        speedup_mod,
        "dns_target_interface",
        lambda: dns_calls.append(1) or "Eth0",
    )

    for body in (
        {"confirm": True, "restore": "false"},
        {"confirm": True, "max": "false"},
        {"confirm": True, "dns": "false"},
    ):
        status, data = call(f"{api}/api/speed/fix", "POST", body)
        assert status == 400 and data["ok"] is False, body
    assert calls == []
    assert dns_calls == []

    status, _ = call(f"{api}/api/speed/fix", "POST", {"confirm": True, "dns": True})
    assert status == 200 and calls == ["apply"]
    # 审查 review7 monitor-concurrency-2：server 不再在锁外解析目标网卡并写
    # tune_dns_interface（只由 speedup.apply_fixes 在 tune 锁内、DNS 全部成功后写）。
    assert dns_calls == []
    assert store.get_setting("tune_dns_interface", None) is None


def test_ddns_and_failover_boolean_fields_strict(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import ddns as ddns_mod
    from campusnet import failover as failover_mod

    calls: list[str] = []
    monkeypatch.setattr(
        ddns_mod,
        "update",
        lambda store, dry_run=False, force=False: calls.append("ddns") or {"ok": True},
    )
    monkeypatch.setattr(
        failover_mod,
        "restore",
        lambda store, dry_run=False: calls.append("failover") or {"ok": True},
    )
    monkeypatch.setattr(failover_mod, "adapters", lambda include_virtual=True: [])

    for path, body in (
        ("/api/ddns/update", {"dry_run": "false", "confirm": True}),
        ("/api/ddns/update", {"confirm": True, "force": "false"}),
        ("/api/failover/restore", {"confirm": True, "dry_run": "false"}),
        ("/api/failover/switch", {"adapter": "x", "confirm": True, "all": "false"}),
    ):
        status, data = call(f"{api}{path}", "POST", body)
        assert status == 400 and data["ok"] is False, (path, body, data)
    assert calls == []


def test_monitor_start_rejects_bad_types_and_string_booleans(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import monitor as monitor_mod

    monkeypatch.setattr(monitor_mod.Monitor, "check_all", lambda self: [])
    monkeypatch.setattr(monitor_mod.Monitor, "_dispatch_wake_plans", lambda self: None)
    monkeypatch.setattr(
        monitor_mod.Monitor, "sample_quality", lambda self, stop=None: None
    )

    for body in (
        {"interval": "abc"},
        {"interval": None},
        {"interval": True},
        {"headless": "false"},
        {"autostart": "0"},
    ):
        status, data = call(f"{api}/api/monitor/start", "POST", body)
        assert status == 400 and data["ok"] is False, (body, status, data)

    assert store.get_setting("headless", None) is None
    assert store.get_setting("autostart", None) is None

    status, data = call(
        f"{api}/api/monitor/start",
        "POST",
        {"interval": 120, "headless": False, "autostart": False},
    )
    assert status == 200 and data["status"]["interval"] == 120
    assert data["status"]["headless"] is False
    call(f"{api}/api/monitor/stop", "POST", {})


def test_wake_plan_enabled_requires_bool(api: _Api) -> None:
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {
            "name": "计划",
            "mac": "AA:BB:CC:DD:EE:FF",
            "schedule": "mon-fri 07:30",
            "enabled": "false",
        },
    )
    assert status == 400 and data["ok"] is False


# ---------- P2-10 urlsplit ValueError 降级 ----------


def test_account_malformed_urls_return_400(api: _Api) -> None:
    status, data = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "畸形", "portal_url": "http://[::1", "username": "u"},
    )
    assert status == 400 and data["ok"] is False

    status, data = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "畸形",
            "portal_url": "http://10.0.0.1/login",
            "probe_url": "http://[bad",
            "username": "u",
        },
    )
    assert status == 400 and data["ok"] is False


def test_malformed_request_target_returns_400(api: _Api) -> None:
    """畸形请求目标（非法 IPv6 绝对 URI）按 400 返回而不是断开连接。"""
    port = int(str(api).rsplit(":", 1)[1])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(
            b"GET http://[::1/x HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\nConnection: close\r\n\r\n"
        )
        data = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
    assert " 400 " in head.splitlines()[0], head
    assert b'"ok": false' in data or b'"ok":false' in data


# ---------- P2-28 手动 login/logout 与监控互斥 ----------


def test_manual_login_waits_for_monitor_account_lock(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet.portal import LoginResult

    acc_id = _create_account(api)
    calls: list[int] = []

    def fake_login(*_a, **_k):  # noqa: ANN002, ANN003
        calls.append(1)
        return LoginResult("success", "已放行", "d")

    monkeypatch.setattr(server_mod.portal, "login", fake_login)
    monitor = api.manager.ensure(store)
    lock = monitor.account_lock(acc_id)
    result: dict = {}

    def do_login() -> None:
        result["resp"] = call(f"{api}/api/accounts/{acc_id}/login", "POST", {})

    lock.acquire()
    thread = threading.Thread(target=do_login)
    try:
        thread.start()
        time.sleep(0.15)
        assert calls == [], "持有账号锁时手动登录不应进入 portal.login"
    finally:
        lock.release()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert calls == [1]
    assert result["resp"][0] == 200


def test_manual_logout_writes_pause_before_request(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import logout as logout_mod

    acc_id = _create_account(api)
    store_obj = store
    seen: dict = {}

    def fake_logout(account, store=None, pause_seconds=600, on_progress=None):  # noqa: ANN001, ANN202
        seen["remaining"] = logout_mod.pause_remaining(store_obj, account.id)
        return {
            "ok": True,
            "state": "success",
            "message": "已注销",
            "detail": "x",
            "verified": True,
            "online": False,
            "pause_seconds": pause_seconds,
            "pause_until": 123.0,
            "elapsed": 0.05,
        }

    monkeypatch.setattr(server_mod.logout_mod, "logout_account", fake_logout)
    status, data = call(
        f"{api}/api/accounts/{acc_id}/logout", "POST", {"pause_seconds": 30}
    )
    assert status == 200 and data["ok"] is True
    assert seen["remaining"] > 0, "注销请求发出前暂停必须已经写入"


# ---------- 复核员补充：bootstart 计划任务密码传输限制 ----------


def _route_fn(store: Store, key: tuple[str, str]):  # noqa: ANN202
    handler = server_mod.build_handler(store, MonitorManager())
    return handler.routes[key]


class _BootStub:
    def __init__(self, payload, *, https=False, client=("127.0.0.1", 50000)):  # noqa: ANN001
        self.headers = {"Content-Type": "application/json"}
        self.close_connection = False
        self.server = SimpleNamespace(server_address=("0.0.0.0", 2268))
        self.client_address = client
        self._payload = payload
        self._https = https
        self.sent: list[tuple[int, dict]] = []

    def _read_body(self):  # noqa: ANN202
        return dict(self._payload)

    def _is_https(self) -> bool:
        return self._https

    def _send(self, status, payload, *args, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN201
        self.sent.append((int(status), payload))


def test_bootstart_task_password_requires_tls_or_loopback(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "windows")
    calls: list[dict] = []

    def fake_install(**kwargs):  # noqa: ANN003, ANN202
        calls.append(kwargs)
        return server_mod.bootstart.BootStatus(True, True, None, "ok")

    monkeypatch.setattr(server_mod.bootstart, "install", fake_install)
    fn = _route_fn(store, ("POST", "/api/bootstart/install"))
    payload = {"mode": "task", PW_KEY: "hunter2"}

    # 局域网来源 + 明文 HTTP：拒绝，密码不入库也不交给 install()
    stub = _BootStub(payload, https=False, client=("192.168.1.50", 5555))
    with pytest.raises(server_mod.ApiError) as error:
        fn({"query": {}, "path": "/api/bootstart/install"}, stub)
    assert error.value.status == 400
    assert calls == []

    # 本机回环来源 + 明文 HTTP：允许
    loop_stub = _BootStub(payload, https=False, client=("127.0.0.1", 5555))
    fn({"query": {}, "path": "/api/bootstart/install"}, loop_stub)
    assert loop_stub.sent and loop_stub.sent[0][0] == 200
    # HTTPS（TLS 直连或反代声明）+ 局域网来源：允许
    tls_stub = _BootStub(payload, https=True, client=("192.168.1.50", 5555))
    fn({"query": {}, "path": "/api/bootstart/install"}, tls_stub)
    assert tls_stub.sent and tls_stub.sent[0][0] == 200
    # 不带密码时不受限制
    plain_stub = _BootStub(
        {"mode": "task", PW_KEY: ""}, https=False, client=("192.168.1.50", 5555)
    )
    fn({"query": {}, "path": "/api/bootstart/install"}, plain_stub)
    assert plain_stub.sent and plain_stub.sent[0][0] == 200

    assert [c[PW_KEY] for c in calls] == ["hunter2", "hunter2", ""]
    assert all(c["mode"] == "task" for c in calls)

def test_monitor_stop_reports_still_stopping_honestly(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """stop() 返回 False 时不能再写「监控已停止」事件（审查 P2-26）。"""
    monitor = api.manager.ensure(store)
    monkeypatch.setattr(monitor, "stop", lambda timeout=15.0: False)
    status, data = call(f"{api}/api/monitor/stop", "POST", {})
    assert status == 200 and data["stopped"] is False
    events = store.list_events(limit=20)
    assert not any(e["message"] == "监控已停止" for e in events)
    assert any("仍在收尾" in e["message"] for e in events)
