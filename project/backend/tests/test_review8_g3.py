"""review8 G3_monitor 回归测试。

覆盖 security-surface-4（本组四处 opener）/ security-surface-5（进度与注销 detail
去查询串）/ security-surface-6（探活失败事件 detail）/ login-protocols-3（logout
http→https 自签重试）/ monitor-concurrency-1..3 / fix-regressions-1。
全部用 127.0.0.1 临时端口与本地桩，不依赖真实网络与固定端口。
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import capport as capport_mod
from campusnet import egress as egress_mod
from campusnet import logout as logout_mod
from campusnet import monitor as monitor_mod
from campusnet import powerprep as powerprep_mod
from campusnet import probe as probe_mod
from campusnet import speedup as sp
from campusnet import srun as srun_mod
from campusnet import updater as updater_mod
from campusnet import usage as usage_mod
from campusnet import wifi as wifi_mod
from campusnet.portal import LoginResult
from campusnet.storage import Account, Store

# ---------------------------------------------------------------- 通用本地服务器


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return


def _serve(handler_cls):  # noqa: ANN001, ANN202
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread


def _stop(httpd, thread) -> None:  # noqa: ANN001
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def _ftp_listener() -> tuple[socket.socket, int]:
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.5)
    return listener, listener.getsockname()[1]


def _assert_no_ftp_hit(listener: socket.socket) -> None:
    with pytest.raises((socket.timeout, TimeoutError)):
        listener.accept()


class _FtpRedirectHandler(_Quiet):
    """302 到同一监听端口上的 ftp:// —— 旧默认 opener 会让本机真去连它。"""

    ftp_port = 0

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(302)
        self.send_header("Location", f"ftp://127.0.0.1:{type(self).ftp_port}/evil.txt")
        self.send_header("Content-Length", "0")
        self.end_headers()


def _redirect_server(ftp_port: int):
    handler = type("H", (_FtpRedirectHandler,), {"ftp_port": ftp_port})
    return _serve(handler)


# ================================================================ security-surface-4


def test_speedup_opener_rejects_ftp_redirect_without_connecting() -> None:
    listener, ftp_port = _ftp_listener()
    httpd, thread = _redirect_server(ftp_port)
    try:
        opener = sp._opener()
        names = {type(h).__name__ for h in opener.handlers}
        assert "FTPHandler" not in names and "FileHandler" not in names and "DataHandler" not in names
        assert "HTTPSHandler" in names
        with pytest.raises(Exception):
            opener.open(f"http://127.0.0.1:{httpd.server_address[1]}/x", timeout=3)
        _assert_no_ftp_hit(listener)
    finally:
        _stop(httpd, thread)
        listener.close()


def test_egress_http_get_rejects_ftp_redirect_without_connecting() -> None:
    listener, ftp_port = _ftp_listener()
    httpd, thread = _redirect_server(ftp_port)
    try:
        with pytest.raises(egress_mod.EgressError):
            egress_mod._http_get(f"http://127.0.0.1:{httpd.server_address[1]}/trace", timeout=3)
        _assert_no_ftp_hit(listener)
        with pytest.raises(egress_mod.EgressError):
            egress_mod._http_get("ftp://127.0.0.1:21/x", timeout=1)
    finally:
        _stop(httpd, thread)
        listener.close()


def test_powerprep_time_skew_rejects_ftp_redirect_without_connecting(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    listener, ftp_port = _ftp_listener()
    httpd, thread = _redirect_server(ftp_port)
    try:
        monkeypatch.setenv(
            "CAMPUSNET_TIME_SERVER", f"http://127.0.0.1:{httpd.server_address[1]}/time"
        )
        item = powerprep_mod._check_time_skew()
        assert item.status == powerprep_mod.OK and "跳过" in item.detail
        _assert_no_ftp_hit(listener)
    finally:
        _stop(httpd, thread)
        listener.close()


def test_updater_fetch_latest_rejects_ftp_redirect_without_connecting() -> None:
    listener, ftp_port = _ftp_listener()
    httpd, thread = _redirect_server(ftp_port)
    try:
        with pytest.raises(updater_mod.UpdateError):
            updater_mod.fetch_latest(
                api=f"http://127.0.0.1:{httpd.server_address[1]}/releases/latest", timeout=3
            )
        _assert_no_ftp_hit(listener)
    finally:
        _stop(httpd, thread)
        listener.close()


# ================================================================ security-surface-5 / 6


def _check_account_json(store: Store, monkeypatch: pytest.MonkeyPatch, **extra: object):
    """捕获某账号监控检测期间的所有进度消息；不真连门户/探活。"""
    acc = Account(
        name="G3-scrub",
        portal_url="http://10.0.0.1/eportal/index.jsp",
        probe_url="http://10.0.0.1/probe?wlanuserip=10.1.2.3&ticket=PROBETOK",
        username="u",
        password="p",
        extra_fields=dict(extra),  # type: ignore[arg-type]
    )
    aid = store.add_account(acc)
    msgs: list[dict] = []
    mon = monitor_mod.Monitor(store, interval=10, on_progress=msgs.append)
    outcome = mon.check_account(store.get_account(aid))
    return outcome, [item.get("message") or "" for item in msgs]


def test_monitor_capport_progress_scrubs_query_strings(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    portal_url = (
        "http://10.7.7.7/eportal/index.jsp?wlanuserip=10.1.2.3&ticket=TICKET999"
    )
    monkeypatch.setattr(
        monitor_mod.capport_mod,
        "fetch",
        lambda url, timeout=6.0, insecure=False, stop=None: capport_mod.CapportResult(
            True, True, portal_url, detail="HTTP 200"
        ),
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda account, **k: LoginResult("failed", "密码错误", "", terminal=True)
    )
    _outcome, messages = _check_account_json(
        store,
        monkeypatch,
        captive_api="https://portal.example/api?token=APISECRET",
        capport_prefer_user_url="1",
    )
    assert messages, "应产出进度消息"
    assert any("Captive Portal API" in m for m in messages)
    assert any("10.7.7.7/eportal/index.jsp" in m for m in messages), "消息里仍应保留 host/path"
    assert all("?" not in m for m in messages), [m for m in messages if "?" in m]
    assert all("APISECRET" not in m and "TICKET999" not in m for m in messages)


def test_monitor_probe_progress_and_failure_event_scrub_query_strings(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = {"online": True}

    def fake_probe(url, **kwargs):  # noqa: ANN001, ANN003, ANN201
        if state["online"]:
            return probe_mod.ProbeResult(True, "online", "ok", url)
        return probe_mod.ProbeResult(
            False,
            "redirected",
            "HTTP 302 -> http://10.0.0.1/eportal/login?wlanuserip=1.2.3.4&ticket=SECRET302",
            url,
        )

    monkeypatch.setattr(monitor_mod.probe_mod, "probe_configured", fake_probe)
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda account, **k: LoginResult("failed", "密码错误", "", terminal=True)
    )
    outcome, messages = _check_account_json(store, monkeypatch)
    assert outcome.online is True
    assert any(m.startswith("正在探测 ") for m in messages)
    assert all("?" not in m for m in messages), [m for m in messages if "?" in m]

    # 掉线轮：探活失败事件里的 check.detail 也不能把 URL 查询串带进事件表。
    state["online"] = False
    _check_account_json(store, monkeypatch)
    probe_events = [
        e for e in store.list_events(limit=200) if e.get("stage") == "probe" and "探活失败" in e["message"]
    ]
    assert probe_events, "应写入探活失败事件"
    assert all("?" not in e["message"] for e in probe_events), probe_events
    assert all("SECRET302" not in e["message"] for e in probe_events)


def test_logout_detail_and_progress_scrub_query_strings() -> None:
    """logout 477/486/496：emit 与 detail 都不含 '?'。"""

    class Portal(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/eportal/index.jsp":
                body = (
                    '<html><body><a href="/logout?wlanuserip=1.2.3.4&session=SECRET456">'
                    "退出登录</a></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/logout":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"<html><body>portal</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpd, thread = _serve(Portal)
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        # 成功分支（496）：detail = f"url={_detail_url(url)}"，emit 的 connect 已打码
        acc = Account(
            name="G3-logout",
            portal_url=f"{base}/eportal/index.jsp?wlanuserip=10.1.2.3&ticket=BASE999",
            username="u",
            password="p",
        )
        msgs: list[str] = []
        result = logout_mod.logout_account(
            acc,
            None,
            pause_seconds=0,
            on_progress=lambda stage, msg: msgs.append(msg),
            verify=False,
        )
        assert result["state"] == "success", result
        assert "?" not in result["detail"], result["detail"]
        assert "SECRET456" not in result["detail"]
        assert all("?" not in m for m in msgs), [m for m in msgs if "?" in m]
        assert any("打开门户查找注销入口（" in m for m in msgs)

        # 不支持分支（486）：final= 的地址同样不带查询串
        class NoLogout(_Quiet):
            def do_GET(self) -> None:  # noqa: N802
                if self.path.split("?", 1)[0] == "/eportal/index.jsp":
                    self.send_response(302)
                    self.send_header(
                        "Location", "/portal?wlanuserip=10.1.2.3&ticket=FINALSECRET"
                    )
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"<html><body>no logout link</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd2, thread2 = _serve(NoLogout)
        base2 = f"http://127.0.0.1:{httpd2.server_address[1]}"
        try:
            acc2 = Account(
                name="G3-logout2",
                portal_url=f"{base2}/eportal/index.jsp?ticket=BASE999",
                username="u",
                password="p",
            )
            result2 = logout_mod.logout_account(
                acc2, None, pause_seconds=0, verify=False
            )
            assert result2["state"] == "unsupported", result2
            assert "?" not in result2["detail"], result2["detail"]
            assert "FINALSECRET" not in result2["detail"]
        finally:
            _stop(httpd2, thread2)
    finally:
        _stop(httpd, thread)


def test_srun_progress_scrubs_base_url_query(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = srun_mod.SrunConfig(
        base_url="http://10.0.0.1/srun_portal_pc?ac_id=8&wlanuserip=1.2.3.4&theme=pro",
        username="u",
        password="p",
        ip="1.2.3.4",
    )
    msgs: list[str] = []
    monkeypatch.setattr(srun_mod, "get_challenge", lambda config: "challenge-token")
    monkeypatch.setattr(srun_mod, "_config_get", lambda config, url, params: {"ecode": "1"})
    monkeypatch.setattr(srun_mod, "interpret", lambda data: (True, "登录成功"))
    ok, _reason = srun_mod.srun_login(cfg, on_progress=lambda stage, msg: msgs.append(msg))
    assert ok is True
    assert any(m.startswith("正在向 ") for m in msgs)
    assert any("http://10.0.0.1/srun_portal_pc" in m for m in msgs)
    assert all("?" not in m for m in msgs), [m for m in msgs if "?" in m]


# ================================================================ login-protocols-3


def _make_logout_generic_tls_servers(cert_file: Path, key_file: Path):
    class PageHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/logout":
                self.send_response(302)
                self.send_header("Location", "/login")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = (
                '<html><body><a href="/logout?session=SECRET456">退出登录</a></body></html>'
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    httpsd = ThreadingHTTPServer(("127.0.0.1", 0), PageHandler)
    httpsd.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert_file), str(key_file))
    httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
    https_thread = threading.Thread(
        target=httpsd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    https_thread.start()
    https_port = httpsd.server_address[1]

    class RedirectHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{https_port}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd, thread = _serve(RedirectHandler)
    return httpd, thread, httpsd, https_thread


def test_logout_generic_retries_self_signed_https_after_http_redirect(
    shared_self_signed_cert: tuple[Path, Path],
) -> None:
    httpd, thread, httpsd, https_thread = _make_logout_generic_tls_servers(
        *shared_self_signed_cert
    )
    port = httpd.server_address[1]
    try:
        acc = Account(
            name="G3-tls",
            portal_url=f"http://127.0.0.1:{port}/eportal/index.jsp?wlanuserip=1.2.3.4",
            username="u",
            password="p",
        )
        msgs: list[str] = []
        result = logout_mod.logout_account(
            acc,
            None,
            pause_seconds=0,
            on_progress=lambda stage, msg: msgs.append(msg),
            verify=False,
        )
        assert result["state"] == "success", result
        assert any("跳过证书校验重试" in m for m in msgs), msgs
        assert "?" not in result["detail"], result["detail"]
        assert all("?" not in m for m in msgs), [m for m in msgs if "?" in m]
    finally:
        _stop(httpd, thread)
        _stop(httpsd, https_thread)


# ================================================================ monitor-concurrency-1


def _hop_handler(delay: float = 0.0):
    class Hop(_Quiet):
        hits = 0
        first_hit: threading.Event | None = None

        def do_GET(self) -> None:  # noqa: N802
            cls = type(self)
            cls.hits += 1
            if cls.first_hit is not None:
                cls.first_hit.set()
            if delay:
                time.sleep(delay)
            self.send_response(302)
            self.send_header("Location", f"/hop?n={cls.hits + 1}")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Hop


def test_capport_fetch_stop_returns_quickly_on_slow_redirect_chain() -> None:
    handler = _hop_handler(delay=0.2)
    hit = threading.Event()
    handler.first_hit = hit
    httpd, thread = _serve(handler)
    try:
        stop = threading.Event()
        box: dict[str, object] = {}

        def run() -> None:
            box["result"] = capport_mod.fetch(
                f"http://127.0.0.1:{httpd.server_address[1]}/start",
                timeout=6.0,
                stop=stop,
            )

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        assert hit.wait(3.0), "第一跳请求没有发出"
        stop.set()
        t0 = time.monotonic()
        worker.join(timeout=2.0)
        elapsed = time.monotonic() - t0
        assert not worker.is_alive(), "stop 置位后 capport.fetch 没有及时返回"
        assert elapsed < 1.0, f"stop 后 {elapsed:.2f}s 才返回"
        result = box["result"]
        assert isinstance(result, capport_mod.CapportResult)
        assert result.ok is False and "停止" in result.detail
        assert handler.hits <= 2, "stop 置位后不应继续跟跳"
    finally:
        _stop(httpd, thread)


def test_capport_fetch_caps_redirect_hops() -> None:
    handler = _hop_handler(delay=0.0)
    httpd, thread = _serve(handler)
    try:
        result = capport_mod.fetch(
            f"http://127.0.0.1:{httpd.server_address[1]}/start", timeout=3.0
        )
        # 审查 tests-quality-2：最后一轮（hop == MAX_REDIRECTS）仍收到 302 时走循环旁
        # 的「跳转超过上限」分支（不再是永远执行不到的 return）。
        assert result.ok is False and "跳转超过上限" in result.detail
        assert handler.hits == capport_mod.MAX_REDIRECTS + 1  # 起始 1 次 + 最多跟 5 跳
    finally:
        _stop(httpd, thread)


def test_capport_fetch_with_stop_already_set_sends_no_request() -> None:
    handler = _hop_handler(delay=0.0)
    httpd, thread = _serve(handler)
    try:
        stop = threading.Event()
        stop.set()
        result = capport_mod.fetch(
            f"http://127.0.0.1:{httpd.server_address[1]}/start", timeout=3.0, stop=stop
        )
        assert result.ok is False and "停止" in result.detail
        assert handler.hits == 0
    finally:
        _stop(httpd, thread)


# ================================================================ monitor-concurrency-2

_INTERFACES_OTHER = """\
系统上有 1 个接口:
    名称                   : WLAN
    状态                   : 已连接
    SSID                   : MyPhone
    BSSID                  : 00:11:22:33:44:55
"""


def test_connect_campus_wifi_stops_after_first_netsh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "windows")
    stop = threading.Event()
    calls: list[list[str]] = []

    def fake_run(args: list[str], timeout: float = 8.0, stop=None):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
            stop.set()  # 第一个 netsh（current_ssid）期间置位停止指令
            return True, _INTERFACES_OTHER
        return True, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake_run)
    check = wifi_mod.connect_campus_wifi(["CAMPUS"], connect_wait=5.0, stop=stop)
    assert check.ok is False and "停止" in check.detail
    assert len(calls) == 1, f"stop 置位后不应再发 netsh：{calls[1:]}"
    assert calls[0][:4] == ["netsh", "wlan", "show", "interfaces"]


def test_ensure_campus_wifi_stops_after_first_netsh(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "windows")
    stop = threading.Event()
    calls: list[list[str]] = []

    def fake_run(args: list[str], timeout: float = 8.0, stop=None):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
            stop.set()
            return True, _INTERFACES_OTHER
        return True, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake_run)
    check = wifi_mod.ensure_campus_wifi(["CAMPUS"], stop=stop)
    assert check.ok is False and "停止" in check.detail
    assert len(calls) == 1, calls


def test_monitor_wifi_auto_connect_chain_honors_stop(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wifi_mod, "_platform", lambda: "windows")
    stop = threading.Event()
    calls: list[list[str]] = []

    def fake_run(args: list[str], timeout: float = 8.0, stop=None):  # noqa: ANN001, ANN202
        calls.append(list(args))
        if args[:4] == ["netsh", "wlan", "show", "interfaces"]:
            stop.set()
            return True, _INTERFACES_OTHER
        return True, ""

    monkeypatch.setattr(wifi_mod, "_run_netsh", fake_run)
    acc = Account(
        name="G3-wifi",
        portal_url="http://10.0.0.1/eportal/index.jsp",
        username="u",
        password="p",
        extra_fields={"wifi_ssid": "CAMPUS", "wifi_auto_connect": "1"},
    )
    aid = store.add_account(acc)
    mon = monitor_mod.Monitor(store, interval=10)
    mon._stop = stop
    mon._thread = threading.current_thread()  # 让 _loop_stop_event() 返回 self._stop
    mon._check_network_identity(store.get_account(aid))
    assert len(calls) == 1, f"stop 置位后仍发出了后续 netsh：{calls[1:]}"
    assert store.list_events(limit=50) == []


# ================================================================ monitor-concurrency-3


def test_usage_balance_alert_fires_when_balance_first_appears(store: Store) -> None:
    store.set_setting("usage_alert_balance", 50)
    store.set_setting("usage_alert_used_gb", 1)
    aid = store.add_account(
        Account(name="A", portal_url="http://10.0.0.1/x", username="u", password="p")
    )
    first = usage_mod._finish_sample(
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": True,
                "online": True,
                "supported": True,
                "sum_bytes": 100,
                "user_balance": None,
            }
        ],
    )
    assert first["alerts"] == []
    second = usage_mod._finish_sample(
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": True,
                "online": True,
                "supported": True,
                "sum_bytes": 200,
                "user_balance": 10,
            }
        ],
    )
    assert [a["kind"] for a in second["alerts"]] == ["balance"], second["alerts"]
    third = usage_mod._finish_sample(
        store,
        [
            {
                "account_id": aid,
                "account_name": "A",
                "ok": True,
                "online": True,
                "supported": True,
                "sum_bytes": 300,
                "user_balance": 9,
            }
        ],
    )
    assert third["alerts"] == [], "首次告警之后同样低余额不应重复触发"


def test_usage_used_alert_fires_when_sum_bytes_first_appears(store: Store) -> None:
    store.set_setting("usage_alert_used_gb", 1)
    aid = store.add_account(
        Account(name="B", portal_url="http://10.0.0.1/x", username="u", password="p")
    )
    first = usage_mod._finish_sample(
        store,
        [
            {
                "account_id": aid,
                "account_name": "B",
                "ok": True,
                "online": True,
                "supported": True,
                "sum_bytes": None,
                "user_balance": 100,
            }
        ],
    )
    assert first["alerts"] == []
    second = usage_mod._finish_sample(
        store,
        [
            {
                "account_id": aid,
                "account_name": "B",
                "ok": True,
                "online": True,
                "supported": True,
                "sum_bytes": int(2 * 1024**3),
                "user_balance": 90,
            }
        ],
    )
    assert [a["kind"] for a in second["alerts"]] == ["used"], second["alerts"]
