"""经典 ACSetting ePortal（华为 AC / 旧版）登录测试：本地假门户。"""

from __future__ import annotations

import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import eportal, portal
from campusnet.probe import ProbeResult
from campusnet.storage import Account


class _EportalHandler(BaseHTTPRequestHandler):
    response = "<script>Msg=00;time=0;msga=''</script>"
    response_status = 200
    redirect_location = ""
    seen_query: dict = {}
    seen_body: dict = {}
    seen_referer = ""
    seen_get_paths: list = []

    def _send_body(self, status: int, body: str) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        if status in (301, 302, 303, 307, 308) and type(self).redirect_location:
            self.send_header("Location", type(self).redirect_location)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        type(self).seen_query = {
            k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()
        }
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8")
        type(self).seen_body = {
            k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()
        }
        type(self).seen_referer = self.headers.get("Referer", "")
        self._send_body(type(self).response_status, type(self).response)

    def do_GET(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        type(self).seen_get_paths.append(parsed.path)
        if parsed.path == "/landing":
            # 302 重定向落点：再回一份成功应答
            self._send_body(200, "<script>Msg=00;time=0;msga=''</script>")
            return
        self._send_body(type(self).response_status, type(self).response)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def eportal_server():
    handler = type(
        "H",
        (_EportalHandler,),
        {
            "response": "<script>Msg=00;time=0;msga=''</script>",
            "response_status": 200,
            "redirect_location": "",
            "seen_query": {},
            "seen_body": {},
            "seen_referer": "",
            "seen_get_paths": [],
        },
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", handler
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_origins_with_explicit_port_only_tries_it() -> None:
    assert eportal._origins("http://10.0.0.1:801/eportal/") == ["http://10.0.0.1:801"]
    assert eportal._origins("https://portal.edu/") == [
        "https://portal.edu",
        "https://portal.edu:801",
        "https://portal.edu:803",
    ]
    assert eportal._origins("ftp://x/") == []
    assert eportal._origins("") == []


@pytest.mark.parametrize(
    "text,expected",
    [
        ("<script>Msg=00;time=0;msga=''</script>", ("success", "认证成功")),
        ("Msg=0;msga='ok'", ("success", "ok")),
        ("<script>Msg=01;time=1;msga='密码错误'</script>", ("failed", "[01] 密码错误")),
        ("Msg=02;msga=''", ("failed", "认证失败（Msg=02）")),
        ("<html>该用户已经在线</html>", ("already_online", "该 IP 已经在线")),
        ("无法获取用户认证账号", ("failed", "接口未收到账号参数（该门户可能需要其它字段）")),
        ("<title>认证成功</title>", ("success", "认证成功")),
        ("<html>nope</html>", ("failed", "HTTP 200 未识别响应")),
    ],
)
def test_interpret(text: str, expected: tuple[str, str]) -> None:
    assert eportal.interpret(text, 200) == expected


def test_login_sends_acsetting_query_and_body(eportal_server) -> None:  # noqa: ANN001
    base, handler = eportal_server
    stages: list[str] = []
    state, message, detail = eportal.login(
        f"{base}/eportal/?c=ACSetting&a=Login",
        "20240001",
        "secret-pw",
        ip="10.0.0.9",
        mac="aa:bb:cc:dd:ee:ff",
        options={"R1": "1", "R3": "0", "para": "30"},
        timeout=5,
        on_progress=lambda s, m: stages.append(s),
    )
    assert state == "success", message
    assert "origin=" in detail and "ip=10.0.0.9" in detail
    q = handler.seen_query
    assert q["c"] == "ACSetting" and q["a"] == "Login"
    assert q["protocol"] == "http:" and q["iTermType"] == "1"
    assert q["wlanuserip"] == "10.0.0.9" and q["ip"] == "10.0.0.9"
    assert q["mac"] == "AABBCCDDEEFF"
    assert q["loginMethod"] == "1" and q["enAdvert"] == "0" and q["queryACIP"] == "0"
    assert q["hostname"] == "127.0.0.1" and q["wlanacip"] == "127.0.0.1"
    body = handler.seen_body
    assert body["DDDDD"] == "20240001"
    assert body["upass"] == "secret-pw"
    assert body["R1"] == "1" and body["R3"] == "0" and body["para"] == "30"
    assert body["R2"] == "" and body["R6"] == "0" and body["0MKKey"] == "123456"
    assert body["buttonClicked"] == "" and body["redirect_url"] == "" and body["err_flag"] == ""
    assert handler.seen_referer == f"{base}/"
    assert "connect" in stages and "done" in stages


def test_login_failure_reports_portal_reason(eportal_server) -> None:  # noqa: ANN001
    base, handler = eportal_server
    handler.response = "<script>Msg=01;time=0;msga='密码错误'</script>"
    state, message, _ = eportal.login(
        f"{base}/eportal/", "u", "bad", ip="10.0.0.9", mac="aabbccddeeff", timeout=5
    )
    assert state == "failed" and "密码错误" in message


def test_login_already_online(eportal_server) -> None:  # noqa: ANN001
    base, handler = eportal_server
    handler.response = "<script>Msg=01;msga='该用户已经在线'</script>"
    state, _, _ = eportal.login(
        f"{base}/eportal/", "u", "p", ip="10.0.0.9", mac="aabbccddeeff", timeout=5
    )
    assert state == "already_online"


def test_login_unreachable_returns_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(eportal, "_request", lambda *a, **k: (0, ""))
    state, message, _ = eportal.login(
        "http://10.0.0.1:801/eportal/", "u", "p", ip="10.0.0.9", mac="aabbccddeeff", timeout=1
    )
    assert state == "error" and "连不上" in message


def test_portal_eportal_login_dispatch(monkeypatch: pytest.MonkeyPatch, store) -> None:  # noqa: ANN001
    acc = Account(
        name="e", portal_url="http://10.0.0.1/eportal/?c=ACSetting&a=Login",
        username="u", password="p", login_mode="eportal",
    )
    monkeypatch.setattr(
        eportal, "login", lambda *a, **k: ("success", "认证成功", "origin=x")
    )
    monkeypatch.setattr(
        portal.probe_mod, "probe", lambda *a, **k: ProbeResult(True, "online", "ok", "")
    )
    assert portal._login_by_mode("eportal", acc, store=store).state == "success"


def test_portal_eportal_login_terminal_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    acc = Account(
        name="e", portal_url="http://10.0.0.1/eportal/?c=ACSetting&a=Login",
        username="u", password="p", login_mode="eportal",
    )
    monkeypatch.setattr(eportal, "login", lambda *a, **k: ("failed", "密码错误", ""))
    result = portal._login_by_mode("eportal", acc)
    assert result.state == "failed" and result.terminal is True


def test_login_by_mode_auto_does_not_include_auto() -> None:
    assert "auto" not in portal._AUTO_LOGIN_MODES
    assert "eportal" in portal._AUTO_LOGIN_MODES


def test_auto_candidates_prefer_eportal_for_acsetting() -> None:
    acc = Account(
        name="a", portal_url="http://10.0.0.1/eportal/?c=ACSetting&a=Login",
        username="u", password="p", login_mode="auto",
    )
    page = "<script>Msg=00;msga=''</script><input name='DDDDD'><input name='upass'>"
    modes = portal._auto_mode_candidates(acc, page, acc.portal_url)
    assert modes == ["eportal", "http"]


# ---------- 302 跳转提示（wlanuserip / wlanacip / wlanacname / mac） ----------


def test_login_uses_redirect_hints_from_options(eportal_server) -> None:  # noqa: ANN001
    base, handler = eportal_server
    state, message, _ = eportal.login(
        f"{base}/eportal/",
        "u",
        "p",
        options={
            "wlanuserip": "10.5.6.7",
            "wlanacip": "10.5.0.1",
            "wlanacname": "AC-1",
            "mac": "11:22:33:44:55:66",
        },
        ip="10.0.0.9",
        mac="aabbccddeeff",
        timeout=5,
    )
    assert state == "success", message
    q = handler.seen_query
    assert q["wlanuserip"] == "10.5.6.7" and q["ip"] == "10.5.6.7"
    assert q["wlanacip"] == "10.5.0.1" and q["wlanacname"] == "AC-1"
    assert q["mac"] == "112233445566"


def test_eportal_login_merges_redirect_hints(monkeypatch: pytest.MonkeyPatch, store) -> None:  # noqa: ANN001
    portal._PAGE_HINTS.clear()
    try:
        portal.remember_redirect_hints(
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.7.7.7&wlanacip=10.7.0.1"
            "&wlanacname=AC-Hint&mac=aa-bb-cc-dd-ee-ff"
        )
        acc = Account(
            name="e",
            portal_url="http://10.0.0.1/eportal/",
            username="u",
            password="p",
            login_mode="eportal",
        )
        seen: dict = {}

        def fake_login(base, user, pw, **kwargs):  # noqa: ANN001, ARG001
            seen.update(kwargs)
            seen["base"] = base
            return ("success", "认证成功", "")

        monkeypatch.setattr(eportal, "login", fake_login)
        monkeypatch.setattr(
            portal.probe_mod, "probe", lambda *a, **k: ProbeResult(True, "online", "ok", "")
        )
        assert portal.eportal_login(acc, store=store).state == "success"
        opts = seen["options"]
        assert opts["wlanuserip"] == "10.7.7.7" and opts["wlanacname"] == "AC-Hint"
        assert seen["ip"] == "10.7.7.7" and seen["mac"] == "aa-bb-cc-dd-ee-ff"

        # 附加字段覆盖跳转提示
        acc.extra_fields = {"wlanuserip": "10.9.9.9"}
        portal.eportal_login(acc, store=store)
        assert seen["options"]["wlanuserip"] == "10.9.9.9"
    finally:
        portal._PAGE_HINTS.clear()


def test_eportal_login_explicit_ip_overrides_redirect_hint(
    monkeypatch: pytest.MonkeyPatch, store
) -> None:  # noqa: ANN001
    portal._PAGE_HINTS.clear()
    try:
        portal.remember_redirect_hints(
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.7.7.7&wlanacname=AC"
        )
        acc = Account(
            name="e",
            portal_url="http://10.0.0.1/eportal/",
            username="u",
            password="p",
            login_mode="eportal",
            extra_fields={"ip": "10.9.9.9"},
        )
        seen: dict = {}

        def fake_login(base, user, pw, **kwargs):  # noqa: ANN001, ARG001
            seen.update(kwargs)
            return ("success", "ok", "")

        monkeypatch.setattr(eportal, "login", fake_login)
        monkeypatch.setattr(
            portal.probe_mod, "probe", lambda *a, **k: ProbeResult(True, "online", "ok", "")
        )
        portal.eportal_login(acc, store=store)
        assert seen["ip"] == "10.9.9.9"
        assert "wlanuserip" not in seen["options"]
        assert seen["options"]["wlanacname"] == "AC"
    finally:
        portal._PAGE_HINTS.clear()


def test_eportal_login_explicit_user_ip_overrides_redirect_hint(
    monkeypatch: pytest.MonkeyPatch, store
) -> None:  # noqa: ANN001
    """user_ip 是 ip 的别名：显式写了也要覆盖抓到的 wlanuserip 并真正传给登录（审查 P2-18）。"""
    portal._PAGE_HINTS.clear()
    try:
        portal.remember_redirect_hints(
            "http://10.0.0.1/eportal/index.jsp?wlanuserip=10.7.7.7&wlanacname=AC"
        )
        acc = Account(
            name="e",
            portal_url="http://10.0.0.1/eportal/",
            username="u",
            password="p",
            login_mode="eportal",
            extra_fields={"user_ip": "10.8.8.8"},
        )
        seen: dict = {}

        def fake_login(base, user, pw, **kwargs):  # noqa: ANN001, ARG001
            seen.update(kwargs)
            return ("success", "ok", "")

        monkeypatch.setattr(eportal, "login", fake_login)
        monkeypatch.setattr(
            portal.probe_mod, "probe", lambda *a, **k: ProbeResult(True, "online", "ok", "")
        )
        portal.eportal_login(acc, store=store)
        assert seen["ip"] == "10.8.8.8"
        assert "wlanuserip" not in seen["options"]
        assert seen["options"]["ip"] == "10.8.8.8"
        assert seen["options"]["wlanacname"] == "AC"
    finally:
        portal._PAGE_HINTS.clear()


def test_eportal_login_http_500_reports_failed(eportal_server) -> None:  # noqa: ANN001
    """门户回 500 时 _request 的 HTTPError 分支不能抛异常，要折成失败（审查 P2-51）。"""
    base, handler = eportal_server
    handler.response_status = 500
    handler.response = "internal error"
    state, message, _ = eportal.login(
        f"{base}/eportal/", "u", "p", ip="10.0.0.9", mac="aabbccddeeff", timeout=5
    )
    assert state == "failed" and "500" in message


def test_eportal_login_follows_302_to_success(eportal_server) -> None:  # noqa: ANN001
    """ACSetting 响应 302 时跟随 Location 落到 landing 页再判结果（审查 P2-51）。"""
    base, handler = eportal_server
    handler.response_status = 302
    handler.redirect_location = "/landing"
    state, message, detail = eportal.login(
        f"{base}/eportal/", "u", "p", ip="10.0.0.9", mac="aabbccddeeff", timeout=5
    )
    assert state == "success", message
    assert "/landing" in handler.seen_get_paths
    assert handler.seen_body.get("DDDDD") == "u"


def test_request_unreachable_returns_zero() -> None:
    """_request 的 URLError/OSError 分支：连不上返回 (0, '') 而不是抛异常（审查 P2-51）。

    tests-quality-6：不真连 127.0.0.1 的死端口——Windows 连接被拒要等 ~1s。
    """
    import urllib.error

    class _RefusedOpener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN201
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

    status, text = eportal._request(_RefusedOpener(), "http://127.0.0.1:1/eportal/", timeout=1)
    assert status == 0 and text == ""


def test_request_http_exception_returns_zero() -> None:
    """_request 遇 http.client.HTTPException（BadStatusLine 等）折成 (0, '')（审查 login-protocols-4）。"""
    import http.client

    class _BoomOpener:
        def open(self, *a, **k):  # noqa: ANN002, ANN003
            raise http.client.BadStatusLine("garbage")

    status, text = eportal._request(_BoomOpener(), "http://10.0.0.1/eportal/", timeout=1)
    assert status == 0 and text == ""


# ---------- 审查 review5 login-protocols-3：stop 传进 origin 循环 ----------


def test_login_stops_between_origins(monkeypatch) -> None:
    """第一个 origin 请求期间置位 stop：不再试 801/803 剩下的两个 origin。"""
    stop = threading.Event()
    calls: list[str] = []

    def fake_request(opener, url, data=None, referer="", timeout=15.0):  # noqa: ANN001
        calls.append(url)
        stop.set()
        return 200, "Msg=01;msga='x'"

    monkeypatch.setattr(eportal, "_request", fake_request)
    state, message, _detail = eportal.login(
        "http://10.0.0.1/eportal/", "u", "p", timeout=2.0, stop=stop
    )
    assert state == "error" and "停止指令" in message
    assert len(calls) == 1


def test_login_preset_stop_skips_all_requests(monkeypatch) -> None:
    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(
        eportal, "_request", lambda *a, **k: pytest.fail("stop 已置位不该发请求")
    )
    state, message, _detail = eportal.login(
        "http://10.0.0.1/eportal/", "u", "p", timeout=2.0, stop=stop
    )
    assert state == "error" and "停止指令" in message
