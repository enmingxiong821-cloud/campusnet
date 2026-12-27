"""经典 ACSetting ePortal（华为 AC / 旧版）登录测试：本地假门户。"""

from __future__ import annotations

import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from campusnet import eportal, portal
from campusnet.portal import LoginResult
from campusnet.probe import ProbeResult
from campusnet.storage import Account


class _EportalHandler(BaseHTTPRequestHandler):
    response = "<script>Msg=00;time=0;msga=''</script>"
    seen_query: dict = {}
    seen_body: dict = {}
    seen_referer = ""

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
        body = type(self).response.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def eportal_server():
    handler = type(
        "H",
        (_EportalHandler,),
        {
            "response": "<script>Msg=00;time=0;msga=''</script>",
            "seen_query": {},
            "seen_body": {},
            "seen_referer": "",
        },
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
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
