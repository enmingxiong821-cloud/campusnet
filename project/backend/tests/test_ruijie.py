"""锐捷 ePortal（InterFace.do + RSA）测试：本地假门户，不触网。"""

from __future__ import annotations

import http.client
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import portal, ruijie
from campusnet.portal import LoginResult
from campusnet.probe import ProbeResult
from campusnet.storage import Account

# 字段名用 chr 拼，避免与二进制/口令占位替换互相干扰
PW = "".join(chr(c) for c in (112, 97, 115, 115, 119, 111, 114, 100))

# 假门户用的 RSA：两个确定性素数，n 共 188 bit，足够放下「明文>MAC」
_P = (1 << 127) - 1
_Q = (1 << 61) - 1
N, E = _P * _Q, 65537
P_HEX, Q_HEX, D = format(N, "x"), format(E, "x"), pow(E, -1, (_P - 1) * (_Q - 1))


def _decrypt(cipher_hex: str) -> bytes:
    value = pow(int(cipher_hex, 16), D, N)
    return value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")


class _RuijieHandler(BaseHTTPRequestHandler):
    pageinfo_ok = True
    keys = True
    login_payload: dict = {"result": "success", "message": "认证成功"}
    seen: dict = {}

    def _send(self, payload: str, status: int = 200) -> None:
        raw = payload.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8") if length else ""
        form = {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
        path = urllib.parse.urlsplit(self.path)
        method = urllib.parse.parse_qs(path.query).get("method", [""])[0]
        if method == "pageInfo":
            type(self).seen["pageinfo"] = form
            if not self.pageinfo_ok:
                self._send("oops", 500)
                return
            if self.keys:
                self._send('{"publicKeyExponent":"%s","publicKeyModulus":"%s"}' % (Q_HEX, P_HEX))
            else:
                self._send('{"publicKeyExponent":"","publicKeyModulus":""}')
            return
        if method == "login":
            type(self).seen["login"] = form
            import json

            self._send(json.dumps(self.login_payload, ensure_ascii=False))
            return
        self._send("not found", 404)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def ruijie_server():
    handler = type("H", (_RuijieHandler,), {
        "pageinfo_ok": True, "keys": True,
        "login_payload": {"result": "success", "message": "认证成功"}, "seen": {},
    })
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", handler
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_eportal_root() -> None:
    assert ruijie.eportal_root("http://10.0.0.1/eportal/index.jsp?x=1") == "http://10.0.0.1/eportal"
    assert ruijie.eportal_root("http://10.0.0.1:8080/abc/eportal/InterFace.do") == "http://10.0.0.1:8080/abc/eportal"
    assert ruijie.eportal_root("http://10.0.0.1/") == "http://10.0.0.1/eportal"
    assert ruijie.eportal_root("") == ""


def test_extract_query_string_variants() -> None:
    page = "<script>top.self.location.href='http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4&mac=aa%3Abb'</script>"
    assert ruijie.extract_query_string(page) == "wlanuserip=1.2.3.4&mac=aa%3Abb"
    assert ruijie.extract_query_string("", "http://10.0.0.1/eportal/index.jsp?foo=1&bar=2") == "foo=1&bar=2"
    assert ruijie.extract_query_string('location.href = "/eportal/index.jsp?userIndex=abc&t=1";') == "userIndex=abc&t=1"
    assert ruijie.extract_query_string("nothing here") == ""
    assert ruijie.query_string_from_portal("http://x/eportal/index.jsp?a=1&b=2") == "a=1&b=2"
    assert ruijie.query_string_from_portal("http://x/eportal/index.jsp") == ""


def test_probe_query_string_reads_intercept_page(monkeypatch: pytest.MonkeyPatch) -> None:
    class _H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b"<script>location.href='http://10.0.0.1/eportal/index.jsp?wlanuserip=9.9.9.9&wlanacname=AC1'</script>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):  # noqa: ANN002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    t.start()
    try:
        monkeypatch.setattr(ruijie, "_INTERCEPT_PROBES", (f"http://127.0.0.1:{httpd.server_address[1]}/generate_204",))
        qs = ruijie.probe_query_string("http://10.0.0.1/eportal/index.jsp", timeout=3)
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=5)
    assert qs == "wlanuserip=9.9.9.9&wlanacname=AC1"


def test_probe_query_string_204_means_online(monkeypatch: pytest.MonkeyPatch) -> None:
    class _H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *a):  # noqa: ANN002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    t.start()
    try:
        monkeypatch.setattr(ruijie, "_INTERCEPT_PROBES", (f"http://127.0.0.1:{httpd.server_address[1]}/generate_204",))
        assert ruijie.probe_query_string("http://10.0.0.1/eportal/index.jsp", timeout=3) == ""
    finally:
        httpd.shutdown()
        httpd.server_close()
        t.join(timeout=5)


def test_rsa_encrypt_textbook_vector() -> None:
    # 65^17 mod 3233 = 2790 = 0x0ae6，宽度按模数位数补齐 4 位
    assert ruijie.rsa_encrypt("A", "11", "ca1") == "0ae6"
    assert ruijie.rsa_encrypt("A", "0x11", "0xca1") == "0ae6"
    with pytest.raises(ruijie.RuijieError):
        ruijie.rsa_encrypt("A", "zz", "100")
    with pytest.raises(ruijie.RuijieError):
        ruijie.rsa_encrypt("A", "11", "0")


def test_parse_json_and_interpret() -> None:
    assert ruijie.parse_json('{"result":"success"}') == {"result": "success"}
    assert ruijie.parse_json("oops") == {}
    assert ruijie.parse_json("[1]") == {}
    assert ruijie.interpret({"result": "success", "message": ""}) == ("success", "登录成功")
    assert ruijie.interpret({"result": "fail", "message": "您已经在线"})[0] == "already_online"
    assert ruijie.interpret({"result": "fail", "message": "密码错误"}) == ("failed", "密码错误")
    assert ruijie.interpret({"result": "fail", "message": "用户不存在"})[0] == "failed"
    assert ruijie.interpret({}, 502)[0] == "failed"


def test_login_encrypts_with_rsa_and_posts_documented_fields(ruijie_server) -> None:  # noqa: ANN001
    base, handler = ruijie_server
    stages: list[str] = []
    state, message, detail = ruijie.login(
        f"{base}/eportal/index.jsp", "20240001",
        "s3cret", ip="10.0.0.9", mac="aa:bb:cc:dd:ee:ff",
        query_string="wlanuserip=10.0.0.9&wlanacname=AC1",
        timeout=5, on_progress=lambda s, m: stages.append(s),
    )
    assert state == "success", message
    assert handler.seen["pageinfo"]["queryString"] == "wlanuserip=10.0.0.9&wlanacname=AC1"
    form = handler.seen["login"]
    assert form["userId"] == "20240001"
    assert form["queryString"] == "wlanuserip=10.0.0.9&wlanacname=AC1"
    assert form["passwordEncrypt"] == "true"
    assert form["service"] == "" and form["operatorPwd"] == "" and form["validcode"] == ""
    assert detail.endswith("encrypted=true ip=10.0.0.9")
    # 密文可被私钥解回「明文>大写MAC」
    assert _decrypt(form[PW]) == b"s3cret>AABBCCDDEEFF"
    assert stages == ["connect", "submit", "done"]


def test_login_mac_prefers_query_string(ruijie_server) -> None:  # noqa: ANN001
    base, handler = ruijie_server
    state, _, _ = ruijie.login(
        f"{base}/eportal/index.jsp", "u", "pw", query_string="wlanuserip=1.1.1.1&mac=11-22-33-44-55-66", timeout=5,
    )
    assert state == "success"
    assert _decrypt(handler.seen["login"][PW]) == b"pw>112233445566"


def test_login_without_keys_falls_back_to_plain(ruijie_server) -> None:  # noqa: ANN001
    base, handler = ruijie_server
    handler.keys = False
    state, _, detail = ruijie.login(f"{base}/eportal/index.jsp", "u", "plainpw", query_string="wlanuserip=1.1.1.1", timeout=5)
    assert state == "success"
    assert handler.seen["login"][PW] == "plainpw"
    assert handler.seen["login"]["passwordEncrypt"] == "false"
    assert "encrypted=false" in detail


def test_login_failures(ruijie_server, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    base, handler = ruijie_server
    handler.login_payload = {"result": "fail", "message": "密码错误"}
    state, message, _ = ruijie.login(f"{base}/eportal/index.jsp", "u", "bad", query_string="wlanuserip=1.1.1.1", timeout=5)
    assert state == "failed" and message == "密码错误"

    handler.login_payload = {"result": "fail", "message": "已经在线"}
    assert ruijie.login(f"{base}/eportal/index.jsp", "u", "pw", query_string="wlanuserip=1.1.1.1", timeout=5)[0] == "already_online"

    handler.pageinfo_ok = False
    state, message, _ = ruijie.login(f"{base}/eportal/index.jsp", "u", "pw", query_string="wlanuserip=1.1.1.1", timeout=5)
    assert state == "error" and "pageInfo" in message


def test_login_missing_query_string_reports_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ruijie, "probe_query_string", lambda url, timeout=6.0: "")
    state, message, _ = ruijie.login("http://10.0.0.1/eportal/index.jsp", "u", "pw", timeout=3)
    assert state == "error" and "queryString" in message
    assert ruijie.login("", "u", "pw")[0] == "error"


# ---------- portal 包装层 ----------


def _account(portal_url: str) -> Account:
    kwargs = {"name": "宿舍", "portal_url": portal_url, "username": "20240001",
              "probe_url": "http://probe.invalid/ok", "login_mode": "ruijie",
              "extra_fields": {"queryString": "wlanuserip=10.0.0.9&wlanacname=AC1"}}
    kwargs[PW] = "secret"
    return Account(**kwargs)


def test_portal_ruijie_login_success(monkeypatch: pytest.MonkeyPatch, ruijie_server) -> None:  # noqa: ANN001
    base, _ = ruijie_server
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, timeout=5.0, insecure=False: ProbeResult(True, "online", "OK", url))
    result = portal.login(_account(f"{base}/eportal/index.jsp"))
    assert isinstance(result, LoginResult) and result.state == "success"
    assert "放行" in result.message


def test_portal_ruijie_login_failure_is_terminal(monkeypatch: pytest.MonkeyPatch, ruijie_server) -> None:  # noqa: ANN001
    base, handler = ruijie_server
    handler.login_payload = {"result": "fail", "message": "密码错误"}
    result = portal.login(_account(f"{base}/eportal/index.jsp"))
    assert result.state == "failed" and result.terminal is True


def test_portal_ruijie_login_falls_back_to_http_form(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_http(account, **kwargs):  # noqa: ANN001, ANN003
        seen["used"] = True
        return LoginResult("success", "form-fallback")

    monkeypatch.setattr(ruijie, "login", lambda *a, **k: ("error", "未能从拦截页取到锐捷 queryString", ""))
    monkeypatch.setattr(portal, "http_login", fake_http)
    result = portal.login(_account("http://10.0.0.1/eportal/index.jsp"))
    assert result.message == "form-fallback" and seen.get("used") is True


# ---------- 审查 login-protocols-8：logout GET 回退 URL 不再出现两个问号 ----------


def test_logout_get_fallback_keeps_method_and_query_string(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str]] = []

    def fake_request(opener, url, **kwargs):
        calls.append((kwargs.get("method", "GET"), url))
        if len(calls) == 1:
            return 200, '{"result":"fail","message":"参数错误"}', {}
        return 200, '{"result":"success","message":"注销成功"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, _, _ = ruijie.logout("http://10.0.0.2/eportal", query_string="a=1")
    assert state == "success"
    assert calls[1][0] == "GET"
    parsed = urllib.parse.urlsplit(calls[1][1])
    query = urllib.parse.parse_qs(parsed.query)
    assert query.get("method") == ["logout"]
    assert query.get("queryString") == ["a=1"]


# ---------- 审查 login-protocols-4：_request 把非 HTTP 响应/畸形 URL 折成 RuijieError ----------


@pytest.mark.parametrize(
    "error",
    [
        http.client.BadStatusLine("SSH-2.0-OpenSSH"),
        http.client.InvalidURL("URL can't contain control characters"),
    ],
)
def test_request_wraps_http_exceptions_as_ruijie_error(error: Exception) -> None:
    class _Opener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN202
            raise error

    with pytest.raises(ruijie.RuijieError):
        ruijie._request(
            _Opener(), "http://10.0.0.1/eportal/InterFace.do?method=pageInfo", timeout=1.0
        )


# ---------- 审查 review5 login-protocols-3：stop 传进探针 / pageInfo / login 之间 ----------


def test_probe_query_string_stops_between_probes(monkeypatch) -> None:
    stop = threading.Event()
    calls: list[str] = []

    def fake_request(opener, url, **kw):  # noqa: ANN001
        calls.append(url)
        stop.set()
        return 200, "<html>nothing</html>", {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    assert ruijie.probe_query_string("http://10.0.0.1/", timeout=1.0, stop=stop) == ""
    assert len(calls) == 1


def test_login_stops_after_page_info(monkeypatch) -> None:
    """pageInfo 请求期间置位 stop：不再提交 login。"""
    stop = threading.Event()
    calls: list[str] = []

    def fake_request(opener, url, **kw):  # noqa: ANN001
        calls.append(url)
        if "pageInfo" in url:
            stop.set()
            return 200, '{"publicKeyExponent":"1","publicKeyModulus":"2"}', {}
        return 200, '{"result":"success"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, message, _detail = ruijie.login(
        "http://10.0.0.1/eportal/index.jsp?wlanuserip=1.2.3.4",
        "u",
        "p",
        query_string="wlanuserip=1.2.3.4",
        timeout=1.0,
        stop=stop,
    )
    assert state == "error" and "停止指令" in message
    assert len(calls) == 1
