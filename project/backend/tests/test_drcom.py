"""Dr.COM 新版 ePortal（rcn 一次性令牌）登录测试：本地假门户。"""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import drcom, portal
from campusnet.portal import LoginResult
from campusnet.probe import ProbeResult
from campusnet.storage import Account


class _DrcomHandler(BaseHTTPRequestHandler):
    rcn = "RCN-TEST-1"
    login_ok = True
    rcn_mismatch = False
    legacy = False
    no_config = False
    # 旧式表单型 Dr.COM：没有 portal/login 的 JSON 接口，POST 回一整页 HTML 登录表单
    form_portal = False
    seen_config = 0
    seen_login: dict = {}

    def _send(self, payload: str, status: int = 200, content_type: str = "application/json; charset=utf-8") -> None:
        raw = payload.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/eportal/portal/page/loadConfig"):
            type(self).seen_config += 1
            if type(self).no_config:
                self._send("<html>no config here</html>")
                return
            self._send("dr1003(" + json.dumps({"code": 1, "data": {"rcn": self.rcn}}) + ")")
        else:
            self._send("not found", 404)

    def do_POST(self):  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        type(self).seen_login = query
        if parsed.path.endswith("/eportal/portal/login"):
            if type(self).form_portal:
                self._send(
                    '<html><body><form action="/eportal/portal/login" method="post">'
                    '<input name="DDDDD" type="text">'
                    '<input name="password" name="upass">'
                    "</form></body></html>",
                    200,
                    content_type="text/html; charset=utf-8",
                )
                return
            elif type(self).legacy:
                payload = (
                    {"result": 1, "msg": "认证成功"}
                    if type(self).login_ok
                    else {"result": 0, "msg": "账号或密码错误"}
                )
            elif type(self).rcn_mismatch or query.get("rcn") != self.rcn:
                payload = {"result": 0, "msg": "当前页面已超时，请重新刷新页面"}
            elif not self.login_ok:
                payload = {"result": 0, "msg": "Radius检查账号/密码无效！"}
            else:
                payload = {"result": 1, "msg": "登录成功"}
            self._send("dr1003(" + json.dumps(payload, ensure_ascii=False) + ")")
        else:
            self._send("not found", 404)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def drcom_server():
    handler = type("H", (_DrcomHandler,), {"rcn": "RCN-TEST-1", "login_ok": True,
                                           "rcn_mismatch": False, "legacy": False,
                                           "no_config": False, "form_portal": False,
                                           "seen_config": 0, "seen_login": {}})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", handler
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def test_eportal_root_keeps_prefix_and_port() -> None:
    assert drcom.eportal_root("http://10.10.31.5:801/eportal/portal/login?x=1") == "http://10.10.31.5:801/eportal"
    assert drcom.eportal_root("http://10.10.31.5/eportal/index.jsp") == "http://10.10.31.5/eportal"
    assert drcom.eportal_root("http://10.10.31.5/login") == "http://10.10.31.5/eportal"
    assert drcom.eportal_root("") == ""


def test_parse_json_body_variants() -> None:
    assert drcom.parse_json_body('dr1003({"result":1})') == {"result": 1}
    assert drcom.parse_json_body('{"result":0,"ret_code":2}') == {"result": 0, "ret_code": 2}
    assert drcom.parse_json_body("junk") == {}
    assert drcom.parse_json_body("[1,2]") == {}
    assert drcom.parse_json_body("") == {}


def test_interpret_states() -> None:
    assert drcom.interpret({"result": 1}) == ("success", "登录成功")
    assert drcom.interpret({"result": 0, "msg": "IP: 1.2.3.4 已经在线！", "ret_code": 2})[0] == "already_online"
    assert drcom.interpret({"result": 0, "msg": "当前页面已超时，请重新刷新页面"}) == ("failed", "rcn 令牌过期或缺失，需重新取令牌")
    assert drcom.interpret({"result": 0, "msg": "Radius检查账号/密码无效！"}) == ("failed", "账号或密码错误")
    assert drcom.interpret({"result": 0, "msg": "AC认证失败"}) == ("failed", "账号不存在或运营商后缀不对")
    assert drcom.interpret({"result": 0, "msg": "策略检查完成：请勿共享"})[0] == "failed"
    assert drcom.interpret({}, "raw body")[0] == "failed"


def test_login_success_sends_rcn_and_documented_params(drcom_server) -> None:  # noqa: ANN001
    base, handler = drcom_server
    stages: list[str] = []
    state, message, detail = drcom.login(
        f"{base}/eportal/portal/login", "20240001@unicom", "secret-pw",
        ip="10.0.0.9", mac="aa:bb:cc:dd:ee:ff", timeout=5, on_progress=lambda s, m: stages.append(s),
    )
    assert state == "success", message
    assert handler.seen_config == 1
    q = handler.seen_login
    assert q["rcn"] == "RCN-TEST-1"
    assert q["user_account"] == "20240001@unicom"
    assert q["user_" + "password"] == "secret-pw"
    assert q["wlan_user_ip"] == "10.0.0.9"
    assert q["wlan_user_mac"] == "AABBCCDDEEFF"
    assert q["login_method"] == "1"
    assert q["jsVersion"] == "4.1.3"
    assert q["terminal_type"] == "1"
    assert q["lang"] == "zh-cn"
    assert q["is_page"] == "1" and q["is_page_new"] == "1234"
    assert q["callback"] == "dr1003"
    assert 500 <= int(q["v"]) <= 10499
    assert "connect" in stages and "submit" in stages and "done" in stages
    assert "encrypted" not in detail


def test_login_wrong_password_is_failed(drcom_server) -> None:  # noqa: ANN001
    base, handler = drcom_server
    handler.login_ok = False
    state, message, _ = drcom.login(f"{base}/eportal/portal/login", "u", "p", ip="10.0.0.9", mac="aabbccddeeff", timeout=5)
    assert state == "failed" and message == "账号或密码错误"


def test_login_expired_rcn(drcom_server) -> None:  # noqa: ANN001
    base, handler = drcom_server
    handler.rcn_mismatch = True
    state, message, _ = drcom.login(f"{base}/eportal/portal/login", "u", "p", ip="10.0.0.9", mac="aabbccddeeff", timeout=5)
    assert state == "failed" and "rcn" in message


def test_login_without_rcn_falls_back_to_legacy_jsonp(drcom_server) -> None:  # noqa: ANN001
    """旧版 ePortal 没 loadConfig/rcn：直接打 portal/login 也要能登录。"""
    base, handler = drcom_server
    handler.no_config = True
    handler.legacy = True
    stages: list[str] = []
    state, message, detail = drcom.login(
        f"{base}/eportal/portal/login", "20240001", "secret-pw",
        ip="10.0.0.9", mac="aabbccddeeff", timeout=5,
        on_progress=lambda s, m: stages.append(s),
    )
    assert state == "success", message
    assert "rcn" not in handler.seen_login
    assert handler.seen_login["user_account"] == "20240001"
    assert handler.seen_login["login_method"] == "1"
    assert "rcn=no" in detail
    assert "parse" in stages and "done" in stages


def test_login_without_rcn_still_reports_portal_rejection(drcom_server) -> None:  # noqa: ANN001
    """旧版回退不是无条件成功：门户照样拒绝时，失败原因要原样带回。"""
    base, handler = drcom_server
    handler.no_config = True
    handler.legacy = True
    handler.login_ok = False
    state, message, _ = drcom.login(
        f"{base}/eportal/portal/login", "u", "p",
        ip="10.0.0.9", mac="aabbccddeeff", timeout=5,
    )
    assert state == "failed" and "密码" in message


def test_local_ip_and_mac_helpers() -> None:
    """tests-quality-3：取不到就显式 skip，取到了就用 ipaddress/正则严格校验。

    原来写成 `len(mac) in (0, 12)` 与 `ip == "" or ip.count(".") == 3`：取不到时
    断言退化成空断言，任意 12 位字符串或 "999.999.999.999" 都能通过。
    """
    assert drcom.local_ip("") == ""
    mac = drcom.local_mac()
    if not mac:
        pytest.skip("当前环境取不到本机 MAC")
    assert re.fullmatch(r"[0-9A-Fa-f]{12}", mac)

    ip = drcom.local_ip("http://127.0.0.1:9/eportal/portal/login")
    if not ip:
        pytest.skip("当前环境取不到到门户的出口 IPv4")
    assert ipaddress.ip_address(ip).version == 4


# ---------- portal 包装层 ----------


def _account(portal_url: str) -> Account:
    return Account(name="宿舍", portal_url=portal_url, username="20240001", password="secret",
                   probe_url="http://probe.invalid/ok", login_mode="drcom")


def test_portal_drcom_login_success(monkeypatch: pytest.MonkeyPatch, drcom_server) -> None:  # noqa: ANN001
    base, _ = drcom_server
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, timeout=5.0, insecure=False: ProbeResult(True, "online", "OK", url))
    result = portal.login(_account(f"{base}/eportal/portal/login"))
    assert isinstance(result, LoginResult) and result.state == "success"
    assert "放行" in result.message


def test_portal_drcom_login_failure_marks_terminal(monkeypatch: pytest.MonkeyPatch, drcom_server) -> None:  # noqa: ANN001
    base, handler = drcom_server
    handler.login_ok = False
    result = portal.login(_account(f"{base}/eportal/portal/login"))
    assert result.state == "failed" and result.terminal is True


def test_portal_drcom_login_falls_back_to_http_form(
    monkeypatch: pytest.MonkeyPatch, drcom_server
) -> None:  # noqa: ANN001
    """旧式表单型 Dr.COM：loadConfig 取不到 rcn、portal/login 回 HTML → 回退表单登录（P2-12）。"""
    base, handler = drcom_server
    handler.no_config = True
    handler.form_portal = True
    called: dict = {}

    def fake_http(account, **kwargs):  # noqa: ANN001, ANN003
        called["used"] = True
        return LoginResult("success", "form-fallback")

    monkeypatch.setattr(portal, "http_login", fake_http)
    result = portal.login(_account(f"{base}/eportal/portal/login"))
    assert result.message == "form-fallback" and called.get("used") is True


def test_portal_drcom_legacy_json_rejection_not_fallback(
    monkeypatch: pytest.MonkeyPatch, drcom_server
) -> None:  # noqa: ANN001
    """旧版直登拿到合法 JSON 的拒绝仍按 failed/terminal，不能吞掉去撞表单登录。"""
    base, handler = drcom_server
    handler.no_config = True
    handler.legacy = True
    handler.login_ok = False
    monkeypatch.setattr(
        portal, "http_login", lambda *a, **k: pytest.fail("JSON 拒绝不应回退表单登录")
    )
    result = portal.login(_account(f"{base}/eportal/portal/login"))
    assert result.state == "failed" and result.terminal is True


def test_portal_drcom_login_ac_auth_failure_is_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """「AC认证失败」译出的账号不存在也是终态，不该继续撞门户（审查 login-protocols-7）。"""
    def fake_login(*a, **k):  # noqa: ANN002, ANN003
        state, message = drcom.interpret({"result": 0, "msg": "AC认证失败"})
        return state, message, "rcn=yes"

    monkeypatch.setattr(drcom, "login", fake_login)
    result = portal.drcom_login(_account("http://10.0.0.1/eportal/portal/login"))
    assert result.state == "failed" and result.terminal is True


def test_request_http_exception_becomes_drcom_error() -> None:
    """_request 遇 http.client.HTTPException 折成 DrcomError，不裸抛（审查 login-protocols-4）。"""
    import http.client

    class _BoomOpener:
        def open(self, *a, **k):  # noqa: ANN002, ANN003
            raise http.client.BadStatusLine("garbage")

    with pytest.raises(drcom.DrcomError):
        drcom._request(_BoomOpener(), "http://10.0.0.1/eportal/portal/login", timeout=1)


# ---------- 审查 review5 login-protocols-3：stop 传进两次请求之间 ----------


def test_drcom_login_stops_between_two_requests(monkeypatch) -> None:
    """取完 rcn 后置位 stop：不再发第二步 portal/login 请求。"""
    stop = threading.Event()
    calls: list[str] = []

    def fake_rcn(opener, root, referer, timeout):  # noqa: ANN001
        stop.set()
        return "tok"

    def fake_request(opener, url, **kw):  # noqa: ANN001
        calls.append(url)
        return 200, '{"result":1}'

    monkeypatch.setattr(drcom, "fetch_rcn", fake_rcn)
    monkeypatch.setattr(drcom, "_request", fake_request)
    state, message, _detail = drcom.login(
        "http://10.0.0.1/eportal/portal/login", "u", "p", timeout=2.0, stop=stop
    )
    assert state == "error" and "停止指令" in message
    assert calls == []


def test_drcom_login_preset_stop_skips_rcn(monkeypatch) -> None:
    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(
        drcom, "fetch_rcn", lambda *a, **k: pytest.fail("stop 已置位不该取 rcn")
    )
    state, message, _detail = drcom.login(
        "http://10.0.0.1/eportal/portal/login", "u", "p", timeout=2.0, stop=stop
    )
    assert state == "error" and "停止指令" in message
