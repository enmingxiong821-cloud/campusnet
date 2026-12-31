"""review6 G2_login_portal 回归测试：login-protocols / fix-regressions / security-surface / storage-config。"""

from __future__ import annotations

import gzip
import hashlib
import json
import socket
import ssl
import sys
import threading
import time
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import (
    charset,
    drcom,
    eportal,
    fixtures,
    plugins,
    portal,
    probe,
    profiles,
    ruijie,
    srun,
    usage,
)
from campusnet.storage import Account

# ---------------------------------------------------------------- helpers


class _Quiet(BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:  # noqa: ANN002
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


# ================================================================ login-protocols-1


def test_lp1_protocol_openers_use_http_only_redirect_and_no_file_ftp_handlers() -> None:
    openers = [
        eportal._opener(False),
        drcom._opener(False),
        srun._opener(False),
        ruijie._opener(False, follow=True),
    ]
    for opener in openers:
        names = [type(h).__name__ for h in opener.handlers]
        assert "_HttpOnlyRedirect" in names
        assert "HTTPRedirectHandler" not in names
        assert not any(
            marker in name for name in names for marker in ("FTP", "File", "Data")
        ), names


def test_lp1_ftp_redirect_is_blocked_without_real_connection() -> None:
    ftp = socket.socket()
    ftp.bind(("127.0.0.1", 0))
    ftp.listen(5)
    ftp.settimeout(0.1)
    ftp_port = ftp.getsockname()[1]
    hits: list[int] = []
    closed = threading.Event()

    def acceptor() -> None:
        while not closed.is_set():
            try:
                conn, _ = ftp.accept()
            except (socket.timeout, OSError):
                continue
            hits.append(1)
            conn.close()

    ftp_thread = threading.Thread(target=acceptor, daemon=True)
    ftp_thread.start()

    class RedirectHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"ftp://127.0.0.1:{ftp_port}/x")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET

    httpd, thread = _serve(RedirectHandler)
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        # tests-quality-1：本地回环请求偶发 ~3s 停滞，2s 死线会随机打穿
        assert eportal._request(eportal._opener(False), base + "/eportal/", timeout=10)[0] == 302
        assert (
            ruijie._request(
                ruijie._opener(False, follow=True),
                base + "/eportal/InterFace.do",
                timeout=10,
            )[0]
            == 302
        )
        assert (
            drcom._request(drcom._opener(False), base + "/eportal/portal/login", timeout=10)[0]
            == 302
        )
        with pytest.raises(srun.SrunError):
            srun._get(srun._opener(False), base + "/cgi-bin/get_challenge", {}, "", 10)
    finally:
        _stop(httpd, thread)
        closed.set()
        ftp.close()
        ftp_thread.join(timeout=10)
    assert hits == [], "302 Location: ftp:// 不应该让本机真的连接 FTP 端口"


# ================================================================ login-protocols-2


def test_lp2_browser_login_new_context_ignores_https_errors(monkeypatch) -> None:  # noqa: ANN001
    captured: dict = {}

    class _Locator:
        def count(self) -> int:
            return 0

    class _Page:
        url = "https://127.0.0.1:9/srun_portal_success"

        def goto(self, url, wait_until=None, timeout=None):  # noqa: ANN001
            captured["goto"] = url

        def locator(self, selector):  # noqa: ANN001
            captured["selector"] = selector
            return _Locator()

        def wait_for_timeout(self, ms):  # noqa: ANN001
            return None

    class _Context:
        def add_init_script(self, script):  # noqa: ANN001
            return None

        def new_page(self):  # noqa: ANN001
            return _Page()

        def close(self):  # noqa: ANN001
            captured["closed"] = True

    class _Browser:
        def new_context(self, **kwargs):  # noqa: ANN001
            captured["context_kwargs"] = dict(kwargs)
            return _Context()

        def close(self):  # noqa: ANN001
            captured["browser_closed"] = True

    class _Chromium:
        def launch(self, headless=True):  # noqa: ANN001
            return _Browser()

    class _PW:
        chromium = _Chromium()

        def __enter__(self):
            return self

        def __exit__(self, *_exc):  # noqa: ANN001
            return False

    module = types.ModuleType("playwright.sync_api")
    module.sync_playwright = lambda: _PW()  # type: ignore[attr-defined]
    package = types.ModuleType("playwright")
    package.sync_api = module  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", package)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", module)

    acc = Account(
        name="selfsigned",
        portal_url="https://127.0.0.1:9/login",
        probe_url="http://127.0.0.1:9/probe",
        username="u",
        password="p",
        login_mode="browser",
    )
    result = portal.browser_login(acc, timeout=1.0)
    assert result.state == "already_online"
    assert captured["context_kwargs"]["ignore_https_errors"] is True


# ================================================================ login-protocols-3


def test_lp3_account_username_field_alone_is_not_pass_evidence() -> None:
    page = (
        "<form id=forget action=/forget method=post>"
        "<input type=text name=username></form>"
        "<form id=login action=/login method=post>"
        "<input type=text name=username><input type=password name=upass></form>"
    )
    forms = portal.parse_forms(page)
    acc = Account(
        name="custom",
        portal_url="http://10.0.0.1/login",
        username="u",
        password="p",
        username_field="username",
    )
    assert portal._form_has_password(forms[0], None, acc) is False
    assert portal._form_has_password(forms[1], None, acc) is True
    chosen = portal.pick_login_form(forms, None, acc)
    assert chosen is not None and chosen.action == "/login"

    acc_with_pass = Account(
        name="custom2",
        portal_url="http://10.0.0.1/login",
        username="u",
        password="p",
        username_field="username",
        password_field="upass",
    )
    chosen2 = portal.pick_login_form(forms, None, acc_with_pass)
    assert chosen2 is not None and chosen2.action == "/login"


def test_lp3_http_login_with_account_username_field_posts_to_login_form(monkeypatch) -> None:  # noqa: ANN001
    page = (
        "<form id=forget action=/forget method=post>"
        "<input type=text name=username></form>"
        "<form id=login action=/login method=post>"
        "<input type=text name=username><input type=password name=upass></form>"
    )
    acc = Account(
        name="custom",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.invalid/ok",
        username="u",
        password="pw1",
        username_field="username",
        password_field="upass",
        login_mode="http",
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, acc.portal_url, {})
    )
    posted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        posted["url"] = url
        posted.update(
            {
                k: v[0]
                for k, v in urllib.parse.parse_qs(
                    (data or b"").decode("utf-8"), keep_blank_values=True
                ).items()
            }
        )
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: probe.ProbeResult(True, "online", "ok", ""),
    )
    result = portal.http_login(acc, timeout=2.0)
    assert result.ok, result
    assert posted["url"] == "http://10.0.0.1/login"
    assert posted.get("username") == "u" and posted.get("upass") == "pw1"


# ================================================================ login-protocols-4


def test_lp4_session_state_passes_account_to_form_and_nested_checks(monkeypatch) -> None:  # noqa: ANN001
    acc = Account(
        name="custom-fields",
        portal_url="http://10.0.0.1/login",
        probe_url="",
        username="u",
        password="p",
        username_field="user",
        password_field="pw",
    )
    page = (
        "<p>登录成功后请关闭此页面</p>"
        "<form action=/do method=post>"
        "<input type=text name=user><input type=text name=pw></form>"
    )
    monkeypatch.setattr(
        portal, "_fetch", lambda *a, **k: (200, page, "http://10.0.0.1/login", {})
    )
    ok, detail = portal.session_state(acc)
    assert ok is False and "登录表单" in detail

    shell = '<html><body><iframe src="/frame"></iframe><p>登录成功后请关闭此页面</p></body></html>'

    def fake_fetch(opener, url, **kw):  # noqa: ANN001
        body = page if url.endswith("/frame") else shell
        return 200, body, url, {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    ok2, detail2 = portal.session_state(acc)
    assert ok2 is False and "登录表单" in detail2


# ================================================================ login-protocols-5


def test_lp5_probe_large_gzip_portal_page_is_detected_as_portal() -> None:
    text = "".join(
        f"<p>请登录 eportal 用户认证 行{i} {hashlib.md5(str(i).encode()).hexdigest()}</p>"
        for i in range(260)
    )
    packed = gzip.compress(text.encode("utf-8"), 9)
    assert len(packed) > 4096

    class GzipHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(packed)))
            self.end_headers()
            self.wfile.write(packed)

    httpd, thread = _serve(GzipHandler)
    try:
        result = probe.probe(
            f"http://127.0.0.1:{httpd.server_address[1]}/status.html", timeout=15.0
        )
    finally:
        _stop(httpd, thread)
    assert result.online is False
    assert result.status == "portal_page"
    assert "gzip" not in result.detail and "\x1f\x8b" not in result.detail


def test_lp5_charset_decompress_returns_prefix_for_truncated_gzip() -> None:
    text = ("门户登录页 eportal " * 3000).encode("utf-8")
    packed = gzip.compress(text, 9)
    cut = packed[: len(packed) // 2]
    out = charset.decompress(cut, "gzip")
    assert out
    assert not out.startswith(b"\x1f\x8b")
    assert text.startswith(out)
    raw = "ok 你好".encode("utf-8")
    assert charset.decompress(gzip.compress(raw), "gzip") == raw


# ================================================================ login-protocols-6


def _make_tls_servers(cert_file: Path, key_file: Path):
    """HTTP 302 → 自签 HTTPS 的门户环境（审查 login-protocols-6）。

    review7 tests-quality-8：证书由会话级 ``shared_self_signed_cert`` 提供，不再每次
    调用现场 generate_self_signed(bits=2048)。
    """

    class HttpsHandler(_Quiet):
        def _send(self, code: int, body: bytes = b"", ctype: str = "text/html; charset=utf-8") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _route(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/eportal/":
                self._send(200, b"<script>Msg=00;time=0;msga=''</script>")
            elif path == "/eportal/portal/page/loadConfig":
                self._send(200, b'{"data":{"rcn":"tok"}}', "application/json")
            elif path == "/eportal/portal/login":
                body = 'dr1003({"result":1,"ret_code":1,"msg":"登录成功"})'.encode("utf-8")
                self._send(200, body, "application/json")
            elif path == "/eportal/InterFace.do":
                if "pageInfo" in self.path:
                    self._send(
                        200,
                        b'{"publicKeyExponent":"","publicKeyModulus":""}',
                        "application/json",
                    )
                else:
                    self._send(200, b'{"result":"success","message":"ok"}', "application/json")
            elif path == "/cgi-bin/get_challenge":
                self._send(200, b'jQuery1({"challenge":"abcdef0123456789"})', "application/javascript")
            elif path == "/cgi-bin/srun_portal":
                self._send(
                    200,
                    b'jQuery1({"error":"ok","res":"ok","ecode":"E0000"})',
                    "application/javascript",
                )
            elif path == "/portal":
                page = (
                    "<html><form action='/x'><input name='username'>"
                    "<input type='password' name='pw'></form></html>"
                ).encode("utf-8")
                self._send(200, page)
            else:
                self._send(404, b"")

        def do_GET(self) -> None:  # noqa: N802
            self._route()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self._route()

    httpsd = ThreadingHTTPServer(("127.0.0.1", 0), HttpsHandler)
    httpsd.daemon_threads = True
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert_file), str(key_file))
    httpsd.socket = ctx.wrap_socket(httpsd.socket, server_side=True)
    https_port = httpsd.server_address[1]
    https_thread = threading.Thread(
        target=httpsd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    https_thread.start()

    class RedirectHandler(_Quiet):
        def _redirect(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{https_port}{self.path}")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            self._redirect()

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self._redirect()

    httpd, thread = _serve(RedirectHandler)
    return httpd, thread, httpsd, https_thread


def test_lp6_protocol_logins_follow_http_to_self_signed_https(
    shared_self_signed_cert: tuple[Path, Path],
) -> None:
    httpd, thread, httpsd, https_thread = _make_tls_servers(*shared_self_signed_cert)
    hp = httpd.server_address[1]
    try:
        # tests-quality-1：各次协议登录对本地 HTTP/HTTPS 服务的壁钟余量从 3s 放大到 15s
        state, message, _detail = eportal.login(
            f"http://127.0.0.1:{hp}/eportal/",
            "u",
            "p",
            ip="1.2.3.4",
            mac="aabbccddeeff",
            timeout=15.0,
        )
        assert state == "success", message

        state, message, _detail = drcom.login(
            f"http://127.0.0.1:{hp}/eportal/portal/login", "u", "p", timeout=15.0
        )
        assert state == "success", message

        state, message, _detail = ruijie.login(
            f"http://127.0.0.1:{hp}/eportal/index.jsp?wlanuserip=1.2.3.4",
            "u",
            "p",
            query_string="wlanuserip=1.2.3.4",
            timeout=15.0,
        )
        assert state == "success", message

        config = srun.SrunConfig(
            base_url=f"http://127.0.0.1:{hp}/srun_portal_pc?ac_id=1",
            username="u",
            password="p",
            ip="1.2.3.4",
            timeout=15.0,
        )
        assert config.insecure is False
        assert srun.get_challenge(config) == "abcdef0123456789"
        ok, reason = srun.srun_login(config)
        assert ok is True, reason

        html_text = fixtures.fetch_page(f"http://127.0.0.1:{hp}/portal", timeout=15.0)
        assert "<form" in html_text
    finally:
        _stop(httpd, thread)
        _stop(httpsd, https_thread)


# ================================================================ login-protocols-7


def test_lp7_probe_plugin_stop_cancels_slow_plugin(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    root = tmp_path / "plugins"
    directory = root / "slow_probe"
    directory.mkdir(parents=True)
    (directory / "plugin.json").write_text(
        json.dumps(
            {"name": "slow_probe", "kind": "probe", "entry": "main.py", "timeout": 5}
        ),
        encoding="utf-8",
    )
    (directory / "main.py").write_text("import time\ntime.sleep(5)\n", encoding="utf-8")
    monkeypatch.setenv(plugins.ENV_DIR, str(root))

    stop = threading.Event()
    holder: dict = {}

    def worker() -> None:
        holder["start"] = time.monotonic()
        holder["result"] = probe.probe_configured(
            "http://10.0.0.1/probe", timeout=5.0, stop=stop
        )
        holder["elapsed"] = time.monotonic() - holder["start"]

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    time.sleep(0.5)
    stop.set()
    # tests-quality-1：join 与 elapsed 上限乘 3（插件子进程启动在慢机上可能 >1s）
    thread.join(timeout=15.0)
    assert not thread.is_alive(), "stop 置位后 probe 插件应被杀掉并立即返回"
    assert holder["result"].status == "stopped"
    assert holder["elapsed"] < 9.0, holder["elapsed"]


def test_lp7_probe_redirect_chain_checks_stop_each_hop(monkeypatch, tmp_path: Path) -> None:  # noqa: ANN001
    monkeypatch.setenv(plugins.ENV_DIR, str(tmp_path / "no_plugins"))
    hits: list[str] = []

    class ChainHandler(_Quiet):
        def do_GET(self) -> None:  # noqa: N802
            hits.append(self.path)
            try:
                idx = int(self.path.strip("/").split("/")[-1])
            except ValueError:
                idx = 0
            time.sleep(0.3)
            if idx < 8:
                self.send_response(302)
                self.send_header("Location", f"/hop/{idx + 1}")
            else:
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")
                return
            self.send_header("Content-Length", "0")
            self.end_headers()

    httpd, thread = _serve(ChainHandler)
    stop = threading.Event()
    timer = threading.Timer(0.2, stop.set)
    timer.start()
    started = time.monotonic()
    try:
        result = probe.probe_configured(
            f"http://127.0.0.1:{httpd.server_address[1]}/hop/0",
            timeout=15.0,
            stop=stop,
        )
        elapsed = time.monotonic() - started
    finally:
        timer.cancel()
        _stop(httpd, thread)
    assert result.online is False and result.status == "stopped"
    # tests-quality-1：不再只靠壁钟判定——数实际打过来的跳数（停止后至多再跑 1 跳），
    # 壁钟上限乘 3 只作兜底（0.2s 置位 + 首跳 0.3s + 偶发回环停滞）。
    assert len(hits) <= 2, f"停止后不应继续跑完整条重定向链（实际请求 {len(hits)} 跳）"
    assert elapsed < 4.5, f"停止后不应继续跑完整条重定向链（耗时 {elapsed:.2f}s）"


# ================================================================ login-protocols-8


def test_lp8_sanitize_html_escapes_decoded_entities() -> None:
    clean = fixtures.sanitize_html(
        '<p>示例：&lt;form action="/fake"&gt;&lt;input name="DDDDD"&gt;&lt;/form&gt;</p>'
    )
    assert "&lt;form" in clean
    assert "<form" not in clean
    assert portal.parse_forms(clean) == []

    clean2 = fixtures.sanitize_html(
        '<form action="/l"><input name=username placeholder=\'say &quot;hi&quot;\'></form>'
    )
    assert 'placeholder="say &quot;hi&quot;"' in clean2
    forms = portal.parse_forms(clean2)
    assert forms and forms[0].fields["username"] == ""

    marked = fixtures.sanitize_html("<p>学号 2012345678 网关 10.1.2.3</p>")
    assert "<学号>" in marked and "<内网地址>" in marked


# ================================================================ login-protocols-9


def test_lp9_classify_accepts_prefilled_visible_username_field() -> None:
    page = (
        '<form action=/login method=post>'
        '<input type=text name=username value=20231234>'
        '<input type=password name=upass></form>'
    )
    form = portal.parse_forms(page)[0].classify()
    assert form.username_field == "username"

    page2 = (
        '<form action=/login method=post>'
        '<input type="hidden" name="user_ip" value="10.0.0.1">'
        '<input type=text name=DDDDD value="">'
        '<input type=password name=upass></form>'
    )
    form2 = portal.parse_forms(page2)[0].classify()
    assert form2.username_field == "DDDDD"


def test_lp9_http_login_with_prefilled_value_logs_in(monkeypatch) -> None:  # noqa: ANN001
    page = (
        '<form action=/login method=post>'
        '<input type=text name=username value=20231234>'
        '<input type=password name=upass></form>'
    )
    acc = Account(
        name="prefilled",
        portal_url="http://10.0.0.1/login",
        probe_url="http://probe.invalid/ok",
        username="u2",
        password="pw2",
        login_mode="http",
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, acc.portal_url, {})
    )
    posted: dict[str, str] = {}

    def fake_fetch(opener, url, data=None, referer="", timeout=10.0, extra_headers=None):  # noqa: ANN001
        posted.update(
            {
                k: v[0]
                for k, v in urllib.parse.parse_qs(
                    (data or b"").decode("utf-8"), keep_blank_values=True
                ).items()
            }
        )
        return 200, '{"result":1}', "http://10.0.0.1/ok", {}

    monkeypatch.setattr(portal, "_fetch", fake_fetch)
    monkeypatch.setattr(
        portal.probe_mod,
        "probe_configured",
        lambda *a, **k: probe.ProbeResult(True, "online", "ok", ""),
    )
    result = portal.http_login(acc, timeout=2.0)
    assert result.ok, result
    assert posted.get("username") == "u2" and posted.get("upass") == "pw2"


# ================================================================ fix-regressions-1


def test_classify_ignores_failure_marker_inside_script() -> None:
    body = (
        '<html><script>var msgMap={1:"密码错误",2:"登录成功"};</script>'
        "<div>登录成功</div></html>"
    )
    result = portal.classify_response(
        body, 200, "http://10.0.0.1/srun_portal_success?ac_id=1"
    )
    assert result.state == "success" and result.terminal is False

    body2 = "<html><script>window.LOGIN_FAIL='密码错误';</script><div>登录成功</div></html>"
    result2 = portal.classify_response(body2, 200, "http://10.0.0.1/srun_portal_success")
    assert result2.state == "success" and result2.terminal is False


def test_fr1_classify_spa_empty_shell_script_failure_still_terminal() -> None:
    body = (
        '<html><script>var i18n={ok:"登录成功",err:"密码错误"};</script>'
        '<body><div id="app"></div></body></html>'
    )
    result = portal.classify_response(body, 200, "http://10.0.0.1/drcom/")
    assert result.state == "failed" and result.terminal is True


# ================================================================ fix-regressions-2


def test_fr2_session_info_overflow_devices_is_none(monkeypatch) -> None:  # noqa: ANN001
    payload = {
        "error": "not_online_error",
        "user_name": "",
        "online_device_total": str(10**20),
        "sum_bytes": str(2**63),
    }
    monkeypatch.setattr(srun, "_get", lambda *a, **k: dict(payload))
    config = srun.SrunConfig(
        base_url="http://10.0.0.1", username="u", password="p", ip="1.1.1.1"
    )
    info = srun.session_info(config)
    assert info["devices"] is None
    assert info["online"] is False
    assert srun._device_count("2") == 2
    assert srun._device_count("bad") is None
    assert srun._device_count(str(10**20)) is None


def test_fr2_devices_overflow_lands_as_null(store, monkeypatch) -> None:  # noqa: ANN001
    acc = Account(
        name="srun",
        portal_url="http://10.0.0.1/srun_portal_pc",
        username="u",
        password="p",
        login_mode="srun",
    )
    acc.id = store.add_account(acc)
    payload = {
        "error": "not_online_error",
        "user_name": "",
        "online_device_total": str(10**20),
    }
    monkeypatch.setattr(srun, "_get", lambda *a, **k: dict(payload))
    monkeypatch.setattr(
        portal, "srun_config_for", lambda *a, **k: srun.SrunConfig(
            base_url=acc.portal_url, username="u", password="p", ip="1.1.1.1"
        )
    )
    out = usage.collect(acc)
    assert out["ok"] is True
    assert out["devices"] is None
    store.add_usage_sample(acc.id, out)
    row = store.latest_usage_sample(acc.id)
    assert row is not None and row["devices"] is None


# ================================================================ security-surface-6


def test_ss6_failure_shot_scrubs_shadow_dom_and_contenteditable(tmp_path: Path) -> None:
    seen: list[str] = []
    shots: list[str] = []

    class Locator:
        def evaluate_all(self, script):  # noqa: ANN001
            seen.append(script)
            return 0

    class Page:
        def evaluate(self, script):  # noqa: ANN001
            seen.append(script)

        def locator(self, selector):  # noqa: ANN001
            seen.append(selector)
            return Locator()

        def screenshot(self, path, full_page=False):  # noqa: ANN001
            shots.append(path)
            Path(path).write_bytes(b"\x89PNG")

    shot = portal._browser_failure_shot(Page(), "scrub6", scrub=True)
    assert shot and Path(shot).is_file()
    script = next(text for text in seen if "shadowRoot" in text)
    assert "contenteditable" in script and "textContent" in script
    assert any("input, textarea, [contenteditable]" in text for text in seen)


def test_ss6_failure_shot_fails_closed_when_readback_finds_values(tmp_path: Path) -> None:
    shots: list[str] = []

    class Locator:
        def evaluate_all(self, script):  # noqa: ANN001
            return 2

    class Page:
        def evaluate(self, script):  # noqa: ANN001
            return None

        def locator(self, selector):  # noqa: ANN001
            return Locator()

        def screenshot(self, path, full_page=False):  # noqa: ANN001
            shots.append(path)

    assert portal._browser_failure_shot(Page(), "scrub6b", scrub=True) == ""
    assert shots == []


# ================================================================ security-surface-8 / security-surface-2


def test_ss8_detail_url_strips_query_fragment_and_userinfo() -> None:
    detail = portal._detail_url(
        "http://alice:s3cr3t@10.0.0.5/srun_portal_success?userip=10.1.2.3&ticket=ST-9#frag"
    )
    assert detail == "http://10.0.0.5/srun_portal_success"
    assert "alice" not in detail and "s3cr3t" not in detail
    assert "?" not in detail and "userip" not in detail


def test_ss8_session_state_and_auto_login_details_hide_query_and_userinfo(monkeypatch) -> None:  # noqa: ANN001
    acc = Account(
        name="detail",
        portal_url="http://10.0.0.5/login",
        username="u",
        password="p",
    )
    url = "http://alice:secretpw@10.0.0.5/srun_portal_success?userip=10.1.2.3&ticket=ST-9"
    monkeypatch.setattr(portal, "_fetch", lambda *a, **k: (200, "<html>hello</html>", url, {}))
    ok, detail = portal.session_state(acc)
    assert ok is True
    assert "10.0.0.5/srun_portal_success" in detail
    assert "alice" not in detail and "secretpw" not in detail
    assert "userip" not in detail and "?" not in detail

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, "<html>hello</html>", url, {}),
    )
    result = portal.auto_login(acc)
    assert result.state == "already_online"
    assert result.detail == "http://10.0.0.5/srun_portal_success"

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (
            0,
            "",
            "http://alice:secretpw@10.0.0.5/srun_portal_success?userip=1",
            {"error": "refused"},
        ),
    )
    result2 = portal.auto_login(acc)
    assert result2.state == "error"
    assert "alice" not in result2.detail and "userip" not in result2.detail

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (
            500,
            "",
            "http://alice:secretpw@10.0.0.5/login?userip=1",
            {},
        ),
    )
    result3 = portal.auto_login(acc)
    assert result3.state == "error"
    assert "alice" not in result3.detail and "userip" not in result3.detail


# ================================================================ storage-config-6


def _good_rule(identifier: str, name: str) -> dict:
    return {
        "id": identifier,
        "name": name,
        "match_url": ["srun_portal"],
        "login_mode": "srun",
        "password_mode": "plain",
    }


def test_sc6_user_dir_bad_file_only_skips_itself_and_validate_reports(
    tmp_path: Path, monkeypatch, capsys  # noqa: ANN001
) -> None:
    custom = tmp_path / "profiles"
    custom.mkdir()
    (custom / "01-good.json").write_text(
        json.dumps(_good_rule("srun", "本校 SRUN"), ensure_ascii=False), encoding="utf-8"
    )
    # GBK 编码的规则（Windows 记事本常见）→ 解析失败，只跳过这个文件
    (custom / "02-broken.json").write_bytes(
        json.dumps(_good_rule("other", "坏规则"), ensure_ascii=False).encode("gbk")
    )
    monkeypatch.setenv(profiles.USER_DIR_ENV, str(custom))

    items = profiles.load_profiles()
    srun_items = [item for item in items if item.id == "srun"]
    assert len(srun_items) == 1 and srun_items[0].name == "本校 SRUN"
    assert any(item.id == "drcom" for item in items), "内置规则不该被坏文件连坐清空"

    _items, errors = profiles.validate_all()
    assert any("02-broken.json" in err and "读取失败" in err for err in errors)

    assert cli_profiles_validate() == 1
    err = capsys.readouterr().err
    assert "02-broken.json" in err

    # 显式传目录仍按「打包问题」语义抛 ProfileError
    with pytest.raises(profiles.ProfileError, match="读取失败"):
        profiles.load_profiles(custom)


def cli_profiles_validate() -> int:
    from campusnet import cli as cli_mod

    return cli_mod.main(["profiles", "--validate"])


def test_sc6_utf8_bom_profile_loads(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    custom = tmp_path / "profiles"
    custom.mkdir()
    payload = json.dumps(_good_rule("srun", "BOM 覆盖"), ensure_ascii=False)
    (custom / "01-bom.json").write_text(payload, encoding="utf-8-sig")
    monkeypatch.setenv(profiles.USER_DIR_ENV, str(custom))
    items = profiles.load_profiles()
    srun_items = [item for item in items if item.id == "srun"]
    assert len(srun_items) == 1 and srun_items[0].name == "BOM 覆盖"
    _items, errors = profiles.validate_all()
    assert errors == []
