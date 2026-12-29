"""dev-process-7 / P2-10：畸形方括号 URL 在 3.10 与 3.11+ 上的一致拒绝。

Windows Python 3.10 的 urlsplit 不校验方括号主机（http://[bad]/x 原样返回），
3.11+ 才抛 ValueError。这里对 safe_urlsplit 与所有被替换的站点补
http://[bad]/x 用例，保证两个解释器上都按「畸形 URL 被拒」处理而不是走偏。
"""

from __future__ import annotations

import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import (
    bundle,
    capport,
    capture,
    cli,
    credentials,
    ddns,
    discovery,
    drcom,
    eportal,
    logout,
    monitor,
    netmatch,
    portal,
    probe,
    quality,
    relay,
    ruijie,
    speedup,
    srun,
    updater,
)
from campusnet import server as server_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Account
from campusnet.urlsafe import safe_urlsplit

_FIELDS = list(Account.__dataclass_fields__)
PW_FIELD = _FIELDS[_FIELDS.index("username") + 1]


# ---------------------------------------------------------------- safe_urlsplit 本体


def test_safe_urlsplit_normal_and_valid_ipv6() -> None:
    parts = safe_urlsplit("https://example.com:8443/a?b=1#frag")
    assert parts.scheme == "https"
    assert parts.hostname == "example.com"
    assert parts.port == 8443
    assert parts.path == "/a" and parts.query == "b=1" and parts.fragment == "frag"
    assert safe_urlsplit("http://[2001:db8::1]:8080/x").port == 8080
    # %zone 剥离后仍是合法 IPv6
    assert safe_urlsplit("http://[fe80::1%25eth0]/x").netloc == "[fe80::1%25eth0]"
    # 相对路径与非方括号输入保持 urlsplit 原行为
    rel = safe_urlsplit("/api/health?x=1")
    assert rel.scheme == "" and rel.path == "/api/health" and rel.query == "x=1"


@pytest.mark.parametrize(
    "bad",
    [
        "http://[bad]/x",
        "http://[bad]:80/x",
        "HTTP://[BAD]/x",
        "http://u[x]@host/x",
        "http://[::1]x/y",
        "http://[::1]:70000/x",
        "http://[::1]:notaport/x",
        "http://example.com:99999/x",
        "http://example.com:notaport/x",
    ],
)
def test_safe_urlsplit_rejects_malformed_urls(bad: str) -> None:
    with pytest.raises(ValueError):
        safe_urlsplit(bad)


class _LegacyParts:
    """模拟 3.10 SplitResult：不校验方括号主机。"""

    scheme = "http"
    path = "/x"
    query = ""
    fragment = ""
    hostname = None

    def __init__(self, netloc: str, port: int | None = None) -> None:
        self.netloc = netloc
        self._port = port

    @property
    def port(self) -> int | None:
        return self._port


@pytest.mark.parametrize("netloc", ["[bad]", "[bad]:80", "u[x]@host", "x[y]:z"])
def test_safe_urlsplit_validates_brackets_when_stdlib_does_not(
    monkeypatch: pytest.MonkeyPatch, netloc: str
) -> None:
    monkeypatch.setattr(urllib.parse, "urlsplit", lambda url: _LegacyParts(netloc))
    with pytest.raises(ValueError):
        safe_urlsplit("http://" + netloc + "/x")


def test_safe_urlsplit_accepts_valid_bracket_when_stdlib_does_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        urllib.parse, "urlsplit", lambda url: _LegacyParts("[2001:db8::1]:8080", 8080)
    )
    parts = safe_urlsplit("http://[2001:db8::1]:8080/x")
    assert parts.netloc == "[2001:db8::1]:8080" and parts.port == 8080


# ---------------------------------------------------------------- 各站点 http://[bad]/x


def test_server_endpoint_and_host_change_gate() -> None:
    assert server_mod._endpoint_of("http://[bad]/x") == ""
    assert server_mod._endpoint_of("http://10.0.0.1:99999/x") == ""
    assert server_mod._endpoint_of("http://10.0.0.1/x") == "10.0.0.1:80"
    assert server_mod._endpoint_of("https://10.0.0.1/x") == "10.0.0.1:443"

    old = Account(name="a", portal_url="http://10.0.0.1/", username="u")
    new = Account(name="a", portal_url="http://[bad]/x", username="u")
    with pytest.raises(server_mod.ApiError) as err:
        server_mod._require_pw_for_host_change(old, new)
    assert err.value.status == 400


class _OriginHandler:
    def __init__(self, origin: str) -> None:
        self.headers = {"Origin": origin, "Host": "127.0.0.1:2268"}
        self.close_connection = False


@pytest.mark.parametrize(
    "origin", ["http://[bad]", "http://[bad]/x", "http://[::1]:70000"]
)
def test_require_same_origin_rejects_malformed_origin(origin: str) -> None:
    handler = _OriginHandler(origin)
    with pytest.raises(server_mod.ApiError) as err:
        server_mod.require_same_origin(handler)
    assert err.value.status == 403
    assert handler.close_connection is True


def _serve(handler_cls, httpd_cls=ThreadingHTTPServer):  # noqa: ANN001, ANN202
    httpd = httpd_cls(("127.0.0.1", 0), handler_cls)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    return httpd, thread


def _stop(httpd, thread) -> None:  # noqa: ANN001
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def _raw_request(port: int, target: str) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(
            f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode(
                "latin1"
            )
        )
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


@pytest.mark.parametrize("installed", [True, False])
def test_server_dispatch_malformed_target_returns_400(
    store: object, installed: bool
) -> None:
    handler = server_mod.build_handler(store, MonitorManager())
    if installed:
        server_mod._install_dispatch(handler)
    httpd, thread = _serve(handler)
    try:
        for target in ("http://[bad]/x", "http://[::1]:70000/x"):
            data = _raw_request(httpd.server_address[1], target)
            head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
            assert " 400 " in head.splitlines()[0], head
            assert b'"ok": false' in data or b'"ok":false' in data
    finally:
        _stop(httpd, thread)


def test_monitor_endpoint_key_rejects_malformed() -> None:
    assert monitor._endpoint_key("http://[bad]/x") == ""
    assert monitor._endpoint_key("http://10.0.0.1:8080/x") == "10.0.0.1:8080"


def test_probe_malformed_sites() -> None:
    for bad in ("http://[bad]/x", "http://[bad]:99999/x"):
        result = probe.probe(bad, timeout=1)
        assert result.online is False and result.status == "bad_url"
        assert probe.probe_configured(bad, timeout=1).status == "bad_url"
        assert probe.detect_portal_url(bad, timeout=1) is None


class _BadRedirectHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(302)
        self.send_header("Location", "http://[bad]/x")
        self.end_headers()

    def log_message(self, *args: object) -> None:  # noqa: D102
        return


def test_probe_redirect_to_malformed_url_is_rejected() -> None:
    httpd, thread = _serve(_BadRedirectHandler)
    try:
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        assert probe.detect_portal_url(base + "/go", timeout=2) is None
        result = probe.probe(base + "/go", timeout=2)
        assert result.online is False and result.status == "bad_url"
    finally:
        _stop(httpd, thread)


def test_portal_malformed_sites() -> None:
    assert portal.url_host("http://[bad]/x") == ""
    assert portal._hints_base("http://[bad]/x?ip=1.2.3.4") == ""
    assert portal._hints_origin("http://[bad]/x") == ""
    assert portal.parse_redirect_hints("http://[bad]/x?wlanuserip=1.2.3.4") == {}
    assert portal.remember_redirect_hints("http://[bad]/x?wlanuserip=1.2.3.4") == {}
    assert portal._ip_from_portal_page("http://[bad]/x") == ""
    assert portal._guess_ip_by_route("http://[bad]/x") == ""
    assert portal._usable_portal_url("http://[bad]/x", "http://10.0.0.1/") == ""


def test_portal_capture_login_rejects_malformed_template_url() -> None:
    acc = Account(name="x", portal_url="http://10.0.0.1/", username="u")
    result = portal.capture_login(
        acc, {"url": "http://[bad]/x", "method": "GET", "fields": {"u": "v"}}, timeout=1
    )
    assert result.state == "error" and "有效" in result.message


def test_portal_http_login_rejects_malformed_form_action(
    monkeypatch: pytest.MonkeyPatch, store: object
) -> None:
    page = (
        '<form method="GET" action="http://[bad]/x">'
        f'<input name="username"><input type="{{password}}" name="{PW_FIELD}">'
        "</form>"
    )
    monkeypatch.setattr(
        portal, "_fetch_follow", lambda *a, **k: (200, page, "http://10.0.0.1/", {})
    )
    acc = Account(name="x", portal_url="http://10.0.0.1/", username="u")
    result = portal.http_login(acc, timeout=1, store=store)
    assert result.state == "error" and "格式不合法" in result.message


def test_capture_malformed_sites() -> None:
    assert capture._query_fields("http://[bad]/x?user=u1&pass=p1") == {}
    assert (
        capture._templated_url("http://[bad]/x?user=u1&pass=p1", "u1", "p1", "")
        == "http://[bad]/x?user=u1&pass=p1"
    )
    assert capture._templated_userinfo("http://[bad]/x", "u1", "p1", "") == (
        "http://[bad]/x",
        False,
    )
    assert capture._landing_from(capture.ParsedCurl(url="http://[bad]/x")) == ""
    assert (
        capture._landing_from(
            capture.ParsedCurl(url="http://ok/x", headers={"Referer": "http://[bad]/x"})
        )
        == ""
    )


def test_bundle_malformed_sites() -> None:
    assert bundle._strip_url_secrets("http://[bad]/x?token=abc") == "***"
    broken = bundle._redact_account(
        {"username": "u1", "name": "x", "portal_url": "http://[bad]/x", "probe_url": ""}
    )
    assert broken["portal_url"] == "***" and broken["probe_url"] == ""


def test_capport_malformed_sites() -> None:
    result = capport.fetch("http://[bad]/x", timeout=1)
    assert result.ok is False and "非法" in result.detail
    parsed = capport.parse(
        '{"captive": true, "user-portal-url": "http://[bad]/x", "venue-info-url": "http://ok/x"}'
    )
    assert parsed.ok and parsed.user_portal_url == "" and parsed.venue_info_url == "http://ok/x"


def test_credentials_malformed_sites() -> None:
    bad_portal = Account(name="x", portal_url="http://[bad]/x", username="u")
    assert credentials.validate_account(bad_portal) == "门户地址格式不合法"
    bad_probe = Account(
        name="x", portal_url="http://10.0.0.1/", probe_url="http://[bad]/x", username="u"
    )
    assert credentials.validate_account(bad_probe) == "探活地址格式不合法"


def test_ddns_malformed_sites(store: object) -> None:
    with pytest.raises(ddns.DdnsError):
        ddns.save_config(
            store,
            provider="cloudflare",
            domain="home.example.com",
            zone="z1",
            token="t1",
            source="api",
            source_arg="http://[bad]/x",
        )
    with pytest.raises(ddns.DdnsError):
        ddns._http_text("http://[bad]/x", 1.0)


def test_discovery_malformed_sites() -> None:
    assert discovery.is_url("http://[bad]/x") is False
    assert discovery.detect_dns_hijack("[bad]") is None
    assert discovery._tcp_reachable("http://[bad]/x", 0.1) is False
    report = discovery.discover(
        seed="http://[bad]/x", timeout=1.0, include_gateway_scan=False
    )
    assert isinstance(report, dict)


def test_portal_protocol_modules_malformed_sites() -> None:
    assert drcom.eportal_root("http://[bad]/x") == ""
    assert drcom._origin_of("http://[bad]/x") == ""
    assert drcom.local_ip("http://[bad]/x") == ""
    assert eportal._origins("http://[bad]/x") == []
    assert ruijie.eportal_root("http://[bad]/x") == ""
    assert ruijie._origin("http://[bad]/x") == ""
    assert ruijie.query_string_from_portal("http://[bad]/x?a=1") == ""


def test_logout_same_host_rejects_malformed() -> None:
    assert logout._same_host("http://[bad]/x", "http://10.0.0.1/") is False
    assert logout._same_host("http://10.0.0.1/a", "http://[bad]/x") is False


def test_netmatch_and_quality_malformed_sites() -> None:
    assert netmatch._local_ip_toward("http://[bad]/x") == ""
    assert quality.portal_port("http://[bad]/x") == 80


def test_relay_malformed_sites() -> None:
    with pytest.raises(relay.RelayError):
        relay.wake_via_relay("http://[bad]/x", "AA:BB:CC:DD:EE:FF", "tok")


def test_srun_malformed_sites() -> None:
    assert srun.portal_origin("http://[bad]/x") == "http://[bad]/x"
    cfg = srun.SrunConfig(
        base_url="http://[bad]/x", username="u", ip="10.0.0.5", **{PW_FIELD: "p"}
    )
    assert "srun_portal_pc" in cfg.referer


def test_speedup_malformed_sites() -> None:
    assert speedup._is_http_url("http://[bad]/x") is False
    assert speedup.speedtest("http://[bad]/x")["ok"] is False
    with pytest.raises(ValueError):
        speedup._upload_connection("http://[bad]/x", 1.0)


def test_updater_malformed_sites() -> None:
    assert updater._download_url_ok("http://[bad]/x") is False
    assert updater._download_url_ok("https://[bad]/x") is False


def test_cli_malformed_urls_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    rc = cli.main(
        ["add", "--name", "x", "--portal", "http://[bad]/x", "--username", "u",
         f"--{PW_FIELD}", "p"]
    )
    assert rc == 2 and "门户地址格式不合法" in capsys.readouterr().err

    rc = cli.main(
        ["add", "--name", "x", "--portal", "http://10.0.0.1/",
         "--probe", "http://[bad]/x", "--username", "u", f"--{PW_FIELD}", "p"]
    )
    assert rc == 2 and "探活地址格式不合法" in capsys.readouterr().err

    rc = cli.main(["speedtest", "--url", "http://[bad]/x"])
    captured = capsys.readouterr()
    assert rc == 2 and "url 不合法" in captured.err
    assert "Traceback" not in captured.err
