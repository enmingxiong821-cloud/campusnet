"""厂商无关门户发现的单元测试（本地 HTTP 服务模拟各种厂商门户）。"""

from __future__ import annotations

import ipaddress
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import discovery


class _RefusingOpener:
    """立即失败的门户抓取 opener：Windows 连死端口要 ~1s，单测不等这个。"""

    def open(self, request, timeout=None):  # noqa: ANN001, ANN201
        raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))


def _stub_failing_fetch(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(discovery, "_fetch_opener", lambda: _RefusingOpener())


def _stub_discover(monkeypatch, detected: str = "") -> None:  # noqa: ANN001
    """把 discover 的探活/跳转/DNS 检查换成固定结果，避免真连外网或死端口。"""
    monkeypatch.setattr(
        discovery.probe_mod,
        "probe",
        lambda url, timeout=5.0, **k: discovery.probe_mod.ProbeResult(
            False, "redirected", "portal", ""
        ),
    )
    monkeypatch.setattr(
        discovery.probe_mod, "detect_portal_url", lambda url, timeout=4.0: detected
    )
    monkeypatch.setattr(discovery, "detect_dns_hijack", lambda host: None)

DRCOM_HTML = """
<html><head><title>Dr.COM 认证系统</title></head><body>
<form action="/eportal/portal/login/" method="post">
  <input type="hidden" name="user_ip" value="10.110.168.53">
  <input type="hidden" name="user_mac" value="AA-BB-CC">
  <input type="hidden" name="0MKKey" value="">
  <input type="text" name="DDDDD" value="">
  <input type="password" name="upass" value="">
  <input type="submit" name="submitBtn" value="登录">
</form></body></html>
"""

HUAWEI_HTML = """
<html><head><title>华为认证</title></head><body>
<div>captcha 验证码</div>
<form action="/portal/login" method="post">
  <input type="text" name="username">
  <input type="password" name="password">
  <input type="submit" name="submit">
</form></body></html>
"""

CAS_HTML = """
<html><head><title>CAS 单点登录</title></head><body>
<form action="/cas/login" method="post">
  <input type="hidden" name="execution" value="e1s1">
  <input name="j_username" type="text">
  <input name="j_password" type="password">
  <button type="submit">登录</button>
</form></body></html>
"""

PLAIN_HTML = "<html><head><title>某某校园网</title></head><body>没有表单</body></html>"

# 没命中任何厂商规则、但表单字段明确的典型门户（自研/小厂认证页）
UNKNOWN_HTML = """
<html><head><title>校园网用户认证</title></head><body>
<form action="/login/do" method="post">
  <input type="text" name="username" value="">
  <input type="password" name="password" value="">
  <input type="submit" name="submit" value="登录">
</form></body></html>
"""

NESTED_LOGIN_HTML = """
<html><head><title>内层登录页</title></head><body>
<form action="/login/do" method="post">
  <input type="text" name="username" value="">
  <input type="password" name="password" value="">
</form></body></html>
"""

IFRAME_SHELL_HTML = (
    "<html><head><title>认证跳转中</title></head><body>"
    '<iframe src="/login" style="width:100%;height:100%"></iframe>'
    "</body></html>"
)

META_SHELL_HTML = (
    "<html><head><title>认证跳转中</title>"
    '<meta http-equiv="refresh" content="0;url=/login"></head><body>加载中</body></html>'
)

REDIRECT_SHELL_HTML = "<html><head><title>认证跳转中</title></head><body>跳转</body></html>"


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    pages: dict[str, str] = {}
    redirects: dict[str, str] = {}

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        target = self.redirects.get(path)
        if target:
            self.send_response(302)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.pages.get(path)
        if body is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def portal_server():
    # 每个用例一套空 pages 的服务。别改回 scope="module"：pages 是可变字典，
    # 模块级共享时上游用例塞进去的页面会漏给下游，断言绿不绿就取决于执行顺序了。
    handler = type("H", (_Handler,), {"pages": {}})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    host, port = httpd.server_address[0], httpd.server_address[1]
    yield f"http://{host}:{port}", handler
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()


# ---------- 网关推导 ----------


def test_gateway_of_from_ip() -> None:
    """校园网常见 /16 网段：网关落在 x.y.0.1。"""
    assert discovery.gateway_of("10.110.168.53") == "10.110.0.1"
    assert discovery.gateway_of("192.168.1.20") == "192.168.0.1"


def test_gateway_candidates_covers_both_masks() -> None:
    """/16 与 /24 两种掩码都要给出候选，交给扫描去判定。"""
    assert discovery.gateway_candidates("10.110.168.53") == ["10.110.0.1", "10.110.168.1"]
    assert discovery.gateway_candidates("192.168.1.20") == ["192.168.0.1", "192.168.1.1"]
    assert discovery.gateway_candidates("10.1.1.5")[0] == "10.1.0.1"


def test_gateway_candidates_rejects_garbage() -> None:
    assert discovery.gateway_candidates("not-an-ip") == []
    assert discovery.gateway_candidates("1.2.3.4.5") == []
    assert discovery.gateway_candidates("") == []


def test_gateway_of_matches_first_candidate() -> None:
    for ip in ("10.110.168.53", "192.168.1.20", "172.16.5.9"):
        assert discovery.gateway_of(ip) == discovery.gateway_candidates(ip)[0]


def test_gateway_of_rejects_garbage() -> None:
    assert discovery.gateway_of("not-an-ip") is None
    assert discovery.gateway_of("") is None


def test_guess_gateways_starts_with_local_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """本机网关排最前、经典候选垫后且去重。

    原来写成 `assert gateways[0] == discovery.gateway_of() or "10.0.0.1" in gateways`：
    guess_gateways 末尾无条件补 "10.0.0.1"，or 右侧恒真，顺序断言被整体短路。
    """
    # 真机上：首位必须等于物理网卡列表首项推导出的网关。
    # 注意不能拿 gateway_of()（默认路由出口）比：默认出口落在虚拟网卡时它是虚拟网段，
    # 而 guess_gateways 只按 local_ipv4_all() 的物理网卡顺序排。
    local = discovery.local_ipv4_all()
    if local:
        assert discovery.guess_gateways()[0] == discovery.gateway_candidates(local[0])[0]

    # 固定网卡地址，不依赖跑测试的机器：候选按网卡顺序排最前，经典候选垫后
    with monkeypatch.context() as patch:
        patch.setattr(
            discovery,
            "local_ipv4_all",
            lambda: ["10.110.168.53", "192.168.5.7"],
        )
        gateways = discovery.guess_gateways()

    assert gateways[:4] == ["10.110.0.1", "10.110.168.1", "192.168.0.1", "192.168.5.1"]
    assert gateways[4:] == ["10.0.0.1", "192.168.1.1", "172.16.0.1", "10.1.1.1"]
    assert len(set(gateways)) == len(gateways)  # 去重

    # 本机推导出的候选与经典候选重名时，不重复追加
    with monkeypatch.context() as patch:
        patch.setattr(
            discovery, "local_ipv4_all", lambda: ["10.0.0.5", "192.168.1.20"]
        )
        deduped = discovery.guess_gateways()

    assert deduped[:3] == ["10.0.0.1", "192.168.0.1", "192.168.1.1"]
    assert deduped.count("10.0.0.1") == 1
    assert deduped.count("192.168.1.1") == 1
    assert len(set(deduped)) == len(deduped)


def test_local_ipv4_all_covers_wired_and_wireless(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """有线 + 无线都在线时两块网卡都要列出；默认路由出口排最前，虚拟网卡滤掉。"""
    from campusnet import access

    monkeypatch.setattr(
        access,
        "local_ipv4_addresses",
        lambda _platform=None: [
            ("Meta Tunnel", "198.18.0.1"),
            ("vEthernet (WSL)", "172.28.176.1"),
            ("以太网", "10.128.235.208"),
            ("WLAN", "10.129.5.7"),
        ],
    )
    monkeypatch.setattr(discovery, "local_ipv4", lambda: "10.129.5.7")

    assert discovery.local_ipv4_all() == ["10.129.5.7", "10.128.235.208"]
    names = [item["name"] for item in discovery.interface_summary()]
    assert names == ["以太网", "WLAN"]


def test_guess_gateways_covers_every_physical_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """默认路由走有线，无线那块网段的网关也必须在候选里。"""
    from campusnet import access

    monkeypatch.setattr(
        access,
        "local_ipv4_addresses",
        lambda _platform=None: [
            ("以太网", "10.128.235.208"),
            ("WLAN", "10.129.5.7"),
        ],
    )
    monkeypatch.setattr(discovery, "local_ipv4", lambda: "10.128.235.208")

    gateways = discovery.guess_gateways()
    assert gateways[0] == "10.128.0.1"
    assert "10.129.0.1" in gateways
    assert len(set(gateways)) == len(gateways)


def test_local_ipv4_all_falls_back_to_default_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """网卡枚举不可用时退回默认路由出口，行为不比旧版差。"""
    from campusnet import access

    monkeypatch.setattr(access, "local_ipv4_addresses", lambda _platform=None: [])
    monkeypatch.setattr(discovery, "local_ipv4", lambda: "10.110.168.53")

    assert discovery.local_ipv4_all() == ["10.110.168.53"]


def test_is_private_ipv4() -> None:
    assert discovery._is_private_ipv4("10.0.0.1") is True
    assert discovery._is_private_ipv4("172.16.0.5") is True
    assert discovery._is_private_ipv4("172.31.255.255") is True
    assert discovery._is_private_ipv4("192.168.1.1") is True
    assert discovery._is_private_ipv4("127.0.0.1") is True
    assert discovery._is_private_ipv4("8.8.8.8") is False
    assert discovery._is_private_ipv4("172.15.0.1") is False
    assert discovery._is_private_ipv4("not-an-ip") is False


def test_detect_dns_hijack_returns_private_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        discovery.socket,
        "getaddrinfo",
        lambda host, port: [(2, 1, 6, "", ("10.110.168.53", 0))],
    )

    assert discovery.detect_dns_hijack("www.msftconnecttest.com") == "10.110.168.53"


def test_detect_dns_hijack_ignores_public(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        discovery.socket,
        "getaddrinfo",
        lambda host, port: [(2, 1, 6, "", ("8.8.8.8", 0))],
    )

    assert discovery.detect_dns_hijack("www.baidu.com") is None


def test_detect_dns_hijack_handles_resolve_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _raise(host, port):  # noqa: ANN001, ANN002
        raise OSError("no resolve")

    monkeypatch.setattr(discovery.socket, "getaddrinfo", _raise)

    assert discovery.detect_dns_hijack("no-such-host.invalid") is None


def test_local_ipv4_returns_valid_shape() -> None:
    """本机有出口 IPv4 时应拿到一个合法地址。

    原来写成 `assert ip is None or ip.count(".") == 3`：取不到 IP 时整条测试体
    是空的，报告里照样 passed；而 `count(".")` 太松，"..."、999.999.999.999 都能
    过。取不到就显式 skip，让「这条其实没验证」在报告里看得见。
    """
    ip = discovery.local_ipv4()
    if not ip:
        pytest.skip("当前环境取不到本机 IPv4（没有可用默认路由）")

    assert ipaddress.ip_address(ip).version == 4


def test_is_url() -> None:
    assert discovery.is_url("http://10.0.0.1/login")
    assert not discovery.is_url("10.0.0.1")
    assert not discovery.is_url("ftp://a/b")


# ---------- 厂商指纹 ----------


@pytest.mark.parametrize(
    "html_text,url,expected",
    [
        (DRCOM_HTML, "", "Dr.COM"),
        (HUAWEI_HTML, "", "华为"),
        (CAS_HTML, "", "水木 / 自建 CAS"),
        ("<html>深信服上网认证</html>", "", "深信服"),
        ("<html>城市热点认证</html>", "", "城市热点"),
        ("<html>WLAN Portal</html>", "http://x/wlanportal/login", "通用 WLAN 认证"),
        ("<html>普通页面</html>", "", "未知厂商"),
    ],
)
def test_identify_vendor(html_text: str, url: str, expected: str) -> None:
    vendor, _sig = discovery.identify_vendor(html_text, url)
    assert vendor == expected


def test_identify_vendor_by_url_only() -> None:
    vendor, sig = discovery.identify_vendor("<html></html>", "http://x/sportal/authorize/index")
    assert vendor == "深菱 spl"
    assert sig == "/sportal/"


def test_needs_captcha() -> None:
    assert discovery.needs_captcha(HUAWEI_HTML)
    assert discovery.needs_captcha("<img src='captcha.png'>")
    assert not discovery.needs_captcha(DRCOM_HTML)


# ---------- 表单分析 ----------


def test_analyze_drcom_portal() -> None:
    candidate = discovery.analyze_portal("http://10.0.0.1/eportal/portal/login", DRCOM_HTML)

    assert candidate.vendor == "Dr.COM"
    assert candidate.title == "Dr.COM 认证系统"
    assert candidate.username_field == "DDDDD"
    assert candidate.password_field == "upass"
    assert candidate.login_path == "/eportal/portal/login/"
    assert candidate.suggested_password_mode == "base64"
    assert candidate.extra_fields["user_ip"] == "10.110.168.53"
    assert candidate.extra_fields["0MKKey"] == ""  # 空值隐藏字段也要带上门户才认
    assert "upass" not in candidate.extra_fields


def test_analyze_captcha_portal_forces_browser_mode() -> None:
    candidate = discovery.analyze_portal("http://10.0.0.1/portal/login", HUAWEI_HTML)
    assert candidate.needs_captcha is True
    assert candidate.suggested_login_mode == "browser"


def test_analyze_page_without_form() -> None:
    candidate = discovery.analyze_portal("http://x/", PLAIN_HTML)
    assert candidate.username_field == ""
    assert candidate.password_field == ""
    assert candidate.extra_fields == {}


def test_analyze_unknown_vendor_form_prefers_http() -> None:
    # 没命中厂商规则，但页面上表单明确：纯 HTTP 直接提交，不推浏览器登录
    candidate = discovery.analyze_portal("http://10.0.0.1/login/index", UNKNOWN_HTML)

    assert candidate.vendor == "未知厂商"
    assert candidate.username_field == "username"
    assert candidate.password_field == "password"
    assert candidate.suggested_login_mode == "http"


def test_analyze_unknown_vendor_captcha_still_browser() -> None:
    # 验证码是升级到浏览器登录的唯一条件，未知厂商也不例外
    html_text = UNKNOWN_HTML.replace("<body>", "<body><div>captcha 验证码</div>")
    candidate = discovery.analyze_portal("http://10.0.0.1/login/index", html_text)

    assert candidate.vendor == "未知厂商"
    assert candidate.needs_captcha is True
    assert candidate.suggested_login_mode == "browser"


def test_analyze_output_is_serialisable() -> None:
    import json

    payload = discovery.analyze_portal("http://x/eportal/portal/login", DRCOM_HTML).as_dict()
    assert json.loads(json.dumps(payload, ensure_ascii=False))["vendor"] == "Dr.COM"


def test_to_account_fields_shape() -> None:
    candidate = discovery.analyze_portal("http://x/eportal/portal/login", DRCOM_HTML).as_dict()
    fields = discovery.to_account_fields(candidate)
    assert set(fields) == {
        "portal_url",
        "username_field",
        "password_field",
        "extra_fields",
        "login_mode",
        "password_mode",
    }
    assert fields["portal_url"].startswith("http")


# ---------- 扫描 ----------


def test_scan_urls_finds_portal(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/eportal/portal/login"] = DRCOM_HTML
    handler.pages["/portal/login"] = HUAWEI_HTML

    candidates = discovery.scan_urls((f"{base}/eportal/portal/login", f"{base}/portal/login"))
    vendors = {c.vendor for c in candidates}
    assert vendors == {"Dr.COM", "华为"}


def test_scan_urls_skips_dead_address(monkeypatch) -> None:  # noqa: ANN001
    _stub_failing_fetch(monkeypatch)
    assert discovery.scan_urls(("http://127.0.0.1:9/nope",)) == []


def test_scan_urls_ignores_empty_input(monkeypatch) -> None:  # noqa: ANN001
    _stub_failing_fetch(monkeypatch)
    assert discovery.scan_urls(["", "http://127.0.0.1:9/x"]) == []


# ---------- 外壳页深度抓取 ----------


def test_analyze_deep_finds_login_form_through_iframe(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/login"] = NESTED_LOGIN_HTML

    candidate = discovery._analyze_deep(f"{base}/shell", IFRAME_SHELL_HTML, timeout=15.0)

    assert candidate.url == f"{base}/login"
    assert candidate.username_field == "username"
    assert candidate.password_field == "password"
    assert candidate.suggested_login_mode == "http"


def test_analyze_deep_follows_meta_refresh(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/login"] = NESTED_LOGIN_HTML

    candidate = discovery._analyze_deep(f"{base}/shell", META_SHELL_HTML, timeout=15.0)

    assert candidate.url == f"{base}/login"
    assert candidate.username_field == "username"


def test_analyze_deep_follows_302_to_login_page(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/login"] = NESTED_LOGIN_HTML
    handler.redirects["/go"] = "/login"

    candidate = discovery._analyze_deep(
        f"{base}/go", REDIRECT_SHELL_HTML, timeout=15.0,
        status=302, headers={"location": "/login"},
    )

    assert candidate.url == f"{base}/login"
    assert candidate.username_field == "username"


def test_analyze_deep_keeps_shallow_result_when_no_nested_form(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/blank"] = PLAIN_HTML

    candidate = discovery._analyze_deep(f"{base}/shell", IFRAME_SHELL_HTML, timeout=15.0)

    # 找不到内层登录页时原样返回首层结果：没有字段、地址不变，不会更差
    assert candidate.url == f"{base}/shell"
    assert candidate.username_field == ""


def _counting_fetch(monkeypatch: pytest.MonkeyPatch) -> list[str]:  # noqa: ANN001
    calls: list[str] = []
    real_fetch = discovery._fetch

    def fetch(url, timeout=6.0, method="GET", data=None, referer=""):  # noqa: ANN001, ANN202
        calls.append(url)
        return real_fetch(url, timeout=timeout, method=method, data=data, referer=referer)

    monkeypatch.setattr(discovery, "_fetch", fetch)
    return calls


def test_analyze_deep_iframe_cycle_is_bounded(portal_server, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-5：iframe 互指成环不能无限抓取，也不抛 RecursionError。"""
    from campusnet import portal

    base, handler = portal_server
    handler.pages["/a"] = '<html><body><iframe src="/b"></iframe></body></html>'
    handler.pages["/b"] = '<html><body><iframe src="/a"></iframe></body></html>'
    calls = _counting_fetch(monkeypatch)

    candidate = discovery._analyze_deep(f"{base}/a", handler.pages["/a"], timeout=15.0)

    assert candidate.username_field == ""
    assert len(calls) <= 2  # /b 抓一次；/b 指回 /a 被 seen 拦下
    assert len(calls) <= portal.NESTED_PAGE_LIMIT


def test_analyze_deep_wide_nesting_respects_global_budget(portal_server, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-5：多层链式嵌套的总抓取数封顶 NESTED_PAGE_LIMIT。"""
    from campusnet import portal

    base, handler = portal_server
    for i in range(12):
        handler.pages[f"/p{i}"] = f'<html><body><iframe src="/p{i + 1}"></iframe></body></html>'
    handler.pages["/p12"] = NESTED_LOGIN_HTML
    calls = _counting_fetch(monkeypatch)

    candidate = discovery._analyze_deep(
        f"{base}/p0", handler.pages["/p0"], timeout=15.0, depth=12
    )

    assert candidate.username_field == ""
    assert len(calls) == portal.NESTED_PAGE_LIMIT


def test_analyze_deep_three_level_nesting_decays_depth(portal_server) -> None:  # noqa: ANN001
    """security-surface-5：三层嵌套按 depth 递减找到登录页；默认 depth 不越界。"""
    base, handler = portal_server
    handler.pages["/l0"] = '<html><body><iframe src="/l1"></iframe></body></html>'
    handler.pages["/l1"] = '<html><body><iframe src="/l2"></iframe></body></html>'
    handler.pages["/l2"] = '<html><body><iframe src="/l3"></iframe></body></html>'
    handler.pages["/l3"] = NESTED_LOGIN_HTML

    default_candidate = discovery._analyze_deep(f"{base}/l0", handler.pages["/l0"], timeout=15.0)
    assert default_candidate.username_field == ""

    candidate = discovery._analyze_deep(
        f"{base}/l0", handler.pages["/l0"], timeout=15.0, depth=3
    )
    assert candidate.url == f"{base}/l3"
    assert candidate.username_field == "username"
    assert candidate.password_field == "password"


def test_scan_urls_deep_finds_nested_portal(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/shell"] = IFRAME_SHELL_HTML
    handler.pages["/login"] = NESTED_LOGIN_HTML

    candidates = discovery.scan_urls((f"{base}/shell",))

    assert len(candidates) == 1
    assert candidates[0].url == f"{base}/login"
    assert candidates[0].username_field == "username"
    assert candidates[0].password_field == "password"


def test_scan_gateway_uses_candidate_paths(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    host_port = base.replace("http://", "")
    handler.pages["/eportal/portal/login"] = DRCOM_HTML

    candidates = discovery.scan_gateway(host_port, timeout=15.0, limit=2)
    assert any("eportal" in c.url for c in candidates)
    assert all(c.url.startswith("http") for c in candidates)


def test_scan_gateway_on_dead_port_is_empty() -> None:
    # 端口 9（discard）上没有监听者，但各系统对「连一个没人的端口」反应不同：
    # Linux 立刻 ECONNREFUSED，Windows 上低端口常被过滤成丢包，每次连接都要等满
    # timeout——沿用 1.0 时这条在本机单跑要 40 秒（24 条路径 × 2 协议），
    # 看着像卡死。断言只关心「什么都没扫到」，超时给短只是让结论更快拿到。
    assert discovery.scan_gateway("127.0.0.1:9", timeout=0.2) == []


def test_scan_all_gateways_stops_after_first_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """命中第一个网关就停，不要在无关网段上空转。

    review7 tests-quality-1：只验证「命中即停」的控制流——_tcp_reachable / _fetch 都
    打成桩，不再对本地服务真发 26 条路径的真请求（全量跑时偶发 ~3s 回环停滞会把
    timeout 打穿，并且命中失败后会继续扫 127.0.0.1:9 拖满十几秒）。
    """
    host_port = "10.110.0.1:8080"
    touched: list[str] = []

    def fake_tcp(url: str, timeout: float) -> bool:
        touched.append(f"tcp {url}")
        return url.startswith(f"http://{host_port}/")

    def fake_fetch(url: str, timeout: float, method: str = "GET", data=None, referer: str = ""):
        touched.append(f"fetch {url}")
        if url == f"http://{host_port}/eportal/portal/login":
            return 200, DRCOM_HTML, url, {"content-type": "text/html; charset=utf-8"}
        return None

    monkeypatch.setattr(discovery, "_tcp_reachable", fake_tcp)
    monkeypatch.setattr(discovery, "_fetch", fake_fetch)

    found = discovery.scan_all_gateways(
        [host_port, "127.0.0.1:9"], timeout=3.0, per_gateway_limit=1
    )

    assert found and host_port in found[0].url
    assert all("127.0.0.1:9" not in item for item in touched), (
        f"命中第一个网关后不应再探测后续网关：{touched}"
    )


def test_scan_all_gateways_respects_total_limit(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    host_port = base.replace("http://", "")
    for path in ("/eportal/portal/login", "/portal/login", "/cas/login"):
        handler.pages[path] = DRCOM_HTML

    found = discovery.scan_all_gateways(
        [host_port], timeout=15.0, per_gateway_limit=3, total_limit=2
    )
    assert len(found) <= 2


def test_scan_all_gateways_on_dead_ports_is_empty() -> None:
    # 同上：短超时只为在本机（低端口丢包）也能秒回，断言与超时长短无关。
    assert discovery.scan_all_gateways(["127.0.0.1:9"], timeout=0.2) == []


# ---------- 一站式发现 ----------


def test_discover_reports_probe_state(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/free"] = "<html>ok</html>"
    report = discovery.discover(seed=f"{base}/free", timeout=15.0, include_gateway_scan=False)

    assert report["ok"] is False
    assert report["probe_status"] == "online"
    assert report["probe_candidates"] == list(discovery.PROBE_CANDIDATES)
    assert report["hints"]


def test_discover_uses_portal_seed(portal_server) -> None:  # noqa: ANN001
    base, handler = portal_server
    handler.pages["/portal/login"] = HUAWEI_HTML

    report = discovery.discover(seed=f"{base}/portal/login", timeout=15.0, include_gateway_scan=False)
    assert report["ok"] is True
    best = report["candidates"][0]
    assert best["vendor"] == "华为"
    assert best["needs_captcha"] is True
    assert report["hints"]


def test_discover_never_raises_on_garbage_seed(monkeypatch) -> None:  # noqa: ANN001
    _stub_discover(monkeypatch)
    report = discovery.discover(seed="ht!tp://%%%", timeout=1.0, include_gateway_scan=False)
    assert isinstance(report, dict)
    assert report["ok"] is False
    assert report["hints"]


# ---------- P2-9/P2-10：scheme 白名单与畸形 URL ----------


def test_fetch_and_scan_urls_reject_non_http_scheme(tmp_path) -> None:  # noqa: ANN001
    """审查 P2-9：_fetch 不能把 file:// 本地文件当页面读出来。"""
    secret = tmp_path / "secret.html"
    secret.write_text(NESTED_LOGIN_HTML.replace("内层登录页", "SECRET"), encoding="utf-8")
    uri = secret.as_uri()

    assert discovery._fetch(uri, timeout=1.0) is None
    assert discovery.scan_urls((uri,)) == []


def test_analyze_deep_ignores_file_redirect(portal_server, tmp_path) -> None:  # noqa: ANN001
    """审查 P2-9：302 Location: file:// 不能被跟随并解析回显本地文件。"""
    base, _handler = portal_server
    secret = tmp_path / "secret.html"
    secret.write_text(NESTED_LOGIN_HTML.replace("内层登录页", "SECRET"), encoding="utf-8")

    candidate = discovery._analyze_deep(
        f"{base}/go",
        REDIRECT_SHELL_HTML,
        timeout=15.0,
        status=302,
        headers={"location": secret.as_uri()},
    )

    assert candidate.username_field == ""
    assert candidate.password_field == ""
    assert "SECRET" not in candidate.title
    assert candidate.url.startswith("http://")
    assert "file:" not in candidate.url


def test_analyze_deep_ignores_file_redirect_in_nested_page(portal_server, tmp_path) -> None:  # noqa: ANN001
    base, handler = portal_server
    secret = tmp_path / "secret.html"
    secret.write_text(NESTED_LOGIN_HTML.replace("内层登录页", "SECRET"), encoding="utf-8")
    handler.pages["/shell"] = IFRAME_SHELL_HTML
    handler.redirects["/login"] = secret.as_uri()

    candidates = discovery.scan_urls((f"{base}/shell",))

    assert len(candidates) == 1
    assert candidates[0].username_field == ""
    assert "SECRET" not in candidates[0].title
    assert "file:" not in candidates[0].url


def test_malformed_urls_never_raise(monkeypatch) -> None:  # noqa: ANN001
    """审查 P2-10：带方括号的畸形 URL / 非法端口不能把发现流程抛崩。"""
    assert discovery.is_url("http://[::1") is False
    assert discovery.is_url("http://[::1/") is False
    assert discovery.is_url("") is False
    assert discovery.detect_dns_hijack("[::1") is None
    assert discovery._tcp_reachable("http://[::1", 0.1) is False
    assert discovery._tcp_reachable("http://127.0.0.1:notaport/", 0.1) is False
    assert discovery.scan_urls(("http://[::1",)) == []

    _stub_discover(monkeypatch)
    report = discovery.discover(seed="http://[::1", timeout=1.0, include_gateway_scan=False)
    assert isinstance(report, dict)
    assert any("忽略非 http/https" in hint for hint in report["hints"])



def test_discover_candidates_sorted_by_credibility(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """可信度排序：有表单 > 有标题 > 路径含 login；顺带验证按 URL 去重。

    扫描结果换成固定值——真去扫网关的话，结果随跑它的机器所处的网络而变，
    断言得靠 if 兜着，等于没测。
    """
    plain = discovery.PortalCandidate(url="http://10.0.0.1/plain", status=200)
    login_only = discovery.PortalCandidate(url="http://10.0.0.1/login", status=200)
    with_form = discovery.PortalCandidate(
        url="http://10.0.0.1/x",
        status=200,
        title="认证",
        username_field="u",
        password_field="p",
    )
    duplicate = discovery.PortalCandidate(url="http://10.0.0.1/login", status=200)

    _stub_discover(monkeypatch, detected="http://10.0.0.1/portal")
    monkeypatch.setattr(
        discovery,
        "scan_urls",
        lambda urls, timeout=4.0: [plain, login_only, with_form, duplicate],
    )

    report = discovery.discover(
        seed="http://127.0.0.1:9/x", timeout=1.0, include_gateway_scan=False
    )

    assert [c["url"] for c in report["candidates"]] == [
        with_form.url,
        login_only.url,
        plain.url,
    ]


def test_dump_is_json(monkeypatch) -> None:  # noqa: ANN001
    import json

    _stub_discover(monkeypatch)
    report = discovery.discover(seed="http://127.0.0.1:9/x", timeout=1.0, include_gateway_scan=False)
    assert json.loads(discovery.dump(report))["ok"] is False


def test_vendor_tables_cover_all_signatures() -> None:
    """每家厂商都必须有默认登录方式与编码建议，否则分析结果会退化。"""
    for vendor, _tokens in discovery.VENDOR_SIGNATURES:
        assert vendor in discovery.VENDOR_LOGIN_MODES
        assert vendor in discovery.VENDOR_PASSWORD_MODES


def test_portal_paths_are_absolute() -> None:
    assert all(p.startswith("/") for p in discovery.PORTAL_PATHS)
    assert any("eportal" in p for p in discovery.PORTAL_PATHS)  # 覆盖最常见的 Dr.COM
    assert any("sportal" in p for p in discovery.PORTAL_PATHS)


def test_probe_candidates_include_plain_http() -> None:
    assert all(u.startswith("http://") for u in discovery.PROBE_CANDIDATES)
    assert len(set(discovery.PROBE_CANDIDATES)) == len(discovery.PROBE_CANDIDATES)


def test_detect_dns_hijack_ignores_loopback() -> None:
    """回环是自己，不是被劫持的门户。

    以前这里把 127.0.0.1 判成劫持，discover() 就凭空造出 http://127.0.0.1/ 去扫，
    用例的红绿于是取决于跑它的机器上那个端口有没有人应答。
    """
    assert discovery.detect_dns_hijack("127.0.0.1") is None
    assert discovery.detect_dns_hijack("localhost") is None


def test_discover_ignores_non_http_seed(monkeypatch) -> None:  # noqa: ANN001
    """种子来自 API 参数，file:// 这类不能拿去发请求。"""
    _stub_discover(monkeypatch)
    report = discovery.discover(
        seed="file:///etc/hosts", timeout=1.0, include_gateway_scan=False
    )

    assert any("忽略非 http/https" in hint for hint in report["hints"])
    # 种子被换成了默认探活地址：真拿 file:// 去探的话状态会是 unsupported_scheme
    assert report["probe_status"] != "unsupported_scheme"


# ---------- _fetch 的编码嗅探（GBK 老门户） ----------


class _RawHandler(BaseHTTPRequestHandler):
    """直接吐原始字节 + 可控 Content-Type，用来喂 GBK 页面。"""

    protocol_version = "HTTP/1.1"
    routes: dict[str, tuple[int, str, bytes]] = {}

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        status, content_type, body = self.routes.get(path, (404, "text/html", b""))
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


@pytest.fixture
def raw_server():
    handler = type("H", (_RawHandler,), {"routes": {}})
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    host, port = httpd.server_address[0], httpd.server_address[1]
    yield f"http://{host}:{port}", handler
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()


GBK_PORTAL_HTML = "<html><head><title>校园网认证</title></head><body>请登录</body></html>"


def test_fetch_sniffs_gbk_without_charset_header(raw_server) -> None:  # noqa: ANN001
    """没有 charset 头的老门户：GBK 字节必须靠嗅探解出正确中文，而不是乱码。

    回归防护：原来 _fetch 按固定 utf-8 errors=replace 解码，GBK 中文整片变成
    U+FFFD，identify_vendor / _title_of / needs_captcha 全部落空——发现流程对
    这类门户等于全程瞎着走。
    """
    base, handler = raw_server
    handler.routes["/portal"] = (200, "text/html", GBK_PORTAL_HTML.encode("gbk"))

    got = discovery._fetch(f"{base}/portal", timeout=15.0)

    assert got is not None
    status, body, _final, _hdrs = got
    assert status == 200
    assert "校园网认证" in body
    assert "�" not in body


def test_fetch_honors_gbk_content_type(raw_server) -> None:  # noqa: ANN001
    """头里写了 charset=gbk 时按头解，同样不能出乱码。"""
    base, handler = raw_server
    handler.routes["/portal"] = (
        200,
        "text/html; charset=gbk",
        GBK_PORTAL_HTML.encode("gbk"),
    )

    status, body, _final, _hdrs = discovery._fetch(f"{base}/portal", timeout=15.0)

    assert status == 200
    assert "校园网认证" in body
    assert "�" not in body


def test_fetch_decodes_http_error_body_by_sniffing(raw_server) -> None:  # noqa: ANN001
    """HTTPError 分支同样嗅探解码：错误页也可能是 GBK。"""
    base, handler = raw_server
    handler.routes["/portal"] = (404, "text/html", GBK_PORTAL_HTML.encode("gbk"))

    status, body, _final, _hdrs = discovery._fetch(f"{base}/portal", timeout=15.0)

    assert status == 404
    assert "校园网认证" in body
    assert "�" not in body


def test_analyze_portal_srun_adds_ac_id_from_url() -> None:
    """SRUN 门户：?ac_id= 从地址里带进建议的附加字段；没有就不加。"""
    from campusnet import discovery

    html = "<html><title>校园网</title><script>var s = 'srun_bx1';</script></html>"
    cand = discovery.analyze_portal("http://10.0.0.1/srun_portal_pc?ac_id=8&theme=pro", html)
    assert cand.suggested_login_mode == "srun"
    assert cand.extra_fields.get("ac_id") == "8"

    plain = discovery.analyze_portal("http://10.0.0.1/srun_portal_pc", html)
    assert "ac_id" not in plain.extra_fields


def test_analyze_deep_first_level_302_hops_share_budget(portal_server, monkeypatch) -> None:  # noqa: ANN001
    """security-surface-6：首层 302 跟随跳也扣 NESTED_PAGE_LIMIT 预算。"""
    from campusnet import portal

    base, handler = portal_server
    handler.redirects["/r1"] = "/r2"
    handler.redirects["/r2"] = "/r3"
    handler.pages["/r3"] = '<html><body><iframe src="/n1"></iframe></body></html>'
    for i in range(1, 12):
        handler.pages[f"/n{i}"] = f'<html><body><iframe src="/n{i + 1}"></iframe></body></html>'
    calls = _counting_fetch(monkeypatch)

    candidate = discovery._analyze_deep(
        f"{base}/r0", REDIRECT_SHELL_HTML, timeout=15.0, depth=12,
        status=302, headers={"location": "/r1"},
    )

    assert candidate.username_field == ""
    assert len(calls) == portal.NESTED_PAGE_LIMIT


def test_tcp_reachable_rejects_bad_timeout_without_valueerror() -> None:
    """审查 cli-api-12：负值 / NaN / inf 超时在 settimeout 抛 ValueError / OverflowError，
    _tcp_reachable 按不可达返回 False，不把异常甩给发现流程。"""
    for bad in (-1.0, float("nan"), float("inf")):
        assert discovery._tcp_reachable("http://127.0.0.1:9/", bad) is False
