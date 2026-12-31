"""API 接口测试：启动真实 HTTP 服务，走完整请求-响应链路。"""

from __future__ import annotations

import json
import socket
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from campusnet import server as server_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Account, Store


class _Api(str):
    """既是 base URL 字符串，又带着 server 实际在用的 manager。

    用例要往进度缓冲里写数据时必须走同一个 manager，
    另造一个的话路由读的是另一个缓冲，测出来的「空结果」是假象。
    """

    manager: MonitorManager


@pytest.fixture()
def api(store: Store):  # noqa: ANN001
    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager)
    server_mod._install_dispatch(handler)
    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    out = _Api(f"http://127.0.0.1:{httpd.server_address[1]}")
    out.manager = manager
    yield out
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()


@pytest.fixture()
def auth_api(store: Store):  # noqa: ANN001
    """启用鉴权的服务，即绑到局域网时的形态（写接口要求显式令牌）。"""
    from campusnet.auth import ApiAuth

    manager = MonitorManager()
    auth = ApiAuth(token="t" * 43)
    handler = server_mod.build_handler(
        store, manager, auth=auth, auth_required=True
    )
    server_mod._install_dispatch(handler)
    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    out = _Api(f"http://127.0.0.1:{httpd.server_address[1]}")
    out.manager = manager
    yield out
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()


@pytest.fixture()
def proxy_api(store: Store):  # noqa: ANN001
    """声明了「前面有反向代理」的服务，Host 允许是外面的域名。

    默认（没这个声明）会按 DNS 重绑定挡掉同样形状的请求，
    见 test_write_rejects_foreign_host_without_proxy_trust。
    """
    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager, trust_proxy=True)
    server_mod._install_dispatch(handler)
    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    out = _Api(f"http://127.0.0.1:{httpd.server_address[1]}")
    out.manager = manager
    yield out
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()


@pytest.fixture(autouse=True)
def _reset_pair_source_failures():
    """配对来源限速表是模块级全局状态；每个用例前后清空，避免串到别的用例。"""
    server_mod._PAIR_SOURCE_FAILURES.clear()
    yield
    server_mod._PAIR_SOURCE_FAILURES.clear()


def call(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:  # noqa: ANN001
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


@pytest.mark.parametrize(
    "method,path",
    [
        ("POST", "/api/check"),
        ("POST", "/api/monitor/start"),
        ("POST", "/api/events/clear"),
        ("POST", "/api/accounts"),
        ("PUT", "/api/accounts/1"),
        ("DELETE", "/api/accounts/1"),
        ("POST", "/api/quality/sample"),
        ("POST", "/api/speed/test"),
        ("POST", "/api/speed/fix"),
        ("POST", "/api/plugins/run"),
    ],
)
def test_write_routes_reject_foreign_origin(api, method, path):
    request = urllib.request.Request(
        str(api) + path,
        data=b"{}",
        method=method,
        headers={
            "Content-Type": "application/json",
            "Origin": "https://foreign.invalid",
        },
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


EXTENSION_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


def test_write_allows_extension_origin_on_loopback(api) -> None:  # noqa: ANN001
    """浏览器扩展的写请求必须放行，否则「优先交给本地服务」永远不会生效。

    MV3 的 service worker 发非 GET 请求时浏览器会附上扩展来源
    （w3c/webextensions#777），它的 netloc 永远不等于 Host，因此之前必然 403；
    而扩展收到非 2xx 就静默回落——用户看到的是「插件运行正常」，
    实际上本地服务从来没被用过一次。
    """
    request = urllib.request.Request(
        f"{api}/api/events/clear",
        data=b"{}",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Origin": EXTENSION_ORIGIN,
            "Sec-Fetch-Site": "cross-site",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


def test_write_rejects_extension_origin_from_remote_host(api) -> None:  # noqa: ANN001
    """扩展来源只在 Host 是回环时放行：跨机访问仍然必须带令牌。"""
    request = urllib.request.Request(
        f"{api}/api/events/clear",
        data=b"{}",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Host": "10.0.0.9:2268",
            "Origin": EXTENSION_ORIGIN,
        },
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


def test_write_allows_valid_token_from_foreign_origin(auth_api) -> None:  # noqa: ANN001
    """显式令牌有效时跳过同源校验：令牌不是浏览器自动附带的，跨站页伪造不出来。"""
    request = urllib.request.Request(
        f"{auth_api}/api/settings",
        data=b"{}",
        method="PUT",
        headers={
            "Content-Type": "application/json",
            "Origin": "https://evil.example",
            "X-CampusNet-Token": "t" * 43,
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


def test_invalid_token_is_rejected_before_origin_check(auth_api) -> None:  # noqa: ANN001
    """豁免必须是「令牌有效」，不能退化成「带了头就放行」。

    无效令牌在鉴权那一层就被挡下（401），根本走不到同源校验——顺序本身就是
    一道保障：伪造的令牌不会因为「同源豁免」而拿到写权限。
    """
    request = urllib.request.Request(
        f"{auth_api}/api/settings",
        data=b"{}",
        method="PUT",
        headers={
            "Content-Type": "application/json",
            "Origin": "https://evil.example",
            "X-CampusNet-Token": "wrong-" + "t" * 38,
        },
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 401
    error.value.close()


def test_extension_origin_still_needs_token_when_auth_required(auth_api) -> None:  # noqa: ANN001
    """绑到局域网时扩展必须带令牌——同源豁免不构成绕开鉴权的后门。"""
    request = urllib.request.Request(
        f"{auth_api}/api/events/clear",
        data=b"{}",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Origin": EXTENSION_ORIGIN,
        },
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 401
    error.value.close()


@pytest.mark.parametrize(
    "origin", ["https://console.example", "http://console.example"]
)
def test_write_origin_supports_proxy_scheme(proxy_api, origin):
    request = urllib.request.Request(
        str(proxy_api) + "/api/settings",
        data=b"{}",
        method="PUT",
        headers={
            "Content-Type": "application/json",
            "Host": "console.example",
            "Origin": origin,
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


def test_write_rejects_foreign_host_without_proxy_trust(api) -> None:  # noqa: ANN001
    """没声明反代时，Host 是外部域名的写请求要按 DNS 重绑定挡掉。

    这不是「反代用不了」的副作用，而是它的另一半：攻击者把自己的域名解析到
    127.0.0.1，浏览器眼里页面与被访问的服务同源，Origin 与 Host 自然相等，
    同源校验必然通过——这条请求与反代流量在服务端一模一样，
    所以只能靠部署者显式声明来区分。
    """
    request = urllib.request.Request(
        str(api) + "/api/power/off",
        data=b"{}",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Host": "evil.example:2268",
            "Origin": "http://evil.example:2268",
        },
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


def test_read_rejects_foreign_host_without_proxy_trust(api) -> None:  # noqa: ANN001
    """GET 也要挡：重绑定下浏览器认为同源，读回的响应它拿得到手里。

    /api/settings 里有 webhook 的密钥，读得到就等于泄露出去。
    """
    request = urllib.request.Request(
        str(api) + "/api/settings",
        headers={"Host": "evil.example:2268"},
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


def test_loopback_hosts_still_pass_without_proxy_trust(api) -> None:  # noqa: ANN001
    """本机自己的三种写法都要照常放行，别把正常访问一起挡了。"""
    for host in ("127.0.0.1", "localhost", "[::1]:2268"):
        request = urllib.request.Request(
            str(api) + "/api/health", headers={"Host": host}
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            assert response.status == 200, host


# —— 跨站 GET ---------------------------------------------------------------
# 浏览器能自动发起的跨站请求不止 POST：`<img src>`、`<script src>`、
# `fetch(mode:'no-cors')` 都能打出一个 GET，而页面拿不到响应（同源策略挡着，
# 这里也不发 CORS 头）。但拿不到响应不等于做不成事——/api/probe、/api/discover
# 会去扫网段、连端口，/api/doctor/power 会跑 powercfg / PowerShell，
# 页面看不见结果也能借着它们驱动本机干活。这就是「盲打 CSRF」。


@pytest.mark.parametrize(
    "path",
    ["/api/probe", "/api/discover", "/api/detect-portal", "/api/doctor/power"],
)
def test_side_effecting_get_rejects_foreign_origin(api, path):  # noqa: ANN001
    """有副作用的 GET 与写请求一样要挡：这些接口不用读响应也能起作用。"""
    request = urllib.request.Request(
        str(api) + path, headers={"Origin": "https://foreign.invalid"}
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


def test_get_rejects_cross_site_marker_without_origin(api) -> None:  # noqa: ANN001
    """跨站的子资源请求不带 Origin，只认 Origin 会漏掉一整类请求。

    `<script src="http://127.0.0.1:2268/api/discover">` 这种就是：没有 Origin，
    但浏览器一定附上 `Sec-Fetch-Site: cross-site`。
    """
    request = urllib.request.Request(
        f"{api}/api/discover", headers={"Sec-Fetch-Site": "cross-site"}
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


def test_read_get_rejects_foreign_origin(api) -> None:  # noqa: ANN001
    """只读的 GET 也一起挡：跨站页确实读不到响应，但服务端没有理由给它开这个口子。"""
    request = urllib.request.Request(
        f"{api}/api/accounts", headers={"Origin": "https://foreign.invalid"}
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


def test_foreign_origin_get_with_valid_token_is_allowed(auth_api) -> None:  # noqa: ANN001
    """令牌有效时 GET 也放行，与写请求同一套豁免。"""
    request = urllib.request.Request(
        f"{auth_api}/api/accounts",
        headers={"Origin": "https://evil.example", "X-CampusNet-Token": "t" * 43},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


@pytest.mark.parametrize("path", ["/healthz", "/api/health", "/api/auth/status"])
def test_public_get_allowed_cross_site(api, path):  # noqa: ANN001
    """白名单里的探活与状态接口必须不受同源校验约束。

    Docker 的 HEALTHCHECK、扩展的存活探测、控制台启动前的「服务起来了没」都走它们，
    而扩展的 fetch 还会带上 cross-site 标记——一刀切会把这三条正常链路一起挡掉，
    而它们都没有副作用，挡下来也换不到安全性。
    """
    request = urllib.request.Request(
        str(api) + path,
        headers={"Origin": "https://foreign.invalid", "Sec-Fetch-Site": "cross-site"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


def test_same_origin_get_still_allowed(api) -> None:  # noqa: ANN001
    """同源 GET 照常放行。浏览器同源请求本就不带 Origin，带了也必须通过——
    别把控制台自己的正常读取一起挡了。"""
    request = urllib.request.Request(
        f"{api}/api/accounts", headers={"Origin": str(api)}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


def test_extension_origin_get_allowed_on_loopback(api) -> None:  # noqa: ANN001
    """扩展来源的 GET 同样放行：它读的是同一批接口，挡掉只会让扩展静默回落。

    这不是提权——任何本机进程本来就能不带令牌直连 127.0.0.1:2268（设计如此），
    而远端网页伪造不出 chrome-extension:// 这个 scheme。
    """
    request = urllib.request.Request(
        f"{api}/api/accounts",
        headers={"Origin": EXTENSION_ORIGIN, "Sec-Fetch-Site": "cross-site"},
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


@pytest.mark.parametrize(
    "value, expected",
    [
        ("1", True),
        ("true", True),
        ("YES", True),
        ("on", True),
        ("", False),
        ("0", False),
        ("no", False),
    ],
)
def test_trust_proxy_env_flag(monkeypatch, value: str, expected: bool) -> None:
    """开关只认明确的真值：写错的字符串（如 off 之外的任意文本）按关闭处理。"""
    monkeypatch.setenv("CAMPUSNET_TRUST_PROXY", value)
    assert server_mod._trust_proxy_enabled() is expected


def test_health(api: _Api) -> None:
    status, data = call(f"{api}/api/health")
    assert status == 200 and data["ok"] is True
    assert data["accounts"] == 0


def test_healthz(api: _Api) -> None:
    status, data = call(f"{api}/healthz")
    assert status == 200 and data["ok"] is True


def test_versioned_path_is_an_alias(api: _Api) -> None:
    """版本化别名：/api/v1/health 与 /api/health 是同一件事。"""
    plain = call(f"{api}/api/health")[1]

    status, data = call(f"{api}/api/v1/health")

    assert status == 200
    assert data["ok"] is True
    assert data["accounts"] == plain["accounts"]


def test_wifi_scan_and_connect_routes(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import wifi as wifi_mod

    ap = wifi_mod.AccessPoint("CAMPUS", "AA:BB:CC:DD:EE:FF", signal=88, band="5 GHz", channel="44")
    monkeypatch.setattr(server_mod.wifi_mod, "scan", lambda interface="": [ap])
    monkeypatch.setattr(server_mod.wifi_mod, "current_ssid", lambda: "MyPhone")
    monkeypatch.setattr(server_mod.wifi_mod, "saved_profiles", lambda: ["CAMPUS"])
    status, data = call(f"{api}/api/wifi/scan")
    assert status == 200 and data["access_points"][0]["ssid"] == "CAMPUS"

    seen: list[list[str]] = []
    monkeypatch.setattr(
        server_mod.wifi_mod,
        "connect_best",
        lambda patterns, **kw: (
            seen.append(list(patterns))
            or wifi_mod.WifiCheck(True, "已连接", "CAMPUS")
        ),
    )
    status, data = call(f"{api}/api/wifi/connect", "POST", {"ssid": "CAMPUS"})
    assert status == 200 and data["ok"] is True and data["ssid"] == "CAMPUS"
    assert seen == [["CAMPUS"]]
    status, data = call(f"{api}/api/wifi/connect", "POST", {})
    assert status == 400
    # 审查 cli-api-10：全空白 patterns 不能返回 200 ok:true「跳过无线连接」
    status, data = call(
        f"{api}/api/wifi/connect", "POST", {"patterns": ["", "  "]}
    )
    assert status == 400 and data["ok"] is False
    assert seen == [["CAMPUS"]]


def test_failover_switch_and_restore_routes(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import failover as failover_mod

    item = failover_mod.Adapter("以太网", "10.0.0.2", gateway="10.0.0.1", index=3, metric=25)
    monkeypatch.setattr(server_mod.failover_mod, "adapters", lambda include_virtual=True: [item])
    monkeypatch.setattr(
        server_mod.failover_mod,
        "switch_to",
        lambda target, store, **kw: {"ok": True, "target": target.name, "commands": ["cmd"]},
    )
    status, data = call(
        f"{api}/api/failover/switch", "POST", {"adapter": "以太网", "confirm": True}
    )
    assert status == 200 and data["result"]["target"] == "以太网"

    monkeypatch.setattr(
        server_mod.failover_mod,
        "restore",
        lambda store, dry_run=False: {"ok": True, "restored": ["cmd"], "dry_run": dry_run},
    )
    status, data = call(f"{api}/api/failover/restore", "POST", {"confirm": True})
    assert status == 200 and data["result"]["restored"] == ["cmd"]


def test_failover_routes(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        server_mod.failover_mod,
        "status",
        lambda **kwargs: {"ok": True, "adapters": [{"name": "以太网", "ip": "10.0.0.2"}]},
    )
    status, data = call(f"{api}/api/failover")
    assert status == 200 and data["failover"]["adapters"][0]["name"] == "以太网"

    status, data = call(f"{api}/api/failover/switch", "POST", {"adapter": "以太网"})
    assert status == 400 and "confirm" in data["error"]


def test_egress_route(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        server_mod.egress_mod,
        "status",
        lambda **kwargs: {"ok": True, "public_ip": "203.0.113.1", "stun": {"behavior": "unknown"}},
    )
    status, data = call(f"{api}/api/egress")
    assert status == 200 and data["ok"] is True
    assert data["egress"]["public_ip"] == "203.0.113.1"


def test_usage_route(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        server_mod.usage_mod,
        "collect_all",
        lambda store, account_id=0, timeout=6.0: {
            "ok": True,
            "items": [{"account_name": "模拟账号", "ok": True, "online": True, "used_human": "1.00 GB"}],
        },
    )
    status, data = call(f"{api}/api/usage?account=1")
    assert status == 200 and data["ok"] is True
    assert data["usage"][0]["used_human"] == "1.00 GB"


def test_usage_account_filter_rejects_invalid_and_negative(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 cli-api-9：usage 的 account 非法/负数返回 400，不再静默折成 0=全部。"""
    calls: list[tuple[str, object]] = []

    def fake_collect(store, account_id=0, timeout=6.0):  # noqa: ANN001, ANN201
        calls.append(("collect", account_id))
        return {"ok": True, "items": []}

    def fake_sample(store, account_id=0, timeout=6.0):  # noqa: ANN001, ANN201
        calls.append(("sample", account_id))
        return {"ok": True, "items": [], "saved": 0}

    def fake_history(store, account_id=0, limit=20):  # noqa: ANN001, ANN201
        calls.append(("history", account_id))
        return {"ok": True, "items": []}

    def fake_daily(store, account_id=0):  # noqa: ANN001, ANN201
        calls.append(("summary", account_id))
        return {"ok": True, "items": []}

    monkeypatch.setattr(server_mod.usage_mod, "collect_all", fake_collect)
    monkeypatch.setattr(server_mod.usage_mod, "sample", fake_sample)
    monkeypatch.setattr(server_mod.usage_mod, "history", fake_history)
    monkeypatch.setattr(server_mod.usage_mod, "daily_usage", fake_daily)

    for url in (
        "/api/usage?account=abc",
        "/api/usage?account=-1",
        "/api/usage/history?account=abc",
        "/api/usage/history?account=-1",
        "/api/usage/summary?account=abc",
        "/api/usage/summary?account=-1",
    ):
        status, data = call(f"{api}{url}")
        assert status == 400 and data["ok"] is False, (url, status, data)
        assert "account" in data["error"], (url, data)
    for bad in ("abc", -1, 1.5, True, ["x"], 10**400):
        status, data = call(f"{api}/api/usage/sample", "POST", {"account": bad})
        assert status == 400 and data["ok"] is False, (bad, data)
    assert calls == []

    # 缺省 / 0 仍是「全部账号」，正整数按账号过滤
    for url, expected in (
        ("/api/usage", 0),
        ("/api/usage?account=0", 0),
        ("/api/usage?account=2", 2),
        ("/api/usage/history", 0),
        ("/api/usage/summary?account=3", 3),
    ):
        status, data = call(f"{api}{url}")
        assert status == 200, (url, data)
    status, data = call(f"{api}/api/usage/sample", "POST", {"account": 4})
    assert status == 200
    assert calls == [
        ("collect", 0),
        ("collect", 0),
        ("collect", 2),
        ("history", 0),
        ("summary", 3),
        ("sample", 4),
    ]


def test_infinity_and_overflowing_json_numbers_return_400(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 security-core-6：Infinity / NaN / 1e999 / 超大整数不能落成 500。"""
    base = {
        "name": "数值",
        "portal_url": "http://10.0.0.1/login",
        "username": "u",
        "password": "p",
    }
    store.clear_events()
    # 非标准常量 Infinity / NaN：入口 parse_constant 直接 400
    for value in (float("inf"), float("nan"), float("-inf")):
        status, data = call(f"{api}/api/accounts", "POST", {**base, "max_retries": value})
        assert status == 400 and data["ok"] is False, (value, data)

    def raw_post(url: str, payload_text: str) -> tuple[int, dict]:
        req = urllib.request.Request(
            url, data=payload_text.encode("utf-8"), method="POST"
        )
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    # 1e999 不是 Infinity 常量，json.loads 会解析成 inf；int(inf) 必须按 400 接住
    status, data = raw_post(
        f"{api}/api/accounts",
        '{"name": "x", "portal_url": "http://10.0.0.1/login", "max_retries": 1e999}',
    )
    assert status == 400 and data["ok"] is False
    status, data = raw_post(f"{api}/api/monitor/start", '{"interval": 1e999}')
    assert status == 400 and data["ok"] is False
    status, data = raw_post(
        f"{api}/api/wake-plans",
        '{"name": "p", "mac": "AA:BB:CC:DD:EE:FF", "schedule": "07:30", "port": 1e999}',
    )
    assert status == 400 and data["ok"] is False

    created = call(f"{api}/api/accounts", "POST", base)[1]
    status, data = raw_post(
        f"{api}/api/accounts/{created['id']}/logout", '{"pause_seconds": 1e999}'
    )
    assert status == 400 and data["ok"] is False

    # 超大整数：int() 本身可以处理，越界由范围校验拒绝；_clamped_float 不能抛 OverflowError
    big = 10**400
    status, data = call(f"{api}/api/accounts", "POST", {**base, "max_retries": big})
    assert status == 400
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": "p", "mac": "AA:BB:CC:DD:EE:FF", "schedule": "07:30", "port": big},
    )
    assert status == 400
    monkeypatch.setattr(
        server_mod.speedup,
        "speedtest_auto",
        lambda **kw: {
            "ok": True,
            "mbps": 1.0,
            "streams": 4,
            "seconds": 2.0,
            "url": "auto",
            "errors": [],
        },
    )
    status, data = call(
        f"{api}/api/speed/test", "POST", {"seconds": 2, "streams": big}
    )
    assert status == 200 and data["ok"] is True, data
    assert server_mod._clamped_float(big, 5.0, 0.5, 30.0) == 5.0
    assert not any(e["stage"] == "api" for e in store.list_events(limit=100))


def test_html_response_has_csp(api: _Api) -> None:
    import urllib.request

    with urllib.request.urlopen(f"{api}/", timeout=30) as resp:
        csp = resp.headers.get("Content-Security-Policy", "")
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'self'" in csp


def test_versioned_write_path_works(api: _Api) -> None:
    status, data = call(
        f"{api}/api/v1/accounts",
        "POST",
        {
            "name": "v1 路径",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "u",
            "password": "p",
        },
    )

    assert status == 201
    assert data["id"] > 0
    # 回包里的账号对象要和顶层 id 一致：前端拿它立刻发登录/注销请求
    assert data["account"]["id"] == data["id"]


@pytest.mark.parametrize("action", ["install", "uninstall"])
def test_bootstart_failure_is_http_error(api, monkeypatch, action):
    result = server_mod.bootstart.BootStatus(
        True, False, None, "simulated failure", False
    )
    monkeypatch.setattr(server_mod.bootstart, action, lambda **kwargs: result)
    status, data = call(f"{api}/api/bootstart/{action}", "POST", {})
    assert status == 500
    assert data["ok"] is False
    assert data["success"] is False
    assert data["error"] == "simulated failure"


@pytest.mark.parametrize(
    "payload",
    [{"port": "abc"}, {"port": 0}, {"port": True}, {"port": 1.5}, {"host": "bad host"}],
)
def test_bootstart_invalid_parameters(api, monkeypatch, payload):
    def unexpected(**kwargs):
        pytest.fail("invalid parameters must not install startup entry")

    monkeypatch.setattr(server_mod.bootstart, "install", unexpected)
    status, data = call(f"{api}/api/bootstart/install", "POST", payload)
    assert status == 400
    assert not data["ok"]


def test_bootstart_defaults_to_listener(api, monkeypatch):
    captured = {}

    def install(**kwargs):
        captured.update(kwargs)
        return server_mod.bootstart.BootStatus(True, True, None, "ok")

    monkeypatch.setattr(server_mod.bootstart, "install", install)
    assert call(f"{api}/api/bootstart/install", "POST", {})[0] == 200
    assert captured == {
        "host": "127.0.0.1",
        "port": int(api.rsplit(":", 1)[1]),
        "mode": "auto",
        "password": "",
    }


def test_bootstart_task_mode_forwards_password_without_recording_it(
    api, store: Store, monkeypatch  # noqa: ANN001
):
    """控制台注册计划任务：模式与密码送到 install()，密码不进响应也不进事件日志。

    密码是这一轮唯一新增的敏感输入——它只该存在于这一次请求里。
    """
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "windows")
    captured = {}

    def install(**kwargs):
        captured.update(kwargs)
        return server_mod.bootstart.BootStatus(
            True, True, None, "已注册计划任务（开机触发，无需登录即运行）"
        )

    monkeypatch.setattr(server_mod.bootstart, "install", install)

    status, data = call(
        f"{api}/api/bootstart/install", "POST", {"mode": "task", "password": "hunter2"}
    )

    assert status == 200
    assert captured["mode"] == "task"
    assert captured["password"] == "hunter2"
    assert "hunter2" not in json.dumps(data)
    events = json.dumps(store.list_events(limit=50), ensure_ascii=False)
    assert "hunter2" not in events
    assert "task" in events  # 载体还是记一笔，排查时用得上


def test_bootstart_task_mode_rejected_off_windows(api, monkeypatch):
    """另外两个平台的替代路径是系统级单元（要 root），控制台装不了。"""
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "linux")
    monkeypatch.setattr(
        server_mod.bootstart,
        "install",
        lambda **kwargs: pytest.fail("非 Windows 上不该走到 install()"),
    )

    status, data = call(
        f"{api}/api/bootstart/install", "POST", {"mode": "task", "password": "x"}
    )

    assert status == 400
    assert "只支持 Windows" in data["error"]


@pytest.mark.parametrize(
    "payload",
    [{"mode": "weird"}, {"mode": "task", "password": 123}, {"mode": None}],
)
def test_bootstart_rejects_bad_mode_payloads(api, monkeypatch, payload):
    monkeypatch.setenv("CAMPUSNET_FORCE_PLATFORM", "windows")
    monkeypatch.setattr(
        server_mod.bootstart,
        "install",
        lambda **kwargs: pytest.fail("参数不对时不该走到 install()"),
    )

    status, data = call(f"{api}/api/bootstart/install", "POST", payload)

    assert status == 400
    assert not data["ok"]


def test_power_action_requires_confirm(api, monkeypatch) -> None:  # noqa: ANN001
    """没有 confirm 就不能关机：防止误点，也防止跨站脚本一键断电。"""
    calls: list[str] = []
    monkeypatch.setattr(
        "campusnet.power.shutdown", lambda *a, **k: calls.append("off") or "cmd"
    )

    status, data = call(f"{api}/api/power/off", "POST", {})

    assert status == 400
    assert calls == []
    assert "确认" in data["error"]


def test_power_info_exposes_wake_instructions(api, monkeypatch) -> None:  # noqa: ANN001
    seen: list[dict] = []
    monkeypatch.setattr(
        "campusnet.power.wake_info",
        lambda **kwargs: seen.append(kwargs) or {
            "macs": ["AC:45:EF:49:B7:F4"],
            "command": "python utils/run.py power wake --mac AC:45:EF:49:B7:F4",
            "notes": ["BIOS 里设断电恢复为 Power On"],
        },
    )

    status, data = call(f"{api}/api/power/info")

    assert status == 200
    assert data["ok"] is True
    assert data["macs"] == ["AC:45:EF:49:B7:F4"]
    assert "power wake" in data["command"]
    # 定向广播要按「手机实际访问的那个地址」算，所以 Host 头必须原样传进去。
    assert seen == [{"host": "127.0.0.1"}]


def test_power_action_executes_with_confirm(api, monkeypatch) -> None:  # noqa: ANN001
    calls: list[str] = []
    monkeypatch.setattr(
        "campusnet.power.shutdown",
        lambda *a, **k: calls.append("off") or "shutdown /s /t 0",
    )

    status, data = call(f"{api}/api/power/off", "POST", {"confirm": True})

    assert status == 200
    assert data["ok"] is True
    assert data["action"] == "off"
    assert data["command"] == "shutdown /s /t 0"
    assert calls == ["off"]


def test_power_action_reboot_and_unknown(api, monkeypatch) -> None:  # noqa: ANN001
    rebooted: list[str] = []
    monkeypatch.setattr(
        "campusnet.power.reboot", lambda *a, **k: rebooted.append("reboot") or "cmd"
    )

    ok_status, ok_data = call(f"{api}/api/power/reboot", "POST", {"confirm": True})
    bad_status, bad_data = call(f"{api}/api/power/format", "POST", {"confirm": True})

    assert ok_status == 200
    assert ok_data["action"] == "reboot"
    assert rebooted == ["reboot"]
    assert bad_status == 404
    assert bad_data["ok"] is False


def test_doctor_power_lists_items(api, monkeypatch) -> None:  # noqa: ANN001
    from campusnet import powerprep

    monkeypatch.setattr(
        "campusnet.powerprep.run",
        lambda fix=False, yes=False, plat=None: [
            powerprep.PowerItem("快速启动", powerprep.OK, "已关闭")
        ],
    )

    status, data = call(f"{api}/api/doctor/power")

    assert status == 200
    assert data["ok"] is True
    assert data["items"][0]["name"] == "快速启动"
    assert data["items"][0]["status"] == "ok"


def test_doctor_power_fix_requires_confirm(api, monkeypatch) -> None:  # noqa: ANN001
    calls: list = []
    monkeypatch.setattr("campusnet.powerprep.run", lambda **k: calls.append(k) or [])

    status, data = call(f"{api}/api/doctor/power/fix", "POST", {})

    assert status == 400
    assert calls == []
    assert "confirm" in data["error"]


def test_doctor_power_fix_executes(api, monkeypatch) -> None:  # noqa: ANN001
    calls: list = []
    monkeypatch.setattr(
        "campusnet.powerprep.run",
        lambda fix=False, yes=False, plat=None: calls.append({"fix": fix, "yes": yes}) or [],
    )

    status, data = call(f"{api}/api/doctor/power/fix", "POST", {"confirm": True})

    assert status == 200
    assert data["ok"] is True
    assert calls == [{"fix": True, "yes": False}]


def test_wake_plans_crud(api) -> None:  # noqa: ANN001
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": "每天开机", "mac": "AA:BB:CC:DD:EE:FF", "schedule": "07:30"},
    )
    assert status == 201
    plan_id = data["id"]

    status, data = call(f"{api}/api/wake-plans")
    assert status == 200
    assert len(data["plans"]) == 1
    assert data["plans"][0]["name"] == "每天开机"

    status, data = call(f"{api}/api/wake-plans/{plan_id}", "DELETE")
    assert status == 200

    status, data = call(f"{api}/api/wake-plans")
    assert data["plans"] == []


def test_wake_plan_validation(api) -> None:  # noqa: ANN001
    status, _ = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": "x", "mac": "bad-mac", "schedule": "07:30"},
    )
    assert status == 400

    status, _ = call(
        f"{api}/api/wake-plans",
        "POST",
        {"name": "x", "mac": "AA:BB:CC:DD:EE:FF", "schedule": "25:00"},
    )
    assert status == 400


def test_devices_crud_and_wake(api, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        "campusnet.power.wake",
        lambda mac, broadcast="255.255.255.255", port=9: f"{broadcast}:{port}",
    )

    status, data = call(
        f"{api}/api/devices",
        "POST",
        {"name": "树莓派", "mac": "11:22:33:44:55:66", "note": "跳板"},
    )
    assert status == 201
    device_id = data["id"]

    status, data = call(f"{api}/api/devices")
    assert len(data["devices"]) == 1

    status, data = call(f"{api}/api/devices/{device_id}/wake", "POST", {})
    assert status == 200
    assert data["ok"] is True

    status, data = call(f"{api}/api/devices/{device_id}", "DELETE")
    assert status == 200


def test_uninstall_consumes_body_on_persistent_connection(api, monkeypatch):
    import http.client

    result = server_mod.bootstart.BootStatus(
        True, True, None, "permission denied", False
    )
    monkeypatch.setattr(server_mod.bootstart, "uninstall", lambda: result)
    monkeypatch.setattr(server_mod.bootstart, "status", lambda: result)
    conn = http.client.HTTPConnection(
        "127.0.0.1", int(api.rsplit(":", 1)[1]), timeout=30
    )
    try:
        conn.request(
            "POST",
            "/api/bootstart/uninstall",
            "{}",
            {"Content-Type": "application/json"},
        )
        response = conn.getresponse()
        assert response.status == 500
        response.read()
        conn.request("GET", "/api/bootstart")
        response = conn.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["installed"] is True
    finally:
        conn.close()


@pytest.mark.parametrize("action", ["install", "uninstall"])
@pytest.mark.parametrize(
    "headers,expected",
    [
        ({"Content-Type": "text/plain"}, 415),
        ({"Content-Type": "application/json", "Origin": "http://evil.example"}, 403),
        ({"Content-Type": "application/json", "Origin": "null"}, 403),
        ({"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"}, 403),
    ],
)
def test_bootstart_rejects_cross_site(api, monkeypatch, action, headers, expected):
    calls = []
    monkeypatch.setattr(
        server_mod.bootstart, action, lambda **kwargs: calls.append(kwargs)
    )
    request = urllib.request.Request(
        f"{api}/api/bootstart/{action}", data=b"{}", headers=headers
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == expected
    error.value.close()
    assert calls == []


def test_account_crud_flow(api: _Api) -> None:
    status, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "宿舍",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "20240001",
            "password": "p@ss",
            "login_mode": "http",
            "password_mode": "base64",
            "max_retries": 2,
        },
    )
    assert status == 201, created
    acc_id = created["id"]
    assert "password" not in created["account"]

    status, listed = call(f"{api}/api/accounts")
    assert status == 200 and len(listed["accounts"]) == 1

    status, updated = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {"name": "宿舍2", "portal_url": "http://10.0.0.1/x", "username": "u2"},
    )
    assert status == 200 and updated["account"]["name"] == "宿舍2"

    status, _ = call(f"{api}/api/accounts/{acc_id}", "DELETE")
    assert status == 200

    status, data = call(f"{api}/api/accounts/{acc_id}", "DELETE")
    assert status == 404 and data["ok"] is False


def test_update_missing_account_404(api: _Api) -> None:
    status, data = call(
        f"{api}/api/accounts/999", "PUT", {"name": "x", "portal_url": "http://a"}
    )
    assert status == 404
    assert "不存在" in data["error"]


def test_update_keeps_password_when_blank_and_replaces_when_given(
    api: _Api, store: Store
) -> None:
    """编辑账号时密码框留空必须保留原密码，填了才覆盖。

    控制台编辑框永远不回显密码（`Account.public()` 不含 password），用户看到的就是
    一个空框，保存时前端把这个空串原样送进 PUT。这里锁住「空串 = 不改、非空 = 覆盖」，
    顺便锁住 `has_password` —— 界面就靠它把「已保存，留空则不修改」讲明白。
    """
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "宿舍",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "u1",
            "password": "OLD",
        },
    )
    acc_id = created["id"]
    assert created["account"]["has_password"] is True
    assert "password" not in created["account"]

    # 只改名字，密码传空串（与控制台的行为一致）——原密码必须留住
    status, updated = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {"name": "宿舍2", "portal_url": "http://10.0.0.1/x", "password": ""},
    )
    assert status == 200, updated
    assert updated["account"]["has_password"] is True
    kept = store.get_account(acc_id)
    assert kept is not None and kept.password == "OLD"

    # 填了新密码就覆盖
    status, updated = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {"name": "宿舍2", "portal_url": "http://10.0.0.1/x", "password": "NEW"},
    )
    assert status == 200, updated
    changed = store.get_account(acc_id)
    assert changed is not None and changed.password == "NEW"
    assert changed.public()["has_password"] is True


def test_account_without_password_reports_has_password_false(api: _Api) -> None:
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "没密码", "portal_url": "http://10.0.0.1/x", "username": "u1"},
    )
    assert created["account"]["has_password"] is False
    assert "password" not in created["account"]


def test_update_null_password_keeps_existing(api: _Api, store: Store) -> None:
    """显式 JSON null 不能把密码写成字面量 "None" 覆盖已存密码（审查 P2）。"""
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "n",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "password": "orig",
        },
    )
    acc = created["id"]
    status, _ = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {"name": "n", "password": None},
    )
    assert status == 200
    kept = store.get_account(acc)
    assert kept is not None and kept.password == "orig"


def test_update_host_change_requires_password(api: _Api) -> None:
    """已存密码的账号改到别的门户主机、没重新填密码 → 400（P1-2）。"""
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "a",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "password": "pw",
        },
    )
    acc = created["id"]
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {"name": "a", "portal_url": "http://evil.example/login", "username": "u"},
    )
    assert status == 400 and "密码确认" in data["error"]
    # 带了新密码（说明调用方本来就知道密码）→ 放行
    status, _ = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "a",
            "portal_url": "http://evil.example/login",
            "username": "u",
            "password": "pw",
        },
    )
    assert status == 200
    # 同一主机内改路径不需要重填密码
    status, _ = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {"name": "a", "portal_url": "http://evil.example/other", "username": "u"},
    )
    assert status == 200


def test_update_capture_template_foreign_host_requires_password(api: _Api) -> None:
    """抓包模板指到别的主机而没重新填密码 → 400（P1-2）。"""
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "b",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "password": "pw",
        },
    )
    acc = created["id"]
    cap = json.dumps({"url": "http://evil.example/login", "method": "POST"})
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "b",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "extra_fields": {"capture": cap},
        },
    )
    assert status == 400 and "同一主机" in data["error"]
    status, _ = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "b",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "extra_fields": {"capture": cap},
            "password": "pw",
        },
    )
    assert status == 200


def test_update_empty_portal_host_requires_pw(api: _Api) -> None:
    """审查 P1（security-core-1）：pppoe/dot1x 账号 portal_url 为空也要过主机门禁。

    上轮 P1-2 的 `if host_old and host_new != host_old` 在旧 host 为空时整段跳过——
    不带密码就能把它改到任意 http 主机，已存密码被保留并提交过去。
    """
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "链路", "login_mode": "pppoe", "username": "u", "password": "pw"},
    )
    acc = created["id"]
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "链路",
            "login_mode": "http",
            "portal_url": "http://evil.example/login",
            "username": "u",
        },
    )
    assert status == 400 and "密码确认" in data["error"]
    status, _ = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "链路",
            "login_mode": "http",
            "portal_url": "http://evil.example/login",
            "username": "u",
            "password": "pw",
        },
    )
    assert status == 200


def test_update_port_change_requires_pw(api: _Api) -> None:
    """审查 P1（security-core-1）：同主机换端口也是换目标（比较键 host:port）。

    显式默认端口与省略等价（http://h:80 == http://h）。
    """
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "p", "portal_url": "http://10.0.0.1/login", "username": "u", "password": "pw"},
    )
    acc = created["id"]
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {"name": "p", "portal_url": "http://10.0.0.1:9999/login", "username": "u"},
    )
    assert status == 400 and "密码确认" in data["error"]
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {"name": "p", "portal_url": "https://10.0.0.1/login", "username": "u"},
    )
    assert status == 400
    status, _ = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {"name": "p", "portal_url": "http://10.0.0.1:80/login", "username": "u"},
    )
    assert status == 200


def test_update_capport_extra_fields_requires_pw(api: _Api) -> None:
    """审查 P1（security-surface-2）：extra_fields 的 captive_api / capport_prefer_user_url
    能改登录目标主机，改它们同样要重新填密码确认。"""
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "c", "portal_url": "http://10.0.0.1/login", "username": "u", "password": "pw"},
    )
    acc = created["id"]
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "c",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "extra_fields": {"captive_api": "http://evil.example/cp"},
        },
    )
    assert status == 400 and "captive_api" in data["error"]
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "c",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "extra_fields": {"capport_prefer_user_url": "1"},
        },
    )
    assert status == 400 and "capport_prefer_user_url" in data["error"]
    status, _ = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "c",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "extra_fields": {"captive_api": "http://evil.example/cp"},
            "password": "pw",
        },
    )
    assert status == 200


def test_create_validation_errors(api: _Api) -> None:
    status, data = call(f"{api}/api/accounts", "POST", {"portal_url": "http://a"})
    assert status == 400 and "名称" in data["error"]

    status, data = call(f"{api}/api/accounts", "POST", {"name": "a"})
    assert status == 400 and "门户地址" in data["error"]

    status, data = call(
        f"{api}/api/accounts", "POST", {"name": "a", "portal_url": "ftp://a"}
    )
    assert status == 400 and "http" in data["error"]

    status, data = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "a", "portal_url": "http://a", "login_mode": "telepathy"},
    )
    assert status == 400 and "登录模式" in data["error"]

    status, data = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "a", "portal_url": "http://a", "password_mode": "rot13"},
    )
    assert status == 400 and "密码编码" in data["error"]


def test_invalid_json_body(api: _Api) -> None:
    req = urllib.request.Request(
        f"{api}/api/accounts", data=b"{not json", method="POST"
    )
    req.add_header("Content-Type", "application/json")
    try:
        urllib.request.urlopen(req, timeout=30)
        raise AssertionError("应当返回 400")
    except urllib.error.HTTPError as exc:
        assert exc.code == 400
        assert "JSON" in exc.read().decode("utf-8")


def test_method_not_allowed(api: _Api) -> None:
    status, data = call(f"{api}/api/health", "POST", {})
    assert status == 405
    assert "GET" in data["error"]


def test_rejected_method_consumes_body_on_persistent_connection(api):
    import http.client

    conn = http.client.HTTPConnection(
        "127.0.0.1", int(api.rsplit(":", 1)[1]), timeout=30
    )
    try:
        for _ in range(3):
            conn.request(
                "POST", "/api/health", "{}", {"Content-Type": "application/json"}
            )
            response = conn.getresponse()
            assert response.status == 405
            response.read()
            conn.request("GET", "/api/health")
            response = conn.getresponse()
            assert response.status == 200
            assert json.loads(response.read())["ok"]
    finally:
        conn.close()


@pytest.mark.parametrize(
    "headers,status",
    [
        ({"Content-Length": "-1"}, 400),
        ({"Content-Length": "invalid"}, 400),
        ({"Content-Length": str(server_mod.MAX_REQUEST_BODY + 1)}, 413),
        ({"Transfer-Encoding": "chunked"}, 400),
    ],
)
def test_request_body_rejects_invalid_framing(api, headers, status):
    import http.client

    conn = http.client.HTTPConnection(
        "127.0.0.1", int(api.rsplit(":", 1)[1]), timeout=30
    )
    try:
        conn.request("POST", "/api/health", headers=headers)
        response = conn.getresponse()
        assert response.status == status
        assert json.loads(response.read())["ok"] is False
    finally:
        conn.close()


def test_request_body_timeout_is_bounded(api, monkeypatch):
    import http.client

    monkeypatch.setattr(server_mod, "BODY_READ_TIMEOUT", 0.1)
    conn = http.client.HTTPConnection(
        "127.0.0.1", int(api.rsplit(":", 1)[1]), timeout=30
    )
    try:
        conn.request("POST", "/api/health", headers={"Content-Length": "10"})
        response = conn.getresponse()
        assert response.status == 408
        response.read()
    finally:
        conn.close()


def test_request_body_truncated_is_rejected(api):
    import http.client
    import socket

    conn = http.client.HTTPConnection(
        "127.0.0.1", int(api.rsplit(":", 1)[1]), timeout=30
    )
    try:
        conn.request("POST", "/api/health", body=b"{", headers={"Content-Length": "10"})
        conn.sock.shutdown(socket.SHUT_WR)
        response = conn.getresponse()
        assert response.status == 400
        response.read()
    finally:
        conn.close()


def test_unknown_api_path_returns_json_404(api: _Api) -> None:
    status, data = call(f"{api}/api/nope")
    assert status == 404 and data["ok"] is False


def test_probe_endpoint(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    # 不真连 127.0.0.1:9：Windows 连死端口被拒要 ~1s，这里只验路由接线与响应形状。
    monkeypatch.setattr(
        server_mod.probe_mod,
        "probe",
        lambda url, timeout=5.0, insecure=False: server_mod.probe_mod.ProbeResult(
            False, "unreachable", "stub", url
        ),
    )
    status, data = call(f"{api}/api/probe?url=http://127.0.0.1:9/x&timeout=2")
    assert status == 200
    assert data["result"]["online"] is False and data["result"]["status"] == "unreachable"


def test_detect_portal_endpoint(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(server_mod.probe_mod, "detect_portal_url", lambda url: "")
    status, data = call(f"{api}/api/detect-portal?url=http://127.0.0.1:9/x")
    assert status == 200
    assert data["portal_url"] == "" and data["hint"]


def test_discover_endpoint_without_scan(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    seen: dict = {}

    def fake_discover(seed: str = "", timeout: float = 4.0, include_gateway_scan: bool = True):
        seen.update(seed=seed, timeout=timeout, include_gateway_scan=include_gateway_scan)
        return {
            "ok": False,
            "candidates": [],
            "probe_candidates": ["http://probe.test/"],
            "hints": ["未能自动发现门户"],
        }

    monkeypatch.setattr(server_mod.discovery, "discover", fake_discover)
    status, data = call(
        f"{api}/api/discover?seed=http://127.0.0.1:9/x&timeout=1&scan=0"
    )
    assert status == 200
    assert seen == {
        "seed": "http://127.0.0.1:9/x",
        "timeout": 1.0,
        "include_gateway_scan": False,
    }
    assert data["ok"] is True
    assert data["report"]["ok"] is False
    assert data["report"]["probe_candidates"]
    assert data["best"] is None
    assert data["account_fields"] is None


def test_discover_endpoint_fills_account_fields(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """探到门户时要把可直接建号的字段一并返回。"""
    from campusnet import discovery as discovery_mod

    candidate = discovery_mod.PortalCandidate(
        url="http://10.0.0.1/eportal/portal/login",
        status=200,
        title="Dr.COM",
        vendor="Dr.COM",
        username_field="DDDDD",
        password_field="upass",
        extra_fields={"0MKKey": ""},
        suggested_login_mode="http",
        suggested_password_mode="base64",
    )
    monkeypatch.setattr(
        server_mod.discovery,
        "discover",
        lambda **_: {
            "ok": True,
            "candidates": [candidate.as_dict()],
            "hints": ["最佳候选"],
        },
    )

    status, data = call(f"{api}/api/discover?seed=http://x/&scan=0")
    assert status == 200
    assert data["best"]["vendor"] == "Dr.COM"
    assert data["account_fields"]["username_field"] == "DDDDD"
    assert data["account_fields"]["password_mode"] == "base64"
    assert data["account_fields"]["extra_fields"] == {"0MKKey": ""}


def test_login_endpoint_reports_missing_account(api: _Api) -> None:
    status, data = call(f"{api}/api/accounts/42/login", "POST", {})
    assert status == 404 and "不存在" in data["error"]


def test_login_endpoint_runs_manual_mode(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    from campusnet import logout as logout_mod
    from campusnet.portal import LoginResult

    monkeypatch.setattr(
        server_mod.portal,
        "login",
        lambda *a, **k: LoginResult("success", "已放行", "detail"),
    )
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "手动",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "password": "p",
        },
    )
    # 暂停中手动登录 = 用户现在就要联网，暂停必须被清掉
    logout_mod.set_pause(store, created["id"], 300)
    status, data = call(f"{api}/api/accounts/{created['id']}/login", "POST", {})
    assert status == 200
    assert data["state"] == "success" and data["message"] == "已放行"
    assert logout_mod.paused_until(store, created["id"]) == 0.0


def _fast_monitor(monkeypatch: pytest.MonkeyPatch) -> None:
    """监控线程别真去探测网络：check_all / 唤醒调度 / 质量采样都换成瞬间返回。

    不然一次探测慢过 stop() 的 5 秒 join，stopped 就会是 False（CI 上偶发）。
    """
    from campusnet import monitor as monitor_mod

    monkeypatch.setattr(monitor_mod.Monitor, "check_all", lambda self: [])
    monkeypatch.setattr(monitor_mod.Monitor, "_dispatch_wake_plans", lambda self: None)
    monkeypatch.setattr(monitor_mod.Monitor, "sample_quality", lambda self, stop=None: None)


def test_monitor_start_stop_and_status(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    _fast_monitor(monkeypatch)
    status, data = call(f"{api}/api/monitor/start", "POST", {"interval": 300})
    assert status == 200 and data["status"]["interval"] == 300
    assert data["status"]["alive"] is True

    status, data = call(f"{api}/api/monitor")
    assert status == 200 and data["status"]["alive"] is True

    status, data = call(f"{api}/api/monitor/stop", "POST", {})
    assert status == 200 and data["stopped"] is True

    status, data = call(f"{api}/api/monitor")
    assert status == 200 and data["status"]["alive"] is False


def test_monitor_start_is_idempotent(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    _fast_monitor(monkeypatch)
    _, first = call(f"{api}/api/monitor/start", "POST", {})
    _, second = call(f"{api}/api/monitor/start", "POST", {})
    assert first["started"] is True
    assert second["started"] is False
    call(f"{api}/api/monitor/stop", "POST", {})


def test_monitor_check_endpoint(api: _Api) -> None:
    status, data = call(f"{api}/api/check", "POST", {})
    assert status == 200
    assert data["results"] == []


def test_events_endpoint(api: _Api) -> None:
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "日志",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "password": "p",
        },
    )
    status, data = call(f"{api}/api/events?limit=10")
    assert status == 200
    assert any("新增账号" in e["message"] for e in data["events"])

    status, scoped = call(f"{api}/api/events?account_id={created['id']}")
    assert status == 200 and scoped["events"]

    status, _ = call(f"{api}/api/events/clear", "POST", {})
    assert status == 200
    _, after = call(f"{api}/api/events")
    assert after["events"] == []


def test_settings_get_and_put(api: _Api) -> None:
    status, data = call(
        f"{api}/api/settings", "PUT", {"interval": 90, "headless": False}
    )
    assert status == 200 and data["settings"]["interval"] == 90

    status, data = call(f"{api}/api/settings")
    assert status == 200 and data["settings"]["headless"] is False


def test_settings_usage_keys_and_float_validation(api: _Api, store: Store) -> None:
    status, data = call(
        f"{api}/api/settings",
        "PUT",
        {"usage_sample_interval": 900, "usage_alert_balance": 10, "usage_alert_used_gb": 2.5},
    )
    assert status == 200, data
    assert data["settings"]["usage_sample_interval"] == 900
    assert data["settings"]["usage_alert_balance"] == 10
    assert data["settings"]["usage_alert_used_gb"] == 2.5

    # 整数也接受（前端 number 框给的是 int），但字符串/布尔一律 400
    status, data = call(f"{api}/api/settings", "PUT", {"usage_alert_used_gb": 5})
    assert status == 200 and data["settings"]["usage_alert_used_gb"] == 5.0
    status, data = call(f"{api}/api/settings", "PUT", {"usage_alert_used_gb": "bad"})
    assert status == 400 and "数字" in data["error"]
    status, data = call(f"{api}/api/settings", "PUT", {"usage_alert_used_gb": True})
    assert status == 400

    # 审查 storage-config-4：非有限 / 超大 / 负数一律 400，不能落库
    store.clear_events()
    for bad in (
        float("inf"),
        float("-inf"),
        float("nan"),
        1e308,
        -0.5,
        1_000_001,
        10**400,
    ):
        status, data = call(
            f"{api}/api/settings", "PUT", {"usage_alert_used_gb": bad}
        )
        assert status == 400 and data["ok"] is False, (bad, data)
    # 原始 JSON 里的 1e999 会解析成 inf，同样拒绝（不依赖 parse_constant）
    req = urllib.request.Request(
        f"{api}/api/settings",
        data=b'{"usage_alert_used_gb": 1e999}',
        method="PUT",
    )
    req.add_header("Content-Type", "application/json")
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(req, timeout=30)
    assert error.value.code == 400
    error.value.close()
    # 边界值仍可写
    status, data = call(f"{api}/api/settings", "PUT", {"usage_alert_used_gb": 1_000_000})
    assert status == 200 and data["settings"]["usage_alert_used_gb"] == 1_000_000.0
    assert not any(e["stage"] == "api" for e in store.list_events(limit=50))


def test_settings_get_sanitizes_legacy_non_finite_float(api: _Api, store: Store) -> None:
    """审查 storage-config-4：存量脏库里的 NaN 不能让响应输出非法 JSON。"""
    store.set_setting("usage_alert_used_gb", float("nan"))
    with urllib.request.urlopen(f"{api}/api/settings", timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        assert resp.status == 200
    assert "NaN" not in raw and "Infinity" not in raw
    data = json.loads(
        raw,
        parse_constant=lambda name: (_ for _ in ()).throw(ValueError(name)),
    )
    assert data["settings"]["usage_alert_used_gb"] is None


def test_settings_quiet_hours_validation_and_roundtrip(api: _Api) -> None:
    status, data = call(
        f"{api}/api/settings", "PUT", {"quiet_hours": " 23:30-07:00 "}
    )
    assert status == 200, data
    assert data["settings"]["quiet_hours"] == "23:30-07:00"
    status, data = call(f"{api}/api/settings")
    assert status == 200 and data["settings"]["quiet_hours"] == "23:30-07:00"

    # 清空 = 关闭
    status, data = call(f"{api}/api/settings", "PUT", {"quiet_hours": ""})
    assert status == 200 and data["settings"]["quiet_hours"] == ""

    for bad in ("25:00-07:00", "23:60-07:00", "12:00-12:00", "night"):
        status, data = call(f"{api}/api/settings", "PUT", {"quiet_hours": bad})
        assert status == 400, (bad, data)
    status, data = call(f"{api}/api/settings", "PUT", {"quiet_hours": 123})
    assert status == 400 and "字符串" in data["error"]


def test_account_accepts_eportal_login_mode(api: _Api) -> None:
    status, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "ACSetting",
            "portal_url": "http://10.0.0.1/eportal/?c=ACSetting&a=Login",
            "username": "u1",
            "password": "p",
            "login_mode": "eportal",
        },
    )
    assert status == 201, created
    assert created["account"]["login_mode"] == "eportal"


def test_settings_stealth_keys_roundtrip_and_apply(api: _Api) -> None:
    """隐身参数能写、能读，并且写完后运行期配置立即生效。"""
    from campusnet import stealth

    payload = {
        "stealth_profile": "firefox",
        "stealth_jitter_pct": 25,
        "stealth_redact": False,
        "stealth_mask_network": True,
    }
    status, data = call(f"{api}/api/settings", "PUT", payload)
    assert status == 200, data
    for key, value in payload.items():
        assert data["settings"][key] == value, key

    status, data = call(f"{api}/api/settings")
    assert status == 200
    for key, value in payload.items():
        assert data["settings"][key] == value, key

    cfg = stealth.config()
    assert cfg["profile"] == "firefox"
    assert abs(cfg["jitter"] - 0.25) < 1e-9
    assert cfg["redact"] is False and cfg["mask_network"] is True
    assert "Firefox" in stealth.user_agent()


@pytest.mark.parametrize(
    "payload",
    [
        {"stealth_profile": 1},
        {"stealth_profile": ["chrome"]},
        {"stealth_jitter_pct": "15"},
        {"stealth_jitter_pct": True},
        {"stealth_redact": "yes"},
        {"stealth_mask_network": 1},
    ],
)
def test_settings_stealth_rejects_bad_type(api: _Api, payload: dict) -> None:
    status, data = call(f"{api}/api/settings", "PUT", payload)
    assert status == 400, payload
    assert data["ok"] is False


def test_settings_stealth_unknown_profile_keeps_current(api: _Api) -> None:
    """拼错档位名不报错，但也不该把当前档位改坏。"""
    from campusnet import stealth

    call(f"{api}/api/settings", "PUT", {"stealth_profile": "chrome"})
    status, data = call(f"{api}/api/settings", "PUT", {"stealth_profile": "netscape"})
    assert status == 200
    assert stealth.config()["profile"] == "chrome"


def test_settings_rejects_unknown_key(api: _Api) -> None:
    """不在白名单里的键要 400，而不是悄悄落库。

    没有白名单时任何 JSON 都能写进 settings 表，而 MonitorManager.ensure()
    会 `int(get_setting("interval"))`——一条 {"interval": "abc"} 就够让服务
    从此起不来，坏值在库里，重启也没用。
    """
    status, data = call(f"{api}/api/settings", "PUT", {"whatever": 1})
    assert status == 400
    assert "不可写" in data["error"]


@pytest.mark.parametrize(
    "payload",
    [
        {"interval": "abc"},
        {"interval": True},
        {"interval": 1.5},
        {"headless": "yes"},
        {"max_events": None},
        {"notify_url": 123},
        {"notify_events": "failing"},
        {"notify_events": [1, 2]},
    ],
)
def test_settings_rejects_bad_type(api: _Api, payload: dict) -> None:
    """类型不对一律 400。

    True 单列一条：bool 是 int 的子类，不单独判就会当成 1 悄悄写进去。
    """
    status, data = call(f"{api}/api/settings", "PUT", payload)
    assert status == 400, payload
    assert data["ok"] is False


def test_rejected_setting_never_reaches_the_store(api: _Api, store: Store) -> None:
    """校验要在落库之前，且同一请求里合法的键也不能先写进去一半。"""
    status, _ = call(
        f"{api}/api/settings", "PUT", {"headless": True, "interval": "abc"}
    )
    assert status == 400
    assert store.get_setting("interval", None) is None, "坏值不该落库"
    assert store.get_setting("headless", None) is None, "整批都该被拒，不能写一半"


def test_static_index_is_served(api: _Api) -> None:
    with urllib.request.urlopen(f"{api}/", timeout=30) as resp:
        html = resp.read().decode("utf-8")
    assert resp.status == 200
    assert "校园网自连" in html


def test_static_missing_file_404(api: _Api) -> None:
    status, data = call(f"{api}/nope.html")
    assert status == 404 and data["ok"] is False


def test_pwa_assets_served(api: _Api) -> None:
    with urllib.request.urlopen(f"{api}/manifest.webmanifest", timeout=30) as resp:
        manifest = resp.read().decode("utf-8")
        manifest_ctype = resp.headers.get("Content-Type", "")
    assert resp.status == 200
    assert "application/manifest+json" in manifest_ctype
    assert '"display": "standalone"' in manifest

    with urllib.request.urlopen(f"{api}/service-worker.js", timeout=30) as resp:
        sw = resp.read().decode("utf-8")
        sw_ctype = resp.headers.get("Content-Type", "")
    assert resp.status == 200
    assert "javascript" in sw_ctype
    assert "campusnet-shell" in sw

    with urllib.request.urlopen(f"{api}/icons/icon192.png", timeout=30) as resp:
        raw = resp.read()
        png_ctype = resp.headers.get("Content-Type", "")
    assert resp.status == 200
    assert "image/png" in png_ctype
    assert raw[:8] == b"\x89PNG\r\n\x1a\n"


def test_pair_generate_and_claim(api: _Api) -> None:
    status, data = call(f"{api}/api/pair", "POST", {})
    assert status == 200
    code = data["code"]
    assert len(code) == 6
    assert data["url"].endswith("#pair=" + code)

    status, data = call(f"{api}/api/pair/claim", "POST", {"code": code})
    assert status == 200
    assert data["ok"] is True

    # 单次使用：第二次报 401
    status, data = call(f"{api}/api/pair/claim", "POST", {"code": code})
    assert status == 401


def test_pair_claim_rejects_wrong_code(api: _Api) -> None:
    status, data = call(f"{api}/api/pair/claim", "POST", {"code": "ZZZZZZ"})
    assert status == 401


def test_pair_claim_requires_code(api: _Api) -> None:
    status, _ = call(f"{api}/api/pair/claim", "POST", {})
    assert status == 400


def test_pair_claim_sets_session_cookie(auth_api: _Api) -> None:
    # 用显式令牌生成配对码（/api/pair 需要认证）
    req = urllib.request.Request(
        f"{auth_api}/api/pair",
        data=b"{}",
        method="POST",
        headers={"Content-Type": "application/json", "X-CampusNet-Token": "t" * 43},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        code = json.loads(resp.read().decode("utf-8"))["code"]

    # claim 是公开接口，凭码换会话 Cookie
    req = urllib.request.Request(
        f"{auth_api}/api/pair/claim",
        data=json.dumps({"code": code}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        cookie = resp.headers.get("Set-Cookie", "")

    assert "campusnet_session=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie


def test_notify_channels_listed(api: _Api) -> None:
    status, data = call(f"{api}/api/notify/channels")
    assert status == 200
    assert data["channels"]["bark"] == "Bark"
    assert data["channels"]["wecom"] == "企业微信机器人"


def test_notify_test_requires_config(api: _Api) -> None:
    status, _ = call(f"{api}/api/notify/test", "POST", {})
    assert status == 400


def test_notify_test_sends_when_configured(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("campusnet.notify.send_test", lambda notifier: True)
    call(f"{api}/api/settings", "PUT", {"notify_channel": "bark", "notify_key": "k"})

    status, data = call(f"{api}/api/notify/test", "POST", {})

    assert status == 200
    assert data["ok"] is True


def test_path_traversal_blocked(api: _Api) -> None:
    status, _ = call(f"{api}/../config.json")
    assert status in (403, 404)


def test_server_exception_returns_500(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        server_mod.Store,
        "list_accounts",
        lambda self: (_ for _ in ()).throw(RuntimeError("boom")),
    )
    status, data = call(f"{api}/api/accounts")
    assert status == 500
    assert "RuntimeError" in data["error"]
    assert "boom" not in data["error"]  # 异常消息只进事件日志，不回给客户端


def test_account_password_kept_when_blank_on_update(api: _Api) -> None:
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "保留",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "password": "orig",
        },
    )
    status, _ = call(
        f"{api}/api/accounts/{created['id']}",
        "PUT",
        {
            "name": "改名",
            "portal_url": "http://10.0.0.1/x",
            "username": "u",
            "password": "",
        },
    )
    assert status == 200

    status, data = call(f"{api}/api/accounts")
    assert data["accounts"][0]["name"] == "改名"


# ---------- /api/progress 实时进度 ----------
# 前端每 900ms 拉一次，这个路由此前零测试覆盖。


def test_progress_empty_buffer(api: _Api) -> None:
    status, data = call(f"{api}/api/progress")
    assert status == 200
    assert data["ok"] is True
    assert data["items"] == []
    assert data["seq"] == 0
    assert data["checking"] is False


def test_progress_returns_emitted_items(api: _Api, store: Store) -> None:  # noqa: ANN001
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    monitor.emit_progress(account, "probe", "正在探测")
    monitor.emit_progress(account, "done", "已放行")

    status, data = call(f"{api}/api/progress")
    assert status == 200
    assert len(data["items"]) == 2
    assert data["seq"] == 2
    assert data["items"][0]["stage"] == "probe"
    assert data["items"][1]["message"] == "已放行"


def test_progress_seq_filter_is_incremental(api: _Api, store: Store) -> None:  # noqa: ANN001
    """带 seq 回来只拿新增部分，前端靠这个避免重复渲染。"""
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    for i in range(5):
        monitor.emit_progress(account, "probe", f"第 {i} 条")

    status, data = call(f"{api}/api/progress?seq=3")
    assert status == 200
    assert [i["message"] for i in data["items"]] == ["第 3 条", "第 4 条"]
    assert data["seq"] == 5


def test_progress_seq_zero_returns_all(api: _Api, store: Store) -> None:  # noqa: ANN001
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    monitor.emit_progress(account, "probe", "唯一一条")

    _, data = call(f"{api}/api/progress?seq=0")
    assert len(data["items"]) == 1


def test_progress_future_seq_returns_empty(api: _Api, store: Store) -> None:  # noqa: ANN001
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    monitor.emit_progress(account, "probe", "一条")

    _, data = call(f"{api}/api/progress?seq=999")
    assert data["items"] == []


def test_progress_filters_by_account(api: _Api, store: Store) -> None:  # noqa: ANN001
    monitor = api.manager.ensure(store)
    a1 = Account(id=1, name="甲", portal_url="http://a", username="u", password="p")
    a2 = Account(id=2, name="乙", portal_url="http://b", username="u", password="p")
    monitor.emit_progress(a1, "probe", "甲的进度")
    monitor.emit_progress(a2, "probe", "乙的进度")
    monitor.emit_progress(a1, "done", "甲结束了")

    _, data = call(f"{api}/api/progress?seq=0&account_id=1")
    assert [i["message"] for i in data["items"]] == ["甲的进度", "甲结束了"]


def test_progress_latest_mode_returns_tail(api: _Api, store: Store) -> None:  # noqa: ANN001
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    for i in range(20):
        monitor.emit_progress(account, "probe", f"第 {i} 条")

    _, data = call(f"{api}/api/progress?latest=1&limit=5")
    assert len(data["items"]) == 5
    assert data["items"][-1]["message"] == "第 19 条"


@pytest.mark.parametrize("flag", ["0", "false", ""])
def test_progress_latest_flag_false_falls_back_to_seq(
    api: _Api, store: Store, flag: str
) -> None:  # noqa: ANN001
    """latest=0 / false / 空 都应走增量模式，不能被当成真。"""
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    for i in range(5):
        monitor.emit_progress(account, "probe", f"第 {i} 条")

    _, data = call(f"{api}/api/progress?latest={flag}&seq=3")
    assert [i["message"] for i in data["items"]] == ["第 3 条", "第 4 条"]


def test_progress_rejects_non_integer_seq(api: _Api) -> None:
    status, data = call(f"{api}/api/progress?seq=abc")
    assert status == 400
    assert "seq" in data["error"]


def test_progress_rejects_non_integer_account_id(api: _Api) -> None:
    status, data = call(f"{api}/api/progress?account_id=xyz")
    assert status == 400
    assert "account_id" in data["error"]


def test_progress_blank_account_id_means_all(api: _Api, store: Store) -> None:  # noqa: ANN001
    """account_id 留空表示不过滤，不该报 400。"""
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    monitor.emit_progress(account, "probe", "一条")

    status, data = call(f"{api}/api/progress?account_id=")
    assert status == 200
    assert len(data["items"]) == 1


def test_progress_reports_checking_state(api: _Api, store: Store) -> None:  # noqa: ANN001
    """前端据此决定进度面板是否继续转。"""
    monitor = api.manager.ensure(store)
    status, data = call(f"{api}/api/progress")
    assert status == 200
    assert data["checking"] is monitor.running


def test_progress_items_carry_ts_for_display(api: _Api, store: Store) -> None:  # noqa: ANN001
    monitor = api.manager.ensure(store)
    account = Account(
        id=1, name="甲", portal_url="http://a", username="u", password="p"
    )
    monitor.emit_progress(account, "probe", "带时间戳")

    _, data = call(f"{api}/api/progress")
    item = data["items"][0]
    assert set(item) == {"account_id", "account_name", "stage", "message", "ts", "seq"}
    assert isinstance(item["ts"], (int, float))


# ---------- 请求体边界 ----------


def test_empty_body_is_treated_as_empty_object(api: _Api) -> None:
    """无请求体时 _read_body 返回空字典，而不是报错。"""
    status, data = call(f"{api}/api/settings", "PUT")
    assert status == 200 and data["ok"] is True


def test_non_object_json_body_is_rejected(api: _Api) -> None:
    """合法 JSON 但不是对象（数组/字符串）也要 400。"""
    req = urllib.request.Request(
        f"{api}/api/settings", data=b"[1, 2, 3]", method="PUT"
    )
    req.add_header("Content-Type", "application/json")
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(req, timeout=30)
    assert error.value.code == 400
    assert "JSON 对象" in error.value.read().decode("utf-8")
    error.value.close()


def test_duplicate_content_length_is_rejected(api: _Api) -> None:
    """重复的 Content-Length 头必须拒绝（请求走私防御）。"""
    import socket

    host, port = "127.0.0.1", int(api.rsplit(":", 1)[1])
    with socket.create_connection((host, port), timeout=30) as sock:
        sock.sendall(
            b"POST /api/health HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Content-Length: 0\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
        raw = sock.recv(4096)
    assert b"400" in raw


def test_request_target_without_leading_slash_cannot_skip_auth(
    auth_api: _Api,
) -> None:
    """request-target 不带前导斜杠，不能绕过鉴权与回环校验。

    RFC 9112 要求 origin-form 以 `/` 开头，但 stdlib 的 `parse_request` 不校验
    （只把开头的 `//` 折叠成一个 `/`）。而路由匹配用的是 `strip("/")`，于是
    `GET api/settings` 照样命中模板，却绕开所有 `path.startswith("/api/")` 的
    门禁——鉴权与 Host 回环校验一起跳过，服务绑到 `0.0.0.0` 时局域网内零令牌
    就能读设置（含 notify_key）、读账号、关机。
    """
    import socket

    def raw_get(target: str, token: str = "") -> bytes:
        host, port = "127.0.0.1", int(auth_api.rsplit(":", 1)[1])
        auth = f"Authorization: Bearer {token}\r\n" if token else ""
        request = f"GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n{auth}Connection: close\r\n\r\n"
        with socket.create_connection((host, port), timeout=30) as sock:
            sock.sendall(request.encode("ascii"))
            return sock.recv(4096).split(b"\r\n", 1)[0]

    # 绝对 URI 请求行（RFC 9112 absolute-form）经 urlsplit 后 path 带前导 `//`，
    # 同样命中 strip("/") 的模板却绕开 path.startswith("/api/") 门禁（P0，
    # 2026-12-27 审查实测无令牌 200）。前导斜杠归一后必须与普通路径一样要令牌。
    for target in (
        "api/settings",
        "//api/settings",
        "http://x//api/settings",
        "http://x///api/settings",
    ):
        assert b" 401 " in raw_get(target), target

    # 同样这条斜杠缺失的路径，带上真令牌就该正常工作：证明 401 来自鉴权门，
    # 而不是这条路径被归一化改坏了（否则「一律 401」也能骗过上面两行）。
    assert b" 200 " in raw_get("api/settings", token="t" * 43)
    assert b" 200 " in raw_get("http://x//api/settings", token="t" * 43)


# ---------- 旧版 _dispatch 分支 ----------


def test_base_dispatch_handles_all_methods(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """不装 _install_dispatch 时，ApiHandler._dispatch / do_* 仍是活代码路径。"""
    from http.server import ThreadingHTTPServer

    handler = server_mod.build_handler(store, MonitorManager())
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    try:
        # 命中路由
        status, data = call(f"{base}/api/health")
        assert status == 200 and data["ok"] is True
        # 路径不存在且没有同名路由 -> 走静态资源 -> 404
        status, data = call(f"{base}/api/nope")
        assert status == 404 and data["ok"] is False
        # 路径存在但方法不匹配 -> 405
        for method in ("POST", "PUT", "DELETE"):
            status, data = call(f"{base}/api/health", method, {})
            assert status == 405 and data["ok"] is False
        # 处理器主动抛 ApiError -> 原样返回状态码
        status, data = call(f"{base}/api/accounts", "POST", {})
        assert status == 400
        # 处理器抛非 ApiError -> 兜底 500，且记一条事件
        # 载体是「让 store 抛」：以前这里借的是「timeout 传非法值会 ValueError」，
        # 而那个参数已经改成夹取，用例会静默变成在测 200，测不到兜底。
        monkeypatch.setattr(store, "list_accounts", lambda: 1 / 0)
        status, data = call(f"{base}/api/health")
        assert status == 500 and "ZeroDivisionError" in data["error"]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------- 直接调用路由函数（参数缺失时无法经 HTTP 到达） ----------


def _route_fn(store: Store, key: tuple[str, str]):  # noqa: ANN202
    handler = server_mod.build_handler(store, MonitorManager())
    return handler.routes[key]


def test_delete_account_without_id_param(store: Store) -> None:
    """缺少 params（旧分发器不注入模板参数）时报「缺少账号 ID」。"""
    fn = _route_fn(store, ("DELETE", "/api/accounts/{id}"))
    with pytest.raises(server_mod.ApiError) as error:
        fn({"query": {}, "path": "/api/accounts/1", "params": {}}, None)
    assert error.value.status == 400
    assert "缺少账号 ID" in error.value.message


def test_delete_wake_plan_without_id_param(store: Store) -> None:
    fn = _route_fn(store, ("DELETE", "/api/wake-plans/{id}"))
    with pytest.raises(server_mod.ApiError) as error:
        fn({"query": {}, "path": "/api/wake-plans/1", "params": {}}, None)
    assert error.value.status == 400
    assert "缺少计划 ID" in error.value.message


def test_bootstart_install_rejects_non_tcp_address(store: Store) -> None:
    """监听地址不是 TCP 元组（如 unix socket）时返回 500。"""
    import types

    fn = _route_fn(store, ("POST", "/api/bootstart/install"))

    class _Stub:
        headers = {"Content-Type": "application/json"}
        close_connection = False
        server = types.SimpleNamespace(server_address="unix-socket")

        def _read_body(self):
            return {}

    with pytest.raises(server_mod.ApiError) as error:
        fn({"query": {}, "path": "/api/bootstart/install"}, _Stub())
    assert error.value.status == 500


# ---------- 通知旁路失败不影响主流程 ----------


def test_power_action_swallows_notify_failure(api: _Api, monkeypatch) -> None:  # noqa: ANN001
    """通知渠道挂了也必须把电源动作结果正常返回。"""
    monkeypatch.setattr("campusnet.power.shutdown", lambda *a, **k: "cmd")

    class _Boom:
        @staticmethod
        def from_store(store):  # noqa: ANN001, ANN205
            raise RuntimeError("通知渠道不可用")

    monkeypatch.setattr("campusnet.notify.Notifier", _Boom)

    status, data = call(f"{api}/api/power/off", "POST", {"confirm": True})
    assert status == 200 and data["ok"] is True


# ---------- 各错误分支 ----------


def test_delete_account_non_integer_id(api: _Api) -> None:
    status, data = call(f"{api}/api/accounts/abc", "DELETE")
    assert status == 400 and data["ok"] is False


def test_login_with_non_integer_account_id(api: _Api) -> None:
    status, data = call(f"{api}/api/accounts/abc/login", "POST", {})
    assert status == 400 and "非法" in data["error"]


def test_monitor_start_applies_headless_and_autostart(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    _fast_monitor(monkeypatch)
    status, data = call(
        f"{api}/api/monitor/start",
        "POST",
        {"interval": 120, "headless": True, "autostart": True},
    )
    assert status == 200 and data["status"]["alive"] is True
    call(f"{api}/api/monitor/stop", "POST", {})


def test_power_action_reports_power_error(api: _Api, monkeypatch) -> None:  # noqa: ANN001
    from campusnet import power as power_mod

    def _boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise power_mod.PowerError("拒绝访问")

    monkeypatch.setattr("campusnet.power.shutdown", _boom)
    status, data = call(f"{api}/api/power/off", "POST", {"confirm": True})
    assert status == 500
    assert "拒绝访问" in data["error"]


def test_notify_test_reports_send_failure(api: _Api, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr("campusnet.notify.send_test", lambda notifier: False)
    call(f"{api}/api/settings", "PUT", {"notify_channel": "bark", "notify_key": "k"})

    status, data = call(f"{api}/api/notify/test", "POST", {})
    assert status == 502 and data["ok"] is False


def test_wake_plan_requires_all_fields(api: _Api) -> None:
    status, _ = call(f"{api}/api/wake-plans", "POST", {"name": "只有名字"})
    assert status == 400


def test_wake_plan_rejects_non_integer_port(api: _Api) -> None:
    status, _ = call(
        f"{api}/api/wake-plans",
        "POST",
        {
            "name": "x",
            "mac": "AA:BB:CC:DD:EE:FF",
            "schedule": "07:30",
            "port": "abc",
        },
    )
    assert status == 400


def test_wake_plan_delete_non_integer_id(api: _Api) -> None:
    status, _ = call(f"{api}/api/wake-plans/abc", "DELETE")
    assert status == 400


def test_wake_plan_delete_missing_returns_404(api: _Api) -> None:
    status, data = call(f"{api}/api/wake-plans/999", "DELETE")
    assert status == 404 and data["ok"] is False


def test_device_requires_name_and_mac(api: _Api) -> None:
    status, _ = call(f"{api}/api/devices", "POST", {"name": "只有名字"})
    assert status == 400


def test_device_rejects_bad_mac(api: _Api) -> None:
    status, _ = call(f"{api}/api/devices", "POST", {"name": "x", "mac": "not-a-mac"})
    assert status == 400


def test_delete_device_missing_returns_404(api: _Api) -> None:
    status, data = call(f"{api}/api/devices/999", "DELETE")
    assert status == 404 and data["ok"] is False


def test_wake_device_missing_returns_404(api: _Api) -> None:
    status, data = call(f"{api}/api/devices/999/wake", "POST", {})
    assert status == 404 and data["ok"] is False


def test_wake_device_reports_power_error(api: _Api, monkeypatch) -> None:  # noqa: ANN001
    from campusnet import power as power_mod

    def _boom(*args, **kwargs):  # noqa: ANN002, ANN003
        raise power_mod.PowerError("广播失败")

    monkeypatch.setattr("campusnet.power.wake", _boom)
    _, created = call(
        f"{api}/api/devices", "POST", {"name": "树莓派", "mac": "11:22:33:44:55:66"}
    )
    status, data = call(f"{api}/api/devices/{created['id']}/wake", "POST", {})
    assert status == 400
    assert "广播失败" in data["error"]


# ---------- 配对码：过期与锁定 ----------


def test_pair_claim_rejects_expired_code(api: _Api, store: Store) -> None:  # noqa: ANN001
    from campusnet import pair as pair_mod

    code = "ABC123"
    store.add_pair_code(pair_mod.code_hash(code), "1970-01-01 00:00:00")
    status, data = call(f"{api}/api/pair/claim", "POST", {"code": code})
    assert status == 401
    assert "过期" in data["error"]


def test_pair_claim_locked_after_repeated_failures(
    api: _Api, store: Store
) -> None:  # noqa: ANN001
    from campusnet import pair as pair_mod

    code = "XYZ789"
    chash = pair_mod.code_hash(code)
    store.add_pair_code(chash, "2999-01-01 00:00:00")
    for _ in range(pair_mod.MAX_FAILURES):
        store.record_pair_failure(chash)

    status, data = call(f"{api}/api/pair/claim", "POST", {"code": code})
    assert status == 429
    assert data["ok"] is False


# ---------- /api/auth/* ----------


def test_auth_status_without_auth(api: _Api) -> None:
    status, data = call(f"{api}/api/auth/status")
    assert status == 200
    assert data["required"] is False
    assert data["authenticated"] is True


def test_auth_login_without_auth_is_noop(api: _Api) -> None:
    """未启用鉴权时登录接口直接放行。"""
    status, data = call(f"{api}/api/auth/login", "POST", {})
    assert status == 200
    assert data["required"] is False


def test_auth_login_rejects_wrong_token(auth_api: _Api) -> None:
    status, data = call(f"{auth_api}/api/auth/login", "POST", {"token": "wrong"})
    assert status == 401 and data["ok"] is False


def test_auth_login_accepts_correct_token(auth_api: _Api) -> None:
    status, data = call(f"{auth_api}/api/auth/login", "POST", {"token": "t" * 43})
    assert status == 200
    assert data["authenticated"] is True


def test_auth_logout_clears_session(auth_api: _Api) -> None:
    status, data = call(f"{auth_api}/api/auth/logout", "POST", {})
    assert status == 200 and data["ok"] is True


# ---------- 来源校验的边界 ----------


def test_extension_origin_from_bracketed_loopback_host(api: _Api) -> None:
    """Host 为 [::1]（带方括号的 IPv6）时也算回环，扩展写请求放行。"""
    request = urllib.request.Request(
        f"{api}/api/events/clear",
        data=b"{}",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Host": "[::1]:2268",
            "Origin": EXTENSION_ORIGIN,
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 200


def test_malformed_origin_is_rejected(api: _Api) -> None:
    """Origin 无法解析（如残缺的 IPv6）时按跨来源拒绝。"""
    request = urllib.request.Request(
        f"{api}/api/settings",
        data=b"{}",
        method="PUT",
        headers={"Content-Type": "application/json", "Origin": "http://[::1"},
    )
    with pytest.raises(urllib.error.HTTPError) as error:
        urllib.request.urlopen(request, timeout=30)
    assert error.value.code == 403
    error.value.close()


# ---------- CORS 预检 ----------


def test_options_preflight_is_handled(api: _Api) -> None:
    request = urllib.request.Request(f"{api}/api/health", method="OPTIONS")
    with urllib.request.urlopen(request, timeout=30) as response:
        assert response.status == 204
        assert "GET" in response.headers.get("Allow", "")
        assert response.headers.get("Access-Control-Allow-Methods")


# ---------- serve(): 启动、自启、退出清理 ----------


class _FakeLock:
    """替代 SingleInstance，记录释放次数。"""

    def __init__(self, path):  # noqa: ANN001
        self.path = path
        self.releases = 0

    def acquire(self) -> bool:
        return True

    def holder_pid(self):  # noqa: ANN201
        return 4321

    def release(self) -> None:
        self.releases += 1


class _FakeManager:
    """替代 MonitorManager，避免真的起监控线程。"""

    def __init__(self) -> None:
        self.started = False
        self.stopped = 0

    def start(self, store) -> None:  # noqa: ANN001
        self.started = True

    def stop(self) -> None:
        self.stopped += 1


def _patch_serve_env(monkeypatch, lock, manager, server_cls) -> None:  # noqa: ANN001
    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", lambda path: lock)
    monkeypatch.setattr(server_mod, "MonitorManager", lambda: manager)
    monkeypatch.setattr(server_mod, "ApiAuth", lambda *a, **k: object())
    monkeypatch.setattr(
        server_mod.ports, "resolve_ports", lambda spec, **kw: {p: p for p in spec}
    )
    # serve() 现在实例化的是 _QuietServer（ThreadingHTTPServer 的子类）
    monkeypatch.setattr(server_mod, "_QuietServer", server_cls)


class _BlockingServer:
    """serve_forever 立刻抛 KeyboardInterrupt，模拟 Ctrl+C。"""

    def __init__(self, address, handler):  # noqa: ANN001
        self.server_address = address
        self.daemon_threads = False
        self.closed = False

    def serve_forever(self, *args, **kwargs):  # noqa: ANN002, ANN003
        raise KeyboardInterrupt

    def shutdown(self) -> None:
        pass

    def server_close(self) -> None:
        self.closed = True


def test_serve_exits_when_instance_running(store: Store, monkeypatch, capsys) -> None:  # noqa: ANN001
    class _BusyLock(_FakeLock):
        def acquire(self) -> bool:
            return False

    lock = _BusyLock("x")
    _patch_serve_env(monkeypatch, lock, _FakeManager(), _BlockingServer)

    with pytest.raises(SystemExit) as error:
        server_mod.serve(store=store, host="127.0.0.1", port=12345)

    assert error.value.code == 1
    assert "已有实例运行" in capsys.readouterr().err
    assert lock.releases == 0


def test_serve_exits_when_port_unavailable(store: Store, monkeypatch, capsys) -> None:  # noqa: ANN001
    lock = _FakeLock("x")

    def _boom(spec, **kwargs):  # noqa: ANN001, ANN003
        raise OSError("端口被占用")

    _patch_serve_env(monkeypatch, lock, _FakeManager(), _BlockingServer)
    monkeypatch.setattr(server_mod.ports, "resolve_ports", _boom)

    with pytest.raises(SystemExit) as error:
        server_mod.serve(store=store, host="127.0.0.1", port=12345)

    assert error.value.code == 1
    assert "端口被占用" in capsys.readouterr().err
    assert lock.releases == 1


def test_serve_exits_when_bind_fails(store: Store, monkeypatch, capsys) -> None:  # noqa: ANN001
    lock = _FakeLock("x")

    class _BadServer:
        def __init__(self, address, handler):  # noqa: ANN001
            raise OSError("绑定失败")

    _patch_serve_env(monkeypatch, lock, _FakeManager(), _BadServer)

    with pytest.raises(SystemExit) as error:
        server_mod.serve(store=store, host="127.0.0.1", port=12345)

    assert error.value.code == 1
    assert "绑定失败" in capsys.readouterr().err
    assert lock.releases == 1


def test_serve_rejects_half_tls_args_without_overwriting(
    store: Store, tmp_path, monkeypatch, capsys
) -> None:  # noqa: ANN001
    """只给 --tls-cert / --tls-key 之一：退出码 2，且不能覆盖用户文件（P1-6）。"""
    lock = _FakeLock("x")
    _patch_serve_env(monkeypatch, lock, _FakeManager(), _BlockingServer)
    cert = tmp_path / "my-cert.pem"
    cert.write_text("USER CERT", encoding="ascii")
    cases = (
        {"tls_cert": str(cert)},
        {"tls_key": str(cert)},
        {"tls": True, "tls_cert": str(cert)},
        {"tls": True, "tls_key": str(cert)},
    )
    for kwargs in cases:
        with pytest.raises(SystemExit) as error:
            server_mod.serve(store=store, host="127.0.0.1", port=12345, **kwargs)
        assert error.value.code == 2
        assert "必须同时提供" in capsys.readouterr().err
    assert cert.read_text(encoding="ascii") == "USER CERT"
    assert lock.releases == 0


def test_serve_missing_user_tls_files_fail_without_selfsign(
    store: Store, tmp_path, monkeypatch, capsys
) -> None:  # noqa: ANN001
    """两个都给了但文件不存在：直接报错，不能生成自签写回用户路径（P1-6）。"""
    lock = _FakeLock("x")
    _patch_serve_env(monkeypatch, lock, _FakeManager(), _BlockingServer)
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    with pytest.raises(SystemExit) as error:
        server_mod.serve(
            store=store, host="127.0.0.1", port=12345, tls_cert=str(cert), tls_key=str(key)
        )
    assert error.value.code == 1
    assert "不存在" in capsys.readouterr().err
    assert not cert.exists() and not key.exists()
    assert lock.releases == 1


def test_serve_blocking_stops_cleanly_on_interrupt(
    store: Store, monkeypatch, capsys
) -> None:  # noqa: ANN001
    """阻塞模式遇 Ctrl+C 后必须停监控、关服务、释放单实例锁。"""
    lock = _FakeLock("x")
    manager = _FakeManager()
    created: dict = {}

    class _InterruptServer(_BlockingServer):
        def __init__(self, address, handler):  # noqa: ANN001
            super().__init__(address, handler)
            created["server"] = self

    _patch_serve_env(monkeypatch, lock, manager, _InterruptServer)

    # 非回环地址 -> 启用鉴权，覆盖打印令牌提示的分支
    httpd = server_mod.serve(store=store, host="10.0.0.9", port=12345, autostart=True)

    assert httpd is created["server"]
    assert manager.started is True
    assert manager.stopped >= 1
    assert httpd.closed is True
    assert lock.releases == 1
    out = capsys.readouterr().out
    assert "正在停止" in out
    assert "令牌保护" in out


def test_serve_non_blocking_releases_on_shutdown(
    store: Store, monkeypatch
) -> None:  # noqa: ANN001
    """非阻塞模式返回 httpd；shutdown/server_close 各自触发一次释放。"""
    lock = _FakeLock("x")
    manager = _FakeManager()

    class _NoopServer:
        def __init__(self, address, handler):  # noqa: ANN001
            self.server_address = address
            self.daemon_threads = False
            self.shutdown_called = False

        def serve_forever(self, *args, **kwargs):  # noqa: ANN002, ANN003
            return

        def shutdown(self) -> None:
            self.shutdown_called = True

        def server_close(self) -> None:
            self.closed = True

    _patch_serve_env(monkeypatch, lock, manager, _NoopServer)

    httpd = server_mod.serve(store=store, host="127.0.0.1", port=12345, blocking=False)

    assert httpd.shutdown_called is False  # serve 只是包了一层，不会自动调用
    httpd.shutdown()
    httpd.server_close()
    assert manager.stopped >= 1
    assert lock.releases == 1


# ---------- 参数边界与配对码限速 ----------


def test_pair_claim_throttles_missing_codes(api: _Api) -> None:
    """猜不存在的码原本不计数，等于给在线暴力猜解开了绿灯。"""
    from campusnet import pair as pair_mod

    server_mod._PAIR_SOURCE_FAILURES.clear()
    try:
        statuses = [
            call(f"{api}/api/pair/claim", "POST", {"code": f"AAAAA{i}"})[0]
            for i in range(pair_mod.MAX_FAILURES)
        ]
    finally:
        # 这张表是模块级的，不清会串到别的用例上
        server_mod._PAIR_SOURCE_FAILURES.clear()

    assert statuses[:-1] == [401] * (pair_mod.MAX_FAILURES - 1)
    assert statuses[-1] == 429


def test_pair_claim_locked_source_stops_writing_events(api: _Api, store: Store) -> None:
    """锁定后继续重试不再往 events 表写（审查 P2）。"""
    from campusnet import pair as pair_mod

    server_mod._PAIR_SOURCE_FAILURES.clear()
    try:
        for i in range(pair_mod.MAX_FAILURES):
            call(f"{api}/api/pair/claim", "POST", {"code": f"BBBBB{i}"})
        before = len(store.list_events(limit=500))
        statuses = [
            call(f"{api}/api/pair/claim", "POST", {"code": f"CCCCC{i}"})[0]
            for i in range(5)
        ]
        after = len(store.list_events(limit=500))
    finally:
        server_mod._PAIR_SOURCE_FAILURES.clear()

    assert statuses == [429] * 5
    assert after == before


def test_events_limit_is_clamped(api: _Api) -> None:
    """limit 传非法值不报错，夹到区间内照常返回。"""
    status, data = call(f"{api}/api/events?limit=abc")

    assert status == 200 and data["ok"] is True


def test_create_wake_plan_rejects_out_of_range_port(api: _Api) -> None:
    status, data = call(
        f"{api}/api/wake-plans",
        "POST",
        {
            "name": "早八",
            "mac": "AA:BB:CC:DD:EE:FF",
            "schedule": "07:30",
            "port": 70000,
        },
    )

    assert status == 400 and "65535" in data["error"]


def _create_account(api: _Api, name: str) -> int:
    status, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": name,
            "portal_url": "http://10.0.0.1/",
            "username": "u",
            "password": "p",
            "enabled": True,
        },
    )
    assert status == 201
    return created["id"]


def test_update_account_clears_credential_cooldown(api: _Api, store: Store) -> None:
    """PUT /api/accounts/{id} 要顺手清掉该账号的登录冷却。

    冷却只能等时间自然走完，而界面上的提示写的是「改对密码请更新账号」——
    不清冷却，用户照做了也还得干等，那句话就成了空头支票。
    """
    acc_id = _create_account(api, "张三")
    monitor = api.manager.ensure(store)
    monitor._credential_cooldown[acc_id] = time.monotonic() + 600

    status, _ = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {
            "name": "张三",
            "portal_url": "http://10.0.0.1/",
            "username": "u",
            "password": "corrected",
            "enabled": True,
        },
    )

    assert status == 200
    assert acc_id not in monitor._credential_cooldown


def test_delete_account_clears_credential_cooldown(api: _Api, store: Store) -> None:
    """删号要一并清掉冷却：rowid 会被复用，新账号可能白继承上一个账号的冷却。"""
    acc_id = _create_account(api, "李四")
    monitor = api.manager.ensure(store)
    monitor._credential_cooldown[acc_id] = time.monotonic() + 600

    status, _ = call(f"{api}/api/accounts/{acc_id}", "DELETE")

    assert status == 200
    assert acc_id not in monitor._credential_cooldown


def test_idle_connection_is_closed_by_header_read_timeout(store: Store) -> None:
    """连上却不发数据的连接要被读超时踢掉。

    请求行与请求头走的是 rfile.readline()，本身没有任何时限——不设超时的话，
    ThreadingHTTPServer 会为每个空连接留一条线程，几十个就能把服务饿死。
    这里把超时压到 0.3 秒，免得用例真等满 10 秒。
    """
    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager)
    server_mod._install_dispatch(handler)
    handler.timeout = 0.3

    from http.server import ThreadingHTTPServer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    sock = socket.create_connection(httpd.server_address, timeout=30)
    try:
        sock.settimeout(30)
        # 一个字节都不发，等服务端自己超时收摊
        assert sock.recv(100) == b"", "空连接应被读超时关闭"
        # 服务不该被这条连接拖住：新请求照常响应
        status, _ = call(f"{base}/api/health")
        assert status == 200
    finally:
        sock.close()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------- 网络质量与网速调优 ----------


def test_quality_get_empty_and_put_settings(api: _Api) -> None:
    status, data = call(f"{api}/api/quality")
    assert status == 200
    assert data["latest"] is None and data["samples"] == []
    assert data["summary"]["count"] == 0
    assert data["settings"]["quality_enabled"] is True
    assert data["settings"]["quality_interval"] == 60

    status, data = call(
        f"{api}/api/settings", "PUT",
        {
            "quality_enabled": False,
            "quality_interval": 30,
            "quality_alert_score": 60,
            "quality_alert_after": 2,
            "speedtest_url": "https://example.com/file",
        },
    )
    assert status == 200
    assert data["settings"]["quality_enabled"] is False
    assert data["settings"]["quality_interval"] == 30
    assert data["settings"]["speedtest_url"] == "https://example.com/file"

    status, data = call(f"{api}/api/settings", "PUT", {"quality_enabled": "yes"})
    assert status == 400


def test_quality_sample_endpoint(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet.monitor import Monitor

    sample = {
        "score": 88, "grade": "优", "latency_ms": 9.0, "jitter_ms": 1.0, "loss_pct": 0.0,
        "dns_ms": 8.0, "portal_ms": 5.0, "canary_ms": 20.0, "online": True, "detail": "ok",
    }
    monkeypatch.setattr(Monitor, "sample_quality", lambda self: sample)
    status, data = call(f"{api}/api/quality/sample", "POST", {})
    assert status == 200 and data["sample"]["score"] == 88

    monkeypatch.setattr(Monitor, "sample_quality", lambda self: None)
    status, data = call(f"{api}/api/quality/sample", "POST", {})
    assert status == 500 and "失败" in data["error"]


def test_speed_diagnose_endpoint(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import speedup as speedup_mod

    items = [
        speedup_mod.TuneItem("link", "物理链路", "ok", "1000 Mbps"),
        speedup_mod.TuneItem("tcp_ecn", "ECN", "warn", "disabled", "应启用", True),
    ]
    monkeypatch.setattr(speedup_mod, "diagnose", lambda: items)
    status, data = call(f"{api}/api/speed")
    assert status == 200
    assert data["ok"] is True and len(data["items"]) == 2
    assert data["counts"] == {"ok": 1, "warn": 1}
    assert data["items"][1]["fixable"] is True


def test_speed_test_endpoint_with_and_without_url(api: _Api, monkeypatch: pytest.MonkeyPatch, store: Store) -> None:
    from campusnet import speedup as speedup_mod

    seen: dict = {}

    def fake_speedtest(url="", streams=4, seconds=6.0, timeout=15.0):  # noqa: ANN001, ANN201
        seen.update(url=url, streams=streams, seconds=seconds)
        return {"ok": True, "mbps": 123.4, "bytes": 1000, "seconds": 6.0, "streams": streams, "url": url, "errors": []}

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.update(auto=True, streams=streams)
        return {"ok": True, "mbps": 99.0, "bytes": 1000, "seconds": 6.0, "streams": streams, "url": "auto", "errors": []}

    monkeypatch.setattr(speedup_mod, "speedtest", fake_speedtest)
    monkeypatch.setattr(speedup_mod, "speedtest_auto", fake_auto)

    status, data = call(f"{api}/api/speed/test", "POST", {"url": "https://example.com/big", "streams": 8, "seconds": 2})
    assert status == 200 and data["ok"] is True and data["mbps"] == 123.4
    assert seen == {"url": "https://example.com/big", "streams": 8, "seconds": 2.0}

    status, data = call(f"{api}/api/speed/test", "POST", {})
    assert status == 200 and data["url"] == "auto"
    assert seen.get("auto") is True

    status, data = call(f"{api}/api/speed/test", "POST", {"url": 123})
    assert status == 400

    events = store.list_events(limit=10)
    assert any(e["stage"] == "speed" for e in events)


def test_speed_test_endpoint_multi_and_max_routes(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import speedup as speedup_mod

    calls: list[dict] = []

    def fake_multi(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        calls.append({"kind": "multi", "urls": urls, "streams": streams, "seconds": seconds})
        return {"ok": True, "mbps": 222.0, "bytes": 10, "seconds": seconds, "streams": streams,
                "url": "m", "urls": ["m"], "errors": []}

    def fake_squeeze(urls=None, seconds=4.0, multi=False):  # noqa: ANN001, ANN201
        calls.append({"kind": "squeeze", "urls": urls, "seconds": seconds, "multi": multi})
        return {"ok": True, "mbps": 333.0, "bytes": 10, "seconds": seconds, "streams": 8,
                "url": "s", "errors": [], "squeezed": True, "ramp": []}

    monkeypatch.setattr(speedup_mod, "speedtest_multi", fake_multi)
    monkeypatch.setattr(speedup_mod, "speedtest_squeeze", fake_squeeze)

    status, data = call(f"{api}/api/speed/test", "POST", {"multi": True, "streams": 8, "seconds": 2})
    assert status == 200 and data["ok"] is True and data["mbps"] == 222.0
    assert calls[-1] == {"kind": "multi", "urls": None, "streams": 8, "seconds": 2.0}

    status, data = call(f"{api}/api/speed/test", "POST", {"max": True, "multi": True, "url": "https://x/y"})
    assert status == 200 and data["mbps"] == 333.0
    assert calls[-1]["kind"] == "squeeze" and calls[-1]["multi"] is True
    assert calls[-1]["urls"] == ["https://x/y"]


def test_speed_test_endpoint_bind_and_per_interface(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import speedup as speedup_mod

    calls: list[dict] = []

    def fake_bound(bind, urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        calls.append({"kind": "bind", "bind": bind, "urls": urls, "streams": streams, "seconds": seconds})
        return {"ok": True, "mbps": 77.0, "bytes": 10, "seconds": seconds, "streams": streams,
                "url": "x", "urls": ["x"], "errors": [], "bind": {"name": "以太网", "ip": "10.0.0.2"}}

    def fake_interfaces(urls=None, streams=2, seconds=3.0):  # noqa: ANN001, ANN201
        calls.append({"kind": "interfaces", "urls": urls, "streams": streams, "seconds": seconds})
        return {"ok": True, "mbps": 120.0, "best": {"name": "WLAN", "mbps": 120.0},
                "interfaces": [{"name": "以太网", "ip": "10.0.0.2", "ok": True, "mbps": 50.0,
                                "errors": []}]}

    monkeypatch.setattr(speedup_mod, "speedtest_bound", fake_bound)
    monkeypatch.setattr(speedup_mod, "speedtest_interfaces", fake_interfaces)

    status, data = call(f"{api}/api/speed/test", "POST", {"bind": "以太网", "url": "https://x/y", "seconds": 2})
    assert status == 200 and data["ok"] is True and data["bind"]["ip"] == "10.0.0.2"
    assert calls[-1] == {"kind": "bind", "bind": "以太网", "urls": ["https://x/y"], "streams": 4, "seconds": 2.0}

    status, data = call(f"{api}/api/speed/test", "POST", {"per_interface": True, "streams": 2, "seconds": 2})
    assert status == 200 and data["ok"] is True and data["mbps"] == 120.0
    assert calls[-1] == {"kind": "interfaces", "urls": None, "streams": 2, "seconds": 2.0}


def test_ipv6_status_endpoint_and_speed_ipv6_route(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import ipv6 as ipv6_mod
    from campusnet import speedup as speedup_mod

    monkeypatch.setattr(
        ipv6_mod, "status",
        lambda: {"ok": True, "addresses": [], "exit_ip": "2408::1", "has_route": True, "probes": [], "best": None},
    )
    status, data = call(f"{api}/api/ipv6")
    assert status == 200 and data["ok"] is True and data["status"]["exit_ip"] == "2408::1"

    seen: dict = {}

    def fake_v6(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        seen.update(urls=urls, streams=streams, seconds=seconds)
        return {"ok": True, "mbps": 300.0, "bytes": 10, "seconds": seconds, "streams": streams,
                "url": "v6", "urls": ["v6"], "errors": [], "ipv6": True}

    monkeypatch.setattr(speedup_mod, "speedtest_ipv6", fake_v6)
    status, data = call(f"{api}/api/speed/test", "POST", {"ipv6": True, "streams": 4, "seconds": 2})
    assert status == 200 and data["ok"] is True and data["ipv6"] is True
    assert seen == {"urls": None, "streams": 4, "seconds": 2.0}


def test_speed_test_upload_and_both_routes(api: _Api, monkeypatch: pytest.MonkeyPatch, store: Store) -> None:
    from campusnet import speedup as speedup_mod

    calls: list[dict] = []

    def fake_upload(urls=None, streams=4, seconds=6.0, timeout=15.0, source_ip=""):  # noqa: ANN001, ANN201
        calls.append({"kind": "upload", "urls": urls, "streams": streams, "seconds": seconds})
        return {"ok": True, "mbps": 66.0, "bytes": 10, "seconds": seconds, "streams": streams,
                "url": "u", "urls": ["u"], "errors": [], "upload": True}

    def fake_auto(urls=None, streams=4, seconds=6.0):  # noqa: ANN001, ANN201
        calls.append({"kind": "auto", "urls": urls, "seconds": seconds})
        return {"ok": True, "mbps": 88.0, "bytes": 10, "seconds": seconds, "streams": streams,
                "url": "d", "urls": ["d"], "errors": []}

    monkeypatch.setattr(speedup_mod, "speedtest_upload", fake_upload)
    monkeypatch.setattr(speedup_mod, "speedtest_auto", fake_auto)

    status, data = call(f"{api}/api/speed/test", "POST", {"upload": True, "streams": 2, "seconds": 2})
    assert status == 200 and data["ok"] is True and data["upload"] is True and data["mbps"] == 66.0
    assert calls[-1] == {"kind": "upload", "urls": None, "streams": 2, "seconds": 2.0}

    # 审查 cli-api-8：API 的上传分支也要尊重显式 url（与 CLI --upload --url 对齐）
    status, data = call(
        f"{api}/api/speed/test",
        "POST",
        {"upload": True, "url": "  https://up.example/endpoint  ", "seconds": 2},
    )
    assert status == 200 and data["upload"] is True
    assert calls[-1] == {
        "kind": "upload",
        "urls": ["https://up.example/endpoint"],
        "streams": 4,
        "seconds": 2.0,
    }

    status, data = call(f"{api}/api/speed/test", "POST", {"both": True, "seconds": 2})
    assert status == 200 and data["ok"] is True and data["both"] is True
    assert data["mbps"] == 88.0 and data["upload_mbps"] == 66.0
    assert data["download"]["mbps"] == 88.0 and data["upload"]["mbps"] == 66.0
    assert [c["kind"] for c in calls[-2:]] == ["auto", "upload"]
    kinds = [r["kind"] for r in store.list_speed_tests(limit=10)]
    assert "download" in kinds and "upload" in kinds
    speed_events = [e["message"] for e in store.list_events(limit=20) if e["stage"] == "speed"]
    assert speed_events and not any("None" in m for m in speed_events)
    assert any("下行 88.0 Mbps / 上行 66.0 Mbps" in m for m in speed_events)


def test_speed_history_endpoints(api: _Api, monkeypatch: pytest.MonkeyPatch, store: Store) -> None:
    from campusnet import speedup as speedup_mod

    monkeypatch.setattr(
        speedup_mod,
        "speedtest_auto",
        lambda streams=4, seconds=6.0: {
            "ok": True, "mbps": 150.0, "bytes": 1000, "seconds": seconds, "streams": streams,
            "url": "auto", "errors": [],
        },
    )
    status, data = call(f"{api}/api/speed/test", "POST", {"seconds": 3})
    assert status == 200 and data["ok"] is True

    status, data = call(f"{api}/api/speed/history?limit=5")
    assert status == 200 and data["ok"] is True
    items = data["items"]
    assert len(items) == 1 and items[0]["mbps"] == 150.0 and items[0]["kind"] == "download"
    assert items[0]["url"] == "auto"

    status, data = call(f"{api}/api/speed/history/clear", "POST", {})
    assert status == 200 and data["cleared"] == 1
    status, data = call(f"{api}/api/speed/history")
    assert status == 200 and data["items"] == []


def test_speed_fix_requires_confirm_and_records_event(api: _Api, monkeypatch: pytest.MonkeyPatch, store: Store) -> None:
    from campusnet import speedup as speedup_mod

    calls: list[dict] = []

    def fake_apply(include_dns=False, dry_run=False, *, dns_servers_to_set=None, aggressive=False):  # noqa: ANN001, ANN201
        calls.append({"include_dns": include_dns, "aggressive": aggressive})
        return [speedup_mod.FixResult("tcp_rss", "RSS", "netsh ...", True, "ok")]

    def fake_restore(dry_run=False, *, dns_interface="", aggressive=False):  # noqa: ANN001, ANN201
        calls.append({"restore": True, "dns_interface": dns_interface, "aggressive": aggressive})
        return [speedup_mod.FixResult("tcp_rss", "RSS", "netsh ...", False, "需要管理员权限")]

    monkeypatch.setattr(speedup_mod, "apply_fixes", fake_apply)
    monkeypatch.setattr(speedup_mod, "restore_defaults", fake_restore)
    monkeypatch.setattr(speedup_mod, "dns_target_interface", lambda: "以太网")

    status, data = call(f"{api}/api/speed/fix", "POST", {})
    assert status == 400 and "confirm" in data["error"]
    assert calls == []

    status, data = call(f"{api}/api/speed/fix", "POST", {"confirm": True, "dns": True})
    assert status == 200 and data["ok"] is True
    assert calls[-1] == {"include_dns": True, "aggressive": False}
    # 审查 review7 monitor-concurrency-2：server 不再在锁外补写 tune_dns_interface
    # （只由 speedup.apply_fixes 在 tune 锁内、DNS 全部成功后写入）。
    assert store.get_setting("tune_dns_interface", None) is None

    status, data = call(f"{api}/api/speed/fix", "POST", {"confirm": True, "restore": True})
    assert status == 200 and data["ok"] is False
    # apply_fixes 被打桩时不会真实写接口标记，restore 拿到的 saved 为空
    assert calls[-1] == {"restore": True, "dns_interface": "", "aggressive": False}
    assert data["results"][0]["detail"] == "需要管理员权限"

    tune_events = [e for e in store.list_events(limit=10) if e["stage"] == "tune"]
    assert len(tune_events) == 2


def test_diagnose_endpoint_returns_diagnosis(api, monkeypatch):  # noqa: ANN001
    from campusnet import diagnose as diagnose_mod

    seen: dict = {}

    def fake(probe_url: str = "", **kwargs):  # noqa: ANN003
        seen["probe_url"] = probe_url
        seen.update(kwargs)
        return diagnose_mod.Diagnosis(cause="link_down", summary="网卡未连接")

    monkeypatch.setattr(server_mod.diagnose_mod, "diagnose", fake)
    status, data = call(f"{api}/api/diagnose?mtu=1&mtu_target=223.5.5.5")
    assert status == 200 and data["ok"] is True
    assert data["diagnosis"]["cause"] == "link_down"
    assert seen["with_mtu"] is True and seen["mtu_target"] == "223.5.5.5"


def test_plugins_list_and_run(api, monkeypatch):  # noqa: ANN001
    from campusnet import plugins as plugins_mod

    plugin = plugins_mod.Plugin(
        name="echo", kind="notify", entry=Path("echo.py"), directory=Path(".")
    )
    monkeypatch.setattr(server_mod.plugins_mod, "scan", lambda: ([plugin], ["坏的插件"]))
    status, data = call(f"{api}/api/plugins")
    assert status == 200 and data["errors"] == ["坏的插件"]
    assert data["plugins"][0]["name"] == "echo"

    result = plugins_mod.PluginResult("echo", "notify", True, {"pong": True})
    monkeypatch.setattr(
        server_mod.plugins_mod,
        "run_named",
        lambda name, args: result if name == "echo" else None,
    )
    status, data = call(
        f"{api}/api/plugins/run", "POST", {"name": "echo", "payload": {"a": 1}}
    )
    assert status == 200 and data["result"]["data"] == {"pong": True}

    status, data = call(f"{api}/api/plugins/run", "POST", {"name": "missing"})
    assert status == 404
    status, data = call(f"{api}/api/plugins/run", "POST", {"name": ""})
    assert status == 400
    status, data = call(f"{api}/api/plugins/run", "POST", {"name": "echo", "payload": 3})
    assert status == 400


def test_tls_server_marks_cookie_secure(
    store: Store, shared_self_signed_cert: tuple[Path, Path]
) -> None:  # noqa: ANN001
    """HTTPS 直连时 Set-Cookie 带 Secure；明文时不带。

    review7 tests-quality-8：改用会话级共享自签证书，不再每条用例现场生成 2048 位 RSA。
    """
    import ssl as _ssl

    from campusnet.auth import ApiAuth

    cert, key = shared_self_signed_cert
    manager = MonitorManager()
    auth = ApiAuth(token="t" * 43)
    handler = server_mod.build_handler(store, manager, auth=auth, auth_required=True)
    server_mod._install_dispatch(handler)
    httpd = server_mod._QuietServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert), str(key))
    httpd.socket = ctx.wrap_socket(
        httpd.socket, server_side=True, do_handshake_on_connect=False
    )
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    body = json.dumps({"token": "t" * 43}).encode()
    request = (
        b"POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\n"
        b"Content-Type: application/json\r\nOrigin: https://127.0.0.1\r\n"
        b"Sec-Fetch-Site: same-origin\r\n"
        b"Content-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body
    )
    try:
        client = _ssl._create_unverified_context()
        client.minimum_version = _ssl.TLSVersion.TLSv1_2
        with socket.create_connection(("127.0.0.1", httpd.server_address[1]), timeout=30) as raw:
            with client.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.sendall(request)
                data = b""
                while True:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    data += chunk
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin1")
    assert " 200 " in head.splitlines()[0]
    assert "Set-Cookie:" in head and "Secure" in head


def test_logout_endpoint_passes_pause_and_returns_result(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "下线测试", "portal_url": "http://10.0.0.1/login", "username": "u"},
    )[1]
    seen: dict = {}

    def fake_logout(account, store=None, pause_seconds=600, on_progress=None):  # noqa: ANN001, ANN202
        seen.update(id=account.id, pause=pause_seconds)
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
        f"{api}/api/accounts/{created['id']}/logout", "POST", {"pause_seconds": 30}
    )
    assert status == 200 and data["ok"] is True
    assert data["logout"]["state"] == "success"
    assert data["logout"]["pause_until"] == 123.0
    assert seen == {"id": created["id"], "pause": 30}


def test_logout_endpoint_rejects_bad_pause(api: _Api) -> None:
    created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "下线测试", "portal_url": "http://10.0.0.1/login"},
    )[1]
    status, data = call(
        f"{api}/api/accounts/{created['id']}/logout", "POST", {"pause_seconds": "abc"}
    )
    assert status == 400 and "pause_seconds" in data["error"]


def test_resume_endpoint_clears_pause(api: _Api, store: Store) -> None:
    from campusnet import logout as logout_mod

    created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "恢复测试", "portal_url": "http://10.0.0.1/login"},
    )[1]
    logout_mod.set_pause(store, created["id"], 60)
    status, data = call(f"{api}/api/accounts/{created['id']}/resume", "POST", {})
    assert status == 200 and data["resumed"] is True
    assert logout_mod.paused_until(store, created["id"]) == 0.0


def test_accounts_list_exposes_pause_fields(api: _Api, store: Store) -> None:
    from campusnet import logout as logout_mod

    created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "暂停展示", "portal_url": "http://10.0.0.1/login"},
    )[1]
    logout_mod.set_pause(store, created["id"], 60)
    status, data = call(f"{api}/api/accounts")
    assert status == 200
    row = next(a for a in data["accounts"] if a["id"] == created["id"])
    assert row["paused_until"] > 0 and row["pause_remaining"] > 0


def test_account_payload_validates_retries_enabled_and_probe(api: _Api) -> None:
    base = {"name": "校验", "portal_url": "http://10.0.0.1/login"}
    for body, needle in (
        ({**base, "max_retries": "abc"}, "max_retries"),
        ({**base, "max_retries": 0}, "1–20"),
        ({**base, "max_retries": 21}, "1–20"),
        ({**base, "enabled": "false"}, "enabled"),
        ({**base, "probe_url": "file:///etc/passwd"}, "探活地址"),
    ):
        status, data = call(f"{api}/api/accounts", "POST", body)
        assert status == 400, body
        assert needle in data["error"], (body, data)

    status, data = call(f"{api}/api/accounts", "POST", {**base, "enabled": 0, "max_retries": 2})
    assert status == 201 and data["account"]["enabled"] is False
    assert data["account"]["max_retries"] == 2


def test_logout_endpoint_bad_account_ids(api: _Api) -> None:
    status, data = call(f"{api}/api/accounts/abc/logout", "POST", {})
    assert status == 400 and "非法" in data["error"]
    status, data = call(f"{api}/api/accounts/999/logout", "POST", {})
    assert status == 404 and "不存在" in data["error"]


def test_resume_endpoint_missing_and_not_paused(api: _Api, store: Store) -> None:
    status, data = call(f"{api}/api/accounts/999/resume", "POST", {})
    assert status == 404
    created = call(
        f"{api}/api/accounts",
        "POST",
        {"name": "恢复测试2", "portal_url": "http://10.0.0.1/login"},
    )[1]
    status, data = call(f"{api}/api/accounts/{created['id']}/resume", "POST", {})
    assert status == 200 and data["resumed"] is False


def test_speed_test_endpoint_bufferbloat_routes(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import speedup as speedup_mod

    calls: list[dict] = []

    def fake_bloat(urls=None, streams=4, seconds=6.0, multi=False):  # noqa: ANN001, ANN201
        calls.append({"urls": urls, "streams": streams, "seconds": seconds, "multi": multi})
        return {"ok": True, "gateway": "10.0.0.1", "idle_ms": 1.0, "loaded_ms": 2.0,
                "bloat_ms": 1.0, "grade": "A", "speed_mbps": 50.0}

    monkeypatch.setattr(speedup_mod, "bufferbloat", fake_bloat)
    status, data = call(f"{api}/api/speed/test", "POST", {"bufferbloat": True, "streams": 4, "seconds": 2})
    assert status == 200 and data["ok"] is True and data["grade"] == "A"
    assert calls[-1] == {"urls": None, "streams": 4, "seconds": 2.0, "multi": False}


def test_usage_sample_and_history_routes(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        server_mod.usage_mod,
        "sample",
        lambda store, account_id=0, timeout=6.0: {
            "ok": True,
            "items": [{"account_name": "模拟账号", "ok": True}],
            "alerts": [{"kind": "balance", "message": "余额低"}],
            "saved": 1,
        },
    )
    status, data = call(f"{api}/api/usage/sample", "POST", {})
    assert status == 200 and data["saved"] == 1
    assert data["alerts"][0]["kind"] == "balance"

    monkeypatch.setattr(
        server_mod.usage_mod,
        "history",
        lambda store, account_id=0, limit=20: {
            "ok": True,
            "items": [{"ts": "2026-12-25 12:00:00", "used_human": "1.00 GB"}],
        },
    )
    status, data = call(f"{api}/api/usage/history?limit=5")
    assert status == 200 and data["history"][0]["used_human"] == "1.00 GB"

    monkeypatch.setattr(
        server_mod.usage_mod,
        "daily_usage",
        lambda store, account_id=0: {
            "ok": True,
            "since": "2026-12-26 00:00:00",
            "items": [{"account_id": 1, "used_human": "1.00 GB", "samples": 2}],
        },
    )
    status, data = call(f"{api}/api/usage/summary")
    assert status == 200 and data["summary"][0]["used_human"] == "1.00 GB"
    assert data["since"] == "2026-12-26 00:00:00"


def test_ddns_routes(api: _Api, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        server_mod.ddns_mod,
        "status",
        lambda store: {
            "configured": True,
            "domain": "home.example.com",
            "domains": ["home.example.com", "ipv6.example.com"],
        },
    )
    status, data = call(f"{api}/api/ddns")
    assert status == 200 and data["ddns"]["domain"] == "home.example.com"
    assert data["ddns"]["domains"][1] == "ipv6.example.com"

    status, data = call(f"{api}/api/ddns/update", "POST", {})
    assert status == 400 and "confirm" in data["error"]

    monkeypatch.setattr(
        server_mod.ddns_mod,
        "update",
        lambda store, dry_run=False, force=False: {
            "ok": True, "dry_run": dry_run, "domain": "home.example.com", "ip": "10.0.0.1"
        },
    )
    status, data = call(f"{api}/api/ddns/update", "POST", {"dry_run": True})
    assert status == 200 and data["result"]["dry_run"] is True

    # 多域名部分失败：HTTP 200，但顶层 ok 要如实反映
    monkeypatch.setattr(
        server_mod.ddns_mod,
        "update",
        lambda store, dry_run=False, force=False: {
            "ok": False,
            "dry_run": dry_run,
            "domain": "home.example.com",
            "results": [{"domain": "home.example.com", "action": "updated"}],
            "errors": [{"domain": "ipv6.example.com", "error": "bad zone"}],
        },
    )
    status, data = call(f"{api}/api/ddns/update", "POST", {"dry_run": True})
    assert status == 200 and data["ok"] is False
    assert data["result"]["errors"][0]["domain"] == "ipv6.example.com"


def test_account_interface_create_update_and_clear(api: _Api) -> None:
    status, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "双网卡-A",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "u1",
            "password": "p",
            "interface": "以太网 2",
        },
    )
    assert status == 201, created
    assert created["account"]["interface"] == "以太网 2"
    acc_id = created["id"]

    status, updated = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {
            "name": "双网卡-A",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "u1",
            "interface": "WLAN",
        },
    )
    assert status == 200
    assert updated["account"]["interface"] == "WLAN"

    status, updated = call(
        f"{api}/api/accounts/{acc_id}",
        "PUT",
        {
            "name": "双网卡-A",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "u1",
            "interface": "",
        },
    )
    assert status == 200
    assert updated["account"]["interface"] == ""


def test_account_interface_rejects_control_chars(api: _Api) -> None:
    status, data = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "坏网卡",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "u1",
            "password": "p",
            "interface": "eth0\neth1",
        },
    )
    assert status == 400
    assert "网卡名" in data["error"]


def test_network_interfaces_lists_usable_addresses(api: _Api, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        server_mod.access,
        "local_ipv4_addresses",
        lambda platform=None: [
            ("以太网", "10.1.0.5"),
            ("Loopback", "127.0.0.1"),
        ],
    )
    status, data = call(f"{api}/api/network/interfaces")
    assert status == 200
    assert data["interfaces"] == [{"name": "以太网", "address": "10.1.0.5"}]


def test_account_accepts_auto_login_mode(api: _Api) -> None:
    status, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "自动识别",
            "portal_url": "http://10.0.0.1/eportal/portal/login",
            "username": "u1",
            "password": "p",
            "login_mode": "auto",
        },
    )
    assert status == 201, created
    assert created["account"]["login_mode"] == "auto"


# ---------- v2.15.0 全量审查 A 组 P2 回归 ----------


def test_login_and_pair_claim_surrogate_fields_return_401_not_500(
    auth_api: _Api, store: Store
) -> None:
    """审查 security-core-2：JSON 孤立代理项 \\ud800 不再 500 / 逐请求写 events。"""
    store.clear_events()
    for _ in range(5):
        status, data = call(
            f"{auth_api}/api/auth/login", "POST", {"token": "\ud800"}
        )
        assert status == 401 and data["ok"] is False
    assert store.list_events(limit=200) == []

    statuses = [
        call(f"{auth_api}/api/pair/claim", "POST", {"code": "\ud800"})[0]
        for _ in range(5)
    ]
    assert statuses == [401, 401, 429, 429, 429]
    events = store.list_events(limit=200)
    assert len(events) <= 2
    assert not any("API 处理异常" in e["message"] for e in events)


def test_pair_claim_rate_limits_expired_and_used_codes(
    api: _Api, store: Store
) -> None:
    """审查 security-core-3：已过期码 / 已用码同样受来源限速，不能无限写 events。"""
    from campusnet import pair as pair_mod

    expired = "ABC123"
    store.add_pair_code(pair_mod.code_hash(expired), "1970-01-01 00:00:00")
    store.clear_events()
    statuses = [
        call(f"{api}/api/pair/claim", "POST", {"code": expired})[0]
        for _ in range(20)
    ]
    assert statuses[:2] == [401, 401]
    assert statuses[2:] == [429] * 18
    events = store.list_events(limit=500)
    assert len(events) == 2
    assert store.get_pair_code(pair_mod.code_hash(expired))["failures"] == 2

    server_mod._PAIR_SOURCE_FAILURES.clear()
    used = "XYZ789"
    chash = pair_mod.code_hash(used)
    store.add_pair_code(chash, "2999-01-01 00:00:00")
    assert store.mark_pair_code_used(chash, "ua") is True
    store.clear_events()
    statuses = [
        call(f"{api}/api/pair/claim", "POST", {"code": used})[0]
        for _ in range(20)
    ]
    assert statuses[:2] == [401, 401]
    assert statuses[2:] == [429] * 18
    assert len(store.list_events(limit=500)) == 2


def test_update_password_blank_or_non_string_keeps_stored(
    api: _Api, store: Store
) -> None:
    """审查 cli-api-2：纯空白按「不修改」保留旧密码；非字符串 400。"""
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "pw",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "password": "orig",
        },
    )
    acc = created["id"]
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {"name": "pw", "password": "   "},
    )
    assert status == 200, data
    assert store.get_account(acc).password == "orig"

    for bad in (False, 123, ["x"], {"a": 1}):
        status, data = call(
            f"{api}/api/accounts/{acc}",
            "PUT",
            {"name": "pw", "password": bad},
        )
        assert status == 400 and data["ok"] is False, (bad, data)
    assert store.get_account(acc).password == "orig"

    # 空白密码 + 换主机：仍按「没提供密码」走主机门禁，旧密码不被送出
    status, data = call(
        f"{api}/api/accounts/{acc}",
        "PUT",
        {
            "name": "pw",
            "portal_url": "http://evil.example/login",
            "password": "   ",
        },
    )
    assert status == 400 and "密码确认" in data["error"]
    kept = store.get_account(acc)
    assert kept is not None
    assert kept.password == "orig"
    assert kept.portal_url == "http://10.0.0.1/login"


def test_extra_fields_invalid_type_returns_400_and_keeps_stored(
    api: _Api, store: Store
) -> None:
    """审查 cli-api-3：extra_fields 非对象 / 值非字符串返回 400，不静默清空。"""
    _, created = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "ef",
            "portal_url": "http://10.0.0.1/login",
            "username": "u",
            "extra_fields": {"wifi_ssid": "CAMPUS", "user_type": "cmcc"},
        },
    )
    acc = created["id"]
    for bad in (["not", "dict"], "text", 3, {"wifi_ssid": 1}):
        status, data = call(
            f"{api}/api/accounts/{acc}",
            "PUT",
            {"name": "ef", "extra_fields": bad},
        )
        assert status == 400 and data["ok"] is False, (bad, data)
    kept = store.get_account(acc)
    assert kept is not None
    assert kept.extra_fields == {"wifi_ssid": "CAMPUS", "user_type": "cmcc"}

    # null 与缺省同义：保留原值
    status, _ = call(
        f"{api}/api/accounts/{acc}", "PUT", {"name": "ef", "extra_fields": None}
    )
    assert status == 200
    kept = store.get_account(acc)
    assert kept is not None and kept.extra_fields == {
        "wifi_ssid": "CAMPUS",
        "user_type": "cmcc",
    }

    status, _ = call(
        f"{api}/api/accounts",
        "POST",
        {
            "name": "ef2",
            "portal_url": "http://10.0.0.1/login",
            "extra_fields": ["x"],
        },
    )
    assert status == 400


def test_settings_update_hot_applies_interval_and_headless(
    api: _Api, store: Store
) -> None:
    """审查 cli-api-4：PUT /api/settings 的 interval/headless 同步到已构造的 Monitor。"""
    monitor = api.manager.ensure(store)
    assert monitor.interval == 15 and monitor.headless is True

    status, data = call(
        f"{api}/api/settings", "PUT", {"interval": 300, "headless": False}
    )
    assert status == 200, data
    assert api.manager.monitor is monitor
    assert monitor.interval == 300
    assert monitor.headless is False
    status, data = call(f"{api}/api/monitor")
    assert status == 200
    assert data["status"]["interval"] == 300
    assert data["status"]["headless"] is False


def test_speed_test_malformed_url_returns_400_without_error_event(
    api: _Api, store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 cli-api-6：畸形 url 返回 400，不落成 500 也不写 error 事件。"""
    called: list = []
    monkeypatch.setattr(
        server_mod.speedup,
        "speedtest",
        lambda **kwargs: called.append(kwargs) or {"ok": False, "mbps": 0.0},
    )
    store.clear_events()
    for body in (
        {"url": "http://[bad"},
        {"url": "http://[bad", "multi": True},
        {"url": "http://example.com:99999/x"},
    ):
        status, data = call(f"{api}/api/speed/test", "POST", body)
        assert status == 400 and data["ok"] is False, (body, data)
        assert "url" in data["error"]
    assert called == []
    assert not any(e["stage"] == "api" for e in store.list_events(limit=50))


def test_slow_header_trickle_hits_total_deadline(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 security-core-5：请求头逐字节滴流不能无限占住线程（总截止时间）。"""
    monkeypatch.setattr(server_mod, "HEADER_READ_TIMEOUT", 0.3)
    port = int(str(api).rsplit(":", 1)[1])
    start = time.monotonic()
    closed = False
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: ")
        while time.monotonic() - start < 1.2:
            try:
                sock.sendall(b"a")
            except OSError:
                closed = True
                break
            sock.settimeout(0.08)
            try:
                if sock.recv(4096) == b"":
                    closed = True
                    break
            except TimeoutError:
                pass
            except OSError:
                # Windows 下服务端关闭时 recv 可能抛 ConnectionAbortedError（10053）
                closed = True
                break
            time.sleep(0.05)
    elapsed = time.monotonic() - start
    assert closed
    assert elapsed < 1.0


def test_slow_body_trickle_hits_total_deadline(
    api: _Api, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 security-core-5：请求体总截止时间（不是逐次 recv 超时）。

    每次间隔 0.1 秒（< 逐次 recv 超时 0.3 秒）滴流 8 字节共约 0.8 秒：
    旧实现会读完 8 字节后照常处理（405），新实现应在 0.3 秒总截止时间到点后
    关闭连接 / 返回 408，绝不会把整段体读完。
    """
    monkeypatch.setattr(server_mod, "BODY_READ_TIMEOUT", 0.3)
    port = int(str(api).rsplit(":", 1)[1])
    data = b""
    closed_or_timeout = False
    with socket.create_connection(("127.0.0.1", port), timeout=30) as sock:
        sock.sendall(
            b"POST /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Content-Type: application/json\r\nContent-Length: 8\r\n\r\n"
        )
        for _ in range(8):
            try:
                sock.sendall(b"x")
            except OSError:
                closed_or_timeout = True
                break
            time.sleep(0.1)
            sock.settimeout(0.05)
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                continue
            except OSError:
                closed_or_timeout = True
                break
            if chunk == b"":
                closed_or_timeout = True
                break
            data += chunk
    assert b" 405 " not in data
    assert closed_or_timeout or b" 408 " in data


def test_quiet_server_caps_concurrent_connections(store: Store) -> None:
    """审查 security-core-5：并发连接超过上限时新连接直接关闭，不开线程。"""

    class _OneConnectionServer(server_mod._QuietServer):
        max_connections = 1

    manager = MonitorManager()
    handler = server_mod.build_handler(store, manager)
    server_mod._install_dispatch(handler)
    httpd = _OneConnectionServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    try:
        first = socket.create_connection(("127.0.0.1", port), timeout=30)
        try:
            first.sendall(b"G")  # 占住唯一槽位（慢请求头）
            time.sleep(0.15)
            with socket.create_connection(("127.0.0.1", port), timeout=30) as second:
                second.sendall(
                    b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    b"Connection: close\r\n\r\n"
                )
                second.settimeout(1.0)
                try:
                    head = second.recv(4096)
                except OSError:
                    head = b""
            assert b" 200 " not in head
        finally:
            first.close()
        deadline = time.monotonic() + 3.0
        recovered = False
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=30) as third:
                    third.sendall(
                        b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Connection: close\r\n\r\n"
                    )
                    third.settimeout(1.0)
                    body = b""
                    while True:
                        chunk = third.recv(4096)
                        if not chunk:
                            break
                        body += chunk
                if b" 200 " in body:
                    recovered = True
                    break
            except OSError:
                time.sleep(0.05)
        assert recovered
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
