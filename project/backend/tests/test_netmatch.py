"""按 SSID / 默认网关匹配账号：多网络多方案自动切换。"""

from __future__ import annotations

import pytest
from campusnet import monitor as monitor_mod
from campusnet import netmatch
from campusnet.storage import STATE_ONLINE, STATE_UNKNOWN


def test_no_conditions_matches_without_work() -> None:
    verdict = netmatch.evaluate({})
    assert verdict.matched is True and verdict.configured is False


def test_ssid_match_is_substring_case_insensitive() -> None:
    verdict = netmatch.evaluate(
        {"match_ssid": "CAMPUS, eduroam"}, ssid_getter=lambda: "Campus-5G"
    )
    assert verdict.matched is True and verdict.configured is True


def test_ssid_mismatch_reason() -> None:
    verdict = netmatch.evaluate({"match_ssid": "CAMPUS"}, ssid_getter=lambda: "MyPhone")
    assert verdict.matched is False
    assert "MyPhone" in verdict.reason and "CAMPUS" in verdict.reason
    assert verdict.fingerprint.startswith("ssid=MyPhone")


def test_ssid_unknown_is_mismatch() -> None:
    verdict = netmatch.evaluate({"match_ssid": "CAMPUS"}, ssid_getter=lambda: "")
    assert verdict.matched is False and "未知" in verdict.reason


def test_gateway_prefix_and_cidr() -> None:
    assert netmatch.evaluate(
        {"match_gateway": "10.128."}, gateway_getter=lambda: "10.128.0.1"
    ).matched
    assert netmatch.evaluate(
        {"match_gateway": "172.26.0.0/16"}, gateway_getter=lambda: "172.26.8.11"
    ).matched
    assert not netmatch.evaluate(
        {"match_gateway": "172.26.0.0/16"}, gateway_getter=lambda: "192.168.1.1"
    ).matched


def test_gateway_invalid_spec_does_not_crash() -> None:
    verdict = netmatch.evaluate(
        {"match_gateway": "not-a-cidr/99"}, gateway_getter=lambda: "10.0.0.1"
    )
    assert verdict.matched is False


def test_both_conditions_must_hold() -> None:
    verdict = netmatch.evaluate(
        {"match_ssid": "CAMPUS", "match_gateway": "10.128."},
        ssid_getter=lambda: "CAMPUS",
        gateway_getter=lambda: "192.168.1.1",
    )
    assert verdict.matched is False and "网关" in verdict.reason


def test_getter_exception_treated_unknown() -> None:
    def boom() -> str:
        raise RuntimeError("no netsh")

    verdict = netmatch.evaluate({"match_ssid": "CAMPUS"}, ssid_getter=boom)
    assert verdict.matched is False


def test_monitor_skips_account_on_other_network_and_dedupes(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"match_ssid": "CAMPUS"}
    acc_id = store.add_account(account)
    monkeypatch.setattr(netmatch, "default_ssid", lambda: "MyPhone")
    monkeypatch.setattr(
        monitor_mod.probe_mod, "probe", lambda *a, **k: pytest.fail("不匹配时不应探活")
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: pytest.fail("不匹配时不应登录")
    )

    mon = monitor_mod.Monitor(store, interval=10)
    first = mon.check_account(store.get_account(acc_id))
    second = mon.check_account(store.get_account(acc_id))

    assert first.state == STATE_UNKNOWN and "不匹配" in first.message
    assert second.state == STATE_UNKNOWN and first.attempts == 0
    messages = [item["message"] for item in store.list_events(limit=50)]
    assert sum("不匹配账号规则" in m for m in messages) == 1
    assert store.get_account(acc_id).last_state == STATE_UNKNOWN


def test_monitor_runs_account_when_network_matches(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"match_ssid": "CAMPUS"}
    acc_id = store.add_account(account)
    monkeypatch.setattr(netmatch, "default_ssid", lambda: "CAMPUS-WiFi")
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.online is True and outcome.state == STATE_ONLINE


def test_monitor_match_uses_gateway(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"match_gateway": "10.128.0.0/16"}
    acc_id = store.add_account(account)
    monkeypatch.setattr(netmatch, "route_gateway", lambda **kw: "10.128.0.1")
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.online is True


def test_force_login_bypasses_match_rule(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    from campusnet.portal import LoginResult

    account.extra_fields = {"match_ssid": "CAMPUS"}
    acc_id = store.add_account(account)
    monkeypatch.setattr(
        monitor_mod.netmatch_mod,
        "evaluate",
        lambda extra: pytest.fail("force 不应评估匹配规则"),
    )
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    monkeypatch.setattr(
        monitor_mod.portal, "login", lambda *a, **k: LoginResult("success", "ok")
    )
    outcome = monitor_mod.Monitor(store, interval=10).check_account(
        store.get_account(acc_id), force_login=True
    )
    assert outcome.online is True


def test_gateway_empty_is_mismatch() -> None:
    verdict = netmatch.evaluate({"match_gateway": "10."}, gateway_getter=lambda: "")
    assert verdict.matched is False and "未知" in verdict.reason


def test_default_getters_delegate(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import wifi as wifi_mod

    seen: dict = {}

    def fake_route(**kwargs):  # noqa: ANN003
        seen.update(kwargs)
        return "10.128.0.1"

    monkeypatch.setattr(wifi_mod, "current_ssid", lambda: "CAMPUS")
    monkeypatch.setattr(netmatch, "route_gateway", fake_route)
    assert netmatch.default_ssid() == "CAMPUS"
    assert netmatch.default_gateway(portal_url="http://p", interface="以太网") == "10.128.0.1"
    assert seen == {"portal_url": "http://p", "interface": "以太网"}


def test_evaluate_swallows_failing_default_getters(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import wifi as wifi_mod

    def boom() -> str:
        raise RuntimeError("x")

    monkeypatch.setattr(wifi_mod, "current_ssid", boom)
    monkeypatch.setattr(
        wifi_mod,
        "probe_ssid",
        lambda: wifi_mod.SsidProbe(status=wifi_mod.SSID_ERROR, detail="boom"),
    )
    monkeypatch.setattr(netmatch, "route_gateway", lambda **kw: (_ for _ in ()).throw(RuntimeError("x")))
    assert netmatch.evaluate({"match_ssid": "CAMPUS"}).matched is False
    assert netmatch.evaluate({"match_gateway": "10."}).matched is False


def test_platform_unreadable_ssid_gives_explicit_skip_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 ops-platform-4：平台读不到 SSID 时跳过原因要写明，而不是含糊的「未知」。"""
    from campusnet import wifi as wifi_mod

    monkeypatch.setattr(netmatch, "default_ssid", lambda: "")
    monkeypatch.setattr(
        wifi_mod,
        "probe_ssid",
        lambda: wifi_mod.SsidProbe(
            status=wifi_mod.SSID_UNSUPPORTED, detail="缺少 iwgetid / nmcli"
        ),
    )

    verdict = netmatch.evaluate({"match_ssid": "CAMPUS"})

    assert verdict.matched is False and verdict.configured is True
    assert "无法读取" in verdict.reason and "跳过" in verdict.reason
    assert "缺少 iwgetid / nmcli" in verdict.reason


def test_wifi_probe_error_gives_explicit_reason(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import wifi as wifi_mod

    monkeypatch.setattr(netmatch, "default_ssid", lambda: "")
    monkeypatch.setattr(
        wifi_mod,
        "probe_ssid",
        lambda: wifi_mod.SsidProbe(status=wifi_mod.SSID_ERROR, detail="timeout"),
    )

    verdict = netmatch.evaluate({"match_ssid": "CAMPUS"})

    assert verdict.matched is False and "读取 Wi-Fi SSID 失败" in verdict.reason


def test_no_wireless_still_reports_unknown_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from campusnet import wifi as wifi_mod

    monkeypatch.setattr(netmatch, "default_ssid", lambda: "")
    monkeypatch.setattr(
        wifi_mod,
        "probe_ssid",
        lambda: wifi_mod.SsidProbe(status=wifi_mod.SSID_NO_WIRELESS),
    )

    verdict = netmatch.evaluate({"match_ssid": "CAMPUS"})

    assert verdict.matched is False and "未知" in verdict.reason
    assert "无法读取" not in verdict.reason


def test_run_passes_creationflags(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 ops-platform-3：route/ip 子进程要带 CREATE_NO_WINDOW（仅 Windows）。"""
    import os

    seen: dict = {}

    class Ok:
        returncode = 0
        stdout = b"ok"

    def fake(args, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen.update(kwargs)
        return Ok()

    monkeypatch.setattr(netmatch.subprocess, "run", fake)

    assert netmatch._run(["route", "print", "-4"]) == "ok"
    expected = 0x08000000 if os.name == "nt" else 0
    assert seen.get("creationflags") == expected


ROUTE_TABLE = """
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       10.128.0.1   10.128.243.183     25
          0.0.0.0          0.0.0.0       198.18.0.2       198.18.0.1      0
===========================================================================
"""


def test_parse_windows_default_routes_and_pick() -> None:
    routes = netmatch._parse_windows_default_routes(ROUTE_TABLE)
    assert len(routes) == 2 and ("10.128.0.1", "10.128.243.183", 25) in routes
    # 绑定网卡 IP 命中的那条优先
    assert netmatch._pick_route(routes, "10.128.243.183") == "10.128.0.1"
    # 不知道本机 IP 时跳过 Clash TUN 的 fake-ip 网关，选跃点最小的真路由
    assert netmatch._pick_route(routes, "") == "10.128.0.1"
    assert netmatch._pick_route(routes, "192.168.1.5") == "10.128.0.1"
    assert netmatch._pick_route([], "10.0.0.2") == ""


def test_parse_windows_default_routes_ignores_non_default() -> None:
    assert netmatch._parse_windows_default_routes("10.0.0.0 255.0.0.0 10.0.0.1 10.0.0.5 25\n") == []
    assert netmatch._parse_windows_default_routes("") == []


def test_route_gateway_windows_prefers_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netmatch, "_run", lambda args, timeout=5.0: ROUTE_TABLE)
    monkeypatch.setattr(netmatch, "_local_ip_toward", lambda url: "10.128.243.183")
    assert netmatch.route_gateway(portal_url="http://172.26.8.11/x", platform="nt") == "10.128.0.1"
    assert netmatch.route_gateway(platform="nt") == "10.128.0.1"


def test_route_gateway_uses_bound_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    import campusnet.bind as bind_mod

    monkeypatch.setattr(netmatch, "_run", lambda args, timeout=5.0: ROUTE_TABLE)
    monkeypatch.setattr(bind_mod, "resolve", lambda interface, platform=None: ("10.128.243.183", "ok"))
    assert netmatch.route_gateway(interface="以太网", platform="nt") == "10.128.0.1"


def test_evaluate_passes_portal_and_interface_to_gateway(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict = {}

    def fake_route(**kwargs):  # noqa: ANN003
        seen.update(kwargs)
        return "10.128.0.1"

    monkeypatch.setattr(netmatch, "route_gateway", fake_route)
    verdict = netmatch.evaluate(
        {"match_gateway": "10.128."}, portal_url="http://portal/x", interface="以太网"
    )
    assert verdict.matched is True
    assert seen == {"portal_url": "http://portal/x", "interface": "以太网"}


def test_ssid_with_space_is_not_split() -> None:
    assert netmatch.evaluate({"match_ssid": "Library WiFi"}, ssid_getter=lambda: "Campus WiFi").matched is False
    assert netmatch.evaluate({"match_ssid": "Library WiFi"}, ssid_getter=lambda: "Library WiFi 5G").matched is True


def test_match_skip_happens_before_bind_failure(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """不属于这个账号的网络上，绑定网卡没有 IPv4 也应跳过，而不是报绑定失败。"""
    account.extra_fields = {"match_ssid": "CAMPUS"}
    account.interface = "不存在的网卡"
    acc_id = store.add_account(account)
    monkeypatch.setattr(netmatch, "default_ssid", lambda: "MyPhone")
    monkeypatch.setattr(
        monitor_mod.bind_mod,
        "resolve",
        lambda *a, **k: pytest.fail("不匹配时不应解析网卡"),
    )
    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.state == STATE_UNKNOWN and outcome.skipped is True
    assert store.get_account(acc_id).last_state == STATE_UNKNOWN


def test_match_skip_keyword_is_in_dict(store, account, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    account.extra_fields = {"match_ssid": "CAMPUS"}
    acc_id = store.add_account(account)
    monkeypatch.setattr(netmatch, "default_ssid", lambda: "MyPhone")
    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.as_dict()["skipped"] is True


def test_all_unknown_ignores_skipped_accounts() -> None:
    results = [
        {"state": STATE_UNKNOWN, "online": False, "skipped": True},
        {"state": STATE_UNKNOWN, "online": False, "skipped": True},
    ]
    assert monitor_mod._all_unknown(results) is False
    assert monitor_mod._all_unknown([{"state": STATE_UNKNOWN, "online": False}]) is True
    assert monitor_mod._all_unknown([]) is False
    assert monitor_mod._all_unknown([{"state": "online", "online": True}]) is False


def test_wifi_auto_connect_runs_before_match_skip(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """配了 wifi_auto_connect 时先把无线连回校园网，再评估 match_ssid。"""
    from campusnet import wifi as wifi_mod

    account.extra_fields = {"match_ssid": "CAMPUS", "wifi_ssid": "CAMPUS", "wifi_auto_connect": "1"}
    acc_id = store.add_account(account)
    calls = {"ensure": 0}

    def fake_ensure(wanted):  # noqa: ANN001
        calls["ensure"] += 1
        return wifi_mod.WifiCheck(True, "已连接校园网（CAMPUS）", "CAMPUS")

    monkeypatch.setattr(wifi_mod, "ensure_campus_wifi", fake_ensure)
    monkeypatch.setattr(netmatch, "default_ssid", lambda: "CAMPUS")
    monkeypatch.setattr(
        monitor_mod.probe_mod,
        "probe",
        lambda url, **k: monitor_mod.probe_mod.ProbeResult(True, "online", "ok", url),
    )
    outcome = monitor_mod.Monitor(store, interval=10).check_account(store.get_account(acc_id))
    assert outcome.online is True and calls["ensure"] == 1


def test_safe_none_and_bad_values() -> None:
    assert netmatch._safe(None) == ""
    assert netmatch._is_fake_gateway("not-an-ip") is True
    assert netmatch._is_fake_gateway("198.18.0.2") is True
    assert netmatch._is_fake_gateway("10.128.0.1") is False


def test_run_swallows_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    class Boom:
        def __init__(self, **kwargs):  # noqa: ANN003
            raise OSError("nope")

    monkeypatch.setattr(netmatch.subprocess, "run", lambda *a, **k: Boom())
    assert netmatch._run(["route"]) == ""

    class Failed:
        returncode = 1

    monkeypatch.setattr(netmatch.subprocess, "run", lambda *a, **k: Failed())
    assert netmatch._run(["route"]) == ""


def test_pick_route_only_fake_returns_empty() -> None:
    routes = [("198.18.0.2", "198.18.0.1", 0)]
    assert netmatch._pick_route(routes, "198.18.0.1") == ""
    assert netmatch._pick_route(routes, "") == ""


def test_parse_windows_default_routes_skips_bad_rows() -> None:
    text = "0.0.0.0 0.0.0.0 10.0.0.1 10.0.0.5 not-a-number\n0.0.0.0 0.0.0.0 10.0.0.1\n"
    assert netmatch._parse_windows_default_routes(text) == []


def test_local_ip_toward_loopback_and_invalid() -> None:
    assert netmatch._local_ip_toward("http://127.0.0.1:9/x") == "127.0.0.1"
    assert netmatch._local_ip_toward("http://[::1/x") == ""
    assert netmatch._local_ip_toward("ftp://") == ""
    assert netmatch._local_ip_toward("") == ""


def test_posix_gateway_parses_ip_and_mac_route(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(args, timeout=5.0):  # noqa: ANN001, ARG001
        if args[:3] == ["ip", "route", "get"]:
            return "10.0.0.9 via 10.0.0.1 dev eth0 src 10.0.0.9 uid 1000\n"
        return ""

    monkeypatch.setattr(netmatch, "_run", fake_run)
    assert netmatch._posix_gateway("http://portal.example/") == "10.0.0.1"
    assert netmatch.route_gateway(portal_url="http://portal.example/", platform="posix") == "10.0.0.1"

    def mac_run(args, timeout=5.0):  # noqa: ANN001, ARG001
        if args[:2] == ["route", "-n"]:
            return "   route to: default\n gateway: 192.168.1.1\n"
        return ""

    monkeypatch.setattr(netmatch, "_run", mac_run)
    assert netmatch._posix_gateway() == "192.168.1.1"
    monkeypatch.setattr(netmatch, "_run", lambda args, timeout=5.0: "")
    assert netmatch._posix_gateway("http://[::1/x") == ""


def test_route_gateway_falls_back_when_interface_resolve_fails(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import bind as bind_mod

    def boom(interface, platform=None):  # noqa: ANN001
        raise bind_mod.BindError("bad")

    monkeypatch.setattr(bind_mod, "resolve", boom)
    monkeypatch.setattr(netmatch, "_run", lambda args, timeout=5.0: ROUTE_TABLE)
    monkeypatch.setattr(netmatch, "_local_ip_toward", lambda url: "10.128.243.183")
    assert netmatch.route_gateway(portal_url="http://p/", interface="bad", platform="nt") == "10.128.0.1"
