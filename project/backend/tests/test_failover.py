"""双网卡主备：解析、探测、选择、度量切换与恢复（全部 mock，不动系统）。"""

from __future__ import annotations

import json

import pytest

from campusnet import failover
from campusnet.storage import Store


def _adapter(name="以太网", ip="10.0.0.2", gateway="10.0.0.1", index=3, metric=25, virtual=False, dns=None):
    return failover.Adapter(
        name=name, ip=ip, gateway=gateway, index=index, metric=metric,
        status="Up", is_virtual=virtual, dns=list(dns or []),
    )


def test_from_items_ignores_bad_ip() -> None:
    items = [
        {"Name": "以太网", "IP": "10.0.0.2", "Gateway": "10.0.0.1", "Index": 3, "Metric": 25},
        {"Name": "坏网卡", "IP": "not-an-ip"},
    ]
    found = failover._from_items(items)
    assert len(found) == 1 and found[0].name == "以太网" and found[0].index == 3


def test_adapters_filters_virtual(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    items = [
        {"Name": "以太网", "IP": "10.0.0.2", "Gateway": "10.0.0.1", "Index": 3, "Metric": 25},
        {"Name": "Tailscale", "IP": "100.64.0.2", "Gateway": "", "Index": 9, "Metric": 5},
    ]
    monkeypatch.setattr(failover, "_powershell_json", lambda *a, **k: items)
    monkeypatch.setattr(failover, "_is_virtual", lambda name: "tailscale" in name.lower())
    assert [a.name for a in failover.adapters()] == ["以太网"]
    assert [a.name for a in failover.adapters(include_virtual=True)] == ["以太网", "Tailscale"]


def test_probe_adapter_against_local_listener() -> None:
    import socket

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    item = _adapter(ip="127.0.0.1")
    result = failover.probe_adapter(item, host="127.0.0.1", port=port, timeout=1)
    server.close()
    assert result["ok"] is True and result["latency_ms"] >= 0


def test_select_prefers_primary_then_backup(monkeypatch: pytest.MonkeyPatch) -> None:
    primary = _adapter("以太网", index=1)
    backup = _adapter("WLAN", "10.0.0.3", index=2)
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=False: [primary, backup])
    health = {"primary": True, "backup": True}

    def fake_probe(item, host="", port=443, timeout=2.0):  # noqa: ANN001
        return {"ok": health["primary"] if item is primary else health["backup"]}

    monkeypatch.setattr(failover, "probe_adapter", fake_probe)
    chosen, reason = failover.select("以太网", "WLAN")
    assert chosen is primary and "主用" in reason

    health["primary"] = False
    chosen, reason = failover.select("以太网", "WLAN")
    assert chosen is backup and "备用" in reason

    health["backup"] = False
    chosen, reason = failover.select("以太网", "WLAN")
    assert chosen is None and "都不通" in reason


def test_switch_to_dry_run_and_restore(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    primary = _adapter("以太网", index=1, metric=25)
    backup = _adapter("WLAN", "10.0.0.3", index=2, metric=30)
    virtual = _adapter("Tailscale", "100.64.0.2", "", index=9, metric=5, virtual=True)

    def fake_adapters(include_virtual=False):  # noqa: ANN001
        return [primary, backup, virtual] if include_virtual else [primary, backup]

    monkeypatch.setattr(failover, "adapters", fake_adapters)
    result = failover.switch_to(primary, store, dry_run=True)
    assert result["ok"] is True and result["commands"]
    assert "ifIndex" not in " ".join(result["commands"])
    assert "metric=1" in result["commands"][0]
    assert any("metric=50" in c for c in result["commands"][1:])
    assert all("9" not in c.split() for c in result["commands"])  # 虚拟网卡未动

    monkeypatch.setattr(
        failover, "_apply_metric", lambda adapter, metric, dry_run=False: f"cmd {metric}"
    )
    result = failover.switch_to(primary, store, dry_run=False, metric=1)
    assert store.get_setting(failover.METRICS_KEY)
    restored = failover.restore(store, dry_run=True)
    assert restored["restored"]


def test_apply_metric_requires_index(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(failover.FailoverError):
        failover._apply_metric(_adapter(index=0), 1, dry_run=True)


def test_cli_failover_status_json(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import cli

    monkeypatch.setattr(
        failover,
        "status",
        lambda **kwargs: {"ok": True, "adapters": [{"name": "以太网", "ip": "10.0.0.2"}], "target": "x"},
    )
    rc = cli.main(["failover", "--status", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["adapters"][0]["name"] == "以太网"


def test_run_failure_and_powershell_json_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    def boom(*a, **k):
        raise OSError("no")

    monkeypatch.setattr(failover.subprocess, "run", boom)
    ok, text = failover._run(["x"])
    assert ok is False and "OSError" in text

    monkeypatch.setattr(failover, "_run", lambda *a, **k: (True, "not json"))
    assert failover._powershell_json("x") is None
    monkeypatch.setattr(failover, "_run", lambda *a, **k: (False, ""))
    assert failover._powershell_json("x") is None


def test_from_items_skips_non_dict_and_ipv6() -> None:
    found = failover._from_items(
        [None, {"Name": "x", "IP": "::1"}, {"Name": "ok", "IP": "10.0.0.2"}]
    )
    assert [a.name for a in found] == ["ok"]


def test_posix_adapters_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    outputs = [
        "2: eth0    inet 10.0.0.2/24 brd 10.0.0.255 scope global eth0",
        "default via 10.0.0.1 dev eth0 proto dhcp metric 100",
    ]

    def fake_run(args, timeout=15.0):  # noqa: ANN001
        return True, outputs.pop(0)

    monkeypatch.setattr(failover, "_run", fake_run)
    items = failover._posix_adapters()
    assert items and items[0].name == "eth0" and items[0].gateway == "10.0.0.1"


def test_adapters_single_dict_and_status(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    monkeypatch.setattr(
        failover,
        "_powershell_json",
        lambda *a, **k: {"Name": "以太网", "IP": "10.0.0.2", "Gateway": "10.0.0.1", "Index": 3, "Metric": 25},
    )
    monkeypatch.setattr(failover, "_is_virtual", lambda name: False)
    items = failover.adapters()
    assert len(items) == 1 and items[0].name == "以太网"

    monkeypatch.setattr(failover, "probe_adapter", lambda *a, **k: {"ok": True, "latency_ms": 1.0})
    report = failover.status(probe=True, target="bad-target")
    assert report["adapters"][0]["health"]["ok"] is True
    assert report["target"] == "bad-target"


def test_match_by_ip_and_substring() -> None:
    items = [_adapter("以太网", "10.0.0.2"), _adapter("WLAN", "10.0.0.3", index=2)]
    assert failover._match(items, "10.0.0.3").name == "WLAN"
    assert failover._match(items, "wl").name == "WLAN"
    assert failover._match(items, "") is None


def test_select_no_adapters_and_healthy_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=False: [])
    assert failover.select() == (None, "没有可用的 IPv4 出口")

    a = _adapter("A", index=1)
    b = _adapter("B", "10.0.0.3", index=2)
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=False: [a, b])
    monkeypatch.setattr(
        failover, "probe_adapter", lambda item, **k: {"ok": item is b}
    )
    chosen, reason = failover.select("A", "B")
    assert chosen is b and "备用" in reason


def test_apply_metric_admin_and_generic_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    item = _adapter(index=1)
    monkeypatch.setattr(failover, "_run", lambda *a, **k: (False, "请求的操作需要提升"))
    with pytest.raises(failover.FailoverError) as exc:
        failover._apply_metric(item, 1)
    assert exc.value.needs_admin is True

    monkeypatch.setattr(failover, "_run", lambda *a, **k: (False, "别的错误"))
    with pytest.raises(failover.FailoverError) as exc:
        failover._apply_metric(item, 1)
    assert exc.value.needs_admin is False


def test_load_saved_dirty_and_store_error(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    store.set_setting(failover.METRICS_KEY, {"1": "bad", "2": 50})
    assert failover._load_saved(store) == {"2": 50}

    class Bad:
        def get_setting(self, *a, **k):  # noqa: ANN002, ANN003
            raise RuntimeError("x")

    assert failover._load_saved(Bad()) == {}
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=True: [])
    result = failover.restore(store, dry_run=True)
    assert result["restored"] == []
    assert result["missing"] == ["2"]


def test_restore_skips_missing_adapter(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    store.set_setting(failover.METRICS_KEY, {"99": 25})
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=True: [])
    result = failover.restore(store, dry_run=True)
    assert result["restored"] == []
    assert store.get_setting(failover.METRICS_KEY)  # dry-run 不清记录


def test_probe_adapter_dns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*a, **k):  # noqa: ANN002, ANN003
        raise OSError("dns")

    monkeypatch.setattr(failover.socket, "getaddrinfo", fail)
    result = failover.probe_adapter(_adapter(), host="bad")
    assert result["ok"] is False and "解析" in result["error"]


def test_cli_failover_dry_run_and_auto_requires_pattern(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    from campusnet import cli

    item = _adapter("以太网", index=1)
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=True: [item])
    monkeypatch.setattr(
        failover,
        "switch_to",
        lambda target, store, **kw: {"ok": True, "target": target.name, "commands": ["cmd"]},
    )
    rc = cli.main(["failover", "--switch", "以太网", "--dry-run"])
    assert rc == 0 and "cmd" in capsys.readouterr().out

    rc = cli.main(["failover", "--auto", "--dry-run"])
    assert rc == 2


def test_restore_keeps_missing_adapter_records(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """真实 restore 只清掉恢复成功的网卡，缺失网卡的原始度量继续保留（monitor-concurrency-7）。"""
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    store.set_setting(failover.METRICS_KEY, {"1": 25, "99": 10})
    present = _adapter("以太网", index=1, metric=50)
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=True: [present])
    applied: list[tuple[int, int]] = []
    monkeypatch.setattr(
        failover,
        "_apply_metric",
        lambda adapter, metric, dry_run=False: applied.append((adapter.index, metric))
        or f"cmd {adapter.index} {metric}",
    )

    result = failover.restore(store, dry_run=False)

    assert result["ok"] is True
    assert result["restored"] == ["cmd 1 25"]
    assert result["missing"] == ["99"]
    assert applied == [(1, 25)]
    assert store.get_setting(failover.METRICS_KEY) == {"99": 10}


def test_restore_clears_records_only_when_all_restored(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    monkeypatch.setattr(failover, "_is_windows", lambda: True)
    store.set_setting(failover.METRICS_KEY, {"1": 25})
    present = _adapter("以太网", index=1, metric=50)
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=True: [present])
    monkeypatch.setattr(
        failover, "_apply_metric", lambda adapter, metric, dry_run=False: f"cmd {adapter.index} {metric}"
    )

    result = failover.restore(store, dry_run=False)

    assert result["restored"] == ["cmd 1 25"]
    assert result["missing"] == []
    assert store.get_setting(failover.METRICS_KEY) == {}


def test_failover_waits_for_cross_process_lock(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    """跨进程文件锁被别的进程占着时，等待超时后拒绝执行而不是交错 netsh（monitor-concurrency-8）。"""
    from campusnet.lockfile import SingleInstance

    monkeypatch.setattr(failover, "CROSS_PROCESS_LOCK_TIMEOUT", 0.2)
    path = failover._process_lock_path(store)
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire() is True
    try:
        with pytest.raises(failover.FailoverError) as exc:
            failover.restore(store, dry_run=True)
        assert "另一个进程" in str(exc.value)
    finally:
        holder.release()
    # 锁释放后恢复正常
    assert failover.restore(store, dry_run=True)["ok"] is True


def test_load_saved_tolerates_overflow_values(store: Store) -> None:
    """审查 storage-config-7：存量 Infinity/超大整数原度量不能让 restore 崩掉。"""
    store.set_setting(failover.METRICS_KEY, {"1": float("inf"), "2": 10**400, "3": 30})
    saved = failover._load_saved(store)  # noqa: SLF001
    assert saved == {"3": 30}


# ---------------------------------------------------------------- review11 网络体检

def test_parse_dns_a_handles_compression_pointer() -> None:
    header = b"\x71\xa3\x81\x80" + b"\x00\x01" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00"
    qname = b"\x03www\x05baidu\x03com\x00"
    question = qname + b"\x00\x01\x00\x01"
    answer = b"\xc0\x0c" + b"\x00\x01\x00\x01" + b"\x00\x00\x00\x3c" + b"\x00\x04" + bytes([39, 156, 66, 10])
    assert failover._parse_dns_a(header + question + answer) == ["39.156.66.10"]


def test_from_items_reads_dns_scalar_and_list() -> None:
    items = [
        {"Name": "以太网", "IP": "10.0.0.2", "Gateway": "10.0.0.1", "Dns": "119.29.29.29"},
        {"Name": "WLAN", "IP": "10.0.0.3", "Gateway": "10.0.0.1", "Dns": ["210.27.82.101", "bad", "210.27.82.101"]},
    ]
    found = failover._from_items(items)
    assert found[0].dns == ["119.29.29.29"]
    assert found[1].dns == ["210.27.82.101"]


def test_resolve_a_for_adapter_falls_back_to_adapter_dns_on_fake_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        failover.socket, "getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("198.18.0.7", 443))],
    )
    asked: list = []
    monkeypatch.setattr(
        failover, "_dns_query_a",
        lambda server, host, **kw: asked.append((server, host, kw.get("source_ip"))) or ["39.156.66.10"],
    )
    item = _adapter(dns=["119.29.29.29"])
    ip, err = failover._resolve_a_for_adapter(item, "www.baidu.com", 443)
    assert ip == "39.156.66.10" and err == ""
    assert asked == [("119.29.29.29", "www.baidu.com", item.ip)]


def test_resolve_a_for_adapter_reports_fake_ip_without_adapter_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        failover.socket, "getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("198.18.0.7", 443))],
    )
    ip, err = failover._resolve_a_for_adapter(_adapter(), "www.baidu.com", 443)
    assert ip == "" and "fake-IP" in err and "198.18.0.7" in err


def test_probe_adapter_uses_real_ip_from_adapter_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    import socket as socket_mod

    server = socket_mod.socket(socket_mod.AF_INET, socket_mod.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    monkeypatch.setattr(
        failover.socket, "getaddrinfo",
        lambda *a, **k: [(2, 1, 6, "", ("198.18.0.7", port))],
    )
    monkeypatch.setattr(failover, "_dns_query_a", lambda *a, **k: ["127.0.0.1"])
    try:
        result = failover.probe_adapter(
            _adapter(ip="127.0.0.1", dns=["10.0.0.53"]), host="www.baidu.com", port=port, timeout=1
        )
    finally:
        server.close()
    assert result["ok"] is True


def test_advice_dual_link_reports_tun_and_no_aggregation(monkeypatch: pytest.MonkeyPatch) -> None:
    items = [
        _adapter("以太网", "10.128.228.108", "10.128.0.1", index=10, metric=25),
        _adapter("WLAN", "10.110.47.159", "10.110.0.1", index=18, metric=40),
        _adapter("FlClash", "198.18.0.1", "198.18.0.2", index=69, metric=0, virtual=True),
    ]
    monkeypatch.setattr(
        failover, "adapters",
        lambda include_virtual=False: items if include_virtual else items[:2],
    )
    report = failover.advice()
    assert report["aggregate"] is False
    assert report["default_link"]["name"] == "以太网"
    assert [link["role"] for link in report["links"]] == ["default", "backup"]
    assert report["tun"] and report["tun"][0]["name"] == "FlClash"
    joined = "".join(report["notes"])
    assert "带宽聚合" in joined and "TUN" in joined
    assert "fake-ip-filter" in joined and "route-exclude-address" in joined


def test_cli_failover_advice_json_and_text(monkeypatch: pytest.MonkeyPatch, capsys) -> None:  # noqa: ANN001
    from campusnet import cli

    monkeypatch.setattr(
        failover, "advice",
        lambda: {
            "ok": True, "aggregate": False,
            "default_link": {"name": "以太网", "ip": "10.0.0.2", "gateway": "10.0.0.1", "index": 3, "metric": 25},
            "links": [{"name": "以太网", "ip": "10.0.0.2", "gateway": "10.0.0.1", "index": 3, "metric": 25, "role": "default"}],
            "tun": [{"name": "FlClash", "gateway": "198.18.0.2", "metric": 0}],
            "notes": ["说明一"],
        },
    )
    rc = cli.main(["failover", "--advice", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["aggregate"] is False and data["default_link"]["name"] == "以太网"
    rc = cli.main(["failover", "--advice"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "默认出口" in out and "TUN" in out and "说明一" in out


# ---------- review12：advice 的分流命令示例 ----------


def test_advice_split_uses_backup_link_and_persistent_route(monkeypatch: pytest.MonkeyPatch) -> None:
    items = [
        _adapter("以太网", "10.128.228.108", "10.128.0.1", index=10, metric=25),
        _adapter("WLAN", "10.110.47.159", "10.110.0.1", index=18, metric=45),
    ]
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=False: items)
    report = failover.advice()
    split = report["split"]
    assert split["interface"] == "WLAN" and split["gateway"] == "10.110.0.1" and split["if_index"] == 18
    assert split["add"] == "route -p add 203.0.113.0 mask 255.255.255.0 10.110.0.1 metric 5 if 18"
    assert split["delete"] == "route -p delete 203.0.113.0"


def test_advice_split_is_none_with_single_link_and_cli_prints_commands(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:  # noqa: ANN001
    items = [_adapter("以太网", "10.128.228.108", "10.128.0.1", index=10, metric=25)]
    monkeypatch.setattr(failover, "adapters", lambda include_virtual=False: items)
    assert failover.advice()["split"] is None

    from campusnet import cli

    monkeypatch.setattr(
        failover,
        "advice",
        lambda: {
            "ok": True, "aggregate": False,
            "default_link": {"name": "以太网", "ip": "10.0.0.2", "gateway": "10.0.0.1", "index": 3, "metric": 25},
            "links": [], "tun": [],
            "split": {
                "interface": "WLAN", "gateway": "10.110.0.1", "if_index": 18,
                "add": "route -p add 203.0.113.0 mask 255.255.255.0 10.110.0.1 metric 5 if 18",
                "delete": "route -p delete 203.0.113.0",
            },
            "notes": [],
        },
    )
    rc = cli.main(["failover", "--advice"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "分流示例（走 WLAN 备用链路" in out
    assert "route -p add 203.0.113.0 mask 255.255.255.0 10.110.0.1 metric 5 if 18" in out
    assert "route -p delete 203.0.113.0" in out
