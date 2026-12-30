"""DDNS：配置校验、取 IP、Cloudflare 记录、跳过/预览/节流与状态脱敏。"""

from __future__ import annotations

import threading
import time

import pytest

from campusnet import ddns
from campusnet.storage import Store


@pytest.fixture(autouse=True)
def fake_crypto(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ddns.crypto, "obfuscate", lambda text: f"obf:{text}")
    monkeypatch.setattr(
        ddns.crypto,
        "deobfuscate",
        lambda token: token[4:] if isinstance(token, str) and token.startswith("obf:") else "",
    )


def _configure(store: Store, **kw) -> dict:
    params = {
        "provider": "cloudflare",
        "domain": "home.example.com",
        "zone": "zone123",
        "token": "token-abc",
        "source": "local",
        "ttl": 600,
        "interval": 300,
        "enabled": True,
    }
    params.update(kw)
    return ddns.save_config(store, **params)


def test_save_config_validates_and_keeps_token(store: Store) -> None:
    with pytest.raises(ddns.DdnsError):
        ddns.save_config(store, provider="route53", domain="a.example.com", zone="z", token="t")
    with pytest.raises(ddns.DdnsError):
        ddns.save_config(store, domain="localhost", zone="z", token="t")
    with pytest.raises(ddns.DdnsError):
        ddns.save_config(store, domain="a.example.com", zone="z", token="t", source="vpn")

    cfg = _configure(store)
    assert cfg["token_obf"] == "obf:token-abc"
    kept = _configure(store, domain="other.example.com", token=None)
    assert kept["token_obf"] == "obf:token-abc"
    cleared = _configure(store, token="")
    assert cleared["token_obf"] == ""


def test_current_ip_sources(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ddns.diagnose, "local_ipv4", lambda: "10.1.2.3")
    assert ddns.current_ip("local")["ip"] == "10.1.2.3"

    monkeypatch.setattr(ddns.diagnose, "local_ipv4", lambda: "")
    with pytest.raises(ddns.DdnsError):
        ddns.current_ip("local")

    monkeypatch.setattr(ddns.diagnose, "local_ipv4", lambda: "fe80::1")
    with pytest.raises(ddns.DdnsError):
        ddns.current_ip("local")

    monkeypatch.setattr(
        ddns.egress, "public_ip_http", lambda timeout=2.0: {"ip": "203.0.113.9", "source": "x"}
    )
    assert ddns.current_ip("public")["ip"] == "203.0.113.9"


def test_cloudflare_create_and_update(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, dict]] = []

    def fake_http(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        calls.append((method, url, payload or {}))
        if method == "GET":
            return {"success": True, "result": []}
        return {"success": True, "result": {"id": "rec1"}}

    monkeypatch.setattr(ddns, "_http_json", fake_http)
    cfg = {
        "zone": "zone123",
        "domain": "home.example.com",
        "token_obf": "obf:token-abc",
        "ttl": 600,
    }
    result = ddns.cloudflare_update(cfg, "10.1.2.3")
    assert result["action"] == "created" and result["record_id"] == "rec1"
    assert calls[0][0] == "GET" and "type=A" in calls[0][1]
    assert calls[-1][2]["content"] == "10.1.2.3"

    calls.clear()

    def fake_http_existing(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        calls.append((method, url, payload or {}))
        if method == "GET":
            return {"success": True, "result": [{"id": "rec9"}]}
        return {"success": True, "result": {"id": "rec9"}}

    monkeypatch.setattr(ddns, "_http_json", fake_http_existing)
    updated = ddns.cloudflare_update(cfg, "10.1.2.4")
    assert updated["action"] == "updated" and updated["record_id"] == "rec9"
    assert calls[-1][0] == "PUT" and calls[-1][1].endswith("/rec9")


def test_cloudflare_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ddns,
        "_http_json",
        lambda *a, **k: {"success": False, "errors": [{"message": "bad token"}]},
    )
    with pytest.raises(ddns.DdnsError, match="bad token"):
        ddns.cloudflare_update(
            {"zone": "z", "domain": "a.example.com", "token_obf": "obf:t", "ttl": 600},
            "10.0.0.1",
        )

    monkeypatch.setattr(
        ddns.crypto, "deobfuscate", lambda token: ""
    )
    with pytest.raises(ddns.DdnsError):
        ddns.cloudflare_update(
            {"zone": "z", "domain": "a.example.com", "token_obf": "bad", "ttl": 600},
            "10.0.0.1",
        )


def test_update_skip_dry_run_and_force(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure(store)
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {"ip": "10.1.2.3", "source": source, "detail": "x", "type": record_type},
    )

    store.set_setting(
        ddns.LAST_KEY,
        {"ip": "10.1.2.3", "domain": "home.example.com", "provider": "cloudflare"},
    )
    skipped = ddns.update(store)
    assert skipped["skipped"] is True

    preview = ddns.update(store, dry_run=True, force=True)
    assert preview["dry_run"] is True and preview["planned"]["content"] == "10.1.2.3"

    calls = {"n": 0}

    def fake_update(config, ip, timeout=10.0):  # noqa: ANN001
        calls["n"] += 1
        return {"provider": "cloudflare", "action": "updated", "domain": config["domain"], "ip": ip}

    monkeypatch.setattr(ddns, "cloudflare_update", fake_update)
    result = ddns.update(store, force=True)
    assert result["ok"] is True and calls["n"] == 1
    assert store.get_setting(ddns.LAST_KEY)["ip"] == "10.1.2.3"
    assert any("DDNS 更新" in e["message"] for e in store.list_events(limit=5))


def test_maybe_update_disabled_throttled_and_error(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    assert ddns.maybe_update(store) is None

    _configure(store, interval=300)
    calls = {"n": 0}

    def fake_update(store, dry_run=False, force=False, timeout=10.0):  # noqa: ANN001
        calls["n"] += 1
        return {"ok": True, "ip": "10.1.2.3"}

    monkeypatch.setattr(ddns, "update", fake_update)
    assert ddns.maybe_update(store)["ok"] is True
    assert calls["n"] == 1
    assert ddns.maybe_update(store) is None
    assert calls["n"] == 1

    store.set_setting(ddns.ATTEMPT_KEY, 0)

    def boom(store, **kw):  # noqa: ANN001
        raise ddns.DdnsError("token 过期")

    monkeypatch.setattr(ddns, "update", boom)
    result = ddns.maybe_update(store)
    assert result["ok"] is False and "token 过期" in result["error"]
    assert any("DDNS 更新失败" in e["message"] for e in store.list_events(limit=5))


def test_status_does_not_leak_secrets(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ddns, "current_ip", lambda source="local", timeout=3.0, record_type="A": {"ip": "10.1.2.3", "source": source, "detail": "", "type": record_type})
    empty = ddns.status(store)
    assert empty["configured"] is False and empty["token_set"] is False

    _configure(store)
    status = ddns.status(store)
    assert status["configured"] is True and status["token_set"] is True
    assert status["zone_set"] is True
    assert "token-abc" not in str(status) and "zone123" not in str(status)


def test_configured_requires_provider_credentials(store: Store) -> None:
    cloud = ddns.save_config(
        store, provider="cloudflare", domain="home.example.com", zone="z1", token="t"
    )
    assert ddns.configured(cloud) is True

    aliyun = ddns.save_config(
        store, provider="aliyun", domain="home.example.com", zone="example.com", token="sk"
    )
    assert ddns.configured(aliyun) is False
    aliyun = ddns.save_config(
        store,
        provider="aliyun",
        domain="home.example.com",
        zone="example.com",
        token="sk",
        key_id="ak",
    )
    assert ddns.configured(aliyun) is True


def test_aliyun_create_and_update(monkeypatch: pytest.MonkeyPatch) -> None:
    urls: list[str] = []

    def fake_http(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        urls.append(url)
        if "DescribeDomainRecords" in url:
            return {"DomainRecords": {"Record": []}}
        return {"RecordId": "ali-1"}

    monkeypatch.setattr(ddns, "_http_json", fake_http)
    config = {
        "provider": "aliyun",
        "domain": "home.example.com",
        "zone": "example.com",
        "key_id": "ak",
        "token_obf": "obf:sk",
        "ttl": 600,
    }
    created = ddns.aliyun_update(config, "10.1.2.3")
    assert created["action"] == "created" and created["record_id"] == "ali-1"
    assert "AccessKeyId=ak" in urls[0] and "Signature=" in urls[0]
    assert "Action=AddDomainRecord" in urls[-1]

    urls.clear()

    def fake_existing(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        urls.append(url)
        if "DescribeDomainRecords" in url:
            return {
                "DomainRecords": {
                    "Record": [{"RecordId": "ali-9", "RR": "home", "Type": "A"}]
                }
            }
        return {"RecordId": "ali-9"}

    monkeypatch.setattr(ddns, "_http_json", fake_existing)
    updated = ddns.aliyun_update(config, "10.1.2.4")
    assert updated["action"] == "updated" and updated["record_id"] == "ali-9"
    assert any("Action=UpdateDomainRecord" in url for url in urls)


def test_aliyun_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ddns,
        "_http_json",
        lambda *a, **k: {"Code": "InvalidAccessKeyId.NotFound", "Message": "bad key"},
    )
    with pytest.raises(ddns.DdnsError, match="InvalidAccessKeyId"):
        ddns.aliyun_update(
            {
                "provider": "aliyun",
                "domain": "home.example.com",
                "zone": "example.com",
                "key_id": "ak",
                "token_obf": "obf:sk",
                "ttl": 600,
            },
            "10.0.0.1",
        )


def test_dnspod_create_and_update(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict] = []

    def fake_http(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        calls.append({"method": method, "url": url, "headers": headers, "payload": payload})
        if headers.get("X-TC-Action") == "DescribeRecordList":
            return {"Response": {"RecordList": []}}
        return {"Response": {"RecordId": "dp-1"}}

    monkeypatch.setattr(ddns, "_http_json", fake_http)
    config = {
        "provider": "dnspod",
        "domain": "home.example.com",
        "zone": "example.com",
        "key_id": "sid",
        "token_obf": "obf:skey",
        "ttl": 600,
    }
    created = ddns.dnspod_update(config, "10.1.2.3")
    assert created["action"] == "created" and created["record_id"] == "dp-1"
    auth = calls[0]["headers"]["Authorization"]
    assert auth.startswith("TC3-HMAC-SHA256 Credential=sid/")
    assert "Signature=" in auth
    assert calls[-1]["headers"]["X-TC-Action"] == "CreateRecord"

    calls.clear()

    def fake_existing(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        calls.append({"method": method, "url": url, "headers": headers, "payload": payload})
        if headers.get("X-TC-Action") == "DescribeRecordList":
            return {
                "Response": {
                    "RecordList": [{"RecordId": "dp-9", "Name": "home", "Type": "A"}]
                }
            }
        return {"Response": {"RecordId": "dp-9"}}

    monkeypatch.setattr(ddns, "_http_json", fake_existing)
    updated = ddns.dnspod_update(config, "10.1.2.4")
    assert updated["action"] == "updated" and updated["record_id"] == "dp-9"
    assert calls[-1]["headers"]["X-TC-Action"] == "ModifyRecord"


def test_dnspod_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ddns,
        "_http_json",
        lambda *a, **k: {
            "Response": {"Error": {"Code": "AuthFailure.SignatureFailure", "Message": "bad"}}
        },
    )
    with pytest.raises(ddns.DdnsError, match="AuthFailure"):
        ddns.dnspod_update(
            {
                "provider": "dnspod",
                "domain": "home.example.com",
                "zone": "example.com",
                "key_id": "sid",
                "token_obf": "obf:skey",
                "ttl": 600,
            },
            "10.0.0.1",
        )


def test_update_dispatches_to_provider(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    ddns.save_config(
        store,
        provider="aliyun",
        domain="home.example.com",
        zone="example.com",
        token="sk",
        key_id="ak",
    )
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {"ip": "10.1.2.3", "source": source, "detail": "", "type": record_type},
    )
    called: dict[str, str] = {}

    def fake_aliyun(config, ip, timeout=10.0):  # noqa: ANN001
        called["provider"] = "aliyun"
        return {"provider": "aliyun", "action": "updated", "domain": config["domain"], "ip": ip}

    monkeypatch.setattr(ddns, "aliyun_update", fake_aliyun)
    result = ddns.update(store)
    assert called["provider"] == "aliyun"
    assert result["ok"] is True and result["provider"] == "aliyun"


def test_current_ip_aaaa(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ddns.ipv6, "exit_ipv6", lambda **kwargs: "2001:db8::1")
    monkeypatch.setattr(ddns.ipv6, "is_usable_ipv6", lambda address: True)
    out = ddns.current_ip("local", record_type="AAAA")
    assert out["ip"] == "2001:db8::1" and out["type"] == "AAAA"

    monkeypatch.setattr(ddns.ipv6, "exit_ipv6", lambda **kwargs: "")
    with pytest.raises(ddns.DdnsError, match="IPv6"):
        ddns.current_ip("local", record_type="AAAA")
    with pytest.raises(ddns.DdnsError, match="A 或 AAAA"):
        ddns.current_ip("local", record_type="MX")


def test_cloudflare_uses_requested_type(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, str, dict]] = []

    def fake_http(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        calls.append((method, url, payload or {}))
        if method == "GET":
            return {"success": True, "result": []}
        return {"success": True, "result": {"id": "v6"}}

    monkeypatch.setattr(ddns, "_http_json", fake_http)
    result = ddns.cloudflare_update(
        {
            "zone": "z",
            "domain": "home.example.com",
            "token_obf": "obf:t",
            "ttl": 600,
            "record_type": "AAAA",
        },
        "2001:db8::1",
    )
    assert result["type"] == "AAAA"
    assert "type=AAAA" in calls[0][1]
    assert calls[-1][2]["type"] == "AAAA"


def test_aliyun_and_dnspod_use_requested_type(monkeypatch: pytest.MonkeyPatch) -> None:
    urls: list[str] = []

    def fake_aliyun(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        urls.append(url)
        if "DescribeDomainRecords" in url:
            return {"DomainRecords": {"Record": []}}
        return {"RecordId": "a6"}

    monkeypatch.setattr(ddns, "_http_json", fake_aliyun)
    ddns.aliyun_update(
        {
            "provider": "aliyun",
            "domain": "home.example.com",
            "zone": "example.com",
            "key_id": "ak",
            "token_obf": "obf:sk",
            "ttl": 600,
            "record_type": "AAAA",
        },
        "2001:db8::1",
    )
    assert "Type=AAAA" in urls[-1]

    payloads: list[dict] = []

    def fake_dnspod(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001
        payloads.append(payload or {})
        if headers.get("X-TC-Action") == "DescribeRecordList":
            return {"Response": {"RecordList": []}}
        return {"Response": {"RecordId": "d6"}}

    monkeypatch.setattr(ddns, "_http_json", fake_dnspod)
    ddns.dnspod_update(
        {
            "provider": "dnspod",
            "domain": "home.example.com",
            "zone": "example.com",
            "key_id": "sid",
            "token_obf": "obf:skey",
            "ttl": 600,
            "record_type": "AAAA",
        },
        "2001:db8::1",
    )
    assert payloads[-1]["RecordType"] == "AAAA"


def test_update_type_change_and_notification(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(store, record_type="AAAA")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "2001:db8::1",
            "source": source,
            "detail": "",
            "type": record_type,
        },
    )
    store.set_setting(
        ddns.LAST_KEY,
        {"ip": "2001:db8::1", "domain": "home.example.com", "provider": "cloudflare", "type": "A"},
    )
    monkeypatch.setattr(
        ddns,
        "cloudflare_update",
        lambda config, ip, timeout=10.0: {
            "provider": "cloudflare",
            "action": "updated",
            "domain": config["domain"],
            "ip": ip,
        },
    )
    sent: list[tuple[str, str]] = []
    from campusnet import notify

    class FakeNotifier:
        def send_event(self, category, text, state=""):  # noqa: ANN001
            sent.append((category, text))
            return True

    monkeypatch.setattr(notify, "refresh", lambda notifier, store: FakeNotifier())
    result = ddns.update(store, force=False)
    assert result.get("skipped") is not True
    assert result["type"] == "AAAA"
    assert sent and sent[0][0] == "ddns" and "AAAA" in sent[0][1]


def test_status_includes_record_type(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure(store, record_type="AAAA")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=2.0, record_type="A": {
            "ip": "2001:db8::1",
            "source": source,
            "detail": "",
            "type": record_type,
        },
    )
    status = ddns.status(store)
    assert status["record_type"] == "AAAA"
    assert status["current"]["ip"] == "2001:db8::1"


def test_save_config_accepts_multiple_domains(store: Store) -> None:
    with pytest.raises(ddns.DdnsError):
        ddns.save_config(store, domain="", token="t", zone="z")
    with pytest.raises(ddns.DdnsError):
        ddns.save_config(store, domain="good.example.com,localhost", token="t", zone="z")

    cfg = _configure(
        store, domain=" Home.Example.com , ipv6.example.com,home.example.com,"
    )
    assert cfg["domains"] == ["home.example.com", "ipv6.example.com"]
    assert cfg["domain"] == "home.example.com"
    loaded = ddns.load_config(store)
    assert loaded["domains"] == ["home.example.com", "ipv6.example.com"]


def test_update_multiple_domains(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure(store, domain="a.example.com,b.example.com")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "x",
            "type": record_type,
        },
    )
    calls: list[str] = []

    def fake(config, ip, timeout=10.0):  # noqa: ANN001
        calls.append(config["domain"])
        return {
            "provider": "cloudflare",
            "action": "created",
            "domain": config["domain"],
            "ip": ip,
        }

    monkeypatch.setattr(ddns, "cloudflare_update", fake)
    result = ddns.update(store)
    assert calls == ["a.example.com", "b.example.com"]
    assert result["ok"] is True
    assert result["domains"] == ["a.example.com", "b.example.com"]
    assert [row["domain"] for row in result["results"]] == calls
    assert result["action"] == "updated" and result["skipped"] is False
    records = store.get_setting(ddns.LAST_KEY)["records"]
    assert set(records) == {"a.example.com", "b.example.com"}
    events = [event["message"] for event in store.list_events(limit=20)]
    assert sum("DDNS 更新" in message for message in events) == 2


def test_update_multi_skip_and_partial_failure(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(store, domain="a.example.com,b.example.com")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "",
            "type": record_type,
        },
    )
    store.set_setting(
        ddns.LAST_KEY,
        {
            "records": {
                "a.example.com": {
                    "ip": "10.1.2.3",
                    "type": "A",
                    "provider": "cloudflare",
                },
                "b.example.com": {
                    "ip": "10.1.2.3",
                    "type": "A",
                    "provider": "cloudflare",
                },
            }
        },
    )
    calls: list[int] = []
    monkeypatch.setattr(
        ddns, "cloudflare_update", lambda *a, **k: calls.append(1)
    )
    skipped = ddns.update(store)
    assert skipped["skipped"] is True and calls == []

    def fake(config, ip, timeout=10.0):  # noqa: ANN001
        if config["domain"] == "b.example.com":
            raise ddns.DdnsError("bad zone")
        return {
            "provider": "cloudflare",
            "action": "updated",
            "domain": config["domain"],
            "ip": ip,
        }

    monkeypatch.setattr(ddns, "cloudflare_update", fake)
    result = ddns.update(store, force=True)
    assert result["ok"] is False
    assert [row["domain"] for row in result["results"]] == ["a.example.com"]
    assert result["errors"] == [{"domain": "b.example.com", "error": "bad zone"}]
    assert any(
        "部分域名更新失败" in event["message"]
        for event in store.list_events(limit=20)
    )
    records = store.get_setting(ddns.LAST_KEY)["records"]
    # 成功的 a 记上新 action；失败的 b 保留上一次（skip 那轮）的记账不被改掉
    assert sorted(records) == ["a.example.com", "b.example.com"]
    assert records["a.example.com"]["action"] == "updated"
    assert records["a.example.com"]["ip"] == "10.1.2.3"
    assert records["b.example.com"]["action"] == "skipped"


def test_update_multi_domain_dry_run_and_all_fail(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(store, domain="a.example.com,b.example.com")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "",
            "type": record_type,
        },
    )
    calls: list[int] = []
    monkeypatch.setattr(
        ddns, "cloudflare_update", lambda *a, **k: calls.append(1)
    )
    preview = ddns.update(store, dry_run=True)
    assert preview["dry_run"] is True and calls == []
    assert [row["planned"]["name"] for row in preview["results"]] == [
        "a.example.com",
        "b.example.com",
    ]
    assert preview["planned"]["name"] == "a.example.com"

    def boom(config, ip, timeout=10.0):  # noqa: ANN001
        raise ddns.DdnsError("no zone")

    monkeypatch.setattr(ddns, "cloudflare_update", boom)
    with pytest.raises(ddns.DdnsError, match="a.example.com"):
        ddns.update(store)


def test_status_lists_domains(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    _configure(store, domain="a.example.com,b.example.com")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=2.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "",
            "type": record_type,
        },
    )
    status = ddns.status(store)
    assert status["domain"] == "a.example.com"
    assert status["domains"] == ["a.example.com", "b.example.com"]


def test_source_config_validation_and_args(store: Store) -> None:
    with pytest.raises(ddns.DdnsError, match="source_arg"):
        _configure(store, source="interface")
    with pytest.raises(ddns.DdnsError, match="http"):
        _configure(store, source="api", source_arg="ftp://x")
    with pytest.raises(ddns.DdnsError, match="source"):
        _configure(store, source="vpn")
    # security-surface-7：urlsplit 会对畸形方括号地址抛 ValueError，必须折成 DdnsError
    with pytest.raises(ddns.DdnsError, match="source_arg"):
        _configure(store, source="api", source_arg="http://[::1")
    with pytest.raises(ddns.DdnsError, match="source_arg"):
        ddns._http_text("http://[::1", 1.0)

    cfg = _configure(store, source="interface", source_arg=" 以太网 ")
    assert cfg["source"] == "interface" and cfg["source_arg"] == "以太网"
    cfg = _configure(store, source="api", source_arg="https://ip.example.com/me?token=x")
    assert cfg["source_arg"] == "https://ip.example.com/me?token=x"
    # local/public 清空 source_arg：换了来源不留下上一份参数
    cfg = _configure(store, source="public", source_arg=" leftover ")
    assert cfg["source"] == "public" and cfg["source_arg"] == ""


def test_current_ip_interface_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ddns.access,
        "local_ipv4_addresses",
        lambda: [("以太网", "10.1.2.3"), ("WLAN 2", "10.9.9.9"), ("Loopback", "127.0.0.1")],
    )
    out = ddns.current_ip("interface", source_arg="以太网")
    assert out["ip"] == "10.1.2.3" and out["detail"] == "interface:以太网"
    # 子串匹配、忽略大小写
    assert ddns.current_ip("interface", source_arg="wlan")["ip"] == "10.9.9.9"
    # 直接给本机地址
    assert ddns.current_ip("interface", source_arg="10.7.7.7")["ip"] == "10.7.7.7"

    for bad in ("不存在", "127.0.0.1", "fe80::1"):
        with pytest.raises(ddns.DdnsError):
            ddns.current_ip("interface", source_arg=bad)
    with pytest.raises(ddns.DdnsError, match="source_arg"):
        ddns.current_ip("interface")


def test_current_ip_interface_ipv6(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ddns.ipv6,
        "local_ipv6_addresses",
        lambda: [
            {"interface": "以太网", "address": "fe80::1", "origin": "x"},
            {"interface": "以太网", "address": "2001:db8::5", "origin": "x"},
            {"interface": "WLAN", "address": "2001:db8::9", "origin": "x"},
        ],
    )
    out = ddns.current_ip("interface", record_type="AAAA", source_arg="以太网")
    assert out["ip"] == "2001:db8::5" and out["type"] == "AAAA"
    out = ddns.current_ip("interface", record_type="AAAA", source_arg="wlan")
    assert out["ip"] == "2001:db8::9"
    out = ddns.current_ip("interface", record_type="AAAA", source_arg="2001:db8::7")
    assert out["ip"] == "2001:db8::7"
    with pytest.raises(ddns.DdnsError):
        ddns.current_ip("interface", record_type="AAAA", source_arg="不存在")


def test_current_ip_custom_api(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = iter(
        [
            "1.2.3.4\n",
            '{"ip": "5.6.7.8", "extra": {"x": "9.9.9.9"}}',
            "ip=203.0.113.7\n",
            "2001:db8::1\n",
            "not-an-ip",
        ]
    )
    monkeypatch.setattr(ddns, "_http_text", lambda url, timeout: next(replies))
    assert ddns.current_ip("api", source_arg="https://a/ip")["ip"] == "1.2.3.4"
    assert ddns.current_ip("api", source_arg="https://a/json")["ip"] == "5.6.7.8"
    assert ddns.current_ip("api", source_arg="https://a/trace")["ip"] == "203.0.113.7"
    assert (
        ddns.current_ip("api", record_type="AAAA", source_arg="https://a/v6")["ip"]
        == "2001:db8::1"
    )
    with pytest.raises(ddns.DdnsError, match="IPv4"):
        ddns.current_ip("api", source_arg="https://a/bad")


def test_update_and_status_use_source_arg(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(store, source="interface", source_arg="以太网")
    seen: dict[str, object] = {}

    def fake_current(source="local", timeout=3.0, record_type="A", source_arg=""):  # noqa: ANN001
        seen.update(
            source=source, source_arg=source_arg, record_type=record_type
        )
        return {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "x",
            "type": record_type,
        }

    monkeypatch.setattr(ddns, "current_ip", fake_current)
    monkeypatch.setattr(
        ddns,
        "cloudflare_update",
        lambda config, ip, timeout=10.0: {
            "provider": "cloudflare",
            "action": "updated",
            "domain": config["domain"],
            "ip": ip,
        },
    )
    result = ddns.update(store)
    assert result["ok"] is True
    assert seen == {
        "source": "interface",
        "source_arg": "以太网",
        "record_type": "A",
    }
    status = ddns.status(store)
    assert status["source"] == "interface"
    assert status["interface"] == "以太网"
    assert status["source_arg_set"] is True


def test_status_api_source_does_not_leak_url(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(
        store,
        source="api",
        source_arg="https://ip.example.com/get?token=secret-token",
    )
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda *a, **k: {"ip": "10.1.2.3", "source": "api", "detail": "", "type": "A"},
    )
    status = ddns.status(store)
    assert status["source"] == "api"
    assert status["source_arg_set"] is True
    assert status["interface"] == ""
    assert "secret-token" not in str(status)
    assert "ip.example.com" not in str(status)


def test_source_command_config_validation(store: Store) -> None:
    with pytest.raises(ddns.DdnsError, match="source_arg"):
        _configure(store, source="command")
    cfg = _configure(store, source="command", source_arg="echo 203.0.113.5")
    assert cfg["source"] == "command"
    assert cfg["source_arg"] == "echo 203.0.113.5"


def test_current_ip_command(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_run(command, timeout):  # noqa: ANN001
        seen.update(command=command, timeout=timeout)
        return "203.0.113.9\n"

    monkeypatch.setattr(ddns, "_run_command", fake_run)
    out = ddns.current_ip("command", timeout=4.0, source_arg="echo 203.0.113.9")
    assert out == {
        "ip": "203.0.113.9",
        "source": "command",
        "detail": "command",
        "type": "A",
    }
    assert seen == {"command": "echo 203.0.113.9", "timeout": 4.0}

    monkeypatch.setattr(
        ddns, "_run_command", lambda command, timeout: '{"ip":"2001:db8::9"}'
    )
    out = ddns.current_ip("command", record_type="AAAA", source_arg="anything")
    assert out["ip"] == "2001:db8::9"
    with pytest.raises(ddns.DdnsError, match="IPv4"):
        ddns.current_ip("command", source_arg="anything")


def test_current_ip_command_real_echo() -> None:
    # echo 在 cmd 和 sh 里都是内建命令，两个平台都能真跑一遍
    out = ddns.current_ip("command", timeout=5.0, source_arg="echo 203.0.113.9")
    assert out["ip"] == "203.0.113.9"
    assert out["source"] == "command" and out["detail"] == "command"


def test_run_command_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ddns.DdnsError, match="source=command"):
        ddns._run_command("", 2.0)
    with pytest.raises(ddns.DdnsError, match="退出码"):
        ddns._run_command("exit 7", 2.0)

    def fake_timeout(*args, **kwargs):  # noqa: ANN002, ANN003
        raise ddns.subprocess.TimeoutExpired(args[0], kwargs.get("timeout", 1))

    monkeypatch.setattr(ddns.subprocess, "run", fake_timeout)
    with pytest.raises(ddns.DdnsError, match="超时"):
        ddns._run_command("sleep 99", 2.0)

    def fake_oserror(*args, **kwargs):  # noqa: ANN002, ANN003
        raise OSError("boom")

    monkeypatch.setattr(ddns.subprocess, "run", fake_oserror)
    with pytest.raises(ddns.DdnsError, match="无法执行"):
        ddns._run_command("whatever", 2.0)


def test_status_command_source_does_not_leak_command(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    _configure(
        store,
        source="command",
        source_arg="curl -s https://x.example.com/ip?token=secret-token",
    )
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda *a, **k: {
            "ip": "10.1.2.3",
            "source": "command",
            "detail": "command",
            "type": "A",
        },
    )
    status = ddns.status(store)
    assert status["source"] == "command"
    assert status["source_arg_set"] is True
    assert "secret-token" not in str(status)
    assert "curl" not in str(status)


def test_status_does_not_execute_command_or_api_source(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    """审查 P3-9：status() 只读，command/api 来源不跑 shell / 发 HTTP，回缓存 IP。"""
    calls: list[str] = []

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        calls.append("current_ip")
        raise AssertionError("status() 不应现取 command/api 来源")

    monkeypatch.setattr(ddns, "current_ip", boom)
    _configure(store, source="command", source_arg="curl -s https://x.example.com/ip")
    store.set_setting(
        ddns.LAST_KEY,
        {"ip": "203.0.113.7", "type": "A", "domain": "home.example.com"},
    )
    status = ddns.status(store)
    assert calls == []
    assert status["current"]["ip"] == "203.0.113.7"
    assert status["current"]["detail"] == "cache"
    assert status["error"] == ""

    _configure(store, source="api", source_arg="https://ip.example.com/get")
    status2 = ddns.status(store)
    assert calls == [] and status2["current"]["ip"] == "203.0.113.7"

    # 没有缓存时 current 为 None，同样不触发执行
    store.set_setting(ddns.LAST_KEY, {})
    status3 = ddns.status(store)
    assert calls == [] and status3["current"] is None and status3["error"] == ""

    # 显式 probe=True 才现取
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A", source_arg="": {
            "ip": "198.51.100.1",
            "source": source,
            "detail": "command" if source == "command" else "custom-api",
            "type": record_type,
        },
    )
    status4 = ddns.status(store, probe=True)
    assert status4["current"]["ip"] == "198.51.100.1"


# ---------- review4 G3_monitor：stop 复查与并发互斥 ----------


def test_update_stop_during_last_domain_skips_last_events_and_notify(
    store: Store, monkeypatch
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-3：默认单域名更新途中 stop 置位后不再写库/事件/通知。"""
    _configure(store)
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "x",
            "type": record_type,
        },
    )
    stop = threading.Event()
    notified: list[tuple] = []
    monkeypatch.setattr(ddns, "_notify_ddns", lambda *a, **k: notified.append(a))

    def fake_update(config, ip, timeout=10.0):  # noqa: ANN001
        stop.set()
        return {
            "provider": "cloudflare",
            "action": "created",
            "domain": config["domain"],
            "ip": ip,
        }

    monkeypatch.setattr(ddns, "cloudflare_update", fake_update)
    result = ddns.update(store, stop=stop)

    assert result.get("stopped") is True and result.get("ok") is False
    assert [item["domain"] for item in result["results"]] == ["home.example.com"]
    assert store.get_setting(ddns.LAST_KEY) is None
    assert store.list_events(limit=10) == []
    assert notified == []


def test_update_is_serialized_under_concurrency(store: Store, monkeypatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-7：并发 update 不重叠调用服务商。"""
    _configure(store)
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "x",
            "type": record_type,
        },
    )
    active = {"n": 0, "max": 0}
    done = {"n": 0}
    guard = threading.Lock()

    def fake_update(config, ip, timeout=10.0):  # noqa: ANN001
        with guard:
            active["n"] += 1
            active["max"] = max(active["max"], active["n"])
        time.sleep(0.15)
        with guard:
            active["n"] -= 1
            done["n"] += 1
        return {
            "provider": "cloudflare",
            "action": "updated",
            "domain": config["domain"],
            "ip": ip,
        }

    monkeypatch.setattr(ddns, "cloudflare_update", fake_update)
    results: list[dict] = []
    threads = [
        threading.Thread(target=lambda: results.append(ddns.update(store, force=True)))
        for _ in range(2)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=5)

    assert len(results) == 2 and all(item["ok"] for item in results)
    assert active["max"] == 1 and done["n"] == 2


def test_update_lock_busy_raises_clear_error(store: Store, monkeypatch) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-7：跨进程锁被占用且等待超时时给出明确错误。"""
    from campusnet.lockfile import SingleInstance

    _configure(store)
    path = ddns._process_lock_path(store)  # noqa: SLF001
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        monkeypatch.setattr(ddns, "CROSS_PROCESS_LOCK_TIMEOUT", 0.05)
        with pytest.raises(ddns.DdnsError, match="另一个进程"):
            ddns.update(store)
        result = ddns.maybe_update(store)
        assert result is not None and result["ok"] is False
        assert "另一个进程" in result["error"]
    finally:
        holder.release()


# ---------- review5 G3_monitor：节流键时机、锁顺序/路径与存量脏值 ----------


def _stub_cloudflare_update(store: Store, monkeypatch, on_call=None):  # noqa: ANN001, ANN201
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "x",
            "type": record_type,
        },
    )
    calls: list[str] = []

    def fake_update(config, ip, timeout=10.0):  # noqa: ANN001
        calls.append(config["domain"])
        if on_call is not None:
            on_call()
        return {
            "provider": "cloudflare",
            "action": "updated",
            "domain": config["domain"],
            "ip": ip,
        }

    monkeypatch.setattr(ddns, "cloudflare_update", fake_update)
    return calls


def test_maybe_update_stopped_by_stop_during_update_does_not_write_attempt_key(
    store: Store, monkeypatch
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-1：更新途中 stop 置位不写节流键，重启后立刻能更新。"""
    _configure(store)
    stop = threading.Event()
    calls = _stub_cloudflare_update(store, monkeypatch, on_call=stop.set)

    first = ddns.maybe_update(store, stop=stop)

    assert first is not None and first.get("stopped") is True and first["ok"] is False
    assert store.get_setting(ddns.ATTEMPT_KEY, None) is None
    assert store.get_setting(ddns.LAST_KEY, None) is None

    # 停止→启动后新的一轮不被残留节流键挡住，能立刻再更新一次。
    stop.clear()
    second = ddns.maybe_update(store)
    assert second is not None and second["ok"] is True
    assert len(calls) == 2
    assert isinstance(store.get_setting(ddns.ATTEMPT_KEY), float)


def test_maybe_update_disabled_does_not_touch_cross_process_lock(
    store: Store, monkeypatch
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-5：DDNS 未启用时不再每轮建/删 <db>.ddns.lock。"""
    from campusnet import lockfile

    acquires: list[str] = []
    real_acquire = lockfile.SingleInstance.acquire

    def spy(self):  # noqa: ANN001, ANN202
        acquires.append(self.path.name)
        return real_acquire(self)

    monkeypatch.setattr(lockfile.SingleInstance, "acquire", spy)
    assert ddns.maybe_update(store) is None
    assert acquires == []

    # 有配置但 enabled=False 同样不取锁。
    _configure(store, enabled=False)
    assert ddns.maybe_update(store) is None
    assert acquires == []

    # 启用之后才会真正去拿锁。
    _configure(store, enabled=True)
    _stub_cloudflare_update(store, monkeypatch)
    assert ddns.maybe_update(store)["ok"] is True
    assert acquires == [ddns._process_lock_path(store).name]  # noqa: SLF001


def test_maybe_update_unusable_lock_path_fails_fast_with_real_reason(
    store: Store, monkeypatch, tmp_path
) -> None:  # noqa: ANN001
    """审查 monitor-concurrency-5：锁路径不可创建时快速失败并说清原因，不空等 30 秒。"""
    _configure(store)
    blocker = tmp_path / "blocked"
    blocker.write_text("i am a file", encoding="utf-8")
    monkeypatch.setattr(ddns, "CROSS_PROCESS_LOCK_TIMEOUT", 30.0)
    monkeypatch.setattr(ddns, "_process_lock_path", lambda st: blocker / "t.db.ddns.lock")

    start = time.monotonic()
    result = ddns.maybe_update(store)
    elapsed = time.monotonic() - start

    assert result is not None and result["ok"] is False
    assert "锁路径不可用" in result["error"]
    assert elapsed < 2.0, f"锁路径不可用应快速失败，实际等了 {elapsed:.2f}s"


def test_maybe_update_lock_wait_respects_stop_and_releases_process_lock(
    store: Store, monkeypatch
) -> None:  # noqa: ANN001
    """审查 fix-regressions-2：等跨进程锁的循环感知 stop，且不占着进程内 _DDNS_LOCK。"""
    from campusnet.lockfile import SingleInstance

    _configure(store)
    path = ddns._process_lock_path(store)  # noqa: SLF001
    assert path is not None
    holder = SingleInstance(path)
    assert holder.acquire()
    try:
        monkeypatch.setattr(ddns, "CROSS_PROCESS_LOCK_TIMEOUT", 5.0)
        stop = threading.Event()
        results: list[dict] = []

        def run() -> None:
            results.append(ddns.maybe_update(store, stop=stop))

        thread = threading.Thread(target=run)
        thread.start()
        time.sleep(0.2)
        # 等文件锁期间不能占着进程内 RLock，否则其它线程/新一轮监控会被无超时拖住。
        assert ddns._DDNS_LOCK.acquire(timeout=0.5) is True  # noqa: SLF001
        ddns._DDNS_LOCK.release()  # noqa: SLF001
        started = time.monotonic()
        stop.set()
        thread.join(timeout=2)
        elapsed = time.monotonic() - started
        assert not thread.is_alive()
        assert elapsed < 1.0
        assert results and results[0].get("stopped") is True
        assert store.get_setting(ddns.ATTEMPT_KEY, None) is None
    finally:
        holder.release()


def test_maybe_update_ignores_overflow_attempt_key_from_old_db(
    store: Store, monkeypatch
) -> None:  # noqa: ANN001
    """审查 storage-config-7：存量超大整数节流键不能抛 OverflowError、不能挡住更新。"""
    _configure(store)
    store.set_setting(ddns.ATTEMPT_KEY, 10**400)
    calls = _stub_cloudflare_update(store, monkeypatch)

    result = ddns.maybe_update(store)

    assert result is not None and result["ok"] is True
    assert calls == ["home.example.com"]
    assert isinstance(store.get_setting(ddns.ATTEMPT_KEY), float)


def test_update_with_preset_stop_returns_structured_stopped(store: Store) -> None:
    """审查 fix-regressions-2：stop 已置位时 update 仍返回结构化 stopped，不抛异常。"""
    _configure(store)
    stop = threading.Event()
    stop.set()

    result = ddns.update(store, stop=stop)

    assert result["ok"] is False and result.get("stopped") is True
    assert result["results"] == []
    assert store.get_setting(ddns.LAST_KEY, None) is None
