"""DDNS 传输层与边界分支（审查 P2-46）：真发 HTTP（本地回环）、错误映射、记账/通知吞异常。"""

from __future__ import annotations

import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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


@pytest.fixture()
def http_server():  # noqa: ANN201
    """脚本化回环 HTTP 服务：记录请求并返回各路径约定的状态码/响应体。"""
    requests: list[dict] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def _record(self) -> str:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length > 0 else b""
            path = urllib.parse.urlsplit(self.path).path
            requests.append(
                {
                    "method": self.command,
                    "path": path,
                    "headers": {key.lower(): value for key, value in self.headers.items()},
                    "raw": raw,
                }
            )
            return path

        def _reply(self, status: int, body: str | bytes, content_type: str = "text/plain; charset=utf-8") -> None:
            data = body.encode("utf-8") if isinstance(body, str) else body
            try:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except OSError:
                # 超时用例里客户端先断开，写入失败属预期
                pass

        def do_GET(self) -> None:  # noqa: N802
            path = self._record()
            if path == "/text":
                self._reply(200, "203.0.113.7\n")
            elif path == "/text-missing":
                self._reply(404, "nope")
            elif path == "/text-slow":
                time.sleep(1.5)
                self._reply(200, "203.0.113.7\n")
            elif path == "/json":
                self._reply(200, '{"ip": "198.51.100.7"}', "application/json")
            elif path == "/json-bad":
                self._reply(200, "not json at all")
            elif path == "/json-empty":
                self._reply(200, "")
            elif path == "/json-slow":
                time.sleep(1.0)
                self._reply(200, "{}", "application/json")
            else:
                self._reply(404, "not found")

        def do_POST(self) -> None:  # noqa: N802
            path = self._record()
            if path == "/echo":
                self._reply(200, '{"ok": true}', "application/json")
            elif path == "/json-404":
                self._reply(404, '{"error": "missing zone"}', "application/json")
            elif path == "/json-404-long":
                self._reply(404, "x" * 300)
            elif path == "/json-bad":
                self._reply(200, "<html>oops</html>")
            elif path == "/json-empty":
                self._reply(200, "")
            elif path == "/json-slow":
                time.sleep(1.0)
                self._reply(200, "{}", "application/json")
            else:
                self._reply(404, "not found")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}", requests
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


class _RefusedOpener:
    """立即抛连接被拒的 opener：Windows 连 127.0.0.1 死端口要 ~1s，单测不等。"""

    def open(self, request, timeout=None):  # noqa: ANN001, ANN201
        raise ConnectionRefusedError(111, "Connection refused")


def _patch_refused_opener(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(
        ddns.urllib.request, "build_opener", lambda *a, **k: _RefusedOpener()
    )


# ---------------------------------------------------------------- _http_text


def test_http_text_success_and_headers(http_server) -> None:  # noqa: ANN001
    url, requests = http_server
    assert ddns._http_text(url + "/text", 2.0) == "203.0.113.7\n"
    req = requests[-1]
    assert req["method"] == "GET" and req["path"] == "/text"
    assert req["headers"]["user-agent"] == "campusnet-ddns/1.0"
    assert "text/plain" in req["headers"]["accept"]


def test_http_text_rejects_bad_scheme_and_http_error(http_server) -> None:  # noqa: ANN001
    url, _ = http_server
    with pytest.raises(ddns.DdnsError, match="source=api"):
        ddns._http_text("ftp://ip.example.com/ip", 2.0)
    with pytest.raises(ddns.DdnsError, match="自定义 IP 接口请求失败"):
        ddns._http_text(url + "/text-missing", 2.0)


def test_http_text_timeout(http_server) -> None:  # noqa: ANN001
    url, _ = http_server
    # _http_text 内部把超时下限钉在 1.0s
    with pytest.raises(ddns.DdnsError, match="自定义 IP 接口请求失败"):
        ddns._http_text(url + "/text-slow", 0.2)


def test_http_text_connection_failure(monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    _patch_refused_opener(monkeypatch)
    with pytest.raises(ddns.DdnsError, match="自定义 IP 接口请求失败"):
        ddns._http_text("http://127.0.0.1:1/ip", 1.0)


# ---------------------------------------------------------------- _http_json


def test_http_json_success_compact_body_and_headers(http_server) -> None:  # noqa: ANN001
    url, requests = http_server
    result = ddns._http_json(
        "POST",
        url + "/echo",
        {"Content-Type": "application/json", "X-Test": "1"},
        {"a": 1, "b": "中文"},
        timeout=2.0,
    )
    assert result == {"ok": True}
    req = requests[-1]
    assert req["method"] == "POST" and req["path"] == "/echo"
    assert req["headers"]["content-type"] == "application/json"
    assert req["headers"]["x-test"] == "1"
    # 紧凑序列化（无空格）：DNSPod TC3 签名按原样对 body 做 SHA256
    assert req["raw"] == '{"a":1,"b":"中文"}'.encode("utf-8")

    # GET 不带 payload 时不发请求体
    result = ddns._http_json("GET", url + "/json", {"Accept": "application/json"}, timeout=2.0)
    assert result == {"ip": "198.51.100.7"}
    assert requests[-1]["method"] == "GET" and requests[-1]["raw"] == b""


def test_http_json_http_error_includes_body_and_truncates(http_server) -> None:  # noqa: ANN001
    url, _ = http_server
    with pytest.raises(ddns.DdnsError) as exc:
        ddns._http_json("POST", url + "/json-404", {"Accept": "application/json"}, {"x": 1}, timeout=2.0)
    assert str(exc.value).startswith("HTTP 404: ")
    assert "missing zone" in str(exc.value)

    with pytest.raises(ddns.DdnsError) as exc:
        ddns._http_json("POST", url + "/json-404-long", {}, {"x": 1}, timeout=2.0)
    assert str(exc.value) == "HTTP 404: " + "x" * 200


def test_http_json_rejects_non_json_and_empty(http_server) -> None:  # noqa: ANN001
    url, _ = http_server
    with pytest.raises(ddns.DdnsError, match="不是 JSON"):
        ddns._http_json("POST", url + "/json-bad", {}, {"x": 1}, timeout=2.0)
    with pytest.raises(ddns.DdnsError, match="不是 JSON"):
        ddns._http_json("POST", url + "/json-empty", {}, {"x": 1}, timeout=2.0)
    with pytest.raises(ddns.DdnsError, match="不是 JSON"):
        ddns._http_json("GET", url + "/json-bad", {}, timeout=2.0)


def test_http_json_timeout_and_connection_failure(
    http_server, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    url, _ = http_server
    with pytest.raises(ddns.DdnsError) as exc:
        ddns._http_json("POST", url + "/json-slow", {}, {"x": 1}, timeout=0.2)
    low = str(exc.value).lower()
    assert "timed out" in low or "timeout" in low

    # 连接被拒：消息必须是底层异常的 Type: msg，而不是 HTTP/JSON 错误
    _patch_refused_opener(monkeypatch)
    with pytest.raises(ddns.DdnsError) as exc:
        ddns._http_json("POST", "http://127.0.0.1:1/", {}, {"x": 1}, timeout=0.5)
    msg = str(exc.value)
    assert re.match(
        r"^(URLError|ConnectionRefusedError|ConnectionResetError|TimeoutError|OSError): ",
        msg,
    ), msg
    assert "不是 JSON" not in msg

    # 确定性映射：urlopen 抛 OSError 时错误文本必须带异常类型与原消息
    class _BoomOpener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN202
            raise OSError("boom")

    monkeypatch.setattr(
        ddns.urllib.request, "build_opener", lambda *a, **k: _BoomOpener()
    )
    with pytest.raises(ddns.DdnsError) as exc:
        ddns._http_json("POST", "http://127.0.0.1:1/", {}, {"x": 1}, timeout=0.5)
    assert str(exc.value) == "OSError: boom"


# ---------------------------------------------------------------- 域名拆分 / 服务商错误


def test_split_domain_guesses_cleans_and_rejects() -> None:
    assert ddns._split_domain("home.example.com") == ("example.com", "home")
    assert ddns._split_domain("a.b.example.com") == ("example.com", "a.b")
    assert ddns._split_domain("example.com") == ("example.com", "@")
    assert ddns._split_domain("localhost") == ("localhost", "@")
    assert ddns._split_domain(" Home.Example.COM. ", "example.com") == ("example.com", "home")
    assert ddns._split_domain("home.example.com", " example.COM. ") == ("example.com", "home")
    with pytest.raises(ddns.DdnsError, match="不在主域名"):
        ddns._split_domain("home.example.com", "other.com")
    with pytest.raises(ddns.DdnsError, match="不在主域名"):
        ddns._split_domain("home.evil-example.com", "example.com")


def test_cloudflare_error_fallbacks(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = {"zone": "z", "domain": "a.example.com", "token_obf": "obf:t", "ttl": 600}

    monkeypatch.setattr(ddns, "_http_json", lambda *a, **k: {"success": False})
    with pytest.raises(ddns.DdnsError, match="success=false"):
        ddns.cloudflare_update(cfg, "10.0.0.1")

    monkeypatch.setattr(ddns, "_http_json", lambda *a, **k: {"success": False, "errors": [{"code": 1000}]})
    with pytest.raises(ddns.DdnsError, match="success=false"):
        ddns.cloudflare_update(cfg, "10.0.0.1")

    # listing 成功但写入（POST/PUT）返回 success=false 时也要抛 DdnsError
    replies = iter(
        [
            {"success": True, "result": [{"id": "rec9"}]},
            {"success": False, "errors": [{"message": "record locked"}]},
        ]
    )
    monkeypatch.setattr(ddns, "_http_json", lambda *a, **k: next(replies))
    with pytest.raises(ddns.DdnsError, match="record locked"):
        ddns.cloudflare_update(cfg, "10.0.0.1")

    replies = iter([{"success": True, "result": []}, {"success": False}])
    monkeypatch.setattr(ddns, "_http_json", lambda *a, **k: next(replies))
    with pytest.raises(ddns.DdnsError, match="success=false"):
        ddns.cloudflare_update(cfg, "10.0.0.1")


def test_aliyun_requires_complete_credentials_and_accepts_single_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = {
        "provider": "aliyun",
        "domain": "home.example.com",
        "zone": "example.com",
        "key_id": "ak",
        "token_obf": "obf:sk",
        "ttl": 600,
    }

    def should_not_call(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("凭据不全不应发请求")

    monkeypatch.setattr(ddns, "_http_json", should_not_call)
    with pytest.raises(ddns.DdnsError, match="AccessKey"):
        ddns.aliyun_update({**cfg, "key_id": ""}, "10.0.0.1")
    with pytest.raises(ddns.DdnsError, match="AccessKey"):
        ddns.aliyun_update({**cfg, "token_obf": "bad"}, "10.0.0.1")

    urls: list[str] = []

    def single_record(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001, ANN202
        urls.append(url)
        if "DescribeDomainRecords" in url:
            # 阿里云只返回一条记录时 Record 可能是对象而不是数组
            return {"DomainRecords": {"Record": {"RecordId": "ali-7", "RR": "home", "Type": "A"}}}
        return {"RecordId": "ali-7"}

    monkeypatch.setattr(ddns, "_http_json", single_record)
    out = ddns.aliyun_update(cfg, "10.0.0.9")
    assert out["action"] == "updated" and out["record_id"] == "ali-7"
    assert any("Action=UpdateDomainRecord" in url for url in urls)

    urls.clear()

    def missing_container(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001, ANN202
        urls.append(url)
        if "DescribeDomainRecords" in url:
            return {}
        return {"RecordId": "ali-8"}

    monkeypatch.setattr(ddns, "_http_json", missing_container)
    out = ddns.aliyun_update(cfg, "10.0.0.9")
    assert out["action"] == "created" and out["record_id"] == "ali-8"


def test_dnspod_requires_credentials_and_filters_unmatched_records(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = {
        "provider": "dnspod",
        "domain": "home.example.com",
        "zone": "example.com",
        "key_id": "sid",
        "token_obf": "obf:sk",
        "ttl": 600,
    }

    def should_not_call(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("凭据不全不应发请求")

    monkeypatch.setattr(ddns, "_http_json", should_not_call)
    with pytest.raises(ddns.DdnsError, match="DNSPod 凭据"):
        ddns.dnspod_update({**cfg, "key_id": ""}, "10.0.0.1")
    with pytest.raises(ddns.DdnsError, match="DNSPod 凭据"):
        ddns.dnspod_update({**cfg, "token_obf": "bad"}, "10.0.0.1")

    actions: list[str] = []

    def fake(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001, ANN202
        action = headers["X-TC-Action"]
        actions.append(action)
        if action == "DescribeRecordList":
            return {
                "Response": {
                    "RecordList": [
                        {"RecordId": "dp-1", "Name": "home", "Type": "AAAA"},
                        {"RecordId": "dp-2", "Name": "other", "Type": "A"},
                    ]
                }
            }
        return {"Response": {"RecordId": "dp-new"}}

    monkeypatch.setattr(ddns, "_http_json", fake)
    out = ddns.dnspod_update(cfg, "10.0.0.1")
    assert out["action"] == "created" and out["record_id"] == "dp-new"
    assert actions == ["DescribeRecordList", "CreateRecord"]

    actions.clear()

    def fake_missing_list(method, url, headers, payload=None, timeout=10.0):  # noqa: ANN001, ANN202
        action = headers["X-TC-Action"]
        actions.append(action)
        if action == "DescribeRecordList":
            return {"Response": {}}
        return {"Response": {"RecordId": "dp-new2"}}

    monkeypatch.setattr(ddns, "_http_json", fake_missing_list)
    out = ddns.dnspod_update(cfg, "10.0.0.1")
    assert out["action"] == "created" and out["record_id"] == "dp-new2"
    assert actions == ["DescribeRecordList", "CreateRecord"]


# ---------------------------------------------------------------- 记账 / 通知 / 监控边界


def test_notify_ddns_swallows_refresh_and_send_failures(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import notify

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("notify broken")

    monkeypatch.setattr(notify, "refresh", boom)
    ddns._notify_ddns(store, "a.example.com", "10.0.0.1", "updated", "A")  # 不抛

    class BadNotifier:
        def send_event(self, *args, **kwargs):  # noqa: ANN002, ANN003, ANN202
            raise RuntimeError("send broken")

    monkeypatch.setattr(notify, "refresh", lambda *args, **kwargs: BadNotifier())
    ddns._notify_ddns(store, "a.example.com", "10.0.0.1", "updated", "A")  # 不抛


def test_save_last_skips_blank_domain_and_swallows_store_errors() -> None:
    seen: dict = {}

    class FakeStore:
        def get_setting(self, key, default=None):  # noqa: ANN001, ANN202
            return {}

        def set_setting(self, key, value):  # noqa: ANN001
            seen[key] = value

    ddns._save_last(
        FakeStore(),
        ["a.example.com"],
        [{"action": "created"}, {"domain": "a.example.com", "action": "created"}],
        "10.0.0.1",
        "cloudflare",
        "A",
        "2026-01-01T00:00:00+00:00",
    )
    saved = seen[ddns.LAST_KEY]
    assert saved["ip"] == "10.0.0.1" and saved["domain"] == "a.example.com"
    assert set(saved["records"]) == {"a.example.com"}

    class BoomStore:
        def get_setting(self, key, default=None):  # noqa: ANN001, ANN202
            return {}

        def set_setting(self, key, value):  # noqa: ANN001
            raise RuntimeError("disk full")

    # 记账失败不能影响 DNS 已更新的事实
    ddns._save_last(
        BoomStore(),
        ["a.example.com"],
        [{"domain": "a.example.com", "action": "updated"}],
        "10.0.0.1",
        "cloudflare",
        "A",
        "now",
    )


def test_update_swallows_event_and_notify_errors(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    from campusnet import notify

    ddns.save_config(store, provider="cloudflare", domain="a.example.com", zone="z1", token="t")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A", source_arg="": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "",
            "type": record_type,
        },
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

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("bookkeeping broken")

    monkeypatch.setattr(store, "add_event", boom)
    monkeypatch.setattr(notify, "refresh", boom)
    result = ddns.update(store)
    assert result["ok"] is True and result["action"] == "updated"
    assert store.get_setting(ddns.LAST_KEY)["ip"] == "10.1.2.3"


def test_update_partial_failure_swallows_event_error(
    store: Store, monkeypatch: pytest.MonkeyPatch
) -> None:
    ddns.save_config(store, provider="cloudflare", domain="a.example.com,b.example.com", zone="z1", token="t")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A", source_arg="": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "",
            "type": record_type,
        },
    )

    def fake(config, ip, timeout=10.0):  # noqa: ANN001, ANN202
        if config["domain"] == "b.example.com":
            raise ddns.DdnsError("bad zone")
        return {"provider": "cloudflare", "action": "updated", "domain": config["domain"], "ip": ip}

    monkeypatch.setattr(ddns, "cloudflare_update", fake)

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise RuntimeError("bookkeeping broken")

    monkeypatch.setattr(store, "add_event", boom)
    result = ddns.update(store)
    assert result["ok"] is False
    assert result["errors"] == [{"domain": "b.example.com", "error": "bad zone"}]


def test_dry_run_skips_unchanged_record(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    ddns.save_config(store, provider="cloudflare", domain="a.example.com", zone="z1", token="t")
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda source="local", timeout=3.0, record_type="A", source_arg="": {
            "ip": "10.1.2.3",
            "source": source,
            "detail": "",
            "type": record_type,
        },
    )
    store.set_setting(
        ddns.LAST_KEY,
        {"ip": "10.1.2.3", "domain": "a.example.com", "provider": "cloudflare", "type": "A"},
    )
    preview = ddns.update(store, dry_run=True)
    assert preview["dry_run"] is True
    assert preview["results"][0]["skipped"] is True


def test_update_rejects_unsupported_provider(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    # configured() 会先挡掉未知服务商；这里直接绕过，测 update 里的兜底分支
    monkeypatch.setattr(ddns, "configured", lambda config: True)
    monkeypatch.setattr(
        ddns,
        "load_config",
        lambda store: {
            "provider": "route53",
            "domain": "a.example.com",
            "domains": ["a.example.com"],
            "record_type": "A",
            "ttl": 600,
            "source": "local",
            "source_arg": "",
        },
    )
    monkeypatch.setattr(
        ddns,
        "current_ip",
        lambda *args, **kwargs: {"ip": "10.0.0.1", "source": "local", "detail": "", "type": "A"},
    )
    with pytest.raises(ddns.DdnsError, match="不支持的 DDNS 服务商"):
        ddns.update(store)


def test_maybe_update_dirty_attempt_and_swallows_bookkeeping_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = {
        "provider": "cloudflare",
        "domain": "a.example.com",
        "domains": ["a.example.com"],
        "zone": "z1",
        "token_obf": "obf:t",
        "source": "local",
        "source_arg": "",
        "record_type": "A",
        "ttl": 600,
        "interval": 300,
        "enabled": True,
    }

    class FakeStore:
        def __init__(self) -> None:
            self.values: dict = {ddns.ATTEMPT_KEY: "not-a-number"}
            self.fail_event = False
            self.fail_attempt_set = False

        def get_setting(self, key, default=None):  # noqa: ANN001, ANN202
            if key == ddns.CONFIG_KEY:
                return dict(cfg)
            return self.values.get(key, default)

        def set_setting(self, key, value):  # noqa: ANN001
            if key == ddns.ATTEMPT_KEY and self.fail_attempt_set:
                raise RuntimeError("db locked")
            self.values[key] = value

        def add_event(self, message, **kwargs):  # noqa: ANN001
            if self.fail_event:
                raise RuntimeError("event fail")

    fake_store = FakeStore()
    updates: list[dict] = []

    def fake_update(store, **kwargs):  # noqa: ANN001, ANN202
        updates.append(kwargs)
        return {"ok": True}

    monkeypatch.setattr(ddns, "update", fake_update)
    # 脏值（非数字）按 0 处理：不会被误当作刚更新过
    assert ddns.maybe_update(fake_store) == {"ok": True}
    assert len(updates) == 1
    assert isinstance(fake_store.values[ddns.ATTEMPT_KEY], float)
    assert ddns.maybe_update(fake_store) is None  # 第二次进入节流窗口

    # set_setting(ATTEMPT_KEY) 失败也吞掉，继续更新
    store2 = FakeStore()
    store2.values[ddns.ATTEMPT_KEY] = 0
    store2.fail_attempt_set = True
    updates.clear()
    assert ddns.maybe_update(store2) == {"ok": True}
    assert len(updates) == 1

    # update 抛 DdnsError 且 add_event 也抛：仍返回 ok=False
    store2.values[ddns.ATTEMPT_KEY] = 0
    store2.fail_event = True

    def boom(store, **kwargs):  # noqa: ANN001, ANN202
        raise ddns.DdnsError("token 过期")

    monkeypatch.setattr(ddns, "update", boom)
    assert ddns.maybe_update(store2) == {"ok": False, "error": "token 过期"}


def test_status_reports_current_ip_error(store: Store, monkeypatch: pytest.MonkeyPatch) -> None:
    ddns.save_config(store, provider="cloudflare", domain="a.example.com", zone="z1", token="t")

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise ddns.DdnsError("取不到 IP")

    monkeypatch.setattr(ddns, "current_ip", boom)
    status = ddns.status(store)
    assert status["current"] is None
    assert "取不到 IP" in status["error"]
    assert status["configured"] is True
