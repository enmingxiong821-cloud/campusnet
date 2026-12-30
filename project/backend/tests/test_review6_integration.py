"""review6 整合阶段补完的跨组遗留回归测试。

覆盖主代理亲自补的跨组项：security-core-1 的 portal/monitor/credentials/browser
落点校验与 userinfo 模板兼容、security-core-2 的 SECURITY.md 说明（静态）、
security-surface-2 的 capture_login 回显去 userinfo、monitor-concurrency-11 的
failover 跨进程锁 stop/快速失败、cli-api-3 的 serve ApiAuth RuntimeError、
cli-api-5 的 /api/failover 400、docs-consistency-3 的抖动输入范围标签、
extension-mobile-10 的 Android 备份排除规则。
"""

from __future__ import annotations

import json
import sys
import threading
import types
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from campusnet import capture as capture_mod
from campusnet import credentials, failover, lockfile
from campusnet import monitor as monitor_mod
from campusnet import portal as portal_mod
from campusnet import server as server_mod
from campusnet.monitor import MonitorManager
from campusnet.storage import Account, Store
from campusnet.urlsafe import safe_urlsplit, strip_url_userinfo

ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------- helpers


class _Api(str):
    pass


def _start_api(store: Store) -> tuple[ThreadingHTTPServer, threading.Thread, _Api]:
    handler = server_mod.build_handler(store, MonitorManager())
    server_mod._install_dispatch(handler)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    httpd.daemon_threads = True
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, _Api(f"http://127.0.0.1:{httpd.server_address[1]}")


@pytest.fixture()
def api(store: Store):  # noqa: ANN201
    httpd, thread, base = _start_api(store)
    try:
        yield base
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _call(url: str, method: str = "GET", body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw": raw}


# ---------------------------------------------------------------- security-core-1


def test_strip_url_userinfo_handles_placeholders_and_plain_urls() -> None:
    assert strip_url_userinfo("http://alice:pw@10.0.0.5:8080/login?x=1") == "http://10.0.0.5:8080/login?x=1"
    # [[USER]]:[[PW]]@ 是抓包模板的受支持占位符形态
    assert strip_url_userinfo("http://[[USER]]:[[PW]]@portal.school/login") == "http://portal.school/login"
    assert strip_url_userinfo("http://10.0.0.5/login") == "http://10.0.0.5/login"
    # 占位符 userinfo 无法被 3.11+ urlsplit 直接解析，摘掉后即可解析出 host
    assert safe_urlsplit(strip_url_userinfo("http://[[USER]]:[[PW]]@portal.school/login")).hostname == "portal.school"


def test_endpoint_helpers_accept_userinfo_and_reject_backslash() -> None:
    good_userinfo = "http://alice:pw@10.20.30.40:8080/eportal/index.jsp"
    template = "http://[[USER]]:[[PW]]@10.20.30.40:8080/eportal/index.jsp"
    bad = "http://evil.example\\@10.20.30.40:8080/eportal/index.jsp"
    for fn in (server_mod._endpoint_of, portal_mod._endpoint_of, monitor_mod._endpoint_key):
        assert fn(good_userinfo) == "10.20.30.40:8080"
        assert fn(template) == "10.20.30.40:8080"
        assert fn(bad) == ""


def test_validate_account_rejects_backslash_and_userinfo_portal_url() -> None:
    bad = Account(name="x", portal_url="http://evil.example\\@10.20.30.40:8080/x", username="u", password="p")
    assert credentials.validate_account(bad) is not None
    userinfo = Account(name="x", portal_url="http://u:p@10.20.30.40:8080/x", username="u", password="p")
    err = credentials.validate_account(userinfo)
    assert err is not None and "userinfo" in err
    ok = Account(name="x", portal_url="http://10.20.30.40:8080/x", username="u", password="p")
    assert credentials.validate_account(ok) is None


def test_browser_login_blocks_cross_host_landing(monkeypatch) -> None:  # noqa: ANN001
    """security-core-1：goto 之后落地 host 与门户不同 → 不填表、返回 error。"""
    state = {"filled": 0, "closed": False}

    class _Loc:
        def count(self) -> int:
            return 0

        def nth(self, index: int):  # noqa: ANN001
            return self

        def is_visible(self) -> bool:
            return False

        def is_editable(self) -> bool:
            return False

    class _Page:
        url = "http://evil.example/login"

        def goto(self, url, wait_until=None, timeout=None):  # noqa: ANN001
            pass

        def locator(self, selector):  # noqa: ANN001
            return _Loc()

        def fill(self, *a, **k):  # noqa: ANN002, ANN003
            state["filled"] += 1

        def click(self, *a, **k):  # noqa: ANN002, ANN003
            state["filled"] += 1

        def wait_for_timeout(self, ms):  # noqa: ANN001
            pass

        def content(self) -> str:
            return ""

        @property
        def keyboard(self):  # noqa: ANN201
            return self

        def type(self, value):  # noqa: ANN001
            pass

    class _Ctx:
        def add_init_script(self, script):  # noqa: ANN001
            pass

        def new_page(self):  # noqa: ANN001
            return _Page()

        def close(self):  # noqa: ANN001
            state["closed"] = True

    class _Browser:
        def new_context(self, **kwargs):  # noqa: ANN003
            return _Ctx()

        def close(self):  # noqa: ANN001
            pass

    class _Chromium:
        def launch(self, headless=True):  # noqa: ANN001
            return _Browser()

    class _PW:
        chromium = _Chromium()

        def __enter__(self):  # noqa: ANN001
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
        name="x",
        portal_url="http://10.0.0.1/login",
        probe_url="http://127.0.0.1:9/probe",
        username="u",
        password="p",
        login_mode="browser",
    )
    result = portal_mod.browser_login(acc, timeout=1.0)
    assert result.state == "error"
    assert "主机" in result.message
    assert state["filled"] == 0 and state["closed"] is True


# ---------------------------------------------------------------- security-surface-2


def _replay_server():
    class _H(BaseHTTPRequestHandler):
        seen: list[str] = []

        def do_GET(self):  # noqa: N802
            body = b"<html>portal</html>"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            body = b'{"result":1}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: ANN002
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    return httpd, thread, f"http://127.0.0.1:{httpd.server_address[1]}"


def test_capture_login_emit_hides_userinfo_and_query(monkeypatch) -> None:  # noqa: ANN001
    """security-surface-2：回放抓包提交时进度回显不带渲染后的明文密码/查询串。"""
    from campusnet import probe as probe_mod

    monkeypatch.setattr(
        probe_mod,
        "probe",
        lambda *a, **k: probe_mod.ProbeResult(True, "online", "ok", ""),
    )
    httpd, thread, base = _replay_server()
    try:
        hostport = base.split("://", 1)[1]
        acc = Account(
            name="cap",
            portal_url=f"{base}/eportal/index.jsp",
            probe_url="http://127.0.0.1:9/probe",
            username="20240001",
            password="s3cret",
        )
        cap = {
            "url": f"{base}/eportal/InterFace.do?method=login&ticket=ST-9",
            "method": "POST",
            "content_type": "application/x-www-form-urlencoded",
            "fields": {"userId": capture_mod.PH_USER, "upass": capture_mod.PH_PW},
        }
        messages: list[tuple[str, str]] = []
        result = portal_mod.capture_login(
            acc, cap, timeout=5, on_progress=lambda s, m: messages.append((s, m))
        )
        assert result.ok, result.message
        joined = " | ".join(m for _s, m in messages)
        assert "s3cret" not in joined, joined
        assert "ticket=ST-9" not in joined, joined
        assert f"http://{hostport}/eportal/InterFace.do" in joined
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


# ---------------------------------------------------------------- monitor-concurrency-11


def test_failover_lock_fast_fails_when_lock_path_is_directory(store: Store) -> None:
    lock_path = failover._process_lock_path(store)
    assert lock_path is not None
    lock_path.mkdir()
    try:
        with pytest.raises(failover.FailoverError) as exc:
            failover.restore(store, dry_run=True)
        assert "锁路径不可用" in str(exc.value)
    finally:
        try:
            lock_path.rmdir()
        except OSError:
            pass


def test_failover_lock_honors_stop(store: Store, monkeypatch) -> None:  # noqa: ANN001
    class _Busy:
        def __init__(self, path):  # noqa: ANN001
            pass

        def acquire(self) -> bool:
            return False

        def release(self) -> None:
            pass

    monkeypatch.setattr(lockfile, "SingleInstance", _Busy)
    ev = threading.Event()
    ev.set()
    with pytest.raises(failover.FailoverError) as exc:
        with failover._failover_process_lock(store, stop=ev):
            pass
    assert "停止" in str(exc.value)


# ---------------------------------------------------------------- cli-api-3 / cli-api-5


def test_serve_turns_auth_runtime_error_into_clean_exit(store: Store, monkeypatch, capsys) -> None:  # noqa: ANN001
    class _BoomAuth:
        def __init__(self) -> None:
            raise RuntimeError("API 令牌文件过短")

    class _Lock:
        def __init__(self, path):  # noqa: ANN001
            pass

        def acquire(self) -> bool:
            return True

        def release(self) -> None:
            pass

    monkeypatch.setattr(server_mod, "stdout_ready", lambda: None)
    monkeypatch.setattr(server_mod, "SingleInstance", _Lock)
    monkeypatch.setattr(server_mod, "ApiAuth", _BoomAuth)
    with pytest.raises(SystemExit) as exc:
        server_mod.serve(
            store=store,
            host="0.0.0.0",
            port=0,
            blocking=False,
            autostart=False,
            auth_required=True,
        )
    assert exc.value.code == 1
    err = capsys.readouterr().err
    assert "API 令牌文件过短" in err
    assert "Traceback" not in err


def test_failover_status_api_invalid_target_returns_400(api: _Api) -> None:
    status, data = _call(f"{api}/api/failover?target=10.0.0.1:70000")
    assert status == 400, data
    assert "error" in data


# ---------------------------------------------------------------- docs / mobile integration


def test_index_jitter_label_matches_accepted_range() -> None:
    index = (ROOT / "project/frontend/index.html").read_text(encoding="utf-8")
    assert "轮询抖动（%，0–100；超过 50 按 50 生效）" in index
    assert 'id="setStealthJitter" min="0" max="100"' in index


def test_android_data_extraction_rules_exclude_shared_prefs() -> None:
    manifest = (ROOT / "project/mobile/android/app/src/main/AndroidManifest.xml").read_text(encoding="utf-8")
    assert 'android:dataExtractionRules="@xml/data_extraction_rules"' in manifest
    rules = ROOT / "project/mobile/android/app/src/main/res/xml/data_extraction_rules.xml"
    text = rules.read_text(encoding="utf-8")
    assert "<device-transfer>" in text and "<cloud-backup>" in text
    assert '<exclude domain="sharedpref" path="."/>' in text
