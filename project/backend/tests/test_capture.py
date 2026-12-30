"""cURL 抓包导入 + 抓包回放登录测试。"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import capture, cli, portal
from campusnet.portal import LoginResult
from campusnet.probe import ProbeResult
from campusnet.storage import Account


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


BASH_CURL = (
    "curl 'http://10.0.0.1/eportal/InterFace.do?method=login' \\\n"
    "  -H 'Accept: */*' \\\n"
    "  -H 'Content-Type: application/x-www-form-urlencoded; charset=UTF-8' \\\n"
    "  -H 'Origin: http://10.0.0.1' \\\n"
    "  -H 'Referer: http://10.0.0.1/eportal/index.jsp?wlanuserip=10.0.0.9' \\\n"
    "  -H 'X-Token: abc123' \\\n"
    "  --data-raw 'userId=20240001&upass=pw-plain&service=&queryString=wlanuserip%3D10.0.0.9' \\\n"
    "  --compressed"
)


# ---------- 解析 cURL ----------


def test_parse_curl_bash_extracts_url_headers_and_fields() -> None:
    parsed = capture.parse_curl(BASH_CURL)
    assert parsed.url == "http://10.0.0.1/eportal/InterFace.do?method=login"
    assert parsed.method == "POST"
    assert parsed.headers["X-Token"] == "abc123"
    assert parsed.content_type.startswith("application/x-www-form-urlencoded")
    assert parsed.fields["userId"] == "20240001"
    assert parsed.fields["upass"] == "pw-plain"
    assert parsed.fields["service"] == ""


def test_parse_curl_multiple_data_and_urlencode() -> None:
    text = (
        "curl 'http://p/login' -d 'a=1' -d 'b=2' --data-urlencode 'c=hello world' "
        "-H 'Content-Type: application/x-www-form-urlencoded'"
    )
    parsed = capture.parse_curl(text)
    assert parsed.method == "POST"
    assert parsed.fields == {"a": "1", "b": "2", "c": "hello world"}


def test_parse_curl_json_body() -> None:
    text = (
        "curl 'http://p/api/login' -H 'Content-Type: application/json' "
        "--data-raw '{\"user\":\"20240001\",\"pwd\":\"pw\",\"remember\":true}'"
    )
    parsed = capture.parse_curl(text)
    assert parsed.json_body == {"user": "20240001", "pwd": "pw", "remember": True}
    assert parsed.fields == {}


def test_parse_curl_cmd_style() -> None:
    text = (
        'curl ^"http://10.0.0.1/login^" ^\n'
        '  -H ^"Accept: */*^" ^\n'
        '  -H ^"Content-Type: application/x-www-form-urlencoded^" ^\n'
        '  --data-raw ^"userId=20240001^&upass=pw^"'
    )
    parsed = capture.parse_curl(text)
    assert parsed.url == "http://10.0.0.1/login"
    assert parsed.fields == {"userId": "20240001", "upass": "pw"}
    assert parsed.headers["Accept"] == "*/*"


def test_parse_curl_get_and_invalid() -> None:
    parsed = capture.parse_curl("curl 'http://p/login?user=a&pass=b' -H 'X-A: 1'")
    assert parsed.method == "GET" and parsed.url.startswith("http://p/login?")
    assert capture.parse_curl("").url == ""
    assert capture.split_curl_args("") == []


def test_parse_curl_plain_cookies_and_user_agent() -> None:
    parsed = capture.parse_curl("curl http://p/ -A 'UA/1.0' -e http://ref/ -b 'a=1'")
    assert parsed.url == "http://p/"
    assert parsed.headers["User-Agent"] == "UA/1.0"
    assert parsed.headers["Referer"] == "http://ref/"
    assert parsed.cookies == "a=1"


# ---------- build_capture：字段识别与占位符 ----------


def test_build_capture_replaces_credentials_with_placeholders() -> None:
    draft = capture.build_capture(BASH_CURL, username="20240001", password="pw-plain")
    assert draft.username_field == "userId"
    assert draft.password_field == "upass"
    # security-surface-4：landing_url 去掉 Referer 的查询串（可能带 user/pass 明文）
    assert draft.landing_url == "http://10.0.0.1/eportal/index.jsp"
    fields = draft.capture["fields"]
    assert fields["userId"] == capture.PH_USER
    assert fields["upass"] == capture.PH_PW
    assert fields["queryString"] == "wlanuserip=10.0.0.9"
    # 模板里绝不该留明文凭据
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "20240001" not in blob and "pw-plain" not in blob
    # content-length / cookie / accept-encoding 这类头被丢掉
    assert "Content-Length" not in draft.capture["headers"]
    assert "Cookie" not in draft.capture["headers"]
    assert draft.method == "POST" and draft.url.startswith("http://10.0.0.1/")


def test_build_capture_detects_base64_and_md5_password() -> None:
    text = (
        "curl 'http://p/login' -H 'Content-Type: application/x-www-form-urlencoded' "
        f"--data-raw 'username=u1&pass={_b64('s3cret')}'"
    )
    draft = capture.build_capture(text, username="u1", password="s3cret")
    assert draft.password_field == "pass"
    assert draft.capture["fields"]["pass"] == capture.PH_PW_B64

    text2 = (
        "curl 'http://p/login' -H 'Content-Type: application/x-www-form-urlencoded' "
        f"--data-raw 'username=u1&pwd={_md5('s3cret')}'"
    )
    draft2 = capture.build_capture(text2, username="u1", password="s3cret")
    assert draft2.capture["fields"]["pwd"] == capture.PH_PW_MD5


def test_build_capture_explicit_fields_and_notes() -> None:
    text = "curl 'http://p/login' -d 'a=1&b=2'"
    draft = capture.build_capture(
        text, username_field="a", password_field="b"
    )
    assert draft.username_field == "a" and draft.password_field == "b"
    assert draft.capture["fields"] == {"a": capture.PH_USER, "b": capture.PH_PW}
    # 密码值对不上明文/base64/md5 → 给出提示
    draft2 = capture.build_capture(
        "curl 'http://p/login' -d 'userId=u&upass=ENCRYPTED'",
        username="u",
        password="different",
    )
    assert any("前端加密" in note for note in draft2.notes)


def test_build_capture_json_template_and_heuristic_name() -> None:
    text = (
        "curl 'http://p/api' -H 'Content-Type: application/json' "
        "--data-raw '{\"username\":\"u1\",\"passwd\":\"p1\",\"keep\":1}'"
    )
    draft = capture.build_capture(text)
    assert draft.username_field == "username" and draft.password_field == "passwd"
    assert draft.capture["json"] == {
        "username": capture.PH_USER,
        "passwd": capture.PH_PW,
        "keep": 1,
    }


def test_build_capture_raw_body_and_landing_fallback() -> None:
    text = (
        "curl 'http://p/sub/login.do' -H 'Content-Type: text/plain' --data-binary 'hello {}'"
    )
    draft = capture.build_capture(text)
    assert draft.capture["body"] == "hello {}"
    assert "fields" not in draft.capture and "json" not in draft.capture
    assert draft.landing_url == "http://p/sub/"
    root = capture.build_capture("curl 'http://p/login'")
    assert root.landing_url == "http://p/"


def test_build_capture_drops_sensitive_headers_and_notes() -> None:
    """审查 P2-8：认证头 / 令牌头（含 Basic 编码凭据）不落模板，并在 notes 点名。"""
    text = (
        "curl 'http://p/login' -H 'Content-Type: application/x-www-form-urlencoded' "
        "-H 'Accept: */*' -H 'X-Token: abc123' "
        "-H 'Authorization: Basic dXNlcjpwYXNz' "
        "-H 'Proxy-Authorization: Bearer tok-xyz' -H 'X-Api-Key: key-1' "
        "--data-raw 'userId=u1&upass=pw-plain'"
    )
    draft = capture.build_capture(text, username="u1", password="pw-plain")
    headers = draft.capture["headers"]
    assert headers.get("Accept") == "*/*"
    assert headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded")
    for name in ("X-Token", "Authorization", "Proxy-Authorization", "X-Api-Key"):
        assert name not in headers
    blob = json.dumps(draft.capture, ensure_ascii=False)
    for secret in ("abc123", "dXNlcjpwYXNz", "tok-xyz", "key-1"):
        assert secret not in blob
    assert any("敏感请求头" in note and "X-Token" in note for note in draft.notes)


def test_build_capture_scrubs_encoded_credentials_outside_auth_headers() -> None:
    """复核员补充第 2 条：非认证头里夹带的 base64(user:pw) / base64(pw) 也不能原样落盘。"""
    basic = _b64("u1:pw-plain")
    pw_b64 = _b64("pw-plain")
    text = (
        "curl 'http://p/login' --data-raw 'userId=u1&upass=pw-plain' "
        f"-H 'X-Custom: Basic {basic}' -H 'X-Note: {pw_b64}'"
    )
    draft = capture.build_capture(text, username="u1", password="pw-plain")
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert basic not in blob and pw_b64 not in blob
    assert draft.capture["headers"]["X-Custom"] == "Basic ***"
    assert draft.capture["headers"]["X-Note"] == capture.PH_PW_B64


def test_build_capture_nested_json_recursively_templated_and_masked() -> None:
    """审查 P2-8：嵌套 JSON 递归替换占位符，疑似令牌字段打码。"""
    body = json.dumps(
        {
            "auth": {
                "username": "u1",
                "password": "pw-plain",
                "nested": {"pwd_b64": _b64("pw-plain")},
            },
            "meta": {"token": "session-abc", "note": "ok"},
        },
        ensure_ascii=False,
    )
    text = f"curl 'http://p/api/login' -H 'Content-Type: application/json' --data-raw '{body}'"
    draft = capture.build_capture(text, username="u1", password="pw-plain")
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "u1" not in blob and "pw-plain" not in blob
    assert _b64("pw-plain") not in blob and "session-abc" not in blob
    assert "[[USER]]" in blob and capture.PH_PW in blob and capture.PH_PW_B64 in blob
    assert "json" not in draft.capture and "body" in draft.capture
    assert any("打码" in note and "token" in note for note in draft.notes)


def test_build_capture_scrubs_sensitive_query_and_fields() -> None:
    """审查 P2-8：URL 查询串与表单里的 token/pwd 类参数值不落明文。"""
    draft = capture.build_capture(
        "curl 'http://p/login?user=u1&token=tok-abc' -H 'Content-Type: application/x-www-form-urlencoded' "
        "-d 'userId=u1&upass=pw-plain&csrf_token=csrf-1'",
        username="u1",
        password="pw-plain",
    )
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "tok-abc" not in blob and "csrf-1" not in blob
    assert "***" in draft.capture["url"]
    assert draft.capture["fields"]["csrf_token"] == "***"
    assert draft.capture["fields"]["upass"] == capture.PH_PW
    assert any("打码" in note for note in draft.notes)


def test_build_capture_rejects_bad_input() -> None:
    with pytest.raises(ValueError):
        capture.build_capture("curl -H 'X: 1'")
    with pytest.raises(ValueError):
        capture.build_capture("curl 'ftp://p/x'")


def test_build_capture_url_query_placeholder() -> None:
    text = "curl 'http://p/login?user=u1&x=1'"
    draft = capture.build_capture(text, username="u1")
    assert capture.PH_USER in draft.capture["url"]
    assert "u1" not in draft.capture["url"]


def test_build_capture_url_query_encoded_credentials_get_placeholders() -> None:
    """GET 登录的查询串密码是百分号编码/编码形态时也不能留在模板里（P1-4）。"""
    draft = capture.build_capture(
        "curl 'http://p/login?user=u1&upass=p%40ss%2B1'", username="u1", password="p@ss+1"
    )
    url = draft.capture["url"]
    assert "p%40ss" not in url and "p@ss" not in url
    assert capture.PH_PW in url and capture.PH_USER in url
    assert draft.password_field == "upass"
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "p%40ss" not in blob and "p@ss" not in blob
    # base64 形式的编码密码 → PH_PW_B64（回放时重新按 raw 现算）
    b64 = _b64("s3cret")
    text2 = f"curl 'http://p/login?user=u1&upass={urllib.parse.quote(b64, safe='')}'"
    draft2 = capture.build_capture(text2, username="u1", password="s3cret")
    assert capture.PH_PW_B64 in draft2.capture["url"]
    assert b64 not in draft2.capture["url"]
    assert draft2.password_field == "upass"


# ---------- load / render ----------


def test_load_accepts_dict_and_json_string() -> None:
    template = {"url": "http://p/login", "fields": {"u": capture.PH_USER}}
    assert capture.load({"capture": template}) == template
    assert capture.load({"capture": json.dumps(template)}) == template
    assert capture.load({}) is None
    assert capture.load({"capture": "not json"}) is None
    assert capture.load({"capture": json.dumps({"url": "ftp://x"})}) is None
    assert capture.load({"capture": json.dumps({"url": "http://p", "fields": []})}) is None
    assert capture.load({"capture": json.dumps({"url": "http://p", "json": []})}) is None


def test_render_value_placeholders() -> None:
    account = Account(
        name="x",
        portal_url="http://p/",
        username="u1",
        password="p@ss",
        password_mode="plain",
    )
    rendered = capture.render_value(
        "[[USER]]|[[PW]]|[[PW_B64]]|[[PW_MD5]]|[[PW_MD5_B64]]",
        username=account.username,
        password_encoded=account.password_encoded,
        password_raw=account.password,
    )
    assert rendered.split("|") == [
        "u1",
        "p@ss",
        _b64("p@ss"),
        _md5("p@ss"),
        _b64(_md5("p@ss")),
    ]


# ---------- capture_login（本地假门户） ----------


class _ReplayHandler(BaseHTTPRequestHandler):
    landing_status = 200
    landing_body = "<html>portal</html>"
    login_body = '{"result":1}'
    login_status = 200
    seen: list[dict] = []

    def do_GET(self):  # noqa: N802
        cls = type(self)
        cls.seen.append({"method": "GET", "path": self.path, "headers": dict(self.headers)})
        # /login 开头是 GET 登录提交（返回 JSON），其余是门户落地页
        is_login = self.path.startswith("/login")
        body = (cls.login_body if is_login else cls.landing_body).encode("utf-8")
        self.send_response(cls.login_status if is_login else cls.landing_status)
        self.send_header("Set-Cookie", "sid=abc; Path=/")
        self.send_header(
            "Content-Type", "application/json" if is_login else "text/html; charset=utf-8"
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        cls = type(self)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        cls.seen.append(
            {
                "method": "POST",
                "path": self.path,
                "headers": dict(self.headers),
                "body": body.decode("utf-8"),
            }
        )
        out = cls.login_body.encode("utf-8")
        self.send_response(cls.login_status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):  # noqa: ANN002
        return


@pytest.fixture()
def replay_server():
    handler = type(
        "H",
        (_ReplayHandler,),
        {
            "landing_status": 200,
            "landing_body": "<html>portal</html>",
            "login_body": '{"result":1}',
            "login_status": 200,
            "seen": [],
        },
    )
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", handler
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)


def _online_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        portal.probe_mod, "probe", lambda *a, **k: ProbeResult(True, "online", "ok", "")
    )


def test_capture_login_posts_fields_with_headers_and_cookies(
    replay_server, store, monkeypatch
) -> None:  # noqa: ANN001
    base, handler = replay_server
    _online_probe(monkeypatch)
    account = Account(
        name="cap",
        portal_url=f"{base}/eportal/index.jsp",
        probe_url="http://probe.invalid/x",
        username="20240001",
        password="pw-plain",
    )
    capture_def = {
        "url": f"{base}/eportal/InterFace.do?method=login",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded; charset=UTF-8",
        "headers": {
            "Referer": f"{base}/eportal/index.jsp?wlanuserip=10.0.0.9",
            "X-Token": "abc",
            "Accept-Encoding": "br, zstd",
        },
        "fields": {
            "userId": capture.PH_USER,
            "upass": capture.PH_PW,
            "queryString": "wlanuserip=10.0.0.9",
        },
    }
    result = portal.capture_login(account, capture_def, timeout=5, store=store)
    assert result.ok, result.message
    assert [item["method"] for item in handler.seen] == ["GET", "POST"]
    post = handler.seen[1]
    posted = dict(urllib.parse.parse_qsl(post["body"]))
    assert posted == {"userId": "20240001", "upass": "pw-plain", "queryString": "wlanuserip=10.0.0.9"}
    assert post["headers"].get("X-Token") == "abc"
    assert post["headers"].get("Referer", "").endswith("wlanuserip=10.0.0.9")
    assert "sid=abc" in post["headers"].get("Cookie", "")
    # 抓包里的 br/zstd 不能覆盖成我们解不开的编码
    assert "br" not in post["headers"].get("Accept-Encoding", "")


def test_capture_login_json_and_get_and_raw_body(replay_server, monkeypatch) -> None:  # noqa: ANN001
    base, handler = replay_server
    _online_probe(monkeypatch)
    account = Account(name="cap", portal_url=f"{base}/", username="u1", password="p1")

    json_capture = {
        "url": f"{base}/api/login",
        "method": "POST",
        "content_type": "application/json",
        "json": {"user": capture.PH_USER, "pass": capture.PH_PW_MD5},
    }
    assert portal.capture_login(account, json_capture, timeout=5).ok
    body = json.loads(handler.seen[-1]["body"])
    assert body == {"user": "u1", "pass": _md5("p1")}
    assert handler.seen[-1]["headers"]["Content-Type"].startswith("application/json")

    get_capture = {
        "url": f"{base}/login?x=1",
        "method": "GET",
        "fields": {"user": capture.PH_USER, "pw": capture.PH_PW_B64},
    }
    assert portal.capture_login(account, get_capture, timeout=5).ok
    assert "user=u1" in handler.seen[-1]["path"] and "pw=cDE%3D" in handler.seen[-1]["path"]

    raw_capture = {
        "url": f"{base}/raw",
        "method": "POST",
        "content_type": "text/plain",
        "body": "u=[[USER]]&p=[[PW]]",
    }
    assert portal.capture_login(account, raw_capture, timeout=5).ok
    assert handler.seen[-1]["body"] == "u=u1&p=p1"


def test_capture_login_failure_and_unreachable(replay_server, monkeypatch) -> None:  # noqa: ANN001
    base, handler = replay_server
    account = Account(name="cap", portal_url=f"{base}/", username="u1", password="p1")
    handler.login_body = '{"result":0,"msg":"密码错误"}'
    result = portal.capture_login(
        account, {"url": f"{base}/login", "method": "POST", "fields": {"u": capture.PH_USER}},
        timeout=5,
    )
    assert result.state == "failed"
    bad = portal.capture_login(account, {"url": "ftp://x", "method": "POST"}, timeout=1)
    assert bad.state == "error"

    # tests-quality-6：不真连 127.0.0.1 的死端口（Windows 连接被拒要 ~1s），
    # 直接让落地页抓取返回连接失败，覆盖同一 error 分支。
    def _refused_fetch(opener, url, **kw):  # noqa: ANN001, ANN202
        return 0, "", url, {"error": "URLError: Connection refused"}

    monkeypatch.setattr(portal, "_fetch_follow", _refused_fetch)
    down = portal.capture_login(
        Account(name="x", portal_url="http://127.0.0.1:1/", username="u", password="p"),
        {"url": "http://127.0.0.1:1/login", "method": "POST", "fields": {"u": capture.PH_USER}},
        timeout=1,
    )
    assert down.state == "error" and "连不上门户" in down.message


def test_capture_login_rejects_foreign_host(replay_server, monkeypatch) -> None:  # noqa: ANN001
    """模板提交地址与门户地址不同主机 → 拒绝回放，不能把密码送到别处（P1-2）。"""
    base, handler = replay_server
    _online_probe(monkeypatch)
    account = Account(name="cap", portal_url=f"{base}/", username="u1", password="p1")
    foreign = {
        "url": "http://evil.invalid/login",
        "method": "POST",
        "fields": {"u": capture.PH_USER, "p": capture.PH_PW},
    }
    result = portal.capture_login(account, foreign, timeout=2)
    assert result.state == "error" and "同一主机" in result.message
    assert handler.seen == []  # 连落地页都没去请求


def test_http_login_dispatches_to_capture_login(
    store, account, monkeypatch: pytest.MonkeyPatch
) -> None:  # noqa: ANN001
    account.extra_fields = {"capture": json.dumps({"url": "http://10.0.0.1/login", "method": "POST"})}
    seen: list[dict] = []

    def fake_capture_login(acc, cap, timeout=10.0, on_progress=None, store=None):  # noqa: ANN001, ARG001
        seen.append(cap)
        return LoginResult("success", "capture")

    monkeypatch.setattr(portal, "capture_login", fake_capture_login)
    result = portal.http_login(account, store=store)
    assert result.ok and seen and seen[0]["url"] == "http://10.0.0.1/login"


def test_auto_candidates_return_http_for_capture_account() -> None:
    acc = Account(
        name="cap",
        portal_url="http://10.0.0.1/",
        username="u",
        password="p",
        login_mode="auto",
        extra_fields={"capture": json.dumps({"url": "http://10.0.0.1/login"})},
    )
    assert portal._auto_mode_candidates(acc, "<html></html>", acc.portal_url) == ["http"]


# ---------- CLI curl ----------


def test_cli_curl_prints_summary_and_json(capsys: pytest.CaptureFixture) -> None:
    assert cli.main(["curl", "--text", BASH_CURL, "--username", "20240001",
                     "--password", "pw-plain"]) == 0
    out = capsys.readouterr().out
    assert "POST http://10.0.0.1/eportal/InterFace.do?method=login" in out
    assert "userId" in out and "upass" in out
    assert "pw-plain" not in out

    assert cli.main(["curl", "--text", BASH_CURL, "--username", "20240001",
                     "--password", "pw-plain", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["capture"]["fields"]["upass"] == capture.PH_PW
    assert payload["applied"] is False


def test_cli_curl_file_stdin_and_errors(tmp_path, capsys, monkeypatch) -> None:  # noqa: ANN001
    path = tmp_path / "req.txt"
    path.write_text(BASH_CURL, encoding="utf-8")
    assert cli.main(["curl", "--file", str(path)]) == 0
    assert "提交地址" in capsys.readouterr().out
    assert cli.main(["curl"]) == 2
    assert "需要 --text" in capsys.readouterr().err
    assert cli.main(["curl", "--file", str(tmp_path / "missing.txt")]) == 2
    assert "读不了文件" in capsys.readouterr().err
    assert cli.main(["curl", "--text", "curl -H 'X: 1'"]) == 2
    assert "解析失败" in capsys.readouterr().err
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(BASH_CURL))
    assert cli.main(["curl", "--file", "-"]) == 0


def test_cli_curl_apply_updates_account(store, account, capsys) -> None:  # noqa: ANN001
    account.username = "20240001"
    account.password = "pw-plain"
    acc_id = store.add_account(account)
    code = cli.main(["curl", "--text", BASH_CURL, "--account", str(acc_id), "--apply"])
    assert code == 0
    out = capsys.readouterr().out
    assert "已写入账号" in out
    saved = store.get_account(acc_id)
    assert saved.login_mode == "http"
    assert saved.portal_url == "http://10.0.0.1/eportal/index.jsp"
    assert saved.username_field == "userId"
    assert saved.password_field == "upass"
    template = capture.load(saved.extra_fields)
    assert template is not None and template["fields"]["upass"] == capture.PH_PW
    # 写入的模板里不能出现明文密码
    assert "pw-plain" not in saved.extra_fields["capture"]
    events = [item["message"] for item in store.list_events(limit=10)]
    assert any("抓包回放模板" in message for message in events)


def test_cli_curl_apply_requires_account_and_accepts_explicit_creds(
    store, account, capsys
) -> None:  # noqa: ANN001
    assert cli.main(["curl", "--text", BASH_CURL, "--apply"]) == 2
    assert "--apply 需要配合" in capsys.readouterr().err
    assert cli.main(["curl", "--text", BASH_CURL, "--account", "999", "--apply"]) == 2
    assert "不存在" in capsys.readouterr().err

    acc_id = store.add_account(account)
    code = cli.main(
        [
            "curl", "--text", BASH_CURL, "--account", str(acc_id), "--apply",
            "--username", "newuser", "--password", "pw-plain",
        ]
    )
    assert code == 0
    saved = store.get_account(acc_id)
    assert saved.username == "newuser"
    assert saved.extra_fields["capture"].count("[[USER]]") >= 1


# ---------- 审查 P3：回显脱敏 / -u 与粘连短选项 / 嵌套 JSON ----------


def test_build_capture_echo_and_json_use_templated_url() -> None:
    """审查 P3-8：draft.url 与 as_dict 回显模板化后的 URL，不含明文密码。"""
    text = "curl 'http://p/login?user=20240001&upass=pw-plain'"
    draft = capture.build_capture(
        text, username="20240001", password="pw-plain"
    )
    assert draft.url == draft.capture["url"]
    assert capture.PH_USER in draft.url and capture.PH_PW in draft.url
    assert "pw-plain" not in draft.url
    info = draft.as_dict()
    blob = json.dumps(info, ensure_ascii=False)
    assert "pw-plain" not in blob and capture.PH_PW in info["url"]
    # 敏感查询参数（token）在回显 URL 里也要打码
    draft2 = capture.build_capture("curl 'http://p/login?token=tok-abc&user=u1'", username="u1")
    assert "tok-abc" not in draft2.url and "***" in draft2.url


def test_cli_curl_echo_and_json_mask_url_credentials(capsys: pytest.CaptureFixture) -> None:
    """审查 P3-8：CLI 默认输出与 --json 都不回显 URL 里的明文密码。"""
    url = "http://p/login?user=20240001&upass=pw-plain"
    base = ["curl", "--text", f"curl '{url}'", "--username", "20240001"]
    assert cli.main(base + ["--password", "pw-plain"]) == 0
    out = capsys.readouterr().out
    assert "pw-plain" not in out and "[[PW]]" in out

    assert cli.main(base + ["--password", "pw-plain", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["url"] == payload["capture"]["url"]
    assert "pw-plain" not in json.dumps(payload, ensure_ascii=False)


def test_parse_curl_glued_short_options() -> None:
    """审查 P3-10：-XPOST / -H'a: b' 这类粘连短选项不能当无值开关丢掉。"""
    assert capture.parse_curl("curl -XPOST http://p/login").method == "POST"
    parsed = capture.parse_curl("curl -XDELETE http://p/x -H'X-A: 1'")
    assert parsed.method == "DELETE" and parsed.headers["X-A"] == "1"
    # cmd 风格同样拆得开
    cmd = 'curl ^"http://p/login^" -XPOST'
    assert capture.parse_curl(cmd).method == "POST"


def test_build_capture_user_option_becomes_basic_placeholder() -> None:
    """审查 P3-10：-u user:pass 生成 Authorization: Basic [[BASIC]]，不落明文。"""
    text = (
        "curl 'http://p/login' -u 20240001:pw-plain "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        "--data-raw 'userId=20240001&upass=pw-plain'"
    )
    draft = capture.build_capture(
        text, username="20240001", password="pw-plain"
    )
    assert draft.capture["headers"]["Authorization"] == "Basic [[BASIC]]"
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "pw-plain" not in blob
    assert _b64("20240001:pw-plain") not in blob
    rendered = capture.render_value(
        draft.capture["headers"]["Authorization"],
        username="20240001",
        password_encoded="pw-plain",
        password_raw="pw-plain",
    )
    assert rendered == "Basic " + _b64("20240001:pw-plain")
    # --user=user:pass 与 -uuser:pass 粘连写法也认
    draft2 = capture.build_capture(
        "curl 'http://p/login' --user=20240001:pw-plain",
        username="20240001",
    )
    assert draft2.capture["headers"]["Authorization"] == "Basic [[BASIC]]"
    draft3 = capture.build_capture(
        "curl 'http://p/login' -u20240001:pw-plain",
        username="20240001",
    )
    assert draft3.capture["headers"]["Authorization"] == "Basic [[BASIC]]"


def test_build_capture_user_option_unusable_adds_note() -> None:
    """审查 P3-10：无法映射的 -u 不再静默丢弃，notes 明确提示手动补 Authorization。"""
    draft = capture.build_capture("curl 'http://p/login' -u alice", username="alice")
    assert "Authorization" not in draft.capture["headers"]
    assert any("已忽略 -u，需手动补 Authorization" in note for note in draft.notes)

    draft2 = capture.build_capture(
        "curl 'http://p/login' -u bob:pw-plain",
        username="20240001",
        password="pw-plain",
    )
    assert "Authorization" not in draft2.capture["headers"]
    assert any("已忽略 -u，需手动补 Authorization" in note for note in draft2.notes)


def test_capture_login_renders_basic_placeholder(replay_server, monkeypatch) -> None:  # noqa: ANN001
    """审查 P3-10：回放时 [[BASIC]] 按账号现算 Basic 凭据并发出。"""
    base, handler = replay_server
    _online_probe(monkeypatch)
    account = Account(
        name="cap",
        portal_url=f"{base}/",
        username="20240001",
        password="pw-plain",
    )
    cap = {
        "url": f"{base}/login",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "headers": {"Authorization": "Basic [[BASIC]]"},
        "fields": {"user": capture.PH_USER, "pass": capture.PH_PW},
    }
    assert portal.capture_login(account, cap, timeout=5).ok
    assert handler.seen[-1]["headers"].get("Authorization") == (
        "Basic " + _b64("20240001:pw-plain")
    )


def test_parse_curl_nested_json_with_equals_not_urlencoded() -> None:
    """审查 P3-17：含 null / 嵌套对象 / '=' 的 JSON 不能被拆成 urlencoded 表单。"""
    body = json.dumps(
        {"user": "u1", "pass": "pw-plain", "meta": {"blob": "aGVsbG8=", "flag": None}}
    )
    text = f"curl 'http://p/api/login' -H 'Content-Type: application/json' --data-raw '{body}'"
    parsed = capture.parse_curl(text)
    assert parsed.json_body == json.loads(body)
    assert parsed.fields == {}
    # 没有 Content-Type、正文以 { 开头也走 JSON
    parsed2 = capture.parse_curl(f"curl 'http://p/api/login' --data-raw '{body}'")
    assert parsed2.json_body == json.loads(body) and parsed2.fields == {}
    draft = capture.build_capture(text, username="u1", password="pw-plain")
    assert "fields" not in draft.capture
    assert draft.capture["content_type"] == "application/json"
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "pw-plain" not in blob and capture.PH_PW in blob


def test_parse_curl_top_level_json_array_and_bad_json_stay_raw() -> None:
    """审查 P3-17：顶层数组 / 解析失败的 JSON 保留原始正文，不落入 urlencoded。"""
    body = '[{"user":"u1","pass":"pw-plain","blob":"aGVsbG8="}]'
    text = f"curl 'http://p/api' -H 'Content-Type: application/json' --data-raw '{body}'"
    parsed = capture.parse_curl(text)
    assert parsed.json_body is None and parsed.fields == {}
    assert parsed.body == body
    draft = capture.build_capture(text, username="u1", password="pw-plain")
    assert "fields" not in draft.capture
    assert draft.capture["content_type"] == "application/json"
    assert "pw-plain" not in draft.capture["body"]
    assert "aGVsbG8=" in draft.capture["body"]

    bad = capture.parse_curl(
        "curl 'http://p/api' -H 'Content-Type: application/json' --data-raw 'not json a=b'"
    )
    assert bad.json_body is None and bad.fields == {}


# ---------- security-surface-3：敏感键名统一脱敏 ----------


def test_build_capture_scrubs_all_sensitive_query_key_variants() -> None:
    """security-surface-3：查询串里 pass/pw/upwd/userpwd/0mkkey/secretKey 等键名都要打码。"""
    keys = (
        "pass", "pw", "upwd", "userpwd", "mypwd", "pass1",
        "password1", "user_pass", "0mkkey", "secretKey", "auth", "key",
    )
    for key in keys:
        draft = capture.build_capture(
            f"curl 'http://p/login?user=u1&{key}=CIPHER-123'", username="u1"
        )
        blob = json.dumps(draft.capture, ensure_ascii=False)
        assert "CIPHER-123" not in blob, key
        assert "***" in draft.capture["url"], key


def test_build_capture_nested_json_masks_pass_pw_upwd_and_variants() -> None:
    """security-surface-3：嵌套 JSON 的 pass/pw/upwd/0MKKey/secretKey 同样要打码。"""
    body = json.dumps(
        {
            "auth": {
                "username": "u1",
                "pass": "CIPHER-PASS",
                "pw": "CIPHER-PW",
                "upwd": "CIPHER-UPWD",
                "0MKKey": "CIPHER-ZERO",
                "secretKey": "CIPHER-KEY",
                "token": "tok-raw",
            }
        }
    )
    text = f"curl 'http://p/api/login' -H 'Content-Type: application/json' --data-raw '{body}'"
    draft = capture.build_capture(text, username="u1", password="p@ss")
    blob = json.dumps(draft.capture, ensure_ascii=False)
    for secret in (
        "CIPHER-PASS", "CIPHER-PW", "CIPHER-UPWD", "CIPHER-ZERO", "CIPHER-KEY", "tok-raw",
    ):
        assert secret not in blob
    assert "u1" not in blob


# ---------- login-protocols-2：GET 模板与 raw body 回放编码 ----------


def test_capture_login_get_template_encodes_special_char_credentials(
    replay_server, monkeypatch
) -> None:  # noqa: ANN001
    """login-protocols-2：GET 模板回放时占位符按 query 编码，特殊字符不截断/拆参。"""
    base, handler = replay_server
    _online_probe(monkeypatch)
    pw = "p@ss&1+#2 3%5"
    user = "学 生&1"
    curl_url = (
        f"{base}/login?user={urllib.parse.quote(user, safe='')}"
        f"&upass={urllib.parse.quote(pw, safe='')}"
    )
    draft = capture.build_capture(f"curl '{curl_url}'", username=user, password=pw)
    assert capture.PH_USER in draft.capture["url"]
    assert capture.PH_PW in draft.capture["url"]

    account = Account(name="cap", portal_url=f"{base}/", username=user, password=pw)
    result = portal.capture_login(account, draft.capture, timeout=5)
    assert result.ok, result.message
    login = handler.seen[-1]
    assert login["method"] == "GET" and login["path"].startswith("/login?")
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(login["path"]).query)
    assert query["user"] == [user]
    assert query["upass"] == [pw]


def test_capture_login_raw_form_body_encodes_special_char_credentials(
    replay_server, monkeypatch
) -> None:  # noqa: ANN001
    """login-protocols-2：raw body 里的占位符按表单编码替换，& 不再拆出新参数。"""
    base, handler = replay_server
    _online_probe(monkeypatch)
    pw = "p&ss+1#2 3%"
    user = "u&1"
    account = Account(name="cap", portal_url=f"{base}/", username=user, password=pw)
    cap = {
        "url": f"{base}/raw",
        "method": "POST",
        "content_type": "application/x-www-form-urlencoded",
        "body": "u=[[USER]]&p=[[PW]]",
    }
    assert portal.capture_login(account, cap, timeout=5).ok
    posted = dict(urllib.parse.parse_qsl(handler.seen[-1]["body"]))
    assert posted == {"u": user, "p": pw}

    # URL 里的 base64 占位符含 + / =，也必须先编码
    rendered = capture.render_value(
        "http://p/login?upass=[[PW_B64]]",
        username=user,
        password_encoded=pw,
        password_raw=pw,
    )
    assert rendered.endswith("upass=" + urllib.parse.quote_plus(_b64(pw)))


# ---------- security-surface-8 / tests-quality-7：脱敏与解析分支 ----------


def test_build_capture_drops_x_auth_header() -> None:
    """security-surface-8：X-Auth 这类独立 auth 头也要丢弃并写进 notes。"""
    draft = capture.build_capture(
        "curl 'http://portal.school/login' -H 'X-Auth: session-abc'",
        username="alice",
        password="pw",
    )
    assert "X-Auth" not in draft.capture["headers"]
    assert "session-abc" not in json.dumps(draft.capture, ensure_ascii=False)
    assert any("敏感请求头" in note and "X-Auth" in note for note in draft.notes)


def test_build_capture_masks_percent_encoded_userinfo_password() -> None:
    """security-surface-8：URL userinfo 里百分号编码的密码也要换成占位符。"""
    draft = capture.build_capture(
        "curl 'http://alice:p%40ss@portal.school/login'",
        username="alice",
        password="p@ss",
    )
    url = draft.capture["url"]
    assert capture.PH_USER in url and capture.PH_PW in url
    assert "alice" not in url and "p%40ss" not in url and "p@ss" not in url
    blob = json.dumps(draft.capture, ensure_ascii=False)
    assert "p%40ss" not in blob and "p%40ss" not in draft.as_dict()["url"]
    rendered = capture.render_value(
        url, username="alice", password_encoded="p@ss", password_raw="p@ss"
    )
    assert rendered == "http://alice:p%40ss@portal.school/login"


def test_build_capture_masks_unknown_userinfo_password_and_notes() -> None:
    """userinfo 里的密码与当前密码对不上时打码并写 notes，不把未知口令留在模板里。"""
    draft = capture.build_capture(
        "curl 'http://alice:other-secret@portal.school/login'",
        username="alice",
        password="p@ss",
    )
    assert draft.capture["url"] == "http://[[USER]]:***@portal.school/login"
    assert "other-secret" not in json.dumps(draft.capture, ensure_ascii=False)
    assert any("打码" in note and "URL 用户信息" in note for note in draft.notes)


def test_build_capture_raw_body_replaces_placeholders_and_masks_kv() -> None:
    """tests-quality-7：非表单原始正文里的账号/密码替换为占位符，敏感 KV 打码记账。"""
    text = (
        "curl 'http://p/api' -H 'Content-Type: application/json' "
        "--data-raw 'userId=u1&upass=pw-plain&token=tok-raw'"
    )
    draft = capture.build_capture(
        text,
        username="u1",
        password="pw-plain",
        username_field="userId",
        password_field="upass",
    )
    body = draft.capture["body"]
    assert "userId=[[USER]]" in body and "upass=[[PW]]" in body
    assert "u1" not in body and "pw-plain" not in body and "tok-raw" not in body
    assert "token=***" in body
    assert any("打码" in note and "正文" in note for note in draft.notes)


def test_build_capture_drops_host_header_and_masks_header_kv() -> None:
    """tests-quality-7：_DROP_HEADERS（Host）不进模板，普通头里的 token= 值打码记账。"""
    text = (
        "curl 'http://p/login' -H 'Host: p.example' -H 'X-Dbg: token=abc123' "
        "-H 'Content-Type: application/x-www-form-urlencoded' "
        "--data-raw 'userId=u1&upass=pw-plain'"
    )
    draft = capture.build_capture(text, username="u1", password="pw-plain")
    headers = draft.capture["headers"]
    assert "Host" not in headers
    assert headers["X-Dbg"] == "token=***"
    assert "abc123" not in json.dumps(draft.capture, ensure_ascii=False)
    assert any("打码" in note and "X-Dbg" in note for note in draft.notes)


def test_build_capture_user_option_password_mismatch_note() -> None:
    """tests-quality-7：-u 用户名一致但密码与当前密码不同，要提示会按当前账号重算。"""
    draft = capture.build_capture(
        "curl 'http://p/login' -u u1:otherpw",
        username="u1",
        password="pw-plain",
    )
    assert draft.capture["headers"]["Authorization"] == "Basic [[BASIC]]"
    assert any("密码与当前密码不一致" in note for note in draft.notes)


def test_build_capture_cookie_hint_without_value() -> None:
    """tests-quality-7：-b/--cookie 只记 cookies_hint，不把 cookie 值写进模板。"""
    draft = capture.build_capture("curl 'http://p/login' -b 'sid=secret-cookie'", username="u1")
    assert draft.capture.get("cookies_hint") is True
    assert "secret-cookie" not in json.dumps(draft.capture, ensure_ascii=False)


def test_parse_curl_data_urlencode_and_url_option() -> None:
    """tests-quality-7：--data-urlencode（带等号/不带等号）与 --url 选项。"""
    parsed = capture.parse_curl(
        "curl --data-urlencode 'raw=中文' --url http://p/login"
    )
    assert parsed.url == "http://p/login"
    assert parsed.fields == {"raw": "中文"}

    parsed2 = capture.parse_curl(
        "curl 'http://p/login' -H 'Content-Type: text/plain' --data-urlencode 'plainwords'"
    )
    assert parsed2.body == "plainwords" and parsed2.fields == {}


# ---------- security-surface-1 / -4：引号 JSON 键脱敏与表单正文识别 ----------


def test_scrub_kv_masks_quoted_json_keys() -> None:
    """security-surface-1：双引号/单引号包住的 JSON 键同样打码，且保留引号形态。"""
    out, changed = capture._scrub_kv('"passwd":"S3cret","api_key":"K"')
    assert changed is True
    assert out == '"passwd":"***","api_key":"***"'
    out2, changed2 = capture._scrub_kv("{'token': 'TK99', 'user': 'u1'}")
    assert changed2 is True and "TK99" not in out2 and "'token': '***'" in out2
    # 占位符与已打码的值不动
    same, hit = capture._scrub_kv('"passwd":"[[PW]]","upwd":"***"')
    assert hit is False and same == '"passwd":"[[PW]]","upwd":"***"'


def test_build_capture_masks_quoted_keys_in_raw_json_bodies() -> None:
    """security-surface-1：顶层 JSON 数组 / 畸形 JSON / 单引号 JSON 的原始正文也要脱敏。"""
    curls = (
        "curl 'http://p/api' -H 'Content-Type: application/json' --data-raw "
        '\'[{"username":"u1","passwd":"S3cret","upwd":"Other"}]\'',
        "curl 'http://p/api' -H 'Content-Type: application/json' --data-raw "
        '\'{username:"u1","passwd": "S3cret","upwd":"Other"}\'',
        "curl 'http://p/api' -H 'Content-Type: application/json' --data-raw "
        '"{\'username\':\'u1\',\'passwd\':\'S3cret\',\'upwd\':\'Other\'}"',
    )
    for text in curls:
        draft = capture.build_capture(text)
        out = draft.capture["body"]
        assert "S3cret" not in out and "Other" not in out, text
        assert "passwd" in out and "[[PW]]" not in out, text
        assert any("打码" in note and "正文" in note for note in draft.notes), text


def test_form_body_detection_accepts_trailing_amp_and_flag_items() -> None:
    """security-surface-4：结尾 & 与无等号参数项仍是表单正文，占位符替换要走编码。"""
    assert capture._needs_url_encoding("user=[[USER]]&pw=[[PW]]&") is True
    assert capture._needs_url_encoding("login&user=[[USER]]&pw=[[PW]]") is True
    assert capture._needs_url_encoding('{"passwd":"[[PW]]"}') is False
    assert capture._needs_url_encoding("Bearer [[PW]]") is False

    pw, user = "p&w=1", "u&1"
    rendered = capture.render_value(
        "user=[[USER]]&pw=[[PW]]&",
        username=user,
        password_encoded=pw,
        password_raw=pw,
    )
    assert rendered == "user=u%261&pw=p%26w%3D1&"
    rendered2 = capture.render_value(
        "login&user=[[USER]]&pw=[[PW]]",
        username=user,
        password_encoded=pw,
        password_raw=pw,
    )
    assert rendered2 == "login&user=u%261&pw=p%26w%3D1"


# ------ review4 security-surface-2 ------


def test_scrub_kv_shares_stealth_vocabulary() -> None:
    """security-surface-2：抓包脱敏与 stealth 共用一份词表和正则，补齐 chksum/info/rcn/challenge/cookie。"""
    from campusnet import stealth

    assert capture._SENSITIVE_KV_RE is stealth.SENSITIVE_KV_RE
    out, changed = capture._scrub_kv(
        "chksum=deadbeef info={SRBX1}abcdef cookie=JSESSIONID=abc challenge=token123 rcn=abc123"
    )
    assert changed is True
    for leaked in ("deadbeef", "abcdef", "JSESSIONID", "token123", "abc123"):
        assert leaked not in out, leaked
    assert "chksum=***" in out and "rcn=***" in out


# ------ review5 security-surface-4 ------


def test_landing_url_drops_referer_query_and_userinfo() -> None:
    """security-surface-4：Referer 查询串里的明文账号/密码不能进 landing_url。"""
    text = (
        'curl "http://10.0.0.1/login.jsp" '
        '-H "Referer: http://10.0.0.1/portal/index.jsp?user=20240001&password=pw-plain" '
        '-d "a=1"'
    )
    draft = capture.build_capture(text, username="20240001", password="pw-plain")
    assert draft.landing_url == "http://10.0.0.1/portal/index.jsp"
    assert "pw-plain" not in draft.landing_url and "20240001" not in draft.landing_url
    blob = json.dumps(draft.as_dict(), ensure_ascii=False)
    assert "pw-plain" not in blob

    # userinfo 里的账号密码也不带进落地页
    draft2 = capture.build_capture(
        'curl "http://10.0.0.1/login.jsp" -H "Referer: http://u1:pw2@10.0.0.1/portal/index.jsp?x=1"'
    )
    assert draft2.landing_url == "http://10.0.0.1/portal/index.jsp"
    assert "u1" not in draft2.landing_url and "pw2" not in draft2.landing_url


def test_cli_curl_apply_never_persists_referer_credentials(store, capsys) -> None:  # noqa: ANN001
    """security-surface-4：curl --apply 写进 accounts.portal_url 的是去查询串后的落地页。"""
    account = Account(
        name="宿舍",
        portal_url="http://10.0.0.1/login",
        username="20240001",
        password="pw-plain",
    )
    acc_id = store.add_account(account)
    text = (
        "curl 'http://10.0.0.1/eportal/InterFace.do?method=login' -X POST "
        "-H 'Referer: http://10.0.0.1/portal/index.jsp?user=20240001&pass=pw-plain' "
        "--data 'userId=20240001&upass=pw-plain'"
    )
    assert cli.main(["curl", "--text", text, "--account", str(acc_id), "--apply", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["landing_url"] == "http://10.0.0.1/portal/index.jsp"
    assert "pw-plain" not in json.dumps(payload, ensure_ascii=False)
    saved = store.get_account(acc_id)
    assert saved.portal_url == "http://10.0.0.1/portal/index.jsp"
    assert "pw-plain" not in saved.portal_url
