"""探活逻辑单元测试（用本地 HTTP 服务模拟门户与放行/重定向行为）。"""

from __future__ import annotations

import gzip
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from campusnet import probe as probe_mod


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    loop_requests = 0

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?")[0]
        if path == "/online":
            body = b"Microsoft Connect Test"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/no-content":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/empty":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/portal-redirect":
            self.send_response(302)
            self.send_header("Location", "http://10.0.0.1/eportal/portal/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path in ("/relative", "/nested/relative", "/scheme-relative", "/normal-relative"):
            targets = {
                "/relative": "/srun_portal_pc?ac_id=1&theme=pro",
                "/nested/relative": "../srun_portal_pc?ac_id=1&theme=pro",
                "/scheme-relative": f"//{self.headers['Host']}/srun_portal_pc?ac_id=1&theme=pro",
                "/normal-relative": "/online",
            }
            self.send_response(302)
            self.send_header("Location", targets[path])
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/loop":
            type(self).loop_requests += 1
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path in ("/short-chain", "/short-last"):
            self.send_response(302)
            self.send_header("Location", "/short-last" if path == "/short-chain" else "/online")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif path == "/gzip":
            import gzip

            body = gzip.compress(b"OK")
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/boom":
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


@pytest.fixture(scope="module")
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()
    thread.join(timeout=5)
    assert not thread.is_alive()


def test_probe_online(server: str) -> None:
    result = probe_mod.probe(f"{server}/online")
    assert result.online
    assert "Microsoft Connect Test" in result.detail


def test_probe_204_counts_as_online(server: str) -> None:
    assert probe_mod.probe(f"{server}/no-content").online


def test_probe_redirect_to_portal_is_offline(server: str) -> None:
    result = probe_mod.probe(f"{server}/portal-redirect")
    assert not result.online
    assert result.status == "redirected"
    assert "eportal" in result.detail


@pytest.mark.parametrize("path", ["/relative", "/nested/relative", "/scheme-relative"])
def test_relative_portal_redirect_is_absolute(server: str, path: str) -> None:
    # 审查 review8 security-surface-6：final_url / detail 只留 scheme://host/path，
    # 查询串（wlanuserip/ticket 等）被剥掉；detect_portal_url 仍返回完整门户地址。
    expected = f"{server}/srun_portal_pc"
    full = expected + "?ac_id=1&theme=pro"
    result = probe_mod.probe(server + path)
    assert not result.online
    assert result.status == "redirected"
    assert result.final_url == expected
    assert "?" not in result.detail
    assert probe_mod.detect_portal_url(server + path) == full


def test_normal_relative_redirect_is_followed(server: str) -> None:
    result = probe_mod.probe(server + "/normal-relative")
    assert result.online
    assert result.status == "redirected_ok"


def test_probe_gzip_body_decoded(server: str) -> None:
    result = probe_mod.probe(f"{server}/gzip")
    assert result.online and "OK" in result.detail


def test_probe_redirect_loop_is_bounded(server: str) -> None:
    """自跳转最多发送 MAX_REDIRECTS 次 HTTP 请求。"""
    _Handler.loop_requests = 0
    result = probe_mod.probe(f"{server}/loop")
    assert not result.online
    assert result.status == "redirect_loop"
    assert str(probe_mod.MAX_REDIRECTS) in result.detail
    assert _Handler.loop_requests == probe_mod.MAX_REDIRECTS


def test_probe_redirect_loop_request_count_is_capped(server: str, monkeypatch) -> None:
    calls = []
    original = probe_mod._build_opener

    def counting(insecure: bool = False):
        calls.append(1)
        return original(insecure)

    monkeypatch.setattr(probe_mod, "_build_opener", counting)
    probe_mod.probe(f"{server}/loop")
    # opener 只建一次，且层数不超过上限
    assert len(calls) == 1


def test_probe_short_redirect_chain_still_follows(server: str) -> None:
    """正常的短链必须跟到在线页，不能被深度限制误伤。"""
    result = probe_mod.probe(f"{server}/short-chain")
    assert result.online
    assert result.status == "redirected_ok"


def test_probe_http_error(server: str) -> None:
    result = probe_mod.probe(f"{server}/boom")
    assert not result.online
    assert result.status == "http_error"


def test_probe_connection_refused_is_offline() -> None:
    import urllib.error

    class _RefusedOpener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN201
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

    result = probe_mod.probe("http://127.0.0.1:9/never", timeout=2, _opener=_RefusedOpener())
    assert not result.online
    assert result.status == "unreachable"


def test_probe_empty_url_uses_default() -> None:
    """空地址要落到默认 canary 上，而不是被当成「不发请求」。

    原来只断言 result.status 是 str —— 那是「没抛异常」的同义词，这条用例名字
    里承诺的「用了默认值」一点没覆盖。这里用假 opener 把请求截下来看，顺带不再
    依赖本机网络：真去请求 canary 的话，校园网把它劫持到门户就会红。
    """
    import urllib.error

    seen: list[str] = []

    class _Opener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN201
            seen.append(request.full_url)
            raise urllib.error.URLError("stub")

    result = probe_mod.probe("", timeout=1, _opener=_Opener())

    assert seen == [probe_mod.DEFAULT_PROBES[0]]
    assert result.online is False


def test_probe_never_raises() -> None:
    # 明显非法的 URL 也必须返回结果而不是抛异常
    result = probe_mod.probe("ht!tp://%%%", timeout=1)

    assert result.online is False
    # 只断言「没抛」说明不了是「被 scheme 校验挡下来了」还是「碰巧成了别的状态」
    assert result.status == "unsupported_scheme"


def test_probe_bad_url_never_raises() -> None:
    """审查 P2-10：畸形 URL（Invalid IPv6 URL）要降级成 bad_url，不能抛 ValueError。"""
    result = probe_mod.probe("http://[::1", timeout=1)

    assert result.online is False
    assert result.status == "bad_url"
    assert probe_mod.probe_configured("http://[::1", timeout=1).status == "bad_url"
    assert probe_mod.detect_portal_url("http://[::1", timeout=1) is None


def test_probe_canary_rejects_empty_200_body(server: str) -> None:
    """审查 P2-24：msftconnecttest 这类 canary 收到 200 空正文不能判「已在线」。"""
    result = probe_mod.probe(f"{server}/empty", timeout=3, _canary=True)

    assert result.online is False
    assert result.status == "captive_unknown"


def test_probe_canary_allows_empty_body_only_for_204_probes(server: str) -> None:
    # HTTP 204 本来就没有正文，放行
    assert probe_mod.probe(f"{server}/no-content", timeout=3, _canary=True).online
    # generate_204 类 URL 的空正文放行；msftconnecttest 的空正文拒绝
    assert probe_mod._canary_matches(
        "", "http://connectivitycheck.gstatic.com/generate_204", 200
    )
    assert not probe_mod._canary_matches(
        "", "http://www.msftconnecttest.com/connecttest.txt", 200
    )
    assert probe_mod._canary_matches(
        "Microsoft Connect Test",
        "http://www.msftconnecttest.com/connecttest.txt",
        200,
    )


def test_probe_any_stops_on_first_online(server: str, monkeypatch) -> None:  # noqa: ANN001
    calls: list[str] = []
    original = probe_mod.probe

    def counting(url, *a, **k):  # noqa: ANN001, ANN002, ANN003
        calls.append(url)
        return original(url, *a, **k)

    monkeypatch.setattr(probe_mod, "probe", counting)
    result = probe_mod.probe_any(
        ("ht!tp://%%%", f"{server}/online", "ht!tp://%%%"), timeout=3
    )
    assert result.online
    assert calls == ["ht!tp://%%%", f"{server}/online"]


def test_probe_any_reports_failure(server: str) -> None:
    result = probe_mod.probe_any((f"{server}/boom",), timeout=3)
    assert not result.online


def test_is_portal_url() -> None:
    assert probe_mod.is_portal_url("http://10.0.0.1/eportal/portal/login")
    assert probe_mod.is_portal_url("http://x/DrCom/login")
    assert not probe_mod.is_portal_url("http://www.example.com/index.html")


def test_detect_portal_from_redirect(server: str) -> None:
    found = probe_mod.detect_portal_url(f"{server}/portal-redirect")
    assert found and "eportal" in found


def test_detect_portal_returns_none_when_not_portal(server: str) -> None:
    assert probe_mod.detect_portal_url(f"{server}/online") is None


def test_probe_configured_splits_targets_and_stops_at_first_online(monkeypatch) -> None:  # noqa: ANN001
    """多地址配置：按空白或逗号拆开，命中放行后不再打后面那个。"""
    seen: list[str] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        seen.append(url)
        online = url.endswith("/ok")
        return probe_mod.ProbeResult(
            online, "online" if online else "unreachable", "", url
        )

    monkeypatch.setattr(probe_mod, "probe", fake_probe)
    result = probe_mod.probe_configured("http://a/blocked, http://b/ok http://c/never")

    assert result.online is True
    assert seen == ["http://a/blocked", "http://b/ok"]


def test_probe_configured_reports_last_failure(monkeypatch) -> None:  # noqa: ANN001
    """全部被拦时，结论与详情应来自最后一个地址，方便看日志定位。"""

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        return probe_mod.ProbeResult(False, "unreachable", "blocked", url)

    monkeypatch.setattr(probe_mod, "probe", fake_probe)
    result = probe_mod.probe_configured("http://a/blocked http://b/blocked")

    assert result.online is False
    assert result.final_url == "http://b/blocked"


def test_probe_configured_empty_falls_back_to_probe(monkeypatch) -> None:  # noqa: ANN001
    """留空时交给 probe() 处理，由它回落到默认探活地址。"""
    seen: list[str] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        seen.append(url)
        return probe_mod.ProbeResult(True, "online", "", url)

    monkeypatch.setattr(probe_mod, "probe", fake_probe)

    assert probe_mod.probe_configured("").online is True
    assert seen == [""]


def test_probe_rejects_non_http_scheme() -> None:
    """file:// 会被 urllib 默认挂着的 FileHandler 读成正文，探活接口不能放它进来。"""
    result = probe_mod.probe("file:///etc/hosts", timeout=1.0)

    assert result.online is False
    assert result.status == "unsupported_scheme"
    assert "file" in result.detail


def test_probe_any_stops_between_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    """多目标探活每个目标前检查停止事件，叫停后不再发下一个请求。"""
    stop = threading.Event()
    seen: list[str] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        seen.append(url)
        stop.set()
        return probe_mod.ProbeResult(False, "unreachable", "", url)

    monkeypatch.setattr(probe_mod, "probe", fake_probe)
    result = probe_mod.probe_any(("http://a/x", "http://b/y"), stop=stop)

    assert seen == ["http://a/x"]
    assert result.online is False and result.status == "stopped"


@pytest.mark.parametrize(
    ("raw", "encoding", "expect"),
    [
        (b"\x00\x01\x02\x03\x04", "deflate", None),  # zlib.error，不是 OSError 子类
        (gzip.compress(b"hello world" * 20)[:12], "gzip", None),  # 截断 → EOFError，也不是
        (b"not gzip at all", "gzip", "not gzip at all"),  # BadGzipFile，这个才是 OSError 子类
    ],
)
def test_decode_body_survives_broken_compression(
    raw: bytes, encoding: str, expect: str | None
) -> None:
    """压缩流坏掉时要退回「按原文解码」，不能把异常漏出去。

    原来只写 `except OSError`，而 deflate 坏数据抛 zlib.error、gzip 流被截断抛
    EOFError，都不是 OSError 子类——它们会穿过兜底，把一次可恢复的解码小状况
    升级成整个探活报异常。
    """
    text = probe_mod._decode_body(raw, headers={"Content-Encoding": encoding})

    assert isinstance(text, str)
    if expect is not None:
        # 前两档是二进制，退回原文也读不出内容，只能要求不抛；这一档本就是可读
        # 文本，必须原样退回来——否则实现改成「解压坏了就返回空串」也照样绿。
        assert text == expect


def test_decode_body_caps_gzip_bomb() -> None:
    """security-surface-5：探活解压同样有上限，4KB 压缩体不会被放大到数 MB。"""
    from campusnet import charset as charset_mod

    bomb = gzip.compress(b"0" * (6 * 1024 * 1024), 9)
    text = probe_mod._decode_body(bomb, headers={"Content-Encoding": "gzip"})
    assert len(text) == charset_mod.MAX_DECOMPRESSED


# ---------- 审查 review4 login-protocols-5：https probe_url 默认跳过证书校验 ----------


def test_probe_configured_https_probe_url_skips_cert_verify_by_default(monkeypatch) -> None:  # noqa: ANN001
    """probe_url 是 https（校园自签成功页）时复检默认 insecure，与门户同口径。"""
    seen: list[bool] = []

    def fake_probe(url: str, timeout: float = 5.0, insecure: bool = False):
        seen.append(insecure)
        return probe_mod.ProbeResult(True, "online", "", url)

    monkeypatch.setattr(probe_mod, "probe", fake_probe)
    probe_mod.probe_configured("https://10.0.0.1/success.html")
    probe_mod.probe_configured("http://10.0.0.1/success.html")
    probe_mod.probe_configured("https://a.example/x, http://b.example/y")
    # 显式传 False 时仍以调用方为准
    probe_mod.probe_configured("https://a.example/x", insecure=False)
    assert seen == [True, False, True, False]


# ---------- 审查 review5 security-surface-3：_build_follow_opener 只认 http(s) ----------


def test_build_follow_opener_has_no_file_or_ftp_handlers() -> None:
    op = probe_mod._build_follow_opener(False)
    names = [type(h).__name__ for h in op.handlers]
    assert not any("File" in n or "FTP" in n or "Data" in n for n in names)
    # 默认的 HTTPRedirectHandler 放行 ftp://，这里必须已被只认 http(s) 的替换
    assert not any(n == "HTTPRedirectHandler" for n in names)
    assert "_HttpOnlyRedirect" in names


def test_build_follow_opener_rejects_file_url() -> None:
    import urllib.error

    with pytest.raises(urllib.error.URLError):
        probe_mod._build_follow_opener(False).open("file:///C:/Windows/win.ini", timeout=1)


def test_build_follow_opener_rejects_ftp_redirect() -> None:
    """302 到 ftp:// 必须被拒，且不能对目标主机发起 FTP 连接。"""
    import socket
    import urllib.error

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.5)
    ftp_port = listener.getsockname()[1]

    class _H(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", f"ftp://127.0.0.1:{ftp_port}/evil.txt")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args) -> None:  # noqa: ANN002
            return

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    thread = threading.Thread(
        target=httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
    )
    thread.start()
    try:
        with pytest.raises(urllib.error.HTTPError):
            probe_mod._build_follow_opener(False).open(
                f"http://127.0.0.1:{httpd.server_address[1]}/x", timeout=3
            )
        with pytest.raises(socket.timeout):
            listener.accept()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        listener.close()
