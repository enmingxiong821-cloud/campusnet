"""review7 W1b tests-quality-7：补 review6 修复新增代码在剩余模块的未覆盖分支。

覆盖范围：
- capture：strip_url_userinfo / display_url 的 ValueError 兜底与 _scrub_mapping 敏感键 None / 列表分支
- drcom：http→https 自签重试的 take-2（取 rcn / 提交登录）与不重试条件
- probe：is_tls_verify_error 的 SSLError 分支、_accepts_stop 签名异常、空目标转发 stop
- cli/net：usage 非数字 timeout、failover 非法 --target（--json）、bundle 输出路径 ValueError
- bundle：_deleted_account_mask_map 读取异常兜底、posix 权限收紧与 chmod OSError 吞掉
- menu：configure_notify / run_menu 的 sqlite3.DatabaseError 分支
- portal：_endpoint_of 空地址/空主机、_browser_failure_shot 回读异常 fail-closed
- profiles：_read_dir_report 非目录、validate_all 显式目录的重复 id / 无特征 / 内置目录读失败
- urlsafe：strip_url_userinfo 无 ://、方括号主机校验边界、safe_urlsplit 非默认参数
- eportal：_request TLS 重试失败 / 不重试、_perform HTTPError 读正文失败
- crypto：_read_key_file 非法 UTF-8 走损坏备份
- fixtures：fetch_page 非 TLS 错误不重试、TLS 错误重试 insecure
- ruijie：login 的 send 自签重试与非重试条件
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import ssl
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from campusnet import (
    bundle,
    capture,
    cli,
    crypto,
    drcom,
    eportal,
    fixtures,
    menu,
    portal,
    probe,
    profiles,
    ruijie,
    urlsafe,
)
from campusnet import storage as storage_mod
from campusnet.cli import net as cli_net


def _raise_tls(exc_type: type[BaseException], message: str) -> None:
    """抛一个带自签证书 cause 链的协议异常（is_tls_verify_error 判真）。"""
    try:
        raise ssl.SSLCertVerificationError("certificate verify failed: self-signed certificate")
    except ssl.SSLCertVerificationError as cause:
        raise exc_type(message) from cause


def _feed(answers: list[str]):  # noqa: ANN202
    remaining = list(answers)

    def ask(_prompt: str = "") -> str:
        return remaining.pop(0) if remaining else "0"

    return ask


# ================================================================ capture.py


def test_capture_url_helpers_value_error_fallbacks() -> None:
    """safe_urlsplit 抛 ValueError 时两个回显助手各自走文本兜底，不泄露密码。"""
    bad_port = "http://alice:pw@host:99999/portal/login?ticket=ST-9#frag"
    assert capture.strip_url_userinfo(bad_port) == "host:99999/portal/login?ticket=ST-9#frag"
    assert capture.display_url(bad_port) == "host:99999/portal/login"

    bad_bracket = "http://[bad]/x?y=1#z"
    assert capture.strip_url_userinfo(bad_bracket) == "http://[bad]/x?y=1#z"
    assert capture.display_url(bad_bracket) == "http://[bad]/x"

    template = "http://[[USER]]:[[PW]]@portal.school/login"
    assert capture.strip_url_userinfo(template) == "portal.school/login"
    assert capture.display_url(template) == "portal.school/login"


def test_capture_scrub_mapping_sensitive_none_and_placeholder() -> None:
    """敏感键的值是 None 保持原样、是占位符不重复记打码。"""
    masked: list[str] = []
    out = capture._scrub_mapping({"token": None, "pass": "[[PW]]"}, [], masked)
    assert out == {"token": None, "pass": "[[PW]]"}
    assert masked == []


def test_capture_scrub_mapping_list_and_non_string_branches() -> None:
    """非敏感键下的列表递归、非字符串原样返回、KV 打码记账。"""
    masked: list[str] = []
    out = capture._scrub_mapping({"items": ["pass=abc", 5], "count": 3}, [], masked)
    assert out == {"items": ["pass=***", 5], "count": 3}
    assert masked == ["items"]


def test_capture_mask_sensitive_subtree_keeps_none_and_placeholders() -> None:
    """敏感子树里 dict/list/None/占位符分别保留结构，标量叶子打码。"""
    masked: list[str] = []
    value = {
        "auth": {"nested": [1, {"x": None}]},
        "session": [{"data": "[[PW]]", "empty": "", "none": None}],
    }
    out = capture._scrub_mapping(value, [], masked, "")
    assert out["auth"] == {"nested": ["***", {"x": None}]}
    assert out["session"] == [{"data": "[[PW]]", "empty": "", "none": None}]
    assert masked and set(masked) == {"auth"}


# ================================================================ drcom.py


def test_drcom_login_retries_insecure_after_tls_error_in_fetch_rcn(monkeypatch) -> None:  # noqa: ANN001
    """取 rcn 遇自签证书校验失败且 insecure=False → 换 insecure opener 重试一次。"""
    openers: list[bool] = []
    monkeypatch.setattr(
        drcom,
        "_opener",
        lambda insecure, cookies=None: openers.append(bool(insecure)) or object(),
    )
    fetch_openers: list[object] = []

    def fake_fetch(opener, root, base, timeout):  # noqa: ANN001, ANN202
        fetch_openers.append(opener)
        if len(fetch_openers) == 1:
            _raise_tls(drcom.DrcomError, "连不上门户接口（URLError）")
        return "RCN-1"

    monkeypatch.setattr(drcom, "fetch_rcn", fake_fetch)
    monkeypatch.setattr(drcom, "local_ip", lambda _u: "10.0.0.9")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")
    request_openers: list[object] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        request_openers.append(opener)
        return 200, 'dr1003({"result":1,"msg":"登录成功"})'

    monkeypatch.setattr(drcom, "_request", fake_request)
    state, message, _detail = drcom.login(
        "http://10.0.0.9/eportal/portal/login", "u", "p", timeout=1.0
    )
    assert state == "success", message
    assert openers == [False, True]
    assert len(fetch_openers) == 2 and fetch_openers[0] is not fetch_openers[1]
    assert request_openers == [fetch_openers[1]]


@pytest.mark.parametrize("case", ["non_tls", "insecure", "stop"])
def test_drcom_login_fetch_rcn_error_is_not_retried(case: str, monkeypatch) -> None:  # noqa: ANN001
    """取 rcn 异常时不重试的三种条件：非 TLS 错误 / 已是 https / stop 已置位。"""
    openers: list[bool] = []
    monkeypatch.setattr(
        drcom,
        "_opener",
        lambda insecure, cookies=None: openers.append(bool(insecure)) or object(),
    )
    stop = threading.Event() if case == "stop" else None

    def fake_fetch(opener, root, base, timeout):  # noqa: ANN001, ANN202
        if case == "stop":
            stop.set()
        if case == "non_tls":
            raise drcom.DrcomError("连不上门户接口（URLError）")
        _raise_tls(drcom.DrcomError, "连不上门户接口（URLError）")

    monkeypatch.setattr(drcom, "fetch_rcn", fake_fetch)
    url = "https://10.0.0.9/eportal/portal/login" if case == "insecure" else "http://10.0.0.9/eportal/"
    with pytest.raises(drcom.DrcomError):
        drcom.login(url, "u", "p", timeout=1.0, stop=stop)
    assert len(openers) == 1


def test_drcom_login_retries_insecure_after_tls_error_in_submit(monkeypatch) -> None:  # noqa: ANN001
    """提交登录遇自签证书校验失败且 insecure=False → 换 opener 重发一次并成功。"""
    openers: list[bool] = []
    monkeypatch.setattr(
        drcom,
        "_opener",
        lambda insecure, cookies=None: openers.append(bool(insecure)) or object(),
    )
    monkeypatch.setattr(drcom, "fetch_rcn", lambda *a, **k: "RCN-1")
    monkeypatch.setattr(drcom, "local_ip", lambda _u: "10.0.0.9")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")
    request_openers: list[object] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        request_openers.append(opener)
        if len(request_openers) == 1:
            _raise_tls(drcom.DrcomError, "连不上门户接口（URLError）")
        return 200, 'dr1003({"result":1,"msg":"登录成功"})'

    monkeypatch.setattr(drcom, "_request", fake_request)
    state, message, _detail = drcom.login(
        "http://10.0.0.9/eportal/portal/login", "u", "p", timeout=1.0
    )
    assert state == "success", message
    assert openers == [False, True]
    assert len(request_openers) == 2 and request_openers[0] is not request_openers[1]


@pytest.mark.parametrize("case", ["non_tls", "insecure", "stop"])
def test_drcom_login_submit_error_is_not_retried(case: str, monkeypatch) -> None:  # noqa: ANN001
    """提交登录异常时不重试的三种条件：非 TLS / 已是 https / stop 已置位。"""
    openers: list[bool] = []
    monkeypatch.setattr(
        drcom,
        "_opener",
        lambda insecure, cookies=None: openers.append(bool(insecure)) or object(),
    )
    monkeypatch.setattr(drcom, "fetch_rcn", lambda *a, **k: "RCN-1")
    monkeypatch.setattr(drcom, "local_ip", lambda _u: "10.0.0.9")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")
    stop = threading.Event() if case == "stop" else None
    calls: list[int] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append(1)
        if case == "stop":
            stop.set()
        if case == "non_tls":
            raise drcom.DrcomError("连不上门户接口（URLError）")
        _raise_tls(drcom.DrcomError, "连不上门户接口（URLError）")

    monkeypatch.setattr(drcom, "_request", fake_request)
    url = "https://10.0.0.9/eportal/portal/login" if case == "insecure" else "http://10.0.0.9/eportal/"
    with pytest.raises(drcom.DrcomError):
        drcom.login(url, "u", "p", timeout=1.0, stop=stop)
    assert calls == [1]
    assert len(openers) == 1


# ================================================================ probe.py


def test_is_tls_verify_error_handles_ssl_error_and_non_tls() -> None:
    """SSLError 实例直接判真；无 TLS 特征的异常判假；异常链上带 SSLError 判真。"""
    assert probe.is_tls_verify_error(ssl.SSLCertVerificationError("certificate verify failed"))
    assert probe.is_tls_verify_error(ssl.SSLError("handshake failure"))
    assert probe.is_tls_verify_error(urllib.error.URLError(ssl.SSLError("cert verify")))
    assert probe.is_tls_verify_error(ValueError("connection refused")) is False
    assert probe.is_tls_verify_error(None) is False
    chained = RuntimeError("outer")
    chained.__cause__ = ssl.SSLError("inner")
    assert probe.is_tls_verify_error(chained) is True


def test_accepts_stop_returns_false_when_signature_unavailable() -> None:
    """inspect.signature 抛 TypeError / ValueError（不可调用对象或内置类型）→ 返回 False。"""
    assert probe._accepts_stop(object()) is False
    assert probe._accepts_stop(dict) is False
    assert probe._accepts_stop(lambda: None) is False
    assert probe._accepts_stop(lambda stop=None: None) is True
    assert probe._accepts_stop(lambda **kwargs: None) is True


def test_probe_configured_empty_targets_forwards_stop(monkeypatch) -> None:  # noqa: ANN001
    """默认 canary 分支（留空 probe_url）且 probe 接受 stop 时，要透传停止事件。"""
    calls: list[dict] = []

    def fake_probe(url, timeout=5.0, insecure=False, stop=None):  # noqa: ANN001, ANN202
        calls.append({"url": url, "timeout": timeout, "insecure": insecure, "stop": stop})
        return probe.ProbeResult(True, "online", "", url)

    monkeypatch.setattr(probe, "probe", fake_probe)
    stop = threading.Event()
    result = probe.probe_configured("", timeout=1.5, insecure=None, stop=stop)
    assert result.online is True
    assert calls == [{"url": "", "timeout": 1.5, "insecure": False, "stop": stop}]


# ================================================================ cli/net.py


@pytest.mark.parametrize("bad_timeout", ["not-a-number", None])
def test_cmd_usage_non_numeric_timeout_returns_two(bad_timeout, capsys) -> None:  # noqa: ANN001
    """usage 的 --timeout 不是数字时按参数错误退 2，不再抛成「门户连不上」。"""
    args = argparse.Namespace(
        account=0,
        summary=False,
        history=False,
        timeout=bad_timeout,
        save=False,
        json=False,
    )
    assert cli_net.cmd_usage(args) == 2
    captured = capsys.readouterr()
    assert "--timeout" in captured.err and "正数" in captured.err


@pytest.mark.parametrize("as_json", [False, True])
def test_cli_failover_invalid_target_returns_two(as_json, capsys) -> None:  # noqa: ANN001
    """--target 端口越界在提权/建库之前按参数错误退 2；--json 时回结构化错误。"""
    argv = ["failover", "--target", "1.1.1.1:70000", "--no-elevate"]
    if as_json:
        argv.append("--json")
    assert cli.main(argv) == 2
    captured = capsys.readouterr()
    assert "--target 参数无效" in captured.err
    if as_json:
        payload = json.loads(captured.out)
        assert payload["ok"] is False and "--target 参数无效" in payload["error"]
    else:
        assert captured.out == ""


def test_cli_bundle_value_error_returns_two(tmp_path: Path, capsys, monkeypatch) -> None:  # noqa: ANN001
    """build_bundle 抛 ValueError（输出路径非法）时给一行错误退 2，不甩 traceback。"""
    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise ValueError("输出文件名无效")

    monkeypatch.setattr(bundle, "build_bundle", boom)
    assert cli.main(["bundle", "--out", str(tmp_path / "diag.zip")]) == 2
    captured = capsys.readouterr()
    assert "排查包输出路径不合法" in captured.err
    assert "输出文件名无效" in captured.err
    assert "Traceback" not in captured.err + captured.out


# ================================================================ bundle.py


def test_deleted_account_mask_map_swallows_store_errors() -> None:
    """旧 store / 打桩缺 deleted_account_aliases 或读取抛错时按空表处理。"""
    assert bundle._deleted_account_mask_map(object()) == {}

    class BoomStore:
        def deleted_account_aliases(self):  # noqa: ANN202
            raise RuntimeError("db locked")

    assert bundle._deleted_account_mask_map(BoomStore()) == {}

    class AliasStore:
        def deleted_account_aliases(self):  # noqa: ANN202
            return ["张三", "x", None]

    aliases = bundle._deleted_account_mask_map(AliasStore())
    assert aliases == {"张三": bundle._mask_username("张三")}
    assert "x" not in aliases


class _RecordingOs:
    """伪装 posix 的 os 代理：name=posix，记录 chmod 调用（不真的动权限位）。"""

    name = "posix"

    def __init__(self, fail: bool = False) -> None:
        self.calls: list[tuple[Path, int]] = []
        self.fail = fail

    def chmod(self, path, mode) -> None:  # noqa: ANN001
        self.calls.append((Path(path), mode))
        if self.fail:
            raise OSError("chmod denied")


def test_build_bundle_posix_tightens_mode_and_swallows_chmod_error(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    """排查包在 posix 上收紧到 0600；chmod 抛 OSError 时照常返回包信息。"""
    monkeypatch.setenv("CAMPUSNET_LOG_DIR", str(tmp_path / "no-logs"))
    fake = _RecordingOs()
    monkeypatch.setattr(bundle, "os", fake)
    result = bundle.build_bundle(tmp_path / "b.zip")
    assert Path(result["path"]).is_file()
    assert [path.name for path, _mode in fake.calls] == ["b.zip"]
    assert fake.calls[0][1] == 0o600

    failing = _RecordingOs(fail=True)
    monkeypatch.setattr(bundle, "os", failing)
    result2 = bundle.build_bundle(tmp_path / "c.zip")
    assert Path(result2["path"]).is_file()
    assert len(failing.calls) == 1


# ================================================================ menu.py


class _NotifyBrokenStore:
    """get_setting 可读、set_setting 模拟数据库损坏的 Store 替身。"""

    def get_setting(self, key, default=None):  # noqa: ANN001, ANN202
        return default

    def set_setting(self, key, value):  # noqa: ANN001
        raise sqlite3.DatabaseError("database disk image is malformed")


def test_configure_notify_database_error_on_save_returns_one(monkeypatch) -> None:  # noqa: ANN001
    """保存 webhook 时数据库损坏：一行说明并返回 1，不甩 traceback。"""
    monkeypatch.setattr(storage_mod, "Store", _NotifyBrokenStore)
    lines: list[str] = []
    rc = menu.configure_notify(lambda prompt="": "https://hook.test/x", lines.append)
    text = "\n".join(lines)
    assert rc == 1
    assert "数据库文件损坏或无法打开" in text
    assert "Traceback" not in text


def test_run_menu_survives_handler_database_error(monkeypatch) -> None:  # noqa: ANN001
    """handler 里 Store() 抛 sqlite3.DatabaseError：打印说明、菜单继续循环并退出 0。"""
    class BoomItem:
        label = "假条目"
        hint = ""
        section = ""
        args = ()

        @staticmethod
        def handler(ask, out):  # noqa: ANN001, ANN202
            raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(menu, "ITEMS", (BoomItem(),))
    monkeypatch.setattr(menu, "service_running", lambda *a, **k: False)
    lines: list[str] = []
    rc = menu.run_menu(_feed(["1", "", "0"]), lines.append)
    text = "\n".join(lines)
    assert rc == 0
    assert "数据库文件损坏或无法打开" in text
    assert "退出码 1" in text


# ================================================================ portal.py


def test_endpoint_of_empty_and_hostless_urls_return_empty() -> None:
    """空地址与解析不出主机的地址（http:///x）都返回空串，普通地址按默认端口补齐。"""
    assert portal._endpoint_of("") == ""
    assert portal._endpoint_of("   ") == ""
    assert portal._endpoint_of("http:///x") == ""
    assert portal._endpoint_of("http://10.0.0.1/x") == "10.0.0.1:80"
    assert portal._endpoint_of("https://10.0.0.1/x") == "10.0.0.1:443"


def test_browser_failure_shot_fails_closed_when_readback_raises() -> None:
    """清表后回读 evaluate_all 抛异常：按清不干净处理，不截图返回空串。"""
    shots: list[str] = []

    class Locator:
        def evaluate_all(self, script):  # noqa: ANN001, ANN202
            raise RuntimeError("dom detached")

    class Page:
        def evaluate(self, script):  # noqa: ANN001
            return None

        def locator(self, selector):  # noqa: ANN001
            return Locator()

        def screenshot(self, path, full_page=False):  # noqa: ANN001
            shots.append(path)

    assert portal._browser_failure_shot(Page(), "boom", scrub=True) == ""
    assert shots == []


# ================================================================ profiles.py


def test_read_dir_report_and_validate_all_non_directory(tmp_path: Path) -> None:
    """规则目录不存在/不是目录：_read_dir_report 与 validate_all 均返回空表。"""
    missing = tmp_path / "no-such-dir"
    assert profiles._read_dir_report(missing) == ([], [])
    items, errors = profiles.validate_all(missing)
    assert items == [] and errors == []

    not_dir = tmp_path / "plain.txt"
    not_dir.write_text("x", encoding="utf-8")
    assert profiles._read_dir_report(not_dir) == ([], [])


def test_validate_all_explicit_directory_reports_duplicate_and_no_tokens(tmp_path: Path) -> None:
    """显式目录校验：坏 JSON、同 id 重复、无任何匹配特征都进 errors。"""
    custom = tmp_path / "rules"
    custom.mkdir()
    (custom / "01.json").write_text(
        json.dumps({"id": "dup", "name": "A", "match_url": ["x"]}), encoding="utf-8"
    )
    (custom / "02.json").write_text(
        json.dumps({"id": "dup", "name": "B", "match_url": ["y"]}), encoding="utf-8"
    )
    (custom / "03.json").write_text(
        json.dumps({"id": "empty", "name": "Empty"}), encoding="utf-8"
    )
    (custom / "04.json").write_text("{不是 json", encoding="utf-8")

    items, errors = profiles.validate_all(custom)
    assert len(items) == 3
    assert any("04.json" in err and "读取失败" in err for err in errors)
    assert any("规则 id 重复" in err and "dup" in err for err in errors)
    assert any("没有 match_url" in err and "empty" in err for err in errors)


def test_validate_all_builtin_profile_error_returns_empty(monkeypatch) -> None:  # noqa: ANN001
    """内置规则目录读取抛 ProfileError 时 validate_all 返回空规则 + 错误说明。"""
    def boom(directory):  # noqa: ANN001, ANN202
        raise profiles.ProfileError("内置规则损坏")

    monkeypatch.setattr(profiles, "_read_dir", boom)
    items, errors = profiles.validate_all()
    assert items == [] and errors == ["内置规则损坏"]


# ================================================================ urlsafe.py


def test_strip_url_userinfo_without_scheme_separator_returns_raw() -> None:
    """没有 :// 的输入原样返回（不会误把 @ 后当 host）。"""
    assert urlsafe.strip_url_userinfo("10.0.0.5/login") == "10.0.0.5/login"
    assert urlsafe.strip_url_userinfo("user:pw@host/path") == "user:pw@host/path"
    assert urlsafe.strip_url_userinfo("") == ""


def test_safe_urlsplit_bracketed_host_edges_and_custom_args() -> None:
    """方括号主机缺少 ] 或 ] 后接非端口内容都判非法；非默认参数走三参 urlsplit。"""
    with pytest.raises(ValueError):
        urlsafe._check_bracketed_host("[::1")
    with pytest.raises(ValueError):
        urlsafe._check_bracketed_host("[::1]extra")
    parts = urlsafe.safe_urlsplit("http://example.com/p#frag", allow_fragments=False)
    assert parts.scheme == "http" and parts.netloc == "example.com"
    assert parts.fragment == ""
    parts2 = urlsafe.safe_urlsplit("//host/path", scheme="http")
    assert parts2.scheme == "http" and parts2.netloc == "host"


# ================================================================ eportal.py


def test_eportal_request_retry_failure_returns_empty(monkeypatch) -> None:  # noqa: ANN001
    """TLS 校验失败换 insecure 重试后仍失败：吞成 (0, '')，不抛到登录循环外。"""
    retried: list[tuple] = []

    def fake_opener(insecure, cookies=None):  # noqa: ANN001, ANN202
        retried.append((bool(insecure), cookies))
        return SimpleNamespace(_campusnet_insecure=bool(insecure), _campusnet_cookies=cookies)

    monkeypatch.setattr(eportal, "_opener", fake_opener)
    perform_calls: list[object] = []

    def fake_perform(opener, request, timeout):  # noqa: ANN001, ANN202
        perform_calls.append(opener)
        if len(perform_calls) == 1:
            raise urllib.error.URLError(ssl.SSLError("certificate verify failed"))
        raise TimeoutError("retry timed out")

    monkeypatch.setattr(eportal, "_perform", fake_perform)
    opener = SimpleNamespace(_campusnet_insecure=False, _campusnet_cookies="jar")
    status, text = eportal._request(opener, "http://10.0.0.1/eportal/", timeout=1.0)
    assert (status, text) == (0, "")
    assert retried == [(True, "jar")]
    assert len(perform_calls) == 2


@pytest.mark.parametrize("case", ["insecure_true", "plain_urlerror", "timeout"])
def test_eportal_request_non_retry_errors_return_empty(case: str, monkeypatch) -> None:  # noqa: ANN001
    """非重试条件（已 insecure / 非 TLS 错误 / 连接超时）直接返回 (0, '')，不再换 opener。"""
    retried: list[tuple] = []
    monkeypatch.setattr(
        eportal,
        "_opener",
        lambda insecure, cookies=None: retried.append((insecure, cookies)) or object(),
    )

    def fake_perform(opener, request, timeout):  # noqa: ANN001, ANN202
        if case == "insecure_true":
            raise urllib.error.URLError(ssl.SSLError("certificate verify failed"))
        if case == "plain_urlerror":
            raise urllib.error.URLError("connection refused")
        raise TimeoutError("slow")

    monkeypatch.setattr(eportal, "_perform", fake_perform)
    opener = SimpleNamespace(
        _campusnet_insecure=(case == "insecure_true"), _campusnet_cookies="jar"
    )
    assert eportal._request(opener, "http://10.0.0.1/eportal/", timeout=1.0) == (0, "")
    assert retried == []


def test_eportal_perform_http_error_unreadable_body_returns_empty_text() -> None:
    """HTTPError 正文读取失败时按空正文处理，仍返回状态码。"""
    class BadFp:
        def read(self, *_args):  # noqa: ANN002, ANN202
            raise OSError("connection reset")

        def close(self) -> None:
            return None

    err = urllib.error.HTTPError(
        "http://10.0.0.1/eportal/", 500, "Server Error", {"Content-Type": "text/html"}, BadFp()
    )

    class Opener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN202
            raise err

    request = urllib.request.Request("http://10.0.0.1/eportal/")
    status, text = eportal._perform(Opener(), request, 1.0)
    assert status == 500
    assert text == ""


# ================================================================ crypto.py


def test_read_key_file_invalid_utf8_raises_and_local_key_backs_up(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    """密钥文件不是合法 UTF-8：按损坏处理（RuntimeError），_local_key 改名备份后换新密钥。"""
    key_file = tmp_path / "obf.key"
    raw = b"\xff\xfe\x00not-utf8"
    key_file.write_bytes(raw)
    with pytest.raises(RuntimeError, match="读不出或已损坏"):
        crypto._read_key_file(key_file)

    monkeypatch.delenv("CAMPUSNET_OBF_KEY", raising=False)
    monkeypatch.setenv("CAMPUSNET_KEY_FILE", str(key_file))
    monkeypatch.setattr(crypto, "_TEMP_KEY", None)
    key = crypto._local_key()
    assert len(key) == 32
    backups = list(tmp_path.glob("obf.key.corrupt-*.bak"))
    assert len(backups) == 1
    assert backups[0].read_bytes() == raw


# ================================================================ fixtures.py


class _ResponseStub:
    headers = {"Content-Type": "text/html; charset=utf-8"}

    def __init__(self, body: bytes) -> None:
        self._body = body

    def read(self, _limit: int = -1) -> bytes:
        return self._body

    def __enter__(self):  # noqa: ANN204
        return self

    def __exit__(self, *_exc):  # noqa: ANN002, ANN204
        return False


def test_fetch_page_retries_insecure_on_tls_url_error(monkeypatch) -> None:  # noqa: ANN001
    """http 门户 302 到 https 自签：URLError 带证书校验 cause 时用 insecure opener 重抓一次。"""
    seen: list[bool] = []

    class Opener:
        def __init__(self, insecure: bool) -> None:
            self.insecure = insecure

        def open(self, request, timeout=None):  # noqa: ANN001, ANN202
            seen.append(self.insecure)
            if not self.insecure:
                raise urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))
            return _ResponseStub("<html><form>ok</form></html>".encode("utf-8"))

    monkeypatch.setattr(probe, "_build_follow_opener", lambda insecure=False: Opener(insecure))
    html = fixtures.fetch_page("http://10.0.0.1/portal", timeout=1.0)
    assert "form" in html
    assert seen == [False, True]


@pytest.mark.parametrize("url", ["http://10.0.0.1/portal", "https://10.0.0.1/portal"])
def test_fetch_page_reraises_non_tls_url_error_without_retry(url: str, monkeypatch) -> None:  # noqa: ANN001
    """非 TLS 的 URLError（或 https 地址自身的失败）原样抛出，不做第二次尝试。"""
    builds: list[bool] = []

    class Opener:
        def open(self, request, timeout=None):  # noqa: ANN001, ANN202
            raise urllib.error.URLError("connection refused")

    def fake_build(insecure=False):  # noqa: ANN001, ANN202
        builds.append(insecure)
        return Opener()

    monkeypatch.setattr(probe, "_build_follow_opener", fake_build)
    with pytest.raises(urllib.error.URLError):
        fixtures.fetch_page(url, timeout=1.0)
    assert builds == [url.startswith("https")]


# ================================================================ ruijie.py


def test_ruijie_login_send_retries_insecure_after_tls_error(monkeypatch) -> None:  # noqa: ANN001
    """pageInfo 遇自签证书校验失败且 insecure=False → 换 insecure opener 重试并完成登录。"""
    openers: list[bool] = []
    monkeypatch.setattr(
        ruijie,
        "_opener",
        lambda insecure, follow=True, cookies=None: openers.append(bool(insecure)) or object(),
    )
    requests: list[str] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        requests.append(url)
        if len(requests) == 1:
            _raise_tls(ruijie.RuijieError, "连不上门户接口（URLError）")
        if "pageInfo" in url:
            return 200, '{"publicKeyExponent":"","publicKeyModulus":""}', {}
        return 200, '{"result":"success","message":"ok"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, message, _detail = ruijie.login(
        "http://10.0.0.1/eportal/index.jsp",
        "u",
        "p",
        query_string="wlanuserip=1.2.3.4",
        timeout=1.0,
    )
    assert state == "success", message
    assert openers == [False, True]
    assert len(requests) == 3 and "pageInfo" in requests[1] and "method=login" in requests[2]


@pytest.mark.parametrize("case", ["insecure", "non_tls", "stop"])
def test_ruijie_login_send_error_is_not_retried(case: str, monkeypatch) -> None:  # noqa: ANN001
    """send 不重试的条件：显式 insecure / 非 TLS 错误 / stop 已置位 → 原样抛出。"""
    openers: list[bool] = []
    monkeypatch.setattr(
        ruijie,
        "_opener",
        lambda insecure, follow=True, cookies=None: openers.append(bool(insecure)) or object(),
    )
    stop = threading.Event() if case == "stop" else None
    calls: list[int] = []

    def fake_request(opener, url, **kwargs):  # noqa: ANN001, ANN002, ANN003, ANN202
        calls.append(1)
        if case == "stop":
            stop.set()
        if case == "non_tls":
            raise ruijie.RuijieError("连不上门户接口（OSError）")
        _raise_tls(ruijie.RuijieError, "连不上门户接口（URLError）")

    monkeypatch.setattr(ruijie, "_request", fake_request)
    kwargs = {"insecure": True} if case == "insecure" else {}
    with pytest.raises(ruijie.RuijieError):
        ruijie.login(
            "http://10.0.0.1/eportal/index.jsp",
            "u",
            "p",
            query_string="wlanuserip=1.2.3.4",
            stop=stop,
            timeout=1.0,
            **kwargs,
        )
    assert calls == [1]
    assert len(openers) == 1
