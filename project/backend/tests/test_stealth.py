"""隐身层：指纹一致性、抖动、脱敏、临时文件擦除与 Playwright 参数。"""

from __future__ import annotations

from pathlib import Path

import pytest

from campusnet import stealth


def test_profiles_have_coherent_headers() -> None:
    for name in ("chrome", "edge", "firefox"):
        headers = stealth.headers(name)
        ua = headers["User-Agent"]
        assert "Mozilla/5.0" in ua
        assert "Accept-Language" in headers
        assert headers["Sec-Fetch-Mode"] == "navigate"
        if name == "firefox":
            assert "Firefox/" in ua and "sec-ch-ua" not in headers
        else:
            assert "Chrome/" in ua and "sec-ch-ua" in headers
    edge = stealth.headers("edge")
    assert "Edg/" in edge["User-Agent"] and "Microsoft Edge" in edge["sec-ch-ua"]


def test_xhr_headers_mimic_portal_jquery() -> None:
    h = stealth.headers(xhr=True, referer="http://10.0.0.1/eportal/portal/login", origin="http://10.0.0.1")
    assert h["X-Requested-With"] == "XMLHttpRequest"
    assert h["Sec-Fetch-Mode"] == "cors" and h["Sec-Fetch-Dest"] == "empty"
    assert h["Referer"].endswith("/eportal/portal/login")
    assert "Origin" not in h  # GET 不带 Origin
    post = stealth.headers(xhr=True, referer="http://10.0.0.1/", origin="http://10.0.0.1", method="POST")
    assert post["Origin"] == "http://10.0.0.1"


def test_random_profile_is_sticky_within_process() -> None:
    stealth.configure(profile="random")
    first = stealth.user_agent()
    assert first == stealth.user_agent()
    assert first in {p["ua"] for p in stealth.PROFILES.values()}
    stealth.configure(profile="firefox")
    assert "Firefox/" in stealth.user_agent()
    stealth.configure(profile="bogus")
    assert "Firefox/" in stealth.user_agent()


def test_configure_clamps_jitter_and_rejects_unknown_values() -> None:
    stealth.configure(jitter=0.9)
    assert stealth.config()["jitter"] == 0.5
    stealth.configure(jitter=-1)
    assert stealth.config()["jitter"] == 0.0
    stealth.configure(profile="nope", redact=False, mask_network=True)
    cfg = stealth.config()
    assert cfg["profile"] == "chrome" and cfg["redact"] is False and cfg["mask_network"] is True


def test_configure_from_store_reads_settings() -> None:
    class _Store:
        def __init__(self, values):
            self.values = values

        def get_setting(self, key, default=None):
            return self.values.get(key, default)

    stealth.configure_from_store(_Store({
        "stealth_profile": "edge",
        "stealth_jitter_pct": 25,
        "stealth_redact": False,
        "stealth_mask_network": True,
    }))
    cfg = stealth.config()
    assert cfg["profile"] == "edge" and cfg["jitter"] == 0.25
    assert cfg["redact"] is False and cfg["mask_network"] is True

    # 类型不对或读库抛异常都不改当前值，不抛
    stealth.configure_from_store(_Store({"stealth_jitter_pct": True, "stealth_profile": 123}))
    assert stealth.config()["jitter"] == 0.25
    stealth.configure_from_store(None)
    assert stealth.config()["profile"] == "edge"


def test_jitter_delay_bounds_and_zero() -> None:
    values = [stealth.jitter_delay(100.0, 0.15) for _ in range(200)]
    assert all(85.0 <= v <= 115.0 for v in values)
    assert len(set(values)) > 10
    assert stealth.jitter_delay(100.0, 0.0) == 100.0
    assert stealth.jitter_delay(0.0) == 0.0
    # 很小的基数不会抖到 1 秒以下
    assert all(stealth.jitter_delay(0.5, 0.5) >= 1.0 for _ in range(20))


def test_redact_secrets_cipher_keys_urls_headers() -> None:
    text = (
        "login passwd=hunter2 user_account=20240001 token: abc\n"
        "info={SRBX1}QUJDREVGRw== hmd5={MD5}deadbeef\n"
        "Cookie: SESSION=xyz\n"
        "Authorization: Bearer abcdef123456\n"
        "url=http://10.0.0.1/eportal/portal/login?user_account=1&user_pass=x&a=1"
    )
    out = stealth.redact(text, secrets=["hunter2"], mask_network=False)
    for leaked in ("hunter2", "20240001", "abc", "QUJDREVGRw==", "deadbeef", "SESSION=xyz", "abcdef123456"):
        assert leaked not in out, leaked
    assert "passwd=[REDACTED]" in out
    assert "info=[REDACTED]" in out and "{MD5}[REDACTED]" in out
    assert "Cookie: [REDACTED]" in out
    assert "Authorization: [REDACTED]" in out
    assert "/eportal/portal/login?[REDACTED]" in out


def test_redact_network_optional() -> None:
    text = "gateway=192.168.1.1 mac=AA:BB:CC:DD:EE:FF"
    assert "192.168.1.1" in stealth.redact(text)
    masked = stealth.redact(text, mask_network=True)
    assert "192.168.1.1" not in masked and "AA:BB:CC:DD:EE:FF" not in masked
    assert "[IP]" in masked and "[MAC]" in masked


def test_redact_home_directory_and_empty() -> None:
    home = str(Path.home())
    out = stealth.redact(f"file at {home}/x/y", mask_network=False)
    assert home not in out and "~/x/y" in out
    assert stealth.redact("") == ""
    assert stealth.redact(None) == ""  # type: ignore[arg-type]


def test_scrub_respects_redact_switch() -> None:
    stealth.configure(redact=True, mask_network=False)
    assert "passwd=[REDACTED]" in stealth.scrub("passwd=abc")
    stealth.configure(redact=False)
    assert stealth.scrub("passwd=abc") == "passwd=abc"


def test_storage_add_event_scrubs_message(store) -> None:  # noqa: ANN001
    store.add_event("challenge=abc123 info={SRBX1}xyz passwd=secret", level="info")
    msg = store.list_events(limit=1)[0]["message"]
    assert "abc123" not in msg and "xyz" not in msg and "secret" not in msg
    assert "[REDACTED]" in msg


def test_wipe_file_zeroes_then_removes(tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_text("sensitive-data-1234567890", encoding="utf-8")
    assert stealth.wipe_file(target) is True
    assert not target.exists()
    assert stealth.wipe_file(tmp_path / "missing.txt") is True
    a, b = tmp_path / "a.bin", tmp_path / "b.bin"
    a.write_bytes(b"x" * 100)
    b.write_bytes(b"y" * 10)
    assert stealth.wipe_files([a, b]) == 2 and not a.exists() and not b.exists()


def test_playwright_options_and_init_script() -> None:
    stealth.configure(profile="chrome")
    opts = stealth.playwright_context_options()
    assert "Chrome/" in opts["user_agent"]
    assert opts["locale"] == "zh-CN" and opts["timezone_id"] == "Asia/Shanghai"
    assert opts["viewport"]["width"] >= 1024
    assert "extra_http_headers" in opts and "Accept-Language" in opts["extra_http_headers"]
    assert "webdriver" in stealth.PLAYWRIGHT_INIT_SCRIPT
    assert any("AutomationControlled" in a for a in stealth.playwright_launch_args())
    assert "chrome" in stealth.apply_config_to_store_defaults()["profiles"]


def test_opener_headers_minimal() -> None:
    headers = stealth.opener_headers()
    keys = [k for k, _ in headers]
    assert keys == ["User-Agent", "Accept", "Accept-Language"]
    assert stealth.current_user_agent() == stealth.user_agent()


def test_headers_carry_accept_encoding() -> None:
    """浏览器 UA 必须配 Accept-Encoding，否则 urllib 会发 identity 撞上检测规则。"""
    for name in ("chrome", "edge", "firefox"):
        headers = stealth.headers(profile=name)
        assert headers.get("Accept-Encoding") == "gzip, deflate"
        assert "Accept-Encoding" in stealth.headers(profile=name, xhr=True)


def test_scrub_redacts_password_and_user_password() -> None:
    out = stealth.scrub("user_password: hunter2 password=abc123 user_pass=xyz")
    assert "hunter2" not in out and "abc123" not in out and "xyz" not in out
    assert out.count("[REDACTED]") == 3


# ------ review4 security-surface-2 / storage-config-1 ------


def test_redact_quoted_json_keys_and_short_key_names() -> None:
    """security-surface-2：JSON 引号键与 pass/pw/upwd/0mkkey/secretKey 等短键名同样打码。"""
    cases = (
        ('{"token": "TK99"}', "TK99"),
        ('{"passwd": "PW88"}', "PW88"),
        ("{'passwd': 'PW77'}", "PW77"),
        ("?pass=PASS66", "PASS66"),
        ("?upwd=UPWD55", "UPWD55"),
        ("0mkkey=MK44 secretKey=SK33", "SK33"),
        ("session=SESS22 auth=AUTH11 credential=CRED00 key=KEY99", "KEY99"),
    )
    for text, secret in cases:
        out = stealth.redact(text)
        assert secret not in out, text
        assert "REDACTED" in out, text
    # 保留 JSON 引号形态
    assert stealth.redact('{"token":"TK99"}') == '{"token":"[REDACTED]"}'
    assert stealth.redact("{'token': 'TK99'}") == "{'token': '[REDACTED]'}"


def test_storage_add_event_masks_json_quoted_and_short_keys(store) -> None:  # noqa: ANN001
    """security-surface-2：events 落盘时 JSON 引号键与 pass/upwd/secretKey 等同样打码。"""
    store.add_event(
        'resp {"token":"TK99"} ?pass=pw1 ?upwd=up2 0mkkey=mk3 '
        "secretKey=sk4 session=ss5 auth=aa6 credential=cc7 key=kk8"
    )
    msg = store.list_events(limit=1)[0]["message"]
    for leaked in ("TK99", "pw1", "up2", "mk3", "sk4", "ss5", "aa6", "cc7", "kk8"):
        assert leaked not in msg, leaked
    assert "REDACTED" in msg


def test_configure_from_store_tolerates_huge_jitter_pct(store) -> None:  # noqa: ANN001
    """storage-config-1：存量超大整数 stealth_jitter_pct 不能让 configure_from_store 抛 OverflowError。"""
    store.set_setting("stealth_jitter_pct", 10**400)
    stealth.configure(jitter=0.25)
    stealth.configure_from_store(store)  # 不该抛 OverflowError
    assert stealth.config()["jitter"] == 0.25  # 脏值忽略，保持当前值
    assert stealth._jitter_from_percent(10**400) is None
    assert stealth._jitter_from_percent(True) is None
    assert stealth._jitter_from_percent(25) == 0.25
