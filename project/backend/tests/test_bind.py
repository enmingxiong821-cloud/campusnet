"""网卡绑定：解析、源地址 Handler、上下文传播。"""

from __future__ import annotations

import urllib.request

import pytest

from campusnet import bind as bind_mod


def test_empty_interface_means_default_route() -> None:
    assert bind_mod.resolve("") == ("", "default")
    assert bind_mod.resolve("   ") == ("", "default")
    assert bind_mod.describe("") == {
        "interface": "",
        "ip": "",
        "detail": "default",
        "error": "",
    }


def test_literal_ipv4_is_used_directly() -> None:
    assert bind_mod.resolve("203.0.113.7") == ("203.0.113.7", "literal")


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.1.1", "0.0.0.0"])
def test_unusable_literal_is_rejected(address: str) -> None:
    with pytest.raises(bind_mod.BindError):
        bind_mod.resolve(address)


def test_malformed_ip_like_string_is_rejected() -> None:
    """三段点分地址看着像 IP，不能退化成网卡名去撞。"""
    with pytest.raises(bind_mod.BindError, match="不是可用"):
        bind_mod.resolve("10.0.0.999")


def test_interface_exact_and_substring_match(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        bind_mod.access,
        "local_ipv4_addresses",
        lambda platform=None: [
            ("以太网 2", "10.1.0.5"),
            ("WLAN", "10.2.0.5"),
        ],
    )
    assert bind_mod.resolve("以太网 2") == ("10.1.0.5", "interface:以太网 2")
    assert bind_mod.resolve("WLAN") == ("10.2.0.5", "interface:WLAN")
    assert bind_mod.resolve("以太") == ("10.1.0.5", "interface:以太网 2")
    assert bind_mod.resolve("wlan") == ("10.2.0.5", "interface:WLAN")


def test_interface_exact_match_beats_substring(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        bind_mod.access,
        "local_ipv4_addresses",
        lambda platform=None: [
            ("以太网 2 虚拟", "10.1.0.9"),
            ("以太网 2", "10.1.0.5"),
        ],
    )
    assert bind_mod.resolve("以太网 2")[0] == "10.1.0.5"


def test_missing_interface_lists_candidates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        bind_mod.access,
        "local_ipv4_addresses",
        lambda platform=None: [("WLAN", "10.2.0.5")],
    )
    with pytest.raises(bind_mod.BindError, match="WLAN"):
        bind_mod.resolve("以太网 9")


def test_unusable_interface_address_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        bind_mod.access,
        "local_ipv4_addresses",
        lambda platform=None: [("坏网卡", "169.254.10.10")],
    )
    with pytest.raises(bind_mod.BindError, match="不可用于绑定"):
        bind_mod.resolve("坏网卡")


def test_describe_returns_error_instead_of_raising(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        bind_mod.access,
        "local_ipv4_addresses",
        lambda platform=None: [],
    )
    info = bind_mod.describe("不存在")
    assert info["ip"] == ""
    assert info["detail"] == "error"
    assert "找不到网卡" in info["error"]


def test_using_restores_previous_binding() -> None:
    assert bind_mod.current() == ""
    with bind_mod.using("10.0.0.5"):
        assert bind_mod.current() == "10.0.0.5"
        with bind_mod.using("10.0.0.6"):
            assert bind_mod.current() == "10.0.0.6"
        assert bind_mod.current() == "10.0.0.5"
    assert bind_mod.current() == ""


def test_http_handler_passes_source_address(monkeypatch: pytest.MonkeyPatch) -> None:
    handler, _ = bind_mod.handlers()
    captured: dict[str, object] = {}

    def fake_do_open(http_class, req, **kwargs):  # noqa: ANN001
        captured["class"] = http_class
        captured["kwargs"] = kwargs
        return "sentinel"

    monkeypatch.setattr(handler, "do_open", fake_do_open)
    request = urllib.request.Request("http://example.invalid/")
    with bind_mod.using("10.0.0.5"):
        assert handler.http_open(request) == "sentinel"
    assert captured["kwargs"] == {"source_address": ("10.0.0.5", 0)}


def test_http_handler_without_binding_has_no_source_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler, _ = bind_mod.handlers()
    captured: dict[str, object] = {}
    monkeypatch.setattr(
        handler,
        "do_open",
        lambda http_class, req, **kwargs: captured.update(kwargs) or "sentinel",
    )
    handler.http_open(urllib.request.Request("http://example.invalid/"))
    assert captured == {}


def test_https_handler_passes_context_and_source(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel_context = object()
    _, handler = bind_mod.handlers(sentinel_context)
    captured: dict[str, object] = {}
    monkeypatch.setattr(
        handler,
        "do_open",
        lambda http_class, req, **kwargs: captured.update(kwargs) or "sentinel",
    )
    with bind_mod.using("10.0.0.8"):
        handler.https_open(urllib.request.Request("https://example.invalid/"))
    assert captured == {
        "context": sentinel_context,
        "source_address": ("10.0.0.8", 0),
    }
