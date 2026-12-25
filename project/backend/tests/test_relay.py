"""WOL 中继：客户端 + 服务端（本地回环，不触网、不发真广播）。"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from campusnet import relay

TOKEN = "t" * 32
MAC = "AA:BB:CC:DD:EE:FF"


@pytest.fixture()
def relay_server(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    calls: list[tuple[str, str, int]] = []

    def fake_wake(mac: str, broadcast: str, port: int) -> str:
        calls.append((mac, broadcast, port))
        return f"{broadcast}:{port}"

    monkeypatch.setattr("campusnet.relay.power.wake", fake_wake)
    httpd = relay.make_server("127.0.0.1", 0, TOKEN, (MAC,))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}", calls
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def test_normalize_mac() -> None:
    assert relay.normalize_mac("aa-bb-cc-dd-ee-ff") == MAC
    with pytest.raises(relay.RelayError):
        relay.normalize_mac("AA:BB")


def test_client_wakes_and_passes_params(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    result = relay.wake_via_relay(url, MAC.lower(), TOKEN, broadcast="255.255.255.255", port=7)
    assert result["ok"] is True and result["mac"] == MAC
    assert calls == [(MAC, "255.255.255.255", 7)]


def test_client_rejects_wrong_token_and_mac(relay_server) -> None:  # noqa: ANN001
    url, calls = relay_server
    with pytest.raises(relay.RelayError) as exc:
        relay.wake_via_relay(url, MAC, "bad")
    assert "令牌" in str(exc.value)
    with pytest.raises(relay.RelayError) as exc:
        relay.wake_via_relay(url, "11:22:33:44:55:66", TOKEN)
    assert "白名单" in str(exc.value)
    assert calls == []


def test_client_rejects_bad_broadcast_and_url(relay_server) -> None:  # noqa: ANN001
    url, _ = relay_server
    with pytest.raises(relay.RelayError) as exc:
        relay.wake_via_relay(url, MAC, TOKEN, broadcast="8.8.8.8")
    assert "广播" in str(exc.value)
    with pytest.raises(relay.RelayError):
        relay.wake_via_relay("ftp://x", MAC, TOKEN)


def test_health_is_public(relay_server) -> None:  # noqa: ANN001
    url, _ = relay_server
    with urllib.request.urlopen(url + "/healthz", timeout=5) as resp:
        data = json.loads(resp.read().decode())
    assert data["ok"] is True and data["service"] == "campusnet-wol-relay"


def test_make_server_requires_token() -> None:
    with pytest.raises(relay.RelayError):
        relay.make_server("127.0.0.1", 0, "")


def test_unknown_path_404(relay_server) -> None:  # noqa: ANN001
    url, _ = relay_server
    try:
        urllib.request.urlopen(url + "/nope", timeout=5)
    except urllib.error.HTTPError as exc:
        assert exc.code == 404
    else:  # pragma: no cover
        raise AssertionError("应返回 404")
