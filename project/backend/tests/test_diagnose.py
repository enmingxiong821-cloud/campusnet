"""离线原因分层与路径 MTU 探测。"""

from __future__ import annotations

import json

import pytest

from campusnet import diagnose as diag_mod


def test_classify_online_and_env_failures() -> None:
    assert diag_mod.classify("online").cause == diag_mod.CAUSE_ONLINE
    assert diag_mod.classify("unreachable", has_ip=False, gateway="").cause == diag_mod.CAUSE_NO_IP
    assert diag_mod.classify("unreachable", has_ip=True, gateway="").cause == diag_mod.CAUSE_LINK_DOWN
    assert (
        diag_mod.classify("unreachable", has_ip=True, gateway="10.0.0.1", gateway_ok=False).cause
        == diag_mod.CAUSE_GATEWAY_UNREACHABLE
    )


def test_classify_portal_and_dns() -> None:
    base = {"has_ip": True, "gateway": "10.0.0.1", "gateway_ok": True}
    assert diag_mod.classify("portal_page", **base).cause == diag_mod.CAUSE_PORTAL_REQUIRED
    # 审查 ops-platform-13：会话失效分类没有任何调用方能提供 session，已移除；
    # 门户页与重定向一律归 portal_required。
    assert diag_mod.classify("redirected", **base).cause == diag_mod.CAUSE_PORTAL_REQUIRED
    assert diag_mod.classify("captive_unknown", **base).cause == diag_mod.CAUSE_CAPTIVE_UNKNOWN
    assert diag_mod.classify("unreachable", dns_ok=False, **base).cause == diag_mod.CAUSE_DNS_FAILURE
    assert diag_mod.classify("unreachable", dns_ok=True, **base).cause == diag_mod.CAUSE_PROBE_UNREACHABLE
    assert diag_mod.classify("weird", **base).cause == diag_mod.CAUSE_UNKNOWN


def test_session_expired_dead_branch_removed() -> None:
    """审查 ops-platform-13：未接线的 auth_session_expired 不再对外宣称。"""
    assert not hasattr(diag_mod, "CAUSE_SESSION_EXPIRED")
    assert "auth_session_expired" not in diag_mod.CAUSES


def test_mtu_probe_rejects_bad_target() -> None:
    assert diag_mod.mtu_probe("1.1.1.1; rm -rf /")["ok"] is False
    assert diag_mod.mtu_probe("")["ok"] is False


def test_mtu_probe_binary_search(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[int] = []

    def fake_ping(target: str, payload: int, timeout_s: float) -> bool:
        seen.append(payload)
        return payload <= 1400 - 28

    monkeypatch.setattr(diag_mod, "_ping_ok", fake_ping)
    result = diag_mod.mtu_probe("10.0.0.1")
    assert result["ok"] and result["mtu"] == 1400 and result["payload"] == 1372
    assert len(seen) < 15, "二分应是对数级探测"


def test_mtu_probe_min_packet_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "_ping_ok", lambda *_a: False)
    result = diag_mod.mtu_probe("10.0.0.1")
    assert result["ok"] is False and result["mtu"] is None


def test_diagnose_with_injected_status(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(
        diag_mod.quality, "ping_stats", lambda *_a, **_k: {"sent": 1, "received": 1}
    )
    result = diag_mod.diagnose(status="portal_page", detail="login page")
    assert result.cause == diag_mod.CAUSE_PORTAL_REQUIRED
    assert result.evidence["local_ip"] == "10.0.0.5"


def test_diagnose_with_mtu_and_no_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "")
    result = diag_mod.diagnose(status="online", with_mtu=True)
    assert result.cause == diag_mod.CAUSE_ONLINE
    assert result.mtu is not None and result.mtu["ok"] is False


def test_diagnose_uses_probe_result(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(
        diag_mod.quality, "ping_stats", lambda *_a, **_k: {"sent": 1, "received": 1}
    )

    class _Probe:
        status = "portal_page"
        detail = "captive"

    monkeypatch.setattr(diag_mod.probe_mod, "probe_configured", lambda *_a, **_k: _Probe())
    result = diag_mod.diagnose("http://10.0.0.1/probe")
    assert result.cause == diag_mod.CAUSE_PORTAL_REQUIRED


def test_cli_diagnose_json(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from campusnet import cli

    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "")
    monkeypatch.setattr(diag_mod, "probe_mod", diag_mod.probe_mod)
    monkeypatch.setattr(
        diag_mod.probe_mod,
        "probe_any",
        lambda **_k: type("P", (), {"status": "unreachable", "detail": "x"})(),
    )
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "")
    assert cli.main(["diagnose", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["cause"] == diag_mod.CAUSE_NO_IP


def test_local_ipv4_handles_socket_error(monkeypatch: pytest.MonkeyPatch) -> None:
    class _BoomSocket:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def connect(self, _addr):
            raise OSError("no route")
    monkeypatch.setattr(diag_mod.socket, "socket", lambda *_a, **_k: _BoomSocket())
    assert diag_mod.local_ipv4() == ""


def test_ping_ok_platform_commands(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = []
    class _Done:
        returncode = 0

    def fake_run(cmd, **kwargs):
        seen.append((cmd, kwargs.get("timeout")))
        return _Done()

    monkeypatch.setattr(diag_mod.subprocess, "run", fake_run)
    for system in ("Windows", "Darwin", "Linux"):
        monkeypatch.setattr(diag_mod.platform, "system", lambda s=system: s)
        assert diag_mod._ping_ok("10.0.0.1", 1472, 1.0) is True
    assert seen[0][0][0] == "ping" and "-f" in seen[0][0] and "-l" in seen[0][0]
    assert "-D" in seen[1][0]
    assert "-M" in seen[2][0] and "do" in seen[2][0]


def test_ping_ok_handles_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod.platform, "system", lambda: "Linux")
    def boom(*_a, **_k):
        raise OSError("ping missing")
    monkeypatch.setattr(diag_mod.subprocess, "run", boom)
    assert diag_mod._ping_ok("10.0.0.1", 64, 1.0) is False


def test_mtu_probe_low_high_swapped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "_ping_ok", lambda *_a: True)
    result = diag_mod.mtu_probe("10.0.0.1", low=1500, high=576)
    assert result["ok"] and result["mtu"] == 1500


def test_diagnose_unreachable_checks_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(diag_mod.quality, "ping_stats", lambda *_a, **_k: {"sent": 1, "received": 1})
    monkeypatch.setattr(diag_mod.quality, "dns_lookup_ms", lambda: None)
    result = diag_mod.diagnose(status="unreachable")
    assert result.cause == diag_mod.CAUSE_DNS_FAILURE


def test_diagnose_mtu_with_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(diag_mod.quality, "ping_stats", lambda *_a, **_k: {"sent": 1, "received": 1})
    monkeypatch.setattr(diag_mod, "mtu_probe", lambda target: {"ok": True, "target": target, "mtu": 1500})
    result = diag_mod.diagnose(status="online", with_mtu=True, mtu_target="10.0.0.1")
    assert result.mtu and result.mtu["mtu"] == 1500


def test_ping_ok_passes_create_no_window_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    """审查 P2-61：pythonw 宿主下 ping 子进程不能弹控制台窗口。"""
    seen: dict = {}

    class _Done:
        returncode = 0

    def fake_run(cmd, **kwargs):  # noqa: ANN001, ANN003, ANN202
        seen.update(kwargs)
        return _Done()

    monkeypatch.setattr(diag_mod, "_no_window_flags", lambda: 0x08000000)
    monkeypatch.setattr(diag_mod.subprocess, "run", fake_run)
    assert diag_mod._ping_ok("10.0.0.1", 64, 1.0) is True
    assert seen.get("creationflags") == 0x08000000


def test_diagnose_tun_takeover_reports_physical_egress(monkeypatch: pytest.MonkeyPatch) -> None:
    """默认路由被 Clash TUN 接管时，证据里报物理出口而不是 198.18.0.1。"""
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "198.18.0.1")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "198.18.0.2")
    monkeypatch.setattr(diag_mod.quality, "ping_stats", lambda *_a, **_k: {"sent": 1, "received": 1})
    monkeypatch.setattr(diag_mod, "_physical_egress", lambda: ("10.128.228.108", "10.128.0.1"))
    result = diag_mod.diagnose(status="online")
    assert result.cause == diag_mod.CAUSE_ONLINE
    assert result.evidence["local_ip"] == "10.128.228.108"
    assert result.evidence["gateway"] == "10.128.0.1"
    assert result.evidence["tun_gateway"] == "198.18.0.2"


def test_diagnose_tun_takeover_with_physical_gateway_marks_fake_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    """quality.default_gateway() 跳过 TUN 网关后（直接给物理网关），fake 的是 ip 本身：
    tun_gateway 记 198.18.0.1，不能把物理网关误标成 TUN 网关。"""
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "198.18.0.1")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "10.128.0.1")
    monkeypatch.setattr(diag_mod.quality, "ping_stats", lambda *_a, **_k: {"sent": 1, "received": 1})
    monkeypatch.setattr(diag_mod, "_physical_egress", lambda: ("10.128.228.108", "10.128.0.1"))
    result = diag_mod.diagnose(status="online")
    assert result.evidence["local_ip"] == "10.128.228.108"
    assert result.evidence["gateway"] == "10.128.0.1"
    assert result.evidence["tun_gateway"] == "198.18.0.1"


def test_diagnose_without_tun_keeps_evidence_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(diag_mod, "local_ipv4", lambda: "10.0.0.5")
    monkeypatch.setattr(diag_mod.quality, "default_gateway", lambda: "10.0.0.1")
    monkeypatch.setattr(diag_mod.quality, "ping_stats", lambda *_a, **_k: {"sent": 1, "received": 1})
    result = diag_mod.diagnose(status="online")
    assert "tun_gateway" not in result.evidence
