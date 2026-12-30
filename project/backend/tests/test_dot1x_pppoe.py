"""802.1X（dot1x.py）+ PPPoE（pppoe.py）与 portal.login 分派测试。"""

from __future__ import annotations

import ctypes
import os
import xml.etree.ElementTree as ET
from ctypes import wintypes
from types import SimpleNamespace

import pytest
from campusnet import cli, dot1x, portal, pppoe
from campusnet.probe import ProbeResult
from campusnet.storage import Account


def _online(url: str = "http://p") -> ProbeResult:
    return ProbeResult(True, "online", "ok", url)


def _offline(url: str = "http://p") -> ProbeResult:
    return ProbeResult(False, "redirected", "portal", url)


_REAL_WINDOWS_ONLY = pppoe._windows_only


@pytest.fixture(autouse=True)
def _pretend_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """测试在 Linux CI 上也跑：把平台判断钉成 Windows，免得 _windows_only 短路。"""
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(pppoe, "_windows_only", lambda: (True, ""))


# ---------------------------------------------------------------- dot1x XML


def test_lan_profile_xml_is_valid_peap_mschapv2() -> None:
    xml = dot1x.lan_profile_xml()
    root = ET.fromstring(xml)  # 必须是良构 XML，netsh 才会收
    assert root.tag.endswith("LANProfile")
    assert "<OneXEnabled>true</OneXEnabled>" in xml
    assert "<eapCommon:Type>25</eapCommon:Type>" in xml  # 外层 PEAP
    assert "<baseEap:Type>26</baseEap:Type>" in xml  # 内层 MSCHAPv2
    assert dot1x._NS_PEAP_V1 in xml and dot1x._NS_MSCHAPV2 in xml


def test_lan_profile_trust_any_switch() -> None:
    trusting = dot1x.lan_profile_xml(trust_any=True)
    strict = dot1x.lan_profile_xml(trust_any=False)
    assert "<msPeap:DisableUserPromptForServerValidation>true</msPeap:DisableUserPromptForServerValidation>" in trusting
    assert "<msPeap:DisableUserPromptForServerValidation>false</msPeap:DisableUserPromptForServerValidation>" in strict


def test_wlan_profile_xml_hex_and_escape() -> None:
    xml = dot1x.wlan_profile_xml("校园&网")
    root = ET.fromstring(xml)
    assert root.tag.endswith("WLANProfile")
    # netsh 只认 authentication=WPA2 + useOneX=true；写 WPA2-Enterprise 会 0x80001
    assert "<authentication>WPA2</authentication>" in xml and "<useOneX>true</useOneX>" in xml
    assert "WPA2-Enterprise" not in xml
    assert "校园&amp;网" in xml
    assert "校园&网".encode("utf-8").hex().upper() in xml


def test_wlan_profile_xml_profile_name_sets_xml_name() -> None:
    """审查 login-protocols-10：<name> 用配置名，SSID 仍写 SSIDConfig。"""
    xml = dot1x.wlan_profile_xml("eduroam", profile_name="校园 802.1X")
    root = ET.fromstring(xml)
    ns = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}
    assert root.tag.endswith("WLANProfile")
    assert root.find("w:name", ns).text == "校园 802.1X"
    assert root.find("w:SSIDConfig/w:SSID/w:name", ns).text == "eduroam"


def test_wlan_profile_rejects_empty_ssid() -> None:
    with pytest.raises(ValueError):
        dot1x.wlan_profile_xml("   ")


def test_eap_userdata_xml_escapes_credentials() -> None:
    xml = dot1x.eap_userdata_xml("u<1>", "p&w", domain="d\"m")
    root = ET.fromstring(xml)
    assert root.tag.endswith("EapHostUserCredentials")
    assert "u&lt;1&gt;" in xml
    assert "p&amp;w" in xml
    assert "<msChapV2:Username>u&lt;1&gt;</msChapV2:Username>" in xml
    assert "BaseEapMethodUserCredentials" in xml
    assert "<baseEap:Type>25</baseEap:Type>" in xml and "<baseEap:Type>26</baseEap:Type>" in xml


# ---------------------------------------------------------------- dot1x 执行


def test_connect_lan_runs_three_steps_and_cleans_temp(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    paths: list[str] = []

    def fake_run(args, timeout=15.0):  # noqa: ANN001, ANN201
        calls.append(list(args))
        for item in args:
            if item.startswith("filename="):
                paths.append(item.split("=", 1)[1])
        return True, "确定。"

    monkeypatch.setattr(dot1x, "_run_netsh", fake_run)
    ok, out = dot1x.connect_lan("以太网", username="学号", password="pw")
    assert ok is True and "重连" in out
    assert [c[1:3] for c in calls] == [["lan", "add"], ["lan", "set"], ["lan", "reconnect"]]
    assert calls[0][3] == "profile" and calls[1][3] == "eapuserdata"
    assert any("interface=以太网" in c for c in calls[0])
    assert paths[0].endswith("campusnet.xml") and paths[1].endswith("eapuserdata.xml")
    assert all(not os.path.exists(p) for p in paths)  # 临时目录已删
    # 凭据 XML 没进命令参数（只走文件）；跳过 filename= 的临时路径——
    # mkdtemp 的随机后缀偶尔会拼出 "pw"，曾让 Linux CI 偶发失败。
    joined = " ".join(" ".join(item for item in c if not item.startswith("filename=")) for c in calls)
    assert "pw" not in joined


def test_connect_lan_without_credentials_skips_eapuserdata(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []
    monkeypatch.setattr(dot1x, "_run_netsh", lambda args, timeout=15.0: (calls.append(list(args)) or (True, "")))
    ok, _ = dot1x.connect_lan("以太网")
    assert ok is True
    assert [c[1:3] for c in calls] == [["lan", "add"], ["lan", "reconnect"]]


def test_connect_lan_stops_when_add_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args, timeout=15.0):  # noqa: ANN001, ANN201
        calls.append(list(args))
        return False, "需要提升"

    monkeypatch.setattr(dot1x, "_run_netsh", fake_run)
    ok, out = dot1x.connect_lan("以太网", username="u", password="p")
    assert ok is False and "需要提升" in out
    assert len(calls) == 1


def test_connect_wlan_adds_profile_then_connects(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(args, timeout=15.0):  # noqa: ANN001, ANN201
        calls.append(list(args))
        return True, "确定。"

    monkeypatch.setattr(dot1x, "_run_netsh", fake_run)
    ok, out = dot1x.connect_wlan("eduroam")
    assert ok is True and "配置已添加" in out
    assert calls[0][1:4] == ["wlan", "add", "profile"]
    assert "user=current" in calls[0]
    assert calls[1][1:] == ["wlan", "connect", "name=eduroam", "ssid=eduroam"]


def test_connect_wlan_add_failure_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dot1x, "_run_netsh", lambda args, timeout=15.0: (False, "拒绝访问"))
    ok, out = dot1x.connect_wlan("eduroam")
    assert ok is False and "拒绝访问" in out


def test_connect_wlan_profile_name_matches_xml_and_uses_safe_filename(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """审查 login-protocols-10/11：配置名进 XML <name>，临时文件用固定安全名。"""
    seen: dict[str, object] = {}

    def fake_temp(xml_text, filename, build_args, timeout=15.0):  # noqa: ANN001, ANN201
        seen["xml"] = xml_text
        seen["filename"] = filename
        seen["add_args"] = build_args("C:/tmp/" + filename)
        return True, "确定。"

    def fake_run(args, timeout=15.0):  # noqa: ANN001, ANN201
        seen.setdefault("calls", []).append(list(args))
        return True, "确定。"

    def fake_userdata(profile, xml, all_users=False):  # noqa: ANN001, ANN201
        seen["userdata"] = profile
        return True, "已写入"

    monkeypatch.setattr(dot1x, "_run_with_temp_xml", fake_temp)
    monkeypatch.setattr(dot1x, "_run_netsh", fake_run)
    monkeypatch.setattr(dot1x, "_wlan_set_eap_userdata", fake_userdata)
    ok, _ = dot1x.connect_wlan(
        "Campus/2.4G",
        profile_name="校园 802.1X",
        username="学号",
        password="pw",
    )
    assert ok is True
    assert seen["filename"] == "wlanprofile.xml"
    assert "<name>校园 802.1X</name>" in str(seen["xml"])
    assert seen["userdata"] == "校园 802.1X"
    calls = seen["calls"]
    assert isinstance(calls, list)
    assert calls[-1][1:] == ["wlan", "connect", "name=校园 802.1X", "ssid=Campus/2.4G"]


def test_add_lan_profile_sanitizes_profile_filename(monkeypatch: pytest.MonkeyPatch) -> None:
    """SSID/配置名含 / : 或 .. 时文件名要清洗，不能写失败或逃出临时目录。"""
    seen: dict[str, str] = {}

    def fake_temp(xml_text, filename, build_args, timeout=15.0):  # noqa: ANN001, ANN201
        seen["filename"] = filename
        return True, "确定。"

    monkeypatch.setattr(dot1x, "_run_with_temp_xml", fake_temp)
    ok, _ = dot1x.add_lan_profile("以太网", "Campus/2.4G")
    assert ok is True
    assert seen["filename"] == "Campus_2.4G.xml"
    ok, _ = dot1x.add_lan_profile("以太网", "../x")
    assert ok is True
    name = seen["filename"]
    assert "/" not in name and "\\" not in name and ".." not in name
    assert name not in ("", ".xml") and name.endswith(".xml")


def test_dot1x_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (False, "仅支持 Windows"))
    ok, out = dot1x.connect_lan("eth0")
    assert ok is False and "Windows" in out
    ok, out = dot1x.connect_wlan("eduroam")
    assert ok is False and "Windows" in out


# ---------------------------------------------------------------- pppoe


def test_pppoe_dial_and_disconnect_args(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(args, timeout):  # noqa: ANN001, ANN201
        seen.append(list(args))
        return True, "已成功连接"

    monkeypatch.setattr(pppoe, "_run", fake_run)
    ok, out = pppoe.dial("校园宽带", "学号", "pw")
    assert ok is True and "已成功连接" in out
    ok, _ = pppoe.disconnect("校园宽带")
    assert ok is True
    assert seen == [
        ["rasdial", "校园宽带", "学号", "pw"],
        ["rasdial", "校园宽带", "/disconnect"],
    ]


def test_pppoe_dial_validates_arguments() -> None:
    ok, out = pppoe.dial("", "u", "p")
    assert ok is False and "连接名" in out
    ok, out = pppoe.dial("宽带", "", "p")
    assert ok is False and "账号" in out
    ok, out = pppoe.disconnect("")
    assert ok is False and "连接名" in out


def test_pppoe_parse_status_and_status(monkeypatch: pytest.MonkeyPatch) -> None:
    assert pppoe.parse_status("没有连接。\n命令已完成。") is False
    assert pppoe.parse_status("No connections") is False
    assert pppoe.parse_status("") is False
    assert pppoe.parse_status("已连接\n    名称: 宽带连接") is True

    monkeypatch.setattr(pppoe, "_run", lambda args, timeout: (True, "没有连接。"))
    info = pppoe.status()
    assert info["ok"] is True and info["connected"] is False

    monkeypatch.setattr(pppoe, "_run", lambda args, timeout: (True, "已连接\n宽带连接"))
    info = pppoe.status()
    assert info["connected"] is True


def test_pppoe_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pppoe, "_windows_only", lambda: (False, "仅支持 Windows"))
    assert pppoe.dial("宽带", "u", "p")[0] is False
    assert pppoe.status()["ok"] is False


# ---------------------------------------------------------------- portal.login 分派


def _acc(**kw) -> Account:  # noqa: ANN003
    base = dict(name="测试", portal_url="", probe_url="http://p", username="学号", password="pw")
    base.update(kw)
    return Account(**base)


def test_login_dispatches_to_pppoe(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict = {}

    def fake_dial(name, username, password):  # noqa: ANN001, ANN201
        calls.update(name=name, username=username, password=password)
        return True, "已成功连接"

    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(pppoe, "dial_or_create", fake_dial)
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, **_k: _online(url))
    acc = _acc(login_mode="pppoe", extra_fields={"pppoe_name": "校园宽带"})
    result = portal.login(acc)
    assert result.ok and result.state == "success"
    assert calls == {"name": "校园宽带", "username": "学号", "password": "pw"}


def test_login_pppoe_failure_691_is_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(pppoe, "dial_or_create", lambda n, u, p: (False, "错误 691: 因为用户名和/或密码..."))
    result = portal.login(_acc(name="宽带", login_mode="pppoe"))
    assert result.ok is False and result.state == "failed" and result.terminal is True

    monkeypatch.setattr(pppoe, "dial_or_create", lambda n, u, p: (False, "错误 623: 找不到电话簿条目"))
    result = portal.login(_acc(name="宽带", login_mode="pppoe"))
    assert result.ok is False and result.terminal is False


def test_login_pppoe_dialled_but_probe_still_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(pppoe, "dial_or_create", lambda n, u, p: (True, "已成功连接"))
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, **_k: _offline(url))
    result = portal.login(_acc(name="宽带", login_mode="pppoe"))
    assert result.state == "success" and "复检未放行" in result.message


def test_login_dispatches_to_dot1x_lan(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict = {}

    def fake_connect_lan(interface, **kw):  # noqa: ANN001, ANN201
        calls.update(interface=interface, **kw)
        return True, "ok"

    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(dot1x, "connect_lan", fake_connect_lan)
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, **_k: _online(url))
    acc = _acc(login_mode="dot1x", extra_fields={"dot1x_interface": "以太网", "dot1x_domain": "corp"})
    result = portal.login(acc)
    assert result.ok and result.state == "success"
    assert calls["interface"] == "以太网"
    assert calls["username"] == "学号" and calls["password"] == "pw" and calls["domain"] == "corp"
    assert calls["profile_name"] == "campusnet"


def test_login_dot1x_defaults_interface_and_wlan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, **_k: _online(url))
    monkeypatch.setattr(portal, "_default_dot1x_interface", lambda: "以太网")
    seen: list[str] = []
    monkeypatch.setattr(
        dot1x, "connect_lan", lambda interface, **kw: (seen.append(interface) or (True, "ok"))
    )
    portal.login(_acc(login_mode="dot1x"))
    assert seen == ["以太网"]

    wlan_seen: list[tuple] = []

    def fake_wlan(ssid, **kw):  # noqa: ANN001, ANN201
        wlan_seen.append((ssid, kw))
        return True, "ok"

    monkeypatch.setattr(dot1x, "connect_wlan", fake_wlan)
    portal.login(_acc(login_mode="dot1x", extra_fields={"dot1x_ssid": "eduroam"}))
    assert wlan_seen[0][0] == "eduroam"
    # 无线也要把账号密码带进去，才能写 EAP 凭据（不只写配置）
    assert wlan_seen[0][1]["username"] == "学号" and wlan_seen[0][1]["password"] == "pw"


def test_login_dot1x_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(dot1x, "connect_lan", lambda interface, **kw: (False, "需要提升"))
    result = portal.login(_acc(login_mode="dot1x", extra_fields={"dot1x_interface": "以太网"}))
    assert result.ok is False and result.state == "failed" and "需要提升" in result.detail


def test_default_dot1x_interface_prefers_wired(monkeypatch: pytest.MonkeyPatch) -> None:
    from campusnet import access as access_mod

    monkeypatch.setattr(
        access_mod, "physical_ipv4_addresses", lambda: [("WLAN", "10.0.0.9"), ("以太网", "10.0.0.8")]
    )
    assert portal._default_dot1x_interface() == "以太网"
    monkeypatch.setattr(access_mod, "physical_ipv4_addresses", lambda: [])
    assert portal._default_dot1x_interface() == ""


# ---------------------------------------------------------------- CLI


def test_cli_pppoe_status_and_dial(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(pppoe, "status", lambda: {"ok": True, "connected": False, "raw": "没有连接。"})
    rc = cli.main(["pppoe", "--status"])
    assert rc == 0 and "没有已连接的宽带连接" in capsys.readouterr().out

    seen: dict = {}

    def fake_dial(name, user, password):  # noqa: ANN001, ANN201
        seen.update(name=name, user=user, password=password)
        return True, "已成功连接"

    monkeypatch.setattr(pppoe, "dial_or_create", fake_dial)
    rc = cli.main(["pppoe", "--name", "宽带", "--user", "学号", "--password", "pw"])
    out = capsys.readouterr().out
    assert rc == 0 and "成功" in out
    assert seen == {"name": "宽带", "user": "学号", "password": "pw"}

    monkeypatch.setattr(pppoe, "disconnect", lambda name: (True, "已断开"))
    rc = cli.main(["pppoe", "--name", "宽带", "--disconnect"])
    assert rc == 0 and "已断开" in capsys.readouterr().out


def test_cli_dot1x_status_lan_and_wlan(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    monkeypatch.setattr(dot1x, "lan_interfaces", lambda: (True, "有线接口 以太网"))
    rc = cli.main(["dot1x", "--status"])
    assert rc == 0 and "以太网" in capsys.readouterr().out

    seen: dict = {}

    def fake_lan(interface, **kw):  # noqa: ANN001, ANN201
        seen.update(interface=interface, **kw)
        return True, "重连: 确定。"

    monkeypatch.setattr(dot1x, "connect_lan", fake_lan)
    rc = cli.main(["dot1x", "--lan", "以太网", "--user", "学号", "--password", "pw"])
    assert rc == 0 and "已连接" in capsys.readouterr().out
    assert seen["interface"] == "以太网" and seen["username"] == "学号" and seen["profile_name"] == "campusnet"

    monkeypatch.setattr(dot1x, "connect_wlan", lambda ssid, **kw: (True, "配置已添加"))
    rc = cli.main(["dot1x", "--wlan", "eduroam"])
    assert rc == 0 and "配置已添加" in capsys.readouterr().out

    rc = cli.main(["dot1x"])
    assert rc == 2


def test_cli_add_accepts_link_modes_without_portal(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture
) -> None:  # noqa: ANN001
    db = tmp_path / "cli.db"
    monkeypatch.setenv("CAMPUSNET_DB", str(db))
    rc = cli.main([
        "add", "--name", "宿舍宽带", "--login-mode", "pppoe",
        "--username", "学号", "--password", "pw", "--pppoe-name", "校园宽带",
    ])
    assert rc == 0 and "已添加账号" in capsys.readouterr().out
    from campusnet.storage import Store

    acc = Store(db).list_accounts()[0]
    assert acc.login_mode == "pppoe" and acc.extra_fields.get("pppoe_name") == "校园宽带"


def test_server_payload_accepts_link_modes_without_portal() -> None:
    from campusnet import server

    acc = server._account_from_payload({
        "name": "宿舍宽带", "login_mode": "pppoe", "username": "学号", "password": "pw",
        "extra_fields": {"pppoe_name": "宽带连接"},
    })
    assert acc.login_mode == "pppoe" and acc.portal_url == ""
    assert acc.extra_fields == {"pppoe_name": "宽带连接"}

    acc = server._account_from_payload({
        "name": "802.1X", "login_mode": "dot1x", "username": "学号", "password": "pw",
    })
    assert acc.login_mode == "dot1x"

    with pytest.raises(server.ApiError):
        server._account_from_payload({"name": "门户", "login_mode": "http", "username": "u", "password": "p"})
    with pytest.raises(server.ApiError):
        server._account_from_payload({"name": "坏", "login_mode": "nope", "portal_url": "http://x"})


# ---------------------------------------------------------------- 无线 802.1X 凭据注入


def test_set_wlan_userdata_validates_and_passes_xml(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (False, "仅支持 Windows"))
    ok, out = dot1x.set_wlan_userdata("p", "u", "pw")
    assert ok is False and "Windows" in out

    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    assert dot1x.set_wlan_userdata("", "u", "pw")[0] is False
    assert dot1x.set_wlan_userdata("p", "", "pw")[0] is False

    seen: dict = {}

    def fake_set(profile, xml, all_users=False):  # noqa: ANN001, ANN201
        seen.update(profile=profile, xml=xml, all_users=all_users)
        return True, "ok"

    monkeypatch.setattr(dot1x, "_wlan_set_eap_userdata", fake_set)
    ok, _ = dot1x.set_wlan_userdata("p", "学号", "pw", domain="corp", all_users=True)
    assert ok is True
    assert seen["profile"] == "p" and seen["all_users"] is True
    assert "<msChapV2:Username>学号</msChapV2:Username>" in seen["xml"]
    assert "<msChapV2:Password>pw</msChapV2:Password>" in seen["xml"]
    assert "<msChapV2:LogonDomain>corp</msChapV2:LogonDomain>" in seen["xml"]


def test_wlan_set_eap_userdata_non_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dot1x.os, "name", "posix")
    ok, out = dot1x._wlan_set_eap_userdata("p", "<x/>")
    assert ok is False and "Windows" in out


# ---------------------------------------------------------------- WLAN API 假对象（审查 P2-45）


class _FakeWlanApi:
    """假 wlanapi：按配置返回错误码，记录句柄/内存释放，验证 ctypes 结构体读写。"""

    def __init__(self, *, items: int = 1, open_rc: int = 0, enum_rc: int = 0, set_rc: int = 0) -> None:
        self.items = items
        self.open_rc = open_rc
        self.enum_rc = enum_rc
        self.set_rc = set_rc
        self.opened: list[int] = []
        self.closed: list[object] = []
        self.freed: list[object] = []
        self.set_args: list[tuple] = []
        self._keepalive = None

    def WlanOpenHandle(self, version, reserved, negotiated, handle):  # noqa: ANN001, ANN201
        self.opened.append(version)
        if self.open_rc == 0:
            handle._obj.value = 0x1234
            negotiated._obj.value = 2
        return self.open_rc

    def WlanCloseHandle(self, handle, reserved):  # noqa: ANN001, ANN201
        self.closed.append(handle)
        return 0

    def WlanEnumInterfaces(self, handle, reserved, iface_list_ptr):  # noqa: ANN001, ANN201
        if self.enum_rc != 0:
            return self.enum_rc
        lst = dot1x._WLAN_INTERFACE_INFO_LIST()
        lst.dwNumberOfItems = self.items
        lst.dwIndex = 0
        if self.items:
            lst.InterfaceInfo[0].InterfaceGuid.Data1 = 0x11223344
            lst.InterfaceInfo[0].InterfaceGuid.Data2 = 0x5566
            lst.InterfaceInfo[0].InterfaceGuid.Data3 = 0x7788
            for index in range(8):
                lst.InterfaceInfo[0].InterfaceGuid.Data4[index] = index
        self._keepalive = lst  # 保持内存存活，模拟系统分配的结构体
        ptr = iface_list_ptr._obj
        slot = ctypes.cast(ctypes.addressof(ptr), ctypes.POINTER(ctypes.c_void_p))
        slot[0] = ctypes.addressof(lst)
        return 0

    def WlanSetProfileEapXmlUserData(  # noqa: ANN001, ANN201
        self, handle, guid_ref, profile, flags, xml_text, reserved
    ):
        self.set_args.append((guid_ref._obj, profile, flags, xml_text, reserved))
        return self.set_rc

    def WlanFreeMemory(self, memory):  # noqa: ANN001, ANN201
        self.freed.append(memory)


def _fake_wlan(monkeypatch: pytest.MonkeyPatch, **kw) -> _FakeWlanApi:  # noqa: ANN003
    monkeypatch.setattr(dot1x.os, "name", "nt")
    return _FakeWlanApi(**kw)


def test_wlan_set_eap_userdata_success_sets_guid_flags_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    api = _fake_wlan(monkeypatch)
    ok, out = dot1x._wlan_set_eap_userdata("eduroam", "<EAPConfig/>", all_users=True, wlanapi=api)
    assert ok is True and "eduroam" in out and "EAP" in out
    assert api.opened == [2]  # WLAN_CLIENT_VERSION_LONGHORN=2
    assert len(api.set_args) == 1
    guid, profile, flags, xml_text, reserved = api.set_args[0]
    assert (profile, flags, xml_text, reserved) == (
        "eduroam",
        dot1x.WLAN_SET_EAPHOST_DATA_ALL_USERS,
        "<EAPConfig/>",
        None,
    )
    # 传进去的 GUID 来自枚举结构体（验证结构体布局与字段读取）
    assert (guid.Data1, guid.Data2, guid.Data3) == (0x11223344, 0x5566, 0x7788)
    assert list(guid.Data4) == list(range(8))
    # finally 释放：接口列表内存 Free 一次，句柄 Close 一次且拿到的是打开后的句柄值
    assert len(api.freed) == 1
    assert api.freed[0].contents.dwNumberOfItems == 1
    assert len(api.closed) == 1 and api.closed[0].value == 0x1234

    # all_users=False 时不带 WLAN_SET_EAPHOST_DATA_ALL_USERS 标志
    api2 = _fake_wlan(monkeypatch)
    ok, _ = dot1x._wlan_set_eap_userdata("eduroam", "<x/>", wlanapi=api2)
    assert ok is True and api2.set_args[0][2] == 0


@pytest.mark.parametrize(
    "rc, hint",
    [(5, "权限不足"), (87, "XML"), (1168, "找不到该无线配置")],
)
def test_wlan_set_eap_userdata_maps_win32_errors(
    monkeypatch: pytest.MonkeyPatch, rc: int, hint: str
) -> None:
    api = _fake_wlan(monkeypatch, set_rc=rc)
    ok, out = dot1x._wlan_set_eap_userdata("eduroam", "<x/>", wlanapi=api)
    assert ok is False
    assert f"Win32 错误 {rc}" in out and hint in out
    # 失败路径同样要释放接口列表内存并关闭句柄
    assert len(api.freed) == 1 and len(api.closed) == 1


def test_wlan_set_eap_userdata_open_failure_skips_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _fake_wlan(monkeypatch, open_rc=5)
    ok, out = dot1x._wlan_set_eap_userdata("eduroam", "<x/>", wlanapi=api)
    assert ok is False and "WlanOpenHandle" in out and "Win32 错误 5" in out
    assert api.closed == [] and api.freed == [] and api.set_args == []


def test_wlan_set_eap_userdata_enum_failure_closes_handle(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _fake_wlan(monkeypatch, enum_rc=87)
    ok, out = dot1x._wlan_set_eap_userdata("eduroam", "<x/>", wlanapi=api)
    assert ok is False and "WlanEnumInterfaces" in out and "Win32 错误 87" in out
    assert api.freed == [] and len(api.closed) == 1 and api.set_args == []


def test_wlan_set_eap_userdata_no_interfaces(monkeypatch: pytest.MonkeyPatch) -> None:
    api = _fake_wlan(monkeypatch, items=0)
    ok, out = dot1x._wlan_set_eap_userdata("eduroam", "<x/>", wlanapi=api)
    assert ok is False and "没有无线接口" in out
    assert len(api.freed) == 1 and len(api.closed) == 1 and api.set_args == []


def test_wlan_set_eap_userdata_wlanapi_load_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dot1x.os, "name", "nt")

    def boom(*args, **kwargs):  # noqa: ANN002, ANN003, ANN202
        raise OSError("wlanapi 不存在")

    monkeypatch.setattr(dot1x.ctypes, "WinDLL", boom, raising=False)
    ok, out = dot1x._wlan_set_eap_userdata("eduroam", "<x/>")
    assert ok is False and "加载 wlanapi 失败" in out and "wlanapi 不存在" in out


def test_wlan_set_eap_userdata_missing_exports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dot1x.os, "name", "nt")
    ok, out = dot1x._wlan_set_eap_userdata("eduroam", "<x/>", wlanapi=SimpleNamespace())
    assert ok is False and "缺少导出函数" in out


def test_connect_wlan_with_credentials_writes_userdata(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_run(args, timeout=15.0):  # noqa: ANN001, ANN201
        calls.append(" ".join(args[:3]))
        return True, "确定。"

    def fake_set(profile, xml, all_users=False):  # noqa: ANN001, ANN201
        calls.append(f"userdata:{profile}")
        return True, "已写入"

    monkeypatch.setattr(dot1x, "_run_netsh", fake_run)
    monkeypatch.setattr(dot1x, "_wlan_set_eap_userdata", fake_set)
    ok, out = dot1x.connect_wlan("eduroam", username="学号", password="pw")
    assert ok is True and "写入凭据" in out
    assert calls == ["netsh wlan add", "userdata:eduroam", "netsh wlan connect"]


def test_connect_wlan_userdata_failure_stops_before_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[list[str]] = []

    def fake_run(args, timeout=15.0):  # noqa: ANN001, ANN201
        seen.append(list(args))
        return True, "确定。"

    monkeypatch.setattr(dot1x, "_run_netsh", fake_run)
    monkeypatch.setattr(
        dot1x, "_wlan_set_eap_userdata", lambda profile, xml, all_users=False: (False, "Win32 错误 87")
    )
    ok, out = dot1x.connect_wlan("eduroam", username="u", password="p")
    assert ok is False and "87" in out
    assert len(seen) == 1  # 只做了 add profile，没有发起 connect


# ---------------------------------------------------------------- PPPoE 条目创建 / 删除 / 列表


def test_pppoe_create_entry_validates(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pppoe, "_windows_only", lambda: (False, "仅支持 Windows"))
    ok, out = pppoe.create_entry("宽带")
    assert ok is False and "Windows" in out

    monkeypatch.setattr(pppoe, "_windows_only", lambda: (True, ""))
    assert pppoe.create_entry("")[0] is False
    assert pppoe.delete_entry("  ")[0] is False

    seen: dict = {}

    def fake_create(name, username, password, phonebook):  # noqa: ANN001, ANN201
        seen.update(name=name, username=username, password=password, phonebook=phonebook)
        return True, "ok"

    monkeypatch.setattr(pppoe, "_ras_create", fake_create)
    ok, _ = pppoe.create_entry(" 校园宽带 ", "学号", "pw")
    assert ok is True
    assert seen == {"name": "校园宽带", "username": "学号", "password": "pw", "phonebook": ""}


def test_pppoe_ras_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pppoe, "_load_ras", lambda: None)
    ok, out = pppoe._ras_create("宽带", "u", "p", "")
    assert ok is False and "rasapi32" in out
    ok, out = pppoe._ras_delete("宽带", "")
    assert ok is False and "rasapi32" in out
    assert pppoe._ras_list("") == []


def test_pppoe_delete_entry_calls_ras_delete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pppoe, "_windows_only", lambda: (True, ""))
    seen: list[tuple] = []
    monkeypatch.setattr(
        pppoe, "_ras_delete", lambda name, pbk: (seen.append((name, pbk)), (True, "已删除"))[1]
    )
    ok, _ = pppoe.delete_entry(" 宽带 ", phonebook="x.pbk")
    assert ok is True and seen == [("宽带", "x.pbk")]


def test_default_phonebook_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPDATA", "C:/Users/x/AppData/Roaming")
    path = pppoe.default_phonebook().replace("\\", "/")
    assert path.startswith("C:/Users/x/AppData/Roaming")
    assert path.endswith("Microsoft/Network/Connections/Pbk/rasphone.pbk")


def test_cli_pppoe_create_list_delete(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(pppoe, "create_entry", lambda name, user, pw: (True, f"已创建宽带条目 {name}"))
    rc = cli.main(["pppoe", "--create", "--name", "宽带", "--user", "学号", "--password", "pw"])
    assert rc == 0 and "已创建宽带条目 宽带" in capsys.readouterr().out

    monkeypatch.setattr(pppoe, "list_entries", lambda: ["宽带", "另一个"])
    rc = cli.main(["pppoe", "--list"])
    out = capsys.readouterr().out
    assert rc == 0 and "宽带" in out and "另一个" in out

    monkeypatch.setattr(pppoe, "list_entries", lambda: [])
    rc = cli.main(["pppoe", "--list"])
    assert rc == 0 and "没有宽带连接条目" in capsys.readouterr().out

    monkeypatch.setattr(pppoe, "delete_entry", lambda name: (True, f"已删除宽带条目 {name}"))
    rc = cli.main(["pppoe", "--delete", "--name", "宽带"])
    assert rc == 0 and "已删除" in capsys.readouterr().out


# ---------------------------------------------------------------- 拨号时条目不存在自动创建


def test_dial_or_create_creates_when_entry_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    dials: list[tuple] = []
    created: list[tuple] = []
    state = {"attempts": 0}

    def fake_dial(name, username, password):  # noqa: ANN001, ANN201
        dials.append((name, username, password))
        state["attempts"] += 1
        if state["attempts"] == 1:
            return False, "远程访问错误 623 系统无法为这个连接找到电话簿项目。"
        return True, "已成功连接"

    def fake_create(name, username, password):  # noqa: ANN001, ANN201
        created.append((name, username, password))
        return True, "已创建"

    monkeypatch.setattr(pppoe, "dial", fake_dial)
    monkeypatch.setattr(pppoe, "create_entry", fake_create)
    ok, out = pppoe.dial_or_create("校园宽带", "学号", "pw")
    assert ok is True and "已成功连接" in out
    assert created == [("校园宽带", "学号", "pw")]
    assert len(dials) == 2 and dials[1] == ("校园宽带", "学号", "pw")


def test_dial_or_create_does_not_create_on_other_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[tuple] = []
    monkeypatch.setattr(pppoe, "dial", lambda n, u, p: (False, "错误 691: 用户名或密码错"))
    monkeypatch.setattr(pppoe, "create_entry", lambda *a: (created.append(a), (True, "x"))[1])
    ok, out = pppoe.dial_or_create("宽带", "学号", "pw")
    assert ok is False and "691" in out and created == []

    monkeypatch.setattr(pppoe, "dial", lambda n, u, p: (False, "远程访问错误 623 系统无法为这个连接找到电话簿项目。"))
    monkeypatch.setattr(pppoe, "create_entry", lambda *a: (False, "本机没有 PPPoE 设备"))
    ok, out = pppoe.dial_or_create("宽带", "学号", "pw")
    assert ok is False and "自动创建失败" in out and "PPPoE 设备" in out

    monkeypatch.setattr(pppoe, "_windows_only", lambda: (False, "仅支持 Windows"))
    assert pppoe.dial_or_create("宽带", "学号", "pw")[0] is False


def test_login_pppoe_uses_dial_or_create(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple] = []

    def fake_dial_or_create(name, username, password):  # noqa: ANN001, ANN201
        seen.append((name, username, password))
        return True, "已成功连接"

    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(pppoe, "dial_or_create", fake_dial_or_create)
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, **_k: _online(url))
    result = portal.login(_acc(name="宽带", login_mode="pppoe"))
    assert result.ok and seen == [("宽带", "学号", "pw")]


# ---------------------------------------------------------------- rasapi32 结构体 / 调用（假 ras 对象，Linux 也能跑）


class _RASENTRYNAMEW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("szEntryName", wintypes.WCHAR * 257),
        ("dwFlags", wintypes.DWORD),
    ]


class _RASDEVINFOW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("szDeviceType", wintypes.WCHAR * 17),
        ("szDeviceName", wintypes.WCHAR * 129),
    ]


class _RASENTRYW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("dwfOptions", wintypes.DWORD),
        ("dwfNetProtocols", wintypes.DWORD),
        ("szDeviceType", wintypes.WCHAR * 17),
        ("szDeviceName", wintypes.WCHAR * 129),
    ]


class _RASCREDENTIALSW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("dwMask", wintypes.DWORD),
        ("szUserName", wintypes.WCHAR * 257),
        ("szPassword", wintypes.WCHAR * 257),
        ("szDomain", wintypes.WCHAR * 16),
    ]


class _FakeRasApi:
    def __init__(self, ras: SimpleNamespace) -> None:
        self.ras = ras
        self.set_entry: list[tuple] = []
        self.set_cred: list[tuple] = []
        self.delete_calls: list[tuple] = []
        self.entry_rc = 0
        self.cred_rc = 0
        self.delete_rc = 0
        self.entry_rc_err = 691
        self.error_text = ""

    def RasSetEntryPropertiesW(self, pbk, name, entry, size, reserved, flags):  # noqa: ANN001, ANN201
        e = ctypes.cast(entry, ctypes.POINTER(_RASENTRYW)).contents
        self.set_entry.append(
            (pbk, name, e.szDeviceType, e.szDeviceName, e.dwfOptions, e.dwfNetProtocols, size, flags)
        )
        return self.entry_rc

    def RasSetCredentialsW(self, pbk, name, cred, use_luid):  # noqa: ANN001, ANN201
        c = ctypes.cast(cred, ctypes.POINTER(_RASCREDENTIALSW)).contents
        self.set_cred.append((pbk, name, c.dwMask, c.szUserName, c.szPassword, use_luid, c.dwSize))
        return self.cred_rc

    def RasDeleteEntryW(self, pbk, name):  # noqa: ANN001, ANN201
        self.delete_calls.append((pbk, name))
        return self.delete_rc

    def RasGetErrorStringW(self, code, buf, size):  # noqa: ANN001, ANN201
        if self.error_text:
            buf.value = self.error_text
            return 0
        return 87

    def RasEnumDevicesW(self, buf, size_ptr, count_ptr):  # noqa: ANN001, ANN201
        devices = self.ras.devices
        if buf is None:
            if not devices:
                return 0
            size_ptr._obj.value = ctypes.sizeof(_RASDEVINFOW) * len(devices)
            count_ptr._obj.value = len(devices)
            return 603
        if self.ras.enum_devices_rc != 0:
            return self.ras.enum_devices_rc
        for i, (dtype, dname) in enumerate(devices):
            slot = _RASDEVINFOW.from_buffer(buf, i * ctypes.sizeof(_RASDEVINFOW))
            slot.szDeviceType = dtype
            slot.szDeviceName = dname
        return 0

    def RasEnumEntriesW(self, reserved, pbk, buf, size_ptr, count_ptr):  # noqa: ANN001, ANN201
        entries = self.ras.entries
        if buf is None:
            if not entries:
                return 0
            size_ptr._obj.value = ctypes.sizeof(_RASENTRYNAMEW) * len(entries)
            count_ptr._obj.value = len(entries)
            return 603
        if self.ras.enum_entries_rc != 0:
            return self.ras.enum_entries_rc
        for i, name in enumerate(entries):
            slot = _RASENTRYNAMEW.from_buffer(buf, i * ctypes.sizeof(_RASENTRYNAMEW))
            slot.szEntryName = name
        return 0


def _fake_ras(monkeypatch: pytest.MonkeyPatch, **kw) -> SimpleNamespace:  # noqa: ANN003
    from campusnet import pppoe as pppoe_mod

    defaults = dict(
        devices=[("VPN", "WAN Miniport (VPN)"), ("PPPoE", "WAN Miniport (PPPOE)")],
        entries=["校园宽带", "另一个"],
        enum_devices_rc=0,
        enum_entries_rc=0,
    )
    defaults.update(kw)
    ras = SimpleNamespace(ctypes=ctypes, wintypes=wintypes, **defaults)
    ras.api = _FakeRasApi(ras)
    ras.RASENTRYW = _RASENTRYW
    ras.RASDEVINFOW = _RASDEVINFOW
    ras.RASCREDENTIALSW = _RASCREDENTIALSW
    ras.RASENTRYNAMEW = _RASENTRYNAMEW
    monkeypatch.setattr(pppoe_mod, "_load_ras", lambda: ras)
    return ras


def test_ras_error_text_with_and_without_message(monkeypatch: pytest.MonkeyPatch) -> None:
    ras = _fake_ras(monkeypatch)
    ras.api.error_text = "用户名或密码错误"
    assert pppoe._ras_error_text(ras, 691) == "691 用户名或密码错误"
    ras.api.error_text = ""
    assert pppoe._ras_error_text(ras, 691) == "RAS 错误 691"


def test_pppoe_device_enumeration(monkeypatch: pytest.MonkeyPatch) -> None:
    ras = _fake_ras(monkeypatch)
    assert pppoe._pppoe_device(ras) == ("PPPoE", "WAN Miniport (PPPOE)")

    ras = _fake_ras(monkeypatch, devices=[])
    assert pppoe._pppoe_device(ras) == ("", "")

    ras = _fake_ras(monkeypatch, devices=[("VPN", "WAN Miniport (VPN)")])
    assert pppoe._pppoe_device(ras) == ("", "")

    ras = _fake_ras(monkeypatch, enum_devices_rc=5)
    assert pppoe._pppoe_device(ras) == ("", "")


def test_ras_create_writes_entry_and_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    ras = _fake_ras(monkeypatch)
    ok, out = pppoe._ras_create("校园宽带", "学号", "pw", "x.pbk")
    assert ok is True and "并保存凭据" in out
    assert len(ras.api.set_entry) == 1
    pbk, name, dtype, dname, options, proto, size, flags = ras.api.set_entry[0]
    assert (pbk, name, dtype, dname, flags) == ("x.pbk", "校园宽带", "PPPoE", "WAN Miniport (PPPOE)", 0)
    assert size == ctypes.sizeof(_RASENTRYW)
    assert options == pppoe.RASEO_PREVIEW_USER_PW | pppoe.RASEO_REQUIRE_MSCHAP2 | pppoe.RASEO_MODEM_LIGHTS
    assert proto == pppoe.RASNP_IP
    assert len(ras.api.set_cred) == 1
    cpbk, cname, mask, user, pw, use_luid, csize = ras.api.set_cred[0]
    assert (cpbk, cname, user, pw, use_luid) == ("x.pbk", "校园宽带", "学号", "pw", False)
    assert mask == pppoe.RASCM_USERNAME | pppoe.RASCM_PASSWORD
    assert csize == ctypes.sizeof(_RASCREDENTIALSW)


def test_ras_create_without_credentials_and_error_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    ras = _fake_ras(monkeypatch)
    ok, out = pppoe._ras_create("校园宽带", "", "", "")
    assert ok is True and out == "已创建宽带条目 校园宽带"
    assert ras.api.set_cred == []
    assert ras.api.set_entry[0][0] == pppoe.default_phonebook()

    ras = _fake_ras(monkeypatch, devices=[])
    ok, out = pppoe._ras_create("校园宽带", "学号", "pw", "")
    assert ok is False and "PPPoE 设备" in out

    ras = _fake_ras(monkeypatch)
    ras.api.entry_rc = 87
    ras.api.error_text = "参数错误"
    ok, out = pppoe._ras_create("校园宽带", "学号", "pw", "x.pbk")
    assert ok is False and "87 参数错误" in out

    ras = _fake_ras(monkeypatch)
    ras.api.cred_rc = 5
    ras.api.error_text = "拒绝访问"
    ok, out = pppoe._ras_create("校园宽带", "学号", "pw", "x.pbk")
    assert ok is True and "条目已创建，但凭据未保存" in out and "5 拒绝访问" in out


def test_ras_delete_and_list(monkeypatch: pytest.MonkeyPatch) -> None:
    ras = _fake_ras(monkeypatch)
    ok, out = pppoe._ras_delete("校园宽带", "x.pbk")
    assert ok is True and out == "已删除宽带条目 校园宽带"
    assert ras.api.delete_calls == [("x.pbk", "校园宽带")]

    ras.api.delete_rc = 5
    ras.api.error_text = "拒绝访问"
    ok, out = pppoe._ras_delete("校园宽带", "")
    assert ok is False and "5 拒绝访问" in out
    assert ras.api.delete_calls[-1] == (pppoe.default_phonebook(), "校园宽带")

    ras = _fake_ras(monkeypatch)
    assert pppoe._ras_list("x.pbk") == ["校园宽带", "另一个"]
    ras = _fake_ras(monkeypatch, entries=[])
    assert pppoe._ras_list("") == []
    ras = _fake_ras(monkeypatch, enum_entries_rc=87)
    assert pppoe._ras_list("") == []


def test_dial_or_create_and_disconnect_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pppoe, "dial", lambda n, u, p: (True, "ok"))
    assert pppoe.dial_or_create("", "u", "p")[0] is False
    assert pppoe.dial_or_create("宽带", "", "p")[0] is False
    assert pppoe.disconnect("")[0] is False
    assert pppoe.delete_entry("")[0] is False

    monkeypatch.setattr(pppoe, "_windows_only", lambda: (False, "仅支持 Windows"))
    assert pppoe.disconnect("宽带") == (False, "仅支持 Windows")
    assert pppoe.delete_entry("宽带") == (False, "仅支持 Windows")
    # 审查 P3-71：原 `== [] or is not None` 对恒返回 list 的 list_entries 恒真；
    # 固定为非 Windows 平台后应确定返回空列表，不再受本机电话簿真实条目影响。
    monkeypatch.setattr(pppoe.os, "name", "posix")
    assert pppoe.list_entries() == []


def test_pppoe_run_and_non_windows_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Proc:
        stdout = b"ok"
        stderr = b""
        returncode = 0

    monkeypatch.setattr(pppoe.subprocess, "run", lambda *a, **k: _Proc())
    assert pppoe._run(["rasdial"], 1.0) == (True, "ok")

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise OSError("boom")

    monkeypatch.setattr(pppoe.subprocess, "run", boom)
    ok, out = pppoe._run(["rasdial"], 1.0)
    assert ok is False and "OSError" in out and "boom" in out

    monkeypatch.setattr(pppoe, "_windows_only", _REAL_WINDOWS_ONLY)
    monkeypatch.setattr(pppoe.os, "name", "posix")
    ok, err = pppoe._windows_only()
    assert ok is False and "Windows" in err
    assert pppoe.list_entries() == []


# ---------- 审查 review5 login-protocols-3：stop 传进 PPPoE / 802.1X 子进程 ----------


def test_pppoe_run_with_stop_kills_child_fast() -> None:
    """stop 置位后 rasdial 子进程被 kill，_run 立刻返回而不是等满 25 秒超时。"""
    import sys
    import threading
    import time as time_mod

    stop = threading.Event()
    timer = threading.Timer(0.3, stop.set)
    timer.start()
    started = time_mod.monotonic()
    try:
        ok, out = pppoe._run(
            [sys.executable, "-c", "import time; time.sleep(30)"], timeout=10, stop=stop
        )
    finally:
        timer.cancel()
    assert ok is False and "停止指令" in out
    assert time_mod.monotonic() - started < 5.0


def test_pppoe_run_without_stop_keeps_subprocess_run(monkeypatch) -> None:
    class _Done:
        returncode = 0
        stdout = b"ok"
        stderr = b""

    monkeypatch.setattr(pppoe.subprocess, "run", lambda *a, **k: _Done())
    assert pppoe._run(["rasdial"], timeout=1.0) == (True, "ok")


def test_pppoe_dial_or_create_stop_preset_skips_dial(monkeypatch) -> None:
    import threading

    monkeypatch.setattr(pppoe, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(pppoe, "dial", lambda *a, **k: pytest.fail("stop 已置位不该拨号"))
    stop = threading.Event()
    stop.set()
    ok, out = pppoe.dial_or_create("宽带连接", "u", "p", stop=stop)
    assert ok is False and "停止指令" in out


def test_dot1x_run_netsh_with_stop_ends_child_fast() -> None:
    import sys
    import threading
    import time as time_mod

    stop = threading.Event()
    timer = threading.Timer(0.3, stop.set)
    timer.start()
    started = time_mod.monotonic()
    try:
        ok, out = dot1x._run_netsh(
            [sys.executable, "-c", "import time; time.sleep(30)"], timeout=10, stop=stop
        )
    finally:
        timer.cancel()
    assert ok is False and "停止指令" in out
    assert time_mod.monotonic() - started < 5.0


def test_dot1x_run_netsh_without_stop_uses_subprocess_run(monkeypatch) -> None:
    class _Done:
        returncode = 0
        stdout = b"ok"
        stderr = b""

    monkeypatch.setattr(dot1x.subprocess, "run", lambda *a, **k: _Done())
    assert dot1x._run_netsh(["netsh", "lan", "show", "interfaces"], timeout=1.0) == (True, "ok")


def test_connect_lan_stop_preset_skips_netsh(monkeypatch) -> None:
    import threading

    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(dot1x, "_run_netsh", lambda *a, **k: pytest.fail("stop 已置位不该跑 netsh"))
    stop = threading.Event()
    stop.set()
    ok, out = dot1x.connect_lan("以太网", stop=stop)
    assert ok is False and "停止指令" in out


def test_connect_wlan_stop_preset_skips_netsh(monkeypatch) -> None:
    import threading

    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(dot1x, "_run_netsh", lambda *a, **k: pytest.fail("stop 已置位不该跑 netsh"))
    stop = threading.Event()
    stop.set()
    ok, out = dot1x.connect_wlan("campus", stop=stop)
    assert ok is False and "停止指令" in out


def test_login_dot1x_passes_stop_to_connect_lan(monkeypatch) -> None:
    import threading

    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: None)
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, **_k: _online(url))
    seen: dict = {}

    def fake_lan(interface, **kw):  # noqa: ANN001
        seen.update(kw)
        return True, "ok"

    monkeypatch.setattr(dot1x, "connect_lan", fake_lan)
    monkeypatch.setattr(portal.probe_mod, "probe", lambda url, **_k: _online(url))
    acc = _acc(login_mode="dot1x", extra_fields={"dot1x_interface": "以太网"})
    stop = threading.Event()
    portal.dot1x_login(acc, stop=stop)
    assert seen.get("stop") is stop
