"""review6 W1 tests-quality 回归：为 login-protocols-3/4 的 stop 中断分支补测。

覆盖 tests-quality-1 列出的缺失分支：
- portal: auto_login 自签重试条件的 stop、login 插件后 stop、session_state 各阶段 stop、
  pppoe_login / dot1x_login(wlan) 转发 stop
- drcom / ruijie login 各阶段 stop
- pppoe._run 超时 kill / Popen OSError / communicate 异常、_run_with_stop 转发、
  dial_or_create 中途 stop
- dot1x._run_netsh 超时 kill / Popen OSError / communicate 异常、
  connect_lan / connect_wlan 中途 stop、set_wlan_userdata 预置 stop
- plugins.run_kind 停止后不再启动下一个插件
"""

from __future__ import annotations

import json
import subprocess
import threading

import pytest
from campusnet import dot1x, drcom, portal, pppoe, ruijie
from campusnet import plugins as plugins_mod
from campusnet import profiles as profiles_mod
from campusnet.storage import Account


def _acc(**kwargs) -> Account:  # noqa: ANN003
    base = dict(
        name="w1",
        portal_url="http://10.0.0.9/eportal/index.jsp",
        probe_url="http://probe.invalid/ok",
        username="u",
        password="p",
        login_mode="auto",
    )
    base.update(kwargs)
    return Account(**base)


def _tls_error_hdrs() -> dict:
    return {
        "error": "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate"
    }


def _record_opener_insecure(monkeypatch) -> list[bool]:  # noqa: ANN001
    seen: list[bool] = []

    def fake_opener(cookies, insecure=False):  # noqa: ANN001, ANN202
        seen.append(bool(insecure))
        return object()

    monkeypatch.setattr(portal, "_opener", fake_opener)
    return seen


# ---------- portal.py：stop 中断分支 ----------


def test_auto_login_stop_after_https_retry_condition_interrupts(monkeypatch) -> None:  # noqa: ANN001
    """2069-2072：抓取失败且满足自签重试条件时 stop 已置位 → 不再换 opener 重抓。"""
    stop = threading.Event()
    calls: list[str] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001, ANN202
        calls.append(url)
        stop.set()
        return 0, "", "https://10.0.0.9/login", _tls_error_hdrs()

    monkeypatch.setattr(portal, "_fetch_follow", fake_fetch)
    opened = _record_opener_insecure(monkeypatch)
    result = portal.auto_login(_acc(portal_url="http://10.0.0.9/"), stop=stop)
    assert result.state == "error" and "中断" in result.message
    assert opened == [False]
    assert len(calls) == 1


def test_login_stop_after_plugin_returns_none_interrupts(monkeypatch) -> None:  # noqa: ANN001
    """2174：login 插件跑完（返回 None）时 stop 已置位 → 不再进入内置登录模式。"""
    stop = threading.Event()

    def fake_plugin(account, on_progress=None, stop=None):  # noqa: ANN001, ANN202
        stop.set()
        return None

    monkeypatch.setattr(portal, "_plugin_login", fake_plugin)
    monkeypatch.setattr(
        portal, "_login_by_mode", lambda *a, **k: pytest.fail("stop 已置位不该进入登录模式")
    )
    result = portal.login(_acc(login_mode="http"), stop=stop)
    assert result.state == "error" and "中断" in result.message


def test_session_state_stop_after_https_retry_condition_interrupts(monkeypatch) -> None:  # noqa: ANN001
    """2240：会话复核满足自签重试条件但 stop 已置位 → 返回中断，不再重抓。"""
    stop = threading.Event()
    calls: list[str] = []

    def fake_fetch(opener, url, **kw):  # noqa: ANN001, ANN202
        calls.append(url)
        stop.set()
        return 0, "", "https://10.0.0.9/login", _tls_error_hdrs()

    monkeypatch.setattr(portal, "_fetch_follow", fake_fetch)
    opened = _record_opener_insecure(monkeypatch)
    ok, detail = portal.session_state(_acc(portal_url="http://10.0.0.9/"), stop=stop)
    assert ok is None and "中断" in detail
    assert opened == [False, True]
    assert len(calls) == 1


def test_session_state_stop_after_page_classification_interrupts(monkeypatch) -> None:  # noqa: ANN001
    """2263：页面判读阶段（identify）置位 stop → 不再继续嵌套页探测。"""
    stop = threading.Event()

    def fake_identify(page, url):  # noqa: ANN001, ANN202
        stop.set()
        return None, ""

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, "<html><body>welcome</body></html>", "http://10.0.0.9/", {}),
    )
    monkeypatch.setattr(profiles_mod, "identify", fake_identify)
    monkeypatch.setattr(
        portal, "_nested_login_page", lambda *a, **k: pytest.fail("stop 已置位不该探测嵌套页")
    )
    ok, detail = portal.session_state(_acc(portal_url="http://10.0.0.9/"), stop=stop)
    assert ok is None and "中断" in detail


def test_session_state_stop_after_nested_page_interrupts(monkeypatch) -> None:  # noqa: ANN001
    """2275-2276：嵌套页探测期间置位 stop → 返回中断而不是「仍返回登录表单」。"""
    stop = threading.Event()

    def fake_nested(opener, page, base_url, **kw):  # noqa: ANN001, ANN202
        stop.set()
        return ("http://10.0.0.9/sub", "<html>login</html>", [], None, None)

    monkeypatch.setattr(
        portal,
        "_fetch_follow",
        lambda *a, **k: (200, '<html><iframe src="/sub"></iframe></html>', "http://10.0.0.9/", {}),
    )
    monkeypatch.setattr(profiles_mod, "identify", lambda *a, **k: (None, ""))
    monkeypatch.setattr(portal, "_nested_login_page", fake_nested)
    ok, detail = portal.session_state(_acc(portal_url="http://10.0.0.9/"), stop=stop)
    assert ok is None and "中断" in detail


def test_pppoe_login_forwards_stop_and_interrupts(monkeypatch) -> None:  # noqa: ANN001
    """3022：pppoe_login 把 stop 传给 dial_or_create；拨号中途停止按中断返回。"""
    stop = threading.Event()
    seen: dict = {}

    def fake_dial(name, username, pwd, stop=None):  # noqa: ANN001, ANN202
        seen["name"] = name
        seen["stop"] = stop
        stop.set()
        return True, "已连接"

    monkeypatch.setattr(pppoe, "dial_or_create", fake_dial)
    result = portal.pppoe_login(_acc(login_mode="pppoe"), stop=stop)
    assert result.state == "error" and "中断" in result.message
    assert seen["stop"] is stop and seen["name"] == "w1"


def test_dot1x_login_wlan_forwards_stop_and_interrupts(monkeypatch) -> None:  # noqa: ANN001
    """3114：dot1x_login 无线分支把 stop 传给 connect_wlan；中途停止按中断返回。"""
    stop = threading.Event()
    seen: dict = {}

    def fake_wlan(ssid, **kwargs):  # noqa: ANN001, ANN202
        seen["ssid"] = ssid
        seen.update(kwargs)
        stop.set()
        return True, "已触发"

    monkeypatch.setattr(dot1x, "connect_wlan", fake_wlan)
    acc = _acc(login_mode="dot1x", extra_fields={"dot1x_ssid": "campus"})
    result = portal.dot1x_login(acc, stop=stop)
    assert result.state == "error" and "中断" in result.message
    assert seen["stop"] is stop and seen["ssid"] == "campus"


# ---------- drcom.py / ruijie.py：login 各阶段 stop ----------


def test_drcom_login_stop_after_rcn_before_submit(monkeypatch) -> None:  # noqa: ANN001
    """278-279：取完 rcn 后在构造参数阶段置位 stop → 不提交登录请求。"""
    stop = threading.Event()
    requests: list = []
    monkeypatch.setattr(drcom, "fetch_rcn", lambda *a, **k: "RCN-TEST")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")

    def fake_local_ip(portal_url):  # noqa: ANN001, ANN202
        stop.set()
        return "10.0.0.9"

    monkeypatch.setattr(drcom, "local_ip", fake_local_ip)
    monkeypatch.setattr(
        drcom, "_request", lambda *a, **k: requests.append(a) or (200, "ok")
    )
    state, message, _detail = drcom.login("http://10.0.0.9/eportal/", "u", "p", stop=stop)
    assert state == "error" and "中断" in message
    assert requests == []


def test_drcom_login_stop_during_submit_request(monkeypatch) -> None:  # noqa: ANN001
    """284-285：登录 POST 返回时 stop 已置位 → 返回中断，不按响应判成功。"""
    stop = threading.Event()
    monkeypatch.setattr(drcom, "fetch_rcn", lambda *a, **k: "RCN-TEST")
    monkeypatch.setattr(drcom, "local_ip", lambda _u: "10.0.0.9")
    monkeypatch.setattr(drcom, "local_mac", lambda: "aabbccddeeff")

    def fake_request(*a, **k):  # noqa: ANN002, ANN003, ANN202
        stop.set()
        return 200, 'dr1003({"result":1,"msg":"登录成功"})'

    monkeypatch.setattr(drcom, "_request", fake_request)
    state, message, _detail = drcom.login("http://10.0.0.9/eportal/", "u", "p", stop=stop)
    assert state == "error" and "中断" in message


def test_ruijie_login_stop_preset(monkeypatch) -> None:  # noqa: ANN001
    """254：调用前 stop 已置位 → 不取 queryString、不发请求。"""
    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(
        ruijie, "probe_query_string", lambda *a, **k: pytest.fail("stop 已置位不该探测")
    )
    state, message, _detail = ruijie.login(
        "http://10.0.0.9/eportal/index.jsp", "u", "p", stop=stop
    )
    assert state == "error" and "中断" in message


def test_ruijie_login_stop_during_probe(monkeypatch) -> None:  # noqa: ANN001
    """262-263：probe_query_string 期间置位 stop → 不再发 pageInfo。"""
    stop = threading.Event()
    seen: dict = {}

    def fake_probe(base, timeout=6.0, stop=None):  # noqa: ANN001, ANN202
        seen["stop"] = stop
        stop.set()
        return "wlanuserip=1.2.3.4"

    monkeypatch.setattr(ruijie, "probe_query_string", fake_probe)
    monkeypatch.setattr(
        ruijie, "_request", lambda *a, **k: pytest.fail("stop 已置位不该发请求")
    )
    state, message, _detail = ruijie.login(
        "http://10.0.0.9/eportal/index.jsp", "u", "p", stop=stop
    )
    assert state == "error" and "中断" in message
    assert seen["stop"] is stop


def test_ruijie_login_stop_after_pageinfo_before_login(monkeypatch) -> None:  # noqa: ANN001
    """299-300：拿到 RSA 公钥并加密期间置位 stop → 不提交登录表单。"""
    stop = threading.Event()
    reqs: list[str] = []

    def fake_request(opener, url, **kw):  # noqa: ANN001, ANN202
        reqs.append(url)
        return 200, '{"publicKeyExponent":"10001","publicKeyModulus":"ffff"}', {}

    def fake_rsa(secret, exponent, modulus):  # noqa: ANN001, ANN202
        stop.set()
        return "deadbeef"

    monkeypatch.setattr(ruijie, "_request", fake_request)
    monkeypatch.setattr(ruijie, "rsa_encrypt", fake_rsa)
    state, message, _detail = ruijie.login(
        "http://10.0.0.9/eportal/index.jsp",
        "u",
        "p",
        query_string="wlanuserip=1.2.3.4",
        stop=stop,
    )
    assert state == "error" and "中断" in message
    assert len(reqs) == 1 and "pageInfo" in reqs[0]


def test_ruijie_login_stop_during_login_request(monkeypatch) -> None:  # noqa: ANN001
    """318：登录 POST 返回时 stop 已置位 → 返回中断，不按响应判成功。"""
    stop = threading.Event()
    reqs: list[str] = []

    def fake_request(opener, url, **kw):  # noqa: ANN001, ANN202
        reqs.append(url)
        if "pageInfo" in url:
            return 200, '{"publicKeyExponent":"","publicKeyModulus":""}', {}
        stop.set()
        return 200, '{"result":"success","message":"认证成功"}', {}

    monkeypatch.setattr(ruijie, "_request", fake_request)
    state, message, _detail = ruijie.login(
        "http://10.0.0.9/eportal/index.jsp",
        "u",
        "p",
        query_string="wlanuserip=1.2.3.4",
        stop=stop,
    )
    assert state == "error" and "中断" in message
    assert len(reqs) == 2 and "method=login" in reqs[1]


# ---------- pppoe.py：_run 超时/异常与 dial_or_create 中途 stop ----------


def test_pppoe_run_with_stop_popen_oserror(monkeypatch) -> None:  # noqa: ANN001
    """68-69：Popen 抛 OSError 折成失败文本，不往上抛。"""

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise OSError("spawn failed")

    monkeypatch.setattr(pppoe.subprocess, "Popen", boom)
    ok, out = pppoe._run(["rasdial"], 1.0, stop=threading.Event())
    assert ok is False and "OSError" in out and "spawn failed" in out


def test_pppoe_run_with_stop_normal_completion(monkeypatch) -> None:  # noqa: ANN001
    """73-75：stop 路径下子进程正常结束 → 返回输出与成功。"""

    class _Done:
        returncode = 0

        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            return b"ok", b""

        def kill(self):  # noqa: ANN201
            raise AssertionError("正常结束不该 kill")

    monkeypatch.setattr(pppoe.subprocess, "Popen", lambda *a, **k: _Done())
    assert pppoe._run(["rasdial"], 1.0, stop=threading.Event()) == (True, "ok")


def test_pppoe_run_with_stop_kill_cleanup_failure(monkeypatch) -> None:  # noqa: ANN001
    """79-82：stop 后 kill，收尾 communicate 再抛异常也被吞掉并返回中断。"""

    class _Stuck:
        killed = False

        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            if timeout == 0.2:
                raise subprocess.TimeoutExpired("rasdial", 0.2)
            raise RuntimeError("cleanup failed")

        def kill(self) -> None:
            self.killed = True

    proc = _Stuck()
    monkeypatch.setattr(pppoe.subprocess, "Popen", lambda *a, **k: proc)
    stop = threading.Event()
    stop.set()
    ok, out = pppoe._run(["rasdial"], 10.0, stop=stop)
    assert ok is False and "停止指令" in out and proc.killed is True


def test_pppoe_run_with_stop_timeout_kills_child(monkeypatch) -> None:  # noqa: ANN001
    """85-92：stop 未置位但超时 → kill 并返回 TimeoutExpired；收尾异常也被吞掉。"""

    class _Proc:
        killed = False

        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            if timeout == 0.2:
                raise subprocess.TimeoutExpired("rasdial", 0.2)
            raise OSError("cleanup failed")

        def kill(self) -> None:
            self.killed = True

    proc = _Proc()
    monkeypatch.setattr(pppoe.subprocess, "Popen", lambda *a, **k: proc)
    ok, out = pppoe._run(["rasdial"], 0.0, stop=threading.Event())
    assert ok is False and "TimeoutExpired" in out and proc.killed is True


def test_pppoe_run_with_stop_communicate_oserror(monkeypatch) -> None:  # noqa: ANN001
    """91-92：communicate 抛 OSError 折成失败文本。"""

    class _Proc:
        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            raise OSError("pipe broke")

        def kill(self) -> None:
            raise AssertionError("异常路径不该 kill")

    monkeypatch.setattr(pppoe.subprocess, "Popen", lambda *a, **k: _Proc())
    ok, out = pppoe._run(["rasdial"], 1.0, stop=threading.Event())
    assert ok is False and "OSError" in out and "pipe broke" in out


def test_pppoe_run_with_stop_forwards_stop_to_run(monkeypatch) -> None:  # noqa: ANN001
    """103-105：_run_with_stop 有 stop 时传给 _run，没有时保持旧调用形态。"""
    seen: dict = {}

    def fake_run(args, timeout, stop=None):  # noqa: ANN001, ANN202
        seen["args"] = args
        seen["timeout"] = timeout
        seen["stop"] = stop
        return True, "ok"

    monkeypatch.setattr(pppoe, "_run", fake_run)
    stop = threading.Event()
    assert pppoe._run_with_stop(["rasdial"], 3.0, stop=stop) == (True, "ok")
    assert seen["stop"] is stop and seen["timeout"] == 3.0
    seen.clear()
    assert pppoe._run_with_stop(["rasdial"], 2.0) == (True, "ok")
    assert seen["stop"] is None and seen["timeout"] == 2.0


def test_pppoe_dial_or_create_stop_after_dial(monkeypatch) -> None:  # noqa: ANN001
    """169-170：第一次拨号期间置位 stop → 不再建条目/二次拨号，直接返回中断。"""
    stop = threading.Event()
    seen: dict = {}
    monkeypatch.setattr(pppoe, "_windows_only", lambda: (True, ""))

    def fake_dial(name, username, pwd, stop=None):  # noqa: ANN001, ANN202
        seen["stop"] = stop
        stop.set()
        return False, "623 电话簿项目不存在"

    monkeypatch.setattr(pppoe, "dial", fake_dial)
    monkeypatch.setattr(pppoe, "create_entry", lambda *a, **k: pytest.fail("stop 已置位不该建条目"))
    ok, out = pppoe.dial_or_create("宽带", "u", "p", stop=stop)
    assert ok is False and "中断" in out
    assert seen["stop"] is stop


def test_pppoe_dial_or_create_stop_after_create_entry(monkeypatch) -> None:  # noqa: ANN001
    """176-177：自动建条目期间置位 stop → 不再拨第二次，直接返回中断。"""
    stop = threading.Event()
    calls: list = []
    monkeypatch.setattr(pppoe, "_windows_only", lambda: (True, ""))

    def fake_dial(name, username, pwd, stop=None):  # noqa: ANN001, ANN202
        calls.append(stop)
        return False, "623 电话簿项目不存在"

    def fake_create(name, username, pwd):  # noqa: ANN001, ANN202
        stop.set()
        return True, "已创建"

    monkeypatch.setattr(pppoe, "dial", fake_dial)
    monkeypatch.setattr(pppoe, "create_entry", fake_create)
    ok, out = pppoe.dial_or_create("宽带", "u", "p", stop=stop)
    assert ok is False and "中断" in out
    assert len(calls) == 1


# ---------- dot1x.py：_run_netsh 超时/异常与 connect_* 中途 stop ----------


def test_dot1x_run_netsh_with_stop_popen_oserror(monkeypatch) -> None:  # noqa: ANN001
    """75-76：Popen 抛 OSError 折成失败文本。"""

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise OSError("netsh missing")

    monkeypatch.setattr(dot1x.subprocess, "Popen", boom)
    ok, out = dot1x._run_netsh(["netsh"], 1.0, stop=threading.Event())
    assert ok is False and "OSError" in out and "netsh missing" in out


def test_dot1x_run_netsh_with_stop_normal_completion(monkeypatch) -> None:  # noqa: ANN001
    """80-81 + 99：stop 路径下子进程正常结束 → 读取 returncode 与输出。"""

    class _Done:
        returncode = 0

        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            return b"ok", b""

        def kill(self):  # noqa: ANN201
            raise AssertionError("正常结束不该 kill")

    monkeypatch.setattr(dot1x.subprocess, "Popen", lambda *a, **k: _Done())
    assert dot1x._run_netsh(["netsh"], 1.0, stop=threading.Event()) == (True, "ok")


def test_dot1x_run_netsh_with_stop_kill_cleanup_failure(monkeypatch) -> None:  # noqa: ANN001
    """83-89：stop 后 kill，收尾 communicate 抛异常被吞掉并返回中断。"""

    class _Stuck:
        killed = False

        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            if timeout == 0.2:
                raise subprocess.TimeoutExpired("netsh", 0.2)
            raise RuntimeError("cleanup failed")

        def kill(self) -> None:
            self.killed = True

    proc = _Stuck()
    monkeypatch.setattr(dot1x.subprocess, "Popen", lambda *a, **k: proc)
    stop = threading.Event()
    stop.set()
    ok, out = dot1x._run_netsh(["netsh"], 10.0, stop=stop)
    assert ok is False and "停止指令" in out and proc.killed is True


def test_dot1x_run_netsh_with_stop_timeout_kills_child(monkeypatch) -> None:  # noqa: ANN001
    """90-96：stop 未置位但超时 → kill 并返回 TimeoutExpired；收尾异常也被吞掉。"""

    class _Proc:
        killed = False

        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            if timeout == 0.2:
                raise subprocess.TimeoutExpired("netsh", 0.2)
            raise OSError("cleanup failed")

        def kill(self) -> None:
            self.killed = True

    proc = _Proc()
    monkeypatch.setattr(dot1x.subprocess, "Popen", lambda *a, **k: proc)
    ok, out = dot1x._run_netsh(["netsh"], 0.0, stop=threading.Event())
    assert ok is False and "TimeoutExpired" in out and proc.killed is True


def test_dot1x_run_netsh_with_stop_communicate_oserror(monkeypatch) -> None:  # noqa: ANN001
    """97-98：communicate 抛 OSError 折成失败文本。"""

    class _Proc:
        def communicate(self, timeout=None):  # noqa: ANN001, ANN202
            raise OSError("pipe broke")

        def kill(self) -> None:
            raise AssertionError("异常路径不该 kill")

    monkeypatch.setattr(dot1x.subprocess, "Popen", lambda *a, **k: _Proc())
    ok, out = dot1x._run_netsh(["netsh"], 1.0, stop=threading.Event())
    assert ok is False and "OSError" in out and "pipe broke" in out


def test_dot1x_run_netsh_without_stop_subprocess_oserror(monkeypatch) -> None:  # noqa: ANN001
    """103-104：无 stop 分支 subprocess.run 抛 OSError 折成失败文本。"""

    def boom(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise OSError("no netsh")

    monkeypatch.setattr(dot1x.subprocess, "run", boom)
    ok, out = dot1x._run_netsh(["netsh"], 1.0)
    assert ok is False and "OSError" in out and "no netsh" in out


def test_connect_lan_stop_after_add_profile(monkeypatch) -> None:  # noqa: ANN001
    """405-406：添加配置期间置位 stop → 不写凭据/不重连，返回中断。"""
    stop = threading.Event()
    seen: dict = {}
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))

    def fake_add(interface, profile_name="campusnet", stop=None):  # noqa: ANN001, ANN202
        seen["stop"] = stop
        stop.set()
        return True, "确定。"

    monkeypatch.setattr(dot1x, "add_lan_profile", fake_add)
    monkeypatch.setattr(dot1x, "reconnect_lan", lambda *a, **k: pytest.fail("stop 已置位不该重连"))
    ok, out = dot1x.connect_lan("以太网", stop=stop)
    assert ok is False and "中断" in out and "添加配置" in out
    assert seen["stop"] is stop


def test_connect_lan_stop_after_set_userdata(monkeypatch) -> None:  # noqa: ANN001
    """414-415：写入凭据期间置位 stop → 不重连，返回中断。"""
    stop = threading.Event()
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(
        dot1x,
        "add_lan_profile",
        lambda interface, profile_name="campusnet", stop=None: (True, "确定。"),
    )

    def fake_userdata(interface, username, pwd, domain="", all_users=False, stop=None):  # noqa: ANN001, ANN202
        stop.set()
        return True, "确定。"

    monkeypatch.setattr(dot1x, "set_lan_userdata", fake_userdata)
    monkeypatch.setattr(dot1x, "reconnect_lan", lambda *a, **k: pytest.fail("stop 已置位不该重连"))
    ok, out = dot1x.connect_lan("以太网", username="学号", password="pw", stop=stop)
    assert ok is False and "中断" in out and "写入凭据" in out


def test_set_wlan_userdata_stop_preset(monkeypatch) -> None:  # noqa: ANN001
    """569：stop 已置位 → 不写无线 EAP 凭据。"""
    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(
        dot1x, "_wlan_set_eap_userdata", lambda *a, **k: pytest.fail("stop 已置位不该写凭据")
    )
    ok, out = dot1x.set_wlan_userdata("campus", "学号", "pw", stop=stop)
    assert ok is False and "停止指令" in out


def test_connect_wlan_stop_after_add_profile(monkeypatch) -> None:  # noqa: ANN001
    """623-624：添加无线配置期间置位 stop → 不写凭据/不发起连接，返回中断。"""
    stop = threading.Event()
    seen: dict = {}
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))

    def fake_temp(xml_text, filename, build_args, timeout=15.0, stop=None):  # noqa: ANN001, ANN202
        seen["stop"] = stop
        stop.set()
        return True, "确定。"

    monkeypatch.setattr(dot1x, "_run_with_temp_xml", fake_temp)
    monkeypatch.setattr(dot1x, "_run_netsh", lambda *a, **k: pytest.fail("stop 已置位不该连网"))
    ok, out = dot1x.connect_wlan("campus", stop=stop)
    assert ok is False and "中断" in out and "添加配置" in out
    assert seen["stop"] is stop


def test_connect_wlan_stop_after_set_userdata(monkeypatch) -> None:  # noqa: ANN001
    """633-634：写无线凭据期间置位 stop → 不发起连接，返回中断。"""
    stop = threading.Event()
    monkeypatch.setattr(dot1x, "_windows_only", lambda: (True, ""))
    monkeypatch.setattr(
        dot1x, "_run_with_temp_xml", lambda *a, **k: (True, "确定。")
    )

    def fake_userdata(profile, username, pwd, domain="", all_users=False, stop=None):  # noqa: ANN001, ANN202
        stop.set()
        return True, "已写入"

    monkeypatch.setattr(dot1x, "set_wlan_userdata", fake_userdata)
    monkeypatch.setattr(dot1x, "_run_netsh", lambda *a, **k: pytest.fail("stop 已置位不该连网"))
    ok, out = dot1x.connect_wlan("campus", username="学号", password="pw", stop=stop)
    assert ok is False and "中断" in out and "写入凭据" in out


# ---------- plugins.py：run_kind 见 stop 不再启动下一个插件 ----------


def _make_min_plugin(root, name: str, kind: str = "notify") -> None:
    folder = root / name
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "plugin.json").write_text(
        json.dumps({"name": name, "kind": kind, "entry": "main.py", "timeout": 5}),
        encoding="utf-8",
    )
    (folder / "main.py").write_text("print('{}')\n", encoding="utf-8")


def test_run_kind_stops_starting_next_plugin_after_stop(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """351：第一个插件运行期间置位 stop → 剩下插件一个都不再启动。"""
    root = tmp_path / "plugins"
    _make_min_plugin(root, "aa")
    _make_min_plugin(root, "bb")
    monkeypatch.setenv(plugins_mod.ENV_DIR, str(root))
    assert len(plugins_mod.discover()) == 2
    stop = threading.Event()
    ran: list[str] = []

    def fake_run_plugin(plugin, payload=None, stop=None):  # noqa: ANN001, ANN202
        ran.append(plugin.name)
        stop.set()
        return plugins_mod.PluginResult(plugin.name, plugin.kind, True, {}, "", 0.0)

    monkeypatch.setattr(plugins_mod, "run_plugin", fake_run_plugin)
    results = plugins_mod.run_kind("notify", {}, stop=stop)
    assert len(ran) == 1
    assert [r.name for r in results] == ran


def test_run_kind_stop_preset_starts_no_plugin(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """349-351：调用前 stop 已置位 → 一个插件都不启动，返回空列表。"""
    root = tmp_path / "plugins"
    _make_min_plugin(root, "aa")
    monkeypatch.setenv(plugins_mod.ENV_DIR, str(root))
    stop = threading.Event()
    stop.set()
    ran: list[str] = []

    def fake_run_plugin(plugin, payload=None, stop=None):  # noqa: ANN001, ANN202
        ran.append(plugin.name)
        return plugins_mod.PluginResult(plugin.name, plugin.kind, True, {}, "", 0.0)

    monkeypatch.setattr(plugins_mod, "run_plugin", fake_run_plugin)
    assert plugins_mod.run_kind("notify", {}, stop=stop) == []
    assert ran == []


def test_login_stop_preset_never_runs_plugin_or_mode(monkeypatch) -> None:  # noqa: ANN001
    """2168-2169：login 入口 stop 已置位 → 插件与内置模式都不启动。"""
    stop = threading.Event()
    stop.set()
    monkeypatch.setattr(portal, "_plugin_login", lambda *a, **k: pytest.fail("stop 已置位不该跑插件"))
    monkeypatch.setattr(portal, "_login_by_mode", lambda *a, **k: pytest.fail("stop 已置位不该登录"))
    result = portal.login(_acc(login_mode="http"), stop=stop)
    assert result.state == "error" and "中断" in result.message
