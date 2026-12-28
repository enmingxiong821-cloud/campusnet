"""pppoe.py 审查 P3-12 回归：凭据写进条目后拨号不再把明文口令放进 argv。"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from types import SimpleNamespace

import pytest

from campusnet import pppoe


class _RASCREDENTIALSW(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("dwMask", wintypes.DWORD),
        ("szUserName", wintypes.WCHAR * 257),
        ("szPassword", wintypes.WCHAR * 257),
        ("szDomain", wintypes.WCHAR * 16),
    ]


class _FakeRasApi:
    def __init__(self, rc: int = 0) -> None:
        self.rc = rc
        self.set_cred: list[tuple] = []

    def RasSetCredentialsW(self, pbk, name, cred, use_luid):  # noqa: ANN001, ANN201
        c = ctypes.cast(cred, ctypes.POINTER(_RASCREDENTIALSW)).contents
        self.set_cred.append(
            (pbk, name, c.dwMask, c.szUserName, c.szPassword, use_luid, c.dwSize)
        )
        return self.rc

    def RasGetErrorStringW(self, code, buf, size):  # noqa: ANN001, ANN201
        return 87


def _fake_ras(monkeypatch: pytest.MonkeyPatch, rc: int = 0) -> SimpleNamespace:  # noqa: ANN001
    ras = SimpleNamespace(
        ctypes=ctypes,
        wintypes=wintypes,
        RASCREDENTIALSW=_RASCREDENTIALSW,
    )
    ras.api = _FakeRasApi(rc)
    monkeypatch.setattr(pppoe, "_load_ras", lambda: ras)
    return ras


@pytest.fixture(autouse=True)
def _pretend_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pppoe, "_windows_only", lambda: (True, ""))


def test_p3_12_dial_with_saved_credentials_keeps_password_out_of_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ras = _fake_ras(monkeypatch, rc=0)
    seen: list[list[str]] = []

    def fake_run(args, timeout):  # noqa: ANN001, ANN201
        seen.append(list(args))
        return True, "已成功连接"

    monkeypatch.setattr(pppoe, "_run", fake_run)
    ok, out = pppoe.dial("校园宽带", "学号", "pw")

    assert ok is True and "已成功连接" in out
    assert seen == [["rasdial", "校园宽带"]]
    assert all("pw" not in arg for arg in seen[0])
    assert len(ras.api.set_cred) == 1
    pbk, name, mask, user, pw, use_luid, size = ras.api.set_cred[0]
    assert (pbk, name, user, pw, use_luid) == (
        pppoe.default_phonebook(),
        "校园宽带",
        "学号",
        "pw",
        False,
    )
    assert mask == pppoe.RASCM_USERNAME | pppoe.RASCM_PASSWORD
    assert size == ctypes.sizeof(_RASCREDENTIALSW)


def test_p3_12_dial_with_missing_entry_falls_back_to_legacy_argv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """条目不存在（623）：首次探测仍退回带口令 argv，让 dial_or_create 建条目。"""
    _fake_ras(monkeypatch, rc=623)
    seen: list[list[str]] = []

    def fake_run(args, timeout):  # noqa: ANN001, ANN201
        seen.append(list(args))
        return False, "错误 623: 系统无法为这个连接找到电话簿项目。"

    monkeypatch.setattr(pppoe, "_run", fake_run)
    ok, out = pppoe.dial("校园宽带", "学号", "pw")

    assert ok is False and "623" in out
    assert seen == [["rasdial", "校园宽带", "学号", "pw"]]


def test_p3_12_ras_set_credentials_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pppoe, "_load_ras", lambda: None)
    ok, msg = pppoe._ras_set_credentials("校园宽带", "学号", "pw")
    assert ok is False and "Windows" in msg


def test_p3_12_dial_or_create_retry_uses_saved_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """建条目保存凭据后重拨走 `rasdial <条目>`，不再带账号口令。"""
    state = {"created": False}

    def fake_set_credentials(name, username, password, phonebook=""):  # noqa: ANN001, ANN201
        if state["created"]:
            return True, f"已保存宽带条目 {name} 的凭据"
        return False, "623 系统无法为这个连接找到电话簿项目。"

    def fake_create(name, username, password):  # noqa: ANN001, ANN201
        state["created"] = True
        return True, f"已创建宽带条目 {name} 并保存凭据"

    runs: list[list[str]] = []

    def fake_run(args, timeout):  # noqa: ANN001, ANN201
        runs.append(list(args))
        if len(runs) == 1:
            return False, "错误 623: 系统无法为这个连接找到电话簿项目。"
        return True, "已成功连接"

    monkeypatch.setattr(pppoe, "_ras_set_credentials", fake_set_credentials)
    monkeypatch.setattr(pppoe, "create_entry", fake_create)
    monkeypatch.setattr(pppoe, "_run", fake_run)

    ok, out = pppoe.dial_or_create("校园宽带", "学号", "pw")

    assert ok is True and "已成功连接" in out
    assert runs == [
        ["rasdial", "校园宽带", "学号", "pw"],
        ["rasdial", "校园宽带"],
    ]
