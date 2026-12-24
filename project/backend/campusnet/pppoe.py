"""PPPoE 宽带拨号：调用 Windows 自带的 rasdial 完成拨号 / 断开 / 状态。

有些校园网（宿舍口、运营商合作宽带）没有 Web 门户，认证在 PPPoE 层：
账号是学号 / 手机号 + 宽带密码，由系统的宽带连接条目拨出去。本模块不
新建条目（那一步走「设置 → 网络 → 拨号」建一次），直接对已有条目
拨号；条目名放在账号附加字段 `pppoe_name`，不填就用账号名。
"""

from __future__ import annotations

import os
import subprocess
from typing import Any

from .charset import decode_bytes

CREATE_NO_WINDOW = 0x08000000
DIAL_TIMEOUT = 25.0
DISCONNECT_TIMEOUT = 10.0
STATUS_TIMEOUT = 8.0

# rasdial 自己报「用户名或密码错」时的错误码：再试也是白试，调用方据此收手。
ERROR_BAD_CREDENTIALS = "691"
_NO_CONNECTION_MARKERS = ("没有连接", "no connections", "no connection")


def _run(args: list[str], timeout: float) -> tuple[bool, str]:
    """跑 rasdial 并返回 (成功, 合并输出)。本机系统调用，不走代理。"""
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    try:
        proc = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    out = decode_bytes(proc.stdout or b"")
    err = decode_bytes(proc.stderr or b"")
    return proc.returncode == 0, (out + err).strip()


def _windows_only() -> tuple[bool, str]:
    if os.name != "nt":
        return False, "PPPoE 通过 Windows rasdial 拨号，仅支持 Windows"
    return True, ""


def dial(name: str, username: str, password: str, timeout: float = DIAL_TIMEOUT) -> tuple[bool, str]:
    """用已建好的宽带连接条目拨号。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    if not name.strip():
        return False, "缺少宽带连接名"
    if not username:
        return False, "缺少宽带账号"
    return _run(["rasdial", name.strip(), username, password], timeout=timeout)


def disconnect(name: str, timeout: float = DISCONNECT_TIMEOUT) -> tuple[bool, str]:
    """断开指定宽带连接条目。"""
    ok, err = _windows_only()
    if not ok:
        return False, err
    if not name.strip():
        return False, "缺少宽带连接名"
    return _run(["rasdial", name.strip(), "/disconnect"], timeout=timeout)


def parse_status(output: str) -> bool:
    """判断 `rasdial`（无参数）输出里是否有已连接的条目。"""
    text = (output or "").strip()
    if not text:
        return False
    low = text.lower()
    if any(marker in low for marker in _NO_CONNECTION_MARKERS):
        return False
    return True


def status(timeout: float = STATUS_TIMEOUT) -> dict[str, Any]:
    """当前是否有已连上的宽带连接（附 rasdial 原文）。"""
    ok, err = _windows_only()
    if not ok:
        return {"ok": False, "connected": False, "raw": err, "error": err}
    ok, out = _run(["rasdial"], timeout=timeout)
    return {"ok": ok, "connected": bool(ok and parse_status(out)), "raw": out}
