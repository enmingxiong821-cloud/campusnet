"""Windows 网络接口变化监听：接口 up/down 立刻叫醒监控，不必等 15 秒轮询。

用 iphlpapi.NotifyIpInterfaceChange(AF_INET) 注册回调；回调只做一件事：
set 一个 threading.Event（Win32 要求回调尽快返回；ctypes 回调在系统线程里
执行，不能阻塞 IO、不能抛异常）。非 Windows 或 API 不可用时 ``start`` 返回
None，监控退回纯定时轮询，行为与旧版完全一致。
"""

from __future__ import annotations

import ctypes
import sys
from typing import Any, Callable

AF_INET = 2

# 回调签名：PIPINTERFACE_CHANGE_CALLBACK(CallerContext, Row, NotificationType, Status)
CALLBACK_TYPE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int32
)


class NetWatch:
    """接口变化监听句柄；``close()`` 注销回调（幂等）。"""

    def __init__(self, cancel: Callable[[], Any], keepalive: tuple[Any, ...] = ()) -> None:
        self._cancel = cancel
        # 回调对象与句柄必须持有引用，否则会被 GC 回收导致系统回调悬空。
        self._keepalive = keepalive
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._cancel()
        except Exception:  # noqa: BLE001 - 注销失败不能抛给调用方
            pass


def _bind_api(iphlpapi: Any) -> tuple[Any, Any] | None:
    try:
        notify = iphlpapi.NotifyIpInterfaceChange
        cancel = iphlpapi.CancelMibChangeNotify2
    except AttributeError:
        return None
    try:
        notify.argtypes = [
            ctypes.c_ulong,
            CALLBACK_TYPE,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        notify.restype = ctypes.c_ulong
        cancel.argtypes = [ctypes.c_void_p]
        cancel.restype = ctypes.c_ulong
    except (AttributeError, TypeError):
        pass
    return notify, cancel


def start(
    on_change: Callable[[], None],
    *,
    platform: str | None = None,
    iphlpapi: Any = None,
) -> NetWatch | None:
    """注册接口变化回调，返回句柄；不支持或注册失败返回 None。

    platform / iphlpapi 两个参数供测试注入，正常调用不用传。
    """
    name = platform or sys.platform
    if not name.startswith("win"):
        return None
    if iphlpapi is None:
        try:
            iphlpapi = ctypes.WinDLL("iphlpapi")  # type: ignore[attr-defined]
        except (OSError, AttributeError):
            return None
    bound = _bind_api(iphlpapi)
    if bound is None:
        return None
    notify, cancel = bound

    def _callback(_context, _row, _kind, _status):  # noqa: ANN001
        try:
            on_change()
        except Exception:  # noqa: BLE001 - 回调里绝不能抛
            pass

    try:
        callback = CALLBACK_TYPE(_callback)
        handle = ctypes.c_void_p()
        # InitialNotification=0：只要真实变化，注册瞬间不触发回调。
        rc = notify(AF_INET, callback, None, 0, ctypes.byref(handle))
    except Exception:  # noqa: BLE001 - 任何 ctypes 绑定错误都退回轮询
        return None
    if rc != 0:
        return None
    return NetWatch(lambda: cancel(handle), keepalive=(callback, handle))
