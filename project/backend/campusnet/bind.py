"""网卡绑定：把一次登录的 HTTP 流量固定从指定网卡出去（多网卡多拨）。

校园网门户按「源 IP」识别客户端。有线 + 无线、双有线同时在线时，系统默认路由
只会走其中一块网卡，第二个账号从默认网卡登出去，等于把两台设备挤在同一条
出口上——多拨就变成了单拨。这里把账号要用的源地址解析出来，在 HTTP 连接层
绑到 `source_address`，让每个账号从自己那块网卡出去。

解析结果通过 ContextVar 传递：监控线程在检测某个账号前 `with using(ip)`，
portal / probe / srun / drcom / ruijie 的 opener 都挂了这里的 Handler，
请求发出时自动读到当前绑定，不必给每个函数加参数。
"""

from __future__ import annotations

import contextlib
import contextvars
import http.client
import ipaddress
import urllib.request
from typing import Iterator

from . import access

_BIND_IP: contextvars.ContextVar[str] = contextvars.ContextVar(
    "campusnet_bind_ip", default=""
)


class BindError(ValueError):
    """网卡名解析不到可用 IPv4。"""


def current() -> str:
    """当前上下文绑定的 IPv4；空串表示走系统默认路由。"""
    return _BIND_IP.get()


@contextlib.contextmanager
def using(ip: str) -> Iterator[None]:
    """在 with 块内把所有 HTTP 请求从 ip 这块网卡发出。"""
    token = _BIND_IP.set((ip or "").strip())
    try:
        yield
    finally:
        _BIND_IP.reset(token)


def normalize(text: str) -> str:
    """网卡名/地址去空白；不做存在性校验（网卡可能暂时离线）。"""
    return (text or "").strip()


def _usable(address: str) -> bool:
    try:
        parsed = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return not (
        parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
        or parsed.is_unspecified
    )


def resolve(interface: str, platform: str | None = None) -> tuple[str, str]:
    """把账号上的 interface 解析成 (IPv4, detail)。

    - 留空：("", "default")，走系统默认路由（旧行为）。
    - 字面 IPv4：直接采用，地址必须在用且不是回环/链路本地。
    - 网卡名：先精确匹配（忽略大小写），再按子串匹配；同分时取接口跃点最小的
      那块（access.local_ipv4_addresses 已按跃点排序）。
    """
    wanted = normalize(interface)
    if not wanted:
        return "", "default"
    if _usable(wanted):
        return wanted, "literal"
    if wanted.count(".") == 3:
        # 长得像 IPv4 但不可用：直接报错，别退化成网卡名去撞一个不存在的接口。
        raise BindError(f"{wanted} 不是可用的本机 IPv4 地址")

    folded = wanted.casefold()
    addresses = access.local_ipv4_addresses(platform)
    exact = [
        (name, addr) for name, addr in addresses if name.casefold() == folded
    ]
    fuzzy = [
        (name, addr) for name, addr in addresses if folded in name.casefold()
    ]
    hits = exact or fuzzy
    if not hits:
        names = "、".join(name for name, _ in addresses) or "(没有取到任何网卡)"
        raise BindError(f"找不到网卡 {wanted!r}；本机网卡：{names}")
    name, address = hits[0]
    if not _usable(address):
        raise BindError(f"网卡 {name} 的地址 {address} 不可用于绑定")
    return address, f"interface:{name}"


def describe(interface: str, platform: str | None = None) -> dict[str, str]:
    """给 CLI / 状态接口用的解析视图，解析失败也返回原因而不抛。"""
    wanted = normalize(interface)
    if not wanted:
        return {"interface": "", "ip": "", "detail": "default", "error": ""}
    try:
        ip, detail = resolve(wanted, platform)
    except BindError as exc:
        return {"interface": wanted, "ip": "", "detail": "error", "error": str(exc)}
    return {"interface": wanted, "ip": ip, "detail": detail, "error": ""}


class _SourceHTTPHandler(urllib.request.HTTPHandler):
    """http 请求按当前绑定设置源地址。"""

    def http_open(self, req):  # noqa: ANN001, D102 - 与标准库同名钩子
        ip = current()
        if ip:
            return self.do_open(
                http.client.HTTPConnection, req, source_address=(ip, 0)
            )
        return self.do_open(http.client.HTTPConnection, req)


class _SourceHTTPSHandler(urllib.request.HTTPSHandler):
    """https 请求按当前绑定设置源地址；TLS 上下文沿用调用方传入的。"""

    def https_open(self, req):  # noqa: ANN001, D102 - 与标准库同名钩子
        ip = current()
        kwargs: dict[str, object] = {"context": self._context}
        if ip:
            kwargs["source_address"] = (ip, 0)
        return self.do_open(http.client.HTTPSConnection, req, **kwargs)


def handlers(context=None) -> tuple[urllib.request.HTTPHandler, urllib.request.HTTPSHandler]:
    """返回挂了源地址绑定的 HTTP/HTTPS Handler。

    标准库 build_opener 会按类去重：传了子类实例就不再挂默认的 HTTP(S)Handler，
    所以调用方把这两个直接塞进 build_opener 即可。
    """
    return _SourceHTTPHandler(), _SourceHTTPSHandler(context=context)
