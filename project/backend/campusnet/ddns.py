"""DDNS 动态域名：把本机/出口 IPv4 写到域名 A 记录。

支持 Cloudflare（API Token + Zone ID）、阿里云 DNS（AccessKey + 主域名）、
DNSPod（腾讯云 SecretId/SecretKey + 主域名）。配置存 settings `ddns_config`：
密钥经 crypto.obfuscate 加密后放 `token_obf`，ID 明文放 `key_id`；状态接口
只回「是否已配置」，不回密钥本身。更新成功后把 IP 写进 `ddns_last`，IP 没变
时跳过请求；监控按 `interval` 节流调用 `maybe_update()`。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import access, crypto, diagnose, egress, ipv6
from .charset import decode_bytes
from .storage import Store
from .urlsafe import safe_urlsplit

CONFIG_KEY = "ddns_config"
LAST_KEY = "ddns_last"
ATTEMPT_KEY = "ddns_last_attempt"
CF_API = "https://api.cloudflare.com/client/v4"
ALIYUN_API = "https://alidns.aliyuncs.com/"
DNSPOD_API = "https://dnspod.tencentcloudapi.com/"
DEFAULT_INTERVAL = 300
DEFAULT_TTL = 600
MIN_INTERVAL = 30
PROVIDERS = ("cloudflare", "aliyun", "dnspod")
SOURCES = ("local", "public", "interface", "api", "command")
COMMAND_TIMEOUT_MAX = 10.0
CREATE_NO_WINDOW = 0x08000000
# 审查 monitor-concurrency-7：监控后台 worker、POST /api/ddns/update 与 CLI
# 可能同时触发更新。进程内 RLock + 基于 store.db_path 的跨进程文件锁串行化
# update/maybe_update（照 failover.py 的写法），避免并发调服务商 API 与
# LAST_KEY/节流键的读-改-写互相覆盖。
_DDNS_LOCK = threading.RLock()
CROSS_PROCESS_LOCK_TIMEOUT = 30.0
_ddns_lock_state = threading.local()


class DdnsError(Exception):
    pass


class DdnsStopped(DdnsError):
    """等待跨进程锁期间收到停止指令：放弃等待，不是失败，不记失败事件。"""


def _process_lock_path(store: Any) -> Path | None:
    """跨进程锁文件路径：跟 store 的数据库放在一起；无数据库路径时不加锁。"""
    db = getattr(store, "db_path", None) if store is not None else None
    if not db:
        return None
    path = Path(str(db))
    return path.with_name(path.name + ".ddns.lock")


@contextmanager
def _ddns_lock(store: Any, stop: Any = None):
    """进程内 RLock + 跨进程文件锁；同线程重入（maybe_update → update）直接放行。

    审查 fix-regressions-2：等跨进程文件锁的循环感知 stop（置位即放弃等待、
    抛 DdnsStopped），且等文件锁时不占着进程内 _DDNS_LOCK——先拿到文件锁
    再拿 RLock（旧写法先 with _DDNS_LOCK 再轮询文件锁，另一个线程/新一轮监控
    会被无超时地挡在 RLock 上）。拿到文件锁后、进入临界区前再复查一次 stop。
    审查 monitor-concurrency-5：锁路径根本建不起来（父目录是普通文件/不可写）
    时立刻报真实原因，不再把 SingleInstance 的 False 一律当成「另一个进程持锁」
    空等 CROSS_PROCESS_LOCK_TIMEOUT（默认 30 秒）。
    """
    depth = getattr(_ddns_lock_state, "depth", 0)
    if depth:
        _ddns_lock_state.depth = depth + 1
        try:
            yield
        finally:
            _ddns_lock_state.depth = depth
        return
    path = _process_lock_path(store)
    if path is None:
        with _DDNS_LOCK:
            _ddns_lock_state.depth = 1
            try:
                yield
            finally:
                _ddns_lock_state.depth = 0
        return
    from .lockfile import SingleInstance

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DdnsError(f"DDNS 锁路径不可用：{exc}") from exc
    if path.is_dir():
        raise DdnsError(f"DDNS 锁路径不可用：{path} 是一个目录")

    lock = SingleInstance(path)
    deadline = time.monotonic() + max(0.0, float(CROSS_PROCESS_LOCK_TIMEOUT))
    missing = 0
    while not lock.acquire():
        if stop is not None and stop.is_set():
            raise DdnsStopped("收到停止指令，放弃等待 DDNS 更新锁")
        if path.exists():
            missing = 0
        else:
            # 真正的持锁者一定已经把锁文件建出来了；始终看不到文件说明
            # acquire 失败在 open 一步（目录不可写/ACL/只读盘），不是有人在用。
            missing += 1
            if missing >= 4:
                raise DdnsError(f"DDNS 锁路径不可用：无法创建锁文件 {path}")
        if time.monotonic() >= deadline:
            raise DdnsError("另一个进程正在执行 DDNS 更新，请稍后重试")
        time.sleep(0.05)
    if stop is not None and stop.is_set():
        lock.release()
        raise DdnsStopped("收到停止指令，放弃等待 DDNS 更新锁")
    with _DDNS_LOCK:
        _ddns_lock_state.depth = 1
        try:
            yield
        finally:
            _ddns_lock_state.depth = 0
            lock.release()


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def load_config(store: Store) -> dict[str, Any]:
    raw = store.get_setting(CONFIG_KEY, {})
    config: dict[str, Any] = {
        "provider": "cloudflare",
        "domain": "",
        "domains": [],
        "zone": "",
        "source": "local",
        "source_arg": "",
        "ttl": DEFAULT_TTL,
        "interval": DEFAULT_INTERVAL,
        "enabled": False,
        "token_obf": "",
        "key_id": "",
        "record_type": "A",
    }
    if isinstance(raw, dict):
        for key in config:
            if key in raw:
                config[key] = raw[key]
    # 旧配置只有 domain。domains 缺失/为空时回填，读的地方统一用 domains；
    # domain 保留为第一个域名，老接口和前端展示不必跟着改。
    raw_domains = config.get("domains")
    domains: list[str] = []
    if isinstance(raw_domains, list):
        for item in raw_domains:
            domain = str(item or "").strip().lower().strip(".")
            if domain and domain not in domains:
                domains.append(domain)
    if not domains and config.get("domain"):
        domain = str(config["domain"]).strip().lower().strip(".")
        if domain:
            domains = [domain]
    config["domains"] = domains
    config["domain"] = domains[0] if domains else ""
    return config


def parse_domains(value: str | list[str] | tuple[str, ...]) -> list[str]:
    """把 "a.example.com,b.example.com"（或列表）拆成去重域名列表。

    逗号分隔是 CLI 唯一需要的语法；每项都必须是带点的 FQDN，空项跳过，
    首尾的点去掉、统一小写。
    """
    items = value.split(",") if isinstance(value, str) else list(value)
    domains: list[str] = []
    for item in items:
        domain = str(item or "").strip().lower().strip(".")
        if not domain:
            continue
        if "." not in domain:
            raise DdnsError(f"域名必须是完整 FQDN，如 home.example.com（收到 {domain}）")
        if domain not in domains:
            domains.append(domain)
    if not domains:
        raise DdnsError("至少给一个域名，如 --domain home.example.com[,ipv6.example.com]")
    return domains


def save_config(
    store: Store,
    *,
    provider: str = "cloudflare",
    domain: str | list[str] = "",
    zone: str = "",
    token: str | None = None,
    key_id: str | None = None,
    source: str = "local",
    source_arg: str = "",
    record_type: str = "A",
    ttl: int = DEFAULT_TTL,
    interval: int = DEFAULT_INTERVAL,
    enabled: bool = True,
) -> dict[str, Any]:
    """保存配置；token 传空串表示清除，传 None 表示保留旧密钥。

    domain 可以是逗号分隔的多个域名：它们共用服务商、Zone/主域名、TTL
    与记录类型，按顺序逐个更新。zone 的含义随服务商：Cloudflare 是 Zone ID；
    阿里云/DNSPod 是主域名（如 example.com），留空时按域名最后两段猜。

    source=interface 时 source_arg 是网卡名/别名或本机地址；source=api 时
    是返回 IP 的 http(s) 地址（纯文本或 JSON 均可）。local/public 会清空
    source_arg，避免改了来源却留着上一份参数。
    """
    provider = (provider or "cloudflare").strip().lower()
    if provider not in PROVIDERS:
        raise DdnsError(f"暂不支持的 DDNS 服务商：{provider}（目前支持 {', '.join(PROVIDERS)}）")
    domains = parse_domains(domain)
    zone = (zone or "").strip().lower().strip(".")
    source = (source or "local").strip().lower()
    if source not in SOURCES:
        raise DdnsError("source 只能是 local / public / interface / api / command")
    source_arg = (source_arg or "").strip()
    if source == "interface" and not source_arg:
        raise DdnsError("source=interface 需要 source_arg：网卡名（如 以太网）或本机地址")
    if source == "api":
        try:
            parsed = safe_urlsplit(source_arg)
        except ValueError as exc:
            raise DdnsError(
                "source=api 的 source_arg 不是合法 URL（必须是 http(s):// 地址）"
            ) from exc
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise DdnsError("source=api 的 source_arg 必须是 http(s):// 地址")
    if source == "command" and not source_arg:
        raise DdnsError("source=command 需要 source_arg：一条输出 IP 的命令")
    if source in ("local", "public"):
        source_arg = ""
    record_type = (record_type or "A").strip().upper()
    if record_type not in ("A", "AAAA"):
        raise DdnsError("record_type 只能是 A 或 AAAA")
    previous = load_config(store)
    config = {
        "provider": provider,
        "domain": domains[0],
        "domains": domains,
        "zone": zone,
        "source": source,
        "source_arg": source_arg,
        "record_type": record_type,
        "ttl": max(60, int(ttl or DEFAULT_TTL)),
        "interval": max(MIN_INTERVAL, int(interval or DEFAULT_INTERVAL)),
        "enabled": bool(enabled),
        "token_obf": previous.get("token_obf", ""),
        "key_id": previous.get("key_id", ""),
    }
    if token is not None:
        config["token_obf"] = crypto.obfuscate(str(token)) if token else ""
    if key_id is not None:
        config["key_id"] = str(key_id).strip()
    store.set_setting(CONFIG_KEY, config)
    return config


def configured(config: dict[str, Any]) -> bool:
    provider = config.get("provider")
    domains = config.get("domains") or ([config["domain"]] if config.get("domain") else [])
    if provider not in PROVIDERS or not domains or not config.get("token_obf"):
        return False
    if provider == "cloudflare":
        return bool(config.get("zone"))
    return bool(config.get("key_id"))


def _split_domain(domain: str, zone: str = "") -> tuple[str, str]:
    """FQDN → (主域名, 主机记录)；zone 为空时按最后两段猜。"""
    domain = (domain or "").strip().lower().strip(".")
    zone = (zone or "").strip().lower().strip(".")
    if not zone:
        parts = domain.split(".")
        zone = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    if domain == zone:
        return zone, "@"
    if not domain.endswith("." + zone):
        raise DdnsError(f"域名 {domain} 不在主域名 {zone} 下")
    return zone, domain[: -(len(zone) + 1)]


def _iface_match(alias: str, wanted: str) -> bool:
    """网卡名匹配：忽略大小写，先精确、再子串（界面名常带「以太网 2」）。"""
    alias_fold = str(alias or "").strip().casefold()
    wanted_fold = str(wanted or "").strip().casefold()
    if not alias_fold or not wanted_fold:
        return False
    return alias_fold == wanted_fold or wanted_fold in alias_fold


def _interface_address(name: str, record_type: str) -> tuple[str, str]:
    """指定网卡的本机地址：(地址, detail)。

    name 可以是网卡名（精确或子串，忽略大小写），也可以直接给本机地址。
    A 用 `access.local_ipv4_addresses()`（Windows netsh / Linux ip / macOS ifconfig）；
    AAAA 用 `ipv6.local_ipv6_addresses()`（Windows Get-NetIPAddress / POSIX ip/ifconfig）。
    """
    wanted = (name or "").strip()
    if not wanted:
        raise DdnsError("source=interface 需要 source_arg：网卡名或本机地址")
    try:
        literal = ipaddress.ip_address(wanted.split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:
        if record_type == "AAAA":
            if literal.version != 6 or not ipv6.is_usable_ipv6(str(literal)):
                raise DdnsError(f"{wanted} 不是可用的 IPv6 地址")
        else:
            if literal.version != 4:
                raise DdnsError(
                    f"{wanted} 不是 IPv4 地址；要写 AAAA 请加 --record-type AAAA"
                )
            if (
                literal.is_loopback
                or literal.is_link_local
                or literal.is_multicast
                or literal.is_unspecified
            ):
                raise DdnsError(f"{wanted} 不是可用的 IPv4 地址")
        return str(literal), "interface-literal"
    if record_type == "AAAA":
        for row in ipv6.local_ipv6_addresses():
            if _iface_match(str(row.get("interface") or ""), wanted):
                address = str(row.get("address") or "")
                if ipv6.is_usable_ipv6(address):
                    return address, f"interface:{row.get('interface')}"
        raise DdnsError(f"网卡 {wanted} 上没有可用的 IPv6 地址")
    for alias, address in access.local_ipv4_addresses():
        if not _iface_match(alias, wanted):
            continue
        try:
            parsed = ipaddress.IPv4Address(address)
        except ValueError:
            continue
        if (
            parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_multicast
            or parsed.is_unspecified
        ):
            continue
        return str(parsed), f"interface:{alias}"
    raise DdnsError(
        f"没找到网卡 {wanted} 的 IPv4 地址（网卡名可用 `campusnet access` 查看）"
    )


class _HttpOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """只跟随 http/https 重定向（审查 review8 security-surface-4）。

    CPython 默认 HTTPRedirectHandler 的 scheme 白名单含 ftp://：IP 接口或 DNS
    服务商（外部可控应答）回 302 Location: ftp://host/ 时，默认重定向处理器会
    让挂着的 FTPHandler 真的去连那个主机端口。非 http(s) 目标直接拒掉。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102, ANN001
        # 相对 Location 按 RFC 3986 相对当前 URL 解析后再判 scheme。
        target = urllib.parse.urljoin(str(req.full_url or ""), str(newurl or ""))
        try:
            scheme = safe_urlsplit(target).scheme.lower()
        except ValueError:
            scheme = ""
        if scheme not in ("http", "https"):
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                f"拒绝重定向到非 http/https 地址：{newurl}",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_opener() -> urllib.request.OpenerDirector:
    """DDNS 用的直连 opener：不读系统代理，重定向只认 http(s)（security-surface-4）。"""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _HttpOnlyRedirect()
    )


def _http_text(url: str, timeout: float) -> str:
    try:
        parsed = safe_urlsplit(url or "")
    except ValueError as exc:
        raise DdnsError(
            "source=api 的 source_arg 不是合法 URL（必须是 http(s):// 地址）"
        ) from exc
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise DdnsError("source=api 的 source_arg 必须是 http(s):// 地址")
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "text/plain, application/json",
            "User-Agent": "campusnet-ddns/1.0",
        },
    )
    opener = _http_opener()
    try:
        with opener.open(request, timeout=max(1.0, timeout)) as response:
            return response.read(64 * 1024).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise DdnsError(f"自定义 IP 接口请求失败：{exc}") from exc


def _run_command(command: str, timeout: float) -> str:
    """执行取址命令，返回 stdout；失败/超时转 DdnsError。

    命令来自用户配置，与 ddns-go 的 command 来源同义。错误信息里不回显
    命令本身（可能带 token），只带退出码或异常类型。
    """
    command = (command or "").strip()
    if not command:
        raise DdnsError("source=command 需要一条输出 IP 的命令")
    wait = max(1.0, min(float(timeout), COMMAND_TIMEOUT_MAX))
    kwargs: dict[str, Any] = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    try:
        proc = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            timeout=wait,
            **kwargs,
        )
    except subprocess.TimeoutExpired as exc:
        raise DdnsError(f"自定义命令超时（{wait:.0f}s）") from exc
    except (OSError, ValueError) as exc:
        raise DdnsError(f"自定义命令无法执行：{type(exc).__name__}") from exc
    stdout = decode_bytes(proc.stdout or b"")
    if proc.returncode != 0:
        stderr = decode_bytes(proc.stderr or b"").strip()
        tail = stderr[-200:] if stderr else ""
        raise DdnsError(
            f"自定义命令退出码 {proc.returncode}" + (f"：{tail}" if tail else "")
        )
    return stdout


def _extract_ip(text: str, record_type: str) -> str:
    """从纯文本/JSON 里挑第一个符合记录类型的地址。

    覆盖常见返回：`1.2.3.4`、`{"ip":"1.2.3.4"}`、Cloudflare trace 的
    `ip=1.2.3.4`；JSON 任意嵌套都看，最后再退回正则。回环/链路本地/
    未指定/组播一律不要。
    """
    wanted = 6 if record_type == "AAAA" else 4
    candidates: list[str] = []

    def _accept(value: str) -> None:
        try:
            parsed = ipaddress.ip_address(str(value).strip())
        except ValueError:
            return
        if parsed.version != wanted:
            return
        if (
            parsed.is_loopback
            or parsed.is_link_local
            or parsed.is_multicast
            or parsed.is_unspecified
        ):
            return
        candidates.append(str(parsed))

    raw = (text or "").strip()
    _accept(raw)
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        data = None
    if isinstance(data, dict):
        for key in (
            "ip",
            "address",
            "client_ip",
            "query",
            "origin",
            "YourFuckingIPAddress",
        ):
            value = data.get(key)
            if isinstance(value, str):
                _accept(value)
                if candidates:
                    break
    if isinstance(data, (dict, list)) and not candidates:
        queue: list[Any] = [data]
        index = 0
        while index < len(queue) and not candidates:
            item = queue[index]
            index += 1
            if isinstance(item, dict):
                queue.extend(item.values())
            elif isinstance(item, list):
                queue.extend(item)
            elif isinstance(item, str):
                _accept(item)
    if not candidates:
        pattern = (
            r"\b[0-9a-fA-F:]{2,}\b"
            if wanted == 6
            else r"\b\d{1,3}(?:\.\d{1,3}){3}\b"
        )
        for match in re.finditer(pattern, raw):
            _accept(match.group(0))
            if candidates:
                break
    if not candidates:
        family = "IPv6" if wanted == 6 else "IPv4"
        raise DdnsError(f"自定义 IP 接口的响应里没有可用的 {family} 地址")
    return candidates[0]


def current_ip(
    source: str = "local",
    timeout: float = 3.0,
    record_type: str = "A",
    source_arg: str = "",
) -> dict[str, Any]:
    """取要写入记录的值。

    A：local=本机默认路由源地址，public=HTTP 出口公网 IP，
    interface=指定网卡/本机地址，api=自定义 http(s) 接口返回的 IP。
    AAAA：IPv6 一般不做 NAT，local/public 都取 IPv6 默认出口源地址；
    interface 取指定网卡的 IPv6；api 从响应里挑 IPv6。
    """
    source = (source or "local").strip().lower()
    record_type = (record_type or "A").strip().upper()
    if record_type not in ("A", "AAAA"):
        raise DdnsError("record_type 只能是 A 或 AAAA")
    if source not in SOURCES:
        raise DdnsError("source 只能是 local / public / interface / api")
    if source == "interface":
        ip, detail = _interface_address(source_arg, record_type)
        return {
            "ip": ip,
            "source": source,
            "detail": detail,
            "type": record_type,
        }
    if source == "api":
        ip = _extract_ip(_http_text(source_arg, timeout), record_type)
        return {
            "ip": ip,
            "source": source,
            "detail": "custom-api",
            "type": record_type,
        }
    if source == "command":
        ip = _extract_ip(_run_command(source_arg, timeout), record_type)
        return {
            "ip": ip,
            "source": source,
            "detail": "command",
            "type": record_type,
        }
    if record_type == "AAAA":
        raw = ipv6.exit_ipv6(timeout=min(timeout, 1.0))
        if not raw or not ipv6.is_usable_ipv6(raw):
            raise DdnsError("没有可用的 IPv6 地址（先确认 IPv6 能出网）")
        address = ipaddress.IPv6Address(raw.split("%", 1)[0])
        return {
            "ip": str(address),
            "source": source,
            "detail": "ipv6-default-route",
            "type": "AAAA",
        }
    if source == "public":
        data = egress.public_ip_http(timeout=timeout)
        ip, detail = str(data.get("ip") or ""), str(data.get("source") or "")
    else:
        ip, detail = diagnose.local_ipv4(), "default-route"
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise DdnsError("没有可用的 IPv4 地址（先确认能上网）") from exc
    if address.version != 4:
        raise DdnsError("取到的是 IPv6 地址；要写 AAAA 请加 --record-type AAAA")
    return {"ip": str(address), "source": source, "detail": detail, "type": "A"}


def _http_json(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    # 紧凑序列化：DNSPod 的 TC3 签名按原样对 body 做 SHA256，带空格会签名不符。
    data = (
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if payload is not None
        else None
    )
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = _http_opener()
    try:
        with opener.open(request, timeout=timeout) as response:
            text = response.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        body = exc.read(4096).decode("utf-8", "replace")
        raise DdnsError(f"HTTP {exc.code}: {body[:200]}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise DdnsError(f"{type(exc).__name__}: {exc}") from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise DdnsError("服务端响应不是 JSON") from exc


def _cf_error(data: dict[str, Any]) -> str:
    errors = data.get("errors")
    if isinstance(errors, list) and errors:
        item = errors[0]
        if isinstance(item, dict) and item.get("message"):
            return str(item["message"])
    return "Cloudflare 返回 success=false"


def cloudflare_update(
    config: dict[str, Any], ip: str, timeout: float = 10.0
) -> dict[str, Any]:
    """新建或更新 Cloudflare 记录（A/AAAA）；同名同类型只保留一条。"""
    token = crypto.deobfuscate(str(config.get("token_obf") or ""))
    if not token:
        raise DdnsError("Cloudflare 令牌解不开（换机器后需要重新配置）")
    zone = str(config.get("zone") or "")
    domain = str(config.get("domain") or "")
    record_type = str(config.get("record_type") or "A").upper()
    base = f"{CF_API}/zones/{urllib.parse.quote(zone)}/dns_records"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    query = urllib.parse.urlencode({"type": record_type, "name": domain, "per_page": 1})
    listing = _http_json("GET", f"{base}?{query}", headers, timeout=timeout)
    if not listing.get("success"):
        raise DdnsError(_cf_error(listing))
    records = listing.get("result") or []
    payload = {
        "type": record_type,
        "name": domain,
        "content": ip,
        "ttl": int(config.get("ttl") or DEFAULT_TTL),
        "proxied": False,
    }
    if records:
        record_id = str(records[0].get("id") or "")
        result = _http_json("PUT", f"{base}/{record_id}", headers, payload, timeout=timeout)
        action = "updated"
    else:
        result = _http_json("POST", base, headers, payload, timeout=timeout)
        action = "created"
    if not result.get("success"):
        raise DdnsError(_cf_error(result))
    record = result.get("result") or {}
    return {
        "provider": "cloudflare",
        "action": action,
        "domain": domain,
        "ip": ip,
        "type": record_type,
        "record_id": str(record.get("id") or ""),
        "ttl": payload["ttl"],
    }


def _pe(value: Any) -> str:
    """阿里云 RPC 签名的 percent-encode：空格 %20、~ 不转义。"""
    return urllib.parse.quote(str(value), safe="~")


def _aliyun_params(
    config: dict[str, Any], action: str, extra: dict[str, Any]
) -> dict[str, str]:
    secret = crypto.deobfuscate(str(config.get("token_obf") or ""))
    key_id = str(config.get("key_id") or "")
    if not key_id or not secret:
        raise DdnsError("阿里云 AccessKey 不完整（需要 --key-id 和密钥）")
    params = {
        "Action": action,
        "Version": "2015-01-09",
        "Format": "JSON",
        "AccessKeyId": key_id,
        "SignatureMethod": "HMAC-SHA1",
        "SignatureVersion": "1.0",
        "SignatureNonce": uuid.uuid4().hex,
        "Timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    params.update({key: str(value) for key, value in extra.items()})
    canonical = "&".join(f"{_pe(key)}={_pe(params[key])}" for key in sorted(params))
    string_to_sign = "GET&%2F&" + _pe(canonical)
    digest = hmac.new(
        (secret + "&").encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha1
    ).digest()
    params["Signature"] = base64.b64encode(digest).decode("ascii")
    return params


def _aliyun_call(
    config: dict[str, Any], action: str, extra: dict[str, Any], timeout: float
) -> dict[str, Any]:
    params = _aliyun_params(config, action, extra)
    url = ALIYUN_API + "?" + "&".join(f"{_pe(k)}={_pe(v)}" for k, v in params.items())
    data = _http_json("GET", url, {"Accept": "application/json"}, timeout=timeout)
    code = str(data.get("Code") or "")
    if code:
        raise DdnsError(f"阿里云 {code}: {data.get('Message') or ''}")
    return data


def aliyun_update(config: dict[str, Any], ip: str, timeout: float = 10.0) -> dict[str, Any]:
    """阿里云 DNS：按 RR + 类型找记录，有则更新、无则新增。"""
    domain = str(config.get("domain") or "")
    zone, rr = _split_domain(domain, str(config.get("zone") or ""))
    record_type = str(config.get("record_type") or "A").upper()
    ttl = int(config.get("ttl") or DEFAULT_TTL)
    listing = _aliyun_call(
        config,
        "DescribeDomainRecords",
        {"DomainName": zone, "RRKeyWord": rr, "Type": record_type, "PageSize": 50},
        timeout,
    )
    records = (listing.get("DomainRecords") or {}).get("Record") or []
    if isinstance(records, dict):
        records = [records]
    record = next(
        (
            item
            for item in records
            if str(item.get("RR")) == rr
            and str(item.get("Type") or "").upper() == record_type
        ),
        None,
    )
    if record:
        result = _aliyun_call(
            config,
            "UpdateDomainRecord",
            {
                "RecordId": record.get("RecordId"),
                "RR": rr,
                "Type": record_type,
                "Value": ip,
                "TTL": ttl,
            },
            timeout,
        )
        action = "updated"
        record_id = str(record.get("RecordId") or "")
    else:
        result = _aliyun_call(
            config,
            "AddDomainRecord",
            {"DomainName": zone, "RR": rr, "Type": record_type, "Value": ip, "TTL": ttl},
            timeout,
        )
        action = "created"
        record_id = str(result.get("RecordId") or "")
    return {
        "provider": "aliyun",
        "action": action,
        "domain": domain,
        "ip": ip,
        "type": record_type,
        "record_id": record_id,
        "ttl": ttl,
    }


def _dnspod_call(
    config: dict[str, Any],
    action: str,
    payload: dict[str, Any],
    timeout: float,
) -> dict[str, Any]:
    secret_id = str(config.get("key_id") or "")
    secret_key = crypto.deobfuscate(str(config.get("token_obf") or ""))
    if not secret_id or not secret_key:
        raise DdnsError("DNSPod 凭据不完整（需要 --key-id 和密钥）")
    timestamp = int(time.time())
    date = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d")
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    host = "dnspod.tencentcloudapi.com"
    canonical_headers = f"content-type:application/json; charset=utf-8\nhost:{host}\n"
    signed_headers = "content-type;host"
    canonical_request = (
        f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n"
        + hashlib.sha256(body.encode("utf-8")).hexdigest()
    )
    scope = f"{date}/dnspod/tc3_request"
    string_to_sign = (
        "TC3-HMAC-SHA256\n"
        f"{timestamp}\n{scope}\n"
        + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    )

    def _sign(key: bytes, message: str) -> bytes:
        return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()

    secret_date = _sign(("TC3" + secret_key).encode("utf-8"), date)
    secret_service = _sign(secret_date, "dnspod")
    secret_signing = _sign(secret_service, "tc3_request")
    signature = hmac.new(
        secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    headers = {
        "Authorization": (
            f"TC3-HMAC-SHA256 Credential={secret_id}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
        "Content-Type": "application/json; charset=utf-8",
        "Host": host,
        "X-TC-Action": action,
        "X-TC-Version": "2021-03-23",
        "X-TC-Timestamp": str(timestamp),
    }
    data = _http_json("POST", DNSPOD_API, headers, payload, timeout=timeout)
    response = data.get("Response") or {}
    error = response.get("Error") or {}
    if error:
        raise DdnsError(f"DNSPod {error.get('Code')}: {error.get('Message') or ''}")
    return response


def dnspod_update(config: dict[str, Any], ip: str, timeout: float = 10.0) -> dict[str, Any]:
    """DNSPod（腾讯云 API 2021-03-23）：按主机记录找，有则改、无则建。"""
    domain = str(config.get("domain") or "")
    zone, rr = _split_domain(domain, str(config.get("zone") or ""))
    record_type = str(config.get("record_type") or "A").upper()
    ttl = int(config.get("ttl") or DEFAULT_TTL)
    listing = _dnspod_call(
        config,
        "DescribeRecordList",
        {"Domain": zone, "Subdomain": rr, "RecordType": record_type},
        timeout,
    )
    records = listing.get("RecordList") or []
    record = next(
        (
            item
            for item in records
            if str(item.get("Name")) == rr
            and str(item.get("Type") or "").upper() == record_type
        ),
        None,
    )
    record_line = "默认"
    if record:
        _dnspod_call(
            config,
            "ModifyRecord",
            {
                "Domain": zone,
                "RecordId": record.get("RecordId"),
                "SubDomain": rr,
                "RecordType": record_type,
                "RecordLine": record_line,
                "Value": ip,
                "TTL": ttl,
            },
            timeout,
        )
        action = "updated"
        record_id = str(record.get("RecordId") or "")
    else:
        created = _dnspod_call(
            config,
            "CreateRecord",
            {
                "Domain": zone,
                "SubDomain": rr,
                "RecordType": record_type,
                "RecordLine": record_line,
                "Value": ip,
                "TTL": ttl,
            },
            timeout,
        )
        action = "created"
        record_id = str(created.get("RecordId") or "")
    return {
        "provider": "dnspod",
        "action": action,
        "domain": domain,
        "ip": ip,
        "type": record_type,
        "record_id": record_id,
        "ttl": ttl,
    }


def _last_ip(store: Store) -> dict[str, Any]:
    last = store.get_setting(LAST_KEY, {})
    return last if isinstance(last, dict) else {}


def _notify_ddns(store: Store, domain: str, ip: str, action: str, record_type: str) -> None:
    """更新成功后按 notify_events 的 ddns 分类发通知；未开启则静默。"""
    try:
        from .notify import refresh

        notifier = refresh(None, store)
        notifier.send_event(
            "ddns",
            f"DDNS 更新 {domain} {record_type} → {ip}（{action}）",
            state="ddns",
        )
    except Exception:  # noqa: BLE001 - 通知失败不影响已完成的 DNS 更新
        pass


def _same_record(
    last: dict[str, Any] | None, ip: str, provider: str, record_type: str
) -> bool:
    return bool(
        last
        and last.get("ip") == ip
        and last.get("provider") == provider
        and str(last.get("type") or "A").upper() == record_type
    )


def _record_map(last: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """last.records：域名 → {ip,type,provider,at}；旧格式没有 records。"""
    raw = last.get("records")
    if not isinstance(raw, dict):
        return {}
    return {
        str(domain): dict(entry)
        for domain, entry in raw.items()
        if isinstance(entry, dict)
    }


def _last_for(
    last: dict[str, Any], records: dict[str, dict[str, Any]], domain: str
) -> dict[str, Any]:
    if domain in records:
        return records[domain]
    # 兼容旧 LAST_KEY：只有单条 top-level，且 domain 对得上才拿它判断跳过。
    if last.get("domain") == domain:
        return last
    return {}


def _save_last(
    store: Store,
    domains: list[str],
    results: list[dict[str, Any]],
    ip: str,
    provider: str,
    record_type: str,
    at: str,
) -> None:
    """逐域名记账；顶层字段保留第一个成功域名的值，旧调用方仍能读。"""
    try:
        records = _record_map(_last_ip(store))
        records = {domain: records[domain] for domain in domains if domain in records}
        for item in results:
            domain = str(item.get("domain") or "")
            if not domain:
                continue
            records[domain] = {
                "ip": ip,
                "type": record_type,
                "provider": provider,
                "at": at,
                "action": item.get("action")
                or ("skipped" if item.get("skipped") else "updated"),
            }
        touched = [str(item.get("domain")) for item in results if item.get("domain")]
        store.set_setting(
            LAST_KEY,
            {
                "ip": ip,
                "domain": (touched or domains)[0],
                "provider": provider,
                "type": record_type,
                "at": at,
                "records": records,
            },
        )
    except Exception:  # noqa: BLE001 - 记录失败不影响 DNS 已更新的事实
        pass


def _current_for_config(config: dict[str, Any], timeout: float) -> dict[str, Any]:
    """按配置取 IP；只有带参数的来源才传 source_arg，保持旧打桩兼容。"""
    source = str(config.get("source") or "local")
    record_type = str(config.get("record_type") or "A").upper()
    if source in ("interface", "api", "command"):
        return current_ip(
            source,
            timeout=timeout,
            record_type=record_type,
            source_arg=str(config.get("source_arg") or ""),
        )
    return current_ip(source, timeout=timeout, record_type=record_type)


def update(
    store: Store,
    *,
    dry_run: bool = False,
    force: bool = False,
    timeout: float = 10.0,
    stop: Any = None,
) -> dict[str, Any]:
    """取值 → 逐域名比对上次 → 调服务商；未变且未 force 的域名跳过。

    stop（threading.Event 或 None）置位后不再发起后续域名请求、不写库
    （审查 monitor-concurrency-3）。
    审查 monitor-concurrency-7：与 maybe_update/HTTP/CLI 共用 _ddns_lock 串行执行。
    """
    try:
        with _ddns_lock(store, stop=stop):
            return _update_locked(
                store, dry_run=dry_run, force=force, timeout=timeout, stop=stop
            )
    except DdnsStopped:
        # 等跨进程锁期间收到 stop：不再抛异常，返回与 _update_locked 入口一致的
        # 结构化 stopped 结果（审查 fix-regressions-2）。
        return _stopped_update_result(store)


def _stopped_update_result(store: Store) -> dict[str, Any]:
    """等锁期间收到 stop 时的结构化返回（形状与 _update_locked 入口一致）。"""
    try:
        config = load_config(store)
    except Exception:  # noqa: BLE001 - 读配置失败也给最小可用形状
        config = {}
    domains = list(config.get("domains") or [config.get("domain") or ""])
    try:
        ttl = int(config.get("ttl") or DEFAULT_TTL)
    except (TypeError, ValueError, OverflowError):
        ttl = DEFAULT_TTL
    return {
        "ok": False,
        "stopped": True,
        "provider": str(config.get("provider") or "cloudflare"),
        "domain": domains[0] if domains else "",
        "domains": domains,
        "ip": "",
        "type": str(config.get("record_type") or "A").upper(),
        "ttl": ttl,
        "results": [],
    }


def _update_locked(
    store: Store,
    *,
    dry_run: bool = False,
    force: bool = False,
    timeout: float = 10.0,
    stop: Any = None,
) -> dict[str, Any]:
    config = load_config(store)
    if not configured(config):
        raise DdnsError("DDNS 未配置：先跑 `campusnet ddns --configure ...`")
    domains = list(config.get("domains") or [config["domain"]])
    provider = str(config.get("provider") or "cloudflare")
    record_type = str(config.get("record_type") or "A").upper()
    ttl = int(config.get("ttl") or DEFAULT_TTL)
    if stop is not None and stop.is_set():
        return {
            "ok": False,
            "stopped": True,
            "provider": provider,
            "domain": domains[0],
            "domains": domains,
            "ip": "",
            "type": record_type,
            "ttl": ttl,
            "results": [],
        }
    current = _current_for_config(config, timeout=min(timeout, 5.0))
    last = _last_ip(store)
    record_map = _record_map(last)
    if dry_run:
        results: list[dict[str, Any]] = []
        for domain in domains:
            old = _last_for(last, record_map, domain)
            item: dict[str, Any] = {
                "domain": domain,
                "ip": current["ip"],
                "type": record_type,
                "ttl": ttl,
                "planned": {
                    "type": record_type,
                    "name": domain,
                    "content": current["ip"],
                    "ttl": ttl,
                },
            }
            if _same_record(old, current["ip"], provider, record_type) and not force:
                item["skipped"] = True
            results.append(item)
        return {
            "ok": True,
            "dry_run": True,
            "provider": provider,
            "domain": domains[0],
            "domains": domains,
            "ip": current["ip"],
            "type": record_type,
            "source": current["source"],
            "ttl": ttl,
            "planned": results[0]["planned"],
            "results": results,
        }
    updater = {
        "cloudflare": cloudflare_update,
        "aliyun": aliyun_update,
        "dnspod": dnspod_update,
    }.get(provider)
    if updater is None:
        raise DdnsError(f"不支持的 DDNS 服务商：{provider}")
    results = []
    errors: list[dict[str, str]] = []
    for domain in domains:
        if stop is not None and stop.is_set():
            # 审查 monitor-concurrency-3：停止指令置位后不再发后续域名请求，
            # 也不写库/事件/通知。
            return {
                "ok": False,
                "stopped": True,
                "provider": provider,
                "domain": domains[0],
                "domains": domains,
                "ip": current["ip"],
                "type": record_type,
                "source": current["source"],
                "ttl": ttl,
                "results": results,
            }
        old = _last_for(last, record_map, domain)
        if _same_record(old, current["ip"], provider, record_type) and not force:
            results.append(
                {
                    "ok": True,
                    "skipped": True,
                    "reason": "IP 未变化",
                    "provider": provider,
                    "domain": domain,
                    "ip": current["ip"],
                    "type": record_type,
                }
            )
            continue
        try:
            item = updater({**config, "domain": domain}, current["ip"], timeout=timeout)
        except DdnsError as exc:
            errors.append({"domain": domain, "error": str(exc)})
            continue
        item["source"] = current["source"]
        item["detail"] = current["detail"]
        item["type"] = record_type
        results.append(item)
    if stop is not None and stop.is_set():
        # 审查 monitor-concurrency-3：stop 在最后一个（默认唯一的）域名更新途中
        # 置位时，循环顶部的检查不再命中——这里补一次复查，已完成的 results 照常
        # 交给调用方，但不再写 LAST_KEY、写事件或发通知。
        return {
            "ok": False,
            "stopped": True,
            "provider": provider,
            "domain": domains[0],
            "domains": domains,
            "ip": current["ip"],
            "type": record_type,
            "source": current["source"],
            "ttl": ttl,
            "results": results,
        }
    if not results and errors:
        # 单域名全失败保持旧行为：直接抛，让 CLI/监控走原来的错误路径。
        raise DdnsError("; ".join(f"{e['domain']}: {e['error']}" for e in errors))
    at = _now_iso()
    _save_last(store, domains, results, current["ip"], provider, record_type, at)
    for item in results:
        if item.get("skipped"):
            continue
        try:
            store.add_event(
                f"DDNS 更新 {item['domain']} {record_type} → {current['ip']}（{item.get('action')}）",
                level="info",
                stage="ddns",
            )
        except Exception:  # noqa: BLE001
            pass
        _notify_ddns(
            store,
            str(item["domain"]),
            current["ip"],
            str(item.get("action")),
            record_type,
        )
    if errors:
        try:
            store.add_event(
                "DDNS 部分域名更新失败："
                + "; ".join(f"{e['domain']}: {e['error']}" for e in errors),
                level="warning",
                stage="ddns",
            )
        except Exception:  # noqa: BLE001
            pass
    out: dict[str, Any] = {
        "ok": not errors,
        "provider": provider,
        "domain": domains[0],
        "domains": domains,
        "ip": current["ip"],
        "type": record_type,
        "source": current["source"],
        "ttl": ttl,
        "results": results,
    }
    if errors:
        out["errors"] = errors
    if len(results) == 1:
        # 单域名保持旧形状：domain/ip/action/skipped 直接在顶层，老调用方不用改。
        out.update({key: value for key, value in results[0].items() if key != "ok"})
    else:
        out["skipped"] = bool(results) and all(item.get("skipped") for item in results)
        out["action"] = (
            "skipped"
            if out["skipped"]
            else "updated"
            if any(item.get("action") for item in results)
            else "partial"
        )
    return out


def maybe_update(
    store: Store, timeout: float = 6.0, stop: Any = None
) -> dict[str, Any] | None:
    """监控调用入口：未启用/未配置返回 None；按 interval 节流。

    stop（threading.Event 或 None）置位时不写节流键、不再发起更新请求
    （审查 monitor-concurrency-3）。
    审查 monitor-concurrency-7：节流判断与更新在 _ddns_lock 内完成，
    与手动更新/CLI 串行；跨进程锁等待超时返回结构化错误而不写库。
    审查 monitor-concurrency-5：启用/配置的快速判定挪到取锁之前——DDNS 未启用
    时监控每轮（15 秒）都会调这里，旧写法先取跨进程文件锁，每轮都建/删一次
    <db>.ddns.lock，锁路径不可用时还会白等 30 秒再报误导性的「另一个进程正在执行」。
    审查 monitor-concurrency-1：节流键在 update 返回后才写，update 途中 stop
    置位（返回 stopped）时不写，重启后的自动更新不会白挡一个 interval。
    """
    try:
        config = load_config(store)
    except Exception:  # noqa: BLE001 - 配置读不出来按未启用处理，交给下一轮
        return None
    if not config.get("enabled") or not configured(config):
        return None
    if stop is not None and stop.is_set():
        return None
    try:
        with _ddns_lock(store, stop=stop):
            return _maybe_update_locked(store, timeout=timeout, stop=stop)
    except DdnsStopped as exc:
        return {"ok": False, "stopped": True, "error": str(exc)}
    except DdnsError as exc:
        return {"ok": False, "error": str(exc)}


def _maybe_update_locked(
    store: Store, timeout: float = 6.0, stop: Any = None
) -> dict[str, Any] | None:
    config = load_config(store)
    if not config.get("enabled") or not configured(config):
        return None
    if stop is not None and stop.is_set():
        return None
    try:
        last_attempt = float(store.get_setting(ATTEMPT_KEY, 0) or 0)
    except (TypeError, ValueError, OverflowError):
        # 审查 storage-config-7：存量超大整数（10**400）float() 抛 OverflowError，
        # 与类型错误一样按 0 处理，避免每轮被外层吞掉、自动更新永久停摆。
        last_attempt = 0.0
    interval = max(MIN_INTERVAL, int(config.get("interval") or DEFAULT_INTERVAL))
    # 审查 monitor-concurrency-5：墙钟回拨后 now - last 为负，旧写法 `< interval`
    # 恒成立，DDNS 自动更新会静默停摆到时钟追上；负差值立即放行
    # （与 usage.maybe_sample 同口径）。
    if last_attempt and 0 <= time.time() - last_attempt < interval:
        return None
    try:
        if stop is not None:
            result = update(store, timeout=timeout, stop=stop)
        else:
            result = update(store, timeout=timeout)
    except DdnsStopped as exc:
        return {"ok": False, "stopped": True, "error": str(exc)}
    except DdnsError as exc:
        if stop is not None and stop.is_set():
            return {"ok": False, "stopped": True, "error": str(exc)}
        try:
            store.add_event(f"DDNS 更新失败：{exc}", level="warning", stage="ddns")
        except Exception:  # noqa: BLE001
            pass
        return {"ok": False, "error": str(exc)}
    # 审查 monitor-concurrency-1：节流键等到 update 真正返回之后才写；update 在
    # 最后一个/唯一一个域名更新途中被 stop 打断时返回 stopped（不写 LAST_KEY、
    # 不记事件、不发通知），此时若节流键已落库，重启后的自动更新会被 interval
    # （默认 300 秒）白挡一个周期。与 usage.maybe_sample 同口径。
    if not (isinstance(result, dict) and result.get("stopped")):
        try:
            store.set_setting(ATTEMPT_KEY, time.time())
        except Exception:  # noqa: BLE001
            pass
    return result


def status(store: Store, *, probe: bool = False) -> dict[str, Any]:
    """状态接口：令牌/Zone 只报是否配置，不回值。

    审查 P3-9：GET /api/ddns 与 `campusnet ddns` 都走这里，属只读查询；
    source=command 会跑 shell、source=api 会对外发 HTTP，两者默认不现取
    （current 改报 LAST_KEY 缓存的最近 IP，detail=cache）。确需现取时传
    probe=True，或走 POST /api/ddns/update dry_run=true。
    """
    config = load_config(store)
    last = _last_ip(store)
    current: dict[str, Any] | None = None
    error = ""
    record_type = str(config.get("record_type") or "A").upper()
    source = str(config.get("source") or "local")
    if source in ("command", "api") and not probe:
        # 审查 P3-9：只读状态不触发命令/外部请求，回缓存 IP
        cached_ip = str(last.get("ip") or "")
        if cached_ip:
            current = {
                "ip": cached_ip,
                "source": source,
                "detail": "cache",
                "type": str(last.get("type") or record_type).upper(),
            }
    else:
        try:
            current = _current_for_config(config, timeout=2.0)
        except DdnsError as exc:
            error = str(exc)
    return {
        "ok": configured(config),
        "enabled": bool(config.get("enabled")),
        "configured": configured(config),
        "provider": config.get("provider", ""),
        "domain": config.get("domain", ""),
        "domains": config.get("domains") or [],
        "record_type": record_type,
        "zone_set": bool(config.get("zone")),
        "token_set": bool(config.get("token_obf")),
        "key_id_set": bool(config.get("key_id")),
        "source": source,
        # source_arg 可能是带 token 的 URL，只报是否设置；网卡名可以露出来。
        "source_arg_set": bool(config.get("source_arg")),
        "interface": (
            str(config.get("source_arg") or "") if source == "interface" else ""
        ),
        "ttl": config.get("ttl", DEFAULT_TTL),
        "interval": config.get("interval", DEFAULT_INTERVAL),
        "last": last,
        "current": current,
        "error": error,
    }
