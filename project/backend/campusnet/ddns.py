"""DDNS 动态域名：把本机/出口 IPv4 写到域名 A 记录（Cloudflare）。

配置存 settings `ddns_config`：令牌经 crypto.obfuscate 加密后放 `token_obf`，
状态接口只回「是否已配置」，不回令牌本身。更新成功后把 IP 写进 `ddns_last`，
IP 没变时跳过请求；监控按 `interval` 节流调用 `maybe_update()`。

目前只做 Cloudflare（API Token + Zone ID）。其它服务商在 provider 字段上
留了口子，签名与接口差异太大，没验证过的实现不塞进来。
"""

from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from typing import Any

from . import crypto, diagnose, egress
from .storage import Store

CONFIG_KEY = "ddns_config"
LAST_KEY = "ddns_last"
ATTEMPT_KEY = "ddns_last_attempt"
CF_API = "https://api.cloudflare.com/client/v4"
DEFAULT_INTERVAL = 300
DEFAULT_TTL = 600
MIN_INTERVAL = 30
PROVIDERS = ("cloudflare",)


class DdnsError(Exception):
    pass


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def load_config(store: Store) -> dict[str, Any]:
    raw = store.get_setting(CONFIG_KEY, {})
    config: dict[str, Any] = {
        "provider": "cloudflare",
        "domain": "",
        "zone": "",
        "source": "local",
        "ttl": DEFAULT_TTL,
        "interval": DEFAULT_INTERVAL,
        "enabled": False,
        "token_obf": "",
    }
    if isinstance(raw, dict):
        for key in config:
            if key in raw:
                config[key] = raw[key]
    return config


def save_config(
    store: Store,
    *,
    provider: str = "cloudflare",
    domain: str = "",
    zone: str = "",
    token: str | None = None,
    source: str = "local",
    ttl: int = DEFAULT_TTL,
    interval: int = DEFAULT_INTERVAL,
    enabled: bool = True,
) -> dict[str, Any]:
    """保存配置；token 传空串表示清除，传 None 表示保留旧令牌。"""
    provider = (provider or "cloudflare").strip().lower()
    if provider not in PROVIDERS:
        raise DdnsError(f"暂不支持的 DDNS 服务商：{provider}（目前支持 {', '.join(PROVIDERS)}）")
    domain = (domain or "").strip().lower().strip(".")
    if not domain or "." not in domain:
        raise DdnsError("域名必须是完整 FQDN，如 home.example.com")
    zone = (zone or "").strip()
    source = (source or "local").strip().lower()
    if source not in ("local", "public"):
        raise DdnsError("source 只能是 local（本机内网 IP）或 public（出口公网 IP）")
    previous = load_config(store)
    config = {
        "provider": provider,
        "domain": domain,
        "zone": zone,
        "source": source,
        "ttl": max(60, int(ttl or DEFAULT_TTL)),
        "interval": max(MIN_INTERVAL, int(interval or DEFAULT_INTERVAL)),
        "enabled": bool(enabled),
        "token_obf": previous.get("token_obf", ""),
    }
    if token is not None:
        config["token_obf"] = crypto.obfuscate(str(token)) if token else ""
    store.set_setting(CONFIG_KEY, config)
    return config


def configured(config: dict[str, Any]) -> bool:
    return bool(
        config.get("provider") in PROVIDERS
        and config.get("domain")
        and config.get("zone")
        and config.get("token_obf")
    )


def current_ip(source: str = "local", timeout: float = 3.0) -> dict[str, Any]:
    """取要写入 A 记录的 IPv4；local=本机默认路由源地址，public=HTTP 出口。"""
    source = (source or "local").strip().lower()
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
        raise DdnsError("DDNS 目前只支持 IPv4 A 记录")
    return {"ip": str(address), "source": source, "detail": detail}


def _http_json(
    method: str,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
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
    """新建或更新 Cloudflare A 记录；同名只保留一条。"""
    token = crypto.deobfuscate(str(config.get("token_obf") or ""))
    if not token:
        raise DdnsError("Cloudflare 令牌解不开（换机器后需要重新配置）")
    zone = str(config.get("zone") or "")
    domain = str(config.get("domain") or "")
    base = f"{CF_API}/zones/{urllib.parse.quote(zone)}/dns_records"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    query = urllib.parse.urlencode({"type": "A", "name": domain, "per_page": 1})
    listing = _http_json("GET", f"{base}?{query}", headers, timeout=timeout)
    if not listing.get("success"):
        raise DdnsError(_cf_error(listing))
    records = listing.get("result") or []
    payload = {
        "type": "A",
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
        "record_id": str(record.get("id") or ""),
        "ttl": payload["ttl"],
    }


def _last_ip(store: Store) -> dict[str, Any]:
    last = store.get_setting(LAST_KEY, {})
    return last if isinstance(last, dict) else {}


def update(
    store: Store,
    *,
    dry_run: bool = False,
    force: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """取 IP → 比对上次 → 调服务商；IP 未变且未 force 时跳过。"""
    config = load_config(store)
    if not configured(config):
        raise DdnsError("DDNS 未配置：先跑 `campusnet ddns --configure ...`")
    current = current_ip(str(config.get("source") or "local"), timeout=min(timeout, 5.0))
    last = _last_ip(store)
    same = bool(
        last
        and last.get("ip") == current["ip"]
        and last.get("domain") == config["domain"]
        and last.get("provider") == config["provider"]
    )
    if same and not force:
        return {
            "ok": True,
            "skipped": True,
            "reason": "IP 未变化",
            "provider": config["provider"],
            "domain": config["domain"],
            "ip": current["ip"],
            "source": current["source"],
            "last": last,
        }
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "provider": config["provider"],
            "domain": config["domain"],
            "ip": current["ip"],
            "source": current["source"],
            "planned": {
                "type": "A",
                "name": config["domain"],
                "content": current["ip"],
                "ttl": int(config.get("ttl") or DEFAULT_TTL),
            },
        }
    result = cloudflare_update(config, current["ip"], timeout=timeout)
    result["source"] = current["source"]
    result["detail"] = current["detail"]
    try:
        store.set_setting(
            LAST_KEY,
            {
                "ip": current["ip"],
                "domain": config["domain"],
                "provider": config["provider"],
                "at": _now_iso(),
            },
        )
    except Exception:  # noqa: BLE001 - 记录失败不影响 DNS 已更新的事实
        pass
    try:
        store.add_event(
            f"DDNS 更新 {config['domain']} → {current['ip']}（{result['action']}）",
            level="info",
            stage="ddns",
        )
    except Exception:  # noqa: BLE001
        pass
    return {"ok": True, **result}


def maybe_update(store: Store, timeout: float = 6.0) -> dict[str, Any] | None:
    """监控调用入口：未启用/未配置返回 None；按 interval 节流。"""
    config = load_config(store)
    if not config.get("enabled") or not configured(config):
        return None
    try:
        last_attempt = float(store.get_setting(ATTEMPT_KEY, 0) or 0)
    except (TypeError, ValueError):
        last_attempt = 0.0
    interval = max(MIN_INTERVAL, int(config.get("interval") or DEFAULT_INTERVAL))
    if time.time() - last_attempt < interval:
        return None
    try:
        store.set_setting(ATTEMPT_KEY, time.time())
    except Exception:  # noqa: BLE001
        pass
    try:
        return update(store, timeout=timeout)
    except DdnsError as exc:
        try:
            store.add_event(f"DDNS 更新失败：{exc}", level="warning", stage="ddns")
        except Exception:  # noqa: BLE001
            pass
        return {"ok": False, "error": str(exc)}


def status(store: Store) -> dict[str, Any]:
    """状态接口：令牌/Zone 只报是否配置，不回值。"""
    config = load_config(store)
    last = _last_ip(store)
    current: dict[str, Any] | None = None
    error = ""
    try:
        current = current_ip(str(config.get("source") or "local"), timeout=2.0)
    except DdnsError as exc:
        error = str(exc)
    return {
        "ok": configured(config),
        "enabled": bool(config.get("enabled")),
        "configured": configured(config),
        "provider": config.get("provider", ""),
        "domain": config.get("domain", ""),
        "zone_set": bool(config.get("zone")),
        "token_set": bool(config.get("token_obf")),
        "source": config.get("source", "local"),
        "ttl": config.get("ttl", DEFAULT_TTL),
        "interval": config.get("interval", DEFAULT_INTERVAL),
        "last": last,
        "current": current,
        "error": error,
    }
