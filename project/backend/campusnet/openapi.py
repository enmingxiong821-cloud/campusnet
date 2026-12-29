"""API 契约：从真实路由表生成 OpenAPI 3.1 描述。

为什么从路由表生成而不是手写：手写的契约一定会漂移。这里让「契约」只是路由表
的一个视图（`/api/accounts` → `/api/v1/accounts`），再用测试锁住两边一致——
加了路由却忘了更新契约，或者契约里写了不存在的路径，测试会直接报红。

`/api/...` 依旧可用（老前端与扩展不受影响），`/api/v1/...` 是版本化别名，
给将来的移动端用：接口要改时可以在 v2 并存，而不是把现有客户端全弄坏。
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from . import __version__

PREFIX = "/api/v1"

_JSON = {"application/json": {"schema": {"type": "object"}}}

_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")

#: 带 JSON 请求体的写方法；GET / DELETE 不声明 requestBody。
_BODY_METHODS = frozenset({"post", "put", "patch"})

#: 主要接口的中文说明；没列到的自动回落成「METHOD 路径」。
_SUMMARIES: dict[tuple[str, str], str] = {
    ("GET", "/api/health"): "健康检查（版本与账号数）",
    ("GET", "/healthz"): "存活探针",
    ("GET", "/api/accounts"): "列出账号",
    ("POST", "/api/accounts"): "新增账号",
    ("PUT", "/api/accounts/{id}"): "更新账号",
    ("DELETE", "/api/accounts/{id}"): "删除账号",
    ("GET", "/api/probe"): "探活一次（不改状态）",
    ("GET", "/api/detect-portal"): "从跳转里识别门户地址",
    ("GET", "/api/network/interfaces"): "列出本机网卡与 IPv4（账号绑定网卡用）",
    ("GET", "/api/discover"): "自动发现本网门户与字段",
    ("GET", "/api/progress"): "拉取实时检测进度（增量）",
    ("POST", "/api/accounts/{id}/login"): "手动登录某个账号",
    ("POST", "/api/accounts/{id}/logout"): "主动注销账号会话（可附 pause_seconds 暂停自动重连）",
    ("POST", "/api/accounts/{id}/resume"): "清除手动注销的暂停，恢复自动重连",
    ("POST", "/api/check"): "立即检测全部启用账号",
    ("GET", "/api/monitor"): "监控运行状态",
    ("POST", "/api/monitor/start"): "启动监控并保存设置",
    ("POST", "/api/monitor/stop"): "停止监控",
    ("GET", "/api/events"): "查看事件日志",
    ("POST", "/api/events/clear"): "清空事件日志",
    ("GET", "/api/settings"): "读取设置",
    ("PUT", "/api/settings"): "写入设置",
    ("GET", "/api/bootstart"): "查看开机自启动状态",
    ("POST", "/api/bootstart/install"): "注册开机自启动",
    ("POST", "/api/bootstart/uninstall"): "移除开机自启动",
    ("GET", "/api/power/info"): "远程开机需要的信息（网卡 MAC 与唤醒命令）",
    ("POST", "/api/power/{action}"): "远程关机或重启（需 confirm）",
    ("GET", "/api/doctor/power"): "电源体检（远程开关机前置条件）",
    ("POST", "/api/doctor/power/fix"): "批量修复可自动化的电源体检项（需 confirm）",
    ("GET", "/api/wake-plans"): "列出唤醒计划",
    ("POST", "/api/wake-plans"): "新增唤醒计划",
    ("DELETE", "/api/wake-plans/{id}"): "删除唤醒计划",
    ("GET", "/api/devices"): "列出可唤醒设备",
    ("POST", "/api/devices"): "新增可唤醒设备",
    ("DELETE", "/api/devices/{id}"): "删除可唤醒设备",
    ("POST", "/api/devices/{id}/wake"): "一键唤醒设备",
    ("POST", "/api/pair"): "生成一次性扫码配对码",
    ("POST", "/api/pair/claim"): "凭配对码换取控制台会话",
    ("GET", "/api/notify/channels"): "列出可选通知渠道",
    ("POST", "/api/notify/test"): "按当前配置发送测试通知",
    ("GET", "/api/quality"): "网络质量：最近采样、历史与汇总",
    ("POST", "/api/quality/sample"): "立即采样一次网络质量",
    # 审查 P3-32：v2.9+ 新增的 ddns / usage 路由原先没登记，契约里回落到裸
    # 「METHOD 路径」，与「主要接口有中文说明」的宣发不一致。
    ("GET", "/api/ddns"): "查看 DDNS 配置与状态",
    ("POST", "/api/ddns/update"): "立即更新 DDNS 记录",
    ("GET", "/api/usage"): "查询会话用量（SRUN，免凭据）",
    ("POST", "/api/usage/sample"): "立即采样一次会话用量",
    ("GET", "/api/usage/history"): "查看用量采样历史",
    ("GET", "/api/usage/summary"): "今日用量汇总",
    ("GET", "/api/speed"): "网速体检（链路 / TCP / 限流 / 电源 / DNS）",
    ("POST", "/api/speed/test"): "多线程并发测速",
    ("POST", "/api/speed/fix"): "应用或恢复网速调优设置（需 confirm）",
    ("GET", "/api/speed/history"): "测速历史（?limit= 控制条数）",
    ("POST", "/api/speed/history/clear"): "清空测速历史",
    ("GET", "/api/egress"): "出口体检（公网 IPv4 / STUN 映射 / NAT 行为）",
    ("GET", "/api/wifi/scan"): "扫描附近无线 AP（SSID / BSSID / 信号 / 频段 / 认证）",
    ("GET", "/api/failover"): "双网卡主备状态（出口列表 / 可选逐个探测）",
    ("POST", "/api/failover/switch"): "按度量切换默认出口（需 confirm；需管理员）",
    ("POST", "/api/failover/restore"): "恢复切换前的接口度量（需 confirm）",
    ("POST", "/api/wifi/connect"): "连接指定 SSID 或按信号挑选最佳已保存 AP",
    ("GET", "/api/ipv6"): "IPv6 体检（本地地址 / 默认出口 / 连通性）",
    ("GET", "/api/diagnose"): "离线诊断：网卡 / 网关 / DNS / 门户哪一层断了（可选 ?mtu=1 测路径 MTU）",
    ("GET", "/api/plugins"): "列出已发现的外挂插件与加载错误",
    ("POST", "/api/plugins/run"): "按名称执行一个插件（name / payload）",
    ("GET", "/api/auth/status"): "控制台认证状态",
    ("POST", "/api/auth/login"): "用令牌登录控制台",
    ("POST", "/api/auth/logout"): "退出控制台登录",
}


#: 通用错误响应（审查 cli-api-11：响应状态码不能再是一套手写的 200/400/401/403/500）。
#: 413 来自分发层对所有请求的 1 MiB 请求体上限，任何操作都可能遇到。
_BASE_RESPONSES: dict[str, str] = {
    "400": "参数错误",
    "401": "需要控制台令牌",
    "403": "跨来源请求被拒绝",
    "413": "请求体超过 1 MiB 上限",
    "500": "服务端错误",
}

#: 返回 201 的创建类路由；其余成功均为 200。
_CREATED_ROUTES = frozenset(
    {
        ("POST", "/api/accounts"),
        ("POST", "/api/wake-plans"),
        ("POST", "/api/devices"),
    }
)

#: 个别路由除通用状态码外还会返回的状态码与说明。
_EXTRA_RESPONSES: dict[tuple[str, str], dict[str, str]] = {
    ("PUT", "/api/accounts/{id}"): {"404": "账号不存在"},
    ("DELETE", "/api/accounts/{id}"): {"404": "账号不存在"},
    ("POST", "/api/accounts/{id}/login"): {"404": "账号不存在"},
    ("POST", "/api/accounts/{id}/logout"): {"404": "账号不存在"},
    ("POST", "/api/accounts/{id}/resume"): {"404": "账号不存在"},
    ("POST", "/api/check"): {"409": "后台检测正在进行中，请稍后再试"},
    ("POST", "/api/bootstart/install"): {"415": "要求 application/json"},
    ("POST", "/api/bootstart/uninstall"): {"415": "要求 application/json"},
    ("POST", "/api/power/{action}"): {"404": "不支持的电源操作"},
    ("POST", "/api/notify/test"): {"502": "测试通知发送失败"},
    ("DELETE", "/api/wake-plans/{id}"): {"404": "计划不存在"},
    ("DELETE", "/api/devices/{id}"): {"404": "设备不存在"},
    ("POST", "/api/devices/{id}/wake"): {"404": "设备不存在"},
    ("POST", "/api/pair/claim"): {"429": "尝试次数过多，请稍后再试"},
    ("POST", "/api/failover/switch"): {"404": "没有匹配的出口网卡"},
    ("POST", "/api/plugins/run"): {"404": "插件不存在"},
}


def _responses(method: str, path: str) -> dict[str, Any]:
    """按路由给出响应契约：创建类 201，其余 200，再叠加通用与路由专属错误码。"""
    created = (method, path) in _CREATED_ROUTES
    responses: dict[str, Any] = {
        "201" if created else "200": {
            "description": "已创建" if created else "成功",
            "content": _JSON,
        }
    }
    for code, description in _BASE_RESPONSES.items():
        responses[code] = {"description": description}
    for code, description in _EXTRA_RESPONSES.get((method, path), {}).items():
        responses.setdefault(code, {"description": description})
    return responses


def versioned(path: str) -> str:
    """把 /api/x 映射到 /api/v1/x；非 /api 路径原样保留。"""
    if path.startswith("/api/"):
        return PREFIX + path[len("/api") :]
    return path


def _tag(path: str) -> str:
    """按资源段（/api/<资源>/...）打 tag；不足两段或非 /api 路径归 system。

    审查 cli-api-1：旧实现取 parts[2]，/api/accounts/{id}/login 的 tag 变成
    "{id}"、/api/ddns/update 变成 "update"，/api/accounts 反而归 system。
    """
    parts = [item for item in path.strip("/").split("/") if item]
    if len(parts) >= 2 and parts[0] == "api":
        return parts[1]
    return "system"


def _path_parameters(path: str) -> list[dict[str, Any]]:
    """路径模板里的 {name} → path 参数对象（in: path, required: true）。

    审查 cli-api-18：/api/v1/accounts/{id}、/api/v1/power/{action} 这类模板路径
    以前没有任何 parameters，OpenAPI 3.1 的 Path Templating 要求每个模板段都有
    对应参数声明，否则规范校验器 / 代码生成器会报 "path parameter id is not defined"。
    """
    names: list[str] = []
    for name in _PATH_PARAM_RE.findall(path):
        if name not in names:
            names.append(name)
    return [
        {"name": name, "in": "path", "required": True, "schema": {"type": "string"}}
        for name in names
    ]


def build(routes: Iterable[tuple[str, str]]) -> dict[str, Any]:
    """按路由表生成契约；routes 是 (方法, 路径) 的集合。"""
    paths: dict[str, dict[str, Any]] = {}
    for method, path in routes:
        target = versioned(path)
        entry = paths.setdefault(target, {})
        operation: dict[str, Any] = {
            "summary": _SUMMARIES.get((method, path), f"{method} {path}"),
            "tags": [_tag(path)],
            "responses": _responses(method, path),
        }
        parameters = _path_parameters(target)
        if parameters:
            operation["parameters"] = parameters
        if method.lower() in _BODY_METHODS:
            # 最简请求体契约：POST/PUT/PATCH 接受 JSON 对象（是否必填因路由而异，
            # 不写 required=true，避免空体 POST（如 /api/check）被工具判成不合规）。
            operation["requestBody"] = {
                "required": False,
                "content": {"application/json": {"schema": {"type": "object"}}},
            }
        entry[method.lower()] = operation
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "校园网自连 · 控制台 API",
            "version": __version__,
            "description": (
                "由真实路由表生成。/api/v1/... 是版本化路径；不带 v1 的旧路径仍然可用。"
            ),
        },
        "paths": paths,
    }
