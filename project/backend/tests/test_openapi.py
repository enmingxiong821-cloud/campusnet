"""API 契约：与真实路由表保持一致，且版本化路径可用。"""

from __future__ import annotations

from campusnet import openapi
from campusnet import server as server_mod
from campusnet.monitor import MonitorManager


def _routes(store) -> set[tuple[str, str]]:  # noqa: ANN001
    handler = server_mod.build_handler(store, MonitorManager())
    return set(handler.routes)


def test_spec_covers_every_route(store) -> None:  # noqa: ANN001
    routes = _routes(store)

    spec = openapi.build(routes)

    assert spec["openapi"].startswith("3.1")
    assert spec["info"]["version"]
    for method, path in routes:
        entry = spec["paths"].get(openapi.versioned(path))
        assert entry is not None, f"契约里缺少 {path}"
        assert method.lower() in entry, f"契约里缺少 {method} {path}"
    # 契约里也不能有路由表之外的路径：手写漂移会被这条抓住
    assert set(spec["paths"]) == {openapi.versioned(path) for _, path in routes}


def test_spec_is_json_serializable(store) -> None:  # noqa: ANN001
    import json

    text = json.dumps(openapi.build(_routes(store)), ensure_ascii=False)

    assert "/api/v1/accounts" in text
    assert "/api/v1/power/{action}" in text


def test_versioned_keeps_non_api_paths() -> None:
    assert openapi.versioned("/healthz") == "/healthz"
    assert openapi.versioned("/api/health") == "/api/v1/health"
    assert openapi.versioned("/api/accounts/{id}/login") == "/api/v1/accounts/{id}/login"


def test_operation_tags_use_resource_segment() -> None:
    """审查 cli-api-1：tags 取 /api/<资源> 段，不再取到 {id} / 动作名 / 回落 system。"""
    assert openapi._tag("/api/accounts/{id}/login") == "accounts"
    assert openapi._tag("/api/accounts") == "accounts"
    assert openapi._tag("/api/ddns/update") == "ddns"
    assert openapi._tag("/api/speed/history/clear") == "speed"
    assert openapi._tag("/api/health") == "health"
    assert openapi._tag("/api") == "system"
    assert openapi._tag("/healthz") == "system"


def test_spec_tags_never_holder_or_action_names(store) -> None:  # noqa: ANN001
    routes = _routes(store)
    spec = openapi.build(routes)

    tags = {
        tag
        for methods in spec["paths"].values()
        for operation in methods.values()
        for tag in operation["tags"]
    }
    assert not (tags & {"{id}", "{action}", "update", "history", "clear"})
    for method, path in routes:
        entry = spec["paths"][openapi.versioned(path)][method.lower()]
        assert entry["tags"] == [openapi._tag(path)]
    assert spec["paths"][openapi.versioned("/api/accounts/{id}/login")]["post"]["tags"] == ["accounts"]
    assert spec["paths"][openapi.versioned("/api/accounts")]["get"]["tags"] == ["accounts"]


def test_every_operation_has_a_summary(store) -> None:  # noqa: ANN001
    spec = openapi.build(_routes(store))

    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            assert operation["summary"], f"{method} {path} 没有说明"


def test_ddns_and_usage_routes_have_chinese_summaries(store) -> None:  # noqa: ANN001
    """审查 P3-32：v2.9+ 新增的 ddns / usage 路由不能回落到裸「METHOD 路径」。"""
    routes = _routes(store)
    spec = openapi.build(routes)
    expected = [
        ("GET", "/api/ddns"),
        ("POST", "/api/ddns/update"),
        ("GET", "/api/usage"),
        ("POST", "/api/usage/sample"),
        ("GET", "/api/usage/history"),
        ("GET", "/api/usage/summary"),
    ]
    for method, path in expected:
        assert (method, path) in routes, f"路由表里缺少 {method} {path}"
        summary = spec["paths"][openapi.versioned(path)][method.lower()]["summary"]
        assert summary != f"{method} {path}", f"{method} {path} 仍是 fallback 文案"
        assert any("\u4e00" <= ch <= "\u9fff" for ch in summary), summary


def test_responses_reflect_real_status_codes(store) -> None:  # noqa: ANN001
    """审查 cli-api-11：契约状态码要与实现一致，不能只有一套手写常量。"""
    spec = openapi.build(_routes(store))

    def responses(method: str, path: str) -> dict:
        return spec["paths"][openapi.versioned(path)][method.lower()]["responses"]

    # 创建类返回 201 而不是 200
    for path in ("/api/accounts", "/api/wake-plans", "/api/devices"):
        codes = responses("POST", path)
        assert "201" in codes and "200" not in codes, (path, codes)
    # 模板路由与资源查询会 404
    for method, path in (
        ("PUT", "/api/accounts/{id}"),
        ("DELETE", "/api/accounts/{id}"),
        ("POST", "/api/accounts/{id}/login"),
        ("DELETE", "/api/wake-plans/{id}"),
        ("DELETE", "/api/devices/{id}"),
        ("POST", "/api/devices/{id}/wake"),
        ("POST", "/api/power/{action}"),
        ("POST", "/api/plugins/run"),
    ):
        assert "404" in responses(method, path), (method, path)
    # 冲突、过大、媒体类型、上游失败、限速
    assert "409" in responses("POST", "/api/check")
    assert "413" in responses("GET", "/api/settings")
    assert "415" in responses("POST", "/api/bootstart/install")
    assert "415" in responses("POST", "/api/bootstart/uninstall")
    assert "502" in responses("POST", "/api/notify/test")
    assert "429" in responses("POST", "/api/pair/claim")
    # 每个操作都有成功码与通用错误码
    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            codes = operation["responses"]
            assert ("200" in codes) or ("201" in codes), (method, path, codes)
            for code in ("400", "401", "403", "413", "500"):
                assert code in codes, (method, path, code)


def test_template_paths_declare_required_path_parameters(store) -> None:  # noqa: ANN001
    """审查 cli-api-18：模板路径的 {id} / {action} 必须有 in=path、required=true 的参数。

    审查 cli-api-4：parameters 里现在还会带 in=query 的参数（如 /api/v1/diagnose
    的 mtu / mtu_target），这里只挑 in=path 的比。
    """
    import re

    spec = openapi.build(_routes(store))
    template_count = 0
    for path, methods in spec["paths"].items():
        names = re.findall(r"\{([^{}]+)\}", path)
        if names:
            template_count += 1
        for method, operation in methods.items():
            params = operation.get("parameters", [])
            path_params = [p for p in params if p.get("in") == "path"]
            assert [p["name"] for p in path_params] == names, f"{method} {path}"
            assert all(
                p["in"] == "path"
                and p["required"] is True
                and p["schema"] == {"type": "string"}
                for p in path_params
            ), f"{method} {path}"
    assert template_count >= 2
    assert spec["paths"]["/api/v1/accounts/{id}"]["put"]["parameters"] == [
        {"name": "id", "in": "path", "required": True, "schema": {"type": "string"}}
    ]
    assert spec["paths"]["/api/v1/power/{action}"]["post"]["parameters"][0]["name"] == "action"


def test_write_operations_declare_json_request_body(store) -> None:  # noqa: ANN001
    """审查 cli-api-18：POST/PUT/PATCH 补最简 JSON requestBody，只读方法不声明。"""
    spec = openapi.build(_routes(store))

    post_accounts = spec["paths"]["/api/v1/accounts"]["post"]
    assert post_accounts["requestBody"]["content"]["application/json"]["schema"] == {
        "type": "object"
    }
    assert "requestBody" not in spec["paths"]["/api/v1/accounts"]["get"]

    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            if method in ("post", "put", "patch"):
                assert "requestBody" in operation, f"{method} {path}"
            else:
                assert "requestBody" not in operation, f"{method} {path}"
