"""round5 G7 文档一致性：底稿计数、日志路径、插件调用约定与 README 口径。"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
THREAT_INTEL_DOC = ROOT / "doc/威胁情报-隐身层技术拆解与检测特征.md"
DETECTION_README = ROOT / "detection/README.md"


def _threat_intel() -> str:
    return THREAT_INTEL_DOC.read_text(encoding="utf-8")


def test_threat_intel_doc_counts_match_detection_readme() -> None:
    """docs-consistency-1：底稿与 detection/README 的计数必须与仓库真实夹具/规则数一致。

    之前只做「两份文档互锁」：events.jsonl 从 124 增到 132 条后，两份文档一起留着
    旧数测试仍全绿，给过期数字背书。现在直接数 detection/fixtures/events.jsonl 的
    非空行数与 detection/rules/*.yml 的规则文件数，再从 README 解析文档里的数字比对。
    """
    text = _threat_intel()
    detection = DETECTION_README.read_text(encoding="utf-8")
    rule_files = {path.stem for path in (ROOT / "detection" / "rules").glob("*.yml")}
    rule_names = sorted(rule_files)
    events_lines = [
        line
        for line in (ROOT / "detection" / "fixtures" / "events.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    actual_rules = str(len(rule_files))
    actual_fixtures = str(len(events_lines))
    assert rule_files, "detection/rules 下应有 Sigma 规则文件"
    assert events_lines, "detection/fixtures/events.jsonl 不应为空"
    match = re.search(r"(\d+) 条 Sigma × (\d+) 条事件夹具", detection)
    assert match, "detection/README.md 应写明规则数与夹具数"
    rule_count, fixture_count = match.group(1), match.group(2)
    assert rule_count == actual_rules, (
        f"detection/README.md 写 {rule_count} 条 Sigma，实际规则文件 {actual_rules} 个"
    )
    assert fixture_count == actual_fixtures, (
        f"detection/README.md 写 {fixture_count} 条事件夹具，"
        f"events.jsonl 实际 {actual_fixtures} 条非空行"
    )
    assert f"| `fixtures/events.jsonl` | {actual_fixtures} 条事件夹具" in detection
    assert f"| `rules/DET-S*.yml` | {actual_rules} 条 Sigma 规则" in detection
    # review9 docs-consistency-1：HTTP 签名/夹具计数同样以真实资产为准，不再写死旧数 9/41。
    signatures = json.loads(
        (ROOT / "detection" / "network" / "signatures.json").read_text(encoding="utf-8")
    )["signatures"]
    http_lines = [
        line
        for line in (ROOT / "detection" / "network" / "http_fixtures.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    actual_http_sigs = str(len(signatures))
    actual_http_fixtures = str(len(http_lines))
    assert signatures, "detection/network/signatures.json 的 signatures 不应为空"
    assert http_lines, "detection/network/http_fixtures.jsonl 不应为空"
    assert f"{actual_http_sigs} 条 HTTP 签名 × {actual_http_fixtures} 条请求" in detection
    assert f"| `network/signatures.json` | {actual_http_sigs} 条归一化 HTTP 签名" in detection
    assert f"| `network/http_fixtures.jsonl` | {actual_http_fixtures} 条请求夹具" in detection
    assert f"HTTP {actual_http_fixtures} 条夹具全部通过" in text
    assert f"HTTP {actual_http_fixtures} 条 / beacon 6 条 / TLS 9 条" in text
    assert f"HTTP {actual_http_fixtures} 条、beacon 6 条、TLS 9 条无失败" in text
    for stale_http in ("HTTP 41 条", "9 条归一化 HTTP 签名", "41 条请求夹具"):
        assert stale_http not in text, f"底稿仍留着旧 HTTP 计数：{stale_http}"
        assert stale_http not in detection, f"detection/README.md 仍留着旧 HTTP 计数：{stale_http}"
    assert f"{rule_count} 条 Sigma" in text
    assert f"（{fixture_count} 条）" in text
    assert f"{rule_count} 条规则 × {fixture_count} 条事件夹具" in text
    assert f"预期：{rule_count} 条规则全部 OK" in text
    assert f"{rule_count} 条规则正例命中数" in text
    for stale in ("18 条 Sigma", "18 条规则", "112 条", "41 passed", "四条规则均为"):
        assert stale not in text, f"底稿仍留着旧计数：{stale}"
    assert "DET-S1-01…06" in text
    assert "`DET-S1-05`" in text and "`DET-S1-06`" in text
    passed = re.search(r"pytest (\d+) passed", detection)
    assert passed, "detection/README.md 应写明自测 passed 数量"
    assert f"{passed.group(1)} passed" in text
    assert f"{passed.group(1)} 条自测" in detection
    assert {"DET-S1-05", "DET-S1-06"} <= set(rule_names)


def test_threat_intel_doc_platform_coverage_matches_detection_readme() -> None:
    """docs-consistency-2：平台覆盖说明要与 DET-S1-05/06 及 detection/README 一致。"""
    text = _threat_intel()
    assert "主机侧 Sigma 规则目前全部面向 Windows" not in text
    assert "尚无对应规则与夹具" not in text
    assert "`product: linux`" in text and "`product: macos`" in text
    for name, product in (("DET-S1-05", "linux"), ("DET-S1-06", "macos")):
        rule = (ROOT / "detection" / "rules" / f"{name}.yml").read_text(encoding="utf-8")
        assert f"product: {product}" in rule, f"{name}.yml 的 logsource.product 应为 {product}"
        assert name in text
        assert name in DETECTION_README.read_text(encoding="utf-8")


def test_self_test_guide_points_at_daily_log_instead_of_autostart_log() -> None:
    """docs-consistency-3：自启动载体自 P3-87 起不再写 database/autostart.log。"""
    guide = (ROOT / "doc" / "自测指南.md").read_text(encoding="utf-8")
    assert "database/autostart.log" not in guide, "真机验收清单仍指向不会生成的 autostart.log"
    # Windows 与 macOS 两行都要指到按天日志
    assert guide.count("database/logs/campusnet-YYYY-MM-DD.log") >= 2


def test_plugins_readme_says_only_probe_and_login_are_host_hooks() -> None:
    """docs-consistency-4：宿主只在 probe/login 两条路径调用插件，notify/speedtest 仅手动。"""
    text = (ROOT / "plugins" / "README.md").read_text(encoding="utf-8")
    assert "仅手动" in text
    assert "不会在通知或测速时自动触发" in text
    # 实际接线：非测试代码只在 portal.py / probe.py 两处调 run_kind
    callers: list[str] = []
    for path in sorted((ROOT / "project" / "backend" / "campusnet").glob("*.py")):
        source = path.read_text(encoding="utf-8")
        callers.extend(re.findall(r'run_kind\(\s*"([a-z]+)"', source))
        # 审查 login-protocols-4 后 portal 统一经 _run_plugins_kind 调用（按签名
        # 探测是否传 stop），kind 字面量在包装函数调用处。
        callers.extend(
            re.findall(r'_run_plugins_kind\(\s*plugins_mod,\s*"([a-z]+)"', source)
        )
    assert sorted(callers) == ["login", "probe"], (
        f"run_kind 的宿主调用点变了，plugins/README.md 要同步：{callers}"
    )


def test_readme_documents_secure_context_for_boot_task_password() -> None:
    """docs-consistency-5：免登录启动的密码框只在 HTTPS / 本机回环（安全上下文）可用。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "安全上下文" in readme
    assert "本机回环" in readme
    assert "--tls" in readme
    # 与前端/后端实现对齐：非安全上下文隐藏输入框，非 HTTPS 非回环带密码返回 400
    index = (ROOT / "project" / "frontend" / "index.html").read_text(encoding="utf-8")
    assert "isSecureContext" in index
    server = (ROOT / "project" / "backend" / "campusnet" / "server.py").read_text(encoding="utf-8")
    assert "计划任务模式携带密码只接受 HTTPS 或本机回环访问" in server


def test_readme_wol_relay_accepts_x_wol_token() -> None:
    """docs-consistency-6：relay 同样接受 X-WOL-Token，README 不能只说「只接受 Bearer」。"""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "X-WOL-Token" in readme
    assert "只接受带 `Authorization: Bearer" not in readme
    relay = (ROOT / "project" / "backend" / "campusnet" / "relay.py").read_text(encoding="utf-8")
    assert '"X-WOL-Token"' in relay
    doc = (ROOT / "doc" / "远程开机-UU与WOL中继.md").read_text(encoding="utf-8")
    assert "X-WOL-Token" in doc
