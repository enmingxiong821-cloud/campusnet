"""前端 / 扩展 / 移动端 P2 修复的静态回归断言。

这些文件是纯静态资源（内联 JS / HTML / Dart），后端 pytest 不会执行它们，
但每条修复都有明确的代码特征，用文本断言钉住，防止后续改动悄悄回退。
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"
BACKGROUND = ROOT / "project/frontend/extension/background.js"
POPUP = ROOT / "project/frontend/extension/popup.html"
POPUP_JS = ROOT / "project/frontend/extension/popup.js"  # 审查 P1：MV3 CSP 内联脚本已抽成外链
API_DART = ROOT / "project/mobile/lib/api.dart"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------- P2-35


def test_p2_35_progress_baseline_and_inflight_guard() -> None:
    src = _read(INDEX)
    assert "/api/progress?latest=1" in src, "resetProgress 应先取 latest=1 的 seq 作为基线"
    assert "function syncProgressBase" in src
    assert "progress.synced" in src
    # 并发 poll 复用同一个在途 Promise，避免重复 push
    assert re.search(r"if \(_progressReq\) return _progressReq;", src)
    # reset 后的过期响应按 gen 丢弃
    assert "gen !== progress.gen" in src
    # 两个调用方都先 await 基线再开始拉进度
    assert re.search(r"await resetProgress\(\);", src)


# ---------------------------------------------------------------- P2-36 / 37


def test_p2_36_pause_tip_not_overwritten_by_frozen_update() -> None:
    src = _read(INDEX)
    assert "sub-time pause-tip" in src, "暂停提示要用独立类名"
    assert ".sub-time:not(.pause-tip)" in src, "冻结路径不能覆盖暂停提示"
    assert "自动重连暂停至" in src


def test_p2_37_pause_uses_server_pause_remaining() -> None:
    src = _read(INDEX)
    assert "function pauseLeftSec" in src
    assert "a.pause_remaining != null" in src
    assert "pauseLeftSec(a) > 0 ? 1 : 0" in src, "accountSig 应使用 pause_remaining 判暂停"
    # 不能再拿本机时钟直接比 paused_until 决定暂停
    assert "paused_until > Date.now() / 1000" not in src
    assert "paused_until > nowSec" not in src


# ---------------------------------------------------------------- P2-38


def test_p2_38_mobile_tables_are_scrollable() -> None:
    src = _read(INDEX)
    containers = [
        "speedItems",
        "speedTestDetail",
        "speedHistory",
        "ipv6Result",
        "failoverResult",
        "wifiScanResult",
        "egressResult",
        "usageResult",
        "usageToday",
        "usageHistory",
        "ddnsResult",
        "powerPrepResult",
    ]
    # 审查 review7 frontend-web-1：横向滚动/最小表宽必须对所有宽度生效（641–860px 的
    # iPad 竖屏/窄窗同样会被 .panel 的 overflow:hidden 裁掉操作列），不能再只写在
    # @media(max-width:640px) 里。取媒体查询之前的全局 CSS 段检查。
    media = re.search(
        r"@media\(max-width:640px\)\{(.*?)\n  \}", src, re.S
    )
    assert media, "找不到移动端媒体查询段"
    global_css = src[: media.start()]
    assert "#accountTable,#wakePlanList,#deviceList,#eventList{overflow-x:auto}" in global_css
    # 审查 tests-quality-11：每个容器必须出现在自己的规则里并带 overflow-x:auto，
    # 不能再拿「块里任意一处有 overflow-x:auto」当全局通过条件。
    for cid in containers:
        assert re.search(
            rf"#{cid}(?:,[^{{}}]*)?\{{[^}}]*overflow-x:auto", global_css
        ), f"缺少 #{cid} 的横向滚动规则"
    # 新表格要有下限宽度，避免被压成换行竖条
    assert re.search(
        r"#failoverResult table(?:,[^{}]*)?\{[^}]*min-width:480px", global_css
    ), "#failoverResult table 缺少 min-width:480px"
    assert "min-width:480px" in global_css
    # 手机专属项仍留在媒体查询里
    assert "#accountTable th:nth-child(3),#accountTable td:nth-child(3){display:none}" in media.group(1)


# ---------------------------------------------------------------- P2-39


def test_p2_39_notify_secrets_are_masked_inputs() -> None:
    src = _read(INDEX)
    for fid in ("setNotifyKey", "setNotifyUrl"):
        m = re.search(rf'<input[^>]*id="{fid}"[^>]*>', src)
        assert m, f"找不到 #{fid} 输入框"
        tag = m.group(0)
        assert 'type="password"' in tag, f"#{fid} 应为密码输入框"
        assert 'autocomplete="off"' in tag, f"#{fid} 应关闭自动填充"


# ---------------------------------------------------------------- P2-40


def test_p2_40_extension_manual_check_forces_when_monitor_off() -> None:
    bg = _read(BACKGROUND)
    assert "async function checkOnce(opts)" in bg
    assert "opts && opts.force" in bg
    assert "(!settings.enabled && !force)" in bg, "force 时才绕过 enabled 判断"
    assert "checkOnce({ force: !!(msg && msg.force) })" in bg

    popup = _read(POPUP_JS)
    assert "type: 'checkNow', force: true" in popup, "popup 手动检测应带 force"
    assert "r.result.skipped" in popup, "skipped 时要在 UI 上明确提示"


# ---------------------------------------------------------------- P2-41 / 42


def test_p2_41_ping_catches_tls_io_exception() -> None:
    src = _read(API_DART)
    ping_body = src[src.index("Future<bool> ping(") : src.index("enum RelayOutcome")]
    assert "on IOException" in ping_body, "ping 必须捕获 IOException（含 TLS 握手异常）"
    assert "catch (_)" in ping_body, "兜底 catch 防止任何异常漏给 UI"
    assert "on SocketException" not in ping_body
    assert "on HttpException" not in ping_body


def test_p2_42_ping_uses_origin_health_uri() -> None:
    src = _read(API_DART)
    assert "_healthUri(baseUrl)" in src
    assert "Uri _healthUri(String baseUrl)" in src
    assert "'$baseUrl/api/health'" not in src, "不能再直接字符串拼接 baseUrl 路径"
    assert "path: '/api/health'" in src


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-1


def test_p2_web1_api_allow_not_ok_keeps_partial_results() -> None:
    """后端业务失败/部分成功是 HTTP 200 + ok:false 且不带顶层 error。

    api() 要支持 allowNotOk 让调用点读到分项结果，否则这些接口的逐项分支不可达，
    catch 里只剩没有信息量的「HTTP 200」；同时非 allowNotOk 的错误要带出响应体与
    真实原因（detail/message/errors）。
    """
    src = _read(INDEX)
    api_body = src[src.index("async function api(path, opts = {})") : src.index("let authRequired = false;")]
    assert "allowNotOk = false" in api_body
    assert "const notOk = !!(data && data.ok === false);" in api_body
    # 审查 frontend-web-1：响应不是 JSON 时 api() 合成的错误对象带 synth 标记，
    # allowNotOk 调用点也必须把它当异常抛，不能拿 undefined 当业务结果继续算成功。
    assert "synth: true," in api_body
    assert "if (!res.ok || (notOk && (!allowNotOk || data.synth)))" in api_body
    assert "data.detail || data.message" in api_body
    assert "err.status = res.status;" in api_body
    assert "err.data = data;" in api_body
    assert "data.ok === false) {" not in api_body, "不能再把 ok:false 一律当整次调用失败"

    slices = {
        "speedFix": ("async function speedFix(", "const SPEED_KIND_LABEL"),
        "runSpeedTest": ("async function runSpeedTest(", "function renderIpv6("),
        "connectWifi": ("async function connectWifi(", "async function runEgressCheck("),
        "runUsageSample": ("async function runUsageSample(", "function renderDdns("),
        "ddnsUpdate": ("async function ddnsUpdate(", "async function runUsageCheck("),
        "runUsageCheck": ("async function runUsageCheck(", "async function runIpv6Check("),
        "runIpv6Check": ("async function runIpv6Check(", "const TAB_KEYS"),
    }
    bodies = {k: src[src.index(a) : src.index(b)] for k, (a, b) in slices.items()}
    expected = {
        "speedFix": "/api/speed/fix",
        "runSpeedTest": "/api/speed/test",
        "connectWifi": "/api/wifi/connect",
        "runUsageSample": "/api/usage/sample",
        "ddnsUpdate": "/api/ddns/update",
        "runUsageCheck": "/api/usage'",
        "runIpv6Check": "/api/speed/test",
    }
    for name, route in expected.items():
        body = bodies[name]
        assert route in body, f"{name} 找不到 {route}"
        assert "allowNotOk: true" in body, f"{name} 的 {route} 调用应传 allowNotOk: true"
    # 后端契约里的分项分支仍然存在且可读
    assert "r.results" in bodies["speedFix"]
    assert "r.interfaces" in bodies["runSpeedTest"]
    assert "r.detail" in bodies["connectWifi"]
    assert "r.alerts" in bodies["runUsageSample"]
    assert "res.errors" in bodies["ddnsUpdate"]


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-2


def test_p2_web2_settings_save_requires_loaded() -> None:
    """/api/settings 未成功加载时保存会用 HTML 默认值覆盖整份服务端设置。"""
    src = _read(INDEX)
    assert "let settingsLoaded = false;" in src

    load_body = src[src.index("async function loadSettings(") : src.index("function toggleNotifyFields()")]
    assert "if (settingsLoaded && settingsDirty)" in load_body, "未加载成功时不应被脏标记挡住重读"
    assert "settingsLoaded = true;" in load_body
    assert "$('btnSaveSettings').disabled = false;" in load_body
    assert "if (!settingsLoaded) $('btnSaveSettings').disabled = true;" in load_body

    save_body = src[src.index("async function saveSettings()") : src.index("async function testNotify()")]
    assert "if (!settingsLoaded) {" in save_body, "未加载守卫不能丢"
    assert "设置尚未从服务端加载成功" in save_body
    assert "return;" in save_body[:1500]
    # 空串不再被 `|| 0` 静默当成 0（关掉采样/抖动），改为显式校验
    assert "+$('setUsageInterval').value || 0" not in save_body
    assert "+$('setStealthJitter').value || 0" not in save_body
    assert "usageIntervalText === ''" in save_body
    assert "stealthJitterText === ''" in save_body
    # 审查 frontend-web-6：整数字段改走 intVal（取整 + 按后端 _SETTING_RANGES 钳位），
    # 仍不能留空被静默当成 0；轮询抖动上限与后端范围表对齐为 100。
    assert "usage_sample_interval: intVal(usageIntervalText, '用量自动采样间隔', 0, 0, 86400)" in save_body
    assert "stealth_jitter_pct: intVal(stealthJitterText, '轮询抖动', 0, 0, 100)" in save_body

    # HTML 默认值：通知开关默认「否」，保存按钮在加载成功前禁用
    assert re.search(r'<select id="setQualityNotify"><option value="0">否</option><option value="1">是</option></select>', src)
    assert re.search(r'<select id="setDdnsNotify"><option value="0">否</option><option value="1">是</option></select>', src)
    assert re.search(r'<button id="btnSaveSettings" disabled>', src)


# ---------------------------------------------------------------- review12：控制台 bufferbloat 入口


def test_frontend_speedtest_exposes_bufferbloat_controls() -> None:
    src = _read(INDEX)
    assert 'id="chkSpeedBloat"' in src and 'id="chkSpeedBloatUp"' in src
    assert "body.bufferbloat = true" in src and "body.bloat_upload = true" in src
    assert "r.bloat_ms != null" in src and "r.upload_bloat_ms != null" in src
