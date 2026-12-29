"""G3_web_mobile（v2.16.0 全量审查）修复的回归断言。

前端 / 扩展 / 移动端是静态资源，沿用 test_frontend_p2/p3 的文本断言思路，按函数
切片而不是全文件搜 token；扩展 options.js / popup.js 的行为级用例在
project/frontend/extension/test-background.js（node 运行）里，这里锁住它们存在。
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"
EXT = ROOT / "project/frontend/extension"
BACKGROUND = EXT / "background.js"
OPTIONS_JS = EXT / "options.js"
OPTIONS_HTML = EXT / "options.html"
TEST_BG = EXT / "test-background.js"
API_DART = ROOT / "project/mobile/lib/api.dart"
STORE_DART = ROOT / "project/mobile/lib/store.dart"
SETUP_DART = ROOT / "project/mobile/lib/setup_page.dart"
WAKE_DART = ROOT / "project/mobile/lib/wake_view.dart"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _slice(src: str, start: str, end: str) -> str:
    assert start in src, f"找不到起点 {start!r}"
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


# ---------------------------------------------------------------- frontend-web-1


def test_web1_synth_error_not_treated_as_business_result() -> None:
    """响应不是 JSON 时 api() 合成的错误对象带 synth 标记，allowNotOk 也要抛错。"""
    src = _read(INDEX)
    api_body = _slice(src, "async function api(path, opts = {})", "let authRequired = false;")
    assert "synth: true," in api_body
    assert "if (!res.ok || (notOk && (!allowNotOk || data.synth)))" in api_body
    # 标记只加在 res.json() 失败的兜底分支里，且判定在 return data 之前
    json_catch = api_body[
        api_body.index("data = await res.json().catch((err) => {") : api_body.index("} catch (e) {")
    ]
    assert "synth: true," in json_catch
    assert api_body.index("synth: true,") < api_body.index("data.synth")
    assert api_body.index("data.synth") < api_body.index("return data;")
    # 7 个 allowNotOk 调用点仍在（业务失败时读分项结果）
    assert src.count("allowNotOk: true") >= 7


# ---------------------------------------------------------------- frontend-web-2


def test_web2_account_skip_text_respects_reason_and_state() -> None:
    """interrupted 等 skipped 结果与旧 match_skip 不能盖掉账号真实状态徽标。"""
    src = _read(INDEX)
    body = _slice(src, "function accountSkipText(a, map)", "function netState()")
    assert "if (r.reason === 'match_skip' && a.last_state === 'unknown') return '按规则跳过';" in body
    assert "return '';" in body
    assert "'已跳过'" not in body, "interrupted 等结果应返回空串，让 STATE_TEXT 生效"
    cards = _slice(src, "function renderCards()", "function acctTime(a)")
    assert "const skippedIds = new Set(enabled.filter(a => accountSkipText(a, results)).map(a => a.id));" in cards


# ---------------------------------------------------------------- frontend-web-3


def test_web3_probe_now_excludes_paused_from_unconfirmed() -> None:
    """手动下线暂停（state=paused）不算「在线未确认」，也不触发告警色。"""
    src = _read(INDEX)
    body = _slice(src, "async function probeNow()", "let settingsDirty = false;")
    assert "x.state !== 'paused'" in body
    assert "const paused = results.filter(x => x.state === 'paused');" in body
    assert "个已下线暂停" in body
    assert "!skipped.length && !paused.length" in body


# ---------------------------------------------------------------- frontend-web-4


def test_web4_usage_history_loaded_after_auth_pair_and_net_tab() -> None:
    """令牌登录 / 扫码配对 / 轮询补 initAuth / 切网络页都要加载会话用量。"""
    src = _read(INDEX)
    tab = _slice(src, "function selectTab(t)", "// 审查 P3-47：页签补齐")
    assert (
        "if (t.dataset.tab === 'net') { loadQuality(); loadSpeed(); loadSpeedHistory(); loadPlugins(); loadUsageHistory(); }"
        in tab
    )
    auth_form = _slice(src, "$('authForm').onsubmit = async e => {", "async function generatePair()")
    assert "loadUsageHistory();" in auth_form
    pair = _slice(src, "async function claimPairFromHash()", "$('btnGenPair').onclick = generatePair;")
    assert "loadUsageHistory();" in pair
    timer = _slice(src, "state.timer = setInterval(async () => {", "}, 10000);")
    assert "let authJustReady = false;" in timer
    assert "authJustReady = authReady" in timer
    assert "if (authJustReady) jobs.push(loadUsageHistory());" in timer


# ---------------------------------------------------------------- frontend-web-5


def test_web5_settings_load_failure_has_hint_and_poll_retry() -> None:
    """/api/settings 首次加载失败：页内常驻原因，轮询节流补读，恢复前保持禁保存。"""
    src = _read(INDEX)
    assert "let _settingsRetryTick = 0;" in src
    assert 'id="settingsLoadHint"' in src
    load_body = _slice(src, "async function loadSettings(", "function toggleNotifyFields()")
    assert "加载设置失败：${e.message}" in load_body
    assert "settingsLoadHint" in load_body
    assert "if (!opts.silent) toast('加载设置失败: ' + e.message, 'err');" in load_body
    assert "if (!settingsLoaded) $('btnSaveSettings').disabled = true;" in load_body
    timer = _slice(src, "state.timer = setInterval(async () => {", "}, 10000);")
    assert "if (!$('tab-settings').hidden && !settingsLoaded) {" in timer
    assert "loadSettings({ silent: true })" in timer


# ---------------------------------------------------------------- extension-mobile-1


def test_ext1_missing_optional_host_permissions_notice_and_regrant() -> None:
    """从必需主机权限改为可选后，升级用户缺权限要有提示与一键重新授权。"""
    bg = _read(BACKGROUND)
    assert "async function missingHostPermissions(settings)" in bg
    assert "chrome.permissions.contains({ origins })" in bg
    inst = _slice(bg, "chrome.runtime.onInstalled.addListener", "chrome.runtime.onStartup.addListener")
    assert "details.reason === 'update'" in inst
    assert "请到设置页重新保存设置并允许授权" in inst
    check_body = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    assert "missingHostPermissions(settings)" in check_body
    assert "缺少主机权限，请到设置页重新保存" in check_body

    opts = _read(OPTIONS_JS)
    assert "async function refreshPermissionNotice(s)" in opts
    assert "chrome.permissions.contains({ origins })" in opts
    load_body = _slice(opts, "async function loadSettings()", "function parseExtra()")
    assert "await refreshPermissionNotice({" in load_body
    assert "stored.portalUrl || ''" in load_body
    assert "$('btnRegrant').onclick = async () => {" in opts
    html = _read(OPTIONS_HTML)
    assert 'id="permNotice"' in html
    assert 'id="permNoticeText"' in html
    assert 'id="btnRegrant"' in html


# ---------------------------------------------------------------- extension-mobile-2


def test_ext2_alarm_skipped_no_false_notification_and_no_mid_state() -> None:
    """alarm 遇互斥 skipped 不判掉线；交给本地服务前不把 state.online 提前写 false。"""
    bg = _read(BACKGROUND)
    alarm = _slice(bg, "chrome.alarms.onAlarm.addListener", "chrome.notifications.onClicked.addListener")
    assert "const r = await checkOnce();" in alarm
    assert "if (r && r.skipped) return;" in alarm
    assert alarm.index("if (r && r.skipped) return;") < alarm.index("notifyOnTransition")
    check_body = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    online_ret = check_body.index("return { online: true, probe };")
    probe_log = check_body.index("await logEvent('warning', 'probe'")
    svc_at = check_body.index("if (settings.useLocalService !== false) {")
    assert probe_log < svc_at
    assert "state.online = false" not in check_body[online_ret:svc_at], "交给本地服务前不能提前置 false"
    fallback_marker = check_body.index("// 这里才轮到扩展自己的 fetch 登录")
    assert "state.online = false;" in check_body[svc_at:fallback_marker], "本地服务没接手时才落盘掉线结论"
    # 空账号分支自己把结论落成 false
    no_acct = check_body[check_body.index("if (results.length === 0) {"):check_body.index("reason: 'no_accounts'")]
    assert "state.online = false;" in no_acct


# ---------------------------------------------------------------- extension-mobile-3


def test_ext3_mobile_invalid_port_guarded_in_store_api_wake() -> None:
    """端口越界在保存时抛 FormatException；_call 接住 ArgumentError；_wake 兜住中转异常。"""
    store = _read(STORE_DART)
    norm = store[store.index("String normalizeBaseUrl("):]
    assert "if (port < 1 || port > 65535)" in norm
    assert "throw FormatException('端口超出范围" in norm
    assert norm.index("if (port < 1 || port > 65535)") < norm.index("return buffer.toString();")

    api = _read(API_DART)
    call_body = api[api.index("Future<({int status, Object? json})?> _call("):]
    assert "on ArgumentError" in call_body

    wake = _read(WAKE_DART)
    body = _slice(wake, "Future<void> _wake(WakeTarget target)", "void _stopWaiting()")
    assert "try {" in body and "} catch (error) {" in body
    assert body.index("try {") < body.index("relay = await relayWake(")
    assert "relayError = '中转设备请求失败：$error';" in body
    assert "relayError.isNotEmpty" in body


# ---------------------------------------------------------------- extension-mobile-5


def test_ext5_setup_connect_guards_reentry() -> None:
    """_connect 开头拦重入，_checking 覆盖整段流程，_save 前确认 mounted。"""
    src = _read(SETUP_DART)
    body = _slice(src, "Future<void> _connect() async {", "Future<void> _connectAfterValidate(")
    assert "if (_checking) return;" in body
    assert body.index("if (_checking) return;") < body.index("normalizeBaseUrl")
    assert "finally {" in body
    assert "if (mounted) setState(() => _checking = false);" in body
    # 旧的在探测完成后立刻 setState(_checking=false) 会让对话框期间可重入
    assert "setState(() => _checking = false);\n\n    if (probe.ok)" not in body
    save_body = _slice(src, "Future<void> _save(", "Widget build(BuildContext context)")
    assert "if (!mounted) return;" in save_body
    assert save_body.index("if (!mounted) return;") < save_body.index("saveBaseUrl")


# ---------------------------------------------------------------- extension-mobile-6


def test_ext6_options_popup_behavior_coverage() -> None:
    """test-background.js 要有 permissions/DOM stub 与 options/popup 行为用例。"""
    t = _read(TEST_BG)
    assert "permissions," in t
    assert "async request(opts)" in t and "async contains(opts)" in t and "async remove(opts)" in t
    assert "function loadUiScript(file, storage, opts = {})" in t
    assert "function makeDom()" in t
    for needle in (
        "saveSettings 合法配置写入 storage 并申请对应源权限",
        "saveSettings 拒绝无 scheme 的探测地址且不保存",
        "saveSettings 拒绝非 http/https 门户地址",
        "saveSettings 权限被拒时不保存并提示",
        "saveSettings 把过小间隔夹到 0.5 分钟并写回输入框",
        "loadSettings 检测到已存配置缺权限时显示常驻提示",
        "点「重新授权」按已存地址申请权限，成功后隐藏提示",
        "btnProbe 未授权时提示先保存授权且不发 fetch",
        "btnReset 清空 DEFAULTS 配置并回填默认值",
        "refresh 后台无响应时提示「后台未响应」",
        "btnCheck 在 sendMessage 同步抛错时不产生未捕获拒绝并提示失败",
        "btnCheck 被 skipped 时提示「已有检测正在进行」",
        "btnToggle 切换失败时显示原因并解锁",
        "onInstalled(update) 保留旧日志并写入缺主机权限提示",
        "alarm 并发命中 skipped 时不会弹掉线通知",
    ):
        assert needle in t, f"test-background.js 缺少行为用例：{needle}"
