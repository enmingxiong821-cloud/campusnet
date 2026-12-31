"""前端 / 扩展 / 移动端 P3（P3-36..53）修复的静态回归断言。

与 test_frontend_p2.py 同一思路：这些文件是纯静态资源（内联 JS / HTML / Dart），
后端 pytest 不执行它们；每条修复都有明确的代码特征，用文本断言钉住防回退。
"""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"
SW = ROOT / "project/frontend/service-worker.js"
EXT = ROOT / "project/frontend/extension"
BACKGROUND = EXT / "background.js"
OPTIONS = EXT / "options.html"
OPTIONS_JS = EXT / "options.js"  # 审查 P1：MV3 CSP 内联脚本已抽成外链
POPUP = EXT / "popup.html"
POPUP_JS = EXT / "popup.js"
MANIFEST = EXT / "manifest.json"
API_DART = ROOT / "project/mobile/lib/api.dart"
MONITOR_PY = ROOT / "project/backend/campusnet/monitor.py"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _script_of(html: str) -> str:
    scripts = re.findall(r"<script[^>]*>([\s\S]*?)</script>", html)
    assert scripts
    return "\n".join(scripts)


def _luminance(hexcolor: str) -> float:
    h = hexcolor.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255 for i in (0, 2, 4))

    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _contrast(fg: str, bg: str) -> float:
    a, b = _luminance(fg), _luminance(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


def _slice_between(src: str, start: str, end: str) -> str:
    """截取 src 里从 start 到其后第一个 end 之间的片段。"""
    assert start in src, f"找不到起点 {start!r}"
    i = src.index(start)
    assert end in src[i:], f"找不到终点 {end!r}"
    return src[i : i + src[i:].index(end)]


def _balanced_block(src: str, open_index: int) -> str:
    """从 open_index 处的 `{` 起按花括号配平截取整段块（含两端花括号）。"""
    assert src[open_index] == "{"
    depth = 0
    for i in range(open_index, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[open_index : i + 1]
    raise AssertionError("花括号不配平")


# ---------------------------------------------------------------- P3-36


def test_p3_36_txt_mute_meets_wcag_aa() -> None:
    src = _read(INDEX)
    mute = re.search(r"--txt-mute:(#[0-9a-fA-F]{6})", src)
    card = re.search(r"--card:(#[0-9a-fA-F]{6})", src)
    bg = re.search(r"--bg:(#[0-9a-fA-F]{6})", src)
    assert mute and card and bg
    assert _contrast(mute.group(1), card.group(1)) >= 4.5, "txt-mute 在卡片背景上要达 AA 4.5:1"
    assert _contrast(mute.group(1), bg.group(1)) >= 4.5, "txt-mute 在页面背景上要达 AA 4.5:1"
    # 扩展页面的辅助文字色同步提高对比度
    for path in (OPTIONS, POPUP):
        m = re.search(r"--mute:(#[0-9a-fA-F]{6})", _read(path))
        assert m
        assert _contrast(m.group(1), "#1b212c") >= 4.5, f"{path.name} 的 --mute 对比度不足"


# ---------------------------------------------------------------- P3-37


def test_p3_37_poll_inflight_and_auth_guards() -> None:
    src = _read(INDEX)
    # refresh 请求序号守卫（丢弃过期响应）
    assert "let _refreshReq = 0;" in src
    assert "const req = ++_refreshReq;" in src
    assert src.count("if (req !== _refreshReq) return;") >= 2
    # 轮询在途锁
    assert "let _pollBusy = false;" in src
    assert "if (_pollBusy) return;" in src
    # 令牌未通过前暂停业务轮询（审查 frontend-web-5 已把令牌框守卫与配对补试拆开）
    assert "let authAuthenticated = false;" in src
    assert "if (authPending) return;" in src
    # 审查 review7 frontend-web-5：待兑换判断统一走 pairHashCode()（识别 #?pair=、不吞 # 后缀）
    assert "if (authRequired && !authAuthenticated && pairHashCode() === null) return;" in src
    # 令牌弹窗打开时不挂过期错误 toast
    assert "if (authPending) return;" in src
    # 登录/配对成功后置位
    assert "authAuthenticated = true;" in src


# ---------------------------------------------------------------- P3-38


def test_p3_38_mobile_tabs_scroll_and_nowrap() -> None:
    src = _read(INDEX)
    media = re.search(r"@media\(max-width:640px\)\{(.*?)\n  \}", src, re.S)
    assert media, "找不到移动端媒体查询段"
    block = media.group(1)
    assert ".tabs{overflow-x:auto;padding:0 10px}" in block
    assert ".tab{padding:10px 10px;font-size:13px;white-space:nowrap}" in block


# ---------------------------------------------------------------- P3-39


def test_p3_39_stage_text_has_capport_and_login() -> None:
    src = _read(INDEX)
    m = re.search(r"const STAGE_TEXT = \{(.*?)\};", src, re.S)
    assert m
    body = m.group(1)
    assert "capport:'门户 API'" in body
    assert "login:'插件登录'" in body
    assert ".pg-item.capport .msg" in src
    assert ".pg-item.login .msg" in src


# ---------------------------------------------------------------- P3-40


def test_p3_40_sw_shell_cache_versioned_and_writeback() -> None:
    sw = _read(SW)
    assert "campusnet-shell-v2" in sw, "升级 SW 时缓存名要抬版本以清掉旧外壳缓存"
    assert "campusnet-shell-v1" not in sw
    assert "cache.put(event.request" in sw, "network-first 成功时要回写外壳缓存"
    assert "resp.clone()" in sw
    assert "event.waitUntil(" in sw
    assert "url.origin === self.location.origin" in sw


# ---------------------------------------------------------------- P3-41


def test_p3_41_json_abort_not_swallowed() -> None:
    src = _read(INDEX)
    # api() 读正文的 catch 要识别 AbortError / signal.aborted
    assert "controller.signal.aborted" in src
    assert "te.timeout = true;" in src
    # initAuth 不再把非 JSON 兜成「不需要令牌且已认证」
    assert "res.json().catch(() => ({ required:false, authenticated:true }))" not in src
    assert "认证状态响应不是 JSON" in src
    # initAuth 里读正文仍在 10 秒超时窗口内
    init_body = src[src.index("async function initAuth()") : src.index("/* ---------------- 实时进度")]
    assert "data = await res.json();" in init_body
    assert "clearTimeout(timer);" in init_body
    assert init_body.index("await res.json()") < init_body.index("clearTimeout(timer)")


# ---------------------------------------------------------------- P3-42


def test_p3_42_connect_wifi_catches_errors() -> None:
    src = _read(INDEX)
    body = _slice_between(src, "async function connectWifi(", "async function runEgressCheck(")
    # 审查 tests-quality-11：按花括号配平截出 try 块，断言 api 调用真被 try 包住，
    # 而不是只在函数里出现 try { / catch 两个通用 token。
    try_at = body.index("try {")
    try_block = _balanced_block(body, body.index("{", try_at))
    assert "api('/api/wifi/connect'" in try_block, "try 必须包住连接请求本身"
    catch_at = body.index("} catch (e)", try_at)
    catch_block = _balanced_block(body, body.index("{", catch_at))
    assert "toast(" in catch_block and "连接失败：" in catch_block, "catch 里要有可见失败提示"


# ---------------------------------------------------------------- P3-43


def test_p3_43_bootstart_unlocks_button_on_failure() -> None:
    src = _read(INDEX)
    load_body = _slice_between(src, "async function loadBootstart()", "async function setBootstart(")
    try_at = load_body.index("try {")
    try_block = _balanced_block(load_body, load_body.index("{", try_at))
    assert "api('/api/bootstart')" in try_block
    assert "return true;" in try_block, "读取成功要在 try 内返回 true"
    catch_at = load_body.index("} catch (e)", try_at)
    catch_block = _balanced_block(load_body, load_body.index("{", catch_at))
    assert "return false;" in catch_block, "读取失败必须在 catch 内返回 false"
    set_body = _slice_between(src, "async function setBootstart(", "// 计划任务模式要一次当前 Windows 账户密码")
    catch_at = set_body.index("} catch (e)")
    set_catch = _balanced_block(set_body, set_body.index("{", catch_at))
    assert "const restored = await loadBootstart();" in set_catch, "恢复逻辑要在 catch 里"
    assert "if (!restored) btn.disabled = false;" in set_catch, "读取也失败要解锁按钮"


# ---------------------------------------------------------------- P3-44


def test_p3_44_detected_portal_prefills_new_account() -> None:
    src = _read(INDEX)
    assert "let detectedPortal = '';" in src
    assert "if (r.portal_url) detectedPortal = r.portal_url;" in src
    assert "set('fPortal', acc ? acc.portal_url : detectedPortal);" in src
    # 不再依赖写进弹窗隐藏输入的旧路径
    assert "$('fPortal').value = r.portal_url" not in src


# ---------------------------------------------------------------- P3-45


def test_p3_45_long_actions_use_once_lock() -> None:
    src = _read(INDEX)
    assert "$('btnDetectPortal').onclick = () => once($('btnDetectPortal'), async () => {" in src
    assert "$('btnPowerPrep').onclick = () => once($('btnPowerPrep'), runPowerPrep);" in src
    assert "$('btnSpeedRefresh').onclick = () => once($('btnSpeedRefresh'), loadSpeed);" in src
    assert "$('btnPowerInfo').onclick = () => once($('btnPowerInfo'), loadWakeHint);" in src
    assert "await once($('btnGenPair'), async () => {" in src


# ---------------------------------------------------------------- P3-46


def test_p3_46_interval_fallback_matches_backend_default() -> None:
    src = _read(INDEX)
    assert "settings.interval ?? 15" in src
    # 审查 frontend-web-6：整数字段改走 intVal（取整 + 后端 10–3600 范围钳位），默认仍是 15
    assert "interval: intVal($('setInterval').value, '检测间隔', 15, 10, 3600)" in src
    assert "monitor: { alive:false, interval:15, checking:false }" in src
    assert re.search(r"^DEFAULT_INTERVAL = 15$", _read(MONITOR_PY), re.M), "后端默认间隔应为 15"


# ---------------------------------------------------------------- P3-47


def test_p3_47_tabs_and_dialogs_aria_focus() -> None:
    src = _read(INDEX)
    for key in ("accounts", "events", "net", "power", "settings"):
        assert f'aria-controls="tab-{key}"' in src
        assert f'id="tab-btn-{key}"' in src
        assert f'aria-labelledby="tab-btn-{key}"' in src
    assert src.count('role="tabpanel"') >= 5
    assert 'aria-selected="true" aria-controls="tab-accounts" tabindex="0"' in src
    assert re.search(r'aria-selected="false" aria-controls="tab-net" tabindex="-1"', src)
    # 方向键切换 + roving tabindex
    assert "ArrowRight" in src and "ArrowLeft" in src
    # 弹层焦点陷阱 / 焦点还原 / 背景 inert
    assert "function trapTab(e, root)" in src
    assert "function setBackgroundInert(on)" in src
    assert "function closeModal()" in src
    assert "_modalReturnFocus" in src and "_authReturnFocus" in src
    assert "trapTab(e, $('modalBg'))" in src
    assert "trapTab(e, $('authBg'))" in src
    # 令牌遮罩补 dialog 语义
    assert 'class="auth-bg" id="authBg" role="dialog" aria-modal="true" aria-labelledby="authTitle"' in src
    assert '<h2 id="authTitle">' in src


# ---------------------------------------------------------------- P3-48


def test_p3_48_message_handler_always_replies() -> None:
    bg = _read(BACKGROUND)
    listener = bg[bg.index("chrome.runtime.onMessage.addListener"): bg.index("chrome.runtime.onInstalled.addListener")]
    assert "let replied = false;" in listener
    assert "reply({ ok: false, error: String((e && e.message) || e) })" in listener
    assert "} catch (e) {" in listener
    # checkOnce 的 saveState 移入 try，失败不会把 checking 永久卡住
    check_body = bg[bg.index("async function checkOnce"): bg.index("async function applySchedule")]
    seg = check_body[check_body.index("state.checking = true"): check_body.index("const probe =")]
    assert "try {" in seg and "await saveState();" in seg


# ---------------------------------------------------------------- P3-49


def test_p3_49_extension_host_permissions_narrowed() -> None:
    manifest = json.loads(_read(MANIFEST))
    assert manifest["host_permissions"] == ["http://127.0.0.1:2268/*"]
    optional = manifest.get("optional_host_permissions", [])
    assert "http://*/*" in optional and "https://*/*" in optional
    opts = _read(OPTIONS_JS)
    assert "function originPatterns(urls)" in opts
    assert "chrome.permissions.request({ origins })" in opts
    # 保存设置时按源申请
    save_body = opts[opts.index("async function saveSettings()"): opts.index("async function applyScheduleRefresh()")]
    assert "originPatterns([portalUrl, ...probeUrls])" in save_body
    assert "chrome.permissions.request({ origins })" in save_body


# ---------------------------------------------------------------- P3-50


def test_p3_50_login_redirect_origin_checked() -> None:
    bg = _read(BACKGROUND)
    body = bg[bg.index("async function loginByFetch("): bg.index("function encodePassword(")]
    assert "new URL(resp.url).origin !== new URL(portal).origin" in body
    assert "redirected" in body, "被重定向却读不到最终地址也要判失败"


# ---------------------------------------------------------------- P3-51


def test_p3_51_local_service_skips_paused_unknown() -> None:
    bg = _read(BACKGROUND)
    # 审查 tests-quality-11：先按函数/分支切片，断言这些判断真位于本地服务处理块内，
    # 而不是在整份 background.js 里任意位置出现同名 token 就算通过。
    check_body = _slice_between(bg, "async function checkOnce(opts)", "async function applySchedule()")
    assert "const prevOnline = state.online;" in check_body
    svc_at = check_body.index("if (settings.useLocalService !== false) {")
    svc_block = _balanced_block(check_body, check_body.index("{", svc_at))
    assert "checkViaLocalService(settings)" in svc_block
    assert re.search(
        r"const decisive = results\.filter\(item => item && !item\.skipped\s*"
        r"&& item\.state !== 'paused' && item\.state !== 'unknown'\);",
        svc_block,
    ), "判定过滤要同时排除 skipped / paused / unknown"
    undecided_at = svc_block.index("if (!decisive.length)")
    undecided_block = _balanced_block(svc_block, svc_block.index("{", undecided_at))
    assert "state.online = prevOnline;" in undecided_block
    assert "reason: 'undecided'" in undecided_block


# ---------------------------------------------------------------- P3-52


def test_p3_52_ping_drain_has_timeout() -> None:
    src = _read(API_DART)
    ping_body = src[src.index("Future<bool> ping(") : src.index("enum RelayOutcome")]
    assert re.search(r"response\.drain<void>\(\)\.timeout\(timeout\)", ping_body)


# ---------------------------------------------------------------- P3-53


def test_p3_53_options_polling_catches_rejections() -> None:
    opts = _read(OPTIONS_JS)
    refresh_body = opts[opts.index("async function refreshState()"):]
    assert "try {" in refresh_body[:400]
    assert "后台未响应" in refresh_body[:600]
    assert "catch (e)" in refresh_body[:600]
    load_body = opts[opts.index("async function loadSettings()"): opts.index("function parseExtra()")]
    assert "try {" in load_body and "catch (e)" in load_body


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-4


def test_web4_monitor_stop_reads_stopped_field() -> None:
    """前端要读取 /api/monitor/stop 的 stopped 字段，线程仍在收尾时显示「正在停止…」。"""
    src = _read(INDEX)
    assert "let _monitorStopping = false;" in src
    body = _slice_between(src, "async function toggleMonitor()", "async function probeNow()")
    assert "const r = await api('/api/monitor/stop'" in body
    assert "r && r.stopped === false" in body, "不能无视响应的 stopped 字段"
    assert "正在停止" in body
    assert "toast('监控已停止', 'ok')" in body
    status_body = _slice_between(src, "function renderStatus()", "function renderCards()")
    assert "const stopping = _monitorStopping && m.alive;" in status_body
    assert "stopping ? '正在停止…'" in status_body
    refresh_body = _slice_between(src, "async function refresh()", "async function loadInterfaces()")
    assert "if (!state.monitor.alive) _monitorStopping = false;" in refresh_body


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-5


def test_web5_progress_seq_resets_when_server_restarts() -> None:
    """服务端重启后 seq 归零，前端不能再用 Math.max 压住新序号。"""
    src = _read(INDEX)
    sync_body = _slice_between(src, "async function syncProgressBase()", "function fmtClock(")
    assert "base.seq < progress.seq" in sync_body, "要识别服务端 seq 回退"
    assert "progress.seq = base.seq;" in sync_body
    assert "progress.seq = Math.max(progress.seq, base.seq)" not in sync_body
    poll_body = _slice_between(src, "async function pollProgress()", "async function resetProgress()")
    assert "data.seq < progress.seq" in poll_body, "pollProgress 也要处理 seq 回退"
    assert "progress.items = [];" in poll_body


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-6


def test_web6_pair_failure_without_auth_never_opens_auth_modal() -> None:
    """免令牌模式下配对失败不能 showAuth（会置 authPending 把轮询锁死）。"""
    src = _read(INDEX)
    body = _slice_between(
        src, "async function claimPairFromHash()", "$('btnGenPair').onclick = generatePair;"
    )
    catch_body = body[body.index("} catch (e) {"):]
    assert "if (authRequired && !authAuthenticated) {" in catch_body
    assert "showAuth('配对失败：' + e.message)" in catch_body
    assert "toast('配对失败：' + e.message, 'err')" in catch_body
    show_at = catch_body.index("showAuth(")
    toast_at = catch_body.index("toast('配对失败")
    assert show_at < toast_at and "} else {" in catch_body[show_at:toast_at]
    assert catch_body.count("showAuth(") == 1, "showAuth 只能在需要令牌的分支里"


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-7


def test_web7_pair_claim_retried_from_poll_and_hash_kept_on_network_error() -> None:
    """启动时服务未就绪要由轮询补试 #pair= 配对；只有 4xx 才清 hash。

    审查 frontend-web-5：429（尝试次数过多/已锁定）也是终态，必须清 hash；
    轮询里的配对补试排在令牌框守卫（authPending）之后，令牌框开着不再每 10 秒打一次。
    """
    src = _read(INDEX)
    body = _slice_between(
        src, "async function claimPairFromHash()", "$('btnGenPair').onclick = generatePair;"
    )
    assert "const dead = !!(e && e.status >= 400 && e.status < 500);" in body
    assert "if (dead) location.hash = '';" in body, "4xx（含 429）都按终态清除 hash"
    assert "location.hash = '';" in body[: body.index("} catch (e) {")], "成功路径仍要清 hash"
    timer_body = _slice_between(src, "state.timer = setInterval(async () => {", "}, 10000);")
    assert "if (authPending) return;" in timer_body
    assert "if (pairHashCode() !== null && await claimPairFromHash()) return;" in timer_body
    init_at = timer_body.index("if (!authReady)")
    pending_at = timer_body.index("if (authPending) return;")
    pair_at = timer_body.index("claimPairFromHash()")
    auth_at = timer_body.index(
        "if (authRequired && !authAuthenticated && pairHashCode() === null) return;"
    )
    assert init_at < pending_at < pair_at < auth_at, (
        "配对补试要排在 initAuth 之后、令牌框守卫之后、业务轮询守卫之前"
    )
    # 令牌框弹出时不挡配对：有 #pair= 时 initAuth 不先弹令牌框
    init_body = _slice_between(src, "async function initAuth()", "/* ---------------- 实时进度")
    assert "if (authRequired && !data.authenticated && pairHashCode() === null) showAuth();" in init_body


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-8


def test_web8_manual_login_holds_progress_panel() -> None:
    """手动登录期间 /api/progress 的 checking 恒 false，面板不能被轮询提前隐藏。"""
    src = _read(INDEX)
    assert "hold: false" in src
    poll_body = _slice_between(src, "async function pollProgress()", "async function resetProgress()")
    assert "!progress.hold" in poll_body
    action_body = _slice_between(src, "async function rowAction(act, id, btn)", "let _eventsSig")
    login_body = _slice_between(action_body, "if (act === 'login') {", "} else if (act === 'logout') {")
    assert "progress.hold = true;" in login_body
    assert "progress.hold = false;" in login_body
    finally_body = login_body[login_body.index("finally {"):]
    assert "clearInterval(watcher);" in finally_body
    assert "progress.active = false;" in finally_body, "请求失败时 finally 要显式收尾面板"
    assert "renderProgress();" in finally_body


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-9


def test_web9_quality_alert_score_zero_not_silently_replaced() -> None:
    """分数线 0 是合法值，不能再用 `|| 50` 静默改成 50。"""
    src = _read(INDEX)
    save_body = _slice_between(src, "async function saveSettings()", "async function testNotify()")
    assert "+$('setQualityScore').value || 50" not in save_body
    assert "Number.isFinite(qs)" in save_body
    assert "quality_alert_score: qualityAlertScore," in save_body
    assert "Math.min(100, Math.max(0, qs))" in save_body


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-10


def test_web10_disabled_accounts_excluded_from_status_and_counts() -> None:
    """停用账号不参与检测，顶栏状态/卡片计数/可用率/最近检测时间只算启用账号。"""
    src = _read(INDEX)
    net_body = _slice_between(src, "function netState()", "function lastCheckedAt()")
    assert "const list = all.filter(a => a.enabled);" in net_body
    checked_body = _slice_between(src, "function lastCheckedAt()", "function renderStatus()")
    assert "if (a.enabled) best = Math.max(best, tsToMs(a.last_checked_at));" in checked_body
    cards_body = _slice_between(src, "function renderCards()", "function acctTime(a)")
    assert "const enabled = list.filter(a => a.enabled);" in cards_body
    assert "const online = active.filter(" in cards_body
    assert "const offline = active.filter(" in cards_body
    # 审查 review7 frontend-web-2：可用率分母剔除本轮检测异常账号（rated = active - errIds）
    assert "Math.round(online.length / rated.length * 100)" in cards_body
    assert "active.filter(a => a.last_state === 'unknown' && a.last_checked_at" in cards_body
    sig_body = _slice_between(src, "function accountSig()", "function renderAccounts()")
    assert "a.enabled ? 1 : 0," in sig_body
    acct_body = _slice_between(src, "function renderAccounts()", "function esc(s)")
    assert "已停用" in acct_body


# ---------------------------------------------------------------- 审查 v2.15.0 frontend-web-11


def test_web11_skipped_accounts_not_reported_as_unconfirmed() -> None:
    """按规则跳过的账号要显示「按规则跳过」，不能计入「在线未确认」。"""
    src = _read(INDEX)
    helpers = _slice_between(src, "function lastResultMap()", "function netState()")
    assert "state.monitor.last_results" in helpers
    # 审查 frontend-web-2：只有 match_skip 且账号还没有结论（last_state=unknown）时才显示
    # 「按规则跳过」；interrupted 等其它 skipped 与已登录后的旧结果都不能盖掉真实状态徽标。
    assert "if (r.reason === 'match_skip' && a.last_state === 'unknown') return '按规则跳过';" in helpers
    assert "'已跳过'" not in helpers
    probe_body = _slice_between(src, "async function probeNow()", "let settingsDirty = false;")
    assert "!x.online && !x.skipped && !['offline', 'failed'].includes(x.state)" in probe_body
    assert "const skipped = results.filter(x => x.skipped);" in probe_body
    assert "个按规则跳过" in probe_body
    cards_body = _slice_between(src, "function renderCards()", "function acctTime(a)")
    assert "skippedIds" in cards_body
    assert "!skippedIds.has(a.id)" in cards_body
    assert "个按规则跳过" in cards_body
    acct_body = _slice_between(src, "function renderAccounts()", "function esc(s)")
    assert "accountSkipText(a, results)" in acct_body
