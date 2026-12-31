"""review4 G8_frontend_ext_mobile（v2.17.0 全面深度审查）修复的静态回归断言。

前端 / 扩展 / 移动端是静态资源，沿用 test_frontend_p2/p3 的文本断言思路：按函数
切片而不是全文件搜 token；扩展 options.js / popup.js 的行为级用例在
project/frontend/extension/test-background.js（node 运行）里，Dart 侧另有
project/mobile/test 下的行为用例，这里锁住代码特征防回退。
"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"
EXT = ROOT / "project/frontend/extension"
BACKGROUND = EXT / "background.js"
OPTIONS_JS = EXT / "options.js"
POPUP_JS = EXT / "popup.js"
WOL_DART = ROOT / "project/mobile/lib/wol.dart"
WAKE_DART = ROOT / "project/mobile/lib/wake_view.dart"
CONSOLE_DART = ROOT / "project/mobile/lib/console_page.dart"
API_DART = ROOT / "project/mobile/lib/api.dart"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _slice(src: str, start: str, end: str) -> str:
    assert start in src, f"找不到起点 {start!r}"
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


# ---------------------------------------------------------------- frontend-web-1


def test_web1_bootstart_secure_context_gate() -> None:
    """计划任务密码框只在安全上下文显示/可提交；非 HTTPS 局域网只能留空 S4U。"""
    src = _read(INDEX)
    assert "const canSendPw = !!window.isSecureContext;" in src
    render = _slice(src, "function renderBootstart(data)", "async function loadBootstart()")
    assert "pw.disabled = !canSendPw;" in render
    assert "pw.hidden = !canSendPw;" in render
    assert "bootTaskHint" in render
    assert "密码只支持 HTTPS 或本机回环发送" in render
    assert 'id="bootTaskHint"' in src
    assert "密码仅支持 HTTPS 或本机回环" in src
    reg = _slice(src, "async function registerBootTask()", "const QUALITY_GRADE_CLS")
    assert "if (password && !window.isSecureContext) {" in reg
    assert "toast('密码只支持 HTTPS 或本机回环发送" in reg
    # 拦截必须在发请求之前
    assert reg.index("!window.isSecureContext") < reg.index("api('/api/bootstart/install'")


# ---------------------------------------------------------------- frontend-web-2


def test_web2_manual_login_toast_uses_ok_states() -> None:
    """手动登录只有 success / already_online 才弹成功样式；state=error 不能是绿色。"""
    src = _read(INDEX)
    body = _slice(src, "if (act === 'login') {", "} else if (act === 'logout') {")
    assert "const okState = r.state === 'success' || r.state === 'already_online';" in body
    assert "toast(`${acc.name}: ${r.message}`, okState ? 'ok' : 'err');" in body
    assert "r.state === 'failed' ? 'err' : 'ok'" not in body


# ---------------------------------------------------------------- frontend-web-3


def test_web3_paused_accounts_not_reported_as_offline() -> None:
    """手动下线暂停的账号不算掉线，也不进在线/可用率的分子分母。"""
    src = _read(INDEX)
    assert "paused:'已下线暂停'" in src
    net = _slice(src, "function netState()", "function lastCheckedAt()")
    assert "const active = list.filter(a => pauseLeftSec(a) <= 0);" in net
    assert "if (!active.length) return 'paused';" in net
    assert "active.some(a => ['offline', 'failed'].includes(a.last_state))" in net
    cards = _slice(src, "function renderCards()", "function acctTime(a)")
    assert "const pausedIds = new Set(enabled.filter(a => pauseLeftSec(a) > 0).map(a => a.id));" in cards
    assert "const active = enabled.filter(a => !pausedIds.has(a.id));" in cards
    # 审查 review7 frontend-web-2：可用率分母剔除本轮检测异常账号（rated = active - errIds）；
    # pausedIds 已先从 active 中剔除，口径仍是「暂停账号不进分子分母」。
    assert "Math.round(online.length / rated.length * 100)" in cards
    assert "个已下线暂停" in cards


# ---------------------------------------------------------------- frontend-web-4


def test_web4_quiet_hours_and_check_error_not_unconfirmed() -> None:
    """quiet_hours / check_error 的 UNKNOWN 不进「在线未确认」，单独计数并显示原因。"""
    src = _read(INDEX)
    helpers = _slice(src, "function lastResultMap()", "function netState()")
    assert "function accountUnknownNote(a, map)" in helpers
    assert "if (r.reason === 'quiet_hours') return '暂停时段';" in helpers
    assert "if (r.reason === 'check_error') return '检测异常';" in helpers
    probe = _slice(src, "async function probeNow()", "let settingsDirty = false;")
    assert "x.reason !== 'quiet_hours' && x.reason !== 'check_error'" in probe
    assert "const quiet = results.filter(x => !x.skipped && x.reason === 'quiet_hours');" in probe
    assert "const errored = results.filter(x => !x.skipped && x.reason === 'check_error');" in probe
    assert "个暂停时段跳过" in probe
    assert "个检测异常" in probe
    assert "bad.length || errored.length ? 'err'" in probe
    cards = _slice(src, "function renderCards()", "function acctTime(a)")
    assert "accountUnknownNote(a, results)" in cards
    assert "个暂停时段" in cards and "个检测异常" in cards
    acct = _slice(src, "function renderAccounts()", "function esc(s)")
    assert "accountUnknownNote(a, results)" in acct


# ---------------------------------------------------------------- frontend-web-5


def test_web5_pair_claim_4xx_terminal_and_retry_order() -> None:
    """429 也是终态；令牌框开着（authPending）不再每 10 秒重试配对。"""
    src = _read(INDEX)
    body = _slice(src, "async function claimPairFromHash()", "$('btnGenPair').onclick = generatePair;")
    assert "const dead = !!(e && e.status >= 400 && e.status < 500);" in body
    assert "if (dead) location.hash = '';" in body
    # 瞬时失败弹 toast 而不是令牌框（弹了 authPending 会挡死轮询补试）
    assert "if (!dead) {" in body
    assert "暂时连不上服务，稍后会自动重试配对" in body
    timer = _slice(src, "state.timer = setInterval(async () => {", "}, 10000);")
    assert "if (authPending) return;" in timer
    pending_at = timer.index("if (authPending) return;")
    pair_at = timer.index("claimPairFromHash()")
    auth_at = timer.index(
        "if (authRequired && !authAuthenticated && pairHashCode() === null) return;"
    )
    assert pending_at < pair_at < auth_at
    init = _slice(src, "async function initAuth()", "/* ---------------- 实时进度")
    assert "if (authRequired && !data.authenticated && pairHashCode() === null) showAuth();" in init


# ---------------------------------------------------------------- frontend-web-6


def test_web6_evt_account_options_only_rebuilt_when_changed() -> None:
    """事件页账号筛选下拉按签名重建，10 秒轮询不无故重置展开中的下拉。"""
    src = _read(INDEX)
    assert "let _evtAccountSig = '';" in src
    ref = _slice(src, "async function refresh()", "async function loadInterfaces()")
    assert "const optSig = state.accounts.map(x => `${x.id}\\u0001${x.name}`).join('\\u0002');" in ref
    assert "if (optSig !== _evtAccountSig) {" in ref
    assert ref.index("if (optSig !== _evtAccountSig) {") < ref.index("sel.innerHTML = '<option value=\"\">全部账号</option>'")


# ---------------------------------------------------------------- frontend-web-7


def test_web7_event_sig_includes_newest_id() -> None:
    """事件列表签名带上最新 id，满上限后同秒新增事件也会重绘。"""
    src = _read(INDEX)
    assert "const top = shown[0];" in src
    assert "const sig = `${level}|${sel}|${shown.length}|${top ? `${top.id}:${top.ts}` : ''}`;" in src


# ---------------------------------------------------------------- frontend-web-8


def test_web8_test_notify_uses_once_lock() -> None:
    """发送测试通知按钮与其它长耗时按钮一样用 once() 防连点并发。"""
    src = _read(INDEX)
    assert "$('btnTestNotify').onclick = () => once($('btnTestNotify'), testNotify);" in src
    assert "$('btnTestNotify').onclick = testNotify;" not in src


# ---------------------------------------------------------------- extension-mobile-1


def test_ext1_missing_permission_does_not_overwrite_hint_or_flip_offline() -> None:
    """缺主机权限时探活失败不判掉线、不回落 loginByFetch 覆盖提示、不误发通知。"""
    bg = _read(BACKGROUND)
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    assert "if (missingOrigins.length || invalidProbes.length) {" in check
    assert "state.online = prevOnline;" in check
    assert "reason: 'missing_permission'" in check
    assert "本轮不判掉线" in check
    # 不落 loginByFetch：该分支在 missingOrigins 检查之后才可能执行
    block_at = check.index("if (missingOrigins.length || invalidProbes.length) {")
    fallback_at = check.index("// 这里才轮到扩展自己的 fetch 登录")
    assert block_at < fallback_at
    # 失败文案保留权限提示
    assert "state.lastMessage = `${result.message}${permHint}${invalidHint}`;" in check
    alarm = _slice(bg, "chrome.alarms.onAlarm.addListener", "chrome.notifications.onClicked.addListener")
    assert "if (r && r.reason === 'missing_permission') return;" in alarm
    assert alarm.index("if (r && r.reason === 'missing_permission') return;") < alarm.index("notifyOnTransition")


# ---------------------------------------------------------------- extension-mobile-2


def test_ext2_popup_requests_optional_host_permissions_in_gesture() -> None:
    """popup 点「开启监控」时在用户手势里申请门户/探测地址的可选主机权限。"""
    popup = _read(POPUP_JS)
    assert "function originPatterns(urls)" in popup
    toggle = _slice(popup, "$('btnToggle').onclick = async () => {", "$('btnCheck').onclick = async () => {")
    assert "chrome.permissions.request({ origins })" in toggle
    assert "if (!cur.settings.enabled) {" in toggle
    assert toggle.index("chrome.permissions.request({ origins })") < toggle.index("type: 'setEnabled'")
    assert "未授予访问门户/探活地址的权限，无法开启监控" in toggle


# ---------------------------------------------------------------- extension-mobile-3


def test_ext3_invalid_probe_urls_are_named_in_background_and_options() -> None:
    """无 scheme 的旧探测地址在后台与设置页都要明确提示「探测地址无效，请修正」。"""
    bg = _read(BACKGROUND)
    assert "function invalidProbeUrls(settings)" in bg
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    assert "invalidProbeUrls(settings)" in check
    assert "探测地址无效，请修正为 http:// 或 https:// 开头" in check
    inst = _slice(bg, "chrome.runtime.onInstalled.addListener", "chrome.runtime.onStartup.addListener")
    assert "invalidProbeUrls(settings)" in inst
    assert "探测地址无效" in inst

    opts = _read(OPTIONS_JS)
    notice = _slice(opts, "async function refreshPermissionNotice(s)", "$('btnRegrant').onclick")
    assert "probeUrls.filter(url => !isHttpUrl(url))" in notice
    assert "探测地址无效，请修正" in notice


# ---------------------------------------------------------------- extension-mobile-4


def test_ext4_options_probe_continues_after_failed_url() -> None:
    """options 的「测试探测」任一地址放行即放行，未放行继续测后面的地址。"""
    opts = _read(OPTIONS_JS)
    probe = _slice(opts, "$('btnProbe').onclick = async () => {", "loadSettings();")
    assert "const failures = [];" in probe
    assert "failures.push(" in probe
    assert "failures.join('；')" in probe
    assert "continue;" in probe
    # 重定向分支不能直接 return（成功分支才 return）
    opq = probe.index("resp.type === 'opaqueredirect'")
    ok_at = probe.index("if (resp.ok || resp.status === 204) {")
    assert opq < ok_at
    assert "return;" in probe[ok_at:]
    # 未放行分支用 continue 而不是 return
    assert "failures.push(`${url} → 未放行（被重定向到门户，读不到跳转目标）`);\n        continue;" in probe
    assert "failures.push(`${url} → 未放行（跳转 ${resp.status}）${loc ? ' 到 ' + loc : ''}`);\n        continue;" in probe


# ---------------------------------------------------------------- extension-mobile-5


def test_ext5_options_handlers_wrap_storage_in_try() -> None:
    """options 的保存/重置/重新授权/导出处理器都要兜住 storage 的 reject。"""
    opts = _read(OPTIONS_JS)
    regrant = _slice(opts, "$('btnRegrant').onclick = async () => {", "async function saveSettings()")
    assert "toast('重新授权失败: '" in regrant
    assert regrant.index("try {") < regrant.index("await chrome.storage.local.get(")
    save = _slice(opts, "async function saveSettings()", "async function applyScheduleRefresh()")
    assert "toast('保存失败: '" in save
    assert save.index("await chrome.storage.local.set({") < save.index("toast('保存失败: '")
    reset = _slice(opts, "$('btnReset').onclick = async () => {", "$('btnExport').onclick")
    assert "toast('恢复默认失败: '" in reset
    export = _slice(opts, "$('btnExport').onclick = async () => {", "$('btnProbe').onclick")
    assert "toast('导出失败: '" in export
    assert export.index("try {") < export.index("await chrome.storage.local.get(")


# ---------------------------------------------------------------- extension-mobile-6


def test_ext6_checkonce_catch_sets_online_false_and_guards_logevent() -> None:
    """checkOnce 异常路径状态一致（online=false）且 logEvent/saveState 抛错不外逃。"""
    bg = _read(BACKGROUND)
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    catch_body = check[check.rindex("} catch (err) {") :]
    assert "state.online = false;" in catch_body[:300]
    assert "try {\n      await logEvent('error', 'check'" in catch_body
    assert "} catch {\n      /* 存储故障时 logEvent 还会再抛" in catch_body
    assert "try {\n      await saveState();" in catch_body


# ---------------------------------------------------------------- extension-mobile-7


def test_ext7_permissions_removed_when_origins_change_or_reset() -> None:
    """换门户/探测地址或恢复默认时释放旧源的可选主机权限。"""
    opts = _read(OPTIONS_JS)
    assert opts.count("chrome.permissions.remove({ origins:") >= 2
    save = _slice(opts, "async function saveSettings()", "async function applyScheduleRefresh()")
    assert "const stale = oldOrigins.filter(o => !origins.includes(o));" in save
    assert "if (stale.length && chrome.permissions && chrome.permissions.remove) {" in save
    reset = _slice(opts, "$('btnReset').onclick = async () => {", "$('btnExport').onclick")
    assert "chrome.permissions.remove({ origins: oldOrigins })" in reset


# ---------------------------------------------------------------- extension-mobile-8


def test_ext8_wol_invalid_broadcast_is_wolerror_and_does_not_abort_global() -> None:
    """非法广播地址转成 WolError；wake() 逐目标 try 继续发全局广播；前导零不猜。"""
    wol = _read(WOL_DART)
    send = _slice(wol, "Future<int> _sendOnce(", "Future<List<String>> wake(")
    assert "InternetAddress.tryParse(broadcast)" in send
    assert "throw WolError('广播地址不合法：$broadcast');" in send
    assert "socket.send(packet, InternetAddress(broadcast), port)" not in send
    wake_body = _slice(wol, "Future<List<String>> wake(", "if (succeeded.isEmpty)")
    assert "} catch (error) {" in wake_body
    guess = _slice(wol, "String? guessBroadcast(String host)", "String directedBroadcastFor(")
    assert "part.startsWith('0')" in guess
    assert "InternetAddress.tryParse(guess) == null ? null : guess" in guess

    wake_view = _read(WAKE_DART)
    local = _slice(wake_view, "var localOk = false;", "RelayOutcome? relay;")
    assert "} on WolError catch (error) {" in local
    assert "} catch (error) {" in local


# ---------------------------------------------------------------- extension-mobile-9


def test_ext9_console_webview_navigation_bridge_token_and_broadcast_check() -> None:
    """WebView 只放行同源导航；JS 桥校验一次性 token 与 broadcast 合法性。"""
    page = _read(CONSOLE_DART)
    assert "bool consoleNavigationAllowed(String baseUrl, String candidate)" in page
    assert "bool validWakeBroadcast(String host, String broadcast)" in page
    assert "onNavigationRequest: (request) =>" in page
    assert "NavigationDecision.prevent" in page
    assert "late final String _bridgeToken = _makeBridgeToken();" in page
    assert "Random.secure()" in page
    # JS 对象键叫 nonce 而不是 token：`token: '...'` 会撞上 check_distribution 的明文凭据正则。
    assert "nonce: '$_bridgeToken'" in page
    assert "if ('${decoded['nonce'] ?? ''}' != _bridgeToken) return;" in page
    assert "if (broadcast.isNotEmpty && !validWakeBroadcast(host, broadcast)) return;" in page


# ---------------------------------------------------------------- extension-mobile-10


def test_ext10_invalid_relay_token_is_distinct_outcome() -> None:
    """令牌含非 ASCII 字符时单独报 invalidToken，不误报成「连不上中转设备」。"""
    api = _read(API_DART)
    assert "invalidToken," in api
    assert "bool isValidRelayToken(String token)" in api
    assert r"RegExp(r'^[\x21-\x7E]*$')" in api
    relay = _slice(api, "Future<RelayOutcome> relayWake(", "int? pickDeviceId")
    assert "if (!isValidRelayToken(token)) return RelayOutcome.invalidToken;" in relay
    assert relay.index("isValidRelayToken(token)") < relay.index("HttpClient()")
    wake = _read(WAKE_DART)
    assert "case RelayOutcome.invalidToken:" in wake
    assert "中转令牌含非法字符" in wake
