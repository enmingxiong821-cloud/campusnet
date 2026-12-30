"""review5 G8_frontend_ext_mobile（v2.18.0 全面深度审查）修复的静态回归断言。

前端 / 扩展 / 移动端是静态资源，沿用 test_review4_g8_frontend.py 的文本断言思路：
按函数切片而不是全文件搜 token；扩展 options.js / popup.js / background.js 的行为级
用例在 project/frontend/extension/test-background.js（node 运行），Dart 侧的行为用例
在 project/mobile/test 下（flutter test），这里锁住代码特征防回退。
"""

from __future__ import annotations

import re
from pathlib import Path

from campusnet import server as server_mod

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"
EXT = ROOT / "project/frontend/extension"
BACKGROUND = EXT / "background.js"
OPTIONS_JS = EXT / "options.js"
POPUP_JS = EXT / "popup.js"
TEST_BG = EXT / "test-background.js"
CONSOLE_DART = ROOT / "project/mobile/lib/console_page.dart"
API_DART = ROOT / "project/mobile/lib/api.dart"
STORE_DART = ROOT / "project/mobile/lib/store.dart"
CONSOLE_TEST = ROOT / "project/mobile/test/console_page_test.dart"
API_TEST = ROOT / "project/mobile/test/api_test.dart"
STORE_TEST = ROOT / "project/mobile/test/store_test.dart"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _slice(src: str, start: str, end: str) -> str:
    assert start in src, f"找不到起点 {start!r}"
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


# ------------------------------------------------------------------ frontend-web-1


def test_web1_pair_retry_never_falls_into_401_auth_modal() -> None:
    """配对瞬时失败保留 hash 时，轮询不再落进 refresh()/401 把 authPending 置真锁死补试。"""
    src = _read(INDEX)
    api_body = _slice(src, "async function api(path, opts = {})", "let authRequired = false;")
    assert (
        "if (res.status === 401 && authRequired && !authPending && !location.hash.includes('pair=')"
        in api_body
    ), "401 弹令牌框前要排除 #pair= 待兑换"
    assert api_body.index("!location.hash.includes('pair=')") < api_body.index("showAuth('会话已失效")

    timer = _slice(src, "state.timer = setInterval(async () => {", "}, 10000);")
    pair_at = timer.index("if (location.hash.includes('pair=') && await claimPairFromHash()) return;")
    still_at = timer.index("if (location.hash.includes('pair=')) return;", pair_at + 1)
    auth_at = timer.index(
        "if (authRequired && !authAuthenticated && !location.hash.includes('pair=')) return;"
    )
    assert pair_at < still_at < auth_at, "瞬时失败保留 hash 时要在 refresh()/业务守卫之前返回"

    # authPending 期间用户扫到 #pair= 链接时仍能兑换：hashchange 收框后立刻补试
    assert "window.addEventListener('hashchange', () => {" in src
    hc = _slice(src, "window.addEventListener('hashchange', () => {", "renderInstallHint();")
    assert "if (!location.hash.includes('pair=')) return;" in hc
    assert "if (authPending) hideAuth();" in hc
    assert "claimPairFromHash();" in hc
    assert hc.index("if (authPending) hideAuth();") < hc.index("claimPairFromHash();")


# ------------------------------------------------------------------ frontend-web-2


def test_web2_check_error_note_only_when_last_state_unknown() -> None:
    """check_error 提示只在账号还没有结论（last_state=unknown）时生效，不盖住最新状态。"""
    src = _read(INDEX)
    note = _slice(src, "function accountUnknownNote(a, map)", "function netState()")
    unknown_at = note.index("if (a.last_state !== 'unknown') return '';")
    err_at = note.index("if (r.reason === 'check_error') return '检测异常';")
    quiet_at = note.index("if (r.reason === 'quiet_hours') return '暂停时段';")
    assert unknown_at < err_at < quiet_at, "last_state 判断要排在 check_error / quiet_hours 之前"
    assert note.count("if (r.reason === 'check_error') return '检测异常';") == 1


# ------------------------------------------------------------------ frontend-web-3


def test_web3_net_state_reads_result_reason_for_unknown_accounts() -> None:
    """顶栏 netState 与卡片/徽标同口径：quiet_hours / match_skip / check_error 不再报在线未确认。"""
    src = _read(INDEX)
    net = _slice(src, "function netState()", "function lastCheckedAt()")
    assert "const results = lastResultMap();" in net
    assert "accountUnknownNote(a, results) || accountSkipText(a, results)" in net
    assert "if (notes.some(n => !n)) return 'unknown';" in net
    assert "if (notes.includes('暂停时段')) return 'quiet';" in net
    assert "if (notes.includes('按规则跳过')) return 'skipped';" in net
    assert "return 'error';" in net
    net_text = _slice(src, "const NET_TEXT = {", "};")
    assert "quiet:'暂停时段'" in net_text
    assert "skipped:'按规则跳过'" in net_text
    assert "error:'检测异常'" in net_text


# ------------------------------------------------------------------ frontend-web-4


def test_web4_unchecked_count_excludes_note_ids() -> None:
    """从未检测过又 check_error 的账号只算「检测异常」，不再重复计入「未检测」。"""
    src = _read(INDEX)
    cards = _slice(src, "function renderCards()", "function acctTime(a)")
    unchecked = [
        line for line in cards.splitlines() if "const unchecked = active.filter(" in line
    ]
    assert len(unchecked) == 1, "应只有一条 unchecked 统计"
    assert "!skippedIds.has(a.id)" in unchecked[0]
    assert "!noteIds.has(a.id)" in unchecked[0], "unchecked 必须与 unknown 一样排除 noteIds"


# ------------------------------------------------------------------ frontend-web-5


def test_web5_checkbox_not_stretched_by_global_input_width() -> None:
    """复选框/单选框不被全局 input{width:100%} 拉成超宽控件。"""
    src = _read(INDEX)
    global_rule = src.index("input,select,textarea{")
    cb_rule = src.index("input[type=checkbox],input[type=radio]{width:auto;")
    assert global_rule < cb_rule, "覆盖规则要写在全局 input 规则之后"
    assert "accent-color:var(--accent)" in src[cb_rule : cb_rule + 200]
    for cid in ("chkSpeedMax", "chkSpeedPerIface", "chkSpeedIpv6", "chkSpeedUpload", "chkIpv6Speed", "chkDiagMtu"):
        assert f'<input type="checkbox" id="{cid}">' in src, f"缺少复选框 #{cid}"


# ------------------------------------------------------------------ frontend-web-6


def test_web6_numeric_settings_are_truncated_and_clamped_to_backend_ranges() -> None:
    """整数字段取整并按 server._SETTING_RANGES 钳位，不再因小数/越界被 400 拒掉整份保存。"""
    src = _read(INDEX)
    save_body = _slice(src, "async function saveSettings()", "async function testNotify()")
    assert "const adjusted = [];" in save_body
    assert "const intVal = (raw, label, fallback, lo, hi) => {" in save_body
    assert "const numVal = (raw, label, fallback, lo, hi) => {" in save_body
    assert "Number.isFinite(n) ? Math.trunc(n) : fallback" in save_body
    assert "if (adjusted.length) toast(adjusted.join('；'), '');" in save_body

    ranges = server_mod._SETTING_RANGES
    expected = [
        ("interval", "intVal($('setInterval').value, '检测间隔', 15, 10, 3600)"),
        ("notify_after_failures", "intVal($('setNotifyAfter').value, '失败通知次数', 3, 1, 100)"),
        ("quality_interval", "intVal($('setQualityInterval').value, '质量采样间隔', 60, 5, 86400)"),
        ("quality_alert_after", "intVal($('setQualityAfter').value, '质量告警次数', 3, 1, 100)"),
        ("usage_sample_interval", "intVal(usageIntervalText, '用量自动采样间隔', 0, 0, 86400)"),
        ("usage_alert_balance", "intVal($('setUsageAlertBalance').value, '余额告警阈值', 0, 0, 1000000)"),
        ("usage_alert_used_gb", "numVal($('setUsageAlertGB').value, '流量告警阈值', 0, 0, 1000000)"),
        ("stealth_jitter_pct", "intVal(stealthJitterText, '轮询抖动', 0, 0, 100)"),
    ]
    for key, frag in expected:
        assert frag in save_body, f"缺少 {key} 的取整 + 钳位：{frag}"
        m = re.search(r"(\d+), (\d+), (\d+)\)$", frag)
        assert m, f"解析不出 {key} 的范围：{frag}"
        lo, hi = int(m.group(2)), int(m.group(3))
        assert ranges[key] == (lo, hi), f"{key} 前端范围 {lo}–{hi} 与后端 {ranges[key]} 不一致"
    assert "Math.trunc(Math.min(100, Math.max(0, qs)))" in save_body, "quality_alert_score 也要取整"


# ------------------------------------------------------------------ frontend-web-7


def test_web7_bootstart_badge_reads_effective_flag() -> None:
    """计划任务已注册但被禁用（installed=true/effective=false）用警示态并保留「开启」可点。"""
    src = _read(INDEX)
    render = _slice(src, "function renderBootstart(data)", "async function loadBootstart()")
    assert "if (data.installed && data.effective === false) {" in render
    block = _slice(render, "if (data.installed && data.effective === false) {", "badge.textContent = data.installed")
    assert "badge.textContent = '已注册未生效';" in block
    assert "badge.className = 'badge s-warn';" in block
    assert "$('btnBootInstall').disabled = false;" in block
    assert "$('btnBootUninstall').disabled = false;" in block


# ------------------------------------------------------------------ frontend-web-8


def test_web8_settings_load_discards_stale_backfill_after_edit() -> None:
    """/api/settings 响应慢时，加载期间的用户输入不被回填覆盖，dirty 也不被清掉。"""
    src = _read(INDEX)
    assert "let _settingsEditSeq = 0;" in src
    loop = _slice(src, "for (const id of SETTINGS_FIELDS) {", "// 审查 frontend-web-5")
    assert loop.count("_settingsEditSeq += 1;") == 2, "input/change 两个监听都要推进编辑序号"
    load_body = _slice(src, "async function loadSettings(", "function toggleNotifyFields()")
    seq_at = load_body.index("const editAt = _settingsEditSeq;")
    await_at = load_body.index("const { settings } = await api('/api/settings');")
    guard_at = load_body.index("if (_settingsEditSeq !== editAt) {")
    first_write = load_body.index("$('setInterval').value = settings.interval")
    assert seq_at < await_at < guard_at < first_write, "await 之后、回填之前要重判编辑序号"
    stale = load_body[guard_at:first_write]
    assert "return;" in stale
    assert "settingsDirty = false;" not in stale, "放弃回填时不能清 dirty"


# ------------------------------------------------------------------ frontend-web-9


def test_web9_probe_now_hints_when_background_check_in_progress() -> None:
    """后台轮次检测中（state.monitor.checking）点「立即检测」要有提示而不是静默 return。"""
    src = _read(INDEX)
    probe = _slice(src, "async function probeNow()", "let settingsDirty = false;")
    guard = "if (state.monitor.checking) { toast('正在检测中，请稍候', ''); return; }"
    assert guard in probe
    assert probe.index(guard) < probe.index("probeButtons.forEach(b => { if (b) b.disabled = true; });")


# --------------------------------------------------------- monitor-concurrency-4（前端部分）


def test_mc4_usage_sample_busy_keeps_table_and_hints_retry() -> None:
    """后台采样持锁回 skipped=busy 时提示稍后重试，不把已有用量表清成「没有可查询的账号」。"""
    src = _read(INDEX)
    body = _slice(src, "async function runUsageSample()", "function renderDdns(st)")
    busy = "if (r.skipped === 'busy') {"
    assert busy in body
    block = _slice(body, busy, "renderUsage(r.usage || [], r.error || '');")
    assert "另一个用量采样正在进行，请稍后重试" in block
    assert "return;" in block, "busy 时不能继续去 renderUsage/loadUsageHistory 清空用量表"
    assert body.index(busy) < body.index("renderUsage(r.usage || [], r.error || '');")


# ------------------------------------------------------------------ extension-mobile-1


def test_ext1_wake_broadcast_accepts_real_mask_and_global_broadcast() -> None:
    """validWakeBroadcast 接受后端按真实掩码算的定向广播与 255.255.255.255 兜底。"""
    page = _read(CONSOLE_DART)
    fn = _slice(page, "bool validWakeBroadcast(String host, String broadcast)", "class ConsolePage")
    assert "if (b == 0xFFFFFFFF) return true;" in fn, "全局广播兜底必须放行"
    assert "if (b == 0) return false;" in fn
    assert "if (h == b) return false;" in fn
    assert "for (var prefix = 1; prefix <= 30; prefix++) {" in fn
    assert "if ((b | mask) == 0xFFFFFFFF) return true;" in fn
    # 旧 /24 口径的判定必须消失，否则 /16、/10 的广播仍会被拒
    assert "hb[0] == bb[0] && hb[1] == bb[1] && hb[2] == bb[2] && bb[3] == 255" not in fn
    test = _read(CONSOLE_TEST)
    assert "validWakeBroadcast('10.1.2.3', '10.1.255.255')" in test, "缺 /16 用例"
    assert "validWakeBroadcast('100.64.1.2', '100.127.255.255')" in test, "缺 /10 用例"
    assert "validWakeBroadcast('10.0.0.5', '255.255.255.255')" in test, "缺全局广播用例"


# ------------------------------------------------------------------ extension-mobile-2


def test_ext2_relay_call_does_not_follow_redirects() -> None:
    """中转 _call 关闭 followRedirects，302 到门户时不会把 X-CampusNet-Token 转发过去。"""
    api = _read(API_DART)
    call = _slice(api, "Future<({int status, Object? json})?> _call(", "  } on IOException {")
    assert "request.followRedirects = false;" in call
    assert call.index("request.followRedirects = false;") < call.index("await request.close()")
    relay = _slice(api, "Future<RelayOutcome> relayWake(", "int? pickDeviceId")
    assert relay.count(">= 300 &&") >= 1 and relay.count("< 400) return RelayOutcome.unreachable;") >= 2
    test = _read(API_TEST)
    assert "302 重定向不跟随" in test
    assert "expect(outcome, RelayOutcome.unreachable);" in test
    assert "target.seenTokens" in test


# ------------------------------------------------------------------ extension-mobile-4


def test_ext4_popup_null_online_respects_enabled() -> None:
    """settings.enabled=true 而 state.online 仍为 null 时显示 lastMessage，不写「监控未开启」。"""
    popup = _read(POPUP_JS)
    refresh = _slice(popup, "async function refresh()", "$('btnToggle').onclick")
    assert "const on = !!settings.enabled;" in refresh
    assert "say(on ? (state.lastMessage || '等待首轮检测…') : '监控未开启');" in refresh
    # 只有 enabled 为假时才说监控未开启
    assert refresh.count("'监控未开启'") == 1
    test = _read(TEST_BG)
    assert "监控已开启但尚无结论时显示 lastMessage 而不是「监控未开启」" in test


# ------------------------------------------------------------------ extension-mobile-5


def test_ext5_probe_requests_permissions_only_for_saved_origins() -> None:
    """btnProbe 只对已保存配置里的源申请可选主机权限，未保存地址先提示保存。"""
    opts = _read(OPTIONS_JS)
    probe = _slice(opts, "$('btnProbe').onclick = async () => {", "$('probeResult').textContent = '检测中…';")
    saved_at = probe.index("const unsaved = origins.filter(o => !savedOrigins.includes(o));")
    req_at = probe.index("await chrome.permissions.request({ origins });")
    assert saved_at < req_at, "未保存来源检查要排在权限申请之前"
    assert "savedOrigins = originPatterns([" in probe
    assert "if (unsaved.length) {" in probe
    assert "尚未保存授权" in probe
    assert "请先点「保存设置」并允许授权，再测试探测" in probe
    test = _read(TEST_BG)
    assert "btnProbe 对未保存的地址不申请权限、提示先保存且不发 fetch" in test


# ------------------------------------------------------------------ extension-mobile-6


def test_ext6_normalize_strips_trailing_slash_and_pair_url_has_no_double_slash() -> None:
    """normalizeBaseUrl 去掉子路径尾斜杠；配对初始 URL 用 Uri 拼，不产生 /campusnet//#pair=。"""
    store = _read(STORE_DART)
    norm = store[store.index("String normalizeBaseUrl(") :]
    assert "while (path.endsWith('/')) {" in norm
    assert norm.index("while (path.endsWith('/')) {") < norm.index("return buffer.toString();")
    page = _read(CONSOLE_DART)
    assert "String consoleInitialUrl(String baseUrl, String pairCode)" in page
    assert "String get _initialUrl => consoleInitialUrl(widget.baseUrl, widget.pairCode);" in page
    assert "'${widget.baseUrl}/#pair=$code'" not in page
    init_fn = _slice(page, "String consoleInitialUrl(", "class ConsolePage")
    assert "base.replace(fragment: 'pair=$code').toString()" in init_fn
    assert "/campusnet/" in _read(STORE_TEST)
    assert "consoleInitialUrl('https://host.example/campusnet/', '123456')" in _read(CONSOLE_TEST)


# ------------------------------------------------------------------ extension-mobile-7


def test_ext7_probe_online_logged_only_on_transition() -> None:
    """探活持续在线时不每轮写「网络已放行」info 事件，只在从非在线转为在线时记一条。"""
    bg = _read(BACKGROUND)
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    online_block = _slice(check, "if (probe.online) {", "return { online: true, probe };")
    guard_at = online_block.index("if (prevOnline !== true) {")
    log_at = online_block.index("await logEvent('info', 'probe', `网络已放行（${probe.status}）`);")
    assert guard_at < log_at
    assert online_block.index("await saveState();") > log_at
    assert "eq(msgs.filter(m => m.includes('网络已放行（')).length, 1, '只记一条放行事件');" in _read(TEST_BG)
