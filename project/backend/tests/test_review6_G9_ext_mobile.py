"""review6 G9_ext_mobile（v2.19.0 审查）修复的回归断言。

扩展 / 移动端是前端静态资源，与 test_review5_g8_frontend.py 相同思路：按函数切片
做静态断言，锁住每条修复的关键逻辑防回退；行为级用例分别落在
project/frontend/extension/test-background.js（node 运行）与 project/mobile/test 下
（flutter test）。本文件自身不依赖 node / flutter，纯静态 + 后端常量对照。
"""

from __future__ import annotations

from pathlib import Path

from campusnet import monitor, portal
from campusnet import probe as probe_mod

ROOT = Path(__file__).resolve().parents[3]
EXT = ROOT / "project/frontend/extension"
BACKGROUND = EXT / "background.js"
OPTIONS_JS = EXT / "options.js"
TEST_BG = EXT / "test-background.js"
CONSOLE_DART = ROOT / "project/mobile/lib/console_page.dart"
WAKE_DART = ROOT / "project/mobile/lib/wake_view.dart"
CONSOLE_TEST = ROOT / "project/mobile/test/console_page_test.dart"
ANDROID_MANIFEST = ROOT / "project/mobile/android/app/src/main/AndroidManifest.xml"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _slice(src: str, start: str, end: str) -> str:
    assert start in src, f"找不到起点 {start!r}"
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


# ------------------------------------------------ extension-mobile-1


def test_em1_probe_aligns_with_backend_canary_and_portal_detection() -> None:
    """探活跟随后端 probe：canary 正文 / 门户页 / 302 非门户放行都对上。"""
    bg = _read(BACKGROUND)
    probe_body = _slice(bg, "async function probeOnce(", "async function probeAll(")
    assert "redirect: 'follow'" in probe_body
    assert "redirect: 'manual'" not in probe_body
    assert "DEFAULT_PROBE_URLS" in bg
    assert "'microsoft connect test'" in bg and "'microsoft ncsi'" in bg
    assert "probeLooksLikePortalBody" in probe_body
    assert "probeCanaryMatches" in probe_body
    assert "status: 'portal_page'" in probe_body
    assert "status: 'captive_unknown'" in probe_body
    assert "status: 'redirected_ok'" in probe_body
    assert "status: 'redirect_loop'" in probe_body
    assert "PROBE_MAX_REDIRECTS" in bg
    assert "if (typeof resp.text === 'function')" in probe_body, "200 响应要读正文做 canary/门户校验"

    # 与后端默认探针 / 门户特征 / canary 常量同口径
    for url in probe_mod.DEFAULT_PROBES:
        assert url in bg, f"扩展缺少后端默认探针 {url}"
    for marker in probe_mod.ONLINE_MARKERS:
        assert marker in bg.lower(), f"扩展缺少 canary 标记 {marker}"
    for marker in probe_mod.PORTAL_BODY_MARKERS:
        assert marker in bg, f"扩展缺少门户正文特征 {marker}"
    assert probe_mod.MAX_REDIRECTS == 5

    test_bg = _read(TEST_BG)
    assert "200 门户页判 portal_page 未放行" in test_bg
    assert "默认探针 200 空正文判 captive_unknown" in test_bg
    assert "302 跳到非门户目标继续跟，命中 canary 判 redirected_ok 在线" in test_bg
    assert "200 门户页判未放行后继续交给本地服务" in test_bg


def test_em1_backend_probe_treats_portal_body_and_empty_default_as_offline() -> None:
    """对照后端口径：200 门户页与默认探针 200 空页都不是在线。"""
    assert probe_mod.looks_like_portal_body("<html>请登录校园网</html>") is True
    assert probe_mod._canary_matches("", "http://www.msftconnecttest.com/connecttest.txt", 200) is False
    assert probe_mod._canary_matches("", "http://connectivitycheck.gstatic.com/generate_204", 200) is True
    assert probe_mod.is_portal_url("http://portal.example/login") is True
    assert probe_mod.is_portal_url("https://www.msftconnecttest.com/connecttest.txt") is False


# ------------------------------------------------ extension-mobile-2


def test_em2_classify_credential_failure_before_success_markers() -> None:
    """凭据失败必须排在成功标记之前（与后端 portal.classify_response 的 P2-19 对齐）。"""
    bg = _read(BACKGROUND)
    body = _slice(bg, "function classify(text, status, url) {", "async function openPortalForManual(")
    cred_at = body.index("'密码错误'")
    success_at = body.index('"result":\\s*1(?!')
    assert cred_at < success_at, "凭据失败判定要排在 result:1 / success:true 成功标记之前"
    assert body.index("low.includes('userdeny')") < success_at
    assert 'tight.includes(\'success":true\')' in body

    # 后端对「result:1 模板 + 密码错误 / userdeny」的判定都是 failed；
    # 扩展侧（下图行为用例）同口径。第一条 SPA 模板混合串由扩展行为用例覆盖：
    # 扩展没有后端那套可见文本剥离，凭据失败标记排在成功标记之前即判 failed。
    mixed = [
        '{"result":1,"msg":"密码错误"}',
        '{"result":1,"msg":"userdeny"}',
    ]
    for text in mixed:
        assert portal.classify_response(text, 200, "http://portal/login").state == "failed"

    test_bg = _read(TEST_BG)
    assert "SPA 模板含 success:true 的错密码响应判 failed" in test_bg
    assert "result:1 模板 + 密码错误 判 failed" in test_bg
    assert "result:1 模板 + userdeny 判 failed" in test_bg


# ------------------------------------------------ extension-mobile-3


def test_em3_credential_backoff_matches_backend_and_persists() -> None:
    """凭据失败冷却 600 秒、随 __state 持久化、改设置清除冷却。"""
    bg = _read(BACKGROUND)
    assert "CREDENTIAL_BACKOFF_MS = 600 * 1000" in bg
    assert monitor.CREDENTIAL_BACKOFF_SECONDS == 600
    assert "credentialBackoffUntil" in bg
    assert "function isCredentialFailure(" in bg
    assert "reason: 'credential_cooldown'" in bg
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    cooldown_at = check.index("if (state.credentialBackoffUntil && nowMs < state.credentialBackoffUntil)")
    login_at = check.index("result = await loginByFetch(")
    assert cooldown_at < login_at, "冷却检查要排在 loginByFetch 之前"
    assert "state.credentialBackoffUntil = Date.now() + CREDENTIAL_BACKOFF_MS" in check
    assert "if (result.state === 'failed' && isCredentialFailure(result.message))" in check
    assert "chrome.storage.onChanged.addListener" in bg
    assert "CREDENTIAL_SETTING_KEYS" in bg

    test_bg = _read(TEST_BG)
    assert "连续两轮错密码只 POST 一次" in test_bg
    assert "改设置（storage.onChanged）清除凭据冷却" in test_bg


# ------------------------------------------------ extension-mobile-4


def test_em4_timeout_keeps_prev_online_and_skips_offline_notification() -> None:
    """/api/check 超时沿用 prevOnline 并按 prevOnline 设徽标，alarm 不弹掉线通知。"""
    bg = _read(BACKGROUND)
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    timed_out = _slice(check, "if (served && served.timedOut) {", "if (served && served.busy) {")
    assert "state.online = prevOnline;" in timed_out
    assert "state.online = false;" not in timed_out
    assert "reason: 'timeout'" in timed_out
    assert "return { online: prevOnline, probe, via: 'local-service', reason: 'timeout' };" in timed_out
    alarm = _slice(bg, "chrome.alarms.onAlarm.addListener", "chrome.notifications.onClicked.addListener")
    assert "r.reason === 'timeout'" in alarm
    assert "r.reason === 'missing_permission'" in alarm

    test_bg = _read(TEST_BG)
    assert "超时分支沿用 prevOnline 且返回 online:true" in test_bg
    assert "超时轮次不弹「校园网已掉线」通知" in test_bg


# ------------------------------------------------ extension-mobile-5


def test_em5_missing_permission_with_zero_local_accounts_keeps_prev_online() -> None:
    """缺主机权限 + 本地服务可达但零启用账号：沿用 prevOnline、不弹掉线通知。"""
    bg = _read(BACKGROUND)
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    no_accounts = _slice(check, "if (results.length === 0) {", "// 审查 P3-51")
    perm_guard = no_accounts.index("if (missingOrigins.length || invalidProbes.length) {")
    false_at = no_accounts.index("state.online = false;")
    assert perm_guard < false_at, "缺权限守卫要排在零账号落掉线之前"
    guarded = no_accounts[:false_at]
    assert "state.online = prevOnline;" in guarded
    assert "reason: 'missing_permission'" in guarded
    assert "via: 'local-service'" in guarded

    test_bg = _read(TEST_BG)
    assert "缺权限 + 零账号：沿用 prevOnline 并返回 missing_permission" in test_bg
    assert "缺权限零账号轮次不弹掉线通知" in test_bg


# ------------------------------------------------ extension-mobile-6


def test_em6_event_logging_deduped_for_probe_failures_and_local_service() -> None:
    """探活失败 warning 与本地服务结果按状态/内容变化写，不再每轮刷事件。"""
    bg = _read(BACKGROUND)
    check = _slice(bg, "async function checkOnce(opts)", "async function applySchedule()")
    assert "const probeFailKey = " in check
    assert "if (state.lastProbeFailure !== probeFailKey) {" in check
    warn_at = check.index("await logEvent('warning', 'probe'")
    guard_at = check.index("if (state.lastProbeFailure !== probeFailKey) {")
    assert guard_at < warn_at, "探活失败 warning 要在去重守卫内"
    service = _slice(check, "const allOnline = decisive.every", "return { online: allOnline, via: 'local-service', results };")
    assert "const serviceKey = " in service
    assert "const serviceChanged = state.lastServiceLog !== serviceKey;" in service
    assert "const transitioned = allOnline ? prevOnline !== true : prevOnline !== false;" in service
    assert "if (serviceChanged || transitioned) {" in service
    assert "state.lastProbeFailure = '';" in check
    assert "state.lastServiceLog = '';" in check
    assert "state.lastServiceLog = undecidedKey;" in check

    test_bg = _read(TEST_BG)
    assert "缺权限探针失败 + 本地服务连续 online 3 轮" in test_bg


# ------------------------------------------------ extension-mobile-7


def test_em7_options_portal_url_uses_is_http_url_validation() -> None:
    """门户地址改用 isHttpUrl（new URL + protocol），拒绝 http:// 等不可解析地址。"""
    opts = _read(OPTIONS_JS)
    save = _slice(opts, "async function saveSettings()", "async function applyScheduleRefresh()")
    assert "if (portalUrl && !isHttpUrl(portalUrl)) {" in save
    assert "/^https?:\\/\\//i.test(portalUrl)" not in save
    assert "function isHttpUrl(raw)" in opts

    test_bg = _read(TEST_BG)
    assert "'http://', 'http://a b', 'http://h:abc'" in test_bg
    assert "非法门户地址" in test_bg


# ------------------------------------------------ extension-mobile-8


def test_em8_reset_clears_state_and_notifies_background() -> None:
    """恢复默认清掉 __state 并给后台发 resetState，后台清空内存与持久化状态。"""
    opts = _read(OPTIONS_JS)
    reset = _slice(opts, "$('btnReset').onclick", "$('btnExport').onclick")
    assert "[...Object.keys(DEFAULTS), '__state']" in reset
    assert "type: 'resetState'" in reset

    bg = _read(BACKGROUND)
    assert "case 'resetState': {" in bg
    reset_case = _slice(bg, "case 'resetState': {", "default:")
    assert "state.online = null;" in reset_case
    assert "state.lastMessage = '';" in reset_case
    assert "state.lastCheckedAt = 0;" in reset_case
    assert "chrome.storage.local.remove('__state')" in reset_case

    test_bg = _read(TEST_BG)
    assert "btnReset 同时清除 __state 并通知后台 resetState" in test_bg
    assert "后台 resetState 清空内存状态与持久化 __state" in test_bg


# ------------------------------------------------ extension-mobile-9


def test_em9_reload_does_not_unmount_wake_view_or_cancel_wait_loop() -> None:
    """等待开机期间刷新不把 WakeView 换下树；等待期间 AppBar 刷新禁用。"""
    console = _read(CONSOLE_DART)
    body = console[console.index("Widget _buildBody() {"):]
    assert "if (_probing && (!_probedOnce || _reachable || _controller != null)) {" in body
    assert "onWaitingChanged:" in body
    assert "_waking" in console
    assert "onPressed: (_probing || _waking) ? null : _reload," in console
    assert "bool _probedOnce = false;" in console

    wake = _read(WAKE_DART)
    assert "this.onWaitingChanged," in wake
    assert "this.pingFn," in wake
    assert "widget.onWaitingChanged?.call(true);" in wake
    assert "widget.onWaitingChanged?.call(false);" in wake
    assert "final pingCheck = widget.pingFn ?? ping;" in wake

    test = _read(CONSOLE_TEST)
    assert "等待开机轮询期间点 AppBar 刷新不会取消等待循环" in test
    assert "expect(tester.widget<IconButton>(refresh).onPressed, isNull);" in test


# ------------------------------------------------ extension-mobile-10


def test_em10_android_manifest_disables_backup() -> None:
    """Android 清单关闭自动备份，避免 shared_prefs 里的中转令牌随云备份扩散。"""
    manifest = _read(ANDROID_MANIFEST)
    assert 'android:allowBackup="false"' in manifest
    assert 'android:fullBackupContent="false"' in manifest
    # allowBackup 必须在 <application> 开标签内
    app_open = _slice(manifest, "<application", ">")
    assert 'android:allowBackup="false"' in app_open
