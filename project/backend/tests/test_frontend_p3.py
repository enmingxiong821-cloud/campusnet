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
    # 令牌未通过前暂停业务轮询
    assert "let authAuthenticated = false;" in src
    assert "if (authPending || (authRequired && !authAuthenticated)) return;" in src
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
    body = src[src.index("async function connectWifi(") : src.index("async function runEgressCheck(")]
    assert "try {" in body and "} catch (e)" in body
    assert "连接失败：" in body and "toast(" in body


# ---------------------------------------------------------------- P3-43


def test_p3_43_bootstart_unlocks_button_on_failure() -> None:
    src = _read(INDEX)
    load_body = src[src.index("async function loadBootstart()") : src.index("async function setBootstart(")]
    assert "return true;" in load_body and "return false;" in load_body
    set_body = src[src.index("async function setBootstart(") : src.index("// 计划任务模式要一次当前 Windows 账户密码")]
    assert "const restored = await loadBootstart();" in set_body
    assert "if (!restored) btn.disabled = false;" in set_body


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
    assert "interval: +$('setInterval').value || 15" in src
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
    assert "!item.skipped" in bg
    assert "item.state !== 'paused'" in bg
    assert "item.state !== 'unknown'" in bg
    assert "reason: 'undecided'" in bg
    assert "const prevOnline = state.online;" in bg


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
