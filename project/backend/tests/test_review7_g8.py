"""review7 G8_frontend（v2.20.0 全量深度审查）修复的回归断言。

两条腿：
1. 静态断言——按函数/片段切片钉住修复后的代码特征；
2. 行为级用例——把 index.html 里的函数切出来，在 node 里用最小桩驱动
   （无 node 时 skip），覆盖每条修复的核心路径。
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"

CONTAINERS = [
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


def _read() -> str:
    return INDEX.read_text(encoding="utf-8")


def _slice(src: str, start: str, end: str) -> str:
    assert start in src, f"找不到起点 {start!r}"
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def _node(js: str) -> dict:
    """把一段 JS 交给 node 执行，返回 stdout 最后一行 JSON。无 node 时跳过。"""
    node = shutil.which("node")
    if not node:
        pytest.skip("未找到 node，跳过行为级用例（静态断言仍生效）")
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "case.js"
        path.write_text(js, encoding="utf-8")
        proc = subprocess.run(
            [node, str(path)], capture_output=True, text=True, encoding="utf-8", timeout=90
        )
    assert proc.returncode == 0, (
        f"node 退出码 {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert lines, "node 没有输出"
    return json.loads(lines[-1])


# ────────────────────────── frontend-web-1 ──────────────────────────


def test_web1_scroll_rules_global_not_only_mobile() -> None:
    """表格横向滚动与最小表宽对所有宽度生效：641–860px 也不能被 .panel 裁掉操作列。"""
    src = _read()
    media = re.search(r"@media\(max-width:640px\)\{(.*?)\n  \}", src, re.S)
    assert media, "找不到移动端媒体查询段"
    block = media.group(1)
    global_css = src[: media.start()]

    pair_rule = "#accountTable,#wakePlanList,#deviceList,#eventList{overflow-x:auto}"
    assert pair_rule in global_css, "账号表等的横向滚动规则必须写在全局 CSS 里"
    assert pair_rule not in block, "不能再只放在 ≤640px 媒体查询里"
    for cid in CONTAINERS:
        assert re.search(
            rf"#{cid}(?:,[^{{}}]*)?\{{[^}}]*overflow-x:auto", global_css
        ), f"全局缺少 #{cid} 的横向滚动规则"
        assert not re.search(
            rf"#{cid}(?:,[^{{}}]*)?\{{[^}}]*overflow-x:auto", block
        ), f"#{cid} 的 overflow-x 不该只在媒体查询里"
    assert re.search(
        r"#failoverResult table(?:,[^{}]*)?\{[^}]*min-width:480px", global_css
    ), "#failoverResult table 缺少全局 min-width:480px"
    assert "min-width:480px" not in block, "最小表宽已提到全局，媒体查询里不再重复"
    # 手机专属项仍留在媒体查询里
    for kept in (
        "#accountTable th:nth-child(3),#accountTable td:nth-child(3){display:none}",
        ".row-actions button{min-height:38px}",
        ".form-grid{grid-template-columns:1fr}",
    ):
        assert kept in block, f"手机专属规则不应被联动删除：{kept}"


def test_web1_delete_button_clickable_at_768px_browser() -> None:
    """768px 视口（iPad 竖屏/窄窗）：账号表横向可滚，滚到最右后删除按钮 elementFromPoint 命中自身且可点击。

    opt-in（与 test_console_browser.py 同款）：设 CAMPUSNET_BROWSER_CHANNEL 才跑。
    页面与接口全部用 page.route 桩住——不监听端口、不依赖真实网络。
    """
    channel = os.environ.get("CAMPUSNET_BROWSER_CHANNEL")
    if not channel:
        pytest.skip("Set CAMPUSNET_BROWSER_CHANNEL to enable real browser checks")
    from playwright.sync_api import sync_playwright

    html = _read()
    long_url = (
        "http://10.10.10.10:801/eportal/portal/login?callback=dr1003"
        "&login_method=1&user_account=drcom"
    )
    accounts = [
        {
            "id": 1,
            "name": "张三丰的测试账号",
            "username": "2023123456789",
            "portal_url": long_url,
            "interface": "以太网 2",
            "login_mode": "http",
            "password_mode": "plain",
            "enabled": True,
            "last_state": "logged_in",
            "last_checked_at": "2026-01-01 00:00:00",
            "last_ok_at": "2026-01-01 00:00:00",
            "has_password": True,
        },
        {
            "id": 2,
            "name": "李四的第二个账号",
            "username": "2023987654321",
            "portal_url": long_url,
            "interface": "WLAN 无线网卡 2",
            "login_mode": "http",
            "password_mode": "plain",
            "enabled": True,
            "last_state": "offline",
            "last_checked_at": "2026-01-01 00:00:00",
            "last_ok_at": "",
            "has_password": True,
        },
    ]

    def handle(route) -> None:
        url = route.request.url
        if url == "http://console.test/":
            route.fulfill(status=200, content_type="text/html; charset=utf-8", body=html)
        elif url.startswith("http://console.test/api/accounts"):
            route.fulfill(json={"ok": True, "accounts": accounts})
        elif url.startswith("http://console.test/api/monitor"):
            route.fulfill(json={"ok": True, "status": {
                "alive": False, "interval": 15, "checking": False,
                "last_results": [], "last_quality": None,
            }})
        elif url.startswith("http://console.test/api/events"):
            route.fulfill(json={"ok": True, "events": []})
        else:
            route.fulfill(json={"ok": True})

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel, headless=True)
        try:
            page = browser.new_page(viewport={"width": 768, "height": 1024})
            errors: list[str] = []
            page.on("pageerror", lambda error: errors.append(str(error)))
            page.route("**/*", handle)
            page.goto("http://console.test/")
            page.wait_for_selector('#accountTable button[data-act="del"]')
            info = page.evaluate(
                """() => {
                  const box = document.querySelector('#accountTable');
                  box.scrollLeft = box.scrollWidth;   // 滚到最右，让删除列进视野
                  const btn = box.querySelector('button[data-act="del"]');
                  const r = btn.getBoundingClientRect();
                  const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
                  return {
                    overflowX: getComputedStyle(box).overflowX,
                    speedHistoryOverflowX: getComputedStyle(document.querySelector('#speedHistory')).overflowX,
                    scrollable: box.scrollWidth > box.clientWidth,
                    scrollLeft: box.scrollLeft,
                    rightInViewport: r.right <= window.innerWidth && r.left >= 0,
                    hitIsButton: hit === btn,
                  };
                }"""
            )
            assert info["overflowX"] == "auto", "768px 下账号表必须有横向滚动容器（.panel 仍是 overflow:hidden）"
            assert info["speedHistoryOverflowX"] == "auto", "网络页结果容器的横向滚动也必须在全局生效"
            assert info["scrollable"] is True, "测试数据要撑出横向溢出，否则断言没有意义"
            assert info["scrollLeft"] > 0, "账号表必须真的能横向滚动"
            assert info["rightInViewport"] is True
            assert info["hitIsButton"] is True, "滚到最右后 elementFromPoint 应命中删除按钮自身"

            dialogs: list[str] = []
            page.on("dialog", lambda dialog: (dialogs.append(dialog.message), dialog.dismiss()))
            page.locator('#accountTable button[data-act="del"]').first.click(timeout=5000)
            page.wait_for_timeout(100)
            assert dialogs and "确定删除账号" in dialogs[0], "删除按钮要真的可点击（弹出二次确认）"
            assert errors == []
        finally:
            browser.close()


# ────────────────────────── frontend-web-2 ──────────────────────────


def test_web2_cards_check_error_behavior() -> None:
    """last_state=logged_in 但本轮 check_error：在线=0、可用率不再 100%、检测异常单独计数。"""
    src = _read()
    note = _slice(src, "function lastResultMap()", "function netState()")
    cards = _slice(src, "function renderCards()", "function acctTime(a)")
    js = r"""
const noteSrc = __NOTE__;
const cardsSrc = __CARDS__;
function makeRenderer() {
  const els = {};
  const $ = id => els[id] || (els[id] = {textContent: ''});
  const state = {accounts: [], monitor: {last_results: [], checking: false}};
  const head = "let _resultsGen = 5; const _stateWrittenGen = {};";
  const factory = new Function('$', 'state', 'pauseLeftSec', 'lastCheckedAt', 'relTime',
    head + noteSrc + cardsSrc + '\n; return renderCards;');
  const renderCards = factory($, state, () => 0, () => 0, () => '');
  return {els, state, renderCards};
}
const err = {account_id: 1, state: 'unknown', online: false, reason: 'check_error', elapsed: 0, skipped: false};
const snap = (els) => ({
  total: els.cTotal.textContent,
  online: els.cOnline.textContent,
  onlineSub: els.cOnlineSub.textContent,
  offline: els.cOffline.textContent,
  offlineSub: els.cOfflineSub.textContent,
});
const out = {};
let r = makeRenderer();
r.state.accounts = [{id: 1, enabled: true, last_state: 'logged_in', last_checked_at: '2026-01-01 00:00:00'}];
r.state.monitor.last_results = [err];
r.renderCards();
out.single_error = snap(r.els);

r = makeRenderer();
r.state.accounts = [
  {id: 1, enabled: true, last_state: 'logged_in', last_checked_at: '2026-01-01 00:00:00'},
  {id: 2, enabled: true, last_state: 'online', last_checked_at: '2026-01-01 00:00:00'},
];
r.state.monitor.last_results = [err];
r.renderCards();
out.mixed_error = snap(r.els);

r = makeRenderer();
r.state.accounts = [{id: 1, enabled: true, last_state: 'offline', last_checked_at: '2026-01-01 00:00:00'}];
r.state.monitor.last_results = [err];
r.renderCards();
out.offline_error = snap(r.els);

r = makeRenderer();
r.state.accounts = [
  {id: 1, enabled: true, last_state: 'logged_in', last_checked_at: '2026-01-01 00:00:00'},
  {id: 2, enabled: true, last_state: 'offline', last_checked_at: '2026-01-01 00:00:00'},
];
r.renderCards();
out.baseline = snap(r.els);

r = makeRenderer();
r.state.accounts = [
  {id: 1, enabled: true, last_state: 'logged_in', last_checked_at: '2026-01-01 00:00:00'},
  {id: 2, enabled: true, last_state: 'unknown', last_checked_at: '2026-01-01 00:00:00'},
];
r.state.monitor.last_results = [{account_id: 2, state: 'unknown', online: false, reason: 'quiet_hours', elapsed: 0, skipped: false}];
r.renderCards();
out.quiet = snap(r.els);
console.log(JSON.stringify(out));
""".replace("__NOTE__", json.dumps(note)).replace("__CARDS__", json.dumps(cards))
    out = _node(js)
    single = out["single_error"]
    assert single["online"] == 0, "本轮检测异常的已登录账号不能再算在线"
    assert single["onlineSub"] != "100% 可用", "可用率不能给检测异常的账号 100%"
    assert single["onlineSub"] == "—", "唯一账号检测异常时可用率无分母，显示 —"
    assert single["offline"] == 0
    assert "1 个检测异常" in single["offlineSub"]

    mixed = out["mixed_error"]
    assert mixed["online"] == 1, "没异常的在线账号照常计数"
    assert mixed["onlineSub"] == "100% 可用", "可用率只在剔除检测异常账号后的 1 个账号里算"
    assert "1 个检测异常" in mixed["offlineSub"]

    off = out["offline_error"]
    assert off["offline"] == 0 and off["online"] == 0, "离线又检测异常的账号不进在线/掉线"
    assert "1 个检测异常" in off["offlineSub"]

    base = out["baseline"]
    assert base == {"total": 2, "online": 1, "onlineSub": "50% 可用", "offline": 1, "offlineSub": "需要关注"}

    quiet = out["quiet"]
    assert quiet["online"] == 1 and quiet["onlineSub"] == "50% 可用"
    assert "1 个暂停时段" in quiet["offlineSub"]


# ────────────────────────── frontend-web-3 ──────────────────────────


def test_web3_probe_again_after_manual_login_shows_check_error() -> None:
    """手动登录刚写 gen=1，再次「立即检测」仍是同一 check_error：代数要前进，异常要可见。"""
    src = _read()
    note = _slice(src, "function accountUnknownNote(a, map)", "function netState()")
    probe = _slice(src, "async function probeNow() {", "let settingsDirty = false;")
    js = r"""
const noteSrc = __NOTE__;
const probeSrc = __PROBE__;
const tick = () => new Promise(r => setImmediate(r));
async function run() {
  const els = {};
  const $ = id => els[id] || (els[id] = {value: '', disabled: false, hidden: true, textContent: ''});
  const state = {monitor: {checking: false, alive: true}, accounts: [], link: {}};
  const calls = {toasts: [], resets: 0, polls: 0, refreshes: 0};
  const toast = (...a) => calls.toasts.push(a);
  const resetProgress = async () => { calls.resets += 1; };
  const pollProgress = async () => { calls.polls += 1; };
  const setIntervalStub = () => 1;
  const clearIntervalStub = () => {};
  const refresh = () => { calls.refreshes += 1; };
  const loadEvents = () => {};
  const renderStatus = () => {};
  const api = async (path) => {
    if (path === '/api/check') return {results: [{account_id: 1, state: 'unknown', online: false, reason: 'check_error', elapsed: 0, skipped: false}], checked_at: 1700000000};
    return {};
  };
  const lastResultMap = () => ({1: {account_id: 1, state: 'unknown', online: false, reason: 'check_error', elapsed: 0, skipped: false}});
  const head = "let _resultsGen = 1; const _stateWrittenGen = {1: 1}; let _lastResultsSig = ''; let _monitorWasChecking = false; let _lastResultsAt;";
  const tail = "\n; return { probeNow, peekGen: () => _resultsGen, noteAt(gen, a) { _resultsGen = gen; return accountUnknownNote(a, lastResultMap()); } };";
  const f = new Function('$', 'state', 'toast', 'resetProgress', 'pollProgress', 'setInterval', 'clearInterval', 'api', 'refresh', 'loadEvents', 'renderStatus', 'lastResultMap', head + noteSrc + probeSrc + tail);
  const ui = f($, state, toast, resetProgress, pollProgress, setIntervalStub, clearIntervalStub, api, refresh, loadEvents, renderStatus, lastResultMap);
  const out = {};
  out.before = ui.noteAt(1, {id: 1, last_state: 'logged_in'});
  await ui.probeNow();
  await tick();
  out.genAfter = ui.peekGen();
  out.after = ui.noteAt(ui.peekGen(), {id: 1, last_state: 'logged_in'});
  out.calls = calls;
  return out;
}
run().then(out => console.log(JSON.stringify(out)));
""".replace("__NOTE__", json.dumps(note)).replace("__PROBE__", json.dumps(probe))
    out = _node(js)
    assert out["before"] == "", "登录刚写下的状态会压住上一轮旧 check_error"
    assert out["genAfter"] == 2, "每次成功的 /api/check 都应推进结果代数"
    assert out["after"] == "检测异常", "手动登录后再次同一 check_error 必须重新可见"
    assert out["calls"]["refreshes"] == 1
    assert any("检测异常" in t[0] for t in out["calls"]["toasts"])


def test_web3_refresh_uses_last_results_at_when_present() -> None:
    """若 /api/monitor 下发 last_results_at，内容完全相同的连续轮次也要推进代数。"""
    src = _read()
    ref = _slice(src, "async function refresh() {", "async function loadInterfaces() {")
    js = r"""
const refSrc = __REF__;
function makeEnv() {
  const state = {accounts: [], monitor: {alive: true, interval: 15, checking: false, last_results: []}, link: {ok: true, fails: 0, lastOk: 1700000000000}};
  const els = {};
  const $ = id => els[id] || (els[id] = {value: '', innerHTML: ''});
  const head = "let _refreshReq = 0; let _evtAccountSig = ''; let _monitorStopping = false; let _resultsGen = 0; let _lastResultsSig = ''; let _monitorWasChecking = false; let _lastResultsAt; let authPending = false;";
  const tail = "; return { refresh, peek: () => ({gen: _resultsGen}) };";
  const factory = new Function('$', 'state', 'api', 'toast', 'renderAccounts', 'renderCards', 'renderStatus', 'esc', head + refSrc + tail);
  let impl = async () => ({});
  const api = (path, opts) => impl(path, opts);
  const f = factory($, state, api, () => {}, () => {}, () => {}, () => {}, s => String(s ?? ''));
  return {state, refresh: f.refresh, peek: f.peek, setApi: fn => { impl = fn; }};
}
const statusApi = (lr) => async path => {
  if (path === '/api/accounts') return {accounts: []};
  const status = {alive: false, interval: 15, checking: false, last_results: [{account_id: 1, reason: 'check_error'}]};
  if (lr !== undefined) status.last_results_at = lr;
  return {status};
};
(async () => {
  const out = {};
  const env = makeEnv();
  env.setApi(statusApi(100));
  await env.refresh();
  out.first = env.peek().gen;
  await env.refresh();
  out.same = env.peek().gen;
  env.setApi(statusApi(101));
  await env.refresh();
  out.newRound = env.peek().gen;
  env.setApi(statusApi(undefined));
  await env.refresh();
  out.noField = env.peek().gen;
  console.log(JSON.stringify(out));
})();
""".replace("__REF__", json.dumps(ref))
    out = _node(js)
    assert out["first"] == 1, "首次见到 last_results_at 只记签名/基线，不多算"
    assert out["same"] == 1, "同一时间戳同一内容不推进"
    assert out["newRound"] == 2, "last_results_at 变化即新一轮（内容相同也要推进）"
    assert out["noField"] == 2, "后端未下发 last_results_at 时退回原逻辑，不误推进"


# ────────────────────────── frontend-web-4 ──────────────────────────


def test_web4_settings_field_listeners_mark_edit_seq() -> None:
    """设置字段的 input/change 监听都要标脏并记下字段编辑序号（行为断言）。"""
    src = _read()
    loop = _slice(src, "for (const id of SETTINGS_FIELDS) {", "let _settingsRetryTick = 0;")
    js = r"""
const loopSrc = __LOOP__;
const els = {};
const $ = id => els[id] || (els[id] = {handlers: {}, addEventListener(type, fn) { (this.handlers[type] = this.handlers[type] || []).push(fn); }});
const head = "let settingsDirty = false; let _settingsEditSeq = 0; const _settingsEdited = new Set(); const _settingsFieldSeq = {}; const SETTINGS_FIELDS = ['setInterval', 'setQuietHours'];";
const tail = "\n; return { peek: () => ({dirty: settingsDirty, seq: _settingsEditSeq, edited: [..._settingsEdited], fieldSeq: {..._settingsFieldSeq}}), fire(id, type) { for (const fn of ($(id).handlers[type] || [])) fn(); } };";
const factory = new Function('$', head + loopSrc + tail);
const ui = factory($);
const out = {};
ui.fire('setInterval', 'input');
out.afterInput = ui.peek();
ui.fire('setQuietHours', 'change');
out.afterChange = ui.peek();
console.log(JSON.stringify(out));
""".replace("__LOOP__", json.dumps(loop))
    out = _node(js)
    ai = out["afterInput"]
    assert ai["dirty"] is True and ai["seq"] == 1
    assert ai["edited"] == ["setInterval"]
    assert ai["fieldSeq"]["setInterval"] == 1
    ac = out["afterChange"]
    assert ac["dirty"] is True and ac["seq"] == 2
    assert ac["edited"] == ["setInterval", "setQuietHours"]
    assert ac["fieldSeq"]["setInterval"] == 1 and ac["fieldSeq"]["setQuietHours"] == 2


def test_web4_save_inflight_edit_behavior() -> None:
    """PUT 在途时又改字段：提交过的旧字段可清，新改的字段保留 dirty 并提示再保存。"""
    src = _read()
    save_src = _slice(src, "async function saveSettings() {", "async function testNotify() {")
    js = r"""
const saveSrc = __SAVE__;
const VALUES = {setInterval: '15', setHeadless: '1', setAutostart: '1', setNotifyChannel: 'generic', setNotifyUrl: '', setNotifyKey: '',
  setNotifyAfter: '3', setQualityNotify: '0', setDdnsNotify: '0', setQualityEnabled: '1', setQualityInterval: '60', setQualityScore: '',
  setQualityAfter: '3', setUsageInterval: '1800', setUsageAlertBalance: '0', setUsageAlertGB: '0', setQuietHours: '',
  setStealthProfile: 'chrome', setStealthJitter: '15', setStealthRedact: '1', setStealthMask: '0'};
const tick = () => new Promise(r => setImmediate(r));
function makeEnv() {
  const els = {};
  for (const id of Object.keys(VALUES)) els[id] = {value: VALUES[id], disabled: false};
  els.btnSaveSettings = {disabled: false};
  els.settingsLoadHint = {textContent: ''};
  const $ = id => els[id] || (els[id] = {value: '', disabled: false, textContent: ''});
  const env = {toasts: [], pending: [], refreshes: 0};
  const toast = (...a) => env.toasts.push(a);
  const state = {monitor: {alive: false}, notifyEvents: []};
  const once = async (btn, fn) => await fn();
  const api = (path, opts) => new Promise((resolve, reject) => env.pending.push({path, opts, resolve, reject}));
  const refresh = () => { env.refreshes += 1; };
  const head = "let settingsDirty = true; let _settingsEditSeq = 1; let settingsLoaded = true; const _settingsFieldSeq = {setInterval: 1}; const _settingsEdited = new Set(['setInterval']);";
  const tail = "\n; return { save: saveSettings, markEdit(id, value) { settingsDirty = true; _settingsEditSeq += 1; _settingsFieldSeq[id] = _settingsEditSeq; _settingsEdited.add(id); elsRef[id].value = value; }, peek() { return {dirty: settingsDirty, seq: _settingsEditSeq, edited: [..._settingsEdited], hint: elsRef.settingsLoadHint.textContent}; } };";
  const f = new Function('$', 'toast', 'state', 'once', 'api', 'refresh', 'elsRef', head + saveSrc + tail);
  const ui = f($, toast, state, once, api, refresh, els);
  return {env, els, ui};
}
(async () => {
  const out = {};
  let {env, els, ui} = makeEnv();
  const pA = ui.save();
  await tick();
  out.a_body = env.pending.length ? {path: env.pending[0].path, interval: env.pending[0].opts.body.interval, quiet_hours: env.pending[0].opts.body.quiet_hours} : null;
  ui.markEdit('setQuietHours', '23:00-07:00');
  env.pending[0].resolve({ok: true});
  await pA;
  out.a_done = ui.peek();
  out.a_toasts = env.toasts.map(t => t[0]);
  out.a_value = els.setQuietHours.value;

  ({env, els, ui} = makeEnv());
  const pB = ui.save();
  await tick();
  env.pending[0].resolve({ok: true});
  await pB;
  out.b_done = ui.peek();

  ({env, els, ui} = makeEnv());
  const pC = ui.save();
  await tick();
  ui.markEdit('setInterval', '44');
  env.pending[0].resolve({ok: true});
  await pC;
  out.c_done = ui.peek();
  console.log(JSON.stringify(out));
})();
""".replace("__SAVE__", json.dumps(save_src))
    out = _node(js)
    body = out["a_body"]
    assert body == {"path": "/api/settings", "interval": 15, "quiet_hours": ""}, "PUT 体是点击保存时的旧值"
    done = out["a_done"]
    assert done["dirty"] is True, "PUT 在途的新修改必须保留 dirty"
    assert done["edited"] == ["setQuietHours"], "只移除本次提交且之后没再改的字段"
    assert done["seq"] == 2
    assert "保存期间有新的修改" in done["hint"]
    assert any("保存期间有新的修改" in t for t in out["a_toasts"])
    assert out["a_value"] == "23:00-07:00", "在途新改的值不能被回滚"

    b = out["b_done"]
    assert b["dirty"] is False and b["edited"] == [] and b["hint"] == "", "无在途编辑时照旧清脏、清提示"

    c = out["c_done"]
    assert c["dirty"] is True and c["edited"] == ["setInterval"], "在途重改同一已提交字段也要保留"


# ────────────────────────── frontend-web-5 ──────────────────────────


def test_web5_old_loose_pair_includes_removed() -> None:
    """旧版宽松 includes('pair=') 扫描必须全部移除（负向守卫，不钉实现文本）。"""
    src = _read()
    assert "location.hash.includes('pair=')" not in src


def test_web5_pair_hash_call_sites_behavior() -> None:
    """api 401 / initAuth / hashchange / 轮询都用 pairHashCode() 判断待兑换（行为断言）。"""
    src = _read()
    api_src = _slice(src, "async function api(path, opts = {}) {", "let authRequired = false;")
    init_src = _slice(src, "async function initAuth() {", "const progress = {")
    hc_src = _slice(src, "window.addEventListener('hashchange', () => {", "renderInstallHint();")
    timer_start = src.index("let _pollBusy = false;")
    timer_end = src.index("}, 10000);", timer_start) + len("}, 10000);")
    timer_src = src[timer_start:timer_end]
    js = r"""
const apiSrc = __API__;
const initSrc = __INIT__;
const hcSrc = __HC__;
const timerSrc = __TIMER__;

async function runApi(pairVal, pendingVal) {
  const st = {shown: []};
  const fetchStub = async () => ({
    status: 401,
    ok: false,
    headers: {get: () => 'application/json'},
    json: async () => ({ok: false, error: 'unauthorized'}),
  });
  class AbortStub { constructor() { this.signal = {}; } abort() {} }
  const head = "const API_TIMEOUT_MS = 120000;";
  const tail = "\n; return api;";
  const f = new Function('fetch','AbortController','setTimeout','clearTimeout','showAuth','pairHashCode','authRequired','authPending', head + apiSrc + tail);
  const api = f(fetchStub, AbortStub, () => 1, () => {}, msg => st.shown.push(msg), () => pairVal, true, pendingVal);
  try { await api('/api/accounts'); } catch (e) {}
  return st.shown;
}

async function runInit(pairVal, data) {
  const shown = [];
  const fetchStub = async () => ({ok: true, status: 200, json: async () => data});
  class AbortStub { constructor() { this.signal = {}; } abort() {} }
  const head = "let authRequired=false; let authAuthenticated=false; let authReady=false; let authPending=false;";
  const tail = "\n; return { initAuth, state: () => ({authRequired, authAuthenticated, authReady, authPending}) };";
  const f = new Function('fetch','AbortController','setTimeout','clearTimeout','showAuth','pairHashCode', head + initSrc + tail);
  const ui = f(fetchStub, AbortStub, () => 1, () => {}, msg => shown.push(msg), () => pairVal);
  await ui.initAuth();
  return {shown, state: ui.state()};
}

function runHash(pairVal, pendingVal) {
  const st = {hidden: 0, claimed: 0, handler: null};
  const windowStub = {addEventListener(ev, fn) { if (ev === 'hashchange') st.handler = fn; }};
  const f = new Function('window','pairHashCode','authPending','hideAuth','claimPairFromHash', hcSrc);
  f(windowStub, () => pairVal, pendingVal, () => { st.hidden += 1; }, () => { st.claimed += 1; });
  st.handler();
  return {hidden: st.hidden, claimed: st.claimed};
}

async function runTimer(pairVal, opts) {
  const calls = [];
  const state = {timer: null};
  const setIntervalStub = (fn, ms) => fn;
  const $ = () => ({hidden: true});
  const params = ['state','setInterval','$','authReady','authPending','authAuthenticated','authRequired','settingsLoaded',
    'pairHashCode','claimPairFromHash','initAuth','refresh','pollProgress','loadUsageHistory','loadEvents','loadQuality','loadPlugins','loadSettings'];
  const f = new Function(...params, timerSrc + "\n; return { fire: () => state.timer(), busy: () => _pollBusy };");
  const ui = f(state, setIntervalStub, $,
    opts.authReady !== false, opts.authPending === true, opts.authAuthenticated !== false, opts.authRequired === true, true,
    () => pairVal, async () => opts.claimResult === true, async () => ({}),
    async () => { calls.push('refresh'); }, async () => { calls.push('pollProgress'); },
    async () => { calls.push('usage'); }, async () => { calls.push('events'); },
    async () => { calls.push('quality'); }, async () => { calls.push('plugins'); }, async () => ({silent: true}));
  await ui.fire();
  return calls;
}

(async () => {
  const out = {};
  out.api_401_null = await runApi(null, false);
  out.api_401_pair = await runApi('ABC', false);
  out.api_401_pending = await runApi(null, true);

  out.init_null = await runInit(null, {required: true, authenticated: false});
  out.init_pair = await runInit('ABC', {required: true, authenticated: false});
  out.init_open = await runInit(null, {required: false, authenticated: true});

  out.hc_null = runHash(null, false);
  out.hc_pair = runHash('ABC', false);
  out.hc_pending = runHash('ABC', true);

  out.timer_pending = await runTimer(null, {authPending: true});
  out.timer_claimed = await runTimer('ABC', {claimResult: true});
  out.timer_claim_false = await runTimer('ABC', {claimResult: false});
  out.timer_need_auth = await runTimer(null, {authRequired: true, authAuthenticated: false});
  out.timer_ok = await runTimer(null, {authRequired: true, authAuthenticated: true});
  console.log(JSON.stringify(out));
})();
""".replace("__API__", json.dumps(api_src)).replace("__INIT__", json.dumps(init_src)).replace("__HC__", json.dumps(hc_src)).replace("__TIMER__", json.dumps(timer_src))
    out = _node(js)
    assert len(out["api_401_null"]) == 1 and "会话已失效" in out["api_401_null"][0]
    assert out["api_401_pair"] == [], "待兑换配对码时 401 不应弹令牌框"
    assert out["api_401_pending"] == [], "令牌框已开着时 401 不重复弹"

    assert len(out["init_null"]["shown"]) == 1, "无配对码且未认证 → 弹令牌框"
    assert out["init_null"]["state"]["authRequired"] is True
    assert out["init_pair"]["shown"] == [], "待兑换配对码时 initAuth 不弹令牌框"
    assert out["init_open"]["shown"] == [] and out["init_open"]["state"]["authRequired"] is False

    assert out["hc_null"] == {"hidden": 0, "claimed": 0}
    assert out["hc_pair"] == {"hidden": 0, "claimed": 1}
    assert out["hc_pending"] == {"hidden": 1, "claimed": 1}, "token 框开着时 hashchange 先收起再兑换"

    assert out["timer_pending"] == [], "authPending 时轮询暂停业务请求"
    assert out["timer_claimed"] == [], "配对兑换成功的那轮不再刷新"
    assert out["timer_claim_false"] == [], "瞬时失败保留 hash 时本轮不落进 refresh 弹令牌框"
    assert out["timer_need_auth"] == [], "需要令牌且未认证且无待兑换码时暂停业务轮询"
    assert out["timer_ok"] == ["refresh", "pollProgress"], "正常轮询继续刷新"


def test_web5_pair_hash_behavior() -> None:
    """#?pair=、#pair=CODE#frag、#foo&pair= 能兑换；#foopair= 不被误认。"""
    src = _read()
    pair = _slice(src, "function pairHashCode() {", "async function claimPairFromHash() {")
    claim = _slice(src, "async function claimPairFromHash() {", "$('btnGenPair').onclick = generatePair;")
    js = r"""
const pairSrc = __PAIR__;
const claimSrc = __CLAIM__;
const makePair = loc => new Function('location', pairSrc + '\n; return pairHashCode;')(loc);
const out = {};
out.parse = {
  plain: makePair({hash: '#pair=ABCDEF'})(),
  qmark: makePair({hash: '#?pair=ABCDEF'})(),
  frag_tail: makePair({hash: '#pair=ABCDEF#frag'})(),
  qmark_multi: makePair({hash: '#?a=1&pair=abc'})(),
  amp_before: makePair({hash: '#foo&pair=abc'})(),
  tail_param: makePair({hash: '#pair=abc&x=1'})(),
  first_pair_wins: makePair({hash: '#pair=abc&pair=def'})(),
  foo_pair: makePair({hash: '#foopair=ABCDEF'})(),
  other: makePair({hash: '#other'})(),
  empty: makePair({hash: ''})(),
  empty_value: makePair({hash: '#pair='})(),
  bad_value: makePair({hash: '#pair=!!!'})(),
};
async function runClaim(hash, opts) {
  const loc = {hash};
  const calls = {showAuth: [], toast: [], api: [], hidden: false, refreshed: false, usage: false};
  const els = {authBg: {classList: {contains: c => opts.authOpen && c === 'open'}}, authHint: {textContent: ''}};
  const $ = id => els[id] || {classList: {contains: () => false}, textContent: '', value: ''};
  const make = new Function('location', '$', 'api', 'toast', 'showAuth', 'hideAuth', 'refresh', 'loadUsageHistory',
    'authRequired', 'authAuthenticated', 'authPending', pairSrc + '\n' + claimSrc + '\n; return claimPairFromHash;')(
    loc, $,
    async (path, o2) => { calls.api.push([path, o2]); return {ok: true}; },
    (m, k, key) => calls.toast.push([m, k, key]),
    m => calls.showAuth.push(m),
    () => { calls.hidden = true; },
    async () => { calls.refreshed = true; },
    () => { calls.usage = true; },
    opts.authRequired, opts.authAuthenticated, opts.authOpen);
  const ret = await make();
  return {ret, hashAfter: loc.hash, calls};
}
(async () => {
  const noAuth = {authRequired: false, authAuthenticated: false, authOpen: false};
  out.claim_qmark = await runClaim('#?pair=ABCDEF', noAuth);
  out.claim_frag = await runClaim('#pair=ABCDEF#frag', noAuth);
  out.claim_amp = await runClaim('#foo=1&pair=abc', noAuth);
  out.claim_foopair = await runClaim('#foopair=ABCDEF', noAuth);
  out.claim_bad_qmark = await runClaim('#?pair=!!!', {authRequired: true, authAuthenticated: false, authOpen: false});
  console.log(JSON.stringify(out));
})();
""".replace("__PAIR__", json.dumps(pair)).replace("__CLAIM__", json.dumps(claim))
    out = _node(js)
    parse = out["parse"]
    assert parse["plain"] == "ABCDEF"
    assert parse["qmark"] == "ABCDEF", "#?pair= 也要识别"
    assert parse["frag_tail"] == "ABCDEF", "#pair=CODE#frag 不能把 #frag 吞进配对码"
    assert parse["qmark_multi"] == "ABC"
    assert parse["amp_before"] == "ABC"
    assert parse["tail_param"] == "ABC"
    assert parse["first_pair_wins"] == "ABC"
    assert parse["foo_pair"] is None, "#foopair= 不能被误认成 pair 参数"
    assert parse["other"] is None and parse["empty"] is None
    assert parse["empty_value"] == "" and parse["bad_value"] == ""

    q = out["claim_qmark"]
    assert q["ret"] is True and q["hashAfter"] == "" and q["calls"]["api"][0][1]["body"] == {"code": "ABCDEF"}
    f = out["claim_frag"]
    assert f["ret"] is True and f["hashAfter"] == "" and f["calls"]["api"][0][1]["body"] == {"code": "ABCDEF"}
    a = out["claim_amp"]
    assert a["ret"] is True and a["calls"]["api"][0][1]["body"] == {"code": "ABC"}
    fp = out["claim_foopair"]
    assert fp["ret"] is False and fp["calls"]["api"] == [] and fp["hashAfter"] == "#foopair=ABCDEF"
    b = out["claim_bad_qmark"]
    assert b["ret"] is False and b["hashAfter"] == ""
    assert b["calls"]["showAuth"] == ["配对码格式不正确，请重新扫码或输入访问令牌"]


# ────────────────────────── frontend-web-6 ──────────────────────────


def test_web6_load_events_catch_has_req_guard() -> None:
    src = _read()
    ev = _slice(src, "async function loadEvents(force = false) {", "let _refreshReq = 0;")
    assert ev.count("if (req !== _eventsReq) return;") == 2, "成功分支与 catch 分支都要有请求序号守卫"
    catch_body = ev[ev.index("} catch (e) {"):]
    assert catch_body.index("if (req !== _eventsReq) return;") < catch_body.index("toast('加载日志失败")


def test_web6_stale_events_failure_does_not_toast() -> None:
    """旧请求延迟 500 + 新请求成功：旧失败不能弹错、不能覆盖新筛选结果。"""
    src = _read()
    ev = _slice(src, "async function loadEvents(force = false) {", "let _refreshReq = 0;")
    js = r"""
const evSrc = __EV__;
function makeEnv() {
  const els = {evtAccount: {value: ''}, evtLevel: {value: ''}, eventList: {innerHTML: ''}};
  const $ = id => els[id];
  const toasts = [];
  const pending = [];
  const toast = (...a) => toasts.push(a);
  const api = (path) => new Promise((resolve, reject) => pending.push({path, resolve, reject}));
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const head = "let _eventsSig = ''; let _eventsReq = 0;";
  const loadEvents = new Function('$', 'api', 'toast', 'esc', head + evSrc + '\n; return loadEvents;')($, api, toast, esc);
  return {els, toasts, pending, loadEvents};
}
(async () => {
  const out = {};
  let env = makeEnv();
  const p1 = env.loadEvents();
  const p2 = env.loadEvents();
  env.pending[1].resolve({events: [{id: 1, ts: '2026-01-01 00:00:00', level: 'error', stage: 'login', message: '新筛选事件'}]});
  await p2;
  const afterOk = env.els.eventList.innerHTML;
  env.pending[0].reject(new Error('内部错误 boom'));
  await p1;
  out.stale = {toasts: env.toasts, htmlAfterOk: afterOk.includes('新筛选事件'), htmlStill: env.els.eventList.innerHTML.includes('新筛选事件'), htmlHasFail: env.els.eventList.innerHTML.includes('加载失败')};

  env = makeEnv();
  const p3 = env.loadEvents();
  env.pending[0].reject(new Error('网络炸了'));
  await p3;
  out.fresh = {toasts: env.toasts.map(t => t.slice(0, 2)), html: env.els.eventList.innerHTML};
  console.log(JSON.stringify(out));
})();
""".replace("__EV__", json.dumps(ev))
    out = _node(js)
    stale = out["stale"]
    assert stale["toasts"] == [], "被取代的旧失败不能再弹「加载日志失败」"
    assert stale["htmlAfterOk"] is True
    assert stale["htmlStill"] is True, "新筛选结果不能被旧失败的占位覆盖"
    assert stale["htmlHasFail"] is False
    fresh = out["fresh"]
    assert fresh["toasts"] == [["加载日志失败: 网络炸了", "err"]], "非过期的真实失败仍要提示"
    assert "加载失败: 网络炸了" in fresh["html"]


# ────────────────────────── frontend-web-7 ──────────────────────────


def test_web7_toast_update_visible_after_fade_started() -> None:
    """淡出已开始后同 key 再报：元素要重新不透明，而不是文本更新但保持透明。"""
    src = _read()
    toast_src = _slice(src, "const _toastSeen = new Map();", "async function once(btns, fn) {")
    js = r"""
const toastSrc = __TOAST__;
let now = 0;
let tid = 0;
const timers = new Map();
const fakeSetTimeout = (fn, ms) => { const id = ++tid; timers.set(id, {fn, at: now + ms}); return id; };
const fakeClearTimeout = id => { timers.delete(id); };
function advance(ms) {
  const target = now + ms;
  while (true) {
    let nextId = null;
    let next = null;
    for (const [id, t] of timers) {
      if (t.at <= target && (!next || t.at < next.at)) { next = t; nextId = id; }
    }
    if (!next) break;
    timers.delete(nextId);
    now = next.at;
    next.fn();
  }
  now = target;
}
const box = {
  children: [],
  get firstChild() { return this.children[0] || null; },
  appendChild(el) { this.children.push(el); },
  removeChild(el) { const i = this.children.indexOf(el); if (i >= 0) this.children.splice(i, 1); },
};
const document = {
  createElement() {
    const el = {style: {}, className: '', textContent: '', removed: false, remove() {
      el.removed = true;
      const i = box.children.indexOf(el);
      if (i >= 0) box.children.splice(i, 1);
    }};
    return el;
  },
};
const $ = id => (id === 'toast' ? box : {});
const DateStub = {now: () => now};
const f = new Function('$', 'document', 'setTimeout', 'clearTimeout', 'Date', toastSrc + '\n; return { toast, seen: _toastSeen };');
const ui = f($, document, fakeSetTimeout, fakeClearTimeout, DateStub);
const out = {};
ui.toast('第一条消息', 'err', 'K');
const el = box.children[0];
out.initial = {opacity: String(el.style.opacity ?? ''), transition: String(el.style.transition ?? ''), text: el.textContent, children: box.children.length};
advance(3500);
out.faded = {opacity: String(el.style.opacity ?? ''), transition: String(el.style.transition ?? ''), removed: el.removed};
ui.toast('更新后的消息', 'err', 'K');
out.updated = {text: el.textContent, className: el.className, opacity: String(el.style.opacity ?? ''), transition: String(el.style.transition ?? ''), sameEl: box.children[0] === el, children: box.children.length};
advance(3300);
out.at6800 = {opacity: String(el.style.opacity ?? ''), removed: el.removed, children: box.children.length};
advance(200);
out.at7000 = {opacity: String(el.style.opacity ?? ''), transition: String(el.style.transition ?? ''), removed: el.removed};
advance(400);
out.at7400 = {removed: el.removed, children: box.children.length, seen: ui.seen.size};
console.log(JSON.stringify(out));
""".replace("__TOAST__", json.dumps(toast_src))
    out = _node(js)
    assert out["initial"]["opacity"] == "" and out["initial"]["children"] == 1
    faded = out["faded"]
    assert faded["opacity"] == "0" and faded["transition"] == "opacity .3s" and faded["removed"] is False
    upd = out["updated"]
    assert upd["text"] == "更新后的消息"
    assert upd["opacity"] == "1", "同 key 更新必须把内联 opacity 复位"
    assert upd["transition"] == "", "淡出 transition 也要清掉，避免继续透明"
    assert upd["sameEl"] is True and upd["children"] == 1
    at6800 = out["at6800"]
    assert at6800["opacity"] == "1", "旧淡出计时器已被取消，更新后的消息保持可见"
    assert at6800["removed"] is False and at6800["children"] == 1
    at7000 = out["at7000"]
    assert at7000["opacity"] == "0" and at7000["transition"] == "opacity .3s"
    at7400 = out["at7400"]
    assert at7400["removed"] is True and at7400["children"] == 0 and at7400["seen"] == 0
