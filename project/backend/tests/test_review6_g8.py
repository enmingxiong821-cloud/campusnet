"""review6 G8_frontend（v2.19.0 全量深度审查）修复的回归断言。

两条腿：
1. 静态断言——沿用 test_review5_g8_frontend.py 的思路：按函数切片钉住代码特征；
2. 行为级用例——把 index.html 里的函数（含修订后的整段源码）切出来，在 node 里用
   最小桩驱动（无 node 时该条 skip），覆盖每条修复的核心路径。
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from campusnet import usage as usage_mod

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"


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


def test_web1_check_error_on_online_account_is_visible() -> None:
    """已在线/已登录账号本轮 check_error 时「检测异常」必须可见，只压手动操作之后的陈旧结果。"""
    src = _read()
    note = _slice(src, "function accountUnknownNote(a, map)", "function netState()")
    fresh = (
        "if (r.reason === 'check_error' && a.last_state !== 'unknown' "
        "&& _stateWrittenGen[a.id] !== _resultsGen) return '检测异常';"
    )
    assert fresh in note, "非陈旧的 check_error 不再被 last_state 压掉"
    # review5 的原有不变量仍在：unknown 之外先返回空；unknown 分支照旧给出「检测异常」
    unknown_guard = "if (a.last_state !== 'unknown') return '';"
    assert unknown_guard in note
    assert note.count("if (r.reason === 'check_error') return '检测异常';") == 1
    assert note.index(fresh) < note.index(unknown_guard)
    assert note.index(unknown_guard) < note.index("if (r.reason === 'quiet_hours') return '暂停时段';")

    # 结果代数：内容变化、或观察到一轮检测结束（checking true→false）都推进
    assert "let _resultsGen = 0;" in src
    assert "const _stateWrittenGen = {};" in src
    ref = _slice(src, "async function refresh() {", "async function loadInterfaces() {")
    assert (
        "if (resultsSig !== _lastResultsSig || (_monitorWasChecking && !state.monitor.checking)) _resultsGen += 1;"
        in ref
    )
    # 手动登录 / 手动下线写 last_state 时记下当前代数
    login = _slice(src, "if (act === 'login') {", "} else if (act === 'logout') {")
    assert "_stateWrittenGen[id] = _resultsGen;" in login
    logout = _slice(src, "} else if (act === 'logout') {", "} else if (act === 'resume') {")
    assert "_stateWrittenGen[id] = _resultsGen;" in logout

    # 顶栏：本轮检测异常排在线前面，不能报绿色在线
    net = _slice(src, "function netState()", "function lastCheckedAt()")
    err_gate = "if (notes.includes('检测异常')) return 'error';"
    online_gate = "if (active.some(a => ['online', 'logged_in'].includes(a.last_state))) return 'online';"
    assert err_gate in net and online_gate in net
    assert net.index(err_gate) < net.index(online_gate)


def test_web1_check_error_note_behavior() -> None:
    src = _read()
    note = _slice(src, "function accountUnknownNote(a, map)", "function netState()")
    js = r"""
const noteSrc = __SRC__;
function noteFor(a, r, gen, written) {
  const fn = new Function('lastResultMap', '_stateWrittenGen', '_resultsGen', noteSrc + '\n; return accountUnknownNote;')(() => ({}), written, gen);
  return fn(a, {[r.account_id]: r});
}
const out = {};
out.logged_in_fresh = noteFor({id: 1, last_state: 'logged_in'}, {account_id: 1, reason: 'check_error'}, 3, {});
out.logged_in_stale = noteFor({id: 1, last_state: 'logged_in'}, {account_id: 1, reason: 'check_error'}, 3, {1: 3});
out.after_new_round = noteFor({id: 1, last_state: 'logged_in'}, {account_id: 1, reason: 'check_error'}, 4, {1: 3});
out.online_fresh = noteFor({id: 1, last_state: 'online'}, {account_id: 1, reason: 'check_error'}, 3, {});
out.offline_fresh = noteFor({id: 1, last_state: 'offline'}, {account_id: 1, reason: 'check_error'}, 3, {});
out.unknown_check_error = noteFor({id: 1, last_state: 'unknown'}, {account_id: 1, reason: 'check_error'}, 3, {});
out.unknown_quiet = noteFor({id: 1, last_state: 'unknown'}, {account_id: 1, reason: 'quiet_hours'}, 3, {});
out.unknown_plain = noteFor({id: 1, last_state: 'unknown'}, {account_id: 1, reason: ''}, 3, {});
out.other_account = noteFor({id: 1, last_state: 'logged_in'}, {account_id: 2, reason: 'check_error'}, 3, {});
console.log(JSON.stringify(out));
""".replace("__SRC__", json.dumps(note))
    out = _node(js)
    assert out["logged_in_fresh"] == "检测异常"
    assert out["logged_in_stale"] == "", "手动登录刚写下的状态不能被上一轮的旧 check_error 盖住"
    assert out["after_new_round"] == "检测异常", "新一轮结果到了要说检测异常"
    assert out["online_fresh"] == "检测异常"
    assert out["offline_fresh"] == "检测异常"
    assert out["unknown_check_error"] == "检测异常"
    assert out["unknown_quiet"] == "暂停时段"
    assert out["unknown_plain"] == ""
    assert out["other_account"] == ""


# ────────────────────────── frontend-web-2 ──────────────────────────


def test_web2_first_load_edits_survive_next_backfill() -> None:
    """首次慢加载期间的编辑：后续 loadSettings 按字段合并，改过的字段与 dirty 都保留。"""
    src = _read()
    assert "const _settingsEdited = new Set();" in src
    loop = _slice(src, "for (const id of SETTINGS_FIELDS) {", "// 审查 frontend-web-5")
    assert loop.count("_settingsEditSeq += 1;") == 2
    assert loop.count("_settingsEdited.add(id);") == 2, "input/change 两个监听都要记下被改字段"

    load_body = _slice(src, "async function loadSettings(", "function toggleNotifyFields()")
    # review5 的序号弃回填分支仍在（本次修复是对它之后的字段级合并）
    assert "if (_settingsEditSeq !== editAt) {" in load_body
    assert "const pendingEdits = settingsDirty && _settingsEdited.size > 0;" in load_body
    assert "const keepField = id => pendingEdits && _settingsEdited.has(id);" in load_body
    fields = [
        "setInterval", "setHeadless", "setAutostart", "setNotifyChannel", "setNotifyUrl",
        "setNotifyKey", "setNotifyAfter", "setQualityNotify", "setDdnsNotify",
        "setQualityEnabled", "setQualityInterval", "setQualityScore", "setQualityAfter",
        "setUsageInterval", "setUsageAlertBalance", "setUsageAlertGB", "setQuietHours",
        "setStealthProfile", "setStealthJitter", "setStealthRedact", "setStealthMask",
    ]
    assert load_body.index("const keepField") < load_body.index("$('setInterval').value = settings.interval")
    for fid in fields:
        assert f"keepField('{fid}')" in load_body, f"#{fid} 的回填没有走字段级合并"
    tail = load_body[load_body.index("if (pendingEdits) {"):]
    keep_branch, drop_branch = tail.split("} else {", 1)
    assert "settingsDirty = false;" not in keep_branch, "有未保存字段时不能清 dirty"
    assert "settingsDirty = false;" in drop_branch, "没有未保存字段时照旧清 dirty"
    save_body = _slice(src, "async function saveSettings()", "async function testNotify()")
    assert "_settingsEdited.clear();" in save_body, "保存成功后清空改过的字段集合"


def test_web2_settings_merge_behavior() -> None:
    src = _read()
    load_src = _slice(src, "async function loadSettings(opts = {}) {", "function toggleNotifyFields()")
    js = r"""
const loadSrc = __SRC__;
const FIELDS = ['setInterval','setHeadless','setAutostart','setNotifyChannel','setNotifyUrl','setNotifyKey','setNotifyAfter','setQualityNotify','setDdnsNotify','setQualityEnabled','setQualityInterval','setQualityScore','setQualityAfter','setUsageInterval','setUsageAlertBalance','setUsageAlertGB','setQuietHours','setStealthProfile','setStealthJitter','setStealthRedact','setStealthMask'];
function makeEnv() {
  const form = {}; for (const id of FIELDS) form[id] = {value: ''};
  form.btnSaveSettings = {disabled: true};
  form.settingsLoadHint = {textContent: ''};
  const env = {toasts: [], calls: 0, pending: []};
  const $ = id => form[id] || (form[id] = {value: '', textContent: ''});
  const api = () => { env.calls += 1; return new Promise((resolve, reject) => env.pending.push({resolve, reject})); };
  const toast = (...a) => env.toasts.push(a);
  const state = {notifyEvents: []};
  const tail = `
    ; return {
      load: loadSettings,
      markEdit(id, value) { settingsDirty = true; _settingsEditSeq += 1; _settingsEdited.add(id); if (formRef[id]) formRef[id].value = value; },
      peek() { return {settingsLoaded, settingsDirty, edited: [..._settingsEdited]}; },
    };`;
  const f = new Function('$', 'api', 'toast', 'state', 'toggleNotifyFields', 'settingsLoaded', 'settingsDirty', '_settingsEditSeq', '_settingsEdited', 'formRef', loadSrc + tail);
  const out = f($, api, toast, state, () => {}, false, false, 0, new Set(), form);
  return {env, form, out};
}
const server = {interval: 47, headless: true, autostart: true, notify_channel: 'generic', notify_url: '', notify_key: '', notify_after_failures: 3, notify_events: ['recovered','failing'], quality_enabled: true, quality_interval: 60, quality_alert_score: 50, quality_alert_after: 3, usage_sample_interval: 1800, usage_alert_balance: 0, usage_alert_used_gb: 0, quiet_hours: '', stealth_profile: 'chrome', stealth_jitter_pct: 15, stealth_redact: true, stealth_mask_network: false};
(async () => {
  const out = {};
  let {env, form, out: ui} = makeEnv();
  const p1 = ui.load({});
  ui.markEdit('setInterval', '33');
  env.pending[0].resolve({settings: server});
  await p1;
  out.after_stale = {value: form.setInterval.value, peek: ui.peek(), disabled: form.btnSaveSettings.disabled, calls: env.calls};
  const p2 = ui.load({});
  env.pending[1].resolve({settings: server});
  await p2;
  out.after_second = {value: form.setInterval.value, usage: form.setUsageInterval.value, headless: form.setHeadless.value, peek: ui.peek(), disabled: form.btnSaveSettings.disabled, hint: form.settingsLoadHint.textContent, calls: env.calls};
  await ui.load({silent: true});
  out.after_third = {value: form.setInterval.value, peek: ui.peek(), calls: env.calls, lastToast: env.toasts[env.toasts.length - 1]};
  ({env, form, out: ui} = makeEnv());
  const p4 = ui.load({});
  env.pending[0].resolve({settings: server});
  await p4;
  out.normal = {value: form.setInterval.value, peek: ui.peek(), disabled: form.btnSaveSettings.disabled, hint: form.settingsLoadHint.textContent, calls: env.calls};
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(load_src))
    out = _node(js)
    stale = out["after_stale"]
    assert stale["value"] == "33", "慢加载期间改的值不能被动过"
    assert stale["peek"] == {"settingsLoaded": False, "settingsDirty": True, "edited": ["setInterval"]}
    assert stale["disabled"] is True
    second = out["after_second"]
    assert second["value"] == "33", "再次 loadSettings 回填不能覆盖用户刚改的字段"
    assert second["usage"] == 1800, "没改过的字段照常回填服务端值"
    assert second["headless"] == "1"
    assert second["peek"] == {"settingsLoaded": True, "settingsDirty": True, "edited": ["setInterval"]}
    assert second["disabled"] is False, "加载成功后保存按钮要解锁，用户能把改动存下来"
    assert "有未保存的修改" in second["hint"]
    third = out["after_third"]
    assert third["value"] == "33"
    assert third["calls"] == 2, "已加载且有脏修改时不再重读覆盖"
    assert third["lastToast"][2] == "settings-dirty"
    normal = out["normal"]
    assert str(normal["value"]) == "47"
    assert normal["peek"] == {"settingsLoaded": True, "settingsDirty": False, "edited": []}
    assert normal["disabled"] is False and normal["hint"] == ""


# ────────────────────────── frontend-web-3 ──────────────────────────


def test_web3_login_click_locked_before_await_and_hold_counted() -> None:
    """手动登录先锁按钮再 await；hold 改计数，并发登录不互相清面板。"""
    src = _read()
    assert "const progress = { seq: 0, items: [], active: false, gen: 0, synced: false, hold: false, holds: 0 };" in src
    login = _slice(src, "if (act === 'login') {", "} else if (act === 'logout') {")
    guard = "if (!btn || btn.disabled) return;"
    assert guard in login and "once(btn" not in login, "登录分支不能再把按钮禁用拖到 once() 里"
    assert login.index(guard) < login.index("btn.disabled = true;") < login.index("if (firstHold) await resetProgress();")
    assert "const firstHold = progress.holds === 0;" in login
    assert "progress.holds += 1;" in login
    assert "progress.hold = true;" in login
    finally_body = login[login.index("finally {"):]
    assert "progress.hold = false;" in finally_body
    assert "progress.holds = Math.max(0, progress.holds - 1);" in finally_body
    assert "if (progress.holds > 0) progress.hold = true;" in finally_body
    dec_at = finally_body.index("progress.holds = Math.max(0, progress.holds - 1);")
    keep_at = finally_body.index("if (progress.holds > 0) progress.hold = true;")
    assert finally_body.index("progress.hold = false;") < dec_at < keep_at
    hide = "if (!progress.hold && !state.monitor.checking) { progress.active = false; renderProgress(); }"
    assert hide in finally_body and keep_at < finally_body.index(hide)
    assert finally_body.rindex("btn.disabled = false;") > finally_body.index(hide)


def test_web3_login_concurrency_behavior() -> None:
    src = _read()
    row = _slice(src, "async function rowAction(act, id, btn) {", "let _eventsSig = '';")
    js = r"""
const rowSrc = __SRC__;
const tick = () => new Promise(r => setImmediate(r));
function makeEnv() {
  const env = {resets: 0, polls: 0, intervals: [], cleared: [], toasts: [], refreshes: 0, loginCalls: [], resetDeferred: [], loginDeferred: {}, renderCalls: 0};
  const progress = {seq: 0, items: [], active: false, gen: 0, synced: false, hold: false, holds: 0};
  const state = {accounts: [{id: 1, name: 'A'}, {id: 2, name: 'B'}], monitor: {checking: false, alive: true}};
  const resetProgress = () => { env.resets += 1; progress.gen += 1; progress.active = true; return new Promise(res => env.resetDeferred.push(res)); };
  const pollProgress = () => { env.polls += 1; return Promise.resolve(); };
  const setIntervalStub = (fn, ms) => { env.intervals.push(ms); return env.intervals.length; };
  const clearIntervalStub = id => { env.cleared.push(id); };
  const api = (path, opts) => { env.loginCalls.push(path); return new Promise((resolve, reject) => { env.loginDeferred[path] = {resolve, reject}; }); };
  const toast = (...a) => env.toasts.push(a);
  const refresh = () => { env.refreshes += 1; };
  const renderProgress = () => { env.renderCalls += 1; };
  const _stateWrittenGen = {};
  const once = () => { throw new Error('once() 不应再包住手动登录'); };
  const rowAction = new Function('$', 'state', 'progress', 'resetProgress', 'pollProgress', 'setInterval', 'clearInterval', 'api', 'toast', 'refresh', 'renderProgress', 'once', '_stateWrittenGen', '_resultsGen', 'confirm', 'openModal', rowSrc + '\n; return rowAction;')(
    () => ({}), state, progress, resetProgress, pollProgress, setIntervalStub, clearIntervalStub, api, toast, refresh, renderProgress, once, _stateWrittenGen, 5, () => true, () => {});
  return {env, progress, rowAction, _stateWrittenGen};
}
(async () => {
  const out = {};
  let {env, progress, rowAction, _stateWrittenGen} = makeEnv();
  const btn = {disabled: false};
  const p1 = rowAction('login', 1, btn);
  out.sync = {disabled: btn.disabled, resets: env.resets, holds: progress.holds, hold: progress.hold, active: progress.active};
  const p2 = rowAction('login', 1, btn);
  const second = await p2;
  out.second_click = {ret: second === undefined, disabled: btn.disabled, resets: env.resets, intervals: env.intervals.length, holds: progress.holds, hold: progress.hold, active: progress.active};
  env.resetDeferred[0]();
  await tick();
  out.inflight = {intervals: env.intervals.length, loginCalls: env.loginCalls.slice(), hold: progress.hold, holds: progress.holds, active: progress.active};
  env.loginDeferred['/api/accounts/1/login'].resolve({state: 'success', message: 'ok'});
  await p1;
  out.done = {cleared: env.cleared.length, holds: progress.holds, hold: progress.hold, active: progress.active, disabled: btn.disabled, refreshes: env.refreshes, writtenGen: _stateWrittenGen[1]};

  ({env, progress, rowAction, _stateWrittenGen} = makeEnv());
  const btnA = {disabled: false}, btnB = {disabled: false};
  const pA = rowAction('login', 1, btnA);
  const pB = rowAction('login', 2, btnB);
  out.b_start = {resets: env.resets, holds: progress.holds, hold: progress.hold};
  env.resetDeferred[0]();
  await tick();
  out.b_inflight = {resets: env.resets, holds: progress.holds, hold: progress.hold, intervals: env.intervals.length, loginCalls: env.loginCalls.slice(), disabledA: btnA.disabled, disabledB: btnB.disabled};
  env.loginDeferred['/api/accounts/1/login'].resolve({state: 'success', message: 'ok'});
  await pA;
  out.b_after_A = {holds: progress.holds, hold: progress.hold, active: progress.active, renderCalls: env.renderCalls, disabledA: btnA.disabled, disabledB: btnB.disabled};
  env.loginDeferred['/api/accounts/2/login'].resolve({state: 'error', message: 'x'});
  await pB;
  out.b_after_B = {holds: progress.holds, hold: progress.hold, active: progress.active, renderCalls: env.renderCalls, disabledA: btnA.disabled, disabledB: btnB.disabled, cleared: env.cleared.length, writtenGen: _stateWrittenGen};
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(row))
    out = _node(js)
    assert out["sync"] == {"disabled": True, "resets": 1, "holds": 1, "hold": True, "active": True}
    second = out["second_click"]
    assert second["ret"] is True, "被拒的第二次点击要直接返回 undefined"
    assert second["resets"] == 1 and second["intervals"] == 0, "第二次点击不能再发 resetProgress / 起 watcher"
    assert second["holds"] == 1 and second["hold"] is True and second["active"] is True
    inflight = out["inflight"]
    assert inflight["intervals"] == 1 and inflight["loginCalls"] == ["/api/accounts/1/login"]
    assert inflight["hold"] is True and inflight["active"] is True
    done = out["done"]
    assert done == {"cleared": 1, "holds": 0, "hold": False, "active": False, "disabled": False, "refreshes": 1, "writtenGen": 5}
    assert out["b_start"] == {"resets": 1, "holds": 2, "hold": True}
    b_inflight = out["b_inflight"]
    assert b_inflight["resets"] == 1, "并发登录的后一条不重置另一条的进度"
    assert b_inflight["holds"] == 2 and b_inflight["hold"] is True
    assert sorted(b_inflight["loginCalls"]) == ["/api/accounts/1/login", "/api/accounts/2/login"]
    assert b_inflight["disabledA"] is True and b_inflight["disabledB"] is True
    b_after_a = out["b_after_A"]
    assert b_after_a == {"holds": 1, "hold": True, "active": True, "renderCalls": 0, "disabledA": False, "disabledB": True}, "先结束的那条不能把面板藏掉"
    b_after_b = out["b_after_B"]
    assert b_after_b["holds"] == 0 and b_after_b["hold"] is False and b_after_b["active"] is False
    assert b_after_b["renderCalls"] == 1 and b_after_b["cleared"] == 2
    assert b_after_b["disabledA"] is False and b_after_b["disabledB"] is False
    assert b_after_b["writtenGen"] == {"1": 5, "2": 5}


# ────────────────────────── frontend-web-4 ──────────────────────────


def test_web4_top_layer_focus_trap_static() -> None:
    """令牌框在编辑弹窗之上时 #modalBg 也要 inert；键盘先处理最上层。"""
    src = _read()
    inert = _slice(src, "function setBackgroundInert(on) {", "function focusables(root) {")
    assert "const authOpen = $('authBg').classList.contains('open');" in inert
    assert "const modalOpen = $('modalBg').classList.contains('open');" in inert
    assert "const covered = on || authOpen || modalOpen;" in inert
    assert "$('modalBg').inert = authOpen;" in inert
    assert "$('authBg').inert = modalOpen && !authOpen;" in inert
    # showAuth 先挂 open 类再算 inert（否则 setBackgroundInert 看不到 authOpen）
    show = _slice(src, "function showAuth(message = '') {", "function hideAuth()")
    assert show.index("$('authBg').classList.add('open');") < show.index("setBackgroundInert(true);")
    # keydown：令牌框优先
    key = _slice(src, "document.addEventListener('keydown', e => {", "$('authForm').onsubmit")
    auth_at = key.index("if ($('authBg').classList.contains('open')) { trapTab(e, $('authBg')); return; }")
    modal_at = key.index("if ($('modalBg').classList.contains('open')) {")
    assert auth_at < modal_at, "keydown 要先处理最上层的令牌框"
    assert "if (e.key === 'Escape') { closeModal(); return; }" in key[modal_at:]
    assert key.count("closeModal()") == 1


def test_web4_focus_trap_behavior() -> None:
    src = _read()
    inert = _slice(src, "function setBackgroundInert(on) {", "function focusables(root) {")
    key = _slice(src, "document.addEventListener('keydown', e => {", "$('authForm').onsubmit")
    js = (
        r"""
const inertSrc = __INERT__;
const keySrc = __KEY__;
function makeEnv(openedNames) {
  const opened = new Set(openedNames);
  const els = {};
  for (const n of ['authBg', 'modalBg']) {
    els[n] = {name: n, inert: false, classList: {contains: c => c === 'open' && opened.has(n), add: () => opened.add(n), remove: () => opened.delete(n)}, focus() {}, textContent: '', value: ''};
  }
  const header = {inert: false};
  const main = {inert: false};
  const handlers = [];
  const document = {
    querySelector: sel => (sel === 'header' ? header : sel === 'main' ? main : null),
    addEventListener: (ev, h) => { if (ev === 'keydown') handlers.push(h); },
  };
  const $ = id => els[id] || {classList: {contains: () => false}, textContent: '', value: '', focus() {}};
  const log = {trap: [], closed: 0};
  const trapTab = (e, root) => log.trap.push(root.name || null);
  const closeModal = () => { log.closed += 1; opened.delete('modalBg'); };
  new Function('$', 'document', 'trapTab', 'closeModal', inertSrc + '\n' + keySrc)( $, document, trapTab, closeModal);
  const setInert = new Function('$', 'document', inertSrc + '\n; return setBackgroundInert;')($, document);
  return {els, header, main, setInert, handler: handlers[0], log, opened};
}
const snap = env => ({header: env.header.inert, main: env.main.inert, modal: env.els.modalBg.inert, auth: env.els.authBg.inert});
const out = {};
let env = makeEnv(['modalBg']);
env.setInert(true);
out.modal_only = snap(env);
env = makeEnv(['modalBg', 'authBg']);
env.setInert(true);
out.auth_on_top = snap(env);
env = makeEnv(['modalBg']);
env.setInert(false);
out.hide_auth_modal_open = snap(env);
env = makeEnv([]);
env.setInert(false);
out.all_closed = snap(env);
env = makeEnv(['authBg']);
env.setInert(true);
out.auth_only = snap(env);
env = makeEnv(['modalBg', 'authBg']);
env.handler({key: 'Tab'});
out.tab_auth_top = {trap: env.log.trap.slice(), closed: env.log.closed};
env.log.trap = [];
env.handler({key: 'Escape'});
out.esc_auth_top = {trap: env.log.trap.slice(), closed: env.log.closed};
env = makeEnv(['modalBg']);
env.handler({key: 'Escape'});
out.esc_modal_only = {trap: env.log.trap.slice(), closed: env.log.closed};
env = makeEnv([]);
env.handler({key: 'Tab'});
env.handler({key: 'Escape'});
out.none = {trap: env.log.trap.slice(), closed: env.log.closed};
console.log(JSON.stringify(out));
""".replace("__INERT__", json.dumps(inert)).replace("__KEY__", json.dumps(key))
    )
    out = _node(js)
    assert out["modal_only"] == {"header": True, "main": True, "modal": False, "auth": True}
    assert out["auth_on_top"] == {"header": True, "main": True, "modal": True, "auth": False}, "令牌框在上时 #modalBg 必须 inert"
    assert out["hide_auth_modal_open"] == {"header": True, "main": True, "modal": False, "auth": True}, "令牌框关闭后编辑弹窗还开着，背景不能解禁"
    assert out["all_closed"] == {"header": False, "main": False, "modal": False, "auth": False}
    assert out["auth_only"] == {"header": True, "main": True, "modal": True, "auth": False}
    assert out["tab_auth_top"] == {"trap": ["authBg"], "closed": 0}
    assert out["esc_auth_top"] == {"trap": ["authBg"], "closed": 0}, "Esc 不能关掉令牌框底下的编辑弹窗"
    assert out["esc_modal_only"] == {"trap": [], "closed": 1}
    assert out["none"] == {"trap": [], "closed": 0}


# ────────────────────────── frontend-web-5 ──────────────────────────


def test_web5_pair_hash_parse_and_terminal() -> None:
    """#pair= 的解析统一走 pairHashCode；空码/非法码按终态清 hash 并提示，不再永久「连接中…」。"""
    src = _read()
    assert "location.hash.match(/[#&]pair=([A-Za-z0-9]+)/)" not in src, "旧的宽松码表要删掉"
    pair = _slice(src, "function pairHashCode() {", "async function claimPairFromHash() {")
    # 审查 review7 frontend-web-5：按参数边界解析（去掉前导 #/? 后按 & 拆键值对），
    # 识别 #?pair=、不吞 # 后缀、不被 #foopair= 误命中。
    assert "const raw = String(location.hash || '').replace(/^[#?]+/, '');" in pair
    assert "return null;" in pair
    assert "return /^[A-Z0-9]{1,32}$/.test(c) ? c : '';" in pair
    claim = _slice(src, "async function claimPairFromHash() {", "$('btnGenPair').onclick = generatePair;")
    assert "const code = pairHashCode();" in claim
    assert "if (code === null) return false;" in claim
    assert "if (!code) {" in claim and claim.index("if (!code) {") < claim.index("try {")
    bad = claim[claim.index("if (!code) {") : claim.index("try {")]
    assert "location.hash = '';" in bad
    assert "配对码格式不正确" in bad
    assert "showAuth('配对码格式不正确，请重新扫码或输入访问令牌')" in bad
    assert "toast('配对码格式不正确，请重新扫码', 'err', 'pair')" in bad
    assert bad.index("location.hash = '';") < bad.index("showAuth(")


def test_web5_pair_hash_behavior() -> None:
    src = _read()
    pair = _slice(src, "function pairHashCode() {", "async function claimPairFromHash() {")
    claim = _slice(src, "async function claimPairFromHash() {", "$('btnGenPair').onclick = generatePair;")
    js = (
        r"""
const pairSrc = __PAIR__;
const claimSrc = __CLAIM__;
const makePair = loc => new Function('location', pairSrc + '\n; return pairHashCode;')(loc);
const out = {};
out.parse = {
  ok: makePair({hash: '#pair=ABC123'})(),
  lower_in_hash: makePair({hash: '#foo&pair=abc'})(),
  with_tail: makePair({hash: '#pair=abc&x=1'})(),
  empty: makePair({hash: '#pair='})(),
  bang: makePair({hash: '#pair=!!!'})(),
  partial_bad: makePair({hash: '#pair=abc!def'})(),
  too_long: makePair({hash: '#pair=' + 'A'.repeat(33)})(),
  none: makePair({hash: ''})(),
  other: makePair({hash: '#other'})(),
};
async function runClaim(hash, opts) {
  const loc = {hash};
  const calls = {showAuth: [], toast: [], api: [], hidden: false, refreshed: false, usage: false};
  const els = {authBg: {classList: {contains: c => opts.authOpen && c === 'open'}}, authHint: {textContent: ''}};
  const $ = id => els[id] || {classList: {contains: () => false}, textContent: '', value: ''};
  const make = new Function('location', '$', 'api', 'toast', 'showAuth', 'hideAuth', 'refresh', 'loadUsageHistory',
    'authRequired', 'authAuthenticated', 'authPending', pairSrc + '\n' + claimSrc + '\n; return claimPairFromHash;')(
    loc, $,
    async (path, o2) => { calls.api.push([path, o2]); if (opts.claimError) throw opts.claimError; return {ok: true}; },
    (m, k, key) => calls.toast.push([m, k, key]),
    m => calls.showAuth.push(m),
    () => { calls.hidden = true; },
    async () => { calls.refreshed = true; },
    () => { calls.usage = true; },
    opts.authRequired, opts.authAuthenticated, opts.authOpen);
  const ret = await make();
  return {ret, hashAfter: loc.hash, calls, hint: els.authHint.textContent};
}
(async () => {
  out.bad_need_auth = await runClaim('#pair=!!!', {authRequired: true, authAuthenticated: false, authOpen: false});
  out.bad_authed = await runClaim('#pair=', {authRequired: true, authAuthenticated: true, authOpen: false});
  out.bad_modal_open = await runClaim('#pair=', {authRequired: true, authAuthenticated: false, authOpen: true});
  out.bad_loopback = await runClaim('#pair=', {authRequired: false, authAuthenticated: false, authOpen: false});
  out.no_pair = await runClaim('#foo', {authRequired: true, authAuthenticated: false, authOpen: false});
  out.valid_ok = await runClaim('#pair=abc123', {authRequired: false, authAuthenticated: false, authOpen: false});
  const transient = Object.assign(new Error('boom'), {status: 503});
  out.valid_transient = await runClaim('#pair=abc123', {authRequired: true, authAuthenticated: false, authOpen: false, claimError: transient});
  const gone = Object.assign(new Error('无效'), {status: 400});
  out.valid_4xx = await runClaim('#pair=abc123', {authRequired: true, authAuthenticated: false, authOpen: false, claimError: gone});
  console.log(JSON.stringify(out));
})();
""".replace("__PAIR__", json.dumps(pair)).replace("__CLAIM__", json.dumps(claim))
    )
    out = _node(js)
    parse = out["parse"]
    assert parse == {
        "ok": "ABC123",
        "lower_in_hash": "ABC",
        "with_tail": "ABC",
        "empty": "",
        "bang": "",
        "partial_bad": "",
        "too_long": "",
        "none": None,
        "other": None,
    }
    bad = out["bad_need_auth"]
    assert bad["ret"] is False and bad["hashAfter"] == "", "格式不对的码按终态清掉 hash"
    assert bad["calls"]["showAuth"] == ["配对码格式不正确，请重新扫码或输入访问令牌"]
    assert bad["calls"]["api"] == [], "坏码不该再打 /api/pair/claim"
    assert out["bad_authed"]["calls"]["toast"] == [["配对码格式不正确，请重新扫码", "err", "pair"]]
    assert out["bad_modal_open"]["hint"] == "配对码格式不正确，请重新扫码或输入访问令牌"
    assert out["bad_modal_open"]["calls"]["showAuth"] == []
    assert out["bad_loopback"]["calls"]["toast"][0][2] == "pair"
    assert out["no_pair"]["ret"] is False and out["no_pair"]["hashAfter"] == "#foo"
    assert out["no_pair"]["calls"]["api"] == []
    ok = out["valid_ok"]
    assert ok["ret"] is True and ok["hashAfter"] == "" and ok["calls"]["api"][0][1]["body"] == {"code": "ABC123"}
    assert out["valid_transient"]["ret"] is False and out["valid_transient"]["hashAfter"] == "#pair=abc123"
    assert out["valid_4xx"]["ret"] is False and out["valid_4xx"]["hashAfter"] == ""
    assert out["valid_4xx"]["calls"]["showAuth"] == ["配对失败：无效"]


# ────────────────────────── frontend-web-6 ──────────────────────────


def test_web6_load_plugins_renders_errors() -> None:
    """loadPlugins 必须读 /api/plugins 的 errors：坏清单要列出路径与原因，空表不再谎称目录为空。"""
    src = _read()
    body = _slice(src, "async function loadPlugins() {", "async function loadSpeed() {")
    assert "const errs = Array.isArray(r.errors) ? r.errors : [];" in body
    assert "if (!list.length && !errs.length) {" in body
    assert "个插件清单无效（已跳过）" in body
    assert "${esc(x)}" in body, "errors 明细要转义后逐条渲染"
    assert body.index("const errs = Array.isArray(r.errors)") < body.index("if (!list.length && !errs.length) {")


def test_web6_load_plugins_behavior() -> None:
    src = _read()
    lp = _slice(src, "async function loadPlugins() {", "async function loadSpeed() {")
    js = r"""
const lpSrc = __SRC__;
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function runLoad(resp) {
  const box = {innerHTML: ''};
  const $ = id => (id === 'pluginList' ? box : {});
  const loadPlugins = new Function('$', 'api', 'esc', lpSrc + '\n; return loadPlugins;')($, async () => resp, esc);
  await loadPlugins();
  return box.innerHTML;
}
(async () => {
  const out = {};
  out.broken_only = await runLoad({plugins: [], errors: ['C:/plugins/bad/plugin.json: 读取失败：JSONDecodeError: Expecting value']});
  out.broken_with_ok = await runLoad({plugins: [{name: '好插件', kind: 'probe', enabled: true, description: 'd'}], errors: ['插件名重复：dup']});
  out.empty = await runLoad({plugins: [], errors: []});
  out.ok_only = await runLoad({plugins: [{name: '好插件', kind: 'probe', enabled: false, description: ''}], errors: []});
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(lp))
    out = _node(js)
    broken = out["broken_only"]
    assert "1 个插件清单无效" in broken
    assert "C:/plugins/bad/plugin.json: 读取失败：JSONDecodeError: Expecting value" in broken
    assert "plugins/ 目录为空" not in broken, "有坏清单时不能再写目录为空"
    both = out["broken_with_ok"]
    assert "好插件" in both and "插件名重复：dup" in both and "1 个插件清单无效" in both
    assert "plugins/ 目录为空" not in both
    assert "plugins/ 目录为空" in out["empty"], "确实没有插件也没有坏清单时仍保留原文案"
    assert "好插件" in out["ok_only"] and "清单无效" not in out["ok_only"]


# ────────────────────────── frontend-web-7 ──────────────────────────


def test_web7_usage_interval_below_60_adjusted() -> None:
    """用量自动采样间隔 1–59 秒按后端口径调成 60 并提示；label 标出下限。"""
    assert usage_mod.MIN_SAMPLE_INTERVAL == 60, "前端按 60 调整的前提是后端 MIN_SAMPLE_INTERVAL=60"
    src = _read()
    assert "用量自动采样间隔（秒，0=关闭，非 0 时最低 60）" in src
    save_body = _slice(src, "async function saveSettings()", "async function testNotify()")
    # review5 的范围契约仍是 intVal(..., 0, 0, 86400)（与 server._SETTING_RANGES 对齐）
    assert "usage_sample_interval: intVal(usageIntervalText, '用量自动采样间隔', 0, 0, 86400)," in save_body
    adjust = "if (putBody.usage_sample_interval > 0 && putBody.usage_sample_interval < 60) {"
    assert adjust in save_body
    assert "adjusted.push(`用量自动采样间隔 已调整为 60（需为 0 或 60–86400 的整数）`);" in save_body
    assert "putBody.usage_sample_interval = 60;" in save_body
    assert save_body.index(adjust) < save_body.index("await api('/api/settings', { method:'PUT', body: putBody });"), "调整要在 PUT 之前"


def test_web7_usage_interval_behavior() -> None:
    src = _read()
    save_src = _slice(src, "async function saveSettings() {", "async function testNotify() {")
    js = r"""
const saveSrc = __SRC__;
const VALUES = {setInterval: '15', setHeadless: '1', setAutostart: '1', setNotifyChannel: 'generic', setNotifyUrl: '', setNotifyKey: '',
  setNotifyAfter: '3', setQualityNotify: '0', setDdnsNotify: '0', setQualityEnabled: '1', setQualityInterval: '60', setQualityScore: '',
  setQualityAfter: '3', setUsageInterval: '1800', setUsageAlertBalance: '0', setUsageAlertGB: '0', setQuietHours: '',
  setStealthProfile: 'chrome', setStealthJitter: '15', setStealthRedact: '1', setStealthMask: '0'};
async function runSave(usage) {
  const vals = Object.assign({}, VALUES, {setUsageInterval: usage});
  const $ = id => ({value: vals[id] === undefined ? '' : vals[id], disabled: false});
  const calls = {toasts: [], puts: []};
  const toast = (...a) => calls.toasts.push(a);
  const state = {monitor: {alive: false}, notifyEvents: []};
  const once = async (btn, fn) => await fn();
  const api = async (path, opts) => { if (path === '/api/settings') { calls.puts.push(opts.body); return {ok: true}; } return {ok: true}; };
  const refresh = () => {};
  const edited = new Set(['setUsageInterval']);
  // 审查 review7 frontend-web-4：saveSettings 新增 _settingsEditSeq/_settingsFieldSeq 用于
  // PUT 在途编辑判定；这里全部视为无在途编辑（序号 0 未变）。
  const f = new Function('$', 'toast', 'state', 'once', 'api', 'refresh', 'settingsLoaded', '_settingsEdited', '_settingsEditSeq', '_settingsFieldSeq', saveSrc + '\n; return saveSettings;');
  await f($, toast, state, once, api, refresh, true, edited, 0, {})();
  return {usage: calls.puts.length ? calls.puts[0].usage_sample_interval : null, toasts: calls.toasts, editedLeft: edited.size, puts: calls.puts.length};
}
(async () => {
  const out = {};
  out.v1 = await runSave('1');
  out.v30 = await runSave('30');
  out.v59 = await runSave('59');
  out.v60 = await runSave('60');
  out.v0 = await runSave('0');
  out.v1800 = await runSave('1800');
  out.vbig = await runSave('100000');
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(save_src))
    out = _node(js)
    for key in ("v1", "v30", "v59"):
        assert out[key]["usage"] == 60, f"{key} 应被调成 60"
        assert any("用量自动采样间隔 已调整为 60" in t[0] for t in out[key]["toasts"]), f"{key} 要有调整提示"
        assert out[key]["puts"] == 1 and out[key]["editedLeft"] == 0
    assert out["v60"]["usage"] == 60 and not any("已调整为" in t[0] for t in out["v60"]["toasts"])
    assert out["v0"]["usage"] == 0 and not any("已调整为" in t[0] for t in out["v0"]["toasts"])
    assert out["v1800"]["usage"] == 1800 and not any("已调整为" in t[0] for t in out["v1800"]["toasts"])
    assert out["vbig"]["usage"] == 86400


# ────────────────────────── frontend-web-8 ──────────────────────────


def test_web8_refresh_fail_debounce_only_counts_network_errors() -> None:
    """state.link.fails 只对网络类失败计数：一次 500 之后再一次网络抖动不改判不可达。"""
    src = _read()
    ref = _slice(src, "async function refresh() {", "async function loadInterfaces() {")
    catch_body = ref[ref.index("} catch (e) {") :]
    unreachable_at = catch_body.index("const unreachable = e.isNetwork && !authPending;")
    inc_at = catch_body.index("state.link.fails += 1;")
    assert unreachable_at < inc_at, "fails 只能在 unreachable 判定之后递增"
    between = catch_body[unreachable_at:inc_at]
    assert "if (unreachable) {" in between, "递增要包在 if (unreachable) 里"
    assert catch_body.count("state.link.fails += 1;") == 1
    gate_at = catch_body.index("if (state.link.lastOk === 0 || state.link.fails >= 2) state.link.ok = false;")
    assert inc_at < gate_at


def test_web8_refresh_fail_debounce_behavior() -> None:
    src = _read()
    ref = _slice(src, "async function refresh() {", "async function loadInterfaces() {")
    js = r"""
const refSrc = __SRC__;
function makeEnv(linkInit) {
  const state = {accounts: [], monitor: {alive: true, interval: 15, checking: false, last_results: []}, link: Object.assign({ok: true, fails: 0, lastOk: 1700000000000}, linkInit)};
  const els = {};
  const $ = id => els[id] || (els[id] = {value: '', innerHTML: ''});
  const calls = {toasts: [], renders: 0, api: []};
  let impl = async () => { throw new Error('unset api'); };
  const api = (path, opts) => { calls.api.push(path); return impl(path, opts); };
  const toast = (...a) => calls.toasts.push(a);
  const renderAccounts = () => { calls.renders += 1; };
  const renderCards = () => {};
  const renderStatus = () => {};
  const esc = s => String(s);
  const head = "let _refreshReq = 0; let _evtAccountSig = ''; let _monitorStopping = false; let _resultsGen = 0; let _lastResultsSig = ''; let _monitorWasChecking = false; let authPending = false;";
  const tail = "; return { refresh, setAuthPending(v) { authPending = v; }, peek: () => ({gen: _resultsGen, authPending}) };";
  const f = new Function('$', 'state', 'api', 'toast', 'renderAccounts', 'renderCards', 'renderStatus', 'esc', head + refSrc + tail);
  const out = f($, state, api, toast, renderAccounts, renderCards, renderStatus, esc);
  return {state, calls, refresh: out.refresh, setApi: fn => { impl = fn; }, setAuthPending: out.setAuthPending, peek: out.peek};
}
const okApi = (lastResults, checking) => async path => {
  if (path === '/api/accounts') return {accounts: []};
  return {status: {alive: false, interval: 15, checking: !!checking, last_results: lastResults || []}};
};
const failApi = (isNetwork, msg) => async () => { throw Object.assign(new Error(msg), {isNetwork}); };
(async () => {
  const out = {};
  let env = makeEnv({});
  env.setApi(okApi([], false));
  await env.refresh();
  out.base = {ok: env.state.link.ok, fails: env.state.link.fails};
  env.setApi(failApi(false, 'HTTP 500'));
  await env.refresh();
  out.after_500 = {ok: env.state.link.ok, fails: env.state.link.fails};
  env.setApi(failApi(true, 'Failed to fetch'));
  await env.refresh();
  out.after_net1 = {ok: env.state.link.ok, fails: env.state.link.fails};
  await env.refresh();
  out.after_net2 = {ok: env.state.link.ok, fails: env.state.link.fails};
  env = makeEnv({lastOk: 0});
  env.setApi(failApi(true, 'Failed to fetch'));
  await env.refresh();
  out.never_connected = {ok: env.state.link.ok, fails: env.state.link.fails};
  env = makeEnv({});
  env.setAuthPending(true);
  env.setApi(failApi(true, 'Failed to fetch'));
  await env.refresh();
  out.auth_pending = {ok: env.state.link.ok, fails: env.state.link.fails};
  env = makeEnv({});
  env.setApi(okApi([{account_id: 1, reason: 'check_error'}], false));
  await env.refresh();
  out.g1 = env.peek().gen;
  await env.refresh();
  out.g2 = env.peek().gen;
  env.setApi(okApi([], false));
  await env.refresh();
  out.g3 = env.peek().gen;
  env.setApi(okApi([], true));
  await env.refresh();
  env.setApi(okApi([], false));
  await env.refresh();
  out.g5 = env.peek().gen;
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(ref))
    out = _node(js)
    c = out
    assert c["base"] == {"ok": True, "fails": 0}
    assert c["after_500"] == {"ok": True, "fails": 0}, "服务端 500 不占去抖计数"
    assert c["after_net1"] == {"ok": True, "fails": 1}, "一次网络失败不改判"
    assert c["after_net2"] == {"ok": False, "fails": 2}, "连续两次网络失败才改判"
    assert c["never_connected"] == {"ok": False, "fails": 1}
    assert c["auth_pending"] == {"ok": True, "fails": 0}
    assert c["g1"] == 1 and c["g2"] == 1
    assert c["g3"] == 2, "last_results 内容变化算新的一轮"
    assert c["g5"] == 3, "观察到 checking true→false 也算新的一轮"
