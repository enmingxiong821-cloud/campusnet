"""review9 G5_frontend（v2.22.0 审查）修复的回归断言。

覆盖：
- frontend-web-1：toggleNotifyFields 切到非 generic 渠道不再清空 #setNotifyUrl（切回后已保存
  的 Webhook 地址不丢，保存时不提交隐藏字段）。
- frontend-web-2：设置页「清除已保存的 Key」按钮（has_notify_key 为真才显示），点击
  PUT /api/settings {notify_key: ''} 后复位输入框/placeholder/按钮并刷新。
- frontend-web-3：restoreFailover 的 missing（InterfaceIndex 数字字符串）按 adapters 列表
  映射为网卡名，映射不到显示「接口索引 N」，文案不把索引叫网卡。
- security-core-1（前端侧）：#setNotifyUrl 与 notify_key 同口径「留空=不改」。
- cli-api-9（前端侧）：renderUsageSummary 按 r.truncated / r.note 渲染一行警示。

两条腿：1) 静态断言钉住代码特征；2) 把 index.html 里的函数切出来在 node 里用最小桩驱动
（无 node 时 skip，静态断言仍生效）。
"""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"


def _read() -> str:
    return INDEX.read_text(encoding="utf-8")


def _slice(src: str, start: str, end: str) -> str:
    assert start in src, f"找不到起点 {start!r}"
    i = src.index(start)
    assert end in src[i:], f"找不到终点 {end!r}（起点 {start!r} 之后）"
    return src[i : i + src[i:].index(end)]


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


def test_web1_toggle_keeps_notify_url_static() -> None:
    src = _read()
    toggle = _slice(src, "function toggleNotifyFields()", "async function saveSettings()")
    assert "if (!generic) $('setNotifyUrl').value = '';" not in toggle, (
        "切到非 generic 渠道不能再清空 #setNotifyUrl（切回 generic 会丢已保存地址）"
    )
    save_body = _slice(src, "async function saveSettings()", "async function testNotify()")
    assert "notify_url: $('setNotifyUrl').value.trim()," not in save_body, (
        "putBody 里不能无条件带 notify_url"
    )
    assert "if (notifyChannel === 'generic')" in save_body, "只有 generic 渠道才处理 notify_url"


def test_web1_web2_web1_notify_url_and_secret_behavior() -> None:
    """toggle 不清空输入框；保存只在 generic 且填了新地址时才提交 notify_url。"""
    src = _read()
    toggle_src = _slice(src, "function toggleNotifyFields()", "async function saveSettings()")
    save_src = _slice(src, "async function saveSettings() {", "async function testNotify() {")
    js = r"""
const toggleSrc = __TOGGLE__;
const saveSrc = __SAVE__;
function runToggle(channel, value) {
  const els = {setNotifyChannel: {value: channel}, setNotifyUrl: {value}, notifyUrlLabel: {}, notifyKeyLabel: {}};
  const $ = id => els[id];
  const f = new Function('$', toggleSrc + '\n; return toggleNotifyFields;')($);
  f();
  return {value: els.setNotifyUrl.value, urlHidden: els.notifyUrlLabel.hidden};
}
const VALUES = {setInterval: '15', setHeadless: '1', setAutostart: '1', setNotifyChannel: 'generic', setNotifyUrl: 'https://hook.test/x', setNotifyKey: '',
  setNotifyAfter: '3', setQualityNotify: '0', setDdnsNotify: '0', setQualityEnabled: '1', setQualityInterval: '60', setQualityScore: '',
  setQualityAfter: '3', setUsageInterval: '1800', setUsageAlertBalance: '0', setUsageAlertGB: '0', setQuietHours: '',
  setStealthProfile: 'chrome', setStealthJitter: '15', setStealthRedact: '1', setStealthMask: '0'};
async function runSave(channel, url, key) {
  const vals = Object.assign({}, VALUES, {setNotifyChannel: channel, setNotifyUrl: url, setNotifyKey: key || ''});
  const $ = id => ({value: vals[id] === undefined ? '' : vals[id], disabled: false, textContent: ''});
  const calls = {puts: [], toasts: []};
  const toast = (...a) => calls.toasts.push(a);
  const state = {monitor: {alive: false}, notifyEvents: []};
  const once = async (btn, fn) => await fn();
  const api = async (path, opts) => { if (path === '/api/settings') { calls.puts.push(opts.body); return {ok: true}; } return {ok: true}; };
  const refresh = () => {};
  const head = "let settingsDirty = false; let _settingsEditSeq = 0; let settingsLoaded = true; const _settingsFieldSeq = {}; const _settingsEdited = new Set();";
  const f = new Function('$', 'toast', 'state', 'once', 'api', 'refresh', head + saveSrc + '\n; return saveSettings;');
  await f($, toast, state, once, api, refresh)();
  return calls;
}
(async () => {
  const out = {};
  out.toggle_bark = runToggle('bark', 'https://hook.test/x');
  out.toggle_toast = runToggle('toast', 'https://hook.test/x');
  out.toggle_generic = runToggle('generic', 'https://hook.test/x');
  out.save_bark = await runSave('bark', 'https://hook.test/x', '');
  out.save_generic_new = await runSave('generic', 'https://hook.test/new', '');
  out.save_generic_empty = await runSave('generic', '', '');
  out.save_generic_blank = await runSave('generic', '   ', '');
  out.save_generic_key = await runSave('generic', '', 'new-key');
  console.log(JSON.stringify(out));
})();
""".replace("__TOGGLE__", json.dumps(toggle_src)).replace("__SAVE__", json.dumps(save_src))
    out = _node(js)

    assert out["toggle_bark"] == {"value": "https://hook.test/x", "urlHidden": True}, (
        "切到 bark 不能清空已填的 Webhook 地址（切回 generic 还要用）"
    )
    assert out["toggle_toast"] == {"value": "https://hook.test/x", "urlHidden": True}
    assert out["toggle_generic"] == {"value": "https://hook.test/x", "urlHidden": False}

    bark = out["save_bark"]
    assert bark["puts"], "应发出 PUT /api/settings"
    assert "notify_url" not in bark["puts"][0], "非 generic 渠道不能提交隐藏的 notify_url"

    new_url = out["save_generic_new"]
    assert new_url["puts"][0]["notify_url"] == "https://hook.test/new", "generic 填了新地址要提交"
    assert new_url["puts"][0]["notify_channel"] == "generic"

    for key in ("save_generic_empty", "save_generic_blank"):
        assert "notify_url" not in out[key]["puts"][0], f"{key}: 留空=不改，不能把空 notify_url 提交上去"
    # notify_key 仍是「只有非空才提交」
    assert "notify_key" not in out["save_generic_empty"]["puts"][0]
    assert out["save_generic_key"]["puts"][0]["notify_key"] == "new-key"


# ────────────────────────── frontend-web-2 ──────────────────────────


def test_web2_clear_notify_key_markup_and_bindings_static() -> None:
    src = _read()
    assert 'id="btnClearNotifyKey"' in src and 'id="btnClearNotifyUrl"' in src
    clear_tag = src[src.index('id="btnClearNotifyKey"') - 60 : src.index('id="btnClearNotifyKey"') + 80]
    assert "hidden" in clear_tag, "未保存 Key 时清除按钮先隐藏"
    assert "清除已保存的 Key" in src
    assert "$('btnClearNotifyKey').onclick = () => clearSavedNotifySecret('key');" in src
    assert "$('btnClearNotifyUrl').onclick = () => clearSavedNotifySecret('url');" in src
    load_body = _slice(src, "async function loadSettings(", "function toggleNotifyFields()")
    assert "$('btnClearNotifyKey').hidden = !hasSavedNotifyKey;" in load_body
    assert "settings.has_notify_key === true" in load_body
    clear_fn = _slice(src, "async function clearSavedNotifySecret(which)", "async function testNotify()")
    assert "body: isKey ? { notify_key: '' } : { notify_url: '' }" in clear_fn
    assert "await loadSettings();" in clear_fn


def test_web2_clear_notify_secret_behavior() -> None:
    """清除按钮：确认后 PUT {notify_key:''} / {notify_url:''}，复位输入框与按钮并刷新设置。"""
    src = _read()
    clear_src = _slice(src, "async function clearSavedNotifySecret(which)", "async function testNotify()")
    js = r"""
const clearSrc = __SRC__;
async function run(which, confirmResult, resp, dirty) {
  const els = {};
  const $ = id => els[id] || (els[id] = {value: 'typed', disabled: false, hidden: false, placeholder: 'p', textContent: ''});
  const calls = {puts: [], toasts: [], loads: 0};
  const toast = (...a) => calls.toasts.push(a);
  const confirm = () => confirmResult;
  const once = async (btn, fn) => await fn();
  const api = async (path, opts) => { calls.puts.push({path, body: opts.body}); return resp; };
  const loadSettings = async () => { calls.loads += 1; };
  const f = new Function('$', 'api', 'toast', 'once', 'confirm', 'loadSettings', 'settingsLoaded', 'settingsDirty', clearSrc + '\n; return clearSavedNotifySecret;');
  await f($, api, toast, once, confirm, loadSettings, true, !!dirty)(which);
  return {calls, els};
}
(async () => {
  const out = {};
  const cleared = {ok: true, settings: {has_notify_key: false, has_notify_url: false}};
  out.key = await run('key', true, cleared, false);
  out.url = await run('url', true, cleared, false);
  out.key_dirty = await run('key', true, cleared, true);
  out.cancel = await run('key', false, cleared, false);
  out.fail = await run('key', true, Promise.reject(new Error('boom')), false);
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(clear_src))
    out = _node(js)

    key = out["key"]
    assert key["calls"]["puts"] == [{"path": "/api/settings", "body": {"notify_key": ""}}], (
        "清除已保存的 Key 要显式 PUT notify_key 空串"
    )
    assert key["els"]["setNotifyKey"]["value"] == ""
    assert "已保存" not in key["els"]["setNotifyKey"]["placeholder"], "清除后 placeholder 回到未保存态"
    assert key["els"]["btnClearNotifyKey"]["hidden"] is True and key["els"]["btnClearNotifyKey"]["disabled"] is True
    assert key["calls"]["loads"] == 1, "清除成功后刷新设置"
    assert any("已保存的渠道 Key已清除" in t[0] for t in key["calls"]["toasts"])

    url = out["url"]
    assert url["calls"]["puts"] == [{"path": "/api/settings", "body": {"notify_url": ""}}]
    assert url["els"]["setNotifyUrl"]["value"] == ""
    assert "已保存" not in url["els"]["setNotifyUrl"]["placeholder"]
    assert url["els"]["btnClearNotifyUrl"]["hidden"] is True
    assert url["calls"]["loads"] == 1

    assert out["key_dirty"]["calls"]["loads"] == 0, "表单有未保存修改时不重读覆盖，只复位清除项"

    cancel = out["cancel"]
    assert cancel["calls"]["puts"] == [] and cancel["calls"]["loads"] == 0, "取消确认不能发请求"

    fail = out["fail"]
    assert fail["calls"]["puts"] and fail["calls"]["loads"] == 0
    assert any("清除失败" in t[0] for t in fail["calls"]["toasts"])


def test_web2_load_settings_shows_clear_buttons_by_has_flags() -> None:
    """GET 回 has_notify_key / has_notify_url 时显示清除按钮并设「留空=不改」placeholder。"""
    src = _read()
    load_src = _slice(src, "async function loadSettings(opts = {}) {", "function toggleNotifyFields()")
    js = r"""
const loadSrc = __SRC__;
function makeEnv(settings) {
  const form = {};
  const $ = id => form[id] || (form[id] = {value: '', textContent: '', hidden: false, disabled: false, placeholder: ''});
  const api = async () => ({settings});
  const toast = () => {};
  const state = {notifyEvents: []};
  const f = new Function('$', 'api', 'toast', 'state', 'toggleNotifyFields', 'settingsLoaded', 'settingsDirty', '_settingsEditSeq', '_settingsEdited', loadSrc + '\n; return { load: loadSettings };');
  const ui = f($, api, toast, state, () => {}, false, false, 0, new Set());
  return {form, ui};
}
const base = {interval: 15, headless: true, autostart: true, notify_channel: 'generic', notify_url: '', notify_key: '',
  notify_after_failures: 3, notify_events: ['recovered', 'failing'], quality_enabled: true, quality_interval: 60,
  quality_alert_score: 50, quality_alert_after: 3, usage_sample_interval: 1800, usage_alert_balance: 0,
  usage_alert_used_gb: 0, quiet_hours: '', stealth_profile: 'chrome', stealth_jitter_pct: 15, stealth_redact: true, stealth_mask_network: false};
(async () => {
  const out = {};
  let env = makeEnv(Object.assign({}, base, {has_notify_key: true, has_notify_url: true}));
  await env.ui.load({});
  out.both = {
    keyHidden: env.form.btnClearNotifyKey.hidden, keyDisabled: env.form.btnClearNotifyKey.disabled,
    urlHidden: env.form.btnClearNotifyUrl.hidden, urlDisabled: env.form.btnClearNotifyUrl.disabled,
    rowHidden: env.form.notifyClearRow.hidden,
    keyPlaceholder: env.form.setNotifyKey.placeholder, urlPlaceholder: env.form.setNotifyUrl.placeholder,
    urlValue: env.form.setNotifyUrl.value,
  };
  env = makeEnv(Object.assign({}, base, {has_notify_key: false, has_notify_url: false}));
  await env.ui.load({});
  out.none = {
    keyHidden: env.form.btnClearNotifyKey.hidden, urlHidden: env.form.btnClearNotifyUrl.hidden,
    rowHidden: env.form.notifyClearRow.hidden, urlPlaceholder: env.form.setNotifyUrl.placeholder,
  };
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(load_src))
    out = _node(js)

    both = out["both"]
    assert both["keyHidden"] is False and both["keyDisabled"] is False, "has_notify_key 时清除 Key 按钮可见可用"
    assert both["urlHidden"] is False and both["urlDisabled"] is False, "has_notify_url 时清除地址按钮可见可用"
    assert both["rowHidden"] is False
    assert "留空=不改" in both["keyPlaceholder"] and "已保存" in both["keyPlaceholder"]
    assert "留空=不改" in both["urlPlaceholder"] and "已保存" in both["urlPlaceholder"]
    assert both["urlValue"] == "", "服务端不回显 notify_url，输入框留空"

    none = out["none"]
    assert none["keyHidden"] is True and none["urlHidden"] is True and none["rowHidden"] is True
    assert "留空=不改" not in none["urlPlaceholder"], "未保存时 placeholder 回到普通提示"


# ────────────────────────── frontend-web-3 ──────────────────────────


def test_web3_restore_failover_maps_interface_index_static() -> None:
    src = _read()
    fn = _slice(src, "async function restoreFailover()", "function renderWifiScan(data)")
    assert "const restored = r.result?.restored || [];" in fn
    assert "const missing = r.result?.missing || [];" in fn
    assert "adapters.find(a => String(a.index) === text)" in fn, "按 adapters 的 index 映射网卡名"
    assert "接口索引 ${text}" in fn, "映射不到时显示「接口索引 N」"
    assert "以下网卡" not in fn, "missing 是接口索引，文案不能把索引称作网卡"
    assert "missing.join(', ')" not in fn
    rf = _slice(src, "function renderFailover(data)", "async function loadFailover()")
    assert "_failoverAdapters = adapters;" in rf
    assert "let _failoverAdapters = [];" in src


def test_web3_restore_failover_missing_labels_behavior() -> None:
    src = _read()
    fn = _slice(src, "async function restoreFailover()", "function renderWifiScan(data)")
    js = r"""
const src = __SRC__;
async function run(result, opts) {
  opts = opts || {};
  const calls = {toasts: [], loads: 0, apis: []};
  const $ = id => ({disabled: false});
  const once = async (btn, fn) => await fn();
  const api = async path => {
    calls.apis.push(path);
    if (path === '/api/failover/restore') return {result};
    if (opts.statusError) throw new Error('status down');
    return opts.status || {ok: true, failover: {adapters: []}};
  };
  const toast = (...a) => calls.toasts.push(a);
  const confirm = () => true;
  const loadFailover = async () => { calls.loads += 1; };
  if (opts.cache === undefined) {
    const f = new Function('$', 'api', 'toast', 'once', 'confirm', 'loadFailover', src + '\n; return restoreFailover;');
    await f($, api, toast, once, confirm, loadFailover)();
  } else {
    const f = new Function('$', 'api', 'toast', 'once', 'confirm', 'loadFailover', '_failoverAdapters', src + '\n; return restoreFailover;');
    await f($, api, toast, once, confirm, loadFailover, opts.cache)();
  }
  return calls;
}
(async () => {
  const out = {};
  out.mapped = await run({ok: true, restored: ['netsh metric=25'], missing: ['12', '7']}, {
    cache: [{index: 12, name: '以太网'}, {index: 7, name: 'WLAN'}]});
  out.via_status = await run({ok: true, restored: [], missing: ['99999']}, {
    status: {ok: true, failover: {adapters: [{index: 99999, name: 'USB 网卡'}]}}});
  out.fallback = await run({ok: true, restored: [], missing: ['99999']}, {statusError: true});
  out.restored_only = await run({ok: true, restored: ['netsh metric=25'], missing: []}, {});
  out.none = await run({ok: true, restored: [], missing: []}, {});
  out.undef = await run(undefined, {});
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(fn))
    out = _node(js)

    mapped = out["mapped"]
    msg = mapped["toasts"][0][0]
    assert "已恢复 1 项" in msg and "仍保留" in msg and "failover --restore" in msg
    assert "以太网" in msg and "WLAN" in msg, "missing 的接口索引要映射成网卡名"
    assert "接口索引" not in msg and "以下网卡" not in msg
    assert mapped["toasts"][0][1] == "ok" and mapped["loads"] == 1
    assert mapped["apis"] == ["/api/failover/restore"], "已有出口列表缓存时不用再读状态"

    via = out["via_status"]
    vmsg = via["toasts"][0][0]
    assert "USB 网卡" in vmsg and "接口索引" not in vmsg, "没缓存时补读 /api/failover 再映射"
    assert via["apis"] == ["/api/failover/restore", "/api/failover"]

    fb = out["fallback"]
    fmsg = fb["toasts"][0][0]
    assert "以下接口的度量记录仍保留（当前不在出口列表）：接口索引 99999" in fmsg, (
        "映射不到时要明说接口索引，且不能把索引叫网卡"
    )
    assert "网卡的度量记录" not in fmsg and "failover --restore" in fmsg
    assert "没有需要恢复的记录" not in fmsg and fb["loads"] == 1

    assert out["restored_only"]["toasts"][0][0] == "已恢复接口度量"
    assert out["restored_only"]["toasts"][0][1] == "ok"
    assert out["none"]["toasts"][0][0] == "没有需要恢复的记录"
    assert out["undef"]["toasts"][0][0] == "没有需要恢复的记录"


# ────────────────────────── cli-api-9（前端侧） ──────────────────────────


def test_cli_api_9_usage_summary_warning_static() -> None:
    src = _read()
    fn = _slice(src, "function renderUsageSummary(items, since, meta)", "async function loadUsageSummary()")
    assert "meta.truncated" in fn and "meta.note" in fn
    assert "var(--warn)" in fn
    load = _slice(src, "async function loadUsageSummary()", "async function loadUsageHistory()")
    assert "truncated: !!r.truncated" in load, "要把 /api/usage/summary 的 truncated 传给渲染"
    assert "note: r.note || ''" in load, "要把 note 传给渲染"


def test_cli_api_9_usage_summary_warning_behavior() -> None:
    src = _read()
    fn = _slice(src, "function renderUsageSummary(items, since, meta)", "async function loadUsageSummary()")
    js = r"""
const src = __SRC__;
const els = {};
const $ = id => els[id] || (els[id] = {innerHTML: ''});
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const f = new Function('$', 'esc', src + '\n; return renderUsageSummary;');
const render = f($, esc);
const items = [{account_name: 'A', used_human: '1.2 GB', duration_human: '3h', samples: 5, last_ts: '2027-01-01 00:00'}];
const out = {};
render(items, '2027-01-01', {truncated: false, note: ''});
out.normal = els.usageToday.innerHTML;
render(items, '2027-01-01', {truncated: true, note: ''});
out.truncated_no_note = els.usageToday.innerHTML;
render(items, '2027-01-01', {truncated: true, note: '仅统计保留最近 200 条采样，基线更早'});
out.with_note = els.usageToday.innerHTML;
render([], '2027-01-01', {truncated: true, note: '仅统计保留最近 200 条采样'});
out.empty_items = els.usageToday.innerHTML;
render(items, '2027-01-01');
out.legacy_two_args = els.usageToday.innerHTML;
console.log(JSON.stringify(out));
""".replace("__SRC__", json.dumps(fn))
    out = _node(js)

    assert "var(--warn)" not in out["normal"], "没截断时不要多出警示行"
    assert "实际数值可能偏低" in out["truncated_no_note"] and "var(--warn)" in out["truncated_no_note"]
    assert "仅统计保留最近 200 条采样，基线更早" in out["with_note"] and "var(--warn)" in out["with_note"]
    assert "A" in out["with_note"] and "1.2 GB" in out["with_note"], "警示行不能挤掉正常表格"
    assert "仅统计保留最近 200 条采样" in out["empty_items"]
    assert "var(--warn)" not in out["legacy_two_args"], "旧的两参调用不报错也不加警示"
