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

两条腿：1) 静态断言只钉稳定契约（DOM id / 按钮与 placeholder 文案 / 用户可见文案）；
2) 把 index.html 里的函数切出来在 node 里用最小桩驱动（无 node 时 skip，静态断言仍生效）。

审查 review10 fix-regressions-4：不再用相邻函数签名做字符串切片（改用与
test_review8_g7 相同的 _fn：正则定位声明 + 花括号配对），也删掉了断言精确 JS 语句 /
局部变量 / 赋值字面量的静态断言——这些行为已由同文件的 node 行为用例覆盖。
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from test_review8_g7 import _match_brace

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"


def _read() -> str:
    return INDEX.read_text(encoding="utf-8")


def _fn(src: str, name: str) -> str:
    """按「function 声明 + 花括号配对」切出函数源码，不依赖相邻函数名或语句字面量。

    复用 test_review8_g7._match_brace；这里先配对参数表的右括号再找函数体的 '{'，
    因此默认参数里带 {} 的函数（如 loadSettings(opts = {})）也能切对。
    """
    m = re.search(rf"(?:async\s+)?function\s+{re.escape(name)}\s*\(", src)
    assert m, f"找不到函数 {name} 的声明"
    k = m.end() - 1  # 指向参数表的 '('
    depth = 0
    while k < len(src):
        ch = src[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                break
        k += 1
    assert depth == 0, f"函数 {name} 的括号不配对"
    brace = src.index("{", k + 1)
    return src[m.start() : _match_brace(src, brace + 1)]


def _tag_with_id(src: str, tag: str, eid: str) -> str:
    """切出带指定 id 的起始标签（只用于检查 DOM 属性/文案契约）。"""
    needle = f'id="{eid}"'
    assert needle in src, f"找不到 DOM id {eid}"
    start = src.rfind(f"<{tag}", 0, src.index(needle))
    assert start >= 0, f"{needle} 不在 <{tag}> 标签上"
    end = src.find(">", src.index(needle))
    assert end >= 0
    return src[start : end + 1]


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


def test_web1_notify_url_dom_contract() -> None:
    """toggle/保存逻辑的静态侧只钉 DOM id 与 placeholder 文案契约。"""
    src = _read()
    assert 'id="setNotifyUrl"' in src and 'id="setNotifyChannel"' in src
    assert 'id="setNotifyKey"' in src
    url_tag = _tag_with_id(src, "input", "setNotifyUrl")
    assert "placeholder=" in url_tag, "#setNotifyUrl 要有用户可见的填写提示"


def test_web1_web2_web1_notify_url_and_secret_behavior() -> None:
    """toggle 不清空输入框；保存只在 generic 且填了新地址时才提交 notify_url。"""
    src = _read()
    toggle_src = _fn(src, "toggleNotifyFields")
    save_src = _fn(src, "saveSettings")
    sync_src = _fn(src, "syncNotifySecretUi")
    js = r"""
const toggleSrc = __TOGGLE__;
const saveSrc = __SAVE__;
const syncSrc = __SYNC__;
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
  const els = {};
  const $ = id => els[id] || (els[id] = {value: vals[id] === undefined ? '' : vals[id], disabled: false, hidden: false, placeholder: '', textContent: ''});
  const calls = {puts: [], toasts: []};
  const toast = (...a) => calls.toasts.push(a);
  const state = {monitor: {alive: false}, notifyEvents: []};
  const once = async (btn, fn) => await fn();
  const api = async (path, opts) => { if (path === '/api/settings') { calls.puts.push(opts.body); return {ok: true, settings: {}}; } return {ok: true}; };
  const refresh = () => {};
  const head = "let settingsDirty = false; let _settingsEditSeq = 0; let settingsLoaded = true; const _settingsFieldSeq = {}; const _settingsEdited = new Set();";
  const f = new Function('$', 'toast', 'state', 'once', 'api', 'refresh', head + syncSrc + '\n' + saveSrc + '\n; return saveSettings;');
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
""".replace("__TOGGLE__", json.dumps(toggle_src)).replace("__SAVE__", json.dumps(save_src)).replace("__SYNC__", json.dumps(sync_src))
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


def test_web2_clear_notify_key_markup_contract() -> None:
    """清除按钮的静态契约：DOM id、默认 hidden、用户可见按钮文案。"""
    src = _read()
    key_tag = _tag_with_id(src, "button", "btnClearNotifyKey")
    url_tag = _tag_with_id(src, "button", "btnClearNotifyUrl")
    assert "hidden" in key_tag, "未保存 Key 时清除按钮先隐藏"
    assert "hidden" in url_tag, "未保存地址时清除按钮先隐藏"
    assert "清除已保存的 Key" in src
    assert "清除已保存的 Webhook 地址" in src


def test_web2_clear_notify_secret_behavior() -> None:
    """清除按钮：确认后 PUT {notify_key:''} / {notify_url:''}，复位输入框与按钮并刷新设置。"""
    src = _read()
    clear_src = _fn(src, "clearSavedNotifySecret")
    js = r"""
const clearSrc = __SRC__;
async function run(which, confirmResult, resp, dirty) {
  const els = {};
  const $ = id => els[id] || (els[id] = {value: 'typed', disabled: false, hidden: false, placeholder: 'p', textContent: ''});
  const calls = {puts: [], toasts: [], loads: 0};
  const toast = (...a) => calls.toasts.push(a);
  const confirm = () => confirmResult;
  // 与 index.html 的 once() 同口径：进入时 disabled=true，finally 复位为 false。
  const once = async (btn, fn) => {
    if (btn) btn.disabled = true;
    try { return await fn(); } finally { if (btn) btn.disabled = false; }
  };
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
    load_src = _fn(src, "loadSettings")
    sync_src = _fn(src, "syncNotifySecretUi")
    js = r"""
const loadSrc = __SRC__;
const syncSrc = __SYNC__;
function makeEnv(settings) {
  const form = {};
  const $ = id => form[id] || (form[id] = {value: '', textContent: '', hidden: false, disabled: false, placeholder: ''});
  const api = async () => ({settings});
  const toast = () => {};
  const state = {notifyEvents: []};
  const f = new Function('$', 'api', 'toast', 'state', 'toggleNotifyFields', 'settingsLoaded', 'settingsDirty', '_settingsEditSeq', '_settingsEdited', syncSrc + '\n' + loadSrc + '\n; return { load: loadSettings };');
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
""".replace("__SRC__", json.dumps(load_src)).replace("__SYNC__", json.dumps(sync_src))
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


# ─────────────────── review10 frontend-web-1：保存成功后同步清除按钮/占位 ───────────────────


def test_web1_save_settings_refreshes_clear_notify_key_ui_behavior() -> None:
    """has_notify_key=false 加载 → 填 key 保存（PUT 返回 has_notify_key=true）→ 按钮立即可用。

    审查 review10 frontend-web-1：saveSettings 原来丢弃 PUT 响应且不刷新设置页的
    「清除已保存的 Key / Webhook 地址」按钮与 placeholder，全新环境首次保存 Key 后
    按钮仍隐藏、占位仍写未保存态，必须切页签/刷新才恢复。
    """
    src = _read()
    save_src = _fn(src, "saveSettings")
    sync_src = _fn(src, "syncNotifySecretUi")
    js = r"""
const saveSrc = __SRC__;
const syncSrc = __SYNC__;
const VALUES = {setInterval: '15', setHeadless: '1', setAutostart: '1', setNotifyChannel: 'generic', setNotifyUrl: '', setNotifyKey: 'new-key',
  setNotifyAfter: '3', setQualityNotify: '0', setDdnsNotify: '0', setQualityEnabled: '1', setQualityInterval: '60', setQualityScore: '',
  setQualityAfter: '3', setUsageInterval: '1800', setUsageAlertBalance: '0', setUsageAlertGB: '0', setQuietHours: '',
  setStealthProfile: 'chrome', setStealthJitter: '15', setStealthRedact: '1', setStealthMask: '0'};
async function run() {
  const els = {};
  const $ = id => els[id] || (els[id] = {value: VALUES[id] === undefined ? '' : VALUES[id], disabled: false, hidden: false, placeholder: '', textContent: ''});
  // 加载（has_notify_key=false）后的初始态：两个清除按钮隐藏，Key 输入框是未保存提示
  $('btnClearNotifyKey').hidden = true; $('btnClearNotifyKey').disabled = true;
  $('btnClearNotifyUrl').hidden = true; $('btnClearNotifyUrl').disabled = true;
  $('setNotifyKey').placeholder = 'Bark 填设备 key；Telegram 填 bot_token/chat_id；Gotify 填 host/app_token';
  const calls = {puts: [], toasts: []};
  const toast = (...a) => calls.toasts.push(a);
  const state = {monitor: {alive: false}, notifyEvents: []};
  const once = async (btn, fn) => await fn();
  const savedSettings = {interval: 15, headless: true, autostart: true, notify_channel: 'generic', notify_url: '', notify_key: '',
    notify_after_failures: 3, notify_events: ['recovered', 'failing'], quality_enabled: true, quality_interval: 60,
    quality_alert_score: 50, quality_alert_after: 3, usage_sample_interval: 1800, usage_alert_balance: 0,
    usage_alert_used_gb: 0, quiet_hours: '', stealth_profile: 'chrome', stealth_jitter_pct: 15, stealth_redact: true, stealth_mask_network: false,
    has_notify_key: true, has_notify_url: false};
  const api = async (path, opts) => { if (path === '/api/settings') { calls.puts.push(opts.body); return {ok: true, settings: savedSettings}; } return {ok: true}; };
  const refresh = () => {};
  const head = "let settingsDirty = false; let _settingsEditSeq = 0; let settingsLoaded = true; const _settingsFieldSeq = {}; const _settingsEdited = new Set();";
  const f = new Function('$', 'toast', 'state', 'once', 'api', 'refresh', head + syncSrc + '\n' + saveSrc + '\n; return saveSettings;');
  await f($, toast, state, once, api, refresh)();
  return {calls, els};
}
(async () => {
  const out = await run();
  console.log(JSON.stringify({
    puts: out.calls.puts, toasts: out.calls.toasts,
    keyHidden: out.els.btnClearNotifyKey.hidden, keyDisabled: out.els.btnClearNotifyKey.disabled,
    keyPlaceholder: out.els.setNotifyKey.placeholder,
    urlHidden: out.els.btnClearNotifyUrl.hidden, rowHidden: out.els.notifyClearRow.hidden,
  }));
})();
""".replace("__SRC__", json.dumps(save_src)).replace("__SYNC__", json.dumps(sync_src))
    out = _node(js)

    assert out["puts"], "应发出 PUT /api/settings"
    assert out["puts"][0].get("notify_key") == "new-key"
    assert out["keyHidden"] is False, "保存成功后「清除已保存的 Key」按钮要立即可见"
    assert out["keyDisabled"] is False
    assert "已保存" in out["keyPlaceholder"] and "留空=不改" in out["keyPlaceholder"], (
        "保存成功后 Key 输入框 placeholder 要切到已保存态"
    )
    assert out["urlHidden"] is True, "未保存地址时清除地址按钮保持隐藏"
    assert out["rowHidden"] is False, "至少保存了一项时清除行要显示"


# ────────────────────────── frontend-web-3 ──────────────────────────


def test_web3_restore_failover_missing_labels_copy_contract() -> None:
    """restoreFailover 的静态契约只保留用户可见文案（映射行为由 node 用例覆盖）。"""
    fn = _fn(_read(), "restoreFailover")
    assert "接口索引" in fn, "映射不到时显示「接口索引 N」"
    assert "以下网卡" not in fn, "missing 是接口索引，文案不能把索引称作网卡"
    assert "failover --restore" in fn, "提示用户恢复网卡后如何重跑"


def test_web3_restore_failover_missing_labels_behavior() -> None:
    src = _read()
    fn = _fn(src, "restoreFailover")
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


def test_cli_api_9_usage_summary_warning_contract() -> None:
    """静态侧只钉警示样式 token 与加载处把 truncated/note 传给渲染，不钉语句写法。"""
    src = _read()
    fn = _fn(src, "renderUsageSummary")
    assert "var(--warn)" in fn, "截断警示用警示色样式"
    load = _fn(src, "loadUsageSummary")
    assert "truncated" in load and "note" in load, "要把 /api/usage/summary 的 truncated/note 传给渲染"


def test_cli_api_9_usage_summary_warning_behavior() -> None:
    src = _read()
    fn = _fn(src, "renderUsageSummary")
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

# 审查 review10 fix-regressions-4：旧版 _slice 依赖相邻函数签名（如
# "renderUsageSummary(items, since, meta)" 后跟 "async function loadUsageSummary()"），
# 语义等价的重排/改名即假红；现统一用 test_review8_g7._fn 的花括号配对切函数。
