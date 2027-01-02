"""review10 G5_frontend（v2.23.0 审查）修复的回归断言。

覆盖 frontend-web-1：saveSettings 保存成功不刷新「清除已保存的 Key / Webhook 地址」按钮与
placeholder（review9 frontend-web-2 修复不完整），以及 clearSavedNotifySecret 的 disabled
被 once() 的 finally 复位覆盖。

两条腿：1) 静态断言钉住代码契约（syncNotifySecretUi 抽出、loadSettings/saveSettings 调用它、
clearSavedNotifySecret 在 once 返回后重写 disabled）；2) 把 index.html 里相关函数按花括号
配对切出来，在 node 里用最小桩 + 真实 once 语义驱动（无 node 时 skip，静态断言仍生效）。
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
INDEX = ROOT / "project/frontend/index.html"


def _read() -> str:
    return INDEX.read_text(encoding="utf-8")


def _match_brace(src: str, i: int) -> int:
    """从 '{' 之后的位置 i 开始，返回配对 '}' 之后的下标；跳过字符串/模板/注释。"""
    n = len(src)

    def scan(k: int, depth: int) -> int:
        while k < n:
            ch = src[k]
            if ch in "'\"":
                quote = ch
                k += 1
                while k < n and src[k] != quote:
                    if src[k] == "\\":
                        k += 1
                    k += 1
                k += 1
                continue
            if ch == "`":
                k = template(k + 1)
                continue
            if ch == "/" and k + 1 < n and src[k + 1] == "/":
                nl = src.find("\n", k)
                k = n if nl < 0 else nl
                continue
            if ch == "/" and k + 1 < n and src[k + 1] == "*":
                close = src.find("*/", k + 2)
                k = n if close < 0 else close + 2
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return k + 1
            k += 1
        raise AssertionError("函数花括号不配对")

    def template(k: int) -> int:
        while k < n:
            ch = src[k]
            if ch == "\\":
                k += 2
                continue
            if ch == "`":
                return k + 1
            if ch == "$" and k + 1 < n and src[k + 1] == "{":
                k = scan(k + 2, 1)
                continue
            k += 1
        raise AssertionError("模板字符串未闭合")

    return scan(i, 1)


def _fn(src: str, name: str) -> str:
    """按「function 声明 + 花括号配对」切出函数源码，不依赖相邻函数名或语句字面量。"""
    m = re.search(rf"(?:async\s+)?function\s+{re.escape(name)}\s*\(", src)
    assert m, f"找不到函数 {name} 的声明"
    # 跳过参数表（默认值里可能有 {}，如 opts = {}），定位函数体的 '{'。
    body = re.search(r"\)\s*\{", src[m.start() :])
    assert body, f"函数 {name} 的签名没有闭合"
    i = m.start() + body.end() - 1
    return src[m.start() : _match_brace(src, i + 1)]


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


def test_frontend_web1_sync_notify_secret_ui_static() -> None:
    """状态同步抽成 syncNotifySecretUi，loadSettings / saveSettings 都调用它，clear 在 once 后重写 disabled。"""
    src = _read()
    sync_src = _fn(src, "syncNotifySecretUi")
    assert "has_notify_key === true" in sync_src, "按 has_notify_key 布尔同步 Key 清除按钮"
    assert "has_notify_url === true" in sync_src, "按 has_notify_url 布尔同步地址清除按钮"
    assert "$('btnClearNotifyKey').hidden = !hasSavedNotifyKey;" in sync_src
    assert "$('btnClearNotifyKey').disabled = !hasSavedNotifyKey;" in sync_src
    assert "$('btnClearNotifyUrl').hidden = !hasSavedNotifyUrl;" in sync_src
    assert "$('btnClearNotifyUrl').disabled = !hasSavedNotifyUrl;" in sync_src
    assert "$('notifyClearRow').hidden = !(hasSavedNotifyKey || hasSavedNotifyUrl);" in sync_src
    assert "已保存（留空=不改；填写新值才覆盖）" in sync_src
    assert "已保存（留空=不改；填写新地址才覆盖）" in sync_src

    load_src = _fn(src, "loadSettings")
    assert "syncNotifySecretUi(settings);" in load_src, "loadSettings 回填要调用共享的状态同步"

    save_src = _fn(src, "saveSettings")
    assert "const saved = await api('/api/settings'" in save_src, "saveSettings 要接住 PUT 响应体"
    assert "syncNotifySecretUi(saved.settings)" in save_src, "保存成功要用响应里的 settings 刷新清除按钮/占位"
    idx_branch = save_src.index("_settingsEditSeq === saveSeq")
    assert save_src.index("syncNotifySecretUi(saved.settings)") > idx_branch, (
        "只在本次编辑序号未变的成功分支里同步，避免覆盖在途新改动"
    )

    clear_src = _fn(src, "clearSavedNotifySecret")
    idx_once = clear_src.index("await once(btn")
    idx_fix = clear_src.index("b.disabled = !!b.hidden")
    assert idx_fix > idx_once, "disabled 的重写必须在 once() 返回之后（否则被 finally 复位为 false）"


def test_frontend_web1_save_refreshes_clear_buttons_behavior() -> None:
    """全新环境首次保存 Key、清除后重填保存：保存成功即刷新清除按钮与 placeholder。"""
    src = _read()
    sync_src = _fn(src, "syncNotifySecretUi")
    load_src = _fn(src, "loadSettings")
    save_src = _fn(src, "saveSettings")
    clear_src = _fn(src, "clearSavedNotifySecret")
    js = r"""
const syncSrc = __SYNC__;
const loadSrc = __LOAD__;
const saveSrc = __SAVE__;
const clearSrc = __CLEAR__;
function makeHarness(opts) {
  opts = opts || {};
  const form = {};
  const mkEl = () => {
    const el = {textContent: '', hidden: false, disabled: false, placeholder: '', _v: ''};
    // DOM 的 .value 永远是字符串：数值回填后 saveSettings 里才会 .trim()/String()。
    Object.defineProperty(el, 'value', {
      get() { return this._v; },
      set(v) { this._v = (v === undefined || v === null) ? '' : String(v); },
      enumerable: true,
    });
    return el;
  };
  const $ = id => form[id] || (form[id] = mkEl());
  let hasKey = !!opts.hasKey;
  let hasUrl = !!opts.hasUrl;
  const calls = {puts: [], gets: 0, toasts: []};
  const base = {interval: 15, headless: true, autostart: true, notify_channel: 'generic', notify_url: '', notify_key: '',
    notify_after_failures: 3, notify_events: ['recovered', 'failing'], quality_enabled: true, quality_interval: 60,
    quality_alert_score: 50, quality_alert_after: 3, usage_sample_interval: 1800, usage_alert_balance: 0,
    usage_alert_used_gb: 0, quiet_hours: '', stealth_profile: 'chrome', stealth_jitter_pct: 15, stealth_redact: true, stealth_mask_network: false};
  const serverSettings = () => Object.assign({}, base, {has_notify_key: hasKey, has_notify_url: hasUrl});
  const api = async (path, o) => {
    if (path === '/api/settings' && (!o || o.method !== 'PUT')) {
      calls.gets += 1;
      return {ok: true, settings: serverSettings()};
    }
    if (path === '/api/settings' && o.method === 'PUT') {
      calls.puts.push(o.body);
      if ('notify_key' in o.body) hasKey = !!String(o.body.notify_key || '').trim();
      if ('notify_url' in o.body) hasUrl = !!String(o.body.notify_url || '').trim();
      if (opts.putNoSettings) return {ok: true};
      return {ok: true, settings: serverSettings()};
    }
    return {ok: true};
  };
  const toast = (...a) => calls.toasts.push(a);
  const toggleNotifyFields = () => {};
  const confirm = () => true;
  const refresh = () => {};
  // 与 index.html 的 once() 同语义：finally 无条件把传入按钮 disabled 复位为 false。
  async function once(btns, fn) {
    const list = (Array.isArray(btns) ? btns : [btns]).filter(Boolean);
    if (!list.length || list.some(b => b.disabled)) return undefined;
    list.forEach(b => { b.disabled = true; });
    try { return await fn(); } finally { list.forEach(b => { b.disabled = false; }); }
  }
  const prelude = "let settingsLoaded = false; let settingsDirty = false; let _settingsEditSeq = 0; const _settingsFieldSeq = {}; const _settingsEdited = new Set(); const state = { monitor: { alive: false }, notifyEvents: [] };";
  const factory = new Function('$', 'api', 'toast', 'toggleNotifyFields', 'once', 'confirm', 'refresh',
    prelude + '\n' + syncSrc + '\n' + loadSrc + '\n' + saveSrc + '\n' + clearSrc
    + '\nreturn {loadSettings, saveSettings, clearSavedNotifySecret, syncNotifySecretUi};');
  const fns = factory($, api, toast, toggleNotifyFields, once, confirm, refresh);
  return {form, fns, calls};
}
(async () => {
  const out = {};
  // 场景 1：全新环境 has_notify_key=false 加载 → 填 Key 保存（PUT 响应 has_notify_key=true）。
  {
    const h = makeHarness({hasKey: false, hasUrl: false});
    await h.fns.loadSettings({});
    out.fresh_before = {
      keyHidden: h.form.btnClearNotifyKey.hidden, keyDisabled: h.form.btnClearNotifyKey.disabled,
      keyPlaceholder: h.form.setNotifyKey.placeholder, rowHidden: h.form.notifyClearRow.hidden,
    };
    h.form.setNotifyKey.value = 'my-bark-device-key';
    await h.fns.saveSettings();
    out.fresh_after = {
      keyHidden: h.form.btnClearNotifyKey.hidden, keyDisabled: h.form.btnClearNotifyKey.disabled,
      keyPlaceholder: h.form.setNotifyKey.placeholder, rowHidden: h.form.notifyClearRow.hidden,
      urlHidden: h.form.btnClearNotifyUrl.hidden, urlPlaceholder: h.form.setNotifyUrl.placeholder,
      saveDisabled: h.form.btnSaveSettings.disabled,
      puts: h.calls.puts.length, lastPut: h.calls.puts[h.calls.puts.length - 1],
    };
  }
  // 场景 2：已保存 → 清除 Key（真实 once 会复位 disabled）→ 重填 second-key 保存。
  {
    const h = makeHarness({hasKey: true, hasUrl: true});
    await h.fns.loadSettings({});
    out.saved_before = {
      keyHidden: h.form.btnClearNotifyKey.hidden, keyDisabled: h.form.btnClearNotifyKey.disabled,
      urlHidden: h.form.btnClearNotifyUrl.hidden, urlDisabled: h.form.btnClearNotifyUrl.disabled,
      keyPlaceholder: h.form.setNotifyKey.placeholder, urlPlaceholder: h.form.setNotifyUrl.placeholder,
      rowHidden: h.form.notifyClearRow.hidden,
    };
    const getsBefore = h.calls.gets;
    await h.fns.clearSavedNotifySecret('key');
    out.cleared = {
      keyHidden: h.form.btnClearNotifyKey.hidden, keyDisabled: h.form.btnClearNotifyKey.disabled,
      urlHidden: h.form.btnClearNotifyUrl.hidden, urlDisabled: h.form.btnClearNotifyUrl.disabled,
      rowHidden: h.form.notifyClearRow.hidden,
      keyValue: h.form.setNotifyKey.value, keyPlaceholder: h.form.setNotifyKey.placeholder,
      loads: h.calls.gets - getsBefore,
    };
    h.form.setNotifyKey.value = 'second-key';
    await h.fns.saveSettings();
    out.refilled = {
      keyHidden: h.form.btnClearNotifyKey.hidden, keyDisabled: h.form.btnClearNotifyKey.disabled,
      keyPlaceholder: h.form.setNotifyKey.placeholder, rowHidden: h.form.notifyClearRow.hidden,
      lastPut: h.calls.puts[h.calls.puts.length - 1],
    };
  }
  // 场景 3：PUT 响应不带 settings（旧服务端/精简响应）时不能把已有按钮态清成未保存态。
  {
    const h = makeHarness({hasKey: true, hasUrl: false, putNoSettings: true});
    await h.fns.loadSettings({});
    await h.fns.saveSettings();
    out.nosettings = {
      keyHidden: h.form.btnClearNotifyKey.hidden, keyDisabled: h.form.btnClearNotifyKey.disabled,
      keyPlaceholder: h.form.setNotifyKey.placeholder,
    };
  }
  console.log(JSON.stringify(out));
})();
""".replace("__SYNC__", json.dumps(sync_src)).replace("__LOAD__", json.dumps(load_src)).replace("__SAVE__", json.dumps(save_src)).replace("__CLEAR__", json.dumps(clear_src))
    out = _node(js)

    # 场景 1：加载后仍是未保存态（按钮隐藏），保存成功后立即显示清除按钮与「已保存」占位。
    before = out["fresh_before"]
    assert before["keyHidden"] is True and before["keyDisabled"] is True
    assert "已保存" not in before["keyPlaceholder"]
    assert before["rowHidden"] is True

    after = out["fresh_after"]
    assert after["lastPut"].get("notify_key") == "my-bark-device-key", "填了新 Key 要随 PUT 提交"
    assert after["keyHidden"] is False, "首次保存 Key 成功后必须显示「清除已保存的 Key」按钮"
    assert after["keyDisabled"] is False
    assert "已保存" in after["keyPlaceholder"] and "留空=不改" in after["keyPlaceholder"], (
        "保存成功后 placeholder 要变成「已保存（留空=不改…）」"
    )
    assert after["rowHidden"] is False, "有已保存 Key 时清除行不能隐藏"
    assert after["urlHidden"] is True, "未保存 Webhook 地址时其清除按钮仍隐藏"
    assert "已保存" not in after["urlPlaceholder"]
    assert after["saveDisabled"] is False, "保存按钮在 once 结束后恢复可用"

    # 场景 2：清除后 disabled 必须在 once 返回后仍是 true（hidden=true/disabled=false 不自洽）；
    # 重填保存后按钮与占位再次刷新为已保存态。
    saved = out["saved_before"]
    assert saved["keyHidden"] is False and saved["keyDisabled"] is False
    assert saved["urlHidden"] is False and saved["urlDisabled"] is False
    assert saved["rowHidden"] is False

    cleared = out["cleared"]
    assert cleared["keyHidden"] is True and cleared["keyDisabled"] is True, (
        "清除后清除按钮隐藏且禁用，不能被 once() 的 finally 复位成 disabled=false"
    )
    assert cleared["keyValue"] == ""
    assert "已保存" not in cleared["keyPlaceholder"]
    assert cleared["urlHidden"] is False and cleared["urlDisabled"] is False, "只清除 Key 不影响已保存地址的按钮"
    assert cleared["rowHidden"] is False, "地址仍已保存，清除行保持可见"
    assert cleared["loads"] >= 1, "表单无未保存修改时清除成功会重读设置"

    refilled = out["refilled"]
    assert refilled["lastPut"].get("notify_key") == "second-key"
    assert refilled["keyHidden"] is False and refilled["keyDisabled"] is False, (
        "清除后重填保存成功也要恢复清除按钮"
    )
    assert "已保存" in refilled["keyPlaceholder"]

    # 场景 3：响应无 settings 时保留原状态，不误清。
    nosettings = out["nosettings"]
    assert nosettings["keyHidden"] is False and nosettings["keyDisabled"] is False
    assert "已保存" in nosettings["keyPlaceholder"]
