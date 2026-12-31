"""review8 G7_frontend（v2.21.0 全量深度审查）修复的回归断言。

覆盖：frontend-web-1（netState 与 renderCards 同口径剔除检测异常账号）、frontend-web-2
（renderQuality 无样本时复位汇总行/分数颜色）、frontend-web-3（#progressPanel 隐藏态真正折叠）、
frontend-web-4（.row 内长串可折行）、frontend-web-5（事件筛选/电源页输入的可访问名称）、
cli-api-4（restoreFailover 读 missing 给出组合提示）、cli-api-1 前端侧（非 generic 渠道不提交
隐藏的 notify_url）。

两条腿：1) 静态断言钉住代码特征；2) 把 index.html 里的函数切出来在 node 里用最小桩驱动
（无 node 时 skip，静态断言仍生效）。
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


def _tag_with_id(src: str, tag: str, eid: str) -> str:
    m = re.search(rf'<{tag}\b[^>]*\bid="{re.escape(eid)}"[^>]*>', src)
    assert m, f"找不到 <{tag} id={eid}>"
    return m.group(0)


def _global_css(src: str) -> str:
    """@media(max-width:640px){...} 之前的全局 CSS。"""
    media = re.search(r"@media\(max-width:640px\)\{(.*?)\n  \}", src, re.S)
    assert media, "找不到移动端媒体查询段"
    return src[: media.start()]


# ────────────────────────── frontend-web-1 ──────────────────────────


def test_web1_netstate_excludes_check_error_from_offline_static() -> None:
    """netState 先按 errIds（与 renderCards 同口径）剔除检测异常账号，再判 offline。"""
    src = _read()
    net = _slice(src, "function netState()", "function lastCheckedAt()")
    results_at = net.index("const results = lastResultMap();")
    errs_at = net.index(
        "const errs = new Set(active.filter(a => accountUnknownNote(a, results) === '检测异常').map(a => a.id));"
    )
    offline_at = net.index("&& active.some(a => !errs.has(a.id) && ['offline', 'failed'].includes(a.last_state)))")
    err_gate = net.index("if (notes.includes('检测异常')) return 'error';")
    online_gate = net.index("if (active.some(a => ['online', 'logged_in'].includes(a.last_state))) return 'online';")
    assert results_at < errs_at < offline_at, "errs 要在 offline 判断之前建好"
    assert offline_at < err_gate < online_gate, "检测异常仍排在在线前面，且 offline 已先剔除异常账号"
    # 掉线的最终判定必须带 !errs.has(a.id)（不带排除的旧写法只允许作短路）
    offline_line = net[offline_at : net.index("return 'offline';", offline_at)]
    assert "!errs.has(a.id)" in offline_line
    assert "active.some(a => ['offline', 'failed'].includes(a.last_state))" in net, "保留旧口径短路（review4 g8 静态断言）"
    # 与 renderCards 的 errIds 同口径
    cards = _slice(src, "function renderCards()", "function acctTime(a)")
    assert "const errIds = new Set(active.filter(a => accountUnknownNote(a, results) === '检测异常').map(a => a.id));" in cards


def test_web1_netstate_and_cards_agree_on_check_error() -> None:
    """last_state=offline/failed + 本轮 check_error：顶栏报检测异常、卡片掉线为 0，两者同口径。"""
    src = _read()
    note = _slice(src, "function lastResultMap()", "function netState()")
    net = _slice(src, "function netState()", "function lastCheckedAt()")
    cards = _slice(src, "function renderCards()", "function acctTime(a)")
    js = r"""
const noteSrc = __NOTE__;
const netSrc = __NET__;
const cardsSrc = __CARDS__;
function makeEnv(accounts, results) {
  const els = {};
  const $ = id => els[id] || (els[id] = {textContent: '', className: '', style: {}});
  const state = {accounts, monitor: {last_results: results || [], checking: false}};
  const head = "let _resultsGen = 5; const _stateWrittenGen = {};";
  const factory = new Function('$', 'state', 'pauseLeftSec', 'lastCheckedAt', 'relTime',
    head + noteSrc + netSrc + cardsSrc + '\n; return {netState, renderCards, note: a => accountUnknownNote(a, lastResultMap())};');
  const ui = factory($, state, () => 0, () => 0, () => '');
  return {els, ui};
}
const acct = (id, st) => ({id, name: 'a' + id, username: 'u' + id, enabled: true, last_state: st,
  last_checked_at: '2026-01-01 00:00:00'});
const err = {account_id: 1, state: 'unknown', online: false, reason: 'check_error', elapsed: 0, skipped: false};
const out = {};
let env = makeEnv([acct(1, 'offline')], [err]);
out.offline_error = {net: env.ui.netState(), note: env.ui.note({id: 1, last_state: 'offline'})};
env.ui.renderCards();
Object.assign(out.offline_error, {
  cOffline: env.els.cOffline.textContent,
  cOfflineSub: env.els.cOfflineSub.textContent,
  cOnline: env.els.cOnline.textContent,
});

env = makeEnv([acct(1, 'offline')], []);
out.offline_plain = {net: env.ui.netState()};
env.ui.renderCards();
Object.assign(out.offline_plain, {
  cOffline: env.els.cOffline.textContent,
  cOfflineSub: env.els.cOfflineSub.textContent,
});

env = makeEnv([acct(1, 'failed')], [err]);
out.failed_error = {net: env.ui.netState()};
env.ui.renderCards();
Object.assign(out.failed_error, {
  cOffline: env.els.cOffline.textContent,
  cOfflineSub: env.els.cOfflineSub.textContent,
});

env = makeEnv([acct(1, 'offline'), acct(2, 'online')], [err]);
out.mixed = {net: env.ui.netState()};
env.ui.renderCards();
Object.assign(out.mixed, {
  cOffline: env.els.cOffline.textContent,
  cOfflineSub: env.els.cOfflineSub.textContent,
  cOnline: env.els.cOnline.textContent,
  cOnlineSub: env.els.cOnlineSub.textContent,
});

env = makeEnv([acct(1, 'offline'), acct(2, 'online')], []);
out.mixed_plain = {net: env.ui.netState()};
env.ui.renderCards();
Object.assign(out.mixed_plain, {cOffline: env.els.cOffline.textContent});

console.log(JSON.stringify(out));
""".replace("__NOTE__", json.dumps(note)).replace("__NET__", json.dumps(net)).replace("__CARDS__", json.dumps(cards))
    out = _node(js)

    oe = out["offline_error"]
    assert oe["note"] == "检测异常"
    assert oe["net"] == "error", "上一轮 offline + 本轮 check_error：顶栏要报检测异常而不是红色掉线"
    assert oe["cOffline"] == 0, "卡片掉线按 errIds 剔除"
    assert "1 个检测异常" in oe["cOfflineSub"]
    assert "需要关注" not in oe["cOfflineSub"]

    op = out["offline_plain"]
    assert op == {"net": "offline", "cOffline": 1, "cOfflineSub": "需要关注"}, "没异常的掉线账号照常计掉线"

    fe = out["failed_error"]
    assert fe["net"] == "error" and fe["cOffline"] == 0 and "1 个检测异常" in fe["cOfflineSub"]

    mixed = out["mixed"]
    assert mixed["net"] == "error"
    assert mixed["cOffline"] == 0 and "1 个检测异常" in mixed["cOfflineSub"]
    assert mixed["cOnline"] == 1 and mixed["cOnlineSub"] == "100% 可用"

    mp = out["mixed_plain"]
    assert mp == {"net": "offline", "cOffline": 1}, "混合场景没有异常时顶栏仍报掉线"


# ────────────────────────── frontend-web-2 ──────────────────────────


def test_web2_render_quality_resets_summary_static() -> None:
    src = _read()
    rq = _slice(src, "function renderQuality(d)", "async function loadQuality()")
    early = rq[: rq.index("  $('qGrade').textContent = s.grade")]
    assert "$('qSummary').textContent = '暂无采样数据';" in early, "latest=null 早退分支要复位 qSummary"
    assert "$('qScore').style.color = '';" in early, "latest=null 早退分支要清 qScore 内联颜色"
    assert early.index("$('qScore').style.color = '';") < early.index("return;")
    assert early.index("$('qSummary').textContent = '暂无采样数据';") < early.index("return;")
    # 有数据但 summary.count=0 时也要复位
    tail = rq[rq.index("const sm = d.summary || {};"):]
    assert "} else {" in tail
    assert tail.rindex("$('qSummary').textContent = '暂无采样数据';") > tail.index("} else {")


def test_web2_render_quality_behavior() -> None:
    src = _read()
    q_src = _slice(src, "function qNum(v)", "async function loadQuality()")
    js = r"""
const qSrc = __SRC__;
const els = {};
const $ = id => els[id] || (els[id] = {textContent: '', className: '', style: {}});
const head = "const QUALITY_GRADE_CLS = { '优': 's-online', '良': 's-fair', '一般': 's-warn', '差': 's-offline', '断': 's-offline' };";
const renderQuality = new Function('$', head + qSrc + '\n; return renderQuality;')($);
const sample = {grade: '良', score: 88, ts: '2026-01-01 12:00:00', latency_ms: 12, jitter_ms: 3,
  loss_pct: 0, online: true, dns_ms: 20, portal_ms: 30, canary_ms: 40, detail: 'ok'};
const out = {};
renderQuality({latest: sample, summary: {count: 3, avg_score: 85, min_score: 80, avg_latency_ms: 12, avg_loss_pct: 0, online_pct: 100}});
out.first = {summary: els.qSummary.textContent, color: els.qScore.style.color, score: els.qScore.textContent};
renderQuality({latest: null, summary: {count: 0, avg_score: null, min_score: null, avg_latency_ms: null, avg_loss_pct: null, online_pct: null}});
out.cleared = {summary: els.qSummary.textContent, color: els.qScore.style.color, score: els.qScore.textContent, sub: els.qScoreSub.textContent};
renderQuality({latest: sample, summary: {count: 0}});
out.nosummary = {summary: els.qSummary.textContent, color: els.qScore.style.color};
console.log(JSON.stringify(out));
""".replace("__SRC__", json.dumps(q_src))
    out = _node(js)

    first = out["first"]
    assert "近 3 次：均分 85" in first["summary"]
    assert first["color"] == "var(--ok)"

    cleared = out["cleared"]
    assert cleared["summary"] == "暂无采样数据", "latest=null 后不能再留着上一条「近 N 次…」"
    assert cleared["color"] == "", "qScore 的内联颜色要清掉，不能把旧颜色留在「—」上"
    assert cleared["score"] == "—" and cleared["sub"] == "尚未采样"

    nosummary = out["nosummary"]
    assert nosummary["summary"] == "暂无采样数据", "有 latest 但窗口内无汇总样本时也要复位"
    assert nosummary["color"] == "var(--ok)", "新样本的分数颜色照常按分数着色"


# ────────────────────────── frontend-web-3 ──────────────────────────


def test_web3_progress_panel_collapses_when_hidden() -> None:
    """隐藏态折叠（display:none），且占位文案只在 .show 下生效，不再常驻 98.5px 空白。"""
    src = _read()
    m = re.search(r"#progressPanel\{([^}]*)\}", src)
    assert m, "找不到 #progressPanel 规则"
    hidden_rule = m.group(1)
    assert "display:none" in hidden_rule, "隐藏态必须真正折叠"
    assert "opacity:0" not in hidden_rule, "不能再只靠 opacity:0 占住盒子高度"
    assert "#progressPanel.show{display:block" in src, ".show 时恢复显示"
    # 占位文案选择器只在 .show 下出现，否则 :empty 的 ::after 会把隐藏面板撑高
    selectors = re.findall(r"[^{}\n]*\.pg-body:empty::after", src)
    assert [x.strip() for x in selectors] == ["#progressPanel.show .pg-body:empty::after"], selectors
    # renderProgress 仍按 .show 切换显示/隐藏
    rp = _slice(src, "function renderProgress()", "async function pollProgress()")
    assert "panel.classList.remove('show')" in rp
    assert "panel.classList.add('show')" in rp


# ────────────────────────── frontend-web-4 ──────────────────────────


def test_web4_row_hints_wrap_long_tokens_global() -> None:
    """全局 CSS 里 .row 的 .hint 允许折行/收缩，三处长串不再被 .panel{overflow:hidden} 裁掉。"""
    src = _read()
    global_css = _global_css(src)
    assert ".row .hint{min-width:0;overflow-wrap:anywhere}" in global_css, "折行规则要对所有宽度生效"
    # 三处目标确实在 .row 内且是 .hint 文本
    for hid in ("bootHint", "detectResult"):
        pos = src.index(f'id="{hid}"')
        window = src[max(0, pos - 600) : pos]
        assert 'class="row"' in window, f"#{hid} 应位于 .row 内"
        tag = _tag_with_id(src, "span", hid)
        assert 'class="hint"' in tag
    # 插件描述：loadPlugins 的每一行也是 .row + span.hint
    lp = _slice(src, "async function loadPlugins() {", "async function loadSpeed() {")
    assert '<div class="row"' in lp
    assert '<span class="hint" style="margin:0">${esc(p.description || \'\')}</span>' in lp


# ────────────────────────── frontend-web-5 ──────────────────────────


def test_web5_a11y_names_for_event_filters_and_power_inputs() -> None:
    """事件筛选两个下拉与电源页 6 个输入、#inpSpeedBind 都要有可访问名称（aria-label）。"""
    src = _read()
    acct = _tag_with_id(src, "select", "evtAccount")
    level = _tag_with_id(src, "select", "evtLevel")
    assert 'aria-label="按账号筛选"' in acct
    assert 'aria-label="按级别筛选"' in level
    for eid in ("planName", "planMac", "planSchedule", "devName", "devMac", "devNote", "inpSpeedBind"):
        tag = _tag_with_id(src, "input", eid)
        m = re.search(r'aria-label="([^"]+)"', tag)
        assert m and m.group(1).strip(), f"#{eid} 缺少 aria-label"


# ────────────────────────── cli-api-4 ──────────────────────────


def test_cli_api_4_restore_failover_reads_missing_static() -> None:
    src = _read()
    fn = _slice(src, "async function restoreFailover()", "function renderWifiScan(data)")
    assert "const restored = r.result?.restored || [];" in fn
    assert "const missing = r.result?.missing || [];" in fn
    assert "missing.join(', ')" in fn, "要把 missing 网卡列出来"
    assert "(r.result?.restored || []).length ? '已恢复接口度量' : '没有需要恢复的记录'" not in fn
    # 文案与 cli/net.py 文本分支一致
    cli = (ROOT / "project/backend/campusnet/cli/net.py").read_text(encoding="utf-8")
    assert "以下网卡的度量记录仍保留（当前不在出口列表）：" in cli
    assert "网卡恢复后请重新执行 failover --restore" in cli


def test_cli_api_4_restore_failover_behavior() -> None:
    """restored/missing 四种组合：部分恢复要点出 missing，仅 missing 不能再说「没有需要恢复的记录」。"""
    src = _read()
    fn = _slice(src, "async function restoreFailover()", "function renderWifiScan(data)")
    js = r"""
const src = __SRC__;
async function run(result) {
  const calls = {toasts: [], loads: 0};
  const $ = id => ({disabled: false});
  const once = async (btn, fn) => await fn();
  const api = async () => ({result});
  const toast = (...a) => calls.toasts.push(a);
  const confirm = () => true;
  const loadFailover = () => { calls.loads += 1; };
  const f = new Function('$', 'api', 'toast', 'once', 'confirm', 'loadFailover', src + '\n; return restoreFailover;');
  await f($, api, toast, once, confirm, loadFailover)();
  return calls;
}
(async () => {
  const out = {};
  out.partial = await run({ok: true, restored: ['netsh interface ipv4 set subinterface "9" mtu=1500 store=persistent'], missing: ['99999']});
  out.missing_only = await run({ok: true, restored: [], missing: ['99999']});
  out.restored_only = await run({ok: true, restored: ['netsh ... metric=25'], missing: []});
  out.none = await run({ok: true, restored: [], missing: []});
  out.undef = await run(undefined);
  console.log(JSON.stringify(out));
})();
""".replace("__SRC__", json.dumps(fn))
    out = _node(js)

    partial = out["partial"]
    assert partial["loads"] == 1, "提示后仍要刷新 failover 状态"
    msg = partial["toasts"][0][0]
    assert "已恢复 1 项" in msg
    assert "99999" in msg and "仍保留" in msg, "部分恢复要把未恢复的网卡点出来"
    assert "failover --restore" in msg
    assert partial["toasts"][0][1] == "ok"

    mo = out["missing_only"]
    msg = mo["toasts"][0][0]
    assert "以下网卡的度量记录仍保留（当前不在出口列表）：99999" in msg
    assert "failover --restore" in msg
    assert "没有需要恢复的记录" not in msg, "仅 missing 时不能误报没有记录"
    assert mo["loads"] == 1

    ro = out["restored_only"]
    assert ro["toasts"][0][0] == "已恢复接口度量" and ro["toasts"][0][1] == "ok"

    assert out["none"]["toasts"][0][0] == "没有需要恢复的记录"
    assert out["undef"]["toasts"][0][0] == "没有需要恢复的记录"


# ────────────────────────── cli-api-1（前端侧） ──────────────────────────


def test_cli_api_1_frontend_only_submits_notify_url_for_generic_static() -> None:
    src = _read()
    toggle = _slice(src, "function toggleNotifyFields()", "async function saveSettings()")
    assert "if (!generic) $('setNotifyUrl').value = '';" in toggle, "切到非 generic 渠道要清掉隐藏的 Webhook 输入框"
    save_body = _slice(src, "async function saveSettings()", "async function testNotify()")
    assert "notify_url: $('setNotifyUrl').value.trim()," not in save_body, "putBody 里不能无条件带 notify_url"
    assert "if (notifyChannel === 'generic') putBody.notify_url = $('setNotifyUrl').value.trim();" in save_body
    assert "const notifyChannel = $('setNotifyChannel').value;" in save_body
    assert "notify_channel: notifyChannel," in save_body


def test_cli_api_1_frontend_notify_url_behavior() -> None:
    """非 generic 渠道：toggle 清空隐藏输入框、保存的 putBody 不带 notify_url；generic 照常带。"""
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
async function runSave(channel, url) {
  const vals = Object.assign({}, VALUES, {setNotifyChannel: channel, setNotifyUrl: url});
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
  out.toggle_bark = runToggle('bark', 'notaurl');
  out.toggle_toast = runToggle('toast', 'notaurl');
  out.toggle_generic = runToggle('generic', 'https://hook.test/x');
  out.save_bark = await runSave('bark', 'notaurl');
  out.save_generic = await runSave('generic', 'https://hook.test/x');
  console.log(JSON.stringify(out));
})();
""".replace("__TOGGLE__", json.dumps(toggle_src)).replace("__SAVE__", json.dumps(save_src))
    out = _node(js)

    assert out["toggle_bark"] == {"value": "", "urlHidden": True}
    assert out["toggle_toast"] == {"value": "", "urlHidden": True}
    assert out["toggle_generic"] == {"value": "https://hook.test/x", "urlHidden": False}

    bark = out["save_bark"]
    assert bark["puts"], "应发出 PUT /api/settings"
    assert "notify_url" not in bark["puts"][0], "非 generic 渠道不能提交隐藏的 notify_url"
    assert bark["puts"][0]["notify_channel"] == "bark"

    generic = out["save_generic"]
    assert generic["puts"][0]["notify_url"] == "https://hook.test/x"
    assert generic["puts"][0]["notify_channel"] == "generic"
