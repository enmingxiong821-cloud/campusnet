"""review8 G7_frontend（v2.21.0 全量深度审查）修复的回归断言。

覆盖：frontend-web-1（netState 与 renderCards 同口径剔除检测异常账号）、frontend-web-2
（renderQuality 无样本时复位汇总行/分数颜色）、frontend-web-3（#progressPanel 隐藏态真正折叠）、
frontend-web-4（.row 内长串可折行）、frontend-web-5（事件筛选/电源页输入的可访问名称）、
cli-api-4（restoreFailover 读 missing 给出组合提示）、cli-api-1 前端侧（非 generic 渠道不提交
隐藏的 notify_url）。

两条腿：1) 静态断言只钉稳定契约（DOM id、可访问名称、用户可见文案）；
2) 把 index.html 里的函数按「function 声明 + 花括号配对」切出来在 node 里用最小桩
驱动（无 node 时 skip，静态断言仍生效）。

审查 fix-regressions-2：旧版静态断言按整句 JS 源码/局部变量名/语句顺序/精确 CSS
字面量切片，语义等价重构即失败，而且与同文件 node 行为用例重复；现在只在行为用例
之外保留 DOM/文案契约，函数切片用 _fn 的解析式花括号配对，不再依赖相邻函数名。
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
    i = src.index("{", m.end())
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
    """稳定契约：netState 与 renderCards 都按函数边界可切出、都认识「检测异常」文案。

    「检测异常账号从掉线数里剔除」的行为由下面的 node 用例
    test_web1_netstate_and_cards_agree_on_check_error 锁定；这里不再钉局部变量名
    与语句顺序（审查 fix-regressions-2）。
    """
    src = _read()
    net = _fn(src, "netState")
    cards = _fn(src, "renderCards")
    assert "检测异常" in net, "顶栏 netState 要认识「检测异常」文案"
    assert "检测异常" in cards, "卡片 renderCards 要认识「检测异常」文案"
    for eid in ("cOnline", "cOffline", "cOnlineSub", "cOfflineSub"):
        assert f'id="{eid}"' in src, f"缺少顶栏状态节点 #{eid}"


def test_web1_netstate_and_cards_agree_on_check_error() -> None:
    """last_state=offline/failed + 本轮 check_error：顶栏报检测异常、卡片掉线为 0，两者同口径。"""
    src = _read()
    note = "\n\n".join(
        _fn(src, name)
        for name in ("lastResultMap", "accountSkipText", "accountUnknownNote")
    )
    net = _fn(src, "netState")
    cards = _fn(src, "renderCards")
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
    """稳定契约：renderQuality 可切出，汇总/分数节点与「暂无采样数据」文案在。

    两条复位路径（latest=null 与 summary.count=0）的行为由 node 用例
    test_web2_render_quality_behavior 锁定；这里不再钉精确 CSS/语句与顺序。
    """
    src = _read()
    rq = _fn(src, "renderQuality")
    for eid in ("qGrade", "qScore", "qScoreSub", "qSummary"):
        assert f'id="{eid}"' in src, f"缺少质量面板节点 #{eid}"
        assert f"'{eid}'" in rq, f"renderQuality 未更新 #{eid}"
    assert "暂无采样数据" in rq, "renderQuality 要保留无样本时的占位文案"


def test_web2_render_quality_behavior() -> None:
    src = _read()
    q_src = _fn(src, "qNum") + "\n\n" + _fn(src, "renderQuality")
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
    rp = _fn(src, "renderProgress")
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
    lp = _fn(src, "loadPlugins")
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
    """稳定契约：restoreFailover 可切出，missing 的提示文案与 cli/net.py 同口径。

    restored/missing 四种组合的行为由下面的 node 用例
    test_cli_api_4_restore_failover_behavior 锁定；这里只留文案契约。
    review9 frontend-web-3 起 missing 里是接口索引：映射不到时要明确写「接口索引 N」，
    不能把索引称作网卡。
    """
    src = _read()
    fn = _fn(src, "restoreFailover")
    assert "missing" in fn, "restoreFailover 要读取 restore 返回的 missing"
    assert "仍保留" in fn, "缺失网卡的度量仍保留要提示出来"
    assert "接口索引" in fn, "映射不到的 missing 索引要以「接口索引 N」呈现"
    assert "failover --restore" in fn, "提示里要引导重新执行 failover --restore"
    # 文案与 cli/net.py 文本分支同口径
    cli = (ROOT / "project/backend/campusnet/cli/net.py").read_text(encoding="utf-8")
    assert "度量记录仍保留" in cli
    assert "failover --restore" in cli


def test_cli_api_4_restore_failover_behavior() -> None:
    """restored/missing 四种组合：部分恢复要点出 missing，仅 missing 不能再说「没有需要恢复的记录」。"""
    src = _read()
    fn = _fn(src, "restoreFailover")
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
    assert "99999" in msg and "仍保留" in msg, "仅 missing 时要点出未恢复的接口"
    assert "failover --restore" in msg
    assert "没有需要恢复的记录" not in msg, "仅 missing 时不能误报没有记录"
    assert mo["loads"] == 1

    ro = out["restored_only"]
    assert ro["toasts"][0][0] == "已恢复接口度量" and ro["toasts"][0][1] == "ok"

    assert out["none"]["toasts"][0][0] == "没有需要恢复的记录"
    assert out["undef"]["toasts"][0][0] == "没有需要恢复的记录"


# ────────────────────────── cli-api-1（前端侧） ──────────────────────────


def test_cli_api_1_frontend_only_submits_notify_url_for_generic_static() -> None:
    """稳定契约：通知渠道/URL 节点在，保存体字段名是后端契约 notify_channel / notify_url。

    「非 generic 渠道不提交 notify_url」的行为由 node 用例
    test_cli_api_1_frontend_notify_url_behavior 锁定；这里不再钉整句 JS。
    review9 frontend-web-1 起 toggleNotifyFields 不再清空隐藏的 #setNotifyUrl，
    只控制 Webhook/Key 标签显隐，所以这里不再要求 toggle 引用 setNotifyUrl。
    """
    src = _read()
    toggle = _fn(src, "toggleNotifyFields")
    save_body = _fn(src, "saveSettings")
    for eid in ("setNotifyChannel", "setNotifyUrl", "notifyUrlLabel", "notifyKeyLabel"):
        assert f'id="{eid}"' in src, f"缺少设置项 #{eid}"
    assert "notifyUrlLabel" in toggle and "notifyKeyLabel" in toggle, (
        "切换渠道时要控制 Webhook / Key 标签的显隐"
    )
    assert "notify_channel" in save_body and "notify_url" in save_body, "保存体字段名是后端契约"
    assert "'generic'" in save_body or '"generic"' in save_body, "notify_url 是否提交取决于渠道值是否为 generic"


def test_cli_api_1_frontend_notify_url_behavior() -> None:
    """非 generic 渠道：toggle 清空隐藏输入框、保存的 putBody 不带 notify_url；generic 照常带。"""
    src = _read()
    toggle_src = _fn(src, "toggleNotifyFields")
    save_src = _fn(src, "saveSettings")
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

    # review9 frontend-web-1：切到非 generic 渠道不再清空 #setNotifyUrl（切回来不丢原值），
    # 只控制标签显隐；非 generic 不提交 notify_url 由下面的 save_bark 断言兜住。
    assert out["toggle_bark"] == {"value": "notaurl", "urlHidden": True}
    assert out["toggle_toast"] == {"value": "notaurl", "urlHidden": True}
    assert out["toggle_generic"] == {"value": "https://hook.test/x", "urlHidden": False}

    bark = out["save_bark"]
    assert bark["puts"], "应发出 PUT /api/settings"
    assert "notify_url" not in bark["puts"][0], "非 generic 渠道不能提交隐藏的 notify_url"
    assert bark["puts"][0]["notify_channel"] == "bark"

    generic = out["save_generic"]
    assert generic["puts"][0]["notify_url"] == "https://hook.test/x"
    assert generic["puts"][0]["notify_channel"] == "generic"
