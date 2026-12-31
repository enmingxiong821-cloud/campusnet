const $ = id => document.getElementById(id);

const DEFAULTS = {
  portalUrl: '',
  username: '',
  password: '',
  fields: { usernameField: '', passwordField: '' },
  passwordMode: 'plain',
  extraFieldsRaw: '',
  intervalMinutes: 1,
  probeUrls: [
    'http://www.msftconnecttest.com/connecttest.txt',
    'http://connectivitycheck.gstatic.com/generate_204',
  ],
  enabled: false,
  // 这两个键只有 background.js 在用，但 DEFAULTS 在这里是另一份副本，而
  // 「恢复默认设置」走的是 chrome.storage.local.remove(Object.keys(DEFAULTS))——
  // 少列一个键，重置就会漏掉它（maxEvents / useLocalService 原本就是这么漏的）。
  // 两处 DEFAULTS 必须保持一致，test-background.js 里有对照检查。
  maxEvents: 200,
  useLocalService: true,
  apiToken: '',
};

function toast(msg, kind = '') {
  const el = $('toast');
  el.textContent = msg;
  el.className = 'show' + (kind ? ' ' + kind : '');
  setTimeout(() => { el.className = ''; }, 2600);
}

async function loadSettings() {
  // 审查 P3-53：设置页在扩展重载后读存储也可能失败，不能让页面脚本抛未捕获异常
  try {
    const stored = await chrome.storage.local.get(Object.keys(DEFAULTS));
    const s = { ...DEFAULTS, ...stored };
    $('portalUrl').value = s.portalUrl || '';
    $('username').value = s.username || '';
    $('password').value = s.password || '';
    $('usernameField').value = (s.fields && s.fields.usernameField) || '';
    $('passwordField').value = (s.fields && s.fields.passwordField) || '';
    $('passwordMode').value = s.passwordMode || 'plain';
    $('extraFields').value = s.extraFieldsRaw || '';
    $('intervalMinutes').value = s.intervalMinutes || 1;
    $('probeUrls').value = (s.probeUrls || []).join('\n');
    $('apiToken').value = s.apiToken || '';
    // 审查 extension-mobile-1：只按用户真正保存过的地址核对主机权限（新装/重置不打扰）
    await refreshPermissionNotice({
      portalUrl: stored.portalUrl || '',
      probeUrls: Array.isArray(stored.probeUrls) ? stored.probeUrls : [],
    });
  } catch (e) {
    toast('读取设置失败: ' + ((e && e.message) || e), 'err');
  }
}

function parseExtra() {
  const raw = $('extraFields').value.trim();
  if (!raw) return {};
  try {
    const obj = JSON.parse(raw);
    return (obj && typeof obj === 'object' && !Array.isArray(obj)) ? obj : {};
  } catch {
    return null;
  }
}

/**
 * 审查 extension-mobile-6：探测地址与门户地址同一口径，必须是合法的 http/https。
 * 无 scheme 的地址（如 www.msftconnecttest.com/connecttest.txt）能保存成功，
 * 却永远进不了 originPatterns 的主机权限申请列表，后台 fetch 会一直记成
 * 「Failed to fetch」并判掉线——所以在保存/测试前就明确拦下。
 */
function isHttpUrl(raw) {
  try {
    const u = new URL(raw);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

/**
 * 审查 extension-mobile-1：v2.15.0 起门户/探活地址走 optional_host_permissions。
 * 从旧版本（必需 http/https）升级时 Chrome 会收回旧授权、可选权限不会自动授予，
 * 已存地址仍在但后台跨源 fetch 全被拦成 Failed to fetch。这里核对授权，缺了就在
 * 设置页顶部常驻提示并给「重新授权」按钮（request 必须在用户手势内发起）。
 */
async function refreshPermissionNotice(s) {
  const box = $('permNotice');
  if (!box || !chrome.permissions || !chrome.permissions.contains) return;
  const probeUrls = Array.isArray(s.probeUrls) ? s.probeUrls : [];
  // 审查 extension-mobile-3：v2.15 及更早版本可存下无 scheme 的探测地址，
  // originPatterns 会静默跳过它（不产生缺权限提示）；这里明确点名「探测地址无效」。
  const invalid = probeUrls.filter(url => !isHttpUrl(url));
  if (invalid.length) {
    box.hidden = false;
    $('permNoticeText').textContent =
      `探测地址无效，请修正（需以 http:// 或 https:// 开头）：${invalid.join('、')}`;
    return;
  }
  const origins = originPatterns([s.portalUrl || '', ...probeUrls]);
  if (!origins.length) {
    box.hidden = true;
    return;
  }
  let granted = true;
  try {
    granted = await chrome.permissions.contains({ origins });
  } catch {
    granted = true; // 查不了就别打扰用户，保存时的 request 仍会弹框
  }
  box.hidden = granted;
  if (!granted) {
    $('permNoticeText').textContent =
      `缺少访问 ${origins.join('、')} 的主机权限（升级后需点「重新授权」恢复），探活与登录会被浏览器拦截。`;
  }
}

$('btnRegrant').onclick = async () => {
  // 审查 extension-mobile-5：扩展重载后 chrome.storage 会 reject，处理器要有可见提示。
  try {
    const stored = await chrome.storage.local.get(['portalUrl', 'probeUrls']);
    const origins = originPatterns([
      stored.portalUrl || '',
      ...(Array.isArray(stored.probeUrls) ? stored.probeUrls : []),
    ]);
    if (!origins.length) {
      $('permNotice').hidden = true;
      return;
    }
    try {
      const granted = await chrome.permissions.request({ origins });
      if (granted === false) {
        toast('未授予访问门户/探活地址的权限，探活与登录仍会被拦截', 'err');
        return;
      }
      $('permNotice').hidden = true;
      toast('已重新授权');
    } catch (e) {
      toast('无法请求权限: ' + ((e && e.message) || e), 'err');
    }
  } catch (e) {
    toast('重新授权失败: ' + ((e && e.message) || e), 'err');
  }
};

async function saveSettings() {
  const extra = parseExtra();
  if (extra === null) {
    toast('附加字段 JSON 格式不对', 'err');
    return;
  }
  const probeUrls = $('probeUrls').value.split('\n').map(s => s.trim()).filter(Boolean);
  if (!probeUrls.length) {
    toast('至少需要一个探测地址', 'err');
    return;
  }
  const badProbe = probeUrls.find(url => !isHttpUrl(url));
  if (badProbe) {
    toast(`探测地址要以 http:// 或 https:// 开头：${badProbe}`, 'err');
    return;
  }
  const portalUrl = $('portalUrl').value.trim();
  // 留空是合法状态（只探活、登录交给本地服务），但填了就必须是 http/https：
  // 后端只接受这两种 scheme，存一个用不了的地址，监控会一直安静地跳过登录，
  // 而用户以为已经配好了。
  //
  // 审查 extension-mobile-7：原先只做 /^https?:\/\// 正则，`http://`、含空格的
  // `http://a b`、非数字端口 `http://h:abc` 都能过正则并保存成功——可 new URL 解析
  // 抛错，originPatterns 静默跳过它，主机权限从未申请、设置页也不提示，后台每轮
  // 只记一条 Failed to parse URL / Failed to fetch。这里改用与探测地址相同的
  // isHttpUrl()（new URL + protocol 检查，坏端口同样会抛错被拦下）。
  if (portalUrl && !isHttpUrl(portalUrl)) {
    toast('门户地址要以 http:// 或 https:// 开头且格式合法', 'err');
    return;
  }
  // 下限必须与 background 的 ALARM_MIN_MINUTES 一致：chrome.alarms 不接受
  // 更小的周期，存一个 0.25 只会在界面上显示成 0.25、实际按 0.5 跑。
  // 夹完写回输入框，别让界面继续显示一个不会被采用的数字（type=number 的
  // min 只参与表单校验，这里走的是手动 onclick 保存，拦不住手输的 0.3）。
  const interval = Math.max(0.5, parseFloat($('intervalMinutes').value) || 1);
  $('intervalMinutes').value = interval;

  // 审查 P3-49：按用户配置的门户/探活地址申请对应源的主机权限（用户手势内发起）
  const origins = originPatterns([portalUrl, ...probeUrls]);
  if (origins.length && chrome.permissions && chrome.permissions.request) {
    try {
      const granted = await chrome.permissions.request({ origins });
      if (granted === false) {
        toast('未授予访问门户/探活地址的权限，设置未保存', 'err');
        return;
      }
    } catch {
      // 无法弹出授权框时继续保存；后台请求会因缺权限失败并如实记入事件日志
    }
  }

  // 审查 extension-mobile-5/7：storage 读写与权限回收都要有兜底——扩展重载后
  // chrome.storage.* 会 reject('Extension context invalidated.')，不能静默无反应；
  // 保存成功后还要按新旧源差集回收不再使用的可选主机权限。
  try {
    let oldOrigins = [];
    try {
      const old = await chrome.storage.local.get(['portalUrl', 'probeUrls']);
      oldOrigins = originPatterns([
        old.portalUrl || '',
        ...(Array.isArray(old.probeUrls) ? old.probeUrls : []),
      ]);
    } catch {
      oldOrigins = [];
    }
    await chrome.storage.local.set({
      portalUrl,
      username: $('username').value.trim(),
      password: $('password').value,
      fields: {
        usernameField: $('usernameField').value.trim(),
        passwordField: $('passwordField').value.trim(),
        ...extra,
      },
      passwordMode: $('passwordMode').value,
      extraFieldsRaw: $('extraFields').value.trim(),
      intervalMinutes: interval,
      probeUrls,
      apiToken: $('apiToken').value.trim(),
    });
    // 审查 extension-mobile-7：换掉门户/探测地址后，旧源的可选权限要主动释放，
    // 否则扩展对已弃用的源长期保留跨源访问授权（权限面只增不减）。
    const stale = oldOrigins.filter(o => !origins.includes(o));
    if (stale.length && chrome.permissions && chrome.permissions.remove) {
      try {
        await chrome.permissions.remove({ origins: stale });
      } catch {
        /* 回收失败不阻断保存 */
      }
    }
    await refreshPermissionNotice({ portalUrl, probeUrls });
    toast('设置已保存');
    await applyScheduleRefresh();
  } catch (e) {
    toast('保存失败: ' + ((e && e.message) || e), 'err');
  }
}

/**
 * 保存设置后重建后台的检测闹钟，再刷新状态显示。
 *
 * 只发 getState 是不够的：间隔这类调度参数在创建 alarm 那一刻就定死了，
 * 不重建的话用户改完间隔、看到「设置已保存」，实际仍按旧周期跑。
 */
async function applyScheduleRefresh() {
  try {
    await chrome.runtime.sendMessage({ type: 'applySchedule' });
  } catch {
    // 后台没醒过来也不该让保存流程报错：设置已经落库，
    // 下次浏览器启动时 onStartup 会按新值重建闹钟。
  }
  await sendEnabledRefresh();
}

async function sendEnabledRefresh() {
  try {
    const resp = await chrome.runtime.sendMessage({ type: 'getState' });
    if (resp && resp.ok) showState(resp);
  } catch {
    // 后台不可用时只是显示不出状态，保存本身已经成功。
  }
}

function showState(resp) {
  const s = resp.state || {};
  const cfg = resp.settings || {};
  const when = s.lastCheckedAt ? new Date(s.lastCheckedAt).toLocaleTimeString() : '尚未检测';
  const status = s.online === true ? '在线' : s.online === false ? '掉线' : '未知';
  $('currentState').textContent =
    `状态：${status} · 监控：${cfg.enabled ? '运行中' : '已停止'} · 上次检测：${when}` +
    (s.lastMessage ? ` · ${s.lastMessage}` : '');
}

/**
 * 审查 P3-49：门户/探活地址按源申请可选主机权限。
 * manifest 只固定声明本地服务回环 127.0.0.1:2268，其余 http/https 源放在
 * optional_host_permissions 里，由用户点「保存设置」时按需授权——
 * 安装时不再出现「读取和更改所有网站上的数据」的警告。
 *
 * 审查 extension-mobile-2：Chrome 的主机权限按 scheme+host+port 授予，而探活是
 * redirect:'follow'——默认探针 http://www.msftconnecttest.com/connecttest.txt 常见
 * 一跳 http→https 同主机。只按配置 URL 的 scheme 申请时，跳转目标源没被授权，
 * 浏览器会把 fetch 拦成 TypeError: Failed to fetch，正常放行被误判成掉线。
 * 这里对每个 host 同时申请 http 与 https 两种源（回收旧源也用同一口径）。
 */
function originPatterns(urls) {
  const out = new Set();
  for (const raw of urls) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        out.add(`http://${u.host}/*`);
        out.add(`https://${u.host}/*`);
      }
    } catch {
      /* 非法地址由保存前的校验拦下 */
    }
  }
  return [...out];
}

/**
 * 审查 P3-53：4 秒轮询无 try/catch，扩展重载/后台不可用时 sendMessage 会 reject，
 * 每轮产生 Uncaught (in promise) 且顶部状态永远停在「读取中…」。
 */
async function refreshState() {
  try {
    const resp = await chrome.runtime.sendMessage({ type: 'getState' });
    if (resp && resp.ok) showState(resp);
    else if (resp && resp.ok === false) $('currentState').textContent = '后台未响应';
  } catch (e) {
    $('currentState').textContent = '后台未响应';
  }
}

$('btnSave').onclick = saveSettings;

$('btnReset').onclick = async () => {
  if (!confirm('恢复默认设置？已保存的账号信息会被清空。')) return;
  // 审查 extension-mobile-5：扩展重载后 storage 会 reject，回到默认设置也要给可见提示。
  try {
    // 审查 extension-mobile-7：恢复默认前记下旧配置的源，清完存储后回收可选主机权限。
    let oldOrigins = [];
    try {
      const old = await chrome.storage.local.get(['portalUrl', 'probeUrls']);
      oldOrigins = originPatterns([
        old.portalUrl || '',
        ...(Array.isArray(old.probeUrls) ? old.probeUrls : []),
      ]);
    } catch {
      oldOrigins = [];
    }
    // 审查 extension-mobile-8：恢复默认还要清掉上一轮检测状态 __state，并通知后台
    // 把内存里的 state 也清空——只 remove DEFAULTS 键的话，活着的 service worker
    // 仍保留 online=true/lastMessage，弹窗继续显示绿点与「网络已放行」。
    await chrome.storage.local.remove([...Object.keys(DEFAULTS), '__state']);
    if (oldOrigins.length && chrome.permissions && chrome.permissions.remove) {
      try {
        await chrome.permissions.remove({ origins: oldOrigins });
      } catch {
        /* 回收失败不阻断重置 */
      }
    }
    try {
      await chrome.runtime.sendMessage({ type: 'resetState' });
    } catch {
      // 后台没醒时不阻断重置：__state 已从存储删除，下次启动即初值。
    }
    await loadSettings();
    toast('已恢复默认');
    applyScheduleRefresh();
  } catch (e) {
    toast('恢复默认失败: ' + ((e && e.message) || e), 'err');
  }
};

$('btnExport').onclick = async () => {
  // 审查 extension-mobile-5：导出读存储在扩展重载后同样可能 reject。
  try {
    const stored = await chrome.storage.local.get(Object.keys(DEFAULTS));
    const blob = new Blob([JSON.stringify(stored, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'campusnet-settings.json';
    a.click();
    URL.revokeObjectURL(url);
    toast('已导出（含明文密码，请妥善保管）');
  } catch (e) {
    toast('导出失败: ' + ((e && e.message) || e), 'err');
  }
};

/**
 * 审查 extension-mobile-4：把后台 probeOnce 的每地址结果翻成人话，与后台判定一致。
 * status 取值见 background.js probeOnce：online / redirected_ok / redirected /
 * portal_page / captive_unknown / redirect_loop / timeout / error / http_error / no_probe。
 */
function probeResultLine(item) {
  const url = item && item.url ? item.url : '';
  const status = item && item.status ? item.status : '';
  const detail = item && item.detail ? item.detail : '';
  if (item && item.online) return `${url} → 已放行（${detail || status || '在线'}）`;
  switch (status) {
    case 'redirected':
      return `${url} → 未放行（被重定向到门户：${detail}）`;
    case 'portal_page':
      return `${url} → 未放行（返回了门户页：${detail}）`;
    case 'captive_unknown':
      return `${url} → 未放行（正文不是探针预期内容：${detail}）`;
    case 'redirect_loop':
      return `${url} → 未放行（${detail || '跳转成环'}）`;
    case 'timeout':
      return `${url} → 超时（${detail || '探测超时'}）`;
    default:
      return `${url} → 未放行（${detail || status || '探测失败'}）`;
  }
}

/**
 * 后台 probeOnce 是「任一地址放行即停」；放行时只显示命中那一条，全部未放行时
 * 汇总显示每个地址的结果。未放行/重定向分支不能直接 return，否则第一个地址被
 * 重定向就收工会把后面本可放行的地址漏掉。
 */
function formatProbeResults(results) {
  const passed = results.find((item) => item && item.online);
  if (passed) return probeResultLine(passed);
  return results.map(probeResultLine).join('；');
}

$('btnProbe').onclick = async () => {
  const urls = $('probeUrls').value.split('\n').map(s => s.trim()).filter(Boolean);
  if (!urls.length) { toast('先填探测地址', 'err'); return; }
  const badProbe = urls.find(url => !isHttpUrl(url));
  if (badProbe) {
    toast(`探测地址要以 http:// 或 https:// 开头：${badProbe}`, 'err');
    return;
  }
  // 审查 extension-mobile-5：只对已保存配置里的源申请主机权限。对文本框里尚未保存
  // 的地址直接 request，用户放弃保存或改掉地址后这些源永远留在扩展上——saveSettings
  // 的 stale 回收与 btnReset 都只按存储里的 oldOrigins 回收，覆盖不到探测授权。
  const origins = originPatterns(urls);
  let savedOrigins = [];
  try {
    const saved = await chrome.storage.local.get(['portalUrl', 'probeUrls']);
    savedOrigins = originPatterns([
      saved.portalUrl || '',
      ...(Array.isArray(saved.probeUrls) ? saved.probeUrls : []),
    ]);
  } catch {
    savedOrigins = [];
  }
  const unsaved = origins.filter(o => !savedOrigins.includes(o));
  if (unsaved.length) {
    $('probeResult').textContent =
      `这些地址尚未保存授权：${unsaved.join('、')}——请先点「保存设置」并允许授权，再测试探测`;
    return;
  }
  // 审查 extension-mobile-6：新装时 host_permissions 只有本地服务回环，跨源
  // fetch 在用户点「保存设置」授权这些地址之前必被 CORS 拦成 Failed to fetch。
  // 点击手势内先按当前输入申请一次权限；拿不到就明确提示「先保存授权」，
  // 别让人误以为探测地址或网络有问题。
  if (origins.length && chrome.permissions && chrome.permissions.request) {
    try {
      const granted = await chrome.permissions.request({ origins });
      if (granted === false) {
        $('probeResult').textContent = '未授权访问这些地址，无法测试：请先点「保存设置」并允许授权';
        return;
      }
    } catch {
      $('probeResult').textContent = '无法请求访问权限：请先点「保存设置」并允许授权这些地址';
      return;
    }
  }
  $('probeResult').textContent = '检测中…';
  // 审查 extension-mobile-4：与后台探活同一口径——把地址交给 service worker 的
  // probeOnce（redirect:'follow'、门户页/空页正文判定、默认探针 canary 校验），按它
  // 回来的每地址 status/detail 展示。设置页原先自己用 redirect:'manual' 另判一套：
  // 一切 3xx 都报未放行、200 门户页/空页直接报已放行，与监控的结论正好相反。
  let resp = null;
  let probed = false;
  try {
    resp = await chrome.runtime.sendMessage({ type: 'probeUrls', urls });
    probed = !!(resp && resp.ok && Array.isArray(resp.results) && resp.results.length);
  } catch {
    $('probeResult').textContent = '后台未响应，无法测试探测：请重新加载扩展后再试';
    return;
  }
  if (probed) {
    $('probeResult').textContent = formatProbeResults(resp.results);
    return;
  }
  if (resp && resp.ok === false) {
    $('probeResult').textContent = `无法测试探测：${resp.error || '后台未响应'}`;
    return;
  }
  // 兜底：没拿到后台探测结果（极简测试桩或旧版后台）时才按本地简化逻辑逐地址探测。
  // 未放行/重定向分支不能直接 return——此后台 probeAll 的口径是「任一探测地址放行
  // 即在线」，这里第一个地址被重定向就收工，会把明明可放行的配置报成未放行。
  // 逐个测，命中放行立刻返回；全部未放行时汇总显示每个地址的结果。
  const failures = [];
  for (const url of urls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    try {
      const resp = await fetch(url, { redirect: 'manual', cache: 'no-store', signal: controller.signal });
      clearTimeout(timer);
      // 扩展页 origin 下跨域 + redirect:'manual' 拿到的是 opaqueredirect：
      // status 恒为 0、headers 为空，下面两条分支一条都不命中，界面只会显示
      // 「HTTP 0」，让人以为是探测本身出错——其实「被重定向」正是未放行的表现。
      if (resp.type === 'opaqueredirect' || resp.status === 0) {
        failures.push(`${url} → 未放行（被重定向到门户，读不到跳转目标）`);
        continue;
      }
      if ([301, 302, 303, 307, 308].includes(resp.status)) {
        const loc = resp.headers.get('location') || '';
        failures.push(`${url} → 未放行（跳转 ${resp.status}）${loc ? ' 到 ' + loc : ''}`);
        continue;
      }
      if (resp.ok || resp.status === 204) {
        $('probeResult').textContent = `${url} → 已放行（HTTP ${resp.status}）`;
        return;
      }
      failures.push(`${url} → HTTP ${resp.status}`);
    } catch (err) {
      clearTimeout(timer);
      const reason = err.name === 'AbortError' ? '超时' : err.message;
      const hint = err.name === 'TypeError' ? '（若尚未保存授权，请先点「保存设置」并允许访问这些地址）' : '';
      failures.push(`${url} → ${reason}${hint}`);
    }
  }
  $('probeResult').textContent = failures.join('；');
};

loadSettings();
refreshState();
setInterval(refreshState, 4000);
