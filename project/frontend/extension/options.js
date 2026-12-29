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
  const origins = originPatterns([s.portalUrl || '', ...(s.probeUrls || [])]);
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
  if (portalUrl && !/^https?:\/\//i.test(portalUrl)) {
    toast('门户地址要以 http:// 或 https:// 开头', 'err');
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
  await refreshPermissionNotice({ portalUrl, probeUrls });
  toast('设置已保存');
  await applyScheduleRefresh();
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
 */
function originPatterns(urls) {
  const out = new Set();
  for (const raw of urls) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'http:' || u.protocol === 'https:') out.add(`${u.protocol}//${u.host}/*`);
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
  await chrome.storage.local.remove(Object.keys(DEFAULTS));
  await loadSettings();
  toast('已恢复默认');
  applyScheduleRefresh();
};

$('btnExport').onclick = async () => {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULTS));
  const blob = new Blob([JSON.stringify(stored, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'campusnet-settings.json';
  a.click();
  URL.revokeObjectURL(url);
  toast('已导出（含明文密码，请妥善保管）');
};

$('btnProbe').onclick = async () => {
  const urls = $('probeUrls').value.split('\n').map(s => s.trim()).filter(Boolean);
  if (!urls.length) { toast('先填探测地址', 'err'); return; }
  const badProbe = urls.find(url => !isHttpUrl(url));
  if (badProbe) {
    toast(`探测地址要以 http:// 或 https:// 开头：${badProbe}`, 'err');
    return;
  }
  // 审查 extension-mobile-6：新装时 host_permissions 只有本地服务回环，跨源
  // fetch 在用户点「保存设置」授权这些地址之前必被 CORS 拦成 Failed to fetch。
  // 点击手势内先按当前输入申请一次权限；拿不到就明确提示「先保存授权」，
  // 别让人误以为探测地址或网络有问题。
  const origins = originPatterns(urls);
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
        $('probeResult').textContent = `${url} → 未放行（被重定向到门户，读不到跳转目标）`;
        return;
      }
      if ([301, 302, 303, 307, 308].includes(resp.status)) {
        const loc = resp.headers.get('location') || '';
        $('probeResult').textContent = `${url} → 未放行（跳转 ${resp.status}）${loc ? ' 到 ' + loc : ''}`;
        return;
      }
      if (resp.ok || resp.status === 204) {
        $('probeResult').textContent = `${url} → 已放行（HTTP ${resp.status}）`;
        return;
      }
      $('probeResult').textContent = `${url} → HTTP ${resp.status}`;
    } catch (err) {
      clearTimeout(timer);
      const reason = err.name === 'AbortError' ? '超时' : err.message;
      const hint = err.name === 'TypeError' ? '（若尚未保存授权，请先点「保存设置」并允许访问这些地址）' : '';
      $('probeResult').textContent = `${url} → ${reason}${hint}`;
    }
  }
};

loadSettings();
refreshState();
setInterval(refreshState, 4000);
