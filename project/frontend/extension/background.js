/**
 * 校园网自连 · 后台 Service Worker
 *
 * 职责：
 *   1. 用 chrome.alarms 周期探活（MV3 里 setInterval 不可靠）
 *   2. 掉线时按配置执行登录：纯 fetch 会话 或 复用已打开的标签页
 *   3. 事件日志与徽标状态
 */

/**
 * 这里是「全部」可配置项的唯一定义。
 * load() 用 Object.keys(DEFAULTS) 向 storage 取值，
 * 少列一个键，那个字段就会静默变成 undefined —— 登录时字段名全是 undefined 就是这么来的。
 */
const DEFAULTS = {
  // 门户与凭据
  portalUrl: '',
  username: '',
  password: '',
  fields: { usernameField: '', passwordField: '' },
  passwordMode: 'plain',
  extraFieldsRaw: '',
  // 探活
  probeUrls: [
    'http://www.msftconnecttest.com/connecttest.txt',
    'http://connectivitycheck.gstatic.com/generate_204',
  ],
  // 调度
  enabled: false,
  intervalMinutes: 1,
  maxEvents: 200,
  // 跑着 Python 版服务时优先把检测交给它（自动探测可用性，不可用就静默回落）
  useLocalService: true,
  // 只有服务绑到局域网（serve --host 0.0.0.0）时才需要填：那时 /api/check 要求显式令牌。
  // 默认只监听 127.0.0.1，服务端按「扩展来源 + 回环」放行，留空即可。
  apiToken: '',
};

/** 本地服务地址；扩展自己那套 fetch 登录只是「没装 Python」时的简化替代。 */
const LOCAL_SERVICE_URL = 'http://127.0.0.1:2268';

/** /api/health 只探服务在不在，2 秒足够。 */
const LOCAL_HEALTH_TIMEOUT_MS = 2000;
/**
 * /api/check 要先由服务端同步跑完一整轮检测（单账号探活默认就等 5 秒，
 * 之后还有登录与复核）才返回，2 秒必超时；按一轮完整检测放宽到 60 秒。
 */
const LOCAL_CHECK_TIMEOUT_MS = 60000;

/**
 * alarm 周期下限。Chrome 对已打包扩展的限制是 30 秒（未打包调试时更宽），
 * 写比它更小的值不会跑得更快，只会让代码与实际行为对不上。
 */
const ALARM_MIN_MINUTES = 0.5;

/** fields 里这两个键是「字段名说明」，不是要提交给门户的表单参数 */
const META_FIELD_KEYS = new Set(['usernameField', 'passwordField']);

const BADGE = {
  online: { text: '', color: '#2fbf71' },
  offline: { text: '!', color: '#e5534b' },
  logging: { text: '…', color: '#e2a336' },
  idle: { text: '', color: '#6b7686' },
  error: { text: '×', color: '#e5534b' },
};

let state = {
  online: null,
  checking: false,
  lastCheckedAt: 0,
  lastMessage: '',
};
let stateLoaded = false;

async function load() {
  const stored = await chrome.storage.local.get(Object.keys(DEFAULTS));
  const settings = { ...DEFAULTS, ...stored };
  if (!stateLoaded) {
    const persisted = (await chrome.storage.local.get(['__state']))['__state'] || {};
    // checking 只属于当前 Worker，不能从上次运行的存储状态恢复。
    state = { ...state, ...persisted, checking: state.checking };
    stateLoaded = true;
  }
  return settings;
}

async function saveState() {
  const { checking, ...persisted } = state;
  await chrome.storage.local.set({ __state: persisted });
}

function setBadge(kind) {
  const b = BADGE[kind] || BADGE.idle;
  chrome.action.setBadgeText({ text: b.text });
  chrome.action.setBadgeBackgroundColor({ color: b.color });
}

/* ------------------------------------------------------------------ 探活 */

async function probeOnce(url, timeoutMs = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      cache: 'no-store',
      signal: controller.signal,
    });
    // redirect: 'manual' 下，**跨域**重定向拿到的是 opaqueredirect：status 恒为 0、
    // headers 全空，既读不到 302 也读不到 Location。扩展发起的探测一律跨域
    // （页面来源是 chrome-extension://），所以判定只能认 resp.type，认 status
    // 的话这条分支永远不成立，落进末尾的 http_error，detail 只剩一句 "HTTP 0"。
    if (resp.type === 'opaqueredirect') {
      return {
        online: false,
        status: 'redirected',
        detail: `${url} 被重定向（未放行）`,
      };
    }
    // 同源探测（理论上存在）才看得到真实状态码，这时保留 Location 便于排查。
    if ([301, 302, 303, 307, 308].includes(resp.status)) {
      const loc = resp.headers.get('location') || '';
      return { online: false, status: 'redirected', detail: `${resp.status} -> ${loc}` };
    }
    if (resp.ok || resp.status === 204) {
      return { online: true, status: 'online', detail: `HTTP ${resp.status}` };
    }
    return { online: false, status: 'http_error', detail: `HTTP ${resp.status}` };
  } catch (err) {
    const aborted = err && err.name === 'AbortError';
    return {
      online: false,
      status: aborted ? 'timeout' : 'error',
      detail: aborted ? '探测超时' : String(err && err.message ? err.message : err),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function probeAll(urls) {
  let last = { online: false, status: 'no_probe', detail: '未配置探测地址' };
  for (const url of urls) {
    last = await probeOnce(url);
    if (last.online) break;
  }
  return last;
}

/* ------------------------------------------------------------------ 登录 */

/**
 * 用 fetch 直接向门户提交登录表单，绕开「打开页面 + 填表单 + 点提交」那条路。
 *
 * 之所以能在后台完成：校园网门户绝大多数就是普通表单 POST，拿到响应体
 * 就能判断成败，不需要真的渲染页面。失败时调用方会退回 openPortalForManual，
 * 让用户手动点一次——总比什么都不做要好。
 *
 * 表单字段拼装的三个约定，顺序不能变：
 * 1. `fields` 里除了 usernameField / passwordField 两个「说明性键」以外，
 *    其余键值对（隐藏域、运营商选择等）原样带上，门户靠它们区分线路；
 * 2. 账号字段名默认 username、密码字段名默认 password，门户预设可以覆盖；
 * 3. 密码要按 mode 编码后再提交，且必须 append 在最后——有些门户按出现
 *    顺序解析，把密码插到中间会串位。
 *
 * 密码经 encodePassword 处理后进请求体，不会落进 DOM 或地址栏。
 *
 * @param {string} portal 提交地址（登录表单的 action）
 * @param {string} username 账号
 * @param {string} password 明文密码，本函数内编码
 * @param {object} fields 表单字段表，含 usernameField / passwordField 两个元键
 * @param {string} mode 密码编码方式（plain / base64）
 * @returns {Promise<{state: string, message: string, url?: string}>} classify 的结果
 */
async function loginByFetch(portal, username, password, fields, mode, timeoutMs = 15000) {
  const body = new URLSearchParams();
  // 只提交真正的表单字段，跳过 usernameField/passwordField 这两个说明性键
  for (const [k, v] of Object.entries(fields || {})) {
    if (META_FIELD_KEYS.has(k)) continue;
    body.append(k, v);
  }
  const userKey = (fields && fields.usernameField) || 'username';
  const passKey = (fields && fields.passwordField) || 'password';
  body.append(userKey, username);
  body.append(passKey, encodePassword(password, mode));

  // 必须给超时：校园门户卡住（半开连接、门户自己挂起）时，没有 signal 的
  // fetch 会一直悬着，service worker 也跟着什么都不做——用户看到的是
  // 「点了没反应」，而且这一轮之后再也不会重试。
  // 15 秒比探活的 5 秒宽：这里是一个真的 POST，慢门户登录要几秒很正常。
  // 读取响应体也要留在 try 里：半开连接下「响应头到了、body 卡住」是常见的，
  // 那时 fetch 本身早已 resolve，把 resp.text() 放在 finally 之后（clearTimeout
  // 已经跑完）就等于这一段没有任何超时保护，谁也不会中止它。
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let resp;
  let text;
  try {
    resp = await fetch(portal, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      redirect: 'follow',
      cache: 'no-store',
      signal: controller.signal,
    });
    text = await resp.text();
  } catch (err) {
    if (err && err.name === 'AbortError') {
      // 调用方只把 message 写进事件日志，所以要给人话，不能是默认的
      // "The operation was aborted."
      return { state: 'error', message: `门户在 ${timeoutMs / 1000} 秒内没有响应` };
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
  // 审查 P3-50：redirect:'follow' 下 307/308 会把含密码的表单体原样重发到
  // 重定向目标。跟随重定向后核对最终地址：跨源（或响应被重定向却读不到
  // 最终地址）一律判失败，绝不把凭据已转发后的响应当登录成功。
  if (resp.url) {
    try {
      if (typeof URL === 'function' && new URL(resp.url).origin !== new URL(portal).origin) {
        return {
          state: 'error',
          message: `门户登录被重定向到其他源（${new URL(resp.url).origin}），已判失败；请检查门户地址或改用 https`,
          url: resp.url,
        };
      }
    } catch {
      // 地址解析失败时交给下方 classify 兜底
    }
  } else if (resp.redirected) {
    return { state: 'error', message: '门户登录发生重定向但无法确认最终地址，已判失败' };
  }
  return classify(text, resp.status, resp.url);
}

/**
 * 按门户要求编码密码。
 *
 * 空密码提前原样返回，不能走 base64 分支：`btoa('')` 得到空串，看着一样，
 * 但一旦以后加了别的编码方式（比如 md5），空串就会被编码成非空值提交上去，
 * 反而把「没填密码」变成一个像模像样的错误密码。
 *
 * `unescape(encodeURIComponent(x))` 是标准库里唯一能把 UTF-8 字符串转成
 * 逐字节 Latin-1 的老写法，`btoa` 只吃 Latin-1。密码含中文时不这么转会抛
 * InvalidCharacterError。
 *
 * plain 走 default 分支而不是 case 'plain'：配置里写了没见过的值（旧版本残留、
 * 手改 storage）时按最保守的明文处理，而不是静默失败。
 *
 * @param {string} password 明文密码
 * @param {string} mode 'base64' 编码，其余一律明文
 * @returns {string} 待提交的密码串
 */
function encodePassword(password, mode) {
  if (!password) return password;
  switch (mode) {
    case 'base64':
      return btoa(unescape(encodeURIComponent(password)));
    default:
      return password;
  }
}

/**
 * 从门户响应体里判成败——只能靠文本匹配，没有别的办法。
 *
 * 校园网门户五花八门：有的返回 JSON（`{"result":1}`），有的返回一句中文，
 * 有的干脆 200 + 空 body。判断顺序与后端 `portal.classify_response` 对齐，
 * 顺序本身是有讲究的：
 *
 * - 成功标记放最前：某些门户成功页里也夹着「登录失败」的脚本模板或提示文案，
 *   先匹配失败标记会把成功判成失败；
 * - **凭据被拒排在「已在线」之前**：反过来的话，一次明确的密码错误会被「已在线」
 *   盖住，落到用户手里就成了「账号已在线」；后端为了这一点把「已在线」挪到了
 *   两条凭据失败之后（Dr.COM 的已在线应答长成 `{"result":0,"msg":"您已在线"}`，
 *   又必须排在通用失败标记之前）；
 * - **「已在线」只认完整措辞**：裸的「在线」子串会把「在线客服」「当前在线人数」
 *   「在线时长」这类页面判成已在线；
 * - **`result` 必须带边界**：裸子串 `"result":1` 会命中 `"result":10` / `"result":12`，
 *   那两个是失败；等号写法 `result=1` 同理——不卡边界会把 `result=10` 判成功，
 *   前面不卡边界又会命中 `myresult=1`；`result` 字段存在但不是 1（含 Dr.COM 的 -1）
 *   也一律算失败，否则会掉进最后的兜底分支被判成功；
 * - 兜底那条是**故意宽松**的：2xx/3xx 且没有任何失败标记时记成功。门户文案
 *   改版（比如换了句「认证通过」）时，宁可让它按成功走、由随后的探活复核，
 *   也不要误报失败——探活失败自然会再登录一次，而误报失败会让用户白点。
 *
 * @param {string} text 响应体文本
 * @param {number} status HTTP 状态码
 * @param {string} url 最终响应地址（重定向后），仅失败时带出，方便排查
 * @returns {{state: string, message: string, url?: string}} state ∈
 *   success / already_online / failed / error
 */
function classify(text, status, url) {
  const low = (text || '').toLowerCase();
  const tight = low.replace(/\s+/g, '');
  // 等号写法的 result（有的门户回 `result=1` 而不是 JSON）。成功与失败两侧
  // 都从这一条派生，避免两侧各写一份判定又走岔——只卡成功侧的话，
  // `result=10` 会绕过失败判定掉进末尾的 2xx 兜底，照样判成功。
  //
  // 前导必须落在 `^` / `?` / `&` / `{` 上（与 portal.py 的 _RESULT_EQ_RE 一致）：
  // 只写成「前面不是标识符字符」的话，`obj.result=0` 这类页面内联 JS 会被当成
  // 失败标记，把一次成功登录判成失败。
  const eqResult = /(?:^|[?&{])result\s*=\s*(-?\d+)/.exec(tight);

  if (/"result":\s*1(?![\d])/.test(low)
      || (eqResult && eqResult[1] === '1')
      || tight.includes('"success":true')) {
    return { state: 'success', message: '门户返回成功' };
  }

  if (['密码错误', '密码不正确', 'passworderror', 'wrongpassword', 'invalidpassword']
    .some((token) => low.includes(token))) {
    return { state: 'failed', message: '密码错误或认证失败' };
  }
  if (low.includes('userdeny')) {
    return { state: 'failed', message: '门户拒绝（账号被禁用或凭据无效）' };
  }

  if (['already online', 'already_online', '已在线', '已经在线', '重复登录']
    .some((token) => low.includes(token))) {
    return { state: 'already_online', message: '账号已在线' };
  }

  if (['"result":0', '"success":false', '登录失败', '认证失败']
    .some((token) => tight.includes(token))) {
    return { state: 'failed', message: '门户返回登录失败' };
  }
  if (/"result":\s*(?!1\b)[\d-]+/.test(low)) {
    return { state: 'failed', message: '门户返回登录失败' };
  }
  if (eqResult && eqResult[1] !== '1') {
    return { state: 'failed', message: '门户返回登录失败' };
  }

  if (status >= 200 && status < 400) {
    return { state: 'success', message: `HTTP ${status}，未匹配到失败标记` };
  }
  return { state: 'error', message: `门户返回 HTTP ${status}`, url };
}

async function openPortalForManual(portal) {
  const tab = await chrome.tabs.create({ url: portal, active: true });
  return { state: 'manual', message: '已打开门户，请手动完成认证', tabId: tab.id };
}

/* ------------------------------------------------------------------ 日志 */

async function logEvent(level, stage, message, accountId = null) {
  const settings = await load();
  const { events = [] } = await chrome.storage.local.get(['events']);
  const entry = {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    ts: new Date().toISOString(),
    level,
    stage,
    message,
    accountId,
  };
  const next = [entry, ...events].slice(0, settings.maxEvents);
  await chrome.storage.local.set({ events: next });
}

/* ------------------------------------------------------------------ 主循环 */

/**
 * 本地服务是否可用；可用就把这一轮交给它。
 *
 * 校园网里的 GBK 页面、SRUN 的 challenge/xxtea、CAS 单点登录，扩展自己那套
 * fetch 登录都处理不了，而 Python 侧这些坑全踩过。这里只做「能连上就用」的
 * 探测：连不上（没装、端口不同、服务绑了局域网又没填令牌）就返回 null，
 * 静默回落到扩展实现。
 *
 * 注意 POST 一定要带 Origin 相关的心智模型：service worker 发非 GET 请求时
 * 浏览器会附上 `Origin: chrome-extension://<id>`，服务端为此专门放行了
 * 「扩展来源 + 回环」这一组合，所以默认配置下不需要令牌。
 */
async function checkViaLocalService(
  settings,
  healthTimeoutMs = LOCAL_HEALTH_TIMEOUT_MS,
  checkTimeoutMs = LOCAL_CHECK_TIMEOUT_MS,
) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), healthTimeoutMs);
  try {
    const health = await fetch(`${LOCAL_SERVICE_URL}/api/health`, {
      signal: controller.signal,
      cache: 'no-store',
    });
    if (!health.ok) return null;
    const info = await health.json();
    if (!info || info.ok !== true) return null;
  } catch (e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
  // 这一步也要有自己的超时：上面那个 controller 只覆盖 /api/health，
  // 它对应的 setTimeout 已经在 finally 里被清掉了。
  const checkController = new AbortController();
  const checkTimer = setTimeout(() => checkController.abort(), checkTimeoutMs);
  try {
    const headers = { 'Content-Type': 'application/json' };
    if (settings && settings.apiToken) {
      headers['X-CampusNet-Token'] = settings.apiToken;
    }
    const resp = await fetch(`${LOCAL_SERVICE_URL}/api/check`, {
      method: 'POST',
      headers,
      body: '{}',
      cache: 'no-store',
      signal: checkController.signal,
    });
    // 审查 extension-mobile-4：409 是「监控正在检测中」（server.py 的 /api/check
    // 抢不到 check 锁时回 {ok:false, error:…, checking:true}），不是「服务不可用」。
    // 401（令牌无效）与连接失败才该回落扩展自己的 loginByFetch；409 说明本地服务
    // 已经在跑这一轮，再登录一次就是向同一门户并发双登录。
    if (resp.status === 409) {
      return { busy: true, results: null };
    }
    if (!resp.ok) return null;
    const data = await resp.json();
    if (data && data.checking === true && !Array.isArray(data.results)) {
      return { busy: true, results: null };
    }
    return data && Array.isArray(data.results) ? data : null;
  } catch (e) {
    // 审查 extension-mobile-3：超时（AbortError）意味着 POST 已送达、服务端的
    // handler 不会因客户端断开而中止，这一轮已经由本地服务接手。返回 timedOut
    // 标记让调用方停手，不能回落扩展自己的 loginByFetch（否则同一门户双登录）。
    // 其它错误（连不上、非 JSON 等）仍返回 null，维持「静默回落扩展实现」。
    if (e && e.name === 'AbortError') {
      return { timedOut: true, results: null };
    }
    return null;
  } finally {
    clearTimeout(checkTimer);
  }
}


/** 把门户/探活地址转成主机权限源模式（与 options.js 的 originPatterns 同口径）。 */
function hostOriginPatterns(urls) {
  const out = new Set();
  for (const raw of urls) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'http:' || u.protocol === 'https:') out.add(`${u.protocol}//${u.host}/*`);
    } catch {
      /* 非法地址由设置页校验拦下 */
    }
  }
  return [...out];
}

/**
 * 审查 extension-mobile-3：挑出不能解析成 http/https 源的探测地址。
 * v2.15 及更早的设置页不校验探测地址 scheme，老用户 storage 里可能存着
 * `www.msftconnecttest.com/connecttest.txt` 这类无 scheme 值——hostOriginPatterns
 * 会静默跳过它，缺权限提示也就跟着消失，只剩裸 Failed to fetch。这里显式点名。
 */
function invalidProbeUrls(settings) {
  const raw = settings && settings.probeUrls;
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((url) => {
      if (typeof url !== 'string' || !url.trim()) return true;
      try {
        const u = new URL(url);
        return u.protocol !== 'http:' && u.protocol !== 'https:';
      } catch {
        return true;
      }
    })
    .map((url) => String(url));
}

/**
 * 审查 extension-mobile-1：v2.15.0 起 http/https 从必需主机权限改为可选。
 * 老用户升级后 Chrome 会收回原授权、可选权限不会自动授予，storage 里的门户/探活
 * 地址还在，但 service worker 的跨源 fetch 会被拦成 Failed to fetch。这里按已存
 * 配置核对授权；缺了就返回缺的源，由调用方提示「到设置页重新保存」。
 */
async function missingHostPermissions(settings) {
  if (!chrome.permissions || !chrome.permissions.contains) return [];
  const origins = hostOriginPatterns([settings.portalUrl || '', ...(settings.probeUrls || [])]);
  if (!origins.length) return [];
  try {
    return (await chrome.permissions.contains({ origins })) ? [] : origins;
  } catch {
    return [];
  }
}

async function checkOnce(opts) {
  // 审查 P2-40：popup 的「立即检测」带 force 绕过 enabled 判断（保留 checking 互斥），
  // 定时/开启监控的调用不带参数，行为不变。
  const force = !!(opts && opts.force);
  const settings = await load();
  if ((!settings.enabled && !force) || state.checking) {
    return { skipped: true };
  }

  // 审查 P3-51：本轮探活失败会先把 state.online 置 false；记下上一轮状态，
  // 本地服务全为 skipped/paused/unknown 时沿用而不是误判掉线。
  const prevOnline = state.online;
  state.checking = true;
  setBadge('logging');

  try {
    // 审查 P3-48：saveState 放进 try，写存储失败也能走 finally 复位 checking，
    // 不会让后续每轮都被「检测进行中」互斥挡死。
    await saveState();
    const missingOrigins = await missingHostPermissions(settings);
    const invalidProbes = invalidProbeUrls(settings);
    const permHint = missingOrigins.length
      ? `（缺少主机权限，请到设置页重新保存以授权：${missingOrigins.join('、')}）`
      : '';
    const invalidHint = invalidProbes.length
      ? `（探测地址无效，请修正为 http:// 或 https:// 开头：${invalidProbes.join('、')}）`
      : '';
    const probe = await probeAll(settings.probeUrls);
    state.lastCheckedAt = Date.now();

    if (probe.online) {
      state.online = true;
      state.lastMessage = '网络已放行';
      setBadge('online');
      // 审查 extension-mobile-7：每轮探活成功都写一条「网络已放行」info，默认 1 分钟
      // 间隔约 1440 条/天，maxEvents=200 的环形缓冲几小时就被刷空，掉线前的现场被挤出。
      // 只在状态从非在线转为在线时记一条（prevOnline !== true），持续在线时段只更新 state。
      if (prevOnline !== true) {
        await logEvent('info', 'probe', `网络已放行（${probe.status}）`);
      }
      await saveState();
      return { online: true, probe };
    }

    // 审查 extension-mobile-2：探活失败的结论先不写进 state.online——本轮可能交给
    // 本地服务、最终结论由它给出（busy/undecided 沿用 prevOnline）。提前置 false 并
    // 落盘会让并发轮询/通知读到「掉线」中间态；这里只记探测日志，最终结论出来再写。
    await logEvent('warning', 'probe', `探活失败 ${probe.status} - ${probe.detail}${permHint}${invalidHint}`);

    // 跑着 Python 版就优先交给它：认证逻辑与这些年踩过的坑都在那边。
    // 审查 extension-mobile-2：这一段必须在 !portalUrl 判断之前——设置页明示
    // 「门户地址留空是合法状态（只探活、登录交给本地服务）」，先判 portalUrl
    // 会让只靠 Python 服务登录的用户永远请求不到 /api/check，本地服务没机会
    // 接手。portalUrl 只在走扩展自己的 loginByFetch 前才检查。
    if (settings.useLocalService !== false) {
      const served = await checkViaLocalService(settings);
      if (served && served.timedOut) {
        // 审查 extension-mobile-3：POST 已送达、服务端还在跑这一轮，不能回落
        // 扩展自己的 loginByFetch，否则同一门户会同时收到两份登录。
        state.online = false;
        state.lastMessage = `本地服务检测超时（可能仍在后台执行）：${probe.detail}`;
        setBadge('offline');
        await logEvent('warning', 'service', '本地服务检测超时，本轮不再由扩展重复登录');
        await saveState();
        return { online: false, probe, via: 'local-service', reason: 'timeout' };
      }
      if (served && served.busy) {
        // 审查 extension-mobile-4：本地服务正检测中，本轮由它负责、没有新结论。
        // 沿用上一轮状态（含 null），不回落扩展自己的 loginByFetch。
        state.online = prevOnline;
        state.lastMessage = `本地服务正在检测中，本轮暂无新结论：${probe.detail}`;
        setBadge(prevOnline === true ? 'online' : prevOnline === false ? 'offline' : 'idle');
        await logEvent('info', 'service', '本地服务正在检测中，本轮不回落扩展登录');
        await saveState();
        return { online: prevOnline, via: 'local-service', reason: 'busy' };
      }
      if (served) {
        const results = served.results;
        if (results.length === 0) {
          // 本地服务里一个启用的账号都没有，它这一轮其实什么都没说。
          // 原来这里 `results.length > 0 && …` 恒为 false，于是「还没添加账号」
          // 被显示成「掉线」，日志还写着「本地服务已处理这一轮检测」。
          // 探活确实没放行这个事实保留（此刻才把 state.online 落成 false），
          // 但话得说清楚是「没有账号可查」，不是「本地服务报了掉线」。
          state.online = false;
          state.lastMessage = `探活未放行：${probe.detail}${permHint}；本地服务里没有启用的账号`;
          setBadge('offline');
          await logEvent('warning', 'service', '本地服务没有启用的账号，本轮未做认证');
          await saveState();
          return { online: false, via: 'local-service', results, reason: 'no_accounts' };
        }
        // 审查 P3-51：skipped（match_ssid/match_gateway 不匹配）、paused（手动下线暂停）、
        // unknown（暂停时段 / 门户会话未确认）都不是故障结果，不能参与 allOnline 判定；
        // 否则开启本地服务时徽标会被误刷红，还会触发「校园网已掉线」通知。
        const decisive = results.filter(item => item && !item.skipped
          && item.state !== 'paused' && item.state !== 'unknown');
        const summary = results.map(item => item.message).filter(Boolean).join('；')
          || '本地服务已处理这一轮检测';
        if (!decisive.length) {
          // 全是跳过/暂停/未确认：这一轮没有可判定的在线结论，沿用上一轮状态
          // （包括 null），不判成掉线。
          state.online = prevOnline;
          state.lastMessage = `本地服务本轮无明确结论：${summary}`;
          setBadge(prevOnline === true ? 'online' : prevOnline === false ? 'offline' : 'idle');
          await logEvent('info', 'service', `交给本地服务（无明确结论）：${summary}`);
          await saveState();
          return { online: prevOnline, via: 'local-service', results, reason: 'undecided' };
        }
        const allOnline = decisive.every(item => item.online);
        state.online = allOnline;
        state.lastMessage = summary;
        setBadge(allOnline ? 'online' : 'offline');
        await logEvent(
          allOnline ? 'info' : 'warning',
          'service',
          `交给本地服务：${summary}`,
        );
        await saveState();
        return { online: allOnline, via: 'local-service', results };
      }
    }

    // 审查 extension-mobile-1/3：缺主机权限（跨源 fetch 一律被拦成 Failed to fetch）
    // 或探测地址非法时，探活失败并不能说明「网络掉线」——不落掉线结论、不误发掉线
    // 通知，也不再回落扩展自己的 loginByFetch（同样被拦/必然失败，还会把权限提示
    // 覆盖成裸 Failed to fetch）。沿用上一轮结论，把真正原因留在 lastMessage 里。
    if (missingOrigins.length || invalidProbes.length) {
      state.online = prevOnline;
      state.lastMessage = `探活失败，但本轮不判掉线：${probe.detail}${permHint}${invalidHint}`;
      setBadge(prevOnline === true ? 'online' : prevOnline === false ? 'offline' : 'error');
      await logEvent('warning', 'permission',
        `缺少主机权限或探测地址无效，本轮不判掉线${permHint}${invalidHint}`);
      await saveState();
      return { online: prevOnline, probe, reason: 'missing_permission' };
    }

    // 审查 extension-mobile-2：本地服务没接手（关掉联动或服务不可达）时，探活失败
    // 的结论现在才落盘，最终结论与写盘之间不再有中间态。
    state.online = false;
    state.lastMessage = `未放行：${probe.detail}${permHint}`;
    setBadge('offline');
    await saveState();

    // 这里才轮到扩展自己的 fetch 登录，此时没有门户地址就无事可做。
    if (!settings.portalUrl) {
      await logEvent('warning', 'login', '未配置门户地址，跳过自动登录');
      return { online: false, probe, reason: 'no_portal' };
    }

    let result;
    try {
      result = await loginByFetch(
        settings.portalUrl,
        settings.username,
        settings.password,
        settings.fields || {},
        settings.passwordMode,
      );
    } catch (err) {
      result = { state: 'error', message: String(err && err.message ? err.message : err) };
    }

    await logEvent(
      result.state === 'success' || result.state === 'already_online' ? 'info' : 'error',
      'login',
      `登录结果 ${result.state} - ${result.message}`,
    );

    if (result.state === 'success' || result.state === 'already_online') {
      const confirm = await probeAll(settings.probeUrls);
      state.online = confirm.online;
      state.lastMessage = confirm.online ? '重连成功' : `登录成功但探活仍失败：${confirm.detail}`;
      setBadge(confirm.online ? 'online' : 'offline');
    } else {
      setBadge('error');
      // 审查 extension-mobile-1：失败文案保留权限/地址提示，别把它覆盖成裸
      // Failed to fetch（缺权限时 loginByFetch 抛 TypeError 就是这个字符串）。
      state.lastMessage = `${result.message}${permHint}${invalidHint}`;
    }
    await saveState();
    return { online: state.online, result };
  } catch (err) {
    // 审查 extension-mobile-6：异常路径返回 online:false，持久化状态也要落到 false，
    // 否则徽标 × 与上一轮的 online:true 并存（弹窗绿点、掉线通知全被跳过）。
    state.online = false;
    state.lastMessage = String(err && err.message ? err.message : err);
    setBadge('error');
    try {
      await logEvent('error', 'check', `检测异常: ${state.lastMessage}`);
    } catch {
      /* 存储故障时 logEvent 还会再抛，别让它从 catch 里逃出去 */
    }
    try {
      await saveState();
    } catch {
      /* 写盘同样可能失败；内存里的状态已更新，返回值仍要交出去 */
    }
    return { online: false, error: state.lastMessage };
  } finally {
    state.checking = false;
  }
}

/**
 * 按当前设置重建检测闹钟，返回「监控是否处于启用状态」。
 *
 * 先 clear 再 create 是必须的：periodInMinutes 在创建那一刻就定死了，之后改设置
 * 不会自动生效。原来只在 setEnabled 里建闹钟，于是用户在设置页改完间隔、保存成功、
 * 界面也显示新值，实际仍按旧周期跑——保存动作看起来一切正常，却没有落到调度上。
 */
async function applySchedule() {
  const settings = await load();
  await chrome.alarms.clear('campusnet-check');
  if (!settings.enabled) return false;
  chrome.alarms.create('campusnet-check', {
    periodInMinutes: Math.max(ALARM_MIN_MINUTES, settings.intervalMinutes),
  });
  return true;
}

async function setEnabled(on) {
  await chrome.storage.local.set({ enabled: !!on });
  await applySchedule();
  if (on) {
    await checkOnce();
  } else {
    setBadge('idle');
    state.online = null;
    state.lastMessage = '监控已关闭';
    await saveState();
  }
  return { enabled: !!on };
}

/* ------------------------------------------------------------------ 消息 */

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  // 审查 P3-48：分支里任何一步抛错都必须回包，否则调用方的 send() 永远不 resolve
  // （popup 的按钮一直禁用、选项页轮询卡住）。replied 守卫避免重复回包。
  let replied = false;
  const reply = (payload) => {
    if (replied) return;
    replied = true;
    sendResponse(payload);
  };
  (async () => {
    try {
      switch (msg && msg.type) {
        case 'getState': {
          const settings = await load();
          reply({ ok: true, state, settings, alarms: await chrome.alarms.getAll() });
          return;
        }
        case 'checkNow': {
          // 审查 P2-40：手动检测把 force 透传给 checkOnce
          const result = await checkOnce({ force: !!(msg && msg.force) });
          reply({ ok: true, result, state });
          return;
        }
        case 'setEnabled': {
          const result = await setEnabled(msg.enabled);
          reply({ ok: true, ...result, state });
          return;
        }
        case 'applySchedule': {
          // 设置页改完间隔后调用：改了设置就得重建闹钟，否则新值不生效。
          reply({ ok: true, enabled: await applySchedule() });
          return;
        }
        case 'openPortal': {
          const settings = await load();
          if (!settings.portalUrl) {
            reply({ ok: false, error: '未配置门户地址' });
            return;
          }
          const result = await openPortalForManual(settings.portalUrl);
          reply({ ok: true, result });
          return;
        }
        case 'clearEvents': {
          await chrome.storage.local.set({ events: [] });
          reply({ ok: true });
          return;
        }
        default:
          reply({ ok: false, error: `未知消息 ${msg && msg.type}` });
      }
    } catch (e) {
      reply({ ok: false, error: String((e && e.message) || e) });
    }
  })();
  return true;
});

chrome.runtime.onInstalled.addListener(async (details) => {
  // 只在首次安装时清空。原来不分 reason 一律清空，于是每次扩展自动更新
  // （reason === 'update'）都会把用户攒下的事件日志抹掉——而那正是
  // 「刚才为什么断的」唯一现场，且用户根本没做任何操作。
  if (!details || details.reason === 'install') {
    await chrome.storage.local.set({ events: [] });
  }
  // 审查 extension-mobile-1：更新后旧的可选主机权限被 Chrome 收回，补一条事件提示
  // 用户到设置页重新保存授权（permissions.request 必须在用户手势里，后台不能弹框）。
  if (details && details.reason === 'update') {
    const settings = await load();
    const missing = await missingHostPermissions(settings);
    if (missing.length) {
      await logEvent('warning', 'permission',
        `扩展已更新：缺少访问 ${missing.join('、')} 的主机权限，探活与登录会被浏览器拦截；请到设置页重新保存设置并允许授权`);
    }
    // 审查 extension-mobile-3：旧版本可存下无 scheme 的探测地址，升级时点名提示修正。
    const invalidProbes = invalidProbeUrls(settings);
    if (invalidProbes.length) {
      await logEvent('warning', 'permission',
        `探测地址无效（需以 http:// 或 https:// 开头）：${invalidProbes.join('、')}；请到设置页修正`);
    }
  }
  if (await applySchedule()) {
    await checkOnce();
  } else {
    setBadge('idle');
  }
});

chrome.runtime.onStartup.addListener(async () => {
  await applySchedule();
});

async function notifyOffline(message) {
  try {
    await chrome.notifications.create({
      type: 'basic',
      iconUrl: chrome.runtime.getURL('icons/icon128.png'),
      title: '校园网已掉线',
      message,
    });
  } catch {
    // 通知失败不影响主流程
  }
}

/**
 * 只在「刚刚掉线」那一刻通知一次（上一轮还在线、这一轮掉线），避免每轮都弹。
 * 判据就是前后两轮的 online 之差，不需要额外的「已通知」标志——曾经有一个
 * `state.notified`，只写不读，只会让人以为去重是靠它做的。
 */
async function notifyOnTransition(previousOnline, currentOnline, message) {
  if (currentOnline === false && previousOnline !== false) {
    await notifyOffline(message);
    return true;
  }
  return false;
}

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== 'campusnet-check') return;

  // 必须先 await load()。state 是模块级变量，MV3 的 service worker 空闲约 30 秒
  // 就被回收，下一次 alarm 触发时它已经回到初值（online: null）——而 load()
  // 会把上次持久化的状态读回来。原来这里直接读 state.online，拿到的是 null，
  // 而 null !== false 恒成立，于是**只要当前是掉线，每一轮都再弹一次通知**，
  // 「只在首次掉线时通知」整个失效，用户被反复轰炸。
  await load();
  const before = state.online;
  // 审查 extension-mobile-2：本轮被互斥跳过（已有检测在跑）时没有新结论，不能拿
  // 进行中那一轮的中间态去判「刚刚掉线」并弹通知。
  const r = await checkOnce();
  if (r && r.skipped) return;
  // 审查 extension-mobile-1：缺主机权限/探测地址非法导致的探活失败不是掉线结论，
  // 不能拿它弹「校园网已掉线」（state.online 已沿用上一轮，这里再兜一层）。
  if (r && r.reason === 'missing_permission') return;
  await notifyOnTransition(before, state.online, state.lastMessage);
  await saveState();
});

chrome.notifications.onClicked.addListener(async () => {
  const settings = await load();
  if (settings.portalUrl) {
    await openPortalForManual(settings.portalUrl);
  }
});
