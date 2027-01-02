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

/**
 * 审查 extension-mobile-1：默认探测地址（与后端 probe.DEFAULT_PROBES 同口径）。
 * 只有这些地址做 canary 正文校验；用户自定义的探测地址只判门户页特征。
 */
const DEFAULT_PROBE_URLS = new Set([
  'http://www.msftconnecttest.com/connecttest.txt',
  'http://connectivitycheck.gstatic.com/generate_204',
]);

/** 默认探针放行时应命中的正文（与后端 probe.ONLINE_MARKERS 对齐）。 */
const PROBE_ONLINE_MARKERS = ['microsoft connect test', 'microsoft ncsi'];

/** 门户页常见特征（与后端 probe.PORTAL_BODY_MARKERS 对齐，命中即判未放行）。 */
const PROBE_PORTAL_BODY_MARKERS = [
  'eportal',
  'srun_portal',
  'drcom',
  'captive',
  'portal/login',
  '请登录',
  '上网登录',
  '用户认证',
  '网络认证',
];

/** 门户地址特征 token（与后端 probe.is_portal_url 对齐）。 */
const PROBE_PORTAL_URL_TOKENS = ['login', 'eportal', 'portal', 'auth', 'logon', 'drcom'];

/** 跟随跳转的最大层数（与后端 probe.MAX_REDIRECTS 对齐）。 */
const PROBE_MAX_REDIRECTS = 5;

/**
 * 审查 extension-mobile-3：凭据被门户拒绝后的冷却时长，与后端
 * monitor.CREDENTIAL_BACKOFF_SECONDS（600 秒）对齐。默认 1 分钟间隔下，
 * 不冷却就会拿同一份错密码反复提交——有些学校 5 次就锁号。
 */
const CREDENTIAL_BACKOFF_MS = 600 * 1000;

/**
 * 「凭据被拒」的判定词（与后端 portal._CREDENTIAL_FAILURE_HINTS 对齐）。
 * 末尾几条覆盖 classify 把 userdeny 翻成的人话文案（门户拒绝/账号被禁用/凭据无效）。
 */
const CREDENTIAL_FAILURE_HINTS = [
  '密码错误',
  '密码不正确',
  'passworderror',
  'wrongpassword',
  'invalidpassword',
  'userdeny',
  '用户名不存在',
  '账号不存在',
  '账号或密码错误',
  'ac认证失败',
  '门户拒绝',
  '账号被禁用',
  '凭据无效',
];

/** 改这些设置项后要清掉凭据冷却：用户改对密码后应立刻可以重试。 */
const CREDENTIAL_SETTING_KEYS = [
  'portalUrl',
  'username',
  'password',
  'fields',
  'passwordMode',
  'extraFieldsRaw',
];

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
  // 审查 extension-mobile-3：凭据失败冷却的截止时刻（毫秒时间戳，0 = 未冷却）。
  credentialBackoffUntil: 0,
  // 审查 extension-mobile-6：上一轮探活失败的签名与本地服务日志键，用于事件去重。
  // 都随 saveState 持久化，service worker 被回收后重建也不会重复刷同一条。
  lastProbeFailure: '',
  lastServiceLog: '',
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

/** 审查 extension-mobile-1：与后端 probe.is_portal_url 同口径判断跳转目标是否门户。 */
function probeIsPortalUrl(url) {
  const lowered = String(url || '').toLowerCase();
  return PROBE_PORTAL_URL_TOKENS.some((token) => lowered.includes(token));
}

/** 与后端 probe.looks_like_portal_body 同口径：正文是否是门户/认证页。 */
function probeLooksLikePortalBody(text) {
  if (!text) return false;
  const low = String(text).toLowerCase();
  return PROBE_PORTAL_BODY_MARKERS.some((marker) => low.includes(marker));
}

/** 与后端 probe._canary_matches 同口径：默认探针的正文是不是预期内容。 */
function probeCanaryMatches(body, url, status) {
  const lowered = String(body || '').trim().toLowerCase();
  if (lowered) return PROBE_ONLINE_MARKERS.some((marker) => lowered.includes(marker));
  return status === 204 || String(url || '').toLowerCase().includes('generate_204');
}

/**
 * 审查 extension-mobile-1：探活判定与后端 probe.probe 对齐。
 *
 * 只看 resp.ok/status 会出两类错：
 *   - 门户/透明代理回 200 登录页或 200 空页：旧代码照样判在线（掉线报在线，
 *     badge 变绿永不触发登录，还跳过本地服务兜底）；
 *   - 正常 http→https 302：旧代码 redirect:'manual' 下跨域拿到读不到 Location 的
 *     opaqueredirect，一律判 redirected（掉线）——后端明确视其为放行。
 *
 * 现在：允许跟跳，只有跳到门户目标才算未放行；200 读正文，命中门户特征判
 * portal_page，默认探针再核对 canary 正文（空正文只对 204/generate_204 放行）；
 * 自定义探针只做门户页特征判定（与后端一致，不卡正文）。
 *
 * 审查 extension-mobile-2：redirect:'follow' 由浏览器在 fetch 内部跟跳，而 Chrome
 * 的 host 权限按 scheme+host+port 授予——跳转目标（典型是默认探针 http→https）
 * 没有被授权时，fetch 直接抛 TypeError: Failed to fetch，真实 Chrome 里下面这段
 * 3xx 分支不会被走到（能跟的由浏览器吞掉，不能跟的抛错）。所以：
 *   - options.js / popup.js 的 originPatterns 对每个 host 同时申请 http 与 https
 *     两种源，background 的 hostOriginPatterns 同口径核对缺权限；
 *   - catch 里对 TypeError 的 detail 点明「可能缺少主机权限或重定向目标源未授权」，
 *     不让人把这句挂到「网络掉线」上。跳转到未授权的第三方源仍是已知限制。
 *
 * @param {string} url 探测地址
 * @param {number} timeoutMs 单次请求超时
 * @param {number} depth 已跟随的跳转层数
 * @param {boolean|undefined} canary 是否默认探针（顶层判一次并随跳转带下去）
 */
async function probeOnce(url, timeoutMs = 5000, depth = 0, canary = undefined) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const canaryProbe = canary === undefined ? DEFAULT_PROBE_URLS.has(url) : canary;
  try {
    const resp = await fetch(url, {
      method: 'GET',
      // 与后端 probe 对齐：默认跟跳，只有跳到门户才判未放行。
      redirect: 'follow',
      cache: 'no-store',
      signal: controller.signal,
    });
    // 兜底：mock/旧环境给出 opaqueredirect 时读不到跳转目标，只能判未放行。
    if (resp.type === 'opaqueredirect') {
      return {
        online: false,
        status: 'redirected',
        detail: `${url} 被重定向（未放行）`,
      };
    }
    // 302 不等于掉线（后端 probe.py 的注释）：跳到门户才是未放行，
    // 跳到非门户目标（如 http→https）继续跟，最多 PROBE_MAX_REDIRECTS 层。
    if ([301, 302, 303, 307, 308].includes(resp.status)) {
      const rawLoc = resp.headers && resp.headers.get ? (resp.headers.get('location') || '') : '';
      if (!rawLoc) {
        return { online: false, status: 'http_error', detail: `HTTP ${resp.status}` };
      }
      let absLoc = rawLoc;
      try {
        absLoc = new URL(rawLoc, url).toString();
      } catch {
        /* 相对地址解析失败时按原值判断 */
      }
      if (probeIsPortalUrl(absLoc)) {
        return { online: false, status: 'redirected', detail: `HTTP ${resp.status} -> ${absLoc}` };
      }
      if (depth >= PROBE_MAX_REDIRECTS) {
        return {
          online: false,
          status: 'redirect_loop',
          detail: `跳转超过 ${PROBE_MAX_REDIRECTS} 层，判定为跳转环`,
        };
      }
      const followed = await probeOnce(absLoc, timeoutMs, depth + 1, canaryProbe);
      if (followed.online) {
        return { online: true, status: 'redirected_ok', detail: `HTTP ${resp.status} -> ${absLoc}` };
      }
      return followed;
    }
    if (resp.ok || resp.status === 200 || resp.status === 204) {
      let body = '';
      if (typeof resp.text === 'function') {
        try {
          body = await resp.text();
        } catch {
          body = '';
        }
      }
      const finalUrl = resp.url || url;
      // 审查 review8 extension-mobile-1（对齐后端 probe.py 的 review7 login-protocols-3）：
      // 只有真的发生了重定向（resp.redirected，或最终地址与请求地址不同）才按 URL 判门户页。
      // 自定义探测地址自身含 portal/auth/login 等字样时（如 detectportal.firefox.com/success.txt、
      // 校内 /portal/ 探针），未跳转的正常 200 响应不能再被 URL 特征恒判 portal_page；
      // 正文门户特征判定保留（200 直接吐登录页仍判未放行）。
      // 审查 review9 extension-mobile-2：resp.url 是浏览器按 WHATWG URL 规范化后的地址
      // （主机名小写、显式默认端口 :80/:443 省略），配置里的 url 是设置页原样保存的字符串。
      // 直接拿原始串全等比较，会把「大写主机名 / 显式 :80」的未重定向 200 误判为 redirected，
      // 再因路径含 portal 字样被判 portal_page。改为两边先规范化（去 hash）再比较。
      let normUrl = '';
      try {
        const parsed = new URL(url);
        parsed.hash = '';
        normUrl = parsed.href;
      } catch {
        /* 非法配置地址：不做字符串推断，只看 resp.redirected */
      }
      let finalCanon = finalUrl;
      try {
        const parsedFinal = new URL(finalUrl);
        parsedFinal.hash = '';
        finalCanon = parsedFinal.href;
      } catch {
        /* 解析失败保留原值 */
      }
      const isRedirected = !!resp.redirected
        || (finalCanon !== '' && normUrl !== '' && finalCanon !== normUrl);
      if ((isRedirected && probeIsPortalUrl(finalUrl)) || probeLooksLikePortalBody(body)) {
        return { online: false, status: 'portal_page', detail: `HTTP ${resp.status} 但返回了门户页` };
      }
      // 默认探针核对正文（RFC 8952 canary）：200 空页/劫持页不判在线（后端 captive_unknown）。
      // 自定义探针只做门户页特征判定，不卡正文（用户自定义地址的期望正文我们不知道）。
      if ((canaryProbe || DEFAULT_PROBE_URLS.has(finalUrl))
        && !probeCanaryMatches(body, finalUrl, resp.status)) {
        return {
          online: false,
          status: 'captive_unknown',
          detail: `HTTP ${resp.status} 但正文不是探针预期内容`,
        };
      }
      return { online: true, status: 'online', detail: `HTTP ${resp.status}` };
    }
    return { online: false, status: 'http_error', detail: `HTTP ${resp.status}` };
  } catch (err) {
    const aborted = err && err.name === 'AbortError';
    const rawMessage = String(err && err.message ? err.message : err);
    // 审查 extension-mobile-2：TypeError 多半是浏览器侧拦下的——该地址没授权，或
    // redirect:'follow' 的目标源（如 http→https 的另一 scheme、别的 host）未授权。
    // 这不是「网络掉线」，detail 里点明，避免用户被 Failed to fetch 带偏。
    const authHint = err && err.name === 'TypeError'
      ? '（可能缺少该地址或其重定向目标的主机权限：请在设置页重新保存设置，'
        + '允许访问 http 与 https 两种源）'
      : '';
    return {
      online: false,
      status: aborted ? 'timeout' : 'error',
      detail: aborted ? '探测超时' : `${rawMessage}${authHint}`,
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
 * 审查 extension-mobile-3：登录结果消息是否属于「凭据被门户拒绝」。
 * 这类失败重试不会改结果，应进入冷却而不是每分钟重登（与后端 terminal 标记同义）。
 */
function isCredentialFailure(message) {
  const low = String(message || '').toLowerCase();
  return CREDENTIAL_FAILURE_HINTS.some((hint) => low.includes(hint.toLowerCase()));
}

/* ---------------------------------------------------- 可见文本（审查 extension-mobile-1） */

/**
 * 审查 extension-mobile-1：与后端 portal._page_visible_text 同口径的页面可见文案。
 * 先剥 HTML 注释、<script>/<style> 整块与普通标签，再还原 HTML 实体。成功页内联
 * 脚本里的 msgMap / i18n 常同时写着「密码错误」「登录成功」，那只是模板文案，
 * 不是门户对这次登录的表态——不能拿它判成败。
 */
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;
const HTML_SCRIPT_STYLE_RE = /<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;
const HTML_TAG_RE = /<[^>]+>/g;
const HTML_ENTITY_MAP = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' };

function decodeHtmlEntities(text) {
  return String(text).replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, code) => {
    const lower = String(code).toLowerCase();
    if (lower.startsWith('#x')) {
      const cp = parseInt(lower.slice(2), 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
    }
    if (lower.startsWith('#')) {
      const cp = parseInt(lower.slice(1), 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : match;
    }
    return Object.prototype.hasOwnProperty.call(HTML_ENTITY_MAP, lower)
      ? HTML_ENTITY_MAP[lower]
      : match;
  });
}

function pageVisibleText(text) {
  let out = String(text == null ? '' : text);
  out = out.replace(HTML_COMMENT_RE, ' ');
  out = out.replace(HTML_SCRIPT_STYLE_RE, ' ');
  out = out.replace(HTML_TAG_RE, ' ');
  return decodeHtmlEntities(out);
}

/** 审查 extension-mobile-1：与后端 portal.ALREADY_AUTH_URL_MARKERS 对齐。 */
const ALREADY_AUTH_URL_MARKERS = [
  'srun_portal_success',
  'portal_success',
  'success.html',
  '/success',
];

function looksAlreadyAuthenticated(url) {
  const low = String(url || '').toLowerCase();
  return ALREADY_AUTH_URL_MARKERS.some((marker) => low.includes(marker));
}

/** 与后端 portal._SPA_SHELL_TEXTS 对齐：可见文案只剩加载占位的 SPA 空壳页。 */
const SPA_SHELL_TEXTS = [
  'loading',
  'loading...',
  'loading…',
  '加载中',
  '加载中...',
  '加载中…',
  '请稍候',
  '请稍候...',
  '请稍候…',
];

/**
 * 审查 extension-mobile-5：与后端 portal._ALREADY_ONLINE_MARKERS 对齐的短语级词表。
 * 裸「已在线」会把「已在线时长 02:13:45」「当前已在线设备数」这类普通页面文案
 * 误判成账号已在线；只认完整短语。
 */
const ALREADY_ONLINE_MARKERS = [
  'already online',
  'already_online',
  '已经在线',
  '您已在线',
  '账号已在线',
  '重复登录',
];

/** 与后端 portal._VISIBLE_SUCCESS_WORDS 对齐：可见文案里已经出现成功措辞。 */
const VISIBLE_SUCCESS_WORDS = [
  '登录成功',
  '登陆成功',
  '认证成功',
  // 审查 review8 login-protocols-2（review9 extension-mobile-1 补同步）：成功页可见文案
  // 只写「成功」时，内联脚本的 msgMap（「成功」+「密码错误」）同样不能把页面判成凭据失败终态。
  '成功',
  'login success',
  'login_ok',
  'already_authenticated',
  ...ALREADY_ONLINE_MARKERS,
];

/** 与后端 portal._VISIBLE_LOGIN_HINTS 对齐：可见线索表明这仍是登录页/门户页。 */
const VISIBLE_LOGIN_HINTS = [
  '登录',
  '登陆',
  '密码',
  '用户名',
  '账号',
  'login',
  'log in',
  'sign in',
  'username',
  'account',
];

/** 页面上还留着 PASSWORD 输入框 → 看起来仍是登录表单（与后端 classify_response 同口径）。 */
const LOGIN_PASSWORD_INPUT_RE = /<input\b[^>]*\btype\s*=\s*["']?password/i;

/**
 * 审查 review10 extension-mobile-1（与后端 portal._VISIBLE_NON_CREDENTIAL_FAILURE_PHRASES 逐条对齐）：
 * 可见文本里的「非凭据失败」完整结论短语。门户在验证码错误 / 系统繁忙 / 会话过期重渲染
 * 登录页 / 正在跳转等待时回显的页面，内联脚本常带成对的错误文案表（msgMap / errMap
 * 里同时写着「成功」「密码错误」）；这类页面绝不能把脚本原文里的终态凭据 token 当成本次
 * 登录的结论，否则会被误判成密码错误终态并进入 600 秒凭据冷却。
 *
 * 审查 review9 曾用「验证码」「跳转」「刷新」「稍后」这些宽泛单词做整页级否决，而旧式
 * ASP/JSP 门户的登录表单本身就带可见静态标签「验证码：」、页脚「若未跳转请刷新」——那把
 * <script>alert('密码错误')</script> 这类终态判掉了（后端同输入 terminal=true，见
 * test_review9_g1.py::test_lp2_captcha_label_with_alert_wrong_pass_is_terminal）。这里只认
 * 完整结论短语，与 portal.py 的 _VISIBLE_NON_CREDENTIAL_FAILURE_PHRASES 逐条一致。
 */
const NON_CREDENTIAL_FAILURE_HINTS = [
  '验证码错误',
  '验证码不正确',
  '验证码已过期',
  '验证码过期',
  '校验码错误',
  '校验码不正确',
  '系统繁忙',
  '服务器繁忙',
  '系统异常',
  '服务异常',
  '系统维护',
  '系统升级中',
  '请稍后再试',
  '请稍候再试',
  '请稍后重试',
  '请稍候重试',
  '操作频繁',
  '操作过于频繁',
  '操作太频繁',
  '请求过于频繁',
  '访问过于频繁',
  '会话已过期',
  '会话过期',
  '登录已过期',
  '登录超时',
  '网络异常',
  '网络超时',
  '连接超时',
  '服务不可用',
  '正在跳转',
];

/**
 * 成对键值文案表里「key: "值"」的值位置（审查 review9 extension-mobile-1，对齐 portal.py
 * 的 _RAW_MAP_VALUE_RE）：`{1:"成功",2:"密码错误"}`、`err:"密码错误"` 这类取值只是文案表
 * 条目，不是门户对本次登录的表态。
 */
const RAW_MAP_VALUE_RE = /(?:[{},;]|^)\s*(?:["']([^"']{1,40})["']|([A-Za-z_$][\w$.-]{0,40}|\d{1,5}))\s*[:：]\s*["']?\s*$/;

/** 只有明确的提示字段名（msg / error_msg 等）才按提示语上下文放行（对齐 portal._RAW_PROMPT_KEYS）。 */
const RAW_PROMPT_KEYS = [
  'msg',
  'msga',
  'message',
  'error_msg',
  'errmsg',
  'errormsg',
  'tip',
  'showmsg',
  'alertmsg',
];

/**
 * 原文里的终态凭据标记是否出现在「提示语」上下文（对齐 portal.py 的 _raw_*_prompt）。
 * 只认提示语形式的出现：alert('密码错误')、layer.msg(...)、Msg=... 等；紧随成对键值的
 * 「key: "值"」取值位置（文案表 / error map）的出现不算——只有 msg / error_msg 这类
 * 明确的提示字段名例外。
 */
function rawPasswordPromptHit(marker, rawLow) {
  const m = String(marker || '').toLowerCase();
  if (!m || !rawLow.includes(m)) return false;
  let start = 0;
  for (;;) {
    const idx = rawLow.indexOf(m, start);
    if (idx < 0) return false;
    start = idx + m.length;
    const window = rawLow.slice(Math.max(0, idx - 80), idx);
    const hit = RAW_MAP_VALUE_RE.exec(window);
    if (hit === null) return true;
    const key = String(hit[1] || hit[2] || '').trim().toLowerCase();
    if (RAW_PROMPT_KEYS.includes(key)) return true;
  }
}

/**
 * 审查 review7 login-protocols-2（与后端 portal._success_evident 同口径搬进扩展）：
 * 正文/可见文本/URL 是否已经出现「登录成功」证据。只在看起来像成功页时禁用终态凭据
 * 标记的原文回退：成功页内联脚本的 msgMap 常同时写着「登录成功」与「密码错误」，
 * 而老式 ASP/JSP 门户会把错误提示写在 <script>alert('密码错误')</script> 里、可见
 * DOM 仍是登录表单（非空、不是 SPA 空壳），那种要能按原文判出凭据失败。
 */
function classifySuccessEvident(low, rawLow, rawTight, url, eqResult) {
  if (looksAlreadyAuthenticated(url)) return true;
  if (/"result":\s*1(?![\d])/.test(rawLow)) return true;
  if (eqResult && eqResult[1] === '1') return true;
  if (rawTight.includes('success":true')) return true;
  return VISIBLE_SUCCESS_WORDS.some((word) => low.includes(word));
}

/**
 * 从门户响应体里判成败——只能靠文本匹配，没有别的办法。
 *
 * 校园网门户五花八门：有的返回 JSON（`{"result":1}`），有的返回一句中文，
 * 有的干脆 200 + 空 body。判断顺序与后端 `portal.classify_response` 对齐，
 * 顺序本身是有讲究的：
 *
 * - **文案标记（凭据失败、通用失败、已在线、成功标记）只在可见文本上匹配，
 *   SPA 空壳才回退原文（审查 extension-mobile-1，对齐后端 P2-20/fix-regressions-1）**：
 *   成功页内联脚本的 msgMap/i18n 常同时写着「密码错误」「登录成功」，按整段原文
 *   匹配会把真成功判成凭据被拒、写进 600 秒冷却；反过来，SPA 失败页的提示只写在
 *   `<script>` i18n 里、可见 DOM 是空的（loading/加载中/请稍候占位），这时必须回退
 *   原文才能认出失败。result 字段规则（`"result":1` / `result=1`）仍看原文。
 * - **凭据失败（密码错误/userdeny/账号不存在等）排在最前（审查 extension-mobile-2，
 *   对齐后端 P2-19）**：门户常把上一次的 SPA 模板（含 `"success":true` / `result=1`）
 *   连同「密码错误」一起回显；先看成功标记会把明确的错密码判成 success，
 *   日志记「登录成功」并走「登录成功但探活仍失败」，真实原因被掩盖。
 *   「账号或密码错误」「用户名不存在」「账号不存在」「账号被禁用」「ac认证失败」
 *   这类账号维度的拒绝同属凭据失败（审查 extension-mobile-6），带 terminal: true。
 * - 成功标记紧随其后：某些门户成功页里也夹着「登录失败」的脚本模板或提示文案，
 *   先匹配通用失败标记会把成功判成失败（后端同样把通用失败标记放在成功之后）；
 * - **凭据被拒排在「已在线」之前**：反过来的话，一次明确的密码错误会被「已在线」
 *   盖住，落到用户手里就成了「账号已在线」；后端为了这一点把「已在线」挪到了
 *   凭据失败之后（Dr.COM 的已在线应答长成 `{"result":0,"msg":"您已在线"}`，
 *   又必须排在通用失败标记之前）；
 * - **「已在线」只认完整短语**（审查 extension-mobile-5，与后端
 *   portal._ALREADY_ONLINE_MARKERS 对齐）：裸的「在线」/「已在线」子串会把
 *   「在线客服」「已在线时长」「当前已在线设备数」这类页面判成已在线；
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
 * @returns {{state: string, message: string, url?: string, terminal: boolean}} state ∈
 *   success / already_online / failed / error；terminal 为 true 表示凭据被门户
 *   拒绝、重试不会改结果（checkOnce 据此进 600 秒冷却）
 */
function classify(text, status, url) {
  const raw = String(text == null ? '' : text);
  const visible = pageVisibleText(raw);
  const low = visible.toLowerCase();
  const tight = low.replace(/\s+/g, '');
  const rawLow = raw.toLowerCase();
  const rawTight = rawLow.replace(/\s+/g, '');
  const visibleStripped = low.trim();
  // 审查 extension-mobile-1：与后端 portal.classify_response 同口径——文案标记只在
  // 可见文本上匹配（<script>/<style>/注释/标签里的提示串不算门户表态）；只有可见文本
  // 为空或只是 SPA 加载占位空壳、且 URL 不是登录成功页时，才回退到原文匹配（SPA
  // 失败页的提示常常只写在 <script> i18n 文案里，可见 DOM 还是空的）。
  const allowRawMarkers = (visibleStripped === '' || SPA_SHELL_TEXTS.includes(visibleStripped))
    && !looksAlreadyAuthenticated(url);
  const markerHit = (marker) => low.includes(marker) || (allowRawMarkers && rawLow.includes(marker));
  // 等号写法的 result（有的门户回 `result=1` 而不是 JSON）。成功与失败两侧
  // 都从这一条派生，避免两侧各写一份判定又走岔——只卡成功侧的话，
  // `result=10` 会绕过失败判定掉进末尾的 2xx 兜底，照样判成功。
  //
  // 前导必须落在 `^` / `?` / `&` / `{` 上（与 portal.py 的 _RESULT_EQ_RE 一致）：
  // 只写成「前面不是标识符字符」的话，`obj.result=0` 这类页面内联 JS 会被当成
  // 失败标记，把一次成功登录判成失败。result 字段规则仍看原文（与后端一致）。
  const eqResult = /(?:^|[?&{])result\s*=\s*(-?\d+)/.exec(rawTight);

  // 审查 review7 login-protocols-2（与后端 portal._success_evident 同口径）：
  // 老式 ASP/JSP 门户把「密码错误」写在 <script>alert('密码错误')</script> 里，返回的
  // 可见文本却是登录表单（非空、不是 SPA 空壳）。可见文本不是空壳时，终态凭据标记
  // 仍允许看原文——只在「看起来已是成功页」时禁用，避免成功页内联脚本的 msgMap
  // （同时含「登录成功」「密码错误」）把正确登录判成凭据失败。
  const successEvident = classifySuccessEvident(low, rawLow, rawTight, url, eqResult);
  const credentialRawOk = !allowRawMarkers
    && !successEvident
    // 审查 review10 extension-mobile-1（对齐 portal.py 的 _VISIBLE_NON_CREDENTIAL_FAILURE_PHRASES）：
    // 可见文本已给出「非凭据失败」完整结论短语（验证码错误、系统繁忙、正在跳转…）时
    // 不启用原文终态回退；单独的静态标签「验证码：」/ 页脚「若未跳转请刷新」不算。
    && !NON_CREDENTIAL_FAILURE_HINTS.some((phrase) => low.includes(phrase))
    && (probeIsPortalUrl(url)
      || VISIBLE_LOGIN_HINTS.some((hint) => low.includes(hint))
      || LOGIN_PASSWORD_INPUT_RE.test(raw));
  // 审查 review9 extension-mobile-1（对齐 portal.py:1216-1222）：原文回退只认提示语上下文，
  // 排除成对文案表（msgMap={1:"成功",2:"密码错误"}）里的取值位置。
  const credentialHit = (marker) => markerHit(marker)
    || (credentialRawOk && rawPasswordPromptHit(marker, rawLow));

  // 凭据失败必须排在成功标记之前（审查 extension-mobile-2，对齐 portal.py 的 P2-19）。
  if (['密码错误', '密码不正确', 'passworderror', 'wrongpassword', 'invalidpassword',
    '账号或密码错误'].some(credentialHit)) {
    return { state: 'failed', message: '密码错误或认证失败', terminal: true };
  }
  if (low.includes('userdeny') || credentialHit('userdeny')) {
    return { state: 'failed', message: '门户拒绝（账号被禁用或凭据无效）', terminal: true };
  }
  // 审查 extension-mobile-6：账号维度的凭据失败（账号被禁用、ac 认证失败、用户名/账号
  // 不存在）重试同样不会改结果，与密码错误同义。原先它们或被改写成通用「门户返回
  // 登录失败」（原话丢失，isCredentialFailure 匹配不到），或掉进 2xx 兜底判 success；
  // 现在统一返回凭据被拒的文案并带 terminal: true，checkOnce 据此进 600 秒冷却。
  if (['账号被禁用', '账号已被禁用'].some(credentialHit)) {
    return { state: 'failed', message: '门户拒绝（账号被禁用或凭据无效）', terminal: true };
  }
  if (credentialHit('ac认证失败')) {
    return { state: 'failed', message: '凭据被门户拒绝（ac认证失败）', terminal: true };
  }
  if (['用户名不存在', '账号不存在'].some(credentialHit)) {
    return {
      state: 'failed',
      message: '凭据被门户拒绝（用户名不存在或账号不存在）',
      terminal: true,
    };
  }

  // 成功标记同样“可见文本为主，SPA 空壳才回退原文”：纯 JSON 响应剥完标签与原文
  // 一致；失败页内联脚本里的 success 模板串不能盖过页面上明写的失败文案。
  if (/"result":\s*1(?![\d])/.test(tight)
      || (eqResult && eqResult[1] === '1')
      || tight.includes('success":true')
      || (allowRawMarkers && (/"result":\s*1(?![\d])/.test(rawTight)
        || rawTight.includes('success":true')))) {
    return { state: 'success', message: '门户返回成功', terminal: false };
  }

  // 审查 extension-mobile-5：与后端 portal._ALREADY_ONLINE_MARKERS 对齐的短语级词表。
  // 裸「已在线」会把「已在线时长 02:13:45」「当前已在线设备数」这类普通页面文案
  // 误判成账号已在线；只认完整短语。
  if (ALREADY_ONLINE_MARKERS.some((token) => markerHit(token))) {
    return { state: 'already_online', message: '账号已在线', terminal: false };
  }

  if (rawTight.includes('"result":0') || rawTight.includes('"success":false')) {
    return { state: 'failed', message: '门户返回登录失败', terminal: false };
  }
  if (markerHit('登录失败') || markerHit('认证失败')) {
    return { state: 'failed', message: '门户返回登录失败', terminal: false };
  }
  if (/"result":\s*(?!1\b)[\d-]+/.test(rawLow)) {
    return { state: 'failed', message: '门户返回登录失败', terminal: false };
  }
  if (eqResult && eqResult[1] !== '1') {
    return { state: 'failed', message: '门户返回登录失败', terminal: false };
  }

  // 审查 review8 extension-mobile-3：与后端 portal.classify_response（portal.py:1073-1081）
  // 对齐的两条 URL 终局规则。原先这里直接掉进 2xx 兜底判 success，门户对登录 POST
  // 静默回显登录页（200 且不带「密码错误」等失败文案）时会被记成「登录结果 success」，
  // 真实原因（仍停留在登录页）被掩盖。顺序同后端：
  //   1) 先认「跳到了登录成功页」——成功页 URL 常带 portal/login 字样
  //      （srun_portal_success / login/success.html），先判门户会把正确登录判失败；
  //   2) 再判「提交后仍停留在门户/登录页」（含空 body 200、回显登录表单等）判 failed；
  //   3) 最后才是 2xx/3xx 兜底成功。
  if (looksAlreadyAuthenticated(url)) {
    return { state: 'success', message: '门户跳转到登录成功页', url, terminal: false };
  }
  if (probeIsPortalUrl(url)
      && [200, 301, 302, 303, 307, 308, 401, 403].includes(status)) {
    return { state: 'failed', message: '提交后仍停留在登录页', url, terminal: false };
  }

  if (status >= 200 && status < 400) {
    return { state: 'success', message: `HTTP ${status}，未匹配到失败标记`, terminal: false };
  }
  return { state: 'error', message: `门户返回 HTTP ${status}`, url, terminal: false };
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


/**
 * 把门户/探活地址转成主机权限源模式（与 options.js / popup.js 的 originPatterns 同口径）。
 *
 * 审查 extension-mobile-2：Chrome 的 host 权限按 scheme+host+port 授予；探活又是
 * redirect:'follow'，默认探针 http://www.msftconnecttest.com/connecttest.txt 常见
 * 一跳就是 http→https 同主机。只按配置 URL 的 scheme 生成源时，另一个 scheme 没被
 * 授权，跟跳会被浏览器拦成 TypeError: Failed to fetch（真掉线也长这样）。这里对每个
 * host 同时给出 http 与 https 两种源，申请与核对都覆盖跳转目标。
 */
function hostOriginPatterns(urls) {
  const out = new Set();
  for (const raw of urls) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        out.add(`http://${u.host}/*`);
        out.add(`https://${u.host}/*`);
      }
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

/**
 * 审查 extension-mobile-3：本地服务结果的事件去重键（同语义跨轮不变）。
 *
 * 后端结果里的 message 常带每轮都变的倒计时——quiet_hours「暂停时段（22:00-07:00）
 * 内不自动登录，约 597 分钟后恢复」、paused「手动下线暂停中（597 秒后恢复检测）」——
 * 另有 elapsed / defer_seconds 等每轮必变的数值。旧实现拿 message 拼 summary 当 key，
 * 静默时段每轮都写一条新事件（8 小时≈480 条 > maxEvents=200），把环形缓冲刷空。
 * 这里只取「状态/原因/账号集合」这类结构化字段；老版本地服务或测试桩只给 message
 * 时，把数字（倒计时、时长）统一归一成 # 再入键。
 */
function serviceResultKey(item) {
  if (!item || typeof item !== 'object') return String(item == null ? '' : item);
  const id = item.account_id === undefined || item.account_id === null
    ? ''
    : String(item.account_id);
  const state = item.state ? String(item.state) : '';
  const reason = item.reason ? String(item.reason) : '';
  if (id || state || reason) {
    return `${id}|${state}|${reason}|${item.skipped ? 1 : 0}`;
  }
  return String(item.message || '').replace(/\d+/g, '#');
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
      // 审查 extension-mobile-6：探活恢复后把失败/服务日志的去重键清掉，下一次掉线还能再记。
      state.lastProbeFailure = '';
      state.lastServiceLog = '';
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
    //
    // 审查 extension-mobile-6：探活失败 warning 只在失败签名变化时写一次。稳态下
    // （本地服务每轮判在线、探针缺权限每轮抛同一条 TypeError）原来每轮刷一条，
    // 1 分钟间隔约 100 分钟就把 maxEvents=200 的缓冲刷空。探活恢复时签名清空，
    // 下次掉线会重新记（见上方 probe.online 分支）。
    const probeFailKey = `${probe.status}|${probe.detail}|${permHint}|${invalidHint}`;
    if (state.lastProbeFailure !== probeFailKey) {
      await logEvent('warning', 'probe', `探活失败 ${probe.status} - ${probe.detail}${permHint}${invalidHint}`);
      state.lastProbeFailure = probeFailKey;
    }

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
        // 审查 extension-mobile-4：超时只说明「服务端还在跑这一轮」，不是掉线结论；
        // 与 busy/undecided 同口径沿用 prevOnline（含 null）并按它设徽标，不弹掉线通知。
        state.online = prevOnline;
        state.lastMessage = `本地服务检测超时（可能仍在后台执行）：${probe.detail}`;
        setBadge(prevOnline === true ? 'online' : prevOnline === false ? 'offline' : 'idle');
        if (state.lastServiceLog !== 'timeout') {
          await logEvent('warning', 'service', '本地服务检测超时，本轮不再由扩展重复登录');
          state.lastServiceLog = 'timeout';
        }
        await saveState();
        return { online: prevOnline, probe, via: 'local-service', reason: 'timeout' };
      }
      if (served && served.busy) {
        // 审查 extension-mobile-4：本地服务正检测中，本轮由它负责、没有新结论。
        // 沿用上一轮状态（含 null），不回落扩展自己的 loginByFetch。
        state.online = prevOnline;
        state.lastMessage = `本地服务正在检测中，本轮暂无新结论：${probe.detail}`;
        setBadge(prevOnline === true ? 'online' : prevOnline === false ? 'offline' : 'idle');
        const busyKey = `busy|${probe.detail}`;
        if (state.lastServiceLog !== busyKey) {
          await logEvent('info', 'service', '本地服务正在检测中，本轮不回落扩展登录');
          state.lastServiceLog = busyKey;
        }
        await saveState();
        return { online: prevOnline, via: 'local-service', reason: 'busy' };
      }
      if (served) {
        const results = served.results;
        if (results.length === 0) {
          // 审查 extension-mobile-5：缺主机权限/探测地址非法时，探活失败不是掉线结论。
          // 本地服务可达但零启用账号时它这一轮什么也没说——旧代码在这里直接落
          // 掉线并弹「校园网已掉线」，绕过了后面的 missing_permission 守卫。
          // 这里沿用 prevOnline，并返回 missing_permission 让 alarm 跳过通知。
          if (missingOrigins.length || invalidProbes.length) {
            state.online = prevOnline;
            state.lastMessage = `探活失败，但本轮不判掉线：${probe.detail}${permHint}${invalidHint}；本地服务里没有启用的账号`;
            setBadge(prevOnline === true ? 'online' : prevOnline === false ? 'offline' : 'error');
            const noAccountsPermKey = `no_accounts_perm|${probeFailKey}`;
            if (state.lastServiceLog !== noAccountsPermKey) {
              await logEvent('warning', 'permission',
                `缺少主机权限或探测地址无效，本轮不判掉线${permHint}${invalidHint}`);
              state.lastServiceLog = noAccountsPermKey;
            }
            await saveState();
            return {
              online: prevOnline,
              probe,
              via: 'local-service',
              results,
              reason: 'missing_permission',
            };
          }
          // 本地服务里一个启用的账号都没有，它这一轮其实什么都没说。
          // 原来这里 `results.length > 0 && …` 恒为 false，于是「还没添加账号」
          // 被显示成「掉线」，日志还写着「本地服务已处理这一轮检测」。
          // 探活确实没放行这个事实保留（此刻才把 state.online 落成 false），
          // 但话得说清楚是「没有账号可查」，不是「本地服务报了掉线」。
          state.online = false;
          state.lastMessage = `探活未放行：${probe.detail}${permHint}；本地服务里没有启用的账号`;
          setBadge('offline');
          if (state.lastServiceLog !== 'no_accounts') {
            await logEvent('warning', 'service', '本地服务没有启用的账号，本轮未做认证');
            state.lastServiceLog = 'no_accounts';
          }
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
          const undecidedKey = `undecided|${results.map(serviceResultKey).sort().join('~')}`;
          if (state.lastServiceLog !== undecidedKey) {
            await logEvent('info', 'service', `交给本地服务（无明确结论）：${summary}`);
            state.lastServiceLog = undecidedKey;
          }
          await saveState();
          return { online: prevOnline, via: 'local-service', results, reason: 'undecided' };
        }
        const allOnline = decisive.every(item => item.online);
        state.online = allOnline;
        state.lastMessage = summary;
        setBadge(allOnline ? 'online' : 'offline');
        // 审查 extension-mobile-6：本地服务结果按状态变化写事件——持续 allOnline 只在
        // 从非在线转为在线时记一条；持续 allOnline=false 时同一原因连续相同只记首条。
        // 审查 extension-mobile-3：键用结构化字段（账号/状态/原因）拼，不用含倒计时的
        // summary——message 里的剩余分钟/秒数每轮都变，拿它当键等于每轮都写新事件。
        const serviceKey = `${allOnline ? 'online' : 'offline'}|${decisive.map(serviceResultKey).sort().join('~')}`;
        const serviceChanged = state.lastServiceLog !== serviceKey;
        const transitioned = allOnline ? prevOnline !== true : prevOnline !== false;
        if (serviceChanged || transitioned) {
          await logEvent(
            allOnline ? 'info' : 'warning',
            'service',
            `交给本地服务：${summary}`,
          );
        }
        state.lastServiceLog = serviceKey;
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
      const permKey = `perm|${probeFailKey}`;
      if (state.lastServiceLog !== permKey) {
        await logEvent('warning', 'permission',
          `缺少主机权限或探测地址无效，本轮不判掉线${permHint}${invalidHint}`);
        state.lastServiceLog = permKey;
      }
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
    // 审查 review8 extension-mobile-4：这条 warning 按 state.lastServiceLog 去重（与同函数
    // 探活失败/缺权限/冷却同款键）。门户留空是合法配置（只探活、登录交给本地服务），
    // 本地服务又不可达时每轮 alarm 都会走到这里——不去重约 200 分钟就把 maxEvents=200 的
    // 环形缓冲刷成同一句话。探活恢复、改设置、重置都会清 lastServiceLog，下次仍能再记。
    if (!settings.portalUrl) {
      if (state.lastServiceLog !== 'no_portal') {
        await logEvent('warning', 'login', '未配置门户地址，跳过自动登录');
        state.lastServiceLog = 'no_portal';
        await saveState();
      }
      return { online: false, probe, reason: 'no_portal' };
    }

    // 审查 extension-mobile-3：凭据被门户拒绝后进入冷却（600 秒，与后端
    // CREDENTIAL_BACKOFF_SECONDS 对齐）。冷却期内跳过 loginByFetch，不再拿同一份
    // 错密码每分钟重登一次；改对设置（storage.onChanged）或重置时清掉冷却。
    const nowMs = Date.now();
    if (state.credentialBackoffUntil && nowMs < state.credentialBackoffUntil) {
      const remaining = Math.max(1, Math.round((state.credentialBackoffUntil - nowMs) / 1000));
      state.online = false;
      state.lastMessage = `认证被门户拒绝，冷却中（${remaining} 秒后自动重试；改对密码请更新设置）`;
      setBadge('offline');
      if (state.lastServiceLog !== 'credential_cooldown') {
        await logEvent('warning', 'login', `凭据失败冷却中，跳过登录（${remaining} 秒后重试）`);
        state.lastServiceLog = 'credential_cooldown';
      }
      await saveState();
      return { online: false, probe, reason: 'credential_cooldown' };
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
      // 登录成功即清掉冷却：可能是用户改了密码，也可能是上次的拒绝已过期。
      state.credentialBackoffUntil = 0;
      state.lastServiceLog = '';
      const confirm = await probeAll(settings.probeUrls);
      state.online = confirm.online;
      state.lastMessage = confirm.online ? '重连成功' : `登录成功但探活仍失败：${confirm.detail}`;
      setBadge(confirm.online ? 'online' : 'offline');
    } else {
      setBadge('error');
      // 审查 extension-mobile-1：失败文案保留权限/地址提示，别把它覆盖成裸
      // Failed to fetch（缺权限时 loginByFetch 抛 TypeError 就是这个字符串）。
      state.lastMessage = `${result.message}${permHint}${invalidHint}`;
      // 审查 extension-mobile-3：只有凭据类失败（密码错误/userdeny 等）才进冷却；
      // 超时、HTTP 5xx 这类瞬时失败仍按原节奏重试。
      // 审查 extension-mobile-6：classify 的账号类凭据文案（ac认证失败/用户名不存在/
      // 账号不存在/账号被禁用）都命中 CREDENTIAL_FAILURE_HINTS，isCredentialFailure
      // 能直接认出；classify 同时带 terminal: true 供调用方参考。
      if (result.state === 'failed' && isCredentialFailure(result.message)) {
        state.credentialBackoffUntil = Date.now() + CREDENTIAL_BACKOFF_MS;
        state.lastServiceLog = '';
        await logEvent('warning', 'login',
          `凭据被门户拒绝（${result.message}），进入 ${CREDENTIAL_BACKOFF_MS / 1000} 秒冷却，不再反复提交登录`);
      }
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
        case 'resetState': {
          // 审查 extension-mobile-8：设置页「恢复默认」后清空内存状态与持久化 __state。
          // 仅从 storage 删 __state 不够：活着的 service worker 里 state 还是旧值
          // （load() 在 stateLoaded 后不再重读 __state），弹窗会继续显示上一轮绿点。
          state.online = null;
          state.lastCheckedAt = 0;
          state.lastMessage = '';
          state.credentialBackoffUntil = 0;
          state.lastProbeFailure = '';
          state.lastServiceLog = '';
          setBadge('idle');
          try {
            await chrome.storage.local.remove('__state');
          } catch {
            await saveState();
          }
          reply({ ok: true, state });
          return;
        }
        case 'probeUrls': {
          // 审查 extension-mobile-4：设置页「测试探测」复用这里的 probeOnce，与后台
          // 监控同一口径（redirect:'follow'、门户页/canary 判定、逐地址 status/detail），
          // 不再由 options.js 自己用 redirect:'manual' 另判一套。任一地址放行即停。
          const urls = Array.isArray(msg && msg.urls)
            ? msg.urls.filter((u) => typeof u === 'string' && u.trim())
            : [];
          if (!urls.length) {
            reply({ ok: false, error: '缺少探测地址' });
            return;
          }
          const results = [];
          for (const url of urls) {
            const probed = await probeOnce(url);
            results.push({ url, ...probed });
            if (probed.online) break;
          }
          reply({ ok: true, results });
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
  // 审查 extension-mobile-4：本地服务检测超时同理——只说明服务端还在跑这一轮，
  // 沿用上一轮状态，不拿它弹掉线通知。
  if (r && r.reason === 'timeout') return;
  await notifyOnTransition(before, state.online, state.lastMessage);
  await saveState();
});

chrome.notifications.onClicked.addListener(async () => {
  const settings = await load();
  if (settings.portalUrl) {
    await openPortalForManual(settings.portalUrl);
  }
});

// 审查 extension-mobile-3：用户改了门户/账号/密码等设置后清掉凭据冷却，
// 改对密码应立刻重试。storage.onChanged 在 service worker 里也能唤醒监听——
// 此时 worker 可能刚被唤醒，内存 state 还没 load 过，所以内存与持久化 __state
// 两处都要清（只清内存会放过上一次运行留下的冷却）。
if (chrome.storage && chrome.storage.onChanged && chrome.storage.onChanged.addListener) {
  chrome.storage.onChanged.addListener(async (changes, area) => {
    if (area && area !== 'local') return;
    const touched = Object.keys(changes || {})
      .some((key) => CREDENTIAL_SETTING_KEYS.includes(key));
    if (!touched) return;
    state.credentialBackoffUntil = 0;
    state.lastServiceLog = '';
    try {
      const persisted = (await chrome.storage.local.get(['__state']))['__state'];
      if (persisted && typeof persisted === 'object' && persisted.credentialBackoffUntil) {
        persisted.credentialBackoffUntil = 0;
        persisted.lastServiceLog = '';
        await chrome.storage.local.set({ __state: persisted });
      }
    } catch {
      /* 存储读失败时内存已清，下一次 saveState 会覆盖持久化值 */
    }
  });
}
