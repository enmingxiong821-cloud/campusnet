/**
 * 扩展后台逻辑的行为测试（Node 环境，不依赖真实 Chrome）。
 * 用法：node project/frontend/extension/test-background.js
 *
 * 目的：classify / encodePassword / probeOnce / 状态流转这些纯逻辑
 * 在真实扩展里跑一次代价很高，这里用 stub 复现同一份代码来验证。
 */

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const SRC = fs.readFileSync(path.join(__dirname, 'background.js'), 'utf8');

/* ---------------- 断言工具 ---------------- */

let passed = 0;
const failures = [];

/* ---------------- 分组 ---------------- */

/**
 * 三组是按「被测对象的依赖层级」分的，不是为了排版好看：
 *   ① 纯函数        —— 不碰 chrome 也不碰网络，挂了必定是逻辑错
 *   ② 探活与登录    —— 只依赖 fetch，是「没装 Python」时扩展自己的主线
 *   ③ 状态与消息    —— 依赖 chrome.storage / alarms / runtime，管的是跨轮次状态
 *
 * 分组名存在 currentGroup 上，check() 顺手把计数记进当前组，跑完按组汇总：
 * 某组整片挂掉时能立刻判断是哪一层塌了，而不是只看到一个总数。
 */
let currentGroup = '(未分组)';
const groupStats = new Map();

function describe(name) {
  currentGroup = name;
  if (!groupStats.has(name)) groupStats.set(name, { passed: 0, failed: 0 });
  console.log(`\n━━━ ${name} ━━━`);
}

function check(name, fn) {
  const stats = groupStats.get(currentGroup);
  try {
    fn();
    passed += 1;
    if (stats) stats.passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failures.push({ name, message: err.message });
    if (stats) stats.failed += 1;
    console.log(`  FAIL  ${name}: ${err.message}`);
  }
}

function eq(actual, expected, label) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) {
    throw new Error(`${label || ''} 期望 ${e}，实际 ${a}`);
  }
}

function truthy(value, label) {
  if (!value) throw new Error(`${label || ''} 期望为真，实际 ${JSON.stringify(value)}`);
}

/* ---------------- chrome stub ---------------- */

function makeChrome(storage) {
  const listeners = {};
  const badges = [];
  const alarms = [];
  const notifications = [];
  const tabs = [];
  const permissionCalls = [];
  const sendCalls = [];
  const permissions = {
    // null = 默认全部已授权（已有后台用例依赖跨源 fetch 正常）；用例可改成 new Set([...])
    __granted: null,
    __requestResult: true,
    async request(opts) {
      permissionCalls.push({ type: 'request', origins: (opts && opts.origins) || [] });
      if (permissions.__requestResult === false) return false;
      permissions.__granted = new Set((opts && opts.origins) || []);
      return true;
    },
    async contains(opts) {
      permissionCalls.push({ type: 'contains', origins: (opts && opts.origins) || [] });
      const list = (opts && opts.origins) || [];
      if (permissions.__granted === null) return true;
      return list.every(o => permissions.__granted.has(o));
    },
    async remove(opts) {
      permissionCalls.push({ type: 'remove', origins: (opts && opts.origins) || [] });
      if (permissions.__granted) {
        for (const o of (opts && opts.origins) || []) permissions.__granted.delete(o);
      }
      return true;
    },
  };

  const local = {
    async get(keys) {
      if (keys === undefined || keys === null) return structuredClone(storage.data);
      if (Array.isArray(keys)) {
        const out = {};
        for (const k of keys) {
          if (k in storage.data) out[k] = structuredClone(storage.data[k]);
        }
        return out;
      }
      if (typeof keys === 'string') {
        return keys in storage.data ? { [keys]: structuredClone(storage.data[keys]) } : {};
      }
      return structuredClone(storage.data);
    },
    async set(obj) {
      Object.assign(storage.data, structuredClone(obj));
      if (listeners.storageChanged) {
        const changes = {};
        for (const k of Object.keys(obj)) changes[k] = { newValue: structuredClone(obj[k]) };
        listeners.storageChanged(changes, 'local');
      }
    },
    async remove(keys) {
      const changes = {};
      for (const k of Array.isArray(keys) ? keys : [keys]) {
        delete storage.data[k];
        changes[k] = {};
      }
      if (listeners.storageChanged) listeners.storageChanged(changes, 'local');
    },
  };

  const chrome = {
    storage: {
      local,
      onChanged: { addListener: fn => { listeners.storageChanged = fn; } },
    },
    permissions,
    runtime: {
      getURL: p => `chrome-extension://test/${p}`,
      onMessage: { addListener: fn => { listeners.message = fn; } },
      onInstalled: { addListener: fn => { listeners.installed = fn; } },
      onStartup: { addListener: fn => { listeners.startup = fn; } },
      lastError: undefined,
      // 扩展 UI 脚本（options.js / popup.js）用：__sendHandler 可在用例里替换；
      // __sendThrows 模拟扩展上下文失效时的同步抛错（popup 的 send() 兜底）。
      sendMessage(msg, cb) {
        sendCalls.push(msg);
        let out;
        try {
          out = chrome.__sendHandler ? chrome.__sendHandler(msg) : {
            ok: true,
            state: { checking: false, online: null, lastCheckedAt: 0, lastMessage: '' },
            settings: { enabled: false, portalUrl: '' },
          };
        } catch (e) {
          if (chrome.__sendThrows) throw e;
          out = { ok: false, error: String((e && e.message) || e) };
        }
        if (typeof cb === 'function') { cb(out); return undefined; }
        return Promise.resolve(out);
      },
      openOptionsPage: () => { chrome.__openedOptions += 1; },
    },
    alarms: {
      create: (name, info) => alarms.push({ name, ...info }),
      clear: async name => alarms.splice(alarms.indexOf(alarms.find(a => a.name === name)), 1),
      getAll: async () => alarms.slice(),
      onAlarm: { addListener: fn => { listeners.alarm = fn; } },
    },
    notifications: {
      create: async opts => notifications.push(opts),
      onClicked: { addListener: fn => { listeners.notificationClick = fn; } },
    },
    action: {
      setBadgeText: async opts => badges.push({ kind: 'text', ...opts }),
      setBadgeBackgroundColor: async opts => badges.push({ kind: 'color', ...opts }),
    },
    tabs: {
      create: async opts => {
        tabs.push(opts);
        return { id: tabs.length };
      },
    },
    __listeners: listeners,
    __badges: badges,
    __alarms: alarms,
    __notifications: notifications,
    __tabs: tabs,
    __permissions: permissionCalls,
    __sendCalls: sendCalls,
    __openedOptions: 0,
    __sendHandler: null,
    __sendThrows: false,
  };
  return chrome;
}

function loadBackground(storage, fetchImpl, opts = {}) {
  const chrome = makeChrome(storage);
  const sandbox = {
    chrome,
    console,
    btoa: s => Buffer.from(s, 'binary').toString('base64'),
    fetch: fetchImpl,
    AbortController,
    setTimeout: opts.setTimeout || setTimeout,
    clearTimeout: opts.clearTimeout || clearTimeout,
    Date,
    Math,
    URL,
    URLSearchParams,
    Error,
    JSON,
     Object,
     Array,
     Promise,
     structuredClone,
    String,
    encodeURIComponent,
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(SRC, sandbox, { filename: 'background.js' });
  return { chrome, api: sandbox, sandbox };
}

/* ---------------- options.js / popup.js 行为测试辅助 ---------------- */

function makeDom() {
  const els = new Map();
  const makeEl = id => ({
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    className: '',
    hidden: false,
    disabled: false,
    checked: false,
    dataset: {},
    onclick: null,
    focus() {},
    addEventListener() {},
  });
  const doc = {
    getElementById(id) {
      if (!els.has(id)) els.set(id, makeEl(id));
      return els.get(id);
    },
    createElement(tag) {
      const el = makeEl(tag);
      el.click = () => {};
      return el;
    },
    querySelectorAll() { return []; },
  };
  return { doc, $: id => doc.getElementById(id) };
}

function loadUiScript(file, storage, opts = {}) {
  const chrome = makeChrome(storage);
  if (opts.permissions) Object.assign(chrome.permissions, opts.permissions);
  const dom = makeDom();
  const sandbox = {
    chrome,
    document: dom.doc,
    console,
    URL,
    URLSearchParams,
    JSON,
    Object,
    Array,
    Promise,
    Error,
    String,
    Number,
    Boolean,
    Math,
    Date,
    structuredClone,
    setTimeout: () => 0,
    clearTimeout: () => {},
    setInterval: () => 0,
    clearInterval: () => {},
    confirm: opts.confirm || (() => true),
    fetch: opts.fetch || (async () => { throw new Error('unexpected fetch'); }),
    AbortController,
    Blob: class Blob { constructor(parts, o) { this.parts = parts; this.type = o && o.type; } },
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  const src = fs.readFileSync(path.join(__dirname, file), 'utf8');
  vm.runInContext(src, sandbox, { filename: file });
  return { chrome, dom, storage, api: sandbox };
}

const flushUi = () => new Promise(resolve => setImmediate(resolve));

// 假时钟：替换后台脚本里的 setTimeout/clearTimeout，让单测能「快进」时间而不真睡。
// 返回的 advance(ms) 把到期的定时器按时间顺序同步触发；pending() 列出尚未触发的
// 定时器到期时刻，用来核对代码排的是 60 秒而不是旧的 2 秒超时。
function makeFakeClock() {
  let now = 0;
  let seq = 0;
  const timers = new Map();
  return {
    setTimeout(fn, ms = 0) {
      const id = ++seq;
      timers.set(id, { at: now + Math.max(0, ms), seq: id, fn });
      return id;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    pending() {
      return [...timers.values()].map(t => t.at).sort((a, b) => a - b);
    },
    advance(ms) {
      const target = now + ms;
      for (;;) {
        let next = null;
        for (const [id, t] of timers) {
          if (t.at <= target && (!next || t.at < next[1].at || (t.at === next[1].at && t.seq < next[1].seq))) {
            next = [id, t];
          }
        }
        if (!next) break;
        timers.delete(next[0]);
        now = next[1].at;
        next[1].fn();
      }
      now = target;
    },
  };
}

/* ---------------- 纯逻辑测试（不依赖 chrome 调用） ---------------- */

console.log('\n=== 扩展后台逻辑测试 ===\n');

const { api: probeApi } = loadBackground({ data: {} }, async () => ({}));

describe('① 纯函数：响应分类与密码编码');

console.log('[classify 响应分类]');
const cases = [
  ['门户 result:1 判成功', '{"result":1}', 200, '/', 'success'],
  ['门户 success:true 判成功', '{"success":true}', 200, '/', 'success'],
  ['已在线', '您已在线，请勿重复登录', 200, '/', 'already_online'],
  ['already online 英文', 'You are already online', 200, '/', 'already_online'],
  ['密码错误判失败', '用户名或密码错误', 200, '/', 'failed'],
  ['userdeny 判失败', '"result":0,"message":"userdeny"', 200, '/', 'failed'],
  ['登录失败判失败', '登录失败', 200, '/', 'failed'],
  ['HTTP 500 判错误', 'server error', 500, '/', 'error'],
];
for (const [name, text, status, url, expected] of cases) {
  check(name, () => eq(probeApi.classify(text, status, url).state, expected, 'state'));
}

check('未匹配失败标记时按成功处理', () => {
  eq(probeApi.classify('<html>欢迎</html>', 200, '/').state, 'success');
});

check('空响应体不崩', () => {
  truthy(probeApi.classify('', 204, '/').state);
});

console.log('\n[encodePassword 密码编码]');
check('plain 原样返回', () => eq(probeApi.encodePassword('abc', 'plain'), 'abc'));
check('plain 遇未知 mode 也原样返回', () => eq(probeApi.encodePassword('abc', 'md5'), 'abc'));
check('base64 编码 ASCII', () => eq(probeApi.encodePassword('abc', 'base64'), 'YWJj'));
check('base64 编码中文走 UTF-8', () =>
  eq(probeApi.encodePassword('中文', 'base64'), Buffer.from('中文', 'utf8').toString('base64')));
check('空密码不编码', () => eq(probeApi.encodePassword('', 'base64'), ''));

describe('② 探活与登录');

console.log('\n[probeOnce 探活判定]');

function probeWith(fetchImpl) {
  const { api } = loadBackground({ data: {} }, fetchImpl);
  return api.probeOnce('http://probe.test/x');
}

(async () => {
  await (async () => {
    console.log('\n[探活 —— 异步]');

    const online = await probeWith(async () => ({ ok: true, status: 200 }));
    check('HTTP 200 判在线', () => {
      truthy(online.online);
      eq(online.status, 'online');
    });

    const noContent = await probeWith(async () => ({ ok: false, status: 204 }));
    check('HTTP 204 判在线', () => truthy(noContent.online));

    const redirected = await probeWith(async () => ({
      status: 302,
      headers: { get: k => (k === 'location' ? 'http://portal/login' : null) },
    }));
    check('302 跳门户判未放行', () => {
      truthy(!redirected.online);
      eq(redirected.status, 'redirected');
      truthy(redirected.detail.includes('portal/login'), 'detail 含门户地址');
    });

    // 跨域 + redirect:'manual' 拿到的是 opaqueredirect：status 恒为 0、headers 全空。
    // 扩展的探测一律跨域（页面来源是 chrome-extension://），这条才是真实路径——
    // 只认 status 的话会落进 http_error，detail 只剩 "HTTP 0"，
    // 排查时看不出「其实是被重定向到门户了」。
    const opaque = await probeWith(async () => ({
      type: 'opaqueredirect',
      status: 0,
      ok: false,
      headers: { get: () => null },
    }));
    check('opaqueredirect 判未放行并标为 redirected', () => {
      truthy(!opaque.online);
      eq(opaque.status, 'redirected');
    });

    const errResp = await probeWith(async () => ({ ok: false, status: 500 }));
    check('HTTP 500 判未放行', () => {
      truthy(!errResp.online);
      eq(errResp.status, 'http_error');
    });

    const networkErr = await probeWith(async () => {
      const e = new Error('Failed to fetch');
      throw e;
    });
    check('网络异常判未放行且不抛', () => {
      truthy(!networkErr.online);
      eq(networkErr.status, 'error');
    });

    const abortErr = await probeWith(async () => {
      const e = new Error('aborted');
      e.name = 'AbortError';
      throw e;
    });
    check('超时判 timeout', () => {
      truthy(!abortErr.online);
      eq(abortErr.status, 'timeout');
    });

    console.log('\n[主流程 checkOnce]');

    // 场景一：在线 → 不应触发登录
    {
      const storage = { data: { enabled: true, portalUrl: 'http://portal/login' } };
      let fetchCount = 0;
      const { api, chrome } = loadBackground(storage, async () => {
        fetchCount += 1;
        // 审查 extension-mobile-1：默认探针（msftconnecttest）现在核对 canary 正文，
        // 200 空正文会被判 captive_unknown；这里给真实放行正文。
        return { ok: true, status: 200, text: async () => 'Microsoft Connect Test' };
      });
      const result = await api.checkOnce();
      check('在线时只探活一次、不登录', () => {
        eq(fetchCount, 1, 'fetch 次数');
        eq(result.online, true);
      });
      check('在线时 badge 变绿', () => {
        truthy(chrome.__badges.some(b => b.kind === 'text' && b.text === ''), '空 badge');
      });
      check('事件日志记录探活结果', () => {
        const events = storage.data.events || [];
        truthy(events.length >= 1, '有事件');
        truthy(events[0].message.includes('放行'), events[0].message);
      });
    }

    // 场景二：掉线 + 无门户 → 跳过登录
    {
      const storage = { data: { enabled: true, portalUrl: '' } };
      const { api } = loadBackground(storage, async () => ({
        status: 302,
        headers: { get: () => 'http://portal/login' },
      }));
      const result = await api.checkOnce();
      check('掉线且未配门户时跳过登录', () => eq(result.reason, 'no_portal'));
      check('掉线时状态记为离线', () => {
        const s = storage.data.__state;
        eq(s.online, false);
      });
    }

    // 场景三：掉线 + 登录成功 + 复检放行
    // mock 必须按 URL 路由：probeAll 会依次试多个探测地址，
    // 若按调用计数返回，第二个探测地址就会把「掉线」演变成「在线」，登录根本不会触发。
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          fields: {},
          probeUrls: ['http://probe.test/x'],
        },
      };
      let posted = 0;
      let online = false;
      const { api } = loadBackground(storage, async (url) => {
        if (url === 'http://portal/login') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        if (online) return { ok: true, status: 200 };
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('掉线后登录并复检成功', () => {
        eq(posted, 1, '登录被调用一次');
        eq(result.online, false, '登录后未复检成功，仍离线');
        eq(storage.data.__state.online, false);
      });

      // 复检通过的场景：登录后网络确实放行
      const storage2 = {
        data: { ...storage.data, events: [] },
      };
      let posted2 = 0;
      let online2 = false;
      const { api: api2 } = loadBackground(storage2, async (url) => {
        if (url === 'http://portal/login') {
          posted2 += 1;
          online2 = true; // 登录成功后网络放行
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        if (online2) return { ok: true, status: 200 };
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const okResult = await api2.checkOnce();
      check('登录成功后复检放行则判定在线', () => {
        eq(posted2, 1);
        eq(okResult.online, true);
        eq(storage2.data.__state.online, true);
      });
    }

    // 场景四：掉线 + 登录失败
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          fields: {},
          probeUrls: ['http://probe.test/x'],
        },
      };
      const { api, chrome } = loadBackground(storage, async (url) => {
        if (url === 'http://portal/login') {
          return { ok: true, status: 200, text: async () => '密码错误' };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('密码错误时保持离线', () => {
        eq(result.online, false);
        eq(storage.data.__state.online, false);
      });
      check('登录失败时 badge 显示错误', () => {
        truthy(chrome.__badges.some(b => b.kind === 'text' && b.text === '×'), '错误 badge');
      });
    }

    // 场景五：未开启监控时跳过
    {
      const storage = { data: { enabled: false } };
      let called = 0;
      const { api } = loadBackground(storage, async () => { called += 1; return { ok: true, status: 200 }; });
      const result = await api.checkOnce();
      check('未开启监控时直接跳过', () => {
        eq(result.skipped, true);
        eq(called, 0);
      });
    }

    console.log('\n[probeAll 多地址探测]');
    {
      const storage = { data: {} };
      let n = 0;
      const { api } = loadBackground(storage, async () => {
        n += 1;
        // 第一个不通，第二个放行
        if (n === 1) return { status: 302, headers: { get: () => '/p' } };
        return { ok: true, status: 200 };
      });
      const r = await api.probeAll(['http://a', 'http://b', 'http://c']);
      check('任一放行即返回在线', () => {
        truthy(r.online);
        eq(n, 2, '在第二个就停');
      });
    }

    {
      const { api } = loadBackground({ data: {} }, async () => ({
        status: 302, headers: { get: () => '/p' },
      }));
      const r = await api.probeAll(['http://a']);
      check('全部不通时返回未放行', () => truthy(!r.online));
    }

    {
      const { api } = loadBackground({ data: {} }, async () => ({ ok: true, status: 200 }));
      const r = await api.probeAll([]);
      check('空地址列表有兜底提示', () => {
        eq(r.status, 'no_probe');
        truthy(!r.online);
      });
    }

    console.log('\n[登录表单提交]');
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://p/login',
          username: '20240001',
          password: 'secret',
          passwordMode: 'base64',
          probeUrls: ['http://probe.test/x'],
          fields: { usernameField: 'DDDDD', passwordField: 'upass', '0MKKey': '1' },
        },
      };
      let captured = null;
      const { api } = loadBackground(storage, async (url, opts) => {
        if (url === 'http://p/login') {
          captured = { url, body: opts.body, method: opts.method };
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://p/login' } };
      });
      await api.checkOnce();
      check('字段名与隐藏域都进了请求体', () => {
        truthy(captured, '捕获到 POST');
        eq(captured.url, 'http://p/login', '提交地址');
        eq(captured.method, 'POST', '提交方法');
        truthy(captured.body.includes('DDDDD=20240001'), captured.body);
        truthy(captured.body.includes('0MKKey=1'), captured.body);
        truthy(
          captured.body.includes('upass=' + Buffer.from('secret', 'binary').toString('base64')),
          captured.body,
        );
      });
    }

    // fields 里只写了字段名说明、没带任何实际参数时应有的样子
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://p/login',
          username: 'u1',
          password: 'p1',
          probeUrls: ['http://probe.test/x'],
          fields: { usernameField: 'DDDDD', passwordField: 'upass' },
        },
      };
      let captured = null;
      const { api } = loadBackground(storage, async (url, opts) => {
        if (url === 'http://p/login') {
          captured = opts.body;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://p/login' } };
      });
      await api.checkOnce();
      check('两个说明性键本身不提交给门户', () => {
        truthy(captured, '捕获到 POST');
        eq(captured.includes('usernameField'), false, 'usernameField 不该出现在请求体里');
        eq(captured.includes('passwordField'), false, 'passwordField 不该出现在请求体里');
        truthy(captured.includes('DDDDD=u1'), captured);
        truthy(captured.includes('upass=p1'), captured);
      });
    }

    // fields 整个缺失（老版本 storage 里没这个键）：退回默认键名，不能崩
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://p/login',
          username: 'u2',
          password: 'p2',
          probeUrls: ['http://probe.test/x'],
        },
      };
      let captured = null;
      const { api } = loadBackground(storage, async (url, opts) => {
        if (url === 'http://p/login') {
          captured = opts.body;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://p/login' } };
      });
      await api.checkOnce();
      check('fields 缺失时用默认 username/password 键名', () => {
        truthy(captured, '捕获到 POST');
        truthy(captured.includes('username=u2'), captured);
        truthy(captured.includes('password=p2'), captured);
      });
    }

    console.log('\n[并发保护]');
    {
      const storage = { data: { enabled: true } };
      let inflight = 0;
      let maxInflight = 0;
      const { api } = loadBackground(storage, async () => {
        inflight += 1;
        maxInflight = Math.max(maxInflight, inflight);
        await new Promise(r => setTimeout(r, 20));
        inflight -= 1;
        return { ok: true, status: 200 };
      });
      const [a, b] = await Promise.all([api.checkOnce(), api.checkOnce()]);
      check('并发调用不会重复探活', () => {
        eq(maxInflight, 1, '最大并发数');
        eq(b.skipped, true, '第二次被跳过');
        truthy(a.online);
      });
    }

    describe('③ 状态、通知、消息通道与本地服务');

    console.log('\n[setEnabled 开关与闹钟]');
    {
      const storage = { data: {} };
      const { api, chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      await api.setEnabled(true);
      check('开启后创建周期闹钟', () => {
        truthy(chrome.__alarms.some(a => a.name === 'campusnet-check'));
        eq(storage.data.enabled, true);
      });

      await api.setEnabled(false);
      check('关闭后清掉闹钟', () => {
        eq(chrome.__alarms.filter(a => a.name === 'campusnet-check').length, 0);
        eq(storage.data.enabled, false);
      });
      check('关闭后状态归 null', () => eq(storage.data.__state.online, null));
    }

    {
      const storage = { data: {} };
      const { api, chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      await api.setEnabled(true);
      await api.setEnabled(true);
      check('重复开启不会堆叠多个闹钟', () => {
        eq(chrome.__alarms.filter(a => a.name === 'campusnet-check').length, 1);
      });
    }

    {
      const storage = { data: {} };
      const { api, chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      await api.setEnabled(true);
      const tiny = chrome.__alarms.find(a => a.name === 'campusnet-check');
      eq(tiny.periodInMinutes, 1, '默认 1 分钟');
    }

    {
      const storage = { data: { enabled: true, intervalMinutes: 1 } };
      const { api, chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      await api.setEnabled(true);
      // 用户在设置页把间隔改成 5 分钟并保存——设置页保存后会发 applySchedule。
      storage.data.intervalMinutes = 5;
      const stillEnabled = await api.applySchedule();
      check('改间隔后重建闹钟，新周期生效', () => {
        eq(stillEnabled, true);
        const alarm = chrome.__alarms.find(a => a.name === 'campusnet-check');
        eq(alarm.periodInMinutes, 5, 'periodInMinutes');
      });
      check('重建不会堆叠出第二个闹钟', () => {
        eq(chrome.__alarms.filter(a => a.name === 'campusnet-check').length, 1);
      });

      await chrome.storage.local.set({ enabled: false });
      const offEnabled = await api.applySchedule();
      check('关闭状态下重建不建闹钟', () => eq(offEnabled, false));
      check('关闭后重建会把闹钟清掉', () => {
        eq(chrome.__alarms.filter(a => a.name === 'campusnet-check').length, 0);
      });
    }

    console.log('\n[通知去重：只在掉线瞬间响一次]');
    {
      const storage = { data: { enabled: true, portalUrl: 'http://p/login' } };
      let online = true;
      const { api, chrome } = loadBackground(storage, async () => {
        if (!online) return { status: 302, headers: { get: () => '/p' } };
        return { ok: true, status: 200 };
      });

      // 先在线跑一轮，把状态置为 online
      await api.checkOnce();
      eq(storage.data.__state.online, true, '初始在线');

      // 转成掉线，触发一次通知
      online = false;
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      eq(chrome.__notifications.length, 1, '掉线时通知一次');

      // 继续掉线，不再通知
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      eq(chrome.__notifications.length, 1, '持续掉线不重复通知');

      // 恢复在线后再次掉线，应重新通知
      online = true;
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      eq(storage.data.__state.online, true, '恢复在线');
      online = false;
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      eq(chrome.__notifications.length, 2, '再次掉线重新通知');
    }

    {
      const storage = { data: { enabled: true, portalUrl: 'http://p/login' } };
      const { api, chrome } = loadBackground(storage, async () => ({
        status: 302, headers: { get: () => '/p' },
      }));
      // 从未在线过，直接掉线：也应通知
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      eq(chrome.__notifications.length, 1, '首次即掉线也通知');
    }

    console.log('\n[消息通道]');
    {
      const storage = { data: {} };
      const { api, chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));

      const call = (msg) =>
        new Promise(resolve => chrome.__listeners.message(msg, {}, resolve));

      const st = await call({ type: 'getState' });
      check('getState 返回状态与配置', () => {
        eq(st.ok, true);
        truthy(st.state !== undefined);
        truthy(st.settings !== undefined);
      });

      const en = await call({ type: 'setEnabled', enabled: true });
      check('setEnabled 走消息通道生效', () => eq(en.enabled, true));

      const bad = await call({ type: 'nonsense' });
      check('未知消息返回错误而非崩溃', () => eq(bad.ok, false));

      const noPortal = await call({ type: 'openPortal' });
      check('未配门户时 openPortal 报错', () => eq(noPortal.ok, false));
    }

    {
      const storage = { data: { portalUrl: 'http://p/login', events: [{ id: 'x' }] } };
      const { chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      const call = msg => new Promise(resolve => chrome.__listeners.message(msg, {}, resolve));

      const open = await call({ type: 'openPortal' });
      check('openPortal 打开标签页', () => {
        eq(open.result.state, 'manual');
        eq(chrome.__tabs.length, 1);
        eq(chrome.__tabs[0].url, 'http://p/login');
      });

      await call({ type: 'clearEvents' });
      check('clearEvents 清空日志', () => eq(storage.data.events.length, 0));
    }

    console.log('\n[Worker 状态恢复]');
    {
      const storage = { data: { enabled: true, __state: { checking: true } } };
      let calls = 0;
      const fetchImpl = async () => {
        calls += 1;
        // 审查 extension-mobile-1：默认探针需命中 canary 正文才判放行。
        return { ok: true, status: 200, text: async () => 'Microsoft Connect Test' };
      };
      const first = loadBackground(storage, fetchImpl);
      const a = await first.api.checkOnce();
      const b = await first.api.checkOnce();
      const restarted = loadBackground(storage, fetchImpl);
      const c = await restarted.api.checkOnce();
      check('旧互斥状态不阻止连续检测及 Worker 重建', () => {
        truthy(a.online && b.online && c.online);
        eq(calls, 3);
        eq(Object.hasOwn(storage.data.__state, 'checking'), false);
      });
    }

    console.log('\n[事件日志上限]');
    {
      const storage = { data: { enabled: true, maxEvents: 5 } };
      const { api } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      for (let i = 0; i < 9; i += 1) {
        await api.logEvent('info', 'probe', `第 ${i} 条`);
      }
      check('日志按 maxEvents 截断且最新的在前', () => {
        eq(storage.data.events.length, 5);
        truthy(storage.data.events[0].message.includes('第 8 条'), storage.data.events[0].message);
      });
    }

    console.log('\n[优先使用本地服务]');

    // 本地服务可用：掉线时把这一轮交给它，而不是走扩展自己的 fetch 登录
    {
      const storage = { data: { enabled: true, portalUrl: 'http://portal/login' } };
      const calls = [];
      let checkOptions = null;
      const { api } = loadBackground(storage, async (url, options = {}) => {
        calls.push(url);
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true, version: '1.4.0' }) };
        }
        if (url.endsWith('/api/check')) {
          checkOptions = options;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              results: [{ online: true, state: 'online', message: '网络已放行' }],
            }),
          };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('本地服务可用时交给它处理', () => {
        eq(result.via, 'local-service');
        eq(result.online, true);
        truthy(calls.some(u => u.endsWith('/api/check')), '调用了 /api/check');
        eq(storage.data.__state.online, true);
      });
      // 默认配置（服务只在 127.0.0.1）不该带令牌：服务端按「扩展来源 + 回环」放行。
      // 带上多余的头只会让排查问题时更难看清是谁在拦。
      check('未配置令牌时不带 X-CampusNet-Token', () => {
        const headers = (checkOptions && checkOptions.headers) || {};
        eq(headers['X-CampusNet-Token'], undefined, '令牌头');
        eq(headers['Content-Type'], 'application/json', '内容类型');
      });
    }

    // 服务绑到局域网（serve --host 0.0.0.0）时 /api/check 要求显式令牌，必须带上
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          apiToken: 'tok-abcdefghijklmnop',
        },
      };
      let checkOptions = null;
      const { api } = loadBackground(storage, async (url, options = {}) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          checkOptions = options;
          return {
            ok: true,
            status: 200,
            json: async () => ({ ok: true, results: [{ online: true, state: 'online' }] }),
          };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      await api.checkOnce();
      check('配置了令牌就给 /api/check 带上令牌头', () => {
        const headers = (checkOptions && checkOptions.headers) || {};
        eq(headers['X-CampusNet-Token'], 'tok-abcdefghijklmnop', '令牌头');
      });
    }

    // 本地服务不可用（没装 / 端口不同 / 需要令牌）：静默回落，不能报错
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
        },
      };
      let posted = 0;
      const { api } = loadBackground(storage, async (url) => {
        if (url.includes('127.0.0.1:2268')) throw new Error('Failed to fetch');
        if (url === 'http://portal/login') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        if (url === 'http://probe.test/x') {
          return { status: 302, headers: { get: () => 'http://portal/login' } };
        }
        return { ok: true, status: 200 };
      });
      await api.checkOnce();
      check('本地服务不可用时回落到扩展自己的登录', () => {
        eq(posted, 1, '扩展自己发起了登录');
      });
    }

    // —— DEFAULTS 有两份副本：background.js 与 options.js（设置页脚本，审查 P1
    // extension-mobile-1 从 options.html 的内联脚本抽成了外链文件——MV3 默认 CSP
    // 不放行内联脚本）。
    // 两边各自被 chrome.storage 读写，少列一个键，「恢复默认设置」
    // （remove(Object.keys(DEFAULTS))）就会漏掉它，load() 那侧还会读到 undefined。
    // 典型的「改一处忘另一处」，用文本对照锁住，不靠人记得。
    describe('默认配置 DEFAULTS（两份副本）');
    check('options.js 的 DEFAULTS 键与 background.js 完全一致', () => {
      const keysOf = (file) => {
        const src = fs.readFileSync(path.join(__dirname, file), 'utf8');
        const m = /const DEFAULTS = \{[\s\S]*?\n\};/.exec(src);
        if (!m) throw new Error(`${file} 里没找到 DEFAULTS`);
        const literal = m[0].replace(/^const DEFAULTS = /, '').replace(/;$/, '');
        return Object.keys(vm.runInNewContext('(' + literal + ')')).sort();
      };
      eq(
        JSON.stringify(keysOf('options.js')),
        JSON.stringify(keysOf('background.js')),
        '两处 DEFAULTS 的键集合必须相同'
      );
    });

    // —— 审查 P1（extension-mobile-1）：MV3 默认 CSP 的 script-src 只有 'self'，
    // 内联 <script> 会被浏览器拦掉、整页脚本不执行（扩展 UI 直接变死）。
    // popup/options 的脚本已抽成外链 popup.js / options.js——这里锁住「页面
    // 不含内联脚本 + 引用的外链 js 存在且可解析」。控制台（../index.html）是
    // 自托管单文件（不是扩展页，不受 MV3 CSP 约束），仍按内联脚本解析。
    describe('扩展页脚本外链且可解析（popup.js / options.js / 控制台 index.html）');
    for (const rel of ['popup.html', 'options.html']) {
      check(`${rel} 不含内联脚本且外链脚本可解析`, () => {
        const html = fs.readFileSync(path.join(__dirname, rel), 'utf8');
        const inline = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)]
          .map(m => m[1])
          .filter(src => src.trim());
        if (inline.length) throw new Error(`${rel} 仍有内联脚本（MV3 默认 CSP 会拦截）`);
        const srcs = [...html.matchAll(/<script[^>]*\bsrc=["']([^"']+)["']/gi)].map(m => m[1]);
        if (!srcs.length) throw new Error(`${rel} 没有引用外链脚本`);
        for (const src of srcs) {
          const file = path.join(__dirname, src);
          if (!fs.existsSync(file)) throw new Error(`${rel} 引用的 ${src} 不存在`);
          new vm.Script(fs.readFileSync(file, 'utf8'), { filename: src });
        }
      });
    }
    check('../index.html 的内联脚本能被解析', () => {
      const rel = '../index.html';
      const html = fs.readFileSync(path.join(__dirname, rel), 'utf8');
      const scriptRe = new RegExp('<script[^>]*>([\\s\\S]*?)</script[^>]*>', 'gi');
      const scripts = [...html.matchAll(scriptRe)].map(m => m[1]);
      if (!scripts.length) throw new Error(`${rel} 里没有内联脚本`);
      scripts.forEach((src, i) => {
        try {
          new vm.Script(src, { filename: `${rel}#${i + 1}` });
        } catch (e) {
          throw new Error(`${rel} 第 ${i + 1} 段脚本解析失败：${e.message}`);
        }
      });
    });

    /* ==================================================================
       本轮修复的回归用例（追加在末尾，不改动上面任何已有用例）
       ================================================================== */

    describe('④ classify 判定顺序（与后端 portal.classify_response 对齐）');

    console.log('\n[classify 判定顺序重写]');
    // 顺序本身是这次改动的核心，逐条锁住：
    //  - 成功标记必须带边界：裸子串 `"result":1` 会命中 `"result":10` / `"result":12`，
    //    旧代码把它们判成成功，用户以为连上了、其实没有；等号写法 `result=1` 同理，
    //    两侧都从同一条正则派生，只卡一侧会让 `result=10` 掉进 2xx 兜底；
    //  - `result` 字段存在但不是 1（含 Dr.COM 的 -1）一律失败，
    //    否则会掉进最后的 2xx 兜底被判成功；
    //  - 凭据被拒必须排在「已在线」之前：同一条响应里既写了密码错误又写了「已在线」时，
    //    旧代码先命中「已在线」→ already_online，用户被告知「账号已在线」，
    //    实际是自己密码错了，永远连不上还查不出原因；
    //  - 「已在线」只认完整措辞（旧表只有「已在线」「already online」），
    //    「已经在线」「重复登录」「already_online」这三条是这次新补的识别项。
    const orderCases = [
      ['result:10 判失败（"result":1 的后缀是 0）', '{"result":10}', 200, '/', 'failed'],
      ['result:12 判失败（"result":1 的后缀是 2）', '{"result":12}', 200, '/', 'failed'],
      ['Dr.COM result:-1 判失败', '{"result":-1}', 200, '/', 'failed'],
      ['result=10 判失败（等号写法同样要卡边界）', 'result=10', 200, '/', 'failed'],
      ['result=12 判失败（等号写法）', 'result=12', 200, '/', 'failed'],
      ['result = 10 判失败（等号两侧带空格）', 'result = 10', 200, '/', 'failed'],
      ['result=1 判成功（等号写法）', 'result=1&msg=ok', 200, '/', 'success'],
      ['密码错误 + 已在线 同现 → 判失败（凭据优先）', '您的密码错误，且该账号已在线', 200, '/', 'failed'],
      ['「已经在线」判已在线', '您的账号已经在线', 200, '/', 'already_online'],
      ['「重复登录」判已在线', '请勿重复登录', 200, '/', 'already_online'],
      ['「already_online」下划线写法判已在线', 'already_online', 200, '/', 'already_online'],
    ];
    for (const [name, text, status, url, expected] of orderCases) {
      check(name, () => eq(probeApi.classify(text, status, url).state, expected, 'state'));
    }

    // 裸「在线」子串不能判成已在线：「在线客服」「在线时长」是普通页面文案。
    // 这一条是防回归护栏——旧、新实现都不会命中，加它是防止以后有人图省事
    // 把 token 表里的「已在线」放宽成裸「在线」。
    check('裸「在线」子串不判成已在线', () => {
      eq(probeApi.classify('在线客服系统', 200, '/').state === 'already_online', false, '在线客服');
      eq(probeApi.classify('当前在线时长 3 小时', 200, '/').state === 'already_online', false, '在线时长');
    });

    // 成功标记优先于失败措辞：门户成功页里常夹着「登录失败」的脚本模板/提示文案。
    // 这也是护栏（成功分支一直在最前），用来钉住「顺序不能倒过来」。
    check('成功页里夹着「登录失败」仍判成功', () => {
      eq(probeApi.classify('{"result":1} 登录失败提示模板', 200, '/').state, 'success', 'state');
    });

    describe('⑤ 本地服务返回空账号列表');

    console.log('\n[checkOnce 遇 results:[]]');
    {
      // 本地服务通了，但一个启用的账号都没有：它这一轮其实什么都没说。
      // 旧代码 `results.length > 0 && …` 恒为 false，于是「还没添加账号」被显示成
      // 「掉线」，日志还写着「交给本地服务」——用户看着像本地服务报了掉线。
      const storage = { data: { enabled: true, portalUrl: 'http://portal/login' } };
      const { api } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          return { ok: true, status: 200, json: async () => ({ ok: true, results: [] }) };
        }
        // 探活地址一律 302 跳门户 = 未放行
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();

      check('空账号列表判 no_accounts，不再伪装成掉线', () => {
        eq(result.reason, 'no_accounts', 'reason');
        eq(result.online, false, 'online');
      });
      check('空账号的日志说「没有账号」而不是「交给本地服务」', () => {
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        truthy(messages.includes('本地服务没有启用的账号'), messages);
        eq(messages.includes('交给本地服务'), false, '不该出现「交给本地服务」');
      });
      check('空账号时 lastMessage 同时点名探活未放行与本地服务无账号', () => {
        const last = storage.data.__state.lastMessage || '';
        truthy(last.includes('探活未放行'), last);
        truthy(last.includes('本地服务里没有启用的账号'), last);
      });
    }

    describe('⑥ 安装/更新处理与 alarm 周期下限');

    console.log('\n[onInstalled 只在首次安装清日志]');
    {
      const storage = { data: { events: [{ id: 'keep-1' }, { id: 'keep-2' }], enabled: false } };
      const { chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      // 监听器是 async 的，返回 promise，必须 await
      await chrome.__listeners.installed({ reason: 'update' });
      check('update 不清空事件日志', () => {
        eq((storage.data.events || []).length, 2, '事件条数');
      });
    }
    {
      const storage = { data: { events: [{ id: 'old' }], enabled: false } };
      const { chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      await chrome.__listeners.installed({ reason: 'install' });
      check('install 清空事件日志', () => {
        eq((storage.data.events || []).length, 0, '事件条数');
      });
    }

    console.log('\n[alarm 周期下限 ALARM_MIN_MINUTES]');
    {
      // 下限是 0.5 分钟（已打包扩展 Chrome 的硬限制是 30 秒）。旧代码写死
      // Math.max(0.25, …)，配了 0.05 时会创建 0.25 的周期，代码与实际行为对不上。
      const storage = { data: { intervalMinutes: 0.05 } };
      const { api, chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      await api.setEnabled(true);
      check('过小的 intervalMinutes 被抬到 0.5 分钟', () => {
        const alarm = chrome.__alarms.find(a => a.name === 'campusnet-check');
        truthy(alarm, '创建了闹钟');
        eq(alarm.periodInMinutes, 0.5, 'periodInMinutes');
      });
    }

    describe('⑦ onAlarm：Worker 回收后先 load 再判掉线');

    console.log('\n[首轮掉线判定（模块状态为初值）]');
    {
      // 模拟 MV3 回收 worker 后 alarm 再次触发：新建 sandbox，模块级 state 回到初值
      // （online: null），但 storage 里持久化的状态是「已掉线」。旧代码直接读
      // state.online（null），而 null !== false 恒成立，于是每轮都判成「刚刚掉线」，
      // 只要当前掉线就反复弹通知。新代码先 await load() 把持久化状态读回来，
      // before 就是 false，判定为「持续掉线」，不再通知。
      const storage = {
        data: { enabled: true, __state: { online: false, lastCheckedAt: 0, lastMessage: '未放行' } },
      };
      const { chrome } = loadBackground(storage, async () => ({
        status: 302, headers: { get: () => '/p' },
      }));
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      check('持久化状态本就掉线 → 不再重复通知', () => {
        eq(chrome.__notifications.length, 0, '通知条数');
      });
      // state.notified 是只写不读的死字段，已彻底删除；saveState 只持久化
      // online / lastCheckedAt / lastMessage。旧代码在 onAlarm 里写
      // state.notified = dropped 并 saveState，会留下这个键。
      check('持久化状态里不含已删除的 notified 字段', () => {
        eq(Object.hasOwn(storage.data.__state || {}, 'notified'), false, 'notified 键');
      });
    }
    {
      // 正向对照：持久化状态是在线，本轮探活失败 → 恰好通知 1 次，
      // 确认修复没有把该报的掉线也一起吞掉。（此条在新旧代码下都应通过。）
      const storage = {
        data: { enabled: true, __state: { online: true, lastCheckedAt: 0, lastMessage: '网络已放行' } },
      };
      const { chrome } = loadBackground(storage, async () => ({
        status: 302, headers: { get: () => '/p' },
      }));
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      check('持久化状态在线且本轮掉线 → 恰好通知一次', () => {
        eq(chrome.__notifications.length, 1, '通知条数');
      });
    }

    describe('⑧ 审查 extension-mobile-2/3：门户留空交给本地服务、/api/check 超时');

    console.log('\n[extension-mobile-2：portalUrl 留空 + 本地服务可用]');
    {
      // 设置页明示「门户地址留空是合法状态（只探活、登录交给本地服务）」。
      // 旧代码先判 !portalUrl 直接 no_portal，本地服务永远收不到 /api/check。
      const storage = { data: { enabled: true, portalUrl: '' } };
      const calls = [];
      const { api } = loadBackground(storage, async (url) => {
        calls.push(url);
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              results: [{ online: true, state: 'online', message: '网络已放行' }],
            }),
          };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('门户留空时仍把这一轮交给本地服务', () => {
        eq(result.via, 'local-service', 'via');
        eq(result.online, true, 'online');
        truthy(calls.some(u => u.endsWith('/api/check')), '调用了 /api/check');
        eq(result.reason, undefined, '不该是 no_portal');
      });
      check('门户留空交给本地服务时不再记「未配置门户地址」', () => {
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        eq(messages.includes('未配置门户地址'), false, messages);
      });
    }
    {
      // 门户留空 + 本地服务不可用：仍应回落到 no_portal（不能变成别的错误）
      const storage = { data: { enabled: true, portalUrl: '' } };
      const { api } = loadBackground(storage, async (url) => {
        if (url.includes('127.0.0.1:2268')) throw new Error('Failed to fetch');
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('门户留空且本地服务不可用仍判 no_portal', () => {
        eq(result.reason, 'no_portal');
        eq(result.online, false);
      });
    }
    {
      // 门户留空 + 关掉本地服务：扩展无事可做，保持 no_portal
      const storage = { data: { enabled: true, portalUrl: '', useLocalService: false } };
      let localCalls = 0;
      const { api } = loadBackground(storage, async (url) => {
        if (url.includes('127.0.0.1:2268')) localCalls += 1;
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('门户留空且关闭本地服务时不请求本地服务、判 no_portal', () => {
        eq(result.reason, 'no_portal');
        eq(localCalls, 0, '本地服务请求次数');
      });
    }

    console.log('\n[extension-mobile-3：/api/check 超时与不再回落双登录]');
    // 迷你 fetch：尊重 AbortSignal，让旧代码的 2 秒超时真的会中止请求
    function abortableFetch(handler) {
      return (url, options = {}) => {
        const { signal } = options;
        return new Promise((resolve, reject) => {
          const abortErr = () => {
            const e = new Error('The operation was aborted.');
            e.name = 'AbortError';
            return e;
          };
          if (signal && signal.aborted) { reject(abortErr()); return; }
          const onAbort = () => reject(abortErr());
          if (signal) signal.addEventListener('abort', onAbort, { once: true });
          Promise.resolve().then(() => handler(url, options)).then(
            (v) => { if (signal) signal.removeEventListener('abort', onAbort); resolve(v); },
            (e) => { if (signal) signal.removeEventListener('abort', onAbort); reject(e); },
          );
        });
      };
    }
    {
      // /api/check 直接 AbortError（等价于超时）→ 不能再回落扩展自己的登录
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
        },
      };
      let posted = 0;
      const { api } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          const e = new Error('aborted');
          e.name = 'AbortError';
          throw e;
        }
        if (url === 'http://portal/login') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('/api/check 超时后不回落扩展登录', () => {
        eq(posted, 0, '扩展不该再向门户 POST 登录');
        eq(result.via, 'local-service', 'via');
        eq(result.reason, 'timeout', 'reason');
        // 审查 extension-mobile-4：超时不是掉线结论，沿用上一轮状态（此处无历史状态 → null）。
        eq(result.online, null, '沿用上一轮状态 prevOnline（初值 null）');
      });
      check('超时日志说明本轮不再由扩展重复登录', () => {
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        truthy(messages.includes('本地服务检测超时'), messages);
        eq(messages.includes('登录结果'), false, '不该出现扩展登录结果');
      });
    }
    {
      // 完整检测常超过 2 秒：mock 让 /api/check 2.1 秒后才返回。
      // 旧代码 2 秒超时会中止并回落扩展登录；新代码 60 秒超时下应正常拿到结果。
      // 用假时钟快进这 2.1 秒——真 setTimeout 只会让单测白睡 2.1 秒。
      const clock = makeFakeClock();
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
        },
      };
      let posted = 0;
      const { api } = loadBackground(storage, abortableFetch(async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          await new Promise(r => clock.setTimeout(r, 2100));
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              results: [{ online: true, state: 'online', message: '网络已放行' }],
            }),
          };
        }
        if (url === 'http://portal/login') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      }), { setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout });
      const pending = api.checkOnce();
      // 让探活、/api/health 这些立即返回的请求跑完，停在 /api/check 的 2.1 秒上。
      await flushUi();
      check('/api/check 超时放宽到 60 秒，不再排旧的 2 秒超时', () => {
        const at = clock.pending();
        eq(at.includes(60000), true, `定时器：${at.join(',')}`);
        eq(at.includes(2000), false, `不应再排 2 秒超时：${at.join(',')}`);
      });
      clock.advance(2100);
      const result = await pending;
      check('超过 2 秒的本地服务检测不被中止、不回落扩展登录', () => {
        eq(result.via, 'local-service', 'via');
        eq(result.online, true, 'online');
        eq(posted, 0, '扩展没发起登录');
      });
    }
    {
      // /api/health 仍维持 2 秒短超时：健康检查超时应继续回落扩展实现
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
        },
      };
      let posted = 0;
      const { api } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          const e = new Error('aborted');
          e.name = 'AbortError';
          throw e;
        }
        if (url === 'http://portal/login') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      await api.checkOnce();
      check('/api/health 超时仍静默回落扩展登录', () => {
        eq(posted, 1, '扩展发起登录');
      });
    }

    describe('⑨ 审查 extension-mobile-4：/api/check 409（监控检测中）不算服务不可用');
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
          __state: { online: true, lastCheckedAt: 0, lastMessage: '网络已放行' },
        },
      };
      let posted = 0;
      const { api } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          return {
            ok: false,
            status: 409,
            json: async () => ({ ok: false, error: '监控正在检测中，请等待本轮完成后再试', checking: true }),
          };
        }
        if (url === 'http://portal/login') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const result = await api.checkOnce();
      check('409 时不回落扩展自己的登录', () => eq(posted, 0, '扩展登录请求次数'));
      check('409 返回 busy 并沿用上一轮状态', () => {
        eq(result.via, 'local-service', 'via');
        eq(result.reason, 'busy', 'reason');
        eq(result.online, true, 'online 沿用 prevOnline');
        eq(storage.data.__state.online, true, '持久化状态沿用 prevOnline');
      });
      check('409 不写「登录结果」日志', () => {
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        eq(messages.includes('登录结果'), false, messages);
        truthy(messages.includes('检测中'), messages);
      });
    }
    {
      // 对照：/api/check 返回 401（令牌无效）仍应回落扩展自己的登录
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
        },
      };
      let posted = 0;
      const { api } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          return { ok: false, status: 401, json: async () => ({ ok: false, error: '令牌无效' }) };
        }
        if (url === 'http://portal/login') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '{"result":1}' };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      await api.checkOnce();
      check('401 仍回落扩展自己的登录', () => eq(posted, 1, '扩展登录请求次数'));
    }

    describe('⑨ 审查 extension-mobile-5：登录重定向判定在测试沙箱里真的会执行');
    {
      const loginWith = (portal, responseFields) => {
        const { api } = loadBackground({ data: {} }, async () => ({
          ok: true,
          status: 200,
          text: async () => '{"result":1}',
          ...responseFields,
        }));
        return api.loginByFetch(portal, 'u', 'p', {}, 'plain');
      };

      check('沙箱注入了 URL，typeof 守卫不再整体跳过', () => {
        const { api } = loadBackground({ data: {} }, async () => ({}));
        eq(typeof api.URL, 'function', 'sandbox.URL');
      });

      const cross = await loginWith('http://portal.test/login', {
        url: 'http://other.test/login',
        redirected: true,
      });
      check('跨源重定向判失败', () => {
        eq(cross.state, 'error', 'state');
        truthy(cross.message.includes('其他源'), cross.message);
      });

      const noUrl = await loginWith('http://portal.test/login', {
        url: '',
        redirected: true,
      });
      check('被重定向但读不到最终地址判失败', () => {
        eq(noUrl.state, 'error', 'state');
        truthy(noUrl.message.includes('重定向'), noUrl.message);
      });

      const same = await loginWith('http://portal.test/login', {
        url: 'http://portal.test/ok',
        redirected: true,
      });
      check('同源重定向仍按 classify 判定', () => eq(same.state, 'success', 'state'));

      const noRedirect = await loginWith('http://portal.test/login', {});
      check('无 url / redirected 字段时照常 classify', () => eq(noRedirect.state, 'success', 'state'));
    }

    /* ==================================================================
       G3_web_mobile 回归用例（审查 v2.16.0）
       ================================================================== */

    describe('⑩ 审查 extension-mobile-6：options.js / popup.js 行为回归');

    console.log('\n[options.js：saveSettings 校验与权限申请]');
    {
      const storage = { data: {} };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.dom.$('portalUrl').value = 'http://portal.example/login';
      ui.dom.$('probeUrls').value = 'http://probe.test/x\nhttps://probe2.test/y';
      ui.dom.$('username').value = 'u';
      ui.dom.$('password').value = 'p';
      ui.dom.$('intervalMinutes').value = '1';
      await ui.dom.$('btnSave').onclick();
      await flushUi();
      check('saveSettings 合法配置写入 storage 并申请对应源权限', () => {
        eq(storage.data.portalUrl, 'http://portal.example/login', 'portalUrl');
        eq(storage.data.probeUrls, ['http://probe.test/x', 'https://probe2.test/y'], 'probeUrls');
        const req = ui.chrome.__permissions.find(c => c.type === 'request');
        truthy(req, '调用了 permissions.request');
        eq(req.origins, [
          'http://portal.example/*', 'https://portal.example/*',
          'http://probe.test/*', 'https://probe.test/*',
          'http://probe2.test/*', 'https://probe2.test/*',
        ], '申请源（审查 extension-mobile-2：每个 host 同时覆盖 http 与 https）');
        eq(ui.dom.$('toast').textContent, '设置已保存', 'toast');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.dom.$('portalUrl').value = 'http://portal.example/login';
      ui.dom.$('probeUrls').value = 'www.msftconnecttest.com/connecttest.txt';
      await ui.dom.$('btnSave').onclick();
      check('saveSettings 拒绝无 scheme 的探测地址且不保存', () => {
        truthy(ui.dom.$('toast').textContent.includes('探测地址要以 http://'), ui.dom.$('toast').textContent);
        eq(storage.data.portalUrl, undefined, '没有写入 portalUrl');
        eq(ui.chrome.__permissions.length, 0, '没申请权限');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.dom.$('portalUrl').value = '10.0.0.1/login';
      ui.dom.$('probeUrls').value = 'http://probe.test/x';
      await ui.dom.$('btnSave').onclick();
      check('saveSettings 拒绝非 http/https 门户地址', () => {
        truthy(ui.dom.$('toast').textContent.includes('门户地址要以 http:// 或 https:// 开头'), ui.dom.$('toast').textContent);
        eq(storage.data.portalUrl, undefined, '没有写入 portalUrl');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.chrome.permissions.__requestResult = false;
      ui.dom.$('portalUrl').value = 'http://portal.example/login';
      ui.dom.$('probeUrls').value = 'http://probe.test/x';
      await ui.dom.$('btnSave').onclick();
      check('saveSettings 权限被拒时不保存并提示', () => {
        truthy(ui.dom.$('toast').textContent.includes('设置未保存'), ui.dom.$('toast').textContent);
        eq(storage.data.portalUrl, undefined, '没有写入 portalUrl');
        eq(ui.chrome.__sendCalls.some(m => m && m.type === 'applySchedule'), false, '不该重建闹钟');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.dom.$('portalUrl').value = 'http://portal.example/login';
      ui.dom.$('probeUrls').value = 'http://probe.test/x';
      ui.dom.$('intervalMinutes').value = '0.2';
      await ui.dom.$('btnSave').onclick();
      check('saveSettings 把过小间隔夹到 0.5 分钟并写回输入框', () => {
        eq(storage.data.intervalMinutes, 0.5, 'intervalMinutes');
        eq(ui.dom.$('intervalMinutes').value, 0.5, '写回输入框');
      });
    }

    console.log('\n[options.js：升级后缺少主机权限提示与重新授权]');
    {
      const storage = {
        data: {
          portalUrl: 'http://portal.example/login',
          probeUrls: ['http://probe.test/x'],
        },
      };
      const ui = loadUiScript('options.js', storage, {
        permissions: { __granted: new Set() },
      });
      await flushUi();
      check('loadSettings 检测到已存配置缺权限时显示常驻提示', () => {
        eq(ui.dom.$('permNotice').hidden, false, '提示可见');
        truthy(ui.dom.$('permNoticeText').textContent.includes('http://portal.example/*'),
          ui.dom.$('permNoticeText').textContent);
        truthy(ui.dom.$('permNoticeText').textContent.includes('重新授权'),
          ui.dom.$('permNoticeText').textContent);
      });
      await ui.dom.$('btnRegrant').onclick();
      await flushUi();
      check('点「重新授权」按已存地址申请权限，成功后隐藏提示', () => {
        const req = ui.chrome.__permissions.find(c => c.type === 'request');
        truthy(req, '调用了 permissions.request');
        eq(req.origins, [
          'http://portal.example/*', 'https://portal.example/*',
          'http://probe.test/*', 'https://probe.test/*',
        ], '申请源（审查 extension-mobile-2：双向 scheme）');
        eq(ui.dom.$('permNotice').hidden, true, '提示已隐藏');
      });
    }
    {
      const storage = {
        data: {
          portalUrl: 'http://portal.example/login',
          probeUrls: ['http://probe.test/x'],
        },
      };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      check('已授权时不显示权限提示', () => eq(ui.dom.$('permNotice').hidden, true, '提示隐藏'));
    }

    console.log('\n[options.js：btnProbe 权限与探测结果]');
    {
      // 审查 extension-mobile-5：探测框里的地址必须先保存过，才允许对它的源申请权限。
      const storage = { data: { probeUrls: ['http://probe.test/x'] } };
      let fetches = 0;
      const ui = loadUiScript('options.js', storage, {
        fetch: async () => { fetches += 1; return { ok: true, status: 200 }; },
      });
      await flushUi();
      ui.chrome.permissions.__requestResult = false;
      ui.dom.$('probeUrls').value = 'http://probe.test/x';
      await ui.dom.$('btnProbe').onclick();
      check('btnProbe 未授权时提示先保存授权且不发 fetch', () => {
        truthy(ui.dom.$('probeResult').textContent.includes('未授权访问这些地址'),
          ui.dom.$('probeResult').textContent);
        eq(fetches, 0, '没有发出 fetch');
      });
    }
    {
      const storage = { data: {} };
      let fetches = 0;
      const ui = loadUiScript('options.js', storage, {
        fetch: async () => { fetches += 1; return { ok: true, status: 200 }; },
      });
      await flushUi();
      ui.dom.$('probeUrls').value = 'http://probe.test/x';
      await ui.dom.$('btnProbe').onclick();
      check('btnProbe 对未保存的地址不申请权限、提示先保存且不发 fetch', () => {
        const req = ui.chrome.__permissions.find(c => c.type === 'request');
        eq(req, undefined, '没有申请可选主机权限');
        eq(fetches, 0, '没有发出 fetch');
        const text = ui.dom.$('probeResult').textContent;
        truthy(text.includes('尚未保存授权'), text);
        truthy(text.includes('保存设置'), text);
      });
    }
    {
      const storage = { data: { probeUrls: ['http://probe.test/x'] } };
      let fetches = 0;
      const ui = loadUiScript('options.js', storage, {
        fetch: async () => {
          fetches += 1;
          return { type: 'basic', status: 200, ok: true, headers: { get: () => null } };
        },
      });
      await flushUi();
      ui.dom.$('probeUrls').value = 'http://probe.test/x';
      await ui.dom.$('btnProbe').onclick();
      check('btnProbe 放行时显示 HTTP 200', () => {
        eq(fetches, 1, 'fetch 次数');
        truthy(ui.dom.$('probeResult').textContent.includes('已放行（HTTP 200）'),
          ui.dom.$('probeResult').textContent);
      });
    }

    console.log('\n[options.js：btnReset]');
    {
      const storage = {
        data: {
          portalUrl: 'http://portal.example/login',
          probeUrls: ['http://probe.test/x'],
          enabled: true,
          __state: { online: true },
        },
      };
      const ui = loadUiScript('options.js', storage, { confirm: () => true });
      await flushUi();
      await ui.dom.$('btnReset').onclick();
      await flushUi();
      check('btnReset 清空 DEFAULTS 配置并回填默认值', () => {
        eq(storage.data.portalUrl, undefined, 'portalUrl 已清');
        eq(storage.data.enabled, undefined, 'enabled 已清');
        eq(ui.dom.$('portalUrl').value, '', '表单回填为空');
        eq(ui.dom.$('toast').textContent, '已恢复默认', 'toast');
        eq(ui.dom.$('permNotice').hidden, true, '重置后不显示权限提示');
      });
    }

    console.log('\n[popup.js：refresh 与按钮兜底]');
    {
      const storage = {
        data: { events: [{ ts: '2026-01-01T00:00:00Z', level: 'info', message: '网络已放行' }] },
      };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = () => ({
        ok: true,
        state: { checking: false, online: true, lastMessage: '网络已放行' },
        settings: { enabled: true, portalUrl: 'http://portal.example/login' },
      });
      await ui.api.refresh();
      check('refresh 正常渲染在线状态与事件列表', () => {
        eq(ui.dom.$('dot').className, 'dot on', 'dot');
        eq(ui.dom.$('msg').textContent, '网络已放行', 'msg');
        eq(ui.dom.$('btnToggle').textContent, '停止监控', '按钮文案');
        eq(ui.dom.$('btnPortal').disabled, false, '门户按钮可用');
        truthy(ui.dom.$('events').innerHTML.includes('网络已放行'), '事件已渲染');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = () => undefined;
      await ui.api.refresh();
      check('refresh 后台无响应时提示「后台未响应」', () => {
        eq(ui.dom.$('msg').textContent, '后台未响应', 'msg');
        eq(ui.dom.$('msg').className, 'err', 'cls');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendThrows = true;
      ui.chrome.__sendHandler = () => { throw new Error('Extension context invalidated.'); };
      await ui.dom.$('btnCheck').onclick();
      check('btnCheck 在 sendMessage 同步抛错时不产生未捕获拒绝并提示失败', () => {
        truthy(ui.dom.$('msg').textContent.includes('Extension context invalidated'),
          ui.dom.$('msg').textContent);
        eq(ui.dom.$('msg').className, 'err', 'cls');
        eq(ui.dom.$('btnCheck').disabled, false, '按钮解锁');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = (msg) => {
        if (msg.type === 'checkNow') return { ok: true, result: { skipped: true } };
        return {
          ok: true,
          state: { checking: false, online: true, lastMessage: '网络已放行' },
          settings: { enabled: true, portalUrl: 'http://p' },
        };
      };
      await ui.dom.$('btnCheck').onclick();
      check('btnCheck 被 skipped 时提示「已有检测正在进行」', () => {
        eq(ui.dom.$('msg').textContent, '已有检测正在进行，请稍候', 'msg');
        eq(ui.dom.$('btnCheck').disabled, false, '按钮解锁');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      let enabled = false;
      ui.chrome.__sendHandler = (msg) => {
        if (msg.type === 'getState') {
          return { ok: true, state: { checking: false, online: null }, settings: { enabled, portalUrl: 'http://p' } };
        }
        if (msg.type === 'setEnabled') { enabled = !!msg.enabled; return { ok: true, enabled }; }
        return { ok: true };
      };
      await ui.dom.$('btnToggle').onclick();
      check('btnToggle 以后台状态为准切换并提示', () => {
        eq(enabled, true, '后台 enabled');
        eq(ui.dom.$('msg').textContent, '监控已开启', 'msg');
        eq(ui.dom.$('btnToggle').disabled, false, '按钮解锁');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = (msg) => {
        if (msg.type === 'getState') {
          return { ok: true, state: { checking: false, online: null }, settings: { enabled: false, portalUrl: 'http://p' } };
        }
        if (msg.type === 'setEnabled') return { ok: false, error: '后台忙' };
        return { ok: true };
      };
      await ui.dom.$('btnToggle').onclick();
      check('btnToggle 切换失败时显示原因并解锁', () => {
        truthy(ui.dom.$('msg').textContent.includes('后台忙'), ui.dom.$('msg').textContent);
        eq(ui.dom.$('btnToggle').disabled, false, '按钮解锁');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.dom.$('linkOptions').onclick({ preventDefault() {} });
      check('设置链接调用 openOptionsPage', () => eq(ui.chrome.__openedOptions, 1, 'openOptionsPage 次数'));
    }

    describe('⑪ 审查 extension-mobile-1：升级后可选主机权限被收回的提示');
    {
      // 模拟 2.14 → 2.16 升级：已存门户/探活地址，但旧的必需权限被 Chrome 收回
      const storage = {
        data: {
          events: [{ id: 'keep', ts: '2026-01-01T00:00:00Z', level: 'info', stage: 'x', message: '旧事件' }],
          enabled: false,
          portalUrl: 'http://portal.example/login',
          probeUrls: ['http://probe.test/x'],
        },
      };
      const { chrome } = loadBackground(storage, async () => ({ status: 302, headers: { get: () => 'http://portal/login' } }));
      chrome.permissions.__granted = new Set();
      await chrome.__listeners.installed({ reason: 'update' });
      check('onInstalled(update) 保留旧日志并写入缺主机权限提示', () => {
        eq((storage.data.events || []).some(e => e.id === 'keep'), true, '旧事件保留');
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        truthy(messages.includes('缺少访问'), messages);
        truthy(messages.includes('请到设置页重新保存'), messages);
      });
    }
    {
      // 缺权限时探活失败：事件日志与 lastMessage 都要点出缺少主机权限
      const storage = {
        data: {
          enabled: true,
          portalUrl: '',
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
        },
      };
      const { api, chrome } = loadBackground(storage, async () => ({
        status: 302, headers: { get: () => 'http://portal/login' },
      }));
      chrome.permissions.__granted = new Set();
      const r = await api.checkOnce();
      check('checkOnce 缺主机权限时在日志与 lastMessage 提示重新保存授权', () => {
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        truthy(messages.includes('缺少主机权限'), messages);
        truthy(String(storage.data.__state.lastMessage).includes('缺少主机权限'),
          storage.data.__state.lastMessage);
        // 审查 extension-mobile-1：缺权限导致的探活失败不是掉线结论，沿用上一轮（初值 null）
        eq(r.online, null, 'online');
        eq(r.reason, 'missing_permission', 'reason');
      });
    }
    {
      // 对照：权限已授予时不出现缺权限提示
      const storage = {
        data: {
          enabled: true,
          portalUrl: '',
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
        },
      };
      const { api } = loadBackground(storage, async () => ({
        status: 302, headers: { get: () => 'http://portal/login' },
      }));
      await api.checkOnce();
      check('权限已授予时不写缺权限提示', () => {
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        eq(messages.includes('缺少主机权限'), false, messages);
      });
    }

    describe('⑫ 审查 extension-mobile-2：alarm 并发被 skipped 时不误报掉线');
    {
      // 手工 checkOnce({force:true}) 探活挂起时触发 alarm：alarm 里 checkOnce 因互斥
      // 返回 skipped，不能拿进行中那轮的中间态去弹「校园网已掉线」。同时进行中那轮
      // 在交给本地服务前不得把 state.online 提前写成 false 并落盘。
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal/login',
          probeUrls: ['http://probe.test/x'],
          __state: { online: true, lastCheckedAt: 1, lastMessage: '网络已放行' },
        },
      };
      let releaseProbe;
      let probeStarted;
      const probeGate = new Promise(r => { releaseProbe = r; });
      const probeStart = new Promise(r => { probeStarted = r; });
      let releaseCheck;
      let checkStarted;
      const checkGate = new Promise(r => { releaseCheck = r; });
      const checkStart = new Promise(r => { checkStarted = r; });
      const { api, chrome } = loadBackground(storage, async (url) => {
        if (url === 'http://probe.test/x') {
          probeStarted();
          await probeGate;
          return { status: 302, headers: { get: () => 'http://portal/login' } };
        }
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          checkStarted();
          await checkGate;
          return {
            ok: false,
            status: 409,
            json: async () => ({ ok: false, error: '监控正在检测中', checking: true }),
          };
        }
        return { status: 302, headers: { get: () => 'http://portal/login' } };
      });
      const running = api.checkOnce({ force: true });
      await probeStart;
      // 探活还没回来时 alarm 触发：checkOnce 被互斥跳过，不得发通知
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      check('alarm 并发命中 skipped 时不会弹掉线通知', () => {
        eq(chrome.__notifications.length, 0, '通知条数');
      });
      releaseProbe();
      await checkStart;
      check('交给本地服务前不把 state.online 提前写 false（无中间态落盘）', () => {
        eq(storage.data.__state.online, true, '持久化状态仍是上一轮在线');
      });
      releaseCheck();
      const result = await running;
      check('本地服务 busy 时最终沿用 prevOnline 且全程无掉线通知', () => {
        eq(result.reason, 'busy', 'reason');
        eq(result.online, true, 'online');
        eq(storage.data.__state.online, true, '最终持久化 online');
        eq(chrome.__notifications.length, 0, '通知条数');
      });
    }

    describe('⑬ review4 G8：扩展权限/提示/回收与异常路径回归');

    console.log('\n[extension-mobile-1：缺权限 + 已配门户 + 登录失败]');
    {
      // 升级后缺可选主机权限：门户地址还在（常见路径），探活 fetch 抛 TypeError，
      // loginByFetch 也会失败。旧实现把 lastMessage 覆盖成裸 Failed to fetch、
      // 判掉线并弹「校园网已掉线」；现在应保留权限提示、沿用上一轮在线状态、不发通知。
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal.example/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
          __state: { online: true, lastCheckedAt: 1, lastMessage: '网络已放行' },
        },
      };
      const { chrome } = loadBackground(storage, async () => { throw new TypeError('Failed to fetch'); });
      chrome.permissions.__granted = new Set();
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      check('缺权限导致探活+登录都失败时保留权限提示、不判掉线、不误发通知', () => {
        const msg = String(storage.data.__state.lastMessage);
        truthy(msg.includes('缺少主机权限'), msg);
        truthy(msg.includes('probe.test'), msg);
        eq(storage.data.__state.online, true, '沿用上一轮在线状态');
        eq(chrome.__notifications.length, 0, '没有弹出掉线通知');
      });
    }

    console.log('\n[extension-mobile-2：popup 开启监控时申请可选主机权限]');
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      let enabled = false;
      ui.chrome.__sendHandler = (msg) => {
        if (msg.type === 'getState') {
          return {
            ok: true,
            state: { checking: false, online: null },
            settings: {
              enabled,
              portalUrl: '',
              probeUrls: [
                'http://www.msftconnecttest.com/connecttest.txt',
                'https://connectivitycheck.gstatic.com/generate_204',
              ],
            },
          };
        }
        if (msg.type === 'setEnabled') { enabled = !!msg.enabled; return { ok: true, enabled }; }
        return { ok: true };
      };
      await ui.dom.$('btnToggle').onclick();
      check('popup 开启监控时在点击手势里申请默认探测地址的主机权限', () => {
        const req = ui.chrome.__permissions.find(c => c.type === 'request');
        truthy(req, '调用了 permissions.request');
        eq(req.origins, [
          'http://www.msftconnecttest.com/*',
          'https://www.msftconnecttest.com/*',
          'http://connectivitycheck.gstatic.com/*',
          'https://connectivitycheck.gstatic.com/*',
        ], '申请源（审查 extension-mobile-2：默认探针 http→https 跳转目标也要授权）');
        eq(enabled, true, '监控已开启');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage, { permissions: { __requestResult: false } });
      await flushUi();
      let enabled = false;
      ui.chrome.__sendHandler = (msg) => {
        if (msg.type === 'getState') {
          return {
            ok: true,
            state: { checking: false, online: null },
            settings: { enabled: false, portalUrl: 'http://portal.example/login' },
          };
        }
        if (msg.type === 'setEnabled') { enabled = !!msg.enabled; return { ok: true, enabled }; }
        return { ok: true };
      };
      await ui.dom.$('btnToggle').onclick();
      check('popup 权限被拒时不打开监控并给出提示', () => {
        eq(enabled, false, '没有开启监控');
        truthy(ui.dom.$('msg').textContent.includes('未授予'), ui.dom.$('msg').textContent);
        eq(ui.dom.$('btnToggle').disabled, false, '按钮解锁');
      });
    }

    console.log('\n[extension-mobile-3：无 scheme 的旧探测地址]');
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: '',
          probeUrls: ['www.msftconnecttest.com/connecttest.txt'],
          useLocalService: false,
        },
      };
      const { api } = loadBackground(storage, async () => { throw new TypeError('Failed to fetch'); });
      const r = await api.checkOnce();
      check('后台对无 scheme 的旧探测地址明确提示「探测地址无效」', () => {
        const msg = String(storage.data.__state.lastMessage);
        truthy(msg.includes('探测地址无效'), msg);
        truthy(msg.includes('www.msftconnecttest.com/connecttest.txt'), msg);
        const messages = (storage.data.events || []).map(e => e.message).join('\n');
        truthy(messages.includes('探测地址无效'), messages);
        eq(r.reason, 'missing_permission', 'reason');
      });
    }
    {
      const storage = {
        data: { portalUrl: '', probeUrls: ['www.msftconnecttest.com/connecttest.txt'] },
      };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      check('设置页对无 scheme 的探测地址显示「探测地址无效」常驻提示', () => {
        eq(ui.dom.$('permNotice').hidden, false, '提示可见');
        const text = ui.dom.$('permNoticeText').textContent;
        truthy(text.includes('探测地址无效'), text);
        truthy(text.includes('www.msftconnecttest.com/connecttest.txt'), text);
      });
    }

    console.log('\n[extension-mobile-4：btnProbe 未放行继续测后面的地址]');
    {
      // 审查 extension-mobile-5：探测前要求这些地址已在保存配置里（否则不申请权限）。
      const storage = { data: { probeUrls: ['http://a.test/x', 'http://b.test/y'] } };
      const seen = [];
      const ui = loadUiScript('options.js', storage, {
        fetch: async (url) => {
          seen.push(url);
          if (url === 'http://a.test/x') {
            return { type: 'opaqueredirect', status: 0, headers: { get: () => null } };
          }
          return { type: 'basic', status: 200, ok: true, headers: { get: () => null } };
        },
      });
      await flushUi();
      ui.dom.$('probeUrls').value = 'http://a.test/x\nhttp://b.test/y';
      await ui.dom.$('btnProbe').onclick();
      check('第一个地址被重定向仍继续测后面地址，任一放行即报放行', () => {
        eq(seen, ['http://a.test/x', 'http://b.test/y'], '两个地址都测了');
        truthy(ui.dom.$('probeResult').textContent.includes('http://b.test/y → 已放行（HTTP 200）'),
          ui.dom.$('probeResult').textContent);
      });
    }
    {
      const storage = { data: { probeUrls: ['http://a.test/x', 'http://b.test/y'] } };
      const ui = loadUiScript('options.js', storage, {
        fetch: async (url) => {
          if (url === 'http://a.test/x') {
            return { type: 'opaqueredirect', status: 0, headers: { get: () => null } };
          }
          return { type: 'basic', status: 503, ok: false, headers: { get: () => null } };
        },
      });
      await flushUi();
      ui.dom.$('probeUrls').value = 'http://a.test/x\nhttp://b.test/y';
      await ui.dom.$('btnProbe').onclick();
      check('全部地址未放行时汇总显示各地址结果', () => {
        const text = ui.dom.$('probeResult').textContent;
        truthy(text.includes('http://a.test/x → 未放行'), text);
        truthy(text.includes('http://b.test/y → HTTP 503'), text);
      });
    }

    console.log('\n[extension-mobile-5：options 处理器 storage 异常有可见提示]');
    {
      const invalidation = async () => { throw new Error('Extension context invalidated.'); };
      const cases = [
        ['btnSave', '保存失败', () => {
          const ui = loadUiScript('options.js', { data: {} });
          return ui;
        }, async ui => {
          ui.dom.$('portalUrl').value = 'http://portal.example/login';
          ui.dom.$('probeUrls').value = 'http://probe.test/x';
          ui.chrome.storage.local.set = invalidation;
          await ui.dom.$('btnSave').onclick();
        }],
        ['btnRegrant', '重新授权失败', () => loadUiScript('options.js', { data: {} }), async ui => {
          ui.chrome.storage.local.get = invalidation;
          await ui.dom.$('btnRegrant').onclick();
        }],
        ['btnReset', '恢复默认失败', () => loadUiScript('options.js', { data: {} }, { confirm: () => true }), async ui => {
          ui.chrome.storage.local.remove = invalidation;
          await ui.dom.$('btnReset').onclick();
        }],
        ['btnExport', '导出失败', () => loadUiScript('options.js', { data: {} }), async ui => {
          ui.chrome.storage.local.get = invalidation;
          await ui.dom.$('btnExport').onclick();
        }],
      ];
      for (const [btn, expectToast, make, act] of cases) {
        const ui = make();
        await flushUi();
        let threw = false;
        try { await act(ui); } catch (e) { threw = true; }
        check(`${btn} 在 storage 抛错时不产生未捕获拒绝并给出提示`, () => {
          eq(threw, false, '没有向外抛错');
          truthy(ui.dom.$('toast').textContent.includes(expectToast), ui.dom.$('toast').textContent);
        });
      }
    }

    console.log('\n[extension-mobile-6：checkOnce 异常路径状态一致且不外抛]');
    {
      const storage = {
        data: {
          enabled: true,
          probeUrls: 5,
          useLocalService: false,
          __state: { online: true, lastCheckedAt: 1, lastMessage: '网络已放行' },
        },
      };
      const { api } = loadBackground(storage, async () => ({
        status: 302, headers: { get: () => 'http://portal/login' },
      }));
      const r = await api.checkOnce();
      check('异常路径返回 online:false 与持久化状态一致', () => {
        eq(r.online, false, '返回值 online');
        eq(storage.data.__state.online, false, '持久化 online 同步为 false');
      });
    }
    {
      const storage = {
        data: { enabled: true, portalUrl: '', probeUrls: ['http://probe.test/x'], useLocalService: false },
      };
      const { api, chrome } = loadBackground(storage, async () => ({
        status: 302, headers: { get: () => 'http://portal/login' },
      }));
      chrome.storage.local.set = async () => { throw new Error('storage dead'); };
      let threw = false;
      let r = null;
      try { r = await api.checkOnce(); } catch (e) { threw = true; }
      check('catch 里的 logEvent/saveState 抛错不会逃出 checkOnce', () => {
        eq(threw, false, '未向外抛错');
        truthy(r && String(r.error).includes('storage dead'), JSON.stringify(r));
        eq(r.online, false, 'online');
      });
    }

    console.log('\n[extension-mobile-7：换地址/恢复默认回收旧源主机权限]');
    {
      const storage = {
        data: { portalUrl: 'http://old.example/login', probeUrls: ['http://oldprobe.test/x'] },
      };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.dom.$('portalUrl').value = 'http://new.example/login';
      ui.dom.$('probeUrls').value = 'http://newprobe.test/x';
      await ui.dom.$('btnSave').onclick();
      await flushUi();
      check('saveSettings 换地址后按差集回收旧源的可选主机权限', () => {
        const rem = ui.chrome.__permissions.find(c => c.type === 'remove');
        truthy(rem, '调用了 permissions.remove');
        eq(rem.origins, [
          'http://old.example/*', 'https://old.example/*',
          'http://oldprobe.test/*', 'https://oldprobe.test/*',
        ], '回收旧源（双向 scheme 一并回收）');
      });
    }
    {
      const storage = {
        data: {
          portalUrl: 'http://old.example/login',
          probeUrls: ['http://oldprobe.test/x'],
          enabled: true,
        },
      };
      const ui = loadUiScript('options.js', storage, { confirm: () => true });
      await flushUi();
      await ui.dom.$('btnReset').onclick();
      await flushUi();
      check('btnReset 恢复默认后回收旧配置的可选主机权限', () => {
        const rem = ui.chrome.__permissions.find(c => c.type === 'remove');
        truthy(rem, '调用了 permissions.remove');
        eq(rem.origins, [
          'http://old.example/*', 'https://old.example/*',
          'http://oldprobe.test/*', 'https://oldprobe.test/*',
        ], '回收旧源（双向 scheme 一并回收）');
      });
    }

    describe('⑭ review5 G8：popup 空状态文案与探活放行日志去重');

    console.log('\n[extension-mobile-4：popup 在 enabled=true 且 state.online=null 时不显示「监控未开启」]');
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = () => ({
        ok: true,
        state: { checking: false, online: null, lastMessage: '缺少主机权限，请到设置页重新保存' },
        settings: { enabled: true, portalUrl: 'http://portal.example/login' },
      });
      await ui.api.refresh();
      check('监控已开启但尚无结论时显示 lastMessage 而不是「监控未开启」', () => {
        eq(ui.dom.$('btnToggle').textContent, '停止监控', '按钮文案');
        truthy(ui.dom.$('msg').textContent.includes('缺少主机权限'), ui.dom.$('msg').textContent);
        eq(ui.dom.$('msg').textContent.includes('监控未开启'), false, '不能写监控未开启');
        eq(ui.dom.$('dot').className, 'dot', 'dot 保持灰点');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = () => ({
        ok: true,
        state: { checking: false, online: null, lastMessage: '' },
        settings: { enabled: true, portalUrl: 'http://portal.example/login' },
      });
      await ui.api.refresh();
      check('监控已开启但 lastMessage 为空时显示「等待首轮检测…」', () => {
        eq(ui.dom.$('msg').textContent, '等待首轮检测…', 'msg');
      });
    }
    {
      const storage = { data: {} };
      const ui = loadUiScript('popup.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = () => ({
        ok: true,
        state: { checking: false, online: null, lastMessage: '' },
        settings: { enabled: false, portalUrl: '' },
      });
      await ui.api.refresh();
      check('监控未开启时仍显示「监控未开启」', () => {
        eq(ui.dom.$('msg').textContent, '监控未开启', 'msg');
      });
    }

    console.log('\n[extension-mobile-7：探活持续在线时不每轮写「网络已放行」]');
    {
      const storage = {
        data: { enabled: true, probeUrls: ['http://probe.test/x'], useLocalService: false, portalUrl: '' },
      };
      const { api } = loadBackground(storage, async () => ({
        ok: true, status: 200, type: 'basic', headers: { get: () => null },
      }));
      const r1 = await api.checkOnce();
      const r2 = await api.checkOnce();
      const r3 = await api.checkOnce();
      check('首轮在线记一条「网络已放行」，之后持续在线不再重复记', () => {
        eq(r1.online, true, '第一轮 online');
        eq(r2.online, true, '第二轮 online');
        eq(r3.online, true, '第三轮 online');
        const msgs = (storage.data.events || []).map(e => e.message);
        eq(msgs.filter(m => m.includes('网络已放行（')).length, 1, '只记一条放行事件');
      });
    }
    {
      // 掉线后再恢复要再记一条（不是永远只记首条）。
      const storage = {
        data: {
          enabled: true,
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
          portalUrl: '',
          __state: { online: false, lastCheckedAt: 1, lastMessage: '未放行' },
        },
      };
      const { api } = loadBackground(storage, async () => ({
        ok: true, status: 200, type: 'basic', headers: { get: () => null },
      }));
      await api.checkOnce();
      check('从非在线转为在线时仍记一条「网络已放行」', () => {
        const msgs = (storage.data.events || []).map(e => e.message);
        eq(msgs.filter(m => m.includes('网络已放行（')).length, 1, '记一条放行事件');
      });
    }

    /* ==================================================================
       review6 G9_ext_mobile 回归用例（extension-mobile-1..8）
       ================================================================== */

    describe('⑮ review6 G9_ext_mobile：探活/canary、classify 顺序、凭据冷却、超时/缺权限、事件去重、设置校验与重置');

    console.log('\n[extension-mobile-1：探活与后端 probe 对齐（canary/门户页/302 放行）]');
    {
      const probeWith = (fetchImpl, url = 'http://probe.test/x') => {
        const { api } = loadBackground({ data: {} }, fetchImpl);
        return api.probeOnce(url);
      };
      const defaultUrl = 'http://www.msftconnecttest.com/connecttest.txt';
      const portalBody = '<html><body>请登录校园网</body></html>';
      const portalResp = await probeWith(async () => ({
        ok: true, status: 200, url: 'http://portal.example/login', text: async () => portalBody,
      }), defaultUrl);
      check('200 门户页判 portal_page 未放行（不再掉线报在线）', () => {
        eq(portalResp.online, false, 'online');
        eq(portalResp.status, 'portal_page', 'status');
      });
      const emptyDefault = await probeWith(async () => ({
        ok: true, status: 200, text: async () => '',
      }), defaultUrl);
      check('默认探针 200 空正文判 captive_unknown（不被透明代理空页骗成在线）', () => {
        eq(emptyDefault.online, false, 'online');
        eq(emptyDefault.status, 'captive_unknown', 'status');
      });
      const g204 = await probeWith(async () => ({
        ok: true, status: 204, text: async () => '',
      }), 'http://connectivitycheck.gstatic.com/generate_204');
      check('generate_204 空正文 / 204 判在线', () => {
        eq(g204.online, true, 'online');
        eq(g204.status, 'online', 'status');
      });
      const canaryOk = await probeWith(async () => ({
        ok: true, status: 200, text: async () => 'Microsoft Connect Test',
      }), defaultUrl);
      check('默认探针命中 canary 正文判在线', () => eq(canaryOk.online, true, 'online'));

      let hop = 0; // 302 http→https 正常跳转 + 第二跳 canary 正文
      const redirectedOk = await probeWith(async () => {
        hop += 1;
        if (hop === 1) {
          return {
            status: 302,
            headers: { get: () => 'https://www.msftconnecttest.com/connecttest.txt' },
          };
        }
        return { ok: true, status: 200, text: async () => 'Microsoft Connect Test' };
      }, defaultUrl);
      check('302 跳到非门户目标继续跟，命中 canary 判 redirected_ok 在线', () => {
        eq(redirectedOk.online, true, 'online');
        eq(redirectedOk.status, 'redirected_ok', 'status');
        eq(hop, 2, '跟了 1 次跳转');
      });
      const customRedirect = await probeWith(async (url) => {
        if (url === 'http://probe.test/x') {
          return { status: 302, headers: { get: () => 'https://probe.test/ok' } };
        }
        return { ok: true, status: 200, text: async () => '<html>OK</html>' };
      });
      check('自定义探针 302 到非门户页继续跟并放行', () => {
        eq(customRedirect.online, true, 'online');
        eq(customRedirect.status, 'redirected_ok', 'status');
      });
      const portalBodyCustom = await probeWith(async () => ({
        ok: true, status: 200, url: 'http://probe.test/x', text: async () => portalBody,
      }));
      check('自定义探针命中门户正文也判 portal_page', () => {
        eq(portalBodyCustom.online, false, 'online');
        eq(portalBodyCustom.status, 'portal_page', 'status');
      });
      let loops = 0;
      const looped = await probeWith(async () => {
        loops += 1;
        return { status: 302, headers: { get: () => 'http://probe.test/next' } };
      });
      check('非门户 302 环最多跟 5 层后判 redirect_loop', () => {
        eq(looped.online, false, 'online');
        eq(looped.status, 'redirect_loop', 'status');
        eq(loops, 6, '首跳 + 5 层后收口');
      });
    }
    {
      // 200 门户页不再在探活成功分支直接 return：应继续走本地服务兜底
      const storage = { data: { enabled: true, portalUrl: '' } };
      const { api } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              results: [{ online: true, state: 'online', message: '网络已放行' }],
            }),
          };
        }
        return {
          ok: true, status: 200, url: 'http://portal.example/login',
          text: async () => '<html>请登录</html>',
        };
      });
      const r = await api.checkOnce();
      check('200 门户页判未放行后继续交给本地服务，不再直接判在线绕过它', () => {
        eq(r.via, 'local-service', 'via');
        eq(r.online, true, 'online');
        truthy((storage.data.events || []).some(e => e.message.includes('portal_page')),
          '探活日志标明 portal_page');
      });
    }

    console.log('\n[extension-mobile-2：classify 凭据失败排在成功标记之前]');
    const mixedCases = [
      ['SPA 模板含 success:true 的错密码响应判 failed',
        '<script>var i18n={"success":true,"msg":"密码错误"}</script><p>登录失败</p>', 'failed'],
      ['result:1 模板 + 密码错误 判 failed', '{"result":1,"msg":"密码错误"}', 'failed'],
      ['result:1 模板 + userdeny 判 failed', '{"result":1,"msg":"userdeny"}', 'failed'],
      ['success:true（冒号后带空格）无失败仍判 success', '{"success": true}', 'success'],
    ];
    for (const [name, text, expected] of mixedCases) {
      check(name, () => eq(probeApi.classify(text, 200, '/').state, expected, 'state'));
    }

    console.log('\n[extension-mobile-3：凭据失败冷却（连续两轮错密码只 POST 一次）]');
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal.test/login',
          username: 'u',
          password: 'wrong',
          fields: {},
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
        },
      };
      let posted = 0;
      let passwordOk = false;
      const { api, chrome } = loadBackground(storage, async (url) => {
        if (url === 'http://portal.test/login') {
          posted += 1;
          return {
            ok: true, status: 200,
            text: async () => (passwordOk ? '{"result":1}' : '{"result":0,"msg":"密码错误"}'),
          };
        }
        return { status: 302, headers: { get: () => 'http://portal.test/login' } };
      });
      const r1 = await api.checkOnce();
      const r2 = await api.checkOnce();
      const r3 = await api.checkOnce();
      check('错密码第一轮 POST 一次并进入冷却', () => {
        eq(r1.result.state, 'failed', '第一轮 state');
        eq(posted, 1, 'POST 次数');
        truthy(storage.data.__state.credentialBackoffUntil > Date.now(), '冷却截止时刻已落盘');
      });
      check('冷却期内连续两轮不再 POST，返回 credential_cooldown', () => {
        eq(posted, 1, '三轮合计只 POST 一次');
        eq(r2.reason, 'credential_cooldown', '第二轮 reason');
        eq(r3.reason, 'credential_cooldown', '第三轮 reason');
        truthy(String(storage.data.__state.lastMessage).includes('冷却中'),
          storage.data.__state.lastMessage);
      });
      check('事件里说明冷却且不刷屏', () => {
        const msgs = (storage.data.events || []).map(e => e.message);
        eq(msgs.filter(m => m.includes('进入 600 秒冷却')).length, 1, '进入冷却只记一条');
        eq(msgs.filter(m => m.includes('凭据失败冷却中')).length, 1, '冷却跳过只记一条');
      });
      // 改设置（密码/账号）应清掉冷却，改对后立刻重试
      await chrome.storage.local.set({ password: 'right' });
      await flushUi();
      check('改设置（storage.onChanged）清除凭据冷却', () => {
        eq(storage.data.__state.credentialBackoffUntil, 0, '冷却已清');
      });
      passwordOk = true;
      const r4 = await api.checkOnce();
      check('清冷却后重新尝试登录，登录成功即清除冷却', () => {
        eq(posted, 2, '重新提交一次登录');
        eq(r4.result && r4.result.state, 'success', '第四轮 state');
        eq(storage.data.__state.credentialBackoffUntil, 0, '成功后冷却为 0');
      });
    }
    {
      // service worker 在两次 alarm 之间被回收：设置页改密码触发 onChanged 时内存
      // state 还是初值，也必须把持久化 __state 里的冷却清掉，否则下一轮 load() 又把冷却读回来。
      const storage = {
        data: {
          __state: {
            online: false,
            credentialBackoffUntil: Date.now() + 600000,
            lastServiceLog: 'credential_cooldown',
          },
        },
      };
      const { chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      await chrome.storage.local.set({ password: 'fixed' });
      await flushUi();
      await flushUi();
      check('SW 刚被唤醒时改设置也会清掉持久化 __state 里的冷却', () => {
        eq(storage.data.__state.credentialBackoffUntil, 0, '持久化冷却已清');
      });
    }

    console.log('\n[extension-mobile-4：本地服务超时沿用上一轮且不弹掉线通知]');
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal.test/login',
          username: 'u',
          password: 'p',
          probeUrls: ['http://probe.test/x'],
          __state: { online: true, lastCheckedAt: 1, lastMessage: '网络已放行' },
        },
      };
      const { api, chrome } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          const e = new Error('aborted');
          e.name = 'AbortError';
          throw e;
        }
        return { status: 302, headers: { get: () => 'http://portal.test/login' } };
      });
      const r = await api.checkOnce();
      check('超时分支沿用 prevOnline 且返回 online:true', () => {
        eq(r.reason, 'timeout', 'reason');
        eq(r.online, true, 'online 沿用 prevOnline');
        eq(storage.data.__state.online, true, '持久化状态不变');
        truthy(String(storage.data.__state.lastMessage).includes('本地服务检测超时'),
          storage.data.__state.lastMessage);
      });
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      check('超时轮次不弹「校园网已掉线」通知', () => eq(chrome.__notifications.length, 0, '通知条数'));
    }

    console.log('\n[extension-mobile-5：缺主机权限 + 本地服务零账号不判掉线不通知]');
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: '',
          probeUrls: ['http://probe.test/x'],
          __state: { online: true, lastCheckedAt: 1, lastMessage: '网络已放行' },
        },
      };
      const { api, chrome } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          return { ok: true, status: 200, json: async () => ({ ok: true, results: [] }) };
        }
        throw new TypeError('Failed to fetch');
      });
      chrome.permissions.__granted = new Set();
      const r = await api.checkOnce();
      check('缺权限 + 零账号：沿用 prevOnline 并返回 missing_permission', () => {
        eq(r.reason, 'missing_permission', 'reason');
        eq(r.online, true, 'online 沿用 prevOnline');
        eq(r.via, 'local-service', 'via');
        eq(storage.data.__state.online, true, '持久化状态保持在线');
        truthy(String(storage.data.__state.lastMessage).includes('缺少主机权限'),
          storage.data.__state.lastMessage);
      });
      await chrome.__listeners.alarm({ name: 'campusnet-check' });
      check('缺权限零账号轮次不弹掉线通知', () => eq(chrome.__notifications.length, 0, '通知条数'));
    }

    console.log('\n[extension-mobile-6：本地服务持续在线 / 探活持续失败不刷事件]');
    {
      const storage = {
        data: { enabled: true, portalUrl: '', probeUrls: ['http://probe.test/x'] },
      };
      const { api, chrome } = loadBackground(storage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              results: [{ online: true, state: 'online', message: '网络已放行' }],
            }),
          };
        }
        throw new TypeError('Failed to fetch');
      });
      chrome.permissions.__granted = new Set();
      await api.checkOnce();
      await api.checkOnce();
      await api.checkOnce();
      check('缺权限探针失败 + 本地服务连续 online 3 轮：探活 warning 与 service info 各只 1 条', () => {
        const msgs = (storage.data.events || []).map(e => e.message);
        eq(msgs.filter(m => m.includes('探活失败')).length, 1, '探活失败 warning');
        eq(msgs.filter(m => m.includes('交给本地服务：网络已放行')).length, 1, '本地服务在线 info');
        eq(msgs.length, 2, '总共 2 条');
      });
    }

    console.log('\n[extension-mobile-7：options 门户地址校验拒绝不可解析地址]');
    for (const bad of ['http://', 'http://a b', 'http://h:abc']) {
      const storage = { data: {} };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.dom.$('portalUrl').value = bad;
      ui.dom.$('probeUrls').value = 'http://probe.test/x';
      await ui.dom.$('btnSave').onclick();
      check(`非法门户地址 ${JSON.stringify(bad)} 被拒绝保存且不申请权限`, () => {
        truthy(ui.dom.$('toast').textContent.includes('门户地址要以 http:// 或 https:// 开头'),
          ui.dom.$('toast').textContent);
        eq(storage.data.portalUrl, undefined, '没有写入 portalUrl');
        eq(ui.chrome.__permissions.filter(c => c.type === 'request').length, 0, '没有申请权限');
      });
    }

    console.log('\n[extension-mobile-8：恢复默认清 __state 并通知后台 resetState]');
    {
      const storage = {
        data: {
          portalUrl: 'http://portal.example/login',
          probeUrls: ['http://probe.test/x'],
          enabled: true,
          __state: { online: true, lastMessage: '网络已放行' },
          events: [{ id: 'keep', message: '旧事件' }],
        },
      };
      const ui = loadUiScript('options.js', storage, { confirm: () => true });
      await flushUi();
      await ui.dom.$('btnReset').onclick();
      await flushUi();
      check('btnReset 同时清除 __state 并通知后台 resetState', () => {
        eq(Object.hasOwn(storage.data, '__state'), false, '__state 已清');
        eq(storage.data.portalUrl, undefined, 'portalUrl 已清');
        eq((storage.data.events || []).length, 1, '事件日志保留');
        truthy(ui.chrome.__sendCalls.some(m => m && m.type === 'resetState'), '发送 resetState');
      });
    }
    {
      const storage = {
        data: {
          enabled: true,
          __state: { online: true, lastCheckedAt: 1, lastMessage: '网络已放行' },
        },
      };
      const { chrome } = loadBackground(storage, async () => ({ ok: true, status: 200 }));
      const call = msg => new Promise(resolve => chrome.__listeners.message(msg, {}, resolve));
      const resp = await call({ type: 'resetState' });
      const st = await call({ type: 'getState' });
      check('后台 resetState 清空内存状态与持久化 __state', () => {
        eq(resp.ok, true, 'ok');
        eq(st.state.online, null, 'state.online 归 null');
        eq(st.state.lastMessage, '', 'state.lastMessage 清空');
        eq(Object.hasOwn(storage.data, '__state'), false, '__state 已从存储删除');
      });
    }

    /* ==================================================================
       review7 G9_ext_mobile 回归用例（extension-mobile-1..6）
       ================================================================== */

    describe('⑯ review7 G9_ext_mobile：可见文本判定、双 scheme 授权、去重键、测试探测复用后台、短语已在线、账号类凭据终端');

    console.log('\n[extension-mobile-1：classify 只在可见文本上匹配，SPA 空壳才回退原文]');
    {
      const inlineSuccess = '{"result":1,"msg":"登录成功"}<script>var i18n={"err":"密码错误","ok":"登录成功"};</script>';
      check('成功 JSON + 内联 i18n「密码错误」判 success（不再误判 failed）', () => {
        const r = probeApi.classify(inlineSuccess, 200, '/');
        eq(r.state, 'success', 'state');
        eq(r.terminal, false, 'terminal');
      });
      check('可见文本为空 + script 里的「密码错误」回退原文判 failed terminal', () => {
        const r = probeApi.classify(
          '<html><head><script>var i18n={"err":"密码错误"}</script></head><body></body></html>', 200, '/');
        eq(r.state, 'failed', 'state');
        eq(r.terminal, true, 'terminal');
      });
      check('SPA 加载占位空壳 + script「密码错误」回退原文判 failed terminal', () => {
        const r = probeApi.classify(
          '<html><body><div id="app">加载中...</div><script>var i18n={"err":"密码错误"}</script></body></html>',
          200, '/');
        eq(r.state, 'failed', 'state');
        eq(r.terminal, true, 'terminal');
      });
      check('可见登录表单 + <script>alert("密码错误")</script> 仍判 failed terminal（对齐后端 login-protocols-2）', () => {
        const r = probeApi.classify(
          '<html><body>用户名 密码 登录<script>alert("密码错误");</script></body></html>',
          200, 'http://10.0.0.1/login');
        eq(r.state, 'failed', 'state');
        eq(r.terminal, true, 'terminal');
      });
      check('可见文本「登录成功」+ script 密码错误模板判 success', () => {
        eq(probeApi.classify('<div>登录成功</div><script>var t={"err":"密码错误"}</script>', 200, '/').state,
          'success', 'state');
      });
    }
    {
      // 完整 checkOnce：探活 302 到门户 → 登录返回「result:1 + 内联 i18n 密码错误」成功串
      // → 复检放行。旧实现把这一轮判 failed 并写 600 秒冷却，第二轮不再 POST。
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal.test/login',
          username: 'u',
          password: 'right',
          fields: {},
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
        },
      };
      const inlineSuccess = '{"result":1,"msg":"登录成功"}<script>var i18n={"err":"密码错误","ok":"登录成功"};</script>';
      let posted = 0;
      const { api } = loadBackground(storage, async (url, init) => {
        if (url === 'http://portal.test/login' && init && init.method === 'POST') {
          posted += 1;
          return { ok: true, status: 200, text: async () => inlineSuccess };
        }
        if (url === 'http://probe.test/x' && posted > 0) {
          return { ok: true, status: 200, text: async () => 'OK' };
        }
        return { status: 302, headers: { get: () => 'http://portal.test/login' } };
      });
      const r1 = await api.checkOnce();
      const r2 = await api.checkOnce();
      check('checkOnce 首轮判登录成功并复检放行，不写凭据冷却', () => {
        eq(r1.result && r1.result.state, 'success', '首轮 result.state');
        eq(r1.online, true, '首轮 online');
        eq(posted, 1, 'POST 次数');
        eq(storage.data.__state.credentialBackoffUntil || 0, 0, '没有冷却截止时刻');
        const msgs = (storage.data.events || []).map(e => e.message).join('\n');
        eq(msgs.includes('进入 600 秒冷却'), false, '不应写进入冷却事件');
      });
      check('checkOnce 次轮探活直通（非 credential_cooldown），不再 POST', () => {
        eq(r2.online, true, '次轮 online');
        eq(r2.reason, undefined, '次轮没有冷却 reason');
        eq(posted, 1, '合计只 POST 一次');
      });
    }

    console.log('\n[extension-mobile-2：探针源同时覆盖 http/https，TypeError 点明权限/跳转目标]');
    {
      check('hostOriginPatterns 对每个 host 同时给出 http 与 https 源', () => {
        eq(probeApi.hostOriginPatterns(['http://probe.test/x', 'https://portal.example/login']), [
          'http://probe.test/*', 'https://probe.test/*',
          'http://portal.example/*', 'https://portal.example/*',
        ], 'origins');
      });
      const { api, chrome } = loadBackground({ data: {} }, async () => ({}));
      chrome.permissions.__granted = new Set();
      const missing = await api.missingHostPermissions({ portalUrl: '', probeUrls: ['http://probe.test/x'] });
      const containsCall = chrome.__permissions.filter(c => c.type === 'contains').pop();
      check('missingHostPermissions 核对权限时同时检查 http 与 https 两种源', () => {
        truthy(containsCall, '调用了 permissions.contains');
        eq(containsCall.origins, ['http://probe.test/*', 'https://probe.test/*'], 'contains 源');
        eq(missing, ['http://probe.test/*', 'https://probe.test/*'], '都未授权时两个源都报缺失');
      });
      const { api: probeApi2 } = loadBackground({ data: {} }, async () => {
        throw new TypeError('Failed to fetch');
      });
      const typeErr = await probeApi2.probeOnce('http://probe.test/x');
      check('TypeError 的 detail 点明可能缺少主机权限或重定向目标源未授权', () => {
        eq(typeErr.status, 'error', 'status');
        truthy(typeErr.detail.includes('Failed to fetch'), typeErr.detail);
        truthy(typeErr.detail.includes('主机权限'), typeErr.detail);
        truthy(typeErr.detail.includes('重定向目标'), typeErr.detail);
      });
      const ui = loadUiScript('options.js', { data: {} });
      await flushUi();
      check('options.originPatterns 对单条 http 地址也同时给出 http/https 两种源', () => {
        eq(ui.api.originPatterns(['http://probe.test/x']),
          ['http://probe.test/*', 'https://probe.test/*'], 'originPatterns');
      });
    }

    console.log('\n[extension-mobile-3：倒计时变化的 quiet_hours / paused 结果只写一条事件]');
    {
      check('serviceResultKey 对 message 里的倒计时数字归一（只有 message 的老服务桩也稳定）', () => {
        const a = probeApi.serviceResultKey({ message: '手动下线暂停中（597 秒后恢复检测）' });
        const b = probeApi.serviceResultKey({ message: '手动下线暂停中（598 秒后恢复检测）' });
        eq(a, b, '归一化后的键一致');
        eq(probeApi.serviceResultKey({ account_id: 1, state: 'unknown', reason: 'quiet_hours' }),
          probeApi.serviceResultKey({ account_id: 1, state: 'unknown', reason: 'quiet_hours', message: '约 599 分钟后恢复' }),
          '结构化字段优先、不含 message');
      });
      const quietStorage = { data: { enabled: true, portalUrl: '', probeUrls: ['http://probe.test/x'] } };
      let minutes = 596;
      const quiet = loadBackground(quietStorage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          minutes += 1; // 597 / 598 / 599
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              results: [{
                account_id: 1,
                account_name: 'a',
                online: false,
                state: 'unknown',
                message: `暂停时段（22:00-07:00）内不自动登录，约 ${minutes} 分钟后恢复`,
                reason: 'quiet_hours',
                skipped: false,
                deferred: false,
                defer_seconds: 0,
              }],
            }),
          };
        }
        throw new TypeError('Failed to fetch');
      });
      await quiet.api.checkOnce();
      await quiet.api.checkOnce();
      await quiet.api.checkOnce();
      check('quiet_hours 的「约 N 分钟后恢复」逐轮变化，三轮只写 1 条 service 事件', () => {
        const msgs = (quietStorage.data.events || []).filter(e => e.stage === 'service').map(e => e.message);
        eq(msgs.length, 1, 'service 事件条数');
        truthy(msgs[0].includes('暂停时段'), msgs[0]);
      });

      const pausedStorage = { data: { enabled: true, portalUrl: '', probeUrls: ['http://probe.test/x'] } };
      let seconds = 596;
      const paused = loadBackground(pausedStorage, async (url) => {
        if (url.endsWith('/api/health')) {
          return { ok: true, status: 200, json: async () => ({ ok: true }) };
        }
        if (url.endsWith('/api/check')) {
          seconds += 1; // 597 / 598 / 599
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              results: [{
                account_id: 2,
                account_name: 'b',
                online: false,
                state: 'paused',
                message: `手动下线暂停中（${seconds} 秒后恢复检测）`,
                reason: '',
                skipped: false,
                deferred: false,
                defer_seconds: 0,
              }],
            }),
          };
        }
        throw new TypeError('Failed to fetch');
      });
      await paused.api.checkOnce();
      await paused.api.checkOnce();
      await paused.api.checkOnce();
      check('paused 的「N 秒后恢复检测」逐轮变化，三轮只写 1 条 service 事件', () => {
        const msgs = (pausedStorage.data.events || []).filter(e => e.stage === 'service').map(e => e.message);
        eq(msgs.length, 1, 'service 事件条数');
        truthy(msgs[0].includes('手动下线暂停中'), msgs[0]);
      });
    }

    console.log('\n[extension-mobile-4：设置页测试探测复用后台 probeOnce]');
    {
      const { chrome } = loadBackground({ data: {} }, async (url) => {
        if (url === 'http://portal.test/a') {
          return {
            ok: true, status: 200, url: 'http://portal.test/login', text: async () => '<html>请登录</html>',
          };
        }
        return { ok: true, status: 200, text: async () => 'OK' };
      });
      const call = msg => new Promise(resolve => chrome.__listeners.message(msg, {}, resolve));
      const resp = await call({ type: 'probeUrls', urls: ['http://portal.test/a', 'http://probe.test/b'] });
      check('后台 probeUrls 返回逐地址 probeOnce 结果（门户页未放行、后续放行）', () => {
        eq(resp.ok, true, 'ok');
        eq(resp.results.length, 2, '地址数');
        eq(resp.results[0].online, false, '第一地址 online');
        eq(resp.results[0].status, 'portal_page', '第一地址 status');
        eq(resp.results[1].online, true, '第二地址 online');
        eq(resp.results[1].status, 'online', '第二地址 status');
      });
      const empty = await call({ type: 'probeUrls', urls: [] });
      check('probeUrls 空地址列表回 ok:false 提示', () => {
        eq(empty.ok, false, 'ok');
        truthy(String(empty.error).includes('缺少探测地址'), empty.error);
      });
      let calls = 0;
      const stop = loadBackground({ data: {} }, async () => {
        calls += 1;
        return { ok: true, status: 200, text: async () => 'OK' };
      });
      const stopCall = msg => new Promise(resolve => stop.chrome.__listeners.message(msg, {}, resolve));
      const stopResp = await stopCall({ type: 'probeUrls', urls: ['http://a.test/x', 'http://b.test/y'] });
      check('probeUrls 任一地址放行即停，不再探测后面的地址', () => {
        eq(calls, 1, '只探测 1 次');
        eq(stopResp.results.length, 1, '结果只有首条');
      });
    }
    {
      const storage = { data: { probeUrls: ['http://portal.test/a', 'http://probe.test/b'] } };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = (msg) => {
        if (msg && msg.type === 'probeUrls') {
          return {
            ok: true,
            results: [
              { url: 'http://portal.test/a', online: false, status: 'portal_page', detail: 'HTTP 200 但返回了门户页' },
              { url: 'http://probe.test/b', online: true, status: 'redirected_ok', detail: 'HTTP 302 -> https://probe.test/ok' },
            ],
          };
        }
        return { ok: true };
      };
      ui.dom.$('probeUrls').value = 'http://portal.test/a\nhttp://probe.test/b';
      await ui.dom.$('btnProbe').onclick();
      check('btnProbe 走后台 probeUrls，放行地址显示后台的 status/detail', () => {
        truthy(ui.chrome.__sendCalls.some(m => m && m.type === 'probeUrls'), '发送了 probeUrls');
        eq(ui.dom.$('probeResult').textContent,
          'http://probe.test/b → 已放行（HTTP 302 -> https://probe.test/ok）', 'probeResult');
      });
    }
    {
      const storage = { data: { probeUrls: ['http://portal.test/a', 'http://empty.test/c'] } };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = (msg) => (msg && msg.type === 'probeUrls' ? {
        ok: true,
        results: [
          { url: 'http://portal.test/a', online: false, status: 'portal_page', detail: 'HTTP 200 但返回了门户页' },
          { url: 'http://empty.test/c', online: false, status: 'captive_unknown', detail: 'HTTP 200 但正文不是探针预期内容' },
        ],
      } : { ok: true });
      ui.dom.$('probeUrls').value = 'http://portal.test/a\nhttp://empty.test/c';
      await ui.dom.$('btnProbe').onclick();
      check('全部未放行时按后台 status 逐条翻译（门户页/空页都不再报已放行）', () => {
        const text = ui.dom.$('probeResult').textContent;
        truthy(text.includes('http://portal.test/a → 未放行（返回了门户页'), text);
        truthy(text.includes('http://empty.test/c → 未放行（正文不是探针预期内容'), text);
      });
    }
    {
      const storage = { data: { probeUrls: ['http://portal.test/a'] } };
      const ui = loadUiScript('options.js', storage);
      await flushUi();
      ui.chrome.__sendHandler = () => ({ ok: false, error: '缺少探测地址' });
      ui.dom.$('probeUrls').value = 'http://portal.test/a';
      await ui.dom.$('btnProbe').onclick();
      check('后台明确回 ok:false 时显示错误而不是回落到旧的本地判定', () => {
        truthy(ui.dom.$('probeResult').textContent.includes('无法测试探测：缺少探测地址'),
          ui.dom.$('probeResult').textContent);
      });
    }

    console.log('\n[extension-mobile-5：已在线只认短语，已在线时长/设备数不判 already_online]');
    {
      for (const text of ['已在线时长 02:13:45', '当前已在线设备数：3', '当前已在线用户 5 人']) {
        check(`「${text}」不判 already_online`, () => {
          const r = probeApi.classify(`<div>${text}</div>`, 200, '/');
          truthy(r.state !== 'already_online', `state=${r.state}`);
        });
      }
      for (const [text, expected] of [
        ['您已在线，请勿重复登录', 'already_online'],
        ['您的账号已经在线', 'already_online'],
        ['already_online', 'already_online'],
        ['该账号已在线', 'already_online'],
      ]) {
        check(`「${text}」仍判 already_online`, () => {
          eq(probeApi.classify(text, 200, '/').state, expected, 'state');
        });
      }
    }

    console.log('\n[extension-mobile-6：账号类凭据失败（ac认证失败/用户名不存在/账号不存在/账号被禁用）判 failed + terminal]');
    {
      const cases6 = [
        ['ac认证失败', '凭据被门户拒绝（ac认证失败）'],
        ['用户名不存在', '凭据被门户拒绝（用户名不存在或账号不存在）'],
        ['账号不存在', '凭据被门户拒绝（用户名不存在或账号不存在）'],
        ['账号被禁用', '门户拒绝（账号被禁用或凭据无效）'],
      ];
      for (const [text, expectedMessage] of cases6) {
        check(`「${text}」判 failed + terminal 且文案是凭据被拒`, () => {
          const r = probeApi.classify(`<div>${text}</div>`, 200, '/');
          eq(r.state, 'failed', 'state');
          eq(r.terminal, true, 'terminal');
          eq(r.message, expectedMessage, 'message');
          truthy(probeApi.isCredentialFailure(r.message), 'isCredentialFailure 能认出该文案');
        });
      }
      const storage = {
        data: {
          enabled: true,
          portalUrl: 'http://portal.test/login',
          username: 'u',
          password: 'p',
          fields: {},
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
        },
      };
      let posted = 0;
      const { api } = loadBackground(storage, async (url, init) => {
        if (url === 'http://portal.test/login' && init && init.method === 'POST') {
          posted += 1;
          return { ok: true, status: 200, text: async () => '<div>ac认证失败</div>' };
        }
        return { status: 302, headers: { get: () => 'http://portal.test/login' } };
      });
      const r1 = await api.checkOnce();
      const r2 = await api.checkOnce();
      check('账号类凭据失败（ac认证失败）进 600 秒冷却，冷却期内只 POST 一次', () => {
        eq(r1.result && r1.result.state, 'failed', '第一轮 state');
        eq(r1.result && r1.result.terminal, true, '第一轮 terminal');
        eq(posted, 1, 'POST 次数');
        truthy(storage.data.__state.credentialBackoffUntil > Date.now(), '已写入冷却截止时刻');
        eq(r2.reason, 'credential_cooldown', '第二轮 reason');
        eq(posted, 1, '冷却期内不再 POST');
      });
    }

    /* ==================================================================
       review8 G8_ext_mobile 回归用例（extension-mobile-1/3/4）
       ================================================================== */

    describe('⑰ review8 G8_ext_mobile：probeOnce 只在重定向后判门户 URL、classify 停留登录页终局规则、no_portal 告警去重');

    console.log('\n[extension-mobile-1：probeOnce 只在真的重定向后按 URL 判门户（对齐后端 probe.py）]');
    {
      const probeWith = (fetchImpl, url = 'http://probe.test/x') => {
        const { api } = loadBackground({ data: {} }, fetchImpl);
        return api.probeOnce(url);
      };

      // 自定义探测地址自身含 portal/auth 字样、响应 200 且 resp.url === 请求 URL、正文正常：
      // 未发生重定向，不能再被 URL 特征恒判 portal_page（与后端 probe.py 同口径）。
      const portalUrlNoRedirect = await probeWith(async (url) => ({
        ok: true, status: 200, url, text: async () => 'OK',
      }), 'http://probe.test/portal/ok');
      check('自定义 URL 含 portal 字样、200 无重定向正文正常 → online true', () => {
        eq(portalUrlNoRedirect.online, true, 'online');
        eq(portalUrlNoRedirect.status, 'online', 'status');
      });

      const authUrlNoRedirect = await probeWith(async (url) => ({
        ok: true, status: 200, url, text: async () => 'welcome',
      }), 'http://probe.test/auth/login');
      check('自定义 URL 含 auth/login 字样、200 无重定向正常正文 → online true', () => {
        eq(authUrlNoRedirect.online, true, 'online');
        eq(authUrlNoRedirect.status, 'online', 'status');
      });

      const detectPortal = await probeWith(async (url) => ({
        ok: true, status: 200, url, text: async () => 'success',
      }), 'http://detectportal.firefox.com/success.txt');
      check('Firefox 官方探针 detectportal.firefox.com/success.txt 回 200 success → online true', () => {
        eq(detectPortal.online, true, 'online');
        eq(detectPortal.status, 'online', 'status');
      });

      // 真重定向到门户 URL（resp.redirected=true 或最终地址与请求地址不同）仍判 portal_page。
      const redirectedPortal = await probeWith(async () => ({
        ok: true, status: 200, redirected: true,
        url: 'http://portal.example/login', text: async () => 'welcome',
      }));
      check('对照：redirected=true 重定向到门户 URL → 仍判 portal_page', () => {
        eq(redirectedPortal.online, false, 'online');
        eq(redirectedPortal.status, 'portal_page', 'status');
      });

      const finalUrlChanged = await probeWith(async () => ({
        ok: true, status: 200, url: 'http://portal.example/login', text: async () => 'welcome',
      }));
      check('对照：resp.url 与请求地址不同（重定向落点）且是门户 URL → 仍判 portal_page', () => {
        eq(finalUrlChanged.online, false, 'online');
        eq(finalUrlChanged.status, 'portal_page', 'status');
      });

      const bodyPortalNoRedirect = await probeWith(async (url) => ({
        ok: true, status: 200, url, text: async () => '<html>请登录校园网</html>',
      }), 'http://probe.test/portal/ok');
      check('对照：未重定向但正文是门户页 → 仍按正文判 portal_page', () => {
        eq(bodyPortalNoRedirect.online, false, 'online');
        eq(bodyPortalNoRedirect.status, 'portal_page', 'status');
      });
    }

    console.log('\n[extension-mobile-3：classify 补「提交后仍停留在登录页」终局规则（对齐 portal.py:1073-1081）]');
    {
      const loginPage = '<html><body><form><input type="text" name="username">'
        + '<input type="password" name="password">'
        + '<button>登录</button></form></body></html>';
      const stayLogin = probeApi.classify(loginPage, 200, 'http://10.0.0.1/eportal/portal/login');
      check('登录页 200 判 failed「提交后仍停留在登录页」（不再掉进 2xx 兜底 success）', () => {
        eq(stayLogin.state, 'failed', 'state');
        eq(stayLogin.message, '提交后仍停留在登录页', 'message');
        eq(stayLogin.terminal, false, 'terminal');
      });
      const successPage = probeApi.classify('<html><body>认证成功，欢迎使用</body></html>', 200,
        'http://10.0.0.1/srun_portal_success?ac_id=1');
      check('success.html 200 判 success「门户跳转到登录成功页」', () => {
        eq(successPage.state, 'success', 'state');
        eq(successPage.message, '门户跳转到登录成功页', 'message');
      });
      const emptyPortal = probeApi.classify('', 200, 'http://10.0.0.1/eportal/portal/login');
      check('空 body 200 + 门户 URL 判 failed「提交后仍停留在登录页」', () => {
        eq(emptyPortal.state, 'failed', 'state');
        eq(emptyPortal.message, '提交后仍停留在登录页', 'message');
      });
      const nonPortal = probeApi.classify('<html>OK</html>', 200, 'http://10.0.0.1/');
      check('非门户 URL 200 仍按兜底判 success', () => {
        eq(nonPortal.state, 'success', 'state');
        eq(nonPortal.message, 'HTTP 200，未匹配到失败标记', 'message');
      });
      const portal403 = probeApi.classify('', 403, 'http://10.0.0.1/eportal/portal/login');
      check('门户 URL 403 也判 failed「提交后仍停留在登录页」', () => {
        eq(portal403.state, 'failed', 'state');
        eq(portal403.message, '提交后仍停留在登录页', 'message');
      });
    }

    console.log('\n[extension-mobile-4：「未配置门户地址，跳过自动登录」warning 去重（3 轮只写 1 条）]');
    {
      const storage = {
        data: {
          enabled: true,
          portalUrl: '',
          probeUrls: ['http://probe.test/x'],
          useLocalService: true,
        },
      };
      const { api } = loadBackground(storage, async () => {
        throw new TypeError('Failed to fetch');
      });
      const r1 = await api.checkOnce();
      const r2 = await api.checkOnce();
      const r3 = await api.checkOnce();
      check('门户留空 + 本地服务不可达连跑 3 轮：no_portal 只写 1 条 warning，lastMessage 照常更新', () => {
        eq(r1.reason, 'no_portal', '第 1 轮 reason');
        eq(r2.reason, 'no_portal', '第 2 轮 reason');
        eq(r3.reason, 'no_portal', '第 3 轮 reason');
        const events = storage.data.events || [];
        const noPortal = events.filter(e => e.message.includes('未配置门户地址，跳过自动登录'));
        eq(noPortal.length, 1, '未配置门户地址 warning 条数');
        eq(noPortal[0].level, 'warning', 'level');
        eq(noPortal[0].stage, 'login', 'stage');
        eq(events.filter(e => e.message.includes('探活失败')).length, 1, '探活失败 warning 也只 1 条');
        truthy(String(storage.data.__state.lastMessage).includes('未放行'), 'lastMessage 照常更新');
        eq(storage.data.__state.lastServiceLog, 'no_portal', '去重键已持久化');
      });

      // 探活恢复（online）会清 lastServiceLog，再次掉线应能重新记一条。
      let online = false;
      const storage2 = {
        data: {
          enabled: true,
          portalUrl: '',
          probeUrls: ['http://probe.test/x'],
          useLocalService: false,
        },
      };
      const { api: api2 } = loadBackground(storage2, async () => {
        if (online) return { ok: true, status: 200, text: async () => 'OK' };
        throw new TypeError('Failed to fetch');
      });
      await api2.checkOnce();
      await api2.checkOnce();
      online = true;
      await api2.checkOnce();
      online = false;
      await api2.checkOnce();
      await api2.checkOnce();
      check('探活恢复后再次掉线，no_portal warning 能再记一条（共 2 条）', () => {
        const msgs = (storage2.data.events || [])
          .filter(e => e.message.includes('未配置门户地址，跳过自动登录'));
        eq(msgs.length, 2, '两段掉线各 1 条');
      });
    }

    /* ==================================================================
       review9 G6_ext_mobile 回归用例（extension-mobile-1/2）
       ================================================================== */

    describe('⑱ review9 G6_ext_mobile：classify 非凭据失败词门与提示语上下文、probeOnce URL 规范化比较');

    console.log('\n[extension-mobile-1：classify 同步 review8 login-protocols-2 三条]');
    {
      const portalUrl = 'http://10.0.0.1/eportal/portal/login';
      const captchaPage = '<html><body>验证码错误，请重新输入… 登录'
        + '<script>var msgMap={1:"成功",2:"密码错误"};</script></body></html>';
      const captcha = probeApi.classify(captchaPage, 200, portalUrl);
      check('验证码错误回显登录页 + 内联 msgMap「密码错误」→ failed 非 terminal', () => {
        eq(captcha.state, 'failed', 'state');
        eq(captcha.terminal, false, 'terminal');
        eq(captcha.message, '提交后仍停留在登录页', 'message');
      });

      const busyPage = '<html><body>系统繁忙，请稍后重试 登录'
        + '<script>var errMap={1:"成功",2:"密码错误"};</script></body></html>';
      const busy = probeApi.classify(busyPage, 200, portalUrl);
      check('系统繁忙回显登录页 + 内联 errMap「密码错误」→ failed 非 terminal', () => {
        eq(busy.state, 'failed', 'state');
        eq(busy.terminal, false, 'terminal');
      });

      const okOnly = '<html><body>操作成功</body>'
        + '<script>var msgMap={1:"成功",2:"密码错误"};</script></html>';
      const okResp = probeApi.classify(okOnly, 200, portalUrl);
      check('可见文案仅「操作成功」+ 内联 msgMap「密码错误」→ 裸「成功」算成功证据，不判 terminal', () => {
        eq(okResp.terminal, false, 'terminal');
      });

      // 对照：提示语上下文里的「密码错误」（alert）仍要能判终态失败。
      const alertPage = '<html><body>用户名 密码 登录'
        + '<script>alert("密码错误");</script></body></html>';
      const alertResp = probeApi.classify(alertPage, 200, 'http://10.0.0.1/login');
      check('对照：提示语上下文 alert("密码错误") 仍判 failed terminal', () => {
        eq(alertResp.state, 'failed', 'state');
        eq(alertResp.terminal, true, 'terminal');
      });
    }

    console.log('\n[review10 extension-mobile-1：classify 非凭据失败门改用完整结论短语表]');
    {
      // 与后端 test_review9_g1.py 同输入的三条对照：旧式 ASP/JSP 门户登录表单的静态
      // 标签「验证码：」与页脚「若未跳转请刷新」不得否决原文提示语里的「密码错误」终态
      // （此前宽泛单词表「验证码」「跳转」「刷新」会把它们误判成非终态 failed）。
      const captchaLabelAlert = '<html><body><form>'
        + "<div>验证码：<input name='code'></div>"
        + '<div>若页面未跳转请刷新</div>'
        + "<input type='text' name='username'>"
        + "<input type='password' name='upass'>"
        + "</form><script>alert('密码错误');history.back();</script></body></html>";
      const labelAlert = probeApi.classify(captchaLabelAlert, 200, 'http://10.0.0.1/login.asp');
      check("验证码标签 + 页脚「若未跳转请刷新」+ alert('密码错误') → failed terminal", () => {
        eq(labelAlert.state, 'failed', 'state');
        eq(labelAlert.terminal, true, 'terminal');
      });

      const captchaLabelMsg = '<html><body><div>验证码：'
        + "<input name='code'></div>"
        + '用户名 密码 登录<script>var data={"code":1,"msg":"密码错误"};</script>'
        + '</body></html>';
      const labelMsg = probeApi.classify(captchaLabelMsg, 200, 'http://10.0.0.1/login');
      check("验证码标签 + msg:'密码错误' → failed terminal", () => {
        eq(labelMsg.state, 'failed', 'state');
        eq(labelMsg.terminal, true, 'terminal');
      });

      const captchaLabelLayer = '<html><body><form><div>验证码：'
        + "<input name='code'></div>"
        + "<input type='password' name='upass'></form>"
        + "<script>layer.msg('密码错误');</script></body></html>";
      const labelLayer = probeApi.classify(captchaLabelLayer, 200, 'http://10.0.0.1/login');
      check("验证码标签 + layer.msg('密码错误') → failed terminal", () => {
        eq(labelLayer.state, 'failed', 'state');
        eq(labelLayer.terminal, true, 'terminal');
      });

      // 回归锁：完整结论短语仍否决原文 prompt 上下文里的「密码错误」。
      const phraseCaptcha = '<html><body><div>验证码错误，请重试</div>'
        + '<script>var msg="密码错误";</script></body></html>';
      const phraseCaptchaResp = probeApi.classify(phraseCaptcha, 200, 'http://10.0.0.1/eportal/index.jsp');
      check('完整短语「验证码错误」仍 terminal=false（否决原文 msg 的「密码错误」）', () => {
        eq(phraseCaptchaResp.state, 'failed', 'state');
        eq(phraseCaptchaResp.terminal, false, 'terminal');
      });

      const phraseBusy = '<html><body><div>系统繁忙，请稍后再试</div>'
        + '<script>var errMap={1:"密码错误"};</script></body></html>';
      const phraseBusyResp = probeApi.classify(phraseBusy, 200, 'http://10.0.0.1/eportal/index.jsp');
      check('完整短语「系统繁忙」仍 terminal=false', () => {
        eq(phraseBusyResp.state, 'failed', 'state');
        eq(phraseBusyResp.terminal, false, 'terminal');
      });
    }

    console.log('\n[extension-mobile-2：probeOnce 规范化比较 URL（大写主机名 / 显式默认端口）]');
    {
      const probeNormalized = (configuredUrl) => {
        const { api } = loadBackground({ data: {} }, async (u) => ({
          ok: true, status: 200, redirected: false, url: new URL(u).href,
          text: async () => 'OK',
        }));
        return api.probeOnce(configuredUrl);
      };
      const upper = await probeNormalized('http://Probe.Test/portal/ok');
      check('大写主机名自定义探针 200 无重定向 → online true（resp.url 规范化后相等）', () => {
        eq(upper.online, true, 'online');
        eq(upper.status, 'online', 'status');
      });
      const port80 = await probeNormalized('http://probe.test:80/portal/ok');
      check('显式 :80 + portal 路径自定义探针 200 无重定向 → online true', () => {
        eq(port80.online, true, 'online');
        eq(port80.status, 'online', 'status');
      });
      const https443 = await probeNormalized('HTTPS://Probe.Test:443/auth/login');
      check('大写 scheme/主机名 + 显式 :443 + auth/login 路径 → online true', () => {
        eq(https443.online, true, 'online');
        eq(https443.status, 'online', 'status');
      });
      // 对照：规范化后确实跳到了别的门户地址（resp.url 不同）仍判 portal_page。
      const { api: apiMoved } = loadBackground({ data: {} }, async () => ({
        ok: true, status: 200, redirected: false, url: 'http://portal.example/login',
        text: async () => 'welcome',
      }));
      const moved = await apiMoved.probeOnce('http://Probe.Test/portal/ok');
      check('对照：规范化后 resp.url 仍是不同的门户地址 → portal_page', () => {
        eq(moved.online, false, 'online');
        eq(moved.status, 'portal_page', 'status');
      });
    }

    console.log(`\n=== 结果：${passed} 通过，${failures.length} 失败 ===\n`);
    for (const [name, s] of groupStats) {
      const mark = s.failed === 0 ? 'OK  ' : 'FAIL';
      const bad = s.failed ? `，${s.failed} 失败` : '';
      console.log(`  ${mark}  ${name}：${s.passed} 通过${bad}`);
    }
    console.log('');
    if (failures.length) {
      for (const f of failures) console.log(`  - ${f.name}: ${f.message}`);
      process.exit(1);
    }
  })();
})();
