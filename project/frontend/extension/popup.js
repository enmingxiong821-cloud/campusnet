const $ = id => document.getElementById(id);

// 审查 extension-mobile-7：扩展重载/更新后旧弹窗的 chrome.runtime 可能失效，
// sendMessage 同步抛错会让 Promise 直接 reject；这里兜成 {ok:false,error}，
// 让 refresh() 的 4 秒轮询与各按钮都走正常的「后台未响应」提示而不是未捕获拒绝。
function send(msg) {
  return new Promise(resolve => {
    try {
      chrome.runtime.sendMessage(msg, resp => {
        // 读一下 lastError 免得控制台刷 "Unchecked runtime.lastError"；值本身
        // 仍按 undefined 交给调用方判「后台未响应」。
        void chrome.runtime.lastError;
        resolve(resp);
      });
    } catch (e) {
      resolve({ ok: false, error: String((e && e.message) || e) });
    }
  });
}

function fmtTime(iso) {
  const d = new Date(iso);
  return `${String(d.getHours()).padStart(2,'0')}:${String(d.getMinutes()).padStart(2,'0')}`;
}

function renderEvents(events) {
  const box = $('events');
  if (!events || !events.length) {
    box.innerHTML = '<li class="empty">暂无事件</li>';
    return;
  }
  box.innerHTML = events.slice(0, 20).map(e =>
    `<li class="${escapeHtml(e.level)}"><span class="t">${fmtTime(e.ts)}</span><span>${escapeHtml(e.message)}</span></li>`
  ).join('');
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, c =>
    ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
}

let msgUntil = 0;

// 底部这块提示每 4 秒被轮询结果覆盖一次。用户主动点按钮得到的结果（或错误）
// 不该被下一次轮询悄悄抹掉，holdMs 让它多留几秒。
function say(text, cls = '', holdMs = 0) {
  const now = Date.now();
  if (holdMs) {
    msgUntil = now + holdMs;
  } else if (now < msgUntil) {
    return;
  }
  $('msg').textContent = text;
  $('msg').className = cls;
}

// 后台是 service worker，随时可能被回收。那时 sendMessage 会 resolve undefined
// 而不是抛错，直接取字段就是 TypeError，界面上一点反应都没有。
function why(resp, fallback) {
  return (resp && resp.error) || fallback;
}

/**
 * 审查 extension-mobile-2：与 options.js 的 originPatterns 同口径，把门户/探活地址
 * 转成可选主机权限的源模式。每个 host 同时给出 http 与 https 两种源：探活
 * redirect:'follow' 跟一跳 http→https 时，跳转目标源也必须已授权，否则 Chrome
 * 会直接抛 TypeError: Failed to fetch。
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
      /* 非法地址由设置页校验拦下 */
    }
  }
  return [...out];
}

async function refresh() {
  try {
    const resp = await send({ type: 'getState' });
    if (!resp || !resp.ok) {
      say('后台未响应', 'err');
      return;
    }
    const { state, settings } = resp;
    const { events = [] } = await chrome.storage.local.get(['events']);

    const dot = $('dot');
    const on = !!settings.enabled;
    if (state.checking) {
      dot.className = 'dot busy';
      say('检测中…');
    } else if (state.online === true) {
      dot.className = 'dot on';
      say(state.lastMessage || '网络已放行', 'ok');
    } else if (state.online === false) {
      dot.className = 'dot off';
      say(state.lastMessage || '网络已断', 'err');
    } else {
      // 审查 extension-mobile-4：监控已开（settings.enabled）但首轮还没有定论时
      // state.online 仍是 null——本地服务 busy、结果全是 skipped/paused/unknown、
      // 缺主机权限或探测地址无效都会沿用上一轮值并在 state.lastMessage 里说明原因。
      // 这时正文不能写「监控未开启」（按钮已是「停止监控」，说法自相矛盾），
      // 要把 lastMessage 里的权限/地址提示显示出来。
      dot.className = 'dot';
      say(on ? (state.lastMessage || '等待首轮检测…') : '监控未开启');
    }

    const btn = $('btnToggle');
    btn.textContent = on ? '停止监控' : '开启监控';
    btn.className = on ? 'danger grow' : 'on grow';
    $('btnPortal').disabled = !settings.portalUrl;

    renderEvents(events);
  } catch (e) {
    // 审查 extension-mobile-7：扩展上下文失效时 storage 读取也可能抛错，
    // 4 秒轮询不能因此产生未捕获拒绝（与 options.js 的 P3-53 修复对齐）。
    say('后台未响应', 'err');
  }
}

$('btnToggle').onclick = async () => {
  const btn = $('btnToggle');
  btn.disabled = true;
  try {
    // 取反要以后台当前状态为准：按钮上显示的是几秒前轮询到的值，中间可能被
    // 设置页或另一个窗口改过，拿旧值取反会切错方向。
    const cur = await send({ type: 'getState' });
    if (!cur || !cur.ok) {
      say(why(cur, '后台未响应，无法切换'), 'err', 5000);
      return;
    }
    // 审查 extension-mobile-2：新装时 http/https 在 optional_host_permissions 里且
    // 未授予，默认探测地址的跨源 fetch 必被拦成 Failed to fetch。点「开启监控」
    // 本身就是用户手势，在这里按当前配置申请一次权限；没授权就别把监控打开。
    if (!cur.settings.enabled) {
      const origins = originPatterns([
        cur.settings.portalUrl || '',
        ...(Array.isArray(cur.settings.probeUrls) ? cur.settings.probeUrls : []),
      ]);
      if (origins.length && chrome.permissions && chrome.permissions.request) {
        try {
          const granted = await chrome.permissions.request({ origins });
          if (granted === false) {
            say('未授予访问门户/探活地址的权限，无法开启监控；请到设置页保存并允许授权', 'err', 5000);
            return;
          }
        } catch (e) {
          say('无法请求访问权限：' + ((e && e.message) || e) + '，请到设置页保存并授权', 'err', 5000);
          return;
        }
      }
    }
    const r = await send({ type: 'setEnabled', enabled: !cur.settings.enabled });
    if (!r || !r.ok) {
      say(why(r, '切换失败，请重试'), 'err', 5000);
      return;
    }
    await refresh();
    say(r.enabled ? '监控已开启' : '监控已关闭', r.enabled ? 'ok' : '', 5000);
  } catch (e) {
    say('切换失败：' + ((e && e.message) || e), 'err', 5000);
  } finally {
    btn.disabled = false;
  }
};

$('btnCheck').onclick = async () => {
  const btn = $('btnCheck');
  btn.disabled = true;
  say('检测中…');
  try {
    // 审查 P2-40：手动检测带 force，监控未开启时也探活（后台只保留 checking 互斥）
    const r = await send({ type: 'checkNow', force: true });
    if (!r || !r.ok) {
      say(why(r, '检测失败'), 'err', 5000);
      return;
    }
    if (r.result && r.result.skipped) {
      // 被跳过（已有检测进行中）时给明确提示，别让按钮看起来没反应
      say('已有检测正在进行，请稍候', '', 5000);
    }
    await refresh();
  } catch (e) {
    say('检测失败：' + ((e && e.message) || e), 'err', 5000);
  } finally {
    btn.disabled = false;
  }
};

$('btnPortal').onclick = async () => {
  try {
    const r = await send({ type: 'openPortal' });
    if (!r || !r.ok) {
      say(why(r, '打不开门户页'), 'err', 5000);
      return;
    }
    await refresh();
  } catch (e) {
    say('打不开门户页：' + ((e && e.message) || e), 'err', 5000);
  }
};

$('btnClear').onclick = async () => {
  try {
    const r = await send({ type: 'clearEvents' });
    if (!r || !r.ok) {
      say(why(r, '清空失败'), 'err', 5000);
      return;
    }
    await refresh();
    say('日志已清空', '', 3000);
  } catch (e) {
    say('清空失败：' + ((e && e.message) || e), 'err', 5000);
  }
};

$('linkOptions').onclick = e => {
  e.preventDefault();
  try {
    chrome.runtime.openOptionsPage();
  } catch (err) {
    say('打不开设置页', 'err', 5000);
  }
};

refresh();
setInterval(refresh, 4000);
