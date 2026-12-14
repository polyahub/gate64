// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// gate64 admin UI. Plain JavaScript without dependencies; all dynamic
// content goes through textContent (never innerHTML), and nothing inline is
// needed, so the strict Content-Security-Policy of the server holds.
'use strict';

(() => {
  const S = {
    csrf: '',
    user: '',
    initialPassword: false,
    status: null,
    page: '',
    pageTimer: 0,
    statusTimer: 0,
  };

  // ------------------------------------------------------------------
  // DOM helpers
  // ------------------------------------------------------------------

  const $ = (sel, root = document) => root.querySelector(sel);

  function h(tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (['hidden', 'disabled', 'checked', 'required', 'open'].includes(k)) el[k] = true;
      else if (k === 'value') el.value = v;
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    add(el, kids);
    return el;
  }

  function add(el, kids) {
    for (const k of kids) {
      if (k === null || k === undefined || k === false) continue;
      if (Array.isArray(k)) add(el, k);
      else el.append(k instanceof Node ? k : document.createTextNode(String(k)));
    }
    return el;
  }

  // toggle wraps a checkbox into a switch, with an optional text after it.
  function toggle(input, text) {
    return h('label', { class: 'switch' }, input, h('span', { class: 'slider' }), text);
  }

  function clear(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
    return el;
  }

  // ------------------------------------------------------------------
  // formatting
  // ------------------------------------------------------------------

  const pad = (n) => String(n).padStart(2, '0');

  function fmtTime(s) {
    if (!s) return '—';
    const d = new Date(s);
    if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return '—';
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
      `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function fmtAgo(s) {
    const t = new Date(s).getTime();
    if (!t || t < 946684800000) return '—';
    const sec = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (sec < 60) return `${sec} 秒前`;
    if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`;
    if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前`;
    return `${Math.floor(sec / 86400)} 天前`;
  }

  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(sec));
    const d = Math.floor(sec / 86400);
    const hr = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d) return `${d} 天 ${hr} 小时`;
    if (hr) return `${hr} 小时 ${m} 分钟`;
    if (m) return `${m} 分钟`;
    return `${sec} 秒`;
  }

  const fmtNum = (n) => Number(n || 0).toLocaleString('zh-CN');

  function fmtBytes(n) {
    n = Number(n || 0);
    const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i++;
    }
    return `${i ? n.toFixed(n < 10 ? 2 : 1) : n} ${units[i]}`;
  }

  const DROP_REASONS = {
    malformed: '报文格式错误',
    bad_checksum: '校验和错误',
    unsupported: '不支持的协议或报文类型',
    policy: '目标地址被策略禁止',
    no_mapping: '没有对应的地址映射',
    pool_exhausted: 'IPv4 地址池已满',
    hop_limit: '跳数 / TTL 耗尽',
    fragment: '无法转换的分片',
    loop: '环路（目标属于地址池）',
    spoofed_error: '伪造的 ICMPv6 差错报文（涉及其他客户端的连接）',
    internal_error: '转换器内部错误（请报告）',
    prefix_quota: '该 /64 网段占用的池地址已达上限',
    firewall_missing: '防火墙表缺失，流量暂停',
  };

  const AUDIT_ACTIONS = {
    login: '登录',
    'login.fail': '登录失败',
    'mapping.release': '释放地址映射',
    'mapping.release_revoked': '释放已撤销的映射',
    'password.change': '修改密码',
    'whitelist.add': '添加规则',
    'whitelist.import': '批量导入',
    'whitelist.update': '修改规则',
    'whitelist.delete': '删除规则',
    'acl.enable': '启用白名单',
    'acl.disable': '关闭白名单',
  };

  const KIND_LABELS = { ipv6: 'IPv6', mac: 'MAC', bind: 'IPv6 + MAC 绑定' };

  // ------------------------------------------------------------------
  // API
  // ------------------------------------------------------------------

  class ApiError extends Error {
    constructor(status, message, details) {
      super(message);
      this.status = status;
      this.details = details || [];
    }
  }

  async function api(method, path, body) {
    const opt = { method, headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store' };
    if (method !== 'GET') opt.headers['X-CSRF-Token'] = S.csrf;
    if (body !== undefined) {
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, opt);
    } catch (e) {
      throw new ApiError(0, '无法连接到网关，请检查网络或 gate64 服务是否在运行');
    }
    let data = null;
    try {
      data = await res.json();
    } catch (e) {
      // no JSON body
    }
    if (res.status === 401 && path !== '/api/login' && path !== '/api/session') {
      showLogin('会话已过期，请重新登录');
      throw new ApiError(401, '未登录或会话已过期');
    }
    if (!res.ok) {
      throw new ApiError(res.status, (data && data.error) || `请求失败（HTTP ${res.status}）`, data && data.details);
    }
    return data;
  }

  function toast(msg, kind = 'ok', details) {
    const t = h('div', { class: `toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, msg,
      details && details.length ? h('ul', null, details.slice(0, 12).map((d) => h('li', { text: d }))) : null);
    const box = $('#toasts');
    box.append(t);
    while (box.children.length > 4) box.firstElementChild.remove();
    const ms = kind === 'error' ? 7000 : 3000;
    setTimeout(() => t.classList.add('fade'), ms);
    setTimeout(() => t.remove(), ms + 600);
  }

  function showError(e) {
    if (e && e.status === 401) return; // the login screen says it
    toast((e && e.message) || String(e), 'error', e && e.details);
  }

  // busy disables a button while an async action runs.
  async function busy(btn, fn) {
    if (btn) btn.disabled = true;
    try {
      return await fn();
    } catch (e) {
      showError(e);
      return undefined;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // ------------------------------------------------------------------
  // session
  // ------------------------------------------------------------------

  function stopTimers() {
    clearInterval(S.pageTimer);
    clearInterval(S.statusTimer);
    S.pageTimer = 0;
    S.statusTimer = 0;
  }

  function showLogin(msg) {
    stopTimers();
    S.csrf = '';
    S.status = null;
    $('#app').hidden = true;
    clear($('#view'));
    $('#login').hidden = false;
    const err = $('#login-error');
    err.hidden = !msg;
    err.textContent = msg || '';
    const pw = $('#login-form [name=password]');
    pw.value = '';
    pw.focus();
  }

  function setSession(s) {
    S.csrf = s.csrf_token;
    S.user = s.user;
    S.initialPassword = !!s.initial_password;
  }

  function startApp(s) {
    setSession(s);
    $('#login').hidden = true;
    $('#app').hidden = false;
    $('#user-name').textContent = S.user;
    renderBanners();
    refreshStatus();
    S.statusTimer = setInterval(() => {
      if (!document.hidden) refreshStatus();
    }, 5000);
    route();
  }

  async function login(ev) {
    ev.preventDefault();
    const f = ev.target;
    const btn = $('button[type=submit]', f);
    const err = $('#login-error');
    btn.disabled = true;
    btn.textContent = '登录中…';
    try {
      const s = await api('POST', '/api/login', { username: f.username.value.trim(), password: f.password.value });
      f.password.value = '';
      err.hidden = true;
      startApp(s);
    } catch (e) {
      err.hidden = false;
      err.textContent = e.message;
    } finally {
      btn.disabled = false;
      btn.textContent = '登录';
    }
  }

  async function logout() {
    try {
      await api('POST', '/api/logout', {});
    } catch (e) {
      // the session is gone either way
    }
    showLogin('');
  }

  async function refreshStatus() {
    try {
      S.status = await api('GET', '/api/status');
    } catch (e) {
      if (e.status !== 401) S.status = null;
      return;
    }
    renderBanners();
    renderFooter();
    if (S.page === 'dashboard') renderDashboard();
  }

  // ------------------------------------------------------------------
  // banners and footer
  // ------------------------------------------------------------------

  function banner(kind, title, ...text) {
    return h('div', { class: `banner ${kind}`, role: kind === 'info' ? null : 'alert' }, h('strong', { text: title }), h('span', null, ...text));
  }

  function renderBanners() {
    const el = clear($('#banners'));
    if (S.initialPassword) {
      el.append(banner('warn', '请修改初始密码',
        '当前仍在使用系统生成的初始密码。请到', h('a', { href: '#/account', text: '「账号」' }),
        '页面修改，修改后初始密码文件会被自动删除。'));
    }
    const st = S.status;
    if (!st) return;
    if (!st.firewall.ok) {
      el.append(banner('bad', '防火墙规则异常', `${st.firewall.error || '未知错误'}。白名单可能没有生效，请检查 nftables。`));
    }
    if (S.page === 'whitelist') return; // the page shows its own warnings
    if (!st.acl.enabled) {
      el.append(banner('warn', '白名单已关闭', '任何能访问网关的客户端都可以通过 NAT64 访问 IPv4。',
        h('a', { href: '#/whitelist', text: '前往开启' })));
    } else if (st.acl.enabled_entries === 0) {
      el.append(banner('bad', '白名单为空', '当前所有客户端都会被拒绝。请添加允许的 IPv6 地址或 MAC 地址：',
        h('a', { href: '#/whitelist', text: '管理白名单' })));
    }
  }

  function renderFooter() {
    const st = S.status;
    if (!st) return;
    clear($('#footer')).append(`gate64 ${st.version} · ${st.copyright} · 基于 ${st.license} 许可证发布`);
  }

  // ------------------------------------------------------------------
  // router
  // ------------------------------------------------------------------

  const PAGES = {
    dashboard: { title: '概览', render: pageDashboard },
    whitelist: { title: '白名单', render: pageWhitelist },
    clients: { title: '客户端', render: pageClients },
    audit: { title: '操作日志', render: pageAudit },
    account: { title: '账号', render: pageAccount },
  };

  function route() {
    if ($('#app').hidden) return;
    let name = (location.hash.match(/^#\/(\w+)/) || [])[1];
    if (!PAGES[name]) name = 'dashboard';
    clearInterval(S.pageTimer);
    S.pageTimer = 0;
    S.page = name;
    for (const a of document.querySelectorAll('#nav a')) a.classList.toggle('active', a.dataset.page === name);
    document.title = `${PAGES[name].title} · gate64 管理后台`;
    renderBanners();
    clear($('#view'));
    PAGES[name].render($('#view'));
  }

  function pageHead(title, ...actions) {
    return h('div', { class: 'page-head' }, h('h1', { text: title }), h('div', { class: 'actions' }, ...actions));
  }

  function table(headers, rows, emptyText) {
    const thead = h('thead', null, h('tr', null, headers.map((x) =>
      (typeof x === 'string' ? h('th', { text: x }) : h('th', { class: x.class, text: x.text })))));
    const tbody = h('tbody');
    if (!rows.length) {
      tbody.append(h('tr', null, h('td', { class: 'empty', colspan: headers.length, text: emptyText })));
    } else {
      add(tbody, rows);
    }
    return h('div', { class: 'table-wrap' }, h('table', null, thead, tbody));
  }

  // ------------------------------------------------------------------
  // dashboard
  // ------------------------------------------------------------------

  function pageDashboard(view) {
    view.append(pageHead('概览', h('span', { class: 'hint', text: '每 5 秒自动刷新' })), h('div', { id: 'dash' }));
    if (S.status) renderDashboard();
    else {
      $('#dash').append(h('p', { class: 'muted', text: '正在加载…' }));
      refreshStatus();
    }
  }

  function stat(label, value, sub, kind) {
    return h('div', { class: `card stat ${kind || ''}` }, h('div', { class: 'label', text: label }),
      h('div', { class: 'value', text: value }), sub ? h('div', { class: 'sub' }, sub) : null);
  }

  function renderDashboard() {
    const el = $('#dash');
    const st = S.status;
    if (!el || !st) return;
    const c = st.config;
    const t = st.traffic;
    const uptime = (new Date(st.now) - new Date(st.started_at)) / 1000;
    const poolPct = st.pool.capacity ? Math.min(100, (st.pool.used / st.pool.capacity) * 100) : 0;
    const bar = h('span');
    bar.style.width = `${poolPct.toFixed(1)}%`;

    let aclValue = '已关闭';
    let aclKind = 'warn';
    if (st.acl.enabled) {
      aclValue = st.acl.enabled_entries ? `${st.acl.enabled_entries} 条规则` : '空（全部拒绝）';
      aclKind = st.acl.enabled_entries ? 'ok' : 'bad';
    }

    const drops = Object.entries(t.drops || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);

    clear(el).append(
      h('div', { class: 'grid' },
        stat('运行状态', st.firewall.ok ? '正常' : '防火墙异常', `已运行 ${fmtDuration(uptime)}`, st.firewall.ok ? 'ok' : 'bad'),
        h('div', { class: 'card stat' }, h('div', { class: 'label', text: '活动客户端（IPv4 地址池）' }),
          h('div', { class: 'value', text: `${fmtNum(st.pool.used)} / ${fmtNum(st.pool.capacity)}` }),
          h('div', { class: 'sub', text: `地址池 ${st.pool.prefix}` }), h('div', { class: 'bar' }, bar)),
        stat('白名单', aclValue, `共 ${st.acl.entries} 条，已启用 ${st.acl.enabled_entries} 条`, aclKind),
        stat('白名单拦截', `${fmtNum(st.acl.dropped_packets)} 个包`,
          st.acl.rate_limited_packets
            ? `另有 ${fmtNum(st.acl.rate_limited_packets)} 个包因 MAC 新增源地址过快被丢弃`
            : h('a', { href: '#/clients', text: '查看被拒绝的客户端' }))),
      h('div', { class: 'cols' },
        h('div', { class: 'card' }, h('h2', { text: '流量' }),
          table(['方向', { text: '收到', class: 'num' }, { text: '转换发出', class: 'num' }, { text: '发出字节', class: 'num' }], [
            h('tr', null, h('td', { text: 'IPv6 → IPv4' }), h('td', { class: 'num', text: fmtNum(t.in6) }),
              h('td', { class: 'num', text: fmtNum(t.out4) }), h('td', { class: 'num', text: fmtBytes(t.out_bytes4) })),
            h('tr', null, h('td', { text: 'IPv4 → IPv6' }), h('td', { class: 'num', text: fmtNum(t.in4) }),
              h('td', { class: 'num', text: fmtNum(t.out6) }), h('td', { class: 'num', text: fmtBytes(t.out_bytes6) })),
          ], ''),
          h('p', { class: 'hint' }, `生成的 ICMP 差错报文 ${fmtNum(t.icmp_errors)} 个；网关自身应答 ${fmtNum(t.local)} 个。`)),
        h('div', { class: 'card' }, h('h2', { text: '转换丢弃' }),
          drops.length
            ? table(['原因', { text: '包数', class: 'num' }], drops.map(([k, n]) =>
              h('tr', null, h('td', { text: DROP_REASONS[k] || k }), h('td', { class: 'num', text: fmtNum(n) }))), '')
            : h('p', { class: 'muted', text: '没有丢弃的报文。' }),
          h('p', { class: 'hint', text: '白名单拦截的报文在进入转换器之前就被防火墙丢弃，不计入此表。' })),
        h('div', { class: 'card' }, h('h2', { text: '网关配置' }),
          h('dl', { class: 'kv' },
            h('dt', { text: 'NAT64 前缀' }), h('dd', { class: 'mono', text: c.prefix }),
            h('dt', { text: 'IPv4 地址池' }), h('dd', { class: 'mono', text: c.pool4 }),
            h('dt', { text: '转换器 IPv4 地址' }), h('dd', { class: 'mono', text: c.ipv4_addr }),
            h('dt', { text: '转换器 IPv6 地址' }), h('dd', { class: 'mono', text: c.ipv6_addr }),
            h('dt', { text: 'TUN 设备' }), h('dd', { text: `${c.tun_name}（MTU ${c.tun_mtu}）` }),
            h('dt', { text: '出口网卡' }), h('dd', { text: c.wan_interface || '自动（按路由）' }),
            h('dt', { text: '私有 IPv4 目标' }), h('dd', { text: c.allow_private_ipv4 ? '允许访问' : '禁止访问' }),
            h('dt', { text: '额外禁止的目标' }), h('dd', { class: 'mono', text: (c.deny_ipv4 || []).join(', ') || '无' }),
            h('dt', { text: 'TCP MSS 钳制' }), h('dd', { text: c.mss_clamp ? '开启' : '关闭' }),
            h('dt', { text: '管理后台' }), h('dd', { class: 'mono', text: c.admin_listen }))),
        h('div', { class: 'card' }, h('h2', { text: 'DNS64' }),
          st.dns64.enabled
            ? h('dl', { class: 'kv' },
              h('dt', { text: '监听地址' }), h('dd', { class: 'mono', text: (st.dns64.listen || []).join(', ') }),
              h('dt', { text: '上游 DNS' }), h('dd', { class: 'mono', text: (st.dns64.upstream || []).join(', ') }),
              h('dt', { text: '查询' }), h('dd', { text: fmtNum(st.dns64.queries) }),
              h('dt', { text: '合成 AAAA' }), h('dd', { text: fmtNum(st.dns64.synthesized) }),
              h('dt', { text: '失败' }), h('dd', { text: fmtNum(st.dns64.failures) }))
            : h('p', { class: 'muted' }, '未启用。可在配置文件中设置 ', h('code', { text: 'dns64_listen' }),
              ' 启用内置 DNS64，也可以使用 BIND、Unbound 等 DNS 服务器的 DNS64 功能。')),
      ),
      h('div', { class: 'card' }, h('h2', { text: '虚拟机（客户端）配置' }),
        h('p', null, '在只有 IPv6 地址的虚拟机上，把访问 NAT64 前缀的流量路由到本网关（或直接把网关设为 IPv6 默认网关）：'),
        h('pre', null, h('code', { text: `ip -6 route add ${c.prefix} via <网关的 IPv6 地址>` })),
        h('p', null, 'DNS 服务器设置为支持 DNS64 的服务器',
          st.dns64.enabled ? `（本网关：${(st.dns64.listen || []).map((x) => x.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')).join('、')}）` : '',
          '，这样只有 IPv4 地址的域名也能解析出 ', h('code', { text: c.prefix }), ' 内的 IPv6 地址。'),
        h('p', { class: 'hint', text: '客户端还需要被白名单允许：在「白名单」页面添加其 IPv6 地址（或前缀）和/或 MAC 地址。' })),
    );
  }

  // ------------------------------------------------------------------
  // whitelist
  // ------------------------------------------------------------------

  function pageWhitelist(view) {
    const W = { entries: [], enabled: true, filter: '' };
    const sw = h('input', { type: 'checkbox', 'aria-label': '启用白名单' });
    const swLabel = h('span');
    const warn = h('div', { class: 'page-banners' });
    const listCard = h('div', { class: 'card' });
    const search = h('input', { type: 'search', placeholder: '搜索 IPv6 / MAC / 备注', 'aria-label': '搜索规则' });
    const count = h('span', { class: 'muted small' });
    const tableBox = h('div');

    async function load() {
      try {
        const d = await api('GET', '/api/whitelist');
        W.entries = d.entries;
        W.enabled = d.acl_enabled;
        render();
      } catch (e) {
        showError(e);
      }
    }

    function render() {
      sw.checked = W.enabled;
      swLabel.textContent = W.enabled ? '白名单已启用' : '白名单已关闭';
      clear(warn);
      const active = W.entries.filter((e) => e.enabled).length;
      if (!W.enabled) {
        warn.append(banner('warn', '白名单已关闭', '任何能访问网关的客户端都可以使用 NAT64。'));
      } else if (active === 0) {
        warn.append(banner('bad', '白名单为空', '当前所有客户端都会被拒绝。请在下方添加允许的 IPv6 地址或 MAC 地址。'));
      }
      const q = W.filter.trim().toLowerCase();
      const rows = W.entries.filter((e) => !q || [e.ipv6, e.mac, e.note].some((v) => (v || '').toLowerCase().includes(q)));
      count.textContent = q ? `匹配 ${rows.length} / ${W.entries.length} 条` : `共 ${W.entries.length} 条，已启用 ${active} 条`;
      clear(tableBox).append(table(['启用', '类型', 'IPv6 地址 / 前缀', 'MAC 地址', '备注', '更新时间', ''],
        rows.map(row), q ? '没有匹配的规则' : '还没有规则'));
    }

    function row(e) {
      const box = h('input', { type: 'checkbox', checked: e.enabled, 'aria-label': '启用此规则' });
      box.addEventListener('change', () => busy(box, async () => {
        try {
          await api('PUT', `/api/whitelist/${encodeURIComponent(e.id)}`, { ipv6: e.ipv6 || '', mac: e.mac || '', note: e.note || '', enabled: box.checked });
          toast(box.checked ? '规则已启用' : '规则已停用，只靠这条规则放行的客户端已断开');
        } finally {
          await load();
          refreshStatus();
        }
      }));
      return h('tr', { class: e.enabled ? '' : 'disabled' },
        h('td', null, toggle(box)),
        h('td', null, h('span', { class: `badge ${e.kind === 'bind' ? 'info' : ''}`, text: KIND_LABELS[e.kind] || e.kind })),
        h('td', { class: 'mono', text: e.ipv6 || '—' }),
        h('td', { class: 'mono', text: e.mac || '—' }),
        h('td', { text: e.note || '' }),
        h('td', { class: 'nowrap small muted', text: fmtTime(e.updated_at) }),
        h('td', { class: 'actions' },
          h('button', { type: 'button', class: 'small', onclick: () => editEntry(e, load) }, '编辑'),
          h('button', {
            type: 'button',
            class: 'small danger',
            onclick: (ev) => busy(ev.currentTarget, async () => {
              const what = [e.ipv6, e.mac].filter(Boolean).join(' + ');
              if (!window.confirm(`确定删除规则「${what}」吗？\n删除后，只靠这条规则放行的客户端会立即断开。`)) return;
              await api('DELETE', `/api/whitelist/${encodeURIComponent(e.id)}`);
              toast('规则已删除');
              await load();
              refreshStatus();
            }),
          }, '删除')));
    }

    sw.addEventListener('change', () => busy(sw, async () => {
      const on = sw.checked;
      if (!on && !window.confirm('关闭白名单后，任何能访问网关的客户端都可以通过 NAT64 访问 IPv4。\n确定关闭吗？')) {
        sw.checked = true;
        return;
      }
      try {
        await api('PUT', '/api/settings', { acl_enabled: on });
        toast(on ? '白名单已启用，不在名单内的客户端将被拒绝' : '白名单已关闭');
      } finally {
        await load();
        refreshStatus();
      }
    }));

    search.addEventListener('input', () => {
      W.filter = search.value;
      render();
    });

    // add form
    const fIPv6 = h('input', { name: 'ipv6', placeholder: '例如 2001:db8::10 或 2001:db8:1::/64', autocomplete: 'off', spellcheck: 'false' });
    const fMAC = h('input', { name: 'mac', placeholder: '例如 52:54:00:12:34:56', autocomplete: 'off', spellcheck: 'false' });
    const fNote = h('input', { name: 'note', placeholder: '可选，例如 web-01', maxlength: '200', autocomplete: 'off' });
    const addBtn = h('button', { type: 'submit', class: 'primary' }, '添加');
    const addForm = h('form', { class: 'form-row' },
      h('label', null, 'IPv6 地址或前缀', fIPv6),
      h('label', null, 'MAC 地址', fMAC),
      h('label', null, '备注', fNote),
      addBtn);
    addForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      if (!fIPv6.value.trim() && !fMAC.value.trim()) {
        toast('请至少填写 IPv6 地址（或前缀）和 MAC 地址中的一项', 'error');
        return;
      }
      busy(addBtn, async () => {
        await api('POST', '/api/whitelist', { ipv6: fIPv6.value.trim(), mac: fMAC.value.trim(), note: fNote.value.trim() });
        toast('规则已添加');
        fIPv6.value = '';
        fMAC.value = '';
        fNote.value = '';
        await load();
        refreshStatus();
      });
    });

    // bulk import
    const importText = h('textarea', { class: 'mono', spellcheck: 'false', placeholder: '2001:db8:1::/64            # 办公网段\n52:54:00:12:34:56          # vm-web\n2001:db8:1::20 52:54:00:ab:cd:ef   # 绑定：两者都要匹配' });
    const importBtn = h('button', { type: 'button', class: 'primary' }, '导入');
    importBtn.addEventListener('click', () => busy(importBtn, async () => {
      if (!importText.value.trim()) {
        toast('请先输入要导入的规则', 'error');
        return;
      }
      const r = await api('POST', '/api/whitelist/import', { text: importText.value });
      toast(`已导入 ${r.added} 条规则${r.skipped ? `，跳过 ${r.skipped} 条重复规则` : ''}`);
      importText.value = '';
      await load();
      refreshStatus();
    }));

    view.append(
      pageHead('白名单', toggle(sw, swLabel)),
      warn,
      h('div', { class: 'card' },
        h('h2', { text: '添加规则' }),
        addForm,
        h('p', { class: 'hint' },
          '每条规则可以只写 IPv6 地址（或前缀），只写 MAC 地址，或两者都写（绑定：两者必须同时匹配）。客户端只要匹配任意一条已启用的规则即可使用网关。',
          'MAC 规则只对与网关处于同一个二层网络的客户端有效：经过其他路由器转发的流量里看不到客户端的 MAC 地址。'),
        h('details', { class: 'import' }, h('summary', { text: '批量导入' }),
          h('p', { class: 'hint' }, '每行一条规则：IPv6 地址/前缀和/或 MAC 地址（用空格分隔），', h('code', { text: '#' }),
            ' 后面为备注。任何一行有错误时不会导入任何规则；已存在的规则会被跳过。'),
          importText, h('div', { class: 'toolbar' }, importBtn))),
      add(listCard, [h('div', { class: 'card-head' }, h('h2', { text: '规则列表' }), count),
        h('div', { class: 'toolbar' }, search),
        tableBox,
        h('p', { class: 'hint', text: '删除或停用规则后，相关客户端正在进行的连接会被立即切断。' })]),
    );
    load();
  }

  // editEntry opens the edit dialog for a rule.
  function editEntry(e, reload) {
    const dlg = clear($('#dialog'));
    const fIPv6 = h('input', { value: e.ipv6 || '', autocomplete: 'off', spellcheck: 'false' });
    const fMAC = h('input', { value: e.mac || '', autocomplete: 'off', spellcheck: 'false' });
    const fNote = h('input', { value: e.note || '', maxlength: '200', autocomplete: 'off' });
    const fEnabled = h('input', { type: 'checkbox', checked: e.enabled });
    const err = h('p', { class: 'form-error', hidden: true });
    const save = h('button', { type: 'submit', class: 'primary' }, '保存');
    const form = h('form', { method: 'dialog' },
      h('h2', { text: '编辑规则' }),
      h('label', null, 'IPv6 地址或前缀', fIPv6),
      h('label', null, 'MAC 地址', fMAC),
      h('label', null, '备注', fNote),
      toggle(fEnabled, '启用'),
      err,
      h('div', { class: 'buttons' }, h('button', { type: 'button', onclick: () => dlg.close() }, '取消'), save));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      save.disabled = true;
      try {
        await api('PUT', `/api/whitelist/${encodeURIComponent(e.id)}`, {
          ipv6: fIPv6.value.trim(), mac: fMAC.value.trim(), note: fNote.value.trim(), enabled: fEnabled.checked,
        });
        dlg.close();
        toast('规则已保存');
        await reload();
        refreshStatus();
      } catch (x) {
        if (x.status === 401) {
          dlg.close();
          return;
        }
        err.hidden = false;
        err.textContent = x.message;
      } finally {
        save.disabled = false;
      }
    });
    dlg.append(form);
    dlg.showModal();
    fIPv6.focus();
  }

  // ------------------------------------------------------------------
  // clients
  // ------------------------------------------------------------------

  function pageClients(view) {
    const active = h('div');
    const denied = h('div');
    const refresh = h('button', { type: 'button' }, '刷新');

    async function allow(body, what) {
      await api('POST', '/api/whitelist', body);
      toast(`已放行 ${what}`);
      await load();
      refreshStatus();
    }

    function allowButtons(ip, mac) {
      const btns = [h('button', {
        type: 'button',
        class: 'small',
        onclick: (ev) => busy(ev.currentTarget, () => allow({ ipv6: ip, mac: '', note: '从客户端页面添加' }, ip)),
      }, '放行 IPv6')];
      if (mac) {
        btns.push(h('button', {
          type: 'button',
          class: 'small',
          onclick: (ev) => busy(ev.currentTarget, () => allow({ ipv6: '', mac, note: '从客户端页面添加' }, mac)),
        }, '放行 MAC'));
        btns.push(h('button', {
          type: 'button',
          class: 'small',
          onclick: (ev) => busy(ev.currentTarget, () => allow({ ipv6: ip, mac, note: '从客户端页面添加' }, `${ip} + ${mac}`)),
        }, '绑定放行'));
      }
      return btns;
    }

    async function load() {
      let m;
      let d;
      try {
        [m, d] = await Promise.all([api('GET', '/api/mappings'), api('GET', '/api/denied')]);
      } catch (e) {
        showError(e);
        return;
      }
      const maps = m.mappings.sort((a, b) => new Date(b.last_seen) - new Date(a.last_seen));
      const revoked = maps.filter((x) => x.revoked).length;
      releaseRevoked.hidden = revoked === 0;
      releaseRevoked.textContent = `释放全部已撤销的映射（${revoked} 个）`;
      clear(active).append(table(['IPv6 地址', 'MAC 地址', '映射的 IPv4', '状态', { text: '发出包', class: 'num' }, { text: '收到包', class: 'num' }, '最后活动', '首次出现', ''],
        maps.map((x) => h('tr', null,
          h('td', { class: 'mono', text: x.ipv6 }),
          h('td', { class: 'mono', text: x.mac || '—' }),
          h('td', { class: 'mono', text: x.ipv4 }),
          h('td', { class: 'nowrap' }, x.revoked
            ? h('span', { class: 'badge warn', text: '已撤销', title: '已不在白名单中，回程流量被丢弃' })
            : h('span', { class: 'badge ok', text: '正常' })),
          h('td', { class: 'num', text: fmtNum(x.packets_out) }),
          h('td', { class: 'num', text: fmtNum(x.packets_in) }),
          h('td', { class: 'nowrap', text: fmtAgo(x.last_seen), title: fmtTime(x.last_seen) }),
          h('td', { class: 'nowrap small muted', text: fmtTime(x.created) }),
          h('td', { class: 'actions' }, h('button', {
            type: 'button',
            class: 'small',
            onclick: (ev) => busy(ev.currentTarget, () => release(x)),
          }, '释放')))),
        '还没有客户端使用过网关'));
      const pool = S.status && S.status.pool;
      if (pool) {
        const parts = [pool.max_per_64 ? `每个 /64 网段最多占用 ${fmtNum(pool.max_per_64)} 个池地址` : '每个 /64 网段占用的池地址不限'];
        if (pool.top_prefixes && pool.top_prefixes.length) {
          parts.push('占用最多的网段：' + pool.top_prefixes.map((u) => `${u.prefix}（${fmtNum(u.count)} 个）`).join('、'));
        }
        if (pool.quarantined) parts.push(`${fmtNum(pool.quarantined)} 个刚释放的地址暂不分配`);
        usage.textContent = parts.join('；') + '。';
      }
      clear(denied).append(table(['IPv6 地址', 'MAC 地址', '最近一次被拒绝', ''],
        d.denied.map((x) => h('tr', null,
          h('td', { class: 'mono', text: x.ipv6 }),
          h('td', { class: 'mono', text: x.mac || '—' }),
          h('td', { class: 'nowrap', text: fmtAgo(x.last_seen), title: fmtTime(x.last_seen) }),
          h('td', { class: 'actions' }, allowButtons(x.ipv6, x.mac)))),
        '最近一小时内没有被拒绝的客户端'));
    }

    async function release(x) {
      if (!window.confirm(`确定释放 ${x.ipv6} 的地址映射（${x.ipv4}）吗？\n该客户端正在进行的连接可能中断，它下次访问时会分配到新的池地址。`)) return;
      const r = await api('DELETE', `/api/mappings/${encodeURIComponent(x.ipv6)}`);
      toast(r.warning || `已释放 ${x.ipv6} 的地址映射`, r.warning ? 'warn' : undefined);
      await load();
    }

    const releaseRevoked = h('button', { type: 'button', hidden: true });
    releaseRevoked.addEventListener('click', () => busy(releaseRevoked, async () => {
      if (!window.confirm('释放所有已撤销的映射吗？\n这些客户端已不在白名单中，释放后它们占用的池地址可以分配给其他客户端。')) return;
      const r = await api('POST', '/api/mappings/release-revoked');
      toast(r.warning || `已释放 ${r.released} 个地址映射`, r.warning ? 'warn' : undefined);
      await load();
    }));
    const usage = h('p', { class: 'hint' });

    refresh.addEventListener('click', () => busy(refresh, load));
    view.append(
      pageHead('客户端', h('span', { class: 'hint', text: '每 10 秒自动刷新' }), refresh),
      h('div', { class: 'card' }, h('h2', { text: '最近被白名单拒绝的客户端' }), denied,
        h('p', { class: 'hint', text: '记录最近一小时内被拒绝的客户端。经过路由器转发的客户端，这里显示的是路由器的 MAC 地址：请按 IPv6 地址放行它们，「放行 MAC」会放行这台路由器后面的所有主机。没有 MAC 地址的记录来自非以太网链路。' })),
      h('div', { class: 'card' }, h('h2', { text: '活动客户端（地址映射）' }), h('div', { class: 'toolbar' }, releaseRevoked), active, usage,
        h('p', { class: 'hint', text: '每个使用过网关的 IPv6 客户端会分配到地址池中的一个 IPv4 地址，长时间不活动后可被回收给其他客户端。「释放」立即收回地址（先清除内核中该地址的连接记录），该客户端的连接可能中断。MAC 地址来自网关的邻居表。' })),
    );
    load();
    S.pageTimer = setInterval(() => {
      if (!document.hidden) load();
    }, 10000);
  }

  // ------------------------------------------------------------------
  // audit log
  // ------------------------------------------------------------------

  function pageAudit(view) {
    const box = h('div');
    const refresh = h('button', { type: 'button' }, '刷新');
    async function load() {
      const d = await api('GET', '/api/audit');
      clear(box).append(table(['时间', '用户', '来源地址', '操作', '详情'],
        d.audit.map((x) => h('tr', null,
          h('td', { class: 'nowrap', text: fmtTime(x.time) }),
          h('td', { text: x.user || '—' }),
          h('td', { class: 'mono', text: x.remote || '—' }),
          h('td', { class: 'nowrap' }, h('span', { class: `badge ${x.action === 'login.fail' || x.action === 'acl.disable' ? 'warn' : ''}`, text: AUDIT_ACTIONS[x.action] || x.action })),
          h('td', { text: x.detail || '' }))),
        '暂无记录'));
    }
    refresh.addEventListener('click', () => busy(refresh, load));
    view.append(pageHead('操作日志', refresh), h('div', { class: 'card' }, box,
      h('p', { class: 'hint', text: '保留最近 1000 条登录和配置变更记录，最新的在前。' })));
    busy(null, load);
  }

  // ------------------------------------------------------------------
  // account
  // ------------------------------------------------------------------

  function pageAccount(view) {
    const cur = h('input', { type: 'password', autocomplete: 'current-password', required: true, maxlength: '128' });
    const pw1 = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: '8', maxlength: '128' });
    const pw2 = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: '8', maxlength: '128' });
    const err = h('p', { class: 'form-error', hidden: true });
    const btn = h('button', { type: 'submit', class: 'primary' }, '修改密码');
    const form = h('form', { class: 'account-form' },
      h('input', { type: 'text', name: 'username', autocomplete: 'username', value: S.user, hidden: true }),
      h('label', null, '当前密码', cur),
      h('label', null, '新密码（8-128 个字符）', pw1),
      h('label', null, '再次输入新密码', pw2),
      err, btn);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.hidden = true;
      if (pw1.value !== pw2.value) {
        err.hidden = false;
        err.textContent = '两次输入的新密码不一致';
        return;
      }
      btn.disabled = true;
      try {
        const s = await api('POST', '/api/password', { current_password: cur.value, new_password: pw1.value });
        setSession(s);
        renderBanners();
        cur.value = '';
        pw1.value = '';
        pw2.value = '';
        toast('密码已修改，其他设备上的登录已全部失效');
      } catch (e) {
        if (e.status !== 401) {
          err.hidden = false;
          err.textContent = e.message;
        }
      } finally {
        btn.disabled = false;
      }
    });
    view.append(pageHead('账号'),
      h('div', { class: 'card' }, h('h2', { text: `修改密码（${S.user}）` }), form,
        h('p', { class: 'hint' }, '忘记密码时，可以在网关上以 root 身份运行 ', h('code', { text: 'gate64 passwd' }),
          ' 重新设置；修改密码会使所有已登录的会话失效。')));
  }

  // ------------------------------------------------------------------
  // start
  // ------------------------------------------------------------------

  document.addEventListener('DOMContentLoaded', async () => {
    $('#login-form').addEventListener('submit', login);
    $('#logout').addEventListener('click', logout);
    window.addEventListener('hashchange', route);
    try {
      startApp(await api('GET', '/api/session'));
    } catch (e) {
      showLogin(e.status === 401 ? '' : e.message);
    }
  });
})();
