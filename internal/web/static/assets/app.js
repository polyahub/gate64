// Copyright 2026 polyahub
// SPDX-License-Identifier: Apache-2.0

// gate64 admin UI. Plain JavaScript without dependencies; all dynamic
// content goes through textContent (never innerHTML), and nothing inline is
// needed, so the strict Content-Security-Policy of the server holds.
//
// The UI is in English by default and in Chinese on request: every text
// comes from the tables in i18n.json, through t() and tn().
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
    lang: 'en',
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

  const code = (text) => h('code', { text });

  // ------------------------------------------------------------------
  // languages
  // ------------------------------------------------------------------

  const LANG_KEY = 'gate64.lang';
  let TABLES = { en: {}, zh: {} };
  let L = TABLES.en;

  function savedLang() {
    try {
      return localStorage.getItem(LANG_KEY) === 'zh' ? 'zh' : 'en';
    } catch (e) {
      return 'en';
    }
  }

  function lookup(key) {
    if (Object.hasOwn(L, key)) return L[key];
    if (Object.hasOwn(TABLES.en, key)) return TABLES.en[key];
    return key;
  }

  // form picks the form of a message for the number p.n: English has a
  // "one" and an "other" form, Chinese only one.
  function form(v, p) {
    if (v && typeof v === 'object') return p && p.n === 1 && Object.hasOwn(v, 'one') ? v.one : v.other;
    return v;
  }

  // t returns the message key in the language of the UI, with its {name}
  // placeholders filled in from p.
  function t(key, p) {
    const s = form(lookup(key), p);
    return p ? s.replace(/\{(\w+)\}/g, (m, k) => (Object.hasOwn(p, k) ? String(p[k]) : m)) : s;
  }

  // tn is t for sentences around nodes such as links: it returns the pieces
  // of the message, with the values of p, nodes or text, in place of their
  // placeholders.
  function tn(key, p) {
    const s = form(lookup(key), p);
    const out = [];
    let last = 0;
    for (const m of s.matchAll(/\{(\w+)\}/g)) {
      out.push(s.slice(last, m.index), Object.hasOwn(p, m[1]) ? p[m[1]] : m[0]);
      last = m.index + m[0].length;
    }
    out.push(s.slice(last));
    return out.filter((x) => x !== '');
  }

  const locale = () => (S.lang === 'zh' ? 'zh-CN' : 'en-US');

  // applyLang translates the static page: the elements with data-i18n
  // attributes, the language switches and the login hint.
  function applyLang() {
    L = TABLES[S.lang] || TABLES.en;
    document.documentElement.lang = S.lang === 'zh' ? 'zh-CN' : 'en';
    document.title = t('app.title');
    for (const el of document.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
    for (const el of document.querySelectorAll('[data-i18n-aria-label]')) el.setAttribute('aria-label', t(el.dataset.i18nAriaLabel));
    for (const el of document.querySelectorAll('.lang-switch')) {
      // in the language it switches to
      el.textContent = t('lang.switch');
      el.title = t('lang.switch_title');
      el.lang = S.lang === 'zh' ? 'en' : 'zh-CN';
    }
    clear($('#login-hint')).append(...tn('login.hint', {
      file: code('initial-admin-password'),
      path: code('/var/lib/gate64/initial-admin-password'),
      cmd: code('gate64 passwd'),
    }));
  }

  function switchLang() {
    S.lang = S.lang === 'zh' ? 'en' : 'zh';
    try {
      localStorage.setItem(LANG_KEY, S.lang);
    } catch (e) {
      // not kept beyond this page
    }
    applyLang();
    $('#login-error').hidden = true; // its message is in the other language
    if (!$('#app').hidden) {
      renderBanners();
      renderFooter();
      route();
    }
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
    const ts = new Date(s).getTime();
    if (!ts || ts < 946684800000) return '—';
    const sec = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (sec < 60) return t('ago.seconds', { n: sec });
    if (sec < 3600) return t('ago.minutes', { n: Math.floor(sec / 60) });
    if (sec < 86400) return t('ago.hours', { n: Math.floor(sec / 3600) });
    return t('ago.days', { n: Math.floor(sec / 86400) });
  }

  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(sec));
    const d = Math.floor(sec / 86400);
    const hr = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d) return `${t('dur.days', { n: d })} ${t('dur.hours', { n: hr })}`;
    if (hr) return `${t('dur.hours', { n: hr })} ${t('dur.minutes', { n: m })}`;
    if (m) return t('dur.minutes', { n: m });
    return t('dur.seconds', { n: sec });
  }

  const fmtNum = (n) => Number(n || 0).toLocaleString(locale());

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

  // sentence starts a message from the server with a capital letter: Go
  // style messages start in lower case.
  const sentence = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);

  // label returns the message prefix + name, or name itself for one the
  // tables do not know (a newer server, say).
  function label(prefix, name) {
    return Object.hasOwn(TABLES.en, prefix + name) ? t(prefix + name) : name;
  }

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
    const opt = {
      method,
      // the server answers with messages in this language
      headers: { Accept: 'application/json', 'Accept-Language': S.lang === 'zh' ? 'zh-CN' : 'en' },
      credentials: 'same-origin',
      cache: 'no-store',
    };
    if (method !== 'GET') opt.headers['X-CSRF-Token'] = S.csrf;
    if (body !== undefined) {
      opt.headers['Content-Type'] = 'application/json';
      opt.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, opt);
    } catch (e) {
      throw new ApiError(0, t('api.unreachable'));
    }
    let data = null;
    try {
      data = await res.json();
    } catch (e) {
      // no JSON body
    }
    if (res.status === 401 && path !== '/api/login' && path !== '/api/session') {
      showLogin(t('session.expired_relogin'));
      throw new ApiError(401, t('session.expired'));
    }
    if (!res.ok) {
      throw new ApiError(res.status, sentence(data && data.error) || t('api.failed', { status: res.status }),
        data && data.details && data.details.map(sentence));
    }
    return data;
  }

  function toast(msg, kind = 'ok', details) {
    const el = h('div', { class: `toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, msg,
      details && details.length ? h('ul', null, details.slice(0, 12).map((d) => h('li', { text: d }))) : null);
    const box = $('#toasts');
    box.append(el);
    while (box.children.length > 4) box.firstElementChild.remove();
    const ms = kind === 'error' ? 7000 : 3000;
    setTimeout(() => el.classList.add('fade'), ms);
    setTimeout(() => el.remove(), ms + 600);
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
    S.page = '';
    document.title = t('app.title');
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
    btn.textContent = t('login.signing_in');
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
      btn.textContent = t('login.submit');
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
      el.append(banner('warn', t('banner.initial_pw.title'),
        tn('banner.initial_pw.text', { link: h('a', { href: '#/account', text: t('banner.initial_pw.link') }) })));
    }
    const st = S.status;
    if (!st) return;
    if (!st.firewall.ok) {
      el.append(banner('bad', t('banner.fw.title'), t('banner.fw.text', { error: sentence(st.firewall.error) || t('error.unknown') })));
    }
    if (S.page === 'whitelist') return; // the page shows its own warnings
    if (!st.acl.enabled) {
      el.append(banner('warn', t('banner.acl_off.title'),
        tn('banner.acl_off.text', { link: h('a', { href: '#/whitelist', text: t('banner.acl_off.link') }) })));
    } else if (st.acl.enabled_entries === 0) {
      el.append(banner('bad', t('banner.acl_empty.title'),
        tn('banner.acl_empty.text', { link: h('a', { href: '#/whitelist', text: t('banner.acl_empty.link') }) })));
    }
  }

  function renderFooter() {
    const st = S.status;
    if (!st) return;
    clear($('#footer')).append(t('footer', { version: st.version, copyright: st.copyright, license: st.license }));
  }

  // ------------------------------------------------------------------
  // router
  // ------------------------------------------------------------------

  const PAGES = {
    dashboard: pageDashboard,
    whitelist: pageWhitelist,
    clients: pageClients,
    audit: pageAudit,
    account: pageAccount,
  };

  function route() {
    if ($('#app').hidden) return;
    let name = (location.hash.match(/^#\/(\w+)/) || [])[1];
    if (!PAGES[name]) name = 'dashboard';
    clearInterval(S.pageTimer);
    S.pageTimer = 0;
    S.page = name;
    for (const a of document.querySelectorAll('#nav a')) a.classList.toggle('active', a.dataset.page === name);
    document.title = t('title.page', { page: t(`page.${name}`) });
    renderBanners();
    clear($('#view'));
    PAGES[name]($('#view'));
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
    view.append(pageHead(t('page.dashboard'), h('span', { class: 'hint', text: t('dash.autorefresh') })), h('div', { id: 'dash' }));
    if (S.status) renderDashboard();
    else {
      $('#dash').append(h('p', { class: 'muted', text: t('loading') }));
      refreshStatus();
    }
  }

  function stat(name, value, sub, kind) {
    return h('div', { class: `card stat ${kind || ''}` }, h('div', { class: 'label', text: name }),
      h('div', { class: 'value', text: value }), sub ? h('div', { class: 'sub' }, sub) : null);
  }

  function renderDashboard() {
    const el = $('#dash');
    const st = S.status;
    if (!el || !st) return;
    const c = st.config;
    const tr = st.traffic;
    const uptime = (new Date(st.now) - new Date(st.started_at)) / 1000;
    const poolPct = st.pool.capacity ? Math.min(100, (st.pool.used / st.pool.capacity) * 100) : 0;
    const bar = h('span');
    bar.style.width = `${poolPct.toFixed(1)}%`;

    let aclValue = t('dash.acl.off');
    let aclKind = 'warn';
    if (st.acl.enabled) {
      aclValue = st.acl.enabled_entries ? t('dash.acl.rules', { n: st.acl.enabled_entries }) : t('dash.acl.empty');
      aclKind = st.acl.enabled_entries ? 'ok' : 'bad';
    }

    const drops = Object.entries(tr.drops || {}).filter(([, n]) => n > 0).sort((a, b) => b[1] - a[1]);
    const dropped = st.acl.dropped_packets;
    const limited = st.acl.rate_limited_packets;

    clear(el).append(
      h('div', { class: 'grid' },
        stat(t('dash.state'), st.firewall.ok ? t('dash.state.ok') : t('dash.state.fw'), t('dash.uptime', { duration: fmtDuration(uptime) }), st.firewall.ok ? 'ok' : 'bad'),
        h('div', { class: 'card stat' }, h('div', { class: 'label', text: t('dash.clients') }),
          h('div', { class: 'value', text: `${fmtNum(st.pool.used)} / ${fmtNum(st.pool.capacity)}` }),
          h('div', { class: 'sub', text: t('dash.pool', { prefix: st.pool.prefix }) }), h('div', { class: 'bar' }, bar)),
        stat(t('page.whitelist'), aclValue, t('dash.acl.summary', { total: st.acl.entries, enabled: st.acl.enabled_entries }), aclKind),
        stat(t('dash.blocked'), t('dash.packets', { n: dropped, count: fmtNum(dropped) }),
          limited
            ? t('dash.ratelimited', { n: limited, count: fmtNum(limited) })
            : h('a', { href: '#/clients', text: t('dash.see_refused') }))),
      h('div', { class: 'cols' },
        h('div', { class: 'card' }, h('h2', { text: t('dash.traffic') }),
          table([t('dash.t.direction'), { text: t('dash.t.received'), class: 'num' }, { text: t('dash.t.sent'), class: 'num' }, { text: t('dash.t.bytes'), class: 'num' }], [
            h('tr', null, h('td', { class: 'nowrap', text: 'IPv6 → IPv4' }), h('td', { class: 'num', text: fmtNum(tr.in6) }),
              h('td', { class: 'num', text: fmtNum(tr.out4) }), h('td', { class: 'num nowrap', text: fmtBytes(tr.out_bytes4) })),
            h('tr', null, h('td', { class: 'nowrap', text: 'IPv4 → IPv6' }), h('td', { class: 'num', text: fmtNum(tr.in4) }),
              h('td', { class: 'num', text: fmtNum(tr.out6) }), h('td', { class: 'num nowrap', text: fmtBytes(tr.out_bytes6) })),
          ], ''),
          h('p', { class: 'hint' }, t('dash.icmp', { icmp: fmtNum(tr.icmp_errors), local: fmtNum(tr.local) }))),
        h('div', { class: 'card' }, h('h2', { text: t('dash.drops') }),
          drops.length
            ? table([t('dash.d.reason'), { text: t('dash.d.packets'), class: 'num' }], drops.map(([k, n]) =>
              h('tr', null, h('td', { text: label('drop.', k) }), h('td', { class: 'num', text: fmtNum(n) }))), '')
            : h('p', { class: 'muted', text: t('dash.d.none') }),
          h('p', { class: 'hint', text: t('dash.d.hint') })),
        h('div', { class: 'card' }, h('h2', { text: t('dash.config') }),
          h('dl', { class: 'kv' },
            h('dt', { text: t('cfg.prefix') }), h('dd', { class: 'mono', text: c.prefix }),
            h('dt', { text: t('cfg.pool4') }), h('dd', { class: 'mono', text: c.pool4 }),
            h('dt', { text: t('cfg.addr4') }), h('dd', { class: 'mono', text: c.ipv4_addr }),
            h('dt', { text: t('cfg.addr6') }), h('dd', { class: 'mono', text: c.ipv6_addr }),
            h('dt', { text: t('cfg.tun') }), h('dd', { text: t('cfg.tun_value', { name: c.tun_name, mtu: c.tun_mtu }) }),
            h('dt', { text: t('cfg.wan') }), h('dd', { text: c.wan_interface || t('cfg.wan_auto') }),
            h('dt', { text: t('cfg.private') }), h('dd', { text: c.allow_private_ipv4 ? t('cfg.allowed') : t('cfg.refused') }),
            h('dt', { text: t('cfg.deny') }), h('dd', { class: 'mono', text: (c.deny_ipv4 || []).join(', ') || t('none') }),
            h('dt', { text: t('cfg.mss') }), h('dd', { text: c.mss_clamp ? t('on') : t('off') }),
            h('dt', { text: t('cfg.admin') }), h('dd', { class: 'mono', text: c.admin_listen }))),
        h('div', { class: 'card' }, h('h2', { text: 'DNS64' }),
          st.dns64.enabled
            ? h('dl', { class: 'kv' },
              h('dt', { text: t('dns.listen') }), h('dd', { class: 'mono', text: (st.dns64.listen || []).join(', ') }),
              h('dt', { text: t('dns.upstream') }), h('dd', { class: 'mono', text: (st.dns64.upstream || []).join(', ') }),
              h('dt', { text: t('dns.queries') }), h('dd', { text: fmtNum(st.dns64.queries) }),
              h('dt', { text: t('dns.synth') }), h('dd', { text: fmtNum(st.dns64.synthesized) }),
              h('dt', { text: t('dns.failures') }), h('dd', { text: fmtNum(st.dns64.failures) }))
            : h('p', { class: 'muted' }, tn('dns.off', { setting: code('dns64_listen') }))),
      ),
      h('div', { class: 'card' }, h('h2', { text: t('vm.title') }),
        h('p', null, t('vm.route')),
        h('pre', null, code(t('vm.route_cmd', { prefix: c.prefix }))),
        h('p', null, tn('vm.dns', {
          gw: st.dns64.enabled
            ? t('vm.dns_gw', { addrs: (st.dns64.listen || []).map((x) => x.replace(/:\d+$/, '').replace(/^\[|\]$/g, '')).join(t('list.sep')) })
            : '',
          prefix: code(c.prefix),
        })),
        h('p', { class: 'hint', text: t('vm.allow') })),
    );
  }

  // ------------------------------------------------------------------
  // whitelist
  // ------------------------------------------------------------------

  function pageWhitelist(view) {
    const W = { entries: [], enabled: true, filter: '' };
    const sw = h('input', { type: 'checkbox', 'aria-label': t('wl.switch_aria') });
    const swLabel = h('span');
    const warn = h('div', { class: 'page-banners' });
    const listCard = h('div', { class: 'card' });
    const search = h('input', { type: 'search', placeholder: t('wl.search_ph'), 'aria-label': t('wl.search_aria') });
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
      swLabel.textContent = W.enabled ? t('wl.on') : t('wl.off');
      clear(warn);
      const active = W.entries.filter((e) => e.enabled).length;
      if (!W.enabled) {
        warn.append(banner('warn', t('banner.acl_off.title'), t('wl.off_text')));
      } else if (active === 0) {
        warn.append(banner('bad', t('banner.acl_empty.title'), t('wl.empty_text')));
      }
      const q = W.filter.trim().toLowerCase();
      const rows = W.entries.filter((e) => !q || [e.ipv6, e.mac, e.note].some((v) => (v || '').toLowerCase().includes(q)));
      count.textContent = q
        ? t('wl.matching', { n: rows.length, total: W.entries.length })
        : t('dash.acl.summary', { total: W.entries.length, enabled: active });
      clear(tableBox).append(table([t('wl.h.enabled'), t('wl.h.kind'), t('wl.h.ipv6'), t('mac'), t('note'), t('wl.h.updated'), ''],
        rows.map(row), q ? t('wl.no_match') : t('wl.no_rules')));
    }

    function row(e) {
      const box = h('input', { type: 'checkbox', checked: e.enabled, 'aria-label': t('wl.rule_aria') });
      box.addEventListener('change', () => busy(box, async () => {
        try {
          await api('PUT', `/api/whitelist/${encodeURIComponent(e.id)}`, { ipv6: e.ipv6 || '', mac: e.mac || '', note: e.note || '', enabled: box.checked });
          toast(box.checked ? t('wl.toast.enabled') : t('wl.toast.disabled'));
        } finally {
          await load();
          refreshStatus();
        }
      }));
      return h('tr', { class: e.enabled ? '' : 'disabled' },
        h('td', null, toggle(box)),
        h('td', null, h('span', { class: `badge ${e.kind === 'bind' ? 'info' : ''}`, text: label('kind.', e.kind) })),
        h('td', { class: 'mono', text: e.ipv6 || '—' }),
        h('td', { class: 'mono', text: e.mac || '—' }),
        h('td', { text: e.note || '' }),
        h('td', { class: 'nowrap small muted', text: fmtTime(e.updated_at) }),
        h('td', { class: 'actions' },
          h('button', { type: 'button', class: 'small', onclick: () => editEntry(e, load) }, t('btn.edit')),
          h('button', {
            type: 'button',
            class: 'small danger',
            onclick: (ev) => busy(ev.currentTarget, async () => {
              const what = [e.ipv6, e.mac].filter(Boolean).join(' + ');
              if (!window.confirm(t('wl.confirm_delete', { rule: what }))) return;
              await api('DELETE', `/api/whitelist/${encodeURIComponent(e.id)}`);
              toast(t('wl.toast.deleted'));
              await load();
              refreshStatus();
            }),
          }, t('btn.delete'))));
    }

    sw.addEventListener('change', () => busy(sw, async () => {
      const on = sw.checked;
      if (!on && !window.confirm(t('wl.confirm_off'))) {
        sw.checked = true;
        return;
      }
      try {
        await api('PUT', '/api/settings', { acl_enabled: on });
        toast(on ? t('wl.toast.on') : t('wl.toast.off'));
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
    const fIPv6 = h('input', { name: 'ipv6', placeholder: t('wl.ph.ipv6'), autocomplete: 'off', spellcheck: 'false' });
    const fMAC = h('input', { name: 'mac', placeholder: t('wl.ph.mac'), autocomplete: 'off', spellcheck: 'false' });
    const fNote = h('input', { name: 'note', placeholder: t('wl.ph.note'), maxlength: '200', autocomplete: 'off' });
    const addBtn = h('button', { type: 'submit', class: 'primary' }, t('btn.add'));
    const addForm = h('form', { class: 'form-row' },
      h('label', null, t('ipv6_or_prefix'), fIPv6),
      h('label', null, t('mac'), fMAC),
      h('label', null, t('note'), fNote),
      addBtn);
    addForm.addEventListener('submit', (ev) => {
      ev.preventDefault();
      if (!fIPv6.value.trim() && !fMAC.value.trim()) {
        toast(t('wl.need_one'), 'error');
        return;
      }
      busy(addBtn, async () => {
        await api('POST', '/api/whitelist', { ipv6: fIPv6.value.trim(), mac: fMAC.value.trim(), note: fNote.value.trim() });
        toast(t('wl.toast.added'));
        fIPv6.value = '';
        fMAC.value = '';
        fNote.value = '';
        await load();
        refreshStatus();
      });
    });

    // bulk import
    const importText = h('textarea', { class: 'mono', spellcheck: 'false', placeholder: t('wl.import_ph') });
    const importBtn = h('button', { type: 'button', class: 'primary' }, t('btn.import'));
    importBtn.addEventListener('click', () => busy(importBtn, async () => {
      if (!importText.value.trim()) {
        toast(t('wl.import_empty'), 'error');
        return;
      }
      const r = await api('POST', '/api/whitelist/import', { text: importText.value });
      toast(t('wl.imported', { n: r.added }) + (r.skipped ? t('wl.skipped', { n: r.skipped }) : ''));
      importText.value = '';
      await load();
      refreshStatus();
    }));

    view.append(
      pageHead(t('page.whitelist'), toggle(sw, swLabel)),
      warn,
      h('div', { class: 'card' },
        h('h2', { text: t('wl.add_title') }),
        addForm,
        h('p', { class: 'hint', text: t('wl.add_hint') }),
        h('details', { class: 'import' }, h('summary', { text: t('wl.import_title') }),
          h('p', { class: 'hint' }, tn('wl.import_hint', { hash: code('#') })),
          importText, h('div', { class: 'toolbar' }, importBtn))),
      add(listCard, [h('div', { class: 'card-head' }, h('h2', { text: t('wl.list_title') }), count),
        h('div', { class: 'toolbar' }, search),
        tableBox,
        h('p', { class: 'hint', text: t('wl.list_hint') })]),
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
    const save = h('button', { type: 'submit', class: 'primary' }, t('btn.save'));
    const form = h('form', { method: 'dialog' },
      h('h2', { text: t('wl.edit_title') }),
      h('label', null, t('ipv6_or_prefix'), fIPv6),
      h('label', null, t('mac'), fMAC),
      h('label', null, t('note'), fNote),
      toggle(fEnabled, t('wl.enabled')),
      err,
      h('div', { class: 'buttons' }, h('button', { type: 'button', onclick: () => dlg.close() }, t('btn.cancel')), save));
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      save.disabled = true;
      try {
        await api('PUT', `/api/whitelist/${encodeURIComponent(e.id)}`, {
          ipv6: fIPv6.value.trim(), mac: fMAC.value.trim(), note: fNote.value.trim(), enabled: fEnabled.checked,
        });
        dlg.close();
        toast(t('wl.toast.saved'));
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
    const refresh = h('button', { type: 'button' }, t('btn.refresh'));

    async function allow(body, what) {
      await api('POST', '/api/whitelist', body);
      toast(t('cl.allowed', { what }));
      await load();
      refreshStatus();
    }

    function allowButtons(ip, mac) {
      const note = t('cl.note');
      const btns = [h('button', {
        type: 'button',
        class: 'small',
        onclick: (ev) => busy(ev.currentTarget, () => allow({ ipv6: ip, mac: '', note }, ip)),
      }, t('cl.allow_ipv6'))];
      if (mac) {
        btns.push(h('button', {
          type: 'button',
          class: 'small',
          onclick: (ev) => busy(ev.currentTarget, () => allow({ ipv6: '', mac, note }, mac)),
        }, t('cl.allow_mac')));
        btns.push(h('button', {
          type: 'button',
          class: 'small',
          onclick: (ev) => busy(ev.currentTarget, () => allow({ ipv6: ip, mac, note }, `${ip} + ${mac}`)),
        }, t('cl.allow_bind')));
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
      releaseRevoked.textContent = t('cl.release_revoked', { n: revoked });
      clear(active).append(table([t('cl.h.ipv6'), t('mac'), t('cl.h.ipv4'), t('cl.h.state'), { text: t('cl.h.out'), class: 'num' },
        { text: t('cl.h.in'), class: 'num' }, t('cl.h.last'), t('cl.h.first'), ''],
      maps.map((x) => h('tr', null,
        h('td', { class: 'mono', text: x.ipv6 }),
        h('td', { class: 'mono', text: x.mac || '—' }),
        h('td', { class: 'mono', text: x.ipv4 }),
        h('td', { class: 'nowrap' }, x.revoked
          ? h('span', { class: 'badge warn', text: t('cl.revoked'), title: t('cl.revoked_title') })
          : h('span', { class: 'badge ok', text: t('cl.ok') })),
        h('td', { class: 'num', text: fmtNum(x.packets_out) }),
        h('td', { class: 'num', text: fmtNum(x.packets_in) }),
        h('td', { text: fmtAgo(x.last_seen), title: fmtTime(x.last_seen) }),
        h('td', { class: 'nowrap small muted', text: fmtTime(x.created) }),
        h('td', { class: 'actions' }, h('button', {
          type: 'button',
          class: 'small',
          onclick: (ev) => busy(ev.currentTarget, () => release(x)),
        }, t('btn.release'))))),
      t('cl.no_clients')));
      const pool = S.status && S.status.pool;
      if (pool) {
        const parts = [pool.max_per_64 ? t('cl.max64', { count: fmtNum(pool.max_per_64) }) : t('cl.max64_none')];
        if (pool.top_prefixes && pool.top_prefixes.length) {
          parts.push(t('cl.top', {
            list: pool.top_prefixes.map((u) => t('cl.top_item', { prefix: u.prefix, count: fmtNum(u.count) })).join(t('list.sep')),
          }));
        }
        if (pool.quarantined) parts.push(t('cl.quarantined', { n: pool.quarantined, count: fmtNum(pool.quarantined) }));
        usage.textContent = parts.join(t('list.semi')) + t('end.period');
      }
      clear(denied).append(table([t('cl.h.ipv6'), t('mac'), t('cl.h.refused'), ''],
        d.denied.map((x) => h('tr', null,
          h('td', { class: 'mono', text: x.ipv6 }),
          h('td', { class: 'mono', text: x.mac || '—' }),
          h('td', { text: fmtAgo(x.last_seen), title: fmtTime(x.last_seen) }),
          h('td', { class: 'actions' }, allowButtons(x.ipv6, x.mac)))),
        t('cl.no_refused')));
    }

    async function release(x) {
      if (!window.confirm(t('cl.confirm_release', { ipv6: x.ipv6, ipv4: x.ipv4 }))) return;
      const r = await api('DELETE', `/api/mappings/${encodeURIComponent(x.ipv6)}`);
      toast(sentence(r.warning) || t('cl.released_one', { ipv6: x.ipv6 }), r.warning ? 'warn' : undefined);
      await load();
    }

    const releaseRevoked = h('button', { type: 'button', hidden: true });
    releaseRevoked.addEventListener('click', () => busy(releaseRevoked, async () => {
      if (!window.confirm(t('cl.confirm_release_revoked'))) return;
      const r = await api('POST', '/api/mappings/release-revoked');
      toast(sentence(r.warning) || t('cl.released', { n: r.released }), r.warning ? 'warn' : undefined);
      await load();
    }));
    const usage = h('p', { class: 'hint' });

    refresh.addEventListener('click', () => busy(refresh, load));
    view.append(
      pageHead(t('page.clients'), h('span', { class: 'hint', text: t('cl.autorefresh') }), refresh),
      h('div', { class: 'card' }, h('h2', { text: t('cl.refused_title') }), denied,
        h('p', { class: 'hint', text: t('cl.refused_hint') })),
      h('div', { class: 'card' }, h('h2', { text: t('cl.active_title') }), h('div', { class: 'toolbar' }, releaseRevoked), active, usage,
        h('p', { class: 'hint', text: t('cl.active_hint') })),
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
    const refresh = h('button', { type: 'button' }, t('btn.refresh'));
    async function load() {
      const d = await api('GET', '/api/audit');
      clear(box).append(table([t('au.h.time'), t('au.h.user'), t('au.h.remote'), t('au.h.action'), t('au.h.detail')],
        d.audit.map((x) => h('tr', null,
          h('td', { class: 'nowrap', text: fmtTime(x.time) }),
          h('td', { text: x.user || '—' }),
          h('td', { class: 'mono', text: x.remote || '—' }),
          h('td', { class: 'nowrap' }, h('span', { class: `badge ${x.action === 'login.fail' || x.action === 'acl.disable' ? 'warn' : ''}`, text: label('audit.', x.action) })),
          // entries from before there were two languages have only a Chinese detail
          h('td', { text: (S.lang === 'zh' && x.detail_zh) || x.detail || '' }))),
        t('au.none')));
    }
    refresh.addEventListener('click', () => busy(refresh, load));
    view.append(pageHead(t('page.audit'), refresh), h('div', { class: 'card' }, box,
      h('p', { class: 'hint', text: t('au.hint') })));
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
    const btn = h('button', { type: 'submit', class: 'primary' }, t('ac.submit'));
    const form = h('form', { class: 'account-form' },
      h('input', { type: 'text', name: 'username', autocomplete: 'username', value: S.user, hidden: true }),
      h('label', null, t('ac.current'), cur),
      h('label', null, t('ac.new'), pw1),
      h('label', null, t('ac.repeat'), pw2),
      err, btn);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      err.hidden = true;
      if (pw1.value !== pw2.value) {
        err.hidden = false;
        err.textContent = t('ac.mismatch');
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
        toast(t('ac.changed'));
      } catch (e) {
        if (e.status !== 401) {
          err.hidden = false;
          err.textContent = e.message;
        }
      } finally {
        btn.disabled = false;
      }
    });
    view.append(pageHead(t('page.account')),
      h('div', { class: 'card' }, h('h2', { text: t('ac.title', { user: S.user }) }), form,
        h('p', { class: 'hint' }, tn('ac.hint', { cmd: code('gate64 passwd') }))));
  }

  // ------------------------------------------------------------------
  // start
  // ------------------------------------------------------------------

  document.addEventListener('DOMContentLoaded', async () => {
    S.lang = savedLang();
    try {
      const res = await fetch('/assets/i18n.json', { cache: 'no-cache' });
      if (res.ok) TABLES = await res.json();
    } catch (e) {
      // the page still works, showing message keys
    }
    applyLang();
    for (const b of document.querySelectorAll('.lang-switch')) b.addEventListener('click', switchLang);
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
