/* WinAppGuard-Rust 界面演示 · 核心：状态、通用组件、表格、通知、主题、事件分发 */
(function () {
  'use strict';
  const D = window.DEMO_DATA;

  /* ---------- 基础工具 ---------- */
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const pad2 = (n) => String(n).padStart(2, '0');
  function fmtRuntime(sec) {
    const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    return `${pad2(h)}:${pad2(m)}:${pad2(s)}`;
  }
  function nowStamp() {
    const d = new Date();
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
  }
  const baseName = (p) => String(p || '').split(/[\\/]/).pop();

  /* ---------- HTML 片段助手 ---------- */
  function chip(text, tone, opts) {
    tone = tone || 'mute';
    opts = opts || {};
    return `<span class="chip ${tone}${opts.noDot ? ' no-dot' : ''}${opts.sm ? ' sm' : ''}">${esc(text)}</span>`;
  }
  function btn(label, attrs, variant) {
    return `<button type="button" class="btn${variant ? ' ' + variant : ''}" ${attrs || ''}>${label}</button>`;
  }
  function textInput(o) {
    return `<input id="${o.id}" class="input ${o.cls || ''}" type="text" data-model="${o.model}" value="${esc(o.value)}" placeholder="${esc(o.placeholder || '')}" autocomplete="off" spellcheck="false"${o.maxlength ? ` maxlength="${o.maxlength}"` : ''}${o.attrs ? ' ' + o.attrs : ''}>`;
  }
  function select(model, value, options, extra) {
    extra = extra || {};
    const opts = options.map((o) => {
      const v = typeof o === 'string' ? o : o.value;
      const l = typeof o === 'string' ? o : o.label;
      return `<option value="${esc(v)}"${String(v) === String(value) ? ' selected' : ''}>${esc(l)}</option>`;
    }).join('');
    return `<span class="select-wrap ${extra.cls || ''}"><select data-model="${model}"${extra.id ? ` id="${extra.id}"` : ''}${extra.attrs ? ' ' + extra.attrs : ''}>${opts}</select></span>`;
  }
  function checkbox(model, checked, label, opts) {
    opts = opts || {};
    return `<label class="check${opts.disabled ? ' disabled' : ''}"><input type="checkbox" data-model="${model}"${opts.effect ? ` data-effect="${opts.effect}"` : ''}${checked ? ' checked' : ''}${opts.disabled ? ' disabled' : ''}>${label}</label>`;
  }
  function radio(name, value, model, checked, label, effect) {
    return `<label class="check"><input type="radio" name="${name}" value="${esc(value)}" data-model="${model}"${effect ? ` data-effect="${effect}"` : ''}${checked ? ' checked' : ''}>${label}</label>`;
  }
  function stats(cells) {
    return `<div class="stats-strip">${cells.map((c) => `<div class="stat-cell${c.full ? ' full' : ''}${c.min ? ' min160' : ''}"><div class="stat-label">${esc(c.label)}</div><div class="stat-value ${c.tone || ''}">${c.html != null ? c.html : esc(c.value)}</div></div>`).join('')}</div>`;
  }
  function kvRow(key, valHtml) {
    return `<div class="kv-row"><span class="kv-key">${esc(key)}</span><span class="kv-val">${valHtml}</span></div>`;
  }
  function setRow(label, ctlHtml) {
    return `<div class="set-row"><span class="set-label">${esc(label)}</span><span class="set-ctl">${ctlHtml}</span></div>`;
  }
  function kvPlain(key, val, cls) {
    return `<div class="set-row kv"><span class="set-label">${esc(key)}</span><span class="set-val ${cls || ''}">${esc(val)}</span></div>`;
  }
  function panelHeadTabs(tabs, active, action, extraHtml) {
    const btns = tabs.map(([id, label]) => `<button type="button" data-action="${action}" data-tab="${id}" class="${active === id ? 'active' : ''}">${esc(label)}</button>`).join('');
    return `<div class="seg sm">${btns}</div>${extraHtml ? `<div class="head-actions">${extraHtml}</div>` : ''}`;
  }
  function headActions(html) { return `<div class="head-actions">${html}</div>`; }
  function colsBtn(tableId) { return btn('列显示', `data-action="columns" data-table="${tableId}"`); }
  function confirmBtn(label, doAction, msg, okLabel, variant, disabled) {
    return `<button type="button" class="btn ${variant || ''}" data-action="confirm" data-do="${esc(doAction)}" data-msg="${esc(msg)}" data-ok="${esc(okLabel || '确认')}"${disabled ? ' disabled' : ''}>${esc(label)}</button>`;
  }

  /* ---------- 全局状态 ---------- */
  function initPage() {
    const h = (location.hash || '').replace(/^#/, '');
    return ['connections', 'profiles', 'rules', 'traffic', 'logs', 'protection', 'dns', 'ids', 'netdetect', 'incidents', 'health', 'settings'].includes(h) ? h : 'connections';
  }
  const state = {
    page: initPage(),
    themeMode: 'system',
    runtimeSec: 29,
    autoRefresh: true,
    lastScanMs: 10,
    language: 'zh',
    autostart: true,
    ipGeo: true,
    protectionTab: 'config',
    configListTab: 'items',
    antiscanListTab: 'events',
    lanSubTab: 'devices',
    lanListTab: 'devices',
    lanSecTab: { ipv6: 'events', dns: 'events', names: 'events' },
    idsTab: 'alerts',
    netdetectTab: 'alerts',
    popover: null,
    modal: null,
    toasts: [],
    tables: {},
    updating: false,
    firewall: { enabled: true, allowLan: false },
    view: {
      connections: { search: '', hideLoopback: true, hideListening: true, hideClosed: true, summarize: false },
      profiles: { search: '', status: 'blocked' },
      rules: { search: '', action: '', direction: '', group: '', status: '' },
      traffic: { search: '', capture: true, nic: '全部网卡', cleared: false, peaks: { dl: '174.4 KB', ul: '2.2 MB' } },
      logs: { type: '', search: '', enabled: true, domainGuess: true, retention: '7' },
      dns: { search: '', enabled: true, retention: '7' },
      ids: { enabled: false, sensitivity: '标准', retention: '30', checks: { beaconing: true, scan: true, lateral: true, dns: true, ioc: true }, minConf: '75', search: '', onlyUnread: false, banMinutes: '10' },
      netdetect: { enabled: false, notify: true, profile: '精选', retention: '30', nic: '自动选择', categories: { malware: true, exploit: true, dns: true, ja3: true, mining: true, phish: false, web: true, other: true }, search: '', conf: '', category: '', banTarget: '', banMode: 'IP:端口', banMinutes: '10' },
      incidents: { enabled: true, stories: { script: true, lolbin: true, bypass: true }, status: '', story: '', minConf: '', search: '' }
    },
    connections: clone(D.connections),
    profiles: clone(D.profiles),
    rules: [],
    auditLogs: clone(D.auditLogs),
    auditTotals: { total: 1582, conn: 48, block: 1534 },
    dnsLogs: clone(D.dnsLogs),
    dnsTotal: 1108,
    configItems: clone(D.configItems),
    configEvents: clone(D.configEvents),
    configBaseline: { ready: true, time: '2026-12-26 19:26:21' },
    modules: clone(D.modules).map((m) => ({ ...m, detailOn: m.detail })),
    trafficPrograms: clone(D.trafficPrograms),
    trafficNics: clone(D.trafficNics),
    antiscan: { enabled: false, sensitivity: '标准', detectUdp: false, detectIcmp: false, autoBlock: false, ttl: '10', allowList: '' },
    lan: { enabled: false, autoBlockDhcp: false, retention: '7', trustInput: '', trustList: [], dnsMonitor: false, trustV6: '', blockV6: '', blockV6Min: '10' }
  };

  const PAGES = [
    { id: 'connections', label: '网络连接', render: () => renderConnections() },
    { id: 'profiles', label: '联网权限', render: () => renderProfiles() },
    { id: 'rules', label: '规则', render: () => renderRules() },
    { id: 'traffic', label: '流量统计', render: () => renderTraffic() },
    { id: 'logs', label: '记录', render: () => renderLogs() },
    { id: 'protection', label: '防护', render: () => renderProtection() },
    { id: 'dns', label: 'DNS', render: () => renderDns() },
    { id: 'ids', label: 'IDS', render: () => renderIds() },
    { id: 'netdetect', label: '网络检测', render: () => renderNetDetect() },
    { id: 'incidents', label: '事件链', render: () => renderIncidents() },
    { id: 'health', label: '健康度', render: () => renderHealth() },
    { id: 'settings', label: '设置', render: () => renderSettings() }
  ];

  /* ---------- 通用表格 ---------- */
  const TABLE_COLS = {};
  function getTable(id) {
    if (!state.tables[id]) state.tables[id] = { hidden: [], sortKey: null, sortDir: null };
    return state.tables[id];
  }
  function table(id, cols, rows, opts) {
    opts = opts || {};
    TABLE_COLS[id] = cols;
    const st = getTable(id);
    if (!rows.length) return `<div class="empty">${esc(opts.empty || '暂无数据。')}</div>`;
    const visible = cols.filter((c) => !st.hidden.includes(c.key));
    const data = rows.slice();
    if (st.sortKey) {
      const col = cols.find((c) => c.key === st.sortKey);
      if (col && col.sort) {
        const dir = st.sortDir === 'desc' ? -1 : 1;
        data.sort((a, b) => {
          const va = col.sort(a), vb = col.sort(b);
          if (va < vb) return -1 * dir;
          if (va > vb) return 1 * dir;
          return 0;
        });
      }
    }
    const fixed = visible.filter((c) => c.width).reduce((s, c) => s + c.width, 0);
    const minWidth = opts.minWidth || fixed;
    const colgroup = visible.map((c) => (c.width ? `<col style="width:${c.width}px">` : '<col>')).join('');
    const head = visible.map((c) => {
      const align = c.align === 'right' ? ' num' : '';
      if (!c.sort) return `<th class="${align.trim()}"><span class="th-inner"><span>${esc(c.label)}</span></span></th>`;
      const active = st.sortKey === c.key ? st.sortDir : '';
      return `<th class="sortable${align}" data-action="sort" data-table="${id}" data-key="${c.key}"><span class="th-inner"><span>${esc(c.label)}</span><span class="sort-ind"><i class="up${active === 'asc' ? ' on' : ''}">▲</i><i class="down${active === 'desc' ? ' on' : ''}">▼</i></span></span></th>`;
    }).join('');
    const body = data.map((r) => {
      const attrs = opts.rowAttrs ? opts.rowAttrs(r) : '';
      const cells = visible.map((c) => {
        const cls = [c.align === 'right' ? 'num' : '', c.cls || ''].filter(Boolean).join(' ');
        return `<td${cls ? ` class="${cls}"` : ''}>${c.cell(r)}</td>`;
      }).join('');
      return `<tr ${attrs}>${cells}</tr>`;
    }).join('');
    const styleAttr = opts.height ? ` style="max-height:${opts.height}px"` : '';
    return `<div class="table-wrap${opts.tall ? ' tall' : ''}"${styleAttr}><table class="tbl${opts.compact ? ' compact' : ''}" style="min-width:${minWidth}px"><colgroup>${colgroup}</colgroup><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
  }
  const cellTitle = (text, cls) => `<span${cls ? ` class="${cls}"` : ''} title="${esc(text)}">${esc(text)}</span>`;

  /* ---------- 主题 ---------- */
  function resolvedTheme() {
    if (state.themeMode === 'light' || state.themeMode === 'dark') return state.themeMode;
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  function applyTheme() {
    document.documentElement.setAttribute('data-theme', resolvedTheme());
  }

  /* ---------- 通知 ---------- */
  let toastSeq = 0;
  function toast(msg, tone) {
    const id = ++toastSeq;
    state.toasts.push({ id, msg, tone: tone || 'info' });
    if (state.toasts.length > 3) state.toasts.shift();
    renderToasts();
    setTimeout(() => {
      state.toasts = state.toasts.filter((t) => t.id !== id);
      renderToasts();
    }, 5000);
  }
  function renderToasts() {
    const root = document.getElementById('toast-root');
    if (!root) return;
    root.innerHTML = state.toasts.map((t) => `<div class="toast ${t.tone}"><span class="t-dot"></span><span class="t-msg">${esc(t.msg)}</span><button type="button" class="t-close" data-action="toast-close" data-id="${t.id}" title="关闭">×</button></div>`).join('');
  }

  /* ---------- 状态路径与模块同步 ---------- */
  function setPath(path, value) {
    const parts = path.split('.');
    let o = state;
    for (let i = 0; i < parts.length - 1; i++) {
      if (o == null) return;
      o = o[parts[i]];
    }
    if (o != null) o[parts[parts.length - 1]] = value;
  }
  function syncModule(name, enabled) {
    const m = state.modules.find((x) => x.name === name);
    if (!m) return;
    m.enabled = !!enabled;
    m.running = !!enabled;
  }
  function runningModules() { return state.modules.filter((m) => m.running).length; }

  /* ---------- 主渲染 ---------- */
  function render(opts) {
    opts = opts || {};
    applyTheme();
    const pageEl = document.getElementById('page');
    const scrollTop = pageEl.scrollTop;
    const topScroll = document.getElementById('topbar').scrollLeft;
    document.getElementById('topbar').innerHTML = renderTopbar();
    document.getElementById('topbar').scrollLeft = topScroll;
    const page = PAGES.find((p) => p.id === state.page);
    if (page) pageEl.innerHTML = page.render();
    pageEl.scrollTop = scrollTop;
    document.getElementById('statusbar').innerHTML = renderStatusBar();
    document.getElementById('overlay-root').innerHTML = renderOverlays();
    renderToasts();
    if (opts.focusSel) {
      const target = document.getElementById(opts.focusSel);
      if (target) {
        target.focus();
        if (typeof opts.caret === 'number' && typeof target.setSelectionRange === 'function' && target.type !== 'checkbox' && target.type !== 'radio') {
          try {
            target.setSelectionRange(opts.caret, typeof opts.caretEnd === 'number' ? opts.caretEnd : opts.caret);
          } catch (e) { /* noop */ }
        }
      }
    }
    requestAnimationFrame(positionPopover);
  }

  function renderTopbar() {
    return PAGES.map((p) => `<button type="button" class="nav-item${state.page === p.id ? ' active' : ''}" data-action="nav" data-page="${p.id}">${esc(p.label)}</button>`).join('');
  }
  function renderStatusBar() {
    return `<div class="status-left">
      <button type="button" class="chip ok status-btn" data-action="service-status" title="点击查看服务模块状态">服务在线</button>
      <span>运行时间 <span id="runtime-text">${fmtRuntime(state.runtimeSec)}</span></span>
      <span>白名单 0</span>
    </div>
    <div class="status-right">
      <span class="demo-note" title="本页面为纯前端演示，所有数据均为示例数据，不连接真实服务">演示模式 · 示例数据</span>
      <label class="check"><input type="checkbox" data-model="autoRefresh"${state.autoRefresh ? ' checked' : ''}>自动刷新</label>
      ${btn('刷新', 'data-action="refresh"')}
    </div>`;
  }

  /* ---------- 气泡定位 ---------- */
  function positionPopover() {
    const el = document.getElementById('popover');
    const p = state.popover;
    if (!el || !p) return;
    const vw = window.innerWidth, vh = window.innerHeight;
    const w = el.offsetWidth, h = el.offsetHeight;
    const r = p.rect || { left: 0, top: 0, right: 0, bottom: 0 };
    let left = r.left, top = r.bottom + 6;
    if (p.placement === 'right-align') { left = r.right - w; top = r.bottom + 6; }
    else if (p.placement === 'above') { left = r.left; top = r.top - h - 6; }
    else if (p.placement === 'point') { left = r.left; top = r.top; }
    left = Math.max(8, Math.min(left, vw - w - 8));
    top = Math.max(8, Math.min(top, vh - h - 8));
    el.style.left = left + 'px';
    el.style.top = top + 'px';
    el.style.visibility = 'visible';
  }

  /* ---------- 导航与刷新 ---------- */
  function goPage(id) {
    if (!PAGES.some((p) => p.id === id)) return;
    state.page = id;
    state.popover = null;
    try { history.replaceState(null, '', '#' + id); } catch (e) { location.hash = id; }
    const pageEl = document.getElementById('page');
    if (pageEl) pageEl.scrollTop = 0;
    render();
  }
  function manualRefresh() {
    state.lastScanMs = 6 + Math.floor(Math.random() * 10);
    state.popover = null;
    render();
    toast('已刷新当前页面', 'ok');
  }

  /* ---------- 效果（change 后） ---------- */
  function runEffect(effect) {
    if (!effect) return;
    const v = state.view;
    switch (effect) {
      case 'theme':
        applyTheme();
        break;
      case 'language':
        if (state.language === 'en') {
          state.language = 'zh';
          toast('在线演示仅提供简体中文界面，已保持简体中文。', 'warn');
        }
        break;
      case 'setting-saved':
      case 'save-note':
        toast('设置已保存（演示）', 'ok');
        break;
      case 'firewall':
        toast(state.firewall.enabled ? '已启用防火墙（白名单模式）' : '已关闭防火墙', state.firewall.enabled ? 'ok' : 'warn');
        break;
      case 'ids-enabled':
        syncModule('ids', v.ids.enabled);
        toast(v.ids.enabled ? '已开启 IDS 入侵检测（演示）' : '已关闭 IDS 入侵检测', v.ids.enabled ? 'ok' : 'warn');
        break;
      case 'netdetect-enabled':
        syncModule('network', v.netdetect.enabled);
        toast(v.netdetect.enabled ? '已开启网络检测（演示）' : '已关闭网络检测', v.netdetect.enabled ? 'ok' : 'warn');
        break;
      case 'antiscan-enabled':
        syncModule('antiscan', state.antiscan.enabled);
        toast(state.antiscan.enabled ? '已开启反扫描（演示）' : '已关闭反扫描', state.antiscan.enabled ? 'ok' : 'warn');
        break;
      case 'lan-enabled':
        syncModule('lan', state.lan.enabled);
        toast(state.lan.enabled ? '已开启局域网防护（演示）' : '已关闭局域网防护', state.lan.enabled ? 'ok' : 'warn');
        break;
      case 'dnsmon':
        syncModule('dns-monitor', state.lan.dnsMonitor);
        toast(state.lan.dnsMonitor ? '已开启独立 DNS 监控（演示）' : '已关闭独立 DNS 监控', state.lan.dnsMonitor ? 'ok' : 'warn');
        break;
      case 'audit-enabled':
        syncModule('audit', v.logs.enabled);
        toast(v.logs.enabled ? '已开启审计记录（演示）' : '已关闭审计记录', v.logs.enabled ? 'ok' : 'warn');
        break;
      case 'dns-enabled':
        syncModule('dns', v.dns.enabled);
        toast(v.dns.enabled ? '已开启 DNS 采集（演示）' : '已关闭 DNS 采集', v.dns.enabled ? 'ok' : 'warn');
        break;
      case 'traffic-capture':
        syncModule('traffic', v.traffic.capture);
        toast(v.traffic.capture ? '已开启流量采集（演示）' : '已暂停流量采集', v.traffic.capture ? 'ok' : 'warn');
        break;
      case 'incidents-enabled':
        syncModule('incidents', v.incidents.enabled);
        toast(v.incidents.enabled ? '已开启事件链（演示）' : '已关闭事件链', v.incidents.enabled ? 'ok' : 'warn');
        break;
      case 'rule-group':
        if (state.modal) {
          const d = state.modal.data;
          if (d.group === '__new__') { d.group = ''; d.customGroup = true; }
          else { d.customGroup = false; }
        }
        break;
      case 'all-programs':
        if (state.modal && state.modal.data.allPrograms) state.modal.data.programs = [];
        break;
      default:
        break;
    }
  }

  /* ---------- 确认操作 ---------- */
  function runConfirm(doAction) {
    const v = state.view;
    switch (doAction) {
      case 'clear-audit':
        state.auditLogs = [];
        state.auditTotals = { total: 0, conn: 0, block: 0 };
        toast('已清空审计记录', 'ok');
        break;
      case 'clear-dns':
        state.dnsLogs = [];
        state.dnsTotal = 0;
        toast('已清空 DNS 记录', 'ok');
        break;
      case 'clear-config-events':
        state.configEvents = [];
        toast('已清空配置完整性事件记录', 'ok');
        break;
      case 'clear-traffic':
        v.traffic.cleared = true;
        v.traffic.peaks = { dl: '0 B', ul: '0 B' };
        toast('已清空实时速率曲线与峰值', 'ok');
        break;
      case 'clear-all-rules':
        state.rules = [];
        syncRulesModule();
        toast('已删除所有规则', 'ok');
        break;
      case 'delete-test-data':
        toast('已清理测试数据（演示环境不会实际删除任何数据）', 'ok');
        break;
      case 'reset-lan':
        state.lan.trustList = [];
        toast('已重置已知设备列表', 'ok');
        break;
      case 'clear-ids':
      case 'clear-netdetect':
      case 'clear-antiscan-events':
      case 'clear-lan-events':
      case 'clear-ipv6-events':
      case 'clear-dns-events':
      case 'clear-names-events':
        toast('暂无数据可清空（演示）', 'info');
        break;
      case 'release-blocks':
        toast('当前没有封禁来源（演示）', 'info');
        break;
      default:
        toast('操作已完成（演示）', 'ok');
    }
  }
  function syncRulesModule() {
    const m = state.modules.find((x) => x.name === 'rules');
    if (m) m.detailOn = `已加载 ${state.rules.length} 条规则`;
  }

  /* ---------- 核心动作 ---------- */
  function rectOf(el) {
    const r = el.getBoundingClientRect();
    return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, width: r.width, height: r.height };
  }
  const CoreActions = {
    nav(el) { goPage(el.dataset.page); },
    refresh() { manualRefresh(); },
    sort(el) {
      const id = el.dataset.table, key = el.dataset.key;
      const st = getTable(id);
      if (st.sortKey === key) st.sortDir = st.sortDir === 'asc' ? 'desc' : 'asc';
      else { st.sortKey = key; st.sortDir = 'asc'; }
      render();
    },
    columns(el) {
      const tableId = el.dataset.table;
      const rect = rectOf(el);
      const same = state.popover && state.popover.type === 'columns' && state.popover.tableId === tableId;
      state.popover = same ? null : { type: 'columns', tableId, rect, placement: 'right-align' };
      render();
    },
    'toggle-col'(el) {
      const id = el.dataset.table, key = el.dataset.key, p = state.popover;
      const st = getTable(id);
      const cols = TABLE_COLS[id] || [];
      if (st.hidden.includes(key)) st.hidden = st.hidden.filter((k) => k !== key);
      else {
        const visibleCount = cols.filter((c) => !st.hidden.includes(c.key)).length;
        if (visibleCount <= 1) { toast('至少保留一列显示', 'warn'); return; }
        st.hidden = st.hidden.concat(key);
      }
      if (p) p.rect = rectOf(el);
      render();
    },
    confirm(el) {
      state.popover = {
        type: 'confirm',
        doAction: el.dataset.do,
        msg: el.dataset.msg || '确认执行该操作？',
        okLabel: el.dataset.ok || '确认',
        rect: rectOf(el),
        placement: 'right-align'
      };
      render();
    },
    do(el) {
      const action = el.dataset.do;
      state.popover = null;
      runConfirm(action);
      render();
    },
    'close-pop'() { state.popover = null; render(); },
    'service-status'(el) {
      const same = state.popover && state.popover.type === 'service';
      state.popover = same ? null : { type: 'service', rect: rectOf(el), placement: 'above' };
      render();
    },
    'toast-close'(el) {
      const id = Number(el.dataset.id);
      state.toasts = state.toasts.filter((t) => t.id !== id);
      renderToasts();
    },
    'info-toast'(el) { toast(el.dataset.msg || '在线演示不执行该操作。', 'info'); }
  };

  function handleAction(action, el, e) {
    const group = CoreActions[action] || (typeof ModalActions !== 'undefined' && ModalActions[action]) || (typeof PageActionsA !== 'undefined' && PageActionsA[action]) || (typeof PageActionsB !== 'undefined' && PageActionsB[action]);
    if (!group) return;
    group(el, e);
  }

  /* ---------- 事件绑定 ---------- */
  function initEvents() {
    document.addEventListener('click', (e) => {
      const t = e.target;
      const popEl = t.closest ? t.closest('#popover') : null;
      const actEl = t.closest ? t.closest('[data-action]') : null;
      const action = actEl ? actEl.dataset.action : null;
      const opensPopover = action === 'columns' || action === 'service-status' || action === 'confirm';
      if (state.popover && !popEl && !opensPopover) {
        state.popover = null;
        if (!action && !(t.closest && t.closest('input, label, select, textarea, .modal-backdrop'))) render();
      }
      if (action) handleAction(action, actEl, e);
    });

    document.addEventListener('contextmenu', (e) => {
      const row = e.target.closest ? e.target.closest('[data-context]') : null;
      if (!row) {
        if (state.popover) { state.popover = null; render(); }
        return;
      }
      e.preventDefault();
      if (typeof openRowContextMenu === 'function') openRowContextMenu(row, e.clientX, e.clientY);
    });

    document.addEventListener('input', (e) => {
      const el = e.target;
      if (!el || !el.dataset || !el.dataset.model) return;
      const isText = el.tagName === 'TEXTAREA' || (el.tagName === 'INPUT' && (el.type === 'text' || el.type === 'search' || el.type === 'number'));
      if (!isText) return;
      setPath(el.dataset.model, el.value);
      const caret = typeof el.selectionStart === 'number' ? el.selectionStart : null;
      const caretEnd = typeof el.selectionEnd === 'number' ? el.selectionEnd : null;
      render({ focusSel: el.id || null, caret: caret == null ? undefined : caret, caretEnd: caretEnd == null ? undefined : caretEnd });
    });

    document.addEventListener('change', (e) => {
      const el = e.target;
      if (!el || !el.dataset || !el.dataset.model) return;
      const model = el.dataset.model;
      if (el.type === 'checkbox') setPath(model, el.checked);
      else if (el.type === 'radio') { if (!el.checked) return; setPath(model, el.value); }
      else if (el.tagName === 'SELECT') setPath(model, el.value);
      else return;
      runEffect(el.dataset.effect);
      render();
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        if (state.modal) {
          if (state.modal.picker) { state.modal.picker = null; render(); }
          else { state.modal = null; render(); }
        } else if (state.popover) {
          state.popover = null;
          render();
        }
        return;
      }
      if ((e.ctrlKey || e.metaKey) && (e.key === 'r' || e.key === 'R')) {
        if (state.modal) return;
        e.preventDefault();
        manualRefresh();
      }
    });

    window.addEventListener('hashchange', () => {
      const id = (location.hash || '').replace(/^#/, '');
      if (id && id !== state.page && PAGES.some((p) => p.id === id)) {
        state.page = id;
        state.popover = null;
        const pageEl = document.getElementById('page');
        if (pageEl) pageEl.scrollTop = 0;
        render();
      }
    });

    if (window.matchMedia) {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      const onChange = () => { if (state.themeMode === 'system') applyTheme(); };
      if (mq.addEventListener) mq.addEventListener('change', onChange);
      else if (mq.addListener) mq.addListener(onChange);
    }
  }

  function startTimers() {
    setInterval(() => {
      state.runtimeSec += 1;
      const t = fmtRuntime(state.runtimeSec);
      const rt = document.getElementById('runtime-text');
      if (rt) rt.textContent = t;
      document.querySelectorAll('[data-runtime]').forEach((n) => { n.textContent = t; });
    }, 1000);
    setInterval(() => {
      if (!state.autoRefresh || state.modal) return;
      state.lastScanMs = 7 + Math.floor(Math.random() * 8);
      const ls = document.getElementById('last-scan-text');
      if (ls) ls.textContent = state.lastScanMs + ' ms';
    }, 5000);
  }

  function init() {
    applyTheme();
    initEvents();
    render();
    startTimers();
    toast('界面演示已加载：所有数据均为示例数据，不连接真实服务。', 'info');
  }

  // 供其他脚本使用
  window.WAG = {
    D, state, PAGES, esc, clone, pad2, fmtRuntime, nowStamp, baseName, chip, btn, textInput, select, checkbox, radio, stats,
    kvRow, setRow, kvPlain, panelHeadTabs, headActions, colsBtn, confirmBtn, table, cellTitle, getTable, TABLE_COLS,
    render, toast, renderToasts, setPath, syncModule, runningModules, goPage, manualRefresh, runConfirm, syncRulesModule, rectOf, handleAction
  };
  window.addEventListener('DOMContentLoaded', init);
})();
