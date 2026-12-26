/* WinAppGuard-Rust 界面演示 · 页面：记录、DNS、防护（配置完整性 / 反扫描 / 局域网与安全） */
(function () {
  'use strict';
  const W = window.WAG;
  const { state, esc, chip, btn, textInput, select, checkbox, stats, table, cellTitle, colsBtn, confirmBtn, headActions, panelHeadTabs, toast, render } = W;

  /* ================= 记录 ================= */
  const LOG_TYPE_TONE = { '拦截': 'bad', '连接': 'info', '域名': 'ok' };
  function logCols() {
    return [
      { key: 'time', label: '本地时间', width: 165, cls: 'cell-mono', sort: (r) => r.time, cell: (r) => cellTitle(r.time) },
      { key: 'type', label: '类型', width: 100, sort: (r) => r.type, cell: (r) => chip(r.type, LOG_TYPE_TONE[r.type] || 'mute') },
      { key: 'process', label: '进程', width: 140, sort: (r) => r.process.toLowerCase(), cell: (r) => cellTitle(r.process) },
      { key: 'remote', label: '远端', width: 195, cls: 'cell-mono', sort: (r) => r.remote, cell: (r) => cellTitle(r.remote) },
      { key: 'domain', label: '域名', sort: (r) => r.domain, cell: (r) => cellTitle(r.domain) }
    ];
  }
  window.renderLogs = function renderLogs() {
    const v = state.view.logs;
    const q = v.search.trim().toLowerCase();
    const totals = state.auditTotals;
    const rows = state.auditLogs.filter((r) => {
      if (v.type && r.type !== v.type) return false;
      if (q) return [r.time, r.type, r.process, r.remote, r.domain].join(' ').toLowerCase().includes(q);
      return true;
    });
    const strip = stats([
      { label: '总条数', value: totals.total },
      { label: '连接数', value: totals.conn },
      { label: '拦截数', value: totals.block, tone: 'bad' },
      { label: '采集', value: v.enabled ? '采集中' : '未采集', tone: v.enabled ? 'ok' : 'warn' }
    ]);
    const settings = `<section class="panel">
      <div class="panel-head"><div class="panel-title">审计设置</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 1fr">
        <div class="form-item first-col"><span class="fg-label">采集选项</span><span class="fg-ctl">
          ${checkbox('view.logs.enabled', v.enabled, '启用审计', { effect: 'audit-enabled' })}
          ${checkbox('view.logs.domainGuess', v.domainGuess, '域名推测', { effect: 'save-note' })}
        </span></div>
        <div class="form-item"><span class="fg-label">审计保留期</span><span class="fg-ctl">${select('view.logs.retention', v.retention, [{ value: '1', label: '1 天' }, { value: '3', label: '3 天' }, { value: '7', label: '7 天' }, { value: '14', label: '14 天' }, { value: '30', label: '30 天' }], { attrs: 'data-effect="save-note"' })}</span></div>
      </div>
    </section>`;
    const toolbar = `<div class="panel-toolbar">
      <span class="toolbar-label">类型</span>
      ${select('view.logs.type', v.type, [{ value: '', label: '全部' }, { value: '拦截', label: '拦截' }, { value: '连接', label: '连接' }, { value: '域名', label: '域名' }])}
      ${textInput({ id: 'logs-search', model: 'view.logs.search', value: v.search, placeholder: '搜索进程、地址或域名', cls: 'search' })}
    </div>`;
    const head = `<div class="panel-head"><div class="panel-title">审计记录</div>${headActions(`${confirmBtn('清空记录', 'clear-audit', '确认清空全部审计记录？', '确认清空', 'danger', state.auditLogs.length === 0)}${colsBtn('logs')}`)}</div>`;
    return `<div class="stack">
      ${strip}
      ${settings}
      <section class="panel">
        ${head}
        ${toolbar}
        ${table('logs', logCols(), rows, { empty: '暂无审计记录。', minWidth: 900 })}
      </section>
    </div>`;
  };

  /* ================= DNS ================= */
  const DNS_STATUS_TONE = { '成功': 'ok', '域名不存在': 'warn', '参数错误': 'bad' };
  function dnsCols() {
    return [
      { key: 'time', label: '本地时间', width: 165, cls: 'cell-mono', sort: (r) => r.time, cell: (r) => cellTitle(r.time) },
      { key: 'process', label: '进程', width: 140, sort: (r) => r.process.toLowerCase(), cell: (r) => cellTitle(r.process) },
      { key: 'pid', label: 'PID', width: 84, align: 'right', cls: 'cell-mono', sort: (r) => r.pid, cell: (r) => esc(String(r.pid)) },
      { key: 'domain', label: '查询域名', width: 300, sort: (r) => r.domain.toLowerCase(), cell: (r) => cellTitle(r.domain) },
      { key: 'status', label: '状态', sort: (r) => r.status, cell: (r) => chip(r.status, DNS_STATUS_TONE[r.status] || 'mute') }
    ];
  }
  window.renderDns = function renderDns() {
    const v = state.view.dns;
    const q = v.search.trim().toLowerCase();
    const rows = state.dnsLogs.filter((r) => !q || `${r.process} ${r.domain}`.toLowerCase().includes(q));
    const strip = stats([
      { label: '总条数', value: state.dnsTotal },
      { label: '采集', value: v.enabled ? '采集中' : '未采集', tone: v.enabled ? 'ok' : 'warn' }
    ]);
    const settings = `<section class="panel">
      <div class="panel-head"><div class="panel-title">采集设置</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 1.85fr">
        <div class="form-item first-col"><span class="fg-label">DNS 采集</span><span class="fg-ctl">${checkbox('view.dns.enabled', v.enabled, '启用', { effect: 'dns-enabled' })}</span></div>
        <div class="form-item"><span class="fg-label">DNS 保留期</span><span class="fg-ctl">${select('view.dns.retention', v.retention, [{ value: '1', label: '1 天' }, { value: '3', label: '3 天' }, { value: '7', label: '7 天' }, { value: '14', label: '14 天' }, { value: '30', label: '30 天' }], { attrs: 'data-effect="save-note"' })}</span></div>
      </div>
    </section>`;
    const toolbar = `<div class="panel-toolbar">${textInput({ id: 'dns-search', model: 'view.dns.search', value: v.search, placeholder: '搜索进程或域名', cls: 'search' })}</div>`;
    const head = `<div class="panel-head"><div class="panel-title">DNS 记录</div>${headActions(`${confirmBtn('清空 DNS 记录', 'clear-dns', '确认清空全部 DNS 记录？', '确认清空', 'danger', state.dnsLogs.length === 0)}${colsBtn('dns')}`)}</div>`;
    return `<div class="stack">
      ${strip}
      ${settings}
      <section class="panel">
        ${head}
        ${toolbar}
        ${table('dns', dnsCols(), rows, { empty: '暂无 DNS 记录。', minWidth: 900 })}
      </section>
    </div>`;
  };

  /* ================= 防护 ================= */
  window.renderProtection = function renderProtection() {
    const tab = state.protectionTab;
    const tabs = [['config', '本机配置完整性'], ['antiscan', '反扫描'], ['lan', '局域网与安全']];
    const nav = tabs.map(([id, label]) => `<button type="button" class="subtab${tab === id ? ' active' : ''}" data-action="protection-tab" data-tab="${id}">${esc(label)}</button>`).join('');
    let body = '';
    if (tab === 'config') body = configSection();
    else if (tab === 'antiscan') body = antiscanSection();
    else body = lanSection();
    return `<div><div class="subtabs">${nav}</div><div class="stack">${body}</div></div>`;
  };

  function configItemsCols() {
    return [
      { key: 'kind', label: '类型', width: 90, sort: (r) => r.kind, cell: (r) => cellTitle(r.kind) },
      { key: 'scope', label: '生效范围', width: 250, sort: (r) => r.scope, cell: (r) => cellTitle(r.scope) },
      { key: 'state', label: '状态变化', width: 110, sort: (r) => r.state, cell: (r) => chip(r.state, r.state === '已变化' ? 'warn' : 'mute') },
      { key: 'current', label: '当前值', width: 320, sort: (r) => r.current, cell: (r) => cellTitle(r.current) },
      { key: 'initial', label: '初始值', sort: (r) => r.initial, cell: (r) => cellTitle(r.initial) }
    ];
  }
  function configEventsCols() {
    return [
      { key: 'time', label: '时间', width: 165, cls: 'cell-mono', sort: (r) => r.time, cell: (r) => cellTitle(r.time) },
      { key: 'kind', label: '类型', width: 90, sort: (r) => r.kind, cell: (r) => cellTitle(r.kind) },
      { key: 'scope', label: '生效范围', width: 170, sort: (r) => r.scope, cell: (r) => cellTitle(r.scope) },
      { key: 'summary', label: '摘要', width: 300, sort: (r) => r.summary, cell: (r) => cellTitle(r.summary) },
      { key: 'current', label: '当前值', width: 170, sort: (r) => r.current, cell: (r) => cellTitle(r.current) },
      { key: 'initial', label: '初始值', sort: (r) => r.initial, cell: (r) => cellTitle(r.initial) }
    ];
  }
  function configSection() {
    const changed = state.configItems.filter((i) => i.state === '已变化').length;
    const strip = stats([
      { label: '初始快照', value: state.configBaseline.ready ? '快照已建立' : '快照未建立', tone: state.configBaseline.ready ? 'ok' : 'warn' },
      { label: '快照时间', value: state.configBaseline.time },
      { label: '项数', value: state.configItems.length },
      { label: '变化项', value: changed, tone: changed ? 'warn' : '' },
      { label: '事件数', value: state.configEvents.length }
    ]);
    const isItems = state.configListTab === 'items';
    const head = `<div class="panel-head">
      ${panelHeadTabs([['items', '配置项'], ['events', '变更事件']], state.configListTab, 'config-tab', `
        ${btn('重新生成快照', 'data-action="reset-snapshot"', 'primary')}
        ${confirmBtn('清空事件', 'clear-config-events', '确认清空本机配置完整性事件记录？', '确认清空', '', state.configEvents.length === 0)}
        ${colsBtn(isItems ? 'config-items' : 'config-events')}
      `)}
    </div>`;
    const body = isItems
      ? table('config-items', configItemsCols(), state.configItems, { empty: '暂无本机配置完整性数据。', tall: true, height: 474, minWidth: 1050 })
      : table('config-events', configEventsCols(), state.configEvents, { empty: '暂无本机配置完整性事件。', tall: true, height: 300, minWidth: 1050 });
    return `${strip}<section class="panel">${head}${body}</section>`;
  }

  function antiscanEventCols() {
    return [
      { key: 'time', label: '时间', width: 160, cls: 'cell-mono', sort: (r) => r.time, cell: (r) => cellTitle(r.time) },
      { key: 'src', label: '来源 IP', width: 150, cls: 'cell-mono', sort: (r) => r.src, cell: (r) => cellTitle(r.src) },
      { key: 'proto', label: '协议', width: 70, sort: (r) => r.proto, cell: (r) => esc(r.proto) },
      { key: 'severity', label: '级别', width: 80, sort: (r) => r.severity, cell: (r) => chip(r.severity, r.severity === 'high' ? 'bad' : 'warn') },
      { key: 'probes', label: '探测数', width: 80, align: 'right', sort: (r) => r.probes, cell: (r) => esc(String(r.probes)) },
      { key: 'ports', label: '端口数', width: 80, align: 'right', sort: (r) => r.ports, cell: (r) => esc(String(r.ports)) },
      { key: 'localIps', label: '本机 IP 数', width: 90, align: 'right', sort: (r) => r.localIps, cell: (r) => esc(String(r.localIps)) },
      { key: 'summary', label: '摘要', sort: (r) => r.summary, cell: (r) => cellTitle(r.summary) }
    ];
  }
  function antiscanBlockCols() {
    return [
      { key: 'src', label: '来源 IP', width: 160, cls: 'cell-mono', sort: (r) => r.src, cell: (r) => cellTitle(r.src) },
      { key: 'created', label: '创建时间', width: 170, cls: 'cell-mono', sort: (r) => r.created, cell: (r) => cellTitle(r.created) },
      { key: 'expires', label: '到期时间', width: 170, cls: 'cell-mono', sort: (r) => r.expires, cell: (r) => cellTitle(r.expires) },
      { key: 'summary', label: '摘要', sort: (r) => r.summary, cell: (r) => cellTitle(r.summary) }
    ];
  }
  function antiscanSection() {
    const a = state.antiscan;
    const strip = stats([
      { label: '状态', value: a.enabled ? '采集中' : '未启用', tone: a.enabled ? 'ok' : 'warn' },
      { label: 'Npcap', value: '可用', tone: 'ok' },
      { label: '封禁数', value: '0' },
      { label: '事件数', value: '0' },
      { label: 'UDP 检测', value: a.detectUdp ? '开' : '关' },
      { label: 'ICMP 检测', value: a.detectIcmp ? '开' : '关' }
    ]);
    const settings = `<section class="panel">
      <div class="panel-head"><div class="panel-title">检测设置</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 1fr">
        <div class="form-item first-col"><span class="fg-label">启用反扫描</span><span class="fg-ctl">${checkbox('antiscan.enabled', a.enabled, '启用', { effect: 'antiscan-enabled' })}</span></div>
        <div class="form-item"><span class="fg-label">敏感度</span><span class="fg-ctl">${select('antiscan.sensitivity', a.sensitivity, ['标准', '保守'], { attrs: 'data-effect="save-note"' })}</span></div>
        <div class="form-item full bordered-top first-col"><span class="fg-label">检测与响应</span><span class="fg-ctl">
          ${checkbox('antiscan.detectUdp', a.detectUdp, '检测 UDP 扫描', { effect: 'save-note' })}
          ${checkbox('antiscan.detectIcmp', a.detectIcmp, '检测 ICMP 扫描', { effect: 'save-note' })}
        </span></div>
        <div class="form-item first-col bordered-top"><span class="fg-label">封禁时长</span><span class="fg-ctl">
          ${select('antiscan.ttl', a.ttl, [{ value: '5', label: '5 分钟' }, { value: '10', label: '10 分钟' }, { value: '30', label: '30 分钟' }, { value: '60', label: '60 分钟' }], { attrs: 'data-effect="save-note"' })}
          ${checkbox('antiscan.autoBlock', a.autoBlock, '自动封禁扫描源', { effect: 'save-note' })}
        </span></div>
        <div class="form-item bordered-top"><span class="fg-label">允许名单</span><span class="fg-ctl" style="flex-direction:column;align-items:stretch;gap:6px">
          <textarea id="antiscan-allow" class="textarea" data-model="antiscan.allowList" rows="3" placeholder="每行一个 IP 或 CIDR">${esc(a.allowList)}</textarea>
          <span class="toolbar-note">允许名单条数 ${a.allowList.split(/[\n,;]/).map((s) => s.trim()).filter(Boolean).length}</span>
        </span></div>
      </div>
    </section>`;
    const isEvents = state.antiscanListTab === 'events';
    const actions = isEvents
      ? `${confirmBtn('清空事件', 'clear-antiscan-events', '确认清空全部反扫描事件？', '确认清空')}<span class="head-count">0</span>${colsBtn('antiscan-events')}`
      : `${btn('解除全部封禁', 'data-action="confirm" data-do="release-blocks" data-msg="确认解除全部反扫描封禁？" data-ok="确认解除"')}<span class="head-count">0</span>${colsBtn('antiscan-blocks')}`;
    const head = `<div class="panel-head">${panelHeadTabs([['events', '扫描事件'], ['blocks', '当前封禁']], state.antiscanListTab, 'antiscan-tab', actions)}</div>`;
    const body = isEvents
      ? table('antiscan-events', antiscanEventCols(), [], { empty: '暂无扫描事件。', tall: true, height: 260, minWidth: 1000 })
      : table('antiscan-blocks', antiscanBlockCols(), [], { empty: '当前没有封禁来源。', tall: true, height: 260, minWidth: 900 });
    return `${strip}${settings}<section class="panel">${head}${body}</section>`;
  }

  /* ---------- 局域网与安全 ---------- */
  function lanEmptyCols(kind) {
    switch (kind) {
      case 'lan-devices': return [
        { key: 'ip', label: 'IP', width: 150 }, { key: 'host', label: '主机名', width: 170 }, { key: 'vendor', label: '厂商', width: 200 },
        { key: 'first', label: '首次发现', width: 170 }, { key: 'last', label: '最近发现', width: 170 }, { key: 'trusted', label: '信任', width: 90 }
      ];
      case 'lan-gateways': return [{ key: 'ip', label: '网关 IP', width: 170 }, { key: 'nic', label: '网卡', width: 220 }, { key: 'trusted', label: '信任', width: 90 }];
      case 'lan-dhcp': return [{ key: 'ip', label: '服务器 IP', width: 170 }, { key: 'gw', label: '网关', width: 170 }, { key: 'lease', label: '租期(秒)', width: 110 }, { key: 'trusted', label: '信任', width: 90 }];
      case 'lan-events': return [{ key: 'time', label: '时间', width: 165 }, { key: 'category', label: '分类', width: 120 }, { key: 'src', label: '来源', width: 160 }, { key: 'summary', label: '摘要' }];
      case 'ipv6-events': return [{ key: 'time', label: '时间', width: 165 }, { key: 'type', label: '类型', width: 140 }, { key: 'src', label: '来源', width: 220 }, { key: 'summary', label: '摘要' }];
      case 'ipv6-blocks': return [{ key: 'src', label: '来源 IP', width: 220 }, { key: 'created', label: '创建时间', width: 170 }, { key: 'expires', label: '到期时间', width: 170 }, { key: 'summary', label: '摘要' }];
      case 'dns-events': return [{ key: 'time', label: '时间', width: 165 }, { key: 'type', label: '类型', width: 140 }, { key: 'src', label: '来源', width: 180 }, { key: 'summary', label: '摘要' }];
      case 'dns-blocks': return [{ key: 'src', label: '来源 IP', width: 180 }, { key: 'created', label: '创建时间', width: 170 }, { key: 'expires', label: '到期时间', width: 170 }, { key: 'summary', label: '摘要' }];
      case 'name-events': return [{ key: 'time', label: '时间', width: 165 }, { key: 'name', label: '名称', width: 200 }, { key: 'src', label: '来源', width: 160 }, { key: 'summary', label: '摘要' }];
      default: return [{ key: 'src', label: '来源', width: 180 }, { key: 'created', label: '创建时间', width: 170 }, { key: 'expires', label: '到期时间', width: 170 }, { key: 'summary', label: '摘要' }];
    }
  }
  function emptyTable(id, emptyText, height) {
    return table(id, lanEmptyCols(id), [], { empty: emptyText, tall: true, height: height || 240, minWidth: 800 });
  }

  function lanDevicesSection() {
    const l = state.lan;
    const strip = stats([
      { label: '状态', value: l.enabled ? '采集中' : '未启用', tone: l.enabled ? 'ok' : 'warn' },
      { label: 'Npcap', value: '可用', tone: 'ok' },
      { label: '设备数', value: '0' },
      { label: '事件数', value: '0' },
      { label: '信任数', value: l.trustList.length },
      { label: '封禁数', value: '0' }
    ]);
    const settings = `<section class="panel">
      <div class="panel-head"><div class="panel-title">防护设置</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 1fr 1fr">
        <div class="form-item first-col"><span class="fg-label">启用局域网防护</span><span class="fg-ctl">${checkbox('lan.enabled', l.enabled, '启用', { effect: 'lan-enabled' })}</span></div>
        <div class="form-item"><span class="fg-label">自动封禁非法 DHCP</span><span class="fg-ctl">${checkbox('lan.autoBlockDhcp', l.autoBlockDhcp, '启用', { effect: 'save-note' })}</span></div>
        <div class="form-item"><span class="fg-label">保留天数</span><span class="fg-ctl">${select('lan.retention', l.retention, [{ value: '1', label: '1 天' }, { value: '3', label: '3 天' }, { value: '7', label: '7 天' }, { value: '14', label: '14 天' }, { value: '30', label: '30 天' }], { attrs: 'data-effect="save-note"' })}</span></div>
      </div>
    </section>`;
    const listTabs = [['devices', '设备列表'], ['gateways', '网关'], ['dhcp', 'DHCP 服务器'], ['events', '事件']];
    const listKey = state.lanListTab;
    const tableId = 'lan-' + listKey;
    const emptyTexts = { devices: '暂无设备记录。', gateways: '暂无网关信息。', dhcp: '暂无 DHCP 服务器信息。', events: '暂无局域网事件。' };
    const seg = listTabs.map(([id, label]) => `<button type="button" data-action="lan-list-tab" data-tab="${id}" class="${listKey === id ? 'active' : ''}">${esc(label)}</button>`).join('');
    const panel = `<section class="panel">
      <div class="panel-head"><div class="panel-title">扫描与已知设备</div>${headActions(`${btn('主动扫描局域网', 'data-action="lan-scan"')}${confirmBtn('重置已知设备', 'reset-lan', '确认重置已知设备列表？', '确认重置')}`)}</div>
      <div class="panel-toolbar">
        <span class="toolbar-label">信任设备</span>
        ${textInput({ id: 'lan-trust-input', model: 'lan.trustInput', value: l.trustInput, placeholder: 'MAC 或 IP', cls: 'search', attrs: 'style="width:200px"' })}
        ${btn('添加信任', 'data-action="lan-trust"')}
      </div>
      <div class="panel-toolbar"><div class="seg sm">${seg}</div><div class="head-actions">${colsBtn(tableId)}</div></div>
      ${emptyTable(tableId, emptyTexts[listKey], 260)}
    </section>`;
    return `${strip}${settings}${panel}`;
  }

  function lanSecWithSection(section, prefix, evText, blkText, clearAction, extraToolbar) {
    const cur = state.lanSecTab[section] || 'events';
    const isEvents = cur === 'events';
    const tableId = isEvents ? `${prefix}-events` : `${prefix}-blocks`;
    const seg = [['events', '事件'], ['blocks', '封禁']].map(([id, label]) => `<button type="button" data-action="lan-sec-tab" data-section="${section}" data-tab="${id}" class="${cur === id ? 'active' : ''}">${label}</button>`).join('');
    const actions = isEvents
      ? `${confirmBtn('清空事件', clearAction, '确认清空事件？', '确认清空')}${colsBtn(tableId)}`
      : `${colsBtn(tableId)}`;
    return `<section class="panel"><div class="panel-head"><div class="seg sm">${seg}</div><div class="head-actions">${actions}</div></div>${extraToolbar || ''}${emptyTable(tableId, isEvents ? evText : blkText, 240)}</section>`;
  }

  function lanIpv6Section() {
    const l = state.lan;
    const strip = stats([
      { label: '状态', value: l.enabled ? '已启用' : '未启用', tone: l.enabled ? 'ok' : 'warn' },
      { label: '事件数', value: '0' },
      { label: '封禁数', value: '0' }
    ]);
    const toolbar = `<div class="panel-toolbar">
      ${textInput({ id: 'lan-v6-trust', model: 'lan.trustV6', value: l.trustV6, placeholder: '信任 IPv6 地址', cls: 'search', attrs: 'style="width:210px"' })}
      ${btn('添加信任', 'data-action="lan-v6-trust"')}
      <span class="toolbar-label" style="margin-left:8px">封禁 IPv6 来源</span>
      ${textInput({ id: 'lan-v6-block', model: 'lan.blockV6', value: l.blockV6, placeholder: 'IPv6 地址', cls: 'search', attrs: 'style="width:170px"' })}
      ${textInput({ id: 'lan-v6-min', model: 'lan.blockV6Min', value: l.blockV6Min, placeholder: '分钟', cls: 'search', attrs: 'style="width:60px"' })}
      <span class="toolbar-label">分钟</span>
      ${btn('封禁', 'data-action="lan-v6-block"', 'danger')}
    </div>`;
    return `${strip}${lanSecWithSection('ipv6', 'ipv6', '暂无 IPv6 事件。', '当前没有 IPv6 封禁。', 'clear-ipv6-events', toolbar)}`;
  }

  function lanDnsSection() {
    const l = state.lan;
    const strip = stats([
      { label: '状态', value: l.dnsMonitor ? '已启用' : '未启用', tone: l.dnsMonitor ? 'ok' : 'warn' },
      { label: '事件数', value: '0' },
      { label: '封禁数', value: '0' }
    ]);
    const monitor = `<section class="panel">
      <div class="panel-head"><div class="panel-title">独立 DNS 监控</div></div>
      <div class="kv-row"><span class="kv-key">监控</span><span class="kv-val">${chip(l.dnsMonitor ? '运行中' : '未启用', l.dnsMonitor ? 'ok' : 'warn')}</span></div>
      <div class="kv-row"><span class="kv-key">采集</span><span class="kv-val">${l.dnsMonitor ? '是' : '否'}</span></div>
      <div class="kv-row"><span class="kv-key">Npcap</span><span class="kv-val">可用</span></div>
      <div class="kv-row"><span class="kv-key">DNS 绕过</span><span class="kv-val">0</span></div>
      <div class="panel-action">${checkbox('lan.dnsMonitor', l.dnsMonitor, '启用独立 DNS 监控', { effect: 'dnsmon' })}</div>
    </section>`;
    return `${strip}${monitor}${lanSecWithSection('dns', 'dns', '暂无 DNS 安全事件。', '当前没有 DNS 封禁。', 'clear-dns-events')}`;
  }

  function lanNamesSection() {
    const strip = stats([
      { label: '状态', value: state.lan.enabled ? '已启用' : '未启用', tone: state.lan.enabled ? 'ok' : 'warn' },
      { label: '事件数', value: '0' },
      { label: '封禁数', value: '0' }
    ]);
    const toolbar = `<div class="panel-toolbar"><span class="toolbar-label">已信任 / 学习到的名称</span><span class="toolbar-note">0 条</span></div>`;
    return `${strip}${lanSecWithSection('names', 'name', '暂无名称解析事件。', '当前没有名称解析封禁。', 'clear-names-events', toolbar)}`;
  }

  function lanSection() {
    const sub = state.lanSubTab;
    const subs = [['devices', '设备发现（ARP/DHCP）'], ['ipv6', 'IPv6 安全'], ['dns', 'DNS 安全'], ['names', '名称解析']];
    const seg = subs.map(([id, label]) => `<button type="button" data-action="lan-subtab" data-tab="${id}" class="${sub === id ? 'active' : ''}">${esc(label)}</button>`).join('');
    let body = '';
    if (sub === 'devices') body = lanDevicesSection();
    else if (sub === 'ipv6') body = lanIpv6Section();
    else if (sub === 'dns') body = lanDnsSection();
    else body = lanNamesSection();
    return `<div class="seg sm" style="align-self:flex-start">${seg}</div>${body}`;
  }

  window.PageActionsB = {
    'protection-tab'(el) { state.protectionTab = el.dataset.tab; render(); },
    'config-tab'(el) { state.configListTab = el.dataset.tab; render(); },
    'antiscan-tab'(el) { state.antiscanListTab = el.dataset.tab; render(); },
    'lan-subtab'(el) { state.lanSubTab = el.dataset.tab; render(); },
    'lan-list-tab'(el) { state.lanListTab = el.dataset.tab; render(); },
    'lan-sec-tab'(el) { state.lanSecTab[el.dataset.section] = el.dataset.tab; render(); },
    'reset-snapshot'() {
      state.configItems.forEach((i) => { i.current = i.initial; i.state = '未变化'; });
      state.configEvents = [];
      state.configBaseline.time = W.nowStamp();
      render();
      toast('已重新生成快照', 'ok');
    },
    'lan-scan'() { toast('在线演示：未发现新的局域网设备。', 'info'); },
    'lan-trust'() {
      const val = state.lan.trustInput.trim();
      if (!val) { toast('请输入要信任的 MAC 或 IP。', 'warn'); return; }
      if (!state.lan.trustList.includes(val)) state.lan.trustList.push(val);
      state.lan.trustInput = '';
      render();
      toast(`已添加信任：${val}`, 'ok');
    },
    'lan-v6-trust'() {
      const val = state.lan.trustV6.trim();
      if (!val) { toast('请输入要信任的 IPv6 地址。', 'warn'); return; }
      state.lan.trustV6 = '';
      render();
      toast(`已信任 IPv6：${val}`, 'ok');
    },
    'lan-v6-block'() {
      const val = state.lan.blockV6.trim();
      if (!val) { toast('请输入要封禁的 IPv6 来源。', 'warn'); return; }
      state.lan.blockV6 = '';
      render();
      toast(`已封禁 IPv6：${val}（演示）`, 'ok');
    }
  };
})();
