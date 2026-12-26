/* WinAppGuard-Rust 界面演示 · 页面：网络连接、联网权限、规则、流量统计 */
(function () {
  'use strict';
  const W = window.WAG;
  const { state, esc, chip, btn, textInput, select, checkbox, stats, table, cellTitle, colsBtn, confirmBtn, headActions } = W;

  /* ================= 网络连接 ================= */
  const CONN_STATE_TONE = { '已建立': 'ok', '监听': 'info', '已结束': 'mute' };
  function connSigCell(r) {
    if (r.sig === '无法检查') return `<span title="进程受保护，无法检查">${chip('无法检查', 'mute')}</span>`;
    const tone = r.sig === '已签名' ? 'ok' : r.sig === '未签名' ? 'warn' : 'bad';
    return chip(r.sig, tone);
  }
  function connCols() {
    return [
      { key: 'process', label: '进程', width: 160, sort: (r) => r.process.toLowerCase(), cell: (r) => (r.process.startsWith('（') ? `<span class="cell-muted" title="系统/受保护进程无法读取路径">${esc(r.process)}</span>` : cellTitle(r.process)) },
      { key: 'pid', label: 'PID', width: 88, align: 'right', cls: 'cell-mono', sort: (r) => r.pid, cell: (r) => esc(String(r.pid)) },
      { key: 'local', label: '本地地址', width: 205, cls: 'cell-mono', sort: (r) => r.local.toLowerCase(), cell: (r) => cellTitle(r.local) },
      { key: 'remote', label: '远端地址', width: 210, cls: 'cell-mono', sort: (r) => r.remote.toLowerCase(), cell: (r) => cellTitle(r.remote) },
      { key: 'state', label: '状态', width: 108, sort: (r) => r.state, cell: (r) => chip(r.state, CONN_STATE_TONE[r.state] || 'mute') },
      { key: 'sig', label: '签名', width: 100, sort: (r) => r.sig, cell: connSigCell },
      { key: 'path', label: '映像路径', sort: (r) => r.path.toLowerCase(), cell: (r) => (r.path.startsWith('（') ? `<span class="cell-muted" title="${esc(r.path)}">${esc(r.path)}</span>` : cellTitle(r.path)) }
    ];
  }
  function connSummaryCols() {
    return [
      { key: 'process', label: '进程', width: 160, sort: (r) => r.process.toLowerCase(), cell: (r) => cellTitle(r.process) },
      { key: 'pids', label: 'PID', width: 130, align: 'right', cls: 'cell-mono', sort: (r) => r.pids[0], cell: (r) => cellTitle(r.pidText) },
      { key: 'count', label: '连接数', width: 90, align: 'right', sort: (r) => r.count, cell: (r) => esc(String(r.count)) },
      { key: 'state', label: '状态', width: 108, sort: (r) => r.first.state, cell: (r) => chip(r.first.state, CONN_STATE_TONE[r.first.state] || 'mute') },
      { key: 'sig', label: '签名', width: 100, sort: (r) => r.first.sig, cell: (r) => connSigCell(r.first) },
      { key: 'path', label: '映像路径', sort: (r) => r.first.path.toLowerCase(), cell: (r) => cellTitle(r.first.path) }
    ];
  }
  window.renderConnections = function renderConnections() {
    const v = state.view.connections;
    const q = v.search.trim().toLowerCase();
    let rows = state.connections.filter((r) => (!v.hideLoopback || !r.loopback) && (!v.hideListening || !r.listening) && (!v.hideClosed || !r.closed));
    if (q) rows = rows.filter((r) => [r.process, r.pid, r.local, r.remote, r.state, r.sig, r.path].join(' ').toLowerCase().includes(q));

    const toolbar = `<div class="panel-toolbar">
      ${textInput({ id: 'conn-search', model: 'view.connections.search', value: v.search, placeholder: '按进程、PID、地址或状态过滤', cls: 'search' })}
      ${checkbox('view.connections.hideLoopback', v.hideLoopback, '隐藏回环')}
      ${checkbox('view.connections.hideListening', v.hideListening, '隐藏监听')}
      ${checkbox('view.connections.hideClosed', v.hideClosed, '隐藏已结束')}
      ${checkbox('view.connections.summarize', v.summarize, '按程序汇总')}
    </div>`;
    let body;
    if (v.summarize) {
      const map = new Map();
      for (const r of rows) {
        let g = map.get(r.process);
        if (!g) { g = { process: r.process, pids: new Set(), count: 0, first: r }; map.set(r.process, g); }
        g.pids.add(r.pid);
        g.count += 1;
      }
      const groups = [...map.values()].map((g) => ({ ...g, pids: [...g.pids], pidText: [...g.pids].join(', ') }));
      body = table('connections-sum', connSummaryCols(), groups, { empty: '暂无匹配的连接。', minWidth: 1000 });
    } else {
      body = table('connections', connCols(), rows, {
        empty: '暂无匹配的连接。',
        minWidth: 1100,
        rowAttrs: (r) => `data-context="connection" data-index="${state.connections.indexOf(r)}"`
      });
    }
    return `<div class="stack">
      ${stats([
        { label: '连接数', value: '390' },
        { label: '上次扫描', html: `<span id="last-scan-text">${state.lastScanMs} ms</span>` }
      ])}
      <section class="panel">
        <div class="panel-head"><div class="panel-title">网络连接</div>${headActions(colsBtn(v.summarize ? 'connections-sum' : 'connections'))}</div>
        ${toolbar}
        ${body}
      </section>
    </div>`;
  };

  /* ================= 联网权限 ================= */
  const PROFILE_TONE = { '等待审批': 'warn', '被禁止': 'bad', '已允许': 'ok' };
  function profileCols() {
    const txt = (key) => (p) => cellTitle(String(p[key]));
    return [
      { key: 'status', label: '状态', width: 104, sort: (p) => p.status, cell: (p) => chip(p.status, PROFILE_TONE[p.status] || 'mute') },
      { key: 'program', label: '程序', width: 122, sort: (p) => p.program.toLowerCase(), cell: (p) => cellTitle(p.program) },
      { key: 'path', label: '路径', width: 200, sort: (p) => p.path.toLowerCase(), cell: (p) => cellTitle(p.path) },
      { key: 'lastBlock', label: '最近拦截', width: 146, cls: 'cell-mono', sort: (p) => p.lastBlock, cell: txt('lastBlock') },
      { key: 'blockCount', label: '拦截次数', width: 98, align: 'right', sort: (p) => p.blockCount, cell: (p) => esc(String(p.blockCount)) },
      { key: 'firstSeen', label: '首次发现', width: 146, cls: 'cell-mono', sort: (p) => p.firstSeen, cell: txt('firstSeen') },
      { key: 'lastRun', label: '最近运行', width: 146, cls: 'cell-mono', sort: (p) => p.lastRun, cell: txt('lastRun') },
      { key: 'runSecs', label: '运行…', width: 86, align: 'right', sort: (p) => p.runSecs, cell: (p) => esc(String(p.runSecs)) },
      { key: 'group', label: '分组', width: 74, sort: (p) => p.group, cell: (p) => cellTitle(String(p.group)) },
      { key: 'child', label: '子进程', width: 150, sort: (p) => p.child, cell: txt('child') },
      { key: 'port', label: '端口', width: 70, align: 'right', sort: (p) => Number(p.port) || 0, cell: (p) => cellTitle(String(p.port)) },
      { key: 'domain', label: '域名 / LOLBin', sort: (p) => String(p.domain), cell: (p) => cellTitle(String(p.domain)) }
    ];
  }
  window.renderProfiles = function renderProfiles() {
    const v = state.view.profiles;
    const q = v.search.trim().toLowerCase();
    const blockedCount = state.profiles.filter((p) => p.status !== '已允许').length;
    const pendingCount = state.profiles.filter((p) => p.status === '等待审批').length;
    const allowedCount = state.profiles.filter((p) => p.status === '已允许').length;
    let rows = state.profiles.filter((p) => {
      if (v.status === 'blocked') return p.status !== '已允许';
      if (v.status === 'pending') return p.status === '等待审批';
      if (v.status === 'allowed') return p.status === '已允许';
      return true;
    });
    if (q) rows = rows.filter((p) => [p.program, p.path, p.child, p.port, p.domain].join(' ').toLowerCase().includes(q));

    const strip = stats([
      { label: '已禁止', value: blockedCount, tone: 'bad' },
      { label: '待审批', value: pendingCount },
      { label: '已允许', value: allowedCount, tone: 'ok' },
      { label: '当前显示', value: rows.length }
    ]);
    const firewall = `<section class="panel">
      <div class="panel-head"><div class="panel-title">防火墙</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 1fr">
        <div class="form-item first-col"><span class="fg-label">启用防火墙（白名单模式）</span><span class="fg-ctl">${checkbox('firewall.enabled', state.firewall.enabled, state.firewall.enabled ? '已开启' : '已关闭', { effect: 'firewall' })}</span></div>
        <div class="form-item"><span class="fg-label">允许局域网流量</span><span class="fg-ctl">${checkbox('firewall.allowLan', state.firewall.allowLan, state.firewall.allowLan ? '已开启' : '已关闭', { effect: 'firewall' })}</span></div>
      </div>
    </section>`;
    const toolbar = `<div class="panel-toolbar">
      ${textInput({ id: 'prof-search', model: 'view.profiles.search', value: v.search, placeholder: '搜索程序、路径或域名', cls: 'search' })}
      <span class="toolbar-label">状态</span>
      ${select('view.profiles.status', v.status, [{ value: 'blocked', label: '被禁止' }, { value: 'pending', label: '待审批' }, { value: 'allowed', label: '已允许' }, { value: '', label: '全部' }])}
    </div>`;
    const body = table('profiles', profileCols(), rows, {
      empty: '暂无匹配的联网权限记录。',
      minWidth: 1460,
      rowAttrs: (p) => `data-context="profile" data-index="${state.profiles.indexOf(p)}"`
    });
    return `<div class="stack">
      ${strip}
      ${firewall}
      <section class="panel">
        <div class="panel-head"><div class="panel-title">联网权限列表</div>${headActions(colsBtn('profiles'))}</div>
        ${toolbar}
        ${body}
      </section>
    </div>`;
  };

  /* ================= 规则 ================= */
  function ruleCols() {
    return [
      { key: 'name', label: '名称', width: 180, sort: (r) => r.name.toLowerCase(), cell: (r) => cellTitle(r.name) },
      { key: 'type', label: '类型', width: 80, sort: (r) => r.type, cell: (r) => cellTitle(r.type) },
      { key: 'action', label: '动作', width: 76, sort: (r) => r.action, cell: (r) => chip(r.actionLabel, r.action === 'allow' ? 'ok' : 'bad') },
      { key: 'direction', label: '方向', width: 80, sort: (r) => r.dirLabel, cell: (r) => cellTitle(r.dirLabel) },
      { key: 'programs', label: '生效软件', width: 180, sort: (r) => r.programsLabel.toLowerCase(), cell: (r) => cellTitle(r.programsLabel) },
      { key: 'ips', label: '目标 IP', width: 140, sort: (r) => r.ipLabel, cell: (r) => cellTitle(r.ipLabel) },
      { key: 'ports', label: '协议 / 端口', width: 130, sort: (r) => r.portLabel, cell: (r) => cellTitle(r.portLabel) },
      { key: 'group', label: '分组', width: 90, sort: (r) => r.group || '-', cell: (r) => cellTitle(r.group || '-') },
      { key: 'status', label: '状态', width: 80, sort: (r) => (r.enabled ? 1 : 0), cell: (r) => chip(r.enabled ? '启用' : '已停用', r.enabled ? 'ok' : 'mute') },
      { key: 'conflicts', label: '冲突', width: 70, sort: (r) => r.conflicts, cell: (r) => cellTitle(r.conflicts || '-') }
    ];
  }
  window.renderRules = function renderRules() {
    const v = state.view.rules;
    const rules = state.rules;
    const total = rules.length;
    const allowN = rules.filter((r) => r.action === 'allow').length;
    const blockN = rules.filter((r) => r.action === 'block').length;
    const conflictN = rules.filter((r) => r.conflicts && r.conflicts !== '-').length;
    const groups = [...new Set(rules.map((r) => r.group).filter((g) => g && g !== '-'))];
    const q = v.search.trim().toLowerCase();
    let rows = rules.filter((r) => {
      if (v.action && r.action !== v.action) return false;
      if (v.direction && r.direction !== v.direction) return false;
      if (v.group === '__none__' && r.group) return false;
      if (v.group && v.group !== '__none__' && r.group !== v.group) return false;
      if (v.status === 'enabled' && !r.enabled) return false;
      if (v.status === 'disabled' && r.enabled) return false;
      if (q) {
        const hay = [r.name, r.raw.comment, r.programsLabel, r.ipLabel, r.portLabel, r.group].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    const strip = stats([
      { label: '规则总数', value: total },
      { label: '允许', value: allowN, tone: 'ok' },
      { label: '阻止', value: blockN, tone: 'bad' },
      { label: '策略规则', value: total },
      { label: '冲突', value: conflictN }
    ]);
    const head = `<div class="panel-head">
      <div class="panel-title">规则列表</div>
      ${headActions(`${confirmBtn('删除所有规则', 'clear-all-rules', '确认删除全部规则？此操作不可撤销。', '确认删除', 'danger', total === 0)}${btn('新建规则', 'data-action="modal-open"', 'primary')}${colsBtn('rules')}`)}
    </div>`;
    const toolbar = `<div class="panel-toolbar">
      ${textInput({ id: 'rules-search', model: 'view.rules.search', value: v.search, placeholder: '搜索规则、程序、IP、端口或分组', cls: 'search' })}
      <span class="toolbar-label">动作</span>
      ${select('view.rules.action', v.action, [{ value: '', label: '全部动作' }, { value: 'allow', label: '允许' }, { value: 'block', label: '阻止' }])}
      <span class="toolbar-label">方向</span>
      ${select('view.rules.direction', v.direction, [{ value: '', label: '全部方向' }, { value: 'outbound', label: '仅出站' }, { value: 'inbound', label: '仅入站' }, { value: 'both', label: '双向' }])}
      <span class="toolbar-label">分组</span>
      ${select('view.rules.group', v.group, [{ value: '', label: '全部分组' }, { value: '__none__', label: '未分组' }].concat(groups.map((g) => ({ value: g, label: g }))))}
      <span class="toolbar-label">状态</span>
      ${select('view.rules.status', v.status, [{ value: '', label: '全部状态' }, { value: 'enabled', label: '启用' }, { value: 'disabled', label: '已停用' }])}
    </div>`;
    const body = table('rules', ruleCols(), rows, {
      empty: '暂无匹配的规则。',
      minWidth: 1120,
      rowAttrs: (r) => `data-context="rule" data-name="${esc(r.name)}"`
    });
    return `<div class="stack">
      ${strip}
      <section class="panel">
        ${head}
        ${toolbar}
        ${body}
      </section>
    </div>`;
  };

  /* ================= 流量统计 ================= */
  function chartSvg() {
    const Wd = 1500, H = 215, L = 58, R = 12, T = 10, B = 24;
    const plotW = Wd - L - R, plotH = H - T - B;
    const maxKB = 2252.8;
    const cleared = state.view.traffic.cleared;
    const ulPeaks = [
      [0.700, 1050, 0.0030], [0.716, 1150, 0.0028], [0.735, 1600, 0.0026], [0.752, 1100, 0.0028],
      [0.762, 1150, 0.0026], [0.772, 2200, 0.0024], [0.779, 1120, 0.0026], [0.790, 1110, 0.0028],
      [0.802, 240, 0.0032], [0.815, 170, 0.0032], [0.835, 90, 0.0030], [0.855, 50, 0.0040], [0.885, 35, 0.0040], [0.930, 25, 0.0040]
    ];
    const dlPeaks = [
      [0.690, 45, 0.0030], [0.712, 70, 0.0030], [0.746, 85, 0.0035], [0.768, 60, 0.0028],
      [0.783, 115, 0.0030], [0.797, 150, 0.0032], [0.812, 105, 0.0030], [0.828, 95, 0.0030],
      [0.845, 120, 0.0032], [0.862, 70, 0.0040], [0.878, 55, 0.0050], [0.900, 45, 0.0040], [0.925, 30, 0.0040]
    ];
    const N = 300;
    function make(peaks, phase) {
      const pts = [];
      for (let i = 0; i <= N; i++) {
        const x = i / N;
        let v = 0;
        if (!cleared) {
          v = 1.4 + 1.2 * Math.abs(Math.sin(i * 1.7 + phase));
          for (let k = 0; k < peaks.length; k++) {
            const pk = peaks[k];
            const d = (x - pk[0]) / pk[2];
            v += pk[1] * Math.exp(-0.5 * d * d);
          }
        }
        const y = T + plotH - Math.min(1, v / maxKB) * plotH;
        pts.push(`${(L + x * plotW).toFixed(1)},${y.toFixed(1)}`);
      }
      return pts.join(' ');
    }
    const yLabels = ['0 B', '560.9 KB', '1.1 MB', '1.6 MB', '2.2 MB'];
    let grid = '';
    for (let i = 0; i < 5; i++) {
      const y = T + plotH - (i / 4) * plotH;
      grid += `<line class="chart-grid" x1="${L}" y1="${y.toFixed(1)}" x2="${Wd - R}" y2="${y.toFixed(1)}"></line>`;
      grid += `<text class="chart-axis-text" x="${L - 8}" y="${(y + 3.5).toFixed(1)}" text-anchor="end">${yLabels[i]}</text>`;
    }
    let xLabels = '';
    for (let k = 0; k <= 10; k++) {
      const x = L + (k / 10) * plotW;
      const label = k === 10 ? '现在' : `-${10 - k}m`;
      const anchor = k === 10 ? 'end' : k === 0 ? 'start' : 'middle';
      xLabels += `<text class="chart-axis-text" x="${x.toFixed(1)}" y="${T + plotH + 17}" text-anchor="${anchor}">${label}</text>`;
    }
    return `<div class="chart-box"><svg viewBox="0 0 ${Wd} ${H}" role="img" aria-label="实时速率曲线">${grid}${xLabels}<polyline class="chart-line-dl" points="${make(dlPeaks, 0.4)}"></polyline><polyline class="chart-line-ul" points="${make(ulPeaks, 1.3)}"></polyline></svg></div>`;
  }
  function trafficProgramCols() {
    return [
      { key: 'process', label: '进程', width: 110, sort: (r) => r.process.toLowerCase(), cell: (r) => cellTitle(r.process) },
      { key: 'path', label: '映像路径', sort: (r) => r.path.toLowerCase(), cell: (r) => cellTitle(r.path) },
      { key: 'up', label: '上传', width: 76, align: 'right', sort: (r) => parseSize(r.up), cell: (r) => cellTitle(r.up) },
      { key: 'down', label: '下载', width: 76, align: 'right', sort: (r) => parseSize(r.down), cell: (r) => cellTitle(r.down) },
      { key: 'total', label: '总计', width: 80, align: 'right', sort: (r) => parseSize(r.total), cell: (r) => cellTitle(r.total) },
      { key: 'last', label: '最后活动', width: 146, cls: 'cell-mono', sort: (r) => r.last, cell: (r) => cellTitle(r.last) }
    ];
  }
  function parseSize(s) {
    const m = String(s || '').match(/^([\d.]+)\s*(B|KB|MB|GB)$/i);
    if (!m) return 0;
    const mult = { B: 1, KB: 1024, MB: 1024 * 1024, GB: 1024 * 1024 * 1024 }[m[2].toUpperCase()] || 1;
    return Number(m[1]) * mult;
  }
  function trafficNicCols() {
    return [
      { key: 'device', label: '设备', width: 122, cls: 'cell-mono', sort: (r) => r.device, cell: (r) => cellTitle(r.device) },
      { key: 'name', label: '名称', width: 100, sort: (r) => r.name.toLowerCase(), cell: (r) => cellTitle(r.name) },
      { key: 'status', label: '状态', width: 86, sort: (r) => r.status, cell: (r) => chip(r.status, r.status === '运行中' ? 'ok' : 'mute') },
      { key: 'up', label: '上传', width: 60, align: 'right', sort: (r) => parseSize(r.up), cell: (r) => cellTitle(r.up) },
      { key: 'down', label: '下载', width: 60, align: 'right', sort: (r) => parseSize(r.down), cell: (r) => cellTitle(r.down) },
      { key: 'tcp', label: 'TCP 包', width: 76, align: 'right', sort: (r) => r.tcp, cell: (r) => esc(String(r.tcp)) },
      { key: 'udp', label: 'UDP...', width: 76, align: 'right', sort: (r) => r.udp, cell: (r) => esc(String(r.udp)) },
      { key: 'recv', label: '接收', width: 60, align: 'right', sort: (r) => r.recv, cell: (r) => esc(String(r.recv)) },
      { key: 'loss', label: '丢包', width: 60, align: 'right', sort: (r) => r.loss, cell: (r) => esc(String(r.loss)) },
      { key: 'err', label: '错误', width: 60, align: 'right', sort: (r) => r.err, cell: (r) => esc(String(r.err)) }
    ];
  }
  window.renderTraffic = function renderTraffic() {
    const v = state.view.traffic;
    const peaks = v.peaks;
    const q = v.search.trim().toLowerCase();
    const progs = state.trafficPrograms.filter((p) => !q || `${p.process} ${p.path}`.toLowerCase().includes(q));
    const strip = stats([
      { label: '采集状态', value: v.capture ? '采集中' : '已暂停', tone: v.capture ? 'ok' : 'warn' },
      { label: '上传速率', value: v.capture ? '1.8 KB/s' : '0 B/s' },
      { label: '下载速率', value: v.capture ? '202 B/s' : '0 B/s' },
      { label: '网卡', value: '12' },
      { label: '程序数', value: '12' },
      { label: 'PPS', value: v.capture ? '22' : '0' },
      { label: '丢包', value: '0' }
    ]);
    const capturePanel = `<section class="panel">
      <div class="panel-head"><div class="panel-title">采集设置</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 1.85fr">
        <div class="form-item first-col"><span class="fg-label">流量采集</span><span class="fg-ctl">${checkbox('view.traffic.capture', v.capture, '启用', { effect: 'traffic-capture' })}</span></div>
        <div class="form-item"><span class="fg-label">监听网卡</span><span class="fg-ctl">${select('view.traffic.nic', v.nic, ['全部网卡', '以太网', 'WLAN', 'singbox_tun'], { attrs: 'data-effect="save-note"' })}</span></div>
      </div>
    </section>`;
    const ratePanel = `<section class="panel">
      <div class="panel-head">
        <div class="panel-title">实时速率</div>
        <span class="toolbar-note">下载峰值 ${esc(peaks.dl)} · 上传峰值 ${esc(peaks.ul)}</span>
        ${headActions(confirmBtn('清空', 'clear-traffic', '确认清空实时速率曲线与峰值？', '确认清空'))}
      </div>
      <div class="panel-body flush">
        ${chartSvg()}
        <div class="chart-legend">
          <span class="legend-item dl"><span class="legend-swatch"></span>下载</span>
          <span class="legend-item ul"><span class="legend-swatch"></span>上传</span>
        </div>
      </div>
    </section>`;
    const progPanel = `<section class="panel">
      <div class="panel-head">
        <div class="panel-title">程序流量</div>
        ${textInput({ id: 'traffic-search', model: 'view.traffic.search', value: v.search, placeholder: '按程序名、路径或 PID 过滤', cls: 'search', attrs: 'style="width:250px"' })}
        ${headActions(colsBtn('traffic-programs'))}
      </div>
      ${table('traffic-programs', trafficProgramCols(), progs, { empty: '暂无程序流量数据。', tall: true, height: 400, minWidth: 520 })}
    </section>`;
    const nicPanel = `<section class="panel">
      <div class="panel-head"><div class="panel-title">网卡统计</div>${headActions(colsBtn('traffic-nics'))}</div>
      ${table('traffic-nics', trafficNicCols(), state.trafficNics, { empty: '暂无网卡统计。', tall: true, height: 400, compact: true, minWidth: 760 })}
    </section>`;
    return `<div class="stack">
      <div class="strip-caption">Npcap</div>
      ${strip}
      ${capturePanel}
      ${ratePanel}
      <div class="cols-2">${progPanel}${nicPanel}</div>
    </div>`;
  };

  window.PageActionsA = {};
})();
