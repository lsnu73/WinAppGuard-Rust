/* WinAppGuard-Rust 界面演示 · 弹层：列显示菜单、气泡确认、服务状态、右键菜单、新建/编辑规则弹窗、进程选择 */
(function () {
  'use strict';
  const W = window.WAG;
  const { D, state, esc, btn, chip, select, checkbox, textInput, render, toast, syncRulesModule, fmtRuntime, runningModules, rectOf, baseName } = W;

  /* ================= 右键菜单 ================= */
  function contextMenuHtml(p) {
    const k = p.kind, pay = p.payload || {};
    let items = [];
    if (k === 'rule') {
      const rule = state.rules.find((r) => r.name === pay.name);
      if (!rule) return '';
      items = [
        { label: '编辑规则', action: 'rule-edit' },
        { label: rule.enabled ? '停用规则' : '启用规则', action: 'rule-toggle' },
        { sep: true },
        { label: '删除规则', action: 'rule-delete', danger: true }
      ];
    } else if (k === 'profile') {
      const prof = state.profiles[pay.index];
      if (!prof) return '';
      items = [
        { label: '允许联网（加入白名单）', action: 'profile-allow' },
        { label: '禁止联网', action: 'profile-block' },
        { sep: true },
        { label: '添加规则…', action: 'profile-add-rule' }
      ];
    } else if (k === 'connection') {
      items = [
        { label: '取消联网权限', action: 'ctx-toast', msg: '在线演示：已打开对应程序的联网权限条目。' },
        { label: '禁止联网到该 IP', action: 'ctx-toast', msg: '在线演示：已禁止该远端 IP。' },
        { sep: true },
        { label: '添加规则…', action: 'conn-add-rule' }
      ];
    }
    if (!items.length) return '';
    const html = items.map((it) => (it.sep
      ? '<div class="menu-sep"></div>'
      : `<button type="button" class="menu-item${it.danger ? ' danger' : ''}" data-action="${it.action}"${it.msg ? ` data-msg="${esc(it.msg)}"` : ''}>${esc(it.label)}</button>`)).join('');
    return `<div class="popover" id="popover" data-pop="context">${html}</div>`;
  }
  function openRowContextMenu(row, x, y) {
    const kind = row.dataset.context;
    let payload = {};
    if (kind === 'rule') payload = { name: row.dataset.name };
    else if (kind === 'profile' || kind === 'connection') payload = { index: Number(row.dataset.index) };
    state.popover = { type: 'context', kind, payload, rect: { left: x, top: y }, placement: 'point' };
    render();
  }

  /* ================= 弹层内容 ================= */
  function columnsMenuHtml(p) {
    const cols = W.TABLE_COLS[p.tableId] || [];
    const st = W.getTable(p.tableId);
    const items = cols.map((c) => `<button type="button" class="menu-item" data-action="toggle-col" data-table="${esc(p.tableId)}" data-key="${esc(c.key)}"><input type="checkbox" tabindex="-1"${st.hidden.includes(c.key) ? '' : ' checked'} readonly>${esc(c.label)}</button>`).join('');
    return `<div class="popover cols-menu" id="popover" data-pop="columns"><div class="menu-title">列显示</div>${items}</div>`;
  }
  function confirmHtml(p) {
    return `<div class="popover" id="popover" data-pop="confirm"><div class="confirm-pop"><div class="confirm-msg">${esc(p.msg)}</div><div class="confirm-actions"><button type="button" class="btn" data-action="close-pop">取消</button><button type="button" class="btn danger" data-action="do" data-do="${esc(p.doAction)}">${esc(p.okLabel || '确认')}</button></div></div></div>`;
  }
  function servicePopoverHtml() {
    const mods = state.modules, run = runningModules();
    const cells = mods.map((m) => {
      const detail = m.enabled ? m.detailOn : m.detailOff;
      return `<div class="service-mod"><div class="service-mod-top"><span class="service-mod-name">${esc(m.cn)}</span>${chip(m.running ? '运行中' : '已关闭', m.running ? 'ok' : 'mute', { sm: true })}</div><div class="service-mod-detail" title="${esc(detail)}">${esc(detail)}</div></div>`;
    }).join('');
    return `<div class="popover service-pop" id="popover" data-pop="service"><div class="service-head"><strong>服务模块</strong><span>运行时间 ${fmtRuntime(state.runtimeSec)}</span><span>白名单 0</span><span>模块 ${run}/${mods.length} 运行中</span></div><div class="service-grid">${cells}</div></div>`;
  }

  /* ================= 规则编辑器 ================= */
  function freshRule(over) {
    return Object.assign({ name: '', comment: '', group: '', customGroup: false, action: 'allow', direction: 'outbound', remoteIps: [], excludeIps: [], ports: [], programs: [], allPrograms: false, editing: null }, over || {});
  }
  function ruleToEditor(rule) {
    const raw = rule.raw || {};
    return freshRule({
      name: rule.name,
      comment: raw.comment || '',
      group: raw.group || '',
      action: raw.action || 'allow',
      direction: raw.direction || 'outbound',
      remoteIps: (raw.remoteIps || []).slice(),
      excludeIps: (raw.excludeIps || []).slice(),
      ports: (raw.ports || []).map((p) => ({ protocol: p.protocol || 'tcp', from: p.from || '', to: p.to || '' })),
      programs: (raw.programs || []).slice(),
      allPrograms: !!raw.allPrograms,
      editing: rule.name
    });
  }
  function openRuleModal(prefill) {
    const over = Object.assign({}, prefill || {});
    const tab = over.tab || 'general';
    delete over.tab;
    state.popover = null;
    state.modal = { type: 'rule', tab, error: null, picker: null, data: freshRule(over) };
    render();
  }
  function validSingleIp(s) {
    if (!s) return false;
    const parts = s.split('/');
    if (parts.length > 2) return false;
    const addr = parts[0], prefix = parts[1];
    if (prefix !== undefined && !/^\d{1,3}$/.test(prefix)) return false;
    if (s.includes(':')) {
      if (!/^[0-9a-fA-F:]+$/.test(addr) || addr.split(':').length < 3) return false;
      if (prefix !== undefined && Number(prefix) > 128) return false;
      return true;
    }
    const m = addr.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (!m) return false;
    for (let i = 1; i <= 4; i++) if (Number(m[i]) > 255) return false;
    if (prefix !== undefined && Number(prefix) > 32) return false;
    return true;
  }
  function validIp(entry) {
    const s = String(entry || '').trim();
    if (!s) return true;
    if (s.includes('-') && !s.includes(':')) {
      const seg = s.split('-');
      if (seg.length !== 2) return false;
      return validSingleIp(seg[0].trim()) && validSingleIp(seg[1].trim());
    }
    return validSingleIp(s);
  }
  function validPortRow(p) {
    const f = String(p.from == null ? '' : p.from).trim(), t = String(p.to == null ? '' : p.to).trim();
    if (!f && !t) return true;
    if (!/^\d{1,5}$/.test(f)) return false;
    const fn = Number(f);
    if (fn < 1 || fn > 65535) return false;
    if (t) {
      if (!/^\d{1,5}$/.test(t)) return false;
      const tn = Number(t);
      if (tn < 1 || tn > 65535 || tn < fn) return false;
    }
    return true;
  }
  function autoRuleName() {
    const d = new Date();
    const base = `策略规则-${d.getFullYear()}${W.pad2(d.getMonth() + 1)}${W.pad2(d.getDate())}-${W.pad2(d.getHours())}${W.pad2(d.getMinutes())}${W.pad2(d.getSeconds())}`;
    let name = base, i = 2;
    while (state.rules.some((r) => r.name === name)) { name = `${base}-${i++}`; }
    return name;
  }
  function buildRule(d, name) {
    const actionLabel = d.action === 'block' ? '阻止' : '允许';
    const dirLabel = d.direction === 'inbound' ? '仅入站' : d.direction === 'both' ? '双向' : '仅出站';
    const ips = d.remoteIps.map((s) => String(s).trim()).filter(Boolean);
    const exIps = d.excludeIps.map((s) => String(s).trim()).filter(Boolean);
    const ports = d.ports
      .filter((p) => String(p.from || '').trim() || String(p.to || '').trim())
      .map((p) => ({ protocol: String(p.protocol || 'tcp').toLowerCase(), from: String(p.from).trim(), to: String(p.to || '').trim() }));
    const ipLabel = ips.length ? ips.join('、') + (exIps.length ? `（排除 ${exIps.join('、')}）` : '') : (exIps.length ? `全部（排除 ${exIps.join('、')}）` : '-');
    const portLabel = ports.length ? ports.map((p) => `${p.protocol.toUpperCase()} ${p.from}${p.to ? '-' + p.to : ''}`).join('、') : '-';
    const allPrograms = !!d.allPrograms;
    const programs = allPrograms ? [] : d.programs.slice();
    return {
      name, type: '策略规则', action: d.action, direction: d.direction, enabled: true, conflicts: '-',
      group: d.group.trim(), actionLabel, dirLabel,
      programsLabel: allPrograms ? '所有软件' : programs.map(baseName).join('、'),
      ipLabel, portLabel,
      raw: { comment: d.comment || '', group: d.group.trim(), action: d.action, direction: d.direction, remoteIps: ips, excludeIps: exIps, ports, programs, allPrograms }
    };
  }
  function saveRule() {
    const m = state.modal;
    if (!m || m.type !== 'rule') return;
    const d = m.data;
    if (!d.allPrograms && d.programs.length === 0) { m.tab = 'programs'; m.error = '至少选择一个程序'; render(); return; }
    if (d.remoteIps.concat(d.excludeIps).some((v) => String(v).trim() && !validIp(v))) { m.tab = 'rules'; m.error = 'IP 格式无效'; render(); return; }
    if (d.ports.some((p) => (String(p.from || '').trim() || String(p.to || '').trim()) && !validPortRow(p))) { m.tab = 'rules'; m.error = '端口范围无效'; render(); return; }
    const name = d.name.trim() || autoRuleName();
    if (state.rules.some((r) => r.name.toLowerCase() === name.toLowerCase() && r.name !== d.editing)) { m.error = '规则名称已存在'; render(); return; }
    const rule = buildRule(d, name);
    if (d.editing) {
      const idx = state.rules.findIndex((r) => r.name === d.editing);
      if (idx >= 0) { rule.enabled = state.rules[idx].enabled; state.rules[idx] = rule; } else state.rules.push(rule);
    } else state.rules.push(rule);
    syncRulesModule();
    state.modal = null;
    state.page = 'rules';
    state.popover = null;
    try { history.replaceState(null, '', '#rules'); } catch (e) { /* noop */ }
    render();
    toast(`规则已保存：${name}`, 'ok');
  }

  function ruleGeneralTab(d) {
    const groups = [...new Set(state.rules.map((r) => r.group).filter((g) => g && g !== '-'))];
    const groupOptions = [{ value: '', label: '无分组' }].concat(groups.map((g) => ({ value: g, label: g })), [{ value: '__new__', label: '新建分组…' }]);
    const currentGroup = d.customGroup ? '__new__' : d.group;
    return `<div class="field-group">
      <div class="field-row"><div class="field-label">规则名称</div><div class="field-ctl"><input id="rm-name" class="input full" type="text" data-model="modal.data.name" value="${esc(d.name)}" placeholder="留空自动生成" maxlength="80" autocomplete="off" spellcheck="false"></div></div>
      <div class="field-row"><div class="field-label">注释</div><div class="field-ctl"><textarea id="rm-comment" class="textarea" data-model="modal.data.comment" placeholder="可选" maxlength="500">${esc(d.comment)}</textarea></div></div>
      <div class="field-row center"><div class="field-label">分组</div><div class="field-ctl inline">
        ${select('modal.data.group', currentGroup, groupOptions, { cls: 'w200', attrs: 'data-effect="rule-group"' })}
        ${d.customGroup ? `<input id="rm-custom-group" class="input w200" type="text" data-model="modal.data.group" value="${esc(d.group)}" placeholder="新分组名称" maxlength="40" autocomplete="off">` : ''}
      </div></div>
    </div>
    <div class="field-group"><div class="field-row center"><div class="field-label">动作</div><div class="field-ctl inline">${select('modal.data.action', d.action, [{ value: 'allow', label: '允许' }, { value: 'block', label: '阻止' }], { cls: 'w300' })}</div></div></div>
    <div class="field-group"><div class="field-row center"><div class="field-label">方向</div><div class="field-ctl inline">${select('modal.data.direction', d.direction, [{ value: 'outbound', label: '仅出站' }, { value: 'inbound', label: '仅入站' }, { value: 'both', label: '双向' }], { cls: 'w300' })}</div></div></div>`;
  }

  function ruleRulesTab(d) {
    const ipRow = (kind, val, i) => {
      const arr = kind === 'exclude' ? 'excludeIps' : 'remoteIps';
      const err = String(val).trim() && !validIp(val) ? '<div class="field-err">IP 格式无效</div>' : '';
      return `<div class="ip-row"><input id="rm-ip-${kind}-${i}" class="input" type="text" data-model="modal.data.${arr}.${i}" value="${esc(val)}" placeholder="IP、CIDR 或起止范围" maxlength="96" autocomplete="off" spellcheck="false">${btn('移除', `data-action="modal-remove-ip" data-kind="${kind}" data-index="${i}"`)}</div>${err}`;
    };
    const portRows = d.ports.map((p, i) => {
      const err = (String(p.from || '').trim() || String(p.to || '').trim()) && !validPortRow(p) ? '<div class="field-err">端口范围无效</div>' : '';
      return `<div class="port-row">${select(`modal.data.ports.${i}.protocol`, p.protocol || 'tcp', [{ value: 'tcp', label: 'TCP' }, { value: 'udp', label: 'UDP' }])}<input id="rm-port-from-${i}" class="input port" type="text" inputmode="numeric" data-model="modal.data.ports.${i}.from" value="${esc(p.from)}" placeholder="端口" maxlength="5" autocomplete="off"><span class="muted">-</span><input id="rm-port-to-${i}" class="input port" type="text" inputmode="numeric" data-model="modal.data.ports.${i}.to" value="${esc(p.to)}" placeholder="到" maxlength="5" autocomplete="off">${btn('移除', `data-action="modal-remove-port" data-index="${i}"`)}</div>${err}`;
    }).join('');
    return `<div class="field-group"><div class="field-row"><div class="field-label">目标 IP</div><div class="field-ctl">
      <div class="inline-actions">${btn('添加 IP', 'data-action="modal-add-ip" data-kind="remote"')}${btn('排除 IP', 'data-action="modal-add-ip" data-kind="exclude"')}${d.remoteIps.length === 0 && d.excludeIps.length === 0 ? '<span class="muted-inline">未限制</span>' : ''}</div>
      ${d.remoteIps.map((v, i) => ipRow('remote', v, i)).join('')}
      ${d.excludeIps.length ? `<div class="field-hint">排除 IP：从目标 IP 范围中剔除这些地址（目标 IP 留空时表示除这些地址外的全部 IP）。</div>${d.excludeIps.map((v, i) => ipRow('exclude', v, i)).join('')}` : ''}
      <div class="field-hint">示例：192.168.1.1/24、192.168.1.10-192.168.1.20、203.0.113.9、2001:db8::1/64；留空表示不限制。</div>
    </div></div></div>
    <div class="field-group"><div class="field-row"><div class="field-label">协议 / 端口</div><div class="field-ctl">
      <div class="inline-actions">${btn('添加端口', 'data-action="modal-add-port"')}${d.ports.length === 0 ? '<span class="muted-inline">未限制</span>' : ''}</div>
      ${portRows}
      <div class="field-hint">示例：TCP 443、TCP 8000-8100、UDP 53；留空表示不限制。</div>
    </div></div></div>`;
  }

  function ruleProgramsTab(d) {
    const tags = (!d.allPrograms && d.programs.length)
      ? `<div class="inline-actions" style="margin-top:8px">${d.programs.map((p, i) => `<button type="button" class="btn tag-btn" data-action="modal-remove-program" data-index="${i}" title="${esc(p)}">${esc(baseName(p))} ×</button>`).join('')}</div>`
      : '';
    const pickRow = d.allPrograms ? '' : `<div class="inline-actions">${btn('选择进程', 'data-action="picker-open"')}${btn('浏览文件…', 'data-action="modal-browse"')}<span class="muted-inline">已选 ${d.programs.length}</span></div>`;
    return `<div class="field-group"><div class="field-row"><div class="field-label">生效软件</div><div class="field-ctl">
      <div class="inline-actions">${checkbox('modal.data.allPrograms', d.allPrograms, '对所有软件生效', { effect: 'all-programs' })}</div>
      ${pickRow}
      ${tags}
      <div class="field-hint">选择这条规则适用的软件，或对所有软件生效。</div>
    </div></div></div>`;
  }

  function renderRuleModalHtml(m) {
    const d = m.data;
    const editing = !!d.editing;
    const programLabel = d.allPrograms ? '全部' : String(d.programs.length);
    const tabs = [['general', '通用'], ['rules', '规则'], ['programs', `程序 (${programLabel})`]];
    let body = '';
    if (m.tab === 'general') body = ruleGeneralTab(d);
    else if (m.tab === 'rules') body = ruleRulesTab(d);
    else body = ruleProgramsTab(d);
    const seg = tabs.map(([id, label]) => `<button type="button" data-action="modal-tab" data-tab="${id}" class="${m.tab === id ? 'active' : ''}">${esc(label)}</button>`).join('');
    return `<div class="modal-backdrop" data-action="modal-backdrop">
      <div class="modal" role="dialog" aria-modal="true" aria-label="${editing ? '编辑规则' : '新建规则'}">
        <div class="modal-head">
          <div class="modal-title">${editing ? '编辑规则' : '新建规则'}</div>
          <button type="button" class="modal-close" data-action="modal-close" title="关闭">×</button>
        </div>
        <div class="modal-body">
          <div class="seg">${seg}</div>
          ${body}
          ${m.error ? `<div class="rule-error">${esc(m.error)}</div>` : ''}
        </div>
        <div class="modal-foot">
          <button type="button" class="btn primary lg" data-action="modal-save">保存规则</button>
          <button type="button" class="btn lg" data-action="modal-reset">重置</button>
          <button type="button" class="btn lg" data-action="modal-close">取消</button>
        </div>
      </div>
    </div>${m.picker ? renderPickerHtml(m) : ''}`;
  }

  function renderPickerHtml(m) {
    const q = (m.picker.search || '').trim().toLowerCase();
    const rows = D.processes.map((p, i) => ({ ...p, idx: i })).filter((p) => !q || `${p.name} ${p.path} ${p.pid}`.toLowerCase().includes(q));
    const body = rows.length
      ? rows.map((p) => `<tr data-action="picker-pick" data-idx="${p.idx}" style="cursor:pointer"><td>${esc(p.name)}</td><td class="cell-mono" title="${esc(p.path)}">${esc(p.path)}</td></tr>`).join('')
      : '<tr><td colspan="2" style="text-align:center;color:var(--text3);height:90px">没有匹配的进程。</td></tr>';
    return `<div class="modal-backdrop top" data-action="picker-backdrop">
      <div class="modal sm" role="dialog" aria-modal="true" aria-label="选择进程">
        <div class="modal-head"><div class="modal-title" style="font-size:15px">选择进程</div><button type="button" class="modal-close" data-action="picker-close" title="关闭">×</button></div>
        <div class="picker-search"><input id="rm-pick-search" class="input" type="text" data-model="modal.picker.search" value="${esc(m.picker.search || '')}" placeholder="搜索进程名或路径" autocomplete="off" spellcheck="false"></div>
        <div class="modal-body" style="padding:0;gap:0"><div class="table-wrap tall" style="max-height:320px"><table class="tbl" style="min-width:0"><colgroup><col style="width:150px"><col></colgroup><thead><tr><th><span class="th-inner"><span>进程</span></span></th><th><span class="th-inner"><span>路径</span></span></th></tr></thead><tbody>${body}</tbody></table></div></div>
        <div class="modal-foot"><button type="button" class="btn lg" data-action="picker-close">取消</button></div>
      </div>
    </div>`;
  }

  function renderOverlays() {
    let html = '';
    const p = state.popover;
    if (p) {
      if (p.type === 'columns') html += columnsMenuHtml(p);
      else if (p.type === 'confirm') html += confirmHtml(p);
      else if (p.type === 'service') html += servicePopoverHtml();
      else if (p.type === 'context') html += contextMenuHtml(p);
    }
    if (state.modal) {
      if (state.modal.type === 'rule') html += renderRuleModalHtml(state.modal);
    }
    return html;
  }

  /* ================= 弹窗与菜单动作 ================= */
  const ModalActions = {
    'modal-open'() { openRuleModal(); },
    'modal-close'() { state.modal = null; render(); },
    'modal-reset'() {
      if (state.modal) { state.modal.data = freshRule(); state.modal.tab = 'general'; state.modal.error = null; state.modal.picker = null; }
      render();
    },
    'modal-save'() { saveRule(); },
    'modal-tab'(el) { if (state.modal) { state.modal.tab = el.dataset.tab; state.modal.error = null; } render(); },
    'modal-add-ip'(el) {
      if (!state.modal) return;
      const d = state.modal.data;
      const kind = el.dataset.kind === 'exclude' ? 'exclude' : 'remote';
      const arr = kind === 'exclude' ? d.excludeIps : d.remoteIps;
      arr.push('');
      render();
      const inp = document.getElementById(`rm-ip-${kind}-${arr.length - 1}`);
      if (inp) inp.focus();
    },
    'modal-remove-ip'(el) {
      if (!state.modal) return;
      const d = state.modal.data;
      const arr = el.dataset.kind === 'exclude' ? d.excludeIps : d.remoteIps;
      arr.splice(Number(el.dataset.index), 1);
      render();
    },
    'modal-add-port'() { if (state.modal) { state.modal.data.ports.push({ protocol: 'tcp', from: '', to: '' }); render(); } },
    'modal-remove-port'(el) { if (state.modal) { state.modal.data.ports.splice(Number(el.dataset.index), 1); render(); } },
    'modal-remove-program'(el) { if (state.modal) { state.modal.data.programs.splice(Number(el.dataset.index), 1); render(); } },
    'picker-open'() { if (state.modal) { state.modal.picker = { search: '' }; render(); } },
    'picker-close'() { if (state.modal) { state.modal.picker = null; render(); } },
    'picker-pick'(el) {
      if (!state.modal) return;
      const p = D.processes[Number(el.dataset.idx)];
      if (p && !state.modal.data.programs.some((x) => x.toLowerCase() === p.path.toLowerCase())) state.modal.data.programs.push(p.path);
      state.modal.picker = null;
      render();
    },
    'modal-browse'() { toast('在线演示不打开本地文件选择器，请使用「选择进程」。', 'info'); },
    'modal-backdrop'(el, e) { if (e && e.target === el) { state.modal = null; render(); } },
    'picker-backdrop'(el, e) { if (e && e.target === el && state.modal) { state.modal.picker = null; render(); } },

    'rule-edit'() {
      const p = state.popover;
      if (!p) return;
      const rule = state.rules.find((r) => r.name === p.payload.name);
      if (!rule) return;
      state.modal = { type: 'rule', tab: 'general', error: null, picker: null, data: ruleToEditor(rule) };
      state.popover = null;
      render();
    },
    'rule-toggle'() {
      const p = state.popover;
      if (!p) return;
      const rule = state.rules.find((r) => r.name === p.payload.name);
      if (!rule) return;
      rule.enabled = !rule.enabled;
      state.popover = null;
      render();
      toast(`已${rule.enabled ? '启用' : '停用'}规则：${rule.name}`, 'ok');
    },
    'rule-delete'() {
      const p = state.popover;
      if (!p) return;
      const name = p.payload.name;
      state.rules = state.rules.filter((r) => r.name !== name);
      syncRulesModule();
      state.popover = null;
      render();
      toast(`已删除规则：${name}`, 'ok');
    },
    'profile-allow'() {
      const p = state.popover;
      if (!p) return;
      const prof = state.profiles[p.payload.index];
      if (!prof) return;
      prof.status = '已允许';
      state.popover = null;
      render();
      toast(`已允许 ${prof.program} 联网（演示）`, 'ok');
    },
    'profile-block'() {
      const p = state.popover;
      if (!p) return;
      const prof = state.profiles[p.payload.index];
      if (!prof) return;
      prof.status = '被禁止';
      state.popover = null;
      render();
      toast(`已禁止 ${prof.program} 联网（演示）`, 'warn');
    },
    'profile-add-rule'() {
      const p = state.popover;
      if (!p) return;
      const prof = state.profiles[p.payload.index];
      state.popover = null;
      if (prof) openRuleModal({ action: 'block', programs: [prof.path], tab: 'programs' });
    },
    'conn-add-rule'() {
      const p = state.popover;
      if (!p) return;
      const r = state.connections[p.payload.index];
      state.popover = null;
      if (!r) return;
      let host = r.remote || '', port = '';
      if (host.startsWith('[')) {
        const i = host.lastIndexOf(']:');
        if (i > 0) { port = host.slice(i + 2); host = host.slice(1, i); }
      } else {
        const i = host.lastIndexOf(':');
        if (i > 0) { port = host.slice(i + 1); host = host.slice(0, i); }
      }
      const isProtected = (r.path || '').startsWith('（');
      openRuleModal({
        action: 'block',
        programs: isProtected || !r.path ? [] : [r.path],
        remoteIps: host && host !== '0.0.0.0' ? [host] : [],
        ports: port && port !== '0' ? [{ protocol: 'tcp', from: port, to: '' }] : [],
        tab: 'general'
      });
    },
    'ctx-toast'(el) {
      state.popover = null;
      render();
      toast(el.dataset.msg || '在线演示不执行该操作。', 'info');
    }
  };

  window.renderOverlays = renderOverlays;
  window.openRowContextMenu = openRowContextMenu;
  window.ModalActions = ModalActions;
  window.openRuleModal = openRuleModal;
})();
