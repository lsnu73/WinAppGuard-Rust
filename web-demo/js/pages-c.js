/* WinAppGuard-Rust 界面演示 · 页面：IDS、网络检测、事件链、健康度、设置 */
(function () {
  'use strict';
  const W = window.WAG;
  const { state, esc, chip, btn, textInput, select, checkbox, radio, stats, table, cellTitle, colsBtn, confirmBtn, headActions, kvRow, setRow, kvPlain, panelHeadTabs, toast, render, fmtRuntime, runningModules } = W;

  /* ================= IDS ================= */
  function idsAlertCols() {
    return [
      { key: 'time', label: '时间', width: 160 }, { key: 'rule', label: '规则', width: 190 }, { key: 'severity', label: '级别', width: 90 },
      { key: 'process', label: '进程', width: 140 }, { key: 'target', label: '目标', width: 170 }, { key: 'evidence', label: '证据' }
    ];
  }
  function idsSuppCols() {
    return [
      { key: 'rule', label: '规则', width: 190 }, { key: 'process', label: '进程', width: 160 }, { key: 'target', label: '目标', width: 180 },
      { key: 'reason', label: '原因', width: 220 }, { key: 'duration', label: '期限', width: 100 }
    ];
  }
  window.renderIds = function renderIds() {
    const v = state.view.ids;
    const strip = stats([
      { label: '状态', value: v.enabled ? '已启用' : '未启用', tone: v.enabled ? 'ok' : 'warn' },
      { label: '采集', value: v.enabled ? '采集中' : '未采集', tone: v.enabled ? 'ok' : 'warn' },
      { label: '敏感度', value: v.sensitivity },
      { label: '流数量', value: '0' },
      { label: '事件 / 丢失', value: '0 / 0' },
      { label: '告警（新/总）', value: '0 / 0' },
      { label: '抑制数', value: '0' },
      { label: 'IOC', value: '未加载' },
      { label: 'IOC 匹配 / 坏行', value: '0 / 0' },
      { label: 'IOC 来源时间', value: '-', full: true }
    ]);
    const ioc = `<section class="panel ioc-panel">
      <div class="panel-head"><div class="panel-title">IOC 数据缺失</div></div>
      <div class="panel-body">
        <div class="ioc-msg">未找到 ThreatFox IOC 数据文件：C:\\ProgramData\\WinAppGuard\\threatfox\\full.csv</div>
        <div class="ioc-desc">程序不会自动下载 IOC 文件；请打开下载页面导出 full.csv，或选择已下载的 CSV 文件导入。</div>
        <div class="inline-actions">${btn('打开 ThreatFox 下载页面', 'data-action="info-toast" data-msg="在线演示不打开外部链接。"')}${btn('选择已下载的 CSV 文件', 'data-action="info-toast" data-msg="在线演示不读取本地文件。"', 'primary')}</div>
        <div class="ioc-path">目标路径: C:\\ProgramData\\WinAppGuard\\threatfox\\full.csv</div>
      </div>
    </section>`;
    const checks = v.checks;
    const settings = `<section class="panel">
      <div class="panel-head"><div class="panel-title">检测设置</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 1fr 1fr">
        <div class="form-item first-col"><span class="fg-label">启用 IDS</span><span class="fg-ctl">${checkbox('view.ids.enabled', v.enabled, '启用', { effect: 'ids-enabled' })}</span></div>
        <div class="form-item"><span class="fg-label">敏感度</span><span class="fg-ctl">${select('view.ids.sensitivity', v.sensitivity, ['标准', '保守'], { attrs: 'data-effect="save-note"' })}</span></div>
        <div class="form-item"><span class="fg-label">保留</span><span class="fg-ctl">${select('view.ids.retention', v.retention, [{ value: '7', label: '7 天' }, { value: '14', label: '14 天' }, { value: '30', label: '30 天' }, { value: '90', label: '90 天' }], { attrs: 'data-effect="save-note"' })}</span></div>
        <div class="form-item full bordered-top first-col"><span class="fg-label">检测项</span><span class="fg-ctl">
          ${checkbox('view.ids.checks.beaconing', checks.beaconing, 'Beaconing 检测', { effect: 'save-note' })}
          ${checkbox('view.ids.checks.scan', checks.scan, '扫描检测', { effect: 'save-note' })}
          ${checkbox('view.ids.checks.lateral', checks.lateral, '横向移动检测', { effect: 'save-note' })}
          ${checkbox('view.ids.checks.dns', checks.dns, 'DNS 检测', { effect: 'save-note' })}
          ${checkbox('view.ids.checks.ioc', checks.ioc, 'IOC 检测', { effect: 'save-note' })}
        </span></div>
        <div class="form-item full bordered-top first-col"><span class="fg-label">IOC 最低置信度</span><span class="fg-ctl">
          ${select('view.ids.minConf', v.minConf, ['50', '60', '70', '75', '85', '90', '95'], { attrs: 'data-effect="save-note"' })}
          <span class="toolbar-note">条数 0</span>
        </span></div>
      </div>
    </section>`;
    const isAlerts = state.idsTab === 'alerts';
    const actions = `${isAlerts ? '<span class="head-count">新 0 / 总 0</span>' : ''}${btn('全部已读', 'data-action="info-toast" data-msg="暂无未读告警（演示）。"')}${isAlerts ? confirmBtn('清空', 'clear-ids', '确认清空全部 IDS 告警？', '确认清空', 'danger') : ''}${colsBtn(isAlerts ? 'ids-alerts' : 'ids-supp')}`;
    const head = `<div class="panel-head">${panelHeadTabs([['alerts', 'IDS 告警'], ['suppressions', '抑制规则']], state.idsTab, 'ids-tab', actions)}</div>`;
    let body;
    if (isAlerts) {
      const toolbar = `<div class="panel-toolbar">
        ${textInput({ id: 'ids-search', model: 'view.ids.search', value: v.search, placeholder: '搜索规则、进程、目标、证据或...', cls: 'search wide' })}
        ${checkbox('view.ids.onlyUnread', v.onlyUnread, '只看未读', { effect: 'save-note' })}
        <span class="toolbar-label">临时封禁分钟</span>
        <input id="ids-ban-min" class="input" type="text" inputmode="numeric" data-model="view.ids.banMinutes" value="${esc(v.banMinutes)}" style="width:56px" maxlength="5" autocomplete="off">
      </div>`;
      body = `${toolbar}${table('ids-alerts', idsAlertCols(), [], { empty: '暂无 IDS 告警。', tall: true, height: 220, minWidth: 1000 })}`;
    } else {
      body = table('ids-supp', idsSuppCols(), [], { empty: '暂无抑制规则。', tall: true, height: 220, minWidth: 900 });
    }
    return `<div class="stack">${strip}${ioc}${settings}<section class="panel">${head}${body}</section></div>`;
  };

  /* ================= 网络检测 ================= */
  function netAlertCols() {
    return [
      { key: 'time', label: '时间', width: 160 }, { key: 'rule', label: '规则', width: 200 }, { key: 'category', label: '分类', width: 100 },
      { key: 'severity', label: '级别', width: 80 }, { key: 'src', label: '来源', width: 160 }, { key: 'target', label: '目标', width: 170 }, { key: 'evidence', label: '证据' }
    ];
  }
  function netBlockCols() {
    return [
      { key: 'target', label: '封禁目标', width: 200 }, { key: 'kind', label: '类型', width: 100 }, { key: 'created', label: '创建时间', width: 170 },
      { key: 'expires', label: '到期时间', width: 170 }, { key: 'reason', label: '原因' }
    ];
  }
  window.renderNetDetect = function renderNetDetect() {
    const v = state.view.netdetect;
    const strip = stats([
      { label: '状态', value: v.enabled ? '已启用' : '未启用', tone: v.enabled ? 'ok' : 'warn' },
      { label: '引擎', value: v.enabled ? '运行中' : '停止' },
      { label: 'Suricata / 规则版本', value: '- / -' },
      { label: '规则数', value: `0（${v.profile}）` },
      { label: '事件 / 丢失', value: '0 / 0' },
      { label: '告警（新/总）', value: '0 / 0' },
      { label: '活动封禁', value: '0' },
      { label: '捕获网卡', value: v.nic },
      { label: 'EVE', value: '-' }
    ]);
    const c = v.categories;
    const settings = `<section class="panel">
      <div class="panel-head"><div class="panel-title">检测设置</div></div>
      <div class="form-grid" style="grid-template-columns:1.5fr 1fr 1fr 1fr">
        <div class="form-item first-col"><span class="fg-label">启用网络检测</span><span class="fg-ctl">${checkbox('view.netdetect.enabled', v.enabled, '启用', { effect: 'netdetect-enabled' })}${checkbox('view.netdetect.notify', v.notify, '弹窗通知', { effect: 'save-note' })}</span></div>
        <div class="form-item"><span class="fg-label">档位</span><span class="fg-ctl">${select('view.netdetect.profile', v.profile, ['精选', '标准', '全量'], { attrs: 'data-effect="save-note"' })}</span></div>
        <div class="form-item"><span class="fg-label">保留</span><span class="fg-ctl">${select('view.netdetect.retention', v.retention, [{ value: '7', label: '7 天' }, { value: '14', label: '14 天' }, { value: '30', label: '30 天' }, { value: '90', label: '90 天' }], { attrs: 'data-effect="save-note"' })}</span></div>
        <div class="form-item"><span class="fg-label">监听网卡</span><span class="fg-ctl">${select('view.netdetect.nic', v.nic, ['自动选择', '以太网', 'WLAN', 'singbox_tun'], { attrs: 'data-effect="save-note"' })}</span></div>
        <div class="form-item full bordered-top first-col"><span class="fg-label">规则分类</span><span class="fg-ctl">
          ${checkbox('view.netdetect.categories.malware', c.malware, '恶意软件', { effect: 'save-note' })}
          ${checkbox('view.netdetect.categories.exploit', c.exploit, '漏洞利用', { effect: 'save-note' })}
          ${checkbox('view.netdetect.categories.dns', c.dns, 'DNS', { effect: 'save-note' })}
          ${checkbox('view.netdetect.categories.ja3', c.ja3, 'JA3', { effect: 'save-note' })}
          ${checkbox('view.netdetect.categories.mining', c.mining, '挖矿', { effect: 'save-note' })}
          ${checkbox('view.netdetect.categories.phish', c.phish, '钓鱼', { effect: 'save-note' })}
          ${checkbox('view.netdetect.categories.web', c.web, 'Web 客户端', { effect: 'save-note' })}
          ${checkbox('view.netdetect.categories.other', c.other, '其他', { effect: 'save-note' })}
        </span></div>
      </div>
    </section>`;
    const isAlerts = state.netdetectTab === 'alerts';
    const actions = `${isAlerts ? '<span class="head-count">新 0 / 总 0</span>' : ''}<button type="button" class="btn" disabled>标记已读</button>${btn('全部已读', 'data-action="info-toast" data-msg="暂无未读告警（演示）。"')}${isAlerts ? confirmBtn('清空', 'clear-netdetect', '确认清空全部网络检测告警？', '确认清空', 'danger') : ''}${colsBtn(isAlerts ? 'net-alerts' : 'net-blocks')}`;
    const head = `<div class="panel-head">${panelHeadTabs([['alerts', '网络检测告警'], ['blocks', '封禁列表']], state.netdetectTab, 'netdetect-tab', actions)}</div>`;
    let body;
    if (isAlerts) {
      const toolbar1 = `<div class="panel-toolbar">
        ${textInput({ id: 'net-search', model: 'view.netdetect.search', value: v.search, placeholder: '搜索规则、协议、地址、进程或...', cls: 'search wide' })}
        <span class="toolbar-label">置信度</span>
        ${select('view.netdetect.conf', v.conf, [{ value: '', label: '全部' }, { value: 'high', label: '高' }, { value: 'medium', label: '中' }, { value: 'low', label: '低' }])}
        <span class="toolbar-label">分类</span>
        ${select('view.netdetect.category', v.category, [{ value: '', label: '全部' }, { value: 'malware', label: '恶意软件' }, { value: 'exploit', label: '漏洞利用' }, { value: 'dns', label: 'DNS' }, { value: 'mining', label: '挖矿' }, { value: 'phish', label: '钓鱼' }, { value: 'web', label: 'Web 客户端' }, { value: 'other', label: '其他' }])}
      </div>`;
      const toolbar2 = `<div class="panel-toolbar">
        ${textInput({ id: 'net-ban-target', model: 'view.netdetect.banTarget', value: v.banTarget, placeholder: '封禁目标（留空则从选中告警推断）', cls: 'search wide' })}
        ${select('view.netdetect.banMode', v.banMode, [{ value: 'IP:端口', label: 'IP:端口' }, { value: 'IP', label: 'IP' }, { value: 'domain', label: '域名' }])}
        <input id="net-ban-min" class="input" type="text" inputmode="numeric" data-model="view.netdetect.banMinutes" value="${esc(v.banMinutes)}" style="width:56px" maxlength="5" autocomplete="off">
        <span class="toolbar-label">分钟</span>
        <button type="button" class="btn danger" disabled>执行封禁</button>
      </div>`;
      body = `${toolbar1}${toolbar2}${table('net-alerts', netAlertCols(), [], { empty: '暂无网络检测告警。', tall: true, height: 200, minWidth: 1050 })}`;
    } else {
      body = table('net-blocks', netBlockCols(), [], { empty: '当前没有封禁目标。', tall: true, height: 200, minWidth: 900 });
    }
    return `<div class="stack">${strip}${settings}<section class="panel">${head}${body}</section></div>`;
  };

  /* ================= 事件链 ================= */
  function incidentCols() {
    return [
      { key: 'title', label: '标题', width: 260 }, { key: 'story', label: 'Story', width: 140 }, { key: 'status', label: '状态', width: 100 },
      { key: 'confidence', label: '置信度', width: 100 }, { key: 'nodes', label: '节点数', width: 90, align: 'right' }, { key: 'updated', label: '最近更新' }
    ];
  }
  window.renderIncidents = function renderIncidents() {
    const v = state.view.incidents;
    const s = v.stories;
    const strip = stats([
      { label: '状态', value: v.enabled ? '已启用' : '未启用', tone: v.enabled ? 'ok' : 'warn' },
      { label: '活动事件链', value: '0' },
      { label: '进程数', value: '385' },
      { label: '待处理', value: '0' },
      { label: 'Story 触发', value: '0' },
      { label: '总线发布 / 丢弃', value: '4041 / 0' },
      { label: '候选 / 未归属', value: '4 / 0' },
      { label: '待处理丢弃 / 截断', value: '0 / 0' }
    ]);
    const settings = `<section class="panel">
      <div class="panel-head"><div class="panel-title">事件链设置</div></div>
      <div class="form-grid" style="grid-template-columns:1fr 2fr">
        <div class="form-item first-col"><span class="fg-label">启用事件链</span><span class="fg-ctl">${checkbox('view.incidents.enabled', v.enabled, '启用', { effect: 'incidents-enabled' })}</span></div>
        <div class="form-item"><span class="fg-label">启用的 Story</span><span class="fg-ctl">
          ${checkbox('view.incidents.stories.script', s.script, '脚本投递', { effect: 'save-note' })}
          ${checkbox('view.incidents.stories.lolbin', s.lolbin, 'LOLBin C2', { effect: 'save-note' })}
          ${checkbox('view.incidents.stories.bypass', s.bypass, '阻断规避', { effect: 'save-note' })}
        </span></div>
      </div>
    </section>`;
    const toolbar = `<div class="panel-toolbar">
      <span class="toolbar-label">状态</span>
      ${select('view.incidents.status', v.status, [{ value: '', label: '全部' }, { value: 'active', label: '活动' }, { value: 'closed', label: '已结束' }])}
      <span class="toolbar-label">Story</span>
      ${select('view.incidents.story', v.story, [{ value: '', label: '全部' }, { value: 'script', label: '脚本投递' }, { value: 'lolbin', label: 'LOLBin C2' }, { value: 'bypass', label: '阻断规避' }])}
      <span class="toolbar-label">最低置信度</span>
      ${select('view.incidents.minConf', v.minConf, [{ value: '', label: '全部' }, { value: 'high', label: '高' }, { value: 'medium', label: '中' }, { value: 'low', label: '低' }])}
      ${textInput({ id: 'incidents-search', model: 'view.incidents.search', value: v.search, placeholder: '按标题搜索', cls: 'search' })}
    </div>`;
    const head = `<div class="panel-head"><div class="panel-title">事件链列表</div>${headActions(`<span class="head-count">0</span>${colsBtn('incidents')}`)}</div>`;
    return `<div class="stack">${strip}${settings}<section class="panel">${head}${toolbar}${table('incidents', incidentCols(), [], { empty: '暂无事件链。', minWidth: 900 })}</section></div>`;
  };

  /* ================= 健康度 ================= */
  function moduleCols() {
    return [
      { key: 'name', label: '模块', width: 155, sort: (r) => r.name, cell: (r) => cellTitle(r.name) },
      { key: 'cn', label: '中文名称', width: 155, sort: (r) => r.cn, cell: (r) => cellTitle(r.cn) },
      { key: 'state', label: '状态', width: 110, sort: (r) => (r.running ? 1 : 0), cell: (r) => chip(r.running ? '运行中' : '已关闭', r.running ? 'ok' : 'mute') },
      { key: 'toggle', label: '开关', width: 84, sort: (r) => (r.toggleable ? 1 : 0), cell: (r) => (r.toggleable ? `<button type="button" class="btn" data-action="toggle-module" data-module="${esc(r.name)}">${r.enabled ? '关闭' : '启用'}</button>` : '<span class="cell-muted">—</span>') },
      { key: 'restarts', label: '重启', width: 72, align: 'right', sort: (r) => r.restarts, cell: (r) => esc(String(r.restarts)) },
      { key: 'detail', label: '详情', sort: (r) => (r.enabled ? r.detailOn : r.detailOff).toLowerCase(), cell: (r) => cellTitle(r.enabled ? r.detailOn : r.detailOff) }
    ];
  }
  window.renderHealth = function renderHealth() {
    const cards = `<div class="cards-3">
      <div class="kv-card"><div class="kv-card-head">进程监控</div>
        ${kvRow('运行状态', chip('运行中', 'ok'))}
        ${kvRow('进程表条目', '257')}
        ${kvRow('事件数', '5299')}
        ${kvRow('丢失数', '0')}
        ${kvRow('LOLBin 命中', '4')}
      </div>
      <div class="kv-card"><div class="kv-card-head">DNS 绕过与 TTL</div>
        ${kvRow('独立监控', chip(state.lan.dnsMonitor ? '运行中' : '未启用', state.lan.dnsMonitor ? 'ok' : 'warn'))}
        ${kvRow('采集', state.lan.dnsMonitor ? '是' : '否')}
        ${kvRow('绕过次数', '0')}
        ${kvRow('TTL 域名', '0')}
        ${kvRow('短/可疑 TTL', '0/0')}
      </div>
      <div class="kv-card"><div class="kv-card-head">检测摘要</div>
        ${kvRow('IDS 新告警', '0')}
        ${kvRow('网络告警', '0')}
        ${kvRow('活动事件链', '0')}
        ${kvRow('运行时间', `<span data-runtime>${fmtRuntime(state.runtimeSec)}</span>`)}
      </div>
    </div>`;
    const mods = state.modules;
    const head = `<div class="panel-head"><div class="panel-title">功能总控</div>${headActions(`<span class="head-count">${runningModules()}/${mods.length} 运行中</span>${colsBtn('modules')}`)}</div>`;
    return `<div class="stack">${cards}<section class="panel">${head}${table('modules', moduleCols(), mods, { empty: '暂无模块。', tall: true, height: 440, minWidth: 1000 })}</section></div>`;
  };

  /* ================= 设置 ================= */
  window.renderSettings = function renderSettings() {
    const left = `<section class="panel">
        <div class="panel-head"><div class="panel-title">常规</div></div>
        ${setRow('语言', radio('language', 'zh', 'language', state.language === 'zh', '简体中文', 'language') + radio('language', 'en', 'language', state.language === 'en', 'English', 'language'))}
        ${setRow('主题', radio('themeMode', 'system', 'themeMode', state.themeMode === 'system', '跟随系统', 'theme') + radio('themeMode', 'light', 'themeMode', state.themeMode === 'light', '浅色（白色）', 'theme') + radio('themeMode', 'dark', 'themeMode', state.themeMode === 'dark', '深色（黑色）', 'theme'))}
        ${setRow('开机自启', checkbox('autostart', state.autostart, state.autostart ? '已开启（当前用户登录后自动启动）' : '未开启（当前用户登录后不会自动启动）', { effect: 'setting-saved' }))}
      </section>
      <section class="panel">
        <div class="panel-head"><div class="panel-title">网络与隐私</div></div>
        ${setRow('IP 地理位置与归属', checkbox('ipGeo', state.ipGeo, '启用 IP 地理位置与归属查询', { effect: 'setting-saved' }))}
      </section>
      <section class="panel">
        <div class="panel-head"><div class="panel-title">受保护模式</div></div>
        <div class="kv-row"><span class="kv-key">本地受保护模式</span><span class="kv-val">${chip('已配置', 'ok')}</span></div>
        <div class="kv-row"><span class="kv-key">本地请求签名器</span><span class="kv-val">${chip('可用（所有请求将自动签名）', 'ok')}</span></div>
        <div class="kv-row"><span class="kv-key">服务端受保护模式</span><span class="kv-val">${chip('已启用', 'ok')}</span></div>
      </section>`;
    const right = `<section class="panel">
        <div class="panel-head"><div class="panel-title">数据目录</div></div>
        ${kvPlain('服务数据目录', 'C:\\ProgramData\\WinAppGuard', 'plain')}
        ${kvPlain('界面数据目录', 'C:\\Users\\user\\AppData\\Local\\WinAppGuard', 'plain')}
        ${kvPlain('界面设置文件', 'C:\\Users\\user\\AppData\\Local\\WinAppGuard\\settings.json', 'plain')}
      </section>
      <section class="panel">
        <div class="panel-head"><div class="panel-title">测试数据清理</div></div>
        <div class="panel-desc">删除测试期间产生的规则、日志、事件、统计、告警、程序画像、导出和诊断数据。保留界面设置与受保护模式密钥。</div>
        <div class="panel-action">${confirmBtn('删除软件产生的数据', 'delete-test-data', '确认删除软件产生的测试数据？界面设置与受保护模式密钥会被保留。', '确认删除', 'danger')}</div>
      </section>
      <section class="panel">
        <div class="panel-head"><div class="panel-title">关于</div>${headActions(chip('v0.1.0', 'mute', { noDot: true }))}</div>
        <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;align-items:flex-start">
          <div class="about-line">ui 0.1.0 · 协议版本 5 · rules rev 0</div>
          <button type="button" class="btn" data-action="check-update"${state.updating ? ' disabled' : ''}>${state.updating ? '检查中…' : '检查更新'}</button>
          <div class="about-line muted">检查新版本并在下载后运行安装包升级。</div>
        </div>
      </section>`;
    return `<div class="cols-2"><div class="col-stack">${left}</div><div class="col-stack">${right}</div></div>`;
  };

  if (typeof window.PageActionsB === 'undefined') window.PageActionsB = {};
  Object.assign(window.PageActionsB, {
    'ids-tab'(el) { state.idsTab = el.dataset.tab; render(); },
    'netdetect-tab'(el) { state.netdetectTab = el.dataset.tab; render(); },
    'toggle-module'(el) {
      const m = state.modules.find((x) => x.name === el.dataset.module);
      if (!m) return;
      m.enabled = !m.enabled;
      m.running = m.enabled;
      if (m.name === 'ids') state.view.ids.enabled = m.enabled;
      else if (m.name === 'network') state.view.netdetect.enabled = m.enabled;
      else if (m.name === 'antiscan') state.antiscan.enabled = m.enabled;
      else if (m.name === 'lan') state.lan.enabled = m.enabled;
      else if (m.name === 'dns-monitor') state.lan.dnsMonitor = m.enabled;
      else if (m.name === 'audit') state.view.logs.enabled = m.enabled;
      else if (m.name === 'dns') state.view.dns.enabled = m.enabled;
      else if (m.name === 'traffic') state.view.traffic.capture = m.enabled;
      else if (m.name === 'incidents') state.view.incidents.enabled = m.enabled;
      render();
      toast(`${m.enabled ? '已开启' : '已关闭'}${m.cn}`, m.enabled ? 'ok' : 'warn');
    },
    'check-update'() {
      if (state.updating) return;
      state.updating = true;
      render();
      setTimeout(() => {
        state.updating = false;
        render();
        toast('当前已是最新版本（v0.1.0）', 'ok');
      }, 800);
    }
  });
})();
