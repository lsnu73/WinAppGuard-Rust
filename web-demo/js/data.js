/* WinAppGuard-Rust 界面演示 · 示例数据（全部为前端 mock，不连接真实服务） */
window.DEMO_DATA = {
  connections: [
    { process: 'svchost.exe', pid: 5360, local: '192.168.100.57:60093', remote: '20.190.151.7:443', state: '已建立', sig: '已签名', path: 'C:\\Windows\\System32\\svchost.exe' },
    { process: 'svchost.exe', pid: 5360, local: '192.168.100.57:60102', remote: '52.114.75.30:443', state: '已建立', sig: '已签名', path: 'C:\\Windows\\System32\\svchost.exe' },
    { process: 'WeChat.exe', pid: 5436, local: '[240e:460:8c0:3aa9:81ea:3f5c:2b1d:9c04]:52341', remote: '[240e:3b0:4a20::2f5c]:443', state: '已建立', sig: '已签名', path: 'C:\\Program Files\\Tencent\\WeChat\\WeChat.exe' },
    { process: 'WeChat.exe', pid: 25124, local: '192.168.100.57:58080', remote: '101.91.37.42:443', state: '已建立', sig: '未签名', path: 'C:\\Program Files\\Tencent\\WeChat\\WeChat.exe' },
    { process: 'WeChat.exe', pid: 25124, local: '192.168.100.57:58080', remote: '183.3.226.35:8080', state: '已建立', sig: '未签名', path: 'C:\\Program Files\\Tencent\\WeChat\\WeChat.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '192.168.100.57:49570', remote: '104.18.32.115:443', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '192.168.100.57:50198', remote: '140.82.112.4:443', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '192.168.100.57:52110', remote: '20.205.243.166:443', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '192.168.100.57:52130', remote: '13.107.42.12:443', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '192.168.100.57:53091', remote: '40.126.32.65:443', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '192.168.100.57:56023', remote: '3.33.130.190:443', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '192.168.100.57:57953', remote: '34.107.221.82:443', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe' },
    { process: 'Qoder CN.exe', pid: 7364, local: '127.0.0.1:52110', remote: '127.0.0.1:7890', state: '已建立', sig: '未签名', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe', loopback: true },
    { process: 'svchost.exe', pid: 1840, local: '127.0.0.1:49670', remote: '127.0.0.1:49671', state: '已建立', sig: '已签名', path: 'C:\\Windows\\System32\\svchost.exe', loopback: true },
    { process: 'svchost.exe', pid: 1284, local: '0.0.0.0:135', remote: '0.0.0.0:0', state: '监听', sig: '已签名', path: 'C:\\Windows\\System32\\svchost.exe', listening: true },
    { process: '（系统/受保护进程）', pid: 4, local: '0.0.0.0:445', remote: '0.0.0.0:0', state: '监听', sig: '无法检查', path: '（系统/受保护进程）', listening: true, protectedSig: true },
    { process: 'msedge.exe', pid: 9024, local: '192.168.100.57:61234', remote: '52.168.117.170:443', state: '已结束', sig: '已签名', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', closed: true }
  ],

  profiles: [
    { status: '等待审批', program: 'msedge.exe', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', lastBlock: '2026-12-26 19:29:12', blockCount: 1, firstSeen: '2026-12-26 19:10:04', lastRun: '2026-12-26 19:28:55', runSecs: 31, group: '-', child: 'msedge.exe', port: '-', domain: '-' },
    { status: '等待审批', program: 'ImeService.exe', path: 'C:\\Program Files\\Doubao\\ImeService.exe', lastBlock: '2026-12-26 19:29:36', blockCount: 1, firstSeen: '2026-12-26 19:20:11', lastRun: '2026-12-26 19:29:36', runSecs: 1, group: '-', child: 'parfait_crash_handler.exe', port: '-', domain: '-' },
    { status: '等待审批', program: 'WeChat.exe', path: 'C:\\Program Files\\Tencent\\WeChat\\WeChat.exe', lastBlock: '2026-12-26 19:29:22', blockCount: 1, firstSeen: '2026-12-26 19:21:40', lastRun: '2026-12-26 19:29:21', runSecs: 1, group: '-', child: '-', port: 443, domain: '-' },
    { status: '等待审批', program: 'powershell.exe', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', lastBlock: '2026-12-26 19:28:47', blockCount: 1, firstSeen: '2026-12-26 19:22:05', lastRun: '2026-12-26 19:28:44', runSecs: 19, group: '-', child: '-', port: 443, domain: '-' }
  ],

  trafficPrograms: [
    { process: 'Qoder CN.exe', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe', up: '9.3 MB', down: '1.3 MB', total: '10.7 MB', last: '2026-12-26 19:29:41' },
    { process: '未知程序', path: '（无法获取）', up: '0 B', down: '563.3 KB', total: '563.3 KB', last: '2026-12-26 19:29:38' },
    { process: 'nano.exe', path: 'C:\\Program Files\\Nano\\nano.exe', up: '173.2 KB', down: '186.5 KB', total: '359.7 KB', last: '2026-12-26 19:29:35' },
    { process: 'svchost.exe', path: 'C:\\Windows\\System32\\svchost.exe', up: '21.6 KB', down: '148.2 KB', total: '169.8 KB', last: '2026-12-26 19:29:40' },
    { process: 'WeChat.exe', path: 'C:\\Program Files\\Tencent\\WeChat\\WeChat.exe', up: '96.4 KB', down: '1.9 MB', total: '2.0 MB', last: '2026-12-26 19:29:39' },
    { process: 'msedge.exe', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', up: '44.1 KB', down: '812.6 KB', total: '856.7 KB', last: '2026-12-26 19:29:30' },
    { process: 'ImeService.exe', path: 'C:\\Program Files\\Doubao\\ImeService.exe', up: '8.7 KB', down: '36.2 KB', total: '44.9 KB', last: '2026-12-26 19:29:37' },
    { process: 'cloudmusic.exe', path: 'C:\\Program Files\\NetEase\\CloudMusic\\cloudmusic.exe', up: '0 B', down: '24.8 KB', total: '24.8 KB', last: '2026-12-26 19:29:12' },
    { process: 'explorer.exe', path: 'C:\\Windows\\explorer.exe', up: '12.3 KB', down: '0 B', total: '12.3 KB', last: '2026-12-26 19:28:58' },
    { process: 'SearchHost.exe', path: 'C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SearchHost.exe', up: '0 B', down: '6.1 KB', total: '6.1 KB', last: '2026-12-26 19:29:02' },
    { process: 'ctfmon.exe', path: 'C:\\Windows\\System32\\ctfmon.exe', up: '1.9 KB', down: '0 B', total: '1.9 KB', last: '2026-12-26 19:28:50' },
    { process: 'System', path: '（无法获取）', up: '0 B', down: '1.2 KB', total: '1.2 KB', last: '2026-12-26 19:28:44' }
  ],

  trafficNics: [
    { device: '\\Device\\NPF_{A1B2C3D4-5E6F-4A7B-8C9D-0E1F2A3B4C5D}', name: 'VMware Network Adapter VMnet8', status: '运行中', up: '7.2 KB', down: '2.6 KB', tcp: 0, udp: 124, recv: 124, loss: 0, err: '-' },
    { device: '\\Device\\NPF_{B2C3D4E5-6F7A-4B8C-9D0E-1F2A3B4C5D6E}', name: 'WAN Miniport (IP)', status: '运行中', up: '0 B', down: '0 B', tcp: 0, udp: 0, recv: 0, loss: 0, err: '-' },
    { device: '\\Device\\NPF_{C3D4E5F6-7A8B-4C9D-0E1F-2A3B4C5D6E7F}', name: 'VMware Network Adapter VMnet1', status: '运行中', up: '7.2 KB', down: '2.6 KB', tcp: 0, udp: 124, recv: 124, loss: 0, err: '-' },
    { device: '\\Device\\NPF_{D4E5F6A7-8B9C-4D0E-1F2A-3B4C5D6E7F80}', name: '以太网', status: '运行中', up: '1.8 KB', down: '202 B', tcp: 0, udp: 0, recv: 0, loss: 0, err: '-' },
    { device: '\\Device\\NPF_{E5F6A7B8-9C0D-4E1F-2A3B-4C5D6E7F8091}', name: 'WLAN', status: '运行中', up: '0 B', down: '0 B', tcp: 0, udp: 0, recv: 0, loss: 0, err: '-' },
    { device: '\\Device\\NPF_{F6A7B8C9-0D1E-4F2A-3B4C-5D6E7F8091A2}', name: 'singbox_tun', status: '运行中', up: '142.6 KB', down: '3.1 MB', tcp: 0, udp: 0, recv: 0, loss: 0, err: '-' }
  ],

  auditLogs: [
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '52.131.163.60:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '89.231.21.117:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '67.232.225.106:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '54.20.227.106:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '39.78.188.60:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '36.78.188.60:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '20.232.225.106:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '65.232.225.106:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '66.232.225.106:47873', domain: '-' },
    { time: '2026-12-26 19:29:36', type: '拦截', process: 'imeservice.exe', remote: '142.159.232.124:47873', domain: '-' },
    { time: '2026-12-26 19:29:20', type: '连接', process: 'svchost.exe', remote: '20.190.151.7:443', domain: '-' },
    { time: '2026-12-26 19:29:18', type: '连接', process: 'msedge.exe', remote: '52.168.117.170:443', domain: '-' },
    { time: '2026-12-26 19:29:12', type: '域名', process: 'svchost.exe', remote: '-', domain: 'www.msftconnecttest.com' },
    { time: '2026-12-26 19:29:05', type: '拦截', process: 'imeservice.exe', remote: '52.131.163.60:47873', domain: '-' }
  ],

  dnsLogs: [
    { time: '2026-12-26 19:29:40', process: 'ImeService.exe', pid: 14384, domain: 'ime-igw.doubao.com', status: '成功' },
    { time: '2026-12-26 19:29:40', process: 'svchost.exe', pid: 3308, domain: 'ime-igw.doubao.com', status: '域名不存在' },
    { time: '2026-12-26 19:29:40', process: 'ImeService.exe', pid: 14384, domain: 'ime-igw.doubao.com', status: '参数错误' },
    { time: '2026-12-26 19:29:37', process: 'ImeService.exe', pid: 14384, domain: 'ime.doubao.com', status: '成功' },
    { time: '2026-12-26 19:29:37', process: 'svchost.exe', pid: 3308, domain: 'ime.doubao.com', status: '成功' },
    { time: '2026-12-26 19:29:37', process: 'svchost.exe', pid: 3308, domain: 'ime.doubao.com', status: '成功' },
    { time: '2026-12-26 19:29:37', process: 'ImeService.exe', pid: 14384, domain: 'ime.doubao.com', status: '参数错误' },
    { time: '2026-12-26 19:29:37', process: 'Qoder CN.exe', pid: 4408, domain: 'proj-xtrace-7949c0f9d87d87c44fb1d52c1b3e.qoder.com', status: '成功' },
    { time: '2026-12-26 19:29:37', process: 'svchost.exe', pid: 3308, domain: 'proj-xtrace-7949c0f9d87d87c44fb1d52c1b3e.qoder.com', status: '域名不存在' },
    { time: '2026-12-26 19:29:37', process: 'Qoder CN.exe', pid: 4408, domain: 'proj-xtrace-7949c0f9d87d87c44fb1d52c1b3e.qoder.com', status: '参数错误' },
    { time: '2026-12-26 19:29:30', process: 'Qoder CN.exe', pid: 4408, domain: 'api.qoder.com', status: '成功' },
    { time: '2026-12-26 19:29:28', process: 'msedge.exe', pid: 9024, domain: 'www.msftconnecttest.com', status: '成功' }
  ],

  configItems: [
    { kind: 'dns', scope: '网络接口（以太网）', state: '未变化', current: '202.81.252.1 202.81.252.2', initial: '202.81.252.1 202.81.252.2' },
    { kind: 'dns', scope: '网络接口（singbox_tun）', state: '未变化', current: '172.18.0.2', initial: '172.18.0.2' },
    { kind: 'dns', scope: '网络接口（WLAN）', state: '未变化', current: '192.168.100.193', initial: '192.168.100.193' },
    { kind: 'hosts', scope: '本机全局', state: '未变化', current: '127.0.0.1 erp.acunetix.com # 演示条目', initial: '127.0.0.1 erp.acunetix.com # 演示条目' },
    { kind: 'pac', scope: '.DEFAULT', state: '未变化', current: '—', initial: '—' },
    { kind: 'pac', scope: '用户账户（NT AUTHORITY\\SYSTEM）', state: '未变化', current: '—', initial: '—' },
    { kind: 'pac', scope: '用户账户（NT AUTHORITY\\LOCAL SERVICE）', state: '未变化', current: '—', initial: '—' },
    { kind: 'pac', scope: '用户账户（NT AUTHORITY\\NETWORK SERVICE）', state: '未变化', current: '—', initial: '—' },
    { kind: 'pac', scope: '用户账户（DESKTOP-7K2M\\user）', state: '未变化', current: '—', initial: '—' },
    { kind: 'policy', scope: '本机全局', state: '未变化', current: 'enable=0;server=;pac=', initial: 'enable=0;server=;pac=' },
    { kind: 'proxy', scope: '.DEFAULT', state: '未变化', current: 'enable=0;server=;auto=0', initial: 'enable=0;server=;auto=0' },
    { kind: 'proxy', scope: '用户账户（NT AUTHORITY\\SYSTEM）', state: '未变化', current: 'enable=0;server=;auto=0', initial: 'enable=0;server=;auto=0' },
    { kind: 'proxy', scope: '用户账户（DESKTOP-7K2M\\user）', state: '未变化', current: 'enable=0;server=;auto=0', initial: 'enable=0;server=;auto=0' },
    { kind: 'winhttp', scope: '本机全局', state: '已变化', current: '代理=(无) 直连', initial: '代理=127.0.0.1:7890' },
    { kind: 'dns', scope: '网络接口（蓝牙网络连接）', state: '未变化', current: '—', initial: '—' },
    { kind: 'hosts', scope: '本机全局（IPv6）', state: '未变化', current: '::1 localhost', initial: '::1 localhost' }
  ],

  configEvents: [
    { time: '2026-12-26 19:26:21', kind: 'winhttp', scope: '本机全局', summary: 'WinHTTP 代理配置发生变化：代理由 127.0.0.1:7890 变为直连', current: '代理=(无) 直连', initial: '代理=127.0.0.1:7890' }
  ],

  modules: [
    { name: 'storage', cn: '存储与数据目录', enabled: true, running: true, toggleable: false, restarts: 0, detail: '服务数据目录 C:\\ProgramData\\WinAppGuard', detailOff: '服务数据目录 C:\\ProgramData\\WinAppGuard' },
    { name: 'wfp', cn: 'WFP 过滤引擎', enabled: true, running: true, toggleable: false, restarts: 0, detail: '子层就绪: key={6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60} weight=0xFFFF', detailOff: '' },
    { name: 'process', cn: '进程监控', enabled: true, running: true, toggleable: false, restarts: 0, detail: '进程观察与画像已就绪', detailOff: '' },
    { name: 'rules', cn: '规则管理', enabled: true, running: true, toggleable: false, restarts: 0, detail: '已加载 0 条规则', detailOff: '' },
    { name: 'audit', cn: '审计记录', enabled: true, running: true, toggleable: true, restarts: 0, detail: '连接轮询与拦截事件采集已启动', detailOff: '审计记录采集已关闭' },
    { name: 'dns', cn: 'DNS 记录', enabled: true, running: true, toggleable: true, restarts: 0, detail: 'DNS ETW 采集与看门狗已启动', detailOff: 'DNS ETW 采集已关闭' },
    { name: 'dns-monitor', cn: '独立 DNS 监控', enabled: false, running: false, toggleable: true, restarts: 0, detail: '独立 DNS 监控已启动', detailOff: '独立 DNS 监控已关闭' },
    { name: 'config-integrity', cn: '配置完整性', enabled: true, running: true, toggleable: true, restarts: 0, detail: '本机配置基线检查已启动', detailOff: '本机配置基线检查已关闭' },
    { name: 'traffic', cn: '流量统计', enabled: true, running: true, toggleable: true, restarts: 0, detail: '流量统计已启动（12 张网卡）', detailOff: '流量统计已关闭' },
    { name: 'new-program-guard', cn: '新程序隔离', enabled: true, running: true, toggleable: false, restarts: 0, detail: '新程序隔离守卫已就绪', detailOff: '' },
    { name: 'antiscan', cn: '反扫描', enabled: false, running: false, toggleable: true, restarts: 0, detail: '反扫描检测已启动', detailOff: '反扫描检测已关闭' },
    { name: 'lan', cn: '局域网安全', enabled: false, running: false, toggleable: true, restarts: 0, detail: '局域网防护已启动', detailOff: '局域网防护已关闭' },
    { name: 'network-block', cn: '网络封禁', enabled: true, running: true, toggleable: false, restarts: 0, detail: '动态封禁引擎已就绪', detailOff: '' },
    { name: 'first-request-guard', cn: '白名单防火墙', enabled: true, running: true, toggleable: false, restarts: 0, detail: '首次联网询问守卫已就绪', detailOff: '' },
    { name: 'ids', cn: 'IDS 入侵检测', enabled: false, running: false, toggleable: true, restarts: 0, detail: 'IDS 检测已启动', detailOff: 'IDS 检测已关闭' },
    { name: 'network', cn: '网络检测', enabled: false, running: false, toggleable: true, restarts: 0, detail: '网络检测已启动', detailOff: '网络检测已关闭' },
    { name: 'incidents', cn: '事件链', enabled: true, running: true, toggleable: true, restarts: 0, detail: '事件链引擎已启动', detailOff: '事件链引擎已关闭' },
    { name: 'control-plane', cn: '控制面', enabled: true, running: true, toggleable: false, restarts: 0, detail: '控制面管道已就绪', detailOff: '' }
  ],

  processes: [
    { name: 'msedge.exe', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', pid: 9024 },
    { name: 'WeChat.exe', path: 'C:\\Program Files\\Tencent\\WeChat\\WeChat.exe', pid: 25124 },
    { name: 'Qoder CN.exe', path: 'C:\\Users\\user\\AppData\\Local\\Programs\\Qoder\\Qoder CN.exe', pid: 7364 },
    { name: 'svchost.exe', path: 'C:\\Windows\\System32\\svchost.exe', pid: 5360 },
    { name: 'explorer.exe', path: 'C:\\Windows\\explorer.exe', pid: 4120 },
    { name: 'nano.exe', path: 'C:\\Program Files\\Nano\\nano.exe', pid: 6712 },
    { name: 'ImeService.exe', path: 'C:\\Program Files\\Doubao\\ImeService.exe', pid: 14384 },
    { name: 'cloudmusic.exe', path: 'C:\\Program Files\\NetEase\\CloudMusic\\cloudmusic.exe', pid: 8804 },
    { name: 'notepad.exe', path: 'C:\\Windows\\System32\\notepad.exe', pid: 11220 }
  ]
};
