use super::*;

impl AntiScanInner {
    pub(super) fn lock(&self) -> MutexGuard<'_, AntiScanRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn snapshot_state(&self) -> AntiScanState {
        let runtime = self.lock();
        AntiScanState {
            settings: runtime.settings.clone(),
            events: runtime.events.clone(),
            blocks: runtime.blocks.clone(),
        }
    }

    pub(super) fn persist(&self) {
        let state = self.snapshot_state();
        {
            let last = self
                .last_persisted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.as_ref() == Some(&state) {
                return;
            }
        }
        match self.state_file.save(&state) {
            Ok(()) => {
                *self
                    .last_persisted
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(state);
            }
            Err(err) => self
                .log
                .warn("WAG-ANTISCAN-901", format!("保存反扫描状态失败: {err}")),
        }
    }

    pub(super) fn engine_guard(&self) -> Result<MutexGuard<'_, Option<WfpEngine>>, WfpError> {
        let mut guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let engine = WfpEngine::open(true)?;
            engine.ensure_sublayer(false)?;
            *guard = Some(engine);
        }
        Ok(guard)
    }

    pub(super) fn add_inbound_filter(&self, ip: IpAddr, summary: &str) {
        match self.engine_guard() {
            Ok(guard) => {
                let engine = guard.as_ref().expect("动态 WFP 会话已初始化");
                match engine.add_inbound_ip_block(FEATURE, ip, WEIGHT_BLOCK, summary) {
                    Ok(id) => self.log.info(
                        "WAG-ANTISCAN-101",
                        format!("已写入反扫描入站封禁过滤器: {ip} (id={id})"),
                    ),
                    Err(err) => self.log.warn(
                        "WAG-ANTISCAN-102",
                        format!("写入反扫描入站封禁过滤器失败（仅保留封禁记录）: {err}"),
                    ),
                }
            }
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-102",
                format!("打开动态 WFP 会话失败（仅保留封禁记录）: {err}"),
            ),
        }
    }

    pub(super) fn remove_inbound_filter(&self, ip: IpAddr) {
        let guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        let Some(engine) = guard.as_ref() else {
            return;
        };
        let layer = inbound_layer_for(ip);
        let ip_text = ip.to_string();
        let key = inbound_ip_filter_key(FEATURE, &ip_text, &layer);
        match engine.delete_filter_by_key(&key) {
            Ok(true) => self.log.info(
                "WAG-ANTISCAN-202",
                format!("已删除反扫描入站封禁过滤器: {ip}"),
            ),
            Ok(false) => {}
            Err(WfpError::NotFound { .. }) => {}
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-203",
                format!("删除反扫描入站封禁过滤器失败（{ip}）: {err}"),
            ),
        }
    }

    pub(super) fn restore_blocks(&self, now_ms: i64) {
        let mut expired = Vec::new();
        let active: Vec<(IpAddr, String)> = {
            let mut runtime = self.lock();
            runtime.blocks.retain(|block| {
                if block.expires_unix_ms <= now_ms {
                    expired.push(block.source_ip.clone());
                    false
                } else {
                    true
                }
            });
            runtime
                .blocks
                .iter()
                .filter_map(|block| {
                    block
                        .source_ip
                        .trim()
                        .parse::<IpAddr>()
                        .ok()
                        .map(|ip| (ip, block.summary.clone()))
                })
                .collect()
        };
        if !expired.is_empty() {
            for ip in &expired {
                self.log.info(
                    "WAG-ANTISCAN-204",
                    format!("启动清理已过期的反扫描封禁: {ip}"),
                );
            }
            self.persist();
        }
        if active.is_empty() {
            return;
        }
        match self.engine_guard() {
            Ok(guard) => {
                let engine = guard.as_ref().expect("动态 WFP 会话已初始化");
                for (ip, summary) in active {
                    match engine.add_inbound_ip_block(FEATURE, ip, WEIGHT_BLOCK, &summary) {
                        Ok(id) => self.log.info(
                            "WAG-ANTISCAN-101",
                            format!("已恢复反扫描入站封禁过滤器: {ip} (id={id})"),
                        ),
                        Err(err) => self.log.warn(
                            "WAG-ANTISCAN-102",
                            format!("恢复反扫描入站封禁过滤器失败（{ip}，保留记录）: {err}"),
                        ),
                    }
                }
            }
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-105",
                format!("启动恢复反扫描封禁失败（保留封禁记录）: {err}"),
            ),
        }
    }

    pub(super) fn observe(&self, source_ip: IpAddr, local_ip: IpAddr, local_port: u16, now_ms: i64) {
        self.observe_probe(
            InboundProbe {
                protocol: ProbeProtocol::Tcp,
                source_ip,
                source_port: 1,
                local_ip,
                local_port,
            },
            now_ms,
        );
    }

    pub(super) fn observe_probe(&self, probe: InboundProbe, now_ms: i64) {
        let alert = {
            let mut runtime = self.lock();
            if allow_list_contains(&runtime.settings.allow_list, probe.source_ip) {
                return;
            }
            if probe.protocol == ProbeProtocol::Udp {
                // UDP 安全阀暂停期间丢弃 UDP 探测（TCP / ICMP 不受影响）。
                if runtime.udp_paused && now_ms >= runtime.udp_paused_until_ms {
                    runtime.udp_paused = false;
                    runtime.udp_paused_until_ms = 0;
                }
                if runtime.udp_paused {
                    return;
                }
            }
            runtime.analyzer.observe_probe(probe, now_ms)
        };
        if let Some(alert) = alert {
            self.handle_alert(alert, now_ms);
        }
    }

    pub(super) fn handle_alert(&self, alert: Alert, now_ms: i64) {
        let Alert {
            source_ip,
            protocol,
            severity,
            unique_ports,
            unique_local_ips,
            probe_count,
            summary,
        } = alert;
        let source_parsed = source_ip.trim().parse::<IpAddr>().ok();
        let mut auto_block: Option<(IpAddr, String)> = None;
        let changed = true;
        {
            let mut runtime = self.lock();
            runtime.event_seq = runtime.event_seq.wrapping_add(1);
            let event = AntiScanEventDto {
                id: format!("as-{}-{}", now_ms, runtime.event_seq),
                time_unix_ms: now_ms,
                source_ip: source_ip.clone(),
                protocol: if protocol.trim().is_empty() {
                    "tcp".to_string()
                } else {
                    protocol
                },
                severity: severity.clone(),
                unique_ports: unique_ports.min(u32::MAX as usize) as u32,
                unique_local_ips: unique_local_ips.min(u32::MAX as usize) as u32,
                probe_count: probe_count.min(u32::MAX as usize) as u32,
                summary: summary.clone(),
            };
            runtime.events.push(event);
            trim_events(&mut runtime.events);

            if runtime.settings.auto_block && severity == "high" {
                if let Some(ip) = source_parsed {
                    if !allow_list_contains(&runtime.settings.allow_list, ip) {
                        let existing = runtime
                            .blocks
                            .iter()
                            .position(|block| ip_matches_str(&block.source_ip, ip));
                        let already_active = existing
                            .is_some_and(|idx| runtime.blocks[idx].expires_unix_ms > now_ms);
                        if !already_active
                            && (existing.is_some() || runtime.blocks.len() < MAX_BLOCKS)
                        {
                            let ttl = normalize_ttl(runtime.settings.block_ttl_minutes);
                            let expires = now_ms.saturating_add(i64::from(ttl) * 60_000);
                            let block_summary =
                                format!("自动封禁扫描源 {ip}（{ttl} 分钟）: {summary}");
                            let block = AntiScanBlockDto {
                                source_ip: ip.to_string(),
                                created_unix_ms: now_ms,
                                expires_unix_ms: expires,
                                summary: block_summary.clone(),
                            };
                            if let Some(idx) = existing {
                                runtime.blocks[idx] = block;
                            } else {
                                runtime.blocks.push(block);
                            }
                            auto_block = Some((ip, block_summary));
                        }
                    }
                }
            }
        }
        if changed {
            self.persist();
        }
        if let Some((ip, block_summary)) = auto_block {
            self.log.warn(
                "WAG-ANTISCAN-201",
                format!("自动封禁扫描源 {ip}: {block_summary}"),
            );
            self.add_inbound_filter(ip, &block_summary);
        }
    }

    /// 4.5：记录一次 UDP 抓包统计并执行安全阀逻辑（丢包率 >1% 时暂停 UDP 10 分钟）。
    /// 返回执行后是否处于 UDP 暂停状态。`dropped`/`captured` 为累计值（与 pcap_stats 一致）。
    pub(super) fn note_udp_stats_at(&self, now_ms: i64, dropped: u64, captured: u64) -> bool {
        let mut pause_log = false;
        let paused = {
            let mut runtime = self.lock();
            if runtime.udp_paused && now_ms >= runtime.udp_paused_until_ms {
                runtime.udp_paused = false;
                runtime.udp_paused_until_ms = 0;
            }
            if !runtime.settings.detect_udp {
                runtime.udp_last_dropped = dropped;
                runtime.udp_last_captured = captured;
                runtime.udp_paused
            } else {
                let dropped_delta = dropped.saturating_sub(runtime.udp_last_dropped);
                let captured_delta = captured as i128 - runtime.udp_last_captured as i128;
                runtime.udp_last_dropped = dropped;
                runtime.udp_last_captured = captured;
                if dropped_delta > 0 && captured_delta >= 0 {
                    let total = dropped_delta as i128 + captured_delta;
                    if total > 0 && dropped_delta as i128 * 100 > total {
                        runtime.udp_paused = true;
                        runtime.udp_paused_until_ms = now_ms.saturating_add(UDP_PAUSE_MS);
                        pause_log = true;
                    }
                }
                runtime.udp_paused
            }
        };
        if pause_log {
            self.log.info(
                "WAG-ANTISCAN-018",
                format!(
                    "UDP 扫描检测已暂停 10 分钟（丢包率超过 1%）：dropped={dropped}, captured={captured}"
                ),
            );
        }
        paused
    }

    /// 维护线程每 tick 调用：到期解除 UDP 暂停；每 30 秒检查一次抓包统计。
    pub(super) fn tick_udp_safety(&self, now_ms: i64) {
        let due = {
            let mut runtime = self.lock();
            if runtime.udp_paused && now_ms >= runtime.udp_paused_until_ms {
                runtime.udp_paused = false;
                runtime.udp_paused_until_ms = 0;
            }
            if now_ms >= runtime.udp_next_stats_ms {
                runtime.udp_next_stats_ms = now_ms.saturating_add(UDP_STATS_INTERVAL_MS);
                true
            } else {
                false
            }
        };
        if due {
            let dropped = self.dropped_packets.load(Ordering::Relaxed);
            let captured = self.events_seen.load(Ordering::Relaxed);
            self.note_udp_stats_at(now_ms, dropped, captured);
        }
    }

    pub(super) fn release_expired_at(&self, now_ms: i64) -> usize {
        let mut removed = Vec::new();
        {
            let mut runtime = self.lock();
            runtime.blocks.retain(|block| {
                if block.expires_unix_ms <= now_ms {
                    removed.push(block.source_ip.clone());
                    false
                } else {
                    true
                }
            });
            for raw in &removed {
                if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                    runtime.analyzer.reset_source(ip);
                }
            }
        }
        if removed.is_empty() {
            return 0;
        }
        let mut seen = HashSet::new();
        for raw in &removed {
            self.log
                .info("WAG-ANTISCAN-205", format!("反扫描封禁到期已解除: {raw}"));
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                if seen.insert(ip) {
                    self.remove_inbound_filter(ip);
                }
            }
        }
        self.persist();
        removed.len()
    }

    pub(super) fn stop_capture(&self) {
        let group = self
            .capture
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(group) = group {
            group.stop.store(true, Ordering::SeqCst);
            for handle in group.handles {
                let _ = handle.join();
            }
        }
    }

    pub(super) fn stop_maintenance(&self) {
        if let Some(maintenance) = self
            .maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            maintenance.stop.store(true, Ordering::SeqCst);
            let _ = maintenance.handle.join();
        }
    }

    pub(super) fn spawn_maintenance(self: &Arc<Self>) {
        if self
            .maintenance
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let inner = self.clone();
        let flag = stop.clone();
        match thread::Builder::new()
            .name("wag-antiscan-maintenance".to_string())
            .spawn(move || maintenance_loop(inner, flag))
        {
            Ok(handle) => {
                *self.maintenance.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(MaintenanceHandle { stop, handle });
            }
            Err(err) => self.log.warn(
                "WAG-ANTISCAN-106",
                format!("创建反扫描维护线程失败（抓包继续运行）: {err}"),
            ),
        }
    }

    pub(super) fn start_capture(self: &Arc<Self>) -> Result<String, String> {
        self.stop_capture();
        let enabled = self.lock().settings.enabled;
        if !enabled {
            let mut runtime = self.lock();
            runtime.collecting = false;
            runtime.last_error = None;
            return Ok("反扫描未启用".to_string());
        }

        let info = npcap_info();
        if !info.available {
            let message = info
                .error
                .clone()
                .unwrap_or_else(|| NPCAP_MISSING_MESSAGE.to_string());
            let mut runtime = self.lock();
            runtime.npcap_available = false;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.log.warn("WAG-ANTISCAN-107", &message);
            return Ok(message);
        }

        let library = match NpcapLibrary::load() {
            Ok(library) => Arc::new(library),
            Err(err) => {
                let message = format!("加载 Npcap 失败，无法进行反扫描检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-ANTISCAN-108", &message);
                return Ok(message);
            }
        };

        let devices = match library.list_devices() {
            Ok(devices) => devices,
            Err(err) => {
                let message = format!("枚举抓包设备失败，无法进行反扫描检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-ANTISCAN-109", &message);
                return Ok(message);
            }
        };
        let selected: Vec<_> = devices
            .into_iter()
            .filter(|device| device.is_active_non_loopback())
            .collect();
        if selected.is_empty() {
            let message = "未找到可用的活动非回环网卡，无法进行反扫描检测".to_string();
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.log.warn("WAG-ANTISCAN-110", &message);
            return Ok(message);
        }

        let mut opened = Vec::new();
        let mut failed_messages = Vec::new();
        for device in selected {
            match NpcapSession::open(
                library.clone(),
                &device,
                CAPTURE_SNAPLEN,
                CAPTURE_TIMEOUT_MS,
                Some(CAPTURE_FILTER),
            ) {
                Ok(session) => opened.push(session),
                Err(err) => {
                    let message = format!(
                        "打开网卡 {} 失败: {err}",
                        if device.description.trim().is_empty() {
                            device.name.as_str()
                        } else {
                            device.description.as_str()
                        }
                    );
                    self.log.warn("WAG-ANTISCAN-111", &message);
                    failed_messages.push(message);
                }
            }
        }
        if opened.is_empty() {
            let message = failed_messages
                .first()
                .cloned()
                .unwrap_or_else(|| "所有抓包网卡打开失败".to_string());
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            return Ok(message);
        }

        let stop = Arc::new(AtomicBool::new(false));
        self.dedup.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.events_seen.store(0, Ordering::Relaxed);
        self.dropped_packets.store(0, Ordering::Relaxed);
        let mut handles = Vec::new();
        let mut opened_count = 0usize;
        for session in opened {
            let inner = self.clone();
            let worker_stop = stop.clone();
            self.workers_alive.fetch_add(1, Ordering::SeqCst);
            match thread::Builder::new()
                .name(format!("wag-antiscan-capture-{opened_count}"))
                .spawn(move || {
                    let guard = WorkerGuard {
                        inner: inner.clone(),
                    };
                    capture_loop(inner, session, worker_stop);
                    drop(guard);
                }) {
                Ok(handle) => {
                    opened_count += 1;
                    handles.push(handle);
                }
                Err(err) => {
                    self.workers_alive.fetch_sub(1, Ordering::SeqCst);
                    let message = format!("创建反扫描抓包线程失败: {err}");
                    self.log.error("WAG-ANTISCAN-112", &message);
                    failed_messages.push(message);
                }
            }
        }
        if handles.is_empty() {
            let message = failed_messages
                .first()
                .cloned()
                .unwrap_or_else(|| "抓包线程创建失败".to_string());
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            return Ok(message);
        }

        *self.capture.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(ThreadGroup { stop, handles });
        let mut runtime = self.lock();
        runtime.npcap_available = true;
        runtime.collecting = true;
        runtime.last_error = None;
        drop(runtime);
        self.spawn_maintenance();

        let detail = format!("反扫描采集已启动（{opened_count} 张网卡）");
        self.log.info("WAG-ANTISCAN-001", &detail);
        Ok(detail)
    }
}

fn capture_loop(inner: Arc<AntiScanInner>, mut session: NpcapSession, stop: Arc<AtomicBool>) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut local_ips: HashSet<IpAddr> = antiscan::local_ip_addresses().into_iter().collect();
    let mut last_refresh = Instant::now();
    let link_type = session.datalink();
    let mut last_stats = PcapStats::default();
    let mut last_stats_poll = Instant::now();

    while !stop.load(Ordering::SeqCst) {
        match session.next_packet(&mut buffer) {
            Ok(Some(captured)) => {
                let cap_len = (captured.cap_len as usize).min(buffer.len());
                let now_ms = if captured.timestamp_ms > 0 {
                    captured.timestamp_ms
                } else {
                    corelib::clock::now_unix_ms()
                };
                inner.events_seen.fetch_add(1, Ordering::Relaxed);
                if let Some(parsed) = parse_probe_packet(&buffer[..cap_len], link_type) {
                    let probe = parsed.probe;
                    let inbound = !probe.local_ip.is_loopback()
                        && local_ips.contains(&probe.local_ip)
                        && !local_ips.contains(&probe.source_ip);
                    if inbound {
                        let accepted = {
                            let mut dedup = inner.dedup.lock().unwrap_or_else(|e| e.into_inner());
                            dedup.accept(&parsed, now_ms)
                        };
                        if accepted {
                            inner.observe_probe(probe, now_ms);
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(err) => {
                inner
                    .log
                    .warn("WAG-ANTISCAN-113", format!("反扫描抓包会话异常退出: {err}"));
                break;
            }
        }
        if last_stats_poll.elapsed() >= CAPTURE_STATS_POLL {
            last_stats_poll = Instant::now();
            if let Some(stats) = session.stats() {
                let dropped_now = stats.dropped.saturating_add(stats.if_dropped);
                let dropped_prev = last_stats.dropped.saturating_add(last_stats.if_dropped);
                let delta = dropped_now.saturating_sub(dropped_prev);
                if delta > 0 {
                    inner.dropped_packets.fetch_add(delta, Ordering::Relaxed);
                }
                last_stats = stats;
            }
        }
        if last_refresh.elapsed() >= LOCAL_IP_REFRESH {
            last_refresh = Instant::now();
            local_ips = antiscan::local_ip_addresses().into_iter().collect();
        }
    }
}

fn maintenance_loop(inner: Arc<AntiScanInner>, stop: Arc<AtomicBool>) {
    let mut last_persist = Instant::now();
    while sleep_interruptible(&stop, inner.maintenance_interval) {
        let now_ms = corelib::clock::now_unix_ms();
        inner.release_expired_at(now_ms);
        inner.tick_udp_safety(now_ms);
        if inner.collecting_check_workers() {
            let mut runtime = inner.lock();
            runtime.collecting = false;
            if runtime.last_error.is_none() {
                runtime.last_error = Some("反扫描抓包线程已全部退出".to_string());
            }
        }
        if last_persist.elapsed() >= inner.persist_interval {
            inner.persist();
            last_persist = Instant::now();
        }
    }
}

impl AntiScanInner {
    pub(super) fn collecting_check_workers(&self) -> bool {
        if self.workers_alive.load(Ordering::SeqCst) != 0 {
            return false;
        }
        self.lock().collecting
    }
}
