use super::*;

impl LanInner {
    pub(super) fn lock(&self) -> MutexGuard<'_, LanRuntime> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn snapshot_state(&self) -> LanState {
        let runtime = self.lock();
        let devices = runtime
            .analyzer
            .devices()
            .iter()
            .map(|device| device_to_dto(device, &runtime.trusted))
            .collect();
        LanState {
            settings: runtime.settings.clone(),
            trusted: runtime.trusted.clone(),
            events: runtime.events.clone(),
            blocks: runtime.blocks.clone(),
            devices,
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
                .warn("WAG-LAN-901", format!("保存局域网安全状态失败: {err}")),
        }
    }

    pub(super) fn engine_guard(&self) -> Result<MutexGuard<'_, Option<WfpEngine>>, WfpError> {
        let mut guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let engine = WfpEngine::open(true)?;
            engine.ensure_sublayer(false)?;
            // 新建动态会话时清理可能残留的 LanBlock 前缀过滤器（通常为空，满足前缀清理语义）。
            let _ = engine.remove_filters_with_prefix(&description_prefix(FEATURE));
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
                        "WAG-LAN-101",
                        format!("已写入局域网入站封禁过滤器: {ip} (id={id})"),
                    ),
                    Err(err) => self.log.warn(
                        "WAG-LAN-102",
                        format!("写入局域网入站封禁过滤器失败（仅保留封禁记录）: {err}"),
                    ),
                }
            }
            Err(err) => self.log.warn(
                "WAG-LAN-102",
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
            Ok(true) => self
                .log
                .info("WAG-LAN-202", format!("已删除局域网入站封禁过滤器: {ip}")),
            Ok(false) => {}
            Err(WfpError::NotFound { .. }) => {}
            Err(err) => self.log.warn(
                "WAG-LAN-203",
                format!("删除局域网入站封禁过滤器失败（{ip}）: {err}"),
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
                self.log
                    .info("WAG-LAN-204", format!("启动清理已过期的局域网封禁: {ip}"));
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
                            "WAG-LAN-101",
                            format!("已恢复局域网入站封禁过滤器: {ip} (id={id})"),
                        ),
                        Err(err) => self.log.warn(
                            "WAG-LAN-102",
                            format!("恢复局域网入站封禁过滤器失败（{ip}，保留记录）: {err}"),
                        ),
                    }
                }
            }
            Err(err) => self.log.warn(
                "WAG-LAN-105",
                format!("启动恢复局域网封禁失败（保留封禁记录）: {err}"),
            ),
        }
    }

    pub(super) fn observe_frame(&self, frame: &[u8], now_ms: i64) {
        let mut auto_blocks: Vec<(IpAddr, String)> = Vec::new();
        let changed;
        {
            let mut runtime = self.lock();
            let drafts = runtime.analyzer.observe_frame(frame, now_ms);
            let mut new_events: Vec<LanEventDto> = Vec::new();
            for draft in drafts {
                runtime.event_seq = runtime.event_seq.wrapping_add(1);
                let event = LanEventDto {
                    id: format!("lan-{}-{}", now_ms, runtime.event_seq),
                    time_unix_ms: now_ms,
                    category: draft.category,
                    severity: draft.severity,
                    source_ip: draft.source_ip,
                    source_mac: draft.source_mac,
                    summary: draft.summary,
                };
                runtime.events.push(event.clone());
                new_events.push(event);
            }
            let retention_days = runtime.settings.retention_days;
            trim_events(&mut runtime.events, retention_days, now_ms);

            if runtime.settings.auto_block_dhcp {
                for event in &new_events {
                    if !event.category.eq_ignore_ascii_case("dhcp") {
                        continue;
                    }
                    let source_raw = event.source_ip.trim();
                    if source_raw.is_empty() {
                        continue;
                    }
                    if trusted_matches(&runtime.trusted, source_raw)
                        || runtime.analyzer.is_trusted(source_raw)
                        || trusted_matches(&runtime.trusted, &event.source_mac)
                        || runtime.analyzer.is_trusted(&event.source_mac)
                    {
                        continue;
                    }
                    let Ok(ip) = source_raw.parse::<IpAddr>() else {
                        continue;
                    };
                    let existing = runtime
                        .blocks
                        .iter()
                        .position(|block| ip_matches_str(&block.source_ip, ip));
                    let already_active =
                        existing.is_some_and(|idx| runtime.blocks[idx].expires_unix_ms > now_ms);
                    if already_active {
                        continue;
                    }
                    if existing.is_none() && runtime.blocks.len() >= MAX_BLOCKS {
                        continue;
                    }
                    let expires = now_ms.saturating_add(i64::from(AUTO_BLOCK_MINUTES) * 60_000);
                    let summary = if event.summary.trim().is_empty() {
                        format!("自动封禁 DHCP 异常源 {ip}")
                    } else {
                        format!("自动封禁 DHCP 异常源 {ip}: {}", event.summary)
                    };
                    let block = LanBlockDto {
                        source_ip: ip.to_string(),
                        category: "dhcp".to_string(),
                        created_unix_ms: now_ms,
                        expires_unix_ms: expires,
                        summary: summary.clone(),
                    };
                    if let Some(idx) = existing {
                        runtime.blocks[idx] = block;
                    } else {
                        runtime.blocks.push(block);
                    }
                    if !auto_blocks
                        .iter()
                        .any(|(existing_ip, _)| *existing_ip == ip)
                    {
                        auto_blocks.push((ip, summary));
                    }
                }
            }
            changed = !new_events.is_empty() || !auto_blocks.is_empty();
        }
        if changed {
            self.persist();
            for (ip, summary) in auto_blocks {
                self.log.warn(
                    "WAG-LAN-201",
                    format!("自动封禁 DHCP 异常源 {ip}: {summary}"),
                );
                self.add_inbound_filter(ip, &summary);
            }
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
        }
        if removed.is_empty() {
            return 0;
        }
        let mut seen = HashSet::new();
        for raw in &removed {
            self.log
                .info("WAG-LAN-205", format!("局域网封禁到期已解除: {raw}"));
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                if seen.insert(ip) {
                    self.remove_inbound_filter(ip);
                }
            }
        }
        self.persist();
        removed.len()
    }

    pub(super) fn trim_events_at(&self, now_ms: i64) {
        let mut runtime = self.lock();
        let retention_days = runtime.settings.retention_days;
        trim_events(&mut runtime.events, retention_days, now_ms);
    }

    pub(super) fn prune_runtime_at(&self, now_ms: i64) -> usize {
        let removed = {
            let mut runtime = self.lock();
            runtime.analyzer.prune_runtime_state(now_ms)
        };
        if removed > 0 {
            self.log.info(
                "WAG-LAN-207",
                format!("已清理局域网运行时观察状态条目: {removed}"),
            );
        }
        removed
    }

    pub(super) fn refresh_environment(&self) {
        let (gateways, dhcp_servers) = current_environment_snapshot();
        let mut runtime = self.lock();
        runtime.gateways = gateways;
        runtime.dhcp_servers = dhcp_servers;
    }

    pub(super) fn scan_provider(&self) -> ScanProvider {
        if let Some(provider) = self
            .scan_provider
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return provider;
        }
        Arc::new(default_scan_provider)
    }

    /// 启动后台主动扫描；已有扫描进行中时返回 false（同一时间仅允许一个扫描）。
    pub(super) fn start_scan(self: &Arc<Self>) -> bool {
        let mut runtime = self.lock();
        if runtime.scanning {
            return false;
        }
        runtime.scanning = true;
        let stop = Arc::new(AtomicBool::new(false));
        let generation = self.scan_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        let provider = self.scan_provider();
        let inner = self.clone();
        let worker_stop = stop.clone();
        let spawned = thread::Builder::new()
            .name("wag-lan-scan".to_string())
            .spawn(move || {
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    provider(&worker_stop)
                }))
                .unwrap_or_default();
                inner.complete_scan(generation, &worker_stop, outcome);
            });
        match spawned {
            Ok(handle) => {
                *self.scan.lock().unwrap_or_else(|e| e.into_inner()) = Some(ScanHandle {
                    stop,
                    handle: Some(handle),
                    generation,
                });
                drop(runtime);
                self.log.info("WAG-LAN-120", "已开始局域网主动扫描");
                true
            }
            Err(err) => {
                runtime.scanning = false;
                drop(runtime);
                self.log
                    .warn("WAG-LAN-121", format!("创建局域网扫描线程失败: {err}"));
                false
            }
        }
    }

    pub(super) fn complete_scan(&self, generation: u64, stop: &AtomicBool, outcome: LanScanOutcome) {
        let canceled = stop.load(Ordering::SeqCst);
        let now_ms = corelib::clock::now_unix_ms();
        let mut merged = 0usize;
        {
            let mut runtime = self.lock();
            if !canceled {
                for device in outcome.devices {
                    let ip = device.ip.trim();
                    let mac = device.mac.trim();
                    if ip.is_empty() || mac.is_empty() || ip.parse::<IpAddr>().is_err() {
                        continue;
                    }
                    let hostname = device.hostname.trim();
                    runtime.analyzer.add_device(ip, mac, hostname, now_ms);
                    merged += 1;
                }
                runtime.gateways = outcome.gateways;
                runtime.dhcp_servers = outcome.dhcp_servers;
            }
            runtime.scanning = false;
        }
        {
            let mut slot = self.scan.lock().unwrap_or_else(|e| e.into_inner());
            if slot
                .as_ref()
                .is_some_and(|active| active.generation == generation)
            {
                *slot = None;
            }
        }
        if !canceled {
            self.persist();
        }
        if canceled {
            self.log.info("WAG-LAN-122", "局域网主动扫描已停止");
        } else {
            self.log.info(
                "WAG-LAN-049",
                format!("局域网主动扫描完成，合并设备 {merged} 台"),
            );
        }
    }

    pub(super) fn stop_scan(&self) {
        let active = {
            let _runtime = self.lock();
            let active = self.scan.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(handle) = &active {
                handle.stop.store(true, Ordering::SeqCst);
            }
            active
        };
        if let Some(active) = active {
            if let Some(handle) = active.handle {
                let _ = handle.join();
            }
        }
        let mut runtime = self.lock();
        runtime.scanning = false;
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
            .name("wag-lan-maintenance".to_string())
            .spawn(move || maintenance_loop(inner, flag))
        {
            Ok(handle) => {
                *self.maintenance.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(MaintenanceHandle { stop, handle });
            }
            Err(err) => self.log.warn(
                "WAG-LAN-106",
                format!("创建局域网安全维护线程失败（抓包继续运行）: {err}"),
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
            return Ok("局域网安全未启用".to_string());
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
            self.log.warn("WAG-LAN-107", &message);
            return Ok(message);
        }

        let library = match NpcapLibrary::load() {
            Ok(library) => Arc::new(library),
            Err(err) => {
                let message = format!("加载 Npcap 失败，无法进行局域网安全检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-LAN-108", &message);
                return Ok(message);
            }
        };

        let devices = match library.list_devices() {
            Ok(devices) => devices,
            Err(err) => {
                let message = format!("枚举抓包设备失败，无法进行局域网安全检测: {err}");
                let mut runtime = self.lock();
                runtime.npcap_available = true;
                runtime.collecting = false;
                runtime.last_error = Some(message.clone());
                drop(runtime);
                self.log.warn("WAG-LAN-109", &message);
                return Ok(message);
            }
        };
        let selected: Vec<_> = devices
            .into_iter()
            .filter(|device| {
                device.is_active_non_loopback()
                    && !lan::is_virtual_adapter(&device.name, &device.description)
            })
            .collect();
        if selected.is_empty() {
            let message = "未找到可用的活动非回环网卡，无法进行局域网安全检测".to_string();
            let mut runtime = self.lock();
            runtime.npcap_available = true;
            runtime.collecting = false;
            runtime.last_error = Some(message.clone());
            drop(runtime);
            self.log.warn("WAG-LAN-110", &message);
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
                    self.log.warn("WAG-LAN-111", &message);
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
        let mut handles = Vec::new();
        let mut opened_count = 0usize;
        for session in opened {
            let inner = self.clone();
            let worker_stop = stop.clone();
            self.workers_alive.fetch_add(1, Ordering::SeqCst);
            match thread::Builder::new()
                .name(format!("wag-lan-capture-{opened_count}"))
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
                    let message = format!("创建局域网抓包线程失败: {err}");
                    self.log.error("WAG-LAN-112", &message);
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

        let detail = format!("局域网安全采集已启动（{opened_count} 张网卡）");
        self.log.info("WAG-LAN-001", &detail);
        Ok(detail)
    }
}

fn capture_loop(inner: Arc<LanInner>, mut session: NpcapSession, stop: Arc<AtomicBool>) {
    let mut buffer: Vec<u8> = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        match session.next_packet(&mut buffer) {
            Ok(Some(captured)) => {
                let cap_len = (captured.cap_len as usize).min(buffer.len());
                let now_ms = if captured.timestamp_ms > 0 {
                    captured.timestamp_ms
                } else {
                    corelib::clock::now_unix_ms()
                };
                inner.observe_frame(&buffer[..cap_len], now_ms);
            }
            Ok(None) => {}
            Err(err) => {
                inner
                    .log
                    .warn("WAG-LAN-113", format!("局域网抓包会话异常退出: {err}"));
                break;
            }
        }
    }
}

fn maintenance_loop(inner: Arc<LanInner>, stop: Arc<AtomicBool>) {
    let mut last_persist = Instant::now();
    let mut last_prune = Instant::now();
    let mut last_env_refresh = Instant::now();
    while sleep_interruptible(&stop, inner.maintenance_interval) {
        let now_ms = corelib::clock::now_unix_ms();
        inner.release_expired_at(now_ms);
        inner.trim_events_at(now_ms);
        if last_prune.elapsed() >= RUNTIME_PRUNE_INTERVAL {
            inner.prune_runtime_at(now_ms);
            last_prune = Instant::now();
        }
        if last_env_refresh.elapsed() >= ENV_REFRESH_INTERVAL {
            inner.refresh_environment();
            last_env_refresh = Instant::now();
        }
        {
            let mut runtime = inner.lock();
            if runtime.collecting && inner.workers_alive.load(Ordering::SeqCst) == 0 {
                runtime.collecting = false;
                if runtime.last_error.is_none() {
                    runtime.last_error = Some("局域网抓包线程已全部退出".to_string());
                }
            }
        }
        if last_persist.elapsed() >= inner.persist_interval {
            inner.persist();
            last_persist = Instant::now();
        }
    }
}
