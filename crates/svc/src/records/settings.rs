use super::*;

pub struct SettingsStore {
    store: JsonStateFile<AuditSettingsDto>,
    log: FileLog,
    state: Mutex<AuditSettingsDto>,
}

impl SettingsStore {
    pub fn new(paths: &AppPaths, log: FileLog) -> Self {
        let store = JsonStateFile::new(
            paths.service_state_file("audit-settings.json"),
            SETTINGS_SCHEMA,
        );
        let mut settings = match store.load() {
            Ok(Some(outcome)) => outcome.value,
            Ok(None) => AuditSettingsDto::default(),
            Err(err) => {
                log.warn(
                    "WAG-AUDIT-901",
                    format!("读取审计设置失败，使用默认值: {err}"),
                );
                AuditSettingsDto::default()
            }
        };
        settings.retention_days = normalize_retention(settings.retention_days);
        settings.dns_retention_days = normalize_retention(settings.dns_retention_days);
        Self {
            store,
            log,
            state: Mutex::new(settings),
        }
    }

    pub fn current(&self) -> AuditSettingsDto {
        self.lock().clone()
    }

    pub fn update(&self, request: AuditConfigureRequest) -> AuditSettingsDto {
        let mut state = self.lock();
        if let Some(value) = request.audit_enabled {
            state.enabled = value;
        }
        if let Some(value) = request.audit_domain_lookup {
            state.domain_lookup = value;
        }
        if let Some(value) = request.audit_retention_days {
            state.retention_days = value;
        }
        if let Some(value) = request.dns_retention_days {
            state.dns_retention_days = value;
        }
        if let Some(value) = request.dns_enabled {
            state.dns_enabled = value;
        }
        state.retention_days = normalize_retention(state.retention_days);
        state.dns_retention_days = normalize_retention(state.dns_retention_days);
        if let Err(err) = self.store.save(&state) {
            self.log
                .warn("WAG-AUDIT-902", format!("保存审计设置失败: {err}"));
        }
        state.clone()
    }

    fn lock(&self) -> MutexGuard<'_, AuditSettingsDto> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Clone)]
struct DomainEntry {
    name: String,
    expires_at_ms: i64,
}

/// 纯内存域名推测索引：由 DNS 缓存快照构建，按地址反查域名并忽略过期 TTL。
#[derive(Debug, Default)]
pub struct DomainIndex {
    entries: HashMap<String, Vec<DomainEntry>>,
}

impl DomainIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(&mut self, records: &[corelib::DnsCacheRecord], now_ms: i64) {
        self.entries.clear();
        for record in records {
            let address = normalize_address(&record.address);
            let name = record.name.trim();
            if address.is_empty() || name.is_empty() {
                continue;
            }
            let expires_at_ms =
                now_ms.saturating_add(i64::from(record.ttl_seconds).saturating_mul(1000));
            let list = self.entries.entry(address).or_default();
            if list
                .iter()
                .any(|entry| entry.name.eq_ignore_ascii_case(name))
            {
                continue;
            }
            list.push(DomainEntry {
                name: name.to_string(),
                expires_at_ms,
            });
        }
    }

    pub fn resolve(&self, address: &str, now_ms: i64) -> Option<String> {
        let key = normalize_address(address);
        let list = self.entries.get(&key)?;
        let mut names: Vec<String> = Vec::new();
        for entry in list {
            if entry.expires_at_ms <= now_ms {
                continue;
            }
            if names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(&entry.name))
            {
                continue;
            }
            names.push(entry.name.clone());
        }
        if names.is_empty() {
            None
        } else {
            Some(names.join(" / "))
        }
    }
}
