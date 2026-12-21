//! 流量内存聚合：程序维度、网卡维度、10 分钟曲线与速率。

use crate::owner::PortOwner;
use crate::TrafficDirection;
use contracts::{TrafficAdapterDto, TrafficProgramDto, TrafficSeriesDto};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const SERIES_POINTS: usize = 600;
pub const SERIES_INTERVAL_MS: u32 = 1000;
pub const SERIES_WINDOW_SECS: i64 = SERIES_POINTS as i64;
const RATE_WINDOW_SECS: i64 = 3;
pub const UNATTRIBUTED_KEY: &str = "unattributed";
pub const UNATTRIBUTED_NAME: &str = "未知程序";

/// 聚合器内部使用的传输层分类，与 Npcap 解析结果解耦，便于纯逻辑单测。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Tcp,
    Udp,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficRates {
    pub rate_in_bps: u64,
    pub rate_out_bps: u64,
    pub pps: u64,
}

#[derive(Debug, Clone, Default)]
struct ProgramAccum {
    key: String,
    path: Option<String>,
    name: String,
    is_path_known: bool,
    pids: BTreeSet<u32>,
    bytes_in: u64,
    bytes_out: u64,
    tcp_bytes_in: u64,
    tcp_bytes_out: u64,
    udp_bytes_in: u64,
    udp_bytes_out: u64,
    packets_in: u64,
    packets_out: u64,
    last_seen_unix_ms: i64,
}

impl ProgramAccum {
    fn from_dto(dto: &TrafficProgramDto) -> Self {
        Self {
            key: dto.key.clone(),
            path: dto.path.clone(),
            name: dto.name.clone(),
            is_path_known: dto.is_path_known,
            pids: dto.pids.iter().copied().collect(),
            bytes_in: dto.bytes_in,
            bytes_out: dto.bytes_out,
            tcp_bytes_in: dto.tcp_bytes_in,
            tcp_bytes_out: dto.tcp_bytes_out,
            udp_bytes_in: dto.udp_bytes_in,
            udp_bytes_out: dto.udp_bytes_out,
            packets_in: dto.packets_in,
            packets_out: dto.packets_out,
            last_seen_unix_ms: dto.last_seen_unix_ms,
        }
    }

    fn to_dto(&self) -> TrafficProgramDto {
        TrafficProgramDto {
            key: self.key.clone(),
            path: self.path.clone(),
            name: self.name.clone(),
            is_path_known: self.is_path_known,
            pids: self.pids.iter().copied().collect(),
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            tcp_bytes_in: self.tcp_bytes_in,
            tcp_bytes_out: self.tcp_bytes_out,
            udp_bytes_in: self.udp_bytes_in,
            udp_bytes_out: self.udp_bytes_out,
            packets_in: self.packets_in,
            packets_out: self.packets_out,
            last_seen_unix_ms: self.last_seen_unix_ms,
        }
    }
}

#[derive(Debug, Clone)]
struct AdapterAccum {
    device: String,
    name: String,
    state: String,
    last_error: Option<String>,
    bytes_in: u64,
    bytes_out: u64,
    tcp_bytes_in: u64,
    tcp_bytes_out: u64,
    udp_bytes_in: u64,
    udp_bytes_out: u64,
    tcp_packets: u64,
    udp_packets: u64,
    received: u64,
    dropped: u64,
}

impl AdapterAccum {
    fn from_dto(dto: &TrafficAdapterDto) -> Self {
        Self {
            device: dto.device.clone(),
            name: dto.name.clone(),
            state: dto.state.clone(),
            last_error: dto.last_error.clone(),
            bytes_in: dto.bytes_in,
            bytes_out: dto.bytes_out,
            tcp_bytes_in: dto.tcp_bytes_in,
            tcp_bytes_out: dto.tcp_bytes_out,
            udp_bytes_in: dto.udp_bytes_in,
            udp_bytes_out: dto.udp_bytes_out,
            tcp_packets: dto.tcp_packets,
            udp_packets: dto.udp_packets,
            received: dto.received,
            dropped: dto.dropped,
        }
    }

    fn to_dto(&self) -> TrafficAdapterDto {
        TrafficAdapterDto {
            device: self.device.clone(),
            name: self.name.clone(),
            state: self.state.clone(),
            last_error: self.last_error.clone(),
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            tcp_bytes_in: self.tcp_bytes_in,
            tcp_bytes_out: self.tcp_bytes_out,
            udp_bytes_in: self.udp_bytes_in,
            udp_bytes_out: self.udp_bytes_out,
            tcp_packets: self.tcp_packets,
            udp_packets: self.udp_packets,
            received: self.received,
            dropped: self.dropped,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct SecondBucket {
    bytes_in: u64,
    bytes_out: u64,
    packets: u64,
}

/// 程序密钥解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgramKey {
    key: String,
    path: Option<String>,
    name: String,
    is_path_known: bool,
    pid: Option<u32>,
}

fn resolve_program_key(owner: Option<&PortOwner>) -> ProgramKey {
    match owner {
        Some(owner) if !owner.path.trim().is_empty() => {
            let path = owner.path.clone();
            let lower = path.to_lowercase();
            let name = if !owner.process_name.trim().is_empty() {
                owner.process_name.clone()
            } else {
                PathName::file_name(&path)
            };
            ProgramKey {
                key: lower,
                path: Some(path),
                name,
                is_path_known: true,
                pid: Some(owner.pid),
            }
        }
        Some(owner) => {
            let key = format!("pid:{}", owner.pid);
            let name = if !owner.process_name.trim().is_empty() {
                owner.process_name.clone()
            } else if !owner.path.trim().is_empty() {
                PathName::file_name(&owner.path)
            } else {
                key.clone()
            };
            ProgramKey {
                key,
                path: None,
                name,
                is_path_known: false,
                pid: Some(owner.pid),
            }
        }
        None => ProgramKey {
            key: UNATTRIBUTED_KEY.to_string(),
            path: None,
            name: UNATTRIBUTED_NAME.to_string(),
            is_path_known: false,
            pid: None,
        },
    }
}

struct PathName;

impl PathName {
    fn file_name(path: &str) -> String {
        std::path::Path::new(path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }
}

/// 纯内存流量聚合器（可注入时间）。
#[derive(Debug, Default)]
pub struct TrafficAggregator {
    programs: HashMap<String, ProgramAccum>,
    adapters: BTreeMap<String, AdapterAccum>,
    buckets: BTreeMap<i64, SecondBucket>,
    last_tick_ms: Option<i64>,
}

impl TrafficAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    fn second_of(now_ms: i64) -> i64 {
        now_ms.div_euclid(1000)
    }

    /// 记录一个已解析方向的数据包。
    ///
    /// - 出站（上传）：src 端口命中本地归属。
    /// - 入站（下载）：dst 端口命中本地归属。
    /// - 未归属：两个端口都未命中，仍计入网卡与曲线的入站侧，程序归入 `unattributed`。
    pub fn observe(
        &mut self,
        device: &str,
        protocol: TransportKind,
        wire_len: u32,
        direction: TrafficDirection,
        owner: Option<&PortOwner>,
        now_ms: i64,
    ) {
        let bytes = u64::from(wire_len);
        let sec = Self::second_of(now_ms);
        let is_outbound = direction == TrafficDirection::Outbound;
        let identity = if direction == TrafficDirection::Unattributed {
            resolve_program_key(None)
        } else {
            resolve_program_key(owner)
        };

        {
            let program = self
                .programs
                .entry(identity.key.clone())
                .or_insert_with(|| ProgramAccum {
                    key: identity.key.clone(),
                    path: identity.path.clone(),
                    name: identity.name.clone(),
                    is_path_known: identity.is_path_known,
                    ..ProgramAccum::default()
                });
            // 补齐可能首次出现的元信息（例如同一路径先以 pid 形式出现后解析出路径）。
            if program.path.is_none() && identity.path.is_some() {
                program.path = identity.path.clone();
            }
            if program.name.is_empty() || !identity.name.is_empty() && program.name != identity.name
            {
                program.name = identity.name.clone();
            }
            if identity.is_path_known {
                program.is_path_known = true;
            }
            if let Some(pid) = identity.pid {
                program.pids.insert(pid);
            }
            program.last_seen_unix_ms = program.last_seen_unix_ms.max(now_ms);
            if is_outbound {
                program.bytes_out = program.bytes_out.saturating_add(bytes);
                program.packets_out = program.packets_out.saturating_add(1);
                match protocol {
                    TransportKind::Tcp => {
                        program.tcp_bytes_out = program.tcp_bytes_out.saturating_add(bytes);
                    }
                    TransportKind::Udp => {
                        program.udp_bytes_out = program.udp_bytes_out.saturating_add(bytes);
                    }
                    TransportKind::Other => {}
                }
            } else {
                program.bytes_in = program.bytes_in.saturating_add(bytes);
                program.packets_in = program.packets_in.saturating_add(1);
                match protocol {
                    TransportKind::Tcp => {
                        program.tcp_bytes_in = program.tcp_bytes_in.saturating_add(bytes);
                    }
                    TransportKind::Udp => {
                        program.udp_bytes_in = program.udp_bytes_in.saturating_add(bytes);
                    }
                    TransportKind::Other => {}
                }
            }
        }

        {
            let adapter = self.ensure_adapter(device);
            adapter.received = adapter.received.saturating_add(1);
            match protocol {
                TransportKind::Tcp => adapter.tcp_packets = adapter.tcp_packets.saturating_add(1),
                TransportKind::Udp => adapter.udp_packets = adapter.udp_packets.saturating_add(1),
                TransportKind::Other => {}
            }
            if is_outbound {
                adapter.bytes_out = adapter.bytes_out.saturating_add(bytes);
                match protocol {
                    TransportKind::Tcp => {
                        adapter.tcp_bytes_out = adapter.tcp_bytes_out.saturating_add(bytes);
                    }
                    TransportKind::Udp => {
                        adapter.udp_bytes_out = adapter.udp_bytes_out.saturating_add(bytes);
                    }
                    TransportKind::Other => {}
                }
            } else {
                adapter.bytes_in = adapter.bytes_in.saturating_add(bytes);
                match protocol {
                    TransportKind::Tcp => {
                        adapter.tcp_bytes_in = adapter.tcp_bytes_in.saturating_add(bytes);
                    }
                    TransportKind::Udp => {
                        adapter.udp_bytes_in = adapter.udp_bytes_in.saturating_add(bytes);
                    }
                    TransportKind::Other => {}
                }
            }
        }

        let bucket = self.buckets.entry(sec).or_default();
        if is_outbound {
            bucket.bytes_out = bucket.bytes_out.saturating_add(bytes);
        } else {
            bucket.bytes_in = bucket.bytes_in.saturating_add(bytes);
        }
        bucket.packets = bucket.packets.saturating_add(1);

        // 顺带限制旧桶数量，避免长时间只 observe 不 tick 时无限增长。
        self.prune_buckets(sec);
    }

    fn ensure_adapter(&mut self, device: &str) -> &mut AdapterAccum {
        self.adapters
            .entry(device.to_string())
            .or_insert_with(|| AdapterAccum {
                device: device.to_string(),
                name: device.to_string(),
                state: "running".to_string(),
                last_error: None,
                bytes_in: 0,
                bytes_out: 0,
                tcp_bytes_in: 0,
                tcp_bytes_out: 0,
                udp_bytes_in: 0,
                udp_bytes_out: 0,
                tcp_packets: 0,
                udp_packets: 0,
                received: 0,
                dropped: 0,
            })
    }

    /// 设置网卡运行状态与展示名（服务在启动/失败/停止时调用）。
    pub fn set_adapter_state(
        &mut self,
        device: &str,
        name: &str,
        state: &str,
        last_error: Option<&str>,
    ) {
        let adapter = self.ensure_adapter(device);
        if !name.is_empty() {
            adapter.name = name.to_string();
        }
        adapter.state = state.to_string();
        adapter.last_error = last_error.map(str::to_string);
    }

    /// 累加网卡丢包统计（来自 Npcap pcap_stats）。
    pub fn add_adapter_dropped(&mut self, device: &str, dropped: u64) {
        if dropped == 0 {
            return;
        }
        let adapter = self.ensure_adapter(device);
        adapter.dropped = adapter.dropped.saturating_add(dropped);
    }

    /// 累加网卡收发计数（测试或补充统计用）。
    pub fn add_adapter_stats(&mut self, device: &str, received: u64, dropped: u64) {
        let adapter = self.ensure_adapter(device);
        adapter.received = adapter.received.saturating_add(received);
        adapter.dropped = adapter.dropped.saturating_add(dropped);
    }

    fn prune_buckets(&mut self, now_sec: i64) {
        let cutoff = now_sec - SERIES_WINDOW_SECS + 1;
        self.buckets.retain(|sec, _| *sec >= cutoff);
    }

    /// 周期推进：裁剪 600 秒窗口外的桶并记录当前时间。
    pub fn tick(&mut self, now_ms: i64) {
        let sec = Self::second_of(now_ms);
        self.prune_buckets(sec);
        self.last_tick_ms = Some(now_ms);
    }

    pub fn last_tick_ms(&self) -> Option<i64> {
        self.last_tick_ms
    }

    /// 最近 3 秒滑动平均速率（字节/秒）与最近 1 秒包数。
    pub fn rates(&self, now_ms: i64) -> TrafficRates {
        let now_sec = Self::second_of(now_ms);
        let mut in_sum: u64 = 0;
        let mut out_sum: u64 = 0;
        for sec in (now_sec - RATE_WINDOW_SECS + 1)..=now_sec {
            if let Some(bucket) = self.buckets.get(&sec) {
                in_sum = in_sum.saturating_add(bucket.bytes_in);
                out_sum = out_sum.saturating_add(bucket.bytes_out);
            }
        }
        let pps = self
            .buckets
            .get(&now_sec)
            .map(|bucket| bucket.packets)
            .unwrap_or(0);
        TrafficRates {
            rate_in_bps: in_sum / RATE_WINDOW_SECS as u64,
            rate_out_bps: out_sum / RATE_WINDOW_SECS as u64,
            pps,
        }
    }

    /// 最近 600 秒（旧 → 新，缺秒补 0）的上下行字节曲线。
    pub fn series(&self, now_ms: i64) -> TrafficSeriesDto {
        let now_sec = Self::second_of(now_ms);
        let start_sec = now_sec - SERIES_WINDOW_SECS + 1;
        let mut bytes_in = Vec::with_capacity(SERIES_POINTS);
        let mut bytes_out = Vec::with_capacity(SERIES_POINTS);
        for offset in 0..SERIES_WINDOW_SECS {
            let bucket = self.buckets.get(&(start_sec + offset));
            bytes_in.push(bucket.map(|b| b.bytes_in).unwrap_or(0));
            bytes_out.push(bucket.map(|b| b.bytes_out).unwrap_or(0));
        }
        TrafficSeriesDto {
            start_unix_ms: start_sec.saturating_mul(1000),
            interval_ms: SERIES_INTERVAL_MS,
            bytes_in,
            bytes_out,
        }
    }

    /// 从持久化恢复程序累计（保持 key 与 TCP/UDP 分项）。
    pub fn load_programs(&mut self, programs: &[TrafficProgramDto]) {
        for dto in programs {
            self.programs
                .insert(dto.key.clone(), ProgramAccum::from_dto(dto));
        }
    }

    /// 从持久化恢复网卡累计。
    pub fn load_adapters(&mut self, adapters: &[TrafficAdapterDto]) {
        for dto in adapters {
            self.adapters
                .insert(dto.device.clone(), AdapterAccum::from_dto(dto));
        }
    }

    /// 导出程序列表：按总流量降序，键升序保证稳定。
    pub fn programs_sorted(&self, _now_ms: i64) -> Vec<TrafficProgramDto> {
        let mut programs: Vec<TrafficProgramDto> =
            self.programs.values().map(ProgramAccum::to_dto).collect();
        programs.sort_by(|a, b| {
            let total_a = a.bytes_in.saturating_add(a.bytes_out);
            let total_b = b.bytes_in.saturating_add(b.bytes_out);
            total_b.cmp(&total_a).then_with(|| a.key.cmp(&b.key))
        });
        programs
    }

    /// 导出网卡列表（按 device 升序）。
    pub fn adapters(&self) -> Vec<TrafficAdapterDto> {
        self.adapters.values().map(AdapterAccum::to_dto).collect()
    }

    /// 全部清零：程序、网卡累计与曲线。
    pub fn clear(&mut self) {
        self.programs.clear();
        self.adapters.clear();
        self.buckets.clear();
        self.last_tick_ms = None;
    }

    pub fn program_count(&self) -> usize {
        self.programs.len()
    }

    pub fn adapter_count(&self) -> usize {
        self.adapters.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner(pid: u32, path: &str, name: &str) -> PortOwner {
        PortOwner {
            pid,
            path: path.to_string(),
            process_name: name.to_string(),
        }
    }

    const BASE_SEC: i64 = 1_700_000_000;
    const BASE_MS: i64 = BASE_SEC * 1000;

    #[test]
    fn outbound_and_inbound_tcp_aggregate_per_program_and_adapter() {
        let mut agg = TrafficAggregator::new();
        let owner_a = owner(100, r"C:\Apps\Browser.exe", "Browser.exe");

        agg.observe(
            r"\Device\NPF_{A}",
            TransportKind::Tcp,
            1500,
            TrafficDirection::Outbound,
            Some(&owner_a),
            BASE_MS + 100,
        );
        agg.observe(
            r"\Device\NPF_{A}",
            TransportKind::Tcp,
            3000,
            TrafficDirection::Inbound,
            Some(&owner_a),
            BASE_MS + 200,
        );

        let programs = agg.programs_sorted(BASE_MS + 300);
        assert_eq!(programs.len(), 1);
        let p = &programs[0];
        assert_eq!(p.key, r"c:\apps\browser.exe");
        assert_eq!(p.path.as_deref(), Some(r"C:\Apps\Browser.exe"));
        assert_eq!(p.name, "Browser.exe");
        assert!(p.is_path_known);
        assert_eq!(p.pids, vec![100]);
        assert_eq!(p.bytes_in, 3000);
        assert_eq!(p.bytes_out, 1500);
        assert_eq!(p.tcp_bytes_in, 3000);
        assert_eq!(p.tcp_bytes_out, 1500);
        assert_eq!(p.udp_bytes_in, 0);
        assert_eq!(p.udp_bytes_out, 0);
        assert_eq!(p.packets_in, 1);
        assert_eq!(p.packets_out, 1);
        assert_eq!(p.last_seen_unix_ms, BASE_MS + 200);

        let adapters = agg.adapters();
        assert_eq!(adapters.len(), 1);
        let a = &adapters[0];
        assert_eq!(a.device, r"\Device\NPF_{A}");
        assert_eq!(a.state, "running");
        assert_eq!(a.bytes_in, 3000);
        assert_eq!(a.bytes_out, 1500);
        assert_eq!(a.tcp_bytes_in, 3000);
        assert_eq!(a.tcp_bytes_out, 1500);
        assert_eq!(a.tcp_packets, 2);
        assert_eq!(a.udp_packets, 0);
        assert_eq!(a.received, 2);
        assert_eq!(a.dropped, 0);
    }

    #[test]
    fn udp_is_counted_separately() {
        let mut agg = TrafficAggregator::new();
        let owner_dns = owner(200, r"C:\Apps\Dns.exe", "Dns.exe");
        agg.observe(
            "dev0",
            TransportKind::Udp,
            512,
            TrafficDirection::Outbound,
            Some(&owner_dns),
            BASE_MS + 10,
        );
        agg.observe(
            "dev0",
            TransportKind::Udp,
            1024,
            TrafficDirection::Inbound,
            Some(&owner_dns),
            BASE_MS + 20,
        );
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            2048,
            TrafficDirection::Inbound,
            Some(&owner_dns),
            BASE_MS + 30,
        );

        let p = &agg.programs_sorted(BASE_MS + 40)[0];
        assert_eq!(p.bytes_in, 3072);
        assert_eq!(p.bytes_out, 512);
        assert_eq!(p.tcp_bytes_in, 2048);
        assert_eq!(p.tcp_bytes_out, 0);
        assert_eq!(p.udp_bytes_in, 1024);
        assert_eq!(p.udp_bytes_out, 512);
        assert_eq!(p.packets_in, 2);
        assert_eq!(p.packets_out, 1);

        let a = &agg.adapters()[0];
        assert_eq!(a.tcp_packets, 1);
        assert_eq!(a.udp_packets, 2);
        assert_eq!(a.bytes_in, 3072);
        assert_eq!(a.bytes_out, 512);
        assert_eq!(a.received, 3);
    }

    #[test]
    fn same_path_multiple_pids_merge_and_case_is_ignored() {
        let mut agg = TrafficAggregator::new();
        let first = owner(10, r"C:\Apps\Browser.exe", "Browser.exe");
        let second = owner(20, r"c:\apps\BROWSER.exe", "BROWSER.exe");
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            100,
            TrafficDirection::Outbound,
            Some(&first),
            BASE_MS,
        );
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            200,
            TrafficDirection::Inbound,
            Some(&second),
            BASE_MS + 1,
        );

        let programs = agg.programs_sorted(BASE_MS + 2);
        assert_eq!(programs.len(), 1);
        assert_eq!(programs[0].key, r"c:\apps\browser.exe");
        assert_eq!(programs[0].pids, vec![10, 20]);
        assert_eq!(programs[0].bytes_in, 200);
        assert_eq!(programs[0].bytes_out, 100);
    }

    #[test]
    fn unknown_path_uses_pid_key_and_missing_owner_is_unattributed() {
        let mut agg = TrafficAggregator::new();
        let unknown_path = PortOwner::unknown(777);
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            50,
            TrafficDirection::Outbound,
            Some(&unknown_path),
            BASE_MS,
        );
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            70,
            TrafficDirection::Unattributed,
            Some(&unknown_path),
            BASE_MS + 1,
        );

        let programs = agg.programs_sorted(BASE_MS + 2);
        assert_eq!(programs.len(), 2);
        let pid_program = programs.iter().find(|p| p.key == "pid:777").unwrap();
        assert!(pid_program.path.is_none());
        assert!(!pid_program.is_path_known);
        assert_eq!(pid_program.pids, vec![777]);
        assert_eq!(pid_program.name, "pid:777");
        assert_eq!(pid_program.bytes_out, 50);

        let unattributed = programs.iter().find(|p| p.key == UNATTRIBUTED_KEY).unwrap();
        assert!(unattributed.path.is_none());
        assert_eq!(unattributed.name, UNATTRIBUTED_NAME);
        assert!(!unattributed.is_path_known);
        assert!(unattributed.pids.is_empty());
        assert_eq!(unattributed.bytes_in, 70);
        assert_eq!(unattributed.packets_in, 1);

        let a = &agg.adapters()[0];
        assert_eq!(a.bytes_in, 70);
        assert_eq!(a.bytes_out, 50);
        assert_eq!(a.received, 2);
    }

    #[test]
    fn export_sorts_by_total_traffic_desc_then_key() {
        let mut agg = TrafficAggregator::new();
        for (pid, path, bytes) in [
            (1, r"C:\Small.exe", 10u32),
            (2, r"C:\Big.exe", 500),
            (3, r"C:\TieB.exe", 100),
            (4, r"C:\TieA.exe", 100),
        ] {
            let o = owner(pid, path, "");
            agg.observe(
                "dev0",
                TransportKind::Tcp,
                bytes,
                TrafficDirection::Inbound,
                Some(&o),
                BASE_MS,
            );
        }
        let programs = agg.programs_sorted(BASE_MS);
        let keys: Vec<&str> = programs.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                r"c:\big.exe",
                r"c:\tiea.exe",
                r"c:\tieb.exe",
                r"c:\small.exe"
            ]
        );
    }

    #[test]
    fn series_aligns_600_seconds_and_pads_missing_seconds_with_zero() {
        let mut agg = TrafficAggregator::new();
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            100,
            TrafficDirection::Inbound,
            None,
            BASE_MS + 250,
        );
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            200,
            TrafficDirection::Outbound,
            None,
            BASE_MS + 900,
        );
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            400,
            TrafficDirection::Inbound,
            None,
            BASE_MS + 1200,
        );

        let series = agg.series(BASE_MS + 1500);
        assert_eq!(series.interval_ms, 1000);
        assert_eq!(series.bytes_in.len(), SERIES_POINTS);
        assert_eq!(series.bytes_out.len(), SERIES_POINTS);
        assert_eq!(
            series.start_unix_ms,
            (BASE_SEC + 1 - SERIES_POINTS as i64 + 1) * 1000
        );
        // 最后一秒 = BASE_SEC+1，倒数第二秒 = BASE_SEC
        assert_eq!(series.bytes_in[SERIES_POINTS - 2], 100);
        assert_eq!(series.bytes_out[SERIES_POINTS - 2], 200);
        assert_eq!(series.bytes_in[SERIES_POINTS - 1], 400);
        assert_eq!(series.bytes_out[SERIES_POINTS - 1], 0);
        assert_eq!(series.bytes_in[SERIES_POINTS - 3], 0);

        // 推进 60 秒：旧数据仍在 600 秒窗口内但位置前移
        agg.tick(BASE_MS + 60_000);
        let later = agg.series(BASE_MS + 60_000);
        assert_eq!(later.bytes_in.len(), SERIES_POINTS);
        assert_eq!(
            later.start_unix_ms,
            (BASE_SEC + 60 - SERIES_POINTS as i64 + 1) * 1000
        );
        assert_eq!(later.bytes_in[539], 100);
        assert_eq!(later.bytes_out[539], 200);
        assert_eq!(later.bytes_in[540], 400);
        assert_eq!(later.bytes_out[540], 0);

        // 再推进到 601 秒后：旧桶被裁剪/补零
        agg.tick(BASE_MS + 601_000);
        let later = agg.series(BASE_MS + 601_000);
        assert_eq!(later.bytes_in.len(), SERIES_POINTS);
        assert!(later.bytes_in.iter().all(|v| *v == 0));
        assert!(later.bytes_out.iter().all(|v| *v == 0));
        assert_eq!(
            later.start_unix_ms,
            (BASE_SEC + 601 - SERIES_POINTS as i64 + 1) * 1000
        );
    }

    #[test]
    fn rates_use_three_second_average_and_one_second_pps() {
        let mut agg = TrafficAggregator::new();
        // 第 0 秒: in 3000, 2 packets
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            1000,
            TrafficDirection::Inbound,
            None,
            BASE_MS + 100,
        );
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            2000,
            TrafficDirection::Inbound,
            None,
            BASE_MS + 200,
        );
        // 第 1 秒: out 1500, 1 packet
        agg.observe(
            "dev0",
            TransportKind::Tcp,
            1500,
            TrafficDirection::Outbound,
            None,
            BASE_MS + 1100,
        );
        agg.tick(BASE_MS + 1200);

        let rates = agg.rates(BASE_MS + 1200);
        assert_eq!(rates.rate_in_bps, 1000); // 3000 / 3
        assert_eq!(rates.rate_out_bps, 500); // 1500 / 3
        assert_eq!(rates.pps, 1);

        // 第 3 秒时第 0 秒退出 3 秒窗口
        let rates = agg.rates(BASE_MS + 3100);
        assert_eq!(rates.rate_in_bps, 0);
        assert_eq!(rates.rate_out_bps, 500);
        assert_eq!(rates.pps, 0);
    }

    #[test]
    fn rates_from_full_size_packets_report_megabytes_per_second() {
        let mut agg = TrafficAggregator::new();
        for sec in 0..3 {
            for index in 0..1000 {
                agg.observe(
                    "dev0",
                    TransportKind::Tcp,
                    1500,
                    TrafficDirection::Inbound,
                    None,
                    BASE_MS + sec * 1000 + index,
                );
            }
        }
        let rates = agg.rates(BASE_MS + 2500);
        assert_eq!(rates.rate_in_bps, 1_500_000);
        assert_eq!(rates.rate_out_bps, 0);
    }

    #[test]
    fn load_restores_and_clear_resets_everything() {
        let mut agg = TrafficAggregator::new();
        let dto = TrafficProgramDto {
            key: r"c:\apps\persisted.exe".to_string(),
            path: Some(r"C:\Apps\Persisted.exe".to_string()),
            name: "Persisted.exe".to_string(),
            is_path_known: true,
            pids: vec![5, 9],
            bytes_in: 1000,
            bytes_out: 2000,
            tcp_bytes_in: 600,
            tcp_bytes_out: 1500,
            udp_bytes_in: 400,
            udp_bytes_out: 500,
            packets_in: 3,
            packets_out: 4,
            last_seen_unix_ms: 1234,
        };
        let adapter_dto = TrafficAdapterDto {
            device: "dev0".to_string(),
            name: "Ethernet".to_string(),
            state: "stopped".to_string(),
            last_error: None,
            bytes_in: 10,
            bytes_out: 20,
            tcp_bytes_in: 5,
            tcp_bytes_out: 10,
            udp_bytes_in: 5,
            udp_bytes_out: 10,
            tcp_packets: 1,
            udp_packets: 2,
            received: 3,
            dropped: 4,
        };
        agg.load_programs(std::slice::from_ref(&dto));
        agg.load_adapters(std::slice::from_ref(&adapter_dto));
        assert_eq!(agg.programs_sorted(0), vec![dto]);
        assert_eq!(agg.adapters(), vec![adapter_dto]);

        // 加载后继续累加保持分项
        let o = owner(5, r"C:\Apps\Persisted.exe", "Persisted.exe");
        agg.observe(
            "dev0",
            TransportKind::Udp,
            100,
            TrafficDirection::Outbound,
            Some(&o),
            BASE_MS,
        );
        let after = &agg.programs_sorted(BASE_MS)[0];
        assert_eq!(after.udp_bytes_out, 600);
        assert_eq!(after.tcp_bytes_out, 1500);
        assert_eq!(after.bytes_out, 2100);

        agg.clear();
        assert!(agg.programs_sorted(0).is_empty());
        assert!(agg.adapters().is_empty());
        let series = agg.series(BASE_MS);
        assert!(series.bytes_in.iter().all(|v| *v == 0));
        assert!(series.bytes_out.iter().all(|v| *v == 0));
        assert_eq!(agg.rates(BASE_MS).pps, 0);
        assert_eq!(agg.program_count(), 0);
        assert_eq!(agg.adapter_count(), 0);
    }

    #[test]
    fn adapter_state_and_dropped_counters_update() {
        let mut agg = TrafficAggregator::new();
        agg.set_adapter_state("dev0", "Intel NIC", "failed", Some("open failed"));
        agg.add_adapter_dropped("dev0", 5);
        agg.add_adapter_stats("dev0", 2, 3);
        let a = &agg.adapters()[0];
        assert_eq!(a.name, "Intel NIC");
        assert_eq!(a.state, "failed");
        assert_eq!(a.last_error.as_deref(), Some("open failed"));
        assert_eq!(a.received, 2);
        assert_eq!(a.dropped, 8);

        agg.set_adapter_state("dev0", "Intel NIC", "running", None);
        let a = &agg.adapters()[0];
        assert_eq!(a.state, "running");
        assert!(a.last_error.is_none());
    }
}
