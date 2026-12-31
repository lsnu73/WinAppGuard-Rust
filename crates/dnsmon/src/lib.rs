//! 独立可选 DNS 监控纯逻辑：DNS 绕过检测、DNS 响应 TTL 解析与聚合。
//!
//! 设计约束：
//! - 不保存原始报文或负载；只保留计数、最近远端地址摘要、域名与 TTL/应答地址聚合；
//! - DNS 绕过只按流元数据（出站 + 远端端口 53/853 + 远端不在系统 DNS 白名单）判断；
//! - DNS TTL 只解析 UDP/53 响应里的 A/AAAA 记录，不解析 TCP DNS；
//! - 与流量统计完全独立，无共享状态文件。

mod bypass;
mod dns;
mod frame;
mod system_dns;
mod ttl;

#[cfg(test)]
mod test_support;

pub use bypass::{
    BypassDetector, BypassSnapshot, FlowObservation, TransportProtocol, SYSTEM_DNS_REFRESH_MS,
};
pub use dns::{parse_dns_response, DnsResponseObservation};
pub use frame::{observe_frame, parse_frame, FrameOutcome, FramePacket};
pub use system_dns::system_dns_servers;
pub use ttl::{
    TtlSnapshot, TtlTracker, MAX_DOMAINS, MAX_DOMAINS_LIMIT, MIN_DOMAINS, SHORT_TTL_SECONDS,
    TTL_WINDOW_MS,
};

/// 当前 Unix 毫秒时间（仅内部默认时钟用，测试可注入时间）。
pub(crate) fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}
