//! 服务端流量统计纯逻辑：端点归属表、程序/网卡聚合、10 分钟曲线与速率。

pub mod aggregator;
pub mod owner;

pub use aggregator::{
    TrafficAggregator, TrafficRates, TransportKind, SERIES_INTERVAL_MS, SERIES_POINTS,
    SERIES_WINDOW_SECS, UNATTRIBUTED_KEY, UNATTRIBUTED_NAME,
};
pub use owner::{resolve_direction, resolve_endpoint, PortOwner, PortOwnerTable};

/// 数据包方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrafficDirection {
    /// 下载/入站：目的端口命中本地归属。
    Inbound,
    /// 上传/出站：源端口命中本地归属。
    Outbound,
    /// 源/目的端口都未命中本地归属。
    Unattributed,
}

impl From<npcap::packet::TransportProtocol> for TransportKind {
    fn from(protocol: npcap::packet::TransportProtocol) -> Self {
        match protocol {
            npcap::packet::TransportProtocol::Tcp => TransportKind::Tcp,
            npcap::packet::TransportProtocol::Udp => TransportKind::Udp,
        }
    }
}
