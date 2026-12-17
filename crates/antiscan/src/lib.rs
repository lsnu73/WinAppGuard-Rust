//! P5 反扫描纯领域逻辑：探测报文解析（TCP SYN / UDP / ICMP Echo）、去重、
//! UDP 监听端口表、来源扫描检测与本机地址枚举。

mod analyzer;
mod dedup;
mod local_ip;
mod packet;
mod udp_listeners;

pub use analyzer::{Alert, AntiScanAnalyzer, Sensitivity, UdpPortFilter};
pub use dedup::ProbeDeduplicator;
pub use local_ip::local_ip_addresses;
pub use packet::{
    parse_probe_packet, parse_syn_packet, InboundProbe, ParsedProbe, ProbeProtocol, SynPacket,
    LINKTYPE_ETHERNET, LINKTYPE_LOOP, LINKTYPE_NULL, LINKTYPE_RAW, LINKTYPE_RAW_ALT,
};
pub use udp_listeners::{
    active_udp_listener_ports, UdpListenerTable, UdpPortProvider, REFRESH_INTERVAL_MS,
};
