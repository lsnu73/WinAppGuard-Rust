//! P5 反扫描纯领域逻辑：SYN 报文解析、来源扫描检测与本机地址枚举。

mod analyzer;
mod local_ip;
mod packet;

pub use analyzer::{Alert, AntiScanAnalyzer, Sensitivity};
pub use local_ip::local_ip_addresses;
pub use packet::{parse_syn_packet, SynPacket};
