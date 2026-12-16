//! Npcap 动态绑定与抓包封装。
//!
//! 本 crate 提供：
//! - Npcap 安装探测（[`find_wpcap_path`]、[`read_version`]、[`npcap_info`]）；
//! - 通过 `LoadLibraryW` 动态加载 `wpcap.dll` 的 [`NpcapLibrary`]；
//! - 独占句柄的实时抓包会话 [`NpcapSession`]；
//! - 面向流量统计的报文头解析模块 [`packet`]。
//!
//! 不静态链接 wpcap，缺失 Npcap 时所有加载函数返回 `Err`，不会导致进程无法启动。

mod ffi;
mod info;
mod library;
mod session;

pub mod packet;

pub use info::{find_wpcap_path, npcap_info, read_version, NpcapInfo, NpcapState};
pub use library::{NpcapDevice, NpcapLibrary, PCAP_IF_LOOPBACK, PCAP_IF_RUNNING, PCAP_IF_UP};
pub use session::{CapturedPacket, NpcapSession, PcapStats};
