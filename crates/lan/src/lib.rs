//! Pure domain library for LAN security analysis.
//!
//! The crate parses synthetic or captured Ethernet frames (Ethernet II with
//! optional 802.1Q/802.1ad VLAN tags, ARP, IPv4/IPv6, ICMPv6, UDP, DHCPv4,
//! DHCPv6, DNS, NBNS, LLMNR, mDNS) and produces [`LanEventDraft`] findings plus
//! a bounded [`LanDevice`] inventory. It also provides read-only Windows
//! adapter/environment snapshot helpers, virtual-adapter filtering and an
//! active LAN device scanner. It performs no capture or persistence.

mod analyzer;
mod environment;
mod neighbor;
mod packet;
mod scan;
mod util;
mod vendor;

pub use analyzer::{normalize_legacy_dns_summary, LanAnalyzer, LanDevice, LanEventDraft};
pub use environment::{
    enumerate_adapters, is_virtual_adapter, map_environment, prefix_to_mask, scan_adapters,
    scan_adapters_from, snapshot_environment, AdapterSnapshot, AdapterUnicast, DhcpServerInfo,
    GatewayInfo, ScanAdapter,
};
pub use neighbor::arp_cache_entries;
pub use scan::{
    enumerate_hosts, parse_netbios_name, scan_lan, ScanDevice, MAX_SCAN_HOSTS_PER_ADAPTER,
};
pub use vendor::vendor_for_mac;

/// Canonicalize an IP or MAC string for case-insensitive trusted matching.
pub fn canonical_trust_token(value: &str) -> Option<String> {
    util::canonical_address_token(value)
}
