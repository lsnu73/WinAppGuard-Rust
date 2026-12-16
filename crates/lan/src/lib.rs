//! Pure domain library for LAN security analysis.
//!
//! The crate parses synthetic or captured Ethernet frames (Ethernet II with
//! optional 802.1Q/802.1ad VLAN tags, ARP, IPv4/IPv6, ICMPv6, UDP, DHCPv4,
//! DHCPv6, DNS, NBNS, LLMNR, mDNS) and produces [`LanEventDraft`] findings plus
//! a bounded [`LanDevice`] inventory. It performs no I/O, spawning, or UI work.

mod analyzer;
mod neighbor;
mod packet;
mod util;
mod vendor;

pub use analyzer::{LanAnalyzer, LanDevice, LanEventDraft};
pub use neighbor::arp_cache_entries;
pub use vendor::vendor_for_mac;
