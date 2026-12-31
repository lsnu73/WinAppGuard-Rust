#![allow(clippy::too_many_arguments)]

use std::net::{Ipv4Addr, Ipv6Addr};

use lan::{arp_cache_entries, vendor_for_mac, LanAnalyzer, LanDevice};

fn mac(s: &str) -> [u8; 6] {
    let hex: Vec<u8> = s
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let mut out = [0u8; 6];
    out.copy_from_slice(&hex[..6]);
    out
}

fn ip4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn ip6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn eth_vlan(dst: [u8; 6], src: [u8; 6], tags: &[u16], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    for (i, tpid) in tags.iter().enumerate() {
        out.extend_from_slice(&tpid.to_be_bytes());
        out.extend_from_slice(&(0x0064u16 + i as u16).to_be_bytes());
    }
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn arp_payload(op: u16, smac: [u8; 6], sip: Ipv4Addr, tmac: [u8; 6], tip: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0x0800u16.to_be_bytes());
    out.push(6);
    out.push(4);
    out.extend_from_slice(&op.to_be_bytes());
    out.extend_from_slice(&smac);
    out.extend_from_slice(&sip.octets());
    out.extend_from_slice(&tmac);
    out.extend_from_slice(&tip.octets());
    out
}

fn arp_frame(smac: [u8; 6], sip: &str, op: u16) -> Vec<u8> {
    let broadcast = [0xffu8; 6];
    let payload = arp_payload(op, smac, ip4(sip), [0u8; 6], ip4("192.168.1.1"));
    eth(broadcast, smac, 0x0806, &payload)
}

fn ipv4_packet(src: &str, dst: &str, proto: u8, payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut out = Vec::new();
    out.push(0x45);
    out.push(0);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(64);
    out.push(proto);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&ip4(src).octets());
    out.extend_from_slice(&ip4(dst).octets());
    out.extend_from_slice(payload);
    out
}

fn udp_packet(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn ipv4_udp_frame(
    src_mac: [u8; 6],
    src_ip: &str,
    dst_mac: [u8; 6],
    dst_ip: &str,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = udp_packet(sport, dport, payload);
    let ip = ipv4_packet(src_ip, dst_ip, 17, &udp);
    eth(dst_mac, src_mac, 0x0800, &ip)
}

fn ipv6_packet(src: &str, dst: &str, next: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(0x60);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.push(next);
    out.push(64);
    out.extend_from_slice(&ip6(src).octets());
    out.extend_from_slice(&ip6(dst).octets());
    out.extend_from_slice(payload);
    out
}

fn ipv6_frame(
    src_mac: [u8; 6],
    src_ip: &str,
    dst_mac: [u8; 6],
    dst_ip: &str,
    next: u8,
    payload: &[u8],
) -> Vec<u8> {
    let ip = ipv6_packet(src_ip, dst_ip, next, payload);
    eth(dst_mac, src_mac, 0x86dd, &ip)
}

fn dhcpv4_payload(
    op: u8,
    ciaddr: Ipv4Addr,
    yiaddr: Ipv4Addr,
    siaddr: Ipv4Addr,
    chaddr: [u8; 6],
    options: &[u8],
    bad_cookie: bool,
) -> Vec<u8> {
    let mut out = vec![0u8; 236];
    out[0] = op;
    out[1] = 1;
    out[2] = 6;
    out[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    out[12..16].copy_from_slice(&ciaddr.octets());
    out[16..20].copy_from_slice(&yiaddr.octets());
    out[20..24].copy_from_slice(&siaddr.octets());
    out[28..34].copy_from_slice(&chaddr);
    if bad_cookie {
        out.extend_from_slice(&[0x63, 0x82, 0x53, 0x64]);
    } else {
        out.extend_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    }
    out.extend_from_slice(options);
    out
}

fn dhcp_opt(code: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![code, data.len() as u8];
    out.extend_from_slice(data);
    out
}

fn dhcpv4_reply_options(
    msg_type: u8,
    server: Ipv4Addr,
    router: Option<Ipv4Addr>,
    hostname: Option<&str>,
) -> Vec<u8> {
    let mut opts = Vec::new();
    opts.extend(dhcp_opt(53, &[msg_type]));
    opts.extend(dhcp_opt(54, &server.octets()));
    if let Some(router) = router {
        opts.extend(dhcp_opt(3, &router.octets()));
    }
    if let Some(hostname) = hostname {
        opts.extend(dhcp_opt(12, hostname.as_bytes()));
    }
    opts.push(255);
    opts
}

fn dhcpv4_request_options(hostname: &str, requested: Ipv4Addr) -> Vec<u8> {
    let mut opts = Vec::new();
    opts.extend(dhcp_opt(53, &[3]));
    opts.extend(dhcp_opt(50, &requested.octets()));
    opts.extend(dhcp_opt(12, hostname.as_bytes()));
    opts.push(255);
    opts
}

fn icmpv6_ra(prefix: Option<(Ipv6Addr, u8)>, src_mac: Option<[u8; 6]>) -> Vec<u8> {
    let mut out = vec![134, 0, 0, 0, 64, 0, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
    if let Some(mac) = src_mac {
        out.extend_from_slice(&[1, 1]);
        out.extend_from_slice(&mac);
    }
    if let Some((prefix, plen)) = prefix {
        out.extend_from_slice(&[3, 4, plen, 0]);
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&prefix.octets());
    }
    out
}

fn icmpv6_ns(target: Ipv6Addr, mac: [u8; 6]) -> Vec<u8> {
    let mut out = vec![135, 0, 0, 0, 0, 0, 0, 0];
    out.extend_from_slice(&target.octets());
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&mac);
    out
}

fn icmpv6_na(target: Ipv6Addr, mac: [u8; 6]) -> Vec<u8> {
    let mut out = vec![136, 0, 0, 0, 0x60, 0, 0, 0];
    out.extend_from_slice(&target.octets());
    out.extend_from_slice(&[2, 1]);
    out.extend_from_slice(&mac);
    out
}

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_response_payload(
    qname: Option<&str>,
    flags: u16,
    answers: &[(u16, Vec<u8>)],
    answer_class: u16,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(if qname.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    if let Some(name) = qname {
        out.extend(encode_dns_name(name));
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
    }
    for (rtype, rdata) in answers {
        if qname.is_some() {
            out.extend_from_slice(&[0xC0, 0x0C]);
        } else {
            out.extend(encode_dns_name("unsolicited.example"));
        }
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&answer_class.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

fn dns_a(name: &str, ip: &str) -> Vec<u8> {
    dns_response_payload(Some(name), 0x8180, &[(1, ip4(ip).octets().to_vec())], 1)
}

fn dns_response_frame(src_mac: [u8; 6], src_ip: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    ipv4_udp_frame(
        src_mac,
        src_ip,
        [0xff; 6],
        "192.168.1.100",
        port,
        50000,
        payload,
    )
}

fn encode_netbios_name(name: &str) -> Vec<u8> {
    let mut raw = [0x20u8; 16];
    for (i, b) in name.bytes().take(15).enumerate() {
        raw[i] = b.to_ascii_uppercase();
    }
    raw[15] = 0;
    let mut out = vec![32u8];
    for b in raw {
        out.push(b'A' + (b >> 4));
        out.push(b'A' + (b & 0x0f));
    }
    out.push(0);
    out
}

fn nbns_response_payload(name: &str, ip: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8500u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend(encode_netbios_name(name));
    out.extend_from_slice(&0x0020u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&0x0020u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&6u16.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&ip.octets());
    out
}

fn nbns_simplified_payload(name: &str, ip: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x8500u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend(encode_netbios_name(name));
    out.extend_from_slice(&ip.octets());
    out
}

fn dhcpv6_opt(code: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn dhcpv6_reply_payload(
    ia_addr: Option<Ipv6Addr>,
    dns: &[Ipv6Addr],
    use_option_15: bool,
) -> Vec<u8> {
    let mut out = vec![7, 0x11, 0x22, 0x33];
    let code = if use_option_15 { 15 } else { 2 };
    out.extend(dhcpv6_opt(code, &[0, 3, 0, 1, 0xaa, 0xbb]));
    if let Some(addr) = ia_addr {
        let mut ia = vec![0u8; 12];
        let mut iaaddr = addr.octets().to_vec();
        iaaddr.extend_from_slice(&[0u8; 8]);
        ia.extend(dhcpv6_opt(5, &iaaddr));
        out.extend(dhcpv6_opt(3, &ia));
    }
    for d in dns {
        out.extend(dhcpv6_opt(23, &d.octets()));
    }
    out
}

#[test]
fn ethernet_vlan_arp_and_device_update() {
    let mut analyzer = LanAnalyzer::new();
    let ip_a = "192.168.1.10";
    let mac_a = mac("00:50:56:aa:bb:01");

    let vlan1 = eth_vlan(
        [0xff; 6],
        mac_a,
        &[0x8100],
        0x0806,
        &arp_payload(1, mac_a, ip4(ip_a), [0; 6], ip4("192.168.1.1")),
    );
    assert!(analyzer.observe_frame(&vlan1, 1_000).is_empty());
    let devices = analyzer.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].mac, "00:50:56:AA:BB:01");
    assert_eq!(devices[0].ip, ip_a);
    assert_eq!(devices[0].vendor, "VMware");
    assert_eq!(devices[0].first_seen_unix_ms, 1_000);
    assert_eq!(devices[0].last_seen_unix_ms, 1_000);

    // Double VLAN and same MAC with a new IP updates the existing device.
    let ip_b = "192.168.1.11";
    let vlan2 = eth_vlan(
        [0xff; 6],
        mac_a,
        &[0x88A8, 0x8100],
        0x0806,
        &arp_payload(2, mac_a, ip4(ip_b), [0; 6], ip4("192.168.1.1")),
    );
    assert!(analyzer.observe_frame(&vlan2, 5_000).is_empty());
    let devices = analyzer.devices();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].ip, ip_b);
    assert_eq!(devices[0].first_seen_unix_ms, 1_000);
    assert_eq!(devices[0].last_seen_unix_ms, 5_000);

    // Same IP with a different MAC updates the IP-matched device.
    let mac_c = mac("00:15:5D:11:22:33");
    let ip_c = "192.168.1.99";
    analyzer.add_device(ip_c, "00:15:5d:11:22:33", "", 7_000);
    analyzer.add_device("192.168.1.12", "00-15-5D-11-22-33", "", 9_000);
    let devices = analyzer.devices();
    let dev = devices
        .iter()
        .find(|d| d.mac == "00:15:5D:11:22:33")
        .unwrap();
    assert_eq!(dev.ip, "192.168.1.12");
    assert_eq!(dev.vendor, "Microsoft Hyper-V");
    assert_eq!(mac_c, mac("00:15:5d:11:22:33"));
}

#[test]
fn device_table_bound_and_eviction() {
    let mut analyzer = LanAnalyzer::new();
    for i in 0..600u32 {
        let mac = format!("02:00:00:00:{:02X}:{:02X}", (i >> 8) & 0xff, i & 0xff);
        let ip = format!("10.1.{}.{}", (i >> 8) & 0xff, i & 0xff);
        analyzer.add_device(&ip, &mac, "", 1_000 + i as i64);
    }
    let devices = analyzer.devices();
    assert_eq!(devices.len(), 512);
    let oldest_mac = devices[0].mac.clone();
    assert!(!devices.iter().any(|d| d.mac == "02:00:00:00:00:00"));
    assert!(devices.iter().any(|d| d.mac == "02:00:00:00:02:57"));
    assert_eq!(devices[0].last_seen_unix_ms, 1_000 + 599);
    assert!(devices
        .windows(2)
        .all(|w| w[0].last_seen_unix_ms >= w[1].last_seen_unix_ms));
    assert_eq!(oldest_mac, "02:00:00:00:02:57");
    assert_eq!(devices.last().unwrap().mac, "02:00:00:00:00:58");
}

#[test]
fn load_devices_and_normalization() {
    let mut analyzer = LanAnalyzer::new();
    let loaded = vec![
        LanDevice {
            mac: "00:50:56:01:02:03".into(),
            ip: "192.168.1.5".into(),
            hostname: "alpha".into(),
            vendor: String::new(),
            first_seen_unix_ms: 100,
            last_seen_unix_ms: 400,
        },
        LanDevice {
            mac: "08-00-27-04-05-06".into(),
            ip: "192.168.1.6".into(),
            hostname: "beta".into(),
            vendor: "CustomVendor".into(),
            first_seen_unix_ms: 200,
            last_seen_unix_ms: 300,
        },
        LanDevice {
            mac: "ff:ff:ff:ff:ff:ff".into(),
            ip: "192.168.1.7".into(),
            hostname: "bad".into(),
            vendor: String::new(),
            first_seen_unix_ms: 0,
            last_seen_unix_ms: 0,
        },
    ];
    analyzer.load_devices(&loaded);
    let devices = analyzer.devices();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0].mac, "00:50:56:01:02:03");
    assert_eq!(devices[0].vendor, "VMware");
    assert_eq!(devices[0].hostname, "alpha");
    assert_eq!(devices[1].mac, "08:00:27:04:05:06");
    assert_eq!(devices[1].vendor, "CustomVendor");
    assert_eq!(devices[1].first_seen_unix_ms, 200);
    assert_eq!(devices[1].last_seen_unix_ms, 300);

    // Loading an updated record merges into the existing device.
    analyzer.load_devices(&[LanDevice {
        mac: "08:00:27:04:05:06".into(),
        ip: "192.168.1.8".into(),
        hostname: "beta2".into(),
        vendor: "VirtualBox".into(),
        first_seen_unix_ms: 50,
        last_seen_unix_ms: 900,
    }]);
    let devices = analyzer.devices();
    assert_eq!(devices.len(), 2);
    assert_eq!(devices[0].mac, "08:00:27:04:05:06");
    assert_eq!(devices[0].ip, "192.168.1.8");
    assert_eq!(devices[0].hostname, "beta2");
    assert_eq!(devices[0].first_seen_unix_ms, 50);
    assert_eq!(devices[0].last_seen_unix_ms, 900);
}

#[test]
fn arp_conflict_trusted_and_reset() {
    let mut analyzer = LanAnalyzer::new();
    let mac_a = mac("00:50:56:00:00:01");
    let mac_b = mac("00:50:56:00:00:02");
    let mac_c = mac("00:50:56:00:00:03");

    assert!(analyzer
        .observe_frame(&arp_frame(mac_a, "192.168.1.1", 2), 1_000)
        .is_empty());
    let events = analyzer.observe_frame(&arp_frame(mac_b, "192.168.1.1", 2), 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "arp");
    assert_eq!(events[0].severity, "high");
    assert_eq!(events[0].source_ip, "192.168.1.1");
    assert_eq!(events[0].source_mac, "00:50:56:00:00:02");
    assert!(events[0].summary.contains("ARP 映射变化/疑似欺骗"));

    // Cooldown suppresses repeated alerts from the same source.
    assert!(analyzer
        .observe_frame(&arp_frame(mac_c, "192.168.1.1", 2), 3_000)
        .is_empty());
    let events = analyzer.observe_frame(&arp_frame(mac_c, "192.168.1.1", 2), 62_001);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "arp");

    // Trusted source suppresses the alert and is case-insensitive.
    analyzer.set_trusted(&["bb:bb:bb:bb:bb:bb".into()]);
    assert!(analyzer.is_trusted("BB:BB:BB:BB:BB:BB"));
    assert!(analyzer.is_trusted("127.0.0.1"));
    assert!(!analyzer.is_trusted("192.168.1.200"));
    let mac_trusted = mac("bb:bb:bb:bb:bb:bb");
    let events = analyzer.observe_frame(&arp_frame(mac_trusted, "192.168.1.1", 2), 130_000);
    assert!(events.is_empty());

    // Reset clears baselines/cooldowns but keeps devices and trusted.
    let device_count = analyzer.devices().len();
    analyzer.reset_baseline();
    assert_eq!(analyzer.devices().len(), device_count);
    assert_eq!(analyzer.learned_servers(), vec!["BB:BB:BB:BB:BB:BB"]);
    let events = analyzer.observe_frame(&arp_frame(mac_b, "192.168.1.1", 2), 130_001);
    assert!(events.is_empty());
    let events = analyzer.observe_frame(&arp_frame(mac_a, "192.168.1.1", 2), 130_002);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "arp");
}

#[test]
fn dhcp_baseline_rogue_gateway_and_trusted() {
    let mut analyzer = LanAnalyzer::new();
    let srv_mac = mac("00:15:5D:00:00:01");
    let cli_mac = mac("00:50:56:00:00:10");
    let rogue_mac = mac("00:50:56:00:00:66");

    // Client DHCP REQUEST from 0.0.0.0 with hostname option 12.
    let req_opts = dhcpv4_request_options("laptop", ip4("192.168.1.100"));
    let req_payload = dhcpv4_payload(
        1,
        ip4("0.0.0.0"),
        ip4("0.0.0.0"),
        ip4("0.0.0.0"),
        cli_mac,
        &req_opts,
        false,
    );
    let req_frame = ipv4_udp_frame(
        cli_mac,
        "0.0.0.0",
        [0xff; 6],
        "255.255.255.255",
        68,
        67,
        &req_payload,
    );
    assert!(analyzer.observe_frame(&req_frame, 500).is_empty());

    // Baseline DHCP OFFER.
    let offer_opts = dhcpv4_reply_options(2, ip4("192.168.1.1"), Some(ip4("192.168.1.1")), None);
    let offer_payload = dhcpv4_payload(
        2,
        ip4("0.0.0.0"),
        ip4("192.168.1.100"),
        ip4("192.168.1.1"),
        cli_mac,
        &offer_opts,
        false,
    );
    let offer_frame = ipv4_udp_frame(
        srv_mac,
        "192.168.1.1",
        [0xff; 6],
        "255.255.255.255",
        67,
        68,
        &offer_payload,
    );
    assert!(analyzer.observe_frame(&offer_frame, 1_000).is_empty());
    let devices = analyzer.devices();
    let client = devices
        .iter()
        .find(|d| d.mac == "00:50:56:00:00:10")
        .unwrap();
    assert_eq!(client.ip, "192.168.1.100");
    assert_eq!(client.hostname, "laptop");
    assert!(devices.iter().any(|d| d.ip == "192.168.1.1"));

    // Rogue OFFER with a different server id and gateway.
    let rogue_opts = dhcpv4_reply_options(2, ip4("192.168.1.66"), Some(ip4("192.168.1.66")), None);
    let rogue_payload = dhcpv4_payload(
        2,
        ip4("0.0.0.0"),
        ip4("192.168.1.150"),
        ip4("192.168.1.66"),
        cli_mac,
        &rogue_opts,
        false,
    );
    let rogue_frame = ipv4_udp_frame(
        rogue_mac,
        "192.168.1.66",
        [0xff; 6],
        "255.255.255.255",
        67,
        68,
        &rogue_payload,
    );
    let events = analyzer.observe_frame(&rogue_frame, 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "dhcp");
    assert_eq!(events[0].severity, "high");
    assert!(events[0].summary.contains("发现非预期 DHCP 服务器"));
    assert!(analyzer.observe_frame(&rogue_frame, 3_000).is_empty());
    let events = analyzer.observe_frame(&rogue_frame, 62_001);
    assert_eq!(events.len(), 1);

    // Baseline server offering a different gateway yields a medium event.
    let gw_opts = dhcpv4_reply_options(5, ip4("192.168.1.1"), Some(ip4("192.168.1.254")), None);
    let gw_payload = dhcpv4_payload(
        2,
        ip4("0.0.0.0"),
        ip4("192.168.1.100"),
        ip4("192.168.1.1"),
        cli_mac,
        &gw_opts,
        false,
    );
    let gw_frame = ipv4_udp_frame(
        srv_mac,
        "192.168.1.1",
        [0xff; 6],
        "255.255.255.255",
        67,
        68,
        &gw_payload,
    );
    let events = analyzer.observe_frame(&gw_frame, 4_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "dhcp");
    assert_eq!(events[0].severity, "medium");
    assert!(events[0].summary.contains("网关"));

    // Trusted rogue server id is suppressed.
    analyzer.set_trusted(&["192.168.1.66".into()]);
    assert!(analyzer.observe_frame(&rogue_frame, 70_000).is_empty());
    let learned = analyzer.learned_servers();
    assert!(learned.contains(&"192.168.1.1".to_string()));
    assert!(learned.contains(&"192.168.1.66".to_string()));

    // Invalid DHCP (bad cookie / truncated) is ignored without panic.
    let bad_payload = dhcpv4_payload(
        2,
        ip4("0.0.0.0"),
        ip4("192.168.1.100"),
        ip4("192.168.1.1"),
        cli_mac,
        &offer_opts,
        true,
    );
    let bad_frame = ipv4_udp_frame(
        srv_mac,
        "192.168.1.1",
        [0xff; 6],
        "255.255.255.255",
        67,
        68,
        &bad_payload,
    );
    assert!(analyzer.observe_frame(&bad_frame, 80_000).is_empty());
    let truncated = ipv4_udp_frame(
        srv_mac,
        "192.168.1.1",
        [0xff; 6],
        "255.255.255.255",
        67,
        68,
        &offer_payload[..100],
    );
    assert!(analyzer.observe_frame(&truncated, 80_001).is_empty());
}

#[test]
fn ipv6_ra_ns_na_and_dhcpv6() {
    let mut analyzer = LanAnalyzer::new();
    let r1_mac = mac("00:1B:21:00:00:01");
    let ra1 = icmpv6_ra(Some((ip6("2001:db8:1::"), 64)), Some(r1_mac));
    let ra1_frame = ipv6_frame(
        r1_mac,
        "fe80::1",
        [0x33, 0x33, 0, 0, 0, 1],
        "ff02::1",
        58,
        &ra1,
    );
    assert!(analyzer.observe_frame(&ra1_frame, 1_000).is_empty());
    assert!(analyzer
        .devices()
        .iter()
        .any(|d| d.ip == "fe80::1" && d.mac == "00:1B:21:00:00:01"));

    // RA carried after a hop-by-hop extension header from a new router.
    let r2_mac2 = mac("3C:97:0E:00:00:02");
    let ra2 = icmpv6_ra(Some((ip6("2001:db8:2::"), 64)), Some(r2_mac2));
    let mut ext = vec![58u8, 0, 0, 0, 0, 0, 0, 0];
    ext.extend_from_slice(&ra2);
    let ra2_frame = ipv6_frame(
        r2_mac2,
        "fe80::2",
        [0x33, 0x33, 0, 0, 0, 1],
        "ff02::1",
        0,
        &ext,
    );
    let events = analyzer.observe_frame(&ra2_frame, 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "ipv6");
    assert_eq!(events[0].severity, "high");
    assert!(events[0].summary.contains("发现新的 IPv6 路由器通告"));
    assert!(analyzer.observe_frame(&ra2_frame, 3_000).is_empty());

    // Trusted new RA source is suppressed.
    let trusted_ra_mac = mac("00:15:5D:00:00:AA");
    analyzer.set_trusted(&["fe80::3".into()]);
    let ra3 = icmpv6_ra(None, Some(trusted_ra_mac));
    let ra3_frame = ipv6_frame(
        trusted_ra_mac,
        "fe80::3",
        [0x33, 0x33, 0, 0, 0, 1],
        "ff02::1",
        58,
        &ra3,
    );
    assert!(analyzer.observe_frame(&ra3_frame, 4_000).is_empty());

    // NS is parsed and updates the source device without events.
    let host_mac = mac("52:54:00:00:00:10");
    let ns = icmpv6_ns(ip6("2001:db8:1::10"), host_mac);
    let ns_frame = ipv6_frame(
        host_mac,
        "fe80::10",
        [0x33, 0x33, 0, 0, 0, 1],
        "ff02::1:ff00:10",
        58,
        &ns,
    );
    assert!(analyzer.observe_frame(&ns_frame, 5_000).is_empty());
    assert!(analyzer.devices().iter().any(|d| d.ip == "fe80::10"));

    // NA conflict: same target IPv6, different MAC.
    let other_mac = mac("52:54:00:00:00:20");
    let na_a = icmpv6_na(ip6("2001:db8:1::10"), host_mac);
    let na_a_frame = ipv6_frame(
        host_mac,
        "fe80::10",
        [0x33, 0x33, 0, 0, 0, 1],
        "ff02::1",
        58,
        &na_a,
    );
    assert!(analyzer.observe_frame(&na_a_frame, 6_000).is_empty());
    let na_b = icmpv6_na(ip6("2001:db8:1::10"), other_mac);
    let na_b_frame = ipv6_frame(
        other_mac,
        "fe80::20",
        [0x33, 0x33, 0, 0, 0, 1],
        "ff02::1",
        58,
        &na_b,
    );
    let events = analyzer.observe_frame(&na_b_frame, 7_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "ipv6");
    assert_eq!(events[0].severity, "high");
    assert!(events[0].summary.contains("IPv6 邻居映射变化/疑似欺骗"));
    assert!(analyzer.observe_frame(&na_b_frame, 8_000).is_empty());

    // DHCPv6 REPLY baseline, device IA_NA address, DNS option, rogue server.
    let srv_mac = mac("00:15:5D:00:00:02");
    let cli_mac = mac("00:50:56:00:00:20");
    let reply = dhcpv6_reply_payload(
        Some(ip6("2001:db8:1::100")),
        &[ip6("2001:db8:1::53")],
        false,
    );
    let reply_udp = udp_packet(547, 546, &reply);
    let reply_frame = ipv6_frame(
        srv_mac,
        "2001:db8:1::1",
        cli_mac,
        "2001:db8:1::100",
        17,
        &reply_udp,
    );
    assert!(analyzer.observe_frame(&reply_frame, 9_000).is_empty());
    assert!(analyzer
        .devices()
        .iter()
        .any(|d| d.ip == "2001:db8:1::100" && d.mac == "00:50:56:00:00:20"));
    let learned = analyzer.learned_servers();
    assert!(learned.contains(&"2001:db8:1::1".to_string()));
    assert!(learned.contains(&"2001:db8:1::53".to_string()));

    let rogue_reply = dhcpv6_reply_payload(None, &[], true);
    let rogue_udp = udp_packet(547, 546, &rogue_reply);
    let rogue_frame = ipv6_frame(
        cli_mac,
        "2001:db8:1::99",
        [0x33, 0x33, 0, 0, 0, 1],
        "ff02::1:2",
        17,
        &rogue_udp,
    );
    let events = analyzer.observe_frame(&rogue_frame, 10_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "ipv6");
    assert_eq!(events[0].severity, "high");
    assert!(events[0].summary.contains("发现非预期 DHCPv6 服务器"));
    assert!(analyzer.observe_frame(&rogue_frame, 11_000).is_empty());
}

#[test]
fn dns_security_and_trusted() {
    let mut analyzer = LanAnalyzer::new();
    let dns_mac = mac("00:1B:21:00:00:53");
    let rogue_mac = mac("00:1B:21:00:00:66");
    let q = "example.com";

    let first = dns_response_frame(dns_mac, "192.168.1.1", 53, &dns_a(q, "93.184.216.34"));
    assert!(analyzer.observe_frame(&first, 1_000).is_empty());
    assert!(analyzer
        .learned_servers()
        .contains(&"192.168.1.1".to_string()));

    let rogue = dns_response_frame(rogue_mac, "192.168.1.53", 53, &dns_a(q, "93.184.216.34"));
    let events = analyzer.observe_frame(&rogue, 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "dns");
    assert_eq!(events[0].severity, "high");
    assert!(events[0]
        .summary
        .contains("【DNS 服务器 192.168.1.53】非信任应答：预期【基线 192.168.1.1】，实际【192.168.1.53 应答】，疑似【DNS 劫持】"));
    assert!(analyzer.observe_frame(&rogue, 3_000).is_empty());

    // Same query name mapping to a different answer on the baseline server.
    let changed = dns_response_frame(dns_mac, "192.168.1.1", 53, &dns_a(q, "5.6.7.8"));
    let events = analyzer.observe_frame(&changed, 4_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "dns");
    assert_eq!(events[0].severity, "high");
    assert!(events[0]
        .summary
        .contains("【域名 example.com】解析结果变化：预期【93.184.216.34】，实际【5.6.7.8】，疑似【DNS 劫持】"));
    assert!(analyzer.observe_frame(&changed, 5_000).is_empty());
    let changed2 = dns_response_frame(dns_mac, "192.168.1.1", 53, &dns_a(q, "9.9.9.9"));
    assert!(analyzer.observe_frame(&changed2, 6_000).is_empty());
    let events = analyzer.observe_frame(&changed2, 64_001);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "dns");

    // Responses without a question are ignored.
    let no_question =
        dns_response_payload(None, 0x8180, &[(1, ip4("1.2.3.4").octets().to_vec())], 1);
    let frame = dns_response_frame(rogue_mac, "192.168.1.77", 53, &no_question);
    assert!(analyzer.observe_frame(&frame, 65_000).is_empty());

    // Queries (qr=0) are ignored.
    let query = dns_response_payload(Some("query.example"), 0x0100, &[], 1);
    let frame = dns_response_frame(rogue_mac, "192.168.1.78", 53, &query);
    assert!(analyzer.observe_frame(&frame, 66_000).is_empty());

    // With a non-empty trusted list, non-trusted DNS responses are immediately suspicious.
    let mut trusted = LanAnalyzer::new();
    trusted.set_trusted(&["192.168.1.1".into()]);
    let ok = dns_response_frame(dns_mac, "192.168.1.1", 53, &dns_a(q, "93.184.216.34"));
    assert!(trusted.observe_frame(&ok, 1_000).is_empty());
    let bad = dns_response_frame(rogue_mac, "192.168.2.2", 53, &dns_a(q, "93.184.216.34"));
    let events = trusted.observe_frame(&bad, 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].severity, "high");
    assert!(events[0].summary.contains("非信任应答"));
    assert!(events[0].summary.contains("预期【基线 192.168.1.1】"));

    // IPv6 DNS works the same way.
    let v6_response = dns_response_payload(
        Some("v6.example"),
        0x8180,
        &[(28, ip6("2001:db8::1").octets().to_vec())],
        1,
    );
    let v6_frame = {
        let udp = udp_packet(53, 50000, &v6_response);
        ipv6_frame(
            dns_mac,
            "2001:db8::53",
            [0xff; 6],
            "2001:db8::100",
            17,
            &udp,
        )
    };
    let mut v6_analyzer = LanAnalyzer::new();
    assert!(v6_analyzer.observe_frame(&v6_frame, 1_000).is_empty());
    let v6_rogue = {
        let udp = udp_packet(53, 50000, &v6_response);
        ipv6_frame(
            rogue_mac,
            "2001:db8::54",
            [0xff; 6],
            "2001:db8::100",
            17,
            &udp,
        )
    };
    let events = v6_analyzer.observe_frame(&v6_rogue, 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "dns");
}

#[test]
fn name_resolution_nbns_llmnr_mdns_and_conflicts() {
    let mut analyzer = LanAnalyzer::new();
    let host_mac = mac("00:50:56:00:00:30");
    let other_mac = mac("00:50:56:00:00:31");

    let nbns = nbns_response_payload("FILESERVER", ip4("192.168.1.30"));
    let frame = ipv4_udp_frame(
        host_mac,
        "192.168.1.30",
        [0xff; 6],
        "192.168.1.255",
        137,
        137,
        &nbns,
    );
    assert!(analyzer.observe_frame(&frame, 1_000).is_empty());
    let device = analyzer
        .devices()
        .into_iter()
        .find(|d| d.ip == "192.168.1.30")
        .unwrap();
    assert_eq!(device.hostname, "fileserver");

    // Same name resolving to a different IP.
    let nbns2 = nbns_response_payload("FILESERVER", ip4("192.168.1.31"));
    let frame2 = ipv4_udp_frame(
        other_mac,
        "192.168.1.31",
        [0xff; 6],
        "192.168.1.255",
        137,
        137,
        &nbns2,
    );
    let events = analyzer.observe_frame(&frame2, 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "name");
    assert_eq!(events[0].severity, "high");
    assert!(events[0].summary.contains("名称解析冲突/疑似投毒"));
    assert!(analyzer.observe_frame(&frame2, 3_000).is_empty());

    // Same IP bound to a different name.
    let nbns3 = nbns_response_payload("OTHERHOST", ip4("192.168.1.30"));
    let frame3 = ipv4_udp_frame(
        host_mac,
        "192.168.1.30",
        [0xff; 6],
        "192.168.1.255",
        137,
        137,
        &nbns3,
    );
    let events = analyzer.observe_frame(&frame3, 4_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "name");
    assert!(events[0].summary.contains("名称解析冲突"));

    // Simplified NBNS fallback format still parses.
    let mut simple_analyzer = LanAnalyzer::new();
    let simple = nbns_simplified_payload("SIMPLENB", ip4("192.168.1.40"));
    let frame = ipv4_udp_frame(
        host_mac,
        "192.168.1.40",
        [0xff; 6],
        "192.168.1.255",
        137,
        137,
        &simple,
    );
    assert!(simple_analyzer.observe_frame(&frame, 1_000).is_empty());
    let simple2 = nbns_simplified_payload("SIMPLENB", ip4("192.168.1.41"));
    let frame = ipv4_udp_frame(
        other_mac,
        "192.168.1.41",
        [0xff; 6],
        "192.168.1.255",
        137,
        137,
        &simple2,
    );
    let events = simple_analyzer.observe_frame(&frame, 2_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "name");

    // Malformed NBNS is skipped.
    let bad_nbns = vec![0x12, 0x34, 0x85, 0x00, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1];
    let frame = ipv4_udp_frame(
        host_mac,
        "192.168.1.42",
        [0xff; 6],
        "192.168.1.255",
        137,
        137,
        &bad_nbns,
    );
    assert!(simple_analyzer.observe_frame(&frame, 3_000).is_empty());

    // Reset clears name baselines; LLMNR works after reset.
    analyzer.reset_baseline();
    let llmnr = dns_a("host.local", "192.168.1.50");
    let frame = dns_response_frame(host_mac, "192.168.1.50", 5355, &llmnr);
    assert!(analyzer.observe_frame(&frame, 10_000).is_empty());
    let llmnr2 = dns_a("host.local", "192.168.1.51");
    let frame = dns_response_frame(other_mac, "192.168.1.51", 5355, &llmnr2);
    let events = analyzer.observe_frame(&frame, 11_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "name");

    // mDNS with cache-flush answer class 0x8001.
    let mdns = dns_response_payload(
        Some("printer.local"),
        0x8400,
        &[(1, ip4("192.168.1.60").octets().to_vec())],
        0x8001,
    );
    let frame = dns_response_frame(host_mac, "192.168.1.60", 5353, &mdns);
    assert!(analyzer.observe_frame(&frame, 12_000).is_empty());
    let mdns2 = dns_response_payload(
        Some("printer.local"),
        0x8400,
        &[(1, ip4("192.168.1.61").octets().to_vec())],
        0x8001,
    );
    let frame = dns_response_frame(other_mac, "192.168.1.61", 5353, &mdns2);
    let events = analyzer.observe_frame(&frame, 13_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "name");
    assert!(events[0].summary.contains("printer.local"));
}

#[test]
fn ignored_sources_and_malformed_frames() {
    let mut analyzer = LanAnalyzer::new();
    let good_mac = mac("00:50:56:00:00:55");

    // Multicast source MAC.
    let arp = arp_payload(
        1,
        [0x01, 0x00, 0x5e, 0, 0, 1],
        ip4("192.168.1.5"),
        [0; 6],
        ip4("192.168.1.1"),
    );
    let frame = eth([0xff; 6], [0x01, 0x00, 0x5e, 0, 0, 1], 0x0806, &arp);
    assert!(analyzer.observe_frame(&frame, 1_000).is_empty());
    // All-zero source MAC.
    let frame = eth([0xff; 6], [0; 6], 0x0806, &arp);
    assert!(analyzer.observe_frame(&frame, 1_000).is_empty());
    assert!(analyzer.devices().is_empty());

    // Unspecified / loopback IPv4 sources are ignored for DNS responses.
    let payload = dns_a("zero.example", "1.2.3.4");
    for src in ["0.0.0.0", "127.0.0.1", "224.0.0.251"] {
        let frame = ipv4_udp_frame(
            good_mac,
            src,
            [0xff; 6],
            "192.168.1.100",
            53,
            50000,
            &payload,
        );
        assert!(analyzer.observe_frame(&frame, 2_000).is_empty());
    }
    assert!(analyzer.devices().is_empty());

    // Unspecified IPv6 source is ignored.
    let ra = icmpv6_ra(None, Some(good_mac));
    let frame = ipv6_frame(good_mac, "::", [0x33; 6], "ff02::1", 58, &ra);
    assert!(analyzer.observe_frame(&frame, 3_000).is_empty());
    assert!(analyzer.devices().is_empty());

    // TCP payload is never parsed for events, but the source device is recorded.
    let tcp = ipv4_packet("192.168.1.5", "192.168.1.100", 6, &[0u8; 32]);
    let frame = eth([0xff; 6], good_mac, 0x0800, &tcp);
    assert!(analyzer.observe_frame(&frame, 4_000).is_empty());
    assert_eq!(analyzer.devices().len(), 1);
    assert_eq!(analyzer.devices()[0].ip, "192.168.1.5");

    // Fragmented DNS response is skipped for parsing but still updates devices.
    let dns_payload = dns_a("frag.example", "1.2.3.4");
    let udp = udp_packet(53, 50000, &dns_payload);
    let mut ip = ipv4_packet("192.168.1.6", "192.168.1.100", 17, &udp);
    ip[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    let frame = eth([0xff; 6], good_mac, 0x0800, &ip);
    assert!(analyzer.observe_frame(&frame, 5_000).is_empty());
    assert!(analyzer.learned_servers().is_empty());

    // Bad IPv4 IHL / total length and bad UDP length are skipped.
    let mut bad_ip = ipv4_packet(
        "192.168.1.7",
        "192.168.1.100",
        17,
        &udp_packet(53, 50000, &dns_payload),
    );
    bad_ip[0] = 0x44; // IHL too small
    let frame = eth([0xff; 6], good_mac, 0x0800, &bad_ip);
    assert!(analyzer.observe_frame(&frame, 6_000).is_empty());

    // DNS compression pointer loop must not panic.
    let loop_dns = vec![
        0x00, 0x01, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x0C, 0x00,
        0x01, 0x00, 0x01,
    ];
    let frame = dns_response_frame(good_mac, "192.168.1.8", 53, &loop_dns);
    assert!(analyzer.observe_frame(&frame, 7_000).is_empty());

    // Truncated prefixes of valid frames never panic and yield no events.
    let samples = vec![
        arp_frame(good_mac, "192.168.1.5", 1),
        dns_response_frame(good_mac, "192.168.1.9", 53, &dns_a("t.example", "1.2.3.4")),
        ipv6_frame(good_mac, "fe80::1", [0x33; 6], "ff02::1", 58, &ra),
    ];
    for sample in samples {
        for len in 0..sample.len() {
            let mut fresh = LanAnalyzer::new();
            let events = fresh.observe_frame(&sample[..len], 1_000);
            assert!(
                events.is_empty(),
                "truncated frame len {len} produced events"
            );
        }
    }
}

#[test]
fn vendor_and_arp_cache_public_functions() {
    assert_eq!(vendor_for_mac("00:50:56:01:02:03"), "VMware");
    assert_eq!(vendor_for_mac("52-54-00-01-02-03"), "QEMU");
    assert_eq!(vendor_for_mac("08:00:27:aa:bb:cc"), "VirtualBox");
    assert_eq!(vendor_for_mac("00:15:5d:aa:bb:cc"), "Microsoft Hyper-V");
    assert_eq!(vendor_for_mac("aa:bb:cc:dd:ee:ff"), "Unknown");
    assert_eq!(vendor_for_mac("bad"), "Unknown");
    let entries = arp_cache_entries();
    for (ip, mac) in entries {
        assert!(ip.parse::<Ipv4Addr>().is_ok());
        assert_eq!(mac.len(), 17);
        assert_eq!(mac, mac.to_ascii_uppercase());
    }
}

#[test]
fn reset_baseline_clears_all_analyzers_but_keeps_devices() {
    let mut analyzer = LanAnalyzer::new();
    let srv_mac = mac("00:1B:21:00:00:01");
    let dns_mac = mac("00:1B:21:00:00:53");
    let cli_mac = mac("00:50:56:00:00:10");

    // Seed ARP baseline and device.
    assert!(analyzer
        .observe_frame(&arp_frame(cli_mac, "192.168.1.10", 1), 1_000)
        .is_empty());
    // Seed RA baseline.
    let ra = icmpv6_ra(None, Some(srv_mac));
    let ra_frame = ipv6_frame(srv_mac, "fe80::1", [0x33; 6], "ff02::1", 58, &ra);
    assert!(analyzer.observe_frame(&ra_frame, 1_000).is_empty());
    // Seed DHCP baseline.
    let offer = dhcpv4_payload(
        2,
        ip4("0.0.0.0"),
        ip4("192.168.1.10"),
        ip4("192.168.1.1"),
        cli_mac,
        &dhcpv4_reply_options(2, ip4("192.168.1.1"), Some(ip4("192.168.1.1")), None),
        false,
    );
    let offer_frame = ipv4_udp_frame(
        srv_mac,
        "192.168.1.1",
        [0xff; 6],
        "255.255.255.255",
        67,
        68,
        &offer,
    );
    assert!(analyzer.observe_frame(&offer_frame, 1_000).is_empty());
    // Seed DNS baseline.
    let dns_frame = dns_response_frame(dns_mac, "192.168.1.1", 53, &dns_a("a.test", "1.2.3.4"));
    assert!(analyzer.observe_frame(&dns_frame, 1_000).is_empty());
    // Seed name resolution baseline.
    let nbns = nbns_response_payload("HOSTA", ip4("192.168.1.30"));
    let nbns_frame = ipv4_udp_frame(
        cli_mac,
        "192.168.1.30",
        [0xff; 6],
        "192.168.1.255",
        137,
        137,
        &nbns,
    );
    assert!(analyzer.observe_frame(&nbns_frame, 1_000).is_empty());

    let before = analyzer.devices().len();
    assert!(before >= 2);
    assert!(!analyzer.learned_servers().is_empty());

    analyzer.reset_baseline();
    assert_eq!(analyzer.devices().len(), before);
    assert!(analyzer.learned_servers().is_empty());

    // After reset, previous baselines/cooldowns are gone: each analyzer learns anew.
    let rogue_dhcp = dhcpv4_payload(
        2,
        ip4("0.0.0.0"),
        ip4("192.168.1.11"),
        ip4("192.168.1.2"),
        cli_mac,
        &dhcpv4_reply_options(2, ip4("192.168.1.2"), Some(ip4("192.168.1.2")), None),
        false,
    );
    let rogue_frame = ipv4_udp_frame(
        srv_mac,
        "192.168.1.2",
        [0xff; 6],
        "255.255.255.255",
        67,
        68,
        &rogue_dhcp,
    );
    assert!(analyzer.observe_frame(&rogue_frame, 2_000).is_empty());
    assert!(analyzer
        .observe_frame(&arp_frame(cli_mac, "192.168.1.10", 2), 2_500)
        .is_empty());
    let events = analyzer.observe_frame(&arp_frame(srv_mac, "192.168.1.10", 2), 3_000);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].category, "arp");
}
