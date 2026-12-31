use super::*;

impl LanAnalyzer {
pub(super) fn handle_arp(
        &mut self,
        eth: &EthernetFrame<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(arp) = parse_arp(eth.payload) else {
            return;
        };
        if !matches!(arp.operation, 1 | 2) {
            return;
        }
        let _ = (arp.target_ip, arp.target_mac);
        if !is_unicast_mac(&arp.sender_mac) {
            return;
        }
        let sender_ip = IpAddr::V4(arp.sender_ip);
        if !is_usable_source_ip(&sender_ip) {
            return;
        }
        let sip = arp.sender_ip.to_string();
        let smac = format_mac(&arp.sender_mac);
        let eth_mac = format_mac(&eth.src_mac);
        self.upsert_device(&sip, &smac, None, now_ms);
        let trusted = self.is_trusted(&sip) || self.is_trusted(&smac) || self.is_trusted(&eth_mac);
        match record_binding(&mut self.arp_bindings, sip.clone(), smac.clone(), now_ms) {
            Some(old) if !trusted && self.cooldown_allow("arp", &sip, now_ms) => {
                events.push(draft(
                    "arp",
                    "high",
                    &sip,
                    &smac,
                    format!("ARP 映射变化/疑似欺骗: {sip} 原 {old} 现 {smac}"),
                ));
            }
            _ => {}
        }
    }

    pub(super) fn handle_ipv4(
        &mut self,
        eth: &EthernetFrame<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(ip) = parse_ipv4(eth.payload) else {
            return;
        };
        let _dst = ip.dst;
        let src_ip = IpAddr::V4(ip.src);
        let src_usable = is_usable_source_ip(&src_ip);
        let src_str = ip.src.to_string();
        let src_mac = format_mac(&eth.src_mac);
        if src_usable {
            self.upsert_device(&src_str, &src_mac, None, now_ms);
        }
        if ip.fragmented {
            return;
        }
        if ip.protocol != IPPROTO_UDP {
            return;
        }
        let Some(udp) = parse_udp(ip.payload) else {
            return;
        };
        self.handle_udp_v4(&src_str, &src_mac, src_usable, udp, now_ms, events);
    }

    pub(super) fn handle_udp_v4(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        src_usable: bool,
        udp: UdpPacket<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let sport = udp.src_port;
        let dport = udp.dst_port;
        let payload = udp.payload;
        if sport == 67 || sport == 68 || dport == 67 || dport == 68 {
            self.handle_dhcpv4(src_ip, src_mac, payload, now_ms, events);
            return;
        }
        if !src_usable {
            return;
        }
        let is_dns = sport == 53 || dport == 53;
        let is_name = sport == 5355 || dport == 5355 || sport == 5353 || dport == 5353;
        let is_nbns = sport == 137 || dport == 137;
        if is_dns || is_name {
            let Some(dns) = parse_dns(payload) else {
                return;
            };
            if !dns.is_response {
                return;
            }
            if is_dns {
                self.handle_dns_response(src_ip, src_mac, &dns, now_ms, events);
            } else {
                self.handle_dns_name_resolution(src_ip, src_mac, &dns, now_ms, events);
            }
        } else if is_nbns {
            if let Some(nbns) = parse_nbns(payload) {
                let pairs = vec![(nbns.name, nbns.ip.to_string())];
                self.process_name_pairs(src_ip, src_mac, pairs, now_ms, events);
            }
        }
    }

    pub(super) fn handle_dhcpv4(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        payload: &[u8],
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(msg) = parse_dhcpv4(payload) else {
            return;
        };
        if msg.op == 1 {
            if !is_unicast_mac(&msg.chaddr) {
                return;
            }
            let client_mac = format_mac(&msg.chaddr);
            if let Some(h) = &msg.hostname {
                if !h.is_empty() {
                    self.insert_hostname_hint(client_mac.clone(), h.clone(), now_ms);
                }
            }
            let assigned = if is_usable_ipv4(msg.ciaddr) {
                Some(msg.ciaddr)
            } else {
                msg.requested_ip.filter(|ip| is_usable_ipv4(*ip))
            };
            if let Some(ip) = assigned {
                let ip_str = ip.to_string();
                self.upsert_device(&ip_str, &client_mac, msg.hostname.as_deref(), now_ms);
            }
        } else if msg.op == 2 {
            if is_unicast_mac(&msg.chaddr) && is_usable_ipv4(msg.yiaddr) {
                let client_mac = format_mac(&msg.chaddr);
                let ip_str = msg.yiaddr.to_string();
                let hint = msg
                    .hostname
                    .clone()
                    .or_else(|| self.hostname_hint(&client_mac, now_ms));
                self.upsert_device(&ip_str, &client_mac, hint.as_deref(), now_ms);
            }
            self.upsert_device(src_ip, src_mac, None, now_ms);
            if matches!(msg.message_type, Some(2) | Some(5)) {
                let server_ip = msg
                    .server_id
                    .filter(|ip| is_usable_ipv4(*ip))
                    .or_else(|| {
                        if is_usable_ipv4(msg.siaddr) {
                            Some(msg.siaddr)
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        src_ip
                            .parse::<Ipv4Addr>()
                            .ok()
                            .filter(|ip| is_usable_ipv4(*ip))
                    });
                if let Some(server) = server_ip {
                    let gateway = msg.routers.iter().copied().find(|ip| is_usable_ipv4(*ip));
                    self.check_dhcp_server(src_ip, src_mac, server, gateway, now_ms, events);
                    let server_str = server.to_string();
                    let is_allowed = self.dhcp_server.as_deref() == Some(server_str.as_str())
                        || self.is_trusted(&server_str);
                    if is_allowed {
                        for dns in &msg.dns_servers {
                            if is_usable_ipv4(*dns) {
                                push_unique_bounded(
                                    &mut self.learned_extras,
                                    &dns.to_string(),
                                    MAX_LEARNED_EXTRAS,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    pub(super) fn check_dhcp_server(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        server: Ipv4Addr,
        gateway: Option<Ipv4Addr>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let server_str = server.to_string();
        let gw_str = gateway.map(|g| g.to_string());
        let server_mismatch = match &self.dhcp_server {
            None => {
                self.dhcp_server = Some(server_str.clone());
                false
            }
            Some(base) => base != &server_str,
        };
        let gw_mismatch = if server_mismatch {
            match (&self.dhcp_gateway, &gw_str) {
                (Some(base), Some(gw)) => base != gw,
                _ => false,
            }
        } else {
            match (&self.dhcp_gateway, &gw_str) {
                (None, Some(gw)) => {
                    self.dhcp_gateway = Some(gw.clone());
                    false
                }
                (Some(base), Some(gw)) => base != gw,
                _ => false,
            }
        };
        if !server_mismatch && !gw_mismatch {
            return;
        }
        let trusted = self.is_trusted(src_ip)
            || self.is_trusted(src_mac)
            || self.is_trusted(&server_str)
            || gw_str
                .as_deref()
                .map(|g| self.is_trusted(g))
                .unwrap_or(false);
        if trusted {
            return;
        }
        if !self.cooldown_allow("dhcp", src_ip, now_ms) {
            return;
        }
        if server_mismatch {
            let base = self.dhcp_server.clone().unwrap_or_default();
            let mut summary = format!("发现非预期 DHCP 服务器: {server_str} (基线 {base})");
            if gw_mismatch {
                if let Some(gw) = &gw_str {
                    summary.push_str(&format!("，网关 {gw} 与基线不一致"));
                }
            }
            events.push(draft("dhcp", "high", src_ip, src_mac, summary));
        } else if let Some(gw) = gw_str {
            let base = self.dhcp_gateway.clone().unwrap_or_default();
            events.push(draft(
                "dhcp",
                "medium",
                src_ip,
                src_mac,
                format!("DHCP 提供网关与基线不一致: {gw} (基线 {base})"),
            ));
        }
    }

    pub(super) fn handle_ipv6(
        &mut self,
        eth: &EthernetFrame<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(ip) = parse_ipv6(eth.payload) else {
            return;
        };
        let _dst = ip.dst;
        let src_ip = IpAddr::V6(ip.src);
        if !is_usable_source_ip(&src_ip) {
            return;
        }
        let src_str = ip.src.to_string();
        let eth_mac_str = format_mac(&eth.src_mac);
        self.upsert_device(&src_str, &eth_mac_str, None, now_ms);
        if ip.fragmented {
            return;
        }
        match ip.next_header {
            IPPROTO_ICMPV6 => {
                if let Some(icmp) = parse_icmpv6(ip.payload) {
                    match icmp {
                        Icmpv6Packet::RouterAdvertisement { source_mac, prefix } => {
                            self.handle_ra(
                                &src_str,
                                &eth_mac_str,
                                source_mac,
                                prefix,
                                now_ms,
                                events,
                            );
                        }
                        Icmpv6Packet::NeighborSolicitation { target, source_mac } => {
                            if is_usable_ipv6(target) {
                                if let Some(mac) = source_mac {
                                    if is_unicast_mac(&mac) {
                                        let mac_str = format_mac(&mac);
                                        self.upsert_device(&src_str, &mac_str, None, now_ms);
                                    }
                                }
                            }
                        }
                        Icmpv6Packet::NeighborAdvertisement { target, target_mac } => {
                            self.handle_na(
                                &src_str,
                                &eth_mac_str,
                                target,
                                target_mac,
                                now_ms,
                                events,
                            );
                        }
                    }
                }
            }
            IPPROTO_UDP => {
                if let Some(udp) = parse_udp(ip.payload) {
                    self.handle_udp_v6(&src_str, &eth_mac_str, &eth.dst_mac, udp, now_ms, events);
                }
            }
            _ => {}
        }
    }

    pub(super) fn handle_ra(
        &mut self,
        src_ip: &str,
        eth_mac: &str,
        source_mac: Option<[u8; 6]>,
        prefix: Option<(Ipv6Addr, u8)>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let ra_mac = match source_mac {
            Some(mac) if is_unicast_mac(&mac) => format_mac(&mac),
            _ => eth_mac.to_string(),
        };
        self.upsert_device(src_ip, &ra_mac, None, now_ms);
        if let Some((addr, prefix_len)) = prefix {
            if self.ra_prefix.is_none() {
                self.ra_prefix = Some(format!("{addr}/{prefix_len}"));
            }
        }
        let trusted =
            self.is_trusted(src_ip) || self.is_trusted(eth_mac) || self.is_trusted(&ra_mac);
        let existing = self.ra_router.clone();
        match existing {
            None => {
                self.ra_router = Some(src_ip.to_string());
            }
            Some(base) => {
                if base != src_ip
                    && !trusted
                    && self.cooldown_allow("ipv6", &format!("ra|{src_ip}"), now_ms)
                {
                    let prefix_note = self
                        .ra_prefix
                        .as_deref()
                        .map(|p| format!("，基线前缀 {p}"))
                        .unwrap_or_default();
                    events.push(draft(
                        "ipv6",
                        "high",
                        src_ip,
                        eth_mac,
                        format!("发现新的 IPv6 路由器通告: 源 {src_ip} (基线 {base}{prefix_note})"),
                    ));
                }
            }
        }
    }

    pub(super) fn handle_na(
        &mut self,
        src_ip: &str,
        eth_mac: &str,
        target: Ipv6Addr,
        target_mac: Option<[u8; 6]>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        if !is_usable_ipv6(target) {
            return;
        }
        let mac_bytes = match target_mac {
            Some(mac) if is_unicast_mac(&mac) => mac,
            _ => match parse_mac(eth_mac) {
                Some(mac) if is_unicast_mac(&mac) => mac,
                _ => return,
            },
        };
        let mac_str = format_mac(&mac_bytes);
        let target_str = target.to_string();
        self.upsert_device(&target_str, &mac_str, None, now_ms);
        let trusted =
            self.is_trusted(src_ip) || self.is_trusted(eth_mac) || self.is_trusted(&mac_str);
        match record_binding(
            &mut self.na_bindings,
            target_str.clone(),
            mac_str.clone(),
            now_ms,
        ) {
            Some(old)
                if !trusted && self.cooldown_allow("ipv6", &format!("na|{target_str}"), now_ms) =>
            {
                events.push(draft(
                    "ipv6",
                    "high",
                    src_ip,
                    eth_mac,
                    format!("IPv6 邻居映射变化/疑似欺骗: {target_str} 原 {old} 现 {mac_str}"),
                ));
            }
            _ => {}
        }
    }

    pub(super) fn handle_udp_v6(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dst_mac: &[u8; 6],
        udp: UdpPacket<'_>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let sport = udp.src_port;
        let dport = udp.dst_port;
        let payload = udp.payload;
        if sport == 547 || sport == 546 || dport == 547 || dport == 546 {
            self.handle_dhcpv6(src_ip, src_mac, dst_mac, payload, now_ms, events);
            return;
        }
        let is_dns = sport == 53 || dport == 53;
        let is_name = sport == 5355 || dport == 5355 || sport == 5353 || dport == 5353;
        if !is_dns && !is_name {
            return;
        }
        let Some(dns) = parse_dns(payload) else {
            return;
        };
        if !dns.is_response {
            return;
        }
        if is_dns {
            self.handle_dns_response(src_ip, src_mac, &dns, now_ms, events);
        } else {
            self.handle_dns_name_resolution(src_ip, src_mac, &dns, now_ms, events);
        }
    }

    pub(super) fn handle_dhcpv6(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dst_mac: &[u8; 6],
        payload: &[u8],
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let Some(msg) = parse_dhcpv6(payload) else {
            return;
        };
        let has_server_id = msg.server_id.is_some();
        let _ = has_server_id;
        if msg.msg_type == 7 {
            let trusted = self.is_trusted(src_ip) || self.is_trusted(src_mac);
            let existing = self.dhcpv6_server.clone();
            let mismatch = match &existing {
                None => {
                    self.dhcpv6_server = Some(src_ip.to_string());
                    false
                }
                Some(base) => base != src_ip,
            };
            if mismatch
                && !trusted
                && self.cooldown_allow("ipv6", &format!("dhcpv6|{src_ip}"), now_ms)
            {
                let base = existing.unwrap_or_default();
                events.push(draft(
                    "ipv6",
                    "high",
                    src_ip,
                    src_mac,
                    format!("发现非预期 DHCPv6 服务器: {src_ip} (基线 {base})"),
                ));
            }
            if is_unicast_mac(dst_mac) {
                let dst_mac_str = format_mac(dst_mac);
                for addr in &msg.ia_addresses {
                    if is_usable_ipv6(*addr) {
                        let addr_str = addr.to_string();
                        self.upsert_device(&addr_str, &dst_mac_str, None, now_ms);
                    }
                }
            }
            let is_allowed = self.dhcpv6_server.as_deref() == Some(src_ip) || trusted;
            if is_allowed {
                for dns in &msg.dns_servers {
                    if is_usable_ipv6(*dns) {
                        push_unique_bounded(
                            &mut self.learned_extras,
                            &dns.to_string(),
                            MAX_LEARNED_EXTRAS,
                        );
                    }
                }
            }
        }
    }

    pub(super) fn handle_dns_response(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dns: &DnsMessage,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        if !dns.is_response || dns.questions.is_empty() {
            return;
        }
        let qname = normalize_dns_name(&dns.questions[0].name);
        if qname.is_empty() {
            return;
        }
        let trusted_active = !self.trusted.is_empty();
        let src_trusted = self.is_trusted(src_ip) || self.is_trusted(src_mac);
        let in_baseline = self.dns_servers.iter().any(|s| s == src_ip);
        let allowed = if trusted_active {
            if src_trusted {
                if !in_baseline {
                    push_unique_bounded(&mut self.dns_servers, src_ip, MAX_DNS_SERVERS);
                }
                true
            } else {
                false
            }
        } else if self.dns_servers.is_empty() {
            push_unique_bounded(&mut self.dns_servers, src_ip, MAX_DNS_SERVERS);
            true
        } else {
            in_baseline
        };
        if !allowed {
            if self.cooldown_allow("dns", &format!("server|{src_ip}"), now_ms) {
                let base = if self.dns_servers.is_empty() {
                    String::from("无")
                } else {
                    self.dns_servers.join(",")
                };
                events.push(draft(
                    "dns",
                    "high",
                    src_ip,
                    src_mac,
                    dns_untrusted_server_summary(src_ip, &base),
                ));
            }
            return;
        }
        let answers: BTreeSet<String> = dns
            .answers
            .iter()
            .filter(|a| is_usable_source_ip(&a.ip))
            .map(|a| a.ip.to_string())
            .take(MAX_DNS_ANSWERS)
            .collect();
        if answers.is_empty() {
            return;
        }
        let existing = self.dns_name_answers.get(&qname).map(|e| e.value.clone());
        match existing {
            None => {
                self.insert_dns_answers(qname, answers, now_ms);
            }
            Some(base) if base.is_empty() => {
                self.insert_dns_answers(qname, answers, now_ms);
            }
            Some(base) => {
                if !answers.is_subset(&base)
                    && self.cooldown_allow("dns", &format!("name|{qname}"), now_ms)
                {
                    let old = base.iter().cloned().collect::<Vec<_>>().join(",");
                    let new = answers.iter().cloned().collect::<Vec<_>>().join(",");
                    events.push(draft(
                        "dns",
                        "high",
                        src_ip,
                        src_mac,
                        dns_answer_change_summary(&qname, &old, &new),
                    ));
                    self.insert_dns_answers(qname, answers, now_ms);
                } else if let Some(entry) = self.dns_name_answers.get_mut(&qname) {
                    entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
                }
            }
        }
    }

    pub(super) fn insert_dns_answers(&mut self, qname: String, answers: BTreeSet<String>, now_ms: i64) {
        let answers: BTreeSet<String> = answers.into_iter().take(MAX_DNS_ANSWERS).collect();
        self.dns_name_answers
            .insert(qname, Timed::new(answers, now_ms));
        if self.dns_name_answers.len() > MAX_RUNTIME_ENTRIES {
            trim_timed_map(&mut self.dns_name_answers);
        }
    }

    pub(super) fn handle_dns_name_resolution(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        dns: &DnsMessage,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        if !dns.is_response {
            return;
        }
        let fallback_q = dns
            .questions
            .first()
            .map(|q| normalize_dns_name(&q.name))
            .filter(|n| !n.is_empty());
        let mut pairs = Vec::new();
        for ans in &dns.answers {
            if !is_usable_source_ip(&ans.ip) {
                continue;
            }
            let mut name = normalize_dns_name(&ans.name);
            if name.is_empty() {
                if let Some(q) = &fallback_q {
                    name = q.clone();
                }
            }
            if name.is_empty() {
                continue;
            }
            pairs.push((name, ans.ip.to_string()));
        }
        if pairs.is_empty() {
            return;
        }
        self.process_name_pairs(src_ip, src_mac, pairs, now_ms, events);
    }

    pub(super) fn process_name_pairs(
        &mut self,
        src_ip: &str,
        src_mac: &str,
        pairs: Vec<(String, String)>,
        now_ms: i64,
        events: &mut Vec<LanEventDraft>,
    ) {
        let trusted = self.is_trusted(src_ip) || self.is_trusted(src_mac);
        let mut order: Vec<String> = Vec::new();
        let mut grouped: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (raw_name, raw_ip) in pairs {
            let name = normalize_dns_name(&raw_name);
            if name.is_empty() {
                continue;
            }
            let Ok(ip_addr) = raw_ip.parse::<IpAddr>() else {
                continue;
            };
            if !is_usable_source_ip(&ip_addr) {
                continue;
            }
            let ip = ip_addr.to_string();
            if !grouped.contains_key(&name) {
                order.push(name.clone());
            }
            let ips = grouped.entry(name).or_default();
            if ips.len() < MAX_IPS_PER_NAME || ips.contains(&ip) {
                ips.insert(ip);
            }
        }
        for name in order {
            let Some(ips) = grouped.get(&name) else {
                continue;
            };
            if ips.is_empty() {
                continue;
            }
            let name_conflict = self
                .name_to_ips
                .get(&name)
                .map(|existing| !existing.value.is_empty() && !existing.value.is_superset(ips))
                .unwrap_or(false);
            let ip_conflict = ips.iter().any(|ip| {
                self.ip_to_name
                    .get(ip)
                    .map(|existing| existing.value != name)
                    .unwrap_or(false)
            });
            if name_conflict || ip_conflict {
                if !trusted && self.cooldown_allow("name", &format!("name|{name}"), now_ms) {
                    let old_desc = self
                        .name_to_ips
                        .get(&name)
                        .map(|existing| {
                            existing.value.iter().cloned().collect::<Vec<_>>().join(",")
                        })
                        .unwrap_or_default();
                    let new_desc = ips.iter().cloned().collect::<Vec<_>>().join(",");
                    let summary = if name_conflict {
                        format!("名称解析冲突/疑似投毒: {name} 原 {old_desc} 现 {new_desc}")
                    } else {
                        format!("名称解析冲突/疑似投毒: {name} -> {new_desc} 与其他名称冲突")
                    };
                    events.push(draft("name", "high", src_ip, src_mac, summary));
                }
                continue;
            }
            let entry = self
                .name_to_ips
                .entry(name.clone())
                .or_insert_with(|| Timed::new(BTreeSet::new(), now_ms));
            entry.last_seen_ms = entry.last_seen_ms.max(now_ms);
            for ip in ips {
                if entry.value.len() < MAX_IPS_PER_NAME || entry.value.contains(ip) {
                    entry.value.insert(ip.clone());
                }
                match self.ip_to_name.get_mut(ip) {
                    Some(existing) => {
                        existing.last_seen_ms = existing.last_seen_ms.max(now_ms);
                    }
                    None => {
                        self.ip_to_name
                            .insert(ip.clone(), Timed::new(name.clone(), now_ms));
                    }
                }
            }
            if self.name_to_ips.len() > MAX_RUNTIME_ENTRIES {
                trim_timed_map(&mut self.name_to_ips);
            }
            if self.ip_to_name.len() > MAX_RUNTIME_ENTRIES {
                trim_timed_map(&mut self.ip_to_name);
            }
            if ips.iter().any(|ip| ip.as_str() == src_ip) {
                if let Some(mac_bytes) = parse_mac(src_mac) {
                    if is_unicast_mac(&mac_bytes) {
                        self.upsert_device(src_ip, src_mac, Some(&name), now_ms);
                    }
                }
            }
        }
    }
}

pub(super) fn dns_untrusted_server_summary(src_ip: &str, baseline: &str) -> String {
    let baseline = baseline.trim();
    let expected = if baseline.is_empty() || baseline == "无" {
        "无基线".to_string()
    } else {
        format!("基线 {baseline}")
    };
    format!(
        "【DNS 服务器 {src_ip}】非信任应答：预期【{expected}】，实际【{src_ip} 应答】，疑似【DNS 劫持】"
    )
}

pub(super) fn dns_answer_change_summary(qname: &str, old: &str, new: &str) -> String {
    format!("【域名 {qname}】解析结果变化：预期【{old}】，实际【{new}】，疑似【DNS 劫持】")
}

pub(super) fn normalize_legacy_dns_summary(summary: &str) -> Option<String> {
    if let Some(rest) = summary.strip_prefix("非信任 DNS 服务器应答/疑似 DNS 劫持: ") {
        let (ip, baseline) = rest.split_once(" (基线 ")?;
        let baseline = baseline.strip_suffix(')')?;
        return Some(dns_untrusted_server_summary(ip.trim(), baseline.trim()));
    }
    if let Some(rest) = summary.strip_prefix("DNS 解析结果变化/疑似 DNS 劫持: ") {
        let (qname, answers) = rest.split_once(" 原 ")?;
        let (old, new) = answers.split_once(" 现 ")?;
        return Some(dns_answer_change_summary(
            qname.trim(),
            old.trim(),
            new.trim(),
        ));
    }
    None
}
