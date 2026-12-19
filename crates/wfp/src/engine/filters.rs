use super::specs::*;
use super::*;

impl WfpEngine {
/// 添加一条封禁 IP 的出站过滤器（IPv4 走 V4 层，IPv6 走 V6 层）。
    pub fn add_ip_block(
        &self,
        feature: &str,
        address: IpAddr,
        persistent: bool,
        detail: &str,
    ) -> WfpResult<u64> {
        let layer = if address.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let addr = address.to_string();
        let payload = if detail.trim().is_empty() {
            addr.clone()
        } else {
            format!("{detail}|{addr}")
        };
        let key = ip_filter_key(feature, &addr, &layer);
        let spec = FilterSpec::new(
            key,
            display_name(feature),
            layer,
            FilterAction::Block,
            WEIGHT_BLOCK,
        )
        .with_description(filter_description(feature, &payload))
        .with_ip_address(address)
        .with_persistent(persistent);
        self.add_filter(&spec)
    }

    pub fn delete_ip_filter(&self, feature: &str, address: IpAddr) -> WfpResult<bool> {
        let layer = if address.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let key = ip_filter_key(feature, &address.to_string(), &layer);
        self.delete_filter_by_key(&key)
    }

    /// 添加一条封禁 IP 的入站过滤器：仅写对应地址族的一层、非持久。
    pub fn add_inbound_ip_block(
        &self,
        feature: &str,
        address: IpAddr,
        weight: u64,
        detail: &str,
    ) -> WfpResult<u64> {
        let layer = if address.is_ipv4() {
            INBOUND_LAYERS[0]
        } else {
            INBOUND_LAYERS[1]
        };
        let addr = address.to_string();
        let payload = if detail.trim().is_empty() {
            addr.clone()
        } else {
            format!("{detail}|{addr}")
        };
        let key = inbound_ip_filter_key(feature, &addr, &layer);
        let spec = FilterSpec::new(
            key,
            display_name(feature),
            layer,
            FilterAction::Block,
            weight,
        )
        .with_description(filter_description(feature, &payload))
        .with_ip_address(address)
        .with_persistent(false);
        self.add_filter(&spec)
    }

    /// 添加程序级出站过滤器（V4 + V6 成对，事务保证原子性）。
    /// 返回 `[v4_filter_id, v6_filter_id]`。
    pub fn add_program_filter(
        &self,
        feature: &str,
        program_path: &str,
        action: FilterAction,
        weight: u64,
        persistent: bool,
        detail: &str,
    ) -> WfpResult<[u64; 2]> {
        let specs =
            program_filter_specs(feature, program_path, action, weight, persistent, detail)?;
        if persistent {
            self.ensure_persistent_allowed(true)?;
        }

        self.run_in_transaction(|engine| {
            let mut ids = [0u64; 2];
            for (index, spec) in specs.iter().enumerate() {
                let _ = engine.delete_filter_by_key(&spec.key)?;
                ids[index] = engine.add_filter_raw(spec)?;
            }
            Ok(ids)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_program_filter_scoped(
        &self,
        feature: &str,
        program_path: &str,
        action: FilterAction,
        weight: u64,
        persistent: bool,
        detail: &str,
        protocol: Option<u8>,
        port_range: Option<(u16, u16)>,
    ) -> WfpResult<[u64; 2]> {
        let specs = program_filter_specs_scoped(
            feature,
            program_path,
            action,
            weight,
            persistent,
            detail,
            protocol,
            port_range,
        )?;
        if persistent {
            self.ensure_persistent_allowed(true)?;
        }
        self.run_in_transaction(|engine| {
            let mut ids = [0u64; 2];
            for (index, spec) in specs.iter().enumerate() {
                let _ = engine.delete_filter_by_key(&spec.key)?;
                ids[index] = engine.add_filter_raw(spec)?;
            }
            Ok(ids)
        })
    }

    /// 添加“程序路径 + 远端目标 IP”的出站过滤器：只写目标 IP 协议族对应的一层。
    /// 返回 `(filter_id, layer_key)`。
    #[allow(clippy::too_many_arguments)]
    pub fn add_program_target_filter_scoped(
        &self,
        feature: &str,
        program_path: &str,
        remote_ip: &str,
        action: FilterAction,
        weight: u64,
        persistent: bool,
        detail: &str,
        protocol: Option<u8>,
        port_range: Option<(u16, u16)>,
    ) -> WfpResult<(u64, GUID)> {
        if feature.trim().is_empty() {
            return Err(WfpError::InvalidFilter("特性名不能为空".to_string()));
        }
        let full_path = validate_program_path(program_path, action == FilterAction::Block)?;
        let ip = parse_target_ip(remote_ip)?;
        let layer = if ip.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let ip_text = ip.to_string();
        let base_payload = if detail.trim().is_empty() {
            full_path.clone()
        } else {
            format!("{detail}|{full_path}")
        };
        let payload = format!("{base_payload}|{ip_text}");
        let key = program_target_filter_key(feature, &full_path, &ip_text, &layer);
        let spec = FilterSpec::new(key, display_name(feature), layer, action, weight)
            .with_description(filter_description(feature, &payload))
            .with_app_path(full_path)
            .with_ip_address(ip)
            .with_scope(protocol, port_range)
            .with_persistent(persistent);
        validate_spec_fields(&spec)?;
        if persistent {
            self.ensure_persistent_allowed(true)?;
        }
        self.run_in_transaction(|engine| {
            let _ = engine.delete_filter_by_key(&spec.key)?;
            let id = engine.add_filter_raw(&spec)?;
            Ok((id, layer))
        })
    }

    /// 删除“程序路径 + 远端目标 IP”的出站过滤器（按目标 IP 协议族选层）。
    pub fn delete_program_target_filter(
        &self,
        feature: &str,
        program_path: &str,
        remote_ip: &str,
    ) -> WfpResult<bool> {
        let ip: IpAddr = remote_ip
            .trim()
            .parse()
            .map_err(|_| WfpError::InvalidFilter(format!("目标 IP 地址不合法: {remote_ip}")))?;
        let layer = if ip.is_ipv4() {
            OUTBOUND_LAYERS[0]
        } else {
            OUTBOUND_LAYERS[1]
        };
        let key = program_target_filter_key(feature, program_path, &ip.to_string(), &layer);
        self.delete_filter_by_key(&key)
    }

    /// 临时/普通程序阻断便捷入口：V4+V6、权重 `WEIGHT_BLOCK`。
    pub fn add_program_block(
        &self,
        feature: &str,
        program_path: &str,
        persistent: bool,
        detail: &str,
    ) -> WfpResult<[u64; 2]> {
        self.add_program_filter(
            feature,
            program_path,
            FilterAction::Block,
            WEIGHT_BLOCK,
            persistent,
            detail,
        )
    }

    /// 读取本程序子层的 SDDL（巡检/排障）。
    pub fn read_sublayer_sddl(&self) -> WfpResult<String> {
        self.read_security_sddl(true, &SUBLAYER_KEY)
    }

    /// 读取指定过滤器的 SDDL（巡检/排障）。
    pub fn read_filter_sddl(&self, key: &GUID) -> WfpResult<String> {
        self.read_security_sddl(false, key)
    }

    fn read_security_sddl(&self, sublayer: bool, key: &GUID) -> WfpResult<String> {
        let mut owner: PSID = null_mut();
        let mut group: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut sacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        // SAFETY: handle/key 有效，输出指针由 WFP 分配。
        let rc = unsafe {
            if sublayer {
                FwpmSubLayerGetSecurityInfoByKey0(
                    self.handle,
                    key,
                    info,
                    &mut owner,
                    &mut group,
                    &mut dacl,
                    &mut sacl,
                    &mut sd,
                )
            } else {
                FwpmFilterGetSecurityInfoByKey0(
                    self.handle,
                    key,
                    info,
                    &mut owner,
                    &mut group,
                    &mut dacl,
                    &mut sacl,
                    &mut sd,
                )
            }
        };
        if rc != 0 {
            return Err(map_error("FwpmGetSecurityInfoByKey0", rc));
        }
        let sddl = convert_sd_to_sddl(sd);
        free_wfp_security_descriptor(sd);
        sddl.ok_or_else(|| WfpError::Api {
            op: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
            code: 0,
            message: "无法将安全描述符转换为 SDDL".to_string(),
        })
    }
}

/// 程序规则过滤器的确定性 key：`feature|规范化路径|层 GUID`。
pub fn program_filter_key(feature: &str, full_path: &str, layer: &GUID) -> GUID {
    build_filter_key(&format!("{feature}|{full_path}|{}", format_guid(layer)))
}

/// 程序 + 目标 IP 规则过滤器的确定性 key：`feature|规范化路径|规范化 IP|层 GUID`。
pub fn program_target_filter_key(
    feature: &str,
    program_path: &str,
    remote_ip: &str,
    layer: &GUID,
) -> GUID {
    let normalized_path = program_path.trim().to_ascii_lowercase();
    let normalized_ip = match remote_ip.trim().parse::<IpAddr>() {
        Ok(ip) => ip.to_string(),
        Err(_) => remote_ip.trim().to_ascii_lowercase(),
    };
    build_filter_key(&format!(
        "{feature}|{normalized_path}|{normalized_ip}|{}",
        format_guid(layer)
    ))
}

/// 解析并校验目标 IP：拒绝回环、组播与未指定地址。
fn parse_target_ip(raw: &str) -> WfpResult<IpAddr> {
    let ip: IpAddr = raw
        .trim()
        .parse()
        .map_err(|_| WfpError::InvalidFilter(format!("目标 IP 地址不合法: {raw}")))?;
    if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
        return Err(WfpError::InvalidFilter(format!(
            "目标 IP 不能是回环、组播或未指定地址: {ip}"
        )));
    }
    Ok(ip)
}

/// IP 规则的确定性 key：`feature|地址|层 GUID`。
pub fn ip_filter_key(feature: &str, address: &str, layer: &GUID) -> GUID {
    build_filter_key(&format!("{feature}|{address}|{}", format_guid(layer)))
}

/// 入站 IP 规则的确定性 key：`feature|地址|层 GUID`（与出站 key 同构）。
pub fn inbound_ip_filter_key(feature: &str, address: &str, layer: &GUID) -> GUID {
    build_filter_key(&format!("{feature}|{address}|{}", format_guid(layer)))
}
