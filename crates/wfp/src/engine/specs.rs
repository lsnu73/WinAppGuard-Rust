use super::*;

pub(super) fn ip_layer_matches_family(ip: IpAddr, layer: &GUID) -> bool {
    if ip.is_ipv4() {
        guid_eq(layer, &OUTBOUND_LAYERS[0]) || guid_eq(layer, &INBOUND_LAYERS[0])
    } else {
        guid_eq(layer, &OUTBOUND_LAYERS[1]) || guid_eq(layer, &INBOUND_LAYERS[1])
    }
}

pub(super) fn validate_spec_fields(spec: &FilterSpec) -> WfpResult<()> {
    if spec.name.trim().is_empty() {
        return Err(WfpError::InvalidFilter("显示名称不能为空".to_string()));
    }
    if let Some(path) = &spec.app_path {
        if path.trim().is_empty() {
            return Err(WfpError::InvalidFilter("程序路径不能为空".to_string()));
        }
    }
    if let Some(ip) = spec.ip_address {
        if !ip_layer_matches_family(ip, &spec.layer_key) {
            return Err(WfpError::InvalidFilter(
                "IP 地址与过滤器层协议族不匹配".to_string(),
            ));
        }
    }
    if let Some((low, high)) = spec.ip_range {
        if spec.ip_address.is_some() {
            return Err(WfpError::InvalidFilter(
                "不能同时指定单一远端 IP 与远端 IP 范围".to_string(),
            ));
        }
        if low.is_ipv4() != high.is_ipv4() {
            return Err(WfpError::InvalidFilter(
                "IP 范围两端地址族必须一致".to_string(),
            ));
        }
        let numeric = |ip: IpAddr| match ip {
            IpAddr::V4(v4) => u32::from(v4) as u128,
            IpAddr::V6(v6) => u128::from(v6),
        };
        if numeric(low) > numeric(high) {
            return Err(WfpError::InvalidFilter(
                "IP 范围起点不能大于终点".to_string(),
            ));
        }
        if !ip_layer_matches_family(low, &spec.layer_key) {
            return Err(WfpError::InvalidFilter(
                "IP 范围与过滤器层协议族不匹配".to_string(),
            ));
        }
    }
    if let Some((from, to)) = spec.port_range {
        if from == 0 || to == 0 || from > to {
            return Err(WfpError::InvalidFilter("端口范围不合法".to_string()));
        }
        if spec.protocol.is_none() {
            return Err(WfpError::InvalidFilter(
                "指定端口范围时必须指定协议".to_string(),
            ));
        }
    }
    if let Some((from, to)) = spec.local_port_range {
        if from == 0 || to == 0 || from > to {
            return Err(WfpError::InvalidFilter("本地端口范围不合法".to_string()));
        }
        if spec.protocol.is_none() {
            return Err(WfpError::InvalidFilter(
                "指定本地端口范围时必须指定协议".to_string(),
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn program_filter_specs_scoped(
    feature: &str,
    program_path: &str,
    action: FilterAction,
    weight: u64,
    persistent: bool,
    detail: &str,
    protocol: Option<u8>,
    port_range: Option<(u16, u16)>,
) -> WfpResult<Vec<FilterSpec>> {
    let mut specs =
        program_filter_specs(feature, program_path, action, weight, persistent, detail)?;
    for spec in &mut specs {
        spec.protocol = protocol;
        spec.port_range = port_range;
    }
    Ok(specs)
}

pub(super) fn program_filter_specs(
    feature: &str,
    program_path: &str,
    action: FilterAction,
    weight: u64,
    persistent: bool,
    detail: &str,
) -> WfpResult<Vec<FilterSpec>> {
    if feature.trim().is_empty() {
        return Err(WfpError::InvalidFilter("特性名不能为空".to_string()));
    }
    let full_path = validate_program_path(program_path, action == FilterAction::Block)?;

    let name = display_name(feature);
    let payload = if detail.trim().is_empty() {
        full_path.clone()
    } else {
        format!("{detail}|{full_path}")
    };
    let description = filter_description(feature, &payload);

    let specs = OUTBOUND_LAYERS
        .iter()
        .map(|layer| {
            let key = program_filter_key(feature, &full_path, layer);
            FilterSpec::new(key, name.clone(), *layer, action, weight)
                .with_description(description.clone())
                .with_app_path(full_path.clone())
                .with_persistent(persistent)
        })
        .collect();
    Ok(specs)
}

/// WFP 的 FWP_UINT32 IPv4 条件值按网络序数值存放（如 192.168.0.0 -> 0xC0A80000）。
pub(super) fn ipv4_wfp_value(addr: Ipv4Addr) -> u32 {
    u32::from_be_bytes(addr.octets())
}

pub(super) fn fwp_weight(value: &FWP_VALUE0) -> u64 {
    // SAFETY: 仅在 type 指示有效时读取对应 union 字段。
    unsafe {
        match value.r#type {
            FWP_UINT64 => {
                if value.Anonymous.uint64.is_null() {
                    0
                } else {
                    *value.Anonymous.uint64
                }
            }
            FWP_UINT32 => value.Anonymous.uint32 as u64,
            _ => 0,
        }
    }
}
