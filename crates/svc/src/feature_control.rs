use crate::module::ServiceShared;
use contracts::{
    is_toggleable_feature, AntiScanConfigureRequest, AuditConfigureRequest,
    DnsMonitorConfigureRequest, FeatureSwitchResult, FirstRequestPromptConfigureRequest,
    IncidentsQuery, LanConfigureRequest, TrafficConfigRequest,
};

pub fn set_feature_enabled(
    shared: &ServiceShared,
    feature: &str,
    enabled: bool,
) -> Result<FeatureSwitchResult, String> {
    let feature = feature.trim();
    if feature.is_empty() {
        return Err("缺少 feature 参数。".to_string());
    }
    if !is_toggleable_feature(feature) {
        return Err(format!("不支持的功能开关: {feature}"));
    }
    match feature {
        "audit" => {
            shared.audit.configure(&AuditConfigureRequest {
                audit_enabled: Some(enabled),
                ..Default::default()
            });
        }
        "dns" => {
            shared.audit.configure(&AuditConfigureRequest {
                dns_enabled: Some(enabled),
                ..Default::default()
            });
            shared.dns.apply_retention();
        }
        "dns-monitor" => {
            shared
                .dns_monitor
                .configure(&DnsMonitorConfigureRequest {
                    enabled: Some(enabled),
                    ..Default::default()
                });
        }
        "traffic" => {
            shared.traffic.configure(TrafficConfigRequest {
                paused: Some(!enabled),
                ..Default::default()
            });
        }
        "antiscan" => {
            shared.antiscan.configure(&AntiScanConfigureRequest {
                enabled: Some(enabled),
                ..Default::default()
            });
        }
        "lan" => {
            shared.lan.configure(&LanConfigureRequest {
                enabled: Some(enabled),
                ..Default::default()
            });
        }
        "first-request-guard" => {
            shared
                .first_request
                .configure(&FirstRequestPromptConfigureRequest {
                    enabled: Some(enabled),
                    ..Default::default()
                });
        }
        "ids" => {
            let mut settings = shared.ids.query().settings;
            settings.enabled = enabled;
            shared.ids.configure(&settings);
        }
        "network" => {
            let mut settings = shared.network.query().settings;
            settings.enabled = enabled;
            shared.network.configure(&settings);
        }
        "incidents" => {
            let mut settings = shared.incidents.query(&IncidentsQuery::default()).settings;
            settings.enabled = enabled;
            shared.incidents.configure(&settings);
        }
        _ => return Err(format!("不支持的功能开关: {feature}")),
    }
    Ok(FeatureSwitchResult {
        feature: feature.to_string(),
        enabled,
    })
}
