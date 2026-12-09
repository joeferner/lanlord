use axum::extract::State;
use serde::Deserialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json},
};
use crate::{
    db::{Db, Settings},
    live::{Live, Topic},
    probe::{ProbeInfo, Prober},
    scan::{ScanStatus, Scanner},
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_settings, update_settings))
        .routes(routes!(get_probes))
}

/// Active probes of this server
///
/// Every active probe this server has (`nmap`, `snmp`, ...), with whether
/// it can run here and, if not or not fully, why (e.g. nmap is not
/// installed). Turn probes on and off with `disabled_probes` in the
/// settings. Empty while scanning is disabled in the configuration.
#[utoipa::path(
    get,
    path = "/settings/probes",
    tag = "settings",
    responses((status = 200, body = Vec<ProbeInfo>)),
)]
async fn get_probes(State(prober): State<Prober>) -> Json<Vec<ProbeInfo>> {
    Json(prober.probes())
}

/// Get settings
#[utoipa::path(
    get,
    path = "/settings",
    tag = "settings",
    responses((status = 200, body = Settings)),
)]
async fn get_settings(State(db): State<Db>) -> ApiResult<Json<Settings>> {
    Ok(Json(db.settings().await?))
}

/// Changes to the settings; omitted fields are left as they are.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateSettings {
    #[schema(minimum = 30, maximum = 86400)]
    scan_interval_secs: Option<u32>,
    #[schema(minimum = 1, maximum = 100)]
    offline_after_sweeps: Option<u32>,
    #[schema(minimum = 1, maximum = 3650)]
    retention_days: Option<u32>,
    #[schema(minimum = 0, maximum = 3650)]
    forget_random_mac_days: Option<u32>,
    alert_new_devices: Option<bool>,
    alert_ignore_random_mac: Option<bool>,
    #[schema(minimum = 0, maximum = 60)]
    alert_new_device_wait_minutes: Option<u32>,
    #[schema(minimum = 0, maximum = 10080)]
    alert_down_grace_minutes: Option<u32>,
    #[schema(minimum = 0, maximum = 100)]
    flapping_offline_count: Option<u32>,
    #[schema(minimum = 1, maximum = 168)]
    flapping_window_hours: Option<u32>,
    ssdp_enabled: Option<bool>,
    mdns_enabled: Option<bool>,
    dhcp_enabled: Option<bool>,
    passive_presence_enabled: Option<bool>,
    /// Replaces the list of trusted DHCP servers (IPv4 addresses); empty
    /// trusts the default gateway.
    #[schema(example = json!(["192.168.1.1"]))]
    dhcp_trusted_servers: Option<Vec<String>>,
    /// Replaces the DHCP pools: ranges (`192.168.1.100-192.168.1.199`),
    /// subnets (`192.168.1.128/25`) or single addresses.
    #[schema(example = json!(["192.168.1.100-192.168.1.199"]))]
    dhcp_pools: Option<Vec<String>>,
    /// Replaces the list of probes that are turned off.
    #[schema(example = json!(["nmap"]))]
    disabled_probes: Option<Vec<String>>,
    #[schema(minimum = 0, maximum = 10080)]
    router_presence_max_minutes: Option<u32>,
    #[schema(minimum = 0, maximum = 8760)]
    probe_refresh_hours: Option<u32>,
    /// Replaces the list of domains removed from automatic device names.
    /// Written as `ferner.home`, `.ferner.home` or `*.ferner.home`; any case.
    #[schema(example = json!(["ferner.home"]))]
    local_domains: Option<Vec<String>>,
    /// Replaces the ignore list: MACs (any notation), IPv4 addresses and
    /// subnets (`172.17.0.0/16`).
    #[schema(example = json!(["aa:bb:cc:dd:ee:ff", "172.17.0.0/16"]))]
    ignore_list: Option<Vec<String>>,
    /// Replaces the vendor overrides. Prefixes in any notation (`bc2411`,
    /// `BC-24-11`).
    vendor_overrides: Option<Vec<crate::oui::VendorOverride>>,
    #[schema(minimum = 0, maximum = 1440)]
    zwave_ping_minutes: Option<u32>,
    #[schema(minimum = 0, maximum = 10080)]
    zwave_connection_alert_minutes: Option<u32>,
}

/// Refuses a scan interval shorter than a sweep of the subnet takes:
/// sweeps would run back to back.
fn check_interval(secs: u32, status: &ScanStatus) -> Result<(), String> {
    match (status.estimated_sweep_secs, &status.cidr) {
        (Some(estimate), Some(cidr)) if secs < estimate => Err(format!(
            "scan_interval_secs must be at least {estimate}: a sweep of {cidr} takes about that long"
        )),
        _ => Ok(()),
    }
}

/// Update settings
///
/// `scan_interval_secs` cannot be set shorter than a sweep of the subnet
/// takes (`estimated_sweep_secs` in `GET /scan`).
#[utoipa::path(
    patch,
    path = "/settings",
    tag = "settings",
    request_body = UpdateSettings,
    responses(
        (status = 200, body = Settings),
        (status = 400, body = ErrorBody),
    ),
)]
async fn update_settings(
    State(db): State<Db>,
    State(scanner): State<Scanner>,
    State(live): State<Live>,
    State(oui): State<std::sync::Arc<crate::oui::Oui>>,
    Json(req): Json<UpdateSettings>,
) -> ApiResult<Json<Settings>> {
    let mut settings = db.settings().await?;
    let interval_changed = req
        .scan_interval_secs
        .is_some_and(|v| v != settings.scan_interval_secs);
    if let Some(v) = req.scan_interval_secs {
        settings.scan_interval_secs = v;
    }
    if let Some(v) = req.offline_after_sweeps {
        settings.offline_after_sweeps = v;
    }
    if let Some(v) = req.retention_days {
        settings.retention_days = v;
    }
    if let Some(v) = req.forget_random_mac_days {
        settings.forget_random_mac_days = v;
    }
    if let Some(v) = req.alert_new_devices {
        settings.alert_new_devices = v;
    }
    if let Some(v) = req.alert_ignore_random_mac {
        settings.alert_ignore_random_mac = v;
    }
    if let Some(v) = req.alert_new_device_wait_minutes {
        settings.alert_new_device_wait_minutes = v;
    }
    if let Some(v) = req.alert_down_grace_minutes {
        settings.alert_down_grace_minutes = v;
    }
    if let Some(v) = req.ssdp_enabled {
        settings.ssdp_enabled = v;
    }
    if let Some(v) = req.mdns_enabled {
        settings.mdns_enabled = v;
    }
    if let Some(v) = req.dhcp_enabled {
        settings.dhcp_enabled = v;
    }
    if let Some(mut v) = req.dhcp_trusted_servers {
        for s in &mut v {
            *s = s.trim().to_string();
        }
        v.sort_by_key(|s| s.parse::<std::net::Ipv4Addr>().ok());
        v.dedup();
        settings.dhcp_trusted_servers = v;
    }
    if let Some(v) = req.dhcp_pools {
        // Unreadable entries are kept as typed, so validation names them.
        let mut v: Vec<String> = v
            .iter()
            .filter(|p| !p.trim().is_empty())
            .map(|p| crate::addresses::normalize_pool(p).unwrap_or_else(|| p.clone()))
            .collect();
        v.sort_by_key(|p| crate::addresses::Range::parse(p).map(|r| (r.start, r.end)));
        v.dedup();
        settings.dhcp_pools = v;
    }
    if let Some(v) = req.passive_presence_enabled {
        settings.passive_presence_enabled = v;
    }
    if let Some(mut v) = req.disabled_probes {
        v.sort();
        v.dedup();
        settings.disabled_probes = v;
    }
    if let Some(v) = req.flapping_offline_count {
        settings.flapping_offline_count = v;
    }
    if let Some(v) = req.flapping_window_hours {
        settings.flapping_window_hours = v;
    }
    if let Some(v) = req.router_presence_max_minutes {
        settings.router_presence_max_minutes = v;
    }
    if let Some(v) = req.probe_refresh_hours {
        settings.probe_refresh_hours = v;
    }
    if let Some(v) = req.zwave_ping_minutes {
        settings.zwave_ping_minutes = v;
    }
    if let Some(v) = req.zwave_connection_alert_minutes {
        settings.zwave_connection_alert_minutes = v;
    }
    let old_domains = settings.local_domains.clone();
    if let Some(v) = req.local_domains {
        // Unreadable entries are kept as typed, so validation names them.
        let mut v: Vec<String> = v
            .iter()
            .filter(|d| !d.trim().is_empty())
            .map(|d| crate::names::normalize_domain(d).unwrap_or_else(|| d.clone()))
            .collect();
        v.sort();
        v.dedup();
        settings.local_domains = v;
    }
    let old_ignore = settings.ignore_list.clone();
    if let Some(v) = req.ignore_list {
        // Unreadable entries are kept as typed, so validation names them.
        let mut v: Vec<String> = v
            .iter()
            .filter(|e| !e.trim().is_empty())
            .map(|e| crate::ignore::normalize_entry(e).unwrap_or_else(|| e.clone()))
            .collect();
        v.sort();
        v.dedup();
        settings.ignore_list = v;
    }
    let old_overrides = settings.vendor_overrides.clone();
    if let Some(v) = req.vendor_overrides {
        // Unreadable prefixes are kept as typed, so validation names them.
        let mut v: Vec<_> = v
            .into_iter()
            .map(|o| crate::oui::VendorOverride {
                prefix: crate::oui::normalize_prefix(&o.prefix).unwrap_or(o.prefix),
                vendor: o.vendor.split_whitespace().collect::<Vec<_>>().join(" "),
            })
            .collect();
        v.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        v.dedup();
        settings.vendor_overrides = v;
    }
    settings.validate().map_err(ApiError::BadRequest)?;
    if interval_changed {
        check_interval(settings.scan_interval_secs, &scanner.status())
            .map_err(ApiError::BadRequest)?;
    }
    db.save_settings(&settings).await?;
    if settings.ignore_list != old_ignore && db.apply_ignore_list().await? > 0 {
        live.notify(&[Topic::Devices, Topic::Events]);
    }
    if interval_changed {
        scanner.reschedule();
    }
    if settings.vendor_overrides != old_overrides {
        oui.set_overrides(&settings.vendor_overrides);
        live.notify(&[Topic::Devices]);
    }
    if settings.local_domains != old_domains && db.refresh_auto_names(None).await? > 0 {
        live.notify(&[Topic::Devices]);
    }
    Ok(Json(settings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_must_fit_a_sweep() {
        let status = |estimate: Option<u32>| ScanStatus {
            cidr: Some("10.0.0.0/16".into()),
            estimated_sweep_secs: estimate,
            ..Default::default()
        };
        assert!(check_interval(30, &status(None)).is_ok(), "not swept yet");
        assert!(check_interval(30, &status(Some(9))).is_ok());
        assert!(check_interval(152, &status(Some(152))).is_ok());
        let err = check_interval(120, &status(Some(152))).unwrap_err();
        assert!(err.contains("at least 152"), "{err}");
    }
}
