use std::{collections::HashMap, net::Ipv4Addr};

use axum::extract::State;
use chrono::{DateTime, Utc};
use ipnetwork::Ipv4Network;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState,
    error::{ApiResult, Json},
};
use crate::{
    addresses,
    db::{Db, Device},
    device_type::DeviceType,
    scan::{Scanner, net},
};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(get_addresses))
}

/// Which addresses are in use, reserved and free.
#[derive(Debug, Serialize, ToSchema)]
pub struct AddressMap {
    /// The subnet the last sweep covered; `null` before the first sweep or
    /// with scanning turned off.
    #[schema(example = "192.168.1.0/24")]
    pub cidr: Option<String>,
    /// The default gateway of the scanned interface.
    #[schema(example = "192.168.1.1")]
    pub gateway: Option<String>,
    /// The `dhcp_pools` setting.
    #[schema(example = json!(["192.168.1.100-192.168.1.199"]))]
    pub dhcp_pools: Vec<String>,
    /// The first address of the subnet that no device holds, is not
    /// reserved, ignored or the gateway, and lies outside the DHCP pools:
    /// one to give a new device by hand. `null` if there is none (or no
    /// subnet yet).
    #[schema(example = "192.168.1.2")]
    pub suggested: Option<String>,
    /// Every address lanlord knows something about, in numeric order. Some
    /// may lie outside `cidr` (entered by hand, or from an earlier subnet).
    /// Addresses not listed are free as far as lanlord knows.
    pub addresses: Vec<AddressEntry>,
}

/// One address lanlord knows something about.
#[derive(Debug, Serialize, ToSchema)]
pub struct AddressEntry {
    #[schema(example = "192.168.1.20")]
    pub ip: String,
    /// The device holding it: seen there last (it may be offline now), or
    /// given it by hand. `null` if no device holds it.
    pub device: Option<AddressDevice>,
    /// When `device` was last seen at this address; `null` if never (an
    /// address entered by hand).
    pub last_seen: Option<DateTime<Utc>>,
    /// The router has a DHCP reservation for this address.
    pub reservation: Option<AddressReservation>,
    /// The address is on the ignore list.
    pub ignored: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AddressDevice {
    pub id: i64,
    /// Its name; `null` if none is known.
    pub name: Option<String>,
    pub device_type: Option<DeviceType>,
    /// Its first MAC.
    pub mac: Option<String>,
    pub online: bool,
    /// The device is marked as having a fixed address (`static_ip`) and this
    /// is its main address.
    pub static_ip: bool,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AddressReservation {
    /// The MAC it is reserved for.
    pub mac: String,
    /// The device with that MAC, if lanlord knows it.
    pub device_id: Option<i64>,
    pub device_name: Option<String>,
}

/// Address map
///
/// The addresses of the scanned subnet that devices hold (online or last
/// seen there), that the router reserves, or that are ignored, with the DHCP
/// pools and a suggested free address: what to look at before giving a new
/// device a fixed address.
#[utoipa::path(
    get,
    path = "/addresses",
    tag = "devices",
    responses((status = 200, body = AddressMap)),
)]
async fn get_addresses(
    State(db): State<Db>,
    State(scanner): State<Scanner>,
) -> ApiResult<Json<AddressMap>> {
    let status = scanner.status();
    let gateway = status.interface.as_deref().and_then(net::default_gateway);
    let settings = db.settings().await?;
    let devices = db.list_devices().await?;
    let holders = db.address_holders().await?;
    let reservations = db.router_reservations().await?;
    let map = build(
        status.cidr.as_deref().and_then(|c| c.parse().ok()),
        gateway,
        &settings,
        &devices,
        holders,
        reservations,
    );
    Ok(Json(map))
}

fn build(
    cidr: Option<Ipv4Network>,
    gateway: Option<Ipv4Addr>,
    settings: &crate::db::Settings,
    devices: &[Device],
    holders: Vec<crate::db::AddressHolder>,
    reservations: Vec<crate::db::Reservation>,
) -> AddressMap {
    let by_id: HashMap<i64, &Device> = devices.iter().map(|d| (d.id, d)).collect();
    let ignore = settings.ignore();
    let mut entries: HashMap<String, AddressEntry> = HashMap::new();
    let blank = |ip: &str| AddressEntry {
        ip: ip.to_string(),
        device: None,
        last_seen: None,
        reservation: None,
        ignored: ignore.has_ip(ip),
    };
    for h in holders {
        let Some(d) = by_id.get(&h.device_id) else {
            continue;
        };
        let entry = entries.entry(h.ip.clone()).or_insert_with(|| blank(&h.ip));
        entry.device = Some(AddressDevice {
            id: d.id,
            name: d.name.clone(),
            device_type: d.device_type,
            mac: d.macs.first().cloned(),
            online: d.online,
            static_ip: d.static_ip && d.ip.as_deref() == Some(h.ip.as_str()),
        });
        entry.last_seen = h.last_seen;
    }
    for r in reservations {
        let entry = entries.entry(r.ip.clone()).or_insert_with(|| blank(&r.ip));
        entry.reservation = Some(AddressReservation {
            device_name: r
                .device_id
                .and_then(|id| by_id.get(&id))
                .and_then(|d| d.name.clone()),
            mac: r.mac,
            device_id: r.device_id,
        });
    }
    // Ignored addresses inside the subnet, though no device is shown there.
    if let Some(cidr) = cidr.filter(|_| !ignore.is_empty()) {
        for ip in addresses::hosts(cidr).map(|ip| ip.to_string()) {
            if ignore.has_ip(&ip) && !entries.contains_key(&ip) {
                entries.insert(ip.clone(), blank(&ip));
            }
        }
    }
    let pools = settings.dhcp_pools();
    let suggested = cidr.and_then(|cidr| {
        addresses::first_free(cidr, &pools, |ip| {
            Some(ip) == gateway || entries.contains_key(&ip.to_string())
        })
    });
    let mut addresses: Vec<AddressEntry> = entries.into_values().collect();
    addresses.sort_by_key(|e| e.ip.parse::<Ipv4Addr>().ok());
    AddressMap {
        cidr: cidr.map(|c| c.to_string()),
        gateway: gateway.map(|g| g.to_string()),
        dhcp_pools: settings.dhcp_pools.clone(),
        suggested: suggested.map(|s| s.to_string()),
        addresses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_past_gateway_ignored_and_pools() {
        let settings = crate::db::Settings {
            ignore_list: vec!["192.168.1.2".into(), "10.0.0.0/8".into()],
            dhcp_pools: vec!["192.168.1.3-192.168.1.4".into()],
            ..Default::default()
        };
        let map = build(
            Some("192.168.1.0/29".parse().unwrap()),
            Some("192.168.1.1".parse().unwrap()),
            &settings,
            &[],
            vec![],
            vec![],
        );
        assert_eq!(map.suggested.as_deref(), Some("192.168.1.5"));
        assert_eq!(map.gateway.as_deref(), Some("192.168.1.1"));
        // Ignored addresses inside the subnet are listed; other subnets not.
        let ips: Vec<_> = map.addresses.iter().map(|e| e.ip.as_str()).collect();
        assert_eq!(ips, ["192.168.1.2"]);
        assert!(map.addresses[0].ignored);

        let full = crate::db::Settings {
            dhcp_pools: vec!["192.168.1.0/29".into()],
            ..Default::default()
        };
        let map = build(
            Some("192.168.1.0/29".parse().unwrap()),
            None,
            &full,
            &[],
            vec![],
            vec![],
        );
        assert_eq!(map.suggested, None);
    }
}
