//! MAC address lookup: vendor, kind of address and the device lanlord knows
//! by it (Tools → MAC lookup).

use std::{collections::HashMap, sync::Arc};

use axum::extract::State;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use super::{
    AppState, ErrorBody,
    error::{ApiError, ApiResult, Json, Query},
};
use crate::{
    db::{Db, Device},
    device_type::DeviceType,
    mac,
    oui::Oui,
};

/// The most MACs one lookup takes.
pub const MAX_MACS: usize = 256;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(lookup_macs))
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MacLookupQuery {
    /// MAC addresses separated by commas, in any notation:
    /// `aa:bb:cc:dd:ee:ff`, `AA-BB-CC-DD-EE-FF`, `aabb.ccdd.eeff`,
    /// `aabbccddeeff`. At most 256.
    #[param(example = "00:a0:de:12:34:56,da:a1:19:00:00:01")]
    macs: String,
}

/// What lanlord knows about one MAC address.
#[derive(Debug, Serialize, ToSchema)]
pub struct MacLookup {
    /// The MAC as given.
    #[schema(example = "00-A0-DE-12-34-56")]
    pub input: String,
    /// Lowercase and colon-separated; `null` if `input` is not a MAC.
    #[schema(example = "00:a0:de:12:34:56")]
    pub mac: Option<String>,
    /// The vendor: the user's override (`vendor_overrides` setting), else
    /// the IEEE registry's. `null` if unknown.
    #[schema(example = "Yamaha Corporation")]
    pub vendor: Option<String>,
    /// Where `vendor` came from.
    pub vendor_source: Option<VendorSource>,
    /// The IEEE registry's vendor, even when an override wins. `null` for
    /// locally administered MACs, which belong to no vendor.
    pub registry_vendor: Option<String>,
    /// Locally administered: a random/private MAC (phones, laptops) or one
    /// made up for a virtual interface, rather than one burned in by the
    /// vendor.
    pub locally_administered: bool,
    /// A group (multicast or broadcast) address, which no device has as its
    /// own.
    pub multicast: bool,
    /// The device lanlord tracks with this MAC, if any.
    pub device: Option<MacDevice>,
}

#[derive(Debug, Clone, Copy, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum VendorSource {
    /// The user's `vendor_overrides` setting.
    Override,
    /// lanlord's copy of the IEEE OUI registry.
    Registry,
}

/// A tracked device, as a MAC lookup names it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MacDevice {
    pub id: i64,
    /// Its name; `null` if none is known.
    pub name: Option<String>,
    /// Its last known IPv4 address.
    pub ip: Option<String>,
    pub device_type: Option<DeviceType>,
    pub online: bool,
    /// The device is on the ignore list.
    pub ignored: bool,
}

/// Look up MAC addresses
///
/// The vendor of each MAC (the user's overrides first, then the IEEE
/// registry), whether it is locally administered (random/private) or a
/// group address, and the tracked device that has it. Results come in the
/// order given.
#[utoipa::path(
    get,
    path = "/mac-lookup",
    tag = "devices",
    params(MacLookupQuery),
    responses(
        (status = 200, body = Vec<MacLookup>),
        (status = 400, body = ErrorBody),
    ),
)]
async fn lookup_macs(
    State(db): State<Db>,
    State(oui): State<Arc<Oui>>,
    Query(q): Query<MacLookupQuery>,
) -> ApiResult<Json<Vec<MacLookup>>> {
    let inputs: Vec<&str> = q
        .macs
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .collect();
    if inputs.len() > MAX_MACS {
        return Err(ApiError::BadRequest(format!(
            "at most {MAX_MACS} MACs per lookup"
        )));
    }
    let devices = if inputs.iter().any(|m| mac::normalize(m).is_some()) {
        db.list_devices().await?
    } else {
        Vec::new()
    };
    Ok(Json(lookup(&oui, &by_mac(&devices), &inputs)))
}

/// The tracked devices by each of their MACs.
fn by_mac(devices: &[Device]) -> HashMap<String, MacDevice> {
    devices
        .iter()
        .flat_map(|d| {
            d.macs.iter().map(|m| {
                let device = MacDevice {
                    id: d.id,
                    name: d.name.clone(),
                    ip: d.ip.clone(),
                    device_type: d.device_type,
                    online: d.online,
                    ignored: d.ignored,
                };
                (m.clone(), device)
            })
        })
        .collect()
}

fn lookup(oui: &Oui, devices: &HashMap<String, MacDevice>, inputs: &[&str]) -> Vec<MacLookup> {
    inputs
        .iter()
        .map(|&input| {
            let Some(mac) = mac::normalize(input) else {
                return MacLookup {
                    input: input.to_string(),
                    mac: None,
                    vendor: None,
                    vendor_source: None,
                    registry_vendor: None,
                    locally_administered: false,
                    multicast: false,
                    device: None,
                };
            };
            let overridden = oui.override_vendor(&mac).map(|v| v.to_string());
            let registry_vendor = oui.lookup(&mac).map(str::to_string);
            let vendor_source = match (&overridden, &registry_vendor) {
                (Some(_), _) => Some(VendorSource::Override),
                (None, Some(_)) => Some(VendorSource::Registry),
                (None, None) => None,
            };
            let first_octet = u8::from_str_radix(&mac[..2], 16).expect("normalized");
            MacLookup {
                input: input.to_string(),
                vendor: overridden.or_else(|| registry_vendor.clone()),
                vendor_source,
                registry_vendor,
                locally_administered: mac::is_locally_administered(&mac),
                multicast: first_octet & 1 != 0,
                device: devices.get(&mac).cloned(),
                mac: Some(mac),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oui::VendorOverride;

    #[test]
    fn looks_up_vendor_kind_and_device() {
        let oui = Oui::bundled().without_overrides();
        oui.set_overrides(&[VendorOverride {
            prefix: "BC:24:11".into(),
            vendor: "Proxmox VM".into(),
        }]);
        let devices = HashMap::from([(
            "00:a0:de:12:34:56".to_string(),
            MacDevice {
                id: 7,
                name: Some("Speaker".into()),
                ip: None,
                device_type: None,
                online: true,
                ignored: false,
            },
        )]);
        let res = lookup(
            &oui,
            &devices,
            &[
                "00-A0-DE-12-34-56",
                "bc24.1100.0001",
                "da:a1:19:00:00:01",
                "01:00:5e:00:00:fb",
                "not a mac",
            ],
        );

        assert_eq!(res[0].mac.as_deref(), Some("00:a0:de:12:34:56"));
        assert_eq!(res[0].vendor.as_deref(), Some("YAMAHA CORPORATION"));
        assert!(matches!(res[0].vendor_source, Some(VendorSource::Registry)));
        assert_eq!(res[0].device.as_ref().map(|d| d.id), Some(7));

        assert_eq!(res[1].vendor.as_deref(), Some("Proxmox VM"));
        assert!(matches!(res[1].vendor_source, Some(VendorSource::Override)));
        assert!(res[1].registry_vendor.is_some());
        assert!(res[1].device.is_none());

        assert!(res[2].locally_administered);
        assert_eq!(res[2].vendor, None);
        assert!(!res[2].multicast);

        assert!(res[3].multicast);

        assert_eq!(res[4].mac, None);
        assert_eq!(res[4].input, "not a mac");
    }
}
