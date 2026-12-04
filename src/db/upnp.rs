//! UPnP root devices found over SSDP, and the name candidates they give.

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{Db, with_pool};

/// A UPnP root device a device announced over SSDP.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct UpnpDevice {
    /// The device's MAC this was announced from.
    pub mac: String,
    /// Root device UUID.
    pub uuid: String,
    /// Device description URL.
    pub location: String,
    /// SSDP `SERVER` header: operating system and UPnP stack.
    pub server: Option<String>,
    /// e.g. `urn:schemas-upnp-org:device:MediaRenderer:1`
    pub device_type: Option<String>,
    pub friendly_name: Option<String>,
    pub manufacturer: Option<String>,
    pub model_name: Option<String>,
    pub model_number: Option<String>,
    pub model_description: Option<String>,
    /// The description document as fetched (XML, at most 64 KiB).
    pub description: Option<String>,
    /// Last successful fetch of the description.
    pub fetched_at: Option<DateTime<Utc>>,
    /// Why the last fetch failed; `null` if it worked.
    pub fetch_error: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

/// What is stored about a root device before deciding whether to fetch its
/// description again.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct UpnpSeen {
    pub uuid: String,
    pub boot_id: Option<String>,
    pub config_id: Option<String>,
    pub fetched_at: Option<DateTime<Utc>>,
    pub fetch_attempted_at: Option<DateTime<Utc>>,
}

/// The result of fetching a description.
#[derive(Debug, Clone)]
pub enum UpnpFetch {
    Ok {
        device_type: Option<String>,
        friendly_name: Option<String>,
        manufacturer: Option<String>,
        model_name: Option<String>,
        model_number: Option<String>,
        model_description: Option<String>,
        xml: String,
    },
    Failed(String),
}

/// Per-device summary for the device list: from the root device seen first
/// that has a description.
#[derive(Debug, Clone, Default)]
pub(crate) struct UpnpSummary {
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub device_type: Option<String>,
}

#[derive(sqlx::FromRow)]
struct SummaryRow {
    device_id: i64,
    manufacturer: Option<String>,
    model_name: Option<String>,
    model_number: Option<String>,
    device_type: Option<String>,
}

/// `modelName` plus `modelNumber` unless the name already contains it.
pub(crate) fn model_label(name: Option<&str>, number: Option<&str>) -> Option<String> {
    match (name, number) {
        (Some(n), Some(num)) if !n.contains(num) => Some(format!("{n} {num}")),
        (Some(n), _) => Some(n.to_string()),
        (None, Some(num)) => Some(num.to_string()),
        (None, None) => None,
    }
}

impl Db {
    /// The device a MAC belongs to.
    pub async fn device_for_mac(&self, mac: &str) -> sqlx::Result<Option<i64>> {
        with_pool!(self, p => {
            sqlx::query_scalar("SELECT device_id FROM device_macs WHERE mac = $1")
                .bind(mac)
                .fetch_optional(p)
                .await
        })
    }

    /// The device that had `ip` at the last sweep, and the MAC it was last
    /// seen with. Stale once addresses change: prefer
    /// [`MacResolver`](crate::scan::resolve::MacResolver).
    pub async fn device_for_ip(&self, ip: &str) -> sqlx::Result<Option<(i64, String)>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT d.id, m.mac FROM device_ips i JOIN devices d ON d.id = i.device_id \
                 JOIN device_macs m ON m.device_id = d.id \
                 WHERE i.ip = $1 ORDER BY m.last_seen DESC LIMIT 1",
            )
            .bind(ip)
            .fetch_optional(p)
            .await
        })
    }

    pub async fn upnp_seen(&self, mac: &str, location: &str) -> sqlx::Result<Option<UpnpSeen>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT uuid, boot_id, config_id, fetched_at, fetch_attempted_at \
                 FROM upnp_devices WHERE mac = $1 AND location = $2",
            )
            .bind(mac)
            .bind(location)
            .fetch_optional(p)
            .await
        })
    }

    /// Records an announcement: creates the root device or updates its UUID,
    /// server, boot/config IDs and last-seen time. Forgets the same UUID at
    /// other locations not announced for a day (the device moved it).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_upnp_seen(
        &self,
        mac: &str,
        uuid: &str,
        location: &str,
        server: Option<&str>,
        boot_id: Option<&str>,
        config_id: Option<&str>,
        at: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        let (uuid, location) = (super::text(uuid), super::text(location));
        let server = super::opt_text(server);
        let (boot_id, config_id) = (super::opt_text(boot_id), super::opt_text(config_id));
        with_pool!(self, p => {
            sqlx::query(
                "INSERT INTO upnp_devices (mac, uuid, location, server, boot_id, config_id, first_seen, last_seen) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $7) \
                 ON CONFLICT (mac, location) DO UPDATE SET uuid = excluded.uuid, \
                 server = COALESCE(excluded.server, upnp_devices.server), boot_id = excluded.boot_id, \
                 config_id = excluded.config_id, last_seen = excluded.last_seen",
            )
            .bind(mac)
            .bind(uuid.as_ref())
            .bind(location.as_ref())
            .bind(server.as_deref())
            .bind(boot_id.as_deref())
            .bind(config_id.as_deref())
            .bind(at)
            .execute(p)
            .await?;
            sqlx::query(
                "DELETE FROM upnp_devices WHERE mac = $1 AND uuid = $2 AND location <> $3 AND last_seen < $4",
            )
            .bind(mac)
            .bind(uuid.as_ref())
            .bind(location.as_ref())
            .bind(at - chrono::TimeDelta::days(1))
            .execute(p)
            .await
            .map(|_| ())
        })
    }

    /// Stores the result of fetching a root device's description. A failure
    /// keeps what an earlier fetch found.
    pub async fn record_upnp_fetch(
        &self,
        mac: &str,
        location: &str,
        fetch: &UpnpFetch,
        at: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        use super::{opt_text, text};
        let location = text(location);
        with_pool!(self, p => {
            match fetch {
                UpnpFetch::Ok {
                    device_type,
                    friendly_name,
                    manufacturer,
                    model_name,
                    model_number,
                    model_description,
                    xml,
                } => {
                    sqlx::query(
                        "UPDATE upnp_devices SET device_type = $3, friendly_name = $4, manufacturer = $5, \
                         model_name = $6, model_number = $7, model_description = $8, description = $9, \
                         fetched_at = $10, fetch_attempted_at = $10, fetch_error = NULL \
                         WHERE mac = $1 AND location = $2",
                    )
                    .bind(mac)
                    .bind(location.as_ref())
                    .bind(opt_text(device_type.as_deref()))
                    .bind(opt_text(friendly_name.as_deref()))
                    .bind(opt_text(manufacturer.as_deref()))
                    .bind(opt_text(model_name.as_deref()))
                    .bind(opt_text(model_number.as_deref()))
                    .bind(opt_text(model_description.as_deref()))
                    .bind(text(xml))
                    .bind(at)
                    .execute(p)
                    .await?;
                }
                UpnpFetch::Failed(err) => {
                    sqlx::query(
                        "UPDATE upnp_devices SET fetch_attempted_at = $3, fetch_error = $4 \
                         WHERE mac = $1 AND location = $2",
                    )
                    .bind(mac)
                    .bind(location.as_ref())
                    .bind(at)
                    .bind(text(err))
                    .execute(p)
                    .await?;
                }
            }
            Ok::<_, sqlx::Error>(())
        })
    }

    /// Makes the friendly name of the MAC's first-seen root device its `ssdp`
    /// name candidate (or removes the candidate if there is none), then
    /// refreshes the device's automatic name. `strip_prefix` is removed from
    /// the start of the name (devices such as Sonos put their IP there).
    /// Returns whether the device name changed.
    pub async fn refresh_ssdp_name(
        &self,
        mac: &str,
        strip_prefix: Option<&str>,
    ) -> sqlx::Result<bool> {
        let now = Utc::now();
        let device_id: Option<i64> = with_pool!(self, p => {
            let name: Option<String> = sqlx::query_scalar(
                "SELECT friendly_name FROM upnp_devices WHERE mac = $1 AND friendly_name IS NOT NULL \
                 ORDER BY first_seen, location LIMIT 1",
            )
            .bind(mac)
            .fetch_optional(p)
            .await?;
            let name = name
                .map(|n| {
                    let n = n.trim();
                    strip_prefix
                        .and_then(|pre| n.strip_prefix(pre))
                        .map(|rest| rest.trim_start_matches([' ', '-', ':', '|']).trim())
                        .filter(|rest| !rest.is_empty())
                        .unwrap_or(n)
                        .to_string()
                })
                .filter(|n| !n.is_empty());
            match name {
                Some(name) => {
                    sqlx::query(
                        "INSERT INTO mac_names (mac, source, name, updated_at) VALUES ($1, 'ssdp', $2, $3) \
                         ON CONFLICT (mac, source) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at",
                    )
                    .bind(mac)
                    .bind(&name)
                    .bind(now)
                    .execute(p)
                    .await?;
                }
                None => {
                    sqlx::query("DELETE FROM mac_names WHERE mac = $1 AND source = 'ssdp'")
                        .bind(mac)
                        .execute(p)
                        .await?;
                }
            }
            sqlx::query_scalar("SELECT device_id FROM device_macs WHERE mac = $1")
                .bind(mac)
                .fetch_optional(p)
                .await?
        });
        match device_id {
            Some(id) => Ok(self.refresh_auto_names(Some(id)).await? > 0),
            None => Ok(false),
        }
    }

    /// The UPnP root devices of a device's MACs, first seen first.
    pub async fn upnp_devices(&self, device_id: i64) -> sqlx::Result<Vec<UpnpDevice>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT u.mac, u.uuid, u.location, u.server, u.device_type, u.friendly_name, u.manufacturer, \
                 u.model_name, u.model_number, u.model_description, u.description, u.fetched_at, \
                 u.fetch_error, u.first_seen, u.last_seen \
                 FROM upnp_devices u JOIN device_macs m ON m.mac = u.mac \
                 WHERE m.device_id = $1 ORDER BY u.first_seen, u.location",
            )
            .bind(device_id)
            .fetch_all(p)
            .await
        })
    }

    /// Manufacturer, model and UPnP device type per device (`only`: one
    /// device), from the first-seen root device with a description.
    pub(crate) async fn upnp_summaries(
        &self,
        only: Option<i64>,
    ) -> sqlx::Result<std::collections::HashMap<i64, UpnpSummary>> {
        let rows: Vec<SummaryRow> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT m.device_id, u.manufacturer, u.model_name, u.model_number, u.device_type \
                 FROM upnp_devices u JOIN device_macs m ON m.mac = u.mac \
                 WHERE u.fetched_at IS NOT NULL AND ($1 IS NULL OR m.device_id = $1) \
                 ORDER BY u.first_seen, u.location",
            )
            .bind(only)
            .fetch_all(p)
            .await?
        });
        let mut out = std::collections::HashMap::new();
        for r in rows {
            out.entry(r.device_id).or_insert_with(|| UpnpSummary {
                manufacturer: r.manufacturer,
                model: model_label(r.model_name.as_deref(), r.model_number.as_deref()),
                device_type: r.device_type,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::model_label;

    #[test]
    fn model_labels() {
        assert_eq!(
            model_label(Some("Sonos One"), Some("S18")).as_deref(),
            Some("Sonos One S18")
        );
        assert_eq!(
            model_label(Some("HL-L2350DW"), Some("L2350")).as_deref(),
            Some("HL-L2350DW")
        );
        assert_eq!(model_label(None, Some("S18")).as_deref(), Some("S18"));
        assert_eq!(model_label(None, None), None);
    }
}
