//! DHCP client messages seen on the network: fingerprints, OS guesses and
//! the `dhcp` name candidates (the host name a client sends).

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{Db, with_pool};
use crate::dhcp::{
    fingerprint::{self, OsGuess},
    packet::ClientMessage,
};

/// What a device's DHCP client says about it.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DhcpClient {
    pub mac: String,
    /// Option 12: the host name the client sends.
    pub hostname: Option<String>,
    /// Option 60, e.g. `MSFT 5.0`, `android-dhcp-14`.
    pub vendor_class: Option<String>,
    /// Option 55: the options the client asks for, in its order
    /// (`1,3,6,15,...`). Characteristic of its operating system.
    pub parameter_list: Option<String>,
    /// The option codes of its latest message, in order.
    pub option_codes: Option<String>,
    /// Option 81: fully qualified domain name.
    pub fqdn: Option<String>,
    pub requested_ip: Option<String>,
    /// Type of the latest message: `DISCOVER`, `REQUEST`, ...
    pub message_type: String,
    /// Messages seen.
    pub messages: i64,
    /// Operating system guessed from the vendor class or parameter list.
    pub os: Option<String>,
    /// What `os` is based on: `vendor class` or `parameter list`.
    pub os_basis: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct Row {
    mac: String,
    hostname: Option<String>,
    vendor_class: Option<String>,
    parameter_list: Option<String>,
    option_codes: Option<String>,
    fqdn: Option<String>,
    requested_ip: Option<String>,
    message_type: String,
    messages: i64,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

impl Row {
    fn guess(&self) -> Option<OsGuess> {
        let list = self.parameter_list.as_deref().map(fingerprint::parse_list);
        fingerprint::guess(self.vendor_class.as_deref(), list.as_deref())
    }
}

/// The host name to name a device by: option 12, else the first label of
/// option 81, unless it looks generated.
fn name_of(hostname: Option<&str>, fqdn: Option<&str>) -> Option<String> {
    hostname
        .or_else(|| fqdn.and_then(|f| f.split('.').next()))
        .map(str::trim)
        .filter(|h| !h.is_empty() && crate::mdns::info::meaningful_hostname(h))
        .map(str::to_string)
}

impl Db {
    /// Records a client message. Returns whether what identifies the client
    /// (host name, vendor class, parameter list, FQDN) is new or changed.
    pub async fn record_dhcp(&self, m: &ClientMessage, at: DateTime<Utc>) -> sqlx::Result<bool> {
        let list = m.parameter_list.as_deref().map(fingerprint::format_list);
        let codes = fingerprint::format_list(&m.option_codes);
        let ip = m.requested_ip.map(|ip| ip.to_string());
        let hostname = super::opt_text(m.hostname.as_deref());
        let vendor_class = super::opt_text(m.vendor_class.as_deref());
        let fqdn = super::opt_text(m.fqdn.as_deref());
        with_pool!(self, p => {
            type Old = (Option<String>, Option<String>, Option<String>, Option<String>);
            let old: Option<Old> = sqlx::query_as(
                "SELECT hostname, vendor_class, parameter_list, fqdn FROM dhcp_clients WHERE mac = $1",
            )
            .bind(&m.mac)
            .fetch_optional(p)
            .await?;
            // A RELEASE or DECLINE carries no fingerprint: only counted.
            let identifying = matches!(m.message_type, 1 | 3 | 8);
            let changed = identifying
                && old.as_ref().is_none_or(|(h, v, l, f)| {
                    h.as_deref() != hostname.as_deref()
                        || v.as_deref() != vendor_class.as_deref()
                        || *l != list
                        || f.as_deref() != fqdn.as_deref()
                });
            if identifying {
                sqlx::query(
                    "INSERT INTO dhcp_clients (mac, hostname, vendor_class, parameter_list, option_codes, \
                     fqdn, requested_ip, message_type, messages, first_seen, last_seen) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, $9) \
                     ON CONFLICT (mac) DO UPDATE SET hostname = excluded.hostname, \
                     vendor_class = excluded.vendor_class, parameter_list = excluded.parameter_list, \
                     option_codes = excluded.option_codes, fqdn = excluded.fqdn, \
                     requested_ip = COALESCE(excluded.requested_ip, dhcp_clients.requested_ip), \
                     message_type = excluded.message_type, messages = dhcp_clients.messages + 1, \
                     last_seen = excluded.last_seen",
                )
                .bind(&m.mac)
                .bind(hostname.as_deref())
                .bind(vendor_class.as_deref())
                .bind(&list)
                .bind(&codes)
                .bind(fqdn.as_deref())
                .bind(&ip)
                .bind(m.type_name())
                .bind(at)
                .execute(p)
                .await?;
            } else {
                sqlx::query(
                    "UPDATE dhcp_clients SET message_type = $2, messages = messages + 1, last_seen = $3 \
                     WHERE mac = $1",
                )
                .bind(&m.mac)
                .bind(m.type_name())
                .bind(at)
                .execute(p)
                .await?;
            }
            Ok::<_, sqlx::Error>(changed)
        })
    }

    /// Makes the DHCP host names of `macs` (all MACs if `None`) their `dhcp`
    /// name candidates (or removes them), for MACs that belong to a device,
    /// then refreshes those devices' automatic names. Returns the number of
    /// devices renamed.
    pub async fn sync_dhcp_names(&self, macs: Option<&[String]>) -> sqlx::Result<u32> {
        let now = Utc::now();
        let rows: Vec<(String, Option<String>, Option<String>)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT c.mac, c.hostname, c.fqdn FROM dhcp_clients c \
                 JOIN device_macs m ON m.mac = c.mac",
            )
            .fetch_all(p)
            .await?
        });
        let mut changed_any = false;
        for (mac, hostname, fqdn) in rows {
            if macs.is_some_and(|only| !only.contains(&mac)) {
                continue;
            }
            let name = name_of(hostname.as_deref(), fqdn.as_deref());
            let affected = with_pool!(self, p => {
                match &name {
                    Some(name) => sqlx::query(
                        "INSERT INTO mac_names (mac, source, name, updated_at) VALUES ($1, 'dhcp', $2, $3) \
                         ON CONFLICT (mac, source) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at \
                         WHERE mac_names.name <> excluded.name",
                    )
                    .bind(&mac)
                    .bind(name)
                    .bind(now)
                    .execute(p)
                    .await?
                    .rows_affected(),
                    None => sqlx::query("DELETE FROM mac_names WHERE mac = $1 AND source = 'dhcp'")
                        .bind(&mac)
                        .execute(p)
                        .await?
                        .rows_affected(),
                }
            });
            changed_any |= affected > 0;
        }
        if changed_any {
            self.refresh_auto_names(None).await
        } else {
            Ok(0)
        }
    }

    /// The DHCP clients of a device's MACs, most recent first.
    pub async fn dhcp_clients(&self, device_id: i64) -> sqlx::Result<Vec<DhcpClient>> {
        let rows: Vec<Row> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT c.mac, c.hostname, c.vendor_class, c.parameter_list, c.option_codes, c.fqdn, \
                 c.requested_ip, c.message_type, c.messages, c.first_seen, c.last_seen \
                 FROM dhcp_clients c JOIN device_macs m ON m.mac = c.mac \
                 WHERE m.device_id = $1 ORDER BY c.last_seen DESC",
            )
            .bind(device_id)
            .fetch_all(p)
            .await?
        });
        Ok(rows
            .into_iter()
            .map(|r| {
                let g = r.guess();
                DhcpClient {
                    os: g.as_ref().map(|g| g.os.clone()),
                    os_basis: g.map(|g| g.basis.to_string()),
                    mac: r.mac,
                    hostname: r.hostname,
                    vendor_class: r.vendor_class,
                    parameter_list: r.parameter_list,
                    option_codes: r.option_codes,
                    fqdn: r.fqdn,
                    requested_ip: r.requested_ip,
                    message_type: r.message_type,
                    messages: r.messages,
                    first_seen: r.first_seen,
                    last_seen: r.last_seen,
                }
            })
            .collect())
    }

    /// The OS guess per device (`only`: one device), from the MAC seen last.
    pub(crate) async fn dhcp_summaries(
        &self,
        only: Option<i64>,
    ) -> sqlx::Result<HashMap<i64, OsGuess>> {
        let rows: Vec<(i64, Option<String>, Option<String>)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT m.device_id, c.vendor_class, c.parameter_list \
                 FROM dhcp_clients c JOIN device_macs m ON m.mac = c.mac \
                 WHERE $1 IS NULL OR m.device_id = $1 ORDER BY c.last_seen DESC",
            )
            .bind(only)
            .fetch_all(p)
            .await?
        });
        let mut out = HashMap::new();
        for (id, vc, list) in rows {
            if out.contains_key(&id) {
                continue;
            }
            let list = list.as_deref().map(fingerprint::parse_list);
            if let Some(g) = fingerprint::guess(vc.as_deref(), list.as_deref()) {
                out.insert(id, g);
            }
        }
        Ok(out)
    }

    /// Forgets clients not seen since `cutoff` (retention).
    pub async fn prune_dhcp(&self, cutoff: DateTime<Utc>) -> sqlx::Result<u64> {
        with_pool!(self, p => {
            sqlx::query("DELETE FROM dhcp_clients WHERE last_seen < $1")
                .bind(cutoff)
                .execute(p)
                .await
                .map(|r| r.rows_affected())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::name_of;

    #[test]
    fn names() {
        assert_eq!(
            name_of(Some("ian-desktop"), None).as_deref(),
            Some("ian-desktop")
        );
        assert_eq!(name_of(None, Some("nas.lan")).as_deref(), Some("nas"));
        assert_eq!(name_of(Some("android-1a2b3c4d5e6f7a8b"), None), None);
        assert_eq!(
            name_of(Some("ESP_3A2F1C"), None).as_deref(),
            Some("ESP_3A2F1C")
        );
        assert_eq!(name_of(Some("  "), None), None);
    }
}
