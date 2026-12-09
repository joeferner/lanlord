//! Retention for what devices announce (mDNS hosts and services, UPnP root
//! devices), and row counts for `/metrics`.
//!
//! These rows have no age limit of their own: they are kept as long as the
//! device keeps announcing them, and while the device is away. A row the
//! device stopped announcing (or one that was stored under the wrong MAC
//! when addresses moved) goes once its MAC has been seen for
//! [`FORGET_AFTER`] without it.

use chrono::{DateTime, Utc};

use super::{Db, mdns::FORGET_AFTER, with_pool};

/// Tables whose row counts `/metrics` reports.
pub const COUNTED_TABLES: &[&str] = &[
    "devices",
    "device_macs",
    "device_ips",
    "device_events",
    "device_tags",
    "mac_names",
    "mdns_hosts",
    "mdns_services",
    "upnp_devices",
    "probe_results",
    "router_clients",
    "router_nodes",
    "zwave_nodes",
    "dhcp_clients",
    "dhcp_servers",
    "dhcp_server_clients",
    "sessions",
];

/// What [`Db::prune_stale_evidence`] forgot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidencePruned {
    /// mDNS host and service rows.
    pub mdns: u64,
    /// UPnP root device rows.
    pub upnp: u64,
    /// Devices whose automatic name changed as a result.
    pub renamed: u64,
}

impl Db {
    /// Forgets mDNS hosts and services and UPnP root devices not announced
    /// in the [`FORGET_AFTER`] before their MAC was last seen, then refreshes
    /// the name candidates of the MACs that lost any.
    pub async fn prune_stale_evidence(&self) -> sqlx::Result<EvidencePruned> {
        // A row can only be stale if it is older than this, whatever the
        // MAC's last sighting: it narrows the MACs to look at.
        let older_than = Utc::now() - FORGET_AFTER;
        let macs: Vec<(String, DateTime<Utc>, Option<String>)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT m.mac, m.last_seen, d.ip FROM device_macs m JOIN devices d ON d.id = m.device_id \
                 WHERE m.last_seen IS NOT NULL AND ( \
                   EXISTS (SELECT 1 FROM mdns_hosts h WHERE h.mac = m.mac AND h.last_seen < $1) \
                   OR EXISTS (SELECT 1 FROM mdns_services s WHERE s.mac = m.mac AND s.last_seen < $1) \
                   OR EXISTS (SELECT 1 FROM upnp_devices u WHERE u.mac = m.mac AND u.last_seen < $1)) \
                 ORDER BY m.mac",
            )
            .bind(older_than)
            .fetch_all(p)
            .await?
        });
        let mut pruned = EvidencePruned::default();
        for (mac, last_seen, ip) in macs {
            let before = last_seen - FORGET_AFTER;
            let mdns = self.forget_mdns_before(&mac, before).await?;
            let upnp: u64 = with_pool!(self, p => {
                sqlx::query("DELETE FROM upnp_devices WHERE mac = $1 AND last_seen < $2")
                    .bind(&mac)
                    .bind(before)
                    .execute(p)
                    .await?
                    .rows_affected()
            });
            let mut renamed = false;
            if mdns > 0 {
                renamed |= self.set_mdns_name(&mac).await?;
            }
            if upnp > 0 {
                renamed |= self.refresh_ssdp_name(&mac, ip.as_deref()).await?;
            }
            if mdns + upnp > 0 {
                tracing::debug!(
                    mac,
                    mdns,
                    upnp,
                    "forgot evidence the MAC stopped announcing"
                );
            }
            pruned.mdns += mdns;
            pruned.upnp += upnp;
            pruned.renamed += u64::from(renamed);
        }
        Ok(pruned)
    }

    /// Row counts of [`COUNTED_TABLES`], in that order.
    pub async fn table_row_counts(&self) -> sqlx::Result<Vec<(&'static str, i64)>> {
        let mut counts = Vec::with_capacity(COUNTED_TABLES.len());
        for &table in COUNTED_TABLES {
            // The table name comes from the constant list above, not input.
            let sql = format!("SELECT COUNT(*) FROM {table}");
            let n: i64 = with_pool!(self, p => {
                sqlx::query_scalar(sqlx::AssertSqlSafe(sql.clone())).fetch_one(p).await?
            });
            counts.push((table, n));
        }
        Ok(counts)
    }
}
