//! DHCP servers seen on the network, and the clients each one served.

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{BeginWrite, Db, with_pool};

/// A DHCP server seen on the network: in its replies, or named by a client
/// that accepted its offer.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct DhcpServer {
    #[schema(example = "192.168.1.1")]
    pub ip: String,
    /// Its MAC, from a reply it sent; `null` if only clients named it.
    pub mac: Option<String>,
    /// The device at its address (or with its MAC), if lanlord knows it.
    pub device_id: Option<i64>,
    pub device_name: Option<String>,
    /// Clients it answered or was chosen by, within the history kept.
    pub clients: i64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// An "unknown DHCP server" alert was sent for it.
    pub alerted: bool,
    /// Why it is trusted: `setting` (listed in `dhcp_trusted_servers`) or
    /// `gateway` (the default gateway, while that list is empty); `null`:
    /// not trusted.
    #[sqlx(skip)]
    pub trusted: Option<String>,
}

/// One sighting of a DHCP server serving a client.
#[derive(Debug, Clone, Copy)]
pub struct DhcpServerSeen<'a> {
    pub ip: &'a str,
    pub mac: Option<&'a str>,
    pub client_mac: &'a str,
    /// The address it gave the client, if known.
    pub client_ip: Option<&'a str>,
}

impl Db {
    /// Records that a DHCP server served a client at `at`.
    pub async fn record_dhcp_server(
        &self,
        seen: &DhcpServerSeen<'_>,
        at: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            sqlx::query(
                "INSERT INTO dhcp_servers (ip, mac, first_seen, last_seen) VALUES ($1, $2, $3, $3) \
                 ON CONFLICT (ip) DO UPDATE SET mac = COALESCE(excluded.mac, dhcp_servers.mac), \
                 last_seen = excluded.last_seen",
            )
            .bind(seen.ip)
            .bind(seen.mac)
            .bind(at)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO dhcp_server_clients (server_ip, client_mac, client_ip, last_seen) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (server_ip, client_mac) DO UPDATE SET \
                 client_ip = COALESCE(excluded.client_ip, dhcp_server_clients.client_ip), \
                 last_seen = excluded.last_seen",
            )
            .bind(seen.ip)
            .bind(seen.client_mac)
            .bind(seen.client_ip)
            .bind(at)
            .execute(&mut *tx)
            .await?;
            tx.commit().await
        })
    }

    /// Marks server `ip` as alerted on, and records a `dhcp_server` event on
    /// the device it is, if any. Returns `false` if it already was (or is
    /// unknown), so that each server is alerted on once.
    pub async fn mark_dhcp_server_alerted(
        &self,
        ip: &str,
        at: DateTime<Utc>,
        detail: &str,
    ) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let marked = sqlx::query(
                "UPDATE dhcp_servers SET alerted = TRUE WHERE ip = $1 AND NOT alerted",
            )
            .bind(ip)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                > 0;
            if marked {
                sqlx::query(
                    "INSERT INTO device_events (device_id, kind, at, ip, detail) \
                     SELECT d.id, 'dhcp_server', $2, $1, $3 FROM devices d WHERE d.id = COALESCE( \
                     (SELECT device_id FROM device_ips WHERE ip = $1), \
                     (SELECT m.device_id FROM device_macs m JOIN dhcp_servers s ON s.mac = m.mac \
                      WHERE s.ip = $1))",
                )
                .bind(ip)
                .bind(at)
                .bind(super::opt_text(Some(detail)).as_deref())
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            Ok(marked)
        })
    }

    /// Every DHCP server seen, by address. `trusted` is left for the caller.
    pub async fn dhcp_servers(&self) -> sqlx::Result<Vec<DhcpServer>> {
        let mut servers: Vec<DhcpServer> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT x.ip, x.mac, x.device_id, d.name AS device_name, x.clients, x.first_seen, \
                 x.last_seen, x.alerted FROM ( \
                   SELECT s.ip, s.mac, s.first_seen, s.last_seen, s.alerted, \
                   (SELECT COUNT(*) FROM dhcp_server_clients c WHERE c.server_ip = s.ip) AS clients, \
                   COALESCE((SELECT i.device_id FROM device_ips i WHERE i.ip = s.ip), \
                            (SELECT m.device_id FROM device_macs m WHERE m.mac = s.mac)) AS device_id \
                   FROM dhcp_servers s) x \
                 LEFT JOIN devices d ON d.id = x.device_id",
            )
            .fetch_all(p)
            .await?
        });
        servers.sort_by_key(|s| s.ip.parse::<std::net::Ipv4Addr>().ok());
        Ok(servers)
    }

    /// Deletes servers, and which clients they served, not seen since
    /// `cutoff`. A server seen again after that is new (and alerted on
    /// again if it is not trusted).
    pub async fn prune_dhcp_servers(&self, cutoff: DateTime<Utc>) -> sqlx::Result<()> {
        with_pool!(self, p => {
            sqlx::query("DELETE FROM dhcp_server_clients WHERE last_seen < $1")
                .bind(cutoff)
                .execute(p)
                .await?;
            sqlx::query("DELETE FROM dhcp_servers WHERE last_seen < $1")
                .bind(cutoff)
                .execute(p)
                .await?;
            Ok(())
        })
    }
}
