//! What the router reports about clients and its own units, for the device
//! page.

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{BeginWrite, Db, with_pool};
use crate::router::RouterSnapshot;

/// Units not reported for this long are forgotten.
const FORGET_NODES_AFTER: TimeDelta = TimeDelta::days(30);

/// What the router says about a device.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct RouterDetails {
    /// The device as a client of the router; `null` if the router never
    /// listed it and it has no reservation.
    pub client: Option<RouterClientInfo>,
    /// The device is one of the router's own units (a mesh node).
    pub node: Option<RouterNodeInfo>,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct RouterClientInfo {
    pub mac: String,
    /// The name the router shows.
    pub name: Option<String>,
    pub ip: Option<String>,
    /// Connected as of the latest client list.
    pub online: bool,
    /// `wired`, `2.4 GHz`, `5 GHz`, `6 GHz` or `wireless`.
    pub connection: Option<String>,
    /// The router's own label for the client, e.g. `phone`, `iot_device`.
    pub client_type: Option<String>,
    /// MAC of the mesh unit the client is connected to.
    pub access_point: Option<String>,
    /// That unit's name.
    pub access_point_name: Option<String>,
    /// The lanlord device that unit is, if known.
    pub access_point_device_id: Option<i64>,
    /// Address of its DHCP reservation; `null` if it has none.
    pub reserved_ip: Option<String>,
    /// The client list entry as the router sent it (JSON text).
    pub raw: Option<String>,
    /// Last client list that included it.
    pub seen_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct RouterNodeInfo {
    pub mac: String,
    pub name: Option<String>,
    pub model: Option<String>,
    /// `main` (the gateway) or `satellite`.
    pub role: Option<String>,
    pub ip: Option<String>,
    pub firmware: Option<String>,
    pub hardware: Option<String>,
    /// Its internet connection works.
    pub online: bool,
    /// How a satellite reaches the mesh: `wired`, `5 GHz`, ...
    pub backhaul: Option<String>,
    /// Clients connected to it as of the latest poll.
    pub clients: i64,
    /// The unit as the router sent it (JSON text).
    pub raw: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl Db {
    /// Stores the details of a poll: each part only if the router could
    /// read it. MACs lanlord has no device for are skipped.
    pub async fn record_router_details(
        &self,
        snap: &RouterSnapshot,
        at: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        use super::opt_text;
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            if let Some(clients) = &snap.clients {
                for c in clients {
                    sqlx::query(
                        "INSERT INTO router_clients (mac, name, ip, online, online_since, connection, \
                         client_type, access_point, raw, seen_at, updated_at) \
                         SELECT $1, $2, $3, $4, CASE WHEN $4 THEN $9 END, $5, $6, $7, $8, $9, $9 \
                         WHERE EXISTS (SELECT 1 FROM device_macs WHERE mac = $1) \
                         ON CONFLICT (mac) DO UPDATE SET name = excluded.name, ip = excluded.ip, \
                         online = excluded.online, \
                         online_since = CASE WHEN NOT excluded.online THEN NULL \
                         WHEN router_clients.online THEN COALESCE(router_clients.online_since, excluded.seen_at) \
                         ELSE excluded.seen_at END, \
                         connection = excluded.connection, \
                         client_type = excluded.client_type, access_point = excluded.access_point, \
                         raw = excluded.raw, seen_at = excluded.seen_at, updated_at = excluded.updated_at",
                    )
                    .bind(&c.mac)
                    .bind(opt_text(c.name.as_deref()))
                    .bind(c.ip.map(|ip| ip.to_string()))
                    .bind(c.online)
                    .bind(opt_text(c.connection.as_deref()))
                    .bind(opt_text(c.client_type.as_deref()))
                    .bind(&c.access_point)
                    .bind(c.raw.to_string())
                    .bind(at)
                    .execute(&mut *tx)
                    .await?;
                }
                // Not listed: no longer connected.
                sqlx::query(
                    "UPDATE router_clients SET online = FALSE, online_since = NULL, updated_at = $1 \
                     WHERE online AND (seen_at IS NULL OR seen_at < $1)",
                )
                .bind(at)
                .execute(&mut *tx)
                .await?;
            }
            if let Some(reservations) = &snap.reservations {
                sqlx::query("UPDATE router_clients SET reserved_ip = NULL WHERE reserved_ip IS NOT NULL")
                    .execute(&mut *tx)
                    .await?;
                for r in reservations {
                    let Some(ip) = r.ip else { continue };
                    sqlx::query(
                        "INSERT INTO router_clients (mac, reserved_ip, updated_at) \
                         SELECT $1, $2, $3 WHERE EXISTS (SELECT 1 FROM device_macs WHERE mac = $1) \
                         ON CONFLICT (mac) DO UPDATE SET reserved_ip = excluded.reserved_ip",
                    )
                    .bind(&r.mac)
                    .bind(ip.to_string())
                    .bind(at)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            if let Some(nodes) = &snap.nodes {
                for n in nodes {
                    sqlx::query(
                        "INSERT INTO router_nodes (mac, name, model, role, ip, firmware, hardware, online, \
                         backhaul, raw, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
                         ON CONFLICT (mac) DO UPDATE SET name = excluded.name, model = excluded.model, \
                         role = excluded.role, ip = excluded.ip, firmware = excluded.firmware, \
                         hardware = excluded.hardware, online = excluded.online, \
                         backhaul = excluded.backhaul, raw = excluded.raw, updated_at = excluded.updated_at",
                    )
                    .bind(&n.mac)
                    .bind(opt_text(n.name.as_deref()))
                    .bind(opt_text(n.model.as_deref()))
                    .bind(opt_text(n.role.as_deref()))
                    .bind(n.ip.map(|ip| ip.to_string()))
                    .bind(opt_text(n.firmware.as_deref()))
                    .bind(opt_text(n.hardware.as_deref()))
                    .bind(n.online)
                    .bind(opt_text(n.backhaul.as_deref()))
                    .bind(n.raw.to_string())
                    .bind(at)
                    .execute(&mut *tx)
                    .await?;
                }
                sqlx::query("DELETE FROM router_nodes WHERE updated_at < $1")
                    .bind(at - FORGET_NODES_AFTER)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await
        })
    }

    /// What the router reports about a device's MACs.
    pub async fn router_details(&self, device_id: i64) -> sqlx::Result<RouterDetails> {
        with_pool!(self, p => {
            let client: Option<RouterClientInfo> = sqlx::query_as(
                "SELECT c.mac, c.name, c.ip, c.online, c.connection, c.client_type, c.access_point, \
                 n.name AS access_point_name, \
                 (SELECT device_id FROM device_macs WHERE mac = c.access_point) AS access_point_device_id, \
                 c.reserved_ip, c.raw, c.seen_at, c.updated_at \
                 FROM router_clients c JOIN device_macs m ON m.mac = c.mac \
                 LEFT JOIN router_nodes n ON n.mac = c.access_point \
                 WHERE m.device_id = $1 \
                 ORDER BY c.seen_at DESC NULLS LAST, c.updated_at DESC LIMIT 1",
            )
            .bind(device_id)
            .fetch_optional(p)
            .await?;
            let node: Option<RouterNodeInfo> = sqlx::query_as(
                "SELECT n.mac, n.name, n.model, n.role, n.ip, n.firmware, n.hardware, n.online, n.backhaul, \
                 (SELECT COUNT(*) FROM router_clients c WHERE c.access_point = n.mac AND c.online) AS clients, \
                 n.raw, n.updated_at \
                 FROM router_nodes n JOIN device_macs m ON m.mac = n.mac \
                 WHERE m.device_id = $1 ORDER BY n.updated_at DESC LIMIT 1",
            )
            .bind(device_id)
            .fetch_optional(p)
            .await?;
            Ok(RouterDetails { client, node })
        })
    }
}
