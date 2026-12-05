//! Device history: presence and IP changes recorded by the scanner.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{Db, with_pool};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// First time this device was seen on the network.
    New,
    /// Came back online.
    Online,
    /// Went offline; `at` is its last sighting.
    Offline,
    /// Its IP address changed from `previous_ip` to `ip`.
    IpChange,
    /// Another device was merged into this one; `detail` names it.
    Merged,
    /// It answered DHCP as a server that is not trusted; `ip` is the
    /// server's address, `detail` what it did.
    DhcpServer,
    /// A probe found a port open that its previous run did not; `ip` is the
    /// address probed, `detail` the port and its service (`22/tcp (ssh,
    /// OpenSSH 9.6)`).
    PortOpened,
    /// A port that a probe's previous run found open is no longer open;
    /// `detail` as for `port_opened`.
    PortClosed,
}

impl EventKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::IpChange => "ip_change",
            Self::Merged => "merged",
            Self::DhcpServer => "dhcp_server",
            Self::PortOpened => "port_opened",
            Self::PortClosed => "port_closed",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "new" => Self::New,
            "online" => Self::Online,
            "offline" => Self::Offline,
            "ip_change" => Self::IpChange,
            "merged" => Self::Merged,
            "dhcp_server" => Self::DhcpServer,
            "port_opened" => Self::PortOpened,
            "port_closed" => Self::PortClosed,
            _ => return None,
        })
    }
}

/// Something that happened to a device.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct DeviceEvent {
    pub id: i64,
    pub device_id: i64,
    /// The device's current name, for display.
    pub device_name: Option<String>,
    pub kind: EventKind,
    pub at: DateTime<Utc>,
    /// The device's IP at the time (the new IP for `ip_change`).
    pub ip: Option<String>,
    /// Only for `ip_change`.
    pub previous_ip: Option<String>,
    /// For `merged`: the name and MACs of the device merged into this one;
    /// for `dhcp_server`: what it did; for `port_opened` and `port_closed`:
    /// the port and its service.
    pub detail: Option<String>,
}

/// An `ip_change` event of a device with a static IP.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct StaticIpChange {
    /// The event's ID.
    pub id: i64,
    pub device_id: i64,
    pub at: DateTime<Utc>,
    pub ip: String,
    pub previous_ip: String,
}

/// A `port_opened` event.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PortOpened {
    /// The event's ID.
    pub id: i64,
    pub device_id: i64,
    pub at: DateTime<Utc>,
    /// The port and its service, e.g. `22/tcp (ssh)`.
    pub detail: String,
}

#[derive(sqlx::FromRow)]
struct EventRow {
    id: i64,
    device_id: i64,
    device_name: Option<String>,
    kind: String,
    at: DateTime<Utc>,
    ip: Option<String>,
    previous_ip: Option<String>,
    detail: Option<String>,
}

/// Which events to list. Results are newest first.
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub device_id: Option<i64>,
    pub kind: Option<EventKind>,
    /// Only events at or after this time.
    pub since: Option<DateTime<Utc>>,
    /// Cursor: only events older than the event with this ID.
    pub before: Option<i64>,
    pub limit: u32,
}

impl Db {
    pub async fn list_events(&self, f: &EventFilter) -> sqlx::Result<Vec<DeviceEvent>> {
        // Events are ordered by (at, id). Resolve the cursor event's time so
        // that paging stays stable even though offline events are back-dated.
        let cursor: Option<(DateTime<Utc>, i64)> = match f.before {
            None => None,
            Some(id) => with_pool!(self, p => {
                sqlx::query_scalar("SELECT at FROM device_events WHERE id = $1")
                    .bind(id)
                    .fetch_optional(p)
                    .await?
            })
            .map(|at| (at, id)),
        };
        if f.before.is_some() && cursor.is_none() {
            return Ok(Vec::new()); // cursor event was pruned or never existed
        }
        let (before_at, before_id) = cursor.unzip();
        let kind = f.kind.map(EventKind::as_str);

        let rows: Vec<EventRow> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT e.id, e.device_id, d.name AS device_name, e.kind, e.at, e.ip, e.previous_ip, e.detail \
                 FROM device_events e JOIN devices d ON d.id = e.device_id \
                 WHERE (e.device_id = $1 OR ($1 IS NULL AND NOT d.ignored)) \
                   AND ($2 IS NULL OR e.kind = $2) \
                   AND ($3 IS NULL OR e.at >= $3) \
                   AND ($4 IS NULL OR e.at < $4 OR (e.at = $4 AND e.id < $5)) \
                 ORDER BY e.at DESC, e.id DESC \
                 LIMIT $6",
            )
            .bind(f.device_id)
            .bind(kind)
            .bind(f.since)
            .bind(before_at)
            .bind(before_id)
            .bind(i64::from(f.limit))
            .fetch_all(p)
            .await?
        });
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let kind = EventKind::parse(&r.kind).or_else(|| {
                    tracing::warn!(kind = %r.kind, "skipping event of unknown kind");
                    None
                })?;
                Some(DeviceEvent {
                    id: r.id,
                    device_id: r.device_id,
                    device_name: r.device_name,
                    kind,
                    at: r.at,
                    ip: r.ip,
                    previous_ip: r.previous_ip,
                    detail: r.detail,
                })
            })
            .collect())
    }

    /// Deletes events older than `cutoff`; returns how many.
    pub async fn prune_events(&self, cutoff: DateTime<Utc>) -> sqlx::Result<u64> {
        with_pool!(self, p => {
            Ok(sqlx::query("DELETE FROM device_events WHERE at < $1")
                .bind(cutoff)
                .execute(p)
                .await?
                .rows_affected())
        })
    }

    /// Address changes of devices that have a static IP now, recorded at or
    /// after `since`, oldest first.
    pub async fn static_ip_changes_since(
        &self,
        since: DateTime<Utc>,
    ) -> sqlx::Result<Vec<StaticIpChange>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT e.id, e.device_id, e.at, e.ip, e.previous_ip FROM device_events e \
                 JOIN devices d ON d.id = e.device_id \
                 WHERE e.kind = 'ip_change' AND e.at >= $1 AND d.static_ip \
                 AND e.ip IS NOT NULL AND e.previous_ip IS NOT NULL \
                 ORDER BY e.at, e.id",
            )
            .bind(since)
            .fetch_all(p)
            .await
        })
    }

    /// Ports found newly open at or after `since`, oldest first.
    pub async fn ports_opened_since(&self, since: DateTime<Utc>) -> sqlx::Result<Vec<PortOpened>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT id, device_id, at, detail FROM device_events \
                 WHERE kind = 'port_opened' AND at >= $1 AND detail IS NOT NULL \
                 ORDER BY at, id",
            )
            .bind(since)
            .fetch_all(p)
            .await
        })
    }
}
