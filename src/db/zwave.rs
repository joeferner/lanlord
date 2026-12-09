//! Z-Wave nodes read from Z-Wave JS UI (see [`crate::zwave`]).
//!
//! Each node is a device of its own, identified by the network's home ID and
//! its node ID (`zwave_nodes`), like a network device by its MACs. Its
//! presence follows Z-Wave JS's status: alive (or, for battery nodes, awake
//! or asleep) is online, dead is offline. Sweeps never count it as missed.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{BeginWrite, Db, opt_text, with_pool};

/// Z-Wave JS's status of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    /// Not known yet (Z-Wave JS has not talked to it since it started).
    Unknown,
    /// A battery node that is sleeping, as it does most of the time.
    Asleep,
    /// A battery node that is awake.
    Awake,
    /// Z-Wave JS could not reach it.
    Dead,
    Alive,
}

impl NodeStatus {
    /// From zwave-js's `NodeStatus` number.
    pub fn from_code(code: u64) -> Self {
        match code {
            1 => Self::Asleep,
            2 => Self::Awake,
            3 => Self::Dead,
            4 => Self::Alive,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Asleep => "asleep",
            Self::Awake => "awake",
            Self::Dead => "dead",
            Self::Alive => "alive",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "asleep" => Self::Asleep,
            "awake" => Self::Awake,
            "dead" => Self::Dead,
            "alive" => Self::Alive,
            _ => Self::Unknown,
        }
    }

    /// Whether the node counts as online; `None` if that is not known.
    pub fn online(self) -> Option<bool> {
        match self {
            Self::Unknown => None,
            Self::Dead => Some(false),
            Self::Asleep | Self::Awake | Self::Alive => Some(true),
        }
    }
}

/// A node as Z-Wave JS reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZwaveNode {
    pub node_id: u16,
    /// Name and location as set in Z-Wave JS UI.
    pub name: Option<String>,
    pub location: Option<String>,
    pub manufacturer: Option<String>,
    /// Product label, e.g. `12718 / ZW3103`.
    pub product: Option<String>,
    /// What it is, e.g. `Plug-In 2-Outlet Dimmer, 1 Controlled, 300S`.
    pub description: Option<String>,
    pub firmware_version: Option<String>,
    /// Z-Wave Long Range rather than classic Z-Wave.
    pub long_range: bool,
    /// The controller (the USB stick) itself.
    pub is_controller: bool,
    /// Always listening (mains powered).
    pub listening: bool,
    /// Frequently listening (`250ms` or `1000ms`): locks, shade motors.
    pub frequent_listening: Option<String>,
    pub status: NodeStatus,
    /// When Z-Wave JS last heard from it.
    pub last_seen: Option<DateTime<Utc>>,
    /// The node as sent, without its values (JSON).
    pub raw: Option<String>,
}

impl ZwaveNode {
    /// Whether lanlord can ping it: it listens all the time or wakes often.
    /// Sleeping battery nodes would only answer when they wake.
    pub fn pingable(&self) -> bool {
        !self.is_controller && (self.listening || self.frequent_listening.is_some())
    }
}

/// What reading the whole node list changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZwaveSync {
    /// Devices created for nodes added to the network since the last read.
    /// Empty the first time a network is read: its nodes are not news.
    pub new_device_ids: Vec<i64>,
    /// Devices created, including on the first read.
    pub created: u32,
    pub came_online: u32,
    pub went_offline: u32,
    /// Anything about a device changed (name, location, presence, ...).
    pub changed: bool,
}

/// What a status change of one node changed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZwaveChange {
    /// The node's device; `None` if lanlord does not know the node.
    pub device_id: Option<i64>,
    pub came_online: bool,
    pub went_offline: bool,
}

/// A device's Z-Wave node, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ZwaveNodeInfo {
    /// The network's home ID, 8 hex digits.
    #[schema(example = "cc88a1b2")]
    pub home_id: String,
    #[schema(example = 7)]
    pub node_id: u16,
    /// Name and location as set in Z-Wave JS UI.
    pub name: Option<String>,
    pub location: Option<String>,
    #[schema(example = "GE")]
    pub manufacturer: Option<String>,
    #[schema(example = "12718 / ZW3103")]
    pub product: Option<String>,
    #[schema(example = "Plug-In 2-Outlet Dimmer, 1 Controlled, 300S")]
    pub description: Option<String>,
    pub firmware_version: Option<String>,
    /// `zwave` or `long_range`.
    pub protocol: String,
    /// The controller (the USB stick) itself.
    pub is_controller: bool,
    /// Always listening (mains powered).
    pub listening: bool,
    /// Frequently listening: `250ms` or `1000ms`.
    pub frequent_listening: Option<String>,
    pub status: NodeStatus,
    /// When `status` last changed.
    pub status_since: Option<DateTime<Utc>>,
    /// When Z-Wave JS last heard from the node.
    pub last_seen: Option<DateTime<Utc>>,
    /// lanlord's last ping and whether the node answered.
    pub pinged_at: Option<DateTime<Utc>>,
    pub ping_ok: Option<bool>,
    /// Still in Z-Wave JS UI's node list; `false` once excluded.
    pub present: bool,
}

impl ZwaveNodeInfo {
    /// `home_id:node_id`, e.g. `cc88a1b2:7`.
    pub fn key(&self) -> String {
        format!("{}:{}", self.home_id, self.node_id)
    }
}

/// The home ID as shown: 8 hex digits.
pub fn home_id_hex(home_id: u32) -> String {
    format!("{home_id:08x}")
}

#[derive(sqlx::FromRow)]
struct InfoRow {
    device_id: i64,
    home_id: i64,
    node_id: i32,
    name: Option<String>,
    location: Option<String>,
    manufacturer: Option<String>,
    product: Option<String>,
    description: Option<String>,
    firmware_version: Option<String>,
    protocol: String,
    is_controller: bool,
    listening: bool,
    frequent_listening: Option<String>,
    status: String,
    status_since: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    pinged_at: Option<DateTime<Utc>>,
    ping_ok: Option<bool>,
    present: bool,
}

impl From<InfoRow> for ZwaveNodeInfo {
    fn from(r: InfoRow) -> Self {
        Self {
            home_id: home_id_hex(r.home_id as u32),
            node_id: r.node_id as u16,
            name: r.name,
            location: r.location,
            manufacturer: r.manufacturer,
            product: r.product,
            description: r.description,
            firmware_version: r.firmware_version,
            protocol: r.protocol,
            is_controller: r.is_controller,
            listening: r.listening,
            frequent_listening: r.frequent_listening,
            status: NodeStatus::parse(&r.status),
            status_since: r.status_since,
            last_seen: r.last_seen,
            pinged_at: r.pinged_at,
            ping_ok: r.ping_ok,
            present: r.present,
        }
    }
}

/// The detail recorded on `online` / `offline` events.
fn status_detail(status: NodeStatus) -> String {
    format!("Z-Wave: {}", status.as_str())
}

/// Detail of the `offline` event of a node removed from the network.
const REMOVED_DETAIL: &str = "Z-Wave: removed from the network";

/// Moves device `$id` online (`Some(true)`) or offline (`Some(false)`) at
/// `$at` inside transaction `$tx`, with an `online` / `offline` event that
/// says why (`$detail`). `None`, or no change, does nothing; ignored devices
/// are left alone. Evaluates to `sqlx::Result<(came_online, went_offline)>`.
/// A macro, as the transaction type differs per backend.
macro_rules! set_presence {
    ($tx:expr, $id:expr, $online:expr, $at:expr, $detail:expr) => {
        async {
            let (id, online, at, detail): (i64, Option<bool>, DateTime<Utc>, &str) =
                ($id, $online, $at, $detail);
            let row: Option<(bool, bool)> =
                sqlx::query_as("SELECT online, ignored FROM devices WHERE id = $1")
                    .bind(id)
                    .fetch_optional(&mut *$tx)
                    .await?;
            match (row, online) {
                (Some((false, false)), Some(true)) => {
                    sqlx::query(
                        "UPDATE devices SET online = TRUE, missed_sweeps = 0, \
                         first_seen = COALESCE(first_seen, $2), last_seen = $2, \
                         heard_since = NULL, heard_via = NULL WHERE id = $1",
                    )
                    .bind(id)
                    .bind(at)
                    .execute(&mut *$tx)
                    .await?;
                    sqlx::query(
                        "INSERT INTO device_events (device_id, kind, at, detail) VALUES ($1, 'online', $2, $3)",
                    )
                    .bind(id)
                    .bind(at)
                    .bind(detail)
                    .execute(&mut *$tx)
                    .await?;
                    Ok::<_, sqlx::Error>((true, false))
                }
                (Some((true, false)), Some(false)) => {
                    sqlx::query("UPDATE devices SET online = FALSE, offline_since = $2 WHERE id = $1")
                        .bind(id)
                        .bind(at)
                        .execute(&mut *$tx)
                        .await?;
                    sqlx::query(
                        "INSERT INTO device_events (device_id, kind, at, detail) VALUES ($1, 'offline', $2, $3)",
                    )
                    .bind(id)
                    .bind(at)
                    .bind(detail)
                    .execute(&mut *$tx)
                    .await?;
                    Ok((false, true))
                }
                _ => Ok((false, false)),
            }
        }
    };
}

/// The ID of the location named `$name` (ignoring case) inside transaction
/// `$tx`, created at `$at` if there is none. Evaluates to
/// `sqlx::Result<i64>`.
macro_rules! location_named {
    ($tx:expr, $name:expr, $at:expr) => {
        async {
            let (name, at): (&str, DateTime<Utc>) = ($name, $at);
            let found: Option<i64> =
                sqlx::query_scalar("SELECT id FROM locations WHERE LOWER(name) = LOWER($1)")
                    .bind(name)
                    .fetch_optional(&mut *$tx)
                    .await?;
            match found {
                Some(id) => Ok::<_, sqlx::Error>(id),
                None => {
                    sqlx::query_scalar(
                        "INSERT INTO locations (name, created_at) VALUES ($1, $2) RETURNING id",
                    )
                    .bind(name)
                    .bind(at)
                    .fetch_one(&mut *$tx)
                    .await
                }
            }
        }
    };
}

/// Z-Wave JS UI's name and location, trimmed; empty is none.
fn cleaned(s: &Option<String>) -> Option<String> {
    let s = opt_text(s.as_deref())?;
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

impl Db {
    /// Records the whole node list of network `home_id`, read at `at`:
    /// - a node lanlord does not know becomes a new device, named and placed
    ///   as in Z-Wave JS UI (a location of that name is created if needed);
    /// - a known node's details are updated, and its device's name and
    ///   location follow Z-Wave JS UI's unless a person set them;
    /// - presence follows each node's status;
    /// - a node no longer listed (excluded from the network) goes offline;
    ///   its device stays.
    ///
    /// The first read of a network adds its nodes without announcing them
    /// (see [`ZwaveSync::new_device_ids`]).
    pub async fn sync_zwave_nodes(
        &self,
        home_id: u32,
        nodes: &[ZwaveNode],
        at: DateTime<Utc>,
    ) -> sqlx::Result<ZwaveSync> {
        let mut out = ZwaveSync::default();
        let home = i64::from(home_id);
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let known: Vec<(i32, i64, String, bool)> = sqlx::query_as(
                "SELECT node_id, device_id, status, present FROM zwave_nodes WHERE home_id = $1",
            )
            .bind(home)
            .fetch_all(&mut *tx)
            .await?;
            let first_read = known.is_empty();
            let known: HashMap<i32, (i64, String, bool)> = known
                .into_iter()
                .map(|(node, device, status, present)| (node, (device, status, present)))
                .collect();

            for n in nodes {
                let node_id = i32::from(n.node_id);
                let name = cleaned(&n.name);
                let location = cleaned(&n.location);
                let protocol = if n.long_range { "long_range" } else { "zwave" };
                let online = n.status.online();
                match known.get(&node_id) {
                    None => {
                        let location_id = match &location {
                            Some(l) => Some(location_named!(tx, l, at).await?),
                            None => None,
                        };
                        let up = online != Some(false);
                        let id: i64 = sqlx::query_scalar(
                            "INSERT INTO devices (name, name_source, location_id, location_source, online, \
                             missed_sweeps, first_seen, last_seen, offline_since, created_at, updated_at) \
                             VALUES ($1, $2, $3, $4, $5, 0, $6, $7, $8, $6, $6) RETURNING id",
                        )
                        .bind(&name)
                        .bind(name.as_ref().map(|_| "zwave"))
                        .bind(location_id)
                        .bind(location_id.map(|_| "zwave"))
                        .bind(up)
                        .bind(at)
                        .bind(if up { Some(at) } else { n.last_seen })
                        .bind((!up).then_some(at))
                        .fetch_one(&mut *tx)
                        .await?;
                        sqlx::query(
                            "INSERT INTO zwave_nodes (home_id, node_id, device_id, name, location, manufacturer, \
                             product, description, firmware_version, protocol, is_controller, listening, \
                             frequent_listening, status, status_since, last_seen, present, raw, first_seen, updated_at) \
                             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, TRUE, $17, $15, $15)",
                        )
                        .bind(home)
                        .bind(node_id)
                        .bind(id)
                        .bind(&name)
                        .bind(&location)
                        .bind(opt_text(n.manufacturer.as_deref()))
                        .bind(opt_text(n.product.as_deref()))
                        .bind(opt_text(n.description.as_deref()))
                        .bind(opt_text(n.firmware_version.as_deref()))
                        .bind(protocol)
                        .bind(n.is_controller)
                        .bind(n.listening)
                        .bind(opt_text(n.frequent_listening.as_deref()))
                        .bind(n.status.as_str())
                        .bind(at)
                        .bind(n.last_seen)
                        .bind(opt_text(n.raw.as_deref()))
                        .execute(&mut *tx)
                        .await?;
                        sqlx::query("INSERT INTO device_events (device_id, kind, at, detail) VALUES ($1, 'new', $2, $3)")
                            .bind(id)
                            .bind(at)
                            .bind(format!("Z-Wave node {}", n.node_id))
                            .execute(&mut *tx)
                            .await?;
                        if !up {
                            sqlx::query(
                                "INSERT INTO device_events (device_id, kind, at, detail) VALUES ($1, 'offline', $2, $3)",
                            )
                            .bind(id)
                            .bind(at)
                            .bind(status_detail(n.status))
                            .execute(&mut *tx)
                            .await?;
                        }
                        out.created += 1;
                        if !first_read {
                            out.new_device_ids.push(id);
                        }
                        out.changed = true;
                    }
                    Some((device_id, old_status, _)) => {
                        let device_id = *device_id;
                        let status_changed = old_status != n.status.as_str();
                        sqlx::query(
                            "UPDATE zwave_nodes SET name = $3, location = $4, manufacturer = $5, product = $6, \
                             description = $7, firmware_version = $8, protocol = $9, is_controller = $10, \
                             listening = $11, frequent_listening = $12, status = $13, \
                             status_since = CASE WHEN $14 THEN $15 ELSE status_since END, \
                             last_seen = COALESCE($16, last_seen), present = TRUE, raw = $17, updated_at = $15 \
                             WHERE home_id = $1 AND node_id = $2",
                        )
                        .bind(home)
                        .bind(node_id)
                        .bind(&name)
                        .bind(&location)
                        .bind(opt_text(n.manufacturer.as_deref()))
                        .bind(opt_text(n.product.as_deref()))
                        .bind(opt_text(n.description.as_deref()))
                        .bind(opt_text(n.firmware_version.as_deref()))
                        .bind(protocol)
                        .bind(n.is_controller)
                        .bind(n.listening)
                        .bind(opt_text(n.frequent_listening.as_deref()))
                        .bind(n.status.as_str())
                        .bind(status_changed)
                        .bind(at)
                        .bind(n.last_seen)
                        .bind(opt_text(n.raw.as_deref()))
                        .execute(&mut *tx)
                        .await?;

                        // Name and location, unless someone set them.
                        let (cur_name, name_source, cur_loc, loc_source): (
                            Option<String>,
                            Option<String>,
                            Option<i64>,
                            Option<String>,
                        ) = sqlx::query_as(
                            "SELECT name, name_source, location_id, location_source FROM devices WHERE id = $1",
                        )
                        .bind(device_id)
                        .fetch_one(&mut *tx)
                        .await?;
                        let auto = |source: &Option<String>| source.as_deref().is_none_or(|s| s == "zwave");
                        if auto(&name_source) && cur_name != name {
                            sqlx::query("UPDATE devices SET name = $1, name_source = $2, updated_at = $3 WHERE id = $4")
                                .bind(&name)
                                .bind(name.as_ref().map(|_| "zwave"))
                                .bind(at)
                                .bind(device_id)
                                .execute(&mut *tx)
                                .await?;
                            out.changed = true;
                        }
                        if auto(&loc_source) {
                            let location_id = match &location {
                                Some(l) => Some(location_named!(tx, l, at).await?),
                                None => None,
                            };
                            if location_id != cur_loc {
                                sqlx::query(
                                    "UPDATE devices SET location_id = $1, location_source = $2, updated_at = $3 \
                                     WHERE id = $4",
                                )
                                .bind(location_id)
                                .bind(location_id.map(|_| "zwave"))
                                .bind(at)
                                .bind(device_id)
                                .execute(&mut *tx)
                                .await?;
                                out.changed = true;
                            }
                        }
                        if online == Some(true) {
                            sqlx::query(
                                "UPDATE devices SET last_seen = $2 WHERE id = $1 AND online \
                                 AND (last_seen IS NULL OR last_seen < $2)",
                            )
                            .bind(device_id)
                            .bind(n.last_seen)
                            .execute(&mut *tx)
                            .await?;
                        }
                        let (up, down) =
                            set_presence!(tx, device_id, online, at, &status_detail(n.status)).await?;
                        out.came_online += u32::from(up);
                        out.went_offline += u32::from(down);
                        out.changed |= up || down || status_changed;
                    }
                }
            }

            // Nodes excluded from the network since the last read.
            let listed: std::collections::HashSet<i32> =
                nodes.iter().map(|n| i32::from(n.node_id)).collect();
            for (node_id, (device_id, _, present)) in &known {
                if !*present || listed.contains(node_id) {
                    continue;
                }
                sqlx::query("UPDATE zwave_nodes SET present = FALSE, updated_at = $3 WHERE home_id = $1 AND node_id = $2")
                    .bind(home)
                    .bind(*node_id)
                    .bind(at)
                    .execute(&mut *tx)
                    .await?;
                let (_, down) = set_presence!(tx, *device_id, Some(false), at, REMOVED_DETAIL).await?;
                out.went_offline += u32::from(down);
                out.changed = true;
            }
            tx.commit().await?;
            Ok::<_, sqlx::Error>(())
        })?;
        Ok(out)
    }

    /// Records a status change Z-Wave JS announced for one node at `at`,
    /// and moves its device online or offline to match.
    pub async fn set_zwave_status(
        &self,
        home_id: u32,
        node_id: u16,
        status: NodeStatus,
        at: DateTime<Utc>,
    ) -> sqlx::Result<ZwaveChange> {
        let home = i64::from(home_id);
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let device_id: Option<i64> = sqlx::query_scalar(
                "UPDATE zwave_nodes SET status = $3, updated_at = $4, \
                 status_since = CASE WHEN status = $3 THEN status_since ELSE $4 END \
                 WHERE home_id = $1 AND node_id = $2 RETURNING device_id",
            )
            .bind(home)
            .bind(i32::from(node_id))
            .bind(status.as_str())
            .bind(at)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(id) = device_id else {
                tx.commit().await?;
                return Ok(ZwaveChange::default());
            };
            let (came_online, went_offline) =
                set_presence!(tx, id, status.online(), at, &status_detail(status)).await?;
            tx.commit().await?;
            Ok(ZwaveChange { device_id: Some(id), came_online, went_offline })
        })
    }

    /// Records lanlord's ping of a node at `at`. A node that answered was
    /// seen then. (A node that did not is marked dead by Z-Wave JS, which
    /// announces it: see [`Self::set_zwave_status`].)
    pub async fn record_zwave_ping(
        &self,
        home_id: u32,
        node_id: u16,
        ok: bool,
        at: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        let home = i64::from(home_id);
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let device_id: Option<i64> = sqlx::query_scalar(
                "UPDATE zwave_nodes SET pinged_at = $3, ping_ok = $4 \
                 WHERE home_id = $1 AND node_id = $2 RETURNING device_id",
            )
            .bind(home)
            .bind(i32::from(node_id))
            .bind(at)
            .bind(ok)
            .fetch_optional(&mut *tx)
            .await?;
            if let (Some(id), true) = (device_id, ok) {
                sqlx::query("UPDATE devices SET last_seen = $2 WHERE id = $1 AND online")
                    .bind(id)
                    .bind(at)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await
        })
    }

    /// Records that Z-Wave JS heard from a node at `seen` (from its
    /// statistics); its device was seen then too, if it is online.
    pub async fn set_zwave_last_seen(
        &self,
        home_id: u32,
        node_id: u16,
        seen: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        let home = i64::from(home_id);
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let device_id: Option<i64> = sqlx::query_scalar(
                "UPDATE zwave_nodes SET last_seen = $3 WHERE home_id = $1 AND node_id = $2 RETURNING device_id",
            )
            .bind(home)
            .bind(i32::from(node_id))
            .bind(seen)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some(id) = device_id {
                sqlx::query(
                    "UPDATE devices SET last_seen = $2 WHERE id = $1 AND online \
                     AND (last_seen IS NULL OR last_seen < $2)",
                )
                .bind(id)
                .bind(seen)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await
        })
    }

    /// Gives a device whose name was cleared its node's name from Z-Wave JS
    /// UI, if it has one. Returns whether it was renamed.
    pub async fn refresh_zwave_name(&self, device_id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let res = sqlx::query(
                "UPDATE devices SET name = (SELECT z.name FROM zwave_nodes z WHERE z.device_id = devices.id \
                 AND z.name IS NOT NULL ORDER BY z.present DESC, z.node_id LIMIT 1), name_source = 'zwave' \
                 WHERE id = $1 AND name IS NULL AND (name_source IS NULL OR name_source = 'zwave') \
                 AND EXISTS (SELECT 1 FROM zwave_nodes z WHERE z.device_id = devices.id AND z.name IS NOT NULL)",
            )
            .bind(device_id)
            .execute(p)
            .await?;
            Ok(res.rows_affected() > 0)
        })
    }

    /// The Z-Wave node of each device that is one (of `only`, or all), the
    /// one still in the network first.
    pub async fn zwave_infos(
        &self,
        only: Option<i64>,
    ) -> sqlx::Result<HashMap<i64, ZwaveNodeInfo>> {
        let rows: Vec<InfoRow> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT device_id, home_id, node_id, name, location, manufacturer, product, description, \
                 firmware_version, protocol, is_controller, listening, frequent_listening, status, \
                 status_since, last_seen, pinged_at, ping_ok, present FROM zwave_nodes \
                 WHERE ($1 IS NULL OR device_id = $1) ORDER BY present DESC, home_id, node_id",
            )
            .bind(only)
            .fetch_all(p)
            .await?
        });
        let mut out = HashMap::new();
        for r in rows {
            out.entry(r.device_id).or_insert_with(|| r.into());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_codes() {
        assert_eq!(NodeStatus::from_code(4), NodeStatus::Alive);
        assert_eq!(NodeStatus::from_code(3), NodeStatus::Dead);
        assert_eq!(NodeStatus::from_code(1), NodeStatus::Asleep);
        assert_eq!(NodeStatus::from_code(9), NodeStatus::Unknown);
        assert_eq!(NodeStatus::Asleep.online(), Some(true));
        assert_eq!(NodeStatus::Dead.online(), Some(false));
        assert_eq!(NodeStatus::Unknown.online(), None);
        for s in [
            NodeStatus::Unknown,
            NodeStatus::Asleep,
            NodeStatus::Awake,
            NodeStatus::Dead,
            NodeStatus::Alive,
        ] {
            assert_eq!(NodeStatus::parse(s.as_str()), s);
        }
    }

    #[test]
    fn home_ids_are_hex() {
        assert_eq!(home_id_hex(3431499938), "cc8888a2");
        assert_eq!(home_id_hex(1), "00000001");
    }
}
