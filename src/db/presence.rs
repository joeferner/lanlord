//! Applying scan results and passive sightings to device presence.

use chrono::{DateTime, Utc};

use super::{BeginWrite, Db, with_pool};

/// A host that answered (or otherwise showed up) during a sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenHost {
    /// Normalized MAC (lowercase, colon-separated).
    pub mac: String,
    pub ip: String,
}

/// What a sweep changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweepOutcome {
    pub seen: u32,
    pub new_devices: u32,
    /// IDs of the devices created by this sweep.
    pub new_device_ids: Vec<i64>,
    pub came_online: u32,
    pub went_offline: u32,
}

/// What one passive sighting changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SightingOutcome {
    /// The device the MAC belongs to; `None` if it is unknown and the
    /// sighting was not allowed to create it.
    pub device_id: Option<i64>,
    /// The sighting created the device.
    pub new: bool,
    /// The device was offline (or never seen) and is online now.
    pub came_online: bool,
    /// The device's address changed.
    pub ip_changed: bool,
    /// The sighting's address belongs to another device that is online, so
    /// it was ignored: the device kept its address, and an unknown MAC was
    /// not added. A host with two interfaces on the subnet sends ARP with
    /// either interface's address from either MAC (ARP flux); the next
    /// sweep sorts out which is whose.
    pub ip_taken: bool,
}

/// What [`see_host!`] did to one host.
#[derive(Debug, Clone, Copy, Default)]
struct HostChange {
    device_id: Option<i64>,
    new: bool,
    came_online: bool,
    ip_changed: bool,
}

/// Takes address `$ip` away from every device but `$id`, inside transaction
/// `$tx`: a host was just seen there, so whoever held it before has moved
/// on. Without this, a device that left keeps an address that now belongs
/// to another, and looking a device up by address finds either. Its earlier
/// addresses stay in its `ip_change` and `offline` events.
macro_rules! release_ip {
    ($tx:expr, $ip:expr, $id:expr) => {
        async {
            let (ip, id): (&str, i64) = ($ip, $id);
            sqlx::query("UPDATE devices SET ip = NULL WHERE ip = $1 AND id <> $2")
                .bind(ip)
                .bind(id)
                .execute(&mut *$tx)
                .await
        }
    };
}

/// Marks one host seen at `$at` inside transaction `$tx`, recording `new`,
/// `online` and `ip_change` events. `$ip` is an `Option<&str>`: without one
/// the stored address is kept. Unknown MACs become new devices only if
/// `$create` (and there is an address). Evaluates to
/// `sqlx::Result<HostChange>`.
///
/// A macro, not a function, because the transaction type differs per backend
/// (see [`with_pool!`]).
macro_rules! see_host {
    ($tx:expr, $mac:expr, $ip:expr, $at:expr, $create:expr) => {
        async {
            let (mac, ip, at, create): (&str, Option<&str>, DateTime<Utc>, bool) =
                ($mac, $ip, $at, $create);
            debug_assert!(crate::mac::is_normalized(mac), "MAC not normalized: {mac}");
            let mut change = HostChange::default();
            // A MAC that is not known yet matches nothing.
            sqlx::query(
                "UPDATE device_macs SET first_seen = COALESCE(first_seen, $1), last_seen = $1 \
                 WHERE mac = $2",
            )
            .bind(at)
            .bind(mac)
            .execute(&mut *$tx)
            .await?;
            let device_id: Option<i64> =
                sqlx::query_scalar("SELECT device_id FROM device_macs WHERE mac = $1")
                    .bind(mac)
                    .fetch_optional(&mut *$tx)
                    .await?;
            match (device_id, ip) {
                (Some(id), _) => {
                    change.device_id = Some(id);
                    let (was_online, old_ip): (bool, Option<String>) =
                        sqlx::query_as("SELECT online, ip FROM devices WHERE id = $1")
                            .bind(id)
                            .fetch_one(&mut *$tx)
                            .await?;
                    let event_ip = ip.map(str::to_string).or_else(|| old_ip.clone());
                    if !was_online {
                        change.came_online = true;
                        sqlx::query(
                            "INSERT INTO device_events (device_id, kind, at, ip) VALUES ($1, 'online', $2, $3)",
                        )
                        .bind(id)
                        .bind(at)
                        .bind(&event_ip)
                        .execute(&mut *$tx)
                        .await?;
                    }
                    if let (Some(ip), Some(old_ip)) = (ip, old_ip.as_deref())
                        && ip != old_ip
                    {
                        change.ip_changed = true;
                        sqlx::query(
                            "INSERT INTO device_events (device_id, kind, at, ip, previous_ip) \
                             VALUES ($1, 'ip_change', $2, $3, $4)",
                        )
                        .bind(id)
                        .bind(at)
                        .bind(ip)
                        .bind(old_ip)
                        .execute(&mut *$tx)
                        .await?;
                    }
                    if let Some(ip) = ip {
                        release_ip!($tx, ip, id).await?;
                    }
                    sqlx::query(
                        "UPDATE devices SET ip = COALESCE($1, ip), online = TRUE, missed_sweeps = 0, \
                         first_seen = COALESCE(first_seen, $2), last_seen = $2 WHERE id = $3",
                    )
                    .bind(ip)
                    .bind(at)
                    .bind(id)
                    .execute(&mut *$tx)
                    .await?;
                }
                (None, Some(ip)) if create => {
                    release_ip!($tx, ip, -1).await?;
                    let id: i64 = sqlx::query_scalar(
                        "INSERT INTO devices (ip, online, missed_sweeps, first_seen, last_seen, \
                         created_at, updated_at) VALUES ($1, TRUE, 0, $2, $2, $2, $2) RETURNING id",
                    )
                    .bind(ip)
                    .bind(at)
                    .fetch_one(&mut *$tx)
                    .await?;
                    sqlx::query(
                        "INSERT INTO device_macs (mac, device_id, first_seen, last_seen) VALUES ($1, $2, $3, $3)",
                    )
                    .bind(mac)
                    .bind(id)
                    .bind(at)
                    .execute(&mut *$tx)
                    .await?;
                    sqlx::query(
                        "INSERT INTO device_events (device_id, kind, at, ip) VALUES ($1, 'new', $2, $3)",
                    )
                    .bind(id)
                    .bind(at)
                    .bind(ip)
                    .execute(&mut *$tx)
                    .await?;
                    change.device_id = Some(id);
                    change.new = true;
                }
                (None, _) => {}
            }
            Ok::<_, sqlx::Error>(change)
        }
    };
}

impl Db {
    /// Records the hosts seen by a sweep at `at`:
    /// - known MACs: device online, `last_seen`/IP updated, missed count reset
    /// - unknown MACs: new device
    /// - any other device that had one of the hosts' addresses loses it
    /// - devices that were not seen: missed count +1; offline once it reaches
    ///   `offline_after` consecutive sweeps.
    ///
    /// Each change is also recorded in `device_events` (new, online, offline,
    /// ip_change).
    pub async fn apply_sweep(
        &self,
        hosts: &[SeenHost],
        at: DateTime<Utc>,
        offline_after: u32,
    ) -> sqlx::Result<SweepOutcome> {
        let mut out = SweepOutcome::default();
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;

            // Count a miss for every device the scanner has seen before; the
            // ones seen now are reset to 0 below.
            sqlx::query("UPDATE devices SET missed_sweeps = missed_sweeps + 1 WHERE first_seen IS NOT NULL")
                .execute(&mut *tx)
                .await?;

            for host in hosts {
                let change = see_host!(tx, &host.mac, Some(host.ip.as_str()), at, true).await?;
                if change.new {
                    out.new_devices += 1;
                    out.new_device_ids.extend(change.device_id);
                } else if change.came_online {
                    out.came_online += 1;
                }
                out.seen += 1;
            }

            // The offline event is stamped with the last sighting, which is
            // when the device actually left (not when we noticed).
            let gone: Vec<(i64, Option<String>, Option<DateTime<Utc>>)> = sqlx::query_as(
                "UPDATE devices SET online = FALSE, offline_since = $2 WHERE online AND missed_sweeps >= $1 \
                 RETURNING id, ip, last_seen",
            )
            .bind(i64::from(offline_after))
            .bind(at)
            .fetch_all(&mut *tx)
            .await?;
            for (id, ip, last_seen) in &gone {
                sqlx::query("INSERT INTO device_events (device_id, kind, at, ip) VALUES ($1, 'offline', $2, $3)")
                    .bind(id)
                    .bind(last_seen.unwrap_or(at))
                    .bind(ip)
                    .execute(&mut *tx)
                    .await?;
            }
            out.went_offline = gone.len() as u32;

            tx.commit().await?;
            Ok::<_, sqlx::Error>(())
        })?;
        Ok(out)
    }

    /// The stored address of the device each of `macs` belongs to, for
    /// hosts seen without one (e.g. the router lists them online but not
    /// where). MACs of no device, or of a device without an address, are
    /// left out. (MAC, IP).
    pub async fn stored_ips(&self, macs: &[String]) -> sqlx::Result<Vec<(String, String)>> {
        let rows: Vec<(String, String)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT m.mac, d.ip FROM device_macs m JOIN devices d ON d.id = m.device_id \
                 WHERE d.ip IS NOT NULL ORDER BY m.mac",
            )
            .fetch_all(p)
            .await?
        });
        let wanted: std::collections::HashSet<&str> = macs.iter().map(String::as_str).collect();
        Ok(rows
            .into_iter()
            .filter(|(mac, _)| wanted.contains(mac.as_str()))
            .collect())
    }

    /// How many devices are online, not counting the one with `mac` (this
    /// machine).
    pub async fn online_device_count_except(&self, mac: &str) -> sqlx::Result<i64> {
        with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM devices d WHERE d.online \
                 AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = d.id AND m.mac = $1)",
            )
            .bind(mac)
            .fetch_one(p)
            .await
        })
    }

    /// Records a passive sighting of `mac` at `at` (between sweeps): the
    /// device is online, its missed-sweep count is reset and `last_seen` is
    /// updated, the same as if a sweep had found it. `ip`, if known, becomes
    /// its address (and offline devices that had it lose it), unless another
    /// online device has it (see [`SightingOutcome::ip_taken`]). An unknown MAC becomes a new device only
    /// if `create` and `ip` is given (and not taken); otherwise it is left
    /// for the next sweep.
    pub async fn apply_sighting(
        &self,
        mac: &str,
        ip: Option<&str>,
        at: DateTime<Utc>,
        create: bool,
    ) -> sqlx::Result<SightingOutcome> {
        let change = with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let taken = match ip {
                Some(ip) => sqlx::query_scalar::<_, i64>(
                    "SELECT id FROM devices WHERE online AND ip = $1 \
                     AND id NOT IN (SELECT device_id FROM device_macs WHERE mac = $2) LIMIT 1",
                )
                .bind(ip)
                .bind(mac)
                .fetch_optional(&mut *tx)
                .await?
                .is_some(),
                None => false,
            };
            let ip = ip.filter(|_| !taken);
            let change = see_host!(tx, mac, ip, at, create).await?;
            tx.commit().await?;
            (change, taken)
        });
        let (change, ip_taken) = change;
        Ok(SightingOutcome {
            device_id: change.device_id,
            new: change.new,
            came_online: change.came_online,
            ip_changed: change.ip_changed,
            ip_taken,
        })
    }
}
