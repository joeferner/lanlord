//! Applying scan results and passive sightings to device presence.

use std::collections::HashSet;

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
    /// The device is offline and was not heard in the last
    /// [`WAKE_WINDOW`], or only within [`WAKE_CONFIRM`]: the sighting was
    /// noted (`last_seen`, `heard_via`) but the device stays offline, so a
    /// sleeping device that wakes for a moment on a timer does not come
    /// online and go offline again each time.
    pub asleep: bool,
}

/// An offline device heard passively comes online only once it is heard
/// again at least this long after the first sighting (or a sweep finds it).
pub const WAKE_CONFIRM: chrono::TimeDelta = chrono::TimeDelta::minutes(2);
/// How long after the first sighting of an offline device a later one still
/// confirms it; after that a sighting starts over.
pub const WAKE_WINDOW: chrono::TimeDelta = chrono::TimeDelta::minutes(10);

/// What [`see_host!`] did to one host.
#[derive(Debug, Clone, Copy, Default)]
struct HostChange {
    device_id: Option<i64>,
    new: bool,
    came_online: bool,
    ip_changed: bool,
}

/// Sets the main address of every device but `$id` whose main address is
/// `$ip` to its most recently seen remaining one (or none). Run after `$ip`
/// moved to `$id` in `device_ips`.
pub(super) const MAIN_IP_FALLBACK: &str = "UPDATE devices SET ip = (SELECT i.ip FROM device_ips i WHERE i.device_id = devices.id \
     ORDER BY i.last_seen IS NULL, i.last_seen DESC, i.ip LIMIT 1) WHERE ip = $1 AND id <> $2";

/// Gives address `$ip` to device `$id`, seen there at `$at`, inside
/// transaction `$tx`. A host was just seen there, so whichever device held
/// it before has moved on and loses it; if it was that device's main
/// address, its most recently seen other address (if any) takes over, as
/// an `ip_change`.
/// Without this, a device that left keeps an address that now belongs to
/// another, and looking a device up by address finds either. Its earlier
/// addresses stay in its `ip_change` and `offline` events.
macro_rules! take_ip {
    ($tx:expr, $ip:expr, $id:expr, $at:expr) => {
        async {
            let (ip, id, at): (&str, i64, DateTime<Utc>) = ($ip, $id, $at);
            let holder: Option<i64> =
                sqlx::query_scalar("SELECT device_id FROM device_ips WHERE ip = $1")
                    .bind(ip)
                    .fetch_optional(&mut *$tx)
                    .await?;
            if holder == Some(id) {
                sqlx::query("UPDATE device_ips SET last_seen = $2 WHERE ip = $1")
                    .bind(ip)
                    .bind(at)
                    .execute(&mut *$tx)
                    .await
                    .map(|_| ())
            } else {
                // Whether it was the old holder's main address.
                let lost_main: Option<i64> = match holder {
                    Some(h) => sqlx::query_scalar("SELECT id FROM devices WHERE id = $1 AND ip = $2")
                        .bind(h)
                        .bind(ip)
                        .fetch_optional(&mut *$tx)
                        .await?,
                    None => None,
                };
                sqlx::query("DELETE FROM device_ips WHERE ip = $1")
                    .bind(ip)
                    .execute(&mut *$tx)
                    .await?;
                sqlx::query(
                    "INSERT INTO device_ips (ip, device_id, first_seen, last_seen) VALUES ($1, $2, $3, $3)",
                )
                .bind(ip)
                .bind(id)
                .bind(at)
                .execute(&mut *$tx)
                .await?;
                sqlx::query(MAIN_IP_FALLBACK)
                    .bind(ip)
                    .bind(id)
                    .execute(&mut *$tx)
                    .await?;
                if let Some(h) = lost_main {
                    let main: Option<String> =
                        sqlx::query_scalar("SELECT ip FROM devices WHERE id = $1")
                            .bind(h)
                            .fetch_one(&mut *$tx)
                            .await?;
                    if let Some(main) = main {
                        sqlx::query(
                            "INSERT INTO device_events (device_id, kind, at, ip, previous_ip) \
                             VALUES ($1, 'ip_change', $2, $3, $4)",
                        )
                        .bind(h)
                        .bind(at)
                        .bind(&main)
                        .bind(ip)
                        .execute(&mut *$tx)
                        .await?;
                    }
                }
                Ok(())
            }
        }
    };
}

/// Marks one host seen at `$at` inside transaction `$tx`, recording `new`,
/// `online` and `ip_change` events. `$ips` (a `&[&str]`) are the addresses it
/// was seen at; without any, its stored addresses are kept. Unknown MACs
/// become new devices only if `$create` (and there is an address).
/// `$direct`: the device itself was heard (an ARP answer or a passive
/// sighting), not only reported online by the router; sets `direct_seen`.
/// Evaluates to `sqlx::Result<HostChange>`.
///
/// In a `$sweep`, the device's addresses become those it was seen at in the
/// sweep (by any of its MACs: addresses seen before `$at` are dropped).
/// Otherwise (a passive sighting) an address it already holds changes
/// nothing, and a new one means it moved there: it becomes its only address.
///
/// The main address (`devices.ip`) stays while the device still holds it,
/// so a host answering for several addresses is not moving between them;
/// otherwise the first of `$ips` takes over and an `ip_change` is recorded.
///
/// A macro, not a function, because the transaction type differs per backend
/// (see [`with_pool!`]).
macro_rules! see_host {
    ($tx:expr, $mac:expr, $ips:expr, $at:expr, $create:expr, $sweep:expr, $direct:expr) => {
        async {
            let (mac, ips, at, create, sweep, direct): (&str, &[&str], DateTime<Utc>, bool, bool, bool) =
                ($mac, $ips, $at, $create, $sweep, $direct);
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
            match (device_id, ips.first()) {
                (Some(id), _) => {
                    change.device_id = Some(id);
                    let (was_online, old_ip): (bool, Option<String>) =
                        sqlx::query_as("SELECT online, ip FROM devices WHERE id = $1")
                            .bind(id)
                            .fetch_one(&mut *$tx)
                            .await?;
                    let held: Vec<String> =
                        sqlx::query_scalar("SELECT ip FROM device_ips WHERE device_id = $1")
                            .bind(id)
                            .fetch_all(&mut *$tx)
                            .await?;
                    let moved = !sweep && ips.iter().any(|ip| !held.iter().any(|h| h == ip));
                    for ip in ips {
                        take_ip!($tx, ip, id, at).await?;
                    }
                    if sweep && !ips.is_empty() {
                        sqlx::query(
                            "DELETE FROM device_ips WHERE device_id = $1 \
                             AND (last_seen IS NULL OR last_seen < $2)",
                        )
                        .bind(id)
                        .bind(at)
                        .execute(&mut *$tx)
                        .await?;
                    } else if moved {
                        for h in held.iter().filter(|h| !ips.contains(&h.as_str())) {
                            sqlx::query("DELETE FROM device_ips WHERE ip = $1 AND device_id = $2")
                                .bind(h)
                                .bind(id)
                                .execute(&mut *$tx)
                                .await?;
                        }
                    }
                    let still_held = match &old_ip {
                        Some(old) => sqlx::query_scalar::<_, i64>(
                            "SELECT device_id FROM device_ips WHERE ip = $1 AND device_id = $2",
                        )
                        .bind(old)
                        .bind(id)
                        .fetch_optional(&mut *$tx)
                        .await?
                        .is_some(),
                        None => false,
                    };
                    let main_ip: Option<String> = if still_held {
                        old_ip.clone()
                    } else {
                        ips.first().map(|ip| ip.to_string()).or_else(|| old_ip.clone())
                    };
                    if !was_online {
                        change.came_online = true;
                        sqlx::query(
                            "INSERT INTO device_events (device_id, kind, at, ip) VALUES ($1, 'online', $2, $3)",
                        )
                        .bind(id)
                        .bind(at)
                        .bind(&main_ip)
                        .execute(&mut *$tx)
                        .await?;
                    }
                    if let (Some(ip), Some(old_ip)) = (main_ip.as_deref(), old_ip.as_deref())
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
                    sqlx::query(
                        "UPDATE devices SET ip = $1, online = TRUE, missed_sweeps = 0, \
                         first_seen = COALESCE(first_seen, $2), last_seen = $2, \
                         heard_since = NULL, heard_via = NULL, \
                         direct_seen = CASE WHEN $4 THEN $2 ELSE direct_seen END WHERE id = $3",
                    )
                    .bind(&main_ip)
                    .bind(at)
                    .bind(id)
                    .bind(direct)
                    .execute(&mut *$tx)
                    .await?;
                }
                (None, Some(ip)) if create => {
                    let id: i64 = sqlx::query_scalar(
                        "INSERT INTO devices (ip, online, missed_sweeps, first_seen, last_seen, \
                         direct_seen, created_at, updated_at) VALUES ($1, TRUE, 0, $2, $2, $3, $2, $2) RETURNING id",
                    )
                    .bind(*ip)
                    .bind(at)
                    .bind(direct.then_some(at))
                    .fetch_one(&mut *$tx)
                    .await?;
                    for ip in ips {
                        take_ip!($tx, ip, id, at).await?;
                    }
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
                    .bind(*ip)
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

/// Marks the device `$mac` belongs to (if any) ignored, inside transaction
/// `$tx`: a host of it matched the ignore list.
macro_rules! mark_ignored {
    ($tx:expr, $mac:expr) => {
        async {
            let mac: &str = $mac;
            sqlx::query(
                "UPDATE devices SET ignored = TRUE \
                 WHERE id = (SELECT device_id FROM device_macs WHERE mac = $1)",
            )
            .bind(mac)
            .execute(&mut *$tx)
            .await
            .map(|_| ())
        }
    };
}

impl Db {
    /// Records the hosts seen by a sweep at `at`:
    /// - known MACs: device online, `last_seen` updated, missed count reset;
    ///   its addresses become those it was seen at (a MAC may be listed once
    ///   per address it answered for)
    /// - unknown MACs: new device
    /// - any other device that had one of the hosts' addresses loses it
    /// - devices that were not seen: missed count +1; offline once it reaches
    ///   `offline_after` consecutive sweeps
    /// - hosts on the ignore list, and devices marked ignored, are skipped
    ///   (a device a host of which matches is marked ignored); ignored
    ///   devices count no misses.
    ///
    /// Each change is also recorded in `device_events` (new, online, offline,
    /// ip_change).
    pub async fn apply_sweep(
        &self,
        hosts: &[SeenHost],
        at: DateTime<Utc>,
        offline_after: u32,
    ) -> sqlx::Result<SweepOutcome> {
        self.apply_sweep_with_router(hosts, &HashSet::new(), at, offline_after)
            .await
    }

    /// [`Self::apply_sweep`], where the hosts with a MAC in `router_only`
    /// did not answer the sweep: the router reported them online. They count
    /// as seen but leave `direct_seen` alone (see
    /// [`Self::stale_router_macs`]).
    pub async fn apply_sweep_with_router(
        &self,
        hosts: &[SeenHost],
        router_only: &HashSet<String>,
        at: DateTime<Utc>,
        offline_after: u32,
    ) -> sqlx::Result<SweepOutcome> {
        let mut out = SweepOutcome::default();
        let ignore = self.settings().await?.ignore();
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;

            // Count a miss for every device the scanner has seen before; the
            // ones seen now are reset to 0 below. Ignored devices are never
            // marked offline, and devices without a MAC (Z-Wave nodes) are
            // not on the network for a sweep to find.
            sqlx::query(
                "UPDATE devices SET missed_sweeps = missed_sweeps + 1 \
                 WHERE first_seen IS NOT NULL AND NOT ignored \
                 AND EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = devices.id)",
            )
            .execute(&mut *tx)
            .await?;
            let ignored_macs: HashSet<String> = sqlx::query_scalar(
                "SELECT m.mac FROM device_macs m JOIN devices d ON d.id = m.device_id WHERE d.ignored",
            )
            .fetch_all(&mut *tx)
            .await?
            .into_iter()
            .collect();

            // Each MAC once, with every address it was seen at, in order.
            let mut by_mac: Vec<(&str, Vec<&str>)> = Vec::new();
            let mut index: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
            for host in hosts {
                let i = *index.entry(&host.mac).or_insert_with(|| {
                    by_mac.push((&host.mac, Vec::new()));
                    by_mac.len() - 1
                });
                let ips = &mut by_mac[i].1;
                if !ips.contains(&host.ip.as_str()) {
                    ips.push(&host.ip);
                }
            }
            for (mac, ips) in &by_mac {
                if ignored_macs.contains(*mac) {
                    continue;
                }
                if ignore.matches(mac, ips.iter().copied()) {
                    mark_ignored!(tx, *mac).await?;
                    continue;
                }
                let direct = !router_only.contains(*mac);
                let change = see_host!(tx, *mac, ips.as_slice(), at, true, true, direct).await?;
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
                "UPDATE devices SET online = FALSE, offline_since = $2 \
                 WHERE online AND NOT ignored AND missed_sweeps >= $1 \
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

    /// The stored addresses of the device each of `macs` belongs to, for
    /// hosts seen without one (e.g. the router lists them online but not
    /// where). MACs of no device, or of a device without an address, are
    /// left out. (MAC, IP), one per address.
    pub async fn stored_ips(&self, macs: &[String]) -> sqlx::Result<Vec<(String, String)>> {
        let rows: Vec<(String, String)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT m.mac, i.ip FROM device_macs m JOIN device_ips i ON i.device_id = m.device_id \
                 ORDER BY m.mac, i.ip",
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

    /// Which of `macs` the router has reported online since before `cutoff`
    /// while their device was not heard directly (an ARP answer or a passive
    /// sighting, see `direct_seen`) since then either: the router's flag may
    /// be stale. A MAC the router has not reported online before (no stored
    /// flag, or it was off) is not stale: turning on is news.
    pub async fn stale_router_macs(
        &self,
        macs: &[String],
        cutoff: DateTime<Utc>,
    ) -> sqlx::Result<HashSet<String>> {
        let rows: Vec<String> = with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT r.mac FROM router_clients r JOIN device_macs m ON m.mac = r.mac \
                 JOIN devices d ON d.id = m.device_id \
                 WHERE r.online AND r.online_since < $1 \
                 AND (d.direct_seen IS NULL OR d.direct_seen < $1)",
            )
            .bind(cutoff)
            .fetch_all(p)
            .await?
        });
        let wanted: HashSet<&str> = macs.iter().map(String::as_str).collect();
        Ok(rows
            .into_iter()
            .filter(|mac| wanted.contains(mac.as_str()))
            .collect())
    }

    /// Each online device with an address: the MAC it was seen with last
    /// and its main address, the devices seen longest ago first (the ones
    /// closest to going offline).
    pub async fn online_hosts(&self) -> sqlx::Result<Vec<(String, String)>> {
        let rows: Vec<(i64, String, String)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT d.id, m.mac, d.ip FROM devices d JOIN device_macs m ON m.device_id = d.id \
                 WHERE d.online AND NOT d.ignored AND d.ip IS NOT NULL \
                 ORDER BY d.last_seen, d.id, m.last_seen IS NULL, m.last_seen DESC, m.mac",
            )
            .fetch_all(p)
            .await?
        });
        let mut seen = std::collections::HashSet::new();
        Ok(rows
            .into_iter()
            .filter(|(id, _, _)| seen.insert(*id))
            .map(|(_, mac, ip)| (mac, ip))
            .collect())
    }

    /// How many devices are online, not counting the one with `mac` (this
    /// machine).
    pub async fn online_device_count_except(&self, mac: &str) -> sqlx::Result<i64> {
        with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM devices d WHERE d.online AND NOT d.ignored \
                 AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = d.id AND m.mac = $1)",
            )
            .bind(mac)
            .fetch_one(p)
            .await
        })
    }

    /// Records a passive sighting of `mac` at `at` (between sweeps) by
    /// `via` (`arp`, `dhcp`, `mdns` or `ssdp`): the device is online, its
    /// missed-sweep count is reset and `last_seen` is updated, the same as
    /// if a sweep had found it.
    ///
    /// An offline device comes online only if it was also heard between
    /// [`WAKE_CONFIRM`] and [`WAKE_WINDOW`] before `at`. Otherwise only
    /// `last_seen` and `heard_via` change (see [`SightingOutcome::asleep`]);
    /// `direct_seen` is left alone, so the router's online flag for a
    /// sleeping device stays stale too.
    ///
    /// `ip`, if known and not
    /// one it already holds, becomes its only address (and offline devices
    /// that had it lose it), unless another
    /// online device has it (see [`SightingOutcome::ip_taken`]). An unknown MAC becomes a new device only
    /// if `create` and `ip` is given (and not taken); otherwise it is left
    /// for the next sweep.
    pub async fn apply_sighting(
        &self,
        mac: &str,
        ip: Option<&str>,
        at: DateTime<Utc>,
        create: bool,
        via: &str,
    ) -> sqlx::Result<SightingOutcome> {
        let ignore = self.settings().await?.ignore();
        let change = with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let device_ignored: bool = sqlx::query_scalar::<_, i64>(
                "SELECT d.id FROM device_macs m JOIN devices d ON d.id = m.device_id \
                 WHERE m.mac = $1 AND d.ignored",
            )
            .bind(mac)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
            if device_ignored || ignore.matches(mac, ip) {
                if !device_ignored {
                    mark_ignored!(tx, mac).await?;
                }
                tx.commit().await?;
                return Ok(SightingOutcome::default());
            }
            let offline: Option<(i64, Option<DateTime<Utc>>)> = sqlx::query_as(
                "SELECT d.id, d.heard_since FROM device_macs m JOIN devices d ON d.id = m.device_id \
                 WHERE m.mac = $1 AND NOT d.online",
            )
            .bind(mac)
            .fetch_optional(&mut *tx)
            .await?;
            if let Some((id, since)) = offline {
                let since = since.filter(|s| *s <= at && at - *s <= WAKE_WINDOW);
                if since.is_none_or(|s| at - s < WAKE_CONFIRM) {
                    sqlx::query(
                        "UPDATE device_macs SET first_seen = COALESCE(first_seen, $1), last_seen = $1 \
                         WHERE mac = $2",
                    )
                    .bind(at)
                    .bind(mac)
                    .execute(&mut *tx)
                    .await?;
                    sqlx::query(
                        "UPDATE devices SET first_seen = COALESCE(first_seen, $1), last_seen = $1, \
                         heard_since = $2, heard_via = $3 WHERE id = $4",
                    )
                    .bind(at)
                    .bind(since.unwrap_or(at))
                    .bind(via)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    return Ok(SightingOutcome {
                        device_id: Some(id),
                        asleep: true,
                        ..Default::default()
                    });
                }
            }
            let taken = match ip {
                Some(ip) => sqlx::query_scalar::<_, i64>(
                    "SELECT d.id FROM device_ips i JOIN devices d ON d.id = i.device_id \
                     WHERE d.online AND i.ip = $1 \
                     AND d.id NOT IN (SELECT device_id FROM device_macs WHERE mac = $2) LIMIT 1",
                )
                .bind(ip)
                .bind(mac)
                .fetch_optional(&mut *tx)
                .await?
                .is_some(),
                None => false,
            };
            let ips: Vec<&str> = ip.filter(|_| !taken).into_iter().collect();
            let change = see_host!(tx, mac, &ips, at, create, false, true).await?;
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
            asleep: false,
        })
    }
}
