//! Applying scan results to device presence.

use chrono::{DateTime, Utc};

use super::{Db, with_pool};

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

impl Db {
    /// Records the hosts seen by a sweep at `at`:
    /// - known MACs: device online, `last_seen`/IP updated, missed count reset
    /// - unknown MACs: new device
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
            let mut tx = p.begin().await?;

            // Count a miss for every device the scanner has seen before; the
            // ones seen now are reset to 0 below.
            sqlx::query("UPDATE devices SET missed_sweeps = missed_sweeps + 1 WHERE first_seen IS NOT NULL")
                .execute(&mut *tx)
                .await?;

            for host in hosts {
                let device_id: Option<i64> =
                    sqlx::query_scalar("SELECT device_id FROM device_macs WHERE mac = $1")
                        .bind(&host.mac)
                        .fetch_optional(&mut *tx)
                        .await?;
                match device_id {
                    Some(id) => {
                        let (was_online, old_ip): (bool, Option<String>) =
                            sqlx::query_as("SELECT online, ip FROM devices WHERE id = $1")
                                .bind(id)
                                .fetch_one(&mut *tx)
                                .await?;
                        if !was_online {
                            out.came_online += 1;
                            sqlx::query(
                                "INSERT INTO device_events (device_id, kind, at, ip) VALUES ($1, 'online', $2, $3)",
                            )
                            .bind(id)
                            .bind(at)
                            .bind(&host.ip)
                            .execute(&mut *tx)
                            .await?;
                        }
                        if let Some(old_ip) = old_ip.filter(|old| *old != host.ip) {
                            sqlx::query(
                                "INSERT INTO device_events (device_id, kind, at, ip, previous_ip) \
                                 VALUES ($1, 'ip_change', $2, $3, $4)",
                            )
                            .bind(id)
                            .bind(at)
                            .bind(&host.ip)
                            .bind(old_ip)
                            .execute(&mut *tx)
                            .await?;
                        }
                        sqlx::query(
                            "UPDATE devices SET ip = $1, online = TRUE, missed_sweeps = 0, \
                             first_seen = COALESCE(first_seen, $2), last_seen = $2 WHERE id = $3",
                        )
                        .bind(&host.ip)
                        .bind(at)
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                        sqlx::query(
                            "UPDATE device_macs SET first_seen = COALESCE(first_seen, $1), last_seen = $1 \
                             WHERE mac = $2",
                        )
                        .bind(at)
                        .bind(&host.mac)
                        .execute(&mut *tx)
                        .await?;
                    }
                    None => {
                        let id: i64 = sqlx::query_scalar(
                            "INSERT INTO devices (ip, online, missed_sweeps, first_seen, last_seen, \
                             created_at, updated_at) VALUES ($1, TRUE, 0, $2, $2, $2, $2) RETURNING id",
                        )
                        .bind(&host.ip)
                        .bind(at)
                        .fetch_one(&mut *tx)
                        .await?;
                        sqlx::query(
                            "INSERT INTO device_macs (mac, device_id, first_seen, last_seen) VALUES ($1, $2, $3, $3)",
                        )
                        .bind(&host.mac)
                        .bind(id)
                        .bind(at)
                        .execute(&mut *tx)
                        .await?;
                        sqlx::query(
                            "INSERT INTO device_events (device_id, kind, at, ip) VALUES ($1, 'new', $2, $3)",
                        )
                        .bind(id)
                        .bind(at)
                        .bind(&host.ip)
                        .execute(&mut *tx)
                        .await?;
                        out.new_devices += 1;
                        out.new_device_ids.push(id);
                    }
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
}
