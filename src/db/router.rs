//! Applying what automatic sources (the router) report: device names and
//! static IP flags. A value the user set is never overwritten.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};

use super::{Db, with_pool};

/// Automatic name sources, best first.
pub const NAME_SOURCES: &[&str] = &["router", "dhcp", "mdns", "ssdp"];

fn source_rank(source: &str) -> usize {
    NAME_SOURCES
        .iter()
        .position(|s| *s == source)
        .unwrap_or(NAME_SOURCES.len())
}

/// An automatic name for a device whose name the user did not set.
#[derive(sqlx::FromRow)]
struct Candidate {
    id: i64,
    name: Option<String>,
    name_source: Option<String>,
    cand_source: String,
    cand_name: String,
}

/// What [`Db::apply_router`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouterOutcome {
    /// Devices whose automatic name changed.
    pub renamed: u32,
    /// Devices whose static IP flag changed.
    pub static_ip_changed: u32,
}

impl Db {
    /// Records the router's view at `at`:
    /// - `names` (normalized MAC, name) for MACs lanlord knows; devices without
    ///   a user-set name take them,
    /// - `reserved_macs` (if the router listed them): devices whose static IP
    ///   flag was not set by the user get `static_ip` = one of their MACs has a
    ///   DHCP reservation.
    pub async fn apply_router(
        &self,
        names: &[(String, String)],
        reserved_macs: Option<&[String]>,
        at: DateTime<Utc>,
    ) -> sqlx::Result<RouterOutcome> {
        let mut out = RouterOutcome::default();
        with_pool!(self, p => {
            let mut tx = p.begin().await?;
            for (mac, name) in names {
                sqlx::query(
                    "INSERT INTO mac_names (mac, source, name, updated_at) \
                     SELECT $1, 'router', $2, $3 WHERE EXISTS (SELECT 1 FROM device_macs WHERE mac = $1) \
                     ON CONFLICT (mac, source) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at",
                )
                .bind(mac)
                .bind(name)
                .bind(at)
                .execute(&mut *tx)
                .await?;
            }

            if let Some(reserved) = reserved_macs {
                let reserved: HashSet<&str> = reserved.iter().map(String::as_str).collect();
                let rows: Vec<(i64, bool, Option<String>, Option<String>)> = sqlx::query_as(
                    "SELECT d.id, d.static_ip, d.static_ip_source, m.mac FROM devices d \
                     LEFT JOIN device_macs m ON m.device_id = d.id \
                     WHERE d.static_ip_source IS NULL OR d.static_ip_source <> 'user'",
                )
                .fetch_all(&mut *tx)
                .await?;
                // id -> (current flag, current source, reserved)
                let mut devices: HashMap<i64, (bool, Option<String>, bool)> = HashMap::new();
                for (id, static_ip, source, mac) in rows {
                    let entry = devices.entry(id).or_insert((static_ip, source, false));
                    entry.2 |= mac.is_some_and(|m| reserved.contains(m.as_str()));
                }
                for (id, (static_ip, source, is_reserved)) in devices {
                    let want_source = is_reserved.then(|| "router".to_string());
                    if static_ip == is_reserved && source == want_source {
                        continue;
                    }
                    sqlx::query(
                        "UPDATE devices SET static_ip = $1, static_ip_source = $2, updated_at = $3 \
                         WHERE id = $4 AND (static_ip_source IS NULL OR static_ip_source <> 'user')",
                    )
                    .bind(is_reserved)
                    .bind(want_source)
                    .bind(at)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                    out.static_ip_changed += 1;
                }
            }
            tx.commit().await?;
            Ok::<_, sqlx::Error>(())
        })?;
        out.renamed = self.refresh_auto_names(None).await?;
        Ok(out)
    }

    /// Gives devices without a user-set name the best automatic name of
    /// their MACs (see [`NAME_SOURCES`]), all devices or only `only`.
    /// Returns the number of devices renamed.
    pub async fn refresh_auto_names(&self, only: Option<i64>) -> sqlx::Result<u32> {
        let now = Utc::now();
        with_pool!(self, p => {
            let mut tx = p.begin().await?;
            let rows: Vec<Candidate> = sqlx::query_as(
                "SELECT d.id, d.name, d.name_source, n.source AS cand_source, n.name AS cand_name \
                 FROM devices d \
                 JOIN device_macs m ON m.device_id = d.id \
                 JOIN mac_names n ON n.mac = m.mac \
                 WHERE (d.name_source IS NULL OR d.name_source <> 'user') \
                 AND ($1 IS NULL OR d.id = $1) \
                 ORDER BY d.id, n.updated_at DESC, n.mac",
            )
            .bind(only)
            .fetch_all(&mut *tx)
            .await?;
            // Best candidate per device: best source, then most recently reported.
            let mut best: HashMap<i64, Candidate> = HashMap::new();
            for c in rows {
                match best.get(&c.id) {
                    Some(b) if source_rank(&b.cand_source) <= source_rank(&c.cand_source) => {}
                    _ => {
                        best.insert(c.id, c);
                    }
                }
            }
            let mut renamed = 0;
            for c in best.into_values() {
                if c.name.as_deref() == Some(c.cand_name.as_str())
                    && c.name_source.as_deref() == Some(c.cand_source.as_str())
                {
                    continue;
                }
                let Candidate { id, cand_source, cand_name, .. } = c;
                sqlx::query(
                    "UPDATE devices SET name = $1, name_source = $2, updated_at = $3 \
                     WHERE id = $4 AND (name_source IS NULL OR name_source <> 'user')",
                )
                .bind(&cand_name)
                .bind(&cand_source)
                .bind(now)
                .bind(id)
                .execute(&mut *tx)
                .await?;
                renamed += 1;
            }
            tx.commit().await?;
            Ok(renamed)
        })
    }
}
