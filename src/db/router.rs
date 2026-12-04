//! Applying what automatic sources (the router) report: device names,
//! static IP flags and Wi-Fi links. A value the user set is never overwritten.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};

use super::{BeginWrite, Db, with_pool};

/// Automatic name sources, best first.
/// Probes name devices by the name they report for themselves (`snmp`,
/// `netbios`) or the name DNS has for their address (`dns`).
pub const NAME_SOURCES: &[&str] = &["router", "dhcp", "mdns", "snmp", "ssdp", "netbios", "dns"];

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
    /// Devices whose router-set "connected to" link changed.
    pub links_changed: u32,
}

/// MACs whose router name is not theirs. Some routers (the Deco) give a
/// client that sent no host name the name of another client, such as the
/// one that had its address before. A name counts as another device's if
/// that device sent it (DHCP or mDNS host name, mDNS name) or the router gives it to
/// clients of more than one device, unless the client's own device sent it
/// too. `owners` is (MAC, device ID), `claims` (MAC, name) sent by devices.
fn unreliable_names<'a>(
    names: &'a [(String, String)],
    owners: &[(String, i64)],
    claims: &[(String, String)],
) -> HashSet<&'a str> {
    let owner: HashMap<&str, i64> = owners.iter().map(|(m, id)| (m.as_str(), *id)).collect();
    // name (lowercase) -> devices that sent it / the router gives it to
    let mut sent: HashMap<String, HashSet<i64>> = HashMap::new();
    for (mac, name) in claims {
        if let Some(&id) = owner.get(mac.as_str()) {
            sent.entry(name.trim().to_lowercase())
                .or_default()
                .insert(id);
        }
    }
    let mut given: HashMap<String, HashSet<i64>> = HashMap::new();
    for (mac, name) in names {
        if let Some(&id) = owner.get(mac.as_str()) {
            given
                .entry(name.trim().to_lowercase())
                .or_default()
                .insert(id);
        }
    }
    names
        .iter()
        .filter(|(mac, name)| {
            let Some(&id) = owner.get(mac.as_str()) else {
                return false;
            };
            let name = name.trim().to_lowercase();
            let sent = sent.get(&name);
            let others =
                |ids: Option<&HashSet<i64>>| ids.is_some_and(|ids| ids.iter().any(|&o| o != id));
            !sent.is_some_and(|ids| ids.contains(&id)) && (others(sent) || others(given.get(&name)))
        })
        .map(|(mac, _)| mac.as_str())
        .collect()
}

impl Db {
    /// Records the router's view at `at`:
    /// - `names` (normalized MAC, name) for MACs lanlord knows; devices without
    ///   a user-set name take them, unless the name is another device's (see
    ///   [`unreliable_names`]),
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
            let mut tx = p.begin_write().await?;
            let owners: Vec<(String, i64)> =
                sqlx::query_as("SELECT mac, device_id FROM device_macs")
                    .fetch_all(&mut *tx)
                    .await?;
            // Host names as sent, including ones too generated to name a
            // device (serial numbers): a router copies those too.
            let claims: Vec<(String, String)> = sqlx::query_as(
                "SELECT mac, hostname FROM dhcp_clients WHERE hostname IS NOT NULL \
                 UNION SELECT mac, hostname FROM mdns_hosts \
                 UNION SELECT mac, name FROM mac_names WHERE source IN ('dhcp', 'mdns')",
            )
            .fetch_all(&mut *tx)
            .await?;
            let unreliable = unreliable_names(names, &owners, &claims);
            for (mac, name) in names {
                if unreliable.contains(mac.as_str()) {
                    // Also off the device, if it had it: the best name left
                    // takes its place below.
                    sqlx::query("DELETE FROM mac_names WHERE mac = $1 AND source = 'router'")
                        .bind(mac)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query(
                        "UPDATE devices SET name = NULL, name_source = NULL, updated_at = $2 \
                         WHERE name_source = 'router' \
                         AND id = (SELECT device_id FROM device_macs WHERE mac = $1) \
                         AND NOT EXISTS (SELECT 1 FROM device_macs m JOIN mac_names n ON n.mac = m.mac \
                                         WHERE m.device_id = devices.id AND n.source = 'router')",
                    )
                    .bind(mac)
                    .bind(at)
                    .execute(&mut *tx)
                    .await?;
                    continue;
                }
                sqlx::query(
                    "INSERT INTO mac_names (mac, source, name, updated_at) \
                     SELECT $1, 'router', $2, $3 WHERE EXISTS (SELECT 1 FROM device_macs WHERE mac = $1) \
                     ON CONFLICT (mac, source) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at",
                )
                .bind(mac)
                .bind(super::text(name).as_ref())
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

    /// Fills in "connected to" from the router's client list (see
    /// [`crate::router::RouterSnapshot::links`]) for devices whose link the
    /// user did not set:
    /// - a Wi-Fi client is connected to the device that owns the access
    ///   point's MAC (skipped while no device owns it), with no port;
    /// - a wired client loses a link the router set earlier (it moved to a
    ///   cable; the router cannot tell where), and is otherwise left alone.
    ///
    /// Clients not listed (offline) keep their last link. Returns the number
    /// of devices changed.
    pub async fn apply_router_links(
        &self,
        links: &[(String, Option<String>)],
        at: DateTime<Utc>,
    ) -> sqlx::Result<u32> {
        if links.is_empty() {
            return Ok(0);
        }
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let rows: Vec<(String, i64, Option<i64>, Option<String>)> = sqlx::query_as(
                "SELECT m.mac, d.id, d.connected_to_id, d.connected_source \
                 FROM device_macs m JOIN devices d ON d.id = m.device_id",
            )
            .fetch_all(&mut *tx)
            .await?;
            let owner: HashMap<&str, i64> = rows.iter().map(|(mac, id, ..)| (mac.as_str(), *id)).collect();
            // id -> (current link, current source)
            let state: HashMap<i64, (Option<i64>, Option<&str>)> = rows
                .iter()
                .map(|(_, id, link, source)| (*id, (*link, source.as_deref())))
                .collect();
            // id -> wanted link (`None`: clear a router-set link)
            let mut wanted: HashMap<i64, Option<i64>> = HashMap::new();
            for (mac, ap) in links {
                let Some(&id) = owner.get(mac.as_str()) else { continue };
                match ap {
                    Some(ap) => {
                        let Some(&ap_id) = owner.get(ap.as_str()) else { continue };
                        if ap_id != id {
                            wanted.insert(id, Some(ap_id));
                        }
                    }
                    None => {
                        wanted.entry(id).or_insert(None);
                    }
                }
            }
            let mut changed = 0;
            for (id, link) in wanted {
                let (current, source) = state[&id];
                let unchanged = match link {
                    Some(_) => current == link && source == Some("router"),
                    None => source != Some("router"),
                };
                if source == Some("user") || unchanged {
                    continue;
                }
                sqlx::query(
                    "UPDATE devices SET connected_to_id = $1, connected_port = NULL, \
                     connected_source = $2, updated_at = $3 \
                     WHERE id = $4 AND (connected_source IS NULL OR connected_source <> 'user')",
                )
                .bind(link)
                .bind(link.map(|_| "router"))
                .bind(at)
                .bind(id)
                .execute(&mut *tx)
                .await?;
                changed += 1;
            }
            tx.commit().await?;
            Ok(changed)
        })
    }

    /// Gives devices without a user-set name the best automatic name of
    /// their MACs (see [`NAME_SOURCES`]), all devices or only `only`.
    /// Returns the number of devices renamed.
    pub async fn refresh_auto_names(&self, only: Option<i64>) -> sqlx::Result<u32> {
        let now = Utc::now();
        let local_domains = self.settings().await?.local_domains;
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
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
            for mut c in best.into_values() {
                c.cand_name = crate::names::strip_local_domain(&c.cand_name, &local_domains).to_string();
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
