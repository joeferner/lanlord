//! What merge suggestions are made from (see [`crate::merge_suggest`]).

use std::collections::{HashMap, HashSet};

use super::{BeginWrite, Db, with_pool};
use crate::merge_suggest::{Facts, Identity, Signal, Suggestion, suggest};

impl Db {
    /// The current merge suggestions, for all devices.
    pub async fn merge_suggestions(&self) -> sqlx::Result<Vec<Suggestion>> {
        type Devices = Vec<(i64, bool, bool)>;
        type Pairs = Vec<(i64, String)>;
        type Dhcp = Vec<(i64, String, Option<String>, Option<String>)>;
        let (devices, macs, dhcp, mdns, router, dismissed): (
            Devices,
            Pairs,
            Dhcp,
            Pairs,
            Pairs,
            Vec<(i64, i64)>,
        ) = with_pool!(self, p => {
            let devices = sqlx::query_as("SELECT id, online, ignored FROM devices")
                .fetch_all(p)
                .await?;
            let macs = sqlx::query_as("SELECT device_id, mac FROM device_macs")
                .fetch_all(p)
                .await?;
            let dhcp = sqlx::query_as(
                "SELECT m.device_id, c.hostname, c.vendor_class, c.parameter_list \
                 FROM dhcp_clients c JOIN device_macs m ON m.mac = c.mac \
                 WHERE c.hostname IS NOT NULL",
            )
            .fetch_all(p)
            .await?;
            let mdns = sqlx::query_as(
                "SELECT m.device_id, h.hostname FROM mdns_hosts h JOIN device_macs m ON m.mac = h.mac",
            )
            .fetch_all(p)
            .await?;
            let router = sqlx::query_as(
                "SELECT m.device_id, r.name FROM router_clients r JOIN device_macs m ON m.mac = r.mac \
                 WHERE r.name IS NOT NULL",
            )
            .fetch_all(p)
            .await?;
            let dismissed = sqlx::query_as("SELECT device_id, target_id FROM merge_dismissals")
                .fetch_all(p)
                .await?;
            (devices, macs, dhcp, mdns, router, dismissed)
        });
        let mut facts: HashMap<i64, Facts> = devices
            .into_iter()
            .map(|(id, online, ignored)| {
                let f = Facts {
                    id,
                    online,
                    ignored,
                    ..Facts::default()
                };
                (id, f)
            })
            .collect();
        let mut random: HashMap<i64, bool> = HashMap::new();
        for (id, mac) in &macs {
            *random.entry(*id).or_insert(true) &= crate::mac::is_locally_administered(mac);
        }
        for (id, all) in random {
            if let Some(f) = facts.get_mut(&id) {
                f.all_random = all;
            }
        }
        let mut add = |id: i64, identity: Identity| {
            if let Some(f) = facts.get_mut(&id)
                && !f.identities.contains(&identity)
            {
                f.identities.push(identity);
            }
        };
        for (id, name, vendor_class, list) in dhcp {
            let fingerprint = format!(
                "{}|{}",
                vendor_class.unwrap_or_default(),
                list.unwrap_or_default()
            );
            add(
                id,
                Identity {
                    signal: Signal::Dhcp,
                    name,
                    fingerprint: Some(fingerprint),
                },
            );
        }
        for (signal, rows) in [(Signal::Mdns, mdns), (Signal::Router, router)] {
            for (id, name) in rows {
                let name = match name.len().checked_sub(6) {
                    Some(cut)
                        if name.is_char_boundary(cut)
                            && name[cut..].eq_ignore_ascii_case(".local") =>
                    {
                        name[..cut].to_string()
                    }
                    _ => name,
                };
                add(
                    id,
                    Identity {
                        signal,
                        name,
                        fingerprint: None,
                    },
                );
            }
        }
        let mut facts: Vec<Facts> = facts.into_values().collect();
        facts.sort_by_key(|f| f.id);
        let dismissed: HashSet<(i64, i64)> = dismissed.into_iter().collect();
        Ok(suggest(&facts, &dismissed))
    }

    /// Turns down the suggestion to merge `device_id` into `target_id`.
    /// Returns `false` if either device does not exist.
    pub async fn dismiss_merge_suggestion(
        &self,
        device_id: i64,
        target_id: i64,
    ) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let (found,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices WHERE id IN ($1, $2)")
                .bind(device_id)
                .bind(target_id)
                .fetch_one(&mut *tx)
                .await?;
            if found < 2 {
                return Ok(false);
            }
            sqlx::query(
                "INSERT INTO merge_dismissals (device_id, target_id) VALUES ($1, $2) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(device_id)
            .bind(target_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(true)
        })
    }
}
