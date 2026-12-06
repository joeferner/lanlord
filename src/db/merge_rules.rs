//! Storage for auto-merge rules, and the pass that applies them (see
//! [`crate::merge_rules`]).

use chrono::{DateTime, Duration, Utc};

use super::{BeginWrite, Db, with_pool};
use crate::merge_rules::{self, Found, Rule};
use crate::merge_suggest::{Signal, is_specific};

/// A device with a rule of the same name as one of this device's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleShared {
    /// The rule's key ([`merge_rules::key`]).
    pub key: String,
    pub device_id: i64,
    pub device_name: Option<String>,
}

/// Strips mDNS's `.local`.
fn without_local(name: String) -> String {
    match name.len().checked_sub(6) {
        Some(cut) if name.is_char_boundary(cut) && name[cut..].eq_ignore_ascii_case(".local") => {
            name[..cut].to_string()
        }
        _ => name,
    }
}

impl Db {
    /// Device `device_id`'s rule names, in the order they were entered.
    pub async fn merge_rules(&self, device_id: i64) -> sqlx::Result<Vec<String>> {
        with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT name FROM merge_rules WHERE device_id = $1 ORDER BY created_at, name_key",
            )
            .bind(device_id)
            .fetch_all(p)
            .await
        })
    }

    /// The other devices with a rule that has the same key as one of
    /// device `device_id`'s.
    pub async fn merge_rules_shared(&self, device_id: i64) -> sqlx::Result<Vec<RuleShared>> {
        let rows: Vec<(String, i64, Option<String>)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT o.name_key, o.device_id, d.name FROM merge_rules r \
                 JOIN merge_rules o ON o.name_key = r.name_key AND o.device_id <> r.device_id \
                 JOIN devices d ON d.id = o.device_id \
                 WHERE r.device_id = $1 ORDER BY o.device_id",
            )
            .bind(device_id)
            .fetch_all(p)
            .await?
        });
        Ok(rows
            .into_iter()
            .map(|(key, device_id, device_name)| RuleShared {
                key,
                device_id,
                device_name,
            })
            .collect())
    }

    /// The specific names device `device_id` sent itself (DHCP host names,
    /// then mDNS host names), one per key: what a rule can be made from.
    pub async fn merge_rule_names_seen(
        &self,
        device_id: i64,
    ) -> sqlx::Result<Vec<(Signal, String)>> {
        let (dhcp, mdns): (Vec<String>, Vec<String>) = with_pool!(self, p => {
            let dhcp = sqlx::query_scalar(
                "SELECT c.hostname FROM dhcp_clients c JOIN device_macs m ON m.mac = c.mac \
                 WHERE m.device_id = $1 AND c.hostname IS NOT NULL ORDER BY c.last_seen DESC",
            )
            .bind(device_id)
            .fetch_all(p)
            .await?;
            let mdns = sqlx::query_scalar(
                "SELECT h.hostname FROM mdns_hosts h JOIN device_macs m ON m.mac = h.mac \
                 WHERE m.device_id = $1 ORDER BY h.last_seen DESC",
            )
            .bind(device_id)
            .fetch_all(p)
            .await?;
            (dhcp, mdns)
        });
        let mut out: Vec<(Signal, String)> = Vec::new();
        let names = dhcp
            .into_iter()
            .map(|n| (Signal::Dhcp, n))
            .chain(mdns.into_iter().map(|n| (Signal::Mdns, without_local(n))));
        for (signal, name) in names {
            let name = name.trim().to_string();
            let key = merge_rules::key(&name);
            if is_specific(&name) && !out.iter().any(|(_, n)| merge_rules::key(n) == key) {
                out.push((signal, name));
            }
        }
        Ok(out)
    }

    /// Replaces device `device_id`'s rules with `names`, already validated
    /// ([`merge_rules::validate_name`]); of names with the same key the first
    /// is kept. Returns `false` if the device does not exist.
    pub async fn set_merge_rules(&self, device_id: i64, names: &[String]) -> sqlx::Result<bool> {
        let now = Utc::now();
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let found: Option<i64> = sqlx::query_scalar("SELECT id FROM devices WHERE id = $1")
                .bind(device_id)
                .fetch_optional(&mut *tx)
                .await?;
            if found.is_none() {
                return Ok(false);
            }
            let kept: Vec<(String, DateTime<Utc>)> =
                sqlx::query_as("SELECT name_key, created_at FROM merge_rules WHERE device_id = $1")
                    .bind(device_id)
                    .fetch_all(&mut *tx)
                    .await?;
            sqlx::query("DELETE FROM merge_rules WHERE device_id = $1")
                .bind(device_id)
                .execute(&mut *tx)
                .await?;
            let mut keys: Vec<String> = Vec::new();
            for (i, name) in names.iter().enumerate() {
                let key = merge_rules::key(name);
                if keys.contains(&key) {
                    continue;
                }
                // A rule that stays keeps its place; new ones go last, in order.
                let created_at = kept
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, at)| *at)
                    .unwrap_or(now + Duration::microseconds(i as i64));
                sqlx::query(
                    "INSERT INTO merge_rules (device_id, name, name_key, created_at) VALUES ($1, $2, $3, $4)",
                )
                .bind(device_id)
                .bind(super::text(name))
                .bind(&key)
                .bind(created_at)
                .execute(&mut *tx)
                .await?;
                keys.push(key);
            }
            tx.commit().await?;
            Ok(true)
        })
    }

    /// Merges new devices that a rule names into the rule's device (see
    /// [`crate::merge_rules`] for the guards). Returns how many were merged.
    pub async fn apply_merge_rules(&self, now: DateTime<Utc>) -> sqlx::Result<usize> {
        let cutoff = now - Duration::minutes(merge_rules::WINDOW_MINUTES);
        let (rules, candidates): (Vec<(i64, String)>, Vec<i64>) = with_pool!(self, p => {
            let rules: Vec<(i64, String)> = sqlx::query_as("SELECT device_id, name FROM merge_rules")
                .fetch_all(p)
                .await?;
            if rules.is_empty() {
                return Ok(0);
            }
            let candidates = sqlx::query_scalar(
                "SELECT id FROM devices WHERE created_at >= $1 AND NOT ignored AND NOT known \
                 AND (name_source IS NULL OR name_source <> 'user') ORDER BY id",
            )
            .bind(cutoff)
            .fetch_all(p)
            .await?;
            (rules, candidates)
        });
        let rules: Vec<Rule> = rules
            .into_iter()
            .map(|(device_id, name)| Rule { device_id, name })
            .collect();
        let mut merged = 0;
        for id in candidates {
            let Some(source) = self.get_device(id).await? else {
                continue; // merged or deleted meanwhile
            };
            if source.macs.is_empty()
                || !source
                    .macs
                    .iter()
                    .all(|m| crate::mac::is_locally_administered(m))
            {
                continue;
            }
            let names = self.merge_rule_names_seen(id).await?;
            let m = match merge_rules::find(id, &names, &rules) {
                Found::None => continue,
                Found::Ambiguous(targets) => {
                    tracing::info!(
                        device_id = id,
                        ?targets,
                        "not merging automatically: rules on several devices match its names"
                    );
                    continue;
                }
                Found::One(m) => m,
            };
            let Some(target) = self.get_device(m.target_id).await? else {
                continue;
            };
            let refusal = if target.ignored {
                Some("the rule's device is ignored")
            } else if target.online {
                Some("the rule's device is online under another MAC")
            } else if !merge_rules::same_os(source.os.as_deref(), target.os.as_deref()) {
                Some("their operating systems differ")
            } else {
                None
            };
            if let Some(why) = refusal {
                tracing::info!(
                    device_id = id,
                    target_id = target.id,
                    rule = m.rule,
                    "not merging automatically: {why}"
                );
                continue;
            }
            let note = merge_rules::note(&m);
            if self
                .merge_devices_noting(target.id, id, Some(&note))
                .await?
                .is_some()
            {
                tracing::info!(
                    device_id = id,
                    target_id = target.id,
                    rule = m.rule,
                    name = m.name,
                    "merged a new device by a merge rule"
                );
                merged += 1;
            }
        }
        Ok(merged)
    }
}
