//! Marking the devices that match the ignore list (see [`crate::ignore`]).

use std::collections::HashSet;

use super::{BeginWrite, Db, with_pool};

impl Db {
    /// Sets each device's `ignored` flag from the `ignore_list` setting: a
    /// device is ignored if one of its MACs or addresses is listed. Returns
    /// how many devices changed.
    pub async fn apply_ignore_list(&self) -> sqlx::Result<u32> {
        let list = self.settings().await?.ignore();
        type Pairs = Vec<(i64, String)>;
        /// (id, ignored, main address)
        type Flags = Vec<(i64, bool, Option<String>)>;
        let (flags, macs, ips): (Flags, Pairs, Pairs) = with_pool!(self, p => {
            let flags = sqlx::query_as("SELECT id, ignored, ip FROM devices").fetch_all(p).await?;
            let macs = sqlx::query_as("SELECT device_id, mac FROM device_macs").fetch_all(p).await?;
            let ips = sqlx::query_as("SELECT device_id, ip FROM device_ips").fetch_all(p).await?;
            (flags, macs, ips)
        });
        let mut matched: HashSet<i64> = HashSet::new();
        for (id, mac) in &macs {
            if list.has_mac(mac) {
                matched.insert(*id);
            }
        }
        for (id, ip) in &ips {
            if list.has_ip(ip) {
                matched.insert(*id);
            }
        }
        let changed: Vec<(i64, bool)> = flags
            .into_iter()
            .filter_map(|(id, was, ip)| {
                let now = matched.contains(&id) || ip.is_some_and(|ip| list.has_ip(&ip));
                (now != was).then_some((id, now))
            })
            .collect();
        if changed.is_empty() {
            return Ok(0);
        }
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            for (id, ignored) in &changed {
                sqlx::query("UPDATE devices SET ignored = $1 WHERE id = $2")
                    .bind(ignored)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok::<_, sqlx::Error>(())
        })?;
        Ok(changed.len() as u32)
    }
}
