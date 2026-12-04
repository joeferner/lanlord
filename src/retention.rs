//! Deletes device history older than the `retention_days` setting, and
//! devices left behind by random MACs (`forget_random_mac_days`).

use std::time::Duration;

use chrono::Utc;

use crate::{
    db::Db,
    live::{Live, Topic},
};

const INTERVAL: Duration = Duration::from_secs(3600);

/// Prunes once at startup and then every hour.
pub fn start(db: Db, live: Live) {
    tokio::spawn(async move {
        loop {
            match prune(&db).await {
                Ok(0) => {}
                Ok(_) => live.notify(&[Topic::Events]),
                Err(err) => tracing::warn!("pruning old events failed: {err}"),
            }
            match forget_random_mac_devices(&db).await {
                Ok(0) => {}
                Ok(_) => live.notify(&[Topic::Devices, Topic::Events]),
                Err(err) => tracing::warn!("forgetting random-MAC devices failed: {err}"),
            }
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

pub async fn prune(db: &Db) -> sqlx::Result<u64> {
    let days = db.settings().await?.retention_days;
    let cutoff = Utc::now() - chrono::Duration::days(days.into());
    let deleted = db.prune_events(cutoff).await?;
    db.prune_dhcp(cutoff).await?;
    db.prune_dhcp_servers(cutoff).await?;
    if deleted > 0 {
        tracing::info!(deleted, "pruned events older than {days} days");
    }
    Ok(deleted)
}

/// Forgets stale devices that only had random MACs; returns how many.
pub async fn forget_random_mac_devices(db: &Db) -> sqlx::Result<usize> {
    let days = db.settings().await?.forget_random_mac_days;
    if days == 0 {
        return Ok(0);
    }
    let cutoff = Utc::now() - chrono::Duration::days(days.into());
    let ids = db.forget_stale_random_mac_devices(cutoff).await?;
    if !ids.is_empty() {
        tracing::info!(
            ?ids,
            "forgot {} random-MAC devices offline for {days} days",
            ids.len()
        );
    }
    Ok(ids.len())
}
