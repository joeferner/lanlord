//! Deletes device history older than the `retention_days` setting.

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
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

pub async fn prune(db: &Db) -> sqlx::Result<u64> {
    let days = db.settings().await?.retention_days;
    let cutoff = Utc::now() - chrono::Duration::days(days.into());
    let deleted = db.prune_events(cutoff).await?;
    db.prune_dhcp(cutoff).await?;
    if deleted > 0 {
        tracing::info!(deleted, "pruned events older than {days} days");
    }
    Ok(deleted)
}
