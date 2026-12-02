//! Deletes device history older than the `retention_days` setting.

use std::time::Duration;

use chrono::Utc;

use crate::db::Db;

const INTERVAL: Duration = Duration::from_secs(3600);

/// Prunes once at startup and then every hour.
pub fn start(db: Db) {
    tokio::spawn(async move {
        loop {
            if let Err(err) = prune(&db).await {
                tracing::warn!("pruning old events failed: {err}");
            }
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

pub async fn prune(db: &Db) -> sqlx::Result<u64> {
    let days = db.settings().await?.retention_days;
    let cutoff = Utc::now() - chrono::Duration::days(days.into());
    let deleted = db.prune_events(cutoff).await?;
    if deleted > 0 {
        tracing::info!(deleted, "pruned events older than {days} days");
    }
    Ok(deleted)
}
