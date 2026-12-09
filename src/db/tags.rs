use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{BeginWrite, Db, with_pool};

/// A free-form label for devices (e.g. "IoT", "family", "work").
///
/// Tags are created by assigning them to a device and disappear when no
/// device uses them any more (unless an alert channel's device list names
/// them). Names are unique ignoring case.
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct Tag {
    pub id: i64,
    pub name: String,
    /// Number of devices with this tag.
    pub device_count: i64,
    pub created_at: DateTime<Utc>,
}

macro_rules! select_tags {
    ($rest:literal) => {
        concat!(
            "SELECT t.id, t.name, t.created_at, \
             (SELECT COUNT(*) FROM device_tags dt WHERE dt.tag_id = t.id) AS device_count \
             FROM tags t ",
            $rest
        )
    };
}

/// Replaces the tags of device `$id` with `$names` inside transaction `$tx`,
/// creating missing tags (an existing tag's spelling wins over `$names`) and
/// deleting tags no device or alert channel uses any more.
///
/// A macro rather than a function so it works with either backend's
/// transaction type inside `with_pool!`.
macro_rules! set_device_tags {
    ($tx:expr, $id:expr, $names:expr, $now:expr) => {{
        sqlx::query("DELETE FROM device_tags WHERE device_id = $1")
            .bind($id)
            .execute(&mut *$tx)
            .await?;
        for name in $names {
            let existing: Option<i64> =
                sqlx::query_scalar("SELECT id FROM tags WHERE LOWER(name) = LOWER($1)")
                    .bind(name)
                    .fetch_optional(&mut *$tx)
                    .await?;
            let tag_id = match existing {
                Some(tag_id) => tag_id,
                None => {
                    sqlx::query_scalar::<_, i64>(
                        "INSERT INTO tags (name, created_at) VALUES ($1, $2) RETURNING id",
                    )
                    .bind(name)
                    .bind($now)
                    .fetch_one(&mut *$tx)
                    .await?
                }
            };
            sqlx::query("INSERT INTO device_tags (device_id, tag_id) VALUES ($1, $2)")
                .bind($id)
                .bind(tag_id)
                .execute(&mut *$tx)
                .await?;
        }
        $crate::db::tags::prune_unused_tags!($tx);
    }};
}

macro_rules! prune_unused_tags {
    ($tx:expr) => {
        sqlx::query(
            "DELETE FROM tags WHERE NOT EXISTS (SELECT 1 FROM device_tags dt WHERE dt.tag_id = tags.id) \
             AND NOT EXISTS (SELECT 1 FROM alert_channel_scope s WHERE s.tag_id = tags.id)",
        )
        .execute(&mut *$tx)
        .await?;
    };
}

/// Bumps `updated_at` of the devices with tag `$id`, whose tag list changes.
macro_rules! touch_tagged_devices {
    ($tx:expr, $id:expr) => {
        sqlx::query(
            "UPDATE devices SET updated_at = $1 \
             WHERE id IN (SELECT device_id FROM device_tags WHERE tag_id = $2)",
        )
        .bind(Utc::now())
        .bind($id)
        .execute(&mut *$tx)
        .await?;
    };
}

pub(crate) use {prune_unused_tags, set_device_tags};

impl Db {
    pub async fn list_tags(&self) -> sqlx::Result<Vec<Tag>> {
        with_pool!(self, p => {
            sqlx::query_as(select_tags!("ORDER BY LOWER(t.name)")).fetch_all(p).await
        })
    }

    pub async fn get_tag(&self, id: i64) -> sqlx::Result<Option<Tag>> {
        with_pool!(self, p => {
            sqlx::query_as(select_tags!("WHERE t.id = $1")).bind(id).fetch_optional(p).await
        })
    }

    /// Renames a tag on all its devices. Fails with a unique violation if
    /// another tag has that name (ignoring case). Returns `None` if the tag
    /// does not exist.
    pub async fn rename_tag(&self, id: i64, name: &str) -> sqlx::Result<Option<Tag>> {
        let affected = with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let affected = sqlx::query("UPDATE tags SET name = $1 WHERE id = $2")
                .bind(name)
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
            touch_tagged_devices!(tx, id);
            tx.commit().await?;
            affected
        });
        if affected == 0 {
            return Ok(None);
        }
        self.get_tag(id).await
    }

    /// Removes a tag from all devices. Returns `false` if it did not exist.
    pub async fn delete_tag(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            touch_tagged_devices!(tx, id);
            let res = sqlx::query("DELETE FROM tags WHERE id = $1").bind(id).execute(&mut *tx).await?;
            tx.commit().await?;
            Ok(res.rows_affected() > 0)
        })
    }
}
