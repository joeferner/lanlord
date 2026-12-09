use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{BeginWrite, Db, with_pool};

/// A place a device lives in (e.g. "Living room", "Office").
#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct Location {
    pub id: i64,
    pub name: String,
    /// Number of devices assigned to this location.
    pub device_count: i64,
    pub created_at: DateTime<Utc>,
}

/// Prefixes the location SELECT so that every query stays a string literal
/// (sqlx rejects SQL built at runtime).
macro_rules! select_locations {
    ($rest:literal) => {
        concat!(
            "SELECT l.id, l.name, l.created_at, \
             (SELECT COUNT(*) FROM devices d WHERE d.location_id = l.id) AS device_count \
             FROM locations l ",
            $rest
        )
    };
}

impl Db {
    pub async fn list_locations(&self) -> sqlx::Result<Vec<Location>> {
        with_pool!(self, p => {
            sqlx::query_as(select_locations!("ORDER BY LOWER(l.name)")).fetch_all(p).await
        })
    }

    pub async fn get_location(&self, id: i64) -> sqlx::Result<Option<Location>> {
        with_pool!(self, p => {
            sqlx::query_as(select_locations!("WHERE l.id = $1")).bind(id).fetch_optional(p).await
        })
    }

    pub async fn create_location(&self, name: &str) -> sqlx::Result<Location> {
        let id: i64 = with_pool!(self, p => {
            sqlx::query_scalar("INSERT INTO locations (name, created_at) VALUES ($1, $2) RETURNING id")
                .bind(name)
                .bind(Utc::now())
                .fetch_one(p)
                .await?
        });
        self.get_location(id).await?.ok_or(sqlx::Error::RowNotFound)
    }

    /// Returns `None` if the location does not exist.
    pub async fn rename_location(&self, id: i64, name: &str) -> sqlx::Result<Option<Location>> {
        let affected = with_pool!(self, p => {
            sqlx::query("UPDATE locations SET name = $1 WHERE id = $2")
                .bind(name)
                .bind(id)
                .execute(p)
                .await?
                .rows_affected()
        });
        if affected == 0 {
            return Ok(None);
        }
        self.get_location(id).await
    }

    /// Deletes a location; its devices are kept, without a location.
    /// Returns `false` if it did not exist.
    pub async fn delete_location(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            // Explicit so that `updated_at` changes too (ON DELETE SET NULL would not).
            sqlx::query("UPDATE devices SET location_id = NULL, location_source = NULL, updated_at = $1 WHERE location_id = $2")
                .bind(Utc::now())
                .bind(id)
                .execute(&mut *tx)
                .await?;
            let res = sqlx::query("DELETE FROM locations WHERE id = $1").bind(id).execute(&mut *tx).await?;
            tx.commit().await?;
            Ok(res.rows_affected() > 0)
        })
    }

    pub async fn location_exists(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let row: Option<i64> = sqlx::query_scalar("SELECT id FROM locations WHERE id = $1")
                .bind(id)
                .fetch_optional(p)
                .await?;
            Ok(row.is_some())
        })
    }
}
