//! API tokens, looked up by the SHA-256 hash of the token.

use chrono::{DateTime, Utc};

use super::{Db, with_pool};

/// A stored API token (never the token itself).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ApiTokenRow {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    /// `admin` or `viewer`.
    pub role: String,
    pub created_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// A token to store.
pub struct NewApiToken<'a> {
    pub name: &'a str,
    pub token_hash: &'a str,
    pub prefix: &'a str,
    pub role: &'a str,
    pub created_by: Option<&'a str>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// `SELECT <columns> FROM api_tokens <rest>`, as a literal (sqlx rejects SQL built at runtime).
macro_rules! select_tokens {
    ($rest:literal) => {
        concat!(
            "SELECT id, name, prefix, role, created_by, created_at, expires_at, last_used_at \
             FROM api_tokens ",
            $rest
        )
    };
}

impl Db {
    pub async fn create_api_token(&self, t: &NewApiToken<'_>) -> sqlx::Result<ApiTokenRow> {
        let id: i64 = with_pool!(self, p => {
            sqlx::query_scalar(
                "INSERT INTO api_tokens \
                 (name, token_hash, prefix, role, created_by, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id",
            )
            .bind(t.name)
            .bind(t.token_hash)
            .bind(t.prefix)
            .bind(t.role)
            .bind(t.created_by)
            .bind(Utc::now())
            .bind(t.expires_at)
            .fetch_one(p)
            .await?
        });
        with_pool!(self, p => {
            sqlx::query_as(select_tokens!("WHERE id = $1")).bind(id).fetch_one(p).await
        })
    }

    /// All tokens, newest first, including expired ones.
    pub async fn list_api_tokens(&self) -> sqlx::Result<Vec<ApiTokenRow>> {
        with_pool!(self, p => {
            sqlx::query_as(select_tokens!("ORDER BY created_at DESC, id DESC")).fetch_all(p).await
        })
    }

    /// The token with this hash, unless it has expired.
    pub async fn find_api_token(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> sqlx::Result<Option<ApiTokenRow>> {
        with_pool!(self, p => {
            sqlx::query_as(select_tokens!(
                "WHERE token_hash = $1 AND (expires_at IS NULL OR expires_at > $2)"
            ))
            .bind(token_hash)
            .bind(now)
            .fetch_optional(p)
            .await
        })
    }

    pub async fn touch_api_token(&self, id: i64, now: DateTime<Utc>) -> sqlx::Result<()> {
        with_pool!(self, p => {
            sqlx::query("UPDATE api_tokens SET last_used_at = $1 WHERE id = $2")
                .bind(now)
                .bind(id)
                .execute(p)
                .await
                .map(|_| ())
        })
    }

    /// Returns whether the token existed.
    pub async fn delete_api_token(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            sqlx::query("DELETE FROM api_tokens WHERE id = $1")
                .bind(id)
                .execute(p)
                .await
                .map(|r| r.rows_affected() > 0)
        })
    }
}
