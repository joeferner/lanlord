//! Login sessions (auth mode `oidc`), keyed by the SHA-256 hash of the cookie token.

use chrono::{DateTime, Utc};

use super::{Db, with_pool};

/// A logged-in user.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct Session {
    pub subject: String,
    pub name: Option<String>,
    pub email: Option<String>,
    /// `admin` or `viewer`.
    pub role: String,
    pub id_token: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl Db {
    pub async fn create_session(&self, token_hash: &str, s: &Session) -> sqlx::Result<()> {
        with_pool!(self, p => {
            sqlx::query(
                "INSERT INTO sessions \
                 (token_hash, subject, name, email, role, id_token, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(token_hash)
            .bind(&s.subject)
            .bind(&s.name)
            .bind(&s.email)
            .bind(&s.role)
            .bind(&s.id_token)
            .bind(s.created_at)
            .bind(s.expires_at)
            .execute(p)
            .await
            .map(|_| ())
        })
    }

    /// The session with this token hash, unless it has expired.
    pub async fn get_session(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> sqlx::Result<Option<Session>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT subject, name, email, role, id_token, created_at, expires_at \
                 FROM sessions WHERE token_hash = $1 AND expires_at > $2",
            )
            .bind(token_hash)
            .bind(now)
            .fetch_optional(p)
            .await
        })
    }

    pub async fn extend_session(
        &self,
        token_hash: &str,
        expires_at: DateTime<Utc>,
    ) -> sqlx::Result<()> {
        with_pool!(self, p => {
            sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token_hash = $2")
                .bind(expires_at)
                .bind(token_hash)
                .execute(p)
                .await
                .map(|_| ())
        })
    }

    /// Deletes the session and returns it, if it existed.
    pub async fn delete_session(&self, token_hash: &str) -> sqlx::Result<Option<Session>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "DELETE FROM sessions WHERE token_hash = $1 \
                 RETURNING subject, name, email, role, id_token, created_at, expires_at",
            )
            .bind(token_hash)
            .fetch_optional(p)
            .await
        })
    }

    /// Deletes expired sessions; returns how many.
    pub async fn prune_sessions(&self, now: DateTime<Utc>) -> sqlx::Result<u64> {
        with_pool!(self, p => {
            sqlx::query("DELETE FROM sessions WHERE expires_at <= $1")
                .bind(now)
                .execute(p)
                .await
                .map(|r| r.rows_affected())
        })
    }
}
