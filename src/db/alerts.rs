//! Alert channels and the alert state of watched devices.

use chrono::{DateTime, Utc};

use super::{Db, with_pool};
use crate::alerts::{ChannelHeader, EmailSettings};

/// An alert channel as stored, including its secret token.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AlertChannelRow {
    pub id: i64,
    pub name: String,
    /// `ntfy`, `gotify`, `webhook` or `email`.
    pub kind: String,
    pub enabled: bool,
    pub url: String,
    pub topic: Option<String>,
    pub token: Option<String>,
    /// Extra HTTP headers (secret, like the token).
    #[sqlx(try_from = "Option<String>")]
    pub headers: StoredHeaders,
    /// `false`: any TLS certificate is accepted.
    pub tls_verify: bool,
    /// PEM certificate(s) of a CA trusted besides the system's.
    pub ca_cert: Option<String>,
    /// Webhook: the request body, with placeholders. `None`: the default JSON.
    pub body_template: Option<String>,
    /// Email: the SMTP server and addresses.
    #[sqlx(try_from = "Option<String>")]
    pub email: StoredEmail,
    pub new_devices: bool,
    pub watched_devices: bool,
    pub dhcp_servers: bool,
    pub ip_changes: bool,
    pub open_ports: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The fields of a channel that can be set.
#[derive(Debug, Clone)]
pub struct AlertChannelFields {
    pub name: String,
    pub kind: String,
    pub enabled: bool,
    pub url: String,
    pub topic: Option<String>,
    pub token: Option<String>,
    pub headers: Vec<ChannelHeader>,
    pub tls_verify: bool,
    pub ca_cert: Option<String>,
    /// Webhook: the request body, with placeholders. `None`: the default JSON.
    pub body_template: Option<String>,
    /// Email: the SMTP server and addresses.
    pub email: Option<EmailSettings>,
    pub new_devices: bool,
    pub watched_devices: bool,
    pub dhcp_servers: bool,
    pub ip_changes: bool,
    pub open_ports: bool,
}

/// A channel's extra headers as stored (a JSON array; NULL when empty).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredHeaders(pub Vec<ChannelHeader>);

impl TryFrom<Option<String>> for StoredHeaders {
    type Error = serde_json::Error;

    fn try_from(json: Option<String>) -> Result<Self, Self::Error> {
        match json {
            Some(j) => Ok(Self(serde_json::from_str(&j)?)),
            None => Ok(Self::default()),
        }
    }
}

/// An email channel's settings as stored (JSON; NULL for other kinds).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredEmail(pub Option<EmailSettings>);

impl TryFrom<Option<String>> for StoredEmail {
    type Error = serde_json::Error;

    fn try_from(json: Option<String>) -> Result<Self, Self::Error> {
        json.map(|j| serde_json::from_str(&j)).transpose().map(Self)
    }
}

/// The column value for email settings.
fn email_json(email: &Option<EmailSettings>) -> Option<String> {
    email
        .as_ref()
        .map(|e| serde_json::to_string(e).expect("email settings serialize"))
}

/// The column value for these headers.
fn headers_json(headers: &[ChannelHeader]) -> Option<String> {
    (!headers.is_empty()).then(|| serde_json::to_string(headers).expect("headers serialize"))
}

impl From<&AlertChannelRow> for AlertChannelFields {
    fn from(c: &AlertChannelRow) -> Self {
        Self {
            name: c.name.clone(),
            kind: c.kind.clone(),
            enabled: c.enabled,
            url: c.url.clone(),
            topic: c.topic.clone(),
            token: c.token.clone(),
            headers: c.headers.0.clone(),
            tls_verify: c.tls_verify,
            ca_cert: c.ca_cert.clone(),
            body_template: c.body_template.clone(),
            email: c.email.0.clone(),
            new_devices: c.new_devices,
            watched_devices: c.watched_devices,
            dhcp_servers: c.dhcp_servers,
            ip_changes: c.ip_changes,
            open_ports: c.open_ports,
        }
    }
}

/// What the alerter needs to know about a device that may need a down or up
/// alert.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct WatchState {
    pub id: i64,
    pub watched: bool,
    pub online: bool,
    pub down_alerted: bool,
    pub alert_grace_minutes: Option<i32>,
    pub offline_since: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

/// Keeps every query a string literal (sqlx rejects SQL built at runtime).
macro_rules! select_channels {
    ($rest:literal) => {
        concat!(
            "SELECT id, name, kind, enabled, url, topic, token, new_devices, watched_devices, \
             dhcp_servers, ip_changes, open_ports, created_at, updated_at, headers, tls_verify, \
             ca_cert, body_template, email FROM alert_channels ",
            $rest
        )
    };
}

impl Db {
    pub async fn list_alert_channels(&self) -> sqlx::Result<Vec<AlertChannelRow>> {
        with_pool!(self, p => {
            sqlx::query_as(select_channels!("ORDER BY id")).fetch_all(p).await
        })
    }

    pub async fn get_alert_channel(&self, id: i64) -> sqlx::Result<Option<AlertChannelRow>> {
        with_pool!(self, p => {
            sqlx::query_as(select_channels!("WHERE id = $1"))
                .bind(id)
                .fetch_optional(p)
                .await
        })
    }

    pub async fn create_alert_channel(
        &self,
        f: &AlertChannelFields,
    ) -> sqlx::Result<AlertChannelRow> {
        let now = Utc::now();
        with_pool!(self, p => {
            sqlx::query_as(
                "INSERT INTO alert_channels (name, kind, enabled, url, topic, token, new_devices, \
                 watched_devices, created_at, updated_at, dhcp_servers, ip_changes, open_ports, headers, \
                 tls_verify, ca_cert, body_template, email) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10, $11, $12, $13, $14, $15, $16, \
                 $17) \
                 RETURNING id, name, kind, enabled, url, topic, token, new_devices, watched_devices, \
                 dhcp_servers, ip_changes, open_ports, created_at, updated_at, headers, tls_verify, \
                 ca_cert, body_template, email",
            )
            .bind(&f.name)
            .bind(&f.kind)
            .bind(f.enabled)
            .bind(&f.url)
            .bind(&f.topic)
            .bind(&f.token)
            .bind(f.new_devices)
            .bind(f.watched_devices)
            .bind(now)
            .bind(f.dhcp_servers)
            .bind(f.ip_changes)
            .bind(f.open_ports)
            .bind(headers_json(&f.headers))
            .bind(f.tls_verify)
            .bind(&f.ca_cert)
            .bind(&f.body_template)
            .bind(email_json(&f.email))
            .fetch_one(p)
            .await
        })
    }

    /// Returns `None` if the channel does not exist.
    pub async fn update_alert_channel(
        &self,
        id: i64,
        f: &AlertChannelFields,
    ) -> sqlx::Result<Option<AlertChannelRow>> {
        let now = Utc::now();
        with_pool!(self, p => {
            sqlx::query_as(
                "UPDATE alert_channels SET name = $1, kind = $2, enabled = $3, url = $4, topic = $5, \
                 token = $6, new_devices = $7, watched_devices = $8, updated_at = $9, dhcp_servers = $11, \
                 ip_changes = $12, open_ports = $13, headers = $14, tls_verify = $15, ca_cert = $16, \
                 body_template = $17, email = $18 \
                 WHERE id = $10 \
                 RETURNING id, name, kind, enabled, url, topic, token, new_devices, watched_devices, \
                 dhcp_servers, ip_changes, open_ports, created_at, updated_at, headers, tls_verify, \
                 ca_cert, body_template, email",
            )
            .bind(&f.name)
            .bind(&f.kind)
            .bind(f.enabled)
            .bind(&f.url)
            .bind(&f.topic)
            .bind(&f.token)
            .bind(f.new_devices)
            .bind(f.watched_devices)
            .bind(now)
            .bind(id)
            .bind(f.dhcp_servers)
            .bind(f.ip_changes)
            .bind(f.open_ports)
            .bind(headers_json(&f.headers))
            .bind(f.tls_verify)
            .bind(&f.ca_cert)
            .bind(&f.body_template)
            .bind(email_json(&f.email))
            .fetch_optional(p)
            .await
        })
    }

    pub async fn delete_alert_channel(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let res = sqlx::query("DELETE FROM alert_channels WHERE id = $1").bind(id).execute(p).await?;
            Ok(res.rows_affected() > 0)
        })
    }

    /// Devices that may need a down alert (watched, offline, none sent yet,
    /// seen at least once) or whose down alert is pending an up alert.
    pub async fn watch_states(&self) -> sqlx::Result<Vec<WatchState>> {
        with_pool!(self, p => {
            sqlx::query_as(
                "SELECT id, watched, online, down_alerted, alert_grace_minutes, offline_since, last_seen \
                 FROM devices WHERE down_alerted \
                 OR (watched AND NOT online AND last_seen IS NOT NULL) ORDER BY id",
            )
            .fetch_all(p)
            .await
        })
    }

    /// Records that a down alert is being sent. `false` if the device came
    /// back or was unwatched meanwhile (or the alert was already sent).
    pub async fn claim_down_alert(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let res = sqlx::query(
                "UPDATE devices SET down_alerted = TRUE \
                 WHERE id = $1 AND watched AND NOT online AND NOT down_alerted",
            )
            .bind(id)
            .execute(p)
            .await?;
            Ok(res.rows_affected() > 0)
        })
    }

    /// Clears a sent down alert once the device is back online (or no longer
    /// watched). `false` if there was nothing to clear.
    pub async fn clear_down_alert(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let res = sqlx::query(
                "UPDATE devices SET down_alerted = FALSE \
                 WHERE id = $1 AND down_alerted AND (online OR NOT watched)",
            )
            .bind(id)
            .execute(p)
            .await?;
            Ok(res.rows_affected() > 0)
        })
    }
}
