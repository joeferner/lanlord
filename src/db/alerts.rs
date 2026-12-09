//! Alert channels and the alert state of watched devices.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{BeginWrite, Db, Device, with_pool};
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
    /// Alerts about integrations lanlord cannot reach (Z-Wave JS UI).
    pub integrations: bool,
    /// `true`: only devices that `scope` includes get alerts here; `false`:
    /// every device. Devices it excludes get none either way.
    pub devices_only: bool,
    /// The channel's device list (loaded separately).
    #[sqlx(skip)]
    pub scope: Vec<ScopeEntry>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// What an entry in a channel's device list names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    /// Devices with this tag.
    Tag,
    /// Devices in this location.
    Location,
    /// This device.
    Device,
}

/// A tag, location or device in a channel's device list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeEntry {
    pub kind: ScopeKind,
    pub id: i64,
    /// `true`: devices it matches get no alerts from the channel.
    pub exclude: bool,
    /// The tag's or location's name, or the device's name or IP (when
    /// loaded; `None` when stored or if the device has neither).
    pub name: Option<String>,
}

impl ScopeEntry {
    fn matches(&self, d: &Device) -> bool {
        match self.kind {
            ScopeKind::Device => d.id == self.id,
            ScopeKind::Location => d.location_id == Some(self.id),
            // Devices carry their tags by name; names are unique ignoring case.
            ScopeKind::Tag => self
                .name
                .as_deref()
                .is_some_and(|n| d.tags.iter().any(|t| t.eq_ignore_ascii_case(n))),
        }
    }
}

impl AlertChannelRow {
    /// Whether alerts about `d` go to this channel (by its device list only;
    /// the caller checks `enabled` and the alert type).
    pub fn takes_device(&self, d: &Device) -> bool {
        if self.scope.iter().any(|e| e.exclude && e.matches(d)) {
            return false;
        }
        !self.devices_only || self.scope.iter().any(|e| !e.exclude && e.matches(d))
    }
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
    pub integrations: bool,
    pub devices_only: bool,
    /// The device list; names are ignored.
    pub scope: Vec<ScopeEntry>,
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
            integrations: c.integrations,
            devices_only: c.devices_only,
            scope: c.scope.clone(),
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
             ca_cert, body_template, email, devices_only, integrations FROM alert_channels ",
            $rest
        )
    };
}

/// Writes channel `$id`'s device list inside transaction `$tx`, replacing
/// what is there. A macro so it works with either backend's transaction.
macro_rules! set_scope {
    ($tx:expr, $id:expr, $scope:expr) => {{
        sqlx::query("DELETE FROM alert_channel_scope WHERE channel_id = $1")
            .bind($id)
            .execute(&mut *$tx)
            .await?;
        for e in $scope {
            let id_of = |k| (e.kind == k).then_some(e.id);
            sqlx::query(
                "INSERT INTO alert_channel_scope (channel_id, exclude, tag_id, location_id, device_id) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .bind($id)
            .bind(e.exclude)
            .bind(id_of(ScopeKind::Tag))
            .bind(id_of(ScopeKind::Location))
            .bind(id_of(ScopeKind::Device))
            .execute(&mut *$tx)
            .await?;
        }
    }};
}

/// A stored row of a device list, with what it names.
#[derive(sqlx::FromRow)]
struct ScopeRow {
    channel_id: i64,
    exclude: bool,
    tag_id: Option<i64>,
    location_id: Option<i64>,
    device_id: Option<i64>,
    name: Option<String>,
}

impl ScopeRow {
    fn entry(self) -> Option<ScopeEntry> {
        let (kind, id) = match (self.tag_id, self.location_id, self.device_id) {
            (Some(id), None, None) => (ScopeKind::Tag, id),
            (None, Some(id), None) => (ScopeKind::Location, id),
            (None, None, Some(id)) => (ScopeKind::Device, id),
            _ => return None, // the CHECK constraint rules this out
        };
        Some(ScopeEntry {
            kind,
            id,
            exclude: self.exclude,
            name: self.name,
        })
    }
}

impl Db {
    pub async fn list_alert_channels(&self) -> sqlx::Result<Vec<AlertChannelRow>> {
        let mut rows: Vec<AlertChannelRow> = with_pool!(self, p => {
            sqlx::query_as(select_channels!("ORDER BY id")).fetch_all(p).await?
        });
        self.load_scopes(&mut rows).await?;
        Ok(rows)
    }

    pub async fn get_alert_channel(&self, id: i64) -> sqlx::Result<Option<AlertChannelRow>> {
        let row: Option<AlertChannelRow> = with_pool!(self, p => {
            sqlx::query_as(select_channels!("WHERE id = $1"))
                .bind(id)
                .fetch_optional(p)
                .await?
        });
        let mut rows: Vec<_> = row.into_iter().collect();
        self.load_scopes(&mut rows).await?;
        Ok(rows.pop())
    }

    /// Fills in the device lists of these channels.
    async fn load_scopes(&self, rows: &mut [AlertChannelRow]) -> sqlx::Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let scope: Vec<ScopeRow> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT s.channel_id, s.exclude, s.tag_id, s.location_id, s.device_id, \
                 COALESCE(t.name, l.name, d.name, d.ip) AS name \
                 FROM alert_channel_scope s \
                 LEFT JOIN tags t ON t.id = s.tag_id \
                 LEFT JOIN locations l ON l.id = s.location_id \
                 LEFT JOIN devices d ON d.id = s.device_id \
                 ORDER BY s.channel_id, s.exclude, s.tag_id IS NULL, s.location_id IS NULL, \
                 LOWER(COALESCE(t.name, l.name, d.name, d.ip, ''))",
            )
            .fetch_all(p)
            .await?
        });
        let mut by_channel: HashMap<i64, Vec<ScopeEntry>> = HashMap::new();
        for r in scope {
            let channel = r.channel_id;
            if let Some(e) = r.entry() {
                by_channel.entry(channel).or_default().push(e);
            }
        }
        for row in rows {
            row.scope = by_channel.remove(&row.id).unwrap_or_default();
        }
        Ok(())
    }

    pub async fn create_alert_channel(
        &self,
        f: &AlertChannelFields,
    ) -> sqlx::Result<AlertChannelRow> {
        let now = Utc::now();
        let id: i64 = with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO alert_channels (name, kind, enabled, url, topic, token, new_devices, \
                 watched_devices, created_at, updated_at, dhcp_servers, ip_changes, open_ports, headers, \
                 tls_verify, ca_cert, body_template, email, devices_only, integrations) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10, $11, $12, $13, $14, $15, $16, \
                 $17, $18, $19) \
                 RETURNING id",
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
            .bind(f.devices_only)
            .bind(f.integrations)
            .fetch_one(&mut *tx)
            .await?;
            set_scope!(tx, id, &f.scope);
            tx.commit().await?;
            id
        });
        self.get_alert_channel(id)
            .await?
            .ok_or(sqlx::Error::RowNotFound)
    }

    /// Returns `None` if the channel does not exist.
    pub async fn update_alert_channel(
        &self,
        id: i64,
        f: &AlertChannelFields,
    ) -> sqlx::Result<Option<AlertChannelRow>> {
        let now = Utc::now();
        let found = with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let res = sqlx::query(
                "UPDATE alert_channels SET name = $1, kind = $2, enabled = $3, url = $4, topic = $5, \
                 token = $6, new_devices = $7, watched_devices = $8, updated_at = $9, dhcp_servers = $11, \
                 ip_changes = $12, open_ports = $13, headers = $14, tls_verify = $15, ca_cert = $16, \
                 body_template = $17, email = $18, devices_only = $19, integrations = $20 \
                 WHERE id = $10",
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
            .bind(f.devices_only)
            .bind(f.integrations)
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() > 0 {
                set_scope!(tx, id, &f.scope);
            }
            tx.commit().await?;
            res.rows_affected() > 0
        });
        if !found {
            return Ok(None);
        }
        self.get_alert_channel(id).await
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
