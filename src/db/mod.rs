//! Database access.
//!
//! The app supports SQLite (development, small installs) and Postgres. Each
//! query is written once in portable SQL with `$n` placeholders and run against
//! whichever pool is configured through [`with_pool!`], which compiles the
//! query code once per backend so both use their native types (`BOOLEAN`,
//! `TIMESTAMPTZ` on Postgres).

mod addresses;
mod alerts;
mod api_tokens;
mod devices;
mod dhcp;
mod dhcp_servers;
mod events;
mod evidence;
mod ignore;
mod locations;
mod mdns;
mod merge_rules;
mod merge_suggest;
mod presence;
mod probes;
mod router;
mod router_details;
mod sessions;
mod settings;
mod tags;
mod upnp;
mod zwave;

use std::str::FromStr;

use anyhow::Context;
use sqlx::{
    PgPool, SqlitePool,
    postgres::{PgConnectOptions, PgPoolOptions},
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

pub use addresses::{AddressHolder, Reservation};
pub use alerts::{
    AlertChannelFields, AlertChannelRow, ScopeEntry, ScopeKind, StoredEmail, StoredHeaders,
    WatchState,
};
pub use api_tokens::{ApiTokenRow, NewApiToken};
pub use devices::{BulkDeleted, BulkDeviceChanges, BulkUpdated, Device, DeviceChanges, NewDevice};
pub use dhcp::DhcpClient;
pub use dhcp_servers::{DhcpServer, DhcpServerSeen};
pub use events::{DeviceEvent, EventFilter, EventKind, PortOpened, StaticIpChange};
pub use evidence::{COUNTED_TABLES, EvidencePruned};
pub use locations::Location;
pub use mdns::{MdnsDetails, MdnsHost, MdnsService, MdnsServiceSeen};
pub use presence::{SeenHost, SightingOutcome, SweepOutcome};
pub use probes::{OpenPort, ProbeDetail, ProbeFields, ProbeResult};
pub use router::{NAME_SOURCES, RouterOutcome};
pub use router_details::{RouterClientInfo, RouterDetails, RouterNodeInfo};
pub use sessions::Session;
pub use settings::Settings;
pub use tags::Tag;
pub use upnp::{UpnpDevice, UpnpFetch, UpnpSeen};
pub use zwave::{
    NodeStatus, ZwaveChange, ZwaveNode, ZwaveNodeInfo, ZwaveSync, home_id_hex as zwave_home_id_hex,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Sqlite,
    Postgres,
}

#[derive(Clone)]
enum Pool {
    Sqlite(SqlitePool),
    Postgres(PgPool),
}

/// Runs `$body` with `$pool` bound to the concrete pool. The body is compiled
/// once for each backend.
macro_rules! with_pool {
    ($db:expr, $pool:ident => $body:expr) => {
        match &$db.pool {
            $crate::db::Pool::Sqlite($pool) => $body,
            $crate::db::Pool::Postgres($pool) => $body,
        }
    };
}
use with_pool;

/// Text from the network (names, banners, descriptions) as both backends
/// can store it. Postgres rejects text with a NUL character, and the error
/// fails the whole write: one device sending a host name with a stray NUL
/// would lose a router poll or a sweep's names for every device. NULs are
/// dropped on SQLite too, so both store the same text.
pub(crate) fn text(s: &str) -> std::borrow::Cow<'_, str> {
    if s.contains('\0') {
        s.replace('\0', "").into()
    } else {
        s.into()
    }
}

/// [`text`] for an optional value.
pub(crate) fn opt_text(s: Option<&str>) -> Option<std::borrow::Cow<'_, str>> {
    s.map(text)
}

/// Begins a transaction that writes. On SQLite it takes the write lock at
/// once (`BEGIN IMMEDIATE`), waiting for other writers (busy timeout). A
/// plain `BEGIN` takes it at the first write, and if another connection wrote
/// after this transaction's first read, that write fails at once with
/// "database is locked" instead of waiting. Postgres locks rows as it goes.
trait BeginWrite {
    type Db: sqlx::Database;
    async fn begin_write(&self) -> sqlx::Result<sqlx::Transaction<'static, Self::Db>>;
}

impl BeginWrite for SqlitePool {
    type Db = sqlx::Sqlite;
    async fn begin_write(&self) -> sqlx::Result<sqlx::Transaction<'static, sqlx::Sqlite>> {
        self.begin_with("BEGIN IMMEDIATE").await
    }
}

impl BeginWrite for PgPool {
    type Db = sqlx::Postgres;
    async fn begin_write(&self) -> sqlx::Result<sqlx::Transaction<'static, sqlx::Postgres>> {
        self.begin().await
    }
}

#[derive(Clone)]
pub struct Db {
    pool: Pool,
}

impl Db {
    /// Connects and runs pending migrations. `password`, when given, is the
    /// Postgres password: it overrides one in the URL, and is ignored with a
    /// warning for SQLite.
    pub async fn connect(url: &str, password: Option<&str>) -> anyhow::Result<Self> {
        Self::connect_with_password(url, password, 10).await
    }

    pub async fn connect_with(url: &str, max_connections: u32) -> anyhow::Result<Self> {
        Self::connect_with_password(url, None, max_connections).await
    }

    /// Like [`Db::connect`] with a pool size. Neither the URL nor the password
    /// goes into logs or error messages.
    pub async fn connect_with_password(
        url: &str,
        password: Option<&str>,
        max_connections: u32,
    ) -> anyhow::Result<Self> {
        let pool = if url.starts_with("sqlite:") {
            if password.is_some() {
                tracing::warn!("database_password is set but the database is SQLite; ignoring it");
            }
            let options = SqliteConnectOptions::from_str(url)
                .context("invalid SQLite URL")?
                // WAL lets the UI read while the scanner writes (ignored for :memory:).
                .journal_mode(SqliteJournalMode::Wal)
                .foreign_keys(true);
            let pool = SqlitePoolOptions::new()
                .max_connections(max_connections)
                .connect_with(options)
                .await
                .context("cannot open the SQLite database")?;
            sqlx::migrate!("./migrations/sqlite").run(&pool).await?;
            Pool::Sqlite(pool)
        } else if url.starts_with("postgres:") || url.starts_with("postgresql:") {
            let mut options = PgConnectOptions::from_str(url).context("invalid Postgres URL")?;
            if let Some(password) = password {
                // Sent to the server as is, so it needs no URL escaping.
                options = options.password(password);
            }
            let pool = PgPoolOptions::new()
                .max_connections(max_connections)
                .connect_with(options)
                .await
                .context("cannot connect to Postgres")?;
            sqlx::migrate!("./migrations/postgres").run(&pool).await?;
            Pool::Postgres(pool)
        } else {
            anyhow::bail!("unsupported database URL (expected sqlite:// or postgres://)");
        };
        let db = Self { pool };
        tracing::info!(backend = ?db.backend(), "database ready");
        Ok(db)
    }

    pub fn backend(&self) -> Backend {
        match self.pool {
            Pool::Sqlite(_) => Backend::Sqlite,
            Pool::Postgres(_) => Backend::Postgres,
        }
    }

    pub async fn ping(&self) -> sqlx::Result<()> {
        with_pool!(self, p => sqlx::query("SELECT 1").execute(p).await.map(|_| ()))
    }

    /// Deletes all rows. Only for tests that share a Postgres database.
    #[doc(hidden)]
    pub async fn reset_for_tests(&self) -> sqlx::Result<()> {
        with_pool!(self, p => {
            for sql in [
                "DELETE FROM alert_channel_scope",
                "DELETE FROM merge_dismissals",
                "DELETE FROM merge_rules",
                "DELETE FROM device_events",
                "DELETE FROM probe_results",
                "DELETE FROM device_tags",
                "DELETE FROM mac_names",
                "DELETE FROM upnp_devices",
                "DELETE FROM mdns_hosts",
                "DELETE FROM mdns_services",
                "DELETE FROM router_clients",
                "DELETE FROM router_nodes",
                "DELETE FROM zwave_nodes",
                "DELETE FROM dhcp_clients",
                "DELETE FROM dhcp_server_clients",
                "DELETE FROM dhcp_servers",
                "DELETE FROM tags",
                "DELETE FROM device_macs",
                "DELETE FROM device_ips",
                "DELETE FROM devices",
                "DELETE FROM locations",
                "DELETE FROM settings",
                "DELETE FROM sessions",
                "DELETE FROM api_tokens",
                "DELETE FROM alert_channels",
            ] {
                sqlx::query(sql).execute(p).await?;
            }
            Ok(())
        })
    }
}
