use std::{path::PathBuf, sync::Arc};

use anyhow::Context;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use lanlord::{
    alerts::Alerter,
    api::{self, AppState},
    auth::Auth,
    config::Config,
    db::Db,
    live::Live,
    mdns::Mdns,
    metrics::Metrics,
    oui::Oui,
    router,
    scan::{Discovery, Scanner},
    ssdp::Ssdp,
    web,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Optional TOML config file.
    #[arg(long, short, env = "LANLORD_CONFIG", global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (default).
    Serve,
    /// Print the OpenAPI spec as JSON (used to generate the frontend client).
    Openapi,
    /// Forget mDNS and UPnP records that versions before the ARP fix stored
    /// under the wrong device after addresses changed. Lists them unless
    /// `--apply` is given.
    ForgetMisattributed {
        /// When the fixed version started, e.g. `2026-12-03T15:00:00Z`; it
        /// must have run for an hour since.
        #[arg(long)]
        since: chrono::DateTime<chrono::Utc>,
        /// Delete the records (and recompute names taken from them).
        #[arg(long)]
        apply: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command.unwrap_or(Command::Serve) {
        Command::Openapi => {
            println!("{}", api::openapi().to_pretty_json()?);
            Ok(())
        }
        Command::Serve => serve(Config::load(cli.config.as_deref())?).await,
        Command::ForgetMisattributed { since, apply } => {
            forget_misattributed(Config::load(cli.config.as_deref())?, since, apply).await
        }
    }
}

async fn forget_misattributed(
    config: Config,
    since: chrono::DateTime<chrono::Utc>,
    apply: bool,
) -> anyhow::Result<()> {
    use lanlord::db::cleanup::SETTLE;

    let now = chrono::Utc::now();
    anyhow::ensure!(
        since <= now - SETTLE,
        "the fixed version must have run for {} minutes since {since}: devices first need \
         time to announce their records again",
        SETTLE.num_minutes()
    );
    let password = Some(config.database_password.expose()).filter(|p| !p.is_empty());
    let db = Db::connect(&config.database_url, password).await?;
    let rows = db.find_misattributed(since, now).await?;
    for m in &rows {
        println!(
            "{:>5}  {:<28}  {}  {}  (last seen {}; {})",
            m.device_id,
            m.device_name.as_deref().unwrap_or("-"),
            m.row.mac,
            m.row.record,
            m.row.last_seen.format("%Y-%m-%d %H:%M"),
            m.reason,
        );
    }
    if rows.is_empty() {
        println!("Nothing to forget.");
    } else if apply {
        db.forget_misattributed(&rows).await?;
        println!("Forgot {} records.", rows.len());
    } else {
        println!(
            "{} records would be forgotten; run again with --apply.",
            rows.len()
        );
    }
    Ok(())
}

async fn serve(config: Config) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "lanlord=info,tower_http=info".into()),
        )
        .init();

    if config.auth.mode == lanlord::config::AuthMode::None {
        tracing::warn!("auth mode is `none`: anyone who can reach the server can change it");
    }

    let oui = Arc::new(Oui::load(config.oui.path.as_deref())?);
    tracing::info!("{} MAC vendor prefixes loaded", oui.len());

    let password = Some(config.database_password.expose()).filter(|p| !p.is_empty());
    let db = Db::connect(&config.database_url, password).await?;
    let live = Live::new();
    let metrics = Metrics::new();
    let alerter = Alerter::start(db.clone(), oui.clone(), metrics.clone());
    let router = router::from_config(&config.router)?;
    if let Some(r) = &router {
        tracing::info!("router integration: {}", r.kind());
    }
    let discovery = Discovery {
        ssdp: Ssdp::start(
            db.clone(),
            config.scan.clone(),
            live.clone(),
            metrics.clone(),
        ),
        mdns: Mdns::start(
            db.clone(),
            config.scan.clone(),
            live.clone(),
            metrics.clone(),
        ),
    };
    lanlord::dhcp::start(
        db.clone(),
        config.scan.clone(),
        live.clone(),
        metrics.clone(),
    );
    let scanner = Scanner::start(
        db.clone(),
        config.scan.clone(),
        router,
        discovery,
        live.clone(),
        metrics.clone(),
        alerter.clone(),
    );
    lanlord::retention::start(db.clone(), live.clone());
    let auth = Auth::new(&config.auth, db.clone())?;
    auth.start_pruning();
    let app = web::router(AppState {
        db,
        scanner,
        oui,
        live: live.clone(),
        metrics,
        auth,
        alerter,
    });

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    tracing::info!("listening on http://{}", config.listen);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            // Close live-update streams, or shutdown waits for browsers to leave.
            live.shutdown();
        })
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
    tracing::info!("shutting down");
}
