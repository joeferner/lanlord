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
    health::{self, Health},
    live::Live,
    mdns::Mdns,
    metrics::Metrics,
    oui::Oui,
    presence::Presence,
    probe::{
        Probe, Prober, Unavailable, dns::DnsProbe, netbios::NetbiosProbe, nmap::NmapProbe,
        snmp::SnmpProbe,
    },
    router,
    scan::{Discovery, Scanner, Source},
    ssdp::Ssdp,
    wake::Waker,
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
    }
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
    if config.auth.mode == lanlord::config::AuthMode::Proxy {
        let proxies: Vec<_> = config
            .auth
            .proxy
            .trusted_proxies
            .iter()
            .map(ToString::to_string)
            .collect();
        tracing::info!(
            "auth mode is `proxy`: trusting {} from {}",
            config.auth.proxy.user_header,
            proxies.join(", ")
        );
    }

    let oui = Arc::new(Oui::load(config.oui.path.as_deref())?);
    tracing::info!("{} MAC vendor prefixes loaded", oui.len());

    let password = Some(config.database_password.expose()).filter(|p| !p.is_empty());
    let db = Db::connect(&config.database_url, password).await?;
    oui.set_overrides(&db.settings().await?.vendor_overrides);
    let live = Live::new();
    let metrics = Metrics::new();
    let health = start_checks(&config).await;
    let source = source(&config);
    // A fake network has a fake router or none, and nothing else may go out
    // on the real network.
    let fake = !matches!(source, Source::Arp);
    let router = match &source {
        Source::Arp => router::from_config(&config.router)?,
        #[cfg(feature = "fake-network")]
        Source::Fake(f) => config.fake_network.router.then(|| f.router()),
    };
    if let Some(r) = &router {
        tracing::info!("router integration: {}", r.kind());
    }
    // Probes go out on the network like sweeps do: off along with scanning.
    let prober = if config.scan.enabled && !fake {
        let probes = probes(&config).await;
        Prober::start_with(
            db.clone(),
            probes,
            live.clone(),
            metrics.clone(),
            lanlord::probe::Options::network(config.scan.clone()),
        )
    } else {
        Prober::disabled()
    };
    for c in prober.checks(&db.settings().await?) {
        health.put(c);
    }
    // New-device alerts wait for the device's first probes.
    let alerter = Alerter::start(
        db.clone(),
        oui.clone(),
        metrics.clone(),
        prober.clone(),
        &config.public_url,
    );
    let presence = if fake {
        Presence::disabled()
    } else {
        Presence::start(
            db.clone(),
            config.scan.clone(),
            live.clone(),
            metrics.clone(),
            alerter.clone(),
            prober.clone(),
        )
    };
    let discovery = if fake {
        Discovery::disabled()
    } else {
        Discovery {
            ssdp: Ssdp::start(
                db.clone(),
                config.scan.clone(),
                live.clone(),
                metrics.clone(),
                presence.clone(),
                health.clone(),
            ),
            mdns: Mdns::start(
                db.clone(),
                config.scan.clone(),
                live.clone(),
                metrics.clone(),
                presence.clone(),
                health.clone(),
            ),
        }
    };
    if !fake {
        lanlord::dhcp::start(
            db.clone(),
            config.scan.clone(),
            live.clone(),
            metrics.clone(),
            presence.clone(),
            alerter.clone(),
            health.clone(),
        );
    }
    let scanner = Scanner::start(
        db.clone(),
        config.scan.clone(),
        source.clone(),
        router,
        discovery,
        live.clone(),
        metrics.clone(),
        alerter.clone(),
        prober.clone(),
        presence,
        health.clone(),
    );
    health.log_summary_when_ready(health::SUMMARY_WAIT);
    lanlord::retention::start(db.clone(), live.clone());
    let mqtt = lanlord::mqtt::Mqtt::start(&config.mqtt, db.clone(), oui.clone(), live.clone())?;
    // A fake network has no Z-Wave either.
    if !fake {
        lanlord::zwave::start(
            &config.zwave,
            db.clone(),
            live.clone(),
            alerter.clone(),
            health.clone(),
        );
    }
    let auth = Auth::new(&config.auth, db.clone())?;
    auth.start_pruning();
    let base = config.base_path()?;
    let app = web::router_with_base(
        AppState {
            db,
            scanner: scanner.clone(),
            oui,
            live: live.clone(),
            metrics,
            auth,
            alerter,
            prober,
            health,
            waker: Waker::new(config.scan.clone()),
            mqtt: mqtt.clone(),
        },
        &base,
    );

    #[cfg(feature = "fake-network")]
    let app = match &source {
        Source::Fake(f) => app.merge(f.routes(scanner)),
        Source::Arp => app,
    };
    #[cfg(not(feature = "fake-network"))]
    let _ = scanner;
    if !base.as_str().is_empty() {
        tracing::info!("serving under {}/ as well as at the root", base.as_str());
    }
    let app = lanlord::base_path::serve_under(base, app);

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    tracing::info!("listening on http://{}", config.listen);
    // The peer address decides whether auth mode `proxy` trusts the headers.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        // Close live-update streams, or shutdown waits for browsers to leave.
        live.shutdown();
    })
    .await?;
    // Tell MQTT subscribers that lanlord is going away.
    mqtt.wait_stopped(std::time::Duration::from_secs(3)).await;
    Ok(())
}

/// Where sweeps find hosts: the real network, or a fake one for UI tests.
fn source(config: &Config) -> Source {
    #[cfg(feature = "fake-network")]
    if config.fake_network.enabled {
        return Source::Fake(lanlord::fake::FakeNetwork::new());
    }
    let _ = config;
    Source::Arp
}

/// The active probes. Ones that cannot run are listed as [`Unavailable`],
/// so the settings page can say why.
/// The system checks, in the order they are shown, with the ones that can
/// be answered at once: raw-socket permission and the network interface.
/// The other parts report as they start.
async fn start_checks(config: &Config) -> Health {
    let health = Health::new();
    for (name, label) in [
        ("raw_sockets", "Raw-socket permission"),
        ("interface", "Network interface"),
        ("arp", "ARP sweep and passive ARP"),
        ("dhcp", "DHCP capture"),
        ("mdns", "mDNS listener"),
        ("ssdp", "SSDP listener"),
    ] {
        health.expect(name, label);
    }
    match health::check_raw_sockets() {
        Ok(()) => health.ok("raw_sockets", "raw packet sockets can be opened"),
        Err(why) => health.failed("raw_sockets", why),
    }
    let cfg = config.scan.clone();
    match tokio::task::spawn_blocking(move || lanlord::scan::net::Target::resolve(&cfg)).await {
        Ok(Ok(t)) => health.ok("interface", lanlord::scan::describe_target(&t)),
        Ok(Err(err)) => health.failed("interface", format!("{err:#}")),
        Err(err) => health.failed("interface", err.to_string()),
    }
    health
}

async fn probes(config: &Config) -> Vec<Arc<dyn Probe>> {
    let off = |name| format!("turned off in the configuration ({name}.enabled = false)");
    let snmp: Arc<dyn Probe> = if config.snmp.enabled {
        Arc::new(SnmpProbe::new(config.snmp.community.expose()))
    } else {
        Arc::new(Unavailable::off("snmp", off("snmp")))
    };
    let nmap: Arc<dyn Probe> = if config.nmap.enabled {
        match NmapProbe::detect(&config.nmap.path).await {
            Ok(probe) => Arc::new(probe),
            Err(why) => Arc::new(Unavailable::new("nmap", why)),
        }
    } else {
        Arc::new(Unavailable::off("nmap", off("nmap")))
    };
    // Quickest first: DNS asks the resolver, NetBIOS and SNMP are done in
    // seconds, nmap takes up to minutes.
    vec![
        Arc::new(DnsProbe),
        Arc::new(NetbiosProbe::default()),
        snmp,
        nmap,
    ]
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
