//! Alerts end to end: the alert logic and the channels API, sending to a fake
//! ntfy/Gotify server on localhost.

use std::sync::{Arc, LazyLock, Mutex};

use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, Request, StatusCode, Uri, header},
};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use lanlord::{
    alerts::{Alerter, DhcpServerAlert, Dispatcher, EventWatch},
    api::AppState,
    auth::Auth,
    db::{
        AlertChannelFields, Db, DeviceChanges, NewDevice, OpenPort, ProbeFields, ScopeEntry,
        ScopeKind, SeenHost,
    },
    device_type::DeviceType,
    live::Live,
    metrics::Metrics,
    oui::Oui,
    scan::Scanner,
    web,
};

static OUI: LazyLock<Arc<Oui>> = LazyLock::new(|| Arc::new(Oui::bundled()));

async fn db() -> Db {
    match std::env::var("LANLORD_TEST_DATABASE_URL") {
        Ok(url) => {
            let db = Db::connect_with(&url, 2).await.unwrap();
            db.reset_for_tests().await.unwrap();
            db
        }
        Err(_) => Db::connect_with("sqlite::memory:", 1).await.unwrap(),
    }
}

/// A request the fake notification server received.
#[derive(Debug, Clone)]
struct Received {
    path: String,
    auth: Option<String>,
    gotify_key: Option<String>,
    headers: HeaderMap,
    body: Value,
    /// The body as sent.
    raw: Bytes,
}

/// A notification server that records what it gets. Paths containing
/// `fail` answer 500.
struct FakeServer {
    url: String,
    received: Arc<Mutex<Vec<Received>>>,
}

impl FakeServer {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (app, received) = Self::app();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, received }
    }

    /// The same server over HTTPS, with a certificate for `localhost` issued
    /// by a CA of its own. Also returns that CA's certificate (PEM).
    async fn start_tls() -> (Self, String) {
        let (config, ca) = tls_config();
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://localhost:{}", tcp.local_addr().unwrap().port());
        let listener = TlsListener {
            tcp,
            acceptor: tokio_rustls::TlsAcceptor::from(config),
        };
        let (app, received) = Self::app();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        (Self { url, received }, ca)
    }

    fn app() -> (Router, Arc<Mutex<Vec<Received>>>) {
        let received = Arc::new(Mutex::new(Vec::new()));
        let log = received.clone();
        let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap, body: Bytes| {
            let log = log.clone();
            async move {
                let header = |name: &str| {
                    headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                };
                log.lock().unwrap().push(Received {
                    path: uri.path().to_string(),
                    auth: header("authorization"),
                    gotify_key: header("x-gotify-key"),
                    headers: headers.clone(),
                    body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                    raw: body.clone(),
                });
                if uri.path().contains("fail") {
                    (StatusCode::INTERNAL_SERVER_ERROR, "boom")
                } else {
                    (StatusCode::OK, "{}")
                }
            }
        });
        (app, received)
    }

    /// The requests received since the last call.
    fn take(&self) -> Vec<Received> {
        std::mem::take(&mut *self.received.lock().unwrap())
    }
}

/// A TLS server configuration with a certificate for `localhost` issued by
/// a CA of its own, and that CA's certificate (PEM).
fn tls_config() -> (Arc<tokio_rustls::rustls::ServerConfig>, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    (Arc::new(config), ca.pem())
}

/// Accepts TLS connections; failed handshakes (a client rejecting the
/// certificate) are skipped.
struct TlsListener {
    tcp: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((tcp, addr)) = self.tcp.accept().await else {
                continue;
            };
            if let Ok(tls) = self.acceptor.accept(tcp).await {
                return (tls, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

fn ntfy(url: &str) -> AlertChannelFields {
    AlertChannelFields {
        name: "ntfy".into(),
        kind: "ntfy".into(),
        enabled: true,
        url: url.into(),
        topic: Some("lan".into()),
        token: Some("tk_secret".into()),
        headers: vec![],
        tls_verify: true,
        ca_cert: None,
        body_template: None,
        email: None,
        new_devices: true,
        watched_devices: false,
        dhcp_servers: false,
        ip_changes: false,
        open_ports: false,
        integrations: true,
        devices_only: false,
        scope: vec![],
    }
}

fn gotify(url: &str) -> AlertChannelFields {
    AlertChannelFields {
        name: "gotify".into(),
        kind: "gotify".into(),
        enabled: true,
        url: format!("{url}/gotify/"),
        topic: None,
        token: Some("app-token".into()),
        headers: vec![],
        tls_verify: true,
        ca_cert: None,
        body_template: None,
        email: None,
        new_devices: false,
        watched_devices: true,
        dhcp_servers: true,
        ip_changes: true,
        open_ports: true,
        integrations: true,
        devices_only: false,
        scope: vec![],
    }
}

fn webhook(url: &str) -> AlertChannelFields {
    AlertChannelFields {
        name: "hook".into(),
        kind: "webhook".into(),
        url: format!("{url}/api/webhook/abc/"),
        topic: None,
        token: Some("s3cret".into()),
        new_devices: true,
        watched_devices: true,
        dhcp_servers: true,
        ip_changes: true,
        open_ports: true,
        ..ntfy(url)
    }
}

fn host(mac: &str, ip: &str) -> SeenHost {
    SeenHost {
        mac: mac.into(),
        ip: ip.into(),
    }
}

#[tokio::test]
async fn new_device_alerts() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&ntfy(&server.url)).await.unwrap();
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    let t0 = Utc::now();

    // One vendor MAC (Apple), one random MAC.
    let out = db
        .apply_sweep(
            &[
                host("00:03:93:00:00:01", "10.0.0.2"),
                host("da:00:00:00:00:02", "10.0.0.3"),
            ],
            t0,
            3,
        )
        .await
        .unwrap();
    d.new_devices(&out.new_device_ids).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 2, "only the ntfy channel takes new devices");
    let first = &got[0];
    assert_eq!(first.path, "/");
    assert_eq!(first.auth.as_deref(), Some("Bearer tk_secret"));
    assert_eq!(first.body["topic"], "lan");
    assert_eq!(first.body["priority"], 3);
    let title = first.body["title"].as_str().unwrap();
    assert!(title.starts_with("New device: Apple"), "{title}");
    let message = first.body["message"].as_str().unwrap();
    assert!(message.contains("IP: 10.0.0.2"), "{message}");
    // Lines arrive as real line breaks, not a literal `\n` (cf. NetAlertX #1878).
    assert!(message.lines().count() > 1, "{message:?}");
    assert!(!message.contains("\\n"), "{message:?}");
    assert!(
        got[1].body["message"]
            .as_str()
            .unwrap()
            .contains("random/private"),
        "{:?}",
        got[1].body
    );

    // Random MACs can be ignored.
    let mut settings = db.settings().await.unwrap();
    settings.alert_ignore_random_mac = true;
    db.save_settings(&settings).await.unwrap();
    d.new_devices(&out.new_device_ids).await.unwrap();
    assert_eq!(server.take().len(), 1);

    // New-device alerts can be turned off.
    settings.alert_new_devices = false;
    db.save_settings(&settings).await.unwrap();
    d.new_devices(&out.new_device_ids).await.unwrap();
    assert!(server.take().is_empty());

    // Many at once: one summary.
    settings.alert_new_devices = true;
    db.save_settings(&settings).await.unwrap();
    let hosts: Vec<_> = (10..15)
        .map(|i| host(&format!("00:03:93:00:00:{i}"), &format!("10.0.0.{i}")))
        .collect();
    let out = db.apply_sweep(&hosts, t0, 3).await.unwrap();
    assert_eq!(out.new_device_ids.len(), 5);
    d.new_devices(&out.new_device_ids).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body["title"], "5 new devices");

    // While the alert waited: one device was marked known, one named by
    // the user, and one's type set; only that one is sent, with its type.
    let ids = &out.new_device_ids[..3];
    for (i, &id) in ids.iter().enumerate() {
        let dev = db.get_device(id).await.unwrap().unwrap();
        let mut c = DeviceChanges::from(&dev);
        match i {
            0 => c.known = true,
            1 => {
                c.name = Some("Kitchen plug".into());
                c.name_source = Some("user".into());
            }
            _ => c.device_type = Some(DeviceType::MediaPlayer),
        }
        db.update_device(id, c).await.unwrap();
    }
    d.new_devices(ids).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1, "{got:?}");
    let message = got[0].body["message"].as_str().unwrap();
    assert!(message.contains("Type: media player"), "{message}");
}

#[tokio::test]
async fn alerts_link_to_lanlord_and_say_where_the_device_is() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&ntfy(&server.url)).await.unwrap();
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let office = db.create_location("Office").await.unwrap();
    let switch = db
        .create_device(NewDevice {
            name: Some("Switch".into()),
            name_source: Some("user".into()),
            macs: vec!["aa:00:00:00:00:01".into()],
            known: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let dev = db
        .create_device(NewDevice {
            macs: vec!["00:03:93:00:00:01".into()],
            location_id: Some(office.id),
            connected_to_id: Some(switch.id),
            connected_port: Some("3".into()),
            comments: Some("Under the desk,\nbehind the printer".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let dhcp = DhcpServerAlert {
        ip: "10.0.0.250".into(),
        mac: None,
        client_mac: "00:03:93:00:00:01".into(),
        client_ip: Some("10.0.0.9".into()),
    };

    // Without a public URL: no links.
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    d.new_devices(&[dev.id]).await.unwrap();
    d.dhcp_server(&dhcp).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 2, "{got:?}");
    assert!(got[0].body.get("click").is_none(), "{:?}", got[0].body);
    assert!(got[0].body.get("actions").is_none(), "{:?}", got[0].body);
    assert!(got[1].body.get("extras").is_none(), "{:?}", got[1].body);
    let message = got[0].body["message"].as_str().unwrap();
    assert!(message.contains("\nLocation: Office\n"), "{message}");
    assert!(
        message.contains("\nConnected to: Switch, port 3\n"),
        "{message}"
    );
    assert!(
        message.ends_with("\nComments: Under the desk, behind the printer"),
        "{message}"
    );

    // With one (trailing slash and all): ntfy opens the device page, Gotify
    // the events of an unknown server.
    let d = d.with_public_url("https://lanlord.example.com/lan/");
    d.new_devices(&[dev.id]).await.unwrap();
    d.dhcp_server(&dhcp).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 2, "{got:?}");
    let page = format!("https://lanlord.example.com/lan/devices/{}", dev.id);
    assert_eq!(got[0].body["click"], page.as_str());
    assert_eq!(got[0].body["actions"][0]["action"], "view");
    assert_eq!(got[0].body["actions"][0]["url"], page.as_str());
    assert_eq!(
        got[1].body["extras"]["client::notification"]["click"]["url"],
        "https://lanlord.example.com/lan/events"
    );
}

#[tokio::test]
async fn unknown_dhcp_server_alert() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&ntfy(&server.url)).await.unwrap();
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    // The client is a device lanlord knows; the server is not.
    db.apply_sweep(&[host("00:03:93:00:00:01", "10.0.0.2")], Utc::now(), 3)
        .await
        .unwrap();
    d.dhcp_server(&DhcpServerAlert {
        ip: "10.0.0.50".into(),
        mac: Some("00:03:93:00:00:50".into()),
        client_mac: "00:03:93:00:00:01".into(),
        client_ip: Some("10.0.0.120".into()),
    })
    .await
    .unwrap();
    let got = server.take();
    assert_eq!(
        got.len(),
        1,
        "only the channel that takes DHCP server alerts"
    );
    assert_eq!(got[0].body["title"], "Unknown DHCP server: 10.0.0.50");
    let message = got[0].body["message"].as_str().unwrap();
    assert!(
        message.starts_with("Server: Apple, Inc. device (00:03:93:00:00:50) at 10.0.0.50\n"),
        "{message}"
    );
    assert!(
        message.contains("Gave 10.0.0.120 to Apple, Inc. device (00:03:93:00:00:01)"),
        "{message}"
    );
}

#[tokio::test]
async fn static_ip_change_alert() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&ntfy(&server.url)).await.unwrap();
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    let (nas, phone) = ("00:03:93:00:00:05", "00:03:93:00:00:07");
    let t0 = Utc::now() - Duration::minutes(5);
    let out = db
        .apply_sweep(&[host(nas, "10.0.0.5"), host(phone, "10.0.0.7")], t0, 3)
        .await
        .unwrap();
    let nas_id = out.new_device_ids[0];
    let dev = db.get_device(nas_id).await.unwrap().unwrap();
    let mut c = DeviceChanges::from(&dev);
    c.name = Some("NAS".into());
    c.name_source = Some("user".into());
    c.static_ip = true;
    c.static_ip_source = Some("user".into());
    db.update_device(nas_id, c).await.unwrap();

    let mut watch = EventWatch::default();
    d.ip_changes(&mut watch, Utc::now()).await.unwrap();

    // Both move; only the NAS has a static IP.
    db.apply_sweep(
        &[host(nas, "10.0.0.6"), host(phone, "10.0.0.8")],
        t0 + Duration::minutes(1),
        3,
    )
    .await
    .unwrap();
    d.ip_changes(&mut watch, Utc::now()).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1, "only the channel that takes IP changes");
    assert_eq!(got[0].path, "/gotify/message");
    assert_eq!(got[0].body["title"], "NAS changed IP: 10.0.0.5 → 10.0.0.6");
    let message = got[0].body["message"].as_str().unwrap();
    assert!(message.contains("IP: 10.0.0.6"), "{message}");

    // Sent once.
    d.ip_changes(&mut watch, Utc::now()).await.unwrap();
    assert!(server.take().is_empty());

    // Away and back between two checks: nothing to say.
    for (ip, min) in [("10.0.0.9", 2), ("10.0.0.6", 3)] {
        db.apply_sweep(&[host(nas, ip)], t0 + Duration::minutes(min), 3)
            .await
            .unwrap();
    }
    d.ip_changes(&mut watch, Utc::now()).await.unwrap();
    assert!(server.take().is_empty());
}

#[tokio::test]
async fn new_open_port_alert() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&ntfy(&server.url)).await.unwrap();
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    let nas = "00:03:93:00:00:05";
    let out = db
        .apply_sweep(&[host(nas, "10.0.0.5")], Utc::now(), 3)
        .await
        .unwrap();
    let id = out.new_device_ids[0];
    let dev = db.get_device(id).await.unwrap().unwrap();
    let mut c = DeviceChanges::from(&dev);
    c.name = Some("NAS".into());
    c.name_source = Some("user".into());
    db.update_device(id, c).await.unwrap();
    let ports = |list: &[(u16, &str)]| -> Result<(String, ProbeFields), String> {
        Ok((
            String::new(),
            ProbeFields {
                ports: list
                    .iter()
                    .map(|(port, service)| OpenPort {
                        port: *port,
                        protocol: "tcp".into(),
                        service: Some(service.to_string()),
                        product: None,
                    })
                    .collect(),
                ..Default::default()
            },
        ))
    };
    let record = |result: Result<(String, ProbeFields), String>| {
        let db = db.clone();
        async move {
            db.record_probe_result(id, "nmap", "10.0.0.5", &result, Utc::now())
                .await
                .unwrap();
        }
    };

    // A port that opened before lanlord started is not sent.
    record(ports(&[(22, "ssh")])).await;
    record(ports(&[(22, "ssh"), (80, "http")])).await;
    let mut watch = EventWatch::default();
    d.open_ports(&mut watch, Utc::now()).await.unwrap();
    assert!(server.take().is_empty());

    record(ports(&[
        (22, "ssh"),
        (80, "http"),
        (445, "microsoft-ds"),
        (8080, "http-proxy"),
    ]))
    .await;
    d.open_ports(&mut watch, Utc::now()).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1, "only the channel that takes open ports");
    assert_eq!(got[0].path, "/gotify/message");
    assert_eq!(got[0].body["title"], "NAS: 2 new open ports");
    let message = got[0].body["message"].as_str().unwrap();
    assert!(
        message.starts_with("445/tcp (microsoft-ds)\n8080/tcp (http-proxy)\n"),
        "{message}"
    );
    assert!(message.contains("IP: 10.0.0.5"), "{message}");

    // Sent once; closed ports are not alerted on.
    d.open_ports(&mut watch, Utc::now()).await.unwrap();
    record(ports(&[(22, "ssh")])).await;
    d.open_ports(&mut watch, Utc::now()).await.unwrap();
    assert!(server.take().is_empty());

    record(ports(&[(22, "ssh"), (80, "http")])).await;
    d.open_ports(&mut watch, Utc::now()).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body["title"], "NAS: new open port 80/tcp (http)");
}

#[tokio::test]
async fn watched_down_and_up() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&ntfy(&server.url)).await.unwrap();
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());

    let mk = |name: &str, mac: &str, watched: bool, grace: Option<u32>| NewDevice {
        name: Some(name.into()),
        name_source: Some("user".into()),
        macs: vec![mac.into()],
        watched,
        alert_grace_minutes: grace,
        known: true,
        ..Default::default()
    };
    db.create_device(mk("Printer", "aa:00:00:00:00:01", true, None))
        .await
        .unwrap();
    db.create_device(mk("NAS", "aa:00:00:00:00:02", true, Some(0)))
        .await
        .unwrap();
    db.create_device(mk("Phone", "aa:00:00:00:00:03", false, None))
        .await
        .unwrap();
    // Watched but never seen: no alert.
    db.create_device(mk("Spare", "aa:00:00:00:00:04", true, Some(0)))
        .await
        .unwrap();

    let all = [
        host("aa:00:00:00:00:01", "10.0.0.1"),
        host("aa:00:00:00:00:02", "10.0.0.2"),
        host("aa:00:00:00:00:03", "10.0.0.3"),
    ];
    let t0 = Utc::now() - Duration::hours(1);
    db.apply_sweep(&all, t0, 1).await.unwrap();
    d.check_watched(t0).await.unwrap();
    assert!(server.take().is_empty(), "all up");

    // Everything leaves; offline after 1 missed sweep, at t1.
    let t1 = t0 + Duration::minutes(5);
    db.apply_sweep(&[], t1, 1).await.unwrap();

    // NAS has a grace of 0: alert right away. Printer waits 10 minutes.
    d.check_watched(t1).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].path, "/gotify/message");
    assert_eq!(got[0].gotify_key.as_deref(), Some("app-token"));
    assert_eq!(got[0].body["title"], "NAS is down");
    assert_eq!(got[0].body["priority"], 8);
    assert!(
        got[0].body["message"]
            .as_str()
            .unwrap()
            .starts_with("Last seen 5 minutes ago."),
        "{:?}",
        got[0].body
    );

    d.check_watched(t1 + Duration::minutes(9)).await.unwrap();
    assert!(
        server.take().is_empty(),
        "printer still in its grace period"
    );
    d.check_watched(t1 + Duration::minutes(10)).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].body["title"], "Printer is down");

    // Not repeated.
    d.check_watched(t1 + Duration::minutes(30)).await.unwrap();
    assert!(server.take().is_empty());

    // Printer comes back: up alert. NAS gets unwatched: forgotten quietly.
    let nas = db
        .list_devices()
        .await
        .unwrap()
        .into_iter()
        .find(|x| x.name.as_deref() == Some("NAS"))
        .unwrap();
    let mut changes = lanlord::db::DeviceChanges::from(&nas);
    changes.watched = false;
    db.update_device(nas.id, changes.clone()).await.unwrap();
    let t2 = t1 + Duration::minutes(40);
    db.apply_sweep(&all, t2, 1).await.unwrap();
    d.check_watched(t2).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].body["title"], "Printer is back up");
    assert_eq!(got[0].body["priority"], 5);

    // NAS watched again and back online: no up alert (its down alert was forgotten).
    changes.watched = true;
    db.update_device(nas.id, changes).await.unwrap();
    d.check_watched(t2).await.unwrap();
    assert!(server.take().is_empty());

    // A short drop within the grace period sends nothing, also not when it returns.
    let t3 = t2 + Duration::minutes(5);
    db.apply_sweep(&all[1..], t3, 1).await.unwrap();
    d.check_watched(t3 + Duration::minutes(2)).await.unwrap();
    db.apply_sweep(&all, t3 + Duration::minutes(5), 1)
        .await
        .unwrap();
    d.check_watched(t3 + Duration::minutes(20)).await.unwrap();
    assert!(server.take().is_empty());
}

async fn app(db: Db) -> Router {
    web::router(AppState {
        db: db.clone(),
        scanner: Scanner::disabled(),
        oui: OUI.clone(),
        live: Live::new(),
        metrics: Metrics::new(),
        auth: Auth::none(),
        alerter: Alerter::without_task(db, OUI.clone(), Metrics::new()),
        prober: lanlord::probe::Prober::disabled(),
        health: lanlord::health::Health::new(),
        waker: lanlord::wake::Waker::to("127.0.0.1:9".parse().unwrap()),
        mqtt: lanlord::mqtt::Mqtt::disabled(),
    })
}

async fn call(app: &Router, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(v) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

#[tokio::test]
async fn channels_api() {
    let db = db().await;
    let app = app(db).await;
    let server = FakeServer::start().await;

    for body in [
        json!({"name": "x", "kind": "ntfy", "url": server.url}),
        json!({"name": "x", "kind": "ntfy", "url": server.url, "topic": "has space"}),
        json!({"name": "x", "kind": "gotify", "url": server.url}),
        json!({"name": "x", "kind": "gotify", "url": "ftp://example.com", "token": "t"}),
        json!({"name": " ", "kind": "gotify", "url": server.url, "token": "t"}),
        json!({"name": "x", "kind": "email", "url": server.url}),
    ] {
        let (s, err) = call(&app, "POST", "/api/v1/alerts/channels", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {err}");
    }

    let (s, ch) = call(
        &app,
        "POST",
        "/api/v1/alerts/channels",
        Some(json!({"name": " Phone ", "kind": "ntfy", "url": server.url, "topic": "lan"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(ch["name"], "Phone");
    assert_eq!(ch["enabled"], true);
    assert_eq!(ch["new_devices"], true);
    assert_eq!(ch["watched_devices"], true);
    assert_eq!(ch["has_token"], false);
    let id = ch["id"].as_i64().unwrap();
    let path = format!("/api/v1/alerts/channels/{id}");

    // Setting a token; it is never returned.
    let (s, ch) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"token": "tk_1", "new_devices": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["has_token"], true);
    assert_eq!(ch["new_devices"], false);
    assert!(ch.get("token").is_none());
    // Omitting it keeps it.
    let (_, ch) = call(&app, "PATCH", &path, Some(json!({"name": "Mobile"}))).await;
    assert_eq!(ch["has_token"], true);

    // Test message.
    let (s, _) = call(&app, "POST", &format!("{path}/test"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let got = server.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].auth.as_deref(), Some("Bearer tk_1"));
    assert_eq!(got[0].body["title"], "lanlord test alert");

    // Unsaved settings can be tried; nothing is stored.
    let unsaved = "/api/v1/alerts/channels/test";
    let (s, err) = call(
        &app,
        "POST",
        unsaved,
        Some(json!({"name": "New", "kind": "ntfy", "url": server.url, "topic": "other", "token": "tk_2"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let got = server.take();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].auth.as_deref(), Some("Bearer tk_2"));
    assert_eq!(got[0].body["topic"], "other");
    // Editing a channel: an omitted token is the stored one, null none.
    let edited =
        json!({"id": id, "name": "Mobile", "kind": "ntfy", "url": server.url, "topic": "lan"});
    let (s, _) = call(&app, "POST", unsaved, Some(edited.clone())).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(server.take()[0].auth.as_deref(), Some("Bearer tk_1"));
    let mut no_token = edited.clone();
    no_token["token"] = Value::Null;
    let (s, _) = call(&app, "POST", unsaved, Some(no_token)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(server.take()[0].auth, None);
    // Invalid settings, unknown channels and failing servers.
    let (s, _) = call(
        &app,
        "POST",
        unsaved,
        Some(json!({"name": "x", "kind": "ntfy", "url": server.url})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let mut unknown = edited.clone();
    unknown["id"] = json!(9999);
    let (s, _) = call(&app, "POST", unsaved, Some(unknown)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let mut failing = edited.clone();
    failing["url"] = json!(format!("{}/fail", server.url));
    let (s, _) = call(&app, "POST", unsaved, Some(failing)).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    let (_, list) = call(&app, "GET", "/api/v1/alerts/channels", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1, "nothing stored");
    server.take();

    // Failures are reported.
    let (s, _) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"url": format!("{}/fail", server.url)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, err) = call(&app, "POST", &format!("{path}/test"), None).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{err}");
    assert!(err["message"].as_str().unwrap().contains("500"), "{err}");

    // Switching to Gotify needs a token (it has one) and drops the topic.
    let (s, ch) = call(&app, "PATCH", &path, Some(json!({"kind": "gotify"}))).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["topic"], Value::Null);
    let (s, _) = call(&app, "PATCH", &path, Some(json!({"token": null}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (_, list) = call(&app, "GET", "/api/v1/alerts/channels", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (s, _) = call(&app, "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, "DELETE", &path, None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn device_grace_override() {
    let db = db().await;
    let app = app(db).await;
    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:00:00:00:00:09"], "watched": true, "alert_grace_minutes": 30})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    assert_eq!(dev["alert_grace_minutes"], 30);
    let path = format!("/api/v1/devices/{}", dev["id"]);
    let (_, dev) = call(&app, "PATCH", &path, Some(json!({"comments": "x"}))).await;
    assert_eq!(dev["alert_grace_minutes"], 30, "kept");
    let (_, dev) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"alert_grace_minutes": null})),
    )
    .await;
    assert_eq!(dev["alert_grace_minutes"], Value::Null);
    let (s, _) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"alert_grace_minutes": 10081})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// Deleting or merging a device leaves no alert hanging: a down alert is
/// followed by its "back up" alert, or closed with the device.
#[tokio::test]
async fn delete_and_merge_close_down_alerts() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    let mk = |name: &str, mac: &str, watched: bool| NewDevice {
        name: Some(name.into()),
        name_source: Some("user".into()),
        macs: vec![mac.into()],
        watched,
        alert_grace_minutes: Some(0),
        known: true,
        ..Default::default()
    };
    let phone = db
        .create_device(mk("Phone", "02:00:00:00:00:01", true))
        .await
        .unwrap();
    let laptop = db
        .create_device(mk("Laptop", "02:00:00:00:00:02", true))
        .await
        .unwrap();
    let tablet = db
        .create_device(mk("Tablet", "02:00:00:00:00:03", false))
        .await
        .unwrap();
    let nas = db
        .create_device(mk("NAS", "aa:00:00:00:00:04", true))
        .await
        .unwrap();

    // All seen, then all gone: watched ones get their down alert.
    let t0 = Utc::now() - Duration::hours(1);
    let all = [
        host("02:00:00:00:00:01", "10.0.0.1"),
        host("02:00:00:00:00:02", "10.0.0.2"),
        host("02:00:00:00:00:03", "10.0.0.3"),
        host("aa:00:00:00:00:04", "10.0.0.4"),
    ];
    db.apply_sweep(&all, t0, 1).await.unwrap();
    let t1 = t0 + Duration::minutes(5);
    db.apply_sweep(&[], t1, 1).await.unwrap();
    d.check_watched(t1).await.unwrap();
    let mut titles: Vec<String> = server
        .take()
        .iter()
        .map(|r| r.body["title"].as_str().unwrap().to_string())
        .collect();
    titles.sort();
    assert_eq!(titles, ["Laptop is down", "NAS is down", "Phone is down"]);

    // Deleting a device with an open down alert: nothing more about it.
    assert!(db.delete_device(nas.id).await.unwrap());
    d.check_watched(t1 + Duration::minutes(1)).await.unwrap();
    assert!(server.take().is_empty());

    // The phone came back under a new MAC (online), merged into the old one:
    // its down alert gets its "back up".
    let t2 = t1 + Duration::minutes(10);
    let new_phone = db
        .apply_sweep(&[host("02:00:00:00:00:11", "10.0.0.11")], t2, 1)
        .await
        .unwrap()
        .new_device_ids[0];
    db.merge_devices(phone.id, new_phone)
        .await
        .unwrap()
        .unwrap();
    d.check_watched(t2).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].body["title"], "Phone is back up");
    d.check_watched(t2 + Duration::minutes(1)).await.unwrap();
    assert!(server.take().is_empty(), "once");

    // The other way round: the down-alerted laptop merged into the tablet,
    // which is not watched. The alert is closed quietly.
    db.merge_devices(tablet.id, laptop.id)
        .await
        .unwrap()
        .unwrap();
    d.check_watched(t2 + Duration::minutes(2)).await.unwrap();
    assert!(server.take().is_empty());
    assert!(
        db.watch_states()
            .await
            .unwrap()
            .iter()
            .all(|s| !s.down_alerted)
    );
}

/// A tool that lost its database (an unmounted volume) found every device
/// new again and sent thousands of alerts. Channels live in the database,
/// so a fresh one has none: nothing can be sent until someone sets one up.
#[tokio::test]
async fn a_fresh_database_sends_nothing() {
    let db = db().await;
    let server = FakeServer::start().await;
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    let hosts: Vec<SeenHost> = (1..=40)
        .map(|i| host(&format!("aa:00:00:00:00:{i:02x}"), &format!("10.0.0.{i}")))
        .collect();
    let out = db.apply_sweep(&hosts, Utc::now(), 1).await.unwrap();
    assert_eq!(out.new_devices, 40, "every device is new again");
    d.new_devices(&out.new_device_ids).await.unwrap();
    d.check_watched(Utc::now()).await.unwrap();
    assert!(server.take().is_empty());
    assert!(db.list_alert_channels().await.unwrap().is_empty());
}

/// A name with quotes, markup, a newline or emoji (a device can call itself
/// anything) arrives in every channel exactly as written.
#[tokio::test]
async fn odd_names_arrive_as_written() {
    const ODD: &str = "Bob's \"TV\" <b>&amp; \\ {}\nline two 📺";
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&ntfy(&server.url)).await.unwrap();
    let mut g = gotify(&server.url);
    g.new_devices = true;
    db.create_alert_channel(&g).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());

    let out = db
        .apply_sweep(&[host("aa:00:00:00:00:01", "10.0.0.2")], Utc::now(), 1)
        .await
        .unwrap();
    db.apply_router(
        &[("aa:00:00:00:00:01".into(), ODD.into())],
        None,
        Utc::now(),
    )
    .await
    .unwrap();
    d.new_devices(&out.new_device_ids).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 2);
    for r in got {
        assert_eq!(r.body["title"], format!("New device: {ODD}"), "{}", r.path);
    }
}

/// A watched device that keeps dropping off (a phone that dozes) is
/// flapping: no down alert while it is, and the alert goes out once its
/// offline events age out of the window while it stays offline (lanlord
/// #76).
#[tokio::test]
async fn flapping_device_down_alert_waits() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&gotify(&server.url)).await.unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    let phone = db
        .create_device(NewDevice {
            name: Some("Phone".into()),
            name_source: Some("user".into()),
            macs: vec!["aa:00:00:00:00:01".into()],
            watched: true,
            alert_grace_minutes: Some(0),
            known: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let seen = [host("aa:00:00:00:00:01", "10.0.0.1")];

    // Four times in an hour: seen, then gone at the next sweep (offline
    // after 1 missed sweep; the event is stamped when it was last seen).
    let t0 = Utc::now() - Duration::hours(1);
    for i in 0..4 {
        let t = t0 + Duration::minutes(15 * i);
        db.apply_sweep(&seen, t, 1).await.unwrap();
        db.apply_sweep(&[], t + Duration::minutes(5), 1)
            .await
            .unwrap();
    }
    assert!(db.get_device(phone.id).await.unwrap().unwrap().flapping);
    d.check_watched(t0 + Duration::minutes(50)).await.unwrap();
    assert!(server.take().is_empty(), "flapping: no down alert");

    // Six hours after the first drop it no longer counts as flapping, and
    // it is still offline.
    d.check_watched(t0 + Duration::hours(6) + Duration::minutes(1))
        .await
        .unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].body["title"], "Phone is down");
}

#[tokio::test]
async fn extra_headers() {
    let db = db().await;
    let app = app(db).await;
    let server = FakeServer::start().await;
    let channels = "/api/v1/alerts/channels";

    // Headers lanlord sets, duplicates and invalid ones are refused.
    for headers in [
        json!([{"name": "Content-Type", "value": "text/plain"}]),
        json!([{"name": "Authorization", "value": "Basic x"}]),
        json!([{"name": "A", "value": "1"}, {"name": "a", "value": "2"}]),
        json!([{"name": "bad name", "value": "1"}]),
        json!([{"name": "A", "value": "line\nbreak"}]),
        json!([{"name": "A", "value": " "}]),
        json!([{"name": "A"}]),
    ] {
        let body = json!({"name": "x", "kind": "ntfy", "url": server.url, "topic": "lan", "headers": headers});
        let (s, err) = call(&app, "POST", channels, Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {err}");
    }
    // Gotify's own key header is lanlord's; ntfy's Authorization is not
    // Gotify's.
    let (s, _) = call(
        &app,
        "POST",
        channels,
        Some(
            json!({"name": "x", "kind": "gotify", "url": server.url, "token": "t",
            "headers": [{"name": "X-Gotify-Key", "value": "other"}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Two headers, as a Pangolin share link needs; values are not returned.
    let pangolin = json!([
        {"name": "P-Access-Token-Id", "value": "id1"},
        {"name": "P-Access-Token", "value": " secret1 "},
    ]);
    let (s, ch) = call(
        &app,
        "POST",
        channels,
        Some(
            json!({"name": "Phone", "kind": "ntfy", "url": server.url, "topic": "lan",
            "token": "tk", "headers": pangolin}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(
        ch["headers"],
        json!(["P-Access-Token-Id", "P-Access-Token"])
    );
    assert!(!ch.to_string().contains("secret1"), "{ch}");
    let path = format!("{channels}/{}", ch["id"]);
    let sent = |got: &[Received], name: &str| {
        got[0]
            .headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
    };

    let (s, _) = call(&app, "POST", &format!("{path}/test"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let got = server.take();
    assert_eq!(sent(&got, "p-access-token-id").as_deref(), Some("id1"));
    assert_eq!(sent(&got, "p-access-token").as_deref(), Some("secret1"));
    assert_eq!(got[0].auth.as_deref(), Some("Bearer tk"));

    // A header without a value keeps its stored one; a new one needs one.
    let (s, ch) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"headers": [{"name": "P-Access-Token"}, {"name": "X-Extra", "value": "e"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["headers"], json!(["P-Access-Token", "X-Extra"]));
    let (s, _) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"headers": [{"name": "X-New"}]})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Omitting them keeps them.
    call(&app, "PATCH", &path, Some(json!({"name": "Mobile"}))).await;
    call(&app, "POST", &format!("{path}/test"), None).await;
    let got = server.take();
    assert_eq!(sent(&got, "p-access-token").as_deref(), Some("secret1"));
    assert_eq!(sent(&got, "x-extra").as_deref(), Some("e"));
    assert_eq!(sent(&got, "p-access-token-id"), None);

    // Trying unsaved settings takes stored values from the channel edited.
    let (s, err) = call(
        &app,
        "POST",
        &format!("{channels}/test"),
        Some(
            json!({"id": ch["id"], "name": "Mobile", "kind": "gotify", "url": server.url,
            "token": "app", "headers": [{"name": "X-Extra"}, {"name": "X-Try", "value": "t"}]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let got = server.take();
    assert_eq!(got[0].path, "/message");
    assert_eq!(got[0].gotify_key.as_deref(), Some("app"));
    assert_eq!(sent(&got, "x-extra").as_deref(), Some("e"));
    assert_eq!(sent(&got, "x-try").as_deref(), Some("t"));

    // An empty list removes them.
    let (_, ch) = call(&app, "PATCH", &path, Some(json!({"headers": []}))).await;
    assert_eq!(ch["headers"], json!([]));
}

#[tokio::test]
async fn self_signed_tls() {
    let db = db().await;
    let app = app(db).await;
    let (server, ca) = FakeServer::start_tls().await;
    let channels = "/api/v1/alerts/channels";

    let (s, ch) = call(
        &app,
        "POST",
        channels,
        Some(json!({"name": "Home", "kind": "ntfy", "url": server.url, "topic": "lan"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(ch["tls_verify"], true);
    assert_eq!(ch["ca_cert"], Value::Null);
    let path = format!("{channels}/{}", ch["id"]);
    let test = format!("{path}/test");

    // The server's CA is not trusted.
    let (s, err) = call(&app, "POST", &test, None).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{err}");
    assert!(server.take().is_empty());

    // Trusting its CA.
    let (s, ch) = call(&app, "PATCH", &path, Some(json!({"ca_cert": ca}))).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["ca_cert"].as_str(), Some(ca.trim()));
    let (s, err) = call(&app, "POST", &test, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    assert_eq!(server.take().len(), 1);

    // Or not checking certificates.
    let (_, ch) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"ca_cert": null, "tls_verify": false})),
    )
    .await;
    assert_eq!(ch["tls_verify"], false);
    assert_eq!(ch["ca_cert"], Value::Null);
    let (s, err) = call(&app, "POST", &test, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    assert_eq!(server.take().len(), 1);

    // Unsaved settings too.
    let unsaved = json!({"name": "Home", "kind": "gotify", "url": server.url, "token": "t",
        "ca_cert": ca});
    let (s, err) = call(&app, "POST", &format!("{channels}/test"), Some(unsaved)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    assert_eq!(server.take()[0].path, "/message");

    // Something that is not a certificate is refused.
    let garbled = ca.replace("MII", "MIX");
    for bad in [
        "not a certificate",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        garbled.as_str(),
    ] {
        let (s, err) = call(&app, "PATCH", &path, Some(json!({"ca_cert": bad}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad} -> {err}");
    }
}

/// `sha256=<hex>` of the HMAC-SHA256 of `body`, as a receiver checks it.
fn hmac_sha256(secret: &str, body: &[u8]) -> String {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    let hex: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256={hex}")
}

#[tokio::test]
async fn webhook_sends_alerts_as_data() {
    let db = db().await;
    let server = FakeServer::start().await;
    db.create_alert_channel(&webhook(&server.url))
        .await
        .unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new())
        .with_public_url("https://lanlord.lan/");
    let t0 = Utc::now();

    let out = db
        .apply_sweep(&[host("00:03:93:00:00:01", "10.0.0.2")], t0, 3)
        .await
        .unwrap();
    d.new_devices(&out.new_device_ids).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1);
    let r = &got[0];
    assert_eq!(r.path, "/api/webhook/abc/", "the URL as given");
    let header = |name: &str| r.headers.get(name).map(|v| v.to_str().unwrap().to_string());
    assert_eq!(header("content-type").as_deref(), Some("application/json"));
    assert_eq!(header("x-lanlord-event").as_deref(), Some("new_device"));
    // The signature is over the exact bytes received.
    assert_eq!(
        header("x-lanlord-signature"),
        Some(hmac_sha256("s3cret", &r.raw))
    );
    let id = out.new_device_ids[0];
    assert_eq!(r.body["event"], "new_device");
    assert_eq!(r.body["priority"], "default");
    assert_eq!(r.body["link"], format!("https://lanlord.lan/devices/{id}"));
    assert!(
        r.body["title"]
            .as_str()
            .unwrap()
            .starts_with("New device: Apple")
    );
    let dev = &r.body["devices"][0];
    assert_eq!(dev["id"], id);
    assert_eq!(dev["ip"], "10.0.0.2");
    assert_eq!(dev["macs"], json!(["00:03:93:00:00:01"]));
    assert!(
        dev["vendor"].as_str().unwrap().starts_with("Apple"),
        "{dev}"
    );
    assert_eq!(dev["known"], false);

    // An unknown DHCP server says which server and client.
    d.dhcp_server(&DhcpServerAlert {
        ip: "10.0.0.2".into(),
        mac: Some("00:03:93:00:00:01".into()),
        client_mac: "aa:00:00:00:00:09".into(),
        client_ip: Some("10.0.0.50".into()),
    })
    .await
    .unwrap();
    let got = server.take();
    assert_eq!(got[0].body["event"], "dhcp_server");
    assert_eq!(got[0].body["priority"], "high");
    assert_eq!(got[0].body["dhcp_server"]["client_ip"], "10.0.0.50");
    assert_eq!(got[0].body["devices"][0]["id"], id, "the server's device");

    // Without a secret, nothing is signed.
    let mut unsigned = webhook(&server.url);
    unsigned.token = None;
    unsigned.url = format!("{}/fail", server.url);
    db.create_alert_channel(&unsigned).await.unwrap();
    let channels = db.list_alert_channels().await.unwrap();
    let err = d.send_test(&channels[1]).await.unwrap_err();
    assert!(err.to_string().contains("500"), "{err}");
    let got = server.take();
    assert_eq!(got[0].body["event"], "test");
    assert!(got[0].headers.get("x-lanlord-signature").is_none());
}

#[tokio::test]
async fn webhook_body_templates() {
    let db = db().await;
    let app = app(db.clone()).await;
    let server = FakeServer::start().await;
    let channels = "/api/v1/alerts/channels";

    // Unknown placeholders are refused, naming them.
    let (s, err) = call(
        &app,
        "POST",
        channels,
        Some(json!({"name": "x", "kind": "webhook", "url": server.url,
            "body_template": "{title} {ip_address}"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(err.to_string().contains("{ip_address}"), "{err}");
    // A template is only kept for webhooks.
    let (s, ch) = call(
        &app,
        "POST",
        channels,
        Some(
            json!({"name": "x", "kind": "gotify", "url": server.url, "token": "t",
            "body_template": "{title}"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(ch["body_template"], Value::Null);
    call(&app, "DELETE", &format!("{channels}/{}", ch["id"]), None).await;

    // A JSON template, as Home Assistant or Signal take: values are escaped.
    let template = r#"{"message": "{title}: {name} at {ip}", "event": "{event}"}"#;
    let (s, ch) = call(
        &app,
        "POST",
        channels,
        Some(json!({"name": "HA", "kind": "webhook", "url": server.url,
            "body_template": template})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(ch["body_template"], template);
    assert_eq!(ch["has_token"], false);

    let id = db
        .create_device(NewDevice {
            name: Some(r#"Kid's "tablet""#.into()),
            name_source: Some("mdns".into()),
            macs: vec!["00:03:93:00:00:01".into()],
            ip: Some("10.0.0.7".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .id;
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    d.new_devices(&[id]).await.unwrap();
    let got = server.take();
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].headers["content-type"].to_str().unwrap(),
        "application/json"
    );
    assert_eq!(
        got[0].body,
        json!({"message": r#"New device: Kid's "tablet": Kid's "tablet" at 10.0.0.7"#,
            "event": "new_device"})
    );

    // Anything else is text, as written; trying it unsaved works too.
    let (s, err) = call(
        &app,
        "POST",
        &format!("{channels}/test"),
        Some(json!({"name": "x", "kind": "webhook", "url": server.url,
            "body_template": "{event}: {title}"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let got = server.take();
    assert_eq!(
        got[0].headers["content-type"].to_str().unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(&got[0].raw[..], b"test: lanlord test alert");

    // `null` removes the template: the default JSON body again.
    let path = format!("{channels}/{}", ch["id"]);
    let (_, ch) = call(&app, "PATCH", &path, Some(json!({"body_template": null}))).await;
    assert_eq!(ch["body_template"], Value::Null);
    call(&app, "POST", &format!("{path}/test"), None).await;
    assert_eq!(server.take()[0].body["title"], "lanlord test alert");
}

/// A mail the fake SMTP server accepted.
#[derive(Debug, Clone, Default)]
struct Mail {
    /// Whether the connection was encrypted when the mail was sent.
    tls: bool,
    /// The login (`AUTH PLAIN`), as user and password.
    auth: Option<(String, String)>,
    from: String,
    to: Vec<String>,
    /// The message as sent, headers and body.
    data: String,
}

/// How the fake SMTP server talks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmtpMode {
    /// Plain text, no STARTTLS offered.
    Plain,
    /// Plain text, upgraded with STARTTLS.
    StartTls,
    /// TLS from the start.
    Tls,
}

/// An SMTP server that records the mails it gets. The password `wrong` is
/// refused.
struct FakeSmtp {
    port: u16,
    /// The CA of its certificate (for `localhost`), PEM.
    ca: String,
    mails: Arc<Mutex<Vec<Mail>>>,
}

impl FakeSmtp {
    async fn start(mode: SmtpMode) -> Self {
        let (config, ca) = tls_config();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mails = Arc::new(Mutex::new(Vec::new()));
        let log = mails.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acceptor, log) = (acceptor.clone(), log.clone());
                tokio::spawn(async move {
                    // TLS from the start, or plain text that may switch to
                    // TLS on STARTTLS (and then greets no more).
                    let (tcp, greet) = if mode == SmtpMode::Tls {
                        (tcp, true)
                    } else {
                        let starttls = mode == SmtpMode::StartTls;
                        match smtp_session(tcp, false, starttls, true, log.clone()).await {
                            Some(tcp) => (tcp, false),
                            None => return,
                        }
                    };
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        smtp_session(tls, true, false, greet, log).await;
                    }
                });
            }
        });
        Self { port, ca, mails }
    }

    fn take(&self) -> Vec<Mail> {
        std::mem::take(&mut *self.mails.lock().unwrap())
    }
}

/// Talks SMTP on `io`. Returns the stream when the client asked for
/// STARTTLS, to go on over TLS.
async fn smtp_session<S>(
    io: S,
    tls: bool,
    offer_starttls: bool,
    greet: bool,
    log: Arc<Mutex<Vec<Mail>>>,
) -> Option<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use base64::Engine;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let mut io = tokio::io::BufReader::new(io);
    if greet {
        io.write_all(b"220 fake ESMTP\r\n").await.ok()?;
    }
    let mut mail = Mail {
        tls,
        ..Default::default()
    };
    let mut line = String::new();
    loop {
        line.clear();
        if io.read_line(&mut line).await.ok()? == 0 {
            return None;
        }
        let cmd = line.trim_end();
        let upper = cmd.to_ascii_uppercase();
        let addr = || {
            let start = cmd.find('<').map_or(0, |i| i + 1);
            let end = cmd.rfind('>').unwrap_or(cmd.len());
            cmd[start..end].to_string()
        };
        let reply: String = if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            let starttls = if offer_starttls {
                "250-STARTTLS\r\n"
            } else {
                ""
            };
            format!("250-fake\r\n{starttls}250 AUTH PLAIN LOGIN\r\n")
        } else if upper == "STARTTLS" {
            io.write_all(b"220 go ahead\r\n").await.ok()?;
            return Some(io.into_inner());
        } else if let Some(creds) = upper.strip_prefix("AUTH PLAIN ").map(|_| &cmd[11..]) {
            let raw = base64::engine::general_purpose::STANDARD
                .decode(creds)
                .unwrap();
            let parts: Vec<String> = raw
                .split(|b| *b == 0)
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            let (user, pass) = (parts[1].clone(), parts[2].clone());
            let ok = pass != "wrong";
            mail.auth = Some((user, pass));
            if ok {
                "235 2.7.0 ok\r\n".into()
            } else {
                "535 5.7.8 bad credentials\r\n".into()
            }
        } else if upper.starts_with("MAIL FROM:") {
            mail.from = addr();
            "250 ok\r\n".into()
        } else if upper.starts_with("RCPT TO:") {
            mail.to.push(addr());
            "250 ok\r\n".into()
        } else if upper == "DATA" {
            io.write_all(b"354 go on\r\n").await.ok()?;
            loop {
                line.clear();
                if io.read_line(&mut line).await.ok()? == 0 {
                    return None;
                }
                if line == ".\r\n" {
                    break;
                }
                mail.data.push_str(&line);
            }
            log.lock().unwrap().push(std::mem::replace(
                &mut mail,
                Mail {
                    tls,
                    ..Default::default()
                },
            ));
            "250 queued\r\n".into()
        } else if upper == "QUIT" {
            io.write_all(b"221 bye\r\n").await.ok()?;
            return None;
        } else {
            "250 ok\r\n".into()
        };
        io.write_all(reply.as_bytes()).await.ok()?;
    }
}

#[tokio::test]
async fn email_alerts() {
    let db = db().await;
    let app = app(db.clone()).await;
    let smtp = FakeSmtp::start(SmtpMode::Plain).await;
    let channels = "/api/v1/alerts/channels";

    // A bridge on this machine: no encryption, a login as the From address,
    // two recipients.
    let (s, ch) = call(
        &app,
        "POST",
        channels,
        Some(
            json!({"name": "Mail", "kind": "email", "token": "bridge-pw",
            "email": {"host": "127.0.0.1", "port": smtp.port, "security": "none",
                "from": "alerts@lan.example",
                "to": ["me@lan.example", " ", "Partner <partner@lan.example>"]}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(ch["kind"], "email");
    assert_eq!(ch["url"], format!("smtp://127.0.0.1:{}", smtp.port));
    assert_eq!(ch["has_token"], true);
    assert_eq!(
        ch["email"],
        json!({"host": "127.0.0.1", "port": smtp.port, "security": "none", "username": null,
            "from": "alerts@lan.example",
            "to": ["me@lan.example", "Partner <partner@lan.example>"]})
    );

    let id = db
        .create_device(NewDevice {
            name: Some("Kid's tablet".into()),
            name_source: Some("mdns".into()),
            macs: vec!["00:03:93:00:00:01".into()],
            ip: Some("10.0.0.7".into()),
            ..Default::default()
        })
        .await
        .unwrap()
        .id;
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new())
        .with_public_url("https://lanlord.lan/");
    d.new_devices(&[id]).await.unwrap();
    let mails = smtp.take();
    assert_eq!(mails.len(), 1);
    let m = &mails[0];
    assert!(!m.tls);
    assert_eq!(
        m.auth,
        Some(("alerts@lan.example".into(), "bridge-pw".into()))
    );
    assert_eq!(m.from, "alerts@lan.example");
    assert_eq!(m.to, ["me@lan.example", "partner@lan.example"]);
    assert!(m.data.contains("\r\nDate: "), "{}", m.data);
    assert!(
        m.data.contains("Subject: New device: Kid's tablet\r\n"),
        "{}",
        m.data
    );
    assert!(m.data.contains("IP: 10.0.0.7"), "{}", m.data);
    assert!(
        m.data.contains(&format!(
            "Open in lanlord: https://lanlord.lan/devices/{id}"
        )),
        "{}",
        m.data
    );

    // A login the server refuses is shown on Test.
    let path = format!("{channels}/{}", ch["id"]);
    let (s, ch) = call(
        &app,
        "PATCH",
        &path,
        Some(
            json!({"token": "wrong", "email": {"host": "127.0.0.1", "port": smtp.port,
            "security": "none", "username": "me", "from": "lanlord <alerts@lan.example>",
            "to": ["me@lan.example"]}}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["email"]["username"], "me");
    let (s, err) = call(&app, "POST", &format!("{path}/test"), None).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    let err = err.to_string();
    assert!(
        err.contains("535") && err.contains("bad credentials"),
        "{err}"
    );
    assert_eq!(smtp.take().len(), 0);

    // Without a password, no login.
    let (_, ch) = call(
        &app,
        "PATCH",
        &path,
        Some(
            json!({"token": null, "email": {"host": "127.0.0.1", "port": smtp.port,
            "security": "none", "from": "alerts@lan.example", "to": ["me@lan.example"]}}),
        ),
    )
    .await;
    assert_eq!(ch["has_token"], false);
    let (s, err) = call(&app, "POST", &format!("{path}/test"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let mails = smtp.take();
    assert_eq!(mails[0].auth, None);
    assert!(mails[0].data.contains("Subject: lanlord test alert"));

    // Nothing listens: the error names the server.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (s, err) = call(
        &app,
        "POST",
        &format!("{channels}/test"),
        Some(json!({"name": "x", "kind": "email",
            "email": {"host": "127.0.0.1", "port": closed, "security": "none",
                "from": "a@lan.example", "to": ["b@lan.example"]}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert!(
        err.to_string()
            .contains(&format!("SMTP server 127.0.0.1:{closed}")),
        "{err}"
    );
}

#[tokio::test]
async fn email_over_tls() {
    let db = db().await;
    let app = app(db.clone()).await;
    let test = "/api/v1/alerts/channels/test";
    let channel = |port: u16, security: &str| {
        json!({"name": "Mail", "kind": "email", "token": "pw",
            "email": {"host": "localhost", "port": port, "security": security,
                "username": "me", "from": "alerts@lan.example", "to": ["me@lan.example"]}})
    };

    // STARTTLS, with the server's own CA.
    let smtp = FakeSmtp::start(SmtpMode::StartTls).await;
    let (s, err) = call(&app, "POST", test, Some(channel(smtp.port, "starttls"))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "its CA is not trusted: {err}");
    assert!(smtp.take().is_empty());
    let mut trusted = channel(smtp.port, "starttls");
    trusted["ca_cert"] = json!(smtp.ca);
    let (s, err) = call(&app, "POST", test, Some(trusted)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    let mails = smtp.take();
    assert!(mails[0].tls, "sent after STARTTLS");
    assert_eq!(mails[0].auth, Some(("me".into(), "pw".into())));
    // Or not checking the certificate (a self-signed bridge).
    let mut unchecked = channel(smtp.port, "starttls");
    unchecked["tls_verify"] = json!(false);
    let (s, err) = call(&app, "POST", test, Some(unchecked)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    assert!(smtp.take()[0].tls);

    // STARTTLS is required: a server without it gets nothing, not even the
    // password.
    let plain = FakeSmtp::start(SmtpMode::Plain).await;
    let (s, err) = call(&app, "POST", test, Some(channel(plain.port, "starttls"))).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY, "{err}");
    assert!(plain.take().is_empty());

    // TLS from the start.
    let smtps = FakeSmtp::start(SmtpMode::Tls).await;
    let mut tls = channel(smtps.port, "tls");
    tls["ca_cert"] = json!(smtps.ca);
    let (s, err) = call(&app, "POST", test, Some(tls)).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{err}");
    assert!(smtps.take()[0].tls);
}

#[tokio::test]
async fn email_channel_validation() {
    let db = db().await;
    let app = app(db).await;
    let channels = "/api/v1/alerts/channels";
    let email = json!({"host": "smtp.office365.com", "from": "me@example.com",
        "to": ["me@example.com"]});

    for (body, expected) in [
        (
            json!({"name": "x", "kind": "email"}),
            "SMTP server, From and To",
        ),
        (
            json!({"name": "x", "kind": "email",
                "email": {"host": "smtp.example.com", "from": "me@example.com", "to": []}}),
            "at least one recipient",
        ),
        (
            json!({"name": "x", "kind": "email",
                "email": {"host": "smtp.example.com", "from": "me@example.com",
                    "to": ["me@example.com; you@example.com"]}}),
            "not an email address",
        ),
        (
            json!({"name": "x", "kind": "email",
                "email": {"host": "smtp://smtp.example.com", "from": "me@example.com",
                    "to": ["me@example.com"]}}),
            "without smtp://",
        ),
        (
            json!({"name": "x", "kind": "email", "email": email,
                "headers": [{"name": "X-A", "value": "b"}]}),
            "no HTTP headers",
        ),
        (
            json!({"name": "x", "kind": "email",
                "email": {"host": "smtp.example.com", "from": "me@example.com",
                    "to": ["me@example.com"], "username": "me"}}),
            "needs a password",
        ),
    ] {
        let (s, err) = call(&app, "POST", channels, Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert!(err.to_string().contains(expected), "{body} -> {err}");
    }

    // STARTTLS on 587 unless said otherwise, as Office 365 and Gmail take it.
    let (s, ch) = call(
        &app,
        "POST",
        channels,
        Some(json!({"name": "O365", "kind": "email", "token": "pw", "email": email})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    assert_eq!(ch["email"]["security"], "starttls");
    assert_eq!(ch["email"]["port"], 587);
    assert_eq!(ch["url"], "smtp://smtp.office365.com:587");

    // Changing the kind drops the email settings.
    let path = format!("{channels}/{}", ch["id"]);
    let (s, ch) = call(
        &app,
        "PATCH",
        &path,
        Some(json!({"kind": "gotify", "url": "https://gotify.lan"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["email"], Value::Null);
    // And an email channel needs its settings again.
    let (s, _) = call(&app, "PATCH", &path, Some(json!({"kind": "email"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// A Gotify channel posting to `{url}/{name}/message`, taking every device
/// alert.
fn gotify_named(url: &str, name: &str) -> AlertChannelFields {
    AlertChannelFields {
        name: name.into(),
        url: format!("{url}/{name}/"),
        ..gotify(url)
    }
}

fn scope(kind: ScopeKind, id: i64, exclude: bool) -> ScopeEntry {
    ScopeEntry {
        kind,
        id,
        exclude,
        name: None,
    }
}

/// Titles received, by channel name (the first path segment), sorted.
fn titles_by_channel(got: &[Received]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = got
        .iter()
        .map(|r| {
            let channel = r.path.trim_start_matches('/').split('/').next().unwrap();
            (
                channel.to_string(),
                r.body["title"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

#[tokio::test]
async fn device_lists_route_alerts() {
    let db = db().await;
    let server = FakeServer::start().await;
    let upstairs = db.create_location("Upstairs").await.unwrap();
    let mk = |name: &str, n: u8, tags: &[&str], location_id: Option<i64>| NewDevice {
        name: Some(name.into()),
        name_source: Some("user".into()),
        macs: vec![format!("aa:00:00:00:01:{n:02x}")],
        tags: tags.iter().map(|t| t.to_string()).collect(),
        location_id,
        watched: true,
        alert_grace_minutes: Some(0),
        static_ip: true,
        static_ip_source: Some("user".into()),
        known: true,
        ..Default::default()
    };
    db.create_device(mk("iPad", 1, &["Kids"], None))
        .await
        .unwrap();
    db.create_device(mk("Switch", 2, &["kids", "iot"], None))
        .await
        .unwrap();
    let nas = db
        .create_device(mk("NAS", 3, &["servers"], Some(upstairs.id)))
        .await
        .unwrap();
    let printer = db.create_device(mk("Printer", 4, &[], None)).await.unwrap();
    let tag = |name: &str| {
        let db = db.clone();
        let name = name.to_string();
        async move {
            db.list_tags()
                .await
                .unwrap()
                .into_iter()
                .find(|t| t.name.eq_ignore_ascii_case(&name))
                .unwrap()
                .id
        }
    };
    let (kids, iot) = (tag("kids").await, tag("iot").await);

    // Every device; kids only; everything upstairs and the printer, but no IoT.
    db.create_alert_channel(&gotify_named(&server.url, "all"))
        .await
        .unwrap();
    db.create_alert_channel(&AlertChannelFields {
        devices_only: true,
        scope: vec![scope(ScopeKind::Tag, kids, false)],
        ..gotify_named(&server.url, "kids")
    })
    .await
    .unwrap();
    db.create_alert_channel(&AlertChannelFields {
        devices_only: true,
        scope: vec![
            scope(ScopeKind::Location, upstairs.id, false),
            scope(ScopeKind::Device, printer.id, false),
            scope(ScopeKind::Tag, iot, true),
        ],
        ..gotify_named(&server.url, "picked")
    })
    .await
    .unwrap();
    // Every device but the kids'.
    db.create_alert_channel(&AlertChannelFields {
        scope: vec![scope(ScopeKind::Tag, kids, true)],
        ..gotify_named(&server.url, "grownups")
    })
    .await
    .unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());

    let at = |ip: u8| {
        (1..=4u8)
            .map(|n| {
                host(
                    &format!("aa:00:00:00:01:{n:02x}"),
                    &format!("10.0.{ip}.{n}"),
                )
            })
            .collect::<Vec<_>>()
    };
    // Recent enough for the IP-change check to look back to.
    let t0 = Utc::now() - Duration::minutes(10);
    db.apply_sweep(&at(1), t0, 1).await.unwrap();
    let mut watch = EventWatch::default();
    d.ip_changes(&mut watch, Utc::now()).await.unwrap();
    server.take();

    // Down alerts: each device's alert goes to the channels that include it.
    let t1 = t0 + Duration::minutes(5);
    db.apply_sweep(&[], t1, 1).await.unwrap();
    d.check_watched(t1).await.unwrap();
    let pairs = |v: &[(&str, &str)]| {
        let mut v: Vec<(String, String)> = v
            .iter()
            .map(|(c, t)| (c.to_string(), t.to_string()))
            .collect();
        v.sort();
        v
    };
    assert_eq!(
        titles_by_channel(&server.take()),
        pairs(&[
            ("all", "iPad is down"),
            ("all", "NAS is down"),
            ("all", "Printer is down"),
            ("all", "Switch is down"),
            ("kids", "iPad is down"),
            ("kids", "Switch is down"),
            ("picked", "NAS is down"),
            ("picked", "Printer is down"),
            ("grownups", "NAS is down"),
            ("grownups", "Printer is down"),
        ])
    );

    // All four change address at once: more than three is a summary, but a
    // channel that gets only two of them hears about each.
    db.apply_sweep(&at(2), t1 + Duration::minutes(1), 1)
        .await
        .unwrap();
    d.check_watched(t1 + Duration::minutes(1)).await.unwrap();
    server.take(); // back up
    d.ip_changes(&mut watch, Utc::now()).await.unwrap();
    let got = server.take();
    assert_eq!(
        titles_by_channel(&got),
        pairs(&[
            ("all", "4 devices with a static IP changed address"),
            ("grownups", "NAS changed IP: 10.0.1.3 → 10.0.2.3"),
            ("grownups", "Printer changed IP: 10.0.1.4 → 10.0.2.4"),
            ("kids", "iPad changed IP: 10.0.1.1 → 10.0.2.1"),
            ("kids", "Switch changed IP: 10.0.1.2 → 10.0.2.2"),
            ("picked", "NAS changed IP: 10.0.1.3 → 10.0.2.3"),
            ("picked", "Printer changed IP: 10.0.1.4 → 10.0.2.4"),
        ]),
        "{got:?}"
    );

    // A deleted device or location leaves the lists; an "only" list left
    // empty matches nothing rather than everything: the iPad (not IoT) gets
    // no alert there.
    db.delete_device(printer.id).await.unwrap();
    db.delete_device(nas.id).await.unwrap();
    db.delete_location(upstairs.id).await.unwrap();
    let picked = db
        .list_alert_channels()
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.name == "picked")
        .unwrap();
    assert!(picked.devices_only);
    assert_eq!(
        picked.scope,
        [ScopeEntry {
            name: Some("iot".into()),
            ..scope(ScopeKind::Tag, iot, true)
        }]
    );
    let t2 = t1 + Duration::minutes(10);
    db.apply_sweep(&[], t2, 1).await.unwrap();
    d.check_watched(t2).await.unwrap();
    let got = titles_by_channel(&server.take());
    assert!(got.iter().all(|(c, _)| c != "picked"), "{got:?}");
    // The iPad and the Switch, to "all" and "kids".
    assert_eq!(got.len(), 4, "{got:?}");
}

#[tokio::test]
async fn device_lists_api() {
    let db = db().await;
    let app = app(db.clone()).await;
    let server = FakeServer::start().await;
    let room = db.create_location("Kids' room").await.unwrap();
    let mk = |name: &str, n: u8, tags: &[&str]| NewDevice {
        name: Some(name.into()),
        name_source: Some("user".into()),
        macs: vec![format!("aa:00:00:00:02:{n:02x}")],
        tags: tags.iter().map(|t| t.to_string()).collect(),
        watched: true,
        known: true,
        ..Default::default()
    };
    let ipad = db.create_device(mk("iPad", 1, &["kids"])).await.unwrap();
    let tv = db.create_device(mk("TV", 2, &["iot"])).await.unwrap();
    let old_tv = db.create_device(mk("Old TV", 3, &[])).await.unwrap();
    let tags = db.list_tags().await.unwrap();
    let id_of = |name: &str| tags.iter().find(|t| t.name == name).unwrap().id;
    let (kids, iot) = (id_of("kids"), id_of("iot"));

    let base = json!({"name": "Kids", "kind": "ntfy", "url": server.url, "topic": "kids"});
    let with = |devices: Value| {
        let mut b = base.clone();
        b["devices"] = devices;
        b
    };

    // Unknown IDs, unknown kinds and stray fields are rejected.
    for devices in [
        json!({"only": [{"kind": "tag", "id": 9999}]}),
        json!({"except": [{"kind": "location", "id": 9999}]}),
        json!({"only": [{"kind": "device", "id": 9999}]}),
        json!({"only": [{"kind": "vlan", "id": 1}]}),
        json!({"only": [{"kind": "tag", "id": kids, "name": "kids"}]}),
    ] {
        let (s, err) = call(
            &app,
            "POST",
            "/api/v1/alerts/channels",
            Some(with(devices.clone())),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{devices} -> {err}");
    }

    // Default: every device.
    let (s, all) = call(&app, "POST", "/api/v1/alerts/channels", Some(base.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{all}");
    assert_eq!(all["devices"], json!({"only": null, "except": []}));

    let (s, ch) = call(
        &app,
        "POST",
        "/api/v1/alerts/channels",
        Some(with(json!({
            "only": [
                {"kind": "tag", "id": kids},
                {"kind": "location", "id": room.id},
                {"kind": "device", "id": old_tv.id},
                {"kind": "tag", "id": kids},
            ],
            "except": [{"kind": "tag", "id": iot}],
        }))),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{ch}");
    let id = ch["id"].as_i64().unwrap();
    assert_eq!(
        ch["devices"],
        json!({
            "only": [
                {"kind": "tag", "id": kids, "name": "kids"},
                {"kind": "location", "id": room.id, "name": "Kids' room"},
                {"kind": "device", "id": old_tv.id, "name": "Old TV"},
            ],
            "except": [{"kind": "tag", "id": iot, "name": "iot"}],
        })
    );

    // Which channels get a device's down/up alerts.
    let names = |v: &Value| {
        v.as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let (s, got) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/alert-channels", ipad.id),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{got}");
    assert_eq!(names(&got), ["Kids", "Kids"]);
    let (_, got) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/alert-channels", tv.id),
        None,
    )
    .await;
    assert_eq!(names(&got).len(), 1, "{got}");
    let (s, _) = call(&app, "GET", "/api/v1/devices/9999/alert-channels", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // A tag stays while a channel names it, even with no device left.
    let mut c = DeviceChanges::from(&ipad);
    c.tags = vec![];
    db.update_device(ipad.id, c).await.unwrap();
    assert!(db.get_tag(kids).await.unwrap().is_some());

    // A merged device's place in lists goes to the device it merged into.
    db.merge_devices(tv.id, old_tv.id).await.unwrap();
    let path = format!("/api/v1/alerts/channels/{id}");
    let (_, list) = call(&app, "GET", "/api/v1/alerts/channels", None).await;
    let ch = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    assert!(
        ch["devices"]["only"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "device" && e["id"] == tv.id),
        "{ch}"
    );

    // Deleting a tag or location takes it off; an emptied "only" list stays.
    db.delete_tag(kids).await.unwrap();
    db.delete_location(room.id).await.unwrap();
    db.delete_device(tv.id).await.unwrap();
    let (_, list) = call(&app, "GET", "/api/v1/alerts/channels", None).await;
    let ch = list
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap();
    assert_eq!(ch["devices"]["only"], json!([]), "{ch}");

    // PATCH replaces the lists; leaving `devices` out keeps them.
    let (s, ch) = call(&app, "PATCH", &path, Some(json!({"name": "Renamed"}))).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["devices"]["only"], json!([]));
    let (s, ch) = call(&app, "PATCH", &path, Some(json!({"devices": {}}))).await;
    assert_eq!(s, StatusCode::OK, "{ch}");
    assert_eq!(ch["devices"], json!({"only": null, "except": []}));
}
