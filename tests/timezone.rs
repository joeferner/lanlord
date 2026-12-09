//! Alerts and history do not depend on the time zone of the host or of the
//! database session: every time is UTC. A tool that mixed UTC and local time
//! in its cooldown check re-sent down alerts on every loop.
//!
//! Its own test binary: it sets `TZ` for the whole process.

use std::sync::{Arc, LazyLock, Mutex};

use axum::{Router, body::Bytes, http::StatusCode};
use chrono::{Duration, Utc};
use lanlord::{
    alerts::Dispatcher,
    db::{AlertChannelFields, Db, EventFilter, EventKind, NewDevice, SeenHost},
    metrics::Metrics,
    oui::Oui,
};
use serde_json::Value;

static OUI: LazyLock<Arc<Oui>> = LazyLock::new(|| Arc::new(Oui::bundled()));

/// A database whose session is not in UTC either, on Postgres.
async fn db() -> Db {
    match std::env::var("LANLORD_TEST_DATABASE_URL") {
        Ok(url) => {
            let sep = if url.contains('?') { '&' } else { '?' };
            let url = format!("{url}{sep}options=-c%20TimeZone%3DAmerica/Los_Angeles");
            let db = Db::connect_with(&url, 2).await.unwrap();
            db.reset_for_tests().await.unwrap();
            db
        }
        Err(_) => Db::connect_with("sqlite::memory:", 1).await.unwrap(),
    }
}

/// Starts a notification server; returns its URL and the titles it gets.
async fn notifications() -> (String, Arc<Mutex<Vec<String>>>) {
    let titles: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = titles.clone();
    let app = Router::new().fallback(move |body: Bytes| {
        let log = log.clone();
        async move {
            let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            log.lock()
                .unwrap()
                .push(body["title"].as_str().unwrap_or_default().to_string());
            (StatusCode::OK, "{}")
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, titles)
}

#[test]
fn down_alert_fires_once_outside_utc() {
    // India is UTC+5:30: a half-hour offset also catches code that assumes
    // whole hours. Set before any other thread exists.
    // SAFETY: this binary has one test, and no other thread runs yet.
    unsafe { std::env::set_var("TZ", "Asia/Kolkata") };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(scenario());
}

async fn scenario() {
    let db = db().await;
    let (url, titles) = notifications().await;
    db.create_alert_channel(&AlertChannelFields {
        name: "gotify".into(),
        kind: "gotify".into(),
        enabled: true,
        url,
        topic: None,
        token: Some("token".into()),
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
    })
    .await
    .unwrap();
    let d = Dispatcher::new(db.clone(), OUI.clone(), Metrics::new());
    let nas = db
        .create_device(NewDevice {
            name: Some("NAS".into()),
            name_source: Some("user".into()),
            macs: vec!["aa:00:00:00:00:01".into()],
            watched: true,
            alert_grace_minutes: Some(10),
            known: true,
            ..Default::default()
        })
        .await
        .unwrap();
    let up = [SeenHost {
        mac: "aa:00:00:00:00:01".into(),
        ip: "10.0.0.1".into(),
    }];
    let take = || std::mem::take(&mut *titles.lock().unwrap());

    // Seen, then gone for an hour of 5-minute sweeps, the alerter checking
    // after each one.
    let t0 = Utc::now() - Duration::hours(3);
    db.apply_sweep(&up, t0, 1).await.unwrap();
    for i in 1..=12 {
        let at = t0 + Duration::minutes(5 * i);
        db.apply_sweep(&[], at, 1).await.unwrap();
        d.check_watched(at).await.unwrap();
    }
    // Offline at t0+5 (one missed sweep); 10 minutes of grace.
    assert_eq!(take(), ["NAS is down"], "once, not on every sweep");

    // Back, and checked again over the next sweeps.
    let back = t0 + Duration::minutes(65);
    for i in 0..6 {
        let at = back + Duration::minutes(5 * i);
        db.apply_sweep(&up, at, 1).await.unwrap();
        d.check_watched(at).await.unwrap();
    }
    assert_eq!(take(), ["NAS is back up"]);

    // History is stamped with the real instants: the offline event with
    // the last sighting, the online event with the sweep that saw it.
    let events = db
        .list_events(&EventFilter {
            device_id: Some(nas.id),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap();
    let at = |kind: EventKind| {
        events
            .iter()
            .find(|e| e.kind == kind)
            .map(|e| e.at.timestamp())
    };
    assert_eq!(at(EventKind::Offline), Some(t0.timestamp()));
    assert_eq!(at(EventKind::Online), Some(back.timestamp()));
    let device = db.get_device(nas.id).await.unwrap().unwrap();
    assert_eq!(
        device.last_seen.map(|t| t.timestamp()),
        Some((back + Duration::minutes(25)).timestamp())
    );
}
