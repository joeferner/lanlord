//! End-to-end tests of the HTTP API against a real database.
//!
//! Uses in-memory SQLite by default. Set `LANLORD_TEST_DATABASE_URL` to an
//! (empty, disposable) Postgres database to run the same tests there; tests
//! then run serially against it via `--test-threads=1`.

use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode, header},
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

use std::sync::{Arc, LazyLock};

use lanlord::{
    alerts::Alerter,
    api::AppState,
    auth::Auth,
    db::{Db, SeenHost},
    live::Live,
    metrics::Metrics,
    oui::Oui,
    scan::Scanner,
    wake::{Waker, magic_packet},
    web,
};

static OUI: LazyLock<Arc<Oui>> = LazyLock::new(|| Arc::new(Oui::bundled()));

async fn app() -> Router {
    app_with_live(Live::new()).await
}

async fn app_with_live(live: Live) -> Router {
    app_and_db(live).await.0
}

async fn app_and_db(live: Live) -> (Router, Db) {
    app_with_waker(live, Waker::to("127.0.0.1:9".parse().unwrap())).await
}

async fn app_with_waker(live: Live, waker: Waker) -> (Router, Db) {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_env_filter("lanlord=debug")
        .try_init();
    let url = std::env::var("LANLORD_TEST_DATABASE_URL").ok();
    let db = match url {
        Some(url) => {
            let db = Db::connect_with(&url, 2).await.unwrap();
            db.reset_for_tests().await.unwrap();
            db
        }
        // One connection: every connection to `sqlite::memory:` is a separate database.
        None => Db::connect_with("sqlite::memory:", 1).await.unwrap(),
    };
    // Each app its own vendor overrides (the settings of its database).
    let oui = Arc::new(OUI.without_overrides());
    let app = web::router(AppState {
        db: db.clone(),
        scanner: Scanner::disabled(),
        oui: oui.clone(),
        live,
        metrics: Metrics::new(),
        auth: Auth::none(),
        alerter: Alerter::without_task(db.clone(), oui, Metrics::new()),
        prober: lanlord::probe::Prober::disabled(),
        health: lanlord::health::Health::new(),
        waker,
        mqtt: lanlord::mqtt::Mqtt::disabled(),
    });
    (app, db)
}

#[tokio::test]
async fn dhcp_servers_api() {
    let (app, db) = app_and_db(Live::new()).await;
    let (s, list) = call(&app, "GET", "/api/v1/dhcp/servers", None).await;
    assert_eq!((s, list), (StatusCode::OK, json!([])));
    for (ip, client) in [
        ("192.168.1.50", "c0:00:00:00:00:01"),
        ("192.168.1.1", "c0:00:00:00:00:02"),
    ] {
        db.record_dhcp_server(
            &lanlord::db::DhcpServerSeen {
                ip,
                mac: None,
                client_mac: client,
                client_ip: None,
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    }
    call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"dhcp_trusted_servers": ["192.168.1.1"]})),
    )
    .await;
    let (_, list) = call(&app, "GET", "/api/v1/dhcp/servers", None).await;
    let rows: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["ip"].clone(), s["trusted"].clone(), s["clients"].clone()))
        .collect();
    assert_eq!(
        rows,
        [
            (json!("192.168.1.1"), json!("setting"), json!(1)),
            (json!("192.168.1.50"), Value::Null, json!(1)),
        ],
        "in address order"
    );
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
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
    };
    (status, value)
}

#[tokio::test]
async fn large_responses_are_compressed() {
    let app = app().await;
    for i in 0..50 {
        call(
            &app,
            "POST",
            "/api/v1/devices",
            Some(json!({"macs": [format!("aa:bb:cc:dd:ee:{i:02x}")]})),
        )
        .await;
    }
    let get = |uri: &'static str| {
        let app = app.clone();
        async move {
            let req = Request::get(uri)
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .unwrap();
            app.oneshot(req).await.unwrap()
        }
    };
    let res = get("/api/v1/devices").await;
    assert_eq!(res.headers()[header::CONTENT_ENCODING], "gzip");
    // Live updates must not be buffered by a compressor.
    let res = get("/api/v1/stream").await;
    assert!(res.headers().get(header::CONTENT_ENCODING).is_none());
}

#[tokio::test]
async fn device_lifecycle() {
    let app = app().await;

    let (s, loc) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": " Office "})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{loc}");
    assert_eq!(loc["name"], "Office");

    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Printer", "macs": ["AA-BB-CC-DD-EE-FF", "aabbccddeeff"], "ip": "192.168.1.9",
                    "location_id": loc["id"], "static_ip": true})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    assert_eq!(dev["macs"], json!(["aa:bb:cc:dd:ee:ff"]));
    assert_eq!(dev["name_source"], "user");
    assert_eq!(dev["location_name"], "Office");
    assert_eq!(dev["static_ip"], true);
    assert_eq!(dev["watched"], false);
    assert_eq!(dev["known"], true, "devices added by hand are known");
    assert_eq!(dev["online"], false);
    assert_eq!(dev["first_seen"], Value::Null);
    let id = dev["id"].as_i64().unwrap();

    // Same MAC again -> conflict.
    let (s, err) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:bb:cc:dd:ee:ff"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(err["error"], "conflict");

    // PATCH: omitted fields stay, null clears.
    let (s, dev) = call(
        &app,
        "PATCH",
        &format!("/api/v1/devices/{id}"),
        Some(json!({"comments": "2nd floor", "watched": true, "location_id": null})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{dev}");
    assert_eq!(dev["comments"], "2nd floor");
    assert_eq!(dev["watched"], true);
    assert_eq!(dev["static_ip"], true);
    assert_eq!(dev["name"], "Printer");
    assert_eq!(dev["location_id"], Value::Null);

    let (_, dev) = call(
        &app,
        "PATCH",
        &format!("/api/v1/devices/{id}"),
        Some(json!({"name": "  "})),
    )
    .await;
    assert_eq!(dev["name"], Value::Null);
    assert_eq!(dev["name_source"], Value::Null);

    let (_, dev) = call(
        &app,
        "PATCH",
        &format!("/api/v1/devices/{id}"),
        Some(json!({"known": false})),
    )
    .await;
    assert_eq!(dev["known"], false);
    assert_eq!(dev["watched"], true, "other fields unchanged");
    let (_, list) = call(&app, "GET", "/api/v1/devices?known=false", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (_, list) = call(&app, "GET", "/api/v1/devices?known=true", None).await;
    assert_eq!(list.as_array().unwrap().len(), 0);

    let (s, list) = call(&app, "GET", "/api/v1/devices?status=offline", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (_, list) = call(&app, "GET", "/api/v1/devices?status=online", None).await;
    assert_eq!(list.as_array().unwrap().len(), 0);

    let (s, _) = call(&app, "DELETE", &format!("/api/v1/devices/{id}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, err) = call(&app, "GET", &format!("/api/v1/devices/{id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(err["error"], "not_found");

    // The MAC is free again.
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:bb:cc:dd:ee:ff"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
}

#[tokio::test]
async fn device_validation() {
    let app = app().await;
    for body in [
        json!({}),
        json!({"macs": ["nope"]}),
        json!({"macs": ["aa:bb:cc:dd:ee:01"], "ip": "999.1.1.1"}),
        json!({"macs": ["aa:bb:cc:dd:ee:01"], "location_id": 999}),
        json!({"macs": ["aa:bb:cc:dd:ee:01"], "bogus": 1}),
    ] {
        let (s, err) = call(&app, "POST", "/api/v1/devices", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {err}");
        assert_eq!(err["error"], "bad_request");
    }
    let (s, _) = call(&app, "GET", "/api/v1/devices?status=maybe", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &app,
        "PATCH",
        "/api/v1/devices/999",
        Some(json!({"watched": true})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn device_web_url() {
    let app = app().await;
    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:bb:cc:00:00:01"], "web_url": " https://nas.lan:5001/ "})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    assert_eq!(dev["web_url"], "https://nas.lan:5001/", "trimmed");
    let uri = format!("/api/v1/devices/{}", dev["id"]);

    // No scheme: http:// is added.
    let (s, dev) = call(
        &app,
        "PATCH",
        &uri,
        Some(json!({"web_url": "192.168.1.5:8080"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{dev}");
    assert_eq!(dev["web_url"], "http://192.168.1.5:8080");

    // Only http and https: a link must never run script.
    for bad in [
        "javascript:alert(1)",
        "javascript://x/%0aalert(1)",
        "ftp://nas.lan/",
        "http://",
        "data:text/html,x",
    ] {
        let (s, err) = call(&app, "PATCH", &uri, Some(json!({"web_url": bad}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}: {err}");
    }
    let long = format!("http://nas.lan/{}", "a".repeat(2048));
    let (s, _) = call(&app, "PATCH", &uri, Some(json!({"web_url": long}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Left alone by other changes; "" and null clear it.
    let (_, dev) = call(&app, "PATCH", &uri, Some(json!({"comments": "x"}))).await;
    assert_eq!(dev["web_url"], "http://192.168.1.5:8080");
    let (_, dev) = call(&app, "PATCH", &uri, Some(json!({"web_url": ""}))).await;
    assert_eq!(dev["web_url"], Value::Null);
    call(
        &app,
        "PATCH",
        &uri,
        Some(json!({"web_url": "https://a.lan"})),
    )
    .await;
    let (_, dev) = call(&app, "PATCH", &uri, Some(json!({"web_url": null}))).await;
    assert_eq!(dev["web_url"], Value::Null);
}

#[tokio::test]
async fn locations() {
    let app = app().await;
    let (_, a) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "kitchen"})),
    )
    .await;
    let (_, b) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "Attic"})),
    )
    .await;

    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "Attic"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(&app, "POST", "/api/v1/locations", Some(json!({"name": ""}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (_, list) = call(&app, "GET", "/api/v1/locations", None).await;
    let names: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Attic", "kitchen"]);

    let (s, renamed) = call(
        &app,
        "PATCH",
        &format!("/api/v1/locations/{}", a["id"]),
        Some(json!({"name": "Kitchen"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(renamed["name"], "Kitchen");

    // Deleting a location keeps its devices.
    let (_, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:01"], "location_id": b["id"]})),
    )
    .await;
    let (_, list) = call(
        &app,
        "GET",
        &format!("/api/v1/devices?location_id={}", b["id"]),
        None,
    )
    .await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (_, locs) = call(&app, "GET", "/api/v1/locations", None).await;
    assert_eq!(locs[0]["device_count"], 1);

    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/locations/{}", b["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, dev) = call(&app, "GET", &format!("/api/v1/devices/{}", dev["id"]), None).await;
    assert_eq!(dev["location_id"], Value::Null);
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/locations/{}", b["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn docs_health_and_fallbacks() {
    let app = app().await;
    let (s, spec) = call(&app, "GET", "/api/openapi.json", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(spec["paths"]["/api/v1/devices"].is_object());

    let (s, html) = call(&app, "GET", "/api/docs", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        html.as_str().unwrap().contains("openapi") || html.as_str().unwrap().contains("scalar")
    );

    let (s, err) = call(&app, "GET", "/api/v1/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(err["error"], "not_found");

    assert_eq!(call(&app, "GET", "/healthz", None).await.0, StatusCode::OK);
    assert_eq!(call(&app, "GET", "/readyz", None).await.0, StatusCode::OK);
    // Client-side routes fall back to the UI.
    assert_eq!(
        call(&app, "GET", "/devices/1", None).await.0,
        StatusCode::OK
    );
}

/// Every `$ref` in the spec must point at a schema that exists, otherwise
/// client generators and the docs UI fail.
#[test]
fn openapi_refs_resolve() {
    fn walk(v: &Value, spec: &Value, missing: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                if let Some(Value::String(r)) = map.get("$ref") {
                    let pointer = r.trim_start_matches('#');
                    if spec.pointer(pointer).is_none() {
                        missing.push(r.clone());
                    }
                }
                map.values().for_each(|v| walk(v, spec, missing));
            }
            Value::Array(items) => items.iter().for_each(|v| walk(v, spec, missing)),
            _ => {}
        }
    }
    let spec = serde_json::to_value(lanlord::api::openapi()).unwrap();
    let mut missing = Vec::new();
    walk(&spec, &spec, &mut missing);
    assert!(missing.is_empty(), "unresolved $refs: {missing:?}");
}

#[tokio::test]
async fn settings_api() {
    let app = app().await;
    let (s, settings) = call(&app, "GET", "/api/v1/settings", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        settings,
        json!({"scan_interval_secs": 300, "offline_after_sweeps": 3, "retention_days": 90, "forget_random_mac_days": 30,
               "alert_new_devices": true, "alert_ignore_random_mac": false,
               "alert_new_device_wait_minutes": 5,
               "alert_down_grace_minutes": 10, "flapping_offline_count": 4, "flapping_window_hours": 6,
               "ssdp_enabled": true, "mdns_enabled": true, "dhcp_enabled": true,
               "dhcp_trusted_servers": [], "dhcp_pools": [],
               "passive_presence_enabled": true, "router_presence_max_minutes": 60,
               "disabled_probes": ["nmap"], "probe_refresh_hours": 24,
               "local_domains": [], "ignore_list": [], "vendor_overrides": [],
               "zwave_ping_minutes": 5, "zwave_connection_alert_minutes": 10})
    );

    let (s, settings) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(
            json!({"scan_interval_secs": 120, "alert_new_devices": false,
                    "alert_ignore_random_mac": true, "alert_down_grace_minutes": 0,
                    "flapping_offline_count": 0, "flapping_window_hours": 12,
                    "alert_new_device_wait_minutes": 0,
                    "dhcp_trusted_servers": ["192.168.1.2", " 192.168.1.1 ", "192.168.1.2"],
                    "dhcp_pools": ["192.168.1.200 - 192.168.1.250", "192.168.1.130/25", ""],
                    "disabled_probes": ["snmp", "nmap", "snmp"], "probe_refresh_hours": 0,
                    "router_presence_max_minutes": 0,
                    "zwave_ping_minutes": 0, "zwave_connection_alert_minutes": 30,
                    "ignore_list": ["172.17.9.9/16", "AA-BB-CC-DD-EE-FF", " 10.0.0.5 ", "aabb.ccdd.eeff"]}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{settings}");
    assert_eq!(
        settings,
        json!({"scan_interval_secs": 120, "offline_after_sweeps": 3, "retention_days": 90, "forget_random_mac_days": 30,
               "alert_new_devices": false, "alert_ignore_random_mac": true,
               "alert_new_device_wait_minutes": 0,
               "alert_down_grace_minutes": 0, "flapping_offline_count": 0, "flapping_window_hours": 12,
               "ssdp_enabled": true, "mdns_enabled": true, "dhcp_enabled": true,
               "dhcp_trusted_servers": ["192.168.1.1", "192.168.1.2"],
               "dhcp_pools": ["192.168.1.128-192.168.1.255", "192.168.1.200-192.168.1.250"],
               "passive_presence_enabled": true, "router_presence_max_minutes": 0,
               "disabled_probes": ["nmap", "snmp"], "probe_refresh_hours": 0,
               "local_domains": [], "ignore_list": ["10.0.0.5", "172.17.0.0/16", "aa:bb:cc:dd:ee:ff"],
               "vendor_overrides": [],
               "zwave_ping_minutes": 0, "zwave_connection_alert_minutes": 30})
    );

    for body in [
        json!({"zwave_ping_minutes": 1441}),
        json!({"zwave_connection_alert_minutes": 10081}),
        json!({"scan_interval_secs": 5}),
        json!({"alert_down_grace_minutes": 10081}),
        json!({"alert_new_device_wait_minutes": 61}),
        json!({"dhcp_trusted_servers": ["router"]}),
        json!({"dhcp_pools": ["192.168.1.9-192.168.1.5"]}),
        json!({"offline_after_sweeps": 0}),
        json!({"retention_days": 0}),
        json!({"nope": 1}),
        json!({"disabled_probes": [""]}),
        json!({"disabled_probes": "nmap"}),
        json!({"probe_refresh_hours": 8761}),
        json!({"router_presence_max_minutes": 10081}),
        json!({"ignore_list": ["router"]}),
        json!({"flapping_offline_count": 101}),
        json!({"flapping_window_hours": 0}),
        json!({"ignore_list": ["10.0.0.0/33"]}),
        json!({"ignore_list": "10.0.0.5"}),
        json!({"local_domains": ["has space"]}),
        json!({"local_domains": "lan"}),
    ] {
        let (s, err) = call(&app, "PATCH", "/api/v1/settings", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {err}");
    }
    let (_, settings) = call(&app, "GET", "/api/v1/settings", None).await;
    assert_eq!(settings["scan_interval_secs"], 120);
}

#[tokio::test]
async fn local_domains_shorten_names() {
    let (app, db) = app_and_db(Live::new()).await;
    let out = db
        .apply_sweep(
            &[SeenHost {
                mac: "aa:00:00:00:0c:01".into(),
                ip: "192.168.1.31".into(),
            }],
            chrono::Utc::now(),
            3,
        )
        .await
        .unwrap();
    let id = out.new_device_ids[0];
    let name = |db: Db| async move { db.get_device(id).await.unwrap().unwrap().name };

    // A built-in domain goes at once.
    db.set_probe_name(id, "snmp", Some("nas.home.arpa"))
        .await
        .unwrap();
    assert_eq!(name(db.clone()).await.as_deref(), Some("nas"));
    // One that is not: only the built-in `home` would match.
    db.set_probe_name(id, "snmp", Some("nas.ferner.home"))
        .await
        .unwrap();
    assert_eq!(name(db.clone()).await.as_deref(), Some("nas.ferner"));

    // Listed: written any way, stored normalized, and the device renamed.
    let (s, settings) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"local_domains": ["*.Ferner.Home.", " ", "ferner.home"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{settings}");
    assert_eq!(settings["local_domains"], json!(["ferner.home"]));
    assert_eq!(name(db.clone()).await.as_deref(), Some("nas"));

    // The API shows the short name, from the same source.
    let (_, device) = call(&app, "GET", &format!("/api/v1/devices/{id}"), None).await;
    assert_eq!(device["name"], "nas");
    assert_eq!(device["name_source"], "snmp");
}

#[tokio::test]
async fn scan_api_when_disabled() {
    let app = app().await;
    let (s, status) = call(&app, "GET", "/api/v1/scan", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status["enabled"], false);
    assert_eq!(status["last_scan"], Value::Null);
    let (s, err) = call(&app, "POST", "/api/v1/scan", None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(err["error"], "conflict");
}

#[tokio::test]
async fn events_api() {
    let app = app().await;
    let (s, page) = call(&app, "GET", "/api/v1/events", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(page, json!({"events": [], "next_before": null}));

    let (s, _) = call(&app, "GET", "/api/v1/events?limit=0", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "GET", "/api/v1/events?kind=exploded", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "GET", "/api/v1/devices/999/events", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let (_, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:42"]})),
    )
    .await;
    let uri = format!(
        "/api/v1/devices/{}/events?since=2020-01-01T00:00:00Z&kind=online",
        dev["id"]
    );
    let (s, page) = call(&app, "GET", &uri, None).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    assert_eq!(page["events"], json!([]), "adding by hand records no event");
}

#[tokio::test]
async fn tags() {
    let app = app().await;

    // Tags are created on assignment: trimmed, blanks and case-duplicates dropped.
    let (s, a) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:aa:aa:aa:aa:01"], "tags": [" IoT ", "iot", "", "family"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{a}");
    assert_eq!(a["tags"], json!(["family", "IoT"]));

    // Another device reuses the existing spelling.
    let (_, b) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:aa:aa:aa:aa:02"]})),
    )
    .await;
    assert_eq!(b["tags"], json!([]));
    let b_uri = format!("/api/v1/devices/{}", b["id"]);
    let (s, b) = call(
        &app,
        "PATCH",
        &b_uri,
        Some(json!({"tags": ["IOT", "work"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["tags"], json!(["IoT", "work"]));

    // Other PATCH fields leave tags alone.
    let (_, b) = call(&app, "PATCH", &b_uri, Some(json!({"known": false}))).await;
    assert_eq!(b["tags"], json!(["IoT", "work"]));

    let (_, tags) = call(&app, "GET", "/api/v1/tags", None).await;
    let summary: Vec<(String, i64)> = tags
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_string(),
                t["device_count"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [("family".into(), 1), ("IoT".into(), 2), ("work".into(), 1)]
    );

    // Filter the device list by tag, ignoring case.
    let (_, list) = call(&app, "GET", "/api/v1/devices?tag=iot", None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    let (_, list) = call(&app, "GET", "/api/v1/devices?tag=work", None).await;
    assert_eq!(list[0]["id"], b["id"]);

    // Removing the last use deletes the tag.
    call(&app, "PATCH", &b_uri, Some(json!({"tags": ["IoT"]}))).await;
    let (_, tags) = call(&app, "GET", "/api/v1/tags", None).await;
    assert!(tags.as_array().unwrap().iter().all(|t| t["name"] != "work"));

    let id_of = |tags: &Value, name: &str| {
        tags.as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == name)
            .unwrap()["id"]
            .clone()
    };
    let iot = id_of(&tags, "IoT");
    let family = id_of(&tags, "family");

    // Rename: case-only is fine, onto another tag's name is a conflict.
    let (s, t) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tags/{iot}"),
        Some(json!({"name": "iot"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["device_count"], 2);
    let (s, _) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tags/{iot}"),
        Some(json!({"name": "Family"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (s, _) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tags/{iot}"),
        Some(json!({"name": "  "})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (_, b) = call(&app, "GET", &b_uri, None).await;
    assert_eq!(b["tags"], json!(["iot"]));

    // Delete removes it from devices.
    let (s, _) = call(&app, "DELETE", &format!("/api/v1/tags/{iot}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(&app, "DELETE", &format!("/api/v1/tags/{iot}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, b) = call(&app, "GET", &b_uri, None).await;
    assert_eq!(b["tags"], json!([]));

    // Deleting the last device with a tag deletes the tag.
    let (s, _) = call(
        &app,
        "DELETE",
        &format!("/api/v1/devices/{}", a["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(
        &app,
        "PATCH",
        &format!("/api/v1/tags/{family}"),
        Some(json!({"name": "x"})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let long = "x".repeat(51);
    let (s, _) = call(&app, "PATCH", &b_uri, Some(json!({"tags": [long]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn vendor_from_oui() {
    let app = app().await;
    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        // Locally administered first: no vendor; the second MAC has one.
        Some(json!({"macs": ["02:00:00:00:00:01", "00:a0:de:12:34:56"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    assert_eq!(dev["vendor"], "YAMAHA CORPORATION");

    let (_, random) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["da:a1:19:00:00:01"]})),
    )
    .await;
    assert_eq!(random["vendor"], Value::Null);

    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    let vendors: Vec<&Value> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|d| &d["vendor"])
        .collect();
    assert_eq!(vendors, [&json!("YAMAHA CORPORATION"), &Value::Null]);

    // Both devices have a locally administered MAC.
    assert_eq!(dev["random_mac"], true);
    assert_eq!(random["random_mac"], true);
    let (_, factory) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["00:a0:de:00:00:02"]})),
    )
    .await;
    assert_eq!(factory["random_mac"], false);
    let (_, list) = call(&app, "GET", "/api/v1/devices?random_mac=false", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["id"], factory["id"]);
    let (_, list) = call(&app, "GET", "/api/v1/devices?random_mac=true", None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn vendor_overrides() {
    let (app, db) = app_and_db(Live::new()).await;
    let (_, vm) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["bc:24:11:aa:bb:cc"]})),
    )
    .await;
    let (_, qemu) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["52:54:00:12:34:56"]})),
    )
    .await;
    assert_eq!(qemu["vendor"], Value::Null);

    let (s, settings) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"vendor_overrides": [
            {"prefix": "525400", "vendor": "QEMU  VM"},
            {"prefix": "bc-24-11", "vendor": " Proxmox VM "},
        ]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{settings}");
    assert_eq!(
        settings["vendor_overrides"],
        json!([{"prefix": "52:54:00", "vendor": "QEMU VM"}, {"prefix": "BC:24:11", "vendor": "Proxmox VM"}])
    );
    let id = vm["id"].as_i64().unwrap();
    let (_, vm) = call(&app, "GET", &format!("/api/v1/devices/{id}"), None).await;
    assert_eq!(vm["vendor"], "Proxmox VM");
    let (_, list) = call(&app, "GET", "/api/v1/devices?q=qemu", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list[0]["vendor"], "QEMU VM");
    // Still a locally administered MAC.
    assert_eq!(list[0]["random_mac"], true);
    assert_eq!(db.settings().await.unwrap().vendor_overrides.len(), 2);

    for bad in [
        json!([{"prefix": "zz", "vendor": "x"}]),
        json!([{"prefix": "a", "vendor": "x"}]),
        json!([{"prefix": "BC:24:11", "vendor": "  "}]),
        json!([{"prefix": "BC:24:11", "vendor": "x".repeat(101)}]),
        json!([{"prefix": "BC:24:11", "vendor": "a"}, {"prefix": "bc2411", "vendor": "b"}]),
    ] {
        let (s, err) = call(
            &app,
            "PATCH",
            "/api/v1/settings",
            Some(json!({ "vendor_overrides": bad })),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        assert!(
            err["message"]
                .as_str()
                .unwrap()
                .contains("vendor_overrides"),
            "{err}"
        );
    }

    let (s, _) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"vendor_overrides": []})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, vm) = call(&app, "GET", &format!("/api/v1/devices/{id}"), None).await;
    // The registry's name again.
    assert_eq!(vm["vendor"], "Proxmox Server Solutions GmbH");
}

#[tokio::test]
async fn merge_suggestions_api() {
    let (app, db) = app_and_db(Live::new()).await;
    let (s, list) = call(&app, "GET", "/api/v1/merge-suggestions", None).await;
    assert_eq!((s, list), (StatusCode::OK, json!([])));

    let (_, a) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:01"]})),
    )
    .await;
    let (_, b) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:02"]})),
    )
    .await;
    let (a, b) = (a["id"].as_i64().unwrap(), b["id"].as_i64().unwrap());
    for name_mac in ["02:00:00:00:00:01", "02:00:00:00:00:02"] {
        db.record_mdns_host(name_mac, "Sams-iPhone", chrono::Utc::now())
            .await
            .unwrap();
    }
    // Both devices are offline (never seen) with all-random MACs: each may be the other.
    let (_, list) = call(&app, "GET", "/api/v1/merge-suggestions", None).await;
    assert_eq!(
        list,
        json!([
            {"device_id": a, "target_id": b, "matches": [{"signal": "mdns", "name": "Sams-iPhone"}]},
            {"device_id": b, "target_id": a, "matches": [{"signal": "mdns", "name": "Sams-iPhone"}]},
        ])
    );

    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/merge-suggestions/dismiss",
        Some(json!({"device_id": b, "target_id": a})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, list) = call(&app, "GET", "/api/v1/merge-suggestions", None).await;
    assert_eq!(list, json!([]), "the pair is turned down both ways");

    for bad in [
        json!({"device_id": a, "target_id": a}),
        json!({"device_id": a, "target_id": 9999}),
    ] {
        let (s, _) = call(&app, "POST", "/api/v1/merge-suggestions/dismiss", Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn mqtt_api() {
    let (app, _db) = app_and_db(Live::new()).await;
    let (s, status) = call(&app, "GET", "/api/v1/mqtt", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(status["configured"], false);
    assert_eq!(status["connected"], false);

    let (_, d) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:01"], "mqtt_publish": true})),
    )
    .await;
    assert_eq!(d["mqtt_publish"], true);
    let path = format!("/api/v1/devices/{}", d["id"]);
    let (s, d) = call(&app, "PATCH", &path, Some(json!({"mqtt_publish": false}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d["mqtt_publish"], false);
    let (_, d) = call(&app, "PATCH", &path, Some(json!({"name": "Phone"}))).await;
    assert_eq!(d["mqtt_publish"], false, "kept when not given");
}

#[tokio::test]
async fn addresses_api() {
    let (app, db) = app_and_db(Live::new()).await;
    let (s, map) = call(&app, "GET", "/api/v1/addresses", None).await;
    assert_eq!(s, StatusCode::OK);
    // Scanning is off here: no subnet, so nothing to suggest.
    assert_eq!(
        map,
        json!({"cidr": null, "gateway": null, "dhcp_pools": [], "suggested": null, "addresses": []})
    );

    let host = |mac: &str, ip: &str| SeenHost {
        mac: mac.into(),
        ip: ip.into(),
    };
    let now = chrono::Utc::now();
    let out = db
        .apply_sweep(
            &[
                host("aa:00:00:00:0e:01", "192.168.1.20"),
                host("aa:00:00:00:0e:02", "192.168.1.3"),
            ],
            now,
            3,
        )
        .await
        .unwrap();
    let (printer, laptop) = (out.new_device_ids[0], out.new_device_ids[1]);
    call(
        &app,
        "PATCH",
        &format!("/api/v1/devices/{printer}"),
        Some(json!({"name": "Printer", "static_ip": true})),
    )
    .await;
    // The laptop leaves: offline, and it keeps its address.
    for i in 1..=3 {
        db.apply_sweep(
            &[host("aa:00:00:00:0e:01", "192.168.1.20")],
            now + chrono::TimeDelta::minutes(i),
            3,
        )
        .await
        .unwrap();
    }
    // The laptop has a reservation it does not use (yet).
    db.record_router_details(
        &lanlord::router::RouterSnapshot {
            reservations: Some(vec![lanlord::router::Reservation {
                mac: "aa:00:00:00:0e:02".into(),
                ip: Some("192.168.1.50".parse().unwrap()),
            }]),
            ..Default::default()
        },
        now,
    )
    .await
    .unwrap();
    call(
        &app,
        "PATCH",
        &format!("/api/v1/devices/{laptop}"),
        Some(json!({"name": "Laptop"})),
    )
    .await;
    call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(
            json!({"ignore_list": ["192.168.1.7"], "dhcp_pools": ["192.168.1.100-192.168.1.199"]}),
        ),
    )
    .await;

    let (_, map) = call(&app, "GET", "/api/v1/addresses", None).await;
    assert_eq!(map["dhcp_pools"], json!(["192.168.1.100-192.168.1.199"]));
    let list = map["addresses"].as_array().unwrap();
    let ips: Vec<&str> = list.iter().map(|e| e["ip"].as_str().unwrap()).collect();
    // Numeric order. The ignored address is listed only inside the subnet,
    // which is unknown here.
    assert_eq!(ips, ["192.168.1.3", "192.168.1.20", "192.168.1.50"]);
    assert_eq!(list[0]["device"]["id"], laptop);
    assert_eq!(list[0]["device"]["online"], false);
    assert_eq!(list[0]["device"]["static_ip"], false);
    assert!(list[0]["last_seen"].is_string());
    assert_eq!(list[1]["device"]["name"], "Printer");
    assert_eq!(list[1]["device"]["mac"], "aa:00:00:00:0e:01");
    assert_eq!(list[1]["device"]["online"], true);
    assert_eq!(list[1]["device"]["static_ip"], true);
    assert_eq!(list[2]["device"], Value::Null);
    assert_eq!(
        list[2]["reservation"],
        json!({"mac": "aa:00:00:00:0e:02", "device_id": laptop, "device_name": "Laptop"})
    );
}

#[tokio::test]
async fn summary_api() {
    let (app, _db) = app_and_db(Live::new()).await;
    let (s, sum) = call(&app, "GET", "/api/v1/summary", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(sum["total"], 0);
    assert_eq!(sum["new"], 0);
    assert!(sum["last_scan_at"].is_null());

    for body in [
        json!({"macs": ["02:00:00:00:00:01"], "known": false}),
        json!({"macs": ["02:00:00:00:00:02"], "watched": true}),
        json!({"macs": ["02:00:00:00:00:03"]}),
        // Not counted: no MAC, or ignored.
        json!({"name": "Switch"}),
        json!({"macs": ["02:00:00:00:00:04"], "known": false}),
    ] {
        let (s, _) = call(&app, "POST", "/api/v1/devices", Some(body)).await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let (s, _) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"ignore_list": ["02:00:00:00:00:04"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, sum) = call(&app, "GET", "/api/v1/summary", None).await;
    assert_eq!(
        sum,
        json!({
            "total": 3, "online": 0, "offline": 3, "new": 1, "unknown": 1,
            "watched_offline": 1, "last_scan_at": null,
        })
    );
}

#[tokio::test]
async fn merge_rules_api() {
    let (app, db) = app_and_db(Live::new()).await;
    let (_, a) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:01"], "name": "Sam's phone"})),
    )
    .await;
    let (_, b) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Old phone"})),
    )
    .await;
    let (a, b) = (a["id"].as_i64().unwrap(), b["id"].as_i64().unwrap());
    let now = chrono::Utc::now();
    db.record_mdns_host("02:00:00:00:00:01", "Sams-iPhone.local", now)
        .await
        .unwrap();
    db.record_mdns_host("02:00:00:00:00:01", "iPhone.local", now)
        .await
        .unwrap();

    let path = format!("/api/v1/devices/{a}/merge-rules");
    let (s, got) = call(&app, "GET", &path, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        got,
        json!({"rules": [], "seen": [{"name": "Sams-iPhone", "signal": "mdns"}]}),
        "generic names are not offered"
    );

    let (s, got) = call(
        &app,
        "PUT",
        &path,
        Some(json!({"names": [" Sams-iPhone ", "sams iphone", "Sams-iPad"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        got["rules"],
        json!([
            {"name": "Sams-iPhone", "shared_with": []},
            {"name": "Sams-iPad", "shared_with": []},
        ])
    );

    // Another device with the same rule is pointed out.
    call(
        &app,
        "PUT",
        &format!("/api/v1/devices/{b}/merge-rules"),
        Some(json!({"names": ["SAMS-IPHONE"]})),
    )
    .await;
    let (_, got) = call(&app, "GET", &path, None).await;
    assert_eq!(
        got["rules"][0]["shared_with"],
        json!([{"id": b, "name": "Old phone"}])
    );

    for bad in [json!({"names": ["iPhone"]}), json!({"names": [""]})] {
        let (s, body) = call(&app, "PUT", &path, Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    }
    let (s, _) = call(&app, "GET", "/api/v1/devices/9999/merge-rules", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &app,
        "PUT",
        "/api/v1/devices/9999/merge-rules",
        Some(json!({"names": []})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn device_types() {
    let app = app().await;
    // Brother makes printers; the name is more specific than the vendor.
    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Kitchen Echo", "macs": ["00:1b:a9:00:00:01"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    assert_eq!(dev["device_type"], "speaker");
    assert_eq!(dev["device_type_inferred"], "speaker");
    assert_eq!(dev["device_type_user"], Value::Null);
    let uri = format!("/api/v1/devices/{}", dev["id"]);

    // Without the name, the vendor decides.
    let (_, dev) = call(&app, "PATCH", &uri, Some(json!({"name": null}))).await;
    assert_eq!(dev["device_type"], "printer");

    // The user's choice wins; null goes back to automatic.
    let (_, dev) = call(&app, "PATCH", &uri, Some(json!({"device_type": "nas"}))).await;
    assert_eq!(dev["device_type"], "nas");
    assert_eq!(dev["device_type_user"], "nas");
    assert_eq!(dev["device_type_inferred"], "printer");
    let (_, dev) = call(&app, "PATCH", &uri, Some(json!({"comments": "x"}))).await;
    assert_eq!(dev["device_type"], "nas", "other changes keep the type");
    let (_, dev) = call(&app, "PATCH", &uri, Some(json!({"device_type": null}))).await;
    assert_eq!(dev["device_type"], "printer");
    assert_eq!(dev["device_type_user"], Value::Null);

    let (s, _) = call(&app, "PATCH", &uri, Some(json!({"device_type": "toaster"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:09"], "device_type": "tv"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    assert_eq!(dev["device_type"], "tv");
}

#[tokio::test]
async fn live_stream() {
    use std::time::Duration;

    let live = Live::new();
    let app = app_with_live(live.clone()).await;

    let res = app
        .clone()
        .oneshot(Request::get("/api/v1/stream").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "text/event-stream");
    let mut body = res.into_body();
    let mut next_event = async || -> Option<String> {
        let frame = tokio::time::timeout(Duration::from_secs(5), body.frame())
            .await
            .expect("an event within 5 s")?
            .unwrap();
        Some(String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap())
    };

    // A write through the API is announced with what it changes.
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "Attic"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let event = next_event().await.unwrap();
    assert_eq!(
        event,
        "event: change\ndata: {\"topics\":[\"locations\",\"devices\"]}\n\n"
    );

    // Reads and failed writes are not.
    call(&app, "GET", "/api/v1/devices", None).await;
    let (s, _) = call(&app, "POST", "/api/v1/locations", Some(json!({"name": ""}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"retention_days": 30})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let event = next_event().await.unwrap();
    assert!(event.contains(r#"["settings","scan"]"#), "{event}");

    // Shutting down ends the stream.
    live.shutdown();
    assert_eq!(next_event().await, None);
}

#[tokio::test]
async fn metrics_endpoint() {
    let app = app().await;
    for (mac, watched) in [("aa:aa:aa:aa:aa:10", false), ("aa:aa:aa:aa:aa:11", true)] {
        let (s, _) = call(
            &app,
            "POST",
            "/api/v1/devices",
            Some(json!({"macs": [mac], "watched": watched})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let res = app
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("application/openmetrics-text")
    );
    let text =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    for line in [
        r#"lanlord_devices{status="offline",known="true",watched="false"} 1"#,
        r#"lanlord_devices{status="offline",known="true",watched="true"} 1"#,
        "# TYPE lanlord_scan_duration_seconds histogram",
        "lanlord_build_info{version=",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
    assert!(text.ends_with("# EOF\n"));

    // Counts follow the database: a deleted device disappears.
    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    let id = &list[0]["id"];
    call(&app, "DELETE", &format!("/api/v1/devices/{id}"), None).await;
    let res = app
        .clone()
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let text =
        String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(!text.contains(r#"watched="false"} 1"#), "{text}");
}

#[tokio::test]
async fn static_ip_source() {
    let app = app().await;
    let (s, d) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:bb:cc:dd:ee:51"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(d["static_ip"], false);
    assert_eq!(d["static_ip_source"], Value::Null, "left to the router");
    let uri = format!("/api/v1/devices/{}", d["id"]);

    // Unchecking it is a choice too: the router no longer changes it.
    let (_, d) = call(&app, "PATCH", &uri, Some(json!({"static_ip": false}))).await;
    assert_eq!(
        (d["static_ip"].clone(), d["static_ip_source"].clone()),
        (json!(false), json!("user"))
    );
    let (_, d) = call(&app, "PATCH", &uri, Some(json!({"static_ip": true}))).await;
    assert_eq!(
        (d["static_ip"].clone(), d["static_ip_source"].clone()),
        (json!(true), json!("user"))
    );
    // Other changes keep it.
    let (_, d) = call(&app, "PATCH", &uri, Some(json!({"comments": "x"}))).await;
    assert_eq!(d["static_ip_source"], "user");
    // null: back to automatic.
    let (_, d) = call(&app, "PATCH", &uri, Some(json!({"static_ip": null}))).await;
    assert_eq!(
        (d["static_ip"].clone(), d["static_ip_source"].clone()),
        (json!(false), Value::Null)
    );

    let (_, d) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:bb:cc:dd:ee:52"], "static_ip": true})),
    )
    .await;
    assert_eq!(d["static_ip_source"], "user");
}

#[tokio::test]
async fn upnp_details_and_setting() {
    let app = app().await;
    let (_, d) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:bb:cc:dd:ee:61"]})),
    )
    .await;
    assert_eq!(d["model"], Value::Null);
    assert_eq!(d["manufacturer"], Value::Null);
    assert!(d.get("upnp_device_type").is_none(), "internal field");
    let (s, list) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/upnp", d["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list, json!([]));
    let (s, _) = call(&app, "GET", "/api/v1/devices/999999/upnp", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, mdns) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/mdns", d["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(mdns, json!({"hosts": [], "services": []}));
    let (s, _) = call(&app, "GET", "/api/v1/devices/999999/mdns", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, router) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/router", d["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(router, json!({"client": null, "node": null}));
    let (s, _) = call(&app, "GET", "/api/v1/devices/999999/router", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, dhcp) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/dhcp", d["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(dhcp, json!([]));
    assert_eq!(d["os"], Value::Null);
    assert!(d.get("mdns_type_hint").is_none(), "internal field");

    let (_, settings) = call(&app, "GET", "/api/v1/settings", None).await;
    assert_eq!(settings["ssdp_enabled"], true);
    let (s, settings) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"ssdp_enabled": false})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(settings["ssdp_enabled"], false);
    assert_eq!(settings["mdns_enabled"], true);
    let (_, settings) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"mdns_enabled": false})),
    )
    .await;
    assert_eq!(settings["mdns_enabled"], false);
}

/// One JSON-RPC request to the MCP endpoint; returns its `result`.
async fn mcp(app: &Router, method: &str, params: Value) -> Value {
    let (s, res) = call(
        app,
        "POST",
        "/mcp",
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{res}");
    assert_eq!(res["id"], 1);
    res["result"].clone()
}

/// Calls an MCP tool; returns `(is_error, text)`, the text parsed as JSON if it is.
async fn mcp_tool(app: &Router, name: &str, args: Value) -> (bool, Value) {
    let res = mcp(app, "tools/call", json!({"name": name, "arguments": args})).await;
    let text = res["content"][0]["text"].as_str().unwrap();
    let value = serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.into()));
    (res["isError"] == true, value)
}

#[tokio::test]
async fn mcp_tools() {
    let app = app().await;

    let init = mcp(&app, "initialize", json!({"protocolVersion": "2025-06-18"})).await;
    assert_eq!(init["protocolVersion"], "2025-06-18");
    assert_eq!(init["serverInfo"]["name"], "lanlord");
    let init = mcp(&app, "initialize", json!({"protocolVersion": "1999-01-01"})).await;
    assert_eq!(
        init["protocolVersion"], "2025-11-25",
        "unknown version: the newest"
    );

    // Notifications get no answer.
    let (s, _) = call(
        &app,
        "POST",
        "/mcp",
        Some(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    // No event stream.
    let (s, _) = call(&app, "GET", "/mcp", None).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);

    let tools = mcp(&app, "tools/list", json!({})).await;
    let names: Vec<&str> = tools["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "list_devices",
            "get_device_evidence",
            "list_events",
            "list_locations",
            "list_addresses",
            "update_device"
        ]
    );

    let (s, loc) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "Office"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, named) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Printer", "macs": ["aa:bb:cc:dd:ee:01"]})),
    )
    .await;
    let (_, unnamed) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aa:bb:cc:dd:ee:02"], "ip": "192.168.1.20"})),
    )
    .await;
    let id = unnamed["id"].as_i64().unwrap();

    let (err, list) = mcp_tool(&app, "list_devices", json!({})).await;
    assert!(!err, "{list}");
    assert_eq!(list["devices"].as_array().unwrap().len(), 2);
    let (_, list) = mcp_tool(&app, "list_devices", json!({"unnamed": true})).await;
    let ids: Vec<i64> = list["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [id]);
    let (err, msg) = mcp_tool(&app, "list_devices", json!({"status": "sideways"})).await;
    assert!(err, "the API's validation applies: {msg}");

    // A page at a time.
    let (_, page) = mcp_tool(&app, "list_devices", json!({"limit": 1})).await;
    assert_eq!(page["total"], 2);
    assert_eq!(page["devices"][0]["id"], named["id"]);
    assert_eq!(page["next_offset"], 1);
    let (_, page) = mcp_tool(&app, "list_devices", json!({"limit": 1, "offset": 1})).await;
    assert_eq!(page["devices"][0]["id"], id);
    assert_eq!(page["next_offset"], Value::Null);
    let (_, page) = mcp_tool(&app, "list_devices", json!({"offset": 5})).await;
    assert_eq!(page["devices"], json!([]));
    assert_eq!(page["total"], 2);
    for bad in [
        json!({"limit": 0}),
        json!({"limit": 1001}),
        json!({"offset": -1}),
    ] {
        let (err, msg) = mcp_tool(&app, "list_devices", bad.clone()).await;
        assert!(err, "{bad}: {msg}");
    }

    let (err, ev) = mcp_tool(&app, "get_device_evidence", json!({"id": id})).await;
    assert!(!err, "{ev}");
    assert_eq!(ev["device"]["ip"], "192.168.1.20");
    for part in ["dhcp", "upnp"] {
        assert_eq!(ev[part], json!([]), "{part}");
    }
    assert!(ev["mdns"].is_object());
    assert!(ev["router"].is_object());
    assert_eq!(ev["probes"]["results"], json!([]));
    let (err, msg) = mcp_tool(&app, "get_device_evidence", json!({"id": 9999})).await;
    assert!(err);
    assert!(msg.as_str().unwrap().contains("not found"), "{msg}");

    let (_, locs) = mcp_tool(&app, "list_locations", json!({})).await;
    assert_eq!(locs["locations"][0]["id"], loc["id"]);

    let (err, map) = mcp_tool(&app, "list_addresses", json!({})).await;
    assert!(!err, "{map}");
    assert_eq!(map["dhcp_pools"], json!([]));
    assert!(map["addresses"].is_array(), "{map}");

    let (err, dev) = mcp_tool(
        &app,
        "update_device",
        json!({"id": id, "name": "Scanner", "device_type": "printer", "location_id": loc["id"]}),
    )
    .await;
    assert!(!err, "{dev}");
    assert_eq!(dev["name"], "Scanner");
    assert_eq!(dev["name_source"], "user");
    assert_eq!(dev["device_type"], "printer");
    assert_eq!(dev["location_name"], "Office");
    let (err, _) = mcp_tool(&app, "update_device", json!({"id": id, "watched": "yes"})).await;
    assert!(err);
    let (err, dev) = mcp_tool(
        &app,
        "update_device",
        json!({"id": id, "device_type": null}),
    )
    .await;
    assert!(!err);
    assert_eq!(dev["device_type_user"], Value::Null);
    assert_eq!(dev["name"], "Scanner", "omitted fields stay");

    let (err, page) = mcp_tool(&app, "list_events", json!({"device_id": named["id"]})).await;
    assert!(!err, "{page}");
    assert!(page["events"].is_array());

    // Unknown tools and methods are protocol errors.
    let (_, res) = call(
        &app,
        "POST",
        "/mcp",
        Some(
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "nope"}}),
        ),
    )
    .await;
    assert_eq!(res["error"]["code"], -32602);
    let (_, res) = call(
        &app,
        "POST",
        "/mcp",
        Some(json!({"jsonrpc": "2.0", "id": 8, "method": "resources/list"})),
    )
    .await;
    assert_eq!(res["error"]["code"], -32601);
}

#[tokio::test]
async fn export_devices_csv() {
    let app = app().await;
    let (_, loc) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "Office"})),
    )
    .await;
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({
            "name": "=cmd, \"quoted\"",
            "macs": ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"],
            "ip": "192.168.1.10",
            "location_id": loc["id"],
            "tags": ["b", "a"],
            "comments": "line one\nline two",
            "web_url": "https://nas.lan:5001/",
            "static_ip": true,
            "watched": true,
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Printer", "macs": ["aa:bb:cc:00:00:03"]})),
    )
    .await;

    let req = Request::builder()
        .uri("/api/v1/devices.csv")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()[header::CONTENT_TYPE],
        "text/csv; charset=utf-8"
    );
    assert!(
        res.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("devices.csv")
    );
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let mut rows = csv::Reader::from_reader(&bytes[..]);
    assert_eq!(
        rows.headers().unwrap(),
        vec![
            "name",
            "macs",
            "ip",
            "vendor",
            "type",
            "os",
            "location",
            "connected_to",
            "connected_port",
            "tags",
            "comments",
            "web_url",
            "static_ip",
            "watched",
            "known",
            "online",
            "first_seen",
            "last_seen",
        ]
    );
    let rows: Vec<csv::StringRecord> = rows.records().map(Result::unwrap).collect();
    assert_eq!(rows.len(), 2);
    let r = rows
        .iter()
        .find(|r| r[2] == *"192.168.1.10")
        .expect("the first device");
    assert_eq!(&r[0], "'=cmd, \"quoted\"", "formula prefixed, quotes kept");
    assert_eq!(&r[1], "aa:bb:cc:00:00:01; aa:bb:cc:00:00:02");
    assert_eq!(&r[6], "Office");
    assert_eq!((&r[7], &r[8]), ("", ""), "not connected");
    assert_eq!(&r[9], "a; b");
    assert_eq!(&r[10], "line one\nline two");
    assert_eq!(&r[11], "https://nas.lan:5001/");
    assert_eq!(
        (&r[12], &r[13], &r[14], &r[15]),
        ("true", "true", "true", "false")
    );
    assert_eq!(&r[16], "", "never seen");

    // The list filters apply.
    let (_, csv) = call(&app, "GET", "/api/v1/devices.csv?q=printer", None).await;
    let csv = csv.as_str().unwrap();
    assert!(csv.contains("Printer") && !csv.contains("Office"), "{csv}");
    let (_, list) = call(&app, "GET", "/api/v1/devices?has_location=false", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "Printer");
    let (_, list) = call(&app, "GET", "/api/v1/devices?q=AA:BB:CC:00:00:02", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (s, _) = call(&app, "GET", "/api/v1/devices.csv?status=maybe", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn devices_without_macs() {
    let app = app().await;
    let (_, loc) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "Closet"})),
    )
    .await;
    let (s, sw) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Closet switch", "device_type": "switch", "location_id": loc["id"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{sw}");
    assert_eq!(sw["macs"], json!([]));
    assert_eq!(sw["location_name"], "Closet");
    assert_eq!(sw["online"], false);

    for body in [
        json!({"name": "x", "ip": "192.168.1.5"}),
        json!({"name": "x", "watched": true}),
        json!({"name": "  "}),
    ] {
        let (s, err) = call(&app, "POST", "/api/v1/devices", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {err}");
    }
    let path = format!("/api/v1/devices/{}", sw["id"]);
    let (s, _) = call(&app, "PATCH", &path, Some(json!({"watched": true}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "PATCH", &path, Some(json!({"name": null}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(&app, "PATCH", &path, Some(json!({"watched": false}))).await;
    assert_eq!(s, StatusCode::OK);

    // Never online or offline: only listed without a status filter.
    call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Printer", "macs": ["aa:bb:cc:00:00:09"]})),
    )
    .await;
    let (_, all) = call(&app, "GET", "/api/v1/devices", None).await;
    assert_eq!(all.as_array().unwrap().len(), 2);
    let (_, offline) = call(&app, "GET", "/api/v1/devices?status=offline", None).await;
    assert_eq!(offline.as_array().unwrap().len(), 1);
    assert_eq!(offline[0]["name"], "Printer");
    let (_, online) = call(&app, "GET", "/api/v1/devices?status=online", None).await;
    assert_eq!(online, json!([]));
}

#[tokio::test]
async fn wake_device() {
    let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let std::net::SocketAddr::V4(addr) = rx.local_addr().unwrap() else {
        unreachable!()
    };
    let (app, _) = app_with_waker(Live::new(), Waker::to(addr)).await;
    let (s, d) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Desktop", "macs": ["AA-BB-CC-00-11-22"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    let id = d["id"].as_i64().unwrap();

    let (s, body) = call(&app, "POST", &format!("/api/v1/devices/{id}/wake"), None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(
        body,
        json!({"sent_to": addr.to_string(), "macs": ["aa:bb:cc:00:11:22"]})
    );
    let mut buf = [0u8; 200];
    let n = rx.recv(&mut buf).unwrap();
    assert_eq!(buf[..n], magic_packet("aa:bb:cc:00:11:22").unwrap());

    // A device without a MAC, and one that does not exist.
    let (_, d) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Switch"})),
    )
    .await;
    let no_mac = d["id"].as_i64().unwrap();
    let (s, body) = call(
        &app,
        "POST",
        &format!("/api/v1/devices/{no_mac}/wake"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{body}");
    let (s, _) = call(&app, "POST", "/api/v1/devices/9999/wake", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn connected_to() {
    let app = app().await;
    let create = |body: Value| {
        let app = app.clone();
        async move {
            let (s, d) = call(&app, "POST", "/api/v1/devices", Some(body)).await;
            assert_eq!(s, StatusCode::CREATED, "{d}");
            d
        }
    };
    let router =
        create(json!({"name": "Router", "macs": ["aa:00:00:00:00:01"], "device_type": "router"}))
            .await;
    let switch = create(json!({
        "name": "Closet switch", "device_type": "switch", "connected_to_id": router["id"], "connected_port": " 1 ",
    }))
    .await;
    assert_eq!(switch["connected_to_id"], router["id"]);
    assert_eq!(switch["connected_to_name"], "Router");
    assert_eq!(switch["connected_port"], "1");
    assert_eq!(switch["connected_source"], "user");

    let nas = create(json!({"name": "nas", "macs": ["aa:00:00:00:00:02"]})).await;
    let tv = create(json!({"name": "TV", "macs": ["aa:00:00:00:00:03"]})).await;
    let pi = create(json!({"name": "pi", "macs": ["aa:00:00:00:00:04"]})).await;
    let nas_path = format!("/api/v1/devices/{}", nas["id"]);
    let (s, d) = call(
        &app,
        "PATCH",
        &nas_path,
        Some(json!({"connected_to_id": switch["id"], "connected_port": "10"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{d}");
    assert_eq!(
        (&d["connected_port"], &d["connected_source"]),
        (&json!("10"), &json!("user"))
    );
    // The port alone; then a new parent clears the port.
    let (_, d) = call(
        &app,
        "PATCH",
        &nas_path,
        Some(json!({"connected_port": "port 10"})),
    )
    .await;
    assert_eq!(d["connected_port"], "port 10");
    let (_, d) = call(
        &app,
        "PATCH",
        &nas_path,
        Some(json!({"connected_to_id": router["id"]})),
    )
    .await;
    assert_eq!(
        (&d["connected_to_id"], &d["connected_port"]),
        (&router["id"], &Value::Null)
    );
    call(
        &app,
        "PATCH",
        &nas_path,
        Some(json!({"connected_to_id": switch["id"], "connected_port": "10"})),
    )
    .await;
    for (dev, port) in [(&tv, "2"), (&pi, "a")] {
        let path = format!("/api/v1/devices/{}", dev["id"]);
        call(
            &app,
            "PATCH",
            &path,
            Some(json!({"connected_to_id": switch["id"], "connected_port": port})),
        )
        .await;
    }

    // Connected devices, ports in numeric order.
    let (s, list) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/connected", switch["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["TV", "nas", "pi"]);
    let (s, _) = call(&app, "GET", "/api/v1/devices/999/connected", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Invalid links.
    let switch_path = format!("/api/v1/devices/{}", switch["id"]);
    let router_path = format!("/api/v1/devices/{}", router["id"]);
    for (path, body) in [
        (&switch_path, json!({"connected_to_id": switch["id"]})),
        (&switch_path, json!({"connected_to_id": 999})),
        (&router_path, json!({"connected_to_id": nas["id"]})),
        (&router_path, json!({"connected_port": "1"})),
        (&nas_path, json!({"connected_port": "x".repeat(51)})),
    ] {
        let (s, err) = call(&app, "PATCH", path, Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body} -> {err}");
    }
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "x", "connected_port": "1"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Deleting a device others are connected to is refused.
    let (s, err) = call(&app, "DELETE", &switch_path, None).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(err["message"].as_str().unwrap().contains("nas"), "{err}");

    // Clearing the link clears the port and the source.
    for dev in [&nas, &tv, &pi] {
        let path = format!("/api/v1/devices/{}", dev["id"]);
        let (_, d) = call(&app, "PATCH", &path, Some(json!({"connected_to_id": null}))).await;
        assert_eq!(
            (
                &d["connected_to_id"],
                &d["connected_port"],
                &d["connected_source"]
            ),
            (&Value::Null, &Value::Null, &Value::Null)
        );
    }
    let (s, _) = call(&app, "DELETE", &switch_path, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);

    // Through MCP.
    let (is_error, d) = mcp_tool(
        &app,
        "update_device",
        json!({"id": nas["id"], "connected_to_id": router["id"], "connected_port": "4"}),
    )
    .await;
    assert!(!is_error, "{d}");
    assert_eq!(
        (&d["connected_to_id"], &d["connected_port"]),
        (&router["id"], &json!("4"))
    );
}

#[tokio::test]
async fn merge_devices() {
    let app = app().await;
    let (_, keep) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Phone", "macs": ["02:00:00:00:00:01"], "watched": true, "tags": ["family"]})),
    )
    .await;
    let (_, gone) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["02:00:00:00:00:02"], "known": false, "tags": ["new"]})),
    )
    .await;
    let uri = format!("/api/v1/devices/{}/merge", keep["id"]);

    let (s, body) = call(&app, "POST", &uri, Some(json!({"source_id": keep["id"]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let (s, body) = call(&app, "POST", &uri, Some(json!({"source_id": 999}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/devices/999/merge",
        Some(json!({"source_id": gone["id"]})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, "POST", &uri, Some(json!({"source": gone["id"]}))).await;
    assert!(s.is_client_error(), "unknown fields are refused");

    let (s, merged) = call(&app, "POST", &uri, Some(json!({"source_id": gone["id"]}))).await;
    assert_eq!(s, StatusCode::OK, "{merged}");
    assert_eq!(merged["id"], keep["id"]);
    assert_eq!(merged["name"], "Phone");
    assert_eq!(merged["watched"], true);
    assert_eq!(merged["known"], true);
    assert_eq!(
        merged["macs"],
        json!(["02:00:00:00:00:01", "02:00:00:00:00:02"])
    );
    assert_eq!(merged["tags"], json!(["family", "new"]));

    let (s, _) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}", gone["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, page) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}/events?kind=merged", keep["id"]),
        None,
    )
    .await;
    assert_eq!(page["events"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(
        page["events"][0]["detail"],
        format!("device {} (02:00:00:00:00:02)", gone["id"])
    );
}

#[tokio::test]
async fn macs_in_any_notation() {
    let app = app().await;
    let (s, dev) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Printer", "macs": ["AA-BB-CC-00-BE-D1"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{dev}");
    assert_eq!(dev["macs"], json!(["aa:bb:cc:00:be:d1"]));

    // The same MAC in another notation is the same MAC.
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"macs": ["aabb.cc00.bed1"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Search finds it whatever the notation.
    for q in [
        "AA-BB-CC",
        "aabbcc00",
        "aa:bb:cc:00:be:d1",
        "AABB.CC00",
        "be-d1",
    ] {
        let (s, list) = call(&app, "GET", &format!("/api/v1/devices?q={q}"), None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1, "q={q}");
    }
    // A short hex word is still only text: "bed" spans a separator here.
    let (_, list) = call(&app, "GET", "/api/v1/devices?q=bed", None).await;
    assert_eq!(list, json!([]));
}

/// Posts a CSV file to the import endpoint.
async fn import(app: &Router, csv: &str, apply: bool) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/devices/import?apply={apply}"))
        .header(header::CONTENT_TYPE, "text/csv")
        .body(Body::from(csv.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn export(app: &Router) -> String {
    let req = Request::builder()
        .uri("/api/v1/devices.csv")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn import_devices_csv() {
    let (app, db) = app_and_db(Live::new()).await;
    // A device found on the network with an automatic (mDNS) name, and one
    // added by hand.
    let now = chrono::Utc::now();
    db.apply_sweep(
        &[SeenHost {
            mac: "aa:00:00:00:0d:01".into(),
            ip: "192.168.1.40".into(),
        }],
        now,
        3,
    )
    .await
    .unwrap();
    db.record_mdns_host("aa:00:00:00:0d:01", "laptop.local", now)
        .await
        .unwrap();
    db.refresh_mdns_name("aa:00:00:00:0d:01").await.unwrap();
    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Switch", "macs": ["aa:00:00:00:0d:02"], "tags": ["infra"]})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // An unedited export changes nothing: the automatic name stays automatic.
    let csv = export(&app).await;
    let (s, r) = import(&app, &csv, false).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        (&r["created"], &r["updated"], &r["unchanged"]),
        (&json!(0), &json!(0), &json!(2)),
        "{r}"
    );
    assert_eq!(
        r["ignored_columns"],
        json!(["vendor", "os", "online", "first_seen", "last_seen"])
    );

    let csv = "\u{feff}MAC,Name,Location,Tag,connected_to,connected_port,watched,notes\n\
        AA-00-00-00-0D-01,Work laptop,Office,laptop; work,Switch,4,yes,x\n\
        aa:00:00:00:0d:03,New camera,office,,Switch,,,\n\
        ,Patch panel,,,,,,\n\
        aa:00:00:00:0d:02,Switch,,infra,,,,\n\
        \n\
        bogus,Broken,,,,,,\n\
        aa:00:00:00:0d:03,Twice,,,,,,\n\
        aa:00:00:00:0d:04,Linked to nothing,,,Nowhere,2,,\n";
    let (s, r) = import(&app, csv, false).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], false);
    assert_eq!(
        (&r["created"], &r["updated"], &r["unchanged"], &r["failed"]),
        (&json!(3), &json!(1), &json!(1), &json!(2)),
        "{r:#}"
    );
    assert_eq!(r["new_locations"], json!(["Office"]));
    assert_eq!(r["ignored_columns"], json!(["notes"]));
    let rows = r["rows"].as_array().unwrap();
    let lines: Vec<_> = rows.iter().map(|r| r["line"].as_u64().unwrap()).collect();
    assert_eq!(lines, [2, 3, 4, 5, 7, 8, 9]);
    let laptop = &rows[0];
    assert_eq!(laptop["action"], "update");
    let fields: Vec<_> = laptop["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["field"].as_str().unwrap())
        .collect();
    assert_eq!(
        fields,
        [
            "name",
            "location",
            "tags",
            "watched",
            "connected_to",
            "connected_port"
        ]
    );
    assert_eq!(
        laptop["changes"][0],
        json!({"field": "name", "from": "laptop", "to": "Work laptop"})
    );
    assert_eq!(rows[3]["action"], "unchanged");
    assert_eq!(rows[4]["action"], "error");
    assert!(
        rows[5]["error"].as_str().unwrap().contains("line 3"),
        "{}",
        rows[5]
    );
    assert_eq!(rows[6]["action"], "create");
    assert_eq!(
        rows[6]["warnings"],
        json!([
            "connected_to: no device is named Nowhere",
            "connected_port: the device is not connected to anything"
        ])
    );
    // Nothing was written.
    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);

    let (s, r) = import(&app, csv, true).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], true);
    assert_eq!(
        (&r["created"], &r["failed"]),
        (&json!(3), &json!(2)),
        "{r:#}"
    );
    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    let list = list.as_array().unwrap();
    assert_eq!(list.len(), 5);
    let by_name = |n: &str| {
        list.iter()
            .find(|d| d["name"] == n)
            .unwrap_or_else(|| panic!("{n}"))
    };
    let switch_id = by_name("Switch")["id"].clone();
    let laptop = by_name("Work laptop");
    assert_eq!(laptop["name_source"], "user");
    assert_eq!(laptop["location_name"], "Office");
    assert_eq!(laptop["tags"], json!(["laptop", "work"]));
    assert_eq!(laptop["watched"], true);
    assert_eq!(laptop["connected_to_id"], switch_id);
    assert_eq!(laptop["connected_port"], "4");
    let camera = by_name("New camera");
    assert_eq!(camera["macs"], json!(["aa:00:00:00:0d:03"]));
    assert_eq!(camera["location_name"], "Office");
    assert_eq!(camera["connected_to_id"], switch_id);
    assert_eq!(camera["known"], true);
    assert_eq!(by_name("Patch panel")["macs"], json!([]));
    let (_, locs) = call(&app, "GET", "/api/v1/locations", None).await;
    assert_eq!(locs.as_array().unwrap().len(), 1);

    // Importing the same file again: the device without a MAC is matched
    // by name, not added twice.
    let (_, r) = import(&app, csv, false).await;
    assert_eq!(
        (&r["created"], &r["updated"]),
        (&json!(0), &json!(0)),
        "{r:#}"
    );

    // Not a device file.
    let (s, _) = import(&app, "a,b\n1,2\n", false).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// Devices on the ignore list are hidden from the list (and its CSV), and
/// shown with `ignored=true`; changing the list applies at once.
#[tokio::test]
async fn ignored_devices_are_hidden() {
    let (app, db) = app_and_db(Live::new()).await;
    let host = |mac: &str, ip: &str| SeenHost {
        mac: mac.into(),
        ip: ip.into(),
    };
    db.apply_sweep(
        &[
            host("aa:00:00:00:00:01", "192.168.1.10"),
            host("aa:00:00:00:00:02", "172.17.0.2"),
        ],
        chrono::Utc::now(),
        3,
    )
    .await
    .unwrap();
    let ips = |list: &Value| -> Vec<String> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|d| d["ip"].as_str().unwrap().to_string())
            .collect()
    };

    let (s, _) = call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"ignore_list": ["172.17.0.0/16"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    assert_eq!(ips(&list), ["192.168.1.10"]);
    assert_eq!(list[0]["ignored"], false);
    let (_, list) = call(&app, "GET", "/api/v1/devices?ignored=true", None).await;
    assert_eq!(ips(&list), ["172.17.0.2"]);
    assert_eq!(list[0]["ignored"], true);

    call(
        &app,
        "PATCH",
        "/api/v1/settings",
        Some(json!({"ignore_list": []})),
    )
    .await;
    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    assert_eq!(ips(&list).len(), 2);
}

#[tokio::test]
async fn device_list_filters() {
    let (app, db) = app_and_db(Live::new()).await;
    let now = chrono::Utc::now();
    let (_, switch) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "Switch", "device_type": "switch"})),
    )
    .await;
    // YAMAHA from the OUI registry; seen 10 days ago.
    let (_, old) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(
            json!({"name": "Old", "macs": ["00:a0:de:00:00:01"], "device_type": "speaker",
            "connected_to_id": switch["id"]}),
        ),
    )
    .await;
    // Seen now.
    let (_, new) = call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "New", "macs": ["02:00:00:00:00:02"], "device_type": "phone"})),
    )
    .await;
    db.apply_sweep(
        &[SeenHost {
            mac: "00:a0:de:00:00:01".into(),
            ip: "10.0.0.10".into(),
        }],
        now - chrono::Duration::days(10),
        1,
    )
    .await
    .unwrap();
    db.apply_sweep(
        &[SeenHost {
            mac: "02:00:00:00:00:02".into(),
            ip: "10.0.0.11".into(),
        }],
        now,
        1,
    )
    .await
    .unwrap();

    let ids = |list: Value| -> Vec<Value> {
        list.as_array()
            .unwrap()
            .iter()
            .map(|d| d["id"].clone())
            .collect()
    };
    // The switch was never seen: left out of "not seen for".
    let (_, list) = call(&app, "GET", "/api/v1/devices?not_seen_days=7", None).await;
    assert_eq!(ids(list), [old["id"].clone()]);
    let (_, list) = call(&app, "GET", "/api/v1/devices?not_seen_days=30", None).await;
    assert_eq!(ids(list), Vec::<Value>::new());
    let (_, list) = call(&app, "GET", "/api/v1/devices?not_seen_days=0", None).await;
    assert_eq!(ids(list).len(), 2);

    let path = format!("/api/v1/devices?connected_to_id={}", switch["id"]);
    let (_, list) = call(&app, "GET", &path, None).await;
    assert_eq!(ids(list), [old["id"].clone()]);

    let (_, list) = call(
        &app,
        "GET",
        "/api/v1/devices?vendor=yamaha%20corporation",
        None,
    )
    .await;
    assert_eq!(ids(list), [old["id"].clone()]);

    let (_, list) = call(&app, "GET", "/api/v1/devices?device_type=phone", None).await;
    assert_eq!(ids(list), [new["id"].clone()]);
    let (s, _) = call(&app, "GET", "/api/v1/devices?device_type=toaster", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (_, csv) = call(&app, "GET", "/api/v1/devices.csv?device_type=switch", None).await;
    let csv = csv.as_str().unwrap();
    assert!(csv.contains("Switch") && !csv.contains("Old"), "{csv}");
}

#[tokio::test]
async fn import_web_url() {
    let app = app().await;
    call(
        &app,
        "POST",
        "/api/v1/devices",
        Some(json!({"name": "NAS", "macs": ["aa:00:00:00:0e:01"]})),
    )
    .await;
    let csv = "macs,web_url\n\
        aa:00:00:00:0e:01,nas.lan:5001\n\
        aa:00:00:00:0e:02,javascript:alert(1)\n";
    let (s, r) = import(&app, csv, true).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        (&r["updated"], &r["failed"]),
        (&json!(1), &json!(1)),
        "{r:#}"
    );
    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    assert_eq!(list[0]["web_url"], "http://nas.lan:5001", "http:// added");

    // Exported and imported again: no change.
    let (_, r) = import(&app, &export(&app).await, false).await;
    assert_eq!(
        (&r["updated"], &r["unchanged"]),
        (&json!(0), &json!(1)),
        "{r:#}"
    );
}

async fn add_device(app: &Router, body: Value) -> Value {
    let (s, d) = call(app, "POST", "/api/v1/devices", Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{d}");
    d
}

async fn device(app: &Router, id: &Value) -> Value {
    call(app, "GET", &format!("/api/v1/devices/{id}"), None)
        .await
        .1
}

#[tokio::test]
async fn bulk_update_devices() {
    let app = app().await;
    let a = add_device(
        &app,
        json!({"macs": ["aa:aa:aa:aa:bb:01"], "known": false, "tags": ["IoT", "old"]}),
    )
    .await;
    let b = add_device(
        &app,
        json!({"macs": ["aa:aa:aa:aa:bb:02"], "known": false, "tags": ["family"]}),
    )
    .await;
    // No MAC: cannot be watched, everything else still applies.
    let c = add_device(&app, json!({"name": "Closet switch", "known": false})).await;
    let (_, loc) = call(
        &app,
        "POST",
        "/api/v1/locations",
        Some(json!({"name": "Kitchen"})),
    )
    .await;

    let (s, r) = call(
        &app,
        "POST",
        "/api/v1/devices/bulk-update",
        Some(json!({
            "ids": [a["id"], b["id"], c["id"], 99999],
            "location_id": loc["id"],
            "known": true,
            "watched": true,
            "device_type": "smart_home",
            "add_tags": ["iot", "Kitchen"],
            "remove_tags": ["OLD"],
        })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["updated"], json!(3));
    assert_eq!(
        r["skipped"],
        json!([
            {"id": c["id"], "reason": "a device without a MAC address cannot be watched"},
            {"id": 99999, "reason": "not found"},
        ])
    );

    let a = device(&app, &a["id"]).await;
    let b = device(&app, &b["id"]).await;
    let c = device(&app, &c["id"]).await;
    for d in [&a, &b, &c] {
        assert_eq!(d["location_id"], loc["id"]);
        assert_eq!(d["known"], json!(true));
        assert_eq!(d["device_type"], json!("smart_home"));
    }
    assert_eq!(
        (&a["watched"], &b["watched"], &c["watched"]),
        (&json!(true), &json!(true), &json!(false))
    );
    // Added to each device's own tags, existing spelling kept; removed ignoring case.
    assert_eq!(a["tags"], json!(["IoT", "Kitchen"]));
    assert_eq!(b["tags"], json!(["family", "IoT", "Kitchen"]));
    assert_eq!(c["tags"], json!(["IoT", "Kitchen"]));
    let (_, tags) = call(&app, "GET", "/api/v1/tags", None).await;
    let names: Vec<&str> = tags
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["family", "IoT", "Kitchen"], "unused tag pruned");

    // Omitted fields stay; null clears.
    let (s, r) = call(
        &app,
        "POST",
        "/api/v1/devices/bulk-update",
        Some(json!({"ids": [a["id"]], "location_id": null, "device_type": null})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let a = device(&app, &a["id"]).await;
    assert_eq!(a["location_id"], Value::Null);
    assert_eq!(a["known"], json!(true));
    assert_eq!(a["tags"], json!(["IoT", "Kitchen"]));

    // Invalid input changes nothing.
    for body in [
        json!({"ids": [], "known": false}),
        json!({"ids": [a["id"]], "location_id": 4242}),
        json!({"ids": [a["id"]], "known": false, "add_tags": ["x".repeat(51)]}),
        json!({"ids": [a["id"]], "name": "nope"}),
    ] {
        let (s, r) = call(&app, "POST", "/api/v1/devices/bulk-update", Some(body)).await;
        assert!(s.is_client_error(), "{s} {r}");
    }
    assert_eq!(device(&app, &a["id"]).await["known"], json!(true));
}

#[tokio::test]
async fn bulk_update_tag_limit() {
    let app = app().await;
    let full: Vec<String> = (0..50).map(|i| format!("t{i}")).collect();
    let a = add_device(&app, json!({"macs": ["aa:aa:aa:aa:cc:01"], "tags": full})).await;
    let b = add_device(&app, json!({"macs": ["aa:aa:aa:aa:cc:02"]})).await;
    let (_, r) = call(
        &app,
        "POST",
        "/api/v1/devices/bulk-update",
        Some(json!({"ids": [a["id"], b["id"]], "add_tags": ["new"], "known": false})),
    )
    .await;
    assert_eq!(r["updated"], json!(2));
    assert_eq!(r["skipped"][0]["id"], a["id"]);
    let a = device(&app, &a["id"]).await;
    assert_eq!(a["tags"].as_array().unwrap().len(), 50);
    assert_eq!(a["known"], json!(false), "other changes still apply");
    assert_eq!(device(&app, &b["id"]).await["tags"], json!(["new"]));
}

#[tokio::test]
async fn bulk_delete_devices() {
    let app = app().await;
    let router = add_device(
        &app,
        json!({"name": "Router", "macs": ["aa:aa:aa:aa:dd:01"]}),
    )
    .await;
    let switch = add_device(
        &app,
        json!({"name": "Switch", "macs": ["aa:aa:aa:aa:dd:02"], "connected_to_id": router["id"]}),
    )
    .await;
    let tv = add_device(
        &app,
        json!({"name": "TV", "macs": ["aa:aa:aa:aa:dd:03"], "connected_to_id": switch["id"], "tags": ["media"]}),
    )
    .await;
    let lone = add_device(&app, json!({"macs": ["aa:aa:aa:aa:dd:04"]})).await;

    // The TV is not named, so the switch it is connected to stays, and so
    // does the router the switch is connected to.
    let (s, r) = call(
        &app,
        "POST",
        "/api/v1/devices/bulk-delete",
        Some(json!({"ids": [router["id"], switch["id"], lone["id"], 99999]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["deleted"], json!(1));
    assert_eq!(
        r["skipped"],
        json!([
            {"id": router["id"], "reason": "devices are connected to it: Switch"},
            {"id": switch["id"], "reason": "devices are connected to it: TV"},
            {"id": 99999, "reason": "not found"},
        ])
    );
    let (s, _) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{}", lone["id"]),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // All three together: deleted, and the unused tag goes with them.
    let (s, r) = call(
        &app,
        "POST",
        "/api/v1/devices/bulk-delete",
        Some(json!({"ids": [router["id"], switch["id"], tv["id"]]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!((&r["deleted"], &r["skipped"]), (&json!(3), &json!([])));
    let (_, list) = call(&app, "GET", "/api/v1/devices", None).await;
    assert_eq!(list, json!([]));
    let (_, tags) = call(&app, "GET", "/api/v1/tags", None).await;
    assert_eq!(tags, json!([]));

    let (s, _) = call(
        &app,
        "POST",
        "/api/v1/devices/bulk-delete",
        Some(json!({"ids": []})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
