//! SSDP/UPnP: recording announcements and fetching descriptions from a fake
//! UPnP device.

use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering},
};

use axum::{Router, extract::State, routing::get};
use chrono::Utc;
use lanlord::{
    db::{Db, DeviceChanges, SeenHost},
    live::Live,
    metrics::Metrics,
    scan::resolve::MacResolver,
    ssdp::{Announcement, Recorder},
};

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

const DESCRIPTION: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:ZonePlayer:1</deviceType>
    <friendlyName>127.0.0.1 - Sonos One - RINCON_1</friendlyName>
    <manufacturer>Sonos, Inc.</manufacturer>
    <modelName>Sonos One</modelName>
    <modelNumber>S18</modelNumber>
  </device>
</root>"#;

/// A UPnP device's web server; counts description requests.
async fn start_device() -> (Arc<AtomicU32>, u16) {
    let hits = Arc::new(AtomicU32::new(0));
    let app = Router::new()
        .route(
            "/desc.xml",
            get(|State(hits): State<Arc<AtomicU32>>| async move {
                hits.fetch_add(1, Ordering::SeqCst);
                DESCRIPTION
            }),
        )
        .route(
            "/dial.xml",
            get(|State(hits): State<Arc<AtomicU32>>| async move {
                hits.fetch_add(1, Ordering::SeqCst);
                DESCRIPTION
            }),
        )
        .route("/big.xml", get(|| async { "x".repeat(70 * 1024) }))
        .route(
            "/html",
            get(|| async { "<html><body>router login</body></html>" }),
        )
        .with_state(hits.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (hits, port)
}

fn announcement(port: u16, path: &str, boot_id: &str) -> Announcement {
    Announcement {
        from: "127.0.0.1".parse().unwrap(),
        uuid: "rincon_1".into(),
        location: format!("http://127.0.0.1:{port}{path}"),
        server: Some("Linux UPnP/1.0 Sonos/80.1".into()),
        boot_id: Some(boot_id.into()),
        config_id: None,
    }
}

async fn device_at_localhost(db: &Db, mac: &str) -> i64 {
    let out = db
        .apply_sweep(
            &[SeenHost {
                mac: mac.into(),
                ip: "127.0.0.1".into(),
            }],
            Utc::now(),
            3,
        )
        .await
        .unwrap();
    out.new_device_ids[0]
}

#[tokio::test]
async fn describes_devices_once_until_something_changes() {
    let db = db().await;
    let (hits, port) = start_device().await;
    let id = device_at_localhost(&db, "aa:00:00:00:00:01").await;
    let mut rec = Recorder::new(db.clone(), Live::new(), Metrics::new());

    rec.record(&announcement(port, "/desc.xml", "1"))
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let upnp = db.upnp_devices(id).await.unwrap();
    assert_eq!(upnp.len(), 1);
    let u = &upnp[0];
    assert_eq!(u.mac, "aa:00:00:00:00:01");
    assert_eq!(u.uuid, "rincon_1");
    assert_eq!(u.server.as_deref(), Some("Linux UPnP/1.0 Sonos/80.1"));
    assert_eq!(u.manufacturer.as_deref(), Some("Sonos, Inc."));
    assert_eq!(u.model_name.as_deref(), Some("Sonos One"));
    assert!(u.description.as_deref().unwrap().contains("ZonePlayer"));
    assert!(u.fetched_at.is_some());
    assert_eq!(u.fetch_error, None);

    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(
        d.name.as_deref(),
        Some("Sonos One - RINCON_1"),
        "the IP prefix Sonos adds is dropped"
    );
    assert_eq!(d.name_source.as_deref(), Some("ssdp"));
    assert_eq!(d.manufacturer.as_deref(), Some("Sonos, Inc."));
    assert_eq!(d.model.as_deref(), Some("Sonos One S18"));
    assert_eq!(
        d.upnp_device_type.as_deref(),
        Some("urn:schemas-upnp-org:device:ZonePlayer:1")
    );

    // Repeats (devices announce once per service) fetch nothing.
    rec.record(&announcement(port, "/desc.xml", "1"))
        .await
        .unwrap();
    let mut fresh = Recorder::new(db.clone(), Live::new(), Metrics::new());
    fresh
        .record(&announcement(port, "/desc.xml", "1"))
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Rebooted (new BOOTID): described again.
    fresh
        .record(&announcement(port, "/desc.xml", "2"))
        .await
        .unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // One UUID announced at two locations (as Rokus do): each is described
    // once, however the announcements alternate.
    for _ in 0..3 {
        for path in ["/dial.xml", "/desc.xml"] {
            let mut r = Recorder::new(db.clone(), Live::new(), Metrics::new());
            r.record(&announcement(port, path, "2")).await.unwrap();
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert_eq!(db.upnp_devices(id).await.unwrap().len(), 2);

    // Two UUIDs with their own boot IDs at one location (also Rokus): no
    // refetch as they alternate.
    for _ in 0..3 {
        for (uuid, boot) in [("other", "7"), ("rincon_1", "2")] {
            let mut a = announcement(port, "/desc.xml", boot);
            a.uuid = uuid.into();
            let mut r = Recorder::new(db.clone(), Live::new(), Metrics::new());
            r.record(&a).await.unwrap();
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn names_by_precedence() {
    let db = db().await;
    let (_, port) = start_device().await;
    let id = device_at_localhost(&db, "aa:00:00:00:00:02").await;
    db.apply_router(
        &[("aa:00:00:00:00:02".into(), "Router name".into())],
        None,
        Utc::now(),
    )
    .await
    .unwrap();
    let mut rec = Recorder::new(db.clone(), Live::new(), Metrics::new());
    rec.record(&announcement(port, "/desc.xml", "1"))
        .await
        .unwrap();
    let d = db.get_device(id).await.unwrap().unwrap();
    assert_eq!(d.name.as_deref(), Some("Router name"), "router beats SSDP");

    // The user's name beats both; clearing it brings the router's back.
    let mut changes = DeviceChanges::from(&d);
    changes.name = Some("Kitchen speaker".into());
    changes.name_source = Some("user".into());
    db.update_device(id, changes.clone()).await.unwrap();
    let mut rec = Recorder::new(db.clone(), Live::new(), Metrics::new());
    rec.record(&announcement(port, "/desc.xml", "9"))
        .await
        .unwrap();
    assert_eq!(
        db.get_device(id).await.unwrap().unwrap().name.as_deref(),
        Some("Kitchen speaker")
    );
}

#[tokio::test]
async fn refuses_bad_locations_and_documents() {
    let db = db().await;
    let (hits, port) = start_device().await;
    let id = device_at_localhost(&db, "aa:00:00:00:00:03").await;
    let mut rec = Recorder::new(db.clone(), Live::new(), Metrics::new());

    // A location on another host is never fetched.
    let mut elsewhere = announcement(port, "/desc.xml", "1");
    elsewhere.location = format!("http://127.0.0.2:{port}/desc.xml");
    rec.record(&elsewhere).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let u = db.upnp_devices(id).await.unwrap().remove(0);
    assert!(
        u.fetch_error
            .unwrap()
            .contains("not on the announcing device")
    );
    assert_eq!(db.get_device(id).await.unwrap().unwrap().name, None);

    for (uuid, path, expected) in [
        ("big", "/big.xml", "larger than 64 KiB"),
        ("html", "/html", "not a UPnP device description"),
        ("missing", "/nope.xml", "404"),
    ] {
        let mut a = announcement(port, path, "1");
        a.uuid = uuid.into();
        rec.record(&a).await.unwrap();
        let u = db
            .upnp_devices(id)
            .await
            .unwrap()
            .into_iter()
            .find(|u| u.uuid == uuid)
            .unwrap();
        let err = u.fetch_error.unwrap_or_default();
        assert!(err.contains(expected), "{path}: {err}");
        assert_eq!(u.fetched_at, None);
    }

    // Unknown senders are ignored until the sweep knows them.
    let mut stranger = announcement(port, "/desc.xml", "1");
    stranger.from = "127.0.0.9".parse().unwrap();
    rec.record(&stranger).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn announcements_go_to_the_current_holder_of_an_address() {
    let db = db().await;
    let (_hits, port) = start_device().await;
    // The last sweep saw the old holder at 127.0.0.1 and the speaker
    // elsewhere; since then the speaker got 127.0.0.1.
    let old_holder = device_at_localhost(&db, "aa:00:00:00:00:04").await;
    let speaker = db
        .apply_sweep(
            &[SeenHost {
                mac: "aa:00:00:00:00:05".into(),
                ip: "127.0.0.9".into(),
            }],
            Utc::now(),
            3,
        )
        .await
        .unwrap()
        .new_device_ids[0];
    let resolver = MacResolver::fixed([(
        "127.0.0.1".parse().unwrap(),
        "aa:00:00:00:00:05".to_string(),
    )]);
    let mut rec = Recorder::new(db.clone(), Live::new(), Metrics::new()).with_resolver(resolver);
    rec.record(&announcement(port, "/desc.xml", "1"))
        .await
        .unwrap();
    assert!(db.upnp_devices(old_holder).await.unwrap().is_empty());
    let u = db.upnp_devices(speaker).await.unwrap();
    assert_eq!(u[0].model_name.as_deref(), Some("Sonos One"));
}
