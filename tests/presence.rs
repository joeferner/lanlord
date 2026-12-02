//! Presence logic: applying sweep results to devices.

use chrono::{Duration, Utc};
use lanlord::db::{Db, NewDevice, SeenHost, SweepOutcome};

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

fn host(mac: &str, ip: &str) -> SeenHost {
    SeenHost {
        mac: mac.into(),
        ip: ip.into(),
    }
}

#[tokio::test]
async fn new_known_and_offline() {
    let db = db().await;
    let t0 = Utc::now();

    // A device added by hand, not seen yet.
    let manual = db
        .create_device(NewDevice {
            name: Some("Printer".into()),
            name_source: Some("user".into()),
            macs: vec!["aa:aa:aa:aa:aa:01".into()],
            ..Default::default()
        })
        .await
        .unwrap();

    let out = db
        .apply_sweep(
            &[
                host("aa:aa:aa:aa:aa:01", "10.0.0.5"),
                host("bb:bb:bb:bb:bb:02", "10.0.0.6"),
            ],
            t0,
            2,
        )
        .await
        .unwrap();
    assert_eq!(
        out,
        SweepOutcome {
            seen: 2,
            new_devices: 1,
            new_device_ids: out.new_device_ids.clone(),
            came_online: 1,
            went_offline: 0
        }
    );

    let devices = db.list_devices().await.unwrap();
    assert_eq!(devices.len(), 2);
    let printer = devices.iter().find(|d| d.id == manual.id).unwrap();
    assert!(printer.online);
    assert_eq!(printer.ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(
        printer.name.as_deref(),
        Some("Printer"),
        "user name is kept"
    );
    assert!(printer.first_seen.is_some());
    let new = devices.iter().find(|d| d.id != manual.id).unwrap();
    assert_eq!(out.new_device_ids, [new.id]);
    assert_eq!(new.macs, ["bb:bb:bb:bb:bb:02"]);
    assert_eq!(new.name, None);
    assert!(new.online);
    assert!(!new.known, "devices found by the scanner start unknown");

    // Printer misses one sweep: still online (threshold 2), IP of the other changes.
    let t1 = t0 + Duration::minutes(5);
    let out = db
        .apply_sweep(&[host("bb:bb:bb:bb:bb:02", "10.0.0.9")], t1, 2)
        .await
        .unwrap();
    assert_eq!(out.went_offline, 0);
    assert!(db.get_device(manual.id).await.unwrap().unwrap().online);
    let other = db.get_device(new.id).await.unwrap().unwrap();
    assert_eq!(other.ip.as_deref(), Some("10.0.0.9"));
    assert_eq!(other.first_seen.unwrap().timestamp(), t0.timestamp());
    assert_eq!(other.last_seen.unwrap().timestamp(), t1.timestamp());

    // Second miss: offline.
    let out = db
        .apply_sweep(
            &[host("bb:bb:bb:bb:bb:02", "10.0.0.9")],
            t1 + Duration::minutes(5),
            2,
        )
        .await
        .unwrap();
    assert_eq!(out.went_offline, 1);
    let printer = db.get_device(manual.id).await.unwrap().unwrap();
    assert!(!printer.online);
    assert_eq!(printer.last_seen.unwrap().timestamp(), t0.timestamp());

    // Back again.
    let out = db
        .apply_sweep(
            &[host("aa:aa:aa:aa:aa:01", "10.0.0.5")],
            t1 + Duration::minutes(10),
            2,
        )
        .await
        .unwrap();
    assert_eq!(out.came_online, 1);
    assert_eq!(out.new_devices, 0);
}

#[tokio::test]
async fn manual_devices_never_seen_stay_offline() {
    let db = db().await;
    let d = db
        .create_device(NewDevice {
            macs: vec!["aa:aa:aa:aa:aa:03".into()],
            ..Default::default()
        })
        .await
        .unwrap();
    for _ in 0..3 {
        db.apply_sweep(&[], Utc::now(), 1).await.unwrap();
    }
    let d = db.get_device(d.id).await.unwrap().unwrap();
    assert!(!d.online);
    assert_eq!(d.first_seen, None);
}

#[tokio::test]
async fn settings_round_trip() {
    let db = db().await;
    let mut s = db.settings().await.unwrap();
    assert_eq!(s.scan_interval_secs, 300);
    assert_eq!(s.offline_after_sweeps, 3);
    s.scan_interval_secs = 60;
    db.save_settings(&s).await.unwrap();
    s.offline_after_sweeps = 5;
    db.save_settings(&s).await.unwrap();
    assert_eq!(db.settings().await.unwrap(), s);
}

#[tokio::test]
async fn sweeps_record_events() {
    use lanlord::db::{EventFilter, EventKind};
    let db = db().await;
    let t0 = Utc::now() - Duration::hours(1);
    let mac = "cc:cc:cc:cc:cc:01";

    // new -> ip_change -> offline (after 2 misses) -> online
    db.apply_sweep(&[host(mac, "10.0.0.5")], t0, 2)
        .await
        .unwrap();
    let t1 = t0 + Duration::minutes(5);
    db.apply_sweep(&[host(mac, "10.0.0.7")], t1, 2)
        .await
        .unwrap();
    db.apply_sweep(&[], t1 + Duration::minutes(5), 2)
        .await
        .unwrap();
    db.apply_sweep(&[], t1 + Duration::minutes(10), 2)
        .await
        .unwrap();
    let t4 = t1 + Duration::minutes(15);
    db.apply_sweep(&[host(mac, "10.0.0.7")], t4, 2)
        .await
        .unwrap();

    let all = |limit| EventFilter {
        limit,
        ..Default::default()
    };
    let events = db.list_events(&all(100)).await.unwrap();
    let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            EventKind::Online,
            EventKind::Offline,
            EventKind::IpChange,
            EventKind::New
        ],
        "newest first"
    );
    let ip_change = &events[2];
    assert_eq!(ip_change.ip.as_deref(), Some("10.0.0.7"));
    assert_eq!(ip_change.previous_ip.as_deref(), Some("10.0.0.5"));
    // Offline is stamped with the last sighting, not the sweep that noticed.
    assert_eq!(events[1].at.timestamp(), t1.timestamp());

    // Paging with the cursor returns the rest, in order, without overlap.
    let page1 = db.list_events(&all(2)).await.unwrap();
    let page2 = db
        .list_events(&EventFilter {
            before: Some(page1[1].id),
            ..all(2)
        })
        .await
        .unwrap();
    let ids: Vec<_> = page1.iter().chain(&page2).map(|e| e.id).collect();
    assert_eq!(ids, events.iter().map(|e| e.id).collect::<Vec<_>>());

    // Filters.
    let only_new = db
        .list_events(&EventFilter {
            kind: Some(EventKind::New),
            ..all(100)
        })
        .await
        .unwrap();
    assert_eq!(only_new.len(), 1);
    let recent = db
        .list_events(&EventFilter {
            since: Some(t4),
            ..all(100)
        })
        .await
        .unwrap();
    assert_eq!(recent.len(), 1);

    // Pruning removes old events only.
    let deleted = db.prune_events(t1 + Duration::minutes(1)).await.unwrap();
    assert_eq!(deleted, 3, "new, ip_change and the back-dated offline");
    assert_eq!(db.list_events(&all(100)).await.unwrap().len(), 1);

    // Deleting the device deletes its history.
    let id = events[0].device_id;
    db.delete_device(id).await.unwrap();
    assert!(db.list_events(&all(100)).await.unwrap().is_empty());
}

#[tokio::test]
async fn forgets_stale_random_mac_devices() {
    use lanlord::db::DeviceChanges;
    let db = db().await;
    let t0 = Utc::now() - Duration::days(40);
    let untouched = "fe:4b:5e:92:3d:ec"; // random (locally administered)
    let named = "f6:56:29:d1:bb:48"; // random, named by the user
    let global = "08:bf:b8:17:24:0a"; // a vendor's MAC
    let fresh = "e2:84:8c:6a:18:59"; // random, seen recently
    let ids = db
        .apply_sweep(
            &[
                host(untouched, "10.0.0.5"),
                host(named, "10.0.0.6"),
                host(global, "10.0.0.7"),
            ],
            t0,
            1,
        )
        .await
        .unwrap()
        .new_device_ids;
    let named_id = id_of(&db, named).await.unwrap();
    let d = db.get_device(named_id).await.unwrap().unwrap();
    db.update_device(
        named_id,
        DeviceChanges {
            name: Some("Joe's phone".into()),
            name_source: Some("user".into()),
            ..DeviceChanges::from(&d)
        },
    )
    .await
    .unwrap();
    // All go offline; a new random MAC shows up and stays online.
    let t1 = Utc::now() - Duration::hours(1);
    db.apply_sweep(&[host(fresh, "10.0.0.8")], t1, 1)
        .await
        .unwrap();
    db.apply_sweep(&[host(fresh, "10.0.0.8")], Utc::now(), 1)
        .await
        .unwrap();

    // Nothing is older than the cutoff yet.
    assert!(
        db.forget_stale_random_mac_devices(t0 - Duration::days(1))
            .await
            .unwrap()
            .is_empty()
    );
    let untouched_id = id_of(&db, untouched).await.unwrap();
    let forgotten = db
        .forget_stale_random_mac_devices(Utc::now() - Duration::days(30))
        .await
        .unwrap();
    assert_eq!(forgotten, vec![untouched_id]);
    assert!(db.get_device(untouched_id).await.unwrap().is_none());
    assert_eq!(ids.len(), 3);
    for mac in [named, global, fresh] {
        assert!(id_of(&db, mac).await.is_some(), "{mac} kept");
    }
}

async fn id_of(db: &Db, mac: &str) -> Option<i64> {
    db.list_devices()
        .await
        .unwrap()
        .into_iter()
        .find(|d| d.macs.iter().any(|m| m == mac))
        .map(|d| d.id)
}
