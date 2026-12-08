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
    let parent = "ee:e1:e5:62:47:7f"; // random, untouched, but a device is connected to it
    let ids = db
        .apply_sweep(
            &[
                host(untouched, "10.0.0.5"),
                host(named, "10.0.0.6"),
                host(global, "10.0.0.7"),
                host(parent, "10.0.0.9"),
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
    // A switch added by hand is linked to it: forgetting it would break the link.
    db.create_device(NewDevice {
        name: Some("Switch".into()),
        connected_to_id: id_of(&db, parent).await,
        connected_source: Some("user".into()),
        ..Default::default()
    })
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
    assert_eq!(ids.len(), 4);
    for mac in [named, global, fresh, parent] {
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

mod sightings {
    use std::{
        net::Ipv4Addr,
        sync::{Arc, LazyLock},
    };

    use chrono::{Duration, Utc};
    use lanlord::{
        alerts::Alerter,
        db::{Db, EventFilter, EventKind, NewDevice, SightingOutcome},
        live::Live,
        metrics::Metrics,
        oui::Oui,
        presence::{Sighting, Source, Tracker},
        probe::Prober,
        scan::resolve::MacResolver,
    };

    use super::{db, host};

    static OUI: LazyLock<Arc<Oui>> = LazyLock::new(|| Arc::new(Oui::bundled()));

    fn tracker(db: &Db, resolver: MacResolver) -> Tracker {
        Tracker::new(
            db.clone(),
            Live::new(),
            Metrics::new(),
            Alerter::without_task(db.clone(), OUI.clone(), Metrics::new()),
            Prober::disabled(),
            resolver,
        )
    }

    async fn kinds(db: &Db) -> Vec<EventKind> {
        db.list_events(&EventFilter {
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap()
        .iter()
        .map(|e| e.kind)
        .collect()
    }

    #[tokio::test]
    async fn arp_flux_does_not_move_addresses() {
        // A laptop on a dock with Wi-Fi still on: the sweep gave each
        // interface its own address.
        let db = db().await;
        let (eth, wifi) = ("9c:eb:e8:00:00:01", "34:2e:b7:00:00:02");
        let t0 = Utc::now() - Duration::minutes(10);
        db.apply_sweep(&[host(eth, "10.0.0.68"), host(wifi, "10.0.0.62")], t0, 2)
            .await
            .unwrap();
        let ip_of = async |mac: &str| {
            let devices = db.list_devices().await.unwrap();
            let d = devices.iter().find(|d| d.macs == [mac]).unwrap();
            d.ip.clone()
        };

        // The Wi-Fi MAC sends ARP with the dock's address: ignored.
        let out = db
            .apply_sighting(
                wifi,
                Some("10.0.0.68"),
                t0 + Duration::minutes(1),
                true,
                "arp",
            )
            .await
            .unwrap();
        assert!(out.ip_taken && !out.ip_changed && out.device_id.is_some());
        assert_eq!(ip_of(wifi).await.as_deref(), Some("10.0.0.62"));
        assert_eq!(ip_of(eth).await.as_deref(), Some("10.0.0.68"));

        // A MAC not seen yet claiming a taken address waits for the sweep.
        let out = db
            .apply_sighting(
                "aa:00:00:00:00:09",
                Some("10.0.0.68"),
                t0 + Duration::minutes(2),
                true,
                "arp",
            )
            .await
            .unwrap();
        assert!(out.ip_taken && out.device_id.is_none());
        assert_eq!(db.list_devices().await.unwrap().len(), 2);

        // Its own address, or a free one, still counts.
        let out = db
            .apply_sighting(
                eth,
                Some("10.0.0.68"),
                t0 + Duration::minutes(3),
                true,
                "arp",
            )
            .await
            .unwrap();
        assert!(!out.ip_taken);
        let out = db
            .apply_sighting(
                wifi,
                Some("10.0.0.70"),
                t0 + Duration::minutes(4),
                true,
                "arp",
            )
            .await
            .unwrap();
        assert!(!out.ip_taken && out.ip_changed);

        // Once the dock is offline, its old address is free to move.
        for i in 1..=2 {
            db.apply_sweep(&[host(wifi, "10.0.0.70")], t0 + Duration::minutes(4 + i), 2)
                .await
                .unwrap();
        }
        let out = db
            .apply_sighting(
                wifi,
                Some("10.0.0.68"),
                t0 + Duration::minutes(8),
                true,
                "arp",
            )
            .await
            .unwrap();
        assert!(!out.ip_taken && out.ip_changed);
        assert_eq!(ip_of(wifi).await.as_deref(), Some("10.0.0.68"));
    }

    #[tokio::test]
    async fn unknown_macs_are_created_only_when_allowed() {
        let db = db().await;
        let now = Utc::now();
        let out = db
            .apply_sighting("aa:00:00:00:00:01", Some("10.0.0.5"), now, false, "arp")
            .await
            .unwrap();
        assert_eq!(out, SightingOutcome::default());
        let out = db
            .apply_sighting("aa:00:00:00:00:01", None, now, true, "arp")
            .await
            .unwrap();
        assert_eq!(out.device_id, None, "no device without an address");
        assert!(db.list_devices().await.unwrap().is_empty());

        let out = db
            .apply_sighting("aa:00:00:00:00:01", Some("10.0.0.5"), now, true, "arp")
            .await
            .unwrap();
        assert!(out.new && out.device_id.is_some());
        let d = db
            .get_device(out.device_id.unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(d.online);
        assert_eq!(d.ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(kinds(&db).await, [EventKind::New]);
    }

    #[tokio::test]
    async fn a_sighting_brings_a_device_back_and_resets_misses() {
        let db = db().await;
        let mac = "aa:00:00:00:00:02";
        let t0 = Utc::now() - Duration::hours(1);
        db.apply_sweep(&[host(mac, "10.0.0.5")], t0, 2)
            .await
            .unwrap();
        let id = db.list_devices().await.unwrap()[0].id;
        for i in 1..=2 {
            db.apply_sweep(&[], t0 + Duration::minutes(5 * i), 2)
                .await
                .unwrap();
        }
        assert!(!db.get_device(id).await.unwrap().unwrap().online);

        // Seen without an address (a DHCP DISCOVER): noted, still offline.
        let t1 = t0 + Duration::minutes(12);
        let first = t1 - Duration::minutes(3);
        let out = db
            .apply_sighting(mac, None, first, false, "dhcp")
            .await
            .unwrap();
        assert_eq!(
            out,
            SightingOutcome {
                device_id: Some(id),
                asleep: true,
                ..Default::default()
            }
        );

        // Heard again minutes later: back online, IP kept.
        let out = db
            .apply_sighting(mac, None, t1, false, "dhcp")
            .await
            .unwrap();
        assert_eq!(
            out,
            SightingOutcome {
                device_id: Some(id),
                new: false,
                came_online: true,
                ip_changed: false,
                ip_taken: false,
                asleep: false,
            }
        );
        let d = db.get_device(id).await.unwrap().unwrap();
        assert!(d.online);
        assert_eq!(d.ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(d.last_seen.unwrap().timestamp(), t1.timestamp());

        // The miss count started over: one missed sweep keeps it online.
        let out = db
            .apply_sweep(&[], t1 + Duration::minutes(1), 2)
            .await
            .unwrap();
        assert_eq!(out.went_offline, 0);
        let out = db
            .apply_sighting(mac, None, t1 + Duration::minutes(2), false, "arp")
            .await
            .unwrap();
        assert!(!out.came_online);
        let out = db
            .apply_sweep(&[], t1 + Duration::minutes(3), 2)
            .await
            .unwrap();
        assert_eq!(out.went_offline, 0, "the sighting reset the count again");

        // A new address is recorded.
        let out = db
            .apply_sighting(
                mac,
                Some("10.0.0.9"),
                t1 + Duration::minutes(4),
                false,
                "arp",
            )
            .await
            .unwrap();
        assert!(out.ip_changed);
        assert_eq!(
            db.get_device(id).await.unwrap().unwrap().ip.as_deref(),
            Some("10.0.0.9")
        );
        assert_eq!(
            kinds(&db).await,
            [
                EventKind::IpChange,
                EventKind::Online,
                EventKind::Offline,
                EventKind::New
            ]
        );
    }

    #[tokio::test]
    async fn brief_wake_ups_of_a_sleeping_device_record_nothing() {
        // A Chromebook asleep: it wakes every 30 minutes just long enough to
        // renew its DHCP lease, and is asleep again by the next sweep.
        let db = db().await;
        let mac = "aa:00:00:00:00:0b";
        let t0 = Utc::now() - Duration::hours(3);
        db.apply_sweep(&[host(mac, "10.0.0.11")], t0, 1)
            .await
            .unwrap();
        db.apply_sweep(&[], t0 + Duration::minutes(5), 1)
            .await
            .unwrap();
        let id = db.list_devices().await.unwrap()[0].id;
        let events = kinds(&db).await;
        assert_eq!(events, [EventKind::Offline, EventKind::New]);

        for wake in 1..=4 {
            let at = t0 + Duration::minutes(30 * wake);
            // A burst of messages within a few seconds of each other.
            for s in 0..3 {
                let out = db
                    .apply_sighting(mac, None, at + Duration::seconds(s), false, "dhcp")
                    .await
                    .unwrap();
                assert!(out.asleep && !out.came_online, "wake {wake}");
            }
            db.apply_sweep(&[], at + Duration::minutes(5), 1)
                .await
                .unwrap();
            let d = db.get_device(id).await.unwrap().unwrap();
            assert!(!d.online);
            assert_eq!(d.heard_via.as_deref(), Some("dhcp"));
            assert_eq!(
                d.last_seen.unwrap().timestamp(),
                (at + Duration::seconds(2)).timestamp()
            );
        }
        assert_eq!(kinds(&db).await, events, "no online/offline pairs");

        // Awake for real: heard again two minutes on, it comes online.
        let at = t0 + Duration::minutes(150);
        let out = db
            .apply_sighting(mac, None, at, false, "arp")
            .await
            .unwrap();
        assert!(out.asleep);
        let out = db
            .apply_sighting(mac, None, at + Duration::minutes(1), false, "arp")
            .await
            .unwrap();
        assert!(out.asleep, "too soon to tell");
        let out = db
            .apply_sighting(mac, None, at + Duration::minutes(2), false, "arp")
            .await
            .unwrap();
        assert!(out.came_online && !out.asleep);
        let d = db.get_device(id).await.unwrap().unwrap();
        assert!(d.online);
        assert_eq!(d.heard_via, None);

        // Asleep again; a sweep that finds it after one sighting brings it
        // back at once.
        db.apply_sweep(&[], at + Duration::minutes(5), 1)
            .await
            .unwrap();
        let at = at + Duration::minutes(40);
        db.apply_sighting(mac, None, at, false, "mdns")
            .await
            .unwrap();
        assert_eq!(
            db.get_device(id)
                .await
                .unwrap()
                .unwrap()
                .heard_via
                .as_deref(),
            Some("mdns")
        );
        let out = db
            .apply_sweep(&[host(mac, "10.0.0.11")], at + Duration::seconds(30), 1)
            .await
            .unwrap();
        assert_eq!(out.came_online, 1);
        assert_eq!(db.get_device(id).await.unwrap().unwrap().heard_via, None);
    }

    #[tokio::test]
    async fn a_sighting_of_a_manual_device_sets_first_seen() {
        let db = db().await;
        let d = db
            .create_device(NewDevice {
                macs: vec!["aa:00:00:00:00:03".into()],
                ..Default::default()
            })
            .await
            .unwrap();
        let out = db
            .apply_sighting("aa:00:00:00:00:03", None, Utc::now(), false, "arp")
            .await
            .unwrap();
        assert!(out.asleep && !out.came_online, "offline until heard again");
        assert!(
            db.get_device(d.id)
                .await
                .unwrap()
                .unwrap()
                .first_seen
                .is_some()
        );
    }

    #[tokio::test]
    async fn tracker_creates_from_arp_only() {
        let db = db().await;
        let mut t = tracker(&db, MacResolver::stored());
        let ip = Ipv4Addr::new(10, 0, 0, 7);
        let out = t
            .handle(&Sighting::dhcp("AA:00:00:00:00:04", Some(ip)))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.device_id, None);
        assert!(db.list_devices().await.unwrap().is_empty());

        let out = t
            .handle(&Sighting::arp("aa:00:00:00:00:05", ip))
            .await
            .unwrap()
            .unwrap();
        assert!(out.new);
        let d = db
            .get_device(out.device_id.unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.macs, ["aa:00:00:00:00:05"]);
    }

    #[tokio::test]
    async fn tracker_ignores_addresses_no_host_can_have() {
        let db = db().await;
        let mut t = tracker(&db, MacResolver::stored())
            .with_subnet("10.0.0.0/24".parse().unwrap(), "02:00:00:00:00:99");
        // Senders claiming the broadcast or network address, or one from
        // another subnet, are not added.
        // (A MAC each: repeats of one MAC are held back.)
        for (mac, ip) in [
            ("aa:00:00:00:00:21", Ipv4Addr::new(10, 0, 0, 255)),
            ("aa:00:00:00:00:23", Ipv4Addr::new(10, 0, 0, 0)),
            ("aa:00:00:00:00:24", Ipv4Addr::new(192, 168, 1, 5)),
        ] {
            let out = t.handle(&Sighting::arp(mac, ip)).await.unwrap().unwrap();
            assert_eq!(out.device_id, None, "{ip}");
        }
        assert!(db.list_devices().await.unwrap().is_empty());

        // A known device claiming one still counts as seen, at its own address.
        let mac = "aa:00:00:00:00:22";
        db.apply_sweep(&[host(mac, "10.0.0.5")], Utc::now(), 2)
            .await
            .unwrap();
        let out = t
            .handle(&Sighting::dhcp(mac, Some(Ipv4Addr::new(10, 0, 0, 255))))
            .await
            .unwrap()
            .unwrap();
        assert!(out.device_id.is_some() && !out.ip_changed);
        assert_eq!(
            db.list_devices().await.unwrap()[0].ip.as_deref(),
            Some("10.0.0.5")
        );

        // This machine is never a sighting.
        assert_eq!(
            t.handle(&Sighting::arp(
                "02:00:00:00:00:99",
                Ipv4Addr::new(10, 0, 0, 2)
            ))
            .await
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn sightings_match_macs_in_any_notation() {
        let db = db().await;
        let mac = "aa:00:00:00:00:31";
        db.apply_sweep(&[host(mac, "10.0.0.31")], Utc::now(), 2)
            .await
            .unwrap();
        let mut t = tracker(&db, MacResolver::stored());
        for (i, notation) in ["AA-00-00-00-00-31", "aa00.0000.0031"]
            .into_iter()
            .enumerate()
        {
            let sighting = Sighting::dhcp(notation, None);
            assert_eq!(sighting.mac.as_deref(), Some(mac));
            if i == 0 {
                let out = t.handle(&sighting).await.unwrap().unwrap();
                assert!(out.device_id.is_some() && !out.new);
            }
        }
        assert_eq!(
            db.list_devices().await.unwrap().len(),
            1,
            "no second device"
        );
        assert_eq!(
            Sighting::arp("not a mac", Ipv4Addr::new(10, 0, 0, 1)).mac,
            None
        );
    }

    #[tokio::test]
    async fn tracker_holds_back_repeats_but_not_address_changes() {
        let db = db().await;
        let mut t = tracker(&db, MacResolver::stored());
        let mac = "aa:00:00:00:00:06";
        let a = Ipv4Addr::new(10, 0, 0, 8);
        assert!(t.handle(&Sighting::arp(mac, a)).await.unwrap().is_some());
        assert_eq!(t.handle(&Sighting::arp(mac, a)).await.unwrap(), None);
        assert_eq!(
            t.handle(&Sighting::dhcp(mac, None)).await.unwrap(),
            None,
            "no address: a repeat"
        );
        let b = Ipv4Addr::new(10, 0, 0, 9);
        let out = t.handle(&Sighting::arp(mac, b)).await.unwrap().unwrap();
        assert!(out.ip_changed);
    }

    #[tokio::test]
    async fn tracker_resolves_mdns_and_ssdp_senders_without_moving_them() {
        let db = db().await;
        let mac = "aa:00:00:00:00:07";
        let t0 = Utc::now() - Duration::hours(1);
        db.apply_sweep(&[host(mac, "10.0.0.5")], t0, 1)
            .await
            .unwrap();
        db.apply_sweep(&[], t0 + Duration::minutes(5), 1)
            .await
            .unwrap();
        let id = db.list_devices().await.unwrap()[0].id;
        assert!(!db.get_device(id).await.unwrap().unwrap().online);
        // Heard a few minutes ago, so the next sighting brings it back.
        db.apply_sighting(mac, None, Utc::now() - Duration::minutes(3), false, "dhcp")
            .await
            .unwrap();

        // The device now answers for another address than the stored one.
        let now_at = Ipv4Addr::new(10, 0, 0, 20);
        let mut t = tracker(&db, MacResolver::fixed([(now_at, mac.to_string())]));
        let unknown = Ipv4Addr::new(10, 0, 0, 21);
        assert_eq!(
            t.handle(&Sighting::from_ip(Source::Ssdp, unknown))
                .await
                .unwrap(),
            None
        );
        let out = t
            .handle(&Sighting::from_ip(Source::Mdns, now_at))
            .await
            .unwrap()
            .unwrap();
        assert!(out.came_online && !out.ip_changed);
        let d = db.get_device(id).await.unwrap().unwrap();
        assert!(d.online);
        assert_eq!(
            d.ip.as_deref(),
            Some("10.0.0.5"),
            "only ARP and DHCP move it"
        );
        assert_eq!(
            t.handle(&Sighting::from_ip(Source::Ssdp, now_at))
                .await
                .unwrap(),
            None,
            "the same address within a minute is a repeat"
        );
    }

    #[tokio::test]
    async fn tracker_follows_the_setting() {
        let db = db().await;
        let mut s = db.settings().await.unwrap();
        s.passive_presence_enabled = false;
        db.save_settings(&s).await.unwrap();
        let mut t = tracker(&db, MacResolver::stored());
        let out = t
            .handle(&Sighting::arp(
                "aa:00:00:00:00:08",
                Ipv4Addr::new(10, 0, 0, 2),
            ))
            .await
            .unwrap();
        assert_eq!(out, None);
        assert!(db.list_devices().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn online_hosts_for_unicast_retries() {
    let db = db().await;
    let t0 = Utc::now() - Duration::minutes(10);
    let (nas, phone, gone) = (
        "aa:00:00:00:00:02",
        "aa:00:00:00:00:03",
        "aa:00:00:00:00:04",
    );
    db.apply_sweep(
        &[
            host(nas, "10.0.0.2"),
            host(phone, "10.0.0.3"),
            host(gone, "10.0.0.4"),
        ],
        t0,
        1,
    )
    .await
    .unwrap();
    // The phone answers a sweep later; the other one goes offline.
    db.apply_sweep(
        &[host(nas, "10.0.0.2"), host(phone, "10.0.0.3")],
        t0 + Duration::minutes(5),
        1,
    )
    .await
    .unwrap();
    db.apply_sweep(&[host(phone, "10.0.0.3")], t0 + Duration::minutes(6), 3)
        .await
        .unwrap();
    // Online only, seen longest ago first.
    assert_eq!(
        db.online_hosts().await.unwrap(),
        [
            (nas.to_string(), "10.0.0.2".to_string()),
            (phone.to_string(), "10.0.0.3".to_string()),
        ]
    );
}

#[tokio::test]
async fn online_devices_except_this_machine() {
    let db = db().await;
    let own = "02:00:00:00:00:01";
    db.apply_sweep(
        &[host(own, "10.0.0.1"), host("aa:00:00:00:00:02", "10.0.0.2")],
        Utc::now() - Duration::minutes(10),
        1,
    )
    .await
    .unwrap();
    assert_eq!(db.online_device_count_except(own).await.unwrap(), 1);
    // Everyone else gone: only this machine is left online.
    db.apply_sweep(&[host(own, "10.0.0.1")], Utc::now(), 1)
        .await
        .unwrap();
    assert_eq!(db.online_device_count_except(own).await.unwrap(), 0);
}

#[tokio::test]
async fn an_address_belongs_only_to_its_latest_holder() {
    // Roku TVs waking up swap addresses: .63 moves from one to the other.
    let db = db().await;
    let (a, b) = ("c0:d2:f3:00:00:01", "34:2e:b7:00:00:02");
    let t0 = Utc::now() - Duration::minutes(10);
    db.apply_sweep(&[host(a, "10.0.0.63"), host(b, "10.0.0.28")], t0, 2)
        .await
        .unwrap();
    let ip_of = async |mac: &str| {
        let devices = db.list_devices().await.unwrap();
        let d = devices.iter().find(|d| d.macs == [mac]).unwrap();
        d.ip.clone()
    };

    // Only b answers, at a's address: a no longer holds it.
    db.apply_sweep(&[host(b, "10.0.0.63")], t0 + Duration::minutes(1), 2)
        .await
        .unwrap();
    assert_eq!(ip_of(b).await.as_deref(), Some("10.0.0.63"));
    assert_eq!(ip_of(a).await, None);
    assert_eq!(
        db.device_for_ip("10.0.0.63")
            .await
            .unwrap()
            .map(|(_, mac)| mac),
        Some(b.to_string())
    );

    // A new device at b's old address takes it from nobody; a sighting of an
    // offline device's address takes it from that device.
    for i in 2..=3 {
        db.apply_sweep(&[host(a, "10.0.0.28")], t0 + Duration::minutes(i), 2)
            .await
            .unwrap();
    }
    assert_eq!(ip_of(a).await.as_deref(), Some("10.0.0.28"));
    let out = db
        .apply_sighting(
            "aa:00:00:00:00:09",
            Some("10.0.0.63"),
            t0 + Duration::minutes(4),
            true,
            "arp",
        )
        .await
        .unwrap();
    assert!(out.new && !out.ip_taken);
    assert_eq!(ip_of(b).await, None, "b is offline: its address moved on");
    assert_eq!(
        ip_of("aa:00:00:00:00:09").await.as_deref(),
        Some("10.0.0.63")
    );
}

#[tokio::test]
async fn one_mac_holding_several_addresses_is_not_an_address_change() {
    // A Proxmox host on a trunk answers ARP for .40 and .41 with one MAC, on
    // every sweep, in whatever order the replies arrive. It holds both: no
    // sweep is an address change, and both addresses lead to it.
    use lanlord::db::{EventFilter, EventKind};
    let db = db().await;
    let mac = "bc:24:11:00:00:01";
    let t0 = Utc::now() - Duration::minutes(10);
    for i in 0..4 {
        let (first, second) = if i % 2 == 0 {
            ("10.0.0.40", "10.0.0.41")
        } else {
            ("10.0.0.41", "10.0.0.40")
        };
        db.apply_sweep(
            &[host(mac, first), host(mac, second)],
            t0 + Duration::minutes(i),
            2,
        )
        .await
        .unwrap();
    }

    let devices = db.list_devices().await.unwrap();
    assert_eq!(devices.len(), 1, "one MAC is one device");
    let id = devices[0].id;
    let changes = db
        .list_events(&EventFilter {
            kind: Some(EventKind::IpChange),
            limit: 100,
            ..Default::default()
        })
        .await
        .unwrap();
    let changes: Vec<_> = changes
        .iter()
        .map(|e| (e.previous_ip.clone(), e.ip.clone()))
        .collect();
    assert_eq!(
        changes,
        [],
        "holding two addresses is not moving between them"
    );
    for ip in ["10.0.0.40", "10.0.0.41"] {
        assert_eq!(
            db.device_for_ip(ip).await.unwrap().map(|(id, _)| id),
            Some(id),
            "{ip} leads to the device that holds it"
        );
    }
    let ips = async || db.get_device(id).await.unwrap().unwrap().ips;
    let main = async || db.get_device(id).await.unwrap().unwrap().ip;
    assert_eq!(ips().await, ["10.0.0.40", "10.0.0.41"]);
    assert_eq!(main().await.as_deref(), Some("10.0.0.40"));

    // Passive ARP from either address it holds changes nothing.
    for ip in ["10.0.0.41", "10.0.0.40"] {
        let out = db
            .apply_sighting(mac, Some(ip), t0 + Duration::minutes(5), true, "arp")
            .await
            .unwrap();
        assert!(!out.ip_changed);
    }
    assert_eq!(ips().await, ["10.0.0.40", "10.0.0.41"]);

    // Another host takes .40, the main address: .41 takes over, and that
    // is a change, whichever of the two the sweep handles first.
    let other = "aa:00:00:00:00:41";
    let t1 = t0 + Duration::minutes(6);
    db.apply_sweep(&[host(other, "10.0.0.40"), host(mac, "10.0.0.41")], t1, 2)
        .await
        .unwrap();
    assert_eq!(ips().await, ["10.0.0.41"]);
    assert_eq!(main().await.as_deref(), Some("10.0.0.41"));
    assert_eq!(changes_count(&db).await, 1);

    // Gaining an address in a sweep keeps the main one, no event.
    let t2 = t1 + Duration::minutes(1);
    db.apply_sweep(&[host(mac, "10.0.0.41"), host(mac, "10.0.0.9")], t2, 2)
        .await
        .unwrap();
    assert_eq!(ips().await, ["10.0.0.9", "10.0.0.41"], "numeric order");
    assert_eq!(main().await.as_deref(), Some("10.0.0.41"));
    assert_eq!(changes_count(&db).await, 1);

    // Moving: the old addresses leave the list, and that is a change.
    db.apply_sweep(&[host(mac, "10.0.0.50")], t2 + Duration::minutes(1), 2)
        .await
        .unwrap();
    assert_eq!(ips().await, ["10.0.0.50"]);
    assert_eq!(main().await.as_deref(), Some("10.0.0.50"));
    assert_eq!(changes_count(&db).await, 2);
    assert_eq!(db.device_for_ip("10.0.0.41").await.unwrap(), None);

    // A passive sighting at a new address is a move too.
    let out = db
        .apply_sighting(
            mac,
            Some("10.0.0.51"),
            t2 + Duration::minutes(2),
            true,
            "arp",
        )
        .await
        .unwrap();
    assert!(out.ip_changed);
    assert_eq!(ips().await, ["10.0.0.51"]);
}

async fn changes_count(db: &Db) -> usize {
    use lanlord::db::{EventFilter, EventKind};
    db.list_events(&EventFilter {
        kind: Some(EventKind::IpChange),
        limit: 100,
        ..Default::default()
    })
    .await
    .unwrap()
    .len()
}

/// The ignore list (lanlord #66): listed hosts are not added, and devices
/// that match are hidden, never marked offline, and come back when the
/// entry is removed.
#[tokio::test]
async fn ignore_list() {
    use lanlord::db::EventFilter;

    let db = db().await;
    let set_ignored = |list: &[&str]| {
        let db = db.clone();
        let list: Vec<String> = list.iter().map(|s| s.to_string()).collect();
        async move {
            let mut s = db.settings().await.unwrap();
            s.ignore_list = list;
            s.validate().unwrap();
            db.save_settings(&s).await.unwrap();
            db.apply_ignore_list().await.unwrap()
        }
    };
    let by_mac = |mac: &'static str| {
        let db = db.clone();
        async move {
            db.list_devices()
                .await
                .unwrap()
                .into_iter()
                .find(|d| d.macs.iter().any(|m| m == mac))
        }
    };
    let t0 = Utc::now();
    let at = |minutes: i64| t0 + Duration::minutes(minutes);
    let (keep, gone, own) = (
        "aa:00:00:00:00:01",
        "aa:00:00:00:00:02",
        "aa:00:00:00:00:03",
    );

    // Two devices, and this machine itself.
    db.apply_sweep(
        &[
            host(keep, "10.0.0.5"),
            host(gone, "10.0.0.6"),
            host(own, "10.0.0.2"),
        ],
        t0,
        1,
    )
    .await
    .unwrap();

    // Ignoring one device's address and this machine's MAC hides both.
    assert_eq!(set_ignored(&["10.0.0.6", own]).await, 2);
    assert!(by_mac(gone).await.unwrap().ignored);
    assert!(by_mac(own).await.unwrap().ignored);
    assert!(!by_mac(keep).await.unwrap().ignored);
    assert_eq!(set_ignored(&["10.0.0.6", own]).await, 0, "nothing new");

    // Hosts on the list: no new devices (an address, a subnet, a MAC), and
    // ignored devices are not counted, seen or missed.
    let out = db
        .apply_sweep(
            &[
                host(keep, "10.0.0.5"),
                host(own, "10.0.0.2"),
                host("bb:00:00:00:00:01", "172.17.0.3"),
                host("bb:00:00:00:00:02", "10.0.0.20"),
            ],
            at(5),
            1,
        )
        .await
        .unwrap();
    set_ignored(&["10.0.0.6", own, "172.17.0.0/16", "bb:00:00:00:00:02"]).await;
    let out2 = db
        .apply_sweep(
            &[
                host(keep, "10.0.0.5"),
                host("bb:00:00:00:00:01", "172.17.0.3"),
                host("bb:00:00:00:00:02", "10.0.0.20"),
            ],
            at(10),
            1,
        )
        .await
        .unwrap();
    assert_eq!((out2.new_devices, out2.went_offline), (0, 0));
    assert_eq!(out.went_offline, 0, "ignored devices never go offline");
    assert!(by_mac(gone).await.unwrap().online);
    assert!(
        by_mac(own).await.unwrap().last_seen < Some(at(1)),
        "not seen since it was ignored"
    );
    // bb:..:01 was added at 5 minutes, before its subnet was listed; it is
    // hidden now. bb:..:02 was added too and is hidden by its MAC.
    assert!(by_mac("bb:00:00:00:00:01").await.unwrap().ignored);
    assert!(by_mac("bb:00:00:00:00:02").await.unwrap().ignored);

    // Passive sightings of listed hosts change nothing either.
    let seen = db
        .apply_sighting("cc:00:00:00:00:01", Some("172.17.0.9"), at(11), true, "arp")
        .await
        .unwrap();
    assert_eq!(seen.device_id, None);
    assert!(by_mac("cc:00:00:00:00:01").await.is_none());
    let seen = db
        .apply_sighting(gone, Some("10.0.0.7"), at(11), true, "arp")
        .await
        .unwrap();
    assert_eq!(seen.device_id, None, "an ignored device stays as it was");
    assert_eq!(by_mac(gone).await.unwrap().ip.as_deref(), Some("10.0.0.6"));

    // A known device seen at a listed address is hidden at once, rather
    // than going offline.
    db.apply_sighting(keep, Some("172.17.0.10"), at(12), false, "arp")
        .await
        .unwrap();
    assert!(by_mac(keep).await.unwrap().ignored);

    // Events of ignored devices are left out unless one device is asked for.
    let events = |device_id| {
        let db = db.clone();
        async move {
            db.list_events(&EventFilter {
                device_id,
                limit: 100,
                ..Default::default()
            })
            .await
            .unwrap()
        }
    };
    assert!(events(None).await.is_empty(), "every device is ignored now");
    let gone_id = by_mac(gone).await.unwrap().id;
    assert!(!events(Some(gone_id)).await.is_empty());

    // Emptying the list brings every device back; the one that was not
    // swept since goes offline at the next sweep.
    assert_eq!(set_ignored(&[]).await, 5);
    let out = db
        .apply_sweep(&[host(keep, "10.0.0.5")], at(20), 1)
        .await
        .unwrap();
    assert!(out.went_offline >= 1);
    assert!(!by_mac(gone).await.unwrap().online);
    assert!(!events(None).await.is_empty());
}

/// Flapping: at least `flapping_offline_count` offline events within
/// `flapping_window_hours` (lanlord #76).
#[tokio::test]
async fn flapping_devices() {
    let db = db().await;
    let now = Utc::now();
    let (flappy, steady) = ("aa:00:00:00:00:01", "aa:00:00:00:00:02");
    // Flappy drops off 4 times in the last 4 hours, steady once.
    for i in 0..4 {
        let t = now - Duration::hours(4) + Duration::hours(i);
        let both = [host(flappy, "10.0.0.1"), host(steady, "10.0.0.2")];
        let hosts: &[SeenHost] = if i == 0 { &both } else { &both[..1] };
        db.apply_sweep(hosts, t, 1).await.unwrap();
        db.apply_sweep(&[], t + Duration::minutes(5), 1)
            .await
            .unwrap();
    }
    let id = |mac: &'static str| {
        let db = db.clone();
        async move {
            db.list_devices()
                .await
                .unwrap()
                .into_iter()
                .find(|d| d.macs.iter().any(|m| m == mac))
                .unwrap()
                .id
        }
    };
    let (flappy, steady) = (id(flappy).await, id(steady).await);
    let flapping = db.flapping_devices(now).await.unwrap();
    assert!(flapping.contains(&flappy));
    assert!(!flapping.contains(&steady));
    assert!(
        db.list_devices()
            .await
            .unwrap()
            .iter()
            .any(|d| d.id == flappy && d.flapping)
    );

    // Older drops do not count: 3 hours later the first one is out of the
    // 6-hour window.
    assert!(
        db.flapping_devices(now + Duration::hours(3))
            .await
            .unwrap()
            .is_empty()
    );
    // A wider window, or a lower count, catches more; 0 turns it off.
    let mut s = db.settings().await.unwrap();
    s.flapping_window_hours = 12;
    db.save_settings(&s).await.unwrap();
    assert!(
        db.flapping_devices(now + Duration::hours(3))
            .await
            .unwrap()
            .contains(&flappy)
    );
    s.flapping_offline_count = 1;
    db.save_settings(&s).await.unwrap();
    assert_eq!(db.flapping_devices(now).await.unwrap().len(), 2);
    s.flapping_offline_count = 0;
    db.save_settings(&s).await.unwrap();
    assert!(db.flapping_devices(now).await.unwrap().is_empty());
}
