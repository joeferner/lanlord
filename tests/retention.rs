//! Retention of what devices announce: mDNS hosts and services and UPnP root
//! devices go once their MAC has been seen for 30 days without them.

use chrono::{TimeDelta, Utc};

use lanlord::db::{Db, SeenHost};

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

fn host(mac: &str, last: u8) -> SeenHost {
    SeenHost {
        mac: mac.into(),
        ip: format!("192.168.1.{last}"),
    }
}

#[tokio::test]
async fn forgets_what_a_present_device_stopped_announcing() {
    let db = db().await;
    let now = Utc::now();
    let days = |n| now - TimeDelta::days(n);
    let (here, away) = ("aa:00:00:00:00:01", "aa:00:00:00:00:02");

    // Both devices were around 100 days ago; only `here` is around now.
    let mut ids = Vec::new();
    for (mac, last) in [(here, 1), (away, 2)] {
        let out = db
            .apply_sweep(&[host(mac, last)], days(100), 3)
            .await
            .unwrap();
        ids.push(out.new_device_ids[0]);
    }
    let [here_id, away_id] = ids[..] else {
        unreachable!()
    };
    db.apply_sweep(&[host(here, 1)], now, 3).await.unwrap();

    // `here` announced `old-host` and a UPnP device 100 days ago, and still
    // announces `new-host` and another UPnP device.
    db.record_mdns_host(here, "old-host", days(100))
        .await
        .unwrap();
    db.record_mdns_host(here, "new-host", now).await.unwrap();
    db.record_upnp_seen(
        here,
        "uuid:old",
        "http://192.168.1.9:8060/",
        None,
        None,
        None,
        days(100),
    )
    .await
    .unwrap();
    db.record_upnp_seen(
        here,
        "uuid:new",
        "http://192.168.1.1:1400/",
        None,
        None,
        None,
        now,
    )
    .await
    .unwrap();
    // `away` announced `away-host` when last seen, and `ancient-host` 40
    // days before that.
    db.record_mdns_host(away, "away-host", days(100))
        .await
        .unwrap();
    db.record_mdns_host(away, "ancient-host", days(140))
        .await
        .unwrap();

    let pruned = db.prune_stale_evidence().await.unwrap();
    assert_eq!((pruned.mdns, pruned.upnp), (2, 1));

    let hosts = |id| {
        let db = db.clone();
        async move {
            db.mdns_details(id)
                .await
                .unwrap()
                .hosts
                .into_iter()
                .map(|h| h.hostname)
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(hosts(here_id).await, ["new-host"]);
    // Kept while the device is away: it never got the chance to announce.
    assert_eq!(hosts(away_id).await, ["away-host"]);

    let upnp: Vec<_> = db
        .upnp_devices(here_id)
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.location)
        .collect();
    assert_eq!(upnp, ["http://192.168.1.1:1400/"]);

    // The name candidates were rebuilt from what is left.
    let here_device = db.get_device(here_id).await.unwrap().unwrap();
    assert_eq!(here_device.name.as_deref(), Some("new-host"));

    // Nothing more to do the second time.
    assert_eq!(db.prune_stale_evidence().await.unwrap(), Default::default());
}
