//! Forgetting misattributed mDNS and UPnP records.

use chrono::{TimeDelta, Utc};
use lanlord::db::{Db, SeenHost, cleanup::Reason};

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

const PC: &str = "aa:00:00:00:00:01";
const TV: &str = "aa:00:00:00:00:02";
const LAPTOP: &str = "aa:00:00:00:00:03";

#[tokio::test]
async fn forgets_what_only_the_old_version_stored() {
    let db = db().await;
    let now = Utc::now();
    let mins = |m: i64| now - TimeDelta::minutes(m);

    // Before the fix: all three on the network; the PC got the TV's records.
    db.apply_sweep(
        &[host(PC, 10), host(TV, 20), host(LAPTOP, 30)],
        mins(180),
        1,
    )
    .await
    .unwrap();
    db.record_mdns_host(PC, "bedroom-tv", mins(180))
        .await
        .unwrap();
    db.record_upnp_seen(
        PC,
        "tv-uuid",
        "http://192.168.1.20/desc.xml",
        None,
        None,
        None,
        mins(180),
    )
    .await
    .unwrap();
    db.record_mdns_host(PC, "office-pc", mins(180))
        .await
        .unwrap();
    db.record_mdns_host(LAPTOP, "laptop", mins(180))
        .await
        .unwrap();

    // The fix started two hours ago; the laptop has been off since.
    let since = mins(120);
    for at in [mins(90), mins(5)] {
        db.apply_sweep(&[host(PC, 10), host(TV, 20)], at, 1)
            .await
            .unwrap();
    }
    db.record_mdns_host(TV, "bedroom-tv", mins(10))
        .await
        .unwrap();
    db.record_mdns_host(PC, "office-pc", mins(10))
        .await
        .unwrap();

    let found = db.find_misattributed(since, now).await.unwrap();
    let mut summary: Vec<(String, String, Reason)> = found
        .iter()
        .map(|m| (m.row.mac.clone(), m.row.record.to_string(), m.reason))
        .collect();
    summary.sort();
    assert_eq!(
        summary,
        vec![
            (
                PC.into(),
                "UPnP http://192.168.1.20/desc.xml".into(),
                Reason::NotAnnouncedAgain
            ),
            (
                PC.into(),
                "mDNS host bedroom-tv".into(),
                Reason::AnnouncedByAnother
            ),
        ]
    );

    db.forget_misattributed(&found).await.unwrap();
    let pc = found[0].device_id;
    let hosts: Vec<String> = db
        .mdns_details(pc)
        .await
        .unwrap()
        .hosts
        .into_iter()
        .map(|h| h.hostname)
        .collect();
    assert_eq!(hosts, ["office-pc"]);
    assert!(db.upnp_devices(pc).await.unwrap().is_empty());
    assert!(db.find_misattributed(since, now).await.unwrap().is_empty());
}
