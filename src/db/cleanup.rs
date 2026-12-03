//! Forgetting mDNS and UPnP records stored under the wrong device.
//!
//! Before senders were resolved by ARP (see
//! [`MacResolver`](crate::scan::resolve::MacResolver)), a device announcing
//! from an address the last sweep had stored for another device got its
//! records stored under that other device's MAC. Nothing marks such a row,
//! but they stop changing: since the fix, the real owner's announcements
//! refresh the real owner's rows. So given when the fixed version started
//! (`since`), a row not seen since then is misattributed (or stale) if
//!
//! - its MAC has been online for [`SETTLE`] or more, long enough to have
//!   announced the record again had it been its own; or
//! - the same record (host name, service instance, UPnP UUID) has been seen
//!   since then under another MAC.

use std::collections::{BTreeSet, HashMap, HashSet};

use chrono::{DateTime, TimeDelta, Utc};

use super::{Db, with_pool};

/// How long a device must have been online since the fix for a record it no
/// longer announces to count as not its own. Covers several sweeps (each
/// followed by mDNS queries and an SSDP search) and mDNS rewrites.
pub const SETTLE: TimeDelta = TimeDelta::hours(1);

/// One stored discovery record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    MdnsHost {
        hostname: String,
    },
    MdnsService {
        service: String,
        instance: String,
    },
    Upnp {
        location: String,
        uuid: String,
        friendly_name: Option<String>,
    },
}

impl Record {
    /// What identifies the record across MACs.
    fn key(&self) -> (u8, String) {
        match self {
            Record::MdnsHost { hostname } => (0, hostname.to_ascii_lowercase()),
            Record::MdnsService { service, instance } => (1, format!("{service}/{instance}")),
            Record::Upnp { uuid, .. } => (2, uuid.clone()),
        }
    }

    fn is_mdns(&self) -> bool {
        !matches!(self, Record::Upnp { .. })
    }
}

impl std::fmt::Display for Record {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Record::MdnsHost { hostname } => write!(f, "mDNS host {hostname}"),
            Record::MdnsService { service, instance } => {
                write!(f, "mDNS service {instance} ({service})")
            }
            Record::Upnp {
                location,
                friendly_name,
                ..
            } => match friendly_name {
                Some(n) => write!(f, "UPnP {n} at {location}"),
                None => write!(f, "UPnP {location}"),
            },
        }
    }
}

/// A stored record and the MAC it is stored under.
#[derive(Debug, Clone)]
pub struct Row {
    pub mac: String,
    pub record: Record,
    pub last_seen: DateTime<Utc>,
}

/// Why a row is taken to be misattributed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// Its MAC kept announcing other records but not this one.
    NotAnnouncedAgain,
    /// Another MAC announced it since.
    AnnouncedByAnother,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Reason::NotAnnouncedAgain => "online since, not announced again",
            Reason::AnnouncedByAnother => "announced by another MAC since",
        })
    }
}

/// A row to forget, with its device for display.
#[derive(Debug, Clone)]
pub struct Misattributed {
    pub row: Row,
    pub reason: Reason,
    pub device_id: i64,
    pub device_name: Option<String>,
}

/// The rows of `rows` to forget. `settled` holds the MACs online for
/// [`SETTLE`] or more since `since`.
pub fn misattributed(
    rows: &[Row],
    settled: &HashSet<String>,
    since: DateTime<Utc>,
) -> Vec<(usize, Reason)> {
    let mut fresh: HashMap<(u8, String), HashSet<&str>> = HashMap::new();
    for r in rows.iter().filter(|r| r.last_seen >= since) {
        fresh.entry(r.record.key()).or_default().insert(&r.mac);
    }
    rows.iter()
        .enumerate()
        .filter(|(_, r)| r.last_seen < since)
        .filter_map(|(i, r)| {
            if fresh
                .get(&r.record.key())
                .is_some_and(|macs| macs.iter().any(|m| *m != r.mac))
            {
                Some((i, Reason::AnnouncedByAnother))
            } else if settled.contains(&r.mac) {
                Some((i, Reason::NotAnnouncedAgain))
            } else {
                None
            }
        })
        .collect()
}

type HostRow = (String, String, DateTime<Utc>);
type ServiceRow = (String, String, String, DateTime<Utc>);
type UpnpRow = (String, String, String, Option<String>, DateTime<Utc>);

#[derive(sqlx::FromRow)]
struct MacRow {
    mac: String,
    device_id: i64,
    name: Option<String>,
    online: bool,
    mac_first_seen: Option<DateTime<Utc>>,
    mac_last_seen: Option<DateTime<Utc>>,
    device_last_seen: Option<DateTime<Utc>>,
}

impl Db {
    /// The mDNS and UPnP rows that look misattributed, given when the
    /// fixed version started (see the module docs). The caller checks that
    /// `since` is [`SETTLE`] or more ago.
    pub async fn find_misattributed(
        &self,
        since: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> sqlx::Result<Vec<Misattributed>> {
        let settle_start = now - SETTLE;
        let hosts: Vec<HostRow> = with_pool!(self, p => {
            sqlx::query_as("SELECT mac, hostname, last_seen FROM mdns_hosts")
                .fetch_all(p)
                .await?
        });
        let services: Vec<ServiceRow> = with_pool!(self, p => {
            sqlx::query_as("SELECT mac, service, instance, last_seen FROM mdns_services")
                .fetch_all(p)
                .await?
        });
        let upnp: Vec<UpnpRow> = with_pool!(self, p => {
            sqlx::query_as("SELECT mac, location, uuid, friendly_name, last_seen FROM upnp_devices")
                .fetch_all(p)
                .await?
        });
        let macs: Vec<MacRow> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT m.mac, d.id AS device_id, d.name, d.online, m.first_seen AS mac_first_seen, \
                 m.last_seen AS mac_last_seen, d.last_seen AS device_last_seen \
                 FROM device_macs m JOIN devices d ON d.id = m.device_id",
            )
            .fetch_all(p)
            .await?
        });
        // Came (back) online lately: may not have announced everything yet.
        let recent: Vec<i64> = with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT DISTINCT device_id FROM device_events WHERE kind IN ('new', 'online') AND at > $1",
            )
            .bind(settle_start)
            .fetch_all(p)
            .await?
        });

        let recent: HashSet<i64> = recent.into_iter().collect();
        let settled: HashSet<String> = macs
            .iter()
            .filter(|m| {
                m.online
                    && !recent.contains(&m.device_id)
                    && m.mac_first_seen.is_some_and(|t| t <= settle_start.min(since))
                    // This MAC, not only another of the device's, is online.
                    && m.mac_last_seen.is_some() && m.mac_last_seen >= m.device_last_seen
            })
            .map(|m| m.mac.clone())
            .collect();
        let devices: HashMap<&str, &MacRow> = macs.iter().map(|m| (m.mac.as_str(), m)).collect();

        let mut rows: Vec<Row> = Vec::new();
        rows.extend(hosts.into_iter().map(|(mac, hostname, last_seen)| Row {
            mac,
            record: Record::MdnsHost { hostname },
            last_seen,
        }));
        rows.extend(
            services
                .into_iter()
                .map(|(mac, service, instance, last_seen)| Row {
                    mac,
                    record: Record::MdnsService { service, instance },
                    last_seen,
                }),
        );
        rows.extend(
            upnp.into_iter()
                .map(|(mac, location, uuid, friendly_name, last_seen)| Row {
                    mac,
                    record: Record::Upnp {
                        location,
                        uuid,
                        friendly_name,
                    },
                    last_seen,
                }),
        );

        let mut out: Vec<Misattributed> = misattributed(&rows, &settled, since)
            .into_iter()
            .filter_map(|(i, reason)| {
                let row = rows[i].clone();
                let d = devices.get(row.mac.as_str())?;
                Some(Misattributed {
                    reason,
                    device_id: d.device_id,
                    device_name: d.name.clone(),
                    row,
                })
            })
            .collect();
        out.sort_by(|a, b| {
            (a.device_id, &a.row.mac, a.row.record.key()).cmp(&(
                b.device_id,
                &b.row.mac,
                b.row.record.key(),
            ))
        });
        Ok(out)
    }

    /// Deletes the rows and recomputes the names taken from them.
    pub async fn forget_misattributed(&self, rows: &[Misattributed]) -> sqlx::Result<()> {
        let mut mdns_macs: BTreeSet<&str> = BTreeSet::new();
        let mut upnp_macs: BTreeSet<&str> = BTreeSet::new();
        for m in rows {
            let mac = m.row.mac.as_str();
            with_pool!(self, p => {
                match &m.row.record {
                    Record::MdnsHost { hostname } => {
                        sqlx::query("DELETE FROM mdns_hosts WHERE mac = $1 AND hostname = $2")
                            .bind(mac)
                            .bind(hostname)
                            .execute(p)
                            .await?
                    }
                    Record::MdnsService { service, instance } => {
                        sqlx::query(
                            "DELETE FROM mdns_services WHERE mac = $1 AND service = $2 AND instance = $3",
                        )
                        .bind(mac)
                        .bind(service)
                        .bind(instance)
                        .execute(p)
                        .await?
                    }
                    Record::Upnp { location, .. } => {
                        sqlx::query("DELETE FROM upnp_devices WHERE mac = $1 AND location = $2")
                            .bind(mac)
                            .bind(location)
                            .execute(p)
                            .await?
                    }
                };
            });
            if m.row.record.is_mdns() {
                mdns_macs.insert(mac);
            } else {
                upnp_macs.insert(mac);
            }
        }
        for mac in mdns_macs {
            self.refresh_mdns_name(mac).await?;
        }
        for mac in upnp_macs {
            // Names that start with the device's address lose it, as when
            // they were first stored.
            let ip: Option<String> = with_pool!(self, p => {
                sqlx::query_scalar(
                    "SELECT d.ip FROM devices d JOIN device_macs m ON m.device_id = d.id WHERE m.mac = $1",
                )
                .bind(mac)
                .fetch_optional(p)
                .await?
                .flatten()
            });
            self.refresh_ssdp_name(mac, ip.as_deref()).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(h: u32) -> DateTime<Utc> {
        format!("2026-12-03T{h:02}:00:00Z").parse().unwrap()
    }

    fn service(mac: &str, instance: &str, last_seen: DateTime<Utc>) -> Row {
        Row {
            mac: mac.into(),
            record: Record::MdnsService {
                service: "_airplay._tcp".into(),
                instance: instance.into(),
            },
            last_seen,
        }
    }

    #[test]
    fn forgets_rows_the_owner_no_longer_announces_or_another_does() {
        let since = at(12);
        let rows = vec![
            // A PC that got a TV's records while its address was stale.
            service("pc", "Bedroom TV", at(9)),
            service("tv", "Bedroom TV", at(13)),
            // A phone, online since, holding a record of a TV now off.
            service("phone", "Den TV", at(9)),
            // An offline device's own record: kept.
            service("laptop", "Laptop", at(9)),
            // Refreshed since: kept.
            service("pc", "PC", at(13)),
        ];
        let settled: HashSet<String> = ["pc", "phone", "tv"].map(String::from).into();
        assert_eq!(
            misattributed(&rows, &settled, since),
            vec![
                (0, Reason::AnnouncedByAnother),
                (2, Reason::NotAnnouncedAgain),
            ]
        );
    }

    #[test]
    fn records_are_matched_by_kind_and_key() {
        let since = at(12);
        let rows = vec![
            Row {
                mac: "a".into(),
                record: Record::MdnsHost {
                    hostname: "Speaker".into(),
                },
                last_seen: at(9),
            },
            Row {
                mac: "b".into(),
                record: Record::MdnsHost {
                    hostname: "speaker".into(),
                },
                last_seen: at(13),
            },
            Row {
                mac: "a".into(),
                record: Record::Upnp {
                    location: "http://10.0.0.2/a.xml".into(),
                    uuid: "u1".into(),
                    friendly_name: None,
                },
                last_seen: at(9),
            },
            // Same UUID at another location of the same MAC: not another MAC.
            Row {
                mac: "a".into(),
                record: Record::Upnp {
                    location: "http://10.0.0.2/b.xml".into(),
                    uuid: "u1".into(),
                    friendly_name: None,
                },
                last_seen: at(13),
            },
        ];
        assert_eq!(
            misattributed(&rows, &HashSet::new(), since),
            vec![(0, Reason::AnnouncedByAnother)]
        );
    }
}
