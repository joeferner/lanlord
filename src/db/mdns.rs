//! Host names and DNS-SD services devices announce over mDNS, and the name
//! candidates, manufacturers and models they give.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use super::{Db, with_pool};
use crate::mdns::info::{self, ServiceInfo, Summary};

/// Hosts and services not announced for this long are forgotten.
pub(super) const FORGET_AFTER: TimeDelta = TimeDelta::days(30);

/// What a device announces over mDNS.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct MdnsDetails {
    /// Host names, most recently seen first.
    pub hosts: Vec<MdnsHost>,
    /// Service instances, by service type then name.
    pub services: Vec<MdnsService>,
}

#[derive(Debug, Clone, Serialize, ToSchema, sqlx::FromRow)]
pub struct MdnsHost {
    /// The device's MAC this was announced from.
    pub mac: String,
    /// Without `.local`.
    pub hostname: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct MdnsService {
    /// The device's MAC this was announced from.
    pub mac: String,
    /// Service type, e.g. `_airplay._tcp`.
    pub service: String,
    /// Instance name, e.g. `Living Room`.
    pub instance: String,
    /// Host name the service runs on (SRV record), without `.local`.
    pub hostname: Option<String>,
    pub port: Option<u16>,
    /// TXT record: keys and values.
    pub txt: BTreeMap<String, String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct ServiceRow {
    mac: String,
    service: String,
    instance: String,
    hostname: Option<String>,
    port: Option<i32>,
    txt: Option<String>,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
}

impl ServiceRow {
    fn txt(&self) -> BTreeMap<String, String> {
        self.txt
            .as_deref()
            .and_then(|t| serde_json::from_str(t).ok())
            .unwrap_or_default()
    }
}

/// A service instance as announced; `None` fields were not in the packet and
/// keep what is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdnsServiceSeen {
    pub service: String,
    pub instance: String,
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub txt: Option<BTreeMap<String, String>>,
}

impl Db {
    /// Addresses of online devices (asked for their host names).
    pub async fn online_ips(&self) -> sqlx::Result<Vec<String>> {
        with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT i.ip FROM device_ips i JOIN devices d ON d.id = i.device_id \
                 WHERE d.online ORDER BY d.id, i.ip",
            )
                .fetch_all(p)
                .await
        })
    }

    /// Records a host name. Returns whether it is new for the MAC.
    pub async fn record_mdns_host(
        &self,
        mac: &str,
        hostname: &str,
        at: DateTime<Utc>,
    ) -> sqlx::Result<bool> {
        let hostname = super::text(hostname);
        let hostname = hostname.as_ref();
        with_pool!(self, p => {
            let updated = sqlx::query(
                "UPDATE mdns_hosts SET last_seen = $3 WHERE mac = $1 AND hostname = $2",
            )
            .bind(mac)
            .bind(hostname)
            .bind(at)
            .execute(p)
            .await?
            .rows_affected();
            if updated > 0 {
                return Ok(false);
            }
            sqlx::query(
                "INSERT INTO mdns_hosts (mac, hostname, first_seen, last_seen) VALUES ($1, $2, $3, $3) \
                 ON CONFLICT (mac, hostname) DO UPDATE SET last_seen = excluded.last_seen",
            )
            .bind(mac)
            .bind(hostname)
            .bind(at)
            .execute(p)
            .await?;
            Ok(true)
        })
    }

    /// Records a service instance. Returns whether anything but the time
    /// changed (it is new, or its host, port or TXT record differ).
    pub async fn record_mdns_service(
        &self,
        mac: &str,
        seen: &MdnsServiceSeen,
        at: DateTime<Utc>,
    ) -> sqlx::Result<bool> {
        let txt = seen
            .txt
            .as_ref()
            .map(|t| serde_json::to_string(t).expect("strings serialize"));
        let port = seen.port.map(i32::from);
        let service = super::text(&seen.service);
        let instance = super::text(&seen.instance);
        let hostname = super::opt_text(seen.hostname.as_deref());
        with_pool!(self, p => {
            let old: Option<(Option<String>, Option<i32>, Option<String>)> = sqlx::query_as(
                "SELECT hostname, port, txt FROM mdns_services \
                 WHERE mac = $1 AND service = $2 AND instance = $3",
            )
            .bind(mac)
            .bind(service.as_ref())
            .bind(instance.as_ref())
            .fetch_optional(p)
            .await?;
            let changed = match &old {
                None => true,
                Some((h, po, t)) => {
                    (hostname.is_some() && hostname.as_deref() != h.as_deref())
                        || (port.is_some() && port != *po)
                        || (txt.is_some() && txt != *t)
                }
            };
            sqlx::query(
                "INSERT INTO mdns_services (mac, service, instance, hostname, port, txt, first_seen, last_seen) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $7) \
                 ON CONFLICT (mac, service, instance) DO UPDATE SET \
                 hostname = COALESCE(excluded.hostname, mdns_services.hostname), \
                 port = COALESCE(excluded.port, mdns_services.port), \
                 txt = COALESCE(excluded.txt, mdns_services.txt), last_seen = excluded.last_seen",
            )
            .bind(mac)
            .bind(service.as_ref())
            .bind(instance.as_ref())
            .bind(hostname.as_deref())
            .bind(port)
            .bind(&txt)
            .bind(at)
            .execute(p)
            .await?;
            Ok(changed)
        })
    }

    /// Forgets hosts and services of the MAC not seen for 30 days, makes the
    /// best name of the rest its `mdns` name candidate (or removes the
    /// candidate) and refreshes the device's automatic name. Returns whether
    /// the device name changed.
    pub async fn refresh_mdns_name(&self, mac: &str) -> sqlx::Result<bool> {
        self.forget_mdns_before(mac, Utc::now() - FORGET_AFTER)
            .await?;
        self.set_mdns_name(mac).await
    }

    /// Forgets hosts and services of the MAC last seen before `before`.
    /// Returns how many were forgotten.
    pub(super) async fn forget_mdns_before(
        &self,
        mac: &str,
        before: DateTime<Utc>,
    ) -> sqlx::Result<u64> {
        with_pool!(self, p => {
            let mut forgotten = 0;
            for sql in [
                "DELETE FROM mdns_hosts WHERE mac = $1 AND last_seen < $2",
                "DELETE FROM mdns_services WHERE mac = $1 AND last_seen < $2",
            ] {
                forgotten += sqlx::query(sql).bind(mac).bind(before).execute(p).await?.rows_affected();
            }
            Ok(forgotten)
        })
    }

    /// Makes the best name of the MAC's hosts and services its `mdns` name
    /// candidate (or removes the candidate) and refreshes the device's
    /// automatic name. Returns whether the device name changed.
    pub(super) async fn set_mdns_name(&self, mac: &str) -> sqlx::Result<bool> {
        let now = Utc::now();
        let (services, hosts): (Vec<ServiceRow>, Vec<String>) = with_pool!(self, p => {
            let services = sqlx::query_as(
                "SELECT mac, service, instance, hostname, port, txt, first_seen, last_seen \
                 FROM mdns_services WHERE mac = $1",
            )
            .bind(mac)
            .fetch_all(p)
            .await?;
            let hosts = sqlx::query_scalar(
                "SELECT hostname FROM mdns_hosts WHERE mac = $1 ORDER BY last_seen DESC, hostname",
            )
            .bind(mac)
            .fetch_all(p)
            .await?;
            (services, hosts)
        });
        let infos: Vec<ServiceInfo> = services.iter().map(service_info).collect();
        let hosts: Vec<&str> = hosts.iter().map(String::as_str).collect();
        let name = info::best_name(&infos, &hosts);
        let device_id: Option<i64> = with_pool!(self, p => {
            match &name {
                Some(name) => {
                    sqlx::query(
                        "INSERT INTO mac_names (mac, source, name, updated_at) VALUES ($1, 'mdns', $2, $3) \
                         ON CONFLICT (mac, source) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at",
                    )
                    .bind(mac)
                    .bind(name)
                    .bind(now)
                    .execute(p)
                    .await?;
                }
                None => {
                    sqlx::query("DELETE FROM mac_names WHERE mac = $1 AND source = 'mdns'")
                        .bind(mac)
                        .execute(p)
                        .await?;
                }
            }
            sqlx::query_scalar("SELECT device_id FROM device_macs WHERE mac = $1")
                .bind(mac)
                .fetch_optional(p)
                .await?
        });
        match device_id {
            Some(id) => Ok(self.refresh_auto_names(Some(id)).await? > 0),
            None => Ok(false),
        }
    }

    /// What a device's MACs announce over mDNS.
    pub async fn mdns_details(&self, device_id: i64) -> sqlx::Result<MdnsDetails> {
        let (hosts, services): (Vec<MdnsHost>, Vec<ServiceRow>) = with_pool!(self, p => {
            let hosts = sqlx::query_as(
                "SELECT h.mac, h.hostname, h.first_seen, h.last_seen \
                 FROM mdns_hosts h JOIN device_macs m ON m.mac = h.mac \
                 WHERE m.device_id = $1 ORDER BY h.last_seen DESC, h.hostname",
            )
            .bind(device_id)
            .fetch_all(p)
            .await?;
            let services = sqlx::query_as(
                "SELECT s.mac, s.service, s.instance, s.hostname, s.port, s.txt, s.first_seen, s.last_seen \
                 FROM mdns_services s JOIN device_macs m ON m.mac = s.mac \
                 WHERE m.device_id = $1 ORDER BY s.service, s.instance",
            )
            .bind(device_id)
            .fetch_all(p)
            .await?;
            (hosts, services)
        });
        Ok(MdnsDetails {
            hosts,
            services: services
                .into_iter()
                .map(|r| MdnsService {
                    txt: r.txt(),
                    mac: r.mac,
                    service: r.service,
                    instance: r.instance,
                    hostname: r.hostname,
                    port: r.port.and_then(|p| u16::try_from(p).ok()),
                    first_seen: r.first_seen,
                    last_seen: r.last_seen,
                })
                .collect(),
        })
    }

    /// Manufacturer, model and kind per device (`only`: one device), from its
    /// services.
    pub(crate) async fn mdns_summaries(
        &self,
        only: Option<i64>,
    ) -> sqlx::Result<HashMap<i64, Summary>> {
        let rows: Vec<(i64, String, String, Option<String>)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT m.device_id, s.service, s.instance, s.txt \
                 FROM mdns_services s JOIN device_macs m ON m.mac = s.mac \
                 WHERE $1 IS NULL OR m.device_id = $1 ORDER BY s.service, s.instance",
            )
            .bind(only)
            .fetch_all(p)
            .await?
        });
        let mut by_device: HashMap<i64, Vec<ServiceInfo>> = HashMap::new();
        for (device_id, service, instance, txt) in rows {
            by_device.entry(device_id).or_default().push(ServiceInfo {
                service,
                instance,
                txt: txt
                    .as_deref()
                    .and_then(|t| serde_json::from_str(t).ok())
                    .unwrap_or_default(),
            });
        }
        Ok(by_device
            .into_iter()
            .map(|(id, s)| (id, info::summarize(&s)))
            .filter(|(_, s)| *s != Summary::default())
            .collect())
    }
}

fn service_info(r: &ServiceRow) -> ServiceInfo {
    ServiceInfo {
        service: r.service.clone(),
        instance: r.instance.clone(),
        txt: r.txt(),
    }
}
