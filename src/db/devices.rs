use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use utoipa::ToSchema;

use crate::device_type::DeviceType;

use super::{
    BeginWrite, Db,
    tags::{prune_unused_tags, set_device_tags},
    with_pool,
};

/// A device on the network, identified by one or more MAC addresses.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct Device {
    pub id: i64,
    /// Display name; `null` if no name is known.
    pub name: Option<String>,
    /// Where `name` came from: `user`, `router`, `mdns`, `dhcp`, ...
    pub name_source: Option<String>,
    pub location_id: Option<i64>,
    pub location_name: Option<String>,
    /// The device this one is plugged into or connected to over Wi-Fi (a
    /// switch, router or access point).
    pub connected_to_id: Option<i64>,
    /// That device's name.
    pub connected_to_name: Option<String>,
    /// Port on that device, free text, e.g. `3`.
    pub connected_port: Option<String>,
    /// Where the link came from: `user` (kept as is) or `router` (a Wi-Fi
    /// client of a mesh unit); `null`: nothing has set it.
    pub connected_source: Option<String>,
    pub comments: Option<String>,
    /// The device's own web UI, an `http` or `https` URL set by the user.
    pub web_url: Option<String>,
    /// MAC addresses, lowercase and colon-separated.
    pub macs: Vec<String>,
    /// Tag names, sorted ignoring case.
    pub tags: Vec<String>,
    /// Manufacturer of the first MAC with a known one (IEEE OUI registry).
    /// `null` if unknown, e.g. for random/private MACs.
    pub vendor: Option<String>,
    /// Manufacturer the device reports over UPnP or mDNS, or an active
    /// probe found (e.g. from its SNMP object ID).
    pub manufacturer: Option<String>,
    /// Model the device reports over UPnP (model name and number) or mDNS,
    /// or an active probe found (e.g. over SNMP).
    pub model: Option<String>,
    /// UPnP device type of its first root device; feeds the type guess.
    #[serde(skip)]
    pub upnp_device_type: Option<String>,
    /// The kind of device its mDNS services suggest; feeds the type guess.
    #[serde(skip)]
    pub mdns_type_hint: Option<DeviceType>,
    /// Operating system guessed from its DHCP fingerprint, e.g. `Windows`,
    /// `Android 14`, `iOS`, or else found by an active probe.
    pub os: Option<String>,
    /// The kind of device its operating system suggests; feeds the type guess.
    #[serde(skip)]
    pub os_type_hint: Option<DeviceType>,
    /// The kind of device its active probes suggest; feeds the type guess.
    #[serde(skip)]
    pub probe_type_hint: Option<DeviceType>,
    /// At least one MAC is random/private (locally administered): the device
    /// may show up again under a new MAC, as a new device.
    pub random_mac: bool,
    /// Kind of device: `device_type_user` if set, otherwise `device_type_inferred`.
    pub device_type: Option<DeviceType>,
    /// Kind of device as set by the user; `null` means automatic.
    pub device_type_user: Option<DeviceType>,
    /// Kind of device guessed from its name and vendor.
    pub device_type_inferred: Option<DeviceType>,
    /// Last known IPv4 address: the main one, if it holds several.
    pub ip: Option<String>,
    /// Every address the device holds, `ip` among them, in numeric order. A
    /// host can answer for several at once (a VM host on a trunk).
    pub ips: Vec<String>,
    /// The address is reserved for this device (e.g. a DHCP reservation).
    pub static_ip: bool,
    /// Where `static_ip` came from: `user` (kept as is) or `router` (a DHCP
    /// reservation); `null`: automatic, nothing has set it.
    pub static_ip_source: Option<String>,
    /// Watched devices get up/down alerts.
    pub watched: bool,
    /// Its presence is published over MQTT (and announced to Home Assistant
    /// through MQTT discovery), for presence detection elsewhere.
    pub mqtt_publish: bool,
    /// Minutes this device may be offline before a down alert; `null` uses
    /// the `alert_down_grace_minutes` setting.
    pub alert_grace_minutes: Option<u32>,
    /// The user recognizes this device. Devices found by the scanner start unknown.
    pub known: bool,
    /// One of its MACs or addresses is on the ignore list (the
    /// `ignore_list` setting): hidden from the device list, events and
    /// metrics, and never marked offline.
    pub ignored: bool,
    pub online: bool,
    /// It went offline often lately (see the `flapping_offline_count`
    /// setting), like a phone that dozes off: its down alerts wait until it
    /// stops.
    pub flapping: bool,
    /// `null` for devices added by hand that the scanner has not seen yet.
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    /// Offline, but heard between sweeps since it went offline (`dhcp`,
    /// `arp`, `mdns` or `ssdp`, the latest; at `last_seen`): likely asleep,
    /// waking now and then. `null` while online.
    pub heard_via: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// A device to insert. MACs must already be normalized.
#[derive(Debug, Default)]
pub struct NewDevice {
    pub name: Option<String>,
    pub name_source: Option<String>,
    pub location_id: Option<i64>,
    pub connected_to_id: Option<i64>,
    pub connected_port: Option<String>,
    pub connected_source: Option<String>,
    pub comments: Option<String>,
    pub web_url: Option<String>,
    pub macs: Vec<String>,
    /// Tag names, trimmed and without duplicates (ignoring case).
    pub tags: Vec<String>,
    pub ip: Option<String>,
    pub static_ip: bool,
    pub static_ip_source: Option<String>,
    pub watched: bool,
    pub mqtt_publish: bool,
    pub alert_grace_minutes: Option<u32>,
    pub known: bool,
    pub device_type: Option<DeviceType>,
}

/// The user-editable fields of a device, applied as a whole.
#[derive(Debug, Clone)]
pub struct DeviceChanges {
    pub name: Option<String>,
    pub name_source: Option<String>,
    pub location_id: Option<i64>,
    pub connected_to_id: Option<i64>,
    pub connected_port: Option<String>,
    pub connected_source: Option<String>,
    pub comments: Option<String>,
    pub web_url: Option<String>,
    pub static_ip: bool,
    pub static_ip_source: Option<String>,
    pub watched: bool,
    pub mqtt_publish: bool,
    pub alert_grace_minutes: Option<u32>,
    pub known: bool,
    /// Tag names, trimmed and without duplicates (ignoring case).
    pub tags: Vec<String>,
    pub device_type: Option<DeviceType>,
}

impl From<&Device> for DeviceChanges {
    fn from(d: &Device) -> Self {
        Self {
            name: d.name.clone(),
            name_source: d.name_source.clone(),
            location_id: d.location_id,
            connected_to_id: d.connected_to_id,
            connected_port: d.connected_port.clone(),
            connected_source: d.connected_source.clone(),
            comments: d.comments.clone(),
            web_url: d.web_url.clone(),
            static_ip: d.static_ip,
            static_ip_source: d.static_ip_source.clone(),
            watched: d.watched,
            mqtt_publish: d.mqtt_publish,
            alert_grace_minutes: d.alert_grace_minutes,
            known: d.known,
            tags: d.tags.clone(),
            device_type: d.device_type_user,
        }
    }
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: i64,
    name: Option<String>,
    name_source: Option<String>,
    location_id: Option<i64>,
    location_name: Option<String>,
    connected_to_id: Option<i64>,
    connected_to_name: Option<String>,
    connected_port: Option<String>,
    connected_source: Option<String>,
    comments: Option<String>,
    web_url: Option<String>,
    ip: Option<String>,
    static_ip: bool,
    static_ip_source: Option<String>,
    watched: bool,
    mqtt_publish: bool,
    alert_grace_minutes: Option<i32>,
    known: bool,
    ignored: bool,
    device_type: Option<String>,
    online: bool,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    heard_via: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl DeviceRow {
    fn into_device(self, macs: Vec<String>, tags: Vec<String>, mut ips: Vec<String>) -> Device {
        ips.sort_by_key(|ip| ip.parse::<std::net::IpAddr>().ok());
        Device {
            id: self.id,
            name: self.name,
            name_source: self.name_source,
            location_id: self.location_id,
            location_name: self.location_name,
            connected_to_id: self.connected_to_id,
            connected_to_name: self.connected_to_name,
            connected_port: self.connected_port,
            connected_source: self.connected_source,
            comments: self.comments,
            web_url: self.web_url,
            macs,
            tags,
            vendor: None,
            manufacturer: None,
            model: None,
            upnp_device_type: None,
            mdns_type_hint: None,
            os: None,
            os_type_hint: None,
            probe_type_hint: None,
            random_mac: false,
            device_type: None,
            device_type_user: self.device_type.as_deref().and_then(DeviceType::parse),
            device_type_inferred: None,
            ip: self.ip,
            ips,
            static_ip: self.static_ip,
            static_ip_source: self.static_ip_source,
            watched: self.watched,
            mqtt_publish: self.mqtt_publish,
            alert_grace_minutes: self.alert_grace_minutes.and_then(|m| u32::try_from(m).ok()),
            known: self.known,
            ignored: self.ignored,
            online: self.online,
            flapping: false,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            heard_via: self.heard_via,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }
}

impl Device {
    /// Fills in what is derived rather than stored: the vendor from the MACs
    /// and the guessed device type (also from what the device reports over
    /// UPnP and mDNS, and what probes found).
    pub fn enrich(mut self, oui: &crate::oui::Oui) -> Self {
        self.vendor = self
            .macs
            .iter()
            .find_map(|m| oui.vendor(m))
            .map(|v| v.to_string());
        self.random_mac = self
            .macs
            .iter()
            .any(|m| crate::mac::is_locally_administered(m));
        self.device_type_inferred = crate::device_type::infer_full(
            self.name.as_deref(),
            self.model.as_deref(),
            self.upnp_device_type.as_deref(),
            &[self.mdns_type_hint, self.probe_type_hint, self.os_type_hint],
            &[self.vendor.as_deref(), self.manufacturer.as_deref()],
        );
        self.device_type = self.device_type_user.or(self.device_type_inferred);
        self
    }

    /// Adds what the device reports about itself; UPnP first, then mDNS,
    /// then active probes.
    fn with_reported(
        mut self,
        upnp: Option<super::upnp::UpnpSummary>,
        mdns: Option<crate::mdns::info::Summary>,
        dhcp: Option<crate::dhcp::fingerprint::OsGuess>,
        probes: Option<super::probes::ProbeSummary>,
    ) -> Self {
        if let Some(u) = upnp {
            self.manufacturer = u.manufacturer;
            self.model = u.model;
            self.upnp_device_type = u.device_type;
        }
        if let Some(m) = mdns {
            self.manufacturer = self.manufacturer.or(m.manufacturer);
            self.model = self.model.or(m.model);
            self.mdns_type_hint = m.type_hint;
        }
        if let Some(g) = dhcp {
            self.os = Some(g.os);
            self.os_type_hint = g.type_hint;
        }
        if let Some(p) = probes {
            self.manufacturer = self.manufacturer.or(p.manufacturer);
            self.model = self.model.or(p.model);
            self.os = self.os.or(p.os);
            self.probe_type_hint = p.type_hint;
        }
        self
    }
}

/// The presence columns of a device, for merging.
#[derive(sqlx::FromRow)]
struct PresenceRow {
    id: i64,
    online: bool,
    ip: Option<String>,
    missed_sweeps: i32,
    offline_since: Option<DateTime<Utc>>,
    down_alerted: bool,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
}

impl PresenceRow {
    /// The presence of `t` and `s` as one device.
    fn merge(t: &Self, s: &Self) -> Self {
        // The one seen last (online first) gives the IP; a device never seen
        // has no IP to give.
        let key = |r: &Self| (r.online, r.last_seen);
        let (latest, other) = if key(s) > key(t) { (s, t) } else { (t, s) };
        let online = t.online || s.online;
        let earliest = |a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        Self {
            id: t.id,
            online,
            ip: latest.ip.clone().or_else(|| other.ip.clone()),
            missed_sweeps: if online {
                [t, s]
                    .iter()
                    .filter(|r| r.online)
                    .map(|r| r.missed_sweeps)
                    .min()
                    .unwrap_or(0)
            } else {
                t.missed_sweeps.min(s.missed_sweeps)
            },
            offline_since: if online {
                None
            } else {
                t.offline_since.max(s.offline_since)
            },
            // A down alert sent for either stays open, so the alerter follows
            // it with "back up" once the merged device is online (at once if
            // it is), as for any device that returns. Not watched, it is
            // closed quietly.
            down_alerted: t.down_alerted || s.down_alerted,
            first_seen: earliest(t.first_seen, s.first_seen),
            last_seen: t.last_seen.max(s.last_seen),
        }
    }
}

/// How a merged device is named in the target's `merged` event.
fn merge_detail(d: &Device) -> String {
    let name = d.name.clone().unwrap_or_else(|| format!("device {}", d.id));
    if d.macs.is_empty() {
        name
    } else {
        format!("{name} ({})", d.macs.join(", "))
    }
}

/// The grace period as stored (an `INTEGER` column). Callers keep it within
/// `Settings::GRACE_RANGE`.
fn grace_column(minutes: u32) -> i32 {
    i32::try_from(minutes).unwrap_or(i32::MAX)
}

/// Prefixes the device SELECT so that every query stays a string literal
/// (sqlx rejects SQL built at runtime).
macro_rules! select_devices {
    ($rest:literal) => {
        concat!(
            "SELECT d.id, d.name, d.name_source, d.location_id, l.name AS location_name, \
     d.connected_to_id, c.name AS connected_to_name, d.connected_port, d.connected_source, \
     d.comments, d.web_url, d.ip, d.static_ip, d.static_ip_source, d.watched, d.mqtt_publish, d.alert_grace_minutes, d.known, d.ignored, d.device_type, d.online, d.first_seen, d.last_seen, \
     d.heard_via, d.created_at, d.updated_at \
     FROM devices d LEFT JOIN locations l ON l.id = d.location_id \
     LEFT JOIN devices c ON c.id = d.connected_to_id ",
            $rest
        )
    };
}

impl Db {
    pub async fn list_devices(&self) -> sqlx::Result<Vec<Device>> {
        type Pairs = Vec<(i64, String)>;
        let (rows, mac_rows, tag_rows, ip_rows): (Vec<DeviceRow>, Pairs, Pairs, Pairs) = with_pool!(self, p => {
            let rows = sqlx::query_as(select_devices!("ORDER BY d.id")).fetch_all(p).await?;
            let macs = sqlx::query_as("SELECT device_id, mac FROM device_macs ORDER BY mac")
                .fetch_all(p)
                .await?;
            let ips = sqlx::query_as("SELECT device_id, ip FROM device_ips").fetch_all(p).await?;
            let tags = sqlx::query_as(
                "SELECT dt.device_id, t.name FROM device_tags dt JOIN tags t ON t.id = dt.tag_id \
                 ORDER BY LOWER(t.name)",
            )
            .fetch_all(p)
            .await?;
            (rows, macs, tags, ips)
        });
        let group = |pairs: Pairs| {
            let mut map: HashMap<i64, Vec<String>> = HashMap::new();
            for (device_id, value) in pairs {
                map.entry(device_id).or_default().push(value);
            }
            map
        };
        let (mut macs, mut tags, mut ips) = (group(mac_rows), group(tag_rows), group(ip_rows));
        let mut upnp = self.upnp_summaries(None).await?;
        let mut mdns = self.mdns_summaries(None).await?;
        let mut dhcp = self.dhcp_summaries(None).await?;
        let mut probes = self.probe_summaries(None).await?;
        let flapping = self.flapping_devices(Utc::now()).await?;
        Ok(rows
            .into_iter()
            .map(|r| {
                let is_flapping = flapping.contains(&r.id);
                let m = macs.remove(&r.id).unwrap_or_default();
                let t = tags.remove(&r.id).unwrap_or_default();
                let i = ips.remove(&r.id).unwrap_or_default();
                let (u, md, dh) = (upnp.remove(&r.id), mdns.remove(&r.id), dhcp.remove(&r.id));
                let pr = probes.remove(&r.id);
                let mut d = r.into_device(m, t, i).with_reported(u, md, dh, pr);
                d.flapping = is_flapping;
                d
            })
            .collect())
    }

    pub async fn get_device(&self, id: i64) -> sqlx::Result<Option<Device>> {
        let Some(device) = self.get_device_row(id).await? else {
            return Ok(None);
        };
        let mut upnp = self.upnp_summaries(Some(id)).await?;
        let mut mdns = self.mdns_summaries(Some(id)).await?;
        let mut dhcp = self.dhcp_summaries(Some(id)).await?;
        let mut probes = self.probe_summaries(Some(id)).await?;
        let flapping = self.flapping_devices(Utc::now()).await?.contains(&id);
        Ok(Some(Device { flapping, ..device }.with_reported(
            upnp.remove(&id),
            mdns.remove(&id),
            dhcp.remove(&id),
            probes.remove(&id),
        )))
    }

    /// The devices that are flapping at `now`: they went offline at least
    /// `flapping_offline_count` times within `flapping_window_hours`.
    pub async fn flapping_devices(
        &self,
        now: DateTime<Utc>,
    ) -> sqlx::Result<std::collections::HashSet<i64>> {
        let settings = self.settings().await?;
        let Some(since) = settings.flapping_since(now) else {
            return Ok(Default::default());
        };
        let ids: Vec<i64> = with_pool!(self, p => {
            sqlx::query_scalar(
                "SELECT device_id FROM device_events WHERE kind = 'offline' AND at >= $1 \
                 GROUP BY device_id HAVING COUNT(*) >= $2",
            )
            .bind(since)
            .bind(i64::from(settings.flapping_offline_count))
            .fetch_all(p)
            .await?
        });
        Ok(ids.into_iter().collect())
    }

    async fn get_device_row(&self, id: i64) -> sqlx::Result<Option<Device>> {
        with_pool!(self, p => {
            let row: Option<DeviceRow> =
                sqlx::query_as(select_devices!("WHERE d.id = $1")).bind(id).fetch_optional(p).await?;
            let Some(row) = row else { return Ok(None) };
            let macs: Vec<String> =
                sqlx::query_scalar("SELECT mac FROM device_macs WHERE device_id = $1 ORDER BY mac")
                    .bind(id)
                    .fetch_all(p)
                    .await?;
            let tags: Vec<String> = sqlx::query_scalar(
                "SELECT t.name FROM device_tags dt JOIN tags t ON t.id = dt.tag_id \
                 WHERE dt.device_id = $1 ORDER BY LOWER(t.name)",
            )
            .bind(id)
            .fetch_all(p)
            .await?;
            let ips: Vec<String> = sqlx::query_scalar("SELECT ip FROM device_ips WHERE device_id = $1")
                .bind(id)
                .fetch_all(p)
                .await?;
            Ok(Some(row.into_device(macs, tags, ips)))
        })
    }

    /// Inserts a device and its MACs. Fails with a unique violation if one of
    /// the MACs already belongs to another device.
    pub async fn create_device(&self, new: NewDevice) -> sqlx::Result<Device> {
        debug_assert!(
            new.macs.iter().all(|m| crate::mac::is_normalized(m)),
            "MACs not normalized: {:?}",
            new.macs
        );
        let now = Utc::now();
        let id: i64 = with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO devices (name, name_source, location_id, comments, ip, static_ip, watched, \
                 known, device_type, alert_grace_minutes, online, created_at, updated_at, static_ip_source, \
                 connected_to_id, connected_port, connected_source, mqtt_publish, web_url) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, FALSE, $11, $11, $12, $13, $14, $15, $16, $17) RETURNING id",
            )
            .bind(&new.name)
            .bind(&new.name_source)
            .bind(new.location_id)
            .bind(&new.comments)
            .bind(&new.ip)
            .bind(new.static_ip)
            .bind(new.watched)
            .bind(new.known)
            .bind(new.device_type.map(DeviceType::as_str))
            .bind(new.alert_grace_minutes.map(grace_column))
            .bind(now)
            .bind(&new.static_ip_source)
            .bind(new.connected_to_id)
            .bind(&new.connected_port)
            .bind(&new.connected_source)
            .bind(new.mqtt_publish)
            .bind(&new.web_url)
            .fetch_one(&mut *tx)
            .await?;
            for mac in &new.macs {
                sqlx::query("INSERT INTO device_macs (mac, device_id) VALUES ($1, $2)")
                    .bind(mac)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            if let Some(ip) = &new.ip {
                // Taken from whichever device had it, as when a host is seen there.
                sqlx::query("DELETE FROM device_ips WHERE ip = $1").bind(ip).execute(&mut *tx).await?;
                sqlx::query("INSERT INTO device_ips (ip, device_id) VALUES ($1, $2)")
                    .bind(ip)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(super::presence::MAIN_IP_FALLBACK)
                    .bind(ip)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            set_device_tags!(tx, id, &new.tags, now);
            tx.commit().await?;
            id
        });
        self.get_device(id).await?.ok_or(sqlx::Error::RowNotFound)
    }

    /// Writes the editable fields. Returns `None` if the device does not exist.
    pub async fn update_device(&self, id: i64, c: DeviceChanges) -> sqlx::Result<Option<Device>> {
        let now = Utc::now();
        let affected = with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            // Unwatching forgets a sent down alert: no "back up" alert follows.
            let affected = sqlx::query(
                "UPDATE devices SET name = $1, name_source = $2, location_id = $3, comments = $4, \
                 static_ip = $5, watched = $6, known = $7, device_type = $8, updated_at = $9, \
                 alert_grace_minutes = $11, down_alerted = (down_alerted AND $6), static_ip_source = $12, \
                 connected_to_id = $13, connected_port = $14, connected_source = $15, mqtt_publish = $16, \
                 web_url = $17 WHERE id = $10",
            )
            .bind(&c.name)
            .bind(&c.name_source)
            .bind(c.location_id)
            .bind(&c.comments)
            .bind(c.static_ip)
            .bind(c.watched)
            .bind(c.known)
            .bind(c.device_type.map(DeviceType::as_str))
            .bind(now)
            .bind(id)
            .bind(c.alert_grace_minutes.map(grace_column))
            .bind(&c.static_ip_source)
            .bind(c.connected_to_id)
            .bind(&c.connected_port)
            .bind(&c.connected_source)
            .bind(c.mqtt_publish)
            .bind(&c.web_url)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if affected > 0 {
                set_device_tags!(tx, id, &c.tags, now);
            }
            tx.commit().await?;
            affected
        });
        if affected == 0 {
            return Ok(None);
        }
        if c.name.is_none() {
            // Cleared: an automatic name fills in right away, if there is one.
            self.refresh_auto_names(Some(id)).await?;
        }
        self.get_device(id).await
    }

    /// Deletes devices that only ever had random (locally administered)
    /// MACs, are offline, were last seen before `cutoff` and that the user
    /// never touched: no name, type, location, comments, web UI link, tags or grace set
    /// by them, and not known, watched or published over MQTT. Phones and laptops leave these
    /// behind when they change MAC. Returns the IDs deleted.
    pub async fn forget_stale_random_mac_devices(
        &self,
        cutoff: DateTime<Utc>,
    ) -> sqlx::Result<Vec<i64>> {
        let rows: Vec<(i64, String)> = with_pool!(self, p => {
            sqlx::query_as(
                "SELECT d.id, m.mac FROM devices d JOIN device_macs m ON m.device_id = d.id \
                 WHERE NOT d.online AND d.last_seen < $1 \
                 AND NOT d.known AND NOT d.watched AND NOT d.mqtt_publish \
                 AND (d.name_source IS NULL OR d.name_source <> 'user') \
                 AND d.device_type IS NULL AND d.location_id IS NULL \
                 AND (d.comments IS NULL OR d.comments = '') AND d.web_url IS NULL AND d.alert_grace_minutes IS NULL \
                 AND NOT EXISTS (SELECT 1 FROM device_tags t WHERE t.device_id = d.id) \
                 AND NOT EXISTS (SELECT 1 FROM devices c WHERE c.connected_to_id = d.id)",
            )
            .bind(cutoff)
            .fetch_all(p)
            .await?
        });
        let mut all_random: HashMap<i64, bool> = HashMap::new();
        for (id, mac) in rows {
            *all_random.entry(id).or_insert(true) &= crate::mac::is_locally_administered(&mac);
        }
        let mut ids: Vec<i64> = all_random
            .into_iter()
            .filter_map(|(id, random)| random.then_some(id))
            .collect();
        ids.sort_unstable();
        for &id in &ids {
            self.delete_device(id).await?;
        }
        Ok(ids)
    }

    /// The devices connected to device `id`, by name; (id, name).
    pub async fn connected_device_names(
        &self,
        id: i64,
    ) -> sqlx::Result<Vec<(i64, Option<String>)>> {
        with_pool!(self, p => {
            sqlx::query_as("SELECT id, name FROM devices WHERE connected_to_id = $1 ORDER BY LOWER(name), id")
                .bind(id)
                .fetch_all(p)
                .await
        })
    }

    /// The device `id` is connected to, if any.
    pub async fn connected_to_of(&self, id: i64) -> sqlx::Result<Option<i64>> {
        with_pool!(self, p => {
            Ok(sqlx::query_scalar::<_, Option<i64>>("SELECT connected_to_id FROM devices WHERE id = $1")
                .bind(id)
                .fetch_optional(p)
                .await?
                .flatten())
        })
    }

    /// Merges device `source` into device `target` and deletes `source`.
    ///
    /// The source's MACs, history and tags move to the target, along with
    /// its probe results where they are newer than the target's, and the
    /// devices connected to it. Everything kept per MAC (automatic names,
    /// router, UPnP, mDNS and DHCP data) follows its MAC. The target keeps
    /// its own user fields (name, location, comments, type, known, watched,
    /// grace period, link); the source's are dropped. Presence is combined:
    /// online if either is, first seen and last seen from both, the
    /// addresses of both, and the main IP of the one seen last. A `merged`
    /// event on the target records it. A
    /// down alert sent for either device stays open, to be followed by its
    /// "back up" alert.
    ///
    /// Returns `None` if either device does not exist. The caller checks
    /// that they differ.
    pub async fn merge_devices(&self, target: i64, source: i64) -> sqlx::Result<Option<Device>> {
        self.merge_devices_noting(target, source, None).await
    }

    /// [`Db::merge_devices`], adding `note` to the `merged` event (why it
    /// was merged, for automatic merges).
    pub async fn merge_devices_noting(
        &self,
        target: i64,
        source: i64,
        note: Option<&str>,
    ) -> sqlx::Result<Option<Device>> {
        let Some(src) = self.get_device_row(source).await? else {
            return Ok(None);
        };
        let detail = match note {
            Some(note) => format!("{}; {note}", merge_detail(&src)),
            None => merge_detail(&src),
        };
        let now = Utc::now();
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            let rows: Vec<PresenceRow> = sqlx::query_as(
                "SELECT id, online, ip, missed_sweeps, offline_since, down_alerted, first_seen, last_seen \
                 FROM devices WHERE id IN ($1, $2)",
            )
            .bind(target)
            .bind(source)
            .fetch_all(&mut *tx)
            .await?;
            let (Some(t), Some(s)) = (
                rows.iter().find(|r| r.id == target),
                rows.iter().find(|r| r.id == source),
            ) else {
                return Ok(None); // the transaction rolls back when dropped
            };
            let m = PresenceRow::merge(t, s);

            for sql in [
                "UPDATE device_macs SET device_id = $1 WHERE device_id = $2",
                "UPDATE device_ips SET device_id = $1 WHERE device_id = $2",
                "UPDATE device_events SET device_id = $1 WHERE device_id = $2",
                "INSERT INTO device_tags (device_id, tag_id) SELECT $1, tag_id FROM device_tags \
                 WHERE device_id = $2 AND tag_id NOT IN (SELECT tag_id FROM device_tags WHERE device_id = $1)",
                // A probe result is kept from whichever device ran it last.
                "DELETE FROM probe_results WHERE device_id = $1 AND probe IN \
                 (SELECT s.probe FROM probe_results s WHERE s.device_id = $2 AND s.ran_at > probe_results.ran_at)",
                "UPDATE probe_results SET device_id = $1 WHERE device_id = $2 \
                 AND probe NOT IN (SELECT probe FROM probe_results WHERE device_id = $1)",
                // The source's merge rules (ones the target lacks) carry over.
                "INSERT INTO merge_rules (device_id, name, name_key, created_at) \
                 SELECT $1, name, name_key, created_at FROM merge_rules WHERE device_id = $2 \
                 AND name_key NOT IN (SELECT name_key FROM merge_rules WHERE device_id = $1)",
                "UPDATE devices SET connected_to_id = $1 WHERE connected_to_id = $2 AND id <> $1",
                // The target was connected to the source: that link is gone.
                "UPDATE devices SET connected_to_id = NULL, connected_port = NULL, connected_source = NULL \
                 WHERE id = $1 AND connected_to_id = $2",
            ] {
                sqlx::query(sql).bind(target).bind(source).execute(&mut *tx).await?;
            }
            sqlx::query(
                "UPDATE devices SET online = $2, ip = $3, missed_sweeps = $4, offline_since = $5, \
                 down_alerted = $6, first_seen = $7, last_seen = $8, updated_at = $9, \
                 heard_since = CASE WHEN $2 THEN NULL ELSE heard_since END, \
                 heard_via = CASE WHEN $2 THEN NULL ELSE heard_via END WHERE id = $1",
            )
            .bind(target)
            .bind(m.online)
            .bind(&m.ip)
            .bind(m.missed_sweeps)
            .bind(m.offline_since)
            .bind(m.down_alerted)
            .bind(m.first_seen)
            .bind(m.last_seen)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "INSERT INTO device_events (device_id, kind, at, ip, detail) VALUES ($1, 'merged', $2, $3, $4)",
            )
            .bind(target)
            .bind(now)
            .bind(&m.ip)
            .bind(&detail)
            .execute(&mut *tx)
            .await?;
            sqlx::query("DELETE FROM devices WHERE id = $1").bind(source).execute(&mut *tx).await?;
            tx.commit().await?;
        });
        self.break_link_loop(target).await?;
        // The target may have gained a better automatic name with the MACs.
        self.refresh_auto_names(Some(target)).await?;
        self.get_device(target).await
    }

    /// Clears device `id`'s link if following links from it leads back to
    /// it, which a merge can cause (the source's devices move to the target).
    async fn break_link_loop(&self, id: i64) -> sqlx::Result<()> {
        let mut next = self.connected_to_of(id).await?;
        for _ in 0..32 {
            match next {
                Some(n) if n == id => {
                    return with_pool!(self, p => {
                        sqlx::query(
                            "UPDATE devices SET connected_to_id = NULL, connected_port = NULL, \
                             connected_source = NULL WHERE id = $1",
                        )
                        .bind(id)
                        .execute(p)
                        .await
                        .map(|_| ())
                    });
                }
                Some(n) => next = self.connected_to_of(n).await?,
                None => break,
            }
        }
        Ok(())
    }

    /// Deletes a device and its MACs. Returns `false` if it did not exist.
    pub async fn delete_device(&self, id: i64) -> sqlx::Result<bool> {
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            sqlx::query("DELETE FROM device_macs WHERE device_id = $1").bind(id).execute(&mut *tx).await?;
            let res = sqlx::query("DELETE FROM devices WHERE id = $1").bind(id).execute(&mut *tx).await?;
            prune_unused_tags!(tx);
            tx.commit().await?;
            Ok(res.rows_affected() > 0)
        })
    }
}
