//! Runtime settings: edited in the UI, stored as one JSON value per key.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{BeginWrite, Db, with_pool};

/// Settings that can be changed while the app runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Settings {
    /// Seconds between ARP sweeps.
    #[schema(example = 300, minimum = 30, maximum = 86400)]
    pub scan_interval_secs: u32,
    /// A device goes offline after missing this many sweeps in a row.
    #[schema(example = 3, minimum = 1, maximum = 100)]
    pub offline_after_sweeps: u32,
    /// Days of device history (events) to keep.
    #[schema(example = 90, minimum = 1, maximum = 3650)]
    pub retention_days: u32,
    /// Forget devices with only random/private MACs after this many days
    /// offline, unless the user named, marked or edited them. Phones and
    /// laptops leave these behind when they change MAC. 0 keeps them.
    #[schema(example = 30, minimum = 0, maximum = 3650)]
    pub forget_random_mac_days: u32,
    /// Send an alert when a device joins the network for the first time.
    pub alert_new_devices: bool,
    /// No new-device alerts for random/private (locally administered) MACs,
    /// which phones and laptops change now and then.
    pub alert_ignore_random_mac: bool,
    /// Minutes a new-device alert waits for what lanlord learns about the
    /// device after the sweep (mDNS and UPnP names, active probes), so that
    /// it can say what the device is. It goes out once the device's first
    /// probes are done (after at least a minute), or when the wait is over.
    /// 0 sends it at once.
    #[schema(example = 5, minimum = 0, maximum = 60)]
    pub alert_new_device_wait_minutes: u32,
    /// Minutes a watched device must be offline before a down alert. Devices
    /// can override it.
    #[schema(example = 10, minimum = 0, maximum = 10080)]
    pub alert_down_grace_minutes: u32,
    /// A device that went offline at least this many times within
    /// `flapping_window_hours` is flapping (a phone or tablet that dozes
    /// off now and then): it is marked so, and its down alerts wait until it
    /// stops (its offline events age out of the window while it stays
    /// offline). 0 turns this off.
    #[schema(example = 4, minimum = 0, maximum = 100)]
    pub flapping_offline_count: u32,
    /// The window for `flapping_offline_count`, in hours.
    #[schema(example = 6, minimum = 1, maximum = 168)]
    pub flapping_window_hours: u32,
    /// Listen for UPnP devices (SSDP) and read their descriptions: names,
    /// manufacturers and models.
    pub ssdp_enabled: bool,
    /// Listen for mDNS (Bonjour) announcements and ask devices for their
    /// host names and services: names, models and kinds of device.
    pub mdns_enabled: bool,
    /// Watch the DHCP messages clients broadcast: host names and operating
    /// systems (fingerprints).
    pub dhcp_enabled: bool,
    /// Addresses of the DHCP servers that belong on the network. Any other
    /// server seen answering clients is alerted on, once. Empty: the
    /// default gateway is the one trusted server.
    #[schema(example = json!(["192.168.1.1"]))]
    pub dhcp_trusted_servers: Vec<String>,
    /// The ranges the DHCP server hands out addresses from
    /// (`192.168.1.100-192.168.1.199`), for the address map: a free address
    /// inside one will be handed out sooner or later, so it is no good for
    /// a device set up by hand. Empty: not known.
    #[schema(example = json!(["192.168.1.100-192.168.1.199"]))]
    pub dhcp_pools: Vec<String>,
    /// Count traffic between sweeps as a sign that a device is there: ARP
    /// packets, DHCP messages, mDNS and SSDP announcements. A sighting resets
    /// the device's missed sweeps; an offline device comes back online once
    /// it is still heard a couple of minutes later (a single sighting may be
    /// a sleeping device waking for a moment). ARP also adds new devices
    /// before the next sweep. DHCP, mDNS and SSDP sightings
    /// also need their own setting on.
    pub passive_presence_enabled: bool,
    /// How long the router's word alone keeps a device online, in minutes.
    /// A router's "online" flag can stay on long after a client left, so a
    /// client it reports online counts as seen only if, within this time,
    /// the device itself was heard (it answered a sweep, or was seen
    /// passively) or the router's flag turned on. 0: the router's flag
    /// always counts.
    #[schema(example = 60, minimum = 0, maximum = 10080)]
    pub router_presence_max_minutes: u32,
    /// Active probes that are turned off, by name (`nmap`, `snmp`). The
    /// others probe each device when it is first seen (or, for a probe
    /// turned on later, after the next sweep), again every
    /// `probe_refresh_hours`, and when someone asks for a rescan. nmap is
    /// off by default: port scans are noisy. With every probe off, rescans only read UPnP
    /// descriptions again. Names of probes this server does not have are
    /// kept as they are.
    #[schema(example = json!(["nmap"]))]
    pub disabled_probes: Vec<String>,
    /// Hours after which an online device is probed again, so that what
    /// changed (ports opened or closed, a new OS version) shows. 0 probes a
    /// device only when it is first seen and on rescans.
    #[schema(example = 24, minimum = 0, maximum = 8760)]
    pub probe_refresh_hours: u32,
    /// Domains removed from the end of automatic device names
    /// (`pi.ferner.home` names the device `pi`), besides the built-in ones
    /// (`lan`, `local`, `home.arpa`, `fritz.box`, ...) and the search domains
    /// of this server's resolver. Lowercase, without leading or trailing
    /// dots.
    #[schema(example = json!(["ferner.home"]))]
    pub local_domains: Vec<String>,
    /// MACs, IPv4 addresses and subnets (`172.17.0.0/16`) not to track:
    /// sweeps and passive sightings skip them, so no device is added. A
    /// device that already exists and matches is hidden (from the device
    /// list, events and metrics, and never marked offline) with its history
    /// kept; removing the entry brings it back. MACs are lowercase and
    /// colon-separated, subnets written with their network address.
    #[schema(example = json!(["aa:bb:cc:dd:ee:ff", "172.17.0.0/16"]))]
    pub ignore_list: Vec<String>,
    /// Vendor names for MAC prefixes, ahead of the IEEE registry: virtual
    /// machines, containers, home-made boards. The longest matching prefix
    /// wins; they also name locally administered MACs (QEMU `52:54:00`,
    /// Docker `02:42`). Sorted by prefix.
    pub vendor_overrides: Vec<crate::oui::VendorOverride>,
    /// Minutes between pings of Z-Wave nodes that are always or frequently
    /// listening. Z-Wave JS only marks a node dead when talking to it
    /// fails, so an unplugged switch nothing talks to would stay alive
    /// without them. 0 turns pinging off. Only with the Z-Wave integration.
    #[schema(example = 5, minimum = 0, maximum = 1440)]
    pub zwave_ping_minutes: u32,
    /// Minutes lanlord may be unable to reach Z-Wave JS UI before an
    /// "integration down" alert. 0 sends none.
    #[schema(example = 10, minimum = 0, maximum = 10080)]
    pub zwave_connection_alert_minutes: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            scan_interval_secs: 300,
            offline_after_sweeps: 3,
            retention_days: 90,
            forget_random_mac_days: 30,
            alert_new_devices: true,
            alert_ignore_random_mac: false,
            alert_new_device_wait_minutes: 5,
            alert_down_grace_minutes: 10,
            flapping_offline_count: 4,
            flapping_window_hours: 6,
            ssdp_enabled: true,
            mdns_enabled: true,
            dhcp_enabled: true,
            dhcp_trusted_servers: Vec::new(),
            dhcp_pools: Vec::new(),
            passive_presence_enabled: true,
            router_presence_max_minutes: 60,
            disabled_probes: vec!["nmap".into()],
            probe_refresh_hours: 24,
            local_domains: Vec::new(),
            ignore_list: Vec::new(),
            vendor_overrides: Vec::new(),
            zwave_ping_minutes: 5,
            zwave_connection_alert_minutes: 10,
        }
    }
}

impl Settings {
    /// Why the DHCP server at `ip` is trusted: `setting` if it is listed in
    /// `dhcp_trusted_servers`, `gateway` if that list is empty and it is the
    /// default `gateway`; `None` if it is not trusted.
    pub fn dhcp_server_trust(
        &self,
        ip: std::net::Ipv4Addr,
        gateway: Option<std::net::Ipv4Addr>,
    ) -> Option<&'static str> {
        if self.dhcp_trusted_servers.is_empty() {
            (gateway == Some(ip)).then_some("gateway")
        } else {
            self.dhcp_trusted_servers
                .iter()
                .any(|s| s.parse() == Ok(ip))
                .then_some("setting")
        }
    }

    /// Devices are flapping if they went offline at least
    /// `flapping_offline_count` times after this time; `None` if flapping
    /// is not tracked.
    pub fn flapping_since(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        (self.flapping_offline_count > 0)
            .then(|| now - chrono::Duration::hours(i64::from(self.flapping_window_hours)))
    }

    /// The router's online flag counts only for devices heard directly, or
    /// whose flag turned on, after this time; `None` if it always counts.
    pub fn router_presence_cutoff(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        (self.router_presence_max_minutes > 0)
            .then(|| now - chrono::Duration::minutes(i64::from(self.router_presence_max_minutes)))
    }

    /// Probe results from before this time are due to be refreshed; `None`
    /// if results are never refreshed.
    pub fn probe_stale_before(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Option<chrono::DateTime<chrono::Utc>> {
        (self.probe_refresh_hours > 0)
            .then(|| now - chrono::Duration::hours(i64::from(self.probe_refresh_hours)))
    }

    /// Whether the probe of this name is turned on.
    pub fn probe_enabled(&self, name: &str) -> bool {
        !self.disabled_probes.iter().any(|p| p == name)
    }

    pub const SCAN_INTERVAL_RANGE: std::ops::RangeInclusive<u32> = 30..=86_400;
    pub const OFFLINE_AFTER_RANGE: std::ops::RangeInclusive<u32> = 1..=100;
    pub const RETENTION_RANGE: std::ops::RangeInclusive<u32> = 1..=3650;
    pub const FORGET_RANGE: std::ops::RangeInclusive<u32> = 0..=3650;
    pub const NEW_DEVICE_WAIT_RANGE: std::ops::RangeInclusive<u32> = 0..=60;
    /// Up to a year.
    pub const PROBE_REFRESH_RANGE: std::ops::RangeInclusive<u32> = 0..=8760;
    pub const FLAPPING_COUNT_RANGE: std::ops::RangeInclusive<u32> = 0..=100;
    /// Up to a week.
    pub const FLAPPING_WINDOW_RANGE: std::ops::RangeInclusive<u32> = 1..=168;
    /// Up to a week.
    pub const ROUTER_PRESENCE_RANGE: std::ops::RangeInclusive<u32> = 0..=10_080;
    /// Up to a day.
    pub const ZWAVE_PING_RANGE: std::ops::RangeInclusive<u32> = 0..=1440;
    /// Up to a week.
    pub const ZWAVE_CONNECTION_ALERT_RANGE: std::ops::RangeInclusive<u32> = 0..=10_080;
    /// Up to a week; also the range of the per-device override.
    pub const GRACE_RANGE: std::ops::RangeInclusive<u32> = 0..=10_080;

    /// Checks that every value is in range; returns a message for the user.
    pub fn validate(&self) -> Result<(), String> {
        let check = |name: &str, v: u32, r: &std::ops::RangeInclusive<u32>| {
            if r.contains(&v) {
                Ok(())
            } else {
                Err(format!(
                    "{name} must be between {} and {}",
                    r.start(),
                    r.end()
                ))
            }
        };
        check(
            "scan_interval_secs",
            self.scan_interval_secs,
            &Self::SCAN_INTERVAL_RANGE,
        )?;
        check(
            "offline_after_sweeps",
            self.offline_after_sweeps,
            &Self::OFFLINE_AFTER_RANGE,
        )?;
        check(
            "retention_days",
            self.retention_days,
            &Self::RETENTION_RANGE,
        )?;
        check(
            "forget_random_mac_days",
            self.forget_random_mac_days,
            &Self::FORGET_RANGE,
        )?;
        check(
            "alert_new_device_wait_minutes",
            self.alert_new_device_wait_minutes,
            &Self::NEW_DEVICE_WAIT_RANGE,
        )?;
        check(
            "alert_down_grace_minutes",
            self.alert_down_grace_minutes,
            &Self::GRACE_RANGE,
        )?;
        check(
            "flapping_offline_count",
            self.flapping_offline_count,
            &Self::FLAPPING_COUNT_RANGE,
        )?;
        check(
            "flapping_window_hours",
            self.flapping_window_hours,
            &Self::FLAPPING_WINDOW_RANGE,
        )?;
        check(
            "router_presence_max_minutes",
            self.router_presence_max_minutes,
            &Self::ROUTER_PRESENCE_RANGE,
        )?;
        check(
            "probe_refresh_hours",
            self.probe_refresh_hours,
            &Self::PROBE_REFRESH_RANGE,
        )?;
        check(
            "zwave_ping_minutes",
            self.zwave_ping_minutes,
            &Self::ZWAVE_PING_RANGE,
        )?;
        check(
            "zwave_connection_alert_minutes",
            self.zwave_connection_alert_minutes,
            &Self::ZWAVE_CONNECTION_ALERT_RANGE,
        )?;
        if self.dhcp_trusted_servers.len() > 16
            || self
                .dhcp_trusted_servers
                .iter()
                .any(|s| s.parse::<std::net::Ipv4Addr>().is_err())
        {
            return Err("dhcp_trusted_servers must be up to 16 IPv4 addresses".into());
        }
        if self.dhcp_pools.len() > crate::addresses::MAX_POOLS
            || self
                .dhcp_pools
                .iter()
                .any(|p| crate::addresses::normalize_pool(p).as_ref() != Some(p))
        {
            return Err(format!(
                "dhcp_pools must be up to {} address ranges such as 192.168.1.100-192.168.1.199",
                crate::addresses::MAX_POOLS
            ));
        }
        if self.disabled_probes.len() > 32
            || self
                .disabled_probes
                .iter()
                .any(|p| p.is_empty() || p.len() > 64)
        {
            return Err("disabled_probes must be up to 32 probe names".into());
        }
        if self.local_domains.len() > crate::names::MAX_LOCAL_DOMAINS
            || self
                .local_domains
                .iter()
                .any(|d| crate::names::normalize_domain(d).as_ref() != Some(d))
        {
            return Err(format!(
                "local_domains must be up to {} domain names, such as ferner.home",
                crate::names::MAX_LOCAL_DOMAINS
            ));
        }
        if self.ignore_list.len() > crate::ignore::MAX_ENTRIES
            || self
                .ignore_list
                .iter()
                .any(|e| crate::ignore::normalize_entry(e).as_ref() != Some(e))
        {
            return Err(format!(
                "ignore_list must be up to {} MACs, IPv4 addresses or subnets such as 172.17.0.0/16",
                crate::ignore::MAX_ENTRIES
            ));
        }
        self.validate_vendor_overrides()?;
        Ok(())
    }

    fn validate_vendor_overrides(&self) -> Result<(), String> {
        use crate::oui::{MAX_OVERRIDES, MAX_VENDOR_LEN, normalize_prefix};
        let list = &self.vendor_overrides;
        if list.len() > MAX_OVERRIDES {
            return Err(format!(
                "vendor_overrides may hold up to {MAX_OVERRIDES} prefixes"
            ));
        }
        for o in list {
            if normalize_prefix(&o.prefix).as_ref() != Some(&o.prefix) {
                return Err(format!(
                    "vendor_overrides: {:?} is not a MAC prefix of 2 to 12 hex digits, such as BC:24:11",
                    o.prefix
                ));
            }
            let len = o.vendor.chars().count();
            if o.vendor.trim() != o.vendor || !(1..=MAX_VENDOR_LEN).contains(&len) {
                return Err(format!(
                    "vendor_overrides: the vendor for {} must be 1 to {MAX_VENDOR_LEN} characters",
                    o.prefix
                ));
            }
        }
        if let Some(w) = list.windows(2).find(|w| w[0].prefix == w[1].prefix) {
            return Err(format!("vendor_overrides: {} is listed twice", w[0].prefix));
        }
        Ok(())
    }

    /// The DHCP pools, parsed.
    pub fn dhcp_pools(&self) -> Vec<crate::addresses::Range> {
        self.dhcp_pools
            .iter()
            .filter_map(|p| crate::addresses::Range::parse(p))
            .collect()
    }

    /// The ignore list, parsed.
    pub fn ignore(&self) -> crate::ignore::IgnoreList {
        crate::ignore::IgnoreList::new(&self.ignore_list)
    }
}

impl Db {
    /// Loads the settings; keys that are missing or unreadable use defaults.
    pub async fn settings(&self) -> sqlx::Result<Settings> {
        let rows: Vec<(String, String)> = with_pool!(self, p => {
            sqlx::query_as("SELECT key, value FROM settings").fetch_all(p).await?
        });
        let mut map = serde_json::to_value(Settings::default())
            .expect("settings serialize")
            .as_object()
            .cloned()
            .unwrap_or_default();
        for (key, value) in rows {
            if !map.contains_key(&key) {
                continue; // a setting that no longer exists
            }
            match serde_json::from_str(&value) {
                Ok(v) => {
                    map.insert(key, v);
                }
                Err(err) => tracing::warn!(%key, "ignoring unreadable setting: {err}"),
            }
        }
        Ok(serde_json::from_value(map.into()).unwrap_or_else(|err| {
            tracing::warn!("invalid stored settings, using defaults: {err}");
            Settings::default()
        }))
    }

    /// Stores all settings (callers validate first).
    pub async fn save_settings(&self, settings: &Settings) -> sqlx::Result<()> {
        let value = serde_json::to_value(settings).expect("settings serialize");
        let entries: Vec<(String, String)> = value
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect();
        with_pool!(self, p => {
            let mut tx = p.begin_write().await?;
            for (key, value) in &entries {
                sqlx::query(
                    "INSERT INTO settings (key, value) VALUES ($1, $2) \
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                )
                .bind(key)
                .bind(value)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await
        })
    }
}
