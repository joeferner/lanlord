//! What works on this server and what does not: raw-socket permission, the
//! scan interface, the ARP socket, the DHCP capture, the mDNS and SSDP
//! listeners and the active probes.
//!
//! Each part reports here when it starts (or fails to). Once all have
//! reported, or after [`SUMMARY_WAIT`], one summary goes to the log, with
//! what to do about anything that does not work. The checks are also served
//! at `GET /api/v1/system/checks` and shown in Settings, so a person does not
//! have to read the log to learn why, say, no DHCP host names show up.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::Serialize;
use utoipa::ToSchema;

/// How long the startup summary waits for parts that have not reported.
pub const SUMMARY_WAIT: Duration = Duration::from_secs(15);

/// One part of lanlord and whether it works.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Check {
    /// Stable key, e.g. `arp` or `probe:nmap`.
    #[schema(example = "dhcp")]
    pub name: String,
    /// What it is, for people.
    #[schema(example = "DHCP capture")]
    pub label: String,
    pub state: CheckState,
    /// What it found, or what is wrong and what to do about it.
    #[schema(example = "listening on eth0")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckState {
    /// Not reported yet (starting, or waiting for the network interface).
    Pending,
    Ok,
    /// Works, but does less than it could (see `detail`).
    Limited,
    /// Does not work (see `detail`).
    Failed,
    /// Turned off in the configuration.
    Off,
}

/// Handle to the checks; cheap to clone.
#[derive(Clone, Default)]
pub struct Health {
    checks: Arc<Mutex<Vec<Check>>>,
}

impl Health {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a part that will report, as pending; keeps the order added.
    pub fn expect(&self, name: &str, label: &str) {
        let mut checks = self.checks.lock().unwrap();
        if !checks.iter().any(|c| c.name == name) {
            checks.push(Check {
                name: name.into(),
                label: label.into(),
                state: CheckState::Pending,
                detail: None,
            });
        }
    }

    /// Records how part `name` is doing. A part not expected is added (with
    /// its name as label). Returns whether anything changed.
    pub fn set(&self, name: &str, state: CheckState, detail: impl Into<Option<String>>) -> bool {
        let detail = detail.into();
        let mut checks = self.checks.lock().unwrap();
        match checks.iter_mut().find(|c| c.name == name) {
            Some(c) if c.state == state && c.detail == detail => false,
            Some(c) => {
                c.state = state;
                c.detail = detail;
                true
            }
            None => {
                checks.push(Check {
                    name: name.into(),
                    label: name.into(),
                    state,
                    detail,
                });
                true
            }
        }
    }

    /// Records a whole check, label included, replacing one of its name.
    pub fn put(&self, check: Check) {
        let mut checks = self.checks.lock().unwrap();
        match checks.iter_mut().find(|c| c.name == check.name) {
            Some(c) => *c = check,
            None => checks.push(check),
        }
    }

    pub fn ok(&self, name: &str, detail: impl Into<String>) {
        self.set(name, CheckState::Ok, Some(detail.into()));
    }

    pub fn limited(&self, name: &str, detail: impl Into<String>) {
        self.set(name, CheckState::Limited, Some(detail.into()));
    }

    pub fn failed(&self, name: &str, detail: impl Into<String>) {
        self.set(name, CheckState::Failed, Some(detail.into()));
    }

    pub fn off(&self, name: &str, detail: impl Into<String>) {
        self.set(name, CheckState::Off, Some(detail.into()));
    }

    /// The checks, in the order they were added.
    pub fn checks(&self) -> Vec<Check> {
        self.checks.lock().unwrap().clone()
    }

    /// Logs one summary once no check is pending, or after `wait`.
    pub fn log_summary_when_ready(&self, wait: Duration) {
        let health = self.clone();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + wait;
            while tokio::time::Instant::now() < deadline
                && health
                    .checks()
                    .iter()
                    .any(|c| c.state == CheckState::Pending)
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let s = summary(&health.checks());
            tracing::info!("startup check: {}", s.working);
            for line in s.off {
                tracing::info!("startup check: {line}");
            }
            for line in s.problems {
                tracing::warn!("startup check: {line}");
            }
        });
    }
}

/// The startup summary of the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    /// One line naming what works.
    pub working: String,
    /// One line per part that is turned off (not a problem).
    pub off: Vec<String>,
    /// One line per part that does not work fully, or has not started.
    pub problems: Vec<String>,
}

pub fn summary(checks: &[Check]) -> Summary {
    let line = |c: &Check, state: &str| match &c.detail {
        Some(d) => format!("{}: {state}: {d}", c.label),
        None => format!("{}: {state}", c.label),
    };
    let working: Vec<&str> = checks
        .iter()
        .filter(|c| c.state == CheckState::Ok)
        .map(|c| c.label.as_str())
        .collect();
    let off = checks
        .iter()
        .filter(|c| c.state == CheckState::Off)
        .map(|c| line(c, "off"))
        .collect();
    let problems: Vec<String> = checks
        .iter()
        .filter_map(|c| match c.state {
            CheckState::Pending => Some(line(c, "not started yet")),
            CheckState::Limited => Some(line(c, "limited")),
            CheckState::Failed => Some(line(c, "not working")),
            CheckState::Ok | CheckState::Off => None,
        })
        .collect();
    let working = match (working.is_empty(), problems.is_empty()) {
        (_, true) => format!("everything that is on works ({})", working.join(", ")),
        (true, false) => "nothing works fully".to_string(),
        (false, false) => format!("works: {}", working.join(", ")),
    };
    Summary {
        working,
        off,
        problems,
    }
}

/// How to grant raw-socket permission here: in a container, the container
/// settings; otherwise a file capability on the binary.
pub fn raw_socket_hint() -> &'static str {
    if in_container() {
        "give the container NET_RAW and NET_ADMIN (Docker: `cap_add: [NET_RAW, NET_ADMIN]` and \
         `network_mode: host`)"
    } else {
        "run as root or grant the capabilities \
         (`sudo setcap cap_net_raw,cap_net_admin+eip <lanlord binary>`)"
    }
}

fn in_container() -> bool {
    std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
        || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some()
}

/// Whether this process may open raw packet sockets (`CAP_NET_RAW`): opens
/// one and closes it. `Err` says why not, and what to do.
pub fn check_raw_sockets() -> Result<(), String> {
    use socket2::{Domain, Socket, Type};
    match Socket::new(Domain::PACKET, Type::RAW, None) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Err(format!(
            "no permission to open raw sockets, so no ARP sweep, passive ARP, DHCP capture or \
             nmap OS detection: {}",
            raw_socket_hint()
        )),
        Err(err) => Err(format!("cannot open a raw socket: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_keep_their_order_and_report_changes() {
        let h = Health::new();
        h.expect("arp", "ARP");
        h.expect("dhcp", "DHCP capture");
        h.expect("arp", "ARP again");
        assert_eq!(h.checks().len(), 2);
        assert!(h.checks().iter().all(|c| c.state == CheckState::Pending));

        assert!(h.set("dhcp", CheckState::Ok, Some("on eth0".to_string())));
        assert!(!h.set("dhcp", CheckState::Ok, Some("on eth0".to_string())));
        h.failed("arp", "no permission");
        h.limited("probe:nmap", "no OS detection");
        let names: Vec<_> = h.checks().into_iter().map(|c| c.name).collect();
        assert_eq!(names, ["arp", "dhcp", "probe:nmap"]);
    }

    #[test]
    fn summaries() {
        let h = Health::new();
        h.expect("arp", "ARP");
        h.expect("mdns", "mDNS");
        h.ok("mdns", "on eth0");
        let s = summary(&h.checks());
        assert_eq!(s.working, "works: mDNS");
        assert_eq!(s.problems, ["ARP: not started yet"]);

        h.failed("arp", "no permission");
        h.put(Check {
            name: "probe:nmap".into(),
            label: "nmap probe".into(),
            state: CheckState::Off,
            detail: Some("turned off in Settings".into()),
        });
        let s = summary(&h.checks());
        assert_eq!(s.problems, ["ARP: not working: no permission"]);
        assert_eq!(s.off, ["nmap probe: off: turned off in Settings"]);

        let h = Health::new();
        h.ok("arp", "eth0");
        h.off("ssdp", "turned off");
        let s = summary(&h.checks());
        assert_eq!(s.working, "everything that is on works (arp)");
        assert!(s.problems.is_empty());
    }
}
