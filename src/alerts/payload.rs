//! What an alert is about, as data: for channels that pass it on to other
//! programs (webhooks) rather than show it to a person.

use chrono::{DateTime, Utc};
use serde::Serialize;

use super::DhcpServerAlert;
use crate::db::Device;

/// The kind of alert. Summaries of several devices have the same event as a
/// single alert, with more devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    NewDevice,
    DeviceDown,
    DeviceUp,
    DhcpServer,
    IpChange,
    OpenPorts,
    /// lanlord cannot reach an integration (Z-Wave JS UI).
    IntegrationDown,
    /// An integration lanlord could not reach is back.
    IntegrationUp,
    /// A test message sent from the UI or the API.
    Test,
}

impl Event {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewDevice => "new_device",
            Self::DeviceDown => "device_down",
            Self::DeviceUp => "device_up",
            Self::DhcpServer => "dhcp_server",
            Self::IpChange => "ip_change",
            Self::OpenPorts => "open_ports",
            Self::IntegrationDown => "integration_down",
            Self::IntegrationUp => "integration_up",
            Self::Test => "test",
        }
    }
}

/// A device an alert is about, as far as it is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlertDevice {
    pub id: i64,
    /// Its name, if it has one.
    pub name: Option<String>,
    /// How the alert names it: its name, else its vendor and MAC.
    pub label: String,
    /// Its main IPv4 address.
    pub ip: Option<String>,
    /// All its addresses.
    pub ips: Vec<String>,
    pub macs: Vec<String>,
    pub vendor: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub os: Option<String>,
    #[serde(rename = "type")]
    pub device_type: Option<&'static str>,
    pub location: Option<String>,
    pub connected_to: Option<String>,
    pub connected_port: Option<String>,
    pub known: bool,
    pub watched: bool,
    pub last_seen: Option<DateTime<Utc>>,
    /// `ip_change`: the address it had before (`ip` is the new one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_ip: Option<String>,
    /// `open_ports`: the ports found newly open.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub new_ports: Vec<String>,
}

impl AlertDevice {
    pub fn new(d: &Device, label: String) -> Self {
        let text = |s: &Option<String>| {
            s.as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        Self {
            id: d.id,
            name: text(&d.name),
            label,
            ip: d.ip.clone(),
            ips: d.ips.clone(),
            macs: d.macs.clone(),
            vendor: d.vendor.clone(),
            manufacturer: d.manufacturer.clone(),
            model: d.model.clone(),
            os: d.os.clone(),
            device_type: d.device_type.map(|t| t.as_str()),
            location: text(&d.location_name),
            connected_to: text(&d.connected_to_name),
            connected_port: text(&d.connected_port),
            known: d.known,
            watched: d.watched,
            last_seen: d.last_seen,
            previous_ip: None,
            new_ports: Vec::new(),
        }
    }
}

/// The DHCP server of a `dhcp_server` alert and the client it answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DhcpServerInfo {
    pub ip: String,
    pub mac: Option<String>,
    pub client_mac: String,
    /// The address it gave the client, if known.
    pub client_ip: Option<String>,
}

impl From<&DhcpServerAlert> for DhcpServerInfo {
    fn from(a: &DhcpServerAlert) -> Self {
        Self {
            ip: a.ip.clone(),
            mac: a.mac.clone(),
            client_mac: a.client_mac.clone(),
            client_ip: a.client_ip.clone(),
        }
    }
}
