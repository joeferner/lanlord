//! The SNMP probe: asks a device for its system group (description, name,
//! object ID, location, contact, uptime) and, if it is a printer, for its
//! model and serial number (Printer MIB). SNMP v2c with one read community,
//! over UDP port 161.
//!
//! Most home devices do not run SNMP; for them the run fails fast (the
//! device refuses the port) or after a few seconds (no answer). Printers,
//! NAS boxes, managed switches, access points and some routers answer.

pub mod message;

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::atomic::{AtomicI32, Ordering},
    time::Duration,
};

use anyhow::bail;
use futures_util::future::BoxFuture;
use tokio::net::UdpSocket;

use self::message::Value;
use super::{Probe, ProbeOutput, Target};
use crate::{
    db::{ProbeDetail, ProbeFields},
    device_type::DeviceType,
};

pub const PORT: u16 = 161;
/// How long to wait for an answer before asking again.
const TIMEOUT: Duration = Duration::from_secs(2);
/// Requests sent in all (UDP gets lost).
const ATTEMPTS: u32 = 2;

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_OBJECT_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 2, 0];
const SYS_UP_TIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const SYS_CONTACT: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 4, 0];
const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const SYS_LOCATION: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 6, 0];
/// HOST-RESOURCES-MIB hrDeviceDescr.1: a printer's model.
const HR_DEVICE_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 3, 1];
/// Printer-MIB prtGeneralConfigChanges.1: there on every printer (RFC 1759).
const PRT_CONFIG_CHANGES: &[u32] = &[1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 1, 1];
/// prtGeneralPrinterName.1 and prtGeneralSerialNumber.1 (RFC 3805).
const PRT_PRINTER_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 16, 1];
const PRT_SERIAL_NUMBER: &[u32] = &[1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 17, 1];

const SYSTEM: &[&[u32]] = &[
    SYS_DESCR,
    SYS_OBJECT_ID,
    SYS_UP_TIME,
    SYS_CONTACT,
    SYS_NAME,
    SYS_LOCATION,
];
const PRINTER: &[&[u32]] = &[
    PRT_CONFIG_CHANGES,
    HR_DEVICE_DESCR,
    PRT_PRINTER_NAME,
    PRT_SERIAL_NUMBER,
];

/// Names of the objects read, for the raw output.
fn object_name(oid: &[u32]) -> Option<&'static str> {
    Some(match oid {
        o if o == SYS_DESCR => "SNMPv2-MIB::sysDescr.0",
        o if o == SYS_OBJECT_ID => "SNMPv2-MIB::sysObjectID.0",
        o if o == SYS_UP_TIME => "SNMPv2-MIB::sysUpTime.0",
        o if o == SYS_CONTACT => "SNMPv2-MIB::sysContact.0",
        o if o == SYS_NAME => "SNMPv2-MIB::sysName.0",
        o if o == SYS_LOCATION => "SNMPv2-MIB::sysLocation.0",
        o if o == HR_DEVICE_DESCR => "HOST-RESOURCES-MIB::hrDeviceDescr.1",
        o if o == PRT_CONFIG_CHANGES => "Printer-MIB::prtGeneralConfigChanges.1",
        o if o == PRT_PRINTER_NAME => "Printer-MIB::prtGeneralPrinterName.1",
        o if o == PRT_SERIAL_NUMBER => "Printer-MIB::prtGeneralSerialNumber.1",
        _ => return None,
    })
}

/// Asks devices over SNMP v2c.
pub struct SnmpProbe {
    community: String,
    port: u16,
    timeout: Duration,
}

impl SnmpProbe {
    pub fn new(community: &str) -> Self {
        Self {
            community: community.to_string(),
            port: PORT,
            timeout: TIMEOUT,
        }
    }

    /// Another port than 161 (tests).
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// How long to wait for each answer (tests).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// One GET; the variables in the agent's answer.
    async fn get(&self, ip: Ipv4Addr, oids: &[&[u32]]) -> anyhow::Result<Vec<(Vec<u32>, Value)>> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await?;
        // Connected: answers from other addresses are dropped, and a refused
        // port shows up as an error instead of a timeout.
        socket.connect(SocketAddrV4::new(ip, self.port)).await?;
        let request_id = next_request_id();
        let request = message::get_request(self.community.as_bytes(), request_id, oids);
        let mut buf = vec![0u8; 65_535];
        for _ in 0..ATTEMPTS {
            socket.send(&request).await?;
            let deadline = tokio::time::Instant::now() + self.timeout;
            loop {
                let len = match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                    Err(_) => break, // ask again
                    Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                        bail!("nothing listens on UDP port {} (SNMP is off)", self.port)
                    }
                    Ok(Err(err)) => return Err(err.into()),
                    Ok(Ok(len)) => len,
                };
                // Stray or late answers (to an earlier attempt) are skipped.
                let Ok(r) = message::parse_response(&buf[..len]) else {
                    continue;
                };
                if r.request_id != request_id {
                    continue;
                }
                if r.error_status != 0 {
                    bail!(
                        "the agent answered with {} (variable {})",
                        message::error_name(r.error_status),
                        r.error_index
                    );
                }
                return Ok(r.varbinds);
            }
        }
        bail!(
            "no answer on UDP port {} (SNMP is off, or community not accepted)",
            self.port
        )
    }
}

fn next_request_id() -> i32 {
    static NEXT: AtomicI32 = AtomicI32::new(0);
    let mut id = NEXT.fetch_add(1, Ordering::Relaxed);
    if id == 0 {
        // Start somewhere unpredictable, so answers meant for an earlier
        // process are not taken for ours.
        let mut seed = [0u8; 4];
        let _ = getrandom::fill(&mut seed);
        id = (i32::from_be_bytes(seed) & 0x3fff_ffff) | 1;
        NEXT.store(id + 1, Ordering::Relaxed);
    }
    id & 0x7fff_ffff
}

impl Probe for SnmpProbe {
    fn name(&self) -> &'static str {
        "snmp"
    }

    fn run<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, anyhow::Result<ProbeOutput>> {
        Box::pin(async move {
            let system = self.get(target.ip, SYSTEM).await?;
            // Separately: agents that are not printers may answer a request
            // with unknown objects with an error rather than noSuchObject.
            let printer = match self.get(target.ip, PRINTER).await {
                Ok(v) => v,
                Err(err) => {
                    tracing::debug!(device_id = target.device_id, "SNMP: printer MIB: {err:#}");
                    Vec::new()
                }
            };
            Ok(interpret(&system, &printer))
        })
    }
}

/// What the answers say. `printer` is empty if that request failed.
pub fn interpret(system: &[(Vec<u32>, Value)], printer: &[(Vec<u32>, Value)]) -> ProbeOutput {
    let all = || system.iter().chain(printer);
    let value = |oid: &[u32]| all().find(|(o, _)| o == oid).map(|(_, v)| v);
    let text = |oid: &[u32]| value(oid).and_then(as_text);

    let descr = text(SYS_DESCR);
    let object_id = match value(SYS_OBJECT_ID) {
        Some(Value::Oid(o)) => Some(o.clone()),
        _ => None,
    };
    let enterprise = object_id.as_deref().and_then(|o| match o {
        [1, 3, 6, 1, 4, 1, pen, ..] => Some(*pen),
        _ => None,
    });
    let known = enterprise.and_then(enterprise_info);
    // hrDeviceDescr is there on any Host Resources agent (a PC's CPU): only
    // the Printer MIB says it is a printer.
    let is_printer = [PRT_CONFIG_CHANGES, PRT_PRINTER_NAME, PRT_SERIAL_NUMBER]
        .iter()
        .any(|oid| value(oid).is_some_and(Value::exists));
    let printer_model = text(HR_DEVICE_DESCR).filter(|_| is_printer);

    let mut details = Vec::new();
    if let Some(d) = &descr {
        details.push(ProbeDetail::new("Description", d));
    }
    if let Some(o) = &object_id {
        let dotted = dotted(o);
        details.push(ProbeDetail::new(
            "Object ID",
            match (enterprise, known) {
                (Some(pen), Some((name, _))) => format!("{dotted} ({name}, enterprise {pen})"),
                (Some(pen), None) => format!("{dotted} (enterprise {pen})"),
                _ => dotted,
            },
        ));
    }
    for (label, oid) in [("Location", SYS_LOCATION), ("Contact", SYS_CONTACT)] {
        if let Some(v) = text(oid) {
            details.push(ProbeDetail::new(label, v));
        }
    }
    if let Some(Value::TimeTicks(t)) = value(SYS_UP_TIME) {
        details.push(ProbeDetail::new("Up for", uptime(*t)));
    }
    for (label, oid) in [
        ("Printer name", PRT_PRINTER_NAME),
        ("Serial number", PRT_SERIAL_NUMBER),
    ] {
        if let Some(v) = text(oid) {
            details.push(ProbeDetail::new(label, v));
        }
    }

    let fields = ProbeFields {
        os: descr.as_deref().and_then(os_from_descr),
        hostname: text(SYS_NAME),
        // A printer's sysDescr is its network card and firmware: its model
        // comes from the Printer MIB only.
        model: printer_model.or_else(|| {
            let printer_maker = known.is_some_and(|(_, k)| k == Some(DeviceType::Printer));
            descr
                .clone()
                .filter(|d| !is_printer && !printer_maker && looks_like_model(d))
        }),
        manufacturer: known.map(|(name, _)| name.to_string()),
        type_hint: if is_printer {
            Some(DeviceType::Printer)
        } else {
            known.and_then(|(_, kind)| kind)
        },
        ports: Vec::new(),
        details,
    };
    let raw = all()
        .map(|(oid, v)| {
            let name = object_name(oid).map_or_else(|| dotted(oid), str::to_string);
            format!("{name} = {}", format_value(v))
        })
        .collect::<Vec<_>>()
        .join("\n");
    ProbeOutput { raw, fields }
}

/// A string value as text: trimmed, without NUL padding; `None` if empty.
fn as_text(v: &Value) -> Option<String> {
    let Value::String(bytes) = v else {
        return None;
    };
    let s = String::from_utf8_lossy(bytes);
    let s = s.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    (!s.is_empty()).then(|| s.to_string())
}

fn dotted(oid: &[u32]) -> String {
    oid.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

/// Like net-snmp prints values.
fn format_value(v: &Value) -> String {
    match v {
        Value::Integer(i) => format!("INTEGER: {i}"),
        Value::String(b) => match std::str::from_utf8(b) {
            Ok(s)
                if !s
                    .chars()
                    .any(|c| c.is_control() && !c.is_whitespace() && c != '\0') =>
            {
                format!("STRING: {:?}", s.trim_end_matches('\0'))
            }
            _ => format!(
                "Hex-STRING: {}",
                b.iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        },
        Value::Null => "NULL".into(),
        Value::Oid(o) => format!("OID: {}", dotted(o)),
        Value::IpAddress(a) => format!("IpAddress: {}", Ipv4Addr::from(*a)),
        Value::Counter32(c) => format!("Counter32: {c}"),
        Value::Gauge32(g) => format!("Gauge32: {g}"),
        Value::TimeTicks(t) => format!("Timeticks: ({t}) {}", uptime(*t)),
        Value::Opaque(b) => format!("Opaque: {} bytes", b.len()),
        Value::Counter64(c) => format!("Counter64: {c}"),
        Value::NoSuchObject => "No Such Object available on this agent at this OID".into(),
        Value::NoSuchInstance => "No Such Instance currently exists at this OID".into(),
        Value::EndOfMibView => "No more variables left in this MIB View".into(),
        Value::Other(tag, b) => format!("type {tag:#04x}: {} bytes", b.len()),
    }
}

/// Hundredths of a second as `3 days 4 h 5 min`.
fn uptime(ticks: u32) -> String {
    let secs = u64::from(ticks) / 100;
    let (days, hours, mins) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    match (days, hours) {
        (0, 0) => format!("{mins} min"),
        (0, _) => format!("{hours} h {mins} min"),
        (1, _) => format!("1 day {hours} h"),
        _ => format!("{days} days {hours} h"),
    }
}

/// The operating system a `sysDescr` names, if it names one.
fn os_from_descr(descr: &str) -> Option<String> {
    let lower = descr.to_ascii_lowercase();
    let first_word = lower.split_whitespace().next().unwrap_or_default();
    let fixed = [
        ("cisco ios xe", "Cisco IOS XE"),
        ("cisco nx-os", "Cisco NX-OS"),
        ("cisco ios", "Cisco IOS"),
        ("ios software", "Cisco IOS"),
        ("junos", "Junos"),
        ("routeros", "RouterOS"),
        ("fortios", "FortiOS"),
        ("edgeos", "EdgeOS"),
        ("vxworks", "VxWorks"),
        ("software: windows", "Windows"),
    ];
    if let Some((_, os)) = fixed.iter().find(|(needle, _)| lower.contains(needle)) {
        return Some(os.to_string());
    }
    let os = match first_word {
        // `Linux <hostname> <kernel> ...` (net-snmp's default).
        "linux" => {
            let version = descr
                .split_whitespace()
                .nth(2)
                .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
                .map(|v| v.split('.').take(2).collect::<Vec<_>>().join("."));
            return Some(match version {
                Some(v) => format!("Linux {v}"),
                None => "Linux".into(),
            });
        }
        "darwin" => "macOS",
        "freebsd" => "FreeBSD",
        "openbsd" => "OpenBSD",
        "netbsd" => "NetBSD",
        "sunos" => "Solaris",
        _ => return None,
    };
    Some(os.to_string())
}

/// Whether a `sysDescr` is short enough, and unlike an OS or firmware
/// banner, to be the model (switches and access points often put it there).
fn looks_like_model(descr: &str) -> bool {
    let lower = descr.to_ascii_lowercase();
    !descr.contains('\n')
        && descr.chars().count() <= 64
        && os_from_descr(descr).is_none()
        && !lower.starts_with("hardware:")
        && !["firmware", "version", "ver."]
            .iter()
            .any(|w| lower.contains(w))
}

/// Manufacturer (and, when they make one kind of device, its kind) by IANA
/// private enterprise number, the `1.3.6.1.4.1.<n>` in `sysObjectID`.
fn enterprise_info(pen: u32) -> Option<(&'static str, Option<DeviceType>)> {
    use DeviceType::*;
    Some(match pen {
        2 => ("IBM", None),
        9 => ("Cisco", None),
        11 => ("HP", None),
        171 => ("D-Link", None),
        236 => ("Samsung", None),
        253 => ("Xerox", Some(Printer)),
        311 => ("Microsoft", None),
        367 => ("Ricoh", Some(Printer)),
        641 => ("Lexmark", Some(Printer)),
        674 => ("Dell", None),
        1248 => ("Epson", Some(Printer)),
        1347 => ("Kyocera", Some(Printer)),
        1602 => ("Canon", Some(Printer)),
        1916 => ("Extreme Networks", None),
        2011 => ("Huawei", None),
        2435 => ("Brother", Some(Printer)),
        2636 => ("Juniper", None),
        3375 => ("F5", None),
        4526 => ("Netgear", None),
        6574 => ("Synology", Some(Nas)),
        11863 => ("TP-Link", None),
        12356 => ("Fortinet", None),
        14823 => ("Aruba", None),
        14988 => ("MikroTik", Some(Router)),
        18334 => ("Konica Minolta", Some(Printer)),
        24681 => ("QNAP", Some(Nas)),
        25053 => ("Ruckus", Some(AccessPoint)),
        30065 => ("Arista", Some(Switch)),
        41112 => ("Ubiquiti", None),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &str) -> Value {
        Value::String(v.as_bytes().to_vec())
    }

    fn vb(oid: &[u32], v: Value) -> (Vec<u32>, Value) {
        (oid.to_vec(), v)
    }

    #[test]
    fn a_printer() {
        let system = [
            vb(
                SYS_DESCR,
                s("Brother NC-8300h, Firmware Ver.1.03  (19.06.13),MID 8C5-K82,FID 2"),
            ),
            vb(
                SYS_OBJECT_ID,
                Value::Oid(vec![1, 3, 6, 1, 4, 1, 2435, 2, 3, 9, 1]),
            ),
            vb(SYS_UP_TIME, Value::TimeTicks(9_000_000)),
            vb(SYS_CONTACT, s("")),
            vb(SYS_NAME, s("BRN3C2AF4AABBCC")),
            vb(SYS_LOCATION, s("Office\0\0")),
        ];
        let printer = [
            vb(PRT_CONFIG_CHANGES, Value::Counter32(3)),
            vb(HR_DEVICE_DESCR, s("Brother HL-L2350DW series")),
            vb(PRT_PRINTER_NAME, Value::NoSuchObject),
            vb(PRT_SERIAL_NUMBER, s("E78123A4N567890")),
        ];
        let out = interpret(&system, &printer);
        let f = &out.fields;
        assert_eq!(f.model.as_deref(), Some("Brother HL-L2350DW series"));
        assert_eq!(f.manufacturer.as_deref(), Some("Brother"));
        assert_eq!(f.type_hint, Some(DeviceType::Printer));
        assert_eq!(f.hostname.as_deref(), Some("BRN3C2AF4AABBCC"));
        assert_eq!(f.os, None);
        let details: Vec<(&str, &str)> = f
            .details
            .iter()
            .map(|d| (d.label.as_str(), d.value.as_str()))
            .collect();
        assert_eq!(
            details,
            [
                (
                    "Description",
                    "Brother NC-8300h, Firmware Ver.1.03  (19.06.13),MID 8C5-K82,FID 2"
                ),
                (
                    "Object ID",
                    "1.3.6.1.4.1.2435.2.3.9.1 (Brother, enterprise 2435)"
                ),
                ("Location", "Office"),
                ("Up for", "1 day 1 h"),
                ("Serial number", "E78123A4N567890"),
            ]
        );
        assert!(
            out.raw
                .contains(r#"SNMPv2-MIB::sysLocation.0 = STRING: "Office""#),
            "{}",
            out.raw
        );
        assert!(
            out.raw
                .contains("Printer-MIB::prtGeneralPrinterName.1 = No Such Object"),
            "{}",
            out.raw
        );
        assert!(
            out.raw.contains("Timeticks: (9000000) 1 day 1 h"),
            "{}",
            out.raw
        );
    }

    #[test]
    fn a_nas_and_a_switch() {
        let nas = interpret(
            &[
                vb(
                    SYS_DESCR,
                    s("Linux nas 4.4.302+ #72806 SMP Thu Sep 5 13:44:21 CST 2024 x86_64"),
                ),
                vb(SYS_OBJECT_ID, Value::Oid(vec![1, 3, 6, 1, 4, 1, 6574, 1])),
                vb(SYS_NAME, s("nas")),
            ],
            &[
                vb(PRT_CONFIG_CHANGES, Value::NoSuchObject),
                vb(
                    HR_DEVICE_DESCR,
                    s("GenuineIntel: Intel(R) Celeron(R) CPU J4125"),
                ),
            ],
        );
        assert_eq!(nas.fields.os.as_deref(), Some("Linux 4.4"));
        assert_eq!(nas.fields.model, None, "a CPU is not a printer model");
        assert_eq!(nas.fields.manufacturer.as_deref(), Some("Synology"));
        assert_eq!(nas.fields.type_hint, Some(DeviceType::Nas));

        let switch = interpret(
            &[
                vb(SYS_DESCR, s("TL-SG2008 8-Port Gigabit Smart Switch")),
                vb(
                    SYS_OBJECT_ID,
                    Value::Oid(vec![1, 3, 6, 1, 4, 1, 11863, 5, 1]),
                ),
            ],
            &[],
        );
        assert_eq!(
            switch.fields.model.as_deref(),
            Some("TL-SG2008 8-Port Gigabit Smart Switch")
        );
        assert_eq!(switch.fields.manufacturer.as_deref(), Some("TP-Link"));
        assert_eq!(switch.fields.type_hint, None);
        assert_eq!(switch.fields.hostname, None);

        let unknown = interpret(
            &[vb(
                SYS_OBJECT_ID,
                Value::Oid(vec![1, 3, 6, 1, 4, 1, 99999, 1]),
            )],
            &[],
        );
        assert_eq!(unknown.fields.manufacturer, None);
        assert_eq!(
            unknown.fields.details[0].value,
            "1.3.6.1.4.1.99999.1 (enterprise 99999)"
        );
    }

    #[test]
    fn operating_systems() {
        for (descr, os) in [
            (
                "Linux router 5.15.0-91-generic #101-Ubuntu SMP",
                Some("Linux 5.15"),
            ),
            ("Linux", Some("Linux")),
            (
                "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE",
                Some("Cisco IOS"),
            ),
            (
                "Hardware: Intel64 Family 6 Model 158 - Software: Windows Version 6.3 (Build 19045)",
                Some("Windows"),
            ),
            ("RouterOS RB4011iGS+", Some("RouterOS")),
            (
                "Darwin mac.local 23.1.0 Darwin Kernel Version 23.1.0",
                Some("macOS"),
            ),
            ("FreeBSD fw.lan 14.0-RELEASE", Some("FreeBSD")),
            ("TL-SG2008 8-Port Gigabit Smart Switch", None),
        ] {
            assert_eq!(os_from_descr(descr).as_deref(), os, "{descr}");
        }
        assert!(!looks_like_model(
            "Hardware: Intel64 Family 6 - Software: Windows"
        ));
        assert!(!looks_like_model("Linux nas 4.4.302+"));
        assert!(!looks_like_model("Brother NC-340h, Firmware Ver.1.04"));
        assert!(looks_like_model("TL-SG2008 8-Port Gigabit Smart Switch"));
    }

    #[test]
    fn uptimes() {
        assert_eq!(uptime(0), "0 min");
        assert_eq!(uptime(6_000), "1 min");
        assert_eq!(uptime(366_000), "1 h 1 min");
        assert_eq!(uptime(8_640_000 * 3 + 360_000), "3 days 1 h");
    }

    #[test]
    fn binary_strings_are_shown_as_hex() {
        assert_eq!(
            format_value(&Value::String(vec![0x00, 0x1b, 0xff])),
            "Hex-STRING: 00 1B FF"
        );
        assert_eq!(format_value(&s("ok")), r#"STRING: "ok""#);
    }
}
