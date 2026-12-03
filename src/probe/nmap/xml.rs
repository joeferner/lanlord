//! Reading nmap's XML output (`-oX`) and what it says about a device.

use quick_xml::{Reader, XmlVersion, events::Event};

use crate::{
    db::{OpenPort, ProbeDetail, ProbeFields},
    device_type::DeviceType,
};

/// One nmap run against one address, as far as lanlord uses it.
#[derive(Debug, Default)]
pub struct Scan {
    /// `None` if nmap found the address down (no `<host>`).
    pub host: Option<Host>,
    /// `<finished errormsg>`: why nmap stopped early.
    pub error: Option<String>,
}

#[derive(Debug, Default)]
pub struct Host {
    /// `up` or `down`.
    pub state: String,
    /// nmap stopped at `--host-timeout`.
    pub timed_out: bool,
    pub ports: Vec<Port>,
    /// Ports not listed one by one: (state, count), e.g. `("closed", 996)`.
    pub extra_ports: Vec<(String, u32)>,
    /// Best first, as nmap lists them.
    pub os_matches: Vec<OsMatch>,
}

#[derive(Debug, Default)]
pub struct Port {
    pub protocol: String,
    pub port: u16,
    pub state: String,
    pub service: Option<Service>,
}

#[derive(Debug, Default)]
pub struct Service {
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extra_info: Option<String>,
    /// `ssl` if the service runs over TLS.
    pub tunnel: Option<String>,
}

#[derive(Debug, Default)]
pub struct OsMatch {
    pub name: String,
    /// 0 to 100.
    pub accuracy: u8,
    pub classes: Vec<OsClass>,
}

#[derive(Debug, Default)]
pub struct OsClass {
    /// nmap's device type, e.g. `general purpose`, `WAP`, `printer`.
    pub kind: Option<String>,
    pub vendor: Option<String>,
    pub family: Option<String>,
    /// e.g. `4.X`.
    pub generation: Option<String>,
}

/// Parses nmap's XML output.
pub fn parse(xml: &str) -> anyhow::Result<Scan> {
    let mut reader = Reader::from_str(xml);
    let mut scan = Scan::default();
    let mut host: Option<Host> = None;
    let mut port: Option<Port> = None;
    let mut os_match: Option<OsMatch> = None;
    loop {
        let event = reader.read_event()?;
        let (e, empty) = match &event {
            Event::Start(e) => (e, false),
            Event::Empty(e) => (e, true),
            Event::End(e) => {
                match e.local_name().as_ref() {
                    "host" => {
                        // Only the first host: lanlord scans one address.
                        if scan.host.is_none() {
                            scan.host = host.take();
                        }
                        host = None;
                    }
                    "port" => {
                        if let (Some(h), Some(p)) = (host.as_mut(), port.take()) {
                            h.ports.push(p);
                        }
                    }
                    "osmatch" => {
                        if let (Some(h), Some(m)) = (host.as_mut(), os_match.take()) {
                            h.os_matches.push(m);
                        }
                    }
                    _ => {}
                }
                continue;
            }
            Event::Eof => break,
            _ => continue,
        };
        let attr = |name: &str| -> Option<String> {
            e.attributes()
                .flatten()
                .find(|a| a.key.local_name().as_ref() == name)
                .and_then(|a| {
                    a.normalized_value(XmlVersion::Implicit1_0)
                        .ok()
                        .map(|v| v.into_owned())
                })
                .filter(|v| !v.is_empty())
        };
        match e.local_name().as_ref() {
            "host" if !empty => {
                host = Some(Host {
                    timed_out: attr("timedout").as_deref() == Some("true"),
                    ..Host::default()
                });
            }
            // `<hosthint>` has a `<status>` too: only the host's counts.
            "status" => {
                if let Some(h) = host.as_mut() {
                    h.state = attr("state").unwrap_or_default();
                }
            }
            "port" if host.is_some() => {
                let p = Port {
                    protocol: attr("protocol").unwrap_or_default(),
                    port: attr("portid").and_then(|p| p.parse().ok()).unwrap_or(0),
                    ..Port::default()
                };
                if empty {
                    host.as_mut().unwrap().ports.push(p);
                } else {
                    port = Some(p);
                }
            }
            "state" => {
                if let Some(p) = port.as_mut() {
                    p.state = attr("state").unwrap_or_default();
                }
            }
            "service" => {
                if let Some(p) = port.as_mut() {
                    p.service = Some(Service {
                        name: attr("name"),
                        product: attr("product"),
                        version: attr("version"),
                        extra_info: attr("extrainfo"),
                        tunnel: attr("tunnel"),
                    });
                }
            }
            "extraports" => {
                if let Some(h) = host.as_mut() {
                    let count = attr("count").and_then(|c| c.parse().ok()).unwrap_or(0);
                    h.extra_ports
                        .push((attr("state").unwrap_or_default(), count));
                }
            }
            "osmatch" if host.is_some() => {
                let m = OsMatch {
                    name: attr("name").unwrap_or_default(),
                    accuracy: attr("accuracy").and_then(|a| a.parse().ok()).unwrap_or(0),
                    classes: Vec::new(),
                };
                if empty {
                    host.as_mut().unwrap().os_matches.push(m);
                } else {
                    os_match = Some(m);
                }
            }
            "osclass" => {
                if let Some(m) = os_match.as_mut() {
                    m.classes.push(OsClass {
                        kind: attr("type"),
                        vendor: attr("vendor"),
                        family: attr("osfamily"),
                        generation: attr("osgen"),
                    });
                }
            }
            "finished" if attr("exit").as_deref() == Some("error") => {
                scan.error = Some(attr("errormsg").unwrap_or_else(|| "nmap failed".into()));
            }
            _ => {}
        }
    }
    Ok(scan)
}

/// An OS match at least this accurate names the OS itself.
const SURE: u8 = 95;
/// Below this, matches are not used at all.
const LIKELY: u8 = 85;
/// OS guesses shown in the details.
const GUESSES_SHOWN: usize = 3;

/// What the scan says about the device. `os_detection`: whether `-O` ran.
pub fn interpret(scan: &Scan, os_detection: bool) -> anyhow::Result<ProbeFields> {
    if let Some(err) = &scan.error {
        anyhow::bail!("nmap stopped: {err}");
    }
    let Some(host) = scan.host.as_ref().filter(|h| h.state == "up") else {
        anyhow::bail!("the device did not answer nmap's ping (it may have gone offline)");
    };
    if host.timed_out {
        anyhow::bail!("nmap gave up on the device before it was done (--host-timeout)");
    }

    let ports: Vec<OpenPort> = host
        .ports
        .iter()
        .filter(|p| p.state == "open")
        .map(|p| {
            let s = p.service.as_ref();
            OpenPort {
                port: p.port,
                protocol: p.protocol.clone(),
                service: s.and_then(service_name),
                product: s.and_then(product),
            }
        })
        .collect();

    let mut details = Vec::new();
    let guesses: Vec<String> = host
        .os_matches
        .iter()
        .take(GUESSES_SHOWN)
        .map(|m| format!("{} ({}%)", m.name, m.accuracy))
        .collect();
    if !guesses.is_empty() {
        details.push(ProbeDetail::new("OS guesses", guesses.join(", ")));
    } else if !os_detection {
        details.push(ProbeDetail::new(
            "OS guesses",
            "none: OS detection is off (nmap has no raw-socket rights)",
        ));
    }
    let not_shown: Vec<String> = host
        .extra_ports
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(state, n)| format!("{n} {state}"))
        .collect();
    if !not_shown.is_empty() {
        details.push(ProbeDetail::new("Other ports", not_shown.join(", ")));
    }

    Ok(ProbeFields {
        os: os_name(&host.os_matches),
        type_hint: printer_port(&ports).or_else(|| os_device_type(&host.os_matches)),
        ports,
        details,
        ..ProbeFields::default()
    })
}

/// `ssl/imap` for IMAP over TLS, like nmap's own output.
fn service_name(s: &Service) -> Option<String> {
    let name = s.name.as_deref()?;
    Some(match s.tunnel.as_deref() {
        Some(t) if name != "https" => format!("{t}/{name}"),
        _ => name.to_string(),
    })
}

/// `MiniUPnP 1.8 (UPnP 1.1)`.
fn product(s: &Service) -> Option<String> {
    let mut out = [s.product.as_deref(), s.version.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(extra) = &s.extra_info {
        if out.is_empty() {
            out = extra.clone();
        } else {
            out = format!("{out} ({extra})");
        }
    }
    (!out.is_empty()).then_some(out)
}

/// The OS: the best match's name when nmap is sure of it; otherwise what the
/// best matches have in common (`Linux`), if they are likely enough.
fn os_name(matches: &[OsMatch]) -> Option<String> {
    let best = matches.first()?;
    if best.accuracy < LIKELY {
        return None;
    }
    let top: Vec<&OsMatch> = matches
        .iter()
        .filter(|m| m.accuracy == best.accuracy)
        .collect();
    if best.accuracy >= SURE && top.len() == 1 {
        return Some(best.name.clone());
    }
    // Every top match must share a family (`Linux`), with a vendor that
    // gives it its name. Embedded devices have the family `embedded`.
    let family = |c: &OsClass| c.family.clone().filter(|f| f != "embedded");
    let families: Vec<Option<String>> = top
        .iter()
        .map(|m| {
            let fams: Vec<String> = m.classes.iter().filter_map(family).collect();
            // One match can list classes of several families (a WAP that runs
            // Linux): count only one that all of them agree on.
            fams.first()
                .filter(|f| fams.iter().all(|g| g == *f))
                .cloned()
        })
        .collect();
    let first = families.first()?.clone()?;
    families
        .iter()
        .all(|f| f.as_deref() == Some(&first))
        .then_some(first)
}

/// A device type from the OS matches, when nmap is sure and the best
/// matches agree on it.
fn os_device_type(matches: &[OsMatch]) -> Option<DeviceType> {
    let best = matches.first()?;
    if best.accuracy < SURE {
        return None;
    }
    let mut kinds = matches
        .iter()
        .filter(|m| m.accuracy == best.accuracy)
        .flat_map(|m| &m.classes)
        .filter_map(|c| c.kind.as_deref())
        .filter(|k| *k != "general purpose")
        .map(device_type);
    let first = kinds.next()??;
    kinds.all(|k| k == Some(first)).then_some(first)
}

/// nmap's device types (the `type` of an `osclass`) that match one of ours.
fn device_type(kind: &str) -> Option<DeviceType> {
    use DeviceType::*;
    Some(match kind {
        "router" | "broadband router" => Router,
        "WAP" => AccessPoint,
        "switch" => Switch,
        "printer" | "print server" => Printer,
        "webcam" => Camera,
        "storage-misc" => Nas,
        "game console" => GameConsole,
        "phone" => Phone,
        "media device" => MediaPlayer,
        _ => return None,
    })
}

/// A printer by its raw printing port (JetDirect, TCP 9100), which hardly
/// anything else opens.
fn printer_port(ports: &[OpenPort]) -> Option<DeviceType> {
    ports
        .iter()
        .any(|p| {
            p.protocol == "tcp" && (p.port == 9100 || p.service.as_deref() == Some("jetdirect"))
        })
        .then_some(DeviceType::Printer)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: &str = include_str!("testdata/router.xml");

    #[test]
    fn a_router() {
        let scan = parse(ROUTER).unwrap();
        let host = scan.host.as_ref().unwrap();
        assert_eq!(host.state, "up");
        assert_eq!(host.ports.len(), 4);
        assert_eq!(host.extra_ports, [("closed".to_string(), 996)]);
        assert_eq!(host.os_matches[0].name, "Linux 4.15 - 5.8");
        assert_eq!(host.os_matches[0].accuracy, 93);

        let f = interpret(&scan, true).unwrap();
        // Two Linux versions tie at 93%: only the family is sure.
        assert_eq!(f.os.as_deref(), Some("Linux"));
        assert_eq!(f.type_hint, None);
        let ports: Vec<(u16, Option<&str>, Option<&str>)> = f
            .ports
            .iter()
            .map(|p| (p.port, p.service.as_deref(), p.product.as_deref()))
            .collect();
        assert_eq!(
            ports,
            [
                (53, Some("domain"), Some("dnsmasq 2.89")),
                (80, Some("http"), None),
                (443, Some("https"), None),
                (5000, Some("upnp"), Some("MiniUPnP 2.3.3 (UPnP 1.1)")),
            ]
        );
        let details: Vec<(&str, &str)> = f
            .details
            .iter()
            .map(|d| (d.label.as_str(), d.value.as_str()))
            .collect();
        assert_eq!(
            details,
            [
                (
                    "OS guesses",
                    "Linux 4.15 - 5.8 (93%), Linux 5.4 (93%), OpenWrt 21.02 (Linux 5.4) (91%)"
                ),
                ("Other ports", "996 closed"),
            ]
        );
    }

    #[test]
    fn a_device_that_is_down() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -oX - 192.168.1.254" version="7.93" xmloutputversion="1.05">
<runstats><finished time="1796326581" elapsed="1.77" exit="success"/><hosts up="0" down="1" total="1"/>
</runstats>
</nmaprun>"#;
        let err = interpret(&parse(xml).unwrap(), true).unwrap_err();
        assert!(err.to_string().contains("did not answer"), "{err}");
    }

    #[test]
    fn a_printer_nmap_is_sure_of() {
        let xml = r#"<nmaprun>
<hosthint><status state="up" reason="arp-response"/></hosthint>
<host><status state="up" reason="arp-response"/>
<ports>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="Brother printer http config"/></port>
<port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
<port protocol="tcp" portid="631"><state state="open"/><service name="ipp" tunnel="ssl"/></port>
<port protocol="tcp" portid="9100"><state state="open"/><service name="jetdirect" method="table"/></port>
</ports>
<os><osmatch name="Brother HL-L2350DW printer" accuracy="100"><osclass type="printer" vendor="Brother" osfamily="embedded" accuracy="100"/></osmatch></os>
</host>
<runstats><finished exit="success"/></runstats>
</nmaprun>"#;
        let f = interpret(&parse(xml).unwrap(), true).unwrap();
        assert_eq!(f.os.as_deref(), Some("Brother HL-L2350DW printer"));
        assert_eq!(f.type_hint, Some(DeviceType::Printer));
        let services: Vec<Option<&str>> = f.ports.iter().map(|p| p.service.as_deref()).collect();
        assert_eq!(
            services,
            [Some("http"), Some("ssl/ipp"), Some("jetdirect")],
            "closed ports are left out"
        );
    }

    #[test]
    fn os_guesses() {
        let m = |name: &str, accuracy: u8, family: &str, kind: &str| OsMatch {
            name: name.into(),
            accuracy,
            classes: vec![OsClass {
                kind: Some(kind.into()),
                family: Some(family.into()),
                ..OsClass::default()
            }],
        };
        assert_eq!(os_name(&[]), None);
        assert_eq!(
            os_name(&[m("Linux 5.0 - 5.14", 98, "Linux", "general purpose")]).as_deref(),
            Some("Linux 5.0 - 5.14")
        );
        // Unsure, and the best matches disagree.
        assert_eq!(
            os_name(&[
                m("Apple iOS 15", 90, "iOS", "phone"),
                m("Apple macOS 12", 90, "macOS", "general purpose"),
            ]),
            None
        );
        // Too unsure to say anything.
        assert_eq!(os_name(&[m("Linux 2.6.32", 80, "Linux", "WAP")]), None);
        assert_eq!(
            os_device_type(&[m("Ubiquiti AirOS", 96, "Linux", "WAP")]),
            Some(DeviceType::AccessPoint)
        );
        assert_eq!(
            os_device_type(&[m("Ubiquiti AirOS", 90, "Linux", "WAP")]),
            None,
            "not sure enough for a type"
        );
        assert_eq!(
            os_device_type(&[
                m("Ubiquiti AirOS", 96, "Linux", "WAP"),
                m("MikroTik RouterOS", 96, "Linux", "router"),
            ]),
            None,
            "the best matches disagree"
        );
    }

    #[test]
    fn without_os_detection_the_details_say_so() {
        let xml = r#"<nmaprun><host><status state="up"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6p1 Ubuntu 3ubuntu13" extrainfo="Ubuntu Linux; protocol 2.0"/></port>
</ports></host></nmaprun>"#;
        let f = interpret(&parse(xml).unwrap(), false).unwrap();
        assert_eq!(f.os, None);
        assert_eq!(
            f.ports[0].product.as_deref(),
            Some("OpenSSH 9.6p1 Ubuntu 3ubuntu13 (Ubuntu Linux; protocol 2.0)")
        );
        assert!(f.details[0].value.contains("OS detection is off"));
    }

    #[test]
    fn errors_and_timeouts() {
        let xml = r#"<nmaprun><runstats><finished exit="error" errormsg="Failed to open device eth9"/></runstats></nmaprun>"#;
        let err = interpret(&parse(xml).unwrap(), true).unwrap_err();
        assert_eq!(err.to_string(), "nmap stopped: Failed to open device eth9");

        let xml = r#"<nmaprun><host timedout="true"><status state="up"/></host></nmaprun>"#;
        let err = interpret(&parse(xml).unwrap(), true).unwrap_err();
        assert!(err.to_string().contains("--host-timeout"), "{err}");
    }
}
