//! SSDP messages: HTTP-like datagrams on UDP port 1900.
//!
//! - `NOTIFY * HTTP/1.1` with `NTS: ssdp:alive`: a device announces itself
//!   (multicast, at startup and then every few minutes).
//! - `HTTP/1.1 200 OK`: a device answers our `M-SEARCH` (unicast).
//!
//! Both carry `LOCATION` (the URL of the device description), `USN` (the
//! device's UUID), `SERVER` (OS and UPnP stack) and, in UPnP 1.1,
//! `BOOTID.UPNP.ORG` / `CONFIGID.UPNP.ORG`, which change when the device
//! reboots or changes its description.

use std::net::Ipv4Addr;

/// SSDP multicast group and port.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const PORT: u16 = 1900;

/// A device that said it is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    /// Sender address.
    pub from: Ipv4Addr,
    /// Root device UUID from `USN` (`uuid:<uuid>::...`); the `LOCATION` if
    /// the USN has none.
    pub uuid: String,
    /// Device description URL.
    pub location: String,
    pub server: Option<String>,
    pub boot_id: Option<String>,
    pub config_id: Option<String>,
}

/// Parses a datagram. `None` for searches, `byebye` notifications and
/// anything without a location.
pub fn parse(from: Ipv4Addr, datagram: &[u8]) -> Option<Announcement> {
    let text = std::str::from_utf8(datagram).ok()?;
    let mut lines = text.split("\r\n").flat_map(|l| l.split('\n'));
    let start = lines.next()?.trim();
    let notify = start.starts_with("NOTIFY ");
    let response = start.starts_with("HTTP/1.") && start.split_whitespace().nth(1) == Some("200");
    if !notify && !response {
        return None; // M-SEARCH (ours or another client's), or garbage
    }
    let mut location = None;
    let mut usn = None;
    let mut server = None;
    let mut nts = None;
    let mut boot_id = None;
    let mut config_id = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match name.trim().to_ascii_uppercase().as_str() {
            "LOCATION" | "AL" if location.is_none() => location = Some(value.to_string()),
            "USN" => usn = Some(value.to_string()),
            "SERVER" => server = Some(truncate(value, 256)),
            "NTS" => nts = Some(value.to_ascii_lowercase()),
            "BOOTID.UPNP.ORG" => boot_id = Some(truncate(value, 64)),
            "CONFIGID.UPNP.ORG" => config_id = Some(truncate(value, 64)),
            _ => {}
        }
    }
    if notify && nts.as_deref() != Some("ssdp:alive") {
        return None;
    }
    let location = location.filter(|l| l.len() <= 1024)?;
    let uuid = usn
        .as_deref()
        .and_then(root_uuid)
        .unwrap_or_else(|| location.clone());
    Some(Announcement {
        from,
        uuid,
        location,
        server,
        boot_id,
        config_id,
    })
}

/// `uuid:2fac1234-...::upnp:rootdevice` -> `2fac1234-...`.
fn root_uuid(usn: &str) -> Option<String> {
    let rest = usn
        .trim()
        .strip_prefix("uuid:")
        .or_else(|| usn.trim().strip_prefix("UUID:"))?;
    let uuid = rest.split("::").next()?.trim();
    (!uuid.is_empty() && uuid.len() <= 128).then(|| uuid.to_ascii_lowercase())
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// An `M-SEARCH` for root devices; answers arrive within `mx` seconds.
pub fn search_request(mx: u8) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {GROUP}:{PORT}\r\nMAN: \"ssdp:discover\"\r\nMX: {mx}\r\n\
         ST: upnp:rootdevice\r\nUSER-AGENT: lanlord/{} UPnP/1.1\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);

    #[test]
    fn notify_alive() {
        let msg = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\n\
                   Location: http://192.168.1.20:49152/description.xml\r\nNT: urn:schemas-upnp-org:service:AVTransport:1\r\n\
                   NTS: ssdp:alive\r\nSERVER: Linux/4.9 UPnP/1.0 Sonos/80.1\r\n\
                   USN: uuid:RINCON_000E58A0B1C201400::urn:schemas-upnp-org:service:AVTransport:1\r\n\
                   BOOTID.UPNP.ORG: 42\r\n\r\n";
        let a = parse(FROM, msg.as_bytes()).unwrap();
        assert_eq!(a.from, FROM);
        assert_eq!(a.uuid, "rincon_000e58a0b1c201400");
        assert_eq!(a.location, "http://192.168.1.20:49152/description.xml");
        assert_eq!(a.server.as_deref(), Some("Linux/4.9 UPnP/1.0 Sonos/80.1"));
        assert_eq!(a.boot_id.as_deref(), Some("42"));
        assert_eq!(a.config_id, None);
    }

    #[test]
    fn search_response() {
        let msg = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=100\r\nEXT:\r\nLOCATION: http://192.168.1.20:1400/xml/device_description.xml\r\n\
                   ST: upnp:rootdevice\r\nUSN: uuid:abc-123::upnp:rootdevice\r\n\r\n";
        let a = parse(FROM, msg.as_bytes()).unwrap();
        assert_eq!(a.uuid, "abc-123");
        assert_eq!(a.server, None);
    }

    #[test]
    fn ignored_messages() {
        let byebye = "NOTIFY * HTTP/1.1\r\nNTS: ssdp:byebye\r\nUSN: uuid:x::upnp:rootdevice\r\nLOCATION: http://a/\r\n\r\n";
        assert_eq!(parse(FROM, byebye.as_bytes()), None);
        assert_eq!(parse(FROM, search_request(2).as_bytes()), None);
        let no_location = "HTTP/1.1 200 OK\r\nUSN: uuid:x\r\n\r\n";
        assert_eq!(parse(FROM, no_location.as_bytes()), None);
        assert_eq!(parse(FROM, b"\xff\xfe garbage"), None);
        assert_eq!(
            parse(
                FROM,
                b"HTTP/1.1 404 Not Found\r\nLOCATION: http://a/\r\n\r\n"
            ),
            None
        );
    }

    #[test]
    fn location_as_key_without_uuid() {
        let msg =
            "HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.20/d.xml\r\nUSN: something-odd\r\n\r\n";
        assert_eq!(
            parse(FROM, msg.as_bytes()).unwrap().uuid,
            "http://192.168.1.20/d.xml"
        );
    }

    #[test]
    fn search_request_format() {
        let req = search_request(2);
        assert!(req.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(req.contains("MAN: \"ssdp:discover\"\r\n"));
        assert!(req.contains("ST: upnp:rootdevice\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
    }
}
