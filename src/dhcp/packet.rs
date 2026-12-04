//! DHCP messages (RFC 2131/2132) as captured on the wire: Ethernet, IPv4,
//! UDP to port 67 or 68, then BOOTP with DHCP options.
//!
//! From client messages, what identifies the client is read: its MAC
//! (`chaddr`), the message type and the options that make up its
//! fingerprint, and the server it chose. From server replies, which server
//! answered which client with what address.

use std::net::Ipv4Addr;

/// A captured DHCP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Client(ClientMessage),
    Server(ServerMessage),
}

/// A DHCP message a client broadcast (or sent to the server).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientMessage {
    /// Normalized client MAC (`chaddr`).
    pub mac: String,
    /// Option 53: 1 DISCOVER, 3 REQUEST, 4 DECLINE, 7 RELEASE, 8 INFORM.
    pub message_type: u8,
    /// Option 12.
    pub hostname: Option<String>,
    /// Option 60, e.g. `MSFT 5.0`, `android-dhcp-14`, `udhcp 1.36.1`.
    pub vendor_class: Option<String>,
    /// Option 55: the options the client asks for, in its order. The order
    /// is characteristic of its DHCP client, hence of its operating system.
    pub parameter_list: Option<Vec<u8>>,
    /// Option 81: the client's fully qualified domain name.
    pub fqdn: Option<String>,
    /// Option 50, or `ciaddr` when renewing.
    pub requested_ip: Option<Ipv4Addr>,
    /// Option 54: the server whose offer a REQUEST accepts.
    pub server_id: Option<Ipv4Addr>,
    /// The option codes present, in order (also characteristic).
    pub option_codes: Vec<u8>,
}

/// A DHCP server's reply to a client (OFFER, ACK or NAK), broadcast or sent
/// to a relay agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerMessage {
    /// Option 53: 2 OFFER, 5 ACK, 6 NAK.
    pub message_type: u8,
    /// The server: option 54, else the IPv4 source address.
    pub server_ip: Ipv4Addr,
    /// The server's MAC (Ethernet source); `None` when a relay agent sent
    /// it (`giaddr` set), since that MAC is the relay's.
    pub server_mac: Option<String>,
    /// Normalized client MAC (`chaddr`).
    pub client_mac: String,
    /// `yiaddr`: the address given to the client, if any.
    pub client_ip: Option<Ipv4Addr>,
}

impl ServerMessage {
    pub fn type_name(&self) -> &'static str {
        match self.message_type {
            2 => "OFFER",
            5 => "ACK",
            6 => "NAK",
            _ => "other",
        }
    }
}

impl ClientMessage {
    pub fn type_name(&self) -> &'static str {
        match self.message_type {
            1 => "DISCOVER",
            3 => "REQUEST",
            4 => "DECLINE",
            7 => "RELEASE",
            8 => "INFORM",
            _ => "other",
        }
    }
}

const ETH_HEADER: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const UDP_HEADER: usize = 8;
const BOOTP_FIXED: usize = 236;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const MAX_TEXT: usize = 255;

/// Parses an Ethernet frame. `None` unless it is a DHCP client message (to
/// port 67) or server reply (to port 67 on a relay agent, or 68).
pub fn parse_frame(frame: &[u8]) -> Option<Message> {
    let ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    if ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = frame.get(ETH_HEADER..)?;
    let ihl = (*ip.first()? & 0x0f) as usize * 4;
    if ip[0] >> 4 != 4 || ihl < 20 || *ip.get(9)? != 17 {
        return None; // not IPv4, or not UDP
    }
    let fragment = u16::from_be_bytes([*ip.get(6)?, *ip.get(7)?]);
    if fragment & 0x1fff != 0 || fragment & 0x2000 != 0 {
        return None; // fragmented
    }
    let src_ip = Ipv4Addr::new(*ip.get(12)?, *ip.get(13)?, *ip.get(14)?, *ip.get(15)?);
    let udp = ip.get(ihl..)?;
    let dst_port = u16::from_be_bytes([*udp.get(2)?, *udp.get(3)?]);
    let bootp = udp.get(UDP_HEADER..)?;
    match (dst_port, *bootp.first()?) {
        (67, 1) => parse_bootp(bootp).map(Message::Client),
        (67 | 68, 2) => parse_reply(bootp, &frame[6..12], src_ip).map(Message::Server),
        _ => None,
    }
}

/// Parses a server reply (BOOTREPLY) sent from `src_mac` and `src_ip`.
fn parse_reply(b: &[u8], src_mac: &[u8], src_ip: Ipv4Addr) -> Option<ServerMessage> {
    if b.len() < BOOTP_FIXED + 4 || b[0] != 2 || b[1] != 1 || b[2] != 6 {
        return None; // not BOOTREPLY over Ethernet
    }
    if b[BOOTP_FIXED..BOOTP_FIXED + 4] != MAGIC_COOKIE {
        return None;
    }
    let client_mac = mac_text(&b[28..34])?;
    let yiaddr = Ipv4Addr::new(b[16], b[17], b[18], b[19]);
    let relayed = b[24..28].iter().any(|&x| x != 0);
    let (mut message_type, mut server_id) = (0, None);
    let mut opts = &b[BOOTP_FIXED + 4..];
    while let Some((&code, rest)) = opts.split_first() {
        match code {
            0 => {
                opts = rest;
                continue;
            }
            255 => break,
            _ => {}
        }
        let (&len, rest) = rest.split_first()?;
        let value = rest.get(..len as usize)?;
        opts = &rest[len as usize..];
        match code {
            53 if len == 1 => message_type = value[0],
            54 if len == 4 => {
                server_id = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]))
            }
            _ => {}
        }
    }
    if !matches!(message_type, 2 | 5 | 6) {
        return None;
    }
    let server_ip = server_id.unwrap_or(src_ip);
    if server_ip.is_unspecified() || server_ip.is_broadcast() {
        return None;
    }
    Some(ServerMessage {
        message_type,
        server_ip,
        server_mac: if relayed { None } else { mac_text(src_mac) },
        client_mac,
        client_ip: (!yiaddr.is_unspecified()).then_some(yiaddr),
    })
}

/// A unicast MAC as normalized text; `None` if empty or multicast.
fn mac_text(raw: &[u8]) -> Option<String> {
    if raw.len() != 6 || raw.iter().all(|&x| x == 0) || raw[0] & 1 == 1 {
        return None;
    }
    Some(
        raw.iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Parses a BOOTP/DHCP payload. `None` unless it is a client request with
/// an Ethernet hardware address and DHCP options.
pub fn parse_bootp(b: &[u8]) -> Option<ClientMessage> {
    if b.len() < BOOTP_FIXED + 4 || b[0] != 1 || b[1] != 1 || b[2] != 6 {
        return None; // not BOOTREQUEST over Ethernet
    }
    if b[BOOTP_FIXED..BOOTP_FIXED + 4] != MAGIC_COOKIE {
        return None; // plain BOOTP
    }
    let mac = mac_text(&b[28..34])?; // not empty or multicast
    let ciaddr = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
    let mut m = ClientMessage {
        mac,
        requested_ip: (!ciaddr.is_unspecified()).then_some(ciaddr),
        ..Default::default()
    };
    let mut opts = &b[BOOTP_FIXED + 4..];
    while let Some((&code, rest)) = opts.split_first() {
        match code {
            0 => {
                opts = rest;
                continue;
            }
            255 => break,
            _ => {}
        }
        let (&len, rest) = rest.split_first()?;
        let value = rest.get(..len as usize)?;
        opts = &rest[len as usize..];
        if m.option_codes.len() < 64 {
            m.option_codes.push(code);
        }
        match code {
            53 if len == 1 => m.message_type = value[0],
            12 => m.hostname = text(value),
            60 => m.vendor_class = text(value),
            55 => m.parameter_list = Some(value.to_vec()),
            81 if len > 3 => m.fqdn = fqdn(value[0], &value[3..]),
            50 if len == 4 => {
                m.requested_ip = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]))
            }
            54 if len == 4 => {
                m.server_id = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]))
            }
            _ => {}
        }
    }
    (m.message_type != 0).then_some(m)
}

/// Printable text; control characters (and trailing NULs some clients send)
/// removed.
fn text(raw: &[u8]) -> Option<String> {
    let s: String = String::from_utf8_lossy(raw)
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect();
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// Option 81's name: DNS wire format if flag E (0x04) is set, else ASCII.
fn fqdn(flags: u8, name: &[u8]) -> Option<String> {
    if flags & 0x04 == 0 {
        return text(name).map(|n| n.trim_end_matches('.').to_string());
    }
    let mut labels = Vec::new();
    let mut i = 0;
    while let Some(&l) = name.get(i) {
        if l == 0 || l > 63 {
            break;
        }
        labels.push(String::from_utf8_lossy(name.get(i + 1..i + 1 + l as usize)?).into_owned());
        i += 1 + l as usize;
    }
    text(labels.join(".").as_bytes())
}

/// The kernel filter: IPv4 UDP to port 67 or 68, unfragmented (classic
/// BPF, as `tcpdump -dd 'ip and udp dst portrange 67-68'`): (code, jt, jf, k).
pub const BPF_FILTER: [(u16, u8, u8, u32); 12] = [
    (0x28, 0, 0, 12),      // ldh [12]            ethertype
    (0x15, 0, 9, 0x0800),  // jeq IPv4, else drop
    (0x30, 0, 0, 23),      // ldb [23]            protocol
    (0x15, 0, 7, 17),      // jeq UDP, else drop
    (0x28, 0, 0, 20),      // ldh [20]            flags + fragment offset
    (0x45, 5, 0, 0x1fff),  // jset offset: drop
    (0xb1, 0, 0, 14),      // ldxb 4*([14]&0xf)   IP header length
    (0x48, 0, 0, 16),      // ldh [x + 16]        UDP destination port
    (0x15, 1, 0, 67),      // jeq 67: accept
    (0x15, 0, 1, 68),      // jeq 68: accept, else drop
    (0x06, 0, 0, 0x40000), // ret: accept
    (0x06, 0, 0, 0),       // ret: drop
];

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A DHCP client message in an Ethernet frame, as a client broadcasts it.
    pub(crate) fn frame(mac: [u8; 6], options: &[(u8, &[u8])]) -> Vec<u8> {
        let mut bootp = vec![0u8; BOOTP_FIXED];
        bootp[0] = 1; // BOOTREQUEST
        bootp[1] = 1; // Ethernet
        bootp[2] = 6;
        bootp[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        bootp[28..34].copy_from_slice(&mac);
        bootp.extend_from_slice(&MAGIC_COOKIE);
        for (code, value) in options {
            bootp.push(*code);
            bootp.push(value.len() as u8);
            bootp.extend_from_slice(value);
        }
        bootp.push(255);
        let mut udp = vec![0, 68, 0, 67];
        udp.extend_from_slice(&((UDP_HEADER + bootp.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&bootp);
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255,
        ];
        ip[2..4].copy_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
        ip.extend_from_slice(&udp);
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&mac);
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&ip);
        f
    }

    const MAC: [u8; 6] = [0x3c, 0x2a, 0xf4, 0xd7, 0x32, 0x63];

    fn client(f: &[u8]) -> ClientMessage {
        match parse_frame(f) {
            Some(Message::Client(m)) => m,
            other => panic!("not a client message: {other:?}"),
        }
    }

    /// A server's reply to client `MAC`: from `src_mac` and `src_ip` to UDP
    /// `dst_port`, giving `yiaddr`, relayed through `giaddr`.
    fn reply(
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_port: u8,
        yiaddr: [u8; 4],
        giaddr: [u8; 4],
        options: &[(u8, &[u8])],
    ) -> Vec<u8> {
        let mut f = frame(MAC, options);
        f[6..12].copy_from_slice(&src_mac);
        let ip = ETH_HEADER;
        f[ip + 12..ip + 16].copy_from_slice(&src_ip);
        let udp = ip + 20;
        f[udp..udp + 4].copy_from_slice(&[0, 67, 0, dst_port]);
        let b = udp + UDP_HEADER;
        f[b] = 2; // BOOTREPLY
        f[b + 16..b + 20].copy_from_slice(&yiaddr);
        f[b + 24..b + 28].copy_from_slice(&giaddr);
        f
    }

    const SERVER_MAC: [u8; 6] = [0x50, 0x91, 0xe3, 0x00, 0x00, 0x01];

    #[test]
    fn server_replies() {
        let offer = reply(
            SERVER_MAC,
            [192, 168, 1, 1],
            68,
            [192, 168, 1, 40],
            [0; 4],
            &[
                (53, &[2]),
                (54, &[192, 168, 1, 1]),
                (51, &[0, 0, 0x0e, 0x10]),
            ],
        );
        assert_eq!(
            parse_frame(&offer),
            Some(Message::Server(ServerMessage {
                message_type: 2,
                server_ip: Ipv4Addr::new(192, 168, 1, 1),
                server_mac: Some("50:91:e3:00:00:01".into()),
                client_mac: "3c:2a:f4:d7:32:63".into(),
                client_ip: Some(Ipv4Addr::new(192, 168, 1, 40)),
            }))
        );

        // Without option 54 the source address is the server; a NAK gives
        // no address.
        let nak = reply(SERVER_MAC, [10, 0, 0, 2], 68, [0; 4], [0; 4], &[(53, &[6])]);
        let Some(Message::Server(m)) = parse_frame(&nak) else {
            panic!("not a server reply")
        };
        assert_eq!(m.type_name(), "NAK");
        assert_eq!(m.server_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(m.client_ip, None);

        // Relayed (to the relay agent's port 67): the MAC is the relay's.
        let relayed = reply(
            SERVER_MAC,
            [10, 9, 0, 1],
            67,
            [192, 168, 1, 40],
            [192, 168, 1, 1],
            &[(53, &[5]), (54, &[10, 9, 0, 1])],
        );
        let Some(Message::Server(m)) = parse_frame(&relayed) else {
            panic!("not a server reply")
        };
        assert_eq!((m.type_name(), m.server_mac), ("ACK", None));

        // A REQUEST that a client sends to port 68, or a reply that is not
        // an OFFER, ACK or NAK, is not one.
        let mut f = frame(MAC, &[(53, &[3])]);
        f[ETH_HEADER + 20 + 3] = 68;
        assert_eq!(parse_frame(&f), None);
        let inform_reply = reply(SERVER_MAC, [10, 0, 0, 2], 68, [0; 4], [0; 4], &[(53, &[8])]);
        assert_eq!(parse_frame(&inform_reply), None);
    }

    #[test]
    fn a_request_names_the_server_it_accepts() {
        let f = frame(
            MAC,
            &[
                (53, &[3]),
                (54, &[192, 168, 1, 1]),
                (50, &[192, 168, 1, 40]),
            ],
        );
        let m = client(&f);
        assert_eq!(m.server_id, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(m.requested_ip, Some(Ipv4Addr::new(192, 168, 1, 40)));
    }

    #[test]
    fn windows_request() {
        let f = frame(
            MAC,
            &[
                (53, &[3]),
                (61, &[1, 0x3c, 0x2a, 0xf4, 0xd7, 0x32, 0x63]),
                (50, &[192, 168, 1, 40]),
                (12, b"DESKTOP-4F2K9B1"),
                (81, &[0, 0, 0, b'D', b'E', b'S', b'K']),
                (60, b"MSFT 5.0"),
                (
                    55,
                    &[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252],
                ),
            ],
        );
        let m = client(&f);
        assert_eq!(m.mac, "3c:2a:f4:d7:32:63");
        assert_eq!(m.message_type, 3);
        assert_eq!(m.type_name(), "REQUEST");
        assert_eq!(m.hostname.as_deref(), Some("DESKTOP-4F2K9B1"));
        assert_eq!(m.vendor_class.as_deref(), Some("MSFT 5.0"));
        assert_eq!(
            m.parameter_list.as_deref(),
            Some(&[1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252][..])
        );
        assert_eq!(m.fqdn.as_deref(), Some("DESK"));
        assert_eq!(m.requested_ip, Some(Ipv4Addr::new(192, 168, 1, 40)));
        assert_eq!(m.option_codes, vec![53, 61, 50, 12, 81, 60, 55]);
    }

    #[test]
    fn fqdn_in_dns_format_and_nul_padded_names() {
        let f = frame(
            MAC,
            &[
                (53, &[1]),
                (12, b"phone\0"),
                (
                    81,
                    &[0x05, 0, 0, 3, b'a', b'b', b'c', 3, b'l', b'a', b'n', 0],
                ),
            ],
        );
        let m = client(&f);
        assert_eq!(m.hostname.as_deref(), Some("phone"));
        assert_eq!(m.fqdn.as_deref(), Some("abc.lan"));
    }

    #[test]
    fn ignores_other_traffic() {
        // A server reply (BOOTREPLY) from no address.
        let mut f = frame(MAC, &[(53, &[2])]);
        f[14 + 20 + 8] = 2;
        assert_eq!(parse_frame(&f), None);
        // No message type: plain BOOTP.
        assert_eq!(parse_frame(&frame(MAC, &[(12, b"x")])), None);
        // Truncated options.
        let mut f = frame(MAC, &[(53, &[3]), (12, b"abc")]);
        f.truncate(f.len() - 3);
        assert_eq!(parse_frame(&f), None);
        // ARP.
        let mut f = frame(MAC, &[(53, &[3])]);
        f[12..14].copy_from_slice(&[0x08, 0x06]);
        assert_eq!(parse_frame(&f), None);
        assert_eq!(parse_frame(&[0; 10]), None);
    }
}
