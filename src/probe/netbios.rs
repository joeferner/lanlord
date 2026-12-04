//! The NetBIOS probe: a node status request (NBSTAT, RFC 1002 4.2.17) to UDP
//! port 137, which lists the NetBIOS names a host has registered: its
//! computer name, its workgroup or domain, and the services it runs (file
//! sharing, ...).
//!
//! Windows PCs and Samba servers (NAS boxes, Linux hosts sharing files)
//! answer; they often send no mDNS or SSDP, and their DHCP host name may be
//! missing. Other devices refuse the port (the run fails at once) or drop
//! the request (it fails after a few seconds).

use std::{
    fmt::Write as _,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

use anyhow::{Context as _, bail};
use futures_util::future::BoxFuture;
use tokio::net::UdpSocket;

use super::{Probe, ProbeOutput, Target};
use crate::db::{ProbeDetail, ProbeFields};

pub const PORT: u16 = 137;
/// How long to wait for an answer before asking again.
const TIMEOUT: Duration = Duration::from_millis(1500);
/// Requests sent in all (UDP gets lost).
const ATTEMPTS: u32 = 2;
/// Question type NBSTAT.
const TYPE_NBSTAT: u16 = 0x21;
/// The flag of a group name (workgroup, domain) in a name entry.
const GROUP: u16 = 0x8000;
/// Name suffixes: the computer or workgroup name, and the file server
/// service.
const SUFFIX_NAME: u8 = 0x00;
const SUFFIX_FILE_SERVER: u8 = 0x20;

/// Asks a host for its NetBIOS names.
pub struct NetbiosProbe {
    port: u16,
    timeout: Duration,
}

impl Default for NetbiosProbe {
    fn default() -> Self {
        Self {
            port: PORT,
            timeout: TIMEOUT,
        }
    }
}

impl NetbiosProbe {
    /// Sends to this port instead of 137 (tests).
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// How long to wait for each answer (tests).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// One node status request; the names in the answer.
    async fn node_status(&self, ip: Ipv4Addr) -> anyhow::Result<Vec<NameEntry>> {
        let socket = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).await?;
        // Connected: answers from other addresses are dropped, and a refused
        // port shows up as an error instead of a timeout.
        socket.connect(SocketAddrV4::new(ip, self.port)).await?;
        let id = transaction_id();
        let request = node_status_request(id);
        let mut buf = vec![0u8; 2048];
        for _ in 0..ATTEMPTS {
            socket.send(&request).await?;
            let deadline = tokio::time::Instant::now() + self.timeout;
            loop {
                let len = match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                    Err(_) => break, // ask again
                    Ok(Err(err)) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                        bail!("nothing listens on UDP port {} (NetBIOS is off)", self.port)
                    }
                    Ok(Err(err)) => return Err(err.into()),
                    Ok(Ok(len)) => len,
                };
                match parse_node_status(&buf[..len]) {
                    Ok((answer_id, names)) if answer_id == id => return Ok(names),
                    // Stray or late answers (to an earlier attempt).
                    Ok(_) => continue,
                    Err(err) => {
                        tracing::debug!("NetBIOS: unreadable answer from {ip}: {err:#}");
                        continue;
                    }
                }
            }
        }
        bail!(
            "no answer on UDP port {} (NetBIOS is off or blocked by a firewall)",
            self.port
        )
    }
}

impl Probe for NetbiosProbe {
    fn name(&self) -> &'static str {
        "netbios"
    }

    fn run<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, anyhow::Result<ProbeOutput>> {
        Box::pin(async move { Ok(interpret(&self.node_status(target.ip).await?)) })
    }
}

fn transaction_id() -> u16 {
    let mut id = [0u8; 2];
    let _ = getrandom::fill(&mut id);
    u16::from_be_bytes(id)
}

/// One name a host registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameEntry {
    /// Without the trailing spaces it is padded with.
    pub name: String,
    pub suffix: u8,
    /// A group name (workgroup, domain), not one of the host's own.
    pub group: bool,
}

/// A node status request for the wildcard name `*`.
pub fn node_status_request(id: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(50);
    p.extend_from_slice(&id.to_be_bytes());
    // Flags 0 (a query), one question, nothing else.
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    p.push(32);
    // `*` padded to 16 bytes with NULs, each byte as two letters ('A' + nibble).
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        p.push(b'A' + (b >> 4));
        p.push(b'A' + (b & 0x0f));
    }
    p.push(0);
    p.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes()); // class IN
    p
}

/// The transaction ID and names of a node status answer.
pub fn parse_node_status(p: &[u8]) -> anyhow::Result<(u16, Vec<NameEntry>)> {
    let u16_at = |i: usize| -> anyhow::Result<u16> {
        p.get(i..i + 2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .context("answer cut short")
    };
    let id = u16_at(0)?;
    let flags = u16_at(2)?;
    if flags & 0x8000 == 0 {
        bail!("not an answer");
    }
    if flags & 0x000f != 0 {
        bail!("error code {}", flags & 0x000f);
    }
    let (questions, answers) = (u16_at(4)?, u16_at(6)?);
    if answers == 0 {
        bail!("no answer record");
    }
    let mut i = 12;
    for _ in 0..questions {
        i = skip_name(p, i)? + 4;
    }
    i = skip_name(p, i)?;
    if u16_at(i)? != TYPE_NBSTAT {
        bail!("not a node status answer");
    }
    // Type, class, TTL, data length.
    let len = usize::from(u16_at(i + 8)?);
    let data = p.get(i + 10..i + 10 + len).context("answer cut short")?;
    let count = usize::from(*data.first().context("no names")?);
    let names = data
        .get(1..1 + count * 18)
        .context("answer cut short")?
        .chunks(18)
        .map(|e| NameEntry {
            // OEM code page; anything outside ASCII is rare and shown as is.
            name: e[..15]
                .iter()
                .map(|&b| char::from(b))
                .collect::<String>()
                .trim_end_matches([' ', '\0'])
                .to_string(),
            suffix: e[15],
            group: u16::from_be_bytes([e[16], e[17]]) & GROUP != 0,
        })
        .collect();
    Ok((id, names))
}

/// The index after the (possibly compressed) DNS-style name at `i`.
fn skip_name(p: &[u8], mut i: usize) -> anyhow::Result<usize> {
    loop {
        let len = *p.get(i).context("answer cut short")?;
        match len {
            0 => return Ok(i + 1),
            l if l & 0xc0 == 0xc0 => return Ok(i + 2),
            l => i += 1 + usize::from(l),
        }
    }
}

/// What a host's names say about it.
pub fn interpret(names: &[NameEntry]) -> ProbeOutput {
    let own = |suffix| {
        names
            .iter()
            .find(|n| !n.group && n.suffix == suffix && !n.name.is_empty())
    };
    let computer = own(SUFFIX_NAME).or_else(|| own(SUFFIX_FILE_SERVER));
    let workgroup = names
        .iter()
        .find(|n| n.group && n.suffix == SUFFIX_NAME && !n.name.is_empty());
    let file_sharing = names
        .iter()
        .any(|n| !n.group && n.suffix == SUFFIX_FILE_SERVER);

    let mut details = Vec::new();
    if let Some(c) = computer {
        details.push(ProbeDetail::new("NetBIOS name", &c.name));
    }
    if let Some(w) = workgroup {
        details.push(ProbeDetail::new("Workgroup or domain", &w.name));
    }
    if file_sharing {
        details.push(ProbeDetail::new("File sharing", "on"));
    }
    // The names as `nmblookup -A` lists them.
    let mut raw = String::new();
    for n in names {
        let _ = writeln!(
            raw,
            "{:<15} <{:02x}> {}",
            n.name,
            n.suffix,
            if n.group { "GROUP" } else { "UNIQUE" }
        );
    }
    ProbeOutput {
        raw,
        fields: ProbeFields {
            hostname: computer.map(|c| c.name.clone()),
            details,
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node status answer, as Windows sends it: the question name repeated
    /// in the answer record, then the names.
    fn answer(id: u16, names: &[(&str, u8, bool)]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
        p.extend_from_slice(&node_status_request(0)[12..46]);
        p.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
        p.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
        let mut data = vec![names.len() as u8];
        for (name, suffix, group) in names {
            let mut padded = format!("{name:<15}").into_bytes();
            padded.truncate(15);
            data.extend_from_slice(&padded);
            data.push(*suffix);
            data.extend_from_slice(&(if *group { 0x8400u16 } else { 0x0400 }).to_be_bytes());
        }
        data.extend_from_slice(&[0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]); // unit ID
        data.extend_from_slice(&[0; 40]); // statistics
        p.extend_from_slice(&(data.len() as u16).to_be_bytes());
        p.extend_from_slice(&data);
        p
    }

    #[test]
    fn request_asks_for_every_name() {
        let r = node_status_request(0x1234);
        assert_eq!(r.len(), 50);
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(&r[13..15], b"CK");
        assert!(r[15..45].iter().all(|&b| b == b'A'));
        assert_eq!(&r[46..], &[0, 0x21, 0, 1]);
    }

    #[test]
    fn windows_pc() {
        let p = answer(
            7,
            &[
                ("DESKTOP-OFFICE", 0x00, false),
                ("WORKGROUP", 0x00, true),
                ("DESKTOP-OFFICE", 0x20, false),
                ("WORKGROUP", 0x1e, true),
            ],
        );
        let (id, names) = parse_node_status(&p).unwrap();
        assert_eq!(id, 7);
        assert_eq!(names.len(), 4);
        let out = interpret(&names);
        assert_eq!(out.fields.hostname.as_deref(), Some("DESKTOP-OFFICE"));
        assert_eq!(
            out.fields.details,
            [
                ProbeDetail::new("NetBIOS name", "DESKTOP-OFFICE"),
                ProbeDetail::new("Workgroup or domain", "WORKGROUP"),
                ProbeDetail::new("File sharing", "on"),
            ]
        );
        assert!(
            out.raw.starts_with("DESKTOP-OFFICE  <00> UNIQUE\n"),
            "{}",
            out.raw
        );
    }

    #[test]
    fn samba_with_only_a_file_server_name() {
        let names = [
            NameEntry {
                name: "WORKGROUP".into(),
                suffix: 0x00,
                group: true,
            },
            NameEntry {
                name: "NAS".into(),
                suffix: 0x20,
                group: false,
            },
        ];
        assert_eq!(interpret(&names).fields.hostname.as_deref(), Some("NAS"));
    }

    #[tokio::test]
    async fn asks_a_host() {
        let host = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = host.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // The first request is lost; the second is answered.
            let _ = host.recv_from(&mut buf).await.unwrap();
            let (len, from) = host.recv_from(&mut buf).await.unwrap();
            assert_eq!(len, 50);
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            // A stray answer to someone else first.
            let stray = answer(id.wrapping_add(1), &[("OTHER", 0, false)]);
            host.send_to(&stray, from).await.unwrap();
            let p = answer(id, &[("OFFICE-PC", 0, false)]);
            host.send_to(&p, from).await.unwrap();
        });
        let probe = NetbiosProbe::default()
            .with_port(port)
            .with_timeout(Duration::from_millis(200));
        let names = probe.node_status(Ipv4Addr::LOCALHOST).await.unwrap();
        assert_eq!(names[0].name, "OFFICE-PC");
    }

    #[tokio::test]
    async fn refused() {
        // Bound and dropped: nothing listens there now.
        let port = {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap().port()
        };
        let err = NetbiosProbe::default()
            .with_port(port)
            .with_timeout(Duration::from_millis(200))
            .node_status(Ipv4Addr::LOCALHOST)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("NetBIOS is off"), "{err}");
    }

    #[test]
    fn bad_answers() {
        let good = answer(1, &[("PC", 0, false)]);
        assert!(parse_node_status(&good[..20]).is_err(), "cut short");
        assert!(
            parse_node_status(&node_status_request(1)).is_err(),
            "a query"
        );
        let mut error = good.clone();
        error[3] = 0x03; // name error
        assert!(parse_node_status(&error).is_err());
    }
}
