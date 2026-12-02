//! mDNS packets (RFC 6762): DNS messages on UDP port 5353.
//!
//! Only what discovery needs is decoded: the answer and additional records of
//! responses, and of those only `A`, `PTR`, `SRV` and `TXT`. Names are kept as
//! labels, because DNS-SD instance names may contain dots
//! (`Joe's Mac 2.0._airplay._tcp.local`).

use std::net::Ipv4Addr;

/// mDNS multicast group and port.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const PORT: u16 = 5353;

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_SRV: u16 = 33;

/// A name as its labels, e.g. `["Living Room", "_airplay", "_tcp", "local"]`.
pub type Name = Vec<String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    /// Seconds; 0 means the record is going away ("goodbye").
    pub ttl: u32,
    pub data: Data,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    A(Ipv4Addr),
    Ptr(Name),
    Srv {
        port: u16,
        target: Name,
    },
    /// The character strings, usually `key=value`.
    Txt(Vec<Vec<u8>>),
}

const MAX_NAME_LEN: usize = 255;
/// Compression pointers followed per name; each must point backwards, so
/// this only bounds the work on hostile packets.
const MAX_JUMPS: usize = 32;
const MAX_RECORDS: usize = 256;

/// Parses a response. `None` for queries and malformed packets.
pub fn parse_response(buf: &[u8]) -> Option<Vec<Record>> {
    let mut r = Reader { buf, pos: 0 };
    let _id = r.u16()?;
    let flags = r.u16()?;
    if flags & 0x8000 == 0 {
        return None; // a query
    }
    let questions = r.u16()? as usize;
    let answers = r.u16()? as usize;
    let authority = r.u16()? as usize;
    let additional = r.u16()? as usize;
    for _ in 0..questions {
        r.name()?;
        r.skip(4)?;
    }
    let total = answers + authority + additional;
    let mut out = Vec::new();
    for _ in 0..total.min(MAX_RECORDS) {
        let name = r.name()?;
        let rtype = r.u16()?;
        let _class = r.u16()?;
        let ttl = r.u32()?;
        let len = r.u16()? as usize;
        let start = r.pos;
        let end = start.checked_add(len).filter(|&e| e <= buf.len())?;
        let data = match rtype {
            TYPE_A if len == 4 => Some(Data::A(Ipv4Addr::new(
                buf[start],
                buf[start + 1],
                buf[start + 2],
                buf[start + 3],
            ))),
            TYPE_PTR => Some(Data::Ptr(r.name()?)),
            TYPE_SRV if len >= 7 => {
                r.skip(4)?; // priority, weight
                let port = r.u16()?;
                Some(Data::Srv {
                    port,
                    target: r.name()?,
                })
            }
            TYPE_TXT => {
                let mut strings = Vec::new();
                let mut i = start;
                while i < end {
                    let l = buf[i] as usize;
                    let s = buf.get(i + 1..i + 1 + l).filter(|_| i + 1 + l <= end)?;
                    strings.push(s.to_vec());
                    i += 1 + l;
                }
                Some(Data::Txt(strings))
            }
            _ => None,
        };
        r.pos = end;
        if let Some(data) = data {
            out.push(Record { name, ttl, data });
        }
    }
    Some(out)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn u16(&mut self) -> Option<u16> {
        let b = self.buf.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let b = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        (self.pos + n <= self.buf.len()).then(|| self.pos += n)
    }

    /// Reads a possibly compressed name; leaves `pos` after it.
    fn name(&mut self) -> Option<Name> {
        let mut labels = Vec::new();
        let mut len = 0;
        let mut pos = self.pos;
        let mut resume = None;
        let mut jumps = 0;
        loop {
            let l = *self.buf.get(pos)? as usize;
            match l & 0xc0 {
                0x00 => {
                    if l == 0 {
                        pos += 1;
                        break;
                    }
                    let label = self.buf.get(pos + 1..pos + 1 + l)?;
                    len += l + 1;
                    if len > MAX_NAME_LEN {
                        return None;
                    }
                    labels.push(String::from_utf8_lossy(label).into_owned());
                    pos += 1 + l;
                }
                0xc0 => {
                    let target = ((l & 0x3f) << 8) | *self.buf.get(pos + 1)? as usize;
                    jumps += 1;
                    if target >= pos || jumps > MAX_JUMPS {
                        return None; // forward pointers could loop
                    }
                    resume.get_or_insert(pos + 2);
                    pos = target;
                }
                _ => return None, // extended label types
            }
        }
        self.pos = resume.unwrap_or(pos);
        Some(labels)
    }
}

/// A query (ID 0, no flags) asking each `(name, type)`. Names are dotted and
/// their labels must not contain dots.
pub fn query(questions: &[(&str, u16)]) -> Vec<u8> {
    let mut b = Vec::with_capacity(512);
    b.extend_from_slice(&[0, 0, 0, 0]);
    b.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    b.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for (name, qtype) in questions {
        for label in name.split('.').filter(|l| !l.is_empty()) {
            let label = &label.as_bytes()[..label.len().min(63)];
            b.push(label.len() as u8);
            b.extend_from_slice(label);
        }
        b.push(0);
        b.extend_from_slice(&qtype.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes()); // class IN
    }
    b
}

/// `4.3.2.1.in-addr.arpa` for `1.2.3.4`.
pub fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// The address a reverse-lookup name stands for.
pub fn parse_reverse_name(name: &[String]) -> Option<Ipv4Addr> {
    match name {
        [d, c, b, a, in_addr, arpa]
            if in_addr.eq_ignore_ascii_case("in-addr") && arpa.eq_ignore_ascii_case("arpa") =>
        {
            Some(Ipv4Addr::new(
                a.parse().ok()?,
                b.parse().ok()?,
                c.parse().ok()?,
                d.parse().ok()?,
            ))
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a response from records; names are not compressed except where
    /// a test writes pointers itself.
    pub(crate) fn response(records: &[(&[&str], u32, Data)]) -> Vec<u8> {
        let mut b = vec![0, 0, 0x84, 0, 0, 0];
        b.extend_from_slice(&(records.len() as u16).to_be_bytes());
        b.extend_from_slice(&[0, 0, 0, 0]);
        let name = |b: &mut Vec<u8>, labels: &[&str]| {
            for l in labels {
                b.push(l.len() as u8);
                b.extend_from_slice(l.as_bytes());
            }
            b.push(0);
        };
        for (owner, ttl, data) in records {
            name(&mut b, owner);
            let (rtype, rdata) = match data {
                Data::A(ip) => (TYPE_A, ip.octets().to_vec()),
                Data::Ptr(target) => {
                    let mut d = Vec::new();
                    let t: Vec<&str> = target.iter().map(String::as_str).collect();
                    name(&mut d, &t);
                    (TYPE_PTR, d)
                }
                Data::Srv { port, target } => {
                    let mut d = vec![0, 0, 0, 0];
                    d.extend_from_slice(&port.to_be_bytes());
                    let t: Vec<&str> = target.iter().map(String::as_str).collect();
                    name(&mut d, &t);
                    (TYPE_SRV, d)
                }
                Data::Txt(strings) => {
                    let mut d = Vec::new();
                    for s in strings {
                        d.push(s.len() as u8);
                        d.extend_from_slice(s);
                    }
                    (TYPE_TXT, d)
                }
            };
            b.extend_from_slice(&rtype.to_be_bytes());
            b.extend_from_slice(&0x8001u16.to_be_bytes());
            b.extend_from_slice(&ttl.to_be_bytes());
            b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            b.extend_from_slice(&rdata);
        }
        b
    }

    pub(crate) fn n(s: &str) -> Name {
        s.split('.').map(str::to_string).collect()
    }

    #[test]
    fn parses_records() {
        let buf = response(&[
            (
                &["_airplay", "_tcp", "local"],
                4500,
                Data::Ptr(n("Den TV._airplay._tcp.local")),
            ),
            (
                &["Den TV", "_airplay", "_tcp", "local"],
                120,
                Data::Srv {
                    port: 7000,
                    target: n("den.local"),
                },
            ),
            (
                &["Den TV", "_airplay", "_tcp", "local"],
                4500,
                Data::Txt(vec![b"model=AppleTV6,2".to_vec(), b"x".to_vec()]),
            ),
            (&["den", "local"], 0, Data::A(Ipv4Addr::new(10, 0, 0, 5))),
        ]);
        let recs = parse_response(&buf).unwrap();
        assert_eq!(recs.len(), 4);
        assert_eq!(recs[0].data, Data::Ptr(n("Den TV._airplay._tcp.local")));
        assert_eq!(recs[1].name, n("Den TV._airplay._tcp.local"));
        assert_eq!(
            recs[1].data,
            Data::Srv {
                port: 7000,
                target: n("den.local")
            }
        );
        assert_eq!(
            recs[2].data,
            Data::Txt(vec![b"model=AppleTV6,2".to_vec(), b"x".to_vec()])
        );
        assert_eq!(recs[3].ttl, 0);
        assert_eq!(recs[3].data, Data::A(Ipv4Addr::new(10, 0, 0, 5)));
    }

    #[test]
    fn follows_compression_pointers() {
        // Answer: den.local A, then www -> pointer to "local" at offset 16.
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        b.extend_from_slice(b"\x03den\x05local\x00"); // offset 12; "local" at 16
        b.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 5]);
        b.extend_from_slice(b"\x03www\xc0\x10");
        b.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 6]);
        let recs = parse_response(&b).unwrap();
        assert_eq!(recs[0].name, n("den.local"));
        assert_eq!(recs[1].name, n("www.local"));
        assert_eq!(recs[1].data, Data::A(Ipv4Addr::new(10, 0, 0, 6)));
    }

    #[test]
    fn rejects_queries_and_garbage() {
        assert_eq!(
            parse_response(&query(&[("_services._dns-sd._udp.local", 12)])),
            None
        );
        assert_eq!(parse_response(b"\x00\x00\x84"), None);
        // A pointer to itself.
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        b.extend_from_slice(&[0xc0, 12]);
        assert_eq!(parse_response(&b), None);
        // Record data running past the end.
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        b.extend_from_slice(b"\x01a\x00");
        b.extend_from_slice(&[0, 16, 0, 1, 0, 0, 0, 1, 0, 9, 3, b'a', b'b']);
        assert_eq!(parse_response(&b), None);
    }

    #[test]
    fn reverse_names() {
        let ip = Ipv4Addr::new(192, 168, 1, 20);
        assert_eq!(reverse_name(ip), "20.1.168.192.in-addr.arpa");
        assert_eq!(parse_reverse_name(&n(&reverse_name(ip))), Some(ip));
        assert_eq!(parse_reverse_name(&n("den.local")), None);
    }
}
