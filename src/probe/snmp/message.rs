//! SNMP v2c messages (RFC 3416) in BER: building a `GetRequest` and reading
//! the `Response`. Only what the probe needs: no traps, no SETs, no v3.

use anyhow::{Context, bail, ensure};

/// Message version field of SNMP v2c.
const VERSION_2C: i64 = 1;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_ID: u8 = 0x06;
const GET_REQUEST: u8 = 0xa0;
const RESPONSE: u8 = 0xa2;

/// A value in a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    String(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    /// Hundredths of a second.
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    /// The agent does not know this object (v2c: per variable, not an error).
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
    /// A type this code does not know: tag and content.
    Other(u8, Vec<u8>),
}

impl Value {
    /// Whether the agent has the object.
    pub fn exists(&self) -> bool {
        !matches!(
            self,
            Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView
        )
    }
}

/// A decoded `Response` PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub request_id: i32,
    /// 0 = no error; otherwise `error_index` is the failing variable (from 1).
    pub error_status: i64,
    pub error_index: i64,
    pub varbinds: Vec<(Vec<u32>, Value)>,
}

/// Error status names (RFC 3416), for messages.
pub fn error_name(status: i64) -> String {
    let name = match status {
        1 => "tooBig",
        2 => "noSuchName",
        3 => "badValue",
        4 => "readOnly",
        5 => "genErr",
        6 => "noAccess",
        16 => "authorizationError",
        _ => return format!("error {status}"),
    };
    name.to_string()
}

/// A `GetRequest` for `oids`.
pub fn get_request(community: &[u8], request_id: i32, oids: &[&[u32]]) -> Vec<u8> {
    let mut varbinds = Vec::new();
    for oid in oids {
        let mut vb = tlv(OBJECT_ID, &encode_oid(oid));
        vb.extend(tlv(NULL, &[]));
        varbinds.extend(tlv(SEQUENCE, &vb));
    }
    let mut pdu = tlv(INTEGER, &encode_int(request_id.into()));
    pdu.extend(tlv(INTEGER, &encode_int(0))); // error-status
    pdu.extend(tlv(INTEGER, &encode_int(0))); // error-index
    pdu.extend(tlv(SEQUENCE, &varbinds));
    let mut msg = tlv(INTEGER, &encode_int(VERSION_2C));
    msg.extend(tlv(OCTET_STRING, community));
    msg.extend(tlv(GET_REQUEST, &pdu));
    tlv(SEQUENCE, &msg)
}

/// Reads a `Response`. Anything else (another version, another PDU type,
/// broken encoding) is an error.
pub fn parse_response(buf: &[u8]) -> anyhow::Result<Response> {
    let mut outer = Reader::new(buf);
    let msg = outer.expect(SEQUENCE)?;
    let mut msg = Reader::new(msg);
    let version = decode_int(msg.expect(INTEGER)?)?;
    ensure!(
        version == VERSION_2C,
        "not an SNMP v2c message (version {version})"
    );
    msg.expect(OCTET_STRING)?; // community
    let (tag, pdu) = msg.next()?;
    ensure!(tag == RESPONSE, "not a response (PDU type {tag:#04x})");
    let mut pdu = Reader::new(pdu);
    let request_id = decode_int(pdu.expect(INTEGER)?)?;
    let request_id = i32::try_from(request_id).context("request ID out of range")?;
    let error_status = decode_int(pdu.expect(INTEGER)?)?;
    let error_index = decode_int(pdu.expect(INTEGER)?)?;
    let mut list = Reader::new(pdu.expect(SEQUENCE)?);
    let mut varbinds = Vec::new();
    while !list.done() {
        let mut vb = Reader::new(list.expect(SEQUENCE)?);
        let oid = decode_oid(vb.expect(OBJECT_ID)?)?;
        let (tag, content) = vb.next()?;
        varbinds.push((oid, decode_value(tag, content)?));
    }
    Ok(Response {
        request_id,
        error_status,
        error_index,
        varbinds,
    })
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend(&bytes[skip..]);
    }
    out.extend(content);
    out
}

/// Two's complement, as few bytes as possible.
fn encode_int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (b, next) = (bytes[start], bytes[start + 1]);
        if (b == 0x00 && next & 0x80 == 0) || (b == 0xff && next & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    let (first, rest) = match oid {
        [a, b, rest @ ..] => (a * 40 + b, rest),
        [a] => (a * 40, &[][..]),
        [] => (0, &[][..]),
    };
    for &sub in std::iter::once(&first).chain(rest) {
        let mut groups = vec![(sub & 0x7f) as u8];
        let mut v = sub >> 7;
        while v > 0 {
            groups.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        out.extend(groups.iter().rev());
    }
    out
}

fn decode_int(content: &[u8]) -> anyhow::Result<i64> {
    ensure!(
        !content.is_empty() && content.len() <= 8,
        "bad integer length {}",
        content.len()
    );
    let negative = content[0] & 0x80 != 0;
    let mut v: i64 = if negative { -1 } else { 0 };
    for &b in content {
        v = (v << 8) | i64::from(b);
    }
    Ok(v)
}

/// Counters, gauges and time ticks: unsigned, with a leading 0 byte when
/// the top bit is set.
fn decode_unsigned(content: &[u8]) -> anyhow::Result<u64> {
    let content = match content {
        [0, rest @ ..] if !rest.is_empty() => rest,
        c => c,
    };
    ensure!(
        !content.is_empty() && content.len() <= 8,
        "bad unsigned length {}",
        content.len()
    );
    Ok(content.iter().fold(0, |v, &b| (v << 8) | u64::from(b)))
}

fn decode_oid(content: &[u8]) -> anyhow::Result<Vec<u32>> {
    let mut subs: Vec<u32> = Vec::new();
    let mut v: u32 = 0;
    for (i, &b) in content.iter().enumerate() {
        ensure!(v >> 25 == 0, "OID part too large");
        v = (v << 7) | u32::from(b & 0x7f);
        if b & 0x80 == 0 {
            subs.push(v);
            v = 0;
        } else if i == content.len() - 1 {
            bail!("OID ends in the middle of a part");
        }
    }
    let Some((&first, rest)) = subs.split_first() else {
        bail!("empty OID");
    };
    let (a, b) = if first >= 80 {
        (2, first - 80)
    } else {
        (first / 40, first % 40)
    };
    Ok([a, b].into_iter().chain(rest.iter().copied()).collect())
}

fn decode_value(tag: u8, content: &[u8]) -> anyhow::Result<Value> {
    let narrow = |v: u64| u32::try_from(v).context("32-bit value out of range");
    Ok(match tag {
        INTEGER => Value::Integer(decode_int(content)?),
        OCTET_STRING => Value::String(content.to_vec()),
        NULL => Value::Null,
        OBJECT_ID => Value::Oid(decode_oid(content)?),
        0x40 => Value::IpAddress(content.try_into().context("bad IpAddress length")?),
        0x41 => Value::Counter32(narrow(decode_unsigned(content)?)?),
        0x42 => Value::Gauge32(narrow(decode_unsigned(content)?)?),
        0x43 => Value::TimeTicks(narrow(decode_unsigned(content)?)?),
        0x44 => Value::Opaque(content.to_vec()),
        0x46 => Value::Counter64(decode_unsigned(content)?),
        0x80 => Value::NoSuchObject,
        0x81 => Value::NoSuchInstance,
        0x82 => Value::EndOfMibView,
        _ => Value::Other(tag, content.to_vec()),
    })
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn byte(&mut self) -> anyhow::Result<u8> {
        let b = *self.buf.get(self.pos).context("message cut short")?;
        self.pos += 1;
        Ok(b)
    }

    /// The next tag and its content.
    fn next(&mut self) -> anyhow::Result<(u8, &'a [u8])> {
        let tag = self.byte()?;
        ensure!(tag & 0x1f != 0x1f, "multi-byte tags are not used in SNMP");
        let first = self.byte()?;
        let len = if first < 0x80 {
            usize::from(first)
        } else {
            let n = usize::from(first & 0x7f);
            ensure!((1..=4).contains(&n), "bad length encoding");
            let mut len = 0usize;
            for _ in 0..n {
                len = (len << 8) | usize::from(self.byte()?);
            }
            len
        };
        let end = self.pos.checked_add(len).context("length overflow")?;
        ensure!(end <= self.buf.len(), "message cut short");
        let content = &self.buf[self.pos..end];
        self.pos = end;
        Ok((tag, content))
    }

    fn expect(&mut self, tag: u8) -> anyhow::Result<&'a [u8]> {
        let (got, content) = self.next()?;
        ensure!(got == tag, "expected tag {tag:#04x}, got {got:#04x}");
        Ok(content)
    }
}

/// Builds a response the way an agent would, for tests (here and in
/// `tests/probe.rs`, through the probe's fake agent).
#[doc(hidden)]
pub fn encode_response(
    community: &[u8],
    request_id: i32,
    error_status: i64,
    varbinds: &[(Vec<u32>, Value)],
) -> Vec<u8> {
    let mut list = Vec::new();
    for (oid, value) in varbinds {
        let mut vb = tlv(OBJECT_ID, &encode_oid(oid));
        let (tag, content) = match value {
            Value::Integer(v) => (INTEGER, encode_int(*v)),
            Value::String(s) => (OCTET_STRING, s.clone()),
            Value::Null => (NULL, vec![]),
            Value::Oid(o) => (OBJECT_ID, encode_oid(o)),
            Value::IpAddress(a) => (0x40, a.to_vec()),
            Value::Counter32(v) => (0x41, encode_int((*v).into())),
            Value::Gauge32(v) => (0x42, encode_int((*v).into())),
            Value::TimeTicks(v) => (0x43, encode_int((*v).into())),
            Value::Opaque(b) => (0x44, b.clone()),
            Value::Counter64(v) => {
                let mut b = v.to_be_bytes().to_vec();
                b.insert(0, 0);
                (0x46, b)
            }
            Value::NoSuchObject => (0x80, vec![]),
            Value::NoSuchInstance => (0x81, vec![]),
            Value::EndOfMibView => (0x82, vec![]),
            Value::Other(t, b) => (*t, b.clone()),
        };
        vb.extend(tlv(tag, &content));
        list.extend(tlv(SEQUENCE, &vb));
    }
    let mut pdu = tlv(INTEGER, &encode_int(request_id.into()));
    pdu.extend(tlv(INTEGER, &encode_int(error_status)));
    pdu.extend(tlv(INTEGER, &encode_int(0)));
    pdu.extend(tlv(SEQUENCE, &list));
    let mut msg = tlv(INTEGER, &encode_int(VERSION_2C));
    msg.extend(tlv(OCTET_STRING, community));
    msg.extend(tlv(RESPONSE, &pdu));
    tlv(SEQUENCE, &msg)
}

/// Reads a `GetRequest`: community, request ID and OIDs. For the tests'
/// fake agent.
#[doc(hidden)]
pub fn parse_get_request(buf: &[u8]) -> anyhow::Result<(Vec<u8>, i32, Vec<Vec<u32>>)> {
    let mut outer = Reader::new(buf);
    let mut msg = Reader::new(outer.expect(SEQUENCE)?);
    ensure!(decode_int(msg.expect(INTEGER)?)? == VERSION_2C, "not v2c");
    let community = msg.expect(OCTET_STRING)?.to_vec();
    let mut pdu = Reader::new(msg.expect(GET_REQUEST)?);
    let request_id = i32::try_from(decode_int(pdu.expect(INTEGER)?)?)?;
    pdu.expect(INTEGER)?;
    pdu.expect(INTEGER)?;
    let mut list = Reader::new(pdu.expect(SEQUENCE)?);
    let mut oids = Vec::new();
    while !list.done() {
        let mut vb = Reader::new(list.expect(SEQUENCE)?);
        oids.push(decode_oid(vb.expect(OBJECT_ID)?)?);
    }
    Ok((community, request_id, oids))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_a_get_request_like_net_snmp() {
        // `snmpget -v2c -c public host sysDescr.0` with request ID 0x1234,
        // byte for byte what net-snmp sends, apart from the request ID.
        let req = get_request(b"public", 0x1234, &[&[1, 3, 6, 1, 2, 1, 1, 1, 0]]);
        assert_eq!(
            req,
            [
                0x30, 0x27, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
                0x1a, 0x02, 0x02, 0x12, 0x34, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30,
                0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
            ]
        );
    }

    #[test]
    fn integers_and_oids_round_trip() {
        for v in [
            0,
            1,
            127,
            128,
            255,
            256,
            -1,
            -128,
            -129,
            i32::MAX as i64,
            i64::MIN,
        ] {
            assert_eq!(decode_int(&encode_int(v)).unwrap(), v, "{v}");
        }
        assert_eq!(encode_int(128), [0x00, 0x80]);
        assert_eq!(encode_int(-129), [0xff, 0x7f]);
        let oid = [
            1,
            3,
            6,
            1,
            4,
            1,
            2435,
            2,
            3,
            9,
            4,
            2,
            1,
            5,
            5,
            1,
            0,
            268_435_456,
        ];
        assert_eq!(decode_oid(&encode_oid(&oid)).unwrap(), oid);
        assert_eq!(
            encode_oid(&[1, 3, 6, 1, 4, 1, 2435]),
            [0x2b, 6, 1, 4, 1, 0x93, 0x03]
        );
    }

    #[test]
    fn reads_responses() {
        let varbinds = vec![
            (
                vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
                Value::String(b"Linux nas".to_vec()),
            ),
            (
                vec![1, 3, 6, 1, 2, 1, 1, 2, 0],
                Value::Oid(vec![1, 3, 6, 1, 4, 1, 6574, 1]),
            ),
            (
                vec![1, 3, 6, 1, 2, 1, 1, 3, 0],
                Value::TimeTicks(4_000_000_000),
            ),
            (
                vec![1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 17, 1],
                Value::NoSuchObject,
            ),
            (
                vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 1],
                Value::Counter64(u64::MAX),
            ),
            (
                vec![1, 3, 6, 1, 2, 1, 4, 20, 1, 1],
                Value::IpAddress([10, 0, 0, 1]),
            ),
        ];
        let buf = encode_response(b"public", 7, 0, &varbinds);
        let r = parse_response(&buf).unwrap();
        assert_eq!(r.request_id, 7);
        assert_eq!(r.error_status, 0);
        assert_eq!(r.varbinds, varbinds);
        assert!(!r.varbinds[3].1.exists());
    }

    #[test]
    fn long_lengths() {
        let long = vec![b'x'; 300];
        let varbinds = vec![(vec![1, 3, 6, 1, 2, 1, 1, 1, 0], Value::String(long))];
        let buf = encode_response(b"public", 1, 0, &varbinds);
        assert_eq!(parse_response(&buf).unwrap().varbinds, varbinds);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_response(&[]).is_err());
        assert!(parse_response(&[0x30, 0x05, 0x02, 0x01]).is_err());
        let mut buf = encode_response(b"public", 1, 0, &[]);
        buf.truncate(buf.len() - 1);
        assert!(parse_response(&buf).is_err());
        // A GetRequest is not a response.
        let req = get_request(b"public", 1, &[&[1, 3, 6, 1]]);
        assert!(parse_response(&req).is_err());
        // Nor is a v1 message.
        let mut v1 = encode_response(b"public", 1, 0, &[]);
        v1[4] = 0;
        assert!(parse_response(&v1).is_err());
    }

    #[test]
    fn get_requests_round_trip() {
        let req = get_request(
            b"secret",
            42,
            &[&[1, 3, 6, 1, 2, 1, 1, 5, 0], &[1, 3, 6, 1, 2, 1, 1, 6, 0]],
        );
        let (community, id, oids) = parse_get_request(&req).unwrap();
        assert_eq!(community, b"secret");
        assert_eq!(id, 42);
        assert_eq!(
            oids,
            [
                vec![1, 3, 6, 1, 2, 1, 1, 5, 0],
                vec![1, 3, 6, 1, 2, 1, 1, 6, 0]
            ]
        );
    }
}
