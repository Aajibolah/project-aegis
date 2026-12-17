//! Recognising TLS client software from its first message (JA4).
//!
//! A ClientHello is sent in the clear and differs between TLS libraries, so
//! many tools can be told apart even though what they send later is encrypted.
//! It is not proof: software can copy another's ClientHello.
//!
//! JA4 is the TLS client fingerprint published by FoxIO under the BSD licence:
//! <https://github.com/FoxIO-LLC/ja4>.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use sha2::{Digest, Sha256};

/// Largest ClientHello put together from several packets.
const MAX_HELLO: usize = 16 * 1024;
/// Half-received hellos kept at once.
const MAX_FLOWS: usize = 64;

/// A TCP segment with data, taken from an Ethernet frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment<'a> {
    pub source: IpAddr,
    pub source_port: u16,
    pub destination: IpAddr,
    pub port: u16,
    pub sequence: u32,
    pub data: &'a [u8],
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

pub fn tcp_segment(frame: &[u8]) -> Option<Segment<'_>> {
    let (mut at, mut kind) = (14, be16(frame, 12)?);
    if kind == 0x8100 {
        (at, kind) = (18, be16(frame, 16)?);
    }
    // `end` comes from the IP header, so Ethernet padding is not read as data.
    let (source, destination, tcp, end) = match kind {
        0x0800 => {
            let ihl = usize::from(*frame.get(at)? & 0x0F) * 4;
            if ihl < 20 || *frame.get(at + 9)? != 6 {
                return None;
            }
            let ip = |o: usize| -> Option<IpAddr> {
                let b: [u8; 4] = frame.get(o..o + 4)?.try_into().ok()?;
                Some(Ipv4Addr::from(b).into())
            };
            let total = usize::from(be16(frame, at + 2)?);
            (ip(at + 12)?, ip(at + 16)?, at + ihl, at + total)
        }
        0x86DD => {
            if *frame.get(at + 6)? != 6 {
                return None;
            }
            let ip = |o: usize| -> Option<IpAddr> {
                let b: [u8; 16] = frame.get(o..o + 16)?.try_into().ok()?;
                Some(Ipv6Addr::from(b).into())
            };
            let total = usize::from(be16(frame, at + 4)?);
            (ip(at + 8)?, ip(at + 24)?, at + 40, at + 40 + total)
        }
        _ => return None,
    };
    let header = usize::from(*frame.get(tcp + 12)? >> 4) * 4;
    if header < 20 {
        return None;
    }
    // Large packets built by the network card can report a length of zero.
    let end = if end <= tcp {
        frame.len()
    } else {
        end.min(frame.len())
    };
    let data = frame.get(tcp + header..end)?;
    let word = frame.get(tcp + 4..tcp + 8)?;
    (!data.is_empty()).then_some(Segment {
        source,
        source_port: be16(frame, tcp)?,
        destination,
        port: be16(frame, tcp + 2)?,
        sequence: u32::from_be_bytes(word.try_into().ok()?),
        data,
    })
}

/// Puts together a ClientHello that spans several segments. Modern browsers
/// send ones larger than a packet. Segments must arrive in order.
/// One direction of a connection: from and to.
type Flow = (IpAddr, u16, IpAddr, u16);

#[derive(Debug, Default)]
pub struct Reassembler {
    /// The next sequence number expected, and the bytes so far.
    flows: HashMap<Flow, (u32, Vec<u8>)>,
}

impl Reassembler {
    /// Returns the fingerprint once a whole ClientHello has been seen.
    pub fn feed(&mut self, s: &Segment<'_>) -> Option<String> {
        let key = (s.source, s.source_port, s.destination, s.port);
        let mut buffer = match self.flows.remove(&key) {
            Some((next, buffer)) if next == s.sequence => buffer,
            // A handshake record that begins with a ClientHello.
            _ if s.data.len() > 5 && s.data[0] == 0x16 && s.data[1] == 3 && s.data[5] == 1 => {
                Vec::new()
            }
            _ => return None,
        };
        if buffer.len() + s.data.len() > MAX_HELLO {
            return None;
        }
        buffer.extend_from_slice(s.data);
        let wanted = 5 + usize::from(be16(&buffer, 3)?);
        if buffer.len() >= wanted {
            return ja4(&buffer[5..wanted]);
        }
        if self.flows.len() >= MAX_FLOWS {
            self.flows.clear();
        }
        let next = s.sequence.wrapping_add(s.data.len() as u32);
        self.flows.insert(key, (next, buffer));
        None
    }
}

/// Values reserved to keep servers tolerant of unknown ones; JA4 skips them.
fn grease(v: u16) -> bool {
    v & 0x0F0F == 0x0A0A && v >> 8 == v & 0xFF
}

fn list(bytes: &[u8]) -> impl Iterator<Item = u16> + '_ {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .filter(|&v| !grease(v))
}

fn short_hash(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn joined(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The JA4 of a ClientHello handshake message (without the record header).
pub fn ja4(hello: &[u8]) -> Option<String> {
    if *hello.first()? != 1 {
        return None;
    }
    let legacy = be16(hello, 4)?;
    // type (1), length (3), version (2), random (32).
    let mut at = 38;
    at += 1 + usize::from(*hello.get(at)?);
    let len = usize::from(be16(hello, at)?);
    let mut ciphers: Vec<u16> = list(hello.get(at + 2..at + 2 + len)?).collect();
    at += 2 + len;
    at += 1 + usize::from(*hello.get(at)?);
    let (mut extensions, mut signatures) = (Vec::new(), Vec::new());
    let (mut name, mut alpn, mut version) = (false, None, None);
    if let Some(total) = be16(hello, at) {
        let mut rest = hello.get(at + 2..at + 2 + usize::from(total))?;
        while rest.len() >= 4 {
            let kind = be16(rest, 0)?;
            let len = usize::from(be16(rest, 2)?);
            let body = rest.get(4..4 + len)?;
            rest = &rest[4 + len..];
            if grease(kind) {
                continue;
            }
            extensions.push(kind);
            match kind {
                0x0000 => name = true,
                0x000d => signatures = list(body.get(2..)?).collect(),
                0x0010 => {
                    let first = usize::from(*body.get(2)?);
                    alpn = body.get(3..3 + first).filter(|p| !p.is_empty());
                }
                0x002b => version = list(body.get(1..)?).max(),
                _ => {}
            }
        }
    }
    let version = match version.unwrap_or(legacy) {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let alpn = match alpn {
        None => "00".to_string(),
        Some(p) => {
            let (first, last) = (p[0], p[p.len() - 1]);
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", first as char, last as char)
            } else {
                format!("{:x}{:x}", first >> 4, last & 0x0F)
            }
        }
    };
    let head = format!(
        "t{version}{}{:02}{:02}{alpn}",
        if name { 'd' } else { 'i' },
        ciphers.len().min(99),
        extensions.len().min(99),
    );
    ciphers.sort_unstable();
    let middle = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        short_hash(&joined(&ciphers))
    };
    // The server name and ALPN are left out of the last part: they depend on
    // where the client is going, not on what it is.
    extensions.retain(|&e| e != 0x0000 && e != 0x0010);
    extensions.sort_unstable();
    let last = if extensions.is_empty() {
        "000000000000".to_string()
    } else if signatures.is_empty() {
        short_hash(&joined(&extensions))
    } else {
        short_hash(&format!("{}_{}", joined(&extensions), joined(&signatures)))
    };
    Some(format!("{head}_{middle}_{last}"))
}

/// Whether text has the shape of a JA4, so a typo in the rules is caught.
pub fn is_ja4(text: &str) -> bool {
    let mut parts = text.split('_');
    let head = parts.next().unwrap_or("");
    let hex = |p: Option<&str>| {
        p.is_some_and(|p| {
            p.len() == 12 && p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    head.len() == 10
        && head.starts_with(['t', 'q'])
        && hex(parts.next())
        && hex(parts.next())
        && parts.next().is_none()
}

/// Which TLS fingerprints each program is expected to use. A program that is
/// listed and then shows one that is not is worth a look: a different TLS
/// library inside a familiar name is how some implants hide. Programs that
/// are not listed are not judged.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TlsAllow {
    programs: std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
}

impl TlsAllow {
    /// Adds a fingerprint for a program. False if either is malformed.
    pub fn allow(&mut self, program: &str, ja4: &str) -> bool {
        if !program.starts_with('/') || !is_ja4(ja4) {
            return false;
        }
        self.programs
            .entry(program.to_string())
            .or_default()
            .insert(ja4.to_string());
        true
    }

    /// Removes one fingerprint, or the whole program when `ja4` is `None`.
    pub fn forget(&mut self, program: &str, ja4: Option<&str>) -> bool {
        match ja4 {
            None => self.programs.remove(program).is_some(),
            Some(f) => {
                let removed = self.programs.get_mut(program).is_some_and(|s| s.remove(f));
                if self.programs.get(program).is_some_and(|s| s.is_empty()) {
                    self.programs.remove(program);
                }
                removed
            }
        }
    }

    /// `None` when the program has no list, so there is nothing to compare.
    pub fn permits(&self, program: &str, ja4: &str) -> Option<bool> {
        self.programs.get(program).map(|s| s.contains(ja4))
    }

    pub fn is_empty(&self) -> bool {
        self.programs.is_empty()
    }

    pub fn programs(&self) -> impl Iterator<Item = (&str, impl Iterator<Item = &str>)> {
        self.programs
            .iter()
            .map(|(p, s)| (p.as_str(), s.iter().map(String::as_str)))
    }

    /// Reads a list from JSON text, refusing anything malformed.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let read: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        for (program, set) in &read.programs {
            if !program.starts_with('/') || set.iter().any(|f| !is_ja4(f)) {
                return Err(format!(
                    "{program}: programs must be full paths and fingerprints JA4"
                ));
            }
        }
        Ok(read)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    /// Adds everything from `other`.
    pub fn merge(&mut self, other: Self) {
        for (program, set) in other.programs {
            self.programs.entry(program).or_default().extend(set);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(values: &[u16]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_be_bytes()).collect()
    }

    /// The ClientHello behind the example in the JA4 specification.
    fn example_hello() -> Vec<u8> {
        let ciphers = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let signatures = [
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ];
        let mut extensions = Vec::new();
        let mut add = |kind: u16, body: Vec<u8>| {
            extensions.extend(pairs(&[kind, body.len() as u16]));
            extensions.extend(body);
        };
        add(0x1a1a, vec![]);
        add(0x0000, vec![0; 5]);
        add(0x0010, vec![0, 3, 2, b'h', b'2']);
        add(0x002b, [vec![4], pairs(&[0x0304, 0x0303])].concat());
        add(0x000d, [pairs(&[16]), pairs(&signatures)].concat());
        for kind in [
            0x0005, 0x000a, 0x000b, 0x0012, 0x0015, 0x0017, 0x001b, 0x0023, 0x002d, 0x0033, 0x4469,
            0xff01,
        ] {
            add(kind, vec![0]);
        }
        let mut body = pairs(&[0x0303]);
        body.extend([7u8; 32]);
        body.push(0);
        body.extend(pairs(&[(ciphers.len() * 2) as u16]));
        body.extend(pairs(&ciphers));
        body.extend([1, 0]);
        body.extend(pairs(&[extensions.len() as u16]));
        body.extend(extensions);
        let mut hello = vec![1, 0];
        hello.extend(pairs(&[body.len() as u16]));
        hello.extend(body);
        hello
    }

    fn record() -> Vec<u8> {
        let hello = example_hello();
        let mut r = vec![0x16, 3, 1];
        r.extend(pairs(&[hello.len() as u16]));
        r.extend(hello);
        r
    }

    const EXAMPLE: &str = "t13d1516h2_8daaf6152771_e5627efa2ab1";

    #[test]
    fn matches_the_specification_example() {
        assert_eq!(ja4(&example_hello()).as_deref(), Some(EXAMPLE));
        assert!(is_ja4(EXAMPLE));
        assert!(!is_ja4("t13d1516h2_8daaf6152771"));
        assert!(!is_ja4("evil"));
    }

    #[test]
    fn the_allow_list_judges_only_listed_programs() {
        let mut list = TlsAllow::default();
        assert!(list.allow("/usr/bin/curl", EXAMPLE));
        assert!(!list.allow("curl", EXAMPLE));
        assert!(!list.allow("/usr/bin/curl", "nonsense"));
        assert_eq!(list.permits("/usr/bin/curl", EXAMPLE), Some(true));
        assert_eq!(
            list.permits("/usr/bin/curl", "t13d0000h2_000000000000_000000000000"),
            Some(false)
        );
        assert_eq!(list.permits("/usr/bin/wget", EXAMPLE), None);
        // Saved and read back, and bad files are refused.
        assert_eq!(TlsAllow::from_json(&list.to_json()).unwrap(), list);
        assert!(TlsAllow::from_json(r#"{"programs":{"rel":["x"]}}"#).is_err());
        assert!(TlsAllow::from_json("not json").is_err());
        assert!(list.forget("/usr/bin/curl", Some(EXAMPLE)));
        assert!(list.is_empty());
    }

    #[test]
    fn cut_or_odd_input_is_refused_not_crashed() {
        let hello = example_hello();
        for n in 0..hello.len() {
            let _ = ja4(&hello[..n]);
        }
    }

    fn frame(data: &[u8], sequence: u32) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend([0x08, 0x00, 0x45, 0]);
        f.extend(pairs(&[(40 + data.len()) as u16]));
        f.extend([0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 203, 0, 113, 5]);
        f.extend(pairs(&[40000, 443]));
        f.extend(sequence.to_be_bytes());
        f.extend([0, 0, 0, 0, 0x50, 0x18, 0, 0, 0, 0, 0, 0]);
        f.extend(data);
        f
    }

    #[test]
    fn a_hello_split_over_packets_is_put_together() {
        let record = record();
        let (a, b) = record.split_at(60);
        let (first, second) = (frame(a, 100), frame(b, 160));
        let s = tcp_segment(&first).unwrap();
        assert_eq!(
            (s.port, s.destination.to_string()),
            (443, "203.0.113.5".into())
        );
        let mut r = Reassembler::default();
        assert_eq!(r.feed(&s), None);
        assert_eq!(
            r.feed(&tcp_segment(&second).unwrap()).as_deref(),
            Some(EXAMPLE)
        );
        // Ordinary data is not mistaken for a hello.
        assert_eq!(
            r.feed(&tcp_segment(&frame(b"GET / HTTP/1.1", 1)).unwrap()),
            None
        );
    }
}
