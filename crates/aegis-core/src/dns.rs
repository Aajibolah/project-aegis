//! Spotting DNS tunnelling and machine-generated names.
//!
//! DNS tunnelling hides data inside the names a program looks up
//! (`mfrggzdfmz2gk3tf.t.evil.example`), and malware that generates domain names
//! looks up many names that no person would type. Both leave marks in the
//! name itself, and in how many different names appear under one parent.
//!
//! This looks at names only. A sensor that reads DNS from the wire cannot say
//! which program asked, so these findings belong to the machine, not a process.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::entropy::shannon;

/// Why a name looks wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// A very long name, which can carry a lot of data.
    Long,
    /// A long label that is mostly random letters and digits.
    Random,
}

impl Reason {
    pub fn text(self) -> &'static str {
        match self {
            Reason::Long => "unusually long name",
            Reason::Random => "random-looking label",
        }
    }
}

/// Names of services whose lookups are long or random on purpose.
const NOISY_PARENTS: &[&str] = &[
    "amazonaws.com",
    "cloudfront.net",
    "akamaiedge.net",
    "googleusercontent.com",
    "1e100.net",
    "in-addr.arpa",
    "ip6.arpa",
    "ocsp.digicert.com",
    "spotify.com",
    "windowsupdate.com",
    "azureedge.net",
    "trafficmanager.net",
];

fn labels(name: &str) -> Vec<&str> {
    name.trim_end_matches('.').split('.').collect()
}

/// The part under the registered domain, and the domain itself. A rough rule
/// (last two labels, last three for a short second-level like `co.uk`) is
/// enough for counting names that share a parent.
pub fn parent_domain(name: &str) -> String {
    let l = labels(name);
    let take = if l.len() >= 3 && l[l.len() - 2].len() <= 3 && l[l.len() - 1].len() == 2 {
        3
    } else {
        2
    };
    l[l.len().saturating_sub(take)..].join(".").to_lowercase()
}

fn noisy(name: &str) -> bool {
    let lower = name.trim_end_matches('.').to_lowercase();
    NOISY_PARENTS
        .iter()
        .any(|p| lower == *p || lower.ends_with(&format!(".{p}")))
}

/// Judges one name on its own.
pub fn name_suspect(name: &str) -> Option<Reason> {
    if noisy(name) {
        return None;
    }
    let l = labels(name);
    if l.len() < 2 {
        return None;
    }
    let sub = &l[..l.len() - parent_domain(name).matches('.').count() - 1];
    let longest = sub.iter().map(|s| s.len()).max().unwrap_or(0);
    if longest >= 28 {
        let label = sub.iter().max_by_key(|s| s.len()).expect("not empty");
        let lower = label.to_lowercase();
        let alnum = lower.bytes().all(|b| b.is_ascii_alphanumeric());
        // Random text of this alphabet has high entropy per character; words do not.
        if alnum && shannon(lower.as_bytes()) >= 3.2 {
            return Some(Reason::Random);
        }
    }
    if name.trim_end_matches('.').len() >= 100 {
        return Some(Reason::Long);
    }
    None
}

/// Counts distinct names asked under one parent in a short time. A person
/// browsing asks for a handful; a tunnel asks for hundreds, each different.
pub struct TunnelTracker {
    window_ms: u64,
    limit: usize,
    seen: HashMap<String, VecDeque<(u64, u64)>>,
    flagged: HashSet<String>,
}

impl TunnelTracker {
    pub fn new(window_ms: u64, limit: usize) -> Self {
        Self {
            window_ms,
            limit,
            seen: HashMap::new(),
            flagged: HashSet::new(),
        }
    }

    /// Returns the parent domain the first time it crosses the limit.
    pub fn observe(&mut self, name: &str, now_ms: u64) -> Option<String> {
        if noisy(name) {
            return None;
        }
        let parent = parent_domain(name);
        let hash = fnv(name.to_lowercase().as_bytes());
        if self.seen.len() > 4096 {
            self.seen.clear();
            self.flagged.clear();
        }
        let queue = self.seen.entry(parent.clone()).or_default();
        queue.push_back((now_ms, hash));
        while queue
            .front()
            .is_some_and(|(t, _)| now_ms.saturating_sub(*t) > self.window_ms)
        {
            queue.pop_front();
        }
        let distinct = queue.iter().map(|(_, h)| *h).collect::<HashSet<_>>().len();
        if distinct >= self.limit && self.flagged.insert(parent.clone()) {
            return Some(parent);
        }
        if distinct < self.limit / 2 {
            self.flagged.remove(&parent);
        }
        None
    }
}

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The UDP payload of an Ethernet frame sent to port 53, if it is one.
pub fn frame_dns_payload(frame: &[u8]) -> Option<&[u8]> {
    let mut at = 14;
    let mut ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    if ethertype == 0x8100 {
        // One VLAN tag.
        ethertype = u16::from_be_bytes([*frame.get(16)?, *frame.get(17)?]);
        at = 18;
    }
    let udp = match ethertype {
        0x0800 => {
            let ihl = usize::from(*frame.get(at)? & 0x0F) * 4;
            if *frame.get(at + 9)? != 17 || ihl < 20 {
                return None;
            }
            at + ihl
        }
        0x86DD => {
            // Only when UDP follows the fixed header directly.
            if *frame.get(at + 6)? != 17 {
                return None;
            }
            at + 40
        }
        _ => return None,
    };
    let dest = u16::from_be_bytes([*frame.get(udp + 2)?, *frame.get(udp + 3)?]);
    (dest == 53).then(|| frame.get(udp + 8..)).flatten()
}

/// Reads the first question name of a DNS query (the UDP payload).
/// Responses and malformed packets give `None`.
pub fn parse_query_name(payload: &[u8]) -> Option<String> {
    if payload.len() < 13 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    let questions = u16::from_be_bytes([payload[4], payload[5]]);
    if flags & 0x8000 != 0 || questions == 0 {
        return None;
    }
    let (mut at, mut out) = (12usize, String::new());
    loop {
        let len = *payload.get(at)? as usize;
        if len == 0 {
            break;
        }
        // Compression pointers do not appear in the first question of a query.
        if len & 0xC0 != 0 || out.len() > 253 {
            return None;
        }
        let label = payload.get(at + 1..at + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        for &b in label {
            out.push(if b.is_ascii_graphic() { b as char } else { '?' });
        }
        at += 1 + len;
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            p.push(l.len() as u8);
            p.extend(l.bytes());
        }
        p.extend([0, 0, 1, 0, 1]);
        p
    }

    #[test]
    fn ordinary_names_are_fine() {
        for n in [
            "www.example.com",
            "mail.google.com",
            "api.github.com",
            "very-long-but-readable-subdomain-name.example.co.uk",
            "d1abcxyz123.cloudfront.net",
            "ec2-203-0-113-25.compute-1.amazonaws.com",
        ] {
            assert_eq!(name_suspect(n), None, "{n}");
        }
    }

    #[test]
    fn tunnel_style_names_are_flagged() {
        assert_eq!(
            name_suspect("mfrggzdfmz2gk3tfonsw42lmmfrggzdfmz2gk3tf.t.evil.example"),
            Some(Reason::Random)
        );
        let long = format!(
            "{}.{}.{}.evil.example",
            "a".repeat(40),
            "b".repeat(40),
            "c".repeat(40)
        );
        assert!(name_suspect(&long).is_some());
    }

    #[test]
    fn many_different_names_under_one_parent_is_a_tunnel() {
        let mut t = TunnelTracker::new(60_000, 30);
        let mut hit = None;
        for i in 0..40u64 {
            hit = hit.or(t.observe(&format!("x{i:04}.t.evil.example"), 1000 + i * 100));
        }
        assert_eq!(hit.as_deref(), Some("evil.example"));
        // The same name again and again is a normal repeat lookup.
        let mut t = TunnelTracker::new(60_000, 30);
        assert!((0..200).all(|i| t.observe("www.example.com", i * 10).is_none()));
        // Spread over a long time, it is not a burst.
        let mut t = TunnelTracker::new(60_000, 30);
        assert!((0..40u64).all(|i| t
            .observe(&format!("x{i}.example.com"), i * 10_000)
            .is_none()));
    }

    #[test]
    fn parses_queries_and_ignores_responses() {
        assert_eq!(
            parse_query_name(&query("a.b.example.com")).as_deref(),
            Some("a.b.example.com")
        );
        let mut response = query("a.example.com");
        response[2] |= 0x80;
        assert_eq!(parse_query_name(&response), None);
        assert_eq!(parse_query_name(&[0; 5]), None);
        assert_eq!(parse_query_name(&[0x12; 40]), None);
    }

    #[test]
    fn finds_dns_inside_a_frame() {
        let q = query("a.example.com");
        let mut frame = vec![0u8; 12];
        frame.extend([0x08, 0x00]);
        let mut ip = vec![
            0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        ip.extend([0xC0, 0x01, 0x00, 53, 0, 0, 0, 0]);
        frame.extend(ip);
        frame.extend(&q);
        assert_eq!(frame_dns_payload(&frame), Some(&q[..]));
        // Not port 53.
        let n = frame.len() - q.len();
        frame[n - 6] = 0x01;
        frame[n - 5] = 0xBB;
        assert_eq!(frame_dns_payload(&frame), None);
        assert_eq!(frame_dns_payload(&[0; 10]), None);
    }

    #[test]
    fn parents_handle_short_country_suffixes() {
        assert_eq!(parent_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(parent_domain("a.b.example.com"), "example.com");
    }
}
