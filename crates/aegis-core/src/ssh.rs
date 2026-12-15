//! Reading sshd's log lines and noticing password guessing.
//!
//! The text of a login name is chosen by whoever is knocking, so the address is
//! taken from the end of the line, where sshd writes it, never from the first
//! ` from ` that appears.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
};

/// How long failed attempts count towards a burst.
const WINDOW_MS: u64 = 60_000;
/// How long after a burst a successful login is still suspicious.
const AFTERMATH_MS: u64 = 600_000;
/// Addresses remembered at once, so a flood from many cannot grow forever.
const MAX_ADDRESSES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthEvent {
    pub from: IpAddr,
    pub user: String,
    pub success: bool,
}

/// A failed or accepted login in one sshd log line, from syslog or journald.
pub fn parse_auth_line(line: &str) -> Option<AuthEvent> {
    let (head, message) = line.split_once("]: ")?;
    // `sshd[123]` or `sshd-session[123]`, not some other program quoting it.
    let program = head.rsplit_once('[')?.0.rsplit([' ', '/']).next()?;
    if program != "sshd" && program != "sshd-session" {
        return None;
    }
    let success = match message.split(' ').next()? {
        "Failed" => false,
        "Accepted" => true,
        _ => return None,
    };
    let rest = message.split_once(" for ")?.1;
    let (user, address) = rest.rsplit_once(" from ")?;
    let user = user.strip_prefix("invalid user ").unwrap_or(user);
    Some(AuthEvent {
        from: address.split_whitespace().next()?.parse().ok()?,
        user: user.chars().take(40).collect(),
        success,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Many failures from one address within a minute.
    Guessing { from: IpAddr, failures: usize },
    /// The same address then logged in.
    GotIn { from: IpAddr, user: String },
}

#[derive(Debug, Default)]
struct Source {
    failures: VecDeque<u64>,
    reported_at: Option<u64>,
}

#[derive(Debug, Default)]
pub struct BruteTracker {
    sources: HashMap<IpAddr, Source>,
}

impl BruteTracker {
    /// Feeds one login attempt. `burst` failures in a minute is guessing.
    pub fn observe(&mut self, event: &AuthEvent, burst: usize, now_ms: u64) -> Option<Finding> {
        if event.success {
            let source = self.sources.remove(&event.from)?;
            return source
                .reported_at
                .filter(|t| now_ms.saturating_sub(*t) <= AFTERMATH_MS)
                .map(|_| Finding::GotIn {
                    from: event.from,
                    user: event.user.clone(),
                });
        }
        if self.sources.len() >= MAX_ADDRESSES && !self.sources.contains_key(&event.from) {
            self.sources.retain(|_, s| {
                s.failures
                    .back()
                    .is_some_and(|t| now_ms.saturating_sub(*t) <= WINDOW_MS)
                    || s.reported_at
                        .is_some_and(|t| now_ms.saturating_sub(t) <= AFTERMATH_MS)
            });
            if self.sources.len() >= MAX_ADDRESSES {
                return None;
            }
        }
        let source = self.sources.entry(event.from).or_default();
        source.failures.push_back(now_ms);
        while source.failures.len() > burst
            || source
                .failures
                .front()
                .is_some_and(|t| now_ms.saturating_sub(*t) > WINDOW_MS)
        {
            source.failures.pop_front();
        }
        let quiet = source
            .reported_at
            .is_none_or(|t| now_ms.saturating_sub(t) > AFTERMATH_MS);
        if source.failures.len() >= burst && quiet {
            source.reported_at = Some(now_ms);
            return Some(Finding::Guessing {
                from: event.from,
                failures: source.failures.len(),
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail(ip: &str) -> AuthEvent {
        AuthEvent {
            from: ip.parse().unwrap(),
            user: "root".into(),
            success: false,
        }
    }

    #[test]
    fn reads_sshd_lines_and_nothing_else() {
        let a = parse_auth_line("Dec 16 10:00:01 web sshd[812]: Failed password for invalid user admin from 203.0.113.5 port 4022 ssh2").unwrap();
        assert_eq!(
            (a.success, a.user.as_str(), a.from.to_string().as_str()),
            (false, "admin", "203.0.113.5")
        );
        let b = parse_auth_line("2026-12-16T10:00:01+00:00 web sshd-session[9]: Accepted publickey for ana from 2001:db8::7 port 50 ssh2: ED25519 SHA256:x").unwrap();
        assert!(b.success);
        // A login name that pretends to be an address is not believed.
        let c = parse_auth_line("Dec 16 10:00:01 web sshd[1]: Failed password for invalid user x from 10.0.0.1 from 203.0.113.9 port 1 ssh2").unwrap();
        assert_eq!(c.from.to_string(), "203.0.113.9");
        assert!(parse_auth_line(
            "Dec 16 web logger[5]: Failed password for root from 1.2.3.4 port 1"
        )
        .is_none());
        assert!(parse_auth_line("Dec 16 web sshd[5]: Connection closed by 1.2.3.4").is_none());
    }

    #[test]
    fn guessing_then_getting_in() {
        let mut t = BruteTracker::default();
        for i in 0..9 {
            assert_eq!(t.observe(&fail("203.0.113.5"), 10, i * 100), None);
        }
        assert!(matches!(
            t.observe(&fail("203.0.113.5"), 10, 900),
            Some(Finding::Guessing { failures: 10, .. })
        ));
        // Reported once, not on every further attempt.
        assert_eq!(t.observe(&fail("203.0.113.5"), 10, 1000), None);
        let ok = AuthEvent {
            success: true,
            ..fail("203.0.113.5")
        };
        assert!(matches!(
            t.observe(&ok, 10, 2000),
            Some(Finding::GotIn { .. })
        ));
        // Slow, ordinary mistakes never add up.
        for i in 0..30u64 {
            assert_eq!(t.observe(&fail("198.51.100.2"), 10, i * 30_000), None);
        }
    }
}
