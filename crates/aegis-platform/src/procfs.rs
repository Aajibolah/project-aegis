//! Parsers for Linux `/proc` text formats. Pure functions, tested everywhere.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    pub ppid: u32,
    pub start_time: u64,
}

/// Parses `/proc/<pid>/stat`. The command name may contain spaces and
/// parentheses, so fields are counted from the last `)`.
pub fn parse_stat(text: &str) -> Option<Stat> {
    let rest = &text[text.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    Some(Stat {
        ppid: fields.get(1)?.parse().ok()?,
        start_time: fields.get(19)?.parse().ok()?,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Socket {
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub state: u8,
    pub inode: u64,
}

pub const ESTABLISHED: u8 = 0x01;
pub const SYN_SENT: u8 = 0x02;
pub const LISTEN: u8 = 0x0A;

/// Addresses are printed as host-order (little-endian) 32-bit words.
fn parse_address(text: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |i: usize| {
        u32::from_str_radix(addr.get(i * 8..i * 8 + 8)?, 16)
            .ok()
            .map(u32::to_le_bytes)
    };
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
            }
            let v6 = Ipv6Addr::from(bytes);
            v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
        }
        _ => return None,
    };
    Some((ip, port))
}

/// Parses `/proc/net/tcp` or `/proc/net/tcp6`.
pub fn parse_tcp(text: &str) -> Vec<Socket> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (_, local_port) = parse_address(f.get(1)?)?;
            let (remote, remote_port) = parse_address(f.get(2)?)?;
            Some(Socket {
                local_port,
                remote,
                remote_port,
                state: u8::from_str_radix(f.get(3)?, 16).ok()?,
                inode: f.get(9)?.parse().ok()?,
            })
        })
        .collect()
}

/// Real and effective user ids from `/proc/<pid>/status`.
pub fn parse_status_ids(text: &str) -> Option<(u32, u32)> {
    let line = text.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let mut ids = line.split_whitespace().map(|v| v.parse::<u32>());
    Some((ids.next()?.ok()?, ids.next()?.ok()?))
}

/// `/proc/<pid>/sessionid`. The kernel prints `4294967295` when no audit
/// login session is attached.
pub fn parse_session(text: &str) -> Option<u32> {
    text.trim().parse().ok().filter(|&s| s != u32::MAX)
}

/// The cgroup v2 path from `/proc/<pid>/cgroup` (the `0::` line).
pub fn parse_cgroup(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.trim().to_string())
}

/// A container id in a cgroup path, as Docker, containerd, CRI-O, Podman and
/// Kubernetes name them: 64 hex characters, possibly wrapped as
/// `docker-<id>.scope`.
pub fn container_id(cgroup: &str) -> Option<String> {
    cgroup.split('/').rev().find_map(|part| {
        let part = part.strip_suffix(".scope").unwrap_or(part);
        let id = part.rsplit(['-', ':']).next()?;
        (id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_string())
    })
}

/// The mount point of the cgroup v2 hierarchy from `/proc/self/mountinfo`.
/// Hybrid systems mount it at `/sys/fs/cgroup/unified`.
pub fn cgroup2_mount(mountinfo: &str) -> Option<std::path::PathBuf> {
    let mut found: Vec<&str> = mountinfo
        .lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            (right.split_whitespace().next()? == "cgroup2").then_some(())?;
            left.split_whitespace().nth(4)
        })
        .collect();
    // Prefer the standard location when several are mounted.
    found.sort_by_key(|p| (*p != "/sys/fs/cgroup", p.len()));
    found.first().map(|p| p.replace("\\040", " ").into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_awkward_name() {
        let text = "42 (a) b (c) S 7 42 42 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 98765 1000 1";
        assert_eq!(
            parse_stat(text),
            Some(Stat {
                ppid: 7,
                start_time: 98765
            })
        );
        assert_eq!(parse_stat("garbage"), None);
    }

    #[test]
    fn tcp_table() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
            0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 111 1\n   \
            1: 0A00000A:C350 097100CB:115C 01 00000000:00000000 00:00000000 00000000  1000 0 222 1\n";
        let s = parse_tcp(text);
        assert_eq!(s.len(), 2);
        assert_eq!(
            (s[0].state, s[0].local_port, s[0].inode),
            (LISTEN, 8080, 111)
        );
        assert_eq!(s[1].remote, "203.0.113.9".parse::<IpAddr>().unwrap());
        assert_eq!(s[1].remote_port, 4444);
    }

    #[test]
    fn identity_files() {
        let status = "Name:\tbash\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_status_ids(status), Some((1000, 0)));
        assert_eq!(parse_session("3\n"), Some(3));
        assert_eq!(parse_session("4294967295"), None);
        let cgroup = "12:pids:/user.slice\n0::/user.slice/user-1000.slice/session-3.scope\n";
        assert_eq!(
            parse_cgroup(cgroup).as_deref(),
            Some("/user.slice/user-1000.slice/session-3.scope")
        );
    }

    #[test]
    fn container_ids() {
        let id = "a".repeat(40) + &"0123456789ab".repeat(2);
        assert_eq!(id.len(), 64);
        for path in [
            format!("/system.slice/docker-{id}.scope"),
            format!("/docker/{id}"),
            format!("/kubepods.slice/kubepods-burstable.slice/cri-containerd-{id}.scope"),
            format!("/machine.slice/libpod-{id}.scope"),
            format!("/kubepods/besteffort/pod1234/{id}"),
        ] {
            assert_eq!(container_id(&path).as_deref(), Some(id.as_str()), "{path}");
        }
        assert_eq!(
            container_id("/user.slice/user-1000.slice/session-3.scope"),
            None
        );
    }

    #[test]
    fn finds_cgroup2_on_unified_and_hybrid_systems() {
        let unified = "30 23 0:26 / /sys/fs/cgroup rw,nosuid - cgroup2 cgroup2 rw\n";
        assert_eq!(cgroup2_mount(unified), Some("/sys/fs/cgroup".into()));
        let hybrid = "40 38 0:35 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n\
                      48 38 0:39 / /sys/fs/cgroup/unified rw,relatime - cgroup2 cgroup2 rw\n";
        assert_eq!(cgroup2_mount(hybrid), Some("/sys/fs/cgroup/unified".into()));
        assert_eq!(cgroup2_mount("1 0 0:1 / / rw - ext4 /dev/sda1 rw\n"), None);
    }

    #[test]
    fn mapped_ipv4_in_tcp6() {
        let (ip, port) = parse_address("0000000000000000FFFF0000097100CB:01BB").unwrap();
        assert_eq!((ip, port), ("203.0.113.9".parse().unwrap(), 443));
    }
}

/// `/proc/PID/cmdline` is the arguments separated by NUL bytes.
pub fn parse_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

/// The process id in a kernel process-connector message that reports an
/// `exec`, or `None` for any other message. Layout: a 16 byte netlink header,
/// a 20 byte connector header, then the event (kind, cpu, timestamp, data).
pub fn parse_exec_event(buf: &[u8]) -> Option<u32> {
    const EXEC: u32 = 2;
    let word = |at: usize| {
        buf.get(at..at + 4)
            .map(|b| u32::from_ne_bytes(b.try_into().unwrap()))
    };
    // Connector index and value must both be the process connector (1, 1).
    if word(16)? != 1 || word(20)? != 1 || word(36)? != EXEC {
        return None;
    }
    // After the kind (4), cpu (4) and timestamp (8): process pid, then thread group id.
    word(56)
}

#[cfg(test)]
mod exec_tests {
    use super::*;

    #[test]
    fn splits_arguments() {
        assert_eq!(
            parse_cmdline(b"useradd\0-m\0eve\0"),
            ["useradd", "-m", "eve"]
        );
        assert!(parse_cmdline(b"").is_empty());
    }

    #[test]
    fn reads_exec_messages_only() {
        let mut m = vec![0u8; 60];
        m[16..20].copy_from_slice(&1u32.to_ne_bytes());
        m[20..24].copy_from_slice(&1u32.to_ne_bytes());
        m[36..40].copy_from_slice(&2u32.to_ne_bytes());
        m[52..56].copy_from_slice(&41u32.to_ne_bytes());
        m[56..60].copy_from_slice(&42u32.to_ne_bytes());
        assert_eq!(parse_exec_event(&m), Some(42));
        m[36..40].copy_from_slice(&1u32.to_ne_bytes()); // a fork, not an exec
        assert_eq!(parse_exec_event(&m), None);
        assert_eq!(parse_exec_event(&m[..30]), None);
    }
}
