use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::types::{EventKind, ThreatTier};

#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("invalid rules file: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid rules: {0}")]
    Invalid(&'static str),
    #[error("invalid rules: {0}")]
    Migration(String),
}

/// A program that is never scored or contained.
///
/// It is matched on its full path as the kernel reports it, never on its file
/// name alone, so a copy named `sshd` in a user folder is not exempt. The
/// daemon also refuses entries that a non-root user could replace, and checks
/// `sha256` when it is given.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Exempt {
    pub path: PathBuf,
    /// Lowercase hex SHA-256 of the binary. Optional, because package updates
    /// change it; when set, a binary with another hash is not exempt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl Exempt {
    pub fn path(path: &str) -> Self {
        Self {
            path: path.into(),
            sha256: None,
        }
    }
}

/// What one program may connect to. A program with an entry here that
/// connects anywhere else is breaking its own rules, so Aegis acts at once.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Egress {
    /// Full path of the program, as the kernel reports it.
    pub program: PathBuf,
    /// Allowed destinations: `10.0.0.0/8`, `203.0.113.7`, `10.0.0.0/8:443`,
    /// `:443` (any address, one port) or `*`.
    pub allow: Vec<String>,
}

struct Allowed {
    net: Option<(std::net::IpAddr, u8)>,
    port: Option<u16>,
}

fn parse_allowed(text: &str) -> Option<Allowed> {
    let text = text.trim();
    if text == "*" {
        return Some(Allowed {
            net: None,
            port: None,
        });
    }
    let (addr, port) = if let Some(rest) = text.strip_prefix('[') {
        // [::1]:443
        let (a, p) = rest.split_once(']')?;
        (a, p.strip_prefix(':'))
    } else if text.matches(':').count() == 1 {
        let (a, p) = text.split_once(':')?;
        (a, Some(p))
    } else {
        (text, None)
    };
    let port = match port {
        Some(p) => Some(p.parse().ok()?),
        None => None,
    };
    let net = if addr.is_empty() {
        None
    } else {
        let (ip, bits) = match addr.split_once('/') {
            Some((ip, b)) => (ip, Some(b.parse::<u8>().ok()?)),
            None => (addr, None),
        };
        let ip: std::net::IpAddr = ip.parse().ok()?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(max);
        if bits > max {
            return None;
        }
        Some((ip, bits))
    };
    Some(Allowed { net, port })
}

fn in_net(net: (std::net::IpAddr, u8), ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr::{V4, V6};
    let (a, b, bits) = match (net.0, ip) {
        (V4(a), V4(b)) => (u128::from(u32::from(a)), u128::from(u32::from(b)), 32),
        (V6(a), V6(b)) => (u128::from(a), u128::from(b), 128),
        // An IPv4 address that arrives as a mapped IPv6 one still counts.
        (V4(a), V6(b)) => match b.to_ipv4_mapped() {
            Some(b) => (u128::from(u32::from(a)), u128::from(u32::from(b)), 32),
            None => return false,
        },
        _ => return false,
    };
    let keep = u32::from(net.1);
    keep == 0 || (a >> (bits - keep)) == (b >> (bits - keep))
}

impl Egress {
    pub fn permits(&self, ip: std::net::IpAddr, port: u16) -> bool {
        self.allow
            .iter()
            .filter_map(|a| parse_allowed(a))
            .any(|a| a.port.is_none_or(|p| p == port) && a.net.is_none_or(|n| in_net(n, ip)))
    }
}

/// Anonymous usage counters. Off by default; nothing is sent unless `enabled`
/// is true and an `endpoint` is given. The collector is yours to choose.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Telemetry {
    pub enabled: bool,
    /// Where the counters are posted (`http://` or `https://`).
    pub endpoint: Option<String>,
    /// Hours between reports, at least 1.
    pub interval_hours: u64,
}

impl Default for Telemetry {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: None,
            interval_hours: 24,
        }
    }
}

impl Telemetry {
    pub(crate) fn validate(&self) -> Result<(), RulesError> {
        if self.interval_hours == 0 {
            return Err(RulesError::Invalid(
                "telemetry interval_hours must be at least 1",
            ));
        }
        if self.enabled {
            match &self.endpoint {
                Some(u) if u.starts_with("http://") || u.starts_with("https://") => {}
                _ => {
                    return Err(RulesError::Invalid(
                        "telemetry needs an endpoint that starts with http:// or https://",
                    ))
                }
            }
        }
        Ok(())
    }
}

/// Where alerts are sent besides the dashboard. Everything is off by default.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Notify {
    /// Webhook addresses (`http://` or `https://`). Slack, Discord, Teams and
    /// Mattermost all accept the `slack` style.
    pub webhooks: Vec<String>,
    /// `json` (the whole record) or `slack` (a line of text).
    pub webhook_style: String,
    /// Syslog collector as `host:port`, over UDP.
    pub syslog: Option<String>,
    /// `rfc5424`, `cef` (ArcSight, Splunk, Sentinel) or `json`.
    pub syslog_format: String,
    /// Mail relay as `host:port`. Plain SMTP with no login and no TLS, so use
    /// a relay on the machine or the local network.
    pub smtp: Option<String>,
    pub email_from: String,
    pub email_to: Vec<String>,
    /// Lowest tier that is sent: 1 alert, 2 network block, 3 suspend.
    /// Releases and approvals are always sent.
    pub min_tier: u8,
    /// A fleet server (`https://fleet.example`) to report to and fetch signed
    /// policy from, with the token the server gave this machine.
    pub fleet_url: Option<String>,
    pub fleet_token: Option<String>,
}

impl Default for Notify {
    fn default() -> Self {
        Self {
            webhooks: Vec::new(),
            webhook_style: "json".into(),
            syslog: None,
            syslog_format: "rfc5424".into(),
            smtp: None,
            email_from: "aegis@localhost".into(),
            email_to: Vec::new(),
            min_tier: 1,
            fleet_url: None,
            fleet_token: None,
        }
    }
}

impl Notify {
    pub fn is_empty(&self) -> bool {
        self.webhooks.is_empty()
            && self.syslog.is_none()
            && self.smtp.is_none()
            && self.fleet_url.is_none()
    }

    fn validate(&self) -> Result<(), RulesError> {
        if self
            .webhooks
            .iter()
            .any(|u| !(u.starts_with("http://") || u.starts_with("https://")))
        {
            return Err(RulesError::Invalid(
                "notify webhooks must start with http:// or https://",
            ));
        }
        if !matches!(self.webhook_style.as_str(), "json" | "slack") {
            return Err(RulesError::Invalid(
                "notify webhook_style must be json or slack",
            ));
        }
        if !matches!(self.syslog_format.as_str(), "rfc5424" | "cef" | "json") {
            return Err(RulesError::Invalid(
                "notify syslog_format must be rfc5424, cef or json",
            ));
        }
        if !(1..=3).contains(&self.min_tier) {
            return Err(RulesError::Invalid("notify min_tier must be 1, 2 or 3"));
        }
        if self.fleet_url.is_some() != self.fleet_token.is_some()
            || self
                .fleet_url
                .as_ref()
                .is_some_and(|u| !(u.starts_with("http://") || u.starts_with("https://")))
        {
            return Err(RulesError::Invalid(
                "notify fleet_url (http:// or https://) and fleet_token go together",
            ));
        }
        if self.smtp.is_some() && self.email_to.is_empty() {
            return Err(RulesError::Invalid(
                "notify smtp needs at least one email_to",
            ));
        }
        Ok(())
    }
}

/// Tunable policy. Defaults mirror `policy/default-rules.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    /// Scores below this are benign and train the baseline.
    pub benign_below: f64,
    pub tier1_at: f64,
    pub tier2_at: f64,
    pub tier3_at: f64,
    /// Anomalous events from one process needed before containment.
    pub streak_threshold: u32,
    /// Samples each model must learn before it may trigger anything.
    pub warmup_events: u64,
    /// Length of the per-process sliding window for file activity.
    pub window_ms: u64,
    /// How long connection times are kept per destination when looking for
    /// beacons. Longer finds slower beacons and costs more memory.
    pub beacon_history_ms: u64,
    /// Dropped sensor events per minute that open a "sensor blind" incident.
    pub dropped_events_alert: u64,
    /// Programs that are never scored or contained, by full path.
    pub exempt: Vec<Exempt>,
    /// Folders whose file activity is ignored, whichever program causes it.
    /// Meant for build output and scratch space. Activity in them is not
    /// watched at all, so keep them narrow; the daemon refuses very broad ones.
    pub exempt_folders: Vec<PathBuf>,
    /// Plant decoy files in the watched folders. Nothing legitimate touches
    /// them, so any program that does is suspended at once.
    pub decoys: bool,
    /// Extra folders to plant decoys in, besides the watched ones.
    pub decoy_folders: Vec<PathBuf>,
    /// Folders that hold backups or snapshots. Deleting or rewriting files
    /// there is a warning sign. Include them in `--watch` to be seen.
    pub backup_paths: Vec<PathBuf>,
    /// A document reader or browser starting a shell is a warning sign.
    pub lineage: bool,
    /// Programs (file names) that should not start shells or downloaders.
    pub lineage_parents: Vec<String>,
    /// Shells, interpreters and downloaders those programs should not start.
    pub lineage_children: Vec<String>,
    /// Watch the places where programs make themselves permanent (cron, systemd
    /// units, authorized_keys, shell start-up files) in addition to `--watch`.
    pub persistence_watch: bool,
    /// Programs (full paths) that may change those places without a warning.
    pub persistence_trusted: Vec<PathBuf>,
    /// Inline guard: largest file that is copied to the vault, in MiB.
    pub vault_max_file_mb: u64,
    /// Inline guard: size of the whole vault, in MiB.
    pub vault_budget_mb: u64,
    /// Inline guard: days a program's copies are kept.
    pub vault_keep_days: u64,
    /// Alerts to chat, mail, syslog and webhooks.
    pub notify: Notify,
    /// Anonymous counters, off by default. Kept local: signed policy never changes it.
    pub telemetry: Telemetry,
    /// Per program lists of where it may connect.
    pub egress: Vec<Egress>,
    /// Names asked under one domain within a minute that count as DNS
    /// tunnelling. 0 turns DNS watching off (it needs root and `--dns`).
    pub dns_burst: usize,
    /// Failed SSH logins from one address within a minute that count as
    /// password guessing. 0 turns the SSH watch off (Linux, needs the logs).
    pub ssh_fail_burst: usize,
    /// Use the trained forest as a second opinion. It can only raise an
    /// already risky event to an alert.
    pub second_opinion: bool,
    /// Raise an alert when a program starts with a command line that removes
    /// snapshots, adds an account or enables a service (Linux).
    pub command_watch: bool,
    /// Volumes to snapshot when a program is contained, as
    /// `btrfs:/path`, `zfs:pool/dataset` or `lvm:group/volume`. Empty turns this off.
    pub snapshot_volumes: Vec<String>,
    /// JA4 fingerprints of TLS software that should not be connecting out from
    /// this machine (Linux, root).
    pub tls_blocklist: Vec<String>,
    /// Log every new JA4 seen, with its program, to help build that list.
    pub tls_log: bool,
    /// Remember which fingerprints each program uses, and alert later when a
    /// remembered program uses a new one. Turn on for a while, then off.
    pub tls_learn: bool,
}

/// Unix-style text of a path, so rules written for the protected machine
/// behave the same wherever they are checked.
fn unix_text(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// True when `path` is `folder` or inside it, matching whole names only, so
/// `/srv/build` does not cover `/srv/build-secrets`.
pub fn path_inside(folder: &Path, path: &Path) -> bool {
    inside(&unix_text(folder), &unix_text(path))
}

fn inside(folder: &str, path: &str) -> bool {
    let folder = folder.trim_end_matches('/');
    path == folder
        || path
            .strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Where common system services live on the major distributions. Entries that
/// do not exist on a machine are ignored.
const DEFAULT_EXEMPT: &[&str] = &[
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/usr/lib/systemd/systemd-journald",
    "/lib/systemd/systemd-journald",
    "/usr/sbin/sshd",
    "/usr/bin/dbus-daemon",
    "/usr/bin/dbus-broker",
    "/usr/local/bin/aegisd",
];

const DEFAULT_BACKUP_PATHS: &[&str] = &[
    "/var/backups",
    "/.snapshots",
    "/home/.snapshots",
    "/var/lib/snapper",
    "/var/lib/docker/volumes/backup",
    "/mnt/backup",
    "/mnt/backups",
    "/srv/backup",
    "/srv/backups",
];

const DEFAULT_LINEAGE_PARENTS: &[&str] = &[
    "firefox",
    "firefox-bin",
    "chrome",
    "google-chrome",
    "chromium",
    "chromium-browser",
    "brave",
    "msedge",
    "soffice",
    "soffice.bin",
    "libreoffice",
    "evince",
    "okular",
    "atril",
    "zathura",
    "thunderbird",
    "evolution",
    "acroread",
    "winword",
    "excel",
    "powerpnt",
    "outlook",
    "acrord32",
];

const DEFAULT_LINEAGE_CHILDREN: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "python",
    "perl",
    "ruby",
    "node",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "curl",
    "wget",
    "powershell",
    "pwsh",
    "cmd",
    "cscript",
    "wscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
];

/// Package managers and system tools that legitimately change start-up places.
const DEFAULT_PERSISTENCE_TRUSTED: &[&str] = &[
    "/usr/bin/dpkg",
    "/usr/bin/apt",
    "/usr/bin/apt-get",
    "/usr/bin/rpm",
    "/usr/bin/dnf",
    "/usr/bin/yum",
    "/usr/bin/zypper",
    "/usr/bin/pacman",
    "/usr/bin/systemctl",
    "/bin/systemctl",
    "/usr/bin/crontab",
    "/usr/sbin/useradd",
    "/usr/sbin/usermod",
    "/usr/sbin/userdel",
    "/usr/sbin/adduser",
    "/usr/bin/passwd",
    "/usr/sbin/chpasswd",
    "/usr/sbin/visudo",
    "/usr/sbin/vipw",
    "/usr/bin/snap",
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/usr/sbin/sshd",
    "/usr/local/bin/aegisd",
];

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            benign_below: 0.35,
            tier1_at: 0.50,
            tier2_at: 0.75,
            tier3_at: 0.90,
            streak_threshold: 3,
            warmup_events: 2000,
            window_ms: 10_000,
            beacon_history_ms: 30 * 60 * 1000,
            dropped_events_alert: 100,
            exempt: DEFAULT_EXEMPT.iter().map(|p| Exempt::path(p)).collect(),
            exempt_folders: Vec::new(),
            decoys: false,
            decoy_folders: Vec::new(),
            backup_paths: DEFAULT_BACKUP_PATHS.iter().map(PathBuf::from).collect(),
            lineage: true,
            lineage_parents: strings(DEFAULT_LINEAGE_PARENTS),
            lineage_children: strings(DEFAULT_LINEAGE_CHILDREN),
            persistence_watch: true,
            persistence_trusted: DEFAULT_PERSISTENCE_TRUSTED
                .iter()
                .map(PathBuf::from)
                .collect(),
            vault_max_file_mb: 256,
            vault_budget_mb: 2048,
            vault_keep_days: 7,
            notify: Notify::default(),
            telemetry: Telemetry::default(),
            egress: Vec::new(),
            dns_burst: 40,
            ssh_fail_burst: 10,
            second_opinion: true,
            command_watch: true,
            snapshot_volumes: Vec::new(),
            tls_blocklist: Vec::new(),
            tls_log: false,
            tls_learn: false,
        }
    }
}

impl Rules {
    pub fn from_toml(text: &str) -> Result<Self, RulesError> {
        // Give version 0.1.0 files a useful message rather than "unknown field".
        if let Ok(table) = text.parse::<toml::Table>() {
            if table.contains_key("exempt_processes") {
                return Err(RulesError::Migration(
                    "`exempt_processes` matched file names only, so any program named like a \
                     system service escaped detection. Replace it with `[[exempt]]` entries \
                     that give the full path (see policy/default-rules.toml)"
                        .into(),
                ));
            }
        }
        let rules: Rules = toml::from_str(text)?;
        rules.validate()?;
        Ok(rules)
    }

    pub fn validate(&self) -> Result<(), RulesError> {
        let ordered = 0.0 < self.benign_below
            && self.benign_below <= self.tier1_at
            && self.tier1_at < self.tier2_at
            && self.tier2_at < self.tier3_at
            && self.tier3_at <= 1.0;
        if !ordered {
            return Err(RulesError::Invalid(
                "thresholds must satisfy 0 < benign <= tier1 < tier2 < tier3 <= 1",
            ));
        }
        self.notify.validate()?;
        self.telemetry.validate()?;
        if self.tls_blocklist.iter().any(|f| !crate::tls::is_ja4(f)) {
            return Err(RulesError::Invalid(
                "tls_blocklist entries must be JA4 fingerprints, such as t13d1516h2_8daaf6152771_e5627efa2ab1",
            ));
        }
        if self
            .snapshot_volumes
            .iter()
            .any(|v| crate::snapshot::Volume::parse(v).is_none())
        {
            return Err(RulesError::Invalid(
                "snapshot_volumes entries must look like btrfs:/path zfs:pool/dataset or lvm:group/volume",
            ));
        }
        for e in &self.egress {
            if !unix_text(&e.program).starts_with('/')
                || e.allow.iter().any(|a| parse_allowed(a).is_none())
            {
                return Err(RulesError::Invalid(
                    "egress programs must be absolute paths and every allow entry must look like 10.0.0.0/8, 203.0.113.7:443, :443 or *",
                ));
            }
        }
        if self.streak_threshold == 0 {
            return Err(RulesError::Invalid("streak_threshold must be at least 1"));
        }
        if self.window_ms < 1000 {
            return Err(RulesError::Invalid("window_ms must be at least 1000"));
        }
        if self.beacon_history_ms < self.window_ms || self.beacon_history_ms > 24 * 3_600_000 {
            return Err(RulesError::Invalid(
                "beacon_history_ms must be at least window_ms and at most 24 hours",
            ));
        }
        if self.dropped_events_alert == 0 {
            return Err(RulesError::Invalid(
                "dropped_events_alert must be at least 1",
            ));
        }
        for e in &self.exempt {
            // Exempt paths name programs on the protected machine, which are
            // Unix paths, so do not defer to the host operating system.
            if !(e.path.is_absolute() || e.path.to_string_lossy().starts_with('/')) {
                return Err(RulesError::Invalid("exempt paths must be absolute"));
            }
            if let Some(hash) = &e.sha256 {
                let ok = hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
                if !ok {
                    return Err(RulesError::Invalid(
                        "exempt sha256 must be 64 lowercase hex characters",
                    ));
                }
            }
        }
        if self.vault_max_file_mb == 0
            || self.vault_budget_mb < self.vault_max_file_mb
            || self.vault_keep_days == 0
        {
            return Err(RulesError::Invalid(
                "vault limits must be positive, and the budget at least one file",
            ));
        }
        for folder in self
            .decoy_folders
            .iter()
            .chain(&self.backup_paths)
            .chain(&self.persistence_trusted)
        {
            let text = unix_text(folder);
            if !text.starts_with('/') || text.split('/').any(|part| part == "..") {
                return Err(RulesError::Invalid(
                    "decoy folders, backup paths and trusted programs must be absolute and contain no ..",
                ));
            }
        }
        for folder in &self.exempt_folders {
            let text = unix_text(folder);
            if !text.starts_with('/') {
                return Err(RulesError::Invalid("exempt folders must be absolute"));
            }
            if text.split('/').any(|part| part == "..") {
                return Err(RulesError::Invalid("exempt folders must not contain .."));
            }
            // "/", "/home" and "/var" would blind Aegis to most of the machine.
            if text.split('/').filter(|part| !part.is_empty()).count() < 2 {
                return Err(RulesError::Invalid(
                    "an exempt folder must be at least two levels deep, such as /home/me/build",
                ));
            }
        }
        Ok(())
    }

    /// True when every path the event touches is inside an exempt folder.
    /// Network events are never exempt this way.
    pub fn folder_exempt(&self, kind: &EventKind) -> bool {
        if self.exempt_folders.is_empty() {
            return false;
        }
        let covered = |path: &Path| {
            let path = unix_text(path);
            self.exempt_folders
                .iter()
                .any(|f| inside(&unix_text(f), &path))
        };
        match kind {
            EventKind::FileWrite { path, .. } | EventKind::FileDelete { path } => covered(path),
            EventKind::FileRename { from, to } => covered(from) && covered(to),
            EventKind::NetConnect { .. } | EventKind::Exec { .. } => false,
        }
    }

    pub fn tier_for(&self, score: f64) -> ThreatTier {
        if score >= self.tier3_at {
            ThreatTier::Suspend
        } else if score >= self.tier2_at {
            ThreatTier::NetworkBlock
        } else if score >= self.tier1_at {
            ThreatTier::Alert
        } else {
            ThreatTier::Clean
        }
    }
}

/// Directories whose contents Aegis never modifies.
const PROTECTED: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/sbin",
    "/sys",
    "/usr",
    "/var/lib/aegis",
    "/System",
    "/Library",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
];

/// True for paths that must never be sealed. Pass a canonicalized path.
pub fn is_protected_path(path: &Path) -> bool {
    let mut text = path.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = text.strip_prefix("//?/") {
        text = stripped.to_string();
    }
    let windows = text.as_bytes().get(1) == Some(&b':');
    if windows {
        text = text.to_ascii_lowercase();
    }
    if text.ends_with(".wal") || text.ends_with(".aegis-lock") {
        return true;
    }
    let candidate = PathBuf::from(&text);
    // A filesystem root is protected too.
    if candidate.parent().is_none() || text == "/" || (windows && text.len() <= 3) {
        return true;
    }
    PROTECTED.iter().any(|p| candidate.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_rules_match_defaults() {
        let text = include_str!("../../../policy/default-rules.toml");
        assert_eq!(Rules::from_toml(text).unwrap(), Rules::default());
    }

    #[test]
    fn rejects_bad_thresholds_and_unknown_keys() {
        assert!(Rules::from_toml("tier2_at = 0.2").is_err());
        assert!(Rules::from_toml("streak_threshold = 0").is_err());
        assert!(Rules::from_toml("tier_one = 0.5").is_err());
    }

    #[test]
    fn tiers() {
        let r = Rules::default();
        assert_eq!(r.tier_for(0.49), ThreatTier::Clean);
        assert_eq!(r.tier_for(0.50), ThreatTier::Alert);
        assert_eq!(r.tier_for(0.75), ThreatTier::NetworkBlock);
        assert_eq!(r.tier_for(0.90), ThreatTier::Suspend);
    }

    #[test]
    fn name_only_exemptions_are_refused_with_a_reason() {
        let err = Rules::from_toml("exempt_processes = [\"sshd\"]").unwrap_err();
        assert!(err.to_string().contains("full path"), "{err}");
    }

    #[test]
    fn exemptions_need_absolute_paths_and_real_hashes() {
        assert!(Rules::from_toml("[[exempt]]\npath = \"sshd\"").is_err());
        assert!(
            Rules::from_toml("[[exempt]]\npath = \"/usr/sbin/sshd\"\nsha256 = \"abc\"").is_err()
        );
        let ok = format!(
            "[[exempt]]\npath = \"/usr/sbin/sshd\"\nsha256 = \"{}\"",
            "a".repeat(64)
        );
        assert_eq!(Rules::from_toml(&ok).unwrap().exempt.len(), 1);
    }

    #[test]
    fn exempt_folders_match_whole_names_and_refuse_broad_ones() {
        let rules = Rules::from_toml("exempt_folders = [\"/srv/build\"]").unwrap();
        let write = |p: &str| EventKind::FileWrite {
            path: p.into(),
            entropy: 8.0,
            bytes: 1,
            magic_mismatch: false,
        };
        assert!(rules.folder_exempt(&write("/srv/build/out/a.o")));
        assert!(!rules.folder_exempt(&write("/srv/build-secrets/a.o")));
        assert!(!rules.folder_exempt(&write("/srv/other/a.o")));
        // A rename out of the folder is still watched.
        let out = EventKind::FileRename {
            from: "/srv/build/a".into(),
            to: "/home/me/a.locked".into(),
        };
        assert!(!rules.folder_exempt(&out));
        for bad in ["/", "/home", "relative/dir", "/srv/build/../etc"] {
            let toml = format!("exempt_folders = [\"{bad}\"]");
            assert!(Rules::from_toml(&toml).is_err(), "{bad}");
        }
    }

    #[test]
    fn protected_paths() {
        for p in [
            "/etc/passwd",
            "/usr/bin/ls",
            "/",
            r"C:\WINDOWS\system32\a.dll",
            r"\\?\C:\Windows\x",
            "/home/a/db.wal",
        ] {
            assert!(is_protected_path(Path::new(p)), "{p}");
        }
        for p in [
            "/home/a/report.docx",
            "/etcetera/file",
            r"C:\Users\a\file.txt",
            "/tmp/x",
        ] {
            assert!(!is_protected_path(Path::new(p)), "{p}");
        }
    }
}
