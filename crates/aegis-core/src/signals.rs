//! Concrete warning signs that do not come from the learned baseline.
//!
//! The detectors say whether behaviour is unusual. These say whether it is
//! something no ordinary program has a reason to do: starting a shell from a
//! document reader, deleting backups, changing a start-up script. Each sign
//! raises a floor under the score; none of them contains a program on its own
//! except touching a decoy file, which nothing legitimate ever does.

use std::path::Path;

use crate::{
    rules::{path_inside, Rules},
    types::EventKind,
};

pub const DECOY: &str = "decoy_touched";
pub const LINEAGE: &str = "suspicious_parent";
pub const BACKUP: &str = "backup_tampering";
pub const PERSISTENCE: &str = "persistence_change";
pub const EGRESS: &str = "egress_violation";
pub const SECOND_OPINION: &str = "second_opinion";
pub const COMMAND_BACKUP: &str = "command_removes_backups";
pub const COMMAND_ACCOUNT: &str = "command_adds_account";
pub const COMMAND_SERVICE: &str = "command_enables_service";

/// Places where a program makes itself permanent, matched by prefix.
const PERSISTENCE_PREFIXES: &[&str] = &[
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/crontab",
    "/var/spool/cron",
    "/etc/systemd/system",
    "/usr/lib/systemd/system",
    "/etc/rc.local",
    "/etc/ld.so.preload",
    "/etc/profile.d",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/ssh/sshd_config",
];

/// Per-user places, matched anywhere in the path.
const PERSISTENCE_FRAGMENTS: &[&str] = &[
    "/.ssh/authorized_keys",
    "/.config/systemd/user/",
    "/.config/autostart/",
    "/.bashrc",
    "/.bash_profile",
    "/.profile",
    "/.zshrc",
    "/.zprofile",
];

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PathSigns {
    pub backup: bool,
    pub persistence: bool,
}

fn unix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// A program that has an egress list connected somewhere it does not allow.
pub fn egress_violation(rules: &Rules, kind: &EventKind, binary: &Path) -> bool {
    let EventKind::NetConnect { addr, port } = kind else {
        return false;
    };
    let me = unix(binary);
    rules
        .egress
        .iter()
        .filter(|e| unix(&e.program) == me)
        .any(|e| !e.permits(*addr, *port))
}

/// True for the places a program changes to survive a reboot or a login.
pub fn persistence_location(path: &Path) -> bool {
    let text = unix(path);
    PERSISTENCE_PREFIXES
        .iter()
        .any(|p| path_inside(Path::new(p), Path::new(&text)))
        || PERSISTENCE_FRAGMENTS.iter().any(|f| text.contains(f))
}

fn touched(kind: &EventKind) -> Vec<&Path> {
    match kind {
        EventKind::FileWrite { path, .. } | EventKind::FileDelete { path } => vec![path],
        EventKind::FileRename { from, to } => vec![from, to],
        EventKind::NetConnect { .. } | EventKind::Exec { .. } => Vec::new(),
    }
}

/// Paths an event changes, for deciding whether it touched a decoy.
pub fn changed_paths(kind: &EventKind) -> Vec<&Path> {
    touched(kind)
}

/// Signs that come from what a file event touches.
pub fn path_signs(rules: &Rules, kind: &EventKind, binary: &Path) -> PathSigns {
    let paths = touched(kind);
    if paths.is_empty() {
        return PathSigns::default();
    }
    let backup = paths
        .iter()
        .any(|p| rules.backup_paths.iter().any(|b| path_inside(b, p)));
    let trusted = rules
        .persistence_trusted
        .iter()
        .any(|t| unix(t) == unix(binary));
    let persistence = !trusted && paths.iter().any(|p| persistence_location(p));
    PathSigns {
        backup,
        persistence,
    }
}

fn base_name(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// `python3` and `python3.12` count as `python`; `pythonista` does not.
fn matches_name(name: &str, listed: &str) -> bool {
    name == listed
        || name.strip_prefix(listed).is_some_and(|rest| {
            rest.starts_with(|c: char| c.is_ascii_digit())
                && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
}

/// A program that has no business starting a shell or a downloader started one.
pub fn lineage_suspect(rules: &Rules, parent: &Path, child: &Path) -> bool {
    if !rules.lineage {
        return false;
    }
    let (parent, child) = (base_name(parent), base_name(child));
    rules
        .lineage_parents
        .iter()
        .any(|p| matches_name(&parent, &p.to_lowercase()))
        && rules
            .lineage_children
            .iter()
            .any(|c| matches_name(&child, &c.to_lowercase()))
}

/// What a command line is trying to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandSign {
    /// Deletes snapshots, shadow copies or recovery points.
    RemovesBackups,
    /// Creates an account or gives one administrator rights.
    AddsAccount,
    /// Turns on a service or scheduled job so it survives a restart.
    EnablesService,
}

impl CommandSign {
    pub fn name(self) -> &'static str {
        match self {
            CommandSign::RemovesBackups => COMMAND_BACKUP,
            CommandSign::AddsAccount => COMMAND_ACCOUNT,
            CommandSign::EnablesService => COMMAND_SERVICE,
        }
    }
}

/// The program name of an argument vector, without folder or `.exe`.
fn program(argv: &[&str]) -> String {
    let first = argv.first().copied().unwrap_or("");
    let name = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// Whether a command line is one of a few well known risky actions. This
/// looks at the program name and its arguments only, so a script that merely
/// mentions the words is not caught. It says nothing about who ran it: an
/// administrator doing real work matches too, which is why a match is an alert.
pub fn command_sign(argv: &[&str]) -> Option<CommandSign> {
    let prog = program(argv);
    let args: Vec<String> = argv.iter().skip(1).map(|a| a.to_lowercase()).collect();
    let has = |w: &str| args.iter().any(|a| a == w);
    let any = |ws: &[&str]| ws.iter().any(|w| has(w));
    match prog.as_str() {
        "vssadmin" if has("delete") && any(&["shadows", "shadowstorage"]) => {
            Some(CommandSign::RemovesBackups)
        }
        "wbadmin" if has("delete") => Some(CommandSign::RemovesBackups),
        "wmic" if has("shadowcopy") && has("delete") => Some(CommandSign::RemovesBackups),
        "bcdedit" if args.iter().any(|a| a.contains("recoveryenabled")) => {
            Some(CommandSign::RemovesBackups)
        }
        "lvremove" | "vgremove" => Some(CommandSign::RemovesBackups),
        "zfs" if has("destroy") => Some(CommandSign::RemovesBackups),
        "btrfs" if has("subvolume") && any(&["delete", "del"]) => Some(CommandSign::RemovesBackups),
        "snapper" if any(&["delete", "delete-config"]) => Some(CommandSign::RemovesBackups),
        "tmutil" if any(&["delete", "deletelocalsnapshots", "disable"]) => {
            Some(CommandSign::RemovesBackups)
        }
        "useradd" | "adduser" | "newusers" => Some(CommandSign::AddsAccount),
        "usermod" => {
            // `usermod -aG sudo bob`, `-G wheel`, or `-u 0`.
            let admin = ["sudo", "wheel", "admin", "root"];
            let group = args.windows(2).any(|w| {
                (w[0] == "-g" || w[0] == "-ag" || w[0] == "-ga" || w[0] == "--groups")
                    && w[1].split(',').any(|g| admin.contains(&g))
            });
            let root_id = args
                .windows(2)
                .any(|w| (w[0] == "-u" || w[0] == "--uid") && w[1] == "0");
            (group || root_id).then_some(CommandSign::AddsAccount)
        }
        "net" | "net1" if has("user") && any(&["/add", "/domain"]) => {
            Some(CommandSign::AddsAccount)
        }
        "net" | "net1" if has("localgroup") && has("administrators") && has("/add") => {
            Some(CommandSign::AddsAccount)
        }
        "systemctl" if any(&["enable", "link"]) => Some(CommandSign::EnablesService),
        "update-rc.d" if has("enable") || has("defaults") => Some(CommandSign::EnablesService),
        "chkconfig" if has("on") => Some(CommandSign::EnablesService),
        "sc" if has("create") => Some(CommandSign::EnablesService),
        "schtasks" if has("/create") => Some(CommandSign::EnablesService),
        _ => None,
    }
}

/// The program and its first few arguments, for the record. Whatever follows
/// a password-like option is dropped and the text is cut short, because
/// command lines often carry secrets.
pub fn sanitize_command(argv: &[&str]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut hide_next = false;
    for (i, a) in argv.iter().enumerate().take(6) {
        let lower = a.to_lowercase();
        if hide_next {
            out.push("***".into());
            hide_next = false;
            continue;
        }
        if i > 0
            && (lower == "-p"
                || lower.contains("pass")
                || lower.contains("secret")
                || lower.contains("token"))
        {
            if let Some((name, _)) = a.split_once('=') {
                out.push(format!("{name}=***"));
            } else {
                out.push((*a).to_string());
                hide_next = true;
            }
            continue;
        }
        out.push((*a).to_string());
    }
    let mut text = out.join(" ");
    if argv.len() > 6 {
        text.push_str(" ...");
    }
    text.chars().take(160).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn risky_commands_are_recognised() {
        use CommandSign::*;
        let c = |s: &str| command_sign(&s.split_whitespace().collect::<Vec<_>>());
        assert_eq!(
            c("vssadmin.exe delete shadows /all /quiet"),
            Some(RemovesBackups)
        );
        assert_eq!(c("/usr/sbin/lvremove -f vg/snap"), Some(RemovesBackups));
        assert_eq!(c("zfs destroy tank/data@monday"), Some(RemovesBackups));
        assert_eq!(c("btrfs subvolume delete /snap/x"), Some(RemovesBackups));
        assert_eq!(c("/usr/sbin/useradd -m eve"), Some(AddsAccount));
        assert_eq!(c("usermod -aG sudo eve"), Some(AddsAccount));
        assert_eq!(c("usermod -u 0 eve"), Some(AddsAccount));
        assert_eq!(c("net user eve Passw0rd /add"), Some(AddsAccount));
        assert_eq!(
            c("systemctl enable --now evil.service"),
            Some(EnablesService)
        );
        assert_eq!(c("schtasks /create /tn x /tr y"), Some(EnablesService));
        // Ordinary use is left alone.
        assert_eq!(c("usermod -aG docker eve"), None);
        assert_eq!(c("systemctl status ssh"), None);
        assert_eq!(c("zfs list"), None);
        assert_eq!(c("echo vssadmin delete shadows"), None);
        assert_eq!(c("ls"), None);
        assert_eq!(command_sign(&[]), None);
    }

    #[test]
    fn secrets_in_arguments_are_not_kept() {
        let a = ["usermod", "-p", "$6$abc", "eve"];
        assert_eq!(sanitize_command(&a), "usermod -p *** eve");
        let b = ["tool", "--password=hunter2", "x"];
        assert_eq!(sanitize_command(&b), "tool --password=*** x");
        let long: Vec<&str> = std::iter::repeat_n("a", 12).collect();
        assert!(sanitize_command(&long).ends_with(" ..."));
    }

    #[test]
    fn egress_lists_allow_only_what_they_name() {
        let rules = Rules {
            egress: vec![crate::Egress {
                program: "/usr/bin/backup".into(),
                allow: vec!["10.0.0.0/8:443".into(), "203.0.113.7".into()],
            }],
            ..Rules::default()
        };
        rules.validate().unwrap();
        let go = |ip: &str, port| EventKind::NetConnect {
            addr: ip.parse().unwrap(),
            port,
        };
        let p = Path::new("/usr/bin/backup");
        assert!(!egress_violation(&rules, &go("10.2.3.4", 443), p));
        assert!(!egress_violation(&rules, &go("203.0.113.7", 22), p));
        assert!(egress_violation(&rules, &go("10.2.3.4", 80), p));
        assert!(egress_violation(&rules, &go("198.51.100.1", 443), p));
        assert!(egress_violation(
            &rules,
            &go(
                "::ffff:198.51.100.1"
                    .parse::<std::net::Ipv6Addr>()
                    .map(|_| "::ffff:198.51.100.1")
                    .unwrap(),
                443
            ),
            p
        ));
        // A program without a list is unrestricted.
        assert!(!egress_violation(
            &rules,
            &go("198.51.100.1", 443),
            Path::new("/usr/bin/curl")
        ));
        let bad = Rules {
            egress: vec![crate::Egress {
                program: "backup".into(),
                allow: vec![],
            }],
            ..Rules::default()
        };
        assert!(bad.validate().is_err());
        let bad = Rules {
            egress: vec![crate::Egress {
                program: "/x".into(),
                allow: vec!["10.0.0.0/40".into()],
            }],
            ..Rules::default()
        };
        assert!(bad.validate().is_err());
    }

    fn write(path: &str) -> EventKind {
        EventKind::FileWrite {
            path: path.into(),
            entropy: 1.0,
            bytes: 1,
            magic_mismatch: false,
        }
    }

    #[test]
    fn start_up_places_are_found_and_trusted_tools_are_not_flagged() {
        let rules = Rules::default();
        let bad = Path::new("/tmp/dropper");
        for p in [
            "/etc/cron.d/update",
            "/etc/systemd/system/evil.service",
            "/home/me/.ssh/authorized_keys",
            "/home/me/.bashrc",
            "/home/me/.config/autostart/x.desktop",
            "/etc/ld.so.preload",
        ] {
            assert!(path_signs(&rules, &write(p), bad).persistence, "{p}");
        }
        assert!(!path_signs(&rules, &write("/home/me/notes.txt"), bad).persistence);
        assert!(
            !path_signs(
                &rules,
                &write("/etc/cron.d/update"),
                Path::new("/usr/bin/dpkg")
            )
            .persistence
        );
        // A copy of a trusted tool in another place is not trusted.
        assert!(
            path_signs(&rules, &write("/etc/cron.d/update"), Path::new("/tmp/dpkg")).persistence
        );
    }

    #[test]
    fn backup_folders_match_whole_names() {
        let rules = Rules::default();
        let b = Path::new("/tmp/x");
        assert!(path_signs(&rules, &write("/var/backups/db.sql.gz"), b).backup);
        let del = EventKind::FileDelete {
            path: "/mnt/backup/2026/a.tar".into(),
        };
        assert!(path_signs(&rules, &del, b).backup);
        assert!(!path_signs(&rules, &write("/var/backups-old/a"), b).backup);
        assert!(!path_signs(&rules, &write("/home/me/a"), b).backup);
    }

    #[test]
    fn a_reader_starting_a_shell_is_suspect() {
        let rules = Rules::default();
        let yes = |p: &str, c: &str| lineage_suspect(&rules, Path::new(p), Path::new(c));
        assert!(yes("/usr/lib/firefox/firefox", "/usr/bin/bash"));
        assert!(yes(
            "/opt/libreoffice/program/soffice.bin",
            "/usr/bin/python3.12"
        ));
        assert!(!yes("/usr/bin/bash", "/usr/bin/python3"));
        assert!(!yes(
            "/usr/lib/firefox/firefox",
            "/usr/lib/firefox/plugin-container"
        ));
        assert!(!yes("/usr/lib/firefox/firefox", "/opt/pythonista/tool"));
        let off = Rules {
            lineage: false,
            ..Rules::default()
        };
        assert!(!lineage_suspect(
            &off,
            Path::new("/usr/bin/firefox"),
            Path::new("/bin/sh")
        ));
    }
}
