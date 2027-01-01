# Changelog

What changed in each release, in plain words. The full technical list is in [CHANGELOG.md](https://github.com/Aajibolah/project-aegis/blob/main/CHANGELOG.md) in the repository, and each release has its own notes on the [releases page](https://github.com/Aajibolah/project-aegis/releases).

## 0.8.0 (January 2027)

- `aegisd explain` describes an incident in plain words. It works on its own, and can also ask a language model running on the same machine for a longer explanation. See [Explain an incident](#/docs/alerts-and-audit).
- Website: an animation on the home page follows events through the five stages.

## 0.7.0 (December 2026)

- Fleet server: sign in with OpenID Connect (Google, Microsoft, Okta, Keycloak and others) for people you list.
- Linux: a per-program allow list of TLS fingerprints that you can read, save, export and import. A known program using a new fingerprint raises an alert.

## 0.6.0 (December 2026)

- Linux: TLS client fingerprints (JA4), with a log of what is normal and an alert for listed ones.
- LVM joins btrfs and ZFS for snapshots at containment.

## 0.5.0 (December 2026)

- Linux: alerts for commands that delete snapshots, add accounts or enable services.
- Linux: SSH password-guessing detection.
- A web page for the fleet server.
- Optional btrfs or ZFS snapshots when a program is contained.
- Opt-in telemetry, off by default.
- Documentation: a menu on small screens and new dashboard screenshots.

## 0.4.0 (December 2026)

**Detection**
- Decoy files: bait files in watched folders. Touch one and the program is suspended at once, even while Aegis is still learning.
- Warning signs: a browser or office program starting a shell, deletion of backups, and new cron jobs, services or SSH keys. These raise alerts; they never freeze a program alone.
- Network: per-program egress lists, and DNS tunnelling detection (`--dns`).
- A built-in second opinion from a trained random forest. It can only raise an alert, never lower a score.

**Telling people**
- Alerts to webhooks and chat, syslog (RFC 5424, CEF, JSON) and mail.
- A tamper-evident audit log, `aegisd audit verify`.
- One-click restore of the files the guard saved.

**Keys and many machines**
- Unlock and approve with a YubiKey or any OpenSSH key.
- A fleet server with roles, SSO through a proxy, and operator-signed policy that machines verify themselves.

**Everything else**
- A detection-only agent for Windows. The macOS version compiles but is not verified.
- `aegis-bench`, a test harness whose results are published and checked in CI.
- Release builds come with GitHub build attestations and a parts list (SBOM).
- This documentation grew a dashboard tour, warning signs, alerts, network watch, fleet, Windows and macOS, second opinion, and verifying downloads.
- Moved to 0.5.0: opt-in telemetry.

## 0.3.0 (December 2026)

- **Inline guard** (`--guard`): copies a flagged program's files to a vault before it opens them, and refuses its opens once it is suspended.
- **Vault and restore** commands: `vault list`, `vault restore`, `vault purge`.
- **Signed saved state**: the learned baseline and the approvals are saved with a checksum; a bad one is discarded and raises an alert. The key can be sealed to the TPM (not yet tried on real hardware).
- The documentation site on the website.
- No macOS download in this release.

## 0.2.1 (December 2026)

- **Approve program** button for false alarms, pinned to the exact file by its hash and needing a signed token.
- **Folder exceptions** for build output and scratch space.

## 0.2.0 (December 2026)

A review of 0.1.0 found weaknesses; this release fixes the main ones.

- Exemptions match the full path, so a copy named like a system service is no longer ignored.
- Beacons on common ports such as 443 are judged too.
- File contents are sampled in several places, and a file that no longer matches its type counts as destroyed.
- Stronger freezing: a program that detaches children by double forking is frozen with them.
- No secret key on the protected machine: make the keys on your own computer.
- Alerts when the sensors drop events, and `aegisd check`.

## 0.1.0 (December 2026)

The first downloadable preview: Linux file and network watching, scoring, optional containment with signed release, a local dashboard, and a simulate mode.

## Still to come

See the [Roadmap](#/docs/roadmap) for what is built, partly built and not built.
