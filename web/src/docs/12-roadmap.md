# Roadmap

Released versions and planned capabilities. Dates and details for each release are in the [changelog](#/docs/changelog). The maintained source for this page is [docs/ROADMAP.md](https://github.com/Aajibolah/project-aegis/blob/main/docs/ROADMAP.md).

## Released

| Version | Scope |
|---|---|
| 0.8.0 | Plain-language incident explanations, with an optional local model |
| 0.7.0 | Fleet single sign-on (OIDC). Per-program TLS allow list |
| 0.6.0 | TLS client fingerprinting (JA4). LVM snapshots at containment |
| 0.5.0 | Command-line and SSH authentication monitoring (Linux). Fleet web console. Btrfs and ZFS snapshots at containment. Opt-in telemetry |
| 0.4.0 | Decoy, lineage, backup and persistence signals. Egress policies and DNS analysis. Alerting and tamper-evident audit log. Hardware-backed signing. Fleet server with operator-signed policy. Evaluation harness. Windows detection agent. Build attestations and SBOM |
| 0.3.0 | Inline guard with a recovery vault. Signed persistent state. Documentation site |
| 0.2.1 | Hash-pinned program approval and folder exceptions |
| 0.2.0 | Full-path exemptions, HTTPS beacon detection, signal-resistant process freezing, off-host operator keys |
| 0.1.0 | Linux file and network sensors, behavioural scoring, optional containment, signed release, dashboard |

## Next

- Validation in dry-run mode on production hosts, with false-positive tuning

## Planned

- Testing against real-world attack samples in an isolated environment, with published detection and false-positive rates
- eBPF sensors
- Copy-on-write snapshots before damage
- TPM-sealed operator and recovery keys

## Under evaluation

These depend on third parties or hardware:

- Containment on Windows (signed driver) and macOS (Endpoint Security entitlement)
- Distribution through apt, dnf, Homebrew and winget
- Independent security audit
- Verification of FIDO2 signing on physical security keys

## Current limitations

- Published benchmark results are measured against simulated attacks.
- The second-opinion model is trained on simulated data. It can raise an alert, but cannot contain a process or lower a score.
- The macOS agent builds but has not been verified on hardware.
- Mail delivery supports neither authentication nor TLS.
- DNS findings cannot be attributed to a specific program.
