# Roadmap

What Aegis does today, what is being worked on, and what is waiting on something outside the code. Dates are in the [changelog](../CHANGELOG.md). Every item says plainly whether it is finished.

## Shipped

| Version | What it added |
|---|---|
| 0.1.0 | Detection engine, Linux file and network watching, optional containment, signed release, local dashboard, simulate mode |
| 0.2.0 | Full-path exemptions, beacons on common ports, cgroup freezing, user identity on events, sensor-blind alerts, keys made off the machine |
| 0.2.1 | **Approve program** button (pinned by hash) and folder exceptions |
| 0.3.0 | Inline guard and vault of safe copies, signed saved state with a TPM-ready key, documentation site |
| 0.4.0 | Decoy files, lineage, backup and persistence signs, egress lists and DNS watch, alerts, tamper-evident audit log, hardware keys, second-opinion forest, `aegis-bench`, fleet server with signed policy, detection-only Windows agent, signed build attestations and parts list |

## In development (0.5.0)

Implemented and awaiting release:

- Command-line monitoring for snapshot deletion, account creation and service enablement (Linux).
- SSH password-guessing detection from authentication logs (Linux).
- Fleet web console.
- Read-only btrfs and ZFS snapshots at containment (opt-in).
- Opt-in telemetry: disabled by default, aggregate counts only; `aegisd telemetry show` prints the message.

Required before release: validation in dry-run mode on production hosts, with false-positive tuning.

## Planned

- Tests against realistic attacks in an isolated virtual machine, with recorded detection and false-alarm rates.
- eBPF sensors, see [EBPF.md](EBPF.md).
- True copy-on-write snapshots before damage, and LVM snapshots.
- TPM sealing tried on real hardware, including the recovery key.
- TLS connection fingerprints (JA3/JA4).
- Built-in OIDC sign-in for the fleet server (a proxy does it today).

## Under evaluation

- Stopping programs on Windows (a signed driver) and macOS (Apple's Endpoint Security permission).
- A FIDO2 key test on a physical device.
- Package repositories (apt, dnf, Homebrew, winget).
- An outside security audit.

## Current limitations

- Every benchmark number comes from imitation attacks.
- The second-opinion forest is trained on simulator data only. It can raise an alert and never contains or lowers a score.
- The macOS agent compiles but has not been run on a Mac.
- Mail alerts have no login or TLS. DNS findings cannot name the program.
- The audit log cannot show entries cut off its end unless the last checksum was kept elsewhere.

Background and effort figures are in [SCOPE.md](SCOPE.md).
