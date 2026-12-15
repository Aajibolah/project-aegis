# Roadmap

Ordered by what stands between the preview and something you can rely on. Background and effort figures are in [SCOPE.md](SCOPE.md).

## Done

- Detection engine, replay, simulator and React dashboard.
- Linux: file write monitoring, outbound connection sampling, process suspension, connection blocking and signed unlock.
- Linux: rename and delete monitoring (kernel 5.17 or later). Bulk deletion alone never triggers containment.
- Linux: one-script service install and removal, in dry run by default, tested under systemd in CI.
- Phase A fixes from the capability review, released as `v0.2.0`.
- First tagged preview, `v0.1.0`, with downloads that CI installs on clean Linux machines before drafting.
- Version 0.2.1: the Approve program button and folder exceptions.
- Version 0.3.0: inline guard and vault (a first step toward in kernel blocking, using fanotify permission events), signed saved state with a TPM-ready key.
- Version 0.4.0: decoys, lineage, backup and persistence signs; egress lists and DNS watch; alerts; audit log; hardware keys; second-opinion forest; `aegis-bench`; fleet server and signed policy; detection-only Windows agent (macOS unverified); build attestations and SBOM. See the "Ideas" list below for what is and is not finished.
- Version 0.2.0, Phase A of the [capability review](planning/capability-review-and-security-roadmap.md): full path exemptions, beacons on common ports, sampled file contents and type checks, cgroup freezer suspension, early process groups against double fork escape, user identity on events, sensor blind alerts, keys made off the machine, tier renames.

## Next, in order

| # | Item | Why | Done when |
|---|---|---|---|
| 1 | Dry-run soak on real machines | Detection has only met synthetic behaviour | A week without unexplained incidents on at least two machines, within resource targets |
| 2 | Tuning from the soak | Real workloads will find false positives | Per-program exceptions from an incident are built (the "Approve program" button). Still to do: per-path exceptions and tuning from what the soak finds |
| 3 | Test against realistic attack samples | Shows whether it works at all against real tradecraft | Recorded detection and false-positive rates from an isolated VM |
| 4 | eBPF sensors, see [EBPF.md](EBPF.md) | The inline guard (built) stops opens of flagged programs, but only on watched folders and at a cost per open; eBPF would see every connect and keep identity of short lived processes | A connection under 10 ms is reported, and enforcement costs nothing on files nobody flagged |
| 5 | Copy-on-write quarantine | The vault (built) copies files at the flagged program's first open; true copy-on-write snapshots would also cover what it changed before that | Reflink or snapshot based copies, and crash tests lose no data |
| 6 | TPM-backed keys | The baseline and approvals are now signed (built); the signing key can be sealed with systemd-creds, but that path has not been tried on real TPM hardware, and the operator and recovery keys are still files | Tried on real TPM 2.0 machines, and the recovery key can be sealed too |
| 7 | Opt-in telemetry (a future release, planned for 0.4.0) | We cannot improve detection or find crashes without knowing how Aegis behaves in the field | Off by default. Turned on with one setting. The exact payload can be printed with `aegisd telemetry show` before anything is sent. Aggregate counters only: version, platform, mode, health, and counts of events and incidents by tier. Never file names or paths, program names, addresses, host names or file contents. The destination is configurable, so it can point at your own collector, and the collector is open source |

## Later

Windows (needs a signed minifilter driver), then macOS (needs Apple's Endpoint Security entitlement). The fleet backend and hosted console follow the [enterprise roadmap](planning/enterprise-roadmap-and-whitepaper.md).

## The ideas list, after 0.4.0

Status of each: **built**, **partly built** (what is missing is stated), or **not built**.

1. Decoy files: **built** (`--decoys`).
2. Process lineage: **built**, Linux only, raises an alert and never contains alone.
3. Backup tampering: **partly built**. Deleting or rewriting files in backup folders is caught; commands that remove shadow copies or LVM/filesystem snapshots are not.
4. Snapshots before containment: **partly built**. The vault copies files and the dashboard has a one-click restore to a side folder; btrfs, ZFS and LVM volume snapshots are not taken.
5. Supervised decision trees: **built**, but trained on simulator data only. It can raise an alert and cannot contain or lower a score.
6. Alert delivery: **built** (webhook, chat text, syslog RFC 5424 / CEF / JSON, plain SMTP). Mail has no login or TLS.
7. Hardware keys: **built** for OpenSSH keys, including the FIDO2 form; the FIDO2 path has not met a physical key. No phone passkeys.
8. Network side: **partly built**. Egress lists and DNS tunnelling / generated names are done (DNS cannot name the program). Connection fingerprints (JA3/JA4) are not.
9. Persistence and spread: **partly built**. Writes to cron, systemd, startup files and SSH keys are caught. New accounts through commands, services started by command, and SSH brute forcing are not.
10. Tamper-evident log and signed rule updates: **built**. The log cannot show entries cut off its end unless the last checksum was kept elsewhere.
11. Fleet console: **partly built**. Server, roles, proxy SSO and signed policy work through a JSON API and CLI. No web page, no built-in OIDC.
12. Windows and macOS agents: **partly built**. Windows detection works (tested with real file changes); macOS compiles but is unverified. Detection only, no program attribution, no containment.
13. Public evaluation harness: **built** (`aegis-bench`, in CI, `docs/BENCHMARKS.md`). The attacks are imitations.
14. Distribution and trust: **partly built**. Build attestations, SBOM and checksums are produced by the release workflow. Package repositories and an outside audit are not done.
