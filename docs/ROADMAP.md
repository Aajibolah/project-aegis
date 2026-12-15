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
- Version 0.3.0 (in progress): inline guard and vault (a first step toward in kernel blocking, using fanotify permission events), signed saved state with a TPM-ready key.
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

## Ideas under consideration

Roughly in order of value for effort. None of these is built.

1. **Decoy files.** Plant harmless files in watched folders; any program that touches or encrypts one is flagged at once. Almost no false alarms, and it catches ransomware on its first file.
2. **Process lineage.** A document reader or browser starting a shell is suspicious in itself.
3. **Backup and snapshot tampering.** Deleting shadow copies, LVM or filesystem snapshots, or backup catalogues is a classic ransomware step.
4. **Snapshots before containment.** Take a btrfs, ZFS or LVM snapshot when a program is first flagged, with a one-click restore.
5. **Supervised decision trees as a second opinion**, trained on recordings of real attacks and real software, whose splits can be explained.
6. **Alert delivery.** Email, chat, webhook, syslog and a SIEM format, so a person finds out at once.
7. **Hardware keys for the operator.** Sign unlocks and approvals with a security key or phone passkey instead of a key file.
8. **Network side.** DNS patterns (tunnelling, generated names), egress allow lists, and connection fingerprints.
9. **Persistence and lateral movement.** New scheduled jobs, services and accounts created by a flagged program, and SSH brute forcing.
10. **Tamper-evident audit log**, hash-chained and signed, and signed rule updates.
11. **Fleet console.** Many machines, one view, signed policy pushed out, roles and single sign-on.
12. **Windows and macOS agents.**
13. **A public evaluation harness.** Attack simulators and published detection and false-alarm rates, so claims can be checked.
14. **Distribution.** Package repositories, signed releases with provenance, a software bill of materials, a third-party audit.
