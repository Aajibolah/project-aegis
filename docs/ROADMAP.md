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

## Later

Windows (needs a signed minifilter driver), then macOS (needs Apple's Endpoint Security entitlement). The fleet backend and hosted console follow the [enterprise roadmap](planning/enterprise-roadmap-and-whitepaper.md).
