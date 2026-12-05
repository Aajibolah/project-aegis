# Roadmap

Ordered by what stands between the preview and something you can rely on. Background and effort figures are in [SCOPE.md](SCOPE.md).

## Done

- Detection engine, replay, simulator and React dashboard.
- Linux: file write monitoring, outbound connection sampling, process suspension, connection blocking and signed unlock.
- Linux: rename and delete monitoring (kernel 5.17 or later). Bulk deletion alone never triggers containment.
- Linux: one-script service install and removal, in dry run by default, tested under systemd in CI.
- First tagged preview, `v0.1.0`, with downloads that CI installs on clean Linux machines before drafting.

## Next, in order

| # | Item | Why | Done when |
|---|---|---|---|
| 1 | Dry-run soak on real machines | Detection has only met synthetic behaviour | A week without unexplained incidents on at least two machines, within resource targets |
| 2 | Tuning from the soak | Real workloads will find false positives | Per-path and per-binary exceptions an operator can add from an incident |
| 3 | Test against realistic attack samples | Shows whether it works at all against real tradecraft | Recorded detection and false-positive rates from an isolated VM |
| 4 | eBPF inline blocking | Today containment follows detection by a short delay | A contained process is denied inside the system call |
| 5 | Copy-on-write quarantine | Tier 1 only alerts today | Research spike passes and crash tests lose no data |
| 6 | TPM-backed keys | Keys are files today | Recovery key can be sealed to the machine |

## Later

Windows (needs a signed minifilter driver), then macOS (needs Apple's Endpoint Security entitlement).
