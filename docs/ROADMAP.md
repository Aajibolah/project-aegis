# Roadmap

Ordered by what stands between the preview and something you can rely on. Background and effort figures are in [SCOPE.md](SCOPE.md).

## Done

- Detection engine, replay, simulator and React dashboard.
- Linux: file write monitoring, outbound connection sampling, process suspension, connection blocking and signed unlock.
- Linux: rename and delete monitoring (kernel 5.17 or later). Bulk deletion alone never triggers containment.
- Linux: one-script service install and removal, in dry run by default, tested under systemd in CI.

## Next, in order

| # | Item | Why | Done when |
|---|---|---|---|
| 1 | First tagged release | Users should not need a Rust and Node toolchain | A `v0.1.0` draft release carries Linux binaries and checksums |
| 2 | Dry-run soak on real machines | Detection has only met synthetic behaviour | A week without unexplained incidents on at least two machines, within resource targets |
| 3 | Tuning from the soak | Real workloads will find false positives | Per-path and per-binary exceptions an operator can add from an incident |
| 4 | Test against realistic attack samples | Shows whether it works at all against real tradecraft | Recorded detection and false-positive rates from an isolated VM |
| 5 | eBPF inline blocking | Today containment follows detection by a short delay | A contained process is denied inside the system call |
| 6 | Copy-on-write quarantine | Tier 1 only alerts today | Research spike passes and crash tests lose no data |
| 7 | TPM-backed keys | Keys are files today | Recovery key can be sealed to the machine |

## Later

Windows (needs a signed minifilter driver), then macOS (needs Apple's Endpoint Security entitlement).
