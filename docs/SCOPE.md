# Project Aegis: scope

Based on the first engineering specification, reviewed before implementation. Effort figures are rough estimates for one experienced Rust systems developer, not commitments.

## Implementation status

See [ROADMAP.md](ROADMAP.md) for the current order of work.

| Phase | State |
|---|---|
| 0, 1 | Built. Section 3 items 1 to 7, 9 to 11 and 19 are addressed; item 8 is resolved by never sealing automatically |
| 2 | Built with fanotify and `/proc` sampling instead of eBPF. The week-long soak on real machines has not been done |
| 3a | Built: process suspension, blocking of new connections, signed unlock |
| 3b, 4 | Not started |

Items 12 to 18 remain open. Detection has been tested only on synthetic behaviour.

## 1. What is being built

A privileged daemon (`aegisd`) that:

- collects file, process and network events from the operating system;
- keeps a per-process policy cache that is checked first (fast path); containment is applied after the event, not inside the system call;
- scores other events with Half-Space Trees and Welford variance detectors (slow path);
- applies containment after 3 anomalous events: alert (0.50 to 0.74), network block (0.75 to 0.89) or suspend (0.90 and above). These were called shadow quarantine, transport wrap and lockdown in the first specification and in 0.1.0;
- releases containment only with an Ed25519-signed operator command.

CLI: `init`, `daemon [--dry-run] [--metrics-port]`, `status`, `verify-token`, `emergency-unlock`.

## 2. Workstreams

| Crate | Required work |
|---|---|
| `aegis-core` | Event types, per-process sliding windows, entropy, rate and ratio features, normalization |
| `aegis-ml` | Half-Space Trees, Welford trackers, drift handling (`adwin.rs` is listed but unspecified), baseline persistence |
| `aegis-crypto` | Policy cache, crash-safe sealing, hardware key wrapping, signed unlock |
| `aegis-platform` | `PlatformAdapter` for Linux, Windows and macOS |
| `aegis-ebpf` | Kernel programs and maps (Aya) |
| `aegis-cli` | Commands, config, local IPC, audit stream, metrics |
| Cross-cutting | Policy rules file, attack and benign-workload test corpus, benchmarks, packaging, service files, release signing |

## 3. Problems to fix in the specification

The sample code should be treated as a sketch. These need resolving first.

### Detection

1. **The tree detector never fires.** The score is `1 - mass_sum / (trees * 1000)`, but each tree's root alone holds a mass of about 1000 and deeper nodes add more. The result clamps to 0. A port of the sample code returned 0.0 for benign, ransomware-like and beacon-like vectors. Use the standard HS-Trees scoring (stop at a leaf or a small-mass node), subdivide each node's own interval, and calibrate scores against the observed distribution.
2. **A flat baseline blinds the variance detector.** If variance is near zero, the z-score is forced to 0. It also only watches entropy, and flags unusually low entropy as much as high.
3. **The streak counter is global.** Interleaved processes reset or inflate each other's streaks. It must be per process, keyed by PID plus start time to survive PID reuse. Scores from 0.35 to 0.49 need a documented rule (proposed: hold the streak).
4. **Warm-up trusts everything.** The first 5,000 events are learned unconditionally, so an attacker already present becomes the baseline.
5. **Missing signals read as zero.** File and network events share one 8-value vector, so half of it is empty on every event. Consider separate models.

### Containment and cryptography

6. **No key escrow exists.** `wrapped_dek` is the raw key. Until TPM or Secure Enclave wrapping works, sealing must stay disabled.
7. **In-place sealing can destroy data.** The file is truncated before the ciphertext is written, so a crash loses it. Write to a temporary file, sync, then rename. Stream in chunks, because reading whole files breaks the memory ceiling.
8. **A defender that encrypts files is a serious hazard.** A false positive looks like ransomware. Recommendation: lockdown means process suspension by default; sealing is opt-in.
9. **The protected-path list is too thin.** It omits `/etc`, `/usr` and others, compares Windows paths case-sensitively, and needs canonicalization against symlinks.
10. **Unlock verification is incomplete.** Add expiry, replay protection and a machine-ID check, and use strict Ed25519 verification.
11. **Adapter stubs return success.** An unimplemented containment call must return an error.

### Platform feasibility

12. **The fast path cannot read a user-space `DashMap`.** On Linux the kernel side needs eBPF maps, mirrored from user space.
13. **Tracepoints observe; they do not block.** Blocking needs BPF LSM (kernel 5.7 or later, enabled at boot) or cgroup hooks.
14. **Transparent copy-on-write redirection of an already running process is the hardest item.** It needs a research spike before it is promised.
15. **Transport wrap is limited.** Redirecting new connections is realistic; moving established ones is not, and TLS payloads cannot be inspected by redirection alone.
16. **Windows needs a signed kernel driver.** A minifilter is a Windows Driver Kit project; user-space Rust bindings are not enough. Signing goes through Microsoft's hardware program.
17. **macOS needs Apple's approval** for the Endpoint Security entitlement, and network control needs a separate Network Extension.
18. **Latency and resource figures are targets.** None has been measured.
19. **Workspace layout.** The eBPF crate builds for a different target and should be kept out of the default workspace build.

## 4. Phases

| Phase | Deliverable | Done when | Rough effort |
|---|---|---|---|
| 0 | Revised specification covering section 3 | Decisions recorded | 1 to 2 weeks |
| 1 | `core`, `ml`, replay harness | Detects recorded attacks with an agreed false-positive rate on benign workloads | 4 to 6 weeks |
| 2 | Linux sensors, dry-run only, CLI | Runs for a week on real machines within resource targets | 4 to 6 weeks |
| 3a | Linux suspension and network blocking, signed unlock | Safe, reversible containment in VM tests | 4 to 6 weeks |
| 3b | Shadow quarantine, TPM-backed sealing | Research spike passes; crash tests lose no data | 6 to 10 weeks |
| 4 | Windows, then macOS | Driver signed; entitlement granted | 3 months or more each |

Recommended first release: phases 0 to 3a, Linux only.

## 5. Hosting: do we need to host anything?

**No, not for the product.** Aegis runs as a local service on each protected machine. Detection, policy and keys stay there, and users self-host by installing it.

What the project itself uses:

| Need | Option | Cost |
|---|---|---|
| Source, issues, CI | GitHub public repository | Free |
| Binary downloads | GitHub Releases | Free |
| Landing page | GitHub Pages | Free |
| Custom domain (optional) | Any registrar | About US$10 to 20 per year |
| macOS distribution (phase 4) | Apple Developer Program | About US$99 per year |
| Windows driver signing (phase 4) | EV code-signing certificate and Microsoft hardware program | Several hundred US$ per year |

Prices are approximate and should be checked before budgeting.

A central dashboard for managing many machines is not in the specification. If added later, it should also be self-hostable.

## 6. Open decisions

- Linux-only first release (recommended)?
- Sealing off by default (recommended)?
- Which Linux distributions and kernel versions are supported?
- Is the name final? "Aegis" is widely used; check trademarks and crate names before publishing packages.
- Who holds release-signing keys?
