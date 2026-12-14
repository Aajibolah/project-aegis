# Project Aegis: capability review and security roadmap

Dec 13, 2026 · @Azeez Akande

## Summary

Aegis today is a careful, well tested Linux preview (v0.1.0) that catches two attack shapes: ransomware style file sweeps and regular command and control beacons, then suspends or network blocks the offending process until a signed operator token releases it. It sees files and outbound TCP only, and it knows processes but not users, so insider, identity, impersonation and most cryptographic attacks are outside what it can observe today.

The review is based on the code in the public repository [Aajibolah/project-aegis](https://github.com/Aajibolah/project-aegis) at commit 6a9c13a (14 commits, main branch). I read the source and tests but did not build or run it.

The three things to build first:

1. **Close the evasion gaps in what already exists.** Exemptions match on file name only, beacons on port 443 can never be flagged, a suspended process can be resumed by a sibling, and entropy is read only from the first 64 KB of a file. Each is a small fix and each lets a real attacker walk past today's detections.
2. **Replace polling sensors with eBPF and widen the event model.** Every new attack class in this plan needs process launches with user, command line, parent and binary hash, plus UDP, DNS, bytes sent and reads of sensitive files. Your roadmap already lists eBPF for inline blocking; make it the telemetry foundation too.
3. **Add a rules and correlation layer, an attack emulation test corpus and an operator feedback loop.** This is what lets Aegis learn safely: rules mapped to MITRE ATT&CK, every incident turned into a regression test, and operator verdicts tuning exceptions and thresholds.

## Current capability

Aegis is a single Rust daemon (`aegisd`) of about 5,150 lines across six crates, with an embedded React dashboard and a landing page. Live monitoring and enforcement work on Linux only; Windows and macOS run the simulator and replay.

**How a decision is made.** Each event updates a per process sliding window (10 seconds for files, 60 seconds for network), keyed by PID plus start time so PID reuse cannot confuse it. Two detectors score the window: streaming Half Space Trees and per feature Welford variance trackers, mapped onto a 0 to 1 scale. A score can only reach containment if the window also shows a concrete risk sign. Three anomalous events in a row from the same process trigger the tier for that score, and tiers only go up.

| Part | Crate or file | What it does | State |
| --- | --- | --- | --- |
| File sensor | `aegis-platform` linux/files.rs, names.rs | fanotify close after write, rename and delete on watched mounts; entropy from the first 64 KB | Working, tested on a real kernel in CI |
| Network sensor | linux/network.rs | Polls /proc/net/tcp and tcp6 every 250 ms for new outbound TCP, maps sockets to PIDs | Working; TCP only, short connections missed |
| Features | `aegis-core` features.rs | File: mean entropy, rate, high entropy share, destructive share. Network: rate, repeat destination share, timing regularity, odd port share | Working, unit tested |
| Risk gates | features.rs | Ransomware: 3 or more high entropy writes, or 3 or more document renames to unknown extensions. Beacon: 4 or more evenly spaced connections to one external address on an uncommon port. Flood: 60 or more connections, half on odd ports | Working |
| Anomaly models | `aegis-ml` hst.rs, welford.rs, detector.rs | Two separate models (file, network), 2,000 sample warm up, learn only from benign scores, never learn from risky windows | Working; fixes the scoring bugs listed in SCOPE.md |
| Policy | `aegis-core` rules.rs, policy/default-rules.toml | Thresholds 0.35, 0.50, 0.75, 0.90; streak of 3; exempt process names; protected paths | Working |
| Containment | linux/responder.rs | Tier 2: move process tree into a cgroup and drop new connections with nftables. Tier 3: SIGSTOP the process tree through pidfd. Tier 1 alerts only | Working in VM tests; dry run is the default |
| Signed release | `aegis-crypto` token.rs | Ed25519 strict verification, machine ID, expiry up to 1 hour, clock skew check, single use nonces persisted across restarts | Working, well designed |
| Manual sealing | `aegis-crypto` seal.rs | X25519 plus HKDF plus AES 256 GCM, 64 KB chunks with position and last chunk bound into the nonce, write then sync then rename | Working; manual only, never automatic |
| Local API and dashboard | `aegis-daemon` api.rs, `dashboard/` | Loopback only, bearer token, Host header check against DNS rebinding, CSP, incidents and events views, unlock by token | Working |
| Persistence | run.rs, state.rs | Incidents, nonces and baseline saved atomically to /var/lib/aegis; containment survives restarts | Working |
| Packaging and CI | scripts/, .github/workflows | One script systemd install in dry run, three OS test matrix, kernel tests, end to end and install tests, checksummed releases | Working |
| Copy on write quarantine, eBPF inline blocking, TPM keys, Windows, macOS | SCOPE.md, ROADMAP.md | Planned | Not started |

**Strengths worth keeping.** The project is honest about its limits, defaults to dry run, refuses to contain PID 1, 2 or its own lineage, returns errors instead of pretending success, and has strong guards against baseline poisoning during warm up. The unlock token design already handles replay, expiry and machine binding, which many commercial tools get wrong.

## Claims, risks and defects

The README is accurate and, if anything, conservative. Two places claim a little more than the code does:

- The tier names in code and docs, "shadow quarantine" and "transport wrap", describe features that do not exist. Tier 1 only alerts, and tier 2 only blocks new outbound connections. Renaming them to "alert", "network block" and "suspend" would match what an operator actually gets.
- SCOPE.md and the landing page describe a policy cache "enforced inline" on a cache hit. In the code the cache only marks the record as `fast_path`; enforcement already happened at escalation and nothing is blocked inside the system call, which the README itself admits.

The defects below matter more, because each one lets a real attacker avoid detection or containment that Aegis appears to provide. They are ordered by how easily they can be exploited.

| # | Issue | Where | Why it matters | Fix |
| --- | --- | --- | --- | --- |
| 1 | Exemptions match the executable's file name only | rules.rs `is_exempt`, engine.rs `handle` | Any binary named `sshd`, `init` or `systemd` in any folder is never scored and never logged. This is textbook masquerading (ATT&CK T1036.005) | Exempt by full canonical path plus a binary hash or package ownership check |
| 2 | Beacons on common ports can never be flagged | features.rs `network_vector` | The beacon and flood gates require an uncommon port, so C2 over 443, 80, 8080 or 53 is invisible. Most real C2 uses HTTPS on 443 | Judge regularity, destination rarity and bytes on every port; use port only as a weight |
| 3 | Beacon timing window is narrow | features.rs | It needs 4 hits to one address and port within 60 seconds with very even spacing. A beacon every 30 seconds, jitter above about 20 percent, or rotating IPs and ports evades it | Longer per destination history (hours), jitter tolerant periodicity tests, group by domain or ASN |
| 4 | Suspension can be undone by the attacker | responder.rs `suspend` | SIGSTOP is reversed by SIGCONT from any process with the same user, such as a sibling or a watchdog the malware started | Use the cgroup v2 freezer (`cgroup.freeze`), which signals cannot undo |
| 5 | The process tree is found by walking parent PIDs at containment time | responder.rs `tree` | A double fork that reparents to init escapes the tree | Move the root into an Aegis cgroup at first anomaly so all later children inherit it |
| 6 | Entropy is sampled from the first 64 KB only | linux/files.rs `describe` | Intermittent encryption, used by several current ransomware families, encrypts only some blocks and can keep the start of a file readable | Sample several offsets, and compare against the file type's known header (magic bytes) |
| 7 | Events carry no user identity | aegis-core types.rs `SecurityEvent` | Without UID, session and container, no insider, identity or privilege escalation logic is possible | Add uid, euid, login session, cgroup and container ID to every event |
| 8 | Dropped events and a silent daemon are not alerted on | lib.rs `EventSink`, run.rs | An attacker can flood the 8,192 event queue to blind detection, or stop the daemon as root; the drop counter is only a metric | Alert when drops cross a threshold, and add an external heartbeat so silence is itself an alert |
| 9 | The operator signing key is created on the protected machine | state.rs `initialize`, scripts/install.sh | Until the operator moves it, an attacker with root can sign their own unlock tokens | Generate the operator key offline (or on a hardware key) and import only the public key |
| 10 | The learned baseline is stored unsigned | run.rs `persist` | A root attacker can swap in a baseline that treats their activity as normal | MAC or sign the baseline with a key the daemon holds in the TPM once TPM work lands |

## Gaps against the target threats

Measured against [MITRE ATT&CK for Linux](https://attack.mitre.org/matrices/enterprise/linux/), Aegis covers parts of two tactics today: Impact (data encrypted or destroyed, T1486, T1485) and Command and Control on uncommon ports (T1571). Everything below needs telemetry Aegis does not collect yet, which is why the eBPF and event model work comes first in the roadmap.

| Threat | Example techniques (ATT&CK) | Covered today | Telemetry needed | Detections to add |
| --- | --- | --- | --- | --- |
| Trusted device compromise | Masquerading T1036, LD\_PRELOAD hijack T1574.006, kernel module load T1547.006, systemd or cron persistence T1543.002 and T1053.003, disabling security tools (Defense Impairment tactic), USB devices T1200 | None; masquerading actually bypasses Aegis (defect 1) | Process launch with path, hash, parent chain and command line; module loads; writes to unit, cron and loader config paths; udev device events; Secure Boot and IMA state | Binary path and hash allowlists; new persistence entries; unsigned module loads; tamper heartbeat; new USB storage or HID on a server |
| Network attacks and lateral movement | SSH lateral movement T1021.004, internal scanning T1046, ARP or DNS spoofing T1557, DNS tunnelling T1071.004, exfiltration T1048 and T1041 | Partial: beacons and connection floods on uncommon TCP ports | UDP and DNS queries, bytes sent per process and destination, inbound connections, internal versus external peers, resolver and gateway changes | Fan out to many internal hosts; first time peer for a binary; long or high entropy DNS names; upload volume against baseline; gateway MAC or resolver change |
| Identity attacks | Valid accounts T1078, brute force T1110, sudo abuse T1548.003, SSH key planting T1098.004, reading /etc/shadow T1003.008 | None; events carry no user | Auth events from journald and PAM (sshd, sudo, su, logins), user and session on every event, changes to passwd, shadow, sudoers and authorized\_keys | Failed then successful login bursts; login from a new source or hour for that user; new UID 0 account; new authorized key; privilege change followed by sensitive reads |
| Insider misuse and data theft | Collection and staging T1074, archive before exfiltration T1560, exfiltration to cloud storage T1567, removable media T1052 | Partial: bulk renames and high entropy writes, but archives are exempt as normal | Reads (not just writes) on sensitive folders, archive tool launches, cloud sync destinations, USB mounts | Per user baseline of data read and sent; mass read then archive then upload chain; access outside a user's normal folders or hours |
| Impersonation | Process masquerading T1036, parent PID spoofing, stolen SSH keys and sessions T1078, forged operator commands to Aegis itself | Operator unlock tokens are well protected; process identity is weak | Binary hash and package ownership, real parent and session lineage, key fingerprints used per login | Name versus path versus hash mismatch; system binary names running from user writable folders; one key used from two sources; hardware backed, multi party unlock |
| Cryptographic attacks | Ransomware T1486 (including intermittent encryption), rogue root certificate install T1553.004, private key theft T1552.004, cryptojacking T1496, downgrade and replay against Aegis | Ransomware by entropy (first 64 KB only); unlock replay and expiry handled | Reads of key files and keyrings; trust store changes; CPU use per process; connections to mining pools; TLS and SSH config changes | Multi offset entropy plus file magic checks; any write to the CA store; non owner reads of private keys; sustained CPU with stratum style connections; weak cipher or protocol config drift |
| Other common attacks | Web shells T1505.003, exploitation for privilege escalation T1068, supply chain via package installs T1195, inhibit recovery T1490 | None | Children of web servers and databases, setuid and capability changes, package manager activity, snapshot and backup deletion | Shell spawned by nginx, apache, php or a database; unexpected UID change in a process; deletion of snapshots or backups |

Two honest limits. First, people impersonation through email, phone calls or deepfakes happens outside the machine, so a host daemon can only help at the point the stolen access is used; the identity provider and email security tools own the first mile. Second, Aegis runs as root on the box it protects, so an attacker who becomes root can always fight it. The plan reduces that with a tamper heartbeat, a fleet view and hardware backed keys, but cannot remove it.

## Phased roadmap

The order follows one rule: fix what lets attackers past today, then build the telemetry every new threat needs, then add detections on top. Phases B and C overlap, and each phase has a gate that must pass before the next relies on it. Durations are rough estimates for one experienced Rust developer, in the same spirit as SCOPE.md.

&#91;embedded content: Aegis roadmap · 6 phases, 4 gates\]

Phases A to E run in order, each starting once the gate before it passes; Phase F can run alongside them once Phase A is done.

### Phase A. Harden what exists (2 to 4 weeks)

1. Fix defects 1 to 6, 8 and 9 from the table above, each with a regression test.
2. Rename tiers to alert, network block and suspend, and correct the inline enforcement wording.
3. Keep your current roadmap items 1 and 3: a dry run soak on two real machines, and tests against realistic attacks in an isolated VM. Use [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests for the ATT&CK techniques Aegis claims, plus intermittent encryption and jittered HTTPS beacons.

**Gate:** a week of soak with no unexplained incidents, and every fixed defect proven by a test that failed before the fix.

### Phase B. Telemetry foundation (1 to 3 months)

1. Build the `aegis-ebpf` crate already planned in SCOPE.md (Aya), outside the default workspace build. Hooks: process launch with command line and parent, outbound and inbound connect for TCP and UDP with byte counts, DNS queries, file opens on a sensitive path list, module loads, and UID or capability changes.
2. Event schema v2: every event carries uid, euid, login session, cgroup, container ID and the binary's SHA 256 (cached by inode and modification time). Add the new event kinds: ProcessExec, Auth, FileRead, NetFlow, Dns, ModuleLoad, DeviceAttach, ConfigChange.
3. Ingest auth events from journald and PAM (sshd, sudo, su, logins) without parsing raw log text where structured fields exist.
4. An entity store that tracks processes, binaries, users, peers and devices, so baselines can be kept per entity rather than one global model.
5. Keep fanotify and /proc polling as a fallback for kernels without BPF.

**Gate:** each row of the gaps table has its telemetry flowing, and CPU, memory and event loss are measured on the soak machines (SCOPE.md item 18).

### Phase C. Detection as code and correlation (2 to 4 months, overlaps B)

1. A rule engine that loads versioned, signed rule packs. Use a subset of the [Sigma](https://github.com/SigmaHQ/sigma) rule format so community rules can be reused, and tag every rule and incident with ATT&CK technique IDs.
2. A correlation layer that follows one entity through a sequence within a time window, for example: new SSH login, then sudo, then read of /etc/shadow, then an upload to a new peer within 15 minutes.
3. A risk score per entity that adds up evidence from rules, anomaly models and sequences, and decays over time. Containment still needs a concrete risk sign, as today.
4. First rule packs, one per threat in the gaps table: trusted device, network, identity, insider, impersonation and crypto.
5. Generate an ATT&CK coverage map from the rules on every release, so the README can state coverage from code, not claims.

**Gate:** measured detection and false positive rates per technique on the emulation corpus.

### Phase D. Identity, insider and impersonation (2 to 3 months)

1. Per user baselines in the spirit of user and entity behaviour analytics: login hours, sources, sudo use, folders touched, data read and sent.
2. New responses, each behind the existing dry run and signed release model: lock an account, end its sessions, quarantine a newly added SSH key, force a password or key change.
3. Harden the operator path against impersonation: keep the operator key on a FIDO2 hardware key or an offline machine, require 2 of 3 operator signatures for releases and policy changes, and add key rotation and a revocation list.

**Gate:** insider and identity scenarios (for example, a valid account doing mass reads then archiving then uploading) are caught in emulation without raising the false positive rate agreed in Phase C.

### Phase E. Fleet view and network defence (3 months)

1. An optional, self hosted aggregator, consistent with the self hosting stance in SCOPE.md, connected with mutual TLS and a key per device.
2. Heartbeats, so a daemon that goes silent or reports dropped events raises an incident on the aggregator.
3. Cross host correlation for lateral movement, internal scanning and one key used from many places.
4. A host isolation response that cuts all traffic except to the aggregator.
5. Publish a device risk and posture signal that an access gateway can use, which is the device input a [NIST SP 800-207 zero trust](https://csrc.nist.gov/pubs/sp/800/207/final) policy engine expects.

**Gate:** a two VM lateral movement exercise is detected and contained across hosts.

### Phase F. Cryptographic hardening (2 to 3 months, can start after A)

1. TPM 2.0 sealed keys and a TPM held key that signs the baseline and incident files (your roadmap item 6).
2. Crypto agility: add an algorithm ID and version to the unlock token, seal and rule pack formats, so algorithms can change without breaking old files.
3. Post quantum readiness: hybrid Ed25519 plus ML DSA signatures for unlock tokens and rule packs, and hybrid X25519 plus ML KEM for sealing, following [NIST FIPS 203 and 204](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards?googsrc=ai-uk) (finalised August 2024). Signed artefacts that must stay trustworthy for years benefit first.
4. A host crypto inventory that feeds the risk score: weak SSH and TLS settings, expiring certificates, private keys readable by the wrong users, and changes to the trust store.

**Gate:** keys survive a reinstall only through the TPM or the operator, and a tampered baseline or rule pack is refused.

Windows and macOS stay last, as in your current roadmap, because both depend on driver signing or Apple's Endpoint Security entitlement.

## Learning to handle future attacks

Aegis already learns what normal looks like for each machine. To handle attacks nobody has written a rule for yet, it needs four more learning loops, each designed so an attacker cannot teach it to ignore them. Automatic learning should change what Aegis watches and how it scores; containment should stay gated by risk signs and signed operator control.

| Loop | What it learns from | What it changes | Guard against poisoning |
| --- | --- | --- | --- |
| Baselines per entity | Benign activity of each user, binary, peer and device | Normal ranges for that entity, replacing today's two global models | Learn only from low scores, as today; cap how fast any baseline can move per day; keep a frozen reference baseline and alert when the live one drifts far from it |
| Drift detection | Shifts in score distributions over time | When to rebaseline after a legitimate change such as a software upgrade | Use a drift detector such as ADWIN (already named in SCOPE.md), but require an operator to approve a rebaseline after a large shift |
| Operator feedback | Verdicts on incidents: real, false alarm, or expected | Per path and per binary exceptions (your roadmap item 2), threshold calibration, rule tuning | Exceptions are signed, scoped to path plus hash, and expire; every verdict is logged |
| Threat updates | ATT&CK releases, Sigma community rules, indicator feeds of known bad infrastructure | New rules and indicators, shipped as signed rule packs | Packs are signed by the project and verified before load; nothing downloads code |
| Attack emulation | Atomic Red Team runs and every real incident, replayed through the existing replay command | Regression tests in CI, so detection never silently gets worse | Tests run in throwaway VMs; a release that lowers detection or raises false alarms fails CI |

An optional later step is to share model summaries, not raw events, across a fleet through the Phase E aggregator, so one machine's confirmed attack raises awareness on the others. A local language model could also draft incident explanations for operators, but it should never make containment decisions on its own.

## Immediate next steps

- [ ] Change exemptions to full path plus hash, and add a test with a binary named `sshd` in /tmp
- [ ] Let beacon detection judge every port, with a longer per destination history and jitter tolerance
- [ ] Switch tier 3 from SIGSTOP to the cgroup v2 freezer, and move the process into its cgroup at first anomaly
- [ ] Sample entropy at several offsets and compare with file type headers
- [ ] Add uid, session and cgroup to `SecurityEvent` now, even before eBPF, by reading /proc
- [ ] Raise an incident when dropped events cross a threshold
- [ ] Change `install.sh` so the operator key is created off the machine and only the public key is installed
- [ ] Start the two machine dry run soak and an Atomic Red Team run in an isolated VM
- [ ] Write an eBPF design note: hooks, kernel versions supported, and the fanotify fallback

## Sources

- [Aajibolah/project-aegis](https://github.com/Aajibolah/project-aegis), main branch at commit 6a9c13a, read on 13 December 2026
- [MITRE ATT&CK Enterprise matrix for Linux](https://attack.mitre.org/matrices/enterprise/linux/)
- [NIST SP 800-207, Zero Trust Architecture](https://csrc.nist.gov/pubs/sp/800/207/final)
- [NIST releases first 3 finalized post quantum encryption standards](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards?googsrc=ai-uk)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Sigma rules](https://github.com/SigmaHQ/sigma)
