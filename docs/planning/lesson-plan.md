# Project Aegis lesson plan

Dec 13, 2026 · @Azeez Akande

## How to use this plan

Nine lessons that take you from one protected Linux machine to a whole enterprise fleet. Each lesson has goals, the explanation, a worked example and check questions; answers are at the end. Pair each lesson with its slides in the animated deck, How Project Aegis works

One habit runs through every lesson: ask whether a feature is built today or planned. Aegis v0.1.0 is an early Linux preview, tested against synthetic behaviour, not real malware. Everything about fleets, the backend, Windows, macOS and the learning model is design work from the roadmap.

Sources: the repository Aajibolah/project-aegis at commit 6a9c13a, the capability review doc, the enterprise roadmap doc and the dashboard mockup.

| Lesson | Topic | Status | Slides |
| --- | --- | --- | --- |
| 1 | The big picture | Built today | 3 to 4 |
| 2 | Sensors | Built today, eBPF planned | 5 |
| 3 | Deciding | Built today | 6 to 8 |
| 4 | Containing and releasing | Built today, fixes planned | 9 to 10 |
| 5 | The threat bar | Review and plan | 11 to 13 |
| 6 | The fleet backend and chain of trust | Planned | 14 to 16 |
| 7 | Failover and recovery | Planned | 17 to 20 |
| 8 | The learning loop | Planned | 21 to 23 |
| 9 | Deploying and the dashboard | Planned | 24 to 25 |

Suggested pace: one lesson a day, about 30 to 45 minutes each, then slides 26 and 27 as a recap.

## Lesson 1. The big picture

**Goals.** Describe in one sentence what Aegis does. Name the five stages an event passes through on one machine. Explain why each machine protects itself.

**Explanation.** Aegis is a security daemon written in Rust, called aegisd. It lives on each Linux machine, watches file and network activity, learns what normal looks like for that machine, and answers suspicious behaviour with graduated containment. Today it is one program of about 5,150 lines across six crates (core, ml, crypto, platform, daemon, cli) with a React dashboard built into the binary.

An event passes through five stages:

1. Sensors report file writes, renames and deletes, and new outbound TCP connections, each tied to a process.
2. The window keeps recent activity per process: 10 seconds for files, 60 seconds for network.
3. Scoring turns the window into numbers and two anomaly models score it from 0 to 1, checked against concrete risk signs.
4. Policy compares the score with fixed bands and checks for a streak of three anomalous events.
5. The responder alerts, blocks new connections or suspends the process tree.

Around these stages sit three supporting parts: incidents are recorded to disk in /var/lib/aegis and survive restarts; a local API and dashboard on loopback show them; and a signed operator token is the only way to release a contained process. Scores below 0.35 feed back into the baseline, which is how it learns normal.

The design choice to remember: protection happens on the machine itself. No server, cloud or internet link is needed to detect or contain. The enterprise design keeps this rule.

**Worked example.** You install Aegis with sudo ./scripts/install.sh --watch /home. It starts in dry run, so for the first days it only records what it would have done. Once the models have learned from 2,000 benign samples and you are happy with what it reports, you add --enforce to /etc/aegis/aegisd.env and restart the service. From then on a matching attack is contained for real.

**Check questions.**

1. What are the five stages an event passes through?
2. Why does Aegis install in dry run?
3. What is the only way to release a contained process?
4. What still protects a machine if it has no network link?

## Lesson 2. Sensors

**Goals.** Explain how each sensor works. List what each one misses. Explain why eBPF comes before new detections in the roadmap.

**Explanation.** The file sensor uses fanotify, a Linux kernel interface that reports file events on watched mounts. Aegis listens for a file closed after writing, renamed or deleted. For written files it measures entropy, a measure of how random the bytes look, from the first 64 KB. Encrypted data is close to random (near 8 bits per byte); ordinary documents are lower.

The network sensor polls /proc/net/tcp and /proc/net/tcp6 every 250 ms, spots new outbound TCP connections and maps each socket to the process that owns it.

What they miss today: renames and deletes need kernel 5.17 or later; only the first 64 KB of a file is sampled; connections shorter than 250 ms can be missed; there is no UDP, DNS or byte count; processes that exit immediately are missed; and no event carries a user. This is enough for the two attack shapes Aegis targets (ransomware sweeps and beacons), but not for identity, insider or lateral movement attacks.

Planned for v0.5: an aegis-ebpf crate with kernel hooks for process launch with user, command line and parent; TCP and UDP with bytes; DNS queries; reads of sensitive files; module loads and privilege changes. Every event gains user, effective user, login session, cgroup, container ID and the binary's SHA 256. fanotify and /proc polling stay as a fallback.

**Worked example.** A beacon that connects for 100 ms every minute could fall between two 250 ms polls and be missed by today's network sensor. An eBPF hook on connect sees every connection as it happens, so the same beacon would be recorded every time.

**Check questions.**

1. What does entropy tell Aegis about a written file?
2. Name three things the network sensor cannot see today.
3. Why does the roadmap build eBPF telemetry before identity or insider detections?

## Lesson 3. Deciding

**Goals.** Explain the sliding window and why it is keyed by PID plus start time. Name the file and network features. Explain why a high score alone never triggers containment. Read the score bands.

**Explanation.** Each process has a sliding window of recent activity. Its key is the process ID plus the process start time, so if the kernel reuses a PID for a new process, the new one does not inherit the old one's history.

The window becomes a feature vector. File features: mean entropy, write rate, share of high entropy writes and share of destructive actions. Network features: connection rate, share of connections to the same destination, timing regularity and share of connections on unusual ports.

Two kinds of detector score the vector: streaming Half Space Trees and per feature Welford variance trackers, one set for files and one for network. Each learns from 2,000 benign samples before it may trigger anything, learns only from benign scores, and never learns from a risky window. That last rule protects the baseline from poisoning.

A score alone is capped below containment. The window must also show a concrete risk sign:

- Ransomware: 3 or more high entropy writes, or 3 or more documents renamed to unknown extensions. Deleting files alone is never enough.
- Beacon: 4 or more evenly spaced connections to one external address on an uncommon port.
- Flood: 60 or more connections, half of them on unusual ports.

Then three anomalous events in a row from the same process trigger the tier for that score, and tiers only go up.

| Score | Response with enforce on |
| --- | --- |
| Below 0.35 | Benign; the baseline learns from it |
| 0.35 to 0.49 | Observed only |
| 0.50 to 0.74 | Tier 1: alert (or block new connections if chosen) |
| 0.75 to 0.89 | Tier 2: block new connections |
| 0.90 and above | Tier 3: suspend the process tree |

**Worked example.** This is sample data from the dashboard mockup, not a real incident. On ledgerdb01, svc\_backup opens an SSH session at 09:40:51. At 09:41:02 an unsigned binary, /tmp/.cache/upd, starts. At 09:41:05 it rewrites 412 files in 3 seconds and entropy jumps from 4.1 to 7.9. Now the ransomware sign is present and the score is 0.93. After three anomalous windows in a row, policy reaches tier 3 at 09:41:06, the process tree is stopped and its network blocked. Slide 8 animates this. The mockup shows the planned cgroup freezer; today tier 3 uses SIGSTOP.

**Check questions.**

1. Why is the window keyed by PID plus start time and not PID alone?
2. A developer runs a build that writes many files quickly. Why should this not be contained?
3. What score band and tier does 0.93 fall in?
4. Why do the models never learn from a risky window?

## Lesson 4. Containing and releasing

**Goals.** Describe what each tier does in today's code. Explain the four checks on an unlock token. Name the weaknesses the plan fixes.

**Explanation.** Tier 1 alerts. Tier 2 moves the process tree into a cgroup and uses nftables to drop its new outbound connections; existing connections are not cut. Tier 3 sends SIGSTOP to the process tree through pidfd. Safety limits: dry run is the default, Aegis never contains PID 1, PID 2 or its own lineage, it returns errors instead of pretending success, and containment survives a daemon restart.

Release is deliberate. The operator runs aegisd sign-unlock with the operator key to create token.json for one incident and one machine. On the protected machine, aegisd emergency-unlock (or the dashboard) accepts the token only if four checks pass:

1. The Ed25519 signature verifies under strict rules.
2. The token names this machine's ID.
3. It has not expired (one hour at most) and the clock skew is acceptable.
4. Its nonce has never been used; used nonces are saved across restarts.

Separately, aegisd seal encrypts a file to a recovery key with X25519, HKDF and AES 256 GCM. Sealing is manual only; the daemon never encrypts anything by itself.

Planned fixes: tier 3 moves to the cgroup v2 freezer, which no signal can undo; the process is moved into its cgroup at the first anomaly so children cannot escape; the tiers are renamed alert, network block and suspend to match what they do; and the operator key is created offline or on a hardware key instead of on the protected machine.

**Worked example.** Malware is suspended with SIGSTOP, but it started a watchdog sibling earlier. The watchdog sends SIGCONT and the malware resumes. With the planned cgroup freezer, the frozen cgroup ignores signals, so the watchdog cannot help. Because the planned fix moves the root process into the cgroup at the first anomaly, the watchdog itself would be inside the cgroup too.

**Check questions.**

1. What does tier 2 do, and what does it not do to existing connections?
2. Why can a stolen token not be used on another machine or twice?
3. Why is the operator key being created on the protected machine a problem?

## Lesson 5. The threat bar

**Goals.** Name the gaps that let a skilled attacker past v0.1.0. Describe the four attacker types the design targets. Explain the design rules that raise an attacker's cost.

**Explanation.** The review found ten defects. The six most easily exploited:

| Gap | How an attacker uses it | Planned fix (v0.2) |
| --- | --- | --- |
| Exemptions match the file name only | Names malware sshd and runs it from /tmp | Full path plus binary hash |
| Beacons on common ports never flagged | Command and control over 443 | Judge every port |
| Narrow beacon timing | Jitter, 30 second intervals, rotating addresses | Hours of history, jitter tolerant tests |
| SIGSTOP can be undone | A sibling sends SIGCONT | cgroup v2 freezer |
| Process tree found at containment time | Double fork escapes | Move into a cgroup at first anomaly |
| Entropy from the first 64 KB | Intermittent encryption | Several offsets plus file header checks |

The other four: events carry no user; dropped events and a silent daemon are not alerted on; the operator key is created on the protected machine; the learned baseline is stored unsigned. You asked for a tool that someone with a laptop, a VPN and a few automated tools cannot beat. Honestly, v0.1.0 does not meet that bar yet; v0.2 is the first step.

The threat bar in the roadmap: the opportunist is stopped automatically from Release 1; organised criminal groups are detected and contained within minutes, before encryption or theft spreads; malicious insiders are flagged against their own baseline and high impact actions need a second person; skilled persistent attackers find tampering detected off the machine and the keys out of reach by Release 3. No product is unbreakable. The goal is that beating Aegis takes skill, time and money, every attempt leaves evidence, and one broken piece never hands over the fleet.

The design rules: no single point of trust; tamper evidence through signed heartbeats; self protection by the operating system and an uninstall token; attestation through measured boot and TPM; defence in depth across endpoint, network, identity and cloud; least privilege; supply chain integrity. Each release is proven with the replayed attack library, quarterly purple team exercises, an external red team and, from Release 2, a bug bounty.

**Worked example.** An attacker gains root on a server and stops aegisd. Today that is quiet. With the planned heartbeat, the backend notices the missing signed health report and raises an alert, so blinding the agent becomes loud.

**Check questions.**

1. Why can an attacker who names their binary sshd avoid Aegis today?
2. Which release first targets organised criminal groups, and on which platform?
3. Explain "no single point of trust" with one example.

## Lesson 6. The fleet backend and chain of trust

**Goals.** Draw the enterprise architecture from memory. Say what each backend component contributes. Explain why a hacked backend cannot contain or release machines.

**Explanation.** All of this is planned. Each machine runs an agent built on the same Rust core. Agents enrol with a one time token, receive a device certificate (key in the TPM where possible) and connect to the agent gateway with mutual TLS. The gateway puts events on an event bus (NATS JetStream for small and air gapped installs, Kafka or Redpanda at scale). Stream detection runs the same detection crates across hosts and users. ClickHouse stores searchable history. PostgreSQL with row level security holds tenants, incidents, policies and the append only audit trail. S3 compatible storage archives raw events. A KMS or HSM holds signing keys. The dashboard uses the same public API as customers and integrations.

Containment stays signed end to end: an analyst proposes, an approver signs with a WebAuthn hardware key in the browser, the backend carries the approval, and the agent verifies the signature itself before acting. Policy, rule packs and agent binaries are signed by HSM held keys; agents refuse anything unsigned, older than what they run or signed by a revoked key. Root keys are made offline and split between named custodians. A two person rule covers large isolations, disabling rules and changing approvers. Post quantum readiness uses hybrid X25519 plus ML KEM and hybrid Ed25519 plus ML DSA.

**Worked example.** An attacker takes over the backend and tries to isolate every machine. Each agent receives the command but finds no valid approver signature, so it refuses. The attacker can delay or hide data in the dashboard, but cannot turn the fleet against itself.

**Check questions.**

1. Which component would you scale to handle more connected agents?
2. Why does the dashboard use the public API instead of a private one?
3. What does mutual TLS prove that ordinary TLS does not?

## Lesson 7. Failover and recovery

**Goals.** State the rule that drives the failover design. Define recovery time and data loss targets. Read the failover table and explain each row.

**Explanation.** The rule: protection never depends on the backend being up. Each agent detects and contains on its own; the backend adds fleet view, cross machine detection, storage and reports. The recovery time objective (RTO) is how long until service is back. The recovery point objective (RPO) is how much recent data could be lost in the worst case.

| What fails | What keeps working | Recovery time | Data loss |
| --- | --- | --- | --- |
| One backend server | Everything; Kubernetes replaces it | Under 1 minute | None |
| Whole SaaS region | Agents protect locally; standby region | Under 1 hour | Under 5 minutes of events |
| Bus or database node | Replicas take over | Under 5 minutes | None |
| Agent to backend link | Full local protection; 72 hour encrypted disk buffer | Instant on reconnect | None within the buffer |
| Agent process crash | Watchdog restarts it; signed crash report | Under 5 seconds | Events in memory |
| Bad agent update | Rings pause; previous version kept | Under 15 minutes per ring | None |
| Signing key compromise | Agents keep last good policy; key revoked and reissued from the offline root | Under 24 hours | None |

These targets are for SaaS. Self hosted customers choose one site (cheaper, slower) or two (dearer, faster). Recovery is practised: snapshots every 15 minutes, daily full backups to an account the main account cannot delete, archive with versioning and object lock, canary rollouts that stop themselves, and a quarterly restore drill measured against the targets.

What already recovers in v0.1.0: incidents, used nonces and the baseline are written atomically (write, sync, rename) to /var/lib/aegis, containment survives a daemon restart, and the uninstaller refuses to run while processes are contained.

**Worked example.** Slide 18 animates it. The link between an agent and the backend drops at 2 seconds. The agent keeps scoring and contains an attack locally at 3.5 seconds. Its events go into the encrypted disk buffer. At 5 seconds the link returns and the buffer is sent. Recovery time: instant. Data loss: none.

**Check questions.**

1. A whole SaaS region fails. Are machines unprotected during the hour of recovery?
2. Which failure can lose events, and which events?
3. Why does signing key recovery take the longest?

## Lesson 8. The learning loop with human review

**Goals.** List what the model learns from and its three jobs. Trace a change from draft to production. Explain how the design resists poisoned learning.

**Explanation.** Planned for v2.7. A self hosted model on open weights runs inside the customer's environment; data does not leave for training unless they opt in. It learns from the fleet's alerts, incidents and analyst verdicts, Trivy's vulnerability database, NVD and OSV, CISA Known Exploited Vulnerabilities and EPSS, MITRE ATT&CK releases and Sigma rules. Feeds are checked against signatures where offered and pinned by version.

Its three jobs: tune detection, write detection content and propose code fixes. A change reaches production in six steps: the model drafts it with reasons; it opens a pull request but cannot merge, sign or deploy; automated checks run unit tests, the full attack replay, a false alarm replay, a performance budget and security scanners; a named engineer approves, two for agent code, crypto, or anything that lowers detection or adds an exemption; the release keys sign it; it ships through canary rings with automatic rollback.

Guards against poisoning: provenance on every example, with data from devices under investigation held back; labels only from analyst verdicts weighted by track record; a gold test set of attacks it must always catch; limits on how far any device, user or tenant can move a model; outlier checks; and no route from training to signing keys or production. It never changes itself unreviewed because attackers would steer it, one mistake would reach every machine, self rewriting code has no one to vouch for it, models make plausible mistakes, and auditors expect approved, traceable changes.

**Worked example.** From the mockup's sample data: the model proposes an exemption for a backup tool on ledgerdb01, based on three verdicts. The attack replay shows 411 of 412 passing: the ransomware test is now missed. The proposal is blocked. A second proposal, a new rule for an exploited OpenSSL flaw from the CISA KEV feed, passes 413 of 413 with no change in false alarms and goes to one approver, then the canary ring.

**Check questions.**

1. What can the model never do on its own?
2. Why does an exemption need two approvers?
3. How would an attacker try to poison the loop, and which guard stops them?

## Lesson 9. Deploying and the dashboard

**Goals.** Compare the four deployment models. Describe the fleet rollout. Name the dashboard screens and roles.

**Explanation.** Today, install.sh sets up a systemd service in dry run, settings in /etc/aegis and operator keys in /root/aegis-keys (to be moved off the machine). Each machine has its own loopback dashboard, reached over an SSH tunnel. It needs root, systemd, cgroup v2, nft and ideally kernel 5.17 or later, and works the same on a cloud VM or a rack server.

Planned: four models run the same code. SaaS (Aegis runs the backend, region per customer); self hosted in the customer's cloud on EKS, AKS or GKE; on prem on the customer's servers; air gapped with signed update bundles carried in. Packaging covers .deb and .rpm, a signed MSI, a notarised macOS package, a Helm chart DaemonSet for Kubernetes, cloud images and Terraform modules. A fleet rolls out in steps: enrol with a token per group; observe in detect only mode while baselines form; canary ring of about 1 percent; early adopters; everyone, with automatic stop and rollback. The backend supports the current and two previous agent versions.

The dashboard screens: Overview, Fleet, Alerts, Incident view, Containment, ATT&CK coverage, Reports, Rules and policy, Verdicts and learning, Settings. Roles: SOC analyst, security lead or CISO, IT or platform admin, auditor, and MSSP operator. The local agent dashboard stays as a break glass view.

**Worked example.** A Nigerian fintech wants data in its own cloud account. It picks self hosted on its existing Kubernetes, installs the backend with the Helm chart, enrols its Linux servers with one token per group, runs detect only for the learning period, then lets upgrades flow through rings. Its auditors use the read only role and pull PCI DSS and SOC 2 evidence packs from Reports.

**Check questions.**

1. What differs between the four deployment models, and what stays the same?
2. Why do new agents start in detect only mode?
3. Which screen shows that an agent has gone silent?

## Answers

**Lesson 1.** (1) Sensors, window, score, policy, respond. (2) So it records what it would do while baselines form, before acting. (3) A signed operator token. (4) The agent itself: detection and containment run locally.

**Lesson 2.** (1) How random the bytes look; encrypted data is near 8 bits per byte. (2) Any three of UDP, DNS, bytes sent, connections under 250 ms, the user. (3) New detections need telemetry the sensors do not collect yet.

**Lesson 3.** (1) PIDs are reused; a new process must not inherit old history. (2) No risk sign is present (deleting or writing alone is not enough), and the streak and band rules still apply. (3) 0.90 and above, tier 3, suspend. (4) So an attacker cannot teach the baseline that the attack is normal.

**Lesson 4.** (1) Moves the tree into a cgroup and drops new outbound connections; existing connections are not cut. (2) The token is bound to one machine ID and each nonce works once. (3) An attacker with root could sign their own unlock tokens.

**Lesson 5.** (1) Exemptions match on file name only. (2) Release 1, on Linux. (3) For example, containment needs a hardware signed approval, so a stolen admin password alone cannot contain or release machines.

**Lesson 6.** (1) The agent gateway, adding instances behind a load balancer. (2) So nothing it does is hidden from automation or audit. (3) That the client (the agent) is who it says it is, not only the server.

**Lesson 7.** (1) No; agents keep protecting locally and queue events. (2) An agent crash; events still in memory. (3) Recovery needs the offline root key and named custodians, by design.

**Lesson 8.** (1) Merge, sign or deploy. (2) Exemptions lower detection, which is exactly what an attacker would want. (3) Feeding crafted activity so it learns the attack is normal; trusted labels, the gold test set and influence limits stop it.

**Lesson 9.** (1) Who holds the keys, where data sits and how updates arrive differ; the code is the same. (2) So baselines form before anything is contained. (3) Fleet, and the Overview's agents needing a look.
