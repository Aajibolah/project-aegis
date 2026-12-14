# Project Aegis: enterprise deployment roadmap and dashboard

Dec 13, 2026 · @Azeez Akande

## Summary

Enterprise Aegis is a fleet product: a small, tamper resistant agent on every Linux, Windows and macOS machine and every Kubernetes node, streaming signed events to a central backend that detects across machines, plus a hosted dashboard where security teams see flagged attacks, investigate, contain and report. The same build ships as a managed service (SaaS), a self hosted install, an on prem appliance and an air gapped bundle.

This plan builds on the Aegis review doc: that doc's Phase A fixes and eBPF telemetry stay first, because an enterprise fleet multiplies whatever the single agent gets wrong.

What ships, in order:

1. **Release 1, Fleet preview (about 6 months):** hardened Linux agent, Kubernetes DaemonSet, central backend, dashboard with alerts, ATT&CK view, fleet health and signed containment. Self hosted only.
2. **Release 2, Enterprise (about 12 months):** Windows agent, single sign on and roles, multi tenancy, reports and exports, SIEM integration, the managed SaaS edition, and a SOC 2 Type I audit.
3. **Release 3, Platform (about 18 to 24 months):** macOS agent, cloud log sources, air gapped edition, learning from operator verdicts across the fleet, and SOC 2 Type II plus ISO 27001.

A clickable dashboard mockup shows the main screens. The plan also sets a threat bar aimed at capable, persistent attackers, failover and recovery targets, a self improving learning loop where every change is reviewed by a person, and a changelog, so this doc can grow into the project whitepaper. Durations assume a team of about five to eight engineers once Release 1 starts; with one developer, multiply them by three or more.

## Where it runs today, and where it should run

Aegis v0.1.0 already installs on remote cloud servers and on prem servers, as long as each one is Linux with root access, systemd, cgroup v2, `nft` and ideally kernel 5.17 or later. It does not care whether the machine is a cloud VM or a rack server. What it lacks is everything above the single machine: each install has its own loopback dashboard reached over an SSH tunnel, its own keys and its own incidents, and nothing ties a fleet together.

| Environment | Today (v0.1.0) | Target |
| --- | --- | --- |
| Linux VM in any cloud (AWS, Azure, GCP, others) | Works as a systemd service, one dashboard per machine | Agent enrolled to the central backend |
| Linux on prem server | Works the same way | Same agent; on prem or air gapped backend if required |
| Kubernetes nodes | Not supported; would need a privileged container with host PID and host mounts | DaemonSet, one agent per node, pod and namespace aware |
| Containers on a host | Seen as ordinary processes, without container names | Events tagged with container, image and pod |
| Windows servers and laptops | Simulator only | Native agent with a signed kernel driver |
| macOS laptops | Simulator only | Native agent using Apple's Endpoint Security framework |
| Serverless and managed services (Lambda, Cloud Run, managed databases) | Not possible; there is no host to install on | Read the provider's audit logs instead of running an agent |
| SaaS identity and email (Microsoft Entra ID, Google Workspace, Okta) | None | Read sign in and audit logs for identity and impersonation signals |

## Target architecture

&#91;embedded content: target architecture · endpoints, backend, dashboard\]

Each agent detects and contains on its own machine, so protection continues if the backend or the network is down. The backend adds what one machine cannot: a fleet view, detection across machines, storage, reports and the keys that sign policy and updates.

## Agents per platform

One shared Rust core (`aegis-core`, `aegis-ml`, `aegis-crypto`) runs on every platform; only the sensor and containment layer (`aegis-platform`) differs. Every agent speaks the same event schema v2 from the review doc, so rules and the dashboard never need to know which operating system an event came from.

| Platform | Telemetry | Containment | Packaging | Hardest part |
| --- | --- | --- | --- | --- |
| Linux servers | eBPF for process launch, network, file and privilege events; fanotify fallback; journald and PAM for logins | cgroup freezer, nftables per cgroup, account lock, host isolation | .deb, .rpm, signed tarball, systemd unit, Ansible role | Kernel range: test matrix of distributions and kernels |
| Kubernetes nodes | Same Linux agent, plus pod, namespace and image from the cgroup path and the Kubernetes API; Kubernetes audit log | Freeze or isolate a pod, cordon a node, block egress with a network policy | Helm chart running a privileged DaemonSet | Least privilege for a privileged pod; managed clusters that restrict privileged pods (for example GKE Autopilot) |
| Containers on plain hosts | Container ID and image from the cgroup path; Docker or containerd events | Freeze or stop the container | Part of the Linux agent | Mapping short lived containers to images |
| Windows | Event Tracing for Windows, a file system minifilter, Windows Filtering Platform for network, sign in events from the Security log | Suspend process tree, block with Windows Filtering Platform, disable account, isolate host | Signed MSI, deployable through Intune or Group Policy | Driver signing through Microsoft's program; keeping kernel code minimal, since Microsoft is moving security vendors toward user mode after the July 2024 outage |
| macOS | Apple Endpoint Security framework for process and file events, Network Extension for connections, unified log for logins | Deny exec and file events inline, block flows, lock the user session | Notarized package with a system extension, approved through MDM profiles (Jamf, Intune, Kandji) | Apple must grant the Endpoint Security entitlement before anything ships |
| Cloud control planes | AWS CloudTrail, Azure Activity Log, Google Cloud Audit Logs, VPC flow logs | Disable a key or role through the cloud API, with operator approval | Read only connectors configured in the dashboard | Volume and cost of log ingestion |
| Identity providers | Sign in and audit logs from Microsoft Entra ID, Okta, Google Workspace | Revoke sessions, force reauthentication | Connectors in the dashboard | Linking a cloud identity to a host login for impersonation detection |

## Central backend

The agent keeps detecting and containing on its own, exactly as today; the backend adds fleet wide detection, storage, reporting and control, but is never in the critical path. If the backend or the network is down, every machine stays protected and buffers its events until it reconnects. That single rule does more for "fool proof" than any amount of redundancy.

| Component | Job | Suggested technology | Scales by |
| --- | --- | --- | --- |
| Agent gateway | Enrollment, mutual TLS connections, event intake, command delivery | Rust service with gRPC; each agent gets its own certificate at enrollment | Adding gateway instances behind a load balancer |
| Event bus | Buffer and fan out events between services | NATS JetStream for small and air gapped installs; Kafka or Redpanda for large SaaS regions | Partitions keyed by tenant and host |
| Stream detection | Rules, sequences and anomaly scoring across hosts and users | The same Rust detection crates as the agent, run as workers | Workers per partition |
| Event store | Searchable history for investigations and reports | ClickHouse, a columnar database built for fast aggregation over billions of rows | Shards and replicas |
| Control database | Tenants, users, roles, incidents, cases, policies, rule packs, audit trail | PostgreSQL with row level security per tenant | Read replicas; one database per large tenant if needed |
| Archive | Long term raw events and evidence | S3 compatible object storage (AWS S3, Azure Blob, MinIO on prem) with retention tiers | Storage only |
| Keys and secrets | Per tenant data keys, certificate authority, rule pack signing | Cloud KMS or HashiCorp Vault; HSM for the signing root | Managed service |
| Public API and integrations | REST API with OpenAPI spec; SIEM export (Splunk, Microsoft Sentinel, Elastic, syslog); alerts to Slack, Teams, email, PagerDuty; tickets in Jira or ServiceNow | Rust or Go API service | Stateless instances |

**Containment stays signed end to end.** The dashboard asks for an action, an operator approves it with a hardware key, and the agent verifies the signature itself before acting, just as the current unlock token works. A compromised backend therefore cannot release or trigger containment on its own.

**Multi tenancy.** Every row carries a tenant ID enforced by the database, every tenant has its own encryption key, and per tenant quotas stop one noisy customer from slowing others. Regulated or very large customers can get a dedicated stack from the same deployment templates.

**Sizing.** Set capacity targets from the soak test in the review doc's Phase A, which will measure real events per host per day; plan storage and cost per tenant from that number rather than from guesses.

## The dashboard

The dashboard is part of the product, not an add on. Everything an operator does after install happens there: watching the fleet, triaging flagged attacks, approving containment, pulling reports and telling the system when it was wrong. The clickable dashboard mockup shows each screen with sample data.

### Who uses it

| Role | What they come for | Typical access |
| --- | --- | --- |
| SOC analyst | Work the alert queue, investigate, propose containment | Read all alerts, propose actions, record verdicts |
| Security lead or CISO | Posture, trends, coverage gaps, board reports | Read everything, approve high impact containment |
| IT or platform admin | Enrol devices, push agent upgrades, fix unhealthy agents | Fleet and policy rollout, no alert verdicts |
| Auditor | Evidence that controls run and that actions were approved | Read only, including the audit log and exports |
| MSSP operator | Run many customer tenants from one console | Scoped to the tenants they are assigned |

### Screens

| Screen | What it shows | Why it matters |
| --- | --- | --- |
| Overview | Open incidents by severity, fleet health, agents silent or out of date, top ATT&CK techniques this week | Answers "are we OK right now" in one glance |
| Fleet | Every device with OS, agent version, policy, last heartbeat, sensor health and dropped event counts | A silent or tampered agent is itself an alert |
| Alerts | Flagged attacks with score, tier, ATT&CK technique, device, user and process, grouped into incidents | The daily work queue for analysts |
| Incident view | Timeline, process tree, files touched, network peers, identity events and the evidence behind each score | Lets an analyst decide in minutes, not hours |
| Containment | Proposed and active actions (process freeze, network isolation, account lock) with who proposed, who approved and when | Every action is signed and traceable |
| ATT&CK coverage | Heat map of techniques with a detection, a replayed test, or nothing | Shows where to build next and backs the whitepaper claims |
| Reports | Weekly posture, incident summaries, compliance evidence packs, scheduled email, PDF and CSV export, SIEM forwarding | What leadership and auditors read |
| Rules and policy | Sigma style rules, thresholds, exemptions, staged rollout of policy changes | Changes go through review like code |
| Verdicts and learning | Analyst marks each alert true positive, false positive or benign, with a reason; shows proposed rule and model changes waiting for approval | This is how the system learns from its own fleet |
| Settings | SSO, roles, tenants, API keys, integrations (Slack, Teams, email, ticketing, SIEM) | Fits into how the customer already works |

### Architecture

The dashboard reuses the stack Aegis already has: React and TypeScript, the same component approach as today's local dashboard in the repo. It talks only to the public backend API, the same API that customers and integrations use, so nothing the dashboard does is hidden from automation or audit. Live updates arrive over a server push channel; heavy queries go to ClickHouse through the API with per tenant limits. Containment approval asks for a hardware security key (WebAuthn) in the browser, and the signed approval travels to the agent, which checks it before acting.

### Hosting

- **SaaS:** Aegis runs the dashboard and backend; customers sign in with their own identity provider.
- **Self hosted or on prem:** the dashboard ships as a container in the same Helm chart as the backend, served behind the customer's own load balancer and SSO.
- **Air gapped:** the same container, with maps, fonts and help pages bundled so nothing calls out to the internet.

The local dashboard inside each agent stays as a break glass view for a single machine when the central backend is unreachable.

## Identity, access and the chain of trust

An enterprise security tool is a prime target, so the people and machines that control it need stronger checks than the systems it protects.

### People

- **Single sign on:** SAML 2.0 and OpenID Connect against Entra ID, Okta, Google Workspace or any standard provider. SCIM keeps users and groups in sync and removes leavers automatically.
- **Roles:** the five roles in the dashboard section, plus custom roles built from fine grained permissions. Tenant scoping sits under every role.
- **Two person rule:** isolating more than a set number of devices, disabling a rule, or changing who can approve containment needs a second approver.
- **Phishing resistant sign in:** WebAuthn hardware keys or passkeys are required for any role that can approve containment or change policy.
- **Audit log:** every sign in, view of sensitive data, policy change and approval is written to an append only log that operators cannot edit, exportable for auditors.

### Machines

- **Enrolment:** each agent enrols with a one time token, then receives its own device certificate. The private key lives in the TPM, Secure Enclave or kernel keyring where the platform allows.
- **Mutual TLS:** agents and backend prove identity to each other on every connection; a stolen enrolment token alone gets an attacker nothing after first use.
- **Signed policy and updates:** policy bundles, rule packs and agent binaries are signed by keys held in an HSM or cloud KMS. Agents refuse anything unsigned, older than what they run, or signed by a revoked key.
- **Signed containment:** the operator's approval is signed in the browser with their hardware key and checked again on the agent. A compromised backend cannot freeze or isolate machines on its own.
- **Key ceremony:** root keys are created offline, split between named custodians and used only to sign the online signing keys. This fixes the current design where the operator key is created on the protected machine.

### Post quantum readiness

Key exchange for agent connections moves to hybrid X25519 plus ML-KEM (FIPS 203), and signatures on updates and policy move to hybrid Ed25519 plus ML-DSA (FIPS 204), with SLH-DSA (FIPS 205) kept for long lived root keys. Hybrid means an attacker has to break both the classical and the post quantum scheme. Crypto choices sit behind one interface so they can be swapped without touching detection code.

## Deployment models, packaging and rollout

### Four ways to run it

| Model | Who runs the backend | Fits | What changes |
| --- | --- | --- | --- |
| SaaS | Aegis, in regions chosen per customer | Most companies, fastest start | Data residency choice per tenant; customer keys optional |
| Self hosted in the customer's cloud | Customer, on their Kubernetes (EKS, AKS, GKE) | Banks, fintech, anyone who wants data in their account | Helm chart or Terraform module; customer owns keys and storage |
| On prem | Customer, on their own servers | Regulated firms, government, data centres | Same Helm chart on any Kubernetes, or a single node appliance image for small sites |
| Air gapped | Customer, with no internet link | Defence, critical infrastructure | Offline installer, signed update bundles carried in by media, offline threat intel packs |

All four run the same code. The difference is who holds the keys, where the data sits and how updates arrive. That keeps one product to test instead of four.

### Packaging

- **Linux:** .deb and .rpm packages with systemd units, plus a static build for older distributions.
- **Windows:** signed MSI for Intune, Group Policy or SCCM deployment.
- **macOS:** signed and notarised .pkg with a configuration profile for Jamf, Kandji or Intune that grants Endpoint Security and network permissions without user prompts.
- **Kubernetes:** Helm chart that runs the agent as a DaemonSet on every node.
- **Cloud images:** marketplace images and Terraform modules so new servers come up already protected.
- **Backend:** one Helm chart, container images signed with Sigstore, and a software bill of materials (SBOM) for every release.

### Rolling out and upgrading a fleet

1. **Enrol:** the admin creates an enrolment token per group in the dashboard and pushes the package through their existing tool.
2. **Observe first:** new agents start in detect only mode for a set learning period so baselines form before anything is contained.
3. **Rings:** upgrades and policy changes go to a canary ring (about 1 percent), then early adopters, then everyone. Each ring waits for health checks to pass.
4. **Automatic stop:** if crash rate, CPU use or dropped events rise in a ring, the rollout pauses and the dashboard shows why.
5. **Rollback:** agents keep the previous signed version and can return to it on command or on repeated failure.
6. **Compatibility:** the backend supports the current and the two previous agent versions, so customers are never forced into same day upgrades.

## The threat bar

Aegis should hold up against capable, persistent attackers, not only against someone with a laptop, a VPN and a few automated tools. No product is unbreakable, and any vendor that claims so is not being straight. The honest goal is that beating Aegis takes skill, time and money, that every attempt leaves evidence, and that one broken piece never hands over the whole fleet.

### Who we design against

| Attacker | Typical tools and access | Target for Aegis |
| --- | --- | --- |
| Opportunist | Public exploit kits, scanners, VPN, phishing kits | Stopped automatically, no analyst needed |
| Organised criminal group | Ransomware kits, stolen credentials, living off the land, bought access | Detected and contained within minutes, before encryption or exfiltration spreads |
| Malicious insider | Valid account, trusted device, knowledge of the network | Unusual behaviour flagged against their own baseline; high impact actions need a second person |
| Skilled persistent attacker | Custom tools, kernel level access, attempts to disable or blind the agent | Tampering is itself detected and reported off the machine; the backend and signing keys stay out of reach |

Nation state attackers with unlimited budgets are out of scope as a promise, but the same design choices raise their cost too.

### Design rules that make it hard to beat

1. **No single point of trust:** a stolen admin password, a hacked backend or one compromised agent each fail on their own. Containment needs a hardware signed approval; agents need signed policy; signing keys sit in HSMs.
2. **Tamper evidence:** each agent sends a heartbeat with a signed health report. Silence, dropped events or a stopped sensor raise an alert on the backend, so blinding an agent is loud.
3. **Self protection:** agent files, keys and processes are protected by the operating system (protected process on Windows, system extension rules on macOS, kernel lockdown and signed eBPF on Linux). Stopping the agent needs an uninstall token from the dashboard.
4. **Attestation:** devices report measured boot and TPM attestation where available, so the backend can tell a clean machine from one with a modified kernel.
5. **Defence in depth:** endpoint, network, identity and cloud signals are checked against each other. An attacker who hides from one sensor still shows up in another.
6. **Least privilege everywhere:** backend services run with only the permissions they need, behind network policies, with secrets from a vault rather than files.
7. **Supply chain integrity:** reproducible builds, signed artefacts, SBOMs and dependency scanning, so the tool cannot be poisoned on the way to customers.

### Proving it before each release

- **Replayed attack library:** every release runs the full library of recorded and simulated attacks (Atomic Red Team tests plus Aegis's own). Any drop in detection blocks the release.
- **Purple team exercises:** each quarter, attackers and defenders work side by side on new techniques and turn every miss into a rule or test.
- **External red team:** an independent team tries to break the agent, backend and dashboard before each major release, with findings fixed before ship.
- **Bug bounty:** opens once Release 2 ships, so outside researchers are rewarded for reporting instead of selling.

## Failover and recovery

The key design choice is that protection never depends on the backend being up. Each agent keeps detecting and containing on its own; the backend adds fleet view, correlation and reports.

### What happens when something fails

| What fails | What keeps working | What happens next | Recovery time target | Data loss target |
| --- | --- | --- | --- | --- |
| One backend server | Everything; load balancer moves traffic to the others | Kubernetes replaces the server automatically | Under 1 minute | None |
| Whole backend region (SaaS) | Agents keep protecting locally and queue events | Traffic moves to the standby region | Under 1 hour | Under 5 minutes of events |
| Message bus or database node | Replicas take over; agents buffer if needed | Failed node rebuilt from replicas | Under 5 minutes | None |
| Network link between agent and backend | Full local detection and containment, local dashboard | Agent buffers events on disk (default 72 hours, encrypted) and sends them on reconnect | Instant on reconnect | None within the buffer window |
| Agent process crash | Watchdog restarts it; the kernel parts keep blocking known bad actions | Crash reported with a signed report | Under 5 seconds | Events in memory at the time of crash |
| Bad agent update | Previous version kept on disk | Ring rollout pauses; agents roll back | Under 15 minutes for the affected ring | None |
| Signing key compromise | Agents keep the last good policy | Key revoked, new key issued from the offline root, fleet re signed | Under 24 hours | None |

Recovery time is how long until service is back. Data loss target is how much recent data could be lost in the worst case. These targets are for SaaS and should be adjusted for each self hosted customer, who can choose a single site (cheaper, slower recovery) or two sites (dearer, faster).

### Backups and drills

- Database snapshots every 15 minutes, full backups daily, copied to a separate account that the main account cannot delete (immutable storage).
- Event archive in object storage with versioning and object lock.
- A recovery drill each quarter restores the backend from backup into a clean environment and measures the real recovery time against the target.

## Compliance targets

These are the frameworks that enterprise buyers in Aegis's likely markets will ask about. Each one is a target to work toward, not a claim Aegis can make today.

| Framework | Why it matters | When to aim for it |
| --- | --- | --- |
| SOC 2 Type II | The first question most enterprise buyers ask about a SaaS security vendor | Type I during Release 2, Type II about 6 to 12 months later |
| ISO/IEC 27001 | Expected by buyers in Europe, Africa and the Middle East | Release 3 |
| GDPR and Nigeria Data Protection Act 2023 | Aegis processes user names, devices and activity, which is personal data | From Release 1: data processing agreement, retention limits, residency choice |
| PCI DSS | Fintech and payment customers need evidence that their own controls are covered | Map Aegis features to PCI controls in Release 2 |
| CIS Controls and NIST CSF 2.0 | A shared language for customers to show what Aegis covers | Coverage map in the Reports screen from Release 2 |
| FedRAMP or national equivalents | Only for government sales | Decide later; the air gapped model is the starting point |

The Reports screen should produce evidence packs for each framework the customer picks, so audits draw on data Aegis already holds.

## Release timeline

&#91;embedded content: release plan · 3 releases, 3 gates\]

Each release only ships once its gate is passed. The next section lists what each milestone adds and how it measures against the threat bar.

## What each release adds

This section is the core of the future whitepaper: for each release, what is added, what it means for the customer, how it measures against the threat bar and what must be proven before it ships. Version numbers follow semantic versioning, so a jump in the first number means a release customers should plan for.

### Release 1, Fleet preview (v0.2 to v1.0, about 6 months)

| Milestone | What gets added | What the customer gets |
| --- | --- | --- |
| v0.2 Hardening | The ten fixes from the review doc: exemptions by full path and signature, flagging of common ports, freezing with cgroups instead of SIGSTOP, full process tree tracking, user and container on every event, alerts on dropped events, operator key off the protected machine, signed baseline | A single agent that is much harder to evade or switch off |
| v0.5 Telemetry | eBPF sensors, event schema v2, signed heartbeat and health reports, encrypted local buffer | Complete, trustworthy data from each machine |
| v0.8 Backend | Agent gateway with mutual TLS, message bus, ClickHouse and PostgreSQL, enrolment tokens, signed policy bundles | Many machines feeding one place |
| v1.0 Fleet preview | Dashboard (overview, fleet, alerts, incident view, containment, ATT&CK coverage), hardware signed containment, Kubernetes DaemonSet, ring upgrades and rollback, self hosted Helm install | A working fleet product for early customers on Linux and Kubernetes |

**Threat bar check:** stops opportunists and detects organised criminal activity on Linux. Tampering with the agent becomes visible on the backend.

**Gate to ship:** full replayed attack library passes, first external penetration test of agent and backend with all high findings fixed, recovery drill meets the targets in the failover table.

### Release 2, Enterprise (v1.x to v2.0, about 12 months)

| Milestone | What gets added | What the customer gets |
| --- | --- | --- |
| v1.3 Windows | Windows agent with signed minifilter, ETW and WFP; signed MSI | Protection for the laptops and servers most companies run |
| v1.5 Identity | SSO, SCIM, roles, two person rule, audit log, Entra ID and Okta sign in logs for impersonation detection | Fits enterprise access rules; catches stolen accounts |
| v1.7 Tenancy and reports | Multi tenancy for MSSPs, reports and evidence packs, scheduled exports, SIEM and ticketing integrations | Leadership and auditors get what they need without extra tools |
| v2.0 Enterprise | Managed SaaS edition, hybrid post quantum key exchange for agent links, bug bounty opens, SOC 2 Type I | Can be bought by a regulated enterprise |

**Threat bar check:** holds against organised criminal groups and malicious insiders across Linux, Windows and identity. A stolen admin password alone cannot contain or release machines.

**Gate to ship:** external red team exercise against agent, backend and dashboard; purple team results for every new technique; SOC 2 Type I report issued.

### Release 3, Platform (v2.x to v3.0, about 18 to 24 months)

| Milestone | What gets added | What the customer gets |
| --- | --- | --- |
| v2.3 macOS | Endpoint Security agent, Network Extension, notarised package and MDM profile | Whole fleet covered on every major desktop and server OS |
| v2.5 Cloud | CloudTrail, Azure Activity Log, Google Cloud Audit Logs and Google Workspace sources; attack paths that cross cloud and endpoint | Sees attacks that never touch a laptop |
| v2.7 Learning | Self improving security loop (next section): verdict driven model training, rule and patch proposals as pull requests | Detection gets better each month from the customer's own fleet |
| v3.0 Platform | Air gapped edition, TPM and measured boot attestation, post quantum signatures on updates, SOC 2 Type II and ISO 27001 | Fit for critical infrastructure, government and the most demanding buyers |

**Threat bar check:** designed to hold against skilled persistent attackers: kernel level tampering is detected off the machine, compromised devices are spotted by attestation, and no single component can be turned against the fleet.

**Gate to ship:** second external red team focused on the learning loop and attestation, poisoning tests on the training pipeline, full disaster recovery drill on the air gapped edition.

## Self improving security: the learning model

Azeez asked for a self hosted model that learns from attacks on the system and from public sources such as Trivy, and improves the code. This is a strong idea if it is built as an assistant that proposes changes, with tests and a human deciding what ships. It is a dangerous idea if the model can change the product on its own.

### What it learns from

| Source | What it provides |
| --- | --- |
| The fleet itself | Alerts, incidents and every analyst verdict (true positive, false positive, benign), plus attacks replayed in the lab |
| Trivy's vulnerability database | Advisories gathered from NVD, GitHub and Linux distributions, used to scan Aegis's own code and containers and customer hosts |
| NVD and OSV | Vulnerability records for operating systems and open source packages |
| CISA Known Exploited Vulnerabilities and EPSS | Which vulnerabilities are being exploited now, and how likely exploitation is, so the model ranks what matters |
| MITRE ATT&CK releases and Sigma rules | New attack techniques and community detection rules to compare against Aegis coverage |

Public feeds are pulled on a schedule, checked against their publisher's signature or checksum where offered, and pinned by version, so a tampered feed can be spotted and rolled back.

### What it does

The model runs inside the customer's own environment (or Aegis's, for SaaS) on open weight models served on the customer's GPUs. Customer data never leaves their deployment for training unless they opt in. It has three jobs:

1. **Tune detection:** retrains the scoring models and suggests new thresholds from verdict labelled data.
2. **Write detection content:** drafts new rules when a new ATT&CK technique, a missed attack or a new exploited vulnerability appears.
3. **Propose code fixes:** drafts patches for vulnerable dependencies found by Trivy and OSV, and fixes for defects found by tests or red team findings.

### How a change reaches production

1. The model opens a pull request with the change and its reasoning. It cannot merge, sign or deploy.
2. Automated checks run: unit tests, the full replayed attack library, a false positive replay against a large set of normal activity, a performance budget and security scanners.
3. A named engineer reviews and approves. Changes to agent code, crypto, or anything that lowers detection or adds an exemption need two approvers.
4. The approved change is built, signed with the release keys and shipped through the same canary rings as any other update, with automatic rollback.

### Protection against poisoned learning

- **Provenance:** every training example records where it came from; data from a device under active investigation is held out until the incident closes.
- **Trusted labels only:** labels come from analyst verdicts, weighted by reviewer track record, never from what an attacker's own activity implies.
- **Gold test set:** a human curated set of attacks the model must always catch; any regression blocks the change.
- **Influence limits:** no single device, user or tenant can move a model more than a set amount.
- **Outlier checks:** unusual bursts of training data, or labels that disagree with the gold set, are flagged for review.
- **Isolation:** the training environment has no route to signing keys, production systems or customer secrets.

### Why it must not change its own code unreviewed

- **Attackers would steer it:** an attacker who learns how the model learns can feed it crafted activity until it teaches itself to ignore their attack. Review and the gold test set break that loop.
- **One mistake reaches every machine:** a bad change shipped automatically lands on the whole fleet at once, and a security tool that misbehaves can take down the systems it protects.
- **Trust needs a chain:** customers and auditors trust Aegis because every release is reviewed and signed. Code that rewrites itself has no one who can vouch for it.
- **Models make plausible mistakes:** generated code can look right and still be wrong in subtle ways, which is exactly what attackers look for.
- **Compliance:** SOC 2, ISO 27001 and PCI DSS all expect changes to production to be approved and traceable.

The result is still fast: most proposals can be tested and reviewed within a day, so the system improves continuously while a person stays accountable for what ships.

## Changelog and version history

A public record of how Aegis changes builds trust with buyers and gives the whitepaper a living history.

- **Where it lives:** CHANGELOG.md in the repo (it exists today), a Changelog page on the project website and a "What's new" panel in the dashboard, all generated from the same source.
- **Format:** each version lists Added, Changed, Fixed, Security, Detection coverage (techniques gained or lost) and Known issues, with the release date and a link to signed release notes and the SBOM.
- **Two version tracks:** the agent and backend follow semantic versioning (v1.4.2); detection content ships more often with dated versions (2027.03.1), so new rules do not wait for a code release.
- **Whitepaper versions:** the whitepaper itself carries a version and a change history, so readers know which release it describes.

### Version history so far and planned

| Version | Status | Headline |
| --- | --- | --- |
| v0.1.0 | Released | Linux agent: ransomware and beacon detection, process freezing, network isolation, local dashboard |
| v0.2 | Planned | Hardening fixes from the review doc |
| v0.5 | Planned | eBPF telemetry and event schema v2 |
| v0.8 | Planned | Central backend and enrolment |
| v1.0 | Planned | Fleet preview |
| v2.0 | Planned | Enterprise: Windows, SSO, tenancy, SaaS |
| v3.0 | Planned | Platform: macOS, cloud, learning loop, air gapped |

## Decisions needed

1. **Team and funding:** the timelines assume five to eight engineers; with fewer, Release 1 is the realistic first goal.
2. **License:** open source core with a paid enterprise edition, or fully commercial. This affects community rules, bug bounty and sales.
3. **First market:** which customers come first (for example Nigerian fintech and payments) decides which compliance targets and integrations move up.
4. **Self hosted or SaaS first:** this plan ships self hosted first because it needs less operations staff; SaaS first would speed up sales but needs on call coverage from day one.
5. **Windows approach:** a signed kernel driver gives stronger protection but takes longer through Microsoft's program; user mode first is faster but easier to evade.
6. **GPU budget for the learning model:** running it on customer hardware needs GPUs; a smaller model or a shared Aegis hosted option are the alternatives.

## Sources

- Project Aegis repository: https://github.com/Aajibolah/project-aegis
- Aegis review doc
- MITRE ATT&CK: https://attack.mitre.org
- NIST post quantum standards FIPS 203, 204 and 205: https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards
- NIST SP 800-207 Zero Trust Architecture: https://csrc.nist.gov/pubs/sp/800/207/final
- Atomic Red Team: https://github.com/redcanaryco/atomic-red-team
- Sigma rules: https://github.com/SigmaHQ/sigma
- Trivy: https://github.com/aquasecurity/trivy
- OSV: https://osv.dev
- NVD: https://nvd.nist.gov
- CISA Known Exploited Vulnerabilities: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- EPSS: https://www.first.org/epss/
