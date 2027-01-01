# Changelog

Each version lists what it released. Pre-releases are marked on the [releases page](https://github.com/Aajibolah/project-aegis/releases).

## 0.8.0 (2027-01-01)

- Version 0.8.0: `aegisd explain` and a new landing page animation. The changes are listed below. The daemon is unchanged from 0.7.0. No macOS download.

### Website

- The landing page has an animation under the hero that follows events through five stages: watch, learn, score, decide and contain. It can be paused, and stays still for visitors who ask for reduced motion.

### Incident explainer

- `aegisd explain [ID]` describes an incident in plain words. The summary is written by Aegis itself; with `--model` it also asks a model running on this machine (Ollama, or llama.cpp and LM Studio with `--style openai`). The model address must be local, the model only returns text, and incident text is cleaned and fenced as untrusted before it is read.

### Tests

- The `aegisd explain` test's stand-in model server reads the whole request and waits for the client to hang up, so the test no longer fails at random on macOS. `aegisd` itself is unchanged.

## 0.7.0 (2026-12-17)

- Version 0.7.0: fleet single sign-on (OIDC) and the per-program TLS allow list. The changes are listed below. No macOS download.

### TLS allow list

- **Per-program TLS allow list.** `tls_learn = true` remembers which JA4 fingerprints each program uses, in a signed `tls-allowed.json`; afterwards a remembered program using a new one opens an alert. `aegisd tls list | allow | forget | export | import` read and save the list. Programs not in the list are not judged. Certificates are not read: TLS 1.3 encrypts them.

### fleet single sign-on

- **OpenID Connect sign-in** for the fleet server: `[oidc]` in `fleet.toml`, authorization code flow with PKCE, state and nonce; the ID token comes straight from the provider's token endpoint over TLS and its claims are checked. Listed `[[user]]`s only; HttpOnly session cookie; changes from a cookie need an `X-Aegis-Fleet` header. Sign-ins and refusals are audited. Tested against a stand-in provider, not a live one.

## 0.6.0 (2026-12-17)

- Version 0.6.0: TLS client fingerprints (JA4) and LVM snapshots. The changes are listed below. No macOS download.

### LVM snapshots

- `snapshot_volumes` also takes `lvm:group/volume`: a read-only LVM snapshot, a tenth of the volume's size unless it is thin. Tested on a real kernel in CI.

### TLS client fingerprints

- **JA4 fingerprinting.** With `tls_log` or `tls_blocklist` set, the Linux daemon (root) reads the ClientHello of outgoing TLS connections, puts it together when it spans packets, and opens an alert-only incident when its JA4 is listed, naming the program when the connection is still open. Matches the example in the JA4 specification. QUIC is not read.

## 0.5.0 (2026-12-16)

- Version 0.5.0: risky command and SSH password-guessing signs, fleet web page, volume snapshots at containment, opt-in telemetry, and documentation updates. The changes are listed below. No macOS download.

### snapshots at containment

- **Volume snapshots.** With `snapshot_volumes` set (`btrfs:/path` or `zfs:pool/dataset`), enforce mode takes a read-only snapshot when it blocks or suspends a program, at most once per volume every ten minutes, and records it in the audit log. Aegis never deletes snapshots. Off by default. The btrfs path is tested on a real kernel in CI; ZFS is not.

### SSH password guessing, docs menu, roadmap rewrite

- **SSH password guessing.** On Linux the daemon follows sshd's log and opens an incident after `ssh_fail_burst` (default 10) failed logins from one address in a minute, and raises it if that address then gets in. Alert only. The simulator has an **SSH password guessing** button.
- **Website.** A menu button replaces the sideways page list in the docs on small screens. The roadmap page and timeline are rewritten.

### fleet web page

- **Fleet web page.** The fleet server now serves a page at `/`: machines with online or quiet state, policy version and alert counts, a filterable alert list, and (for admins) publishing a signed `policy.json`. Sign in with a viewer or admin token (kept in the tab only) or through the SSO proxy. Plain files, no build step; alert text is shown as text only and a strict content policy blocks anything but the server's own script and style. New `GET /fleet/whoami`. Policy signing stays offline.

### risky command lines

- **Risky commands.** On Linux the daemon now hears when a program starts (kernel process connector with root, a 100 ms `/proc` scan without) and raises an alert for a short list of known commands: deleting snapshots (`lvremove`, `zfs destroy`, `btrfs subvolume delete`, `snapper delete`), adding accounts (`useradd`, `usermod -aG sudo`) and enabling services (`systemctl enable`). New event type `exec`, kept short and with password-like arguments hidden. Alert only; `command_watch = false` turns it off. The dashboard simulator has a **Risky command run** button.

### opt-in telemetry

- **Telemetry**, off by default. Set `[telemetry] enabled = true` and an `endpoint` (your own collector) in the rules; the daemon then posts counters every `interval_hours` (default 24). The message has the version, platform, mode, uptime, event total and incident counts by tier, and nothing else. `aegisd telemetry show` prints it, and `GET /api/telemetry` shows the live one. Signed policy cannot turn it on or off.

### Windows detection agent, macOS unverified

- On Windows and macOS `aegisd daemon --watch FOLDER` now runs, using the system's file change notifications (`notify`). Events carry real entropy, magic-number and rename information, and feed the same scoring, decoys, alerts and fleet reporting. They cannot name the program, so everything is attributed to "host activity"; nothing can be contained, so it is dry run only. Tested on Windows with real file changes.
- Decoys are now planted before the sensors start, so the daemon's own writes are never counted.

## 0.4.0 (2026-12-15)

- Version 0.4.0: warning signs, network watch, alerts, audit log, hardware keys, second opinion, test harness, fleet server and signed policy, the Windows and macOS detection agent, and attested builds. The changes are listed below. Opt-in telemetry moved to 0.5.0.

### fleet server and signed policy

- **Signed policy.** `aegisd policy-sign` signs a rules file with the operator key. Agents check the signature, the rules and a rising version, then apply it; the machine's own `[notify]` section is never replaced. The one in force is saved as `applied-policy.json` and checked again at start.
- **Fleet server.** `aegisd fleet init|serve|status|publish`. Agents report alerts and check in once a minute (`notify.fleet_url`, `fleet_token`). It holds no signing key, so a hacked server cannot change what agents do. Roles: agent, viewer, admin; sign-in by token or by an SSO proxy header trusted only from loopback. No web page yet, no built-in OIDC, plain HTTP behind a TLS proxy.

### hardware keys, second opinion and the test harness

- **Hardware keys.** A YubiKey or other OpenSSH key can sign unlock and approval tokens: `aegisd ssh-key add`, `sign-unlock --ssh-key`, `sign-exempt --ssh-key`. Aegis verifies the OpenSSH signature itself (`ssh-ed25519` and `sk-ssh-ed25519@openssh.com`, touch required), under separate names for unlock and approval. Tested with real OpenSSH signatures; the hardware key path is built from the specification and not yet tried on a physical key.
- **Second opinion.** A random forest (in `aegis-ml`) trained by `aegis-bench train` is built in. When an already risky event gets 90 percent or more from it, Aegis raises an alert and logs `second_opinion`. It never lowers a score or contains alone. `second_opinion = false` turns it off.
- **Test harness.** New crate `aegis-bench`: `run` plays eleven attack imitations over many seeds and reports caught, contained, events to detect and false alarms; CI runs it with `--check`. Results are in `docs/BENCHMARKS.md`, with their limits.

### signed releases and a parts list

- Release builds now get a GitHub build-provenance attestation (`gh attestation verify`) and an SPDX parts list (`aegisd-sbom.spdx.json`), both covered by `SHA256SUMS`. New docs page "Verifying a download". Package repositories and an outside audit are not done; the page says so.

### network watch

- **Egress lists.** `[[egress]]` in the rules names where a program may connect. A connection outside the list raises the program to the network-block tier at once and is logged as `egress_violation`.
- **DNS watch** (`aegisd daemon --dns`, Linux, root). Questions are read from the wire with a packet socket. Many different names under one domain in a minute, or runs of long random-looking names, open one machine-level "dns" incident. It cannot name the program. `dns_burst` in the rules sets the limit; 0 turns it off.
- Simulator scenarios and dashboard buttons for both.

### alerts, audit log and restore

- **Alerts that reach people.** A `[notify]` section in the rules sends incidents to webhooks (JSON, or Slack/Mattermost/Teams/Discord text), to syslog over UDP (RFC 5424, CEF or JSON) and by plain SMTP. A separate thread sends; failures are retried and logged. One message per new incident or higher tier. `aegisd notify-test --rules FILE` sends a test.
- **Tamper-evident audit log.** `audit.log` in the state folder, each line checksummed (HMAC-SHA256) with the one before it. `aegisd audit verify [--expect-last CHECKSUM]` and `audit show`. A broken log is kept aside and a new chain starts.
- **One-click restore.** `GET /api/incidents/{id}/vault` and `POST /api/incidents/{id}/restore` copy the guard's saved files to `restored/<id>` in the state folder; the dashboard shows a button.

### warning signs

- **Decoy files** (`--decoys`, `aegisd decoys list|remove`). Believable bait files are planted in the watched folders; a program that changes one is suspended at once, even while the baseline is still being learned. Real files are never overwritten.
- **Process lineage.** The parent program is recorded with each process; a browser, office program or PDF reader that starts a shell, interpreter or downloader raises an alert floor.
- **Backup tampering.** Deleting or rewriting files in backup folders raises an alert; five in a minute reach suspend level.
- **Persistence.** New cron jobs, systemd units, shell start-up files, SSH keys and similar, written by a program not in `persistence_trusted`, raise an alert. Those places are now watched automatically.
- Signs are written in the incident log and in the API record (`signals`). New simulator scenarios and dashboard buttons for each; new rules `decoys`, `decoy_folders`, `backup_paths`, `lineage*`, `persistence_*`; new docs page "Warning signs".

## 0.3.0 (2026-12-15)

*The documentation site*

- Version 0.3.0: the inline guard, the vault and signed saved state (listed below), released.
- Added a documentation section to the website: getting started, how it works, algorithms and decision rules, dashboard, containment, false alarms, configuration, commands, keys and security, HTTP API, troubleshooting and roadmap. It is written as markdown in `web/src/docs` and shows the current version number automatically.
- Added a list of ideas under consideration to `docs/ROADMAP.md`, and brought the README's known limits up to date.

### inline guard, vault and signed state

- **Inline guard** (`aegisd daemon --enforce --guard --watch DIR`, Linux, root). A second fanotify group with permission events is asked before each file open under the watched folders. A process Aegis has flagged is copied from at its first anomalous event and refused once suspended, so the write is stopped rather than reacted to. Programs that are not flagged are answered at once; the daemon's own opens are always allowed; a copy that takes over two seconds is abandoned and the open let through; and if the daemon dies the kernel allows what is waiting. It costs a short wait on every open in the watched folders, so it is opt-in. It is not eBPF; `docs/EBPF.md` still describes that as future work.
- **Vault.** The copies live in `/var/lib/aegis/vault`, one folder per flagged program, once per file, with a 256 MiB per file limit, a 2 GiB budget and a 7 day retention (all in the rules file). `aegisd vault list`, `vault restore --incident-id ID [--to DIR]` and `vault purge` put back what a program damaged. Files the program changed before its first flagged event are not covered.
- **Signed saved state.** The baseline and the program approvals are saved with an HMAC-SHA256 checksum. If one fails the check at startup it is discarded and an "integrity" incident is opened until an operator acknowledges it with a signed token. The key comes from a systemd credential named `baseline.key` when there is one (seal it to the TPM with `packaging/aegisd-tpm.conf`), otherwise a root-only file in the state folder. Files from 0.2.x without a checksum are accepted once and signed.

## 0.2.1 (2026-12-15)

- Added `exempt_folders` to the rules: file activity inside narrow folders (at least two levels deep, whole names only) is ignored. A rename out of such a folder is still watched.
- `main` now requires the Rust (Linux, Windows) and Linux enforcement checks as well as the web check.
- Released 0.2.1 with the Approve program button.

### approve a program from an incident

- Added an **Approve program** button to each incident in the dashboard, for false alarms that should not come back. Aegis stops watching that program, pinned to the SHA-256 of the file as it is when approved, so a changed file is watched again.
- It needs a token signed with the operator key (`aegisd sign-exempt`), made with a separate signing purpose, so a release token cannot approve a program and the other way round. The dashboard token alone cannot approve anything.
- Refused: shells and scripting languages (python, perl, node, bash, cmd, powershell and similar), which would exempt every script they run, and files that a normal user could replace.
- Approvals are saved in `approvals.json` and survive restarts. An "Approved programs" list shows them, and **Watch again** withdraws one with the dashboard token alone, because that only makes Aegis stricter.
- New API: `POST /api/incidents/{id}/approve`, `GET /api/exemptions`, `POST /api/exemptions/revoke`.

### 2026-12-14 15:25

- Updated the landing page for version 0.2.0: download links, install steps with keys made off the machine, full-path exemptions and key handling in the safeguards, roadmap and FAQ.

### 2026-12-14 15:10

- Added the version 0.2.0 release notes.

### Phase A imported

- Imported the version 0.2.0 work (Phase A) from the Duet bundle as a reviewed pull request.
- Fixed the exempt path check, which rejected Unix paths on Windows and made the default rules fail to load there.
- Removed links to private pages from the planning documents.

## 0.2.0 (2026-12-13)

Phase A of the capability review. See `docs/MIGRATION.md` before upgrading.

- Exemptions now name full paths, are honoured only for root owned files that nobody else can replace, and can be pinned to a SHA-256. A copy of a system service under another path is no longer skipped.
- Beacons on common ports such as 443 are judged too, using regularity and repetition over a 30 minute history per destination, grouped by host and by network so rotating addresses and ports still add up.
- File contents are sampled at up to eight places, not only the first 64 KB, and a file whose bytes no longer match its type (a `.pdf` that is not a PDF) counts as destroyed.
- Suspension uses the cgroup v2 freezer, which SIGCONT cannot undo. A process gets a cgroup of its own at its first anomalous event, so children that detach by double forking are contained with it. Leftover groups are removed at startup.
- Network blocking now works on hybrid cgroup systems (cgroup v2 at `/sys/fs/cgroup/unified`).
- Incidents record user id, login session, cgroup and container id.
- Dropped sensor events open a `sensor_blind` incident; `aegisd check` reports a stalled engine or dropped events for monitoring.
- Operator keys are made off the protected machine with `aegisd keygen`; `init` and the installer take the public keys. `--generate-keys-here` keeps the old behaviour for trials.
- Tiers renamed to alert, network block and suspend. Old names still load.
- A baseline saved by 0.1.0 is discarded and learned again, because the features changed.
- Added three simulator scenarios (intermittent encryption, HTTPS beacon, masquerading service), kernel tests for the freezer, SIGCONT and double fork escape, and stronger end to end checks.
- Added `docs/MIGRATION.md`, `docs/ARCHITECTURE.md`, `docs/EBPF.md` and the planning documents in `docs/planning/`.

## 0.1.0 (2026-12-05)

### 2026-12-05 23:10

- The release workflow now installs each Linux archive on a clean machine before drafting a pre-release.
- Added `v0.1.0` release notes, a download link on the landing page and in the README.

### 2026-12-05 22:50

- Fixed the installer: changing the watch list on reinstall would have switched enforcement on. Added install tests for it.

### 2026-12-05 22:40

- Added `scripts/install.sh` to install and remove the systemd service, in dry run by default.
- Fixed the systemd unit: `ProtectSystem` gave the daemon a private mount namespace, which would hide other processes' writes.
- Added a CI test that installs the service, checks it observes without acting, and removes it.

### 2026-12-05 22:30

- Added Linux rename and delete monitoring through a second fanotify group (kernel 5.17 or later).
- Changed the risk rule: deleting files alone never leads to containment; disguising documents by renaming them does.
- Added a rename-sweep simulation, kernel tests and end-to-end cases for renaming and bulk deletion.
- Added `docs/ROADMAP.md` and updated the landing page roadmap.

### 2026-12-05 01:14

- Added project scope and specification review (`docs/SCOPE.md`).
- Added landing page with interactive workflow walkthrough (`web/`).
- Added README, licenses, contribution and security policies.
- Added CI and a manual GitHub Pages deploy workflow.

### 2026-12-05 05:51

- Built the daemon: feature extraction, rewritten anomaly detectors, per-process policy engine, signed unlock, manual crash-safe file sealing.
- Added Linux sensors (fanotify, /proc/net) and containment (process suspension, nftables connection blocking).
- Added simulate and replay modes, the loopback API and the `aegisd` command line.
- Added the React dashboard, embedded in the binary.
- Added Linux enforcement tests, multi-OS CI, a tag release workflow and a systemd unit.
- Updated the landing page, README and scope to match what is built.
