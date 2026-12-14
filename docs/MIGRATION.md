# Moving from 0.1.0 to 0.2.0

Version 0.2.0 carries out Phase A of the [capability review](planning/capability-review-and-security-roadmap.md). Most changes need nothing from you. Five need a look.

## 1. Operator keys are made off the protected machine

`aegisd init` no longer makes secret keys by default, because a secret key on the machine it protects lets an intruder with root sign their own unlock.

New installs:

```bash
# on your own computer, not the protected machine
aegisd keygen --out ~/aegis-keys
# copy only the two .pub files to the protected machine, then on it
sudo ./scripts/install.sh --operator-pub operator.pub --recovery-pub recovery.pub --watch /home
```

Existing installs keep working: their state directory already holds `operator.pub`. If 0.1.0 left `operator.key` and `recovery.key` in `/root/aegis-keys` on the protected machine, move them to your own computer and delete them there. To start over with new keys, run `aegisd keygen` elsewhere and replace `/var/lib/aegis/operator.pub` and `recovery.pub` with the new public files.

`--generate-keys-here` keeps the old behaviour for demos and tests.

## 2. Exemptions name full paths

0.1.0 skipped any program whose file name matched the list, so `/tmp/sshd` was skipped like the real one. The `exempt_processes` key is now refused with a message. Write each exemption as a full path, optionally pinned to a hash:

```toml
[[exempt]]
path = "/usr/sbin/sshd"

[[exempt]]
path = "/opt/backup/agent"
sha256 = "<64 lowercase hex characters from sha256sum>"
```

An exemption is honoured only while the file and every directory above it are owned by root and not writable by group or others, so nobody else can swap the program out. With a hash, a changed file loses its exemption until you update the hash.

If you never edited `/etc/aegis/rules.toml`, replace it with `policy/default-rules.toml`. If you did, change your `exempt_processes` list to `[[exempt]]` entries.

## 3. Tier names

| 0.1.0 | 0.2.0 | What it does |
|---|---|---|
| `shadow_quarantine` | `alert` | Alerts, or blocks new connections with `--tier1-block-network` |
| `transport_wrap` | `network_block` | Blocks new outbound connections from the process tree |
| `lockdown` | `suspend` | Freezes the process tree |

Saved incidents and recorded events with the old names still load. Scripts that read the API's `tier` field need the new names.

## 4. The baseline is learned again

0.2.0 measures beacons and file contents differently, so a baseline saved by 0.1.0 no longer fits. It is discarded at the first start with a warning, and the daemon warms up again. Nothing is contained during warm up, so plan the upgrade for a time when dry run or a short gap is acceptable.

## 5. Suspension uses the cgroup freezer

On systems with cgroup v2 (unified or hybrid), a suspended process tree is frozen with `cgroup.freeze` instead of SIGSTOP, so another process sending SIGCONT cannot resume it. Each anomalous process is moved into a group of its own (`aegis-q-<pid>-<start>`) at its first anomalous event, below the cgroup it came from, so a child that detaches by double forking is still contained.

Without cgroup v2, suspension falls back to SIGSTOP and the daemon says so at startup. Processes suspended by 0.1.0 with SIGSTOP are still released normally by a signed token.

To check a process: `grep -x 'frozen 1' /sys/fs/cgroup/<its cgroup>/cgroup.events`, or on hybrid systems under `/sys/fs/cgroup/unified/`.

## Also new

- Incidents record the user id, login session, cgroup and container id of the process.
- An incident of kind `sensor_blind` opens when the sensors drop `dropped_events_alert` events (default 100) within a minute, because activity in that time was never scored.
- `aegisd check` exits 0 when the daemon is healthy and 2 when the engine has stalled, the sensors are dropping events or the daemon cannot be reached. Point your monitoring at it.
- New rules: `beacon_history_ms` (default 30 minutes) and `dropped_events_alert` (default 100).
