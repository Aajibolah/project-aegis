# Configuration

Aegis works without any settings. To change them, copy [`policy/default-rules.toml`](https://github.com/Aajibolah/project-aegis/blob/main/policy/default-rules.toml) to `/etc/aegis/rules.toml`, edit it, and restart: `sudo systemctl restart aegisd`. A mistake in the file stops the daemon from starting, with a message saying what is wrong, rather than running with the wrong rules.

## Rules file

All settings are optional. Unknown names are errors, so a typo is caught.

| Setting | Default | What it does |
|---|---|---|
| `benign_below` | 0.35 | Scores below this are normal, and are learned from. |
| `tier1_at` | 0.50 | Score for the alert tier. Also the point where a score counts toward the streak. |
| `tier2_at` | 0.75 | Score for the network-block tier. |
| `tier3_at` | 0.90 | Score for the suspend tier. |
| `streak_threshold` | 3 | How many anomalous events in a row a program needs before it is contained. |
| `warmup_events` | 2000 | Normal events each detector learns before it may trigger anything (never fewer than 500). |
| `window_ms` | 10000 | Length of the file-activity window per program (at least 1000). |
| `beacon_history_ms` | 1800000 | How long connection times are kept for beacon detection, 30 minutes. Longer finds slower beacons and uses more memory. At most 24 hours. |
| `dropped_events_alert` | 100 | Dropped events per minute that open a "sensors dropped events" incident. |
| `exempt` | the system services | Programs never scored, each as a `[[exempt]]` table with `path` and optional `sha256`. See [false alarms](#/docs/false-alarms). |
| `exempt_folders` | none | Folders whose file activity is ignored. At least two levels deep. |
| `vault_max_file_mb` | 256 | Largest file the guard copies to the vault. |
| `vault_budget_mb` | 2048 | Size of the whole vault. |
| `vault_keep_days` | 7 | How long a program's copies are kept. |

The thresholds must satisfy `0 < benign_below ≤ tier1_at < tier2_at < tier3_at ≤ 1`.

**Changing thresholds is a trade.** Lower `tier1_at` and the streak threshold catch attacks sooner and cause more false alarms. Change one setting at a time, and run in dry run first. You can replay recorded events against new rules with `aegisd replay --rules new.toml events.jsonl`.

The old `exempt_processes` setting from version 0.1.0 is refused with an explanation, because it matched file names only.

## Service options

The service reads `/etc/aegis/aegisd.env`:

```text
AEGIS_OPTS="--watch /home --watch /srv"
```

| Option | Meaning |
|---|---|
| `--watch DIR` | A folder to monitor for file activity. Repeat for more. Without any, only the network is watched. |
| `--enforce` | Act. Without it, Aegis only records what it would do. |
| `--guard` | Turn on the [inline guard](#/docs/containment). Needs `--enforce`. |
| `--tier1-block-network` | Block new connections at the alert tier too. |
| `--rules FILE` | The rules file. The service passes `/etc/aegis/rules.toml`. |
| `--listen ADDR` | Where the dashboard listens. Only loopback addresses are accepted. Default `127.0.0.1:7878`. |
| `--state-dir DIR` | Where state is kept (`AEGIS_STATE_DIR`). Default `/var/lib/aegis`. |

Upgrading or reinstalling keeps your choice of `--enforce` and your watch list.

## Files in the state folder

| File | Purpose |
|---|---|
| `machine.id` | This machine's identity. Signed tokens name it. |
| `api.token` | The dashboard password. Readable by root only. |
| `operator.pub`, `recovery.pub` | Your public keys. |
| `baseline.json`, `approvals.json` | What it learned and the programs you approved. Signed. |
| `baseline.key` | Signs the two files above. Not present if a TPM-sealed credential is used. |
| `incidents.json`, `nonces.json` | Incident history, and the tokens already used. |
| `vault/` | Safe copies from the guard. |
