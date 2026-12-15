# Dashboard tour

A walk through the dashboard as it looks in simulation mode (`aegisd daemon --simulate`), with what every part does. The dashboard is one page with several sections, not several pages. On a phone the same sections stack in one column, with nothing scrolling sideways.

## 1. Sign in

![The sign-in screen](./dashboard/01-sign-in.png)

`aegisd dashboard` prints a link that already contains the access token, so you normally never see this screen. If you open the address by hand, paste the token (the contents of `api.token` in the state folder). A wrong or expired token brings you back here. The token is kept only for the life of the browser tab, and the sign-out button in the top bar removes it.

## 2. The top bar and the numbers

![The simulate panel and the four counters](./dashboard/09-simulator-and-stats.png)

- **Badge**: Simulation, Dry run (watching only) or Enforcing (acting).
- **Dot and "up"**: whether the page can reach the daemon, and for how long it has been running. If the daemon stops, the dot turns red and the page says it is showing the last known state.
- **Open incidents, Events processed, Events dropped, Processes tracked**: the four counters. A rising "dropped" number means the sensors are being overrun; see [Troubleshooting](#/docs/troubleshooting).
- While the detectors are still learning, two progress bars appear under the counters.

## 3. Simulate (simulation mode only)

The grey buttons send pretend attacks, so you can see every kind of incident without risking anything: a ransomware sweep, a rename sweep, a reverse-shell beacon, a harmless one-off backup (the false alarm), touching a decoy, a browser starting a shell, backups being deleted, a planted cron job, breaking an egress list, and DNS tunnelling. Nothing on your machine is touched. This panel does not exist when Aegis watches a real machine.

## 4. Incidents

![All the kinds of incident](./dashboard/06-incidents.png)

Each row is one alarm: the program, its process id and user, its **tier** (Alert, Network block or Suspend), what happened, the score, and any **warning signs** such as `decoy_touched`, `egress_violation`, `backup_tampering`, `persistence_change`, `suspicious_parent` or `second_opinion`. The grey line underneath has the incident id, the time and the latest note. "Dry run: nothing changed" means Aegis only said what it would have done.

A **Suspicious DNS lookups** row is about the whole machine, not one program, because DNS packets do not say who asked.

![One incident close up](./dashboard/03-incident.png)

### Release

![The release dialog](./dashboard/04-release-dialog.png)

For a contained program. The dialog shows the exact command to run where your operator key is kept; paste the token it prints and press **Release containment**. The secret key never goes into the page. See [Containment](#/docs/containment).

### Approve program

![The approve dialog](./dashboard/05-approve-dialog.png)

For a false alarm that should not come back. It also needs a signed token, made with a different command so that a release token cannot approve anything. See [Handling false alarms](#/docs/false-alarms).

### Restore saved files

When the inline guard copied files before stopping a program, a **Restore N saved files** button appears on that incident. It copies them to a side folder and tells you where; it never writes over your files.

## 5. Approved programs

Appears once you have approved something. Each entry shows the start of the file's hash and the incident it came from. **Watch again** withdraws an approval and needs no signature, because it only makes Aegis stricter.

## 6. Processes

![The process table](./dashboard/07-processes.png)

Every program Aegis is following, most dangerous first: its score (the bar), its current streak of suspicious moments, its state and how many events it has produced. A program needs a streak of three before it is acted on, which is why a single odd moment does not trigger anything.

## 7. Audit stream

![The audit stream](./dashboard/08-audit-stream.png)

The most recent events as Aegis judged them: time, program, what kind of event, the target, the scores and the tier. The **All** and **Notable** switch above it hides the quiet events. It scrolls inside its own box. For the permanent, tamper-evident record, use `aegisd audit show` and `aegisd audit verify`.

## 8. On a phone

![The dashboard on a phone](./dashboard/10-mobile.png)

The sections stack in one column, and the process and audit tables scroll inside their own boxes.

## What was checked for this tour

For these screenshots each simulate button was pressed in a running simulation and raised the matching incident, the release and approve dialogs opened, and the page was measured at phone width with no sideways scrolling. Signing a release or an approval needs a real operator key and was not part of this run; it is covered by the project's automated tests.
