# The dashboard

See the [Dashboard tour](#/docs/dashboard-tour) for screenshots of every part, and the [walkthrough](#/docs/dashboard-walkthrough) for one incident from start to finish.

The dashboard is built into `aegisd` and listens only on your own computer (`127.0.0.1:7878`). Open it with `aegisd dashboard`, which prints a link containing the access token. The page removes the token from the address bar once it has read it.

To reach it on a server, use an SSH tunnel: `ssh -L 7878:127.0.0.1:7878 server`, then open the link on your own computer.

![The dashboard in simulation mode, with counters, the simulate panel and open incidents](./dashboard/02-overview.png)

Select any screenshot to open it at full size.

## Top bar

The badge shows the mode: **Dry run** (watching only), **Enforcing** (acting), or **Simulation** (pretend events). The dot and "up" time show whether the dashboard is connected to the daemon.

## Cards

- **Open incidents.** Alarms nobody has released or approved yet.
- **Events processed.** Events analysed since start.
- **Events dropped.** Events the sensors could not hand over in time. If this grows fast, Aegis may be going blind; see [Troubleshooting](#/docs/troubleshooting).
- **Processes tracked.** How many programs it is following.

## Learning

While the detectors are learning, two bars show progress toward 2,000 normal events each, for file and network activity. Nothing is contained by a model until both finish.

## Incidents

Each incident shows the program, its process id, the user it ran as, the container (if any), its tier, what happened, and its score. Buttons:

- **Release.** For a contained program. You make a signed token where your secret key is kept and paste it in. The program is released and left alone until it exits. See [Containment](#/docs/containment).
- **Approve program.** For a false alarm that should not come back. Also needs a signed token. See [Handling false alarms](#/docs/false-alarms).

![Incidents raised by a browser starting a shell, SSH password guessing, a command that deletes snapshots, and an encrypting program](./dashboard/18-incidents-new-signals.png)

Some incidents belong to the machine as a whole and not to one program:

- **SSH password guessing** and **Suspicious DNS lookups.** See [Warning signs](#/docs/warning-signs) and [Network watch](#/docs/network-watch).
- **Sensors dropped events.** Aegis was overrun and some activity was not scored. An attacker can cause this on purpose, so Aegis treats it as an alarm.
- **Saved state failed its check.** A saved file (the learned baseline or the list of approvals) did not match its checksum at startup and was discarded. See [Keys and security](#/docs/keys-and-security). Acknowledge it with a signed token once you have looked into it.

## Approved programs

Programs you approved, each with the start of its hash and the incident it came from. **Watch again** withdraws an approval. It needs no signature, because it only makes Aegis stricter.

## Processes

The programs it follows, with score, current streak, state and event count. The most dangerous are listed first.

## Audit stream

A live list of recent events with the program, the action, the target and the score. **Notable** hides the ordinary ones.

## Simulation panel

Only in `--simulate` mode. Each button feeds a pretend attack, or a harmless spike, into the engine, so you can see each reaction without any risk.

![The simulate panel with all its buttons](./dashboard/19-simulator-buttons.png)
