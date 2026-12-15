# How it works

Aegis is a single program, `aegisd`, with four jobs: **sense** what happens, **judge** whether it is normal, **respond** when it is not, and **tell you**.

## The path of one event

```text
 sensors           features            judgement             response
 ───────           ────────            ─────────             ────────
 file written  ─┐                    ┌─ model of normal ─┐
 file renamed  ─┼─► per-program ───► │  (two detectors)  ├─► score 0–1 ─► streak ─► tier
 file deleted  ─┤   sliding window   └─ risk indicator ──┘                 of 3     alert / block / suspend
 connection    ─┘
```

1. **Sensors** report events. On Linux they use fanotify (file writes, renames, deletes) and a sample of the network table. Each event says which program (by process id and start time) did what.
2. **Features.** For each program Aegis keeps a short window of its recent activity and turns it into four numbers between 0 and 1. For files: how random the written data is, how fast the program works, how many writes look encrypted, and how many files were renamed to odd names. For the network: how often it connects, how often to the same place, how regular the timing is, and how many uncommon ports.
3. **Judgement.** Two detectors compare those numbers with what was normal on this machine (see [Algorithms](#/docs/algorithms)). The result is a score from 0 (ordinary) to 1 (very strange).
4. **Streak.** One odd event does nothing. A program must score high **three times in a row** before anything happens.
5. **Response.** The score picks a tier, and Aegis acts. Once a program has a tier, its later events skip the analysis because the decision is already made.

## Guardrails against mistakes

- **Unusual is not the same as dangerous.** Activity with no concrete warning sign (no encrypted-looking writes, no odd renames, no beacon pattern) is capped just below the first tier. It is watched, never contained.
- **Deleting alone is never a warning sign.** Cleaning up a folder is normal work.
- **Warm-up.** Nothing is contained until each model has learned from 2,000 normal events.
- **The baseline resists poisoning.** Only normal-looking events are learned. An attack already running when you install Aegis does not become normal.
- **Dry run is the default.**

## What Aegis never does by itself

It never encrypts, deletes or moves your files. The only things it changes are: freezing a program, blocking a program's new network connections, and (with the guard) refusing a suspended program's file opens and keeping safe copies in its own vault.

## Where things live

| What | Where (Linux) |
|---|---|
| Program | `/usr/local/bin/aegisd` |
| Settings | `/etc/aegis/rules.toml` and `/etc/aegis/aegisd.env` |
| State (identity, baseline, incidents, vault) | `/var/lib/aegis` |
| Service | `aegisd.service` (systemd) |
