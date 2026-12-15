# eBPF design note

Status: **planned, not built.** (A first step exists: the inline guard in 0.3.0 uses fanotify permission events, not eBPF, to refuse a flagged program's file opens and copy files before they are opened. See the Containment page of the documentation. It does not see connections, or opens outside the watched folders, which is what eBPF would add.) Phase B of the [capability review](planning/capability-review-and-security-roadmap.md). Nothing in this repository loads eBPF today.

## Why

Three limits of 0.2.0 come from watching from user space:

1. Containment follows detection by a short delay. A process can finish a write burst between the event and the freeze.
2. Network activity is sampled from `/proc/net` every 250 ms, so short connections can be missed.
3. Processes that exit at once are missed, because their identity is read from `/proc` after the event.

## What changes

| Today | With eBPF |
|---|---|
| fanotify for writes, renames and deletes | LSM hooks `file_open`, `file_permission`, `inode_rename`, `inode_unlink` with the task's identity read in the kernel |
| `/proc/net` sampling | `cgroup/connect4` and `cgroup/connect6` programs see every connect, including short ones |
| `/proc/<pid>` for identity | `task_struct` fields captured at the event, so short lived processes keep their identity |
| Freeze after detection | A BPF map of contained cgroups that LSM hooks check, so a contained process is denied inside the system call |

The user space engine stays the decision maker. The kernel side only reports events and enforces verdicts that the engine has written to a map.

## Shape of the code

- A new crate, `aegis-ebpf`, built with [Aya](https://aya-rs.dev), keeps the kernel programs and their loader. It is not added until the work starts, so that no empty crate looks like a feature.
- `aegis-platform` gets a sensor that reads the ring buffer and produces the same `SecurityEvent` values as today, so the engine and its tests do not change.
- The cgroup groups made in 0.2.0 (`aegis-q-*`) are the unit of enforcement: the map holds their cgroup ids.

## Requirements and fallbacks

- BPF LSM needs kernel 5.7 or later with `lsm=...,bpf` on the boot command line. Where it is absent, the daemon keeps using fanotify and the freezer, and says so at startup.
- Programs are verified at load. A load failure must fall back, never stop the daemon.
- Kernel lockdown in integrity mode still allows signed BPF programs; confidentiality mode needs checking on each distribution.

## Done when

- A contained process is refused inside the system call in a kernel test, without any delay.
- A connection that lasts under 10 ms is reported.
- The end to end test passes with the eBPF sensor and with the fallback.
