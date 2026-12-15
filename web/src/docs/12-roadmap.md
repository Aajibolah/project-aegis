# Roadmap

Where Aegis is, in plain terms. The full list with reasons is in [docs/ROADMAP.md](https://github.com/Aajibolah/project-aegis/blob/main/docs/ROADMAP.md).

## Built

- Detection engine, dashboard, signed release and approval, one-script Linux install.
- Linux: file write, rename and delete monitoring, network monitoring, freezing that a signal cannot undo, connection blocking.
- Keys made off the machine. Full-path exemptions with hash pinning.
- **Approve program** and **folder exceptions** for false alarms.
- **Inline guard** and **vault**: stop a flagged program's file opens, and keep safe copies, with a restore command.
- **Signed saved state**, with a TPM-ready key.

## Next

1. **A quiet week on real machines.** Run in dry run on two real Linux machines and look at every alarm. Detection has only met imitation behaviour so far.
2. **Tuning** from what that week shows.
3. **Tests against realistic attacks** in an isolated virtual machine, with recorded detection and false-alarm rates.
4. **eBPF sensors.** The guard covers file opens in watched folders. eBPF would see every connection, including very short ones, and keep the identity of programs that exit instantly.
5. **True copy-on-write snapshots**, to cover what a program changed before its first odd event.
6. **TPM sealing tried on real hardware**, including the recovery key.
7. **Opt-in telemetry** (planned for 0.4.0). Today Aegis sends nothing anywhere. A future release will let you choose to share anonymous counters so detection and crashes can be improved. It will be **off by default**, turned on by one setting, and `aegisd telemetry show` will print the exact message before anything is sent. It will contain only totals (version, platform, mode, health, and counts of events and incidents by tier). It will never contain file names or paths, program names, addresses, host names or file contents. You will be able to point it at a collector you run yourself.

## Later

Windows (needs a signed minifilter driver), then macOS (needs Apple's Endpoint Security entitlement). Fleet management and a hosted console come after that.

## What would make Aegis stronger

See the repository's [roadmap](https://github.com/Aajibolah/project-aegis/blob/main/docs/ROADMAP.md) for ideas under consideration, including process-lineage detection, shadow-copy protection, a supervised decision-tree second opinion, and honeypot files.
