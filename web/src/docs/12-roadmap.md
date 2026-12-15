# Roadmap

Where Aegis is, in plain terms. The full list with reasons is in [docs/ROADMAP.md](https://github.com/Aajibolah/project-aegis/blob/main/docs/ROADMAP.md).

## Built

- Detection engine, dashboard, signed release and approval, one-script Linux install.
- Linux: file write, rename and delete monitoring, network monitoring, freezing that a signal cannot undo, connection blocking.
- Keys made off the machine. Full-path exemptions with hash pinning.
- **Approve program** and **folder exceptions** for false alarms.
- **Inline guard** and **vault**: stop a flagged program's file opens, and keep safe copies, with a restore command.
- **Signed saved state**, with a TPM-ready key.
- **Warning signs**: decoy files, process lineage, backup tampering, persistence.
- **Network watch**: per-program egress lists and DNS tunnelling detection.
- **Alerts** to webhooks, chat, syslog (RFC 5424, CEF, JSON) and mail; a **tamper-evident audit log**; one-click **restore** of the guard's copies.
- **Hardware keys** (OpenSSH, FIDO2) for unlock and approval.
- **Second opinion** from a trained random forest, and the **aegis-bench** harness with published numbers.
- **Fleet server** with roles, SSO through a proxy, and operator-signed policy.
- **Detection-only agent** for Windows (macOS compiles but is unverified).
- **Signed build attestations and a parts list** on releases.

## Next

1. **A quiet week on real machines.** Run in dry run on two real Linux machines and look at every alarm. Detection has only met imitation behaviour so far.
2. **Tuning** from what that week shows.
3. **Tests against realistic attacks** in an isolated virtual machine, with recorded detection and false-alarm rates.
4. **eBPF sensors.** The guard covers file opens in watched folders. eBPF would see every connection, including very short ones, and keep the identity of programs that exit instantly.
5. **True copy-on-write snapshots**, to cover what a program changed before its first odd event.
6. **TPM sealing tried on real hardware**, including the recovery key.
7. **Opt-in telemetry** (built, ships in 0.5.0). Off by default. Set `[telemetry] enabled = true` and an `endpoint` you run, and Aegis posts totals once a day: version, platform, mode, uptime, event count and incident counts by tier. Never file names, paths, program names, addresses, host names or contents. `aegisd telemetry show` prints the exact message.

## Not done yet, from the ideas list

- **Containment on Windows and macOS** (needs a signed driver and Apple's Endpoint Security permission).
- **TLS connection fingerprints** (JA3/JA4) and **SSH brute-force detection**. Commands that delete snapshots, add accounts or enable services are already caught on Linux.
- **btrfs, ZFS or LVM snapshots** before containment. The vault copies files; it does not snapshot a volume.
- **Built-in OIDC or SAML sign-in** for the fleet server (a proxy does it today). The fleet web page is built.
- **Hardware key test on a real device.** The OpenSSH key path is tested; the FIDO2 path follows the specification but has not met a physical key.
- **Package repositories** (apt, dnf, Homebrew, winget) and an **outside security audit**.
- **Training the second opinion on real attack recordings**, and a **week-long soak on real machines**. Every number published so far comes from imitations.
