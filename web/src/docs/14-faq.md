# Frequently asked questions

## Using Aegis

**Can I run it today?**
As an early preview, version {{VERSION}}. Try simulate mode anywhere, or run it in dry run on Linux. It has only met imitation attacks, so do not rely on it for protection.

**Does it replace antivirus or EDR?**
No. It is an extra layer aimed at behaviour that looks like an attack in progress, such as mass encryption, a program calling home on a timer, or touching bait files. It does not scan files for known malware.

**What does dry run mean?**
Aegis records what it *would* have done and changes nothing. It is the default, and the way to start: watch for a week and look at every incident before turning on `--enforce`.

**What does it actually do to a program it catches?**
Three levels. *Alert* tells you. *Network block* drops the program's new connections. *Suspend* freezes the program and everything it started. With the optional inline guard it also copies files before a flagged program opens them, and refuses its opens once suspended. See [Containment](#/docs/containment).

**Does it work on Windows and macOS?**
On Windows, as a detection-only agent: it sees file changes (not which program made them) and cannot stop anything. The macOS version compiles but is not verified. Linux is the only platform with real enforcement. See [Windows and macOS](#/docs/windows-macos).

## False alarms

**Aegis flagged a program I trust. What now?**
Open the incident in the dashboard and use **Approve program** (needs a signed token), or add a folder exception for build output. Approvals are pinned to the file's hash. See [Handling false alarms](#/docs/false-alarms).

**Will a big backup or a software build trigger it?**
The test harness plays a one-off backup-style burst and it is not contained. Real machines are messier than the simulator, which is why a week of dry run on your own machine comes first.

**Can the warning signs freeze something by themselves?**
Only a decoy touch and an egress-list breach can. Lineage, backup tampering and persistence only raise alerts. See [Warning signs](#/docs/warning-signs).

## The dashboard

**Where is the dashboard and how do I open it?**
Run `aegisd dashboard`. It prints a link with the access token. It listens only on your own computer; for a server, use an SSH tunnel. See the [Dashboard tour](#/docs/dashboard-tour).

**Why do Release and Approve need a token I make elsewhere?**
They are the actions that lower protection, so they need a signature from a key that is not on the protected machine. Someone who breaks into the machine cannot sign one. You can sign with an ordinary key file or with a YubiKey. See [Keys and security](#/docs/keys-and-security).

**The page says "Disconnected".**
The daemon is not reachable. Containment already applied stays in place. Start the daemon again; the page reconnects by itself. See the [walkthrough](#/docs/dashboard-walkthrough).

## Keys and trust

**Who holds the keys?**
You do. Make them on your own computer with `aegisd keygen` and copy only the two public files to the protected machine.

**Can I use a hardware key?**
Yes, an OpenSSH key including the FIDO2 kind. The ordinary OpenSSH key path is tested against the real OpenSSH. The FIDO2 path follows the specification and has not yet met a physical key.

**How do I know a download is genuine?**
Check the `SHA256SUMS`, and the signed build statement with `gh attestation verify`. See [Verifying a download](#/docs/verify-downloads). No outside audit has been done yet.

## Data and privacy

**Do you host anything? Does it phone home?**
No. Aegis sends nothing anywhere unless you set up alerts or a fleet server yourself. There is no Aegis cloud, account or telemetry endpoint. Opt-in telemetry is built for the next release (0.5.0): off by default, counters only. Turn it on with `[telemetry] enabled = true` and an `endpoint` you run; `aegisd telemetry show` prints exactly what it would send.

## Many machines and alerts

**How do I hear about an incident without watching the dashboard?**
Set up `[notify]` for chat, mail, syslog or a webhook. See [Alerts, audit log and restore](#/docs/alerts-audit-log-and-restore).

**Can one person manage many machines?**
Yes, with the fleet server: one place to look, and policy signed by you that every machine checks itself. See [Many machines](#/docs/fleet).

## Upgrading

**Upgrading from 0.1.0?**
Read the migration notes first: new keys are made off the machine, exemptions use full paths, and the baseline starts again. Upgrading from 0.2.x or 0.3.x needs nothing.
