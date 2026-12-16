# Warning signs

Besides learning what is normal, Aegis looks for a few things that are almost never normal. These do not depend on the learned baseline, so they work from the first minute, even while Aegis is still learning.

Each sign raises a **floor** under the program's score, or, for a decoy, jumps straight to the top. The usual tiers and the usual way out (unlock, approve) still apply. When a sign is seen, it is written in the incident log, for example `warning signs: decoy_touched`.

## Decoy files

Start with `aegisd daemon --decoys --watch /home/me` (or `decoys = true` in the rules).

Aegis plants a few believable files, such as `passwords.xlsx` or `tax-return-2025.pdf`, in the watched folders. Nobody opens them on purpose. A program that changes, renames or deletes one is **suspended at once**, with no waiting for the score to build up.

- A real file with the same name is never overwritten.
- `aegisd decoys list` shows them. `aegisd decoys remove` deletes the ones still unchanged.
- Decoys are put back if they go missing between runs.

## Process lineage

A browser, an office program or a PDF reader that starts a shell, a script interpreter or a downloader is a classic sign of a malicious document or a browser exploit. The program that started the process is recorded (Linux), and these pairs raise a soft floor (an alert). Both lists are in the rules: `lineage_parents` and `lineage_children`. Turn it off with `lineage = false`.

## Backup tampering

Deleting or rewriting files in backup folders (`/var/backups`, `/mnt/backup`, and others you add to `backup_paths`) is what ransomware does before it encrypts. A few such changes raise an alert; five within a minute reach suspend level.

## Persistence

A new cron job, systemd unit, `rc.local`, `ld.so.preload`, shell start-up file or SSH key is how a program survives a reboot. Aegis watches those places on its own (switch off with `persistence_watch = false`) and raises an alert when a program it does not trust writes there. Package managers and your configuration tools are listed in `persistence_trusted`.

## Risky commands

*Coming in version 0.5.0: available if you build from the `develop` branch, not in the {{VERSION}} download.*

On Linux, Aegis hears when a program starts and looks at its command line. Only a short list of known risky actions is reported, and each raises an alert (never containment on its own):

- **Removing snapshots or backups:** `lvremove`, `vgremove`, `zfs destroy`, `btrfs subvolume delete`, `snapper delete`, and the Windows and macOS equivalents (`vssadmin delete shadows`, `wbadmin delete`, `tmutil delete`).
- **Adding an account:** `useradd`, `adduser`, `newusers`, `usermod -aG sudo` (or `wheel`, `admin`, `root`), `usermod -u 0`.
- **Turning on a service:** `systemctl enable` or `link`, `update-rc.d`, `chkconfig ... on`.

Only the program and its first few arguments are kept, and whatever follows a password-like option is replaced with `***`. An administrator doing real work matches too, so approve the program or switch it off with `command_watch = false`. With root, the kernel tells Aegis about every program start, and Aegis reads the arguments at once. A command that finishes within a few milliseconds can still be gone before they are read. Without root Aegis scans every 100 ms and misses more of them. Only Linux reports these; the dashboard has a **Risky command run** button to see one.

## SSH password guessing

*Coming in version 0.5.0: available if you build from the `develop` branch, not in the {{VERSION}} download.*

On Linux, Aegis follows sshd's log (`/var/log/auth.log`, `/var/log/secure`, or the journal). Ten failed logins from one address within a minute open an incident. If that address then logs in successfully within ten minutes, the incident's score rises and a second alert is sent. Change the threshold with `ssh_fail_burst`; `0` turns it off.

Aegis alerts and does not block the address. Keep a tool such as fail2ban or your firewall for blocking. The daemon needs permission to read the log. Slow guessing, spread over many addresses or with long pauses, is not detected.

## Snapshots at containment

*Coming in version 0.5.0: available if you build from the `develop` branch, not in the {{VERSION}} download.*

In enforce mode, Aegis can take a read-only snapshot of your volumes the moment it blocks or suspends a program:

```toml
snapshot_volumes = ["btrfs:/srv/data", "zfs:tank/home"]
```

A snapshot shows the volume as it was at that moment. Whatever the program changed before then is already changed in it, so this is not a replacement for backups or for the guard's vault. At most one snapshot per volume is taken every ten minutes. Aegis never deletes them: btrfs snapshots are in `.aegis-snapshots` inside the subvolume, ZFS ones are named `@aegis-...`, and you remove them yourself.

## Limits

- These are signs, not proof. A real backup tool you wrote yourself will trigger the backup sign. Approve it from the incident, or add it to the exceptions.
- Lineage is recorded on Linux only.
- A decoy only catches programs that touch it. A careful attacker who avoids the bait is still caught by the learned detectors.
