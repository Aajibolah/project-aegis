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

## Limits

- These are signs, not proof. A real backup tool you wrote yourself will trigger the backup sign. Approve it from the incident, or add it to the exceptions.
- Lineage is recorded on Linux only.
- A decoy only catches programs that touch it. A careful attacker who avoids the bait is still caught by the learned detectors.
