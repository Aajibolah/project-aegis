# Benchmarks

Produced by `aegis-bench run --seeds 8 --benign-events 20000 --forest model/second-opinion.json` on the commit that added the harness. CI runs a larger version (`--check`) on every change and fails if an attack is missed or ordinary work alarms.

| Attack imitation | What it does | Caught | Contained | Events to alert | Events to contain |
|---|---|---|---|---|---|
| ransomware | fast encryption sweep | 8/8 | 8/8 | 5 | 5 |
| renamer | renames documents to odd extensions | 8/8 | 8/8 | 5 | 5 |
| intermittent | encrypts parts of files, keeps names | 8/8 | 8/8 | 5 | 5 |
| masquerade | ransomware named like a system service | 8/8 | 8/8 | 5 | 5 |
| beacon | reverse shell calling home on a timer | 8/8 | 8/8 | 6 | 6 |
| https-beacon | HTTPS beacon with 25% jitter | 8/8 | 8/8 | 10 | 10 |
| decoy | rewrites a bait file | 8/8 | 8/8 | 1 | 1 |
| backup-wipe | deletes backups | 8/8 | 8/8 | 3 | 5 |
| persistence | plants a cron job and SSH key | 8/8 | 0/8 | 3 | - |
| lineage | browser starts a shell | 8/8 | 0/8 | 3 | - |
| egress | breaks its egress list | 8/8 | 8/8 | 3 | 3 |

Ordinary work: 20,000 events over 8 independent runs raised 0 alerts and 0 containments. A one-off backup-style burst (7.99 entropy, 5 MB) was contained in 0 of 8 runs.

Persistence and lineage only **alert** by design: they are warning signs, not proof, so they never freeze a program by themselves.

## What these numbers are, and are not

- The attacks are **imitations** written by the authors of the detector. They are not real malware, and the baseline is the simulator's own tidy background activity, not a real desktop or server.
- "Ordinary work" here is that same simulated background. A real machine is messier. The honest false-alarm rate on real machines is still unknown; the dry-run soak on two real machines is on the roadmap.
- The second-opinion forest was trained from the same simulators, so it is not independent evidence.
