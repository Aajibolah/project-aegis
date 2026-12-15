# Project Aegis

An open-source, self-hosted security daemon written in Rust. It watches file and network activity for ransomware-style sweeps and command-and-control beacons, learns what normal looks like, and answers with graduated containment. A React dashboard is built into the binary.

> **Early preview.** It is tested against synthetic behaviour, not real malware. Do not rely on it for protection, and try it in dry run first.

## Download

Ready-made programs are on the [releases page](https://github.com/Aajibolah/project-aegis/releases), with install steps. The sections below build from source.

## Try it (any OS, touches nothing)

Needs [Rust](https://rustup.rs) and Node 22.

```bash
cd dashboard && npm ci && npm run build && cd ..
cargo run --release -- daemon --simulate
```

Open the dashboard link it prints, then use the **Simulate** buttons.

## Run it on Linux

Needs root, kernel 5.17 or later recommended, cgroup v2 and `nft`.

```bash
cd dashboard && npm ci && npm run build && cd ..
cargo build --release
# on your own computer: make the operator keys and keep the secret halves there
aegisd keygen --out ~/aegis-keys
# on the protected machine, with only the two .pub files copied over
sudo ./scripts/install.sh --operator-pub operator.pub --recovery-pub recovery.pub --watch /home
sudo aegisd dashboard                      # prints the dashboard link
sudo aegisd check                          # exits 2 if the daemon is unhealthy
```

The installer puts settings in `/etc/aegis` and starts in dry run. No secret key is stored on the protected machine. For a quick trial, `--generate-keys-here` makes the keys on the machine instead. After a trial period, add `--enforce` to `/etc/aegis/aegisd.env` and run `sudo systemctl restart aegisd`.

Upgrading from 0.1.0? Read [docs/MIGRATION.md](docs/MIGRATION.md).

To remove it: `sudo ./scripts/install.sh --uninstall` (add `--purge` to delete settings and state too). It refuses while processes are still contained.

The API and dashboard listen on loopback only. For a remote machine use an SSH tunnel: `ssh -L 7878:127.0.0.1:7878 host`.

## How it decides

1. Each process has a sliding window of recent activity, turned into a file or network feature vector.
2. Half-Space Trees and variance detectors score it from 0 to 1.
3. Behaviour that is only unusual is capped below containment; it needs a concrete risk sign, such as repeated encrypted looking writes, files whose bytes no longer match their type, documents renamed to unknown extensions, or a regular beacon to an outside address (on common ports such as 443 the bar is higher). Deleting files is never enough by itself.
4. Three anomalous events from the same process trigger a response.
5. Containment only ratchets up, and is released only with a signed token.

| Score | Response with `--enforce` |
|---|---|
| below 0.35 | Benign; the baseline learns from it |
| 0.35 to 0.49 | Observed only |
| 0.50 to 0.74 | Tier 1, alert (or block new connections with `--tier1-block-network`) |
| 0.75 to 0.89 | Tier 2, network block: new outbound connections are dropped |
| 0.90 and above | Tier 3, suspend: the process tree is frozen with the cgroup freezer |

At its first anomalous event a process is moved into a cgroup of its own, so children it starts later, even detached ones, are contained with it. Programs on the exempt list are skipped only by full path, only while root owns them and nobody else can replace them, and optionally only while their SHA-256 matches. Incidents record the user, session, cgroup and container of the process.

A false alarm can be turned into a lasting exception from the dashboard: **Approve program** on the incident shows a command to run where the operator key is kept (`aegisd sign-exempt`), and the signed result is pasted back. The program is then ignored while its file still matches the hash taken at approval. Shells and scripting languages cannot be approved, and neither can files a normal user could replace. **Watch again** withdraws an approval.

Each model first learns from 2,000 benign samples and contains nothing until then.

## Releasing a contained process

```bash
aegisd status                                    # shows the machine id
aegisd incidents
# where the operator key is kept:
aegisd sign-unlock --key operator.key --incident-id inc-… --machine-id … > token.json
# on the protected machine:
sudo aegisd emergency-unlock --incident-id inc-… --token token.json
```

The dashboard accepts the same token. Containment stays in place if the daemon stops.

## Sealing files

`aegisd seal FILE` encrypts a file to your recovery key and removes the original; `aegisd unseal FILE.aegis-lock --key recovery.key` restores it. Sealing is manual only: the daemon never encrypts anything by itself.

## Known limits

- Linux only for live monitoring and enforcement. Windows and macOS run simulate and replay.
- By default nothing is blocked inside the system call; containment follows detection by a short delay. The optional inline guard (`--guard`) refuses a suspended program's file opens and copies files for a flagged one, but only in watched folders and at a cost per open. The eBPF plan is in [docs/EBPF.md](docs/EBPF.md).
- Without cgroup v2, suspension falls back to SIGSTOP, which another process can undo.
- The saved baseline and approvals are signed with a key that is a plain root-only file unless you seal it to a TPM, which has not been tried on real TPM hardware.
- Renames and deletes need kernel 5.17 or later and a filesystem with file handles; the daemon warns at startup if it cannot see them.
- Processes that exit immediately are missed.
- Connections shorter than the 250 ms sampling interval can be missed.
- Connection blocking does not cut existing connections.
- The vault copies a file when a flagged program first opens it; files changed before that are not covered, and true copy-on-write snapshots are not built. The operator and recovery keys are still ordinary files, with no TPM or Secure Enclave storage.
- An attacker with root can disable the daemon.

## Hosting

You host it yourself. There is no Aegis cloud, account or telemetry endpoint today. Opt-in telemetry, off by default and counters only, is on the roadmap.

## Repository

| Path | Contents |
|---|---|
| [`crates/`](crates/) | `core`, `ml`, `crypto`, `platform`, `daemon`, `cli` |
| [`dashboard/`](dashboard/) | Local React dashboard, embedded in `aegisd` |
| [`web/`](web/) | Public landing page |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | What is done and what comes next |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | How the crates fit together, built and planned |
| [`docs/MIGRATION.md`](docs/MIGRATION.md) | Upgrading from 0.1.0 |
| [`docs/EBPF.md`](docs/EBPF.md) | Design note for in kernel sensors and blocking (planned) |
| [`docs/planning/`](docs/planning/) | The capability review, the enterprise roadmap and whitepaper, the lesson plan, the slide deck and the console mockup |
| [`docs/SCOPE.md`](docs/SCOPE.md) | Scope, problems found in the first specification, phases and costs |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Work goes to `develop`; `main` changes only through pull requests.

## License

Licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
