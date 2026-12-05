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
sudo ./scripts/install.sh --watch /home    # installs the service in dry run
sudo aegisd dashboard                      # prints the dashboard link
```

The installer puts settings in `/etc/aegis` and operator keys in `/root/aegis-keys`; move those keys off the machine. After a trial period, add `--enforce` to `/etc/aegis/aegisd.env` and run `sudo systemctl restart aegisd`.

To remove it: `sudo ./scripts/install.sh --uninstall` (add `--purge` to delete settings and state too). It refuses while processes are still contained.

The API and dashboard listen on loopback only. For a remote machine use an SSH tunnel: `ssh -L 7878:127.0.0.1:7878 host`.

## How it decides

1. Each process has a sliding window of recent activity, turned into a file or network feature vector.
2. Half-Space Trees and variance detectors score it from 0 to 1.
3. Behaviour that is only unusual is capped below containment; it needs a concrete risk sign, such as repeated encrypted-looking writes, documents renamed to unknown extensions or a regular beacon on an odd port. Deleting files is never enough by itself.
4. Three anomalous events from the same process trigger a response.
5. Containment only ratchets up, and is released only with a signed token.

| Score | Response with `--enforce` |
|---|---|
| below 0.35 | Benign; the baseline learns from it |
| 0.35 to 0.49 | Observed only |
| 0.50 to 0.74 | Tier 1: alert (or block new connections with `--tier1-block-network`) |
| 0.75 to 0.89 | Tier 2: block new connections |
| 0.90 and above | Tier 3: suspend the process tree |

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
- Nothing is blocked inside the system call; containment follows detection by a short delay.
- Renames and deletes need kernel 5.17 or later and a filesystem with file handles; the daemon warns at startup if it cannot see them.
- Processes that exit immediately are missed.
- Connections shorter than the 250 ms sampling interval can be missed.
- Connection blocking does not cut existing connections.
- Tier 1 copy-on-write quarantine and TPM or Secure Enclave key storage are not built.
- An attacker with root can disable the daemon.

## Hosting

You host it yourself. There is no Aegis cloud, account or telemetry endpoint.

## Repository

| Path | Contents |
|---|---|
| [`crates/`](crates/) | `core`, `ml`, `crypto`, `platform`, `daemon`, `cli` |
| [`dashboard/`](dashboard/) | Local React dashboard, embedded in `aegisd` |
| [`web/`](web/) | Public landing page |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | What is done and what comes next |
| [`docs/SCOPE.md`](docs/SCOPE.md) | Scope, problems found in the first specification, phases and costs |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Work goes to `develop`; `main` changes only through pull requests.

## License

Licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
