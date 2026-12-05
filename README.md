# Project Aegis

An open-source, self-hosted security daemon, planned in Rust, that watches kernel telemetry for ransomware sweeps, credential theft and reverse-shell beacons, and answers with graduated containment.

> **Status: design stage.** The daemon has not been written. This repository currently holds the project scope and the landing page. Do not rely on it to protect anything.

## How it is meant to work

1. Kernel sensors capture file, process and network events.
2. A per-process policy cache is checked first. A process that already has a policy is handled inline.
3. Other events are turned into feature vectors and scored by streaming anomaly detectors.
4. Three anomalous events from the same process trigger containment, with the tier chosen by score.

| Score | Response |
|---|---|
| below 0.35 | Benign; the baseline learns from it |
| 0.35 to 0.49 | Observed only |
| 0.50 to 0.74 | Tier 1: shadow quarantine |
| 0.75 to 0.89 | Tier 2: transport wrap |
| 0.90 and above | Tier 3: lockdown |

## Hosting

You host it yourself. The design has no Aegis cloud, account or telemetry endpoint.

## Repository

| Path | Contents |
|---|---|
| [`docs/SCOPE.md`](docs/SCOPE.md) | Scope, known problems in the first specification, phases, hosting and costs |
| [`web/`](web/) | Landing page: React, Tailwind, shadcn/ui |

```bash
cd web
npm ci
npm run dev
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Work goes to `develop`; `main` changes only through pull requests.

## License

Licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
