# Architecture

What exists in this repository today, and where the planned phases will fit. Planned parts are marked **planned**; there is no code for them yet.

## Crates

| Crate | Role | State |
|---|---|---|
| `aegis-core` | Event types, process identity, per process sliding windows, features (entropy sampling, file signatures, beacon history), rules | Built |
| `aegis-ml` | Half-Space Trees and variance detectors, warm up, poisoning gate | Built |
| `aegis-crypto` | Operator and recovery keys, signed unlock tokens, file sealing | Built |
| `aegis-platform` | Linux sensors (fanotify, `/proc/net`, `/proc` identity), containment (cgroup freezer, nftables), simulator | Built |
| `aegis-daemon` | Engine, exemptions, incidents, persistence, local API, embedded dashboard | Built |
| `aegis-cli` | The `aegisd` binary | Built |
| `aegis-ebpf` | Kernel sensors and in kernel enforcement, see [EBPF.md](EBPF.md) | **Planned** (Phase B) |
| `aegis-agent-proto` | Signed event stream from agents to a central backend | **Planned** (Release 1 of the [enterprise roadmap](planning/enterprise-roadmap-and-whitepaper.md)) |
| `aegis-backend` | Fleet detection, storage and the hosted console | **Planned** (Release 1) |

## Flow of one event

1. A sensor in `aegis-platform` sees a write, rename, delete or connection and reads the process's identity (uid, session, cgroup, container).
2. The event goes on a bounded queue. If the queue is full the event is dropped and counted; enough drops in a minute open a `sensor_blind` incident.
3. The engine skips events from exempt binaries (full path, root owned, optional hash).
4. The process's window turns the event into a feature vector; the detectors score it.
5. At the first anomalous score in enforce mode, the process is moved into a cgroup of its own so its later children cannot escape.
6. After a streak of anomalous scores, the engine picks a tier and asks the responder to contain: alert, network block (nftables rule on the group) or suspend (cgroup freezer).
7. Only a signed operator token releases containment.

## Trust boundaries

- Secret operator and recovery keys live off the protected machine (`aegisd keygen`). The daemon holds only public keys.
- The API listens on loopback, needs a bearer token and rejects foreign `Host` headers.
- An attacker with root can still stop the daemon. Tamper resistance and a signed baseline come with the TPM work in Phase C of the review.
