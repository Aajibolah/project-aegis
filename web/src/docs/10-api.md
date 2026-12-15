# HTTP API

The daemon serves a local API on `127.0.0.1:7878` for the dashboard and for your own scripts. Every `/api` request needs the header `Authorization: Bearer <token>`, where the token is the one printed by `aegisd dashboard`. Requests whose `Host` header is not `localhost`, `127.0.0.1` or `[::1]` are refused.

| Method and path | What it does | Needs a signature |
|---|---|---|
| `GET /api/status` | Health, version, mode, sensors, counts, learning progress and the active rules. | No |
| `GET /api/processes` | The 50 programs most worth looking at. | No |
| `GET /api/incidents` | All incidents. | No |
| `GET /api/events?after=N` | Recent events after sequence number N (at most 100). | No |
| `GET /api/exemptions` | Configured exemptions, exempt folders and approved programs. | No |
| `GET /api/metrics` | `aegis_events_total`, `aegis_events_dropped_total`, `aegis_open_incidents`. | No |
| `POST /api/incidents/{id}/unlock` | Releases an incident. Body: the token from `sign-unlock`. | **Yes** (unlock token) |
| `POST /api/incidents/{id}/approve` | Approves the incident's program. Body: the token from `sign-exempt`. | **Yes** (approval token) |
| `POST /api/exemptions/revoke` | Withdraws an approval. Body: `{"path": "/usr/local/bin/tool"}`. | No: it only tightens |
| `POST /api/simulate/{scenario}` | Starts a pretend attack: `ransomware`, `renamer`, `beacon` or `spike`. Simulate mode only. | No |

## Errors

Errors come back as `{"error": "…"}` with a status code:

| Code | Meaning |
|---|---|
| 400 | The token names a different incident, or the incident is not about a program. |
| 401 | Missing or wrong API token. |
| 403 | Wrong `Host` header, or the token's signature, machine, expiry or use count is wrong. |
| 404 | No such incident or approval. |
| 409 | Release failed, or the daemon is not in simulate mode. |
| 422 | The program cannot be approved: a shell or scripting language, or a file a normal user could replace. |

## Example

```bash
TOKEN=$(sudo cat /var/lib/aegis/api.token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7878/api/status | jq .healthy
```

For monitoring, `aegisd check` is simpler: it exits 0 when healthy and 2 otherwise.
