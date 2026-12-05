# Changelog

## 2026-12-05 01:14 WCAST

- Added project scope and specification review (`docs/SCOPE.md`).
- Added landing page with interactive workflow walkthrough (`web/`).
- Added README, licenses, contribution and security policies.
- Added CI and a manual GitHub Pages deploy workflow.

## 2026-12-05 05:51 WCAST

- Built the daemon: feature extraction, rewritten anomaly detectors, per-process policy engine, signed unlock, manual crash-safe file sealing.
- Added Linux sensors (fanotify, /proc/net) and containment (process suspension, nftables connection blocking).
- Added simulate and replay modes, the loopback API and the `aegisd` command line.
- Added the React dashboard, embedded in the binary.
- Added Linux enforcement tests, multi-OS CI, a tag release workflow and a systemd unit.
- Updated the landing page, README and scope to match what is built.
