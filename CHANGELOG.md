# Changelog

## 2026-12-05 23:10 WCAST

- The release workflow now installs each Linux archive on a clean machine before drafting a pre-release.
- Added `v0.1.0` release notes, a download link on the landing page and in the README.

## 2026-12-05 22:50 WCAST

- Fixed the installer: changing the watch list on reinstall would have switched enforcement on. Added install tests for it.

## 2026-12-05 22:40 WCAST

- Added `scripts/install.sh` to install and remove the systemd service, in dry run by default.
- Fixed the systemd unit: `ProtectSystem` gave the daemon a private mount namespace, which would hide other processes' writes.
- Added a CI test that installs the service, checks it observes without acting, and removes it.

## 2026-12-05 22:30 WCAST

- Added Linux rename and delete monitoring through a second fanotify group (kernel 5.17 or later).
- Changed the risk rule: deleting files alone never leads to containment; disguising documents by renaming them does.
- Added a rename-sweep simulation, kernel tests and end-to-end cases for renaming and bulk deletion.
- Added `docs/ROADMAP.md` and updated the landing page roadmap.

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
