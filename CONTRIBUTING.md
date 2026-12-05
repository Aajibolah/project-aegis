# Contributing

## Branches

| Branch | Purpose | Rules |
|---|---|---|
| `main` | Released state | Pull request only, CI must pass, no force push, no deletion |
| `develop` | Integration | No force push, no deletion |
| `feature/*`, `fix/*` | Your work | Branch from `develop` |

1. Branch from `develop`.
2. Open a pull request into `develop`.
3. Releases are pull requests from `develop` into `main`.

## Before opening a pull request

- Run `npm test` and `npm run build` in `web/` and `dashboard/`.
- Run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`.
- Linux enforcement tests need root; run them only in a throwaway VM (see `.github/workflows/ci.yml`).
- Add an entry to `CHANGELOG.md`.

Contributions are accepted under the project's dual Apache-2.0 / MIT license.
