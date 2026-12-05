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

- Run `npm test` and `npm run build` in `web/`.
- Add an entry to `CHANGELOG.md`.

Contributions are accepted under the project's dual Apache-2.0 / MIT license.
