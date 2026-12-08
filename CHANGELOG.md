# Changelog

## 0.1.0 - 2026-12-08

First release.

- Checks a downloaded file against the releases of its GitHub project, by SHA-256.
- Checks the signed build attestation through `gh`.
- `--fetch` for older releases that have no SHA-256 on GitHub.
- Compares with a SHA-256 or SHA-512 you give, offline.
- `hash` shows SHA-256, SHA-512 and BLAKE3.
