# Changelog

All notable changes to Crono Campo are recorded here.

## 0.2.0 — 2026-12-31

- Anchoring & contingency mesh interoperability (previously labelled
  `v0.2` in the README under version 0.1.0): `anchor-request`
  (`crono-campo-anchor-request-v1`), `mesh-split` / `mesh-join`
  calibrated by a verified `partition_sim` report.
- Cross-verification by cypherverify: a real bundle sealed by this CLI
  now verifies end to end under `cypherverify` (the ecosystem's
  external judge), pinned by `tests/test_cross_verify_cypherverify.py`
  with an independent in-test Merkle/digest oracle and a tamper case
  that cypherverify rejects.
- Web/PWA surface checked against the CLI and documented honestly: the
  PWA is a text-note hash chain (`crono-campo-pwa-v1`), not a sealed
  bundle; static tests pin the web/docs mirror and the manifest.
- Version coherence: package version bumped to 0.2.0 to match the
  shipped feature set.

## 0.1.0 — 2026-12-19

- Initial release: offline seal/verify of field evidence bundles
  (`crono-campo-bundle-v1`) with per-file SHA-256 (symlinks refused),
  domain-separated Merkle tree with individual inclusion proofs, and
  Ed25519 signing of the canonical payload. Zero runtime dependencies.
