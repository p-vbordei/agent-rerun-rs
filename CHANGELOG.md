# Changelog

All notable changes to `agent-rerun` (Rust) are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses [Semantic Versioning](https://semver.org).

The **format version** (`rerun_version` inside a bundle) and the **crate version** are tracked independently. This port targets `rerun.json` v0.1.

## [Unreleased]

## [0.1.0] — 2026-05-19

### Added

- Initial Rust port of [`@p-vbordei/agent-rerun`](https://github.com/p-vbordei/agent-rerun) v0.1.
- `capture`, `verify`, `sign_bundle`, `verify_bundle_signature`, `generate_key_pair`, `cosine`, `encode_embedding`, `decode_embedding`, `sha256_hex`, `sha256_of_jcs`, `jcs_bytes`, and the bundle / actual / step record validators.
- `normalize_numbers` JCS walker that defensively coerces integers above 2^53 to `f64` before canonicalization, matching the TypeScript reference's number precision.
- All 11 conformance vectors from the TS reference pass (C1–C4 plus seven bonus negatives covering schema strictness, embedding-dim mismatch, structural-unsupported, fingerprint drift).
- 18 tests (11 conformance + 7 unit). Full suite under 50 ms.

[Unreleased]: https://github.com/p-vbordei/agent-rerun-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/p-vbordei/agent-rerun-rs/releases/tag/v0.1.0
