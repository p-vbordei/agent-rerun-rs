# agent-rerun (Rust)

[![CI](https://github.com/p-vbordei/agent-rerun-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/p-vbordei/agent-rerun-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/agent-rerun.svg)](https://crates.io/crates/agent-rerun)
[![Spec](https://img.shields.io/badge/spec-v0.1-blue)](./SPEC.md)
[![License](https://img.shields.io/badge/license-Apache%202.0-green)](./LICENSE)

> **Idiomatic Rust port of [@p-vbordei/agent-rerun](https://github.com/p-vbordei/agent-rerun).** Portable reproducibility seed bundle for AI-agent steps — capture every input that determines an output, share the bundle, verify it elsewhere. Byte-deterministic-compatible with the TS reference; passes the same conformance vectors.

## What's in the box

- `capture(step, opts)` — step record → JCS-canonical `rerun.json` v0.1 bundle, optionally signed.
- `verify(bundle, actual) -> VerifyResult { verified, errors, warnings }` — enforces byte / semantic tolerances, fingerprint drift warnings, schema strictness.
- `sign_bundle`, `verify_bundle_signature`, `generate_key_pair` — raw 32-byte Ed25519 over `JCS(bundle without "signature")`.
- `cosine`, `encode_embedding`, `decode_embedding` — little-endian float32 base64 codec + cosine similarity for semantic tolerance.
- `sha256_hex`, `sha256_of_jcs`, `jcs_bytes` — RFC 8785 canonicalization (with a defensive `normalize_numbers` walker for >2^53 integers) and the `sha256:<hex>` format used throughout the spec.
- Library-only in v0.1 — no CLI yet.

## Install

```bash
cargo add agent-rerun
```

## Quickstart

```rust
use agent_rerun::{capture, generate_key_pair, jcs_bytes, sha256_hex, verify, CaptureOptions};
use serde_json::json;

let kp = generate_key_pair();
let step = json!({
    "model": { "vendor": "anthropic", "id": "claude-opus-4-7" },
    "sampling": { "temperature": 0, "top_p": 1, "seed": 42 },
    "inputs": { "system_prompt": "you are a helpful assistant",
                "messages": [{ "role": "user", "content": "say hi" }] },
    "runtime": { "class": "cloud" },
    "expected": { "transcript": { "messages": [{ "role": "assistant", "content": "hi" }] } },
    "tolerance": { "level": "byte" },
});

let bundle = capture(&step, &CaptureOptions { signing_key: Some(kp.private_key) }).unwrap();
println!("CID: {}", sha256_hex(&jcs_bytes(&bundle).unwrap()));

let actual = json!({ "inputs": step["inputs"],
                     "output": { "transcript": step["expected"]["transcript"] } });
assert!(verify(&bundle, &actual).verified);
```

Run it:

```bash
cargo run --example quickstart
# bundle bytes : 673
# bundle CID   : sha256:07cb5f3bee7c357b9e9a485f53b36768e67c80b273ada6cd81885f186d7da1b0
# original     : PASS
# tampered     : FAIL (BadSignature:signature does not match payload)
```

## How it relates

| Repo | Language | Status |
|---|---|---|
| [`agent-rerun`](https://github.com/p-vbordei/agent-rerun) | TypeScript | Reference (source of truth). |
| [`agent-rerun-py`](https://github.com/p-vbordei/agent-rerun-py) | Python | Sibling port (PyPI). |
| [`agent-rerun-rs`](https://github.com/p-vbordei/agent-rerun-rs) | Rust | This port (crates.io). |

## Conformance

```bash
cargo test
```

Verified against the same fixture set as the TypeScript reference. Each `vectors/<name>/` directory carries a `bundle.rr`, `actual.json`, and `expected.json` — `verify()` output must match (`verified` flag plus every substring in `errorContains[]` / `warningContains[]`).

| Clause | Vector | Behaviour |
|---|---|---|
| C1 | `c1-byte-replay-passes` | Signed bundle + matching actual + byte tolerance → pass. |
| C2 | `c2-semantic-replay-passes` | Signed bundle + cosine ≥ threshold → pass. |
| C3 | `c3-mutated-bundle-rejected` | Edited bundle after signing → fail with `BadSignature`. |
| C4 | `c4-messages-mismatch-rejected` | Actual carries different messages → fail with `InputHashMismatch`. |

Plus seven bonus vectors covering schema strictness, embedding-dim mismatch, structural-unsupported, and fingerprint drift.

## Architecture

See [docs/architecture.md](docs/architecture.md).

## Development

```bash
git clone https://github.com/p-vbordei/agent-rerun-rs
cd agent-rerun-rs
cargo test
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
