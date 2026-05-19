# Architecture — agent-rerun (Rust)

## Goal

Port the [`agent-rerun` v0.1 spec](../SPEC.md) to idiomatic Rust. The port is **byte-determinism-compatible** with the [TypeScript reference](https://github.com/p-vbordei/agent-rerun): given the same step record and signing key, both implementations produce the same JCS-canonical bundle bytes and the same Ed25519 signature, and both accept/reject the shared conformance vectors identically.

## Module map

The Rust crate mirrors the TS reference module-for-module so changes in either repo are easy to cross-reference.

| Rust (`src/`) | TS reference (`src/`) | Responsibility |
|---|---|---|
| `jcs.rs` | `jcs.ts` | RFC 8785 JCS bytes via `serde_jcs`, with a `normalize_numbers` walker (see below). |
| `hash.rs` | `hash.ts` | `sha256:<hex>` of arbitrary bytes / of JCS bytes. |
| `cosine.rs` | `cosine.ts` | float32 base64 codec + cosine similarity. |
| `schema.rs` | `schema.ts` (Zod) | Hand-rolled strict validation for bundle / actual / step records. |
| `sign.rs` | `sign.ts` | Ed25519 sign/verify of JCS-canonical bundle bytes (signature field stripped). |
| `capture.rs` | `capture.ts` | Step record → bundle, optional sign. |
| `verify.rs` | `verify.ts` | Bundle + actual record → `VerifyResult { verified, errors, warnings }`. |
| `error.rs` | (TS uses `Error` subclasses) | One `thiserror` enum for the crate. |

There is no CLI module in v0.1 — the crate is library-only. CLI parity with the TS / Python ports is deferred to a follow-up.

## Dependency choices

- **`ed25519-dalek 2.x`** with `rand_core`. Standard, audited, byte-for-byte interoperable with libsodium and the Python `cryptography` Ed25519 path.
- **`serde_jcs`** for RFC 8785 canonicalization, with a defensive number normalizer (see "Byte-determinism invariants" below).
- **`serde_json` with `preserve_order`**. JCS sorts keys at canonicalization time, but we still want stable insertion order during construction so that intermediate `Value` debugging output matches between repos.
- **`sha2`**, **`base64`**, **`thiserror`**, **`regex`**, **`once_cell`** — the usual minimal Rust crypto/parsing toolkit. No async runtime, no `tokio`.

## Byte-determinism invariants

Two implementations are interoperable iff they agree on:

1. **JCS bytes.** RFC 8785 §3.2.2.3 requires every JSON number be canonicalized through ECMA-262 `ToString` of an f64. `serde_jcs` preserves `u64`/`i64` precision *above* 2^53, which means a payload containing `9_007_199_254_740_993` would canonicalize differently than the TS reference (where `JSON.stringify` inherits JS number precision). Defensively, `src/jcs.rs::normalize_numbers` walks every value and coerces `|n| > 2^53` integers to `f64` before handing the tree to `serde_jcs`. The current v0.1 schema does not expose any integer field large enough to trigger this — `sampling.seed` and `sampling.max_tokens` are the only integers, and both are bounded — but the walker keeps the port future-proof for v0.2 additions and for user-supplied content inside `messages`/`tools`.
2. **Hash format.** Always `sha256:<64-lower-hex>`. The `sha256:` prefix is part of the string. There is no separate "raw digest" path.
3. **Signature payload.** Ed25519 signs `JCS(bundle without "signature")`. The `signature` field is removed *before* canonicalization, then re-attached. This is the only ordering of operations that survives JSON key reordering.
4. **Embedding encoding.** Little-endian float32 base64. `encode_embedding` / `decode_embedding` round-trip; the conformance vectors pin the format.

## Public API

```rust
pub use capture::{capture, CaptureOptions};
pub use cosine::{cosine, decode_embedding, encode_embedding};
pub use error::Error;
pub use hash::{sha256_hex, sha256_of_jcs};
pub use jcs::jcs_bytes;
pub use schema::{validate_actual_record, validate_bundle, validate_step_record};
pub use sign::{generate_key_pair, sign_bundle, verify_bundle_signature, KeyPair};
pub use verify::{verify, VerifyResult};
```

All inputs are `&serde_json::Value`. We could expose typed structs, but that locks downstream users into our schema crate version. Passing `Value` lets callers serialize from anywhere (`serde::Deserialize`, hand-built maps, the `json!` macro) and keeps the API surface tiny.

## Testing strategy

`cargo test`:

- **11 conformance vectors** + 7 unit tests in `tests/conformance.rs`. Each `vectors/<name>/` directory carries the same `bundle.rr`, `actual.json`, `expected.json` triple as the TS reference. `all_vectors_pass` asserts `verified` plus every substring listed under `errorContains[]` / `warningContains[]`. Unit tests cover JCS roundtrip, hashing, cosine + embeddings, signing, schema strictness, byte/semantic/structural tolerance, and the fixed test key.

Full suite under 50 ms on a 2023 M3.
