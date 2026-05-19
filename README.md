# agent-rerun (Rust)

> **Portable reproducibility seed bundle for AI-agent steps.** Rust port of [`@p-vbordei/agent-rerun`](https://github.com/p-vbordei/agent-rerun) — passes the same C1–C4 conformance vectors.

[![CI](https://github.com/p-vbordei/agent-rerun-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/p-vbordei/agent-rerun-rs/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/agent-rerun.svg)](https://crates.io/crates/agent-rerun)
[![spec: v0.1 stable](https://img.shields.io/badge/spec-v0.1%20stable-blue)](./SPEC.md)
[![license: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-green)](./LICENSE)

A `rerun.json` v0.1 bundle pins the inputs, sampling parameters, and expected output of one LLM step so any compatible runtime can reproduce it within a declared tolerance. The bundle is one JSON file, JCS-canonical bytes in, Ed25519-signed out.

```rust
use agent_rerun::{capture, verify, CaptureOptions, generate_key_pair};
use serde_json::json;

let kp = generate_key_pair();

let step = json!({
    "model": { "vendor": "anthropic", "id": "claude-opus-4-7" },
    "sampling": { "temperature": 0, "top_p": 1, "seed": 42 },
    "inputs": {
        "system_prompt": "you are a helpful assistant",
        "messages": [{ "role": "user", "content": "say hi" }],
    },
    "runtime": { "class": "cloud" },
    "expected": { "transcript": { "messages": [{ "role": "assistant", "content": "hi" }] } },
    "tolerance": { "level": "byte" },
});

let bundle = capture(&step, &CaptureOptions { signing_key: Some(kp.private_key) }).unwrap();

let actual = json!({
    "inputs": {
        "system_prompt": step["inputs"]["system_prompt"],
        "messages": step["inputs"]["messages"],
    },
    "output": { "transcript": step["expected"]["transcript"] },
});
let result = verify(&bundle, &actual);
assert!(result.verified);
```

## Install

```bash
cargo add agent-rerun
```

## Conformance

This port is verified against the same fixture set as the TypeScript reference. Each `vectors/<name>/` directory carries a `bundle.rr` (JCS-canonical bytes), an `actual.json`, and an `expected.json`. The Rust `verify()` output must match `expected.json` (verified flag plus every substring in `errorContains[]` / `warningContains[]`).

```bash
cargo test
```

| Clause | Vector | Behavior |
|---|---|---|
| C1 | `c1-byte-replay-passes` | Signed bundle + matching actual + byte tolerance → pass. |
| C2 | `c2-semantic-replay-passes` | Signed bundle + cosine ≥ threshold → pass. |
| C3 | `c3-mutated-bundle-rejected` | Edited bundle after signing → fail with BadSignature. |
| C4 | `c4-messages-mismatch-rejected` | Actual carries different messages → fail with InputHashMismatch. |

Plus seven bonus vectors covering schema strictness, embedding dim mismatch, structural-unsupported, and fingerprint drift.

## RFC 8785 number precision

RFC 8785 §3.2.2.3 requires every JSON number be canonicalized through ECMA-262 ToString of an f64. `serde_jcs` preserves u64/i64 above 2^53. This port runs a `normalize_numbers` walker (in `src/jcs.rs`) that coerces large integers to f64 before canonicalization, matching the JavaScript reference's behaviour.

## Where it fits

- [`agent-rerun`](https://github.com/p-vbordei/agent-rerun) — TS reference (this port's source of truth).
- [`agent-rerun-py`](https://github.com/p-vbordei/agent-rerun-py) — Python port (same vectors).
- [`agent-scroll-rs`](https://github.com/p-vbordei/agent-scroll-rs) — canonical transcript hashed into `expected.transcript_sha256`.

## License

Apache 2.0 — see [LICENSE](./LICENSE).
