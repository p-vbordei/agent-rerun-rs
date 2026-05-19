//! agent-rerun — portable reproducibility seed bundle for AI-agent steps.
//!
//! Rust port of [`@p-vbordei/agent-rerun`](https://github.com/p-vbordei/agent-rerun).
//! Passes the same C1–C4 conformance vectors as the TypeScript reference.

pub mod capture;
pub mod cosine;
pub mod error;
pub mod hash;
pub mod jcs;
pub mod schema;
pub mod sign;
pub mod verify;

pub use capture::{capture, CaptureOptions};
pub use cosine::{cosine, decode_embedding, encode_embedding};
pub use error::Error;
pub use hash::{sha256_hex, sha256_of_jcs};
pub use jcs::jcs_bytes;
pub use schema::{validate_actual_record, validate_bundle, validate_step_record};
pub use sign::{generate_key_pair, sign_bundle, verify_bundle_signature, KeyPair};
pub use verify::{verify, VerifyResult};
