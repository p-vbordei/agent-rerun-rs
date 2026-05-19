//! SHA-256 hashing helpers.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::jcs::jcs_bytes;

/// Hex-encoded SHA-256 prefixed with `sha256:`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

/// SHA-256 of the RFC 8785 JCS encoding of `value`.
pub fn sha256_of_jcs(value: &Value) -> Result<String, Error> {
    let bytes = jcs_bytes(value)?;
    Ok(sha256_hex(&bytes))
}
