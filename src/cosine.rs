//! Cosine similarity + base64 little-endian float32 embedding codec.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

use crate::error::Error;

/// Cosine similarity of two equal-length non-zero vectors.
pub fn cosine(a: &[f32], b: &[f32]) -> Result<f32, Error> {
    if a.len() != b.len() {
        return Err(Error::Invalid(format!(
            "cosine: dimension mismatch ({} vs {})",
            a.len(),
            b.len()
        )));
    }
    let mut dot = 0.0_f64;
    let mut na = 0.0_f64;
    let mut nb = 0.0_f64;
    for i in 0..a.len() {
        let x = a[i] as f64;
        let y = b[i] as f64;
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    if na == 0.0 || nb == 0.0 {
        return Err(Error::Invalid("cosine: zero-magnitude vector".into()));
    }
    Ok((dot / (na.sqrt() * nb.sqrt())) as f32)
}

/// Encode a float32 slice as base64 (little-endian, the JS native order).
pub fn encode_embedding(v: &[f32]) -> String {
    let mut raw = Vec::with_capacity(v.len() * 4);
    for f in v {
        raw.extend_from_slice(&f.to_le_bytes());
    }
    B64.encode(&raw)
}

/// Decode a base64 string into a Vec<f32>.
pub fn decode_embedding(b64: &str) -> Result<Vec<f32>, Error> {
    let raw = B64
        .decode(b64)
        .map_err(|e| Error::Encoding(e.to_string()))?;
    if raw.len() % 4 != 0 {
        return Err(Error::Encoding(format!(
            "decode_embedding: byte length {} is not a multiple of 4 (Float32)",
            raw.len()
        )));
    }
    let mut out = Vec::with_capacity(raw.len() / 4);
    for chunk in raw.chunks_exact(4) {
        let arr = [chunk[0], chunk[1], chunk[2], chunk[3]];
        out.push(f32::from_le_bytes(arr));
    }
    Ok(out)
}
