//! RFC 8785 JCS canonical JSON encoding.
//!
//! `serde_jcs` preserves u64/i64 above 2^53, but RFC 8785 requires every JSON
//! number be canonicalized through ECMA-262 ToString of an f64. We coerce large
//! integers to f64 before canonicalization to match the TypeScript reference
//! (which goes through `JSON.stringify` and inherits JS number precision).

use serde_json::{Number, Value};

use crate::error::Error;

const SAFE_INT: u64 = 1u64 << 53;

fn normalize_numbers(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, normalize_numbers(v)))
                .collect(),
        ),
        Value::Array(arr) => Value::Array(arr.into_iter().map(normalize_numbers).collect()),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u > SAFE_INT {
                    return Number::from_f64(u as f64)
                        .map(Value::Number)
                        .unwrap_or(Value::Number(n));
                }
            } else if let Some(i) = n.as_i64() {
                if i.unsigned_abs() > SAFE_INT {
                    return Number::from_f64(i as f64)
                        .map(Value::Number)
                        .unwrap_or(Value::Number(n));
                }
            }
            Value::Number(n)
        }
        other => other,
    }
}

/// UTF-8 bytes of the RFC 8785 JCS encoding of `value`.
pub fn jcs_bytes(value: &Value) -> Result<Vec<u8>, Error> {
    let normalized = normalize_numbers(value.clone());
    serde_jcs::to_string(&normalized)
        .map(|s| s.into_bytes())
        .map_err(|e| Error::Jcs(e.to_string()))
}
