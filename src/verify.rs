//! Verify an actual record against a bundle per the bundle's tolerance level.

use serde::Serialize;
use serde_json::Value;

use crate::cosine::{cosine, decode_embedding};
use crate::error::Error;
use crate::hash::sha256_of_jcs;
use crate::schema::{validate_actual_record, validate_bundle};
use crate::sign::verify_bundle_signature;

#[derive(Debug, Clone, Serialize)]
pub struct VerifyResult {
    pub verified: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl VerifyResult {
    fn fail_with(err: String) -> Self {
        Self {
            verified: false,
            errors: vec![err],
            warnings: vec![],
        }
    }
}

/// Verify an actual record against a bundle per the bundle's tolerance level.
pub fn verify(bundle: &Value, actual: &Value) -> VerifyResult {
    if let Err(e) = validate_bundle(bundle) {
        return VerifyResult::fail_with(format!("SchemaViolation:bundle: {e}"));
    }
    if let Err(e) = validate_actual_record(actual) {
        return VerifyResult::fail_with(format!("SchemaViolation:actual: {e}"));
    }

    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // Signature (C3).
    if bundle.get("signature").is_some() {
        if let Err(e) = verify_bundle_signature(bundle) {
            errors.push(format!("BadSignature:{}", strip_crypto(&e)));
        }
    }

    // Fingerprint drift (SPEC §6).
    let bundle_fp = bundle["model"].get("fingerprint").and_then(Value::as_str);
    let actual_fp = actual
        .get("runtime")
        .and_then(|r| r.get("fingerprint"))
        .and_then(Value::as_str);
    if let (Some(bfp), Some(afp)) = (bundle_fp, actual_fp) {
        if bfp != afp {
            warnings.push(format!("FingerprintDrift:bundle={bfp},actual={afp}"));
        }
    }

    // Input hashes (C4 et al.)
    let a_inputs = &actual["inputs"];
    let b_inputs = &bundle["inputs"];
    match sha256_of_jcs(&a_inputs["system_prompt"]) {
        Ok(h)
            if h == b_inputs["system_prompt_sha256"]
                .as_str()
                .unwrap_or_default() => {}
        Ok(_) => errors.push("InputHashMismatch:system_prompt_sha256".into()),
        Err(e) => errors.push(format!("InputHashMismatch:system_prompt_sha256: {e}")),
    }
    match sha256_of_jcs(&a_inputs["messages"]) {
        Ok(h) if h == b_inputs["messages_sha256"].as_str().unwrap_or_default() => {}
        Ok(_) => errors.push("InputHashMismatch:messages_sha256".into()),
        Err(e) => errors.push(format!("InputHashMismatch:messages_sha256: {e}")),
    }
    if let Some(tools_hash) = b_inputs.get("tools_sha256").and_then(Value::as_str) {
        match a_inputs.get("tools") {
            None => errors.push("InputHashMismatch:tools_sha256".into()),
            Some(tools) => match sha256_of_jcs(tools) {
                Ok(h) if h == tools_hash => {}
                _ => errors.push("InputHashMismatch:tools_sha256".into()),
            },
        }
    }

    // Tolerance check.
    let level = bundle["tolerance"]["level"].as_str().unwrap_or("");
    let output = &actual["output"];
    match level {
        "byte" => match output.get("transcript") {
            None => {
                errors.push("TranscriptHashMismatch:actual.output.transcript missing".into());
            }
            Some(t) if t.is_null() => {
                errors.push("TranscriptHashMismatch:actual.output.transcript missing".into());
            }
            Some(t) => {
                let expected_hash = bundle["expected"]["transcript_sha256"]
                    .as_str()
                    .unwrap_or_default();
                match sha256_of_jcs(t) {
                    Ok(h) if h == expected_hash => {}
                    _ => errors.push("TranscriptHashMismatch".into()),
                }
            }
        },
        "semantic" => {
            let emb = output.get("embedding").and_then(Value::as_str);
            match emb {
                None | Some("") => errors.push(
                    "MissingEmbedding:actual.output.embedding required for semantic tolerance"
                        .into(),
                ),
                Some(actual_b64) => {
                    let exp_b64 = bundle["expected"]["semantic_embedding"]
                        .as_str()
                        .unwrap_or_default();
                    match (decode_embedding(exp_b64), decode_embedding(actual_b64)) {
                        (Ok(exp), Ok(act)) if exp.len() != act.len() => errors.push(format!(
                            "EmbeddingDimensionMismatch:expected {}, got {}",
                            exp.len(),
                            act.len()
                        )),
                        (Ok(exp), Ok(act)) => match cosine(&exp, &act) {
                            Ok(sim) => {
                                let threshold =
                                    bundle["tolerance"]["threshold"].as_f64().unwrap_or(0.0);
                                if (sim as f64) < threshold {
                                    errors.push(format!(
                                        "SemanticBelowThreshold:cosine={:.4},threshold={}",
                                        sim, threshold
                                    ));
                                }
                            }
                            Err(e) => errors.push(format!("SemanticError:{e}")),
                        },
                        (Err(e), _) | (_, Err(e)) => errors.push(format!("SemanticError:{e}")),
                    }
                }
            }
        }
        "structural" => errors.push("UnsupportedTolerance:structural".into()),
        _ => {} // schema already rejected
    }

    VerifyResult {
        verified: errors.is_empty(),
        errors,
        warnings,
    }
}

fn strip_crypto(e: &Error) -> String {
    match e {
        Error::Crypto(s) => s.clone(),
        other => other.to_string(),
    }
}
