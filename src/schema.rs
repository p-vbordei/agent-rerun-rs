//! Schema validation for the bundle, actual record, and step record.
//!
//! Mirrors the TS Zod schema: `.strict()` (unknown keys rejected) plus the
//! conditional requirements from the spec (byte tolerance ⇒ transcript_sha256,
//! semantic tolerance ⇒ semantic_embedding + threshold).

use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;

use crate::error::Error;

static SHA256_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^sha256:[0-9a-f]{64}$").unwrap());

fn require_keys(obj: &Value, required: &[&str], allowed: &[&str], path: &str) -> Result<(), Error> {
    let map = obj
        .as_object()
        .ok_or_else(|| Error::Schema(format!("{path}: expected object")))?;
    for k in map.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(Error::Schema(format!("{path}: unrecognized key '{k}'")));
        }
    }
    for k in required {
        if !map.contains_key(*k) {
            return Err(Error::Schema(format!("{path}: missing required key '{k}'")));
        }
    }
    Ok(())
}

fn ensure_sha256(s: &Value, path: &str) -> Result<(), Error> {
    let s = s
        .as_str()
        .ok_or_else(|| Error::Schema(format!("{path}: expected sha256:<64-hex>")))?;
    if !SHA256_RE.is_match(s) {
        return Err(Error::Schema(format!("{path}: expected sha256:<64-hex>")));
    }
    Ok(())
}

fn is_integer(n: &Value) -> bool {
    n.as_i64().is_some() || n.as_u64().is_some()
}

fn validate_model(model: &Value, path: &str) -> Result<(), Error> {
    require_keys(
        model,
        &["vendor", "id"],
        &["vendor", "id", "fingerprint"],
        path,
    )?;
    let vendor = model["vendor"]
        .as_str()
        .ok_or_else(|| Error::Schema(format!("{path}.vendor: non-empty string required")))?;
    if vendor.is_empty() {
        return Err(Error::Schema(format!(
            "{path}.vendor: non-empty string required"
        )));
    }
    let id = model["id"]
        .as_str()
        .ok_or_else(|| Error::Schema(format!("{path}.id: non-empty string required")))?;
    if id.is_empty() {
        return Err(Error::Schema(format!(
            "{path}.id: non-empty string required"
        )));
    }
    if let Some(fp) = model.get("fingerprint") {
        if !fp.is_string() {
            return Err(Error::Schema(format!(
                "{path}.fingerprint: string required"
            )));
        }
    }
    Ok(())
}

fn validate_sampling(sampling: &Value, path: &str) -> Result<(), Error> {
    require_keys(
        sampling,
        &["temperature", "top_p"],
        &["temperature", "top_p", "seed", "max_tokens"],
        path,
    )?;
    if !sampling["temperature"].is_number() {
        return Err(Error::Schema(format!(
            "{path}.temperature: number required"
        )));
    }
    if !sampling["top_p"].is_number() {
        return Err(Error::Schema(format!("{path}.top_p: number required")));
    }
    if let Some(seed) = sampling.get("seed") {
        if !is_integer(seed) {
            return Err(Error::Schema(format!("{path}.seed: integer required")));
        }
    }
    if let Some(mt) = sampling.get("max_tokens") {
        let n = mt
            .as_i64()
            .filter(|v| *v > 0)
            .or_else(|| mt.as_u64().filter(|v| *v > 0).map(|v| v as i64));
        if n.is_none() {
            return Err(Error::Schema(format!(
                "{path}.max_tokens: positive integer required"
            )));
        }
    }
    Ok(())
}

fn validate_runtime(runtime: &Value, path: &str) -> Result<(), Error> {
    require_keys(runtime, &["class"], &["class", "tool_versions"], path)?;
    let class = runtime["class"]
        .as_str()
        .ok_or_else(|| Error::Schema(format!("{path}.class: string required")))?;
    match class {
        "cloud" | "local-vllm" | "local-transformers" => {}
        _ => {
            return Err(Error::Schema(format!(
                "{path}.class: must be one of 'cloud' | 'local-vllm' | 'local-transformers'"
            )))
        }
    }
    if let Some(tv) = runtime.get("tool_versions") {
        let map = tv
            .as_object()
            .ok_or_else(|| Error::Schema(format!("{path}.tool_versions: object required")))?;
        for (k, v) in map {
            if !v.is_string() {
                return Err(Error::Schema(format!(
                    "{path}.tool_versions.{k}: string required"
                )));
            }
        }
    }
    Ok(())
}

fn validate_tolerance(tolerance: &Value, path: &str) -> Result<(), Error> {
    require_keys(tolerance, &["level"], &["level", "threshold"], path)?;
    let level = tolerance["level"]
        .as_str()
        .ok_or_else(|| Error::Schema(format!("{path}.level: string required")))?;
    if !matches!(level, "byte" | "semantic" | "structural") {
        return Err(Error::Schema(format!(
            "{path}.level: must be one of 'byte' | 'semantic' | 'structural'"
        )));
    }
    if let Some(t) = tolerance.get("threshold") {
        if !t.is_number() {
            return Err(Error::Schema(format!("{path}.threshold: number required")));
        }
    }
    Ok(())
}

fn validate_signature(sig: &Value, path: &str) -> Result<(), Error> {
    require_keys(
        sig,
        &["alg", "pubkey", "sig"],
        &["alg", "pubkey", "sig"],
        path,
    )?;
    if sig["alg"].as_str() != Some("ed25519") {
        return Err(Error::Schema(format!("{path}.alg: must be 'ed25519'")));
    }
    let pubkey = sig["pubkey"]
        .as_str()
        .ok_or_else(|| Error::Schema(format!("{path}.pubkey: non-empty string required")))?;
    if pubkey.is_empty() {
        return Err(Error::Schema(format!(
            "{path}.pubkey: non-empty string required"
        )));
    }
    let sig_b = sig["sig"]
        .as_str()
        .ok_or_else(|| Error::Schema(format!("{path}.sig: non-empty string required")))?;
    if sig_b.is_empty() {
        return Err(Error::Schema(format!(
            "{path}.sig: non-empty string required"
        )));
    }
    Ok(())
}

/// Validate a bundle against the v0.1 schema.
pub fn validate_bundle(bundle: &Value) -> Result<(), Error> {
    require_keys(
        bundle,
        &[
            "rerun_version",
            "model",
            "sampling",
            "inputs",
            "runtime",
            "expected",
            "tolerance",
        ],
        &[
            "rerun_version",
            "model",
            "sampling",
            "inputs",
            "runtime",
            "expected",
            "tolerance",
            "signature",
        ],
        "bundle",
    )?;
    if bundle["rerun_version"].as_str() != Some("0.1") {
        return Err(Error::Schema("bundle.rerun_version: must be '0.1'".into()));
    }
    validate_model(&bundle["model"], "bundle.model")?;
    validate_sampling(&bundle["sampling"], "bundle.sampling")?;

    let inputs = &bundle["inputs"];
    require_keys(
        inputs,
        &["system_prompt_sha256", "messages_sha256"],
        &["system_prompt_sha256", "messages_sha256", "tools_sha256"],
        "bundle.inputs",
    )?;
    ensure_sha256(
        &inputs["system_prompt_sha256"],
        "bundle.inputs.system_prompt_sha256",
    )?;
    ensure_sha256(&inputs["messages_sha256"], "bundle.inputs.messages_sha256")?;
    if let Some(t) = inputs.get("tools_sha256") {
        ensure_sha256(t, "bundle.inputs.tools_sha256")?;
    }

    validate_runtime(&bundle["runtime"], "bundle.runtime")?;

    let expected = &bundle["expected"];
    require_keys(
        expected,
        &[],
        &["transcript_sha256", "semantic_embedding"],
        "bundle.expected",
    )?;
    if let Some(t) = expected.get("transcript_sha256") {
        ensure_sha256(t, "bundle.expected.transcript_sha256")?;
    }
    if let Some(e) = expected.get("semantic_embedding") {
        if !e.is_string() {
            return Err(Error::Schema(
                "bundle.expected.semantic_embedding: string required".into(),
            ));
        }
    }

    validate_tolerance(&bundle["tolerance"], "bundle.tolerance")?;

    // Conditional requirements.
    let level = bundle["tolerance"]["level"].as_str().unwrap_or("");
    if level == "byte" && expected.get("transcript_sha256").is_none() {
        return Err(Error::Schema(
            "bundle.expected.transcript_sha256: byte tolerance requires expected.transcript_sha256"
                .into(),
        ));
    }
    if level == "semantic" {
        if expected.get("semantic_embedding").is_none() {
            return Err(Error::Schema(
                "bundle.expected.semantic_embedding: semantic tolerance requires expected.semantic_embedding".into(),
            ));
        }
        if bundle["tolerance"].get("threshold").is_none() {
            return Err(Error::Schema(
                "bundle.tolerance.threshold: semantic tolerance requires tolerance.threshold"
                    .into(),
            ));
        }
    }

    if let Some(sig) = bundle.get("signature") {
        validate_signature(sig, "bundle.signature")?;
    }
    Ok(())
}

/// Validate an actual record against the v0.1 schema.
pub fn validate_actual_record(actual: &Value) -> Result<(), Error> {
    require_keys(
        actual,
        &["inputs", "output"],
        &["inputs", "output", "runtime"],
        "actual",
    )?;
    let inputs = &actual["inputs"];
    require_keys(
        inputs,
        &["system_prompt", "messages"],
        &["system_prompt", "messages", "tools"],
        "actual.inputs",
    )?;
    if !inputs["system_prompt"].is_string() {
        return Err(Error::Schema(
            "actual.inputs.system_prompt: string required".into(),
        ));
    }
    if !inputs["messages"].is_array() {
        return Err(Error::Schema(
            "actual.inputs.messages: array required".into(),
        ));
    }
    if let Some(t) = inputs.get("tools") {
        if !t.is_array() {
            return Err(Error::Schema("actual.inputs.tools: array required".into()));
        }
    }
    let output = &actual["output"];
    require_keys(output, &[], &["transcript", "embedding"], "actual.output")?;
    if let Some(e) = output.get("embedding") {
        if !e.is_string() {
            return Err(Error::Schema(
                "actual.output.embedding: string required".into(),
            ));
        }
    }
    if let Some(rt) = actual.get("runtime") {
        require_keys(rt, &[], &["fingerprint"], "actual.runtime")?;
        if let Some(fp) = rt.get("fingerprint") {
            if !fp.is_string() {
                return Err(Error::Schema(
                    "actual.runtime.fingerprint: string required".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Validate a step record (input to `capture`).
pub fn validate_step_record(step: &Value) -> Result<(), Error> {
    require_keys(
        step,
        &[
            "model",
            "sampling",
            "inputs",
            "runtime",
            "expected",
            "tolerance",
        ],
        &[
            "model",
            "sampling",
            "inputs",
            "runtime",
            "expected",
            "tolerance",
        ],
        "step",
    )?;
    validate_model(&step["model"], "step.model")?;
    validate_sampling(&step["sampling"], "step.sampling")?;
    let inputs = &step["inputs"];
    require_keys(
        inputs,
        &["system_prompt", "messages"],
        &["system_prompt", "messages", "tools"],
        "step.inputs",
    )?;
    if !inputs["system_prompt"].is_string() {
        return Err(Error::Schema(
            "step.inputs.system_prompt: string required".into(),
        ));
    }
    if !inputs["messages"].is_array() {
        return Err(Error::Schema("step.inputs.messages: array required".into()));
    }
    if let Some(t) = inputs.get("tools") {
        if !t.is_array() {
            return Err(Error::Schema("step.inputs.tools: array required".into()));
        }
    }
    validate_runtime(&step["runtime"], "step.runtime")?;
    let expected = &step["expected"];
    require_keys(
        expected,
        &[],
        &["transcript", "semantic_embedding"],
        "step.expected",
    )?;
    if let Some(e) = expected.get("semantic_embedding") {
        if !e.is_string() {
            return Err(Error::Schema(
                "step.expected.semantic_embedding: string required".into(),
            ));
        }
    }
    validate_tolerance(&step["tolerance"], "step.tolerance")?;
    Ok(())
}
