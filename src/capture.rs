//! Build a v0.1 bundle from a step record, optionally signing it.

use serde_json::{Map, Value};

use crate::error::Error;
use crate::hash::sha256_of_jcs;
use crate::schema::{validate_bundle, validate_step_record};
use crate::sign::sign_bundle;

/// Options for `capture`. Provide a 32-byte Ed25519 private key to sign the bundle.
#[derive(Default, Clone, Debug)]
pub struct CaptureOptions {
    pub signing_key: Option<[u8; 32]>,
}

/// Build a `rerun.json` v0.1 bundle from a step record, optionally signing it.
pub fn capture(step: &Value, opts: &CaptureOptions) -> Result<Value, Error> {
    validate_step_record(step)?;

    let step_inputs = &step["inputs"];
    let mut inputs_block = Map::new();
    inputs_block.insert(
        "system_prompt_sha256".into(),
        Value::String(sha256_of_jcs(&step_inputs["system_prompt"])?),
    );
    inputs_block.insert(
        "messages_sha256".into(),
        Value::String(sha256_of_jcs(&step_inputs["messages"])?),
    );
    if let Some(tools) = step_inputs.get("tools") {
        if !tools.is_null() {
            inputs_block.insert("tools_sha256".into(), Value::String(sha256_of_jcs(tools)?));
        }
    }

    let mut expected_block = Map::new();
    let step_expected = &step["expected"];
    if let Some(transcript) = step_expected.get("transcript") {
        if !transcript.is_null() {
            expected_block.insert(
                "transcript_sha256".into(),
                Value::String(sha256_of_jcs(transcript)?),
            );
        }
    }
    if let Some(emb) = step_expected.get("semantic_embedding") {
        if !emb.is_null() {
            expected_block.insert("semantic_embedding".into(), emb.clone());
        }
    }

    let mut bundle = Map::new();
    bundle.insert("rerun_version".into(), Value::String("0.1".into()));
    bundle.insert("model".into(), step["model"].clone());
    bundle.insert("sampling".into(), step["sampling"].clone());
    bundle.insert("inputs".into(), Value::Object(inputs_block));
    bundle.insert("runtime".into(), step["runtime"].clone());
    bundle.insert("expected".into(), Value::Object(expected_block));
    bundle.insert("tolerance".into(), step["tolerance"].clone());

    let bundle_value = Value::Object(bundle);
    validate_bundle(&bundle_value)?;

    match opts.signing_key {
        Some(ref key) => sign_bundle(&bundle_value, key),
        None => Ok(bundle_value),
    }
}
