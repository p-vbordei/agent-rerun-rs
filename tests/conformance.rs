//! Conformance suite: walk every fixture under `vectors/` and assert `verify` matches expected.
//!
//! Also runs round-trip unit checks for capture/sign/verify, the embedding codec, and the
//! schema validators. Mirrors the TS reference plus the Python port's coverage so any future
//! cross-language regression surfaces here.

use std::fs;
use std::path::PathBuf;

use agent_rerun::{
    capture, decode_embedding, encode_embedding, generate_key_pair, sha256_hex, sha256_of_jcs,
    sign_bundle, validate_actual_record, validate_bundle, validate_step_record, verify,
    verify_bundle_signature, CaptureOptions,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::{json, Value};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

#[derive(serde::Deserialize)]
struct Expected {
    verified: bool,
    #[serde(default, rename = "errorContains")]
    error_contains: Vec<String>,
    #[serde(default, rename = "warningContains")]
    warning_contains: Vec<String>,
}

#[test]
fn all_vectors_pass() {
    let dir = vectors_dir();
    let mut names: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let e = e.ok()?;
            if e.path().is_dir() {
                Some(e.file_name().to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    assert!(
        !names.is_empty(),
        "no vector subdirectories found in {dir:?}"
    );

    let mut failures: Vec<String> = Vec::new();
    for name in &names {
        let vdir = dir.join(name);
        let bundle: Value =
            serde_json::from_slice(&fs::read(vdir.join("bundle.rr")).unwrap()).unwrap();
        let actual: Value =
            serde_json::from_slice(&fs::read(vdir.join("actual.json")).unwrap()).unwrap();
        let expected: Expected =
            serde_json::from_slice(&fs::read(vdir.join("expected.json")).unwrap()).unwrap();

        let result = verify(&bundle, &actual);
        let mut issues: Vec<String> = Vec::new();
        if result.verified != expected.verified {
            issues.push(format!(
                "expected verified={}, got verified={}; errors={:?}; warnings={:?}",
                expected.verified, result.verified, result.errors, result.warnings
            ));
        }
        for needle in &expected.error_contains {
            if !result.errors.iter().any(|e| e.contains(needle)) {
                issues.push(format!(
                    "expected an error containing {needle:?}, got {:?}",
                    result.errors
                ));
            }
        }
        for needle in &expected.warning_contains {
            if !result.warnings.iter().any(|w| w.contains(needle)) {
                issues.push(format!(
                    "expected a warning containing {needle:?}, got {:?}",
                    result.warnings
                ));
            }
        }
        if !issues.is_empty() {
            failures.push(format!("FAIL {name}:\n  - {}", issues.join("\n  - ")));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ----------------------------- unit tests ------------------------------- //

fn base_step() -> Value {
    json!({
        "model": { "vendor": "anthropic", "id": "claude-opus-4-7" },
        "sampling": { "temperature": 0, "top_p": 1, "seed": 42 },
        "inputs": {
            "system_prompt": "you are a helpful assistant",
            "messages": [{ "role": "user", "content": "say hi" }],
        },
        "runtime": { "class": "cloud" },
        "expected": { "transcript": { "messages": [{ "role": "assistant", "content": "hi" }] } },
        "tolerance": { "level": "byte" },
    })
}

#[test]
fn sha256_hex_known_empty() {
    assert_eq!(
        sha256_hex(b""),
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn sha256_of_jcs_matches_canonical() {
    let value = json!({ "b": 1, "a": 2 });
    let h = sha256_of_jcs(&value).unwrap();
    // JCS sorts keys → {"a":2,"b":1}
    assert_eq!(h, sha256_hex(br#"{"a":2,"b":1}"#));
}

#[test]
fn cosine_and_embedding_roundtrip() {
    let v = [1.0_f32, -2.5, 0.0, 3.25];
    let b = encode_embedding(&v);
    let back = decode_embedding(&b).unwrap();
    assert_eq!(back.as_slice(), &v);
}

#[test]
fn capture_then_verify_byte_passes() {
    let step = base_step();
    let bundle = capture(&step, &CaptureOptions::default()).unwrap();
    let actual = json!({
        "inputs": {
            "system_prompt": step["inputs"]["system_prompt"],
            "messages": step["inputs"]["messages"],
        },
        "output": { "transcript": step["expected"]["transcript"] },
    });
    let r = verify(&bundle, &actual);
    assert!(r.verified, "errors={:?}", r.errors);
}

#[test]
fn capture_then_sign_and_verify_signature() {
    let kp = generate_key_pair();
    let step = base_step();
    let bundle = capture(
        &step,
        &CaptureOptions {
            signing_key: Some(kp.private_key),
        },
    )
    .unwrap();
    assert!(bundle.get("signature").is_some());
    verify_bundle_signature(&bundle).unwrap();

    // Mutating after sign must invalidate.
    let mut tampered = bundle.clone();
    tampered["sampling"]["temperature"] = json!(0.7);
    assert!(verify_bundle_signature(&tampered).is_err());
}

#[test]
fn fixed_test_key_signs_and_verifies() {
    let key_doc: Value =
        serde_json::from_slice(&fs::read(vectors_dir().join("test-key.json")).unwrap()).unwrap();
    let priv_b64 = key_doc["privateKey"].as_str().unwrap();
    let priv_bytes: [u8; 32] = B64.decode(priv_b64).unwrap().as_slice().try_into().unwrap();
    let bundle = capture(
        &base_step(),
        &CaptureOptions {
            signing_key: Some(priv_bytes),
        },
    )
    .unwrap();
    verify_bundle_signature(&bundle).unwrap();
    assert_eq!(
        bundle["signature"]["pubkey"].as_str().unwrap(),
        key_doc["publicKey"].as_str().unwrap()
    );
}

#[test]
fn sign_bundle_strips_existing_signature() {
    let kp1 = generate_key_pair();
    let kp2 = generate_key_pair();
    let bundle = capture(
        &base_step(),
        &CaptureOptions {
            signing_key: Some(kp1.private_key),
        },
    )
    .unwrap();
    let resigned = sign_bundle(&bundle, &kp2.private_key).unwrap();
    verify_bundle_signature(&resigned).unwrap();
}

#[test]
fn schema_rejects_extra_bundle_field() {
    let bundle = capture(&base_step(), &CaptureOptions::default()).unwrap();
    let mut with_extra = bundle.as_object().unwrap().clone();
    with_extra.insert("MYSTERY".into(), json!("extra"));
    assert!(validate_bundle(&Value::Object(with_extra)).is_err());
}

#[test]
fn schema_rejects_extra_inputs_field() {
    let bundle = capture(&base_step(), &CaptureOptions::default()).unwrap();
    let mut bundle_map = bundle.as_object().unwrap().clone();
    let mut inputs = bundle_map["inputs"].as_object().unwrap().clone();
    inputs.insert(
        "fake_sha256".into(),
        json!(format!("sha256:{}", "0".repeat(64))),
    );
    bundle_map.insert("inputs".into(), Value::Object(inputs));
    assert!(validate_bundle(&Value::Object(bundle_map)).is_err());
}

#[test]
fn schema_rejects_bad_version() {
    let bundle = capture(&base_step(), &CaptureOptions::default()).unwrap();
    let mut map = bundle.as_object().unwrap().clone();
    map.insert("rerun_version".into(), json!("0.2"));
    assert!(validate_bundle(&Value::Object(map)).is_err());
}

#[test]
fn schema_byte_requires_transcript_sha256() {
    let bundle = capture(&base_step(), &CaptureOptions::default()).unwrap();
    let mut map = bundle.as_object().unwrap().clone();
    map.insert("expected".into(), json!({}));
    assert!(validate_bundle(&Value::Object(map)).is_err());
}

#[test]
fn schema_step_record_rejects_extra() {
    let mut step = base_step().as_object().unwrap().clone();
    step.insert("MYSTERY".into(), json!("x"));
    assert!(validate_step_record(&Value::Object(step)).is_err());
}

#[test]
fn schema_actual_rejects_extra_inputs_field() {
    let actual = json!({
        "inputs": { "system_prompt": "s", "messages": [], "BAD": 1 },
        "output": {},
    });
    assert!(validate_actual_record(&actual).is_err());
}

#[test]
fn verify_tools_hash_mismatch() {
    let mut step = base_step();
    step["inputs"]["tools"] = json!([{ "name": "echo", "args": "string" }]);
    let bundle = capture(&step, &CaptureOptions::default()).unwrap();
    let actual = json!({
        "inputs": {
            "system_prompt": step["inputs"]["system_prompt"],
            "messages": step["inputs"]["messages"],
            "tools": [{ "name": "OTHER", "args": "string" }],
        },
        "output": { "transcript": step["expected"]["transcript"] },
    });
    let r = verify(&bundle, &actual);
    assert!(r.errors.iter().any(|e| e.contains("tools_sha256")));
}

#[test]
fn verify_tools_hash_missing_in_actual() {
    let mut step = base_step();
    step["inputs"]["tools"] = json!([{ "name": "echo" }]);
    let bundle = capture(&step, &CaptureOptions::default()).unwrap();
    let actual = json!({
        "inputs": {
            "system_prompt": step["inputs"]["system_prompt"],
            "messages": step["inputs"]["messages"],
        },
        "output": { "transcript": step["expected"]["transcript"] },
    });
    let r = verify(&bundle, &actual);
    assert!(r.errors.iter().any(|e| e.contains("tools_sha256")));
}

#[test]
fn verify_byte_missing_transcript_in_actual() {
    let step = base_step();
    let bundle = capture(&step, &CaptureOptions::default()).unwrap();
    let actual = json!({
        "inputs": {
            "system_prompt": step["inputs"]["system_prompt"],
            "messages": step["inputs"]["messages"],
        },
        "output": {},
    });
    let r = verify(&bundle, &actual);
    assert!(!r.verified);
    assert!(r
        .errors
        .iter()
        .any(|e| e.contains("TranscriptHashMismatch")));
}

#[test]
fn verify_semantic_missing_embedding() {
    let mut step = base_step();
    step["expected"] = json!({ "semantic_embedding": encode_embedding(&[1.0, 0.0]) });
    step["tolerance"] = json!({ "level": "semantic", "threshold": 0.5 });
    let bundle = capture(&step, &CaptureOptions::default()).unwrap();
    let actual = json!({
        "inputs": {
            "system_prompt": step["inputs"]["system_prompt"],
            "messages": step["inputs"]["messages"],
        },
        "output": {},
    });
    let r = verify(&bundle, &actual);
    assert!(r.errors.iter().any(|e| e.contains("MissingEmbedding")));
}
