//! agent-rerun quickstart: capture a step, sign it, verify, then tamper.
//!
//! Run with:
//!     cargo run --example quickstart

use agent_rerun::{capture, generate_key_pair, jcs_bytes, sha256_hex, verify, CaptureOptions};
use serde_json::{json, Value};

fn main() {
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

    let bundle = capture(
        &step,
        &CaptureOptions {
            signing_key: Some(kp.private_key),
        },
    )
    .expect("capture");

    let bytes = jcs_bytes(&bundle).expect("jcs");
    let cid = sha256_hex(&bytes);
    println!("bundle bytes : {}", bytes.len());
    println!("bundle CID   : {}", cid);

    let actual = json!({
        "inputs": step["inputs"],
        "output": { "transcript": step["expected"]["transcript"] },
    });

    let result = verify(&bundle, &actual);
    println!(
        "original     : {}",
        if result.verified { "PASS" } else { "FAIL" }
    );
    assert!(result.verified, "{:?}", result.errors);

    // Tamper: bump temperature after signing.
    let mut tampered = bundle.as_object().unwrap().clone();
    let mut sampling = tampered["sampling"].as_object().unwrap().clone();
    sampling.insert("temperature".into(), json!(0.7));
    tampered.insert("sampling".into(), Value::Object(sampling));
    let tampered = Value::Object(tampered);

    let tampered_result = verify(&tampered, &actual);
    let status = if tampered_result.verified {
        "PASS".to_string()
    } else {
        format!("FAIL ({})", tampered_result.errors[0])
    };
    println!("tampered     : {}", status);
    assert!(!tampered_result.verified);
}
