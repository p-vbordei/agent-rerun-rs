//! Ed25519 signing/verification over the JCS bytes of a bundle (signature removed).

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde_json::{Map, Value};

use crate::error::Error;
use crate::jcs::jcs_bytes;

/// Raw 32-byte Ed25519 keypair.
#[derive(Clone, Debug)]
pub struct KeyPair {
    pub public_key: [u8; 32],
    pub private_key: [u8; 32],
}

/// Generate a random Ed25519 keypair (raw 32-byte halves).
pub fn generate_key_pair() -> KeyPair {
    let sk = SigningKey::generate(&mut OsRng);
    KeyPair {
        public_key: sk.verifying_key().to_bytes(),
        private_key: sk.to_bytes(),
    }
}

/// Sign a bundle's JCS bytes (without `signature`) and return a new bundle with a signature block.
pub fn sign_bundle(bundle: &Value, private_key: &[u8; 32]) -> Result<Value, Error> {
    let sk = SigningKey::from_bytes(private_key);
    let mut map = bundle
        .as_object()
        .ok_or_else(|| Error::Invalid("sign_bundle: bundle must be object".into()))?
        .clone();
    map.remove("signature");
    let payload = Value::Object(map.clone());
    let bytes = jcs_bytes(&payload)?;
    let sig: Signature = sk.sign(&bytes);
    let pub_bytes = sk.verifying_key().to_bytes();

    let mut signature = Map::new();
    signature.insert("alg".into(), Value::String("ed25519".into()));
    signature.insert("pubkey".into(), Value::String(B64.encode(pub_bytes)));
    signature.insert("sig".into(), Value::String(B64.encode(sig.to_bytes())));
    map.insert("signature".into(), Value::Object(signature));
    Ok(Value::Object(map))
}

/// Verify a bundle's signature. Unsigned bundles return `Ok(())`.
pub fn verify_bundle_signature(bundle: &Value) -> Result<(), Error> {
    let map = bundle
        .as_object()
        .ok_or_else(|| Error::Invalid("verify_bundle_signature: bundle must be object".into()))?;
    let Some(sig_block) = map.get("signature") else {
        return Ok(());
    };
    let pubkey_b64 = sig_block["pubkey"]
        .as_str()
        .ok_or_else(|| Error::Crypto("signature.pubkey missing".into()))?;
    let sig_b64 = sig_block["sig"]
        .as_str()
        .ok_or_else(|| Error::Crypto("signature.sig missing".into()))?;
    let pub_bytes = B64
        .decode(pubkey_b64)
        .map_err(|e| Error::Encoding(e.to_string()))?;
    let sig_bytes = B64
        .decode(sig_b64)
        .map_err(|e| Error::Encoding(e.to_string()))?;
    let pub_arr: [u8; 32] = pub_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("invalid pubkey length".into()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("invalid signature length".into()))?;
    let vk = VerifyingKey::from_bytes(&pub_arr).map_err(|e| Error::Crypto(e.to_string()))?;
    let signature = Signature::from_bytes(&sig_arr);

    let mut payload_map = map.clone();
    payload_map.remove("signature");
    let payload_bytes = jcs_bytes(&Value::Object(payload_map))?;
    vk.verify(&payload_bytes, &signature)
        .map_err(|_| Error::Crypto("signature does not match payload".into()))
}
