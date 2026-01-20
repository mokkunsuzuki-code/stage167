// MIT License © 2025 Motohiro Suzuki

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(s.trim())
        .map_err(|e| format!("base64 decode failed: {e}"))
}

/// Verify Ed25519 signature (pk 32 bytes, sig 64 bytes)
pub fn verify_ed25519(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let pk32: [u8; 32] = match pk.try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig64: [u8; 64] = match sig.try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };

    let vk = match VerifyingKey::from_bytes(&pk32) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig = Signature::from_bytes(&sig64);
    vk.verify(msg, &sig).is_ok()
}
