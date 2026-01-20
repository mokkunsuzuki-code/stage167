// MIT License © 2025 Motohiro Suzuki

use hkdf::Hkdf;
use sha2::Sha256;

const HKDF_SALT: &[u8] = b"QSP-160";
const HKDF_INFO: &[u8] = b"qsp-session-key-v1";

pub fn derive_session_key(kem_ss: &[u8], qkd_key: Option<&[u8]>, key_len: usize) -> Result<Vec<u8>, String> {
    let mut ikm = Vec::new();
    ikm.extend_from_slice(kem_ss);
    if let Some(q) = qkd_key {
        ikm.extend_from_slice(q);
    }

    let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &ikm);
    let mut out = vec![0u8; key_len];
    hk.expand(HKDF_INFO, &mut out)
        .map_err(|_| "hkdf expand failed".to_string())?;
    Ok(out)
}
