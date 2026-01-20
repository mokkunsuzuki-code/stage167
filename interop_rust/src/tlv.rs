// MIT License © 2025 Motohiro Suzuki

use std::collections::BTreeMap;

pub const VERSION: u16 = 1;

// Handshake types (preamble last u16)
pub const HS_CHLO: u16 = 0x0100;
pub const HS_SHLO: u16 = 0x0200;

// Tags (from Stage161 vectors shape)
pub const T_SIG_PUB: u16 = 0x0010;
pub const T_SIGNATURE: u16 = 0x0011;

pub const T_CLIENT_NONCE: u16 = 0x0200;

pub const T_SESSION_ID: u16 = 0x0300;
pub const T_KEM_CT: u16 = 0x0004;
pub const T_QKD_KEY: u16 = 0x0005;

#[derive(Debug, Clone)]
pub struct CHLO {
    pub hs_type: u16,
    pub client_nonce: Vec<u8>,
    pub sig_pub: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SHLO {
    pub hs_type: u16,
    pub session_id: u64,
    pub kem_ct: Vec<u8>,
    pub qkd_key: Option<Vec<u8>>,
    pub sig_pub: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedTlv {
    pub version: u16,
    pub hs_type: u16,
    pub fields: BTreeMap<u16, Vec<u8>>,
}

pub fn parse_chlo(bytes: &[u8]) -> Result<CHLO, String> {
    let p = parse_tlv(bytes)?;
    if p.version != VERSION {
        return Err(format!("unsupported version: {}", p.version));
    }
    if p.hs_type != HS_CHLO {
        return Err(format!("unexpected hs_type: 0x{:04x}", p.hs_type));
    }

    let client_nonce = must_get(&p.fields, T_CLIENT_NONCE, "client_nonce")?;
    let sig_pub = must_get(&p.fields, T_SIG_PUB, "sig_pub")?;
    let signature = must_get(&p.fields, T_SIGNATURE, "signature")?;

    Ok(CHLO {
        hs_type: p.hs_type,
        client_nonce,
        sig_pub,
        signature,
    })
}

pub fn parse_shlo(bytes: &[u8]) -> Result<SHLO, String> {
    let p = parse_tlv(bytes)?;
    if p.version != VERSION {
        return Err(format!("unsupported version: {}", p.version));
    }
    if p.hs_type != HS_SHLO {
        return Err(format!("unexpected hs_type: 0x{:04x}", p.hs_type));
    }

    let sid_bytes = must_get(&p.fields, T_SESSION_ID, "session_id")?;
    if sid_bytes.len() != 8 {
        return Err("session_id must be 8 bytes".to_string());
    }
    let session_id = u64::from_be_bytes(sid_bytes.as_slice().try_into().unwrap());

    let kem_ct = must_get(&p.fields, T_KEM_CT, "kem_ct")?;
    let qkd_key = p.fields.get(&T_QKD_KEY).cloned();

    let sig_pub = must_get(&p.fields, T_SIG_PUB, "sig_pub")?;
    let signature = must_get(&p.fields, T_SIGNATURE, "signature")?;

    Ok(SHLO {
        hs_type: p.hs_type,
        session_id,
        kem_ct,
        qkd_key,
        sig_pub,
        signature,
    })
}

/// Preamble (8 bytes):
/// [0..2]  version u16 (BE)
/// [2..4]  reserved u16 (BE)
/// [4..6]  reserved u16 (BE)  (vectors use 0x0001)
/// [6..8]  hs_type u16 (BE)
///
/// TLV repeated:
/// tag u16 (BE) + len u32 (BE) + value bytes
pub fn parse_tlv(bytes: &[u8]) -> Result<ParsedTlv, String> {
    if bytes.len() < 8 {
        return Err("tlv truncated (preamble)".to_string());
    }
    let version = u16::from_be_bytes([bytes[0], bytes[1]]);
    let hs_type = u16::from_be_bytes([bytes[6], bytes[7]]);

    let mut i = 8usize;
    let mut fields: BTreeMap<u16, Vec<u8>> = BTreeMap::new();

    while i < bytes.len() {
        if i + 2 + 4 > bytes.len() {
            return Err("tlv truncated (header)".to_string());
        }
        let tag = u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        i += 2;

        // ★重要：len は u32 BIG-ENDIAN（Stage161 vectorsに一致）
        let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        i += 4;

        if i + len > bytes.len() {
            return Err("tlv truncated (value)".to_string());
        }
        let v = bytes[i..i + len].to_vec();
        i += len;

        fields.insert(tag, v);
    }

    Ok(ParsedTlv {
        version,
        hs_type,
        fields,
    })
}

pub fn must_get(map: &BTreeMap<u16, Vec<u8>>, tag: u16, label: &str) -> Result<Vec<u8>, String> {
    map.get(&tag)
        .cloned()
        .ok_or_else(|| format!("missing {label} (tag=0x{tag:04x})"))
}

/// Canonical body bytes: sorted by tag asc, encode as:
/// tag u16be + len u32be + value
pub fn canonical_body(fields: &BTreeMap<u16, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    for (&tag, v) in fields.iter() {
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&(v.len() as u32).to_be_bytes());
        out.extend_from_slice(v);
    }
    out
}
