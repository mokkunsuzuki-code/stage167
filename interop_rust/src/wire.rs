// MIT License © 2025 Motohiro Suzuki

/// Stage160 MessageFrame header:
/// struct "!4sBBBBQIII" => 4s + 4*u8 + u64 + 3*u32 = 28 bytes
///
/// Python側と同じチェック:
/// - magic == "QSP0"
/// - version == 1
/// - plen <= 64MB
pub fn decode_messageframe_header_or_fail(hdr: &[u8]) -> Result<(), String> {
    if hdr.len() != 28 {
        return Err(format!("header must be 28 bytes, got {}", hdr.len()));
    }

    let magic = &hdr[0..4];
    let ver = hdr[4];

    if magic != b"QSP0" {
        return Err("bad magic (not QSP0)".to_string());
    }
    if ver != 1 {
        return Err(format!("unsupported wire version: {}", ver));
    }

    // payload len: last u32
    let plen = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    if plen > 64 * 1024 * 1024 {
        return Err("payload too large".to_string());
    }
    Ok(())
}
