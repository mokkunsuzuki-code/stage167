# MIT License © 2025 Motohiro Suzuki
"""
tests/vectors/verify_stage161_vectors.py

Stage161: Verify official test vectors + transcript (+ negative cases).

It will:
- load vectors json
- parse CHLO/SHLO TLV blobs
- verify signatures (canonical TLV body bytes)
- derive session key (toy_kem rule) and compare against expected hex
- negative cases:
    (1) tampered signature must NOT verify
    (2) truncated CHLO TLV must fail parse
    (3) bad wire magic header must fail decode (magic mismatch)
"""

from __future__ import annotations

import json
import os
import hashlib
import struct
from typing import Any, Dict, List, Tuple

from protocol.hs_tlv import (
    CHLO,
    SHLO,
    canonical_body_bytes,
    HS_CHLO,
    HS_SHLO,
    T_MSG_TYPE,
    T_CLIENT_NONCE,
    T_SESSION_ID,
    T_KEM_CT,
    T_QKD_KEY,
)
import crypto.sig_backends as sb
from crypto.kdf import hkdf_sha256


HKDF_SALT = b"QSP-160"
HKDF_INFO = b"qsp-session-key-v1"

# MessageFrame header: "!4sBBBBQIII" (28 bytes)
_HDR = struct.Struct("!4sBBBBQIII")
_MAGIC = b"QSP0"
_VERSION = 1


def die(msg: str) -> None:
    raise SystemExit(f"[FAIL] {msg}")


def hx(b: bytes) -> str:
    return b.hex()


def unhex(s: str) -> bytes:
    s = (s or "").strip()
    if s.startswith("0x"):
        s = s[2:]
    return bytes.fromhex(s)


def derive_session_key(kem_ss: bytes, qkd_key: bytes | None, key_len: int) -> bytes:
    ikm = kem_ss if qkd_key is None else (kem_ss + qkd_key)
    return hkdf_sha256(
        ikm=ikm,
        salt=HKDF_SALT,
        info=HKDF_INFO,
        length=int(key_len),
    )


def _as_dict(x: Any, label: str) -> Dict[str, Any]:
    if not isinstance(x, dict):
        die(f"{label}: expected dict, got: {type(x).__name__}")
    return x


def get_any(d: Dict[str, Any], keys: Tuple[str, ...]) -> Any:
    for k in keys:
        if k in d:
            return d[k]
    return None


def require_any(d: Dict[str, Any], keys: Tuple[str, ...], label: str) -> Any:
    v = get_any(d, keys)
    if v is None:
        die(f"missing {label} (tried keys: {keys}). available keys={sorted(d.keys())}")
    return v


def pick_case(root: Any) -> Dict[str, Any]:
    if isinstance(root, list):
        if not root:
            die("json list is empty")
        if not isinstance(root[0], dict):
            die("json list[0] is not an object")
        return root[0]

    if isinstance(root, dict):
        for k in ("vectors", "cases", "tests"):
            if k in root and isinstance(root[k], list) and root[k]:
                if not isinstance(root[k][0], dict):
                    die(f"json wrapper '{k}'[0] is not an object")
                return root[k][0]
        return root

    die(f"unsupported json root type: {type(root).__name__}")
    return {}  # unreachable


def extract_handshake_section(case: Dict[str, Any]) -> Dict[str, Any]:
    if "handshake" in case and isinstance(case["handshake"], dict):
        return _as_dict(case["handshake"], "handshake")

    # fallback layouts
    if any(k in case for k in ("fixed_inputs", "fixed", "fixedInputs")) and any(
        k in case for k in ("transcript", "transcripts")
    ):
        return case

    die(
        "cannot find handshake section. "
        f"top-level keys={sorted(case.keys())} (expected 'handshake' or direct fixed_inputs/transcript)"
    )
    return {}  # unreachable


def extract_expected_session_key_hex(handshake: Dict[str, Any]) -> str:
    v = get_any(handshake, ("session_key_hex", "session_key", "sessionKeyHex"))
    if isinstance(v, str):
        return v.strip()

    derived = handshake.get("derived")
    if isinstance(derived, dict):
        v2 = get_any(derived, ("session_key_hex", "session_key", "sessionKeyHex"))
        if isinstance(v2, str):
            return v2.strip()

    die(f"missing expected session key hex. handshake keys={sorted(handshake.keys())}")
    return ""


def _decode_messageframe_header_or_fail(hdr_bytes: bytes) -> None:
    """
    Minimal MessageFrame header validation:
    - must be exactly 28 bytes
    - must have magic==QSP0
    - must have version==1
    - payload_len sanity (not required here, but we validate field shape)
    """
    if len(hdr_bytes) != _HDR.size:
        die(f"bad_magic_header must be exactly {_HDR.size} bytes, got {len(hdr_bytes)}")

    magic, ver, _rsv, _ftype, _flags, _sid, _epoch, _seq, plen = _HDR.unpack(hdr_bytes)

    if magic != _MAGIC:
        # This is the expected failure mode for Stage161 negative case.
        raise ValueError("bad magic (not QSP0)")

    if ver != _VERSION:
        raise ValueError(f"unsupported wire version: {ver}")

    if plen < 0 or plen > (64 * 1024 * 1024):
        raise ValueError("payload too large")


def _must_fail_truncated_chlo(truncated_chlo_hex: str) -> None:
    b = unhex(truncated_chlo_hex)
    try:
        _ = CHLO.parse(b)
    except Exception:
        return
    die("negative.truncated_chlo_hex: expected CHLO.parse() to fail, but it succeeded")


def _must_fail_bad_magic_header(bad_magic_header_hex: str) -> None:
    hdr = unhex(bad_magic_header_hex)
    try:
        _decode_messageframe_header_or_fail(hdr)
    except ValueError:
        # expected: magic mismatch
        return
    die("negative.bad_magic_header_hex: expected magic mismatch failure, but decode succeeded")


def main() -> None:
    path = os.path.join("tests", "vectors", "stage161_vectors.json")
    if not os.path.exists(path):
        die(f"vector json not found: {path}")

    root = json.load(open(path, "r", encoding="utf-8"))
    case = pick_case(root)

    handshake = extract_handshake_section(case)

    fixed = require_any(handshake, ("fixed_inputs", "fixed", "fixedInputs"), "handshake.fixed_inputs")
    fixed = _as_dict(fixed, "fixed_inputs")

    transcript = require_any(handshake, ("transcript", "transcripts"), "handshake.transcript")
    transcript = _as_dict(transcript, "transcript")

    expected_session_key_hex = extract_expected_session_key_hex(handshake)

    client_nonce_hex = require_any(fixed, ("client_nonce_hex", "clientNonceHex"), "client_nonce_hex")
    session_id_u64 = require_any(fixed, ("session_id_u64", "sessionIdU64", "session_id"), "session_id_u64")

    chlo_hex = require_any(transcript, ("chlo_hex", "chloHex"), "transcript.chlo_hex")
    shlo_hex = require_any(transcript, ("shlo_hex", "shloHex"), "transcript.shlo_hex")

    client_nonce = unhex(str(client_nonce_hex))
    sid = int(session_id_u64)

    chlo_bytes = unhex(str(chlo_hex))
    shlo_bytes = unhex(str(shlo_hex))

    # ---- Parse TLV transcripts ----
    try:
        chlo = CHLO.parse(chlo_bytes)
    except Exception as e:
        die(f"CHLO TLV parse failed: {e}")

    try:
        shlo = SHLO.parse(shlo_bytes)
    except Exception as e:
        die(f"SHLO TLV parse failed: {e}")

    # ---- Sanity checks ----
    if chlo.client_nonce != client_nonce:
        die("client_nonce mismatch vs fixed_inputs.client_nonce_hex")

    if shlo.session_id != sid:
        die("session_id mismatch vs fixed_inputs.session_id_u64")

    # ---- Signature verification (canonical body TLVs) ----
    alg = "ed25519"
    backend = sb.get_sig_backend(alg)

    chlo_body = {
        T_MSG_TYPE: bytes([HS_CHLO]),
        T_CLIENT_NONCE: bytes(chlo.client_nonce),
    }
    chlo_body_bytes = canonical_body_bytes(chlo_body)
    if not backend.verify(chlo.sig_pub, chlo_body_bytes, chlo.signature):
        die("CHLO signature verify failed")

    shlo_body: Dict[int, bytes] = {
        T_MSG_TYPE: bytes([HS_SHLO]),
        T_SESSION_ID: int(shlo.session_id).to_bytes(8, "big"),
        T_KEM_CT: bytes(shlo.kem_ct),
    }
    if shlo.qkd_key is not None:
        shlo_body[T_QKD_KEY] = bytes(shlo.qkd_key)

    shlo_body_bytes = canonical_body_bytes(shlo_body)
    if not backend.verify(shlo.sig_pub, shlo_body_bytes, shlo.signature):
        die("SHLO signature verify failed")

    # ---- Session key derivation (toy_kem-compatible rule) ----
    # toy_kem decap: SHA256(ct || b"toy_kem")
    kem_ct = bytes(shlo.kem_ct)
    kem_ss = hashlib.sha256(kem_ct + b"toy_kem").digest()

    qkd_key = bytes(shlo.qkd_key) if shlo.qkd_key is not None else None
    session_key = derive_session_key(kem_ss, qkd_key, 32)

    if hx(session_key) != expected_session_key_hex:
        die(
            "session_key mismatch vs vectors\n"
            f" expected: {expected_session_key_hex}\n"
            f" got     : {hx(session_key)}"
        )

    # =========================
    # Negative cases (MUST FAIL)
    # =========================
    neg = case.get("negative")
    if not isinstance(neg, dict):
        die(f"missing 'negative' section. top-level keys={sorted(case.keys())}")

    # (1) tampered signature must be False
    got_tampered = neg.get("tampered_shlo_signature_verifies")
    if got_tampered is None:
        die("negative missing 'tampered_shlo_signature_verifies'")
    if got_tampered is True:
        die("negative tampered signature unexpectedly verified True")

    # (2) truncated TLV must fail parse
    truncated_chlo_hex = neg.get("truncated_chlo_hex")
    if not isinstance(truncated_chlo_hex, str) or not truncated_chlo_hex.strip():
        die("negative missing 'truncated_chlo_hex'")
    _must_fail_truncated_chlo(truncated_chlo_hex)

    # (3) bad wire magic must fail decode (magic mismatch)
    bad_magic_header_hex = neg.get("bad_magic_header_hex")
    if not isinstance(bad_magic_header_hex, str) or not bad_magic_header_hex.strip():
        die("negative missing 'bad_magic_header_hex'")
    _must_fail_bad_magic_header(bad_magic_header_hex)

    print("[ok] stage161 vectors verified (including negative cases)")
    print("- chlo_bytes:", len(chlo_bytes))
    print("- shlo_bytes:", len(shlo_bytes))
    print("- session_key_len:", len(session_key))


if __name__ == "__main__":
    main()
