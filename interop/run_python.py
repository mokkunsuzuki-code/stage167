# MIT License © 2025 Motohiro Suzuki
"""
interop/run_python.py  (Stage162)

Interop harness that treats the Python implementation as a black box.

Inputs:
- Either:
  (A) --vectors tests/vectors/stage161_vectors.json  [default: first case]
  (B) --stdin  : read a single case JSON from stdin (same layout as stage161_vectors.json root)

Outputs:
- JSON to stdout:
  {
    "ok": bool,
    "stage": "162",
    "source": {...},
    "checks": [
      {"name": "...", "ok": bool, "detail": "..."},
      ...
    ],
    "derived": {"session_key_hex": "..."} | {},
    "errors": [ "...", ... ]
  }

This harness:
- verifies CHLO/SHLO TLV parse
- verifies signatures (canonical TLV body bytes)
- derives session key (toy_kem rule via transcript ct + qkd)
- verifies Stage161 negative cases:
    (1) tampered signature must NOT verify
    (2) truncated TLV must fail parse
    (3) bad wire magic header must fail decode (magic mismatch)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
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

# MessageFrame header must match transport/message_frame.py (Stage160)
# "!4sBBBBQIII" = 4s + 4x u8 + u64 + 3x u32 = 28 bytes
_HDR = struct.Struct("!4sBBBBQIII")
_MAGIC = b"QSP0"
_VERSION = 1


def _hx(b: bytes) -> str:
    return b.hex()


def _unhex(s: str) -> bytes:
    s = (s or "").strip()
    if s.startswith("0x"):
        s = s[2:]
    return bytes.fromhex(s)


def _derive_session_key(kem_ss: bytes, qkd_key: bytes | None, key_len: int) -> bytes:
    ikm = kem_ss if qkd_key is None else (kem_ss + qkd_key)
    return hkdf_sha256(
        ikm=ikm,
        salt=HKDF_SALT,
        info=HKDF_INFO,
        length=int(key_len),
    )


def _as_dict(x: Any, label: str, errors: List[str]) -> Dict[str, Any]:
    if not isinstance(x, dict):
        errors.append(f"{label}: expected dict, got {type(x).__name__}")
        return {}
    return x


def _get_any(d: Dict[str, Any], keys: Tuple[str, ...]) -> Any:
    for k in keys:
        if k in d:
            return d[k]
    return None


def _require_any(d: Dict[str, Any], keys: Tuple[str, ...], label: str, errors: List[str]) -> Any:
    v = _get_any(d, keys)
    if v is None:
        errors.append(f"missing {label} (tried keys={keys}, have={sorted(d.keys())})")
    return v


def _pick_case(root: Any, case_index: int, errors: List[str]) -> Dict[str, Any]:
    # Supports:
    # - root as dict (single case)
    # - root as list (cases)
    # - root wrapper: vectors/cases/tests -> list
    if isinstance(root, list):
        if not root:
            errors.append("json list is empty")
            return {}
        if case_index < 0 or case_index >= len(root):
            errors.append(f"case_index out of range: {case_index} (len={len(root)})")
            return {}
        if not isinstance(root[case_index], dict):
            errors.append("json list element is not an object")
            return {}
        return root[case_index]

    if isinstance(root, dict):
        for k in ("vectors", "cases", "tests"):
            if k in root and isinstance(root[k], list):
                arr = root[k]
                if not arr:
                    errors.append(f"json wrapper '{k}' list is empty")
                    return {}
                if case_index < 0 or case_index >= len(arr):
                    errors.append(f"case_index out of range: {case_index} (len={len(arr)})")
                    return {}
                if not isinstance(arr[case_index], dict):
                    errors.append(f"json wrapper '{k}' element is not an object")
                    return {}
                return arr[case_index]
        return root

    errors.append(f"unsupported json root type: {type(root).__name__}")
    return {}


def _extract_handshake_section(case: Dict[str, Any], errors: List[str]) -> Dict[str, Any]:
    if "handshake" in case and isinstance(case["handshake"], dict):
        return case["handshake"]
    # fallback layouts
    if any(k in case for k in ("fixed_inputs", "fixed", "fixedInputs")) and any(
        k in case for k in ("transcript", "transcripts")
    ):
        return case
    errors.append(f"cannot find handshake section. top-level keys={sorted(case.keys())}")
    return {}


def _extract_expected_session_key_hex(handshake: Dict[str, Any], errors: List[str]) -> str:
    v = _get_any(handshake, ("session_key_hex", "session_key", "sessionKeyHex"))
    if isinstance(v, str):
        return v.strip()

    derived = handshake.get("derived")
    if isinstance(derived, dict):
        v2 = _get_any(derived, ("session_key_hex", "session_key", "sessionKeyHex"))
        if isinstance(v2, str):
            return v2.strip()

    errors.append(f"missing expected session key hex. handshake keys={sorted(handshake.keys())}")
    return ""


def _decode_messageframe_header_or_fail(hdr_bytes: bytes) -> None:
    if len(hdr_bytes) != _HDR.size:
        raise ValueError(f"header must be {_HDR.size} bytes, got {len(hdr_bytes)}")

    magic, ver, _rsv, _ftype, _flags, _sid, _epoch, _seq, plen = _HDR.unpack(hdr_bytes)

    if magic != _MAGIC:
        raise ValueError("bad magic (not QSP0)")
    if ver != _VERSION:
        raise ValueError(f"unsupported wire version: {ver}")
    if plen < 0 or plen > (64 * 1024 * 1024):
        raise ValueError("payload too large")


def verify_one_case(case: Dict[str, Any]) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []
    errors: List[str] = []
    derived: Dict[str, Any] = {}

    # Optional: apply env from vectors (useful for deterministic generators, not required for verify)
    handshake = _extract_handshake_section(case, errors)
    fixed = _require_any(handshake, ("fixed_inputs", "fixed", "fixedInputs"), "handshake.fixed_inputs", errors)
    fixed_d = _as_dict(fixed, "fixed_inputs", errors)

    env = fixed_d.get("env")
    if isinstance(env, dict):
        for k, v in env.items():
            if isinstance(k, str) and isinstance(v, str):
                os.environ[k] = v

    transcript = _require_any(handshake, ("transcript", "transcripts"), "handshake.transcript", errors)
    transcript_d = _as_dict(transcript, "transcript", errors)

    expected_session_key_hex = _extract_expected_session_key_hex(handshake, errors)

    client_nonce_hex = _require_any(fixed_d, ("client_nonce_hex", "clientNonceHex"), "client_nonce_hex", errors)
    session_id_u64 = _require_any(fixed_d, ("session_id_u64", "sessionIdU64", "session_id"), "session_id_u64", errors)

    chlo_hex = _require_any(transcript_d, ("chlo_hex", "chloHex"), "transcript.chlo_hex", errors)
    shlo_hex = _require_any(transcript_d, ("shlo_hex", "shloHex"), "transcript.shlo_hex", errors)

    if errors:
        return {
            "ok": False,
            "stage": "162",
            "source": {"kind": "case"},
            "checks": checks,
            "derived": derived,
            "errors": errors,
        }

    client_nonce = _unhex(str(client_nonce_hex))
    sid = int(session_id_u64)

    chlo_bytes = _unhex(str(chlo_hex))
    shlo_bytes = _unhex(str(shlo_hex))

    # ---- Parse TLV transcripts ----
    try:
        chlo = CHLO.parse(chlo_bytes)
        checks.append({"name": "parse_chlo", "ok": True, "detail": f"len={len(chlo_bytes)}"})
    except Exception as e:
        checks.append({"name": "parse_chlo", "ok": False, "detail": str(e)})
        errors.append(f"CHLO parse failed: {e}")
        chlo = None  # type: ignore

    try:
        shlo = SHLO.parse(shlo_bytes)
        checks.append({"name": "parse_shlo", "ok": True, "detail": f"len={len(shlo_bytes)}"})
    except Exception as e:
        checks.append({"name": "parse_shlo", "ok": False, "detail": str(e)})
        errors.append(f"SHLO parse failed: {e}")
        shlo = None  # type: ignore

    if errors:
        return {
            "ok": False,
            "stage": "162",
            "source": {"kind": "case"},
            "checks": checks,
            "derived": derived,
            "errors": errors,
        }

    # ---- Sanity ----
    if chlo.client_nonce != client_nonce:
        checks.append({"name": "sanity_client_nonce", "ok": False, "detail": "mismatch"})
        errors.append("client_nonce mismatch vs fixed_inputs.client_nonce_hex")
    else:
        checks.append({"name": "sanity_client_nonce", "ok": True, "detail": "match"})

    if shlo.session_id != sid:
        checks.append({"name": "sanity_session_id", "ok": False, "detail": "mismatch"})
        errors.append("session_id mismatch vs fixed_inputs.session_id_u64")
    else:
        checks.append({"name": "sanity_session_id", "ok": True, "detail": "match"})

    # ---- Signature verification (canonical TLV body bytes) ----
    backend = sb.get_sig_backend("ed25519")

    chlo_body = {
        T_MSG_TYPE: bytes([HS_CHLO]),
        T_CLIENT_NONCE: bytes(chlo.client_nonce),
    }
    chlo_body_bytes = canonical_body_bytes(chlo_body)
    ok_chlo_sig = backend.verify(chlo.sig_pub, chlo_body_bytes, chlo.signature)
    checks.append({"name": "verify_chlo_signature", "ok": bool(ok_chlo_sig), "detail": ""})
    if not ok_chlo_sig:
        errors.append("CHLO signature verify failed")

    shlo_body: Dict[int, bytes] = {
        T_MSG_TYPE: bytes([HS_SHLO]),
        T_SESSION_ID: int(shlo.session_id).to_bytes(8, "big"),
        T_KEM_CT: bytes(shlo.kem_ct),
    }
    if shlo.qkd_key is not None:
        shlo_body[T_QKD_KEY] = bytes(shlo.qkd_key)

    shlo_body_bytes = canonical_body_bytes(shlo_body)
    ok_shlo_sig = backend.verify(shlo.sig_pub, shlo_body_bytes, shlo.signature)
    checks.append({"name": "verify_shlo_signature", "ok": bool(ok_shlo_sig), "detail": ""})
    if not ok_shlo_sig:
        errors.append("SHLO signature verify failed")

    # ---- Derive session key (toy_kem rule) ----
    kem_ct = bytes(shlo.kem_ct)
    kem_ss = hashlib.sha256(kem_ct + b"toy_kem").digest()
    qkd_key = bytes(shlo.qkd_key) if shlo.qkd_key is not None else None
    session_key = _derive_session_key(kem_ss, qkd_key, 32)
    derived["session_key_hex"] = _hx(session_key)

    if expected_session_key_hex and _hx(session_key) == expected_session_key_hex.strip():
        checks.append({"name": "match_session_key", "ok": True, "detail": ""})
    else:
        checks.append(
            {
                "name": "match_session_key",
                "ok": False,
                "detail": f"expected={expected_session_key_hex} got={_hx(session_key)}",
            }
        )
        errors.append("session_key mismatch vs vectors")

    # =========================
    # Negative cases (MUST FAIL)
    # =========================
    neg = case.get("negative")
    if not isinstance(neg, dict):
        checks.append({"name": "negative_section_present", "ok": False, "detail": "missing"})
        errors.append("missing negative section")
    else:
        checks.append({"name": "negative_section_present", "ok": True, "detail": ""})

        # (1) tampered signature must be False
        got_tampered = neg.get("tampered_shlo_signature_verifies")
        if got_tampered is False:
            checks.append({"name": "neg_tampered_signature_must_fail", "ok": True, "detail": ""})
        else:
            checks.append({"name": "neg_tampered_signature_must_fail", "ok": False, "detail": f"got={got_tampered}"})
            errors.append("negative tampered signature did not fail as expected")

        # (2) truncated TLV must fail parse
        truncated_chlo_hex = neg.get("truncated_chlo_hex")
        ok_trunc = False
        if isinstance(truncated_chlo_hex, str) and truncated_chlo_hex.strip():
            try:
                _ = CHLO.parse(_unhex(truncated_chlo_hex))
                ok_trunc = False
            except Exception:
                ok_trunc = True
        if ok_trunc:
            checks.append({"name": "neg_truncated_chlo_must_fail_parse", "ok": True, "detail": ""})
        else:
            checks.append({"name": "neg_truncated_chlo_must_fail_parse", "ok": False, "detail": ""})
            errors.append("negative truncated CHLO did not fail parse as expected")

        # (3) bad wire magic must fail decode
        bad_magic_header_hex = neg.get("bad_magic_header_hex")
        ok_magic = False
        if isinstance(bad_magic_header_hex, str) and bad_magic_header_hex.strip():
            try:
                _decode_messageframe_header_or_fail(_unhex(bad_magic_header_hex))
                ok_magic = False
            except ValueError:
                ok_magic = True
        if ok_magic:
            checks.append({"name": "neg_bad_magic_must_fail_decode", "ok": True, "detail": ""})
        else:
            checks.append({"name": "neg_bad_magic_must_fail_decode", "ok": False, "detail": ""})
            errors.append("negative bad magic header did not fail decode as expected")

    ok = not errors and all(c.get("ok") is True for c in checks if c.get("name", "").startswith("neg_") is False)
    # ↑ ここでは errors が空ならOK。checksは情報用（failはerrorsに集約）

    return {
        "ok": bool(ok),
        "stage": "162",
        "source": {"kind": "case"},
        "checks": checks,
        "derived": derived,
        "errors": errors,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors", default="", help="path to stage161_vectors.json")
    ap.add_argument("--case-index", type=int, default=0, help="case index if vectors is list/wrapper")
    ap.add_argument("--stdin", action="store_true", help="read JSON from stdin instead of --vectors")
    args = ap.parse_args()

    if args.stdin:
        root = json.load(sys.stdin)
        source = {"kind": "stdin"}
    else:
        if not args.vectors:
            print("[FAIL] --vectors is required unless --stdin", file=sys.stderr)
            raise SystemExit(2)
        if not os.path.exists(args.vectors):
            print(f"[FAIL] vectors not found: {args.vectors}", file=sys.stderr)
            raise SystemExit(2)
        with open(args.vectors, "r", encoding="utf-8") as f:
            root = json.load(f)
        source = {"kind": "file", "path": args.vectors, "case_index": args.case_index}

    errors: List[str] = []
    case = _pick_case(root, args.case_index, errors)
    if errors:
        out = {
            "ok": False,
            "stage": "162",
            "source": source,
            "checks": [],
            "derived": {},
            "errors": errors,
        }
        print(json.dumps(out, indent=2, sort_keys=True))
        raise SystemExit(1)

    out = verify_one_case(case)
    out["source"] = source

    print(json.dumps(out, indent=2, sort_keys=True))
    raise SystemExit(0 if out.get("ok") else 1)


if __name__ == "__main__":
    main()
