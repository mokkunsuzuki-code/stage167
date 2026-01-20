# MIT License © 2025 Motohiro Suzuki
"""
tests/vectors/gen_stage161_vectors.py  (Stage161)

Generate official test vectors + golden transcripts for Stage160-1 handshake TLV.

Outputs:
- tests/vectors/stage161_vectors.json

Includes:
- CHLO bytes (hex)
- SHLO bytes (hex)
- derived session key (hex)
- negative cases:
    - tampered signature must fail verify
    - bad wire magic must fail decode
    - truncated TLV must fail parse

Stage161 (value-up):
- Vectors must be 100% reproducible for third parties.
- Therefore, DO NOT depend on os.urandom(), toy_kem.encap(), or qkd urandom.
- Define fixed inputs explicitly (ct, qkd_key, sid, nonce, ed25519 seed).
"""

from __future__ import annotations

import os
import json
import binascii
import base64
import hashlib

from protocol.hs_tlv import (
    CHLO,
    SHLO,
    canonical_body_bytes,
    HS_CHLO,
    HS_SHLO,
    T_MSG_TYPE,
    T_CLIENT_NONCE,
)
from protocol.handshake import derive_session_key
from crypto.algorithms import AlgorithmSuite
from protocol.config import ProtocolConfig
import crypto.sig_backends as sb


def hx(b: bytes) -> str:
    return binascii.hexlify(b).decode("ascii")


def _write_json(path: str, obj) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)
        f.write("\n")


def _qkd_from_seed(seed_text: str) -> bytes:
    # Deterministic 32 bytes for vectors
    return hashlib.sha256(seed_text.encode("utf-8")).digest()


def main() -> None:
    # ---- Deterministic seeds (official vectors) ----
    os.environ["QSP_ED25519_SK_B64"] = base64.b64encode(b"\x11" * 32).decode("ascii")

    # These are documented inputs (not used as RNG)
    os.environ["QSP_TOY_KEM_SEED"] = "stage161-toy-kem-seed"
    os.environ["QSP_QKD_SEED"] = "stage161-qkd-seed"

    suite = AlgorithmSuite(
        supported_sigs=["ed25519"],
        supported_kems=["toy_kem"],
        supported_aeads=["aes-gcm"],
    )
    cfg = ProtocolConfig(
        suite=suite,
        sig_alg="ed25519",
        kem_alg="toy_kem",
        key_len=32,
        enable_qkd=True,
        qkd_seed=1234,
    )

    # ---- Fixed inputs (public, reproducible) ----
    client_nonce = b"\x22" * 16
    sid = int.from_bytes(b"\x33" * 8, "big")

    # KEM vectors:
    # We define ct explicitly and define kem_ss by toy rule.
    # toy_kem decap rule: kem_ss = SHA256(ct || b"toy_kem")
    kem_ct = b"\x44" * 32
    kem_ss = hashlib.sha256(kem_ct + b"toy_kem").digest()

    qkd_key = _qkd_from_seed(os.environ["QSP_QKD_SEED"])

    # ---- Client builds CHLO (deterministic Ed25519 key from env) ----
    sig_client = cfg.suite.get_sig(cfg.sig_alg)

    chlo_body = {
        T_MSG_TYPE: bytes([HS_CHLO]),
        T_CLIENT_NONCE: client_nonce,
    }
    chlo_body_bytes = canonical_body_bytes(chlo_body)
    chlo_sig = sig_client.sign(chlo_body_bytes)

    chlo = CHLO(
        client_nonce=client_nonce,
        sig_pub=sig_client.public_key_bytes(),
        signature=chlo_sig,
    )
    chlo_bytes = chlo.to_bytes()

    # ---- Server verifies CHLO ----
    backend = sb.get_sig_backend(cfg.sig_alg)
    if not backend.verify(chlo.sig_pub, chlo_body_bytes, chlo.signature):
        raise RuntimeError("vector generation failed: client verify")

    # ---- Server builds SHLO (deterministic) ----
    sig_server = cfg.suite.get_sig(cfg.sig_alg)

    shlo_tmp = SHLO(
        session_id=sid,
        kem_ct=kem_ct,
        qkd_key=qkd_key,
        sig_pub=sig_server.public_key_bytes(),
        signature=b"",
    )
    shlo_body_bytes = canonical_body_bytes(shlo_tmp.body_fields())
    shlo_sig = sig_server.sign(shlo_body_bytes)

    shlo = SHLO(
        session_id=sid,
        kem_ct=kem_ct,
        qkd_key=qkd_key,
        sig_pub=sig_server.public_key_bytes(),
        signature=shlo_sig,
    )
    shlo_bytes = shlo.to_bytes()

    # ---- Client verifies SHLO ----
    shlo_parsed = SHLO.parse(shlo_bytes)
    shlo_body_bytes_2 = canonical_body_bytes(shlo_parsed.body_fields())
    if not backend.verify(shlo_parsed.sig_pub, shlo_body_bytes_2, shlo_parsed.signature):
        raise RuntimeError("vector generation failed: server verify")

    # ---- Derive session key (canonical) ----
    session_key = derive_session_key(kem_ss, shlo_parsed.qkd_key, cfg.key_len)

    # ---- Negative cases ----
    neg = {}

    # (1) tamper SHLO signature (flip 1 bit) => verify must be False
    bad_sig = bytearray(shlo_parsed.signature)
    bad_sig[0] ^= 0x01
    neg["tampered_shlo_signature_verifies"] = backend.verify(
        shlo_parsed.sig_pub, shlo_body_bytes_2, bytes(bad_sig)
    )

    # (2) bad wire magic example (MessageFrame should reject)
    # Header layout: 4sBBBBQIII (24 bytes)
    neg["bad_magic_header_hex"] = hx(b"NOPE" + b"\x01\x00\x01\x00" + b"\x00" * 16)

    # (3) truncated TLV example (cut off in value)
    neg["truncated_chlo_hex"] = hx(chlo_bytes[:-3])

    out = {
        "stage": "161",
        "wire": {"magic": "QSP0", "version": 1},
        "handshake": {
            "cfg": {
                "sig_alg": cfg.sig_alg,
                "kem_alg": cfg.kem_alg,
                "enable_qkd": cfg.enable_qkd,
                "key_len": cfg.key_len,
            },
            "fixed_inputs": {
                "client_nonce_hex": hx(client_nonce),
                "session_id_u64": sid,
                "kem_ct_hex": hx(kem_ct),
                "qkd_key_hex": hx(qkd_key),
                "env": {
                    "QSP_ED25519_SK_B64": os.environ["QSP_ED25519_SK_B64"],
                    "QSP_TOY_KEM_SEED": os.environ["QSP_TOY_KEM_SEED"],
                    "QSP_QKD_SEED": os.environ["QSP_QKD_SEED"],
                },
            },
            "transcript": {
                "chlo_hex": hx(chlo_bytes),
                "shlo_hex": hx(shlo_bytes),
            },
            "derived": {
                "session_key_hex": hx(session_key),
            },
        },
        "negative": neg,
        "notes": [
            "This file is a test vector set for re-implementations.",
            "Toy rules for vectors:",
            " - kem_ss = SHA256(kem_ct || 'toy_kem')",
            " - qkd_key = SHA256(QSP_QKD_SEED utf8)",
            "Do NOT treat toy_kem/qkd as secure; research prototype.",
        ],
    }

    _write_json("tests/vectors/stage161_vectors.json", out)
    print("[ok] wrote tests/vectors/stage161_vectors.json")


if __name__ == "__main__":
    main()
