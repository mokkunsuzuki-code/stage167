# MIT License © 2025 Motohiro Suzuki
"""
etsi_qkd014/models.py  (Stage165)

Minimal datamodel for ETSI GS QKD 014-ish API.

We keep it intentionally small and strict:
- Anything missing or malformed should fail closed at parsing time.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class StatusResponse:
    # ETSI 014 typical fields
    key_size_bits: int
    stored_key_count: int
    max_key_per_request: int
    max_key_size_bits: int

    @staticmethod
    def from_json(obj: Dict[str, Any]) -> "StatusResponse":
        # ETSI 014 commonly uses snake_case in examples
        # We accept both snake_case and camelCase where reasonable
        def _get_int(*names: str) -> int:
            for n in names:
                if n in obj:
                    v = obj[n]
                    if isinstance(v, int):
                        return v
                    # sometimes numeric fields appear as strings
                    if isinstance(v, str) and v.isdigit():
                        return int(v)
            raise ValueError(f"Missing int field: one of {names}")

        key_size = _get_int("key_size", "keySize", "key_size_bits", "keySizeBits")
        stored = _get_int("stored_key_count", "storedKeyCount")
        max_per = _get_int("max_key_per_request", "maxKeyPerRequest")
        max_size = _get_int("max_key_size", "maxKeySize", "max_key_size_bits", "maxKeySizeBits")

        return StatusResponse(
            key_size_bits=key_size,
            stored_key_count=stored,
            max_key_per_request=max_per,
            max_key_size_bits=max_size,
        )


@dataclass(frozen=True)
class KeyEntry:
    key_id: str
    key_bytes: bytes

    @staticmethod
    def from_json(obj: Dict[str, Any]) -> "KeyEntry":
        import base64

        key_id = obj.get("key_ID") or obj.get("key_id") or obj.get("keyId")
        key_b64 = obj.get("key") or obj.get("key_b64") or obj.get("keyB64")

        if not isinstance(key_id, str) or not key_id:
            raise ValueError("KeyEntry: missing key_ID")

        if not isinstance(key_b64, str) or not key_b64:
            raise ValueError("KeyEntry: missing key (base64)")

        try:
            kb = base64.b64decode(key_b64, validate=True)
        except Exception as e:
            raise ValueError(f"KeyEntry: invalid base64 key: {e}") from e

        return KeyEntry(key_id=key_id, key_bytes=kb)


@dataclass(frozen=True)
class EncKeysResponse:
    keys: List[KeyEntry]

    @staticmethod
    def from_json(obj: Dict[str, Any]) -> "EncKeysResponse":
        ks = obj.get("keys")
        if not isinstance(ks, list):
            raise ValueError("EncKeysResponse: missing keys list")
        keys = [KeyEntry.from_json(x) for x in ks]
        return EncKeysResponse(keys=keys)


@dataclass(frozen=True)
class DecKeysResponse:
    keys: List[KeyEntry]

    @staticmethod
    def from_json(obj: Dict[str, Any]) -> "DecKeysResponse":
        ks = obj.get("keys")
        if not isinstance(ks, list):
            raise ValueError("DecKeysResponse: missing keys list")
        keys = [KeyEntry.from_json(x) for x in ks]
        return DecKeysResponse(keys=keys)
