# MIT License © 2025 Motohiro Suzuki
"""
etsi_qkd014/client.py  (Stage165)

Minimal ETSI GS QKD 014-ish REST client (HTTPS + JSON).

Endpoints (typical):
  GET  /api/v1/keys/{slave_SAE_ID}/status
  POST /api/v1/keys/{slave_SAE_ID}/enc_keys
  POST /api/v1/keys/{master_SAE_ID}/dec_keys

Notes:
- SAE_ID appears in URL path -> must be URL-encoded.
- Fail-closed: non-2xx or malformed JSON raises RuntimeError.
- Dev default: tls_verify=False for localhost self-signed cert.
"""

from __future__ import annotations

import json
import ssl
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from etsi_qkd014.models import StatusResponse, EncKeysResponse, DecKeysResponse


@dataclass
class ETSI014Client:
    base_url: str
    tls_verify: bool = False
    timeout_sec: float = 10.0

    def _ssl_context(self) -> ssl.SSLContext:
        if self.base_url.lower().startswith("https://"):
            if self.tls_verify:
                return ssl.create_default_context()
            # Dev: allow self-signed (localhost)
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        # http:// -> no ssl
        return None  # type: ignore[return-value]

    def _url(self, path: str) -> str:
        return self.base_url.rstrip("/") + path

    def _sae_path(self, sae_id: str) -> str:
        # SAE_ID goes in URL path segment -> quote it safely
        return urllib.parse.quote(sae_id, safe="")

    def _request_json(self, method: str, url: str, body: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        data = None
        headers = {"Accept": "application/json"}
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            data = raw
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url=url, method=method.upper(), data=data, headers=headers)

        ctx = self._ssl_context()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec, context=ctx) as resp:
                b = resp.read()
                try:
                    obj = json.loads(b.decode("utf-8"))
                except Exception as e:
                    raise RuntimeError(f"ETSI014Client: invalid JSON from {url}: {e}") from e
                if not isinstance(obj, dict):
                    raise RuntimeError(f"ETSI014Client: JSON root must be object from {url}")
                return obj
        except urllib.error.HTTPError as e:
            # read body for debug
            try:
                detail = e.read().decode("utf-8", errors="replace")
            except Exception:
                detail = "<no-body>"
            raise RuntimeError(f"ETSI014Client HTTPError {e.code} {e.reason} from {url}: {detail}") from e
        except Exception as e:
            raise RuntimeError(f"ETSI014Client request failed for {url}: {e}") from e

    def get_status(self, slave_sae_id: str) -> StatusResponse:
        path = f"/api/v1/keys/{self._sae_path(slave_sae_id)}/status"
        obj = self._request_json("GET", self._url(path), None)
        return StatusResponse.from_json(obj)

    def enc_keys(
        self,
        *,
        slave_sae_id: str,
        number: int = 1,
        size_bits: Optional[int] = None,
        additional_slave_SAE_IDs: Optional[List[str]] = None,
        extension_mandatory: Optional[Dict[str, Any]] = None,
        extension_optional: Optional[Dict[str, Any]] = None,
    ) -> EncKeysResponse:
        if number <= 0:
            raise RuntimeError("enc_keys: number must be > 0")
        body: Dict[str, Any] = {"number": number}
        if size_bits is not None:
            body["size"] = int(size_bits)
        if additional_slave_SAE_IDs:
            body["additional_slave_SAE_IDs"] = additional_slave_SAE_IDs
        if extension_mandatory is not None:
            body["extension_mandatory"] = extension_mandatory
        if extension_optional is not None:
            body["extension_optional"] = extension_optional

        path = f"/api/v1/keys/{self._sae_path(slave_sae_id)}/enc_keys"
        obj = self._request_json("POST", self._url(path), body)
        return EncKeysResponse.from_json(obj)

    def dec_keys(
        self,
        *,
        master_sae_id: str,
        key_ids: List[str],
        extension_mandatory: Optional[Dict[str, Any]] = None,
        extension_optional: Optional[Dict[str, Any]] = None,
    ) -> DecKeysResponse:
        if not key_ids:
            raise RuntimeError("dec_keys: key_ids must be non-empty")

        body: Dict[str, Any] = {"key_IDs": key_ids}
        if extension_mandatory is not None:
            body["extension_mandatory"] = extension_mandatory
        if extension_optional is not None:
            body["extension_optional"] = extension_optional

        path = f"/api/v1/keys/{self._sae_path(master_sae_id)}/dec_keys"
        obj = self._request_json("POST", self._url(path), body)
        return DecKeysResponse.from_json(obj)
