# MIT License © 2025 Motohiro Suzuki
"""
etsi_qkd014/mock_kme.py  (Stage165)

Local mock KME that speaks a minimal ETSI GS QKD 014-ish API over HTTPS.

Run (dev):
  python -m etsi_qkd014.mock_kme --host 127.0.0.1 --port 8443 \
    --crt devcerts/localhost.crt --key devcerts/localhost.key

Endpoints:
  GET  /api/v1/keys/<sae_id>/status
  POST /api/v1/keys/<sae_id>/enc_keys
  POST /api/v1/keys/<sae_id>/dec_keys

Behavior:
- enc_keys generates random keys, returns key_ID + base64(key).
- dec_keys returns keys for provided key_IDs (if known).
- status returns default constraints.

This is a DEV mock: no auth, no real KME policy, no key exhaustion model.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple
from urllib.parse import unquote


class _State:
    def __init__(self) -> None:
        # key_id -> raw bytes
        self.keys: Dict[str, bytes] = {}
        self.lock = threading.Lock()

        # Default "capabilities"
        self.key_size_bits = 256
        self.max_key_size_bits = 1024
        self.max_key_per_request = 32

    def make_keys(self, number: int, size_bits: int) -> List[Tuple[str, bytes]]:
        if size_bits <= 0:
            raise ValueError("size must be > 0")
        if size_bits % 8 != 0:
            raise ValueError("size must be multiple of 8 bits (bytes)")
        if size_bits > self.max_key_size_bits:
            raise ValueError("size exceeds max_key_size")
        if number <= 0 or number > self.max_key_per_request:
            raise ValueError("number invalid")

        out: List[Tuple[str, bytes]] = []
        nbytes = size_bits // 8

        with self.lock:
            for _ in range(number):
                kid = str(uuid.uuid4())
                kb = os.urandom(nbytes)
                self.keys[kid] = kb
                out.append((kid, kb))
        return out

    def get_keys(self, key_ids: List[str]) -> List[Tuple[str, bytes]]:
        out: List[Tuple[str, bytes]] = []
        with self.lock:
            for kid in key_ids:
                if kid in self.keys:
                    out.append((kid, self.keys[kid]))
        return out


STATE = _State()


class KMEHandler(BaseHTTPRequestHandler):
    server_version = "MockKME/Stage165"

    def _send(self, code: int, obj: Dict[str, Any]) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        data = self.rfile.read(length)
        obj = json.loads(data.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError("JSON body must be object")
        return obj

    def _path_parts(self) -> List[str]:
        # Keep raw path; split, then unquote SAE segment later
        p = self.path.split("?", 1)[0]
        return [x for x in p.split("/") if x]

    def do_GET(self) -> None:
        parts = self._path_parts()
        # /api/v1/keys/<sae_id>/status
        if len(parts) == 5 and parts[0] == "api" and parts[1] == "v1" and parts[2] == "keys" and parts[4] == "status":
            sae_id = unquote(parts[3])
            _ = sae_id  # unused in mock
            self._send(
                200,
                {
                    "key_size": STATE.key_size_bits,
                    "stored_key_count": len(STATE.keys),
                    "max_key_per_request": STATE.max_key_per_request,
                    "max_key_size": STATE.max_key_size_bits,
                },
            )
            return

        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        parts = self._path_parts()
        # /api/v1/keys/<sae_id>/enc_keys
        if len(parts) == 5 and parts[0] == "api" and parts[1] == "v1" and parts[2] == "keys" and parts[4] == "enc_keys":
            sae_id = unquote(parts[3])
            _ = sae_id  # unused in mock

            try:
                body = self._read_json()
                number = int(body.get("number", 1))
                size_bits = int(body.get("size", STATE.key_size_bits))
                pairs = STATE.make_keys(number=number, size_bits=size_bits)
                keys = [{"key_ID": kid, "key": base64.b64encode(kb).decode("ascii")} for kid, kb in pairs]
                self._send(200, {"keys": keys})
            except Exception as e:
                self._send(400, {"error": "bad_request", "detail": str(e)})
            return

        # /api/v1/keys/<sae_id>/dec_keys
        if len(parts) == 5 and parts[0] == "api" and parts[1] == "v1" and parts[2] == "keys" and parts[4] == "dec_keys":
            sae_id = unquote(parts[3])
            _ = sae_id  # unused in mock

            try:
                body = self._read_json()
                key_ids = body.get("key_IDs") or body.get("key_ids") or []
                if not isinstance(key_ids, list) or not all(isinstance(x, str) for x in key_ids):
                    raise ValueError("key_IDs must be list[str]")

                pairs = STATE.get_keys(key_ids)
                keys = [{"key_ID": kid, "key": base64.b64encode(kb).decode("ascii")} for kid, kb in pairs]
                # In real ETSI 014, missing/unauthorized IDs may lead to 401/404.
                # For dev, we return only those that exist.
                self._send(200, {"keys": keys})
            except Exception as e:
                self._send(400, {"error": "bad_request", "detail": str(e)})
            return

        self._send(404, {"error": "not_found"})

    def log_message(self, format: str, *args: Any) -> None:
        # Keep dev logs minimal
        return


def run_server(host: str, port: int, crt: str, key: str) -> None:
    httpd = HTTPServer((host, port), KMEHandler)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, keyfile=key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    print(f"[mock_kme] https://{host}:{port}  (cert={crt})")
    httpd.serve_forever()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--crt", default="devcerts/localhost.crt")
    ap.add_argument("--key", default="devcerts/localhost.key")
    args = ap.parse_args()
    run_server(args.host, args.port, args.crt, args.key)


if __name__ == "__main__":
    main()
