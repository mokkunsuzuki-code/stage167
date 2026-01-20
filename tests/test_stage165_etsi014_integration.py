# MIT License © 2025 Motohiro Suzuki
"""
tests/test_stage165_etsi014_integration.py  (Stage165)

Integration test:
- Starts mock KME over HTTPS with devcerts.
- Calls ETSI014Client status/enc_keys/dec_keys
- Calls ETSI014KeySource.provide and checks it returns bytes.

Run:
  python -m unittest -v tests.test_stage165_etsi014_integration
"""

from __future__ import annotations

import os
import threading
import time
import unittest

from etsi_qkd014.client import ETSI014Client
from etsi_qkd014.mock_kme import run_server
from keysources.etsi_qkd014 import ETSI014Config, ETSI014KeySource


HOST = "127.0.0.1"
PORT = 8444
BASE_URL = f"https://{HOST}:{PORT}"

MASTER = "urn:qsp:sae:client:dev"
SLAVE = "urn:qsp:sae:server:dev"


class TestStage165ETSI014(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        crt = os.path.join("devcerts", "localhost.crt")
        key = os.path.join("devcerts", "localhost.key")

        cls._thr = threading.Thread(
            target=run_server,
            args=(HOST, PORT, crt, key),
            daemon=True,
        )
        cls._thr.start()
        time.sleep(0.2)  # give server a moment

    def test_client_flow(self) -> None:
        c = ETSI014Client(base_url=BASE_URL, tls_verify=False)

        st = c.get_status(SLAVE)
        self.assertGreaterEqual(st.key_size_bits, 8)

        enc = c.enc_keys(slave_sae_id=SLAVE, number=1, size_bits=st.key_size_bits)
        self.assertEqual(len(enc.keys), 1)
        kid = enc.keys[0].key_id
        kb = enc.keys[0].key_bytes
        self.assertTrue(kid)
        self.assertEqual(len(kb) * 8, st.key_size_bits)

        dec = c.dec_keys(master_sae_id=MASTER, key_ids=[kid])
        self.assertEqual(len(dec.keys), 1)
        self.assertEqual(dec.keys[0].key_id, kid)
        self.assertEqual(dec.keys[0].key_bytes, kb)

    def test_keysource_provide(self) -> None:
        ks = ETSI014KeySource(
            ETSI014Config(
                kme_base_url=BASE_URL,
                master_sae_id=MASTER,
                slave_sae_id=SLAVE,
                tls_verify=False,
            )
        )
        km = ks.provide(b"dummy_transcript")
        self.assertTrue(km.qkd)
        self.assertIsNone(km.kem)
        self.assertTrue(ks.last_key_id)


if __name__ == "__main__":
    unittest.main()
