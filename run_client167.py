# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import asyncio
import os

from protocol.config import ProtocolConfig
from crypto.algorithms import AlgorithmSuite
from transport.io_async import open_client, AsyncFrameIO

from protocol.handshake import client_handshake
from protocol.rekey import (
    decode_rekey_plaintext,
    RekeyInit,
    RekeyCommit,
    encode_rekey_ack,
    confirm_material,
)

from crypto.kdf import hkdf_sha256, build_ikm

HOST = "127.0.0.1"
PORT = 9000

REKEY_INFO = b"qsp-rekey-key-v1"
REKEY_SALT = b"QSP-167"


def derive_rekey_key(material: bytes, qkd_bytes: bytes, key_len: int) -> bytes:
    ikm = build_ikm(qkd=qkd_bytes if qkd_bytes else None, kem=material)
    return hkdf_sha256(ikm=ikm, salt=REKEY_SALT, info=REKEY_INFO, length=int(key_len))


def make_config() -> ProtocolConfig:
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
    return cfg


def _should_fail_ack() -> bool:
    return os.environ.get("QSP_STAGE167A_FAIL", "").strip() == "1"


async def wait_and_answer_one_rekey(io: AsyncFrameIO, *, session_id: int, epoch: int, cfg: ProtocolConfig) -> tuple[int, bytes]:
    # Receive INIT
    f = await io.recv_rekey()
    msg = decode_rekey_plaintext(f.payload)
    if not isinstance(msg, RekeyInit):
        raise RuntimeError("expected RekeyInit, got something else")

    if msg.new_epoch != epoch + 1:
        raise RuntimeError(f"epoch mismatch: expected {epoch+1}, got {msg.new_epoch}")

    # PRE-COMMIT (derive only)
    next_key = derive_rekey_key(msg.material, msg.qkd_bytes, cfg.key_len)
    print(f"[client167] [rekey] PRE-COMMIT ok new_epoch={msg.new_epoch} qkd_len={len(msg.qkd_bytes)}")

    # Send ACK
    conf = confirm_material(msg.material, msg.qkd_bytes)
    if _should_fail_ack():
        conf = conf[:-1] + b"\x00"
        print("[client167] [rekey] NEGATIVE TEST: tampered ACK confirm (QSP_STAGE167A_FAIL=1)")

    ack_pt = encode_rekey_ack(new_epoch=msg.new_epoch, confirm=conf)
    await io.send_rekey(session_id=session_id, epoch=epoch, seq=1, payload=ack_pt, flags=0)
    print("[client167] [rekey] sent ACK")

    # Wait COMMIT (or CLOSE will abort connection)
    try:
        f2 = await asyncio.wait_for(io.recv_rekey(), timeout=5.0)
    except asyncio.TimeoutError:
        raise RuntimeError("timeout waiting REKEY_COMMIT (server may have failed and closed)")

    msg2 = decode_rekey_plaintext(f2.payload)
    if not isinstance(msg2, RekeyCommit):
        raise RuntimeError("expected RekeyCommit, got something else")

    if msg2.new_epoch != msg.new_epoch:
        raise RuntimeError(f"commit epoch mismatch: expected {msg.new_epoch}, got {msg2.new_epoch}")

    # COMMIT only now
    epoch = msg2.new_epoch
    session_key = next_key
    print(f"[client167] [rekey] COMMIT ok epoch={epoch} session_key_hex={session_key.hex()}")
    return epoch, session_key


async def main() -> None:
    io = await open_client(HOST, PORT)
    cfg = make_config()

    try:
        r = await client_handshake(io, cfg)

        if hasattr(r, "ok"):
            if not r.ok:
                print("[client167] handshake FAILED")
                print("failure =", r.failure)
                return
            hr = r.value
        else:
            hr = r

        print("[client167] handshake OK")
        print(f"session_id={hr.session_id}")
        print(f"epoch={hr.epoch}")
        print(f"session_key_hex={hr.session_key.hex()}")

        try:
            new_epoch, _new_key = await wait_and_answer_one_rekey(
                io,
                session_id=hr.session_id,
                epoch=hr.epoch,
                cfg=cfg,
            )
            print(f"[client167] rekey done -> epoch={new_epoch}")
        except Exception as e:
            print("[client167] rekey FAILED")
            print("error =", f"{type(e).__name__}: {e}")

    finally:
        await io.close()


if __name__ == "__main__":
    asyncio.run(main())
