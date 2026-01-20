# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Optional


def _pick_project_root() -> Path:
    candidates = []
    here = Path(__file__).resolve().parent
    cwd = Path.cwd().resolve()
    candidates.extend([here, here.parent, cwd, cwd.parent])

    for c in candidates:
        if (c / "protocol").is_dir():
            return c
    return here


def _ensure_syspath() -> Path:
    project_root = _pick_project_root()
    sys.path.insert(0, str(project_root))
    return project_root


class _SuiteStub:
    def __init__(self) -> None:
        self.supported_sigs = ["ed25519"]
        self.supported_kems = ["toy_kem"]
        self.supported_aeads = ["aes-gcm"]


def _make_config_for_demo(force_case: Optional[str]) -> Any:
    print("[demo] step: import ProtocolConfig ...", flush=True)
    try:
        from protocol.config import ProtocolConfig  # type: ignore
    except Exception as e:
        print("[demo] ERROR: cannot import ProtocolConfig from protocol.config", flush=True)
        print(f"       Details: {e}", flush=True)
        raise
    print("[demo] step: imported ProtocolConfig OK", flush=True)

    suite: Any
    print("[demo] step: import AlgorithmSuite (optional) ...", flush=True)
    try:
        from crypto.algorithms import AlgorithmSuite  # type: ignore
        suite = AlgorithmSuite(
            supported_sigs=["ed25519"],
            supported_kems=["toy_kem"],
            supported_aeads=["aes-gcm"],
        )
        print("[demo] step: AlgorithmSuite OK", flush=True)
    except Exception as e:
        print("[demo] WARN: AlgorithmSuite import/construct failed -> using stub suite", flush=True)
        print(f"      Details: {e}", flush=True)
        suite = _SuiteStub()

    print("[demo] step: construct ProtocolConfig ...", flush=True)

    # ✅ frozen dataclass 対応：ここで force_case を渡す（後から代入しない）
    cfg = ProtocolConfig(
        suite=suite,
        sig_alg="ed25519",
        kem_alg="toy_kem",
        key_len=32,
        enable_qkd=True,
        qkd_seed=1234,
        qkd_qber_threshold=0.11,
        qkd_min_budget_bytes=32,
        stage167_force_case=force_case,
    )

    print("[demo] step: ProtocolConfig constructed OK", flush=True)
    return cfg


def _make_core(cfg: Any) -> Any:
    print("[demo] step: import ProtocolCore ...", flush=True)
    try:
        from protocol.session import ProtocolCore  # type: ignore
    except Exception as e:
        print("[demo] ERROR: cannot import ProtocolCore from protocol.session", flush=True)
        print(f"       Details: {e}", flush=True)
        raise
    print("[demo] step: ProtocolCore import OK", flush=True)

    core = ProtocolCore(cfg)
    print("[demo] step: ProtocolCore constructed OK", flush=True)
    return core


def run_all_three_cases_once() -> int:
    cases = ["QKD_UNAVAILABLE", "QBER_EXCEEDED", "BUDGET_DEPLETED"]

    project_root = _ensure_syspath()

    print("=== Stage167-A Demo Runner (3 cases / single run) ===", flush=True)
    print("This runner prints three evidence logs in one execution.", flush=True)
    print("-----------------------------------------------------", flush=True)
    print(f"[demo] detected project_root = {project_root}", flush=True)
    print(f"[demo] sys.path[0] = {sys.path[0]}", flush=True)

    for idx, case in enumerate(cases, start=1):
        print(f"\n--- Case {idx}/3: stage167_force_case={case} ---", flush=True)

        cfg = _make_config_for_demo(force_case=case)
        core = _make_core(cfg)

        print("[demo] step: call try_get_qkd_for_rekey()", flush=True)
        qkd_bytes, decision = core.try_get_qkd_for_rekey()
        print("[demo] step: try_get_qkd_for_rekey() returned", flush=True)

        reason = getattr(decision, "reason", None)
        used_qkd = getattr(decision, "used_qkd", None)
        qber = getattr(decision, "qber", None)
        remaining = getattr(decision, "remaining_budget_bytes", None)
        mixed_len = len(qkd_bytes) if isinstance(qkd_bytes, (bytes, bytearray)) else None

        print(
            "[demo] summary "
            f"used_qkd={used_qkd} "
            f"reason={reason} "
            f"qber={qber} "
            f"remaining_budget_bytes={remaining} "
            f"mixed_qkd_len={mixed_len}",
            flush=True,
        )

        if reason != case:
            print("[demo] FAIL: reason mismatch!", flush=True)
            print(f"       expected reason={case}, got reason={reason}", flush=True)
            return 2

    print("\n=== DONE: all 3 Stage167-A cases produced expected reasons ===", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(run_all_three_cases_once())
