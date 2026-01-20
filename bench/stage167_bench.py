# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import argparse
import time
from dataclasses import dataclass

from audit.stage167_audit import Stage167AuditLog
from policy.failover import (
    FailoverPolicy,
    QKDStatus,
    FailoverMode,
    FailoverReason,
)


@dataclass
class BenchResult:
    case_name: str
    latency_ms: float
    iterations: int
    failover_count: int
    close_count: int
    throughput_ops_per_sec: float


def ms_since(t0: float) -> float:
    return (time.perf_counter() - t0) * 1000.0


def run_case_normal(audit: Stage167AuditLog, policy: FailoverPolicy, iters: int) -> BenchResult:
    t0 = time.perf_counter()
    failovers = 0
    closes = 0
    epoch = 1

    for i in range(iters):
        # Simulated stable QKD
        qkd_status = QKDStatus.OK
        qber = 0.03
        budget = 10_000

        d = policy.decide(qkd_status=qkd_status, qber=qber, budget_bytes=budget)
        if d.mode == FailoverMode.PQC_ONLY:
            failovers += 1
            audit.failover(epoch=epoch, reason=d.reason.value if d.reason else "UNKNOWN", qber=qber, budget_bytes=budget)

        audit.info(epoch=epoch, mode=d.mode.value, detail=f"normal step {i}", qber=qber, budget_bytes=budget)
        epoch += 1

    latency = ms_since(t0)
    thr = (iters / (latency / 1000.0)) if latency > 0 else 0.0
    return BenchResult("normal(QKD->QKD)", latency, iters, failovers, closes, thr)


def run_case_switch(audit: Stage167AuditLog, policy: FailoverPolicy, iters: int) -> BenchResult:
    t0 = time.perf_counter()
    failovers = 0
    closes = 0
    epoch = 1

    for i in range(iters):
        # First half OK, second half forces failover
        if i < iters // 2:
            qkd_status = QKDStatus.OK
            qber = 0.03
            budget = 10_000
        else:
            # Choose one: UNAVAILABLE / QBER exceed / budget depleted
            qkd_status = QKDStatus.OK
            qber = 0.25  # exceed
            budget = 10_000

        d = policy.decide(qkd_status=qkd_status, qber=qber, budget_bytes=budget)
        if d.mode == FailoverMode.PQC_ONLY:
            failovers += 1
            audit.failover(
                epoch=epoch,
                reason=d.reason.value if d.reason else FailoverReason.QBER_UNKNOWN.value,
                qber=qber,
                budget_bytes=budget,
                detail=f"switch at step {i}",
            )

        audit.info(epoch=epoch, mode=d.mode.value, detail=f"switch step {i}", qber=qber, budget_bytes=budget)
        epoch += 1

    latency = ms_since(t0)
    thr = (iters / (latency / 1000.0)) if latency > 0 else 0.0
    return BenchResult("switch(QKD->PQC)", latency, iters, failovers, closes, thr)


def run_case_abnormal(audit: Stage167AuditLog, policy: FailoverPolicy, iters: int) -> BenchResult:
    t0 = time.perf_counter()
    failovers = 0
    closes = 0
    epoch = 1

    for i in range(iters):
        # Simulate "broken rekey" on a specific step
        qkd_status = QKDStatus.OK
        qber = 0.03
        budget = 10_000

        d = policy.decide(qkd_status=qkd_status, qber=qber, budget_bytes=budget)

        if i == iters // 2:
            closes += 1
            audit.close(
                epoch=epoch,
                mode=d.mode.value,
                reason="REKEY_INCONSISTENT",
                detail="simulated tampered rekey control frame",
                qber=qber,
                budget_bytes=budget,
            )
            break

        audit.info(epoch=epoch, mode=d.mode.value, detail=f"abnormal step {i}", qber=qber, budget_bytes=budget)
        epoch += 1

    latency = ms_since(t0)
    done = (iters // 2) + 1
    thr = (done / (latency / 1000.0)) if latency > 0 else 0.0
    return BenchResult("abnormal(broken_rekey->close)", latency, done, failovers, closes, thr)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", default="out/stage167_audit.jsonl")
    ap.add_argument("--iters", type=int, default=2000)
    ap.add_argument("--qber-max", type=float, default=0.11)
    ap.add_argument("--min-budget", type=int, default=32)
    args = ap.parse_args()

    audit = Stage167AuditLog(args.log)
    policy = FailoverPolicy(qber_max=args.qber_max, qkd_min_budget_bytes=args.min_budget)

    results = []
    results.append(run_case_normal(audit, policy, args.iters))
    results.append(run_case_switch(audit, policy, args.iters))
    results.append(run_case_abnormal(audit, policy, args.iters))

    print("\n=== Stage167-A Bench Results ===")
    for r in results:
        print(
            f"- {r.case_name}: "
            f"latency_ms={r.latency_ms:.2f}, "
            f"iters={r.iterations}, "
            f"failover={r.failover_count}, "
            f"close={r.close_count}, "
            f"throughput_ops/s={r.throughput_ops_per_sec:.2f}"
        )
    print(f"\nAudit log: {args.log}")


if __name__ == "__main__":
    main()
