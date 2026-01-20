# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional


def now_ms() -> int:
    return int(time.time() * 1000)


@dataclass(frozen=True)
class AuditEvent:
    ts_ms: int
    event_type: str
    epoch: int
    mode: str  # "PQC_QKD" or "PQC_ONLY"
    reason: Optional[str] = None
    qber: Optional[float] = None
    budget_bytes: Optional[int] = None
    detail: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "ts_ms": self.ts_ms,
            "event_type": self.event_type,
            "epoch": self.epoch,
            "mode": self.mode,
        }
        if self.reason is not None:
            d["reason"] = self.reason
        if self.qber is not None:
            d["qber"] = self.qber
        if self.budget_bytes is not None:
            d["budget_bytes"] = self.budget_bytes
        if self.detail is not None:
            d["detail"] = self.detail
        return d


class Stage167AuditLog:
    """
    JSONL audit logger for Stage167-A.

    - One event per line
    - Durable evidence for:
        * failover decisions
        * close reasons
        * latency/throughput hooks (bench uses this too)
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def append(self, ev: AuditEvent) -> None:
        line = json.dumps(ev.to_dict(), ensure_ascii=False)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")

    # convenience helpers
    def failover(
        self,
        *,
        epoch: int,
        reason: str,
        qber: float | None = None,
        budget_bytes: int | None = None,
        detail: str | None = None,
    ) -> None:
        self.append(
            AuditEvent(
                ts_ms=now_ms(),
                event_type="FAILOVER",
                epoch=epoch,
                mode="PQC_ONLY",
                reason=reason,
                qber=qber,
                budget_bytes=budget_bytes,
                detail=detail,
            )
        )

    def close(
        self,
        *,
        epoch: int,
        mode: str,
        reason: str,
        detail: str | None = None,
        qber: float | None = None,
        budget_bytes: int | None = None,
    ) -> None:
        self.append(
            AuditEvent(
                ts_ms=now_ms(),
                event_type="CLOSE",
                epoch=epoch,
                mode=mode,
                reason=reason,
                qber=qber,
                budget_bytes=budget_bytes,
                detail=detail,
            )
        )

    def info(
        self,
        *,
        epoch: int,
        mode: str,
        detail: str,
        qber: float | None = None,
        budget_bytes: int | None = None,
    ) -> None:
        self.append(
            AuditEvent(
                ts_ms=now_ms(),
                event_type="INFO",
                epoch=epoch,
                mode=mode,
                detail=detail,
                qber=qber,
                budget_bytes=budget_bytes,
            )
        )
