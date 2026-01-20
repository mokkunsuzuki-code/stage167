# MIT License © 2025 Motohiro Suzuki

# QSP Stage167 (A+B Integrated)

Stage167 completes the failure semantics of QSP by defining **how rekey behaves under failure**, and **how those failures are evidenced and propagated**.

---

## What Stage167 Proves

- Rekey has a strict PRE-COMMIT / COMMIT boundary
- Cryptographic integrity failures are fatal
- QKD quality/availability failures trigger fallback, not abort
- All decisions are explicitly logged and auditable

---

## Demonstrated Scenarios

| Scenario | Result |
|-------|-------|
| ACK tampered | CLOSE |
| QKD unavailable | PQC-only rekey |
| QBER exceeded | QKD dropped, continue |
| Budget depleted | QKD dropped, continue |

---

## How to Run

### Normal
```bash
python3 run_server167.py
python3 run_client167.py
Force QKD Failover
bash
コードをコピーする
QSP_STAGE167_FORCE=QBER_EXCEEDED python3 run_server167.py
python3 run_client167.py
bash
コードをコピーする
QSP_STAGE167_FORCE=BUDGET_DEPLETED python3 run_server167.py
python3 run_client167.py
Why This Matters
Stage167 shows that QKD can be:

Optional

Auditable

Non-disruptive

without weakening protocol safety.

This is a key requirement for real-world quantum-safe systems.