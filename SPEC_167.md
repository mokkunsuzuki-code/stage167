# MIT License © 2025 Motohiro Suzuki

# QSP Stage167 Specification
## (A+B Integrated: Rekey Failure Semantics & Policy-Gated Fallback)

## Status
Research-grade specification (NOT production-ready)

## 1. Scope

Stage167 defines **how failures are handled, evidenced, and propagated**
during **handshake and rekey**, integrating:

- Stage167-A: QKD failover decision & evidence
- Stage167-B: Rekey lifecycle (pre-commit / commit) and failure semantics

This stage focuses on:
- When failures occur
- How they propagate to upper layers
- Whether the protocol CLOSEs, CONTINUEs, or FALLBACKs

---

## 2. Terminology

- **PRE-COMMIT**: Phase where next session key is derived but not yet activated
- **COMMIT**: Phase where the new epoch becomes active
- **Fallback**: Continue protocol using PQC-only keys
- **Failover**: Explicit decision to drop QKD input due to policy
- **Fatal Failure**: Error that MUST close the connection

---

## 3. Rekey Lifecycle (Normative)

### 3.1 Phases

1. **INIT**
   - Sender transmits `REKEY_INIT(new_epoch, material, qkd_bytes)`
2. **PRE-COMMIT**
   - Receiver derives `next_key`
   - No state mutation is allowed
3. **ACK**
   - Receiver sends `REKEY_ACK(confirm)`
4. **COMMIT**
   - Sender verifies confirm
   - Both sides activate `epoch = new_epoch`

---

## 4. Failure Classification (Normative)

### 4.1 Fatal Failures (MUST CLOSE)

| Condition | Example |
|---------|--------|
| ACK confirm mismatch | Tampered ACK |
| Decode error | Malformed REKEY |
| Epoch violation | Unexpected epoch |

→ Implementation MUST send CLOSE and MUST NOT COMMIT.

---

### 4.2 Non-Fatal Failures (MAY CONTINUE)

QKD-related failures:

- `QKD_UNAVAILABLE`
- `QBER_EXCEEDED`
- `BUDGET_DEPLETED`

These failures:
- MUST be logged as **Stage167-A evidence**
- MUST result in `used_qkd = False`
- MUST continue rekey using PQC-only material

---

## 5. Stage167-A Evidence (Normative)

For every rekey attempt, the implementation MUST emit:

[stage167-a] qkd_failover_decision
used_qkd = {true|false}
reason = {OK|QKD_UNAVAILABLE|QBER_EXCEEDED|BUDGET_DEPLETED}
qber = <float or null>
remaining_budget_bytes = <int or null>
qkd_len = <int>

yaml
コードをコピーする

This evidence is REQUIRED for third-party auditability.

---

## 6. Policy-Gated Fallback (Normative)

If QKD is available but rejected by policy:

- QKD bytes MUST NOT be included in REKEY_INIT
- `qkd_len` MUST be zero on the wire
- Rekey MUST still complete successfully

---

## 7. Security Rationale (Informative)

This design ensures:

- Fail-closed behavior for cryptographic integrity failures
- Fail-open (fallback) behavior for availability/quality issues
- Explicit, auditable distinction between both classes

---

## 8. Non-Goals

- Guarantee of QKD availability
- Optimization of rekey frequency
- Production hardening

---

## 9. Summary

Stage167 establishes **deterministic, auditable, and protocol-safe**
failure semantics for QKD-integrated rekeying.