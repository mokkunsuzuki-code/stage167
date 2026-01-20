# MIT License © 2025 Motohiro Suzuki

from policy.key_policy import (
    KeyPolicy,
    QKDState,
    QKDMetrics,
)

# ポリシーを作成
policy = KeyPolicy(
    rekey_max_seconds=60,
    rekey_max_bytes=1024,
    qber_max=0.05,
    chsh_min=2.4,
    budget_high=1000,
    budget_low=200,
)

# QKDの状態と品質
metrics = QKDMetrics(
    qber=0.02,
    chsh=2.6,
)

decision = policy.evaluate_qkd(
    qkd_state=QKDState.AVAILABLE,
    metrics=metrics,
    remaining_budget=500,
)

audit = policy.audit(
    source="QKD+PQC",
    metrics=metrics,
    decision=decision,
    usage="APP_DATA",
)

print("QKD使用可否:", decision.allow_qkd)
print("理由:", decision.reason)
print("監査ログ:", audit)
