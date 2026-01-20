stateDiagram-v2
    [*] --> RUNNING

    state RUNNING {
        [*] --> QKD_AVAILABLE

        QKD_AVAILABLE --> QKD_UNAVAILABLE : qkd_down (瞬断)
        QKD_UNAVAILABLE --> QKD_AVAILABLE : qkd_up (復旧)

        QKD_AVAILABLE --> REKEY : should_rekey (time/bytes)
        QKD_UNAVAILABLE --> REKEY : should_rekey (time/bytes)

        REKEY --> QKD_AVAILABLE : if QKD is available AND permitted
        REKEY --> QKD_UNAVAILABLE : if QKD unavailable OR not permitted
    }

    note right of REKEY
      Rekey時の選択:
      - QKD permitted → Hybrid(QKD+PQC)
      - QKD not permitted → PQC-only
      ただし通信は継続 MUST
    end note
ASCII（Mermaidが使えない場合）
sql
コードをコピーする
         qkd_down                qkd_up
 [QKD_AVAILABLE] -----------> [QKD_UNAVAILABLE]
      |                             |
      | should_rekey                | should_rekey
      v                             v
                [ REKEY (time/bytes) ]
                 |               |
                 | QKD permitted | QKD not permitted
                 v               v
           Hybrid(QKD+PQC)     PQC-only
                 |
                 +--> (RUNNING継続)


# Stage166 Diagram 1
## QKD Availability and Rekey Interaction

```mermaid
stateDiagram-v2
    [*] --> RUNNING

    state RUNNING {
        [*] --> QKD_AVAILABLE

        QKD_AVAILABLE --> QKD_UNAVAILABLE : qkd_down
        QKD_UNAVAILABLE --> QKD_AVAILABLE : qkd_up

        QKD_AVAILABLE --> REKEY : should_rekey
        QKD_UNAVAILABLE --> REKEY : should_rekey

        REKEY --> QKD_AVAILABLE : QKD permitted
        REKEY --> QKD_UNAVAILABLE : QKD not permitted
    }
Explanation
QKD interruption does NOT stop communication

QKD recovery is applied only at the next rekey

Rekey selection is policy-driven