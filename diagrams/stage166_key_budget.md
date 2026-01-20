stateDiagram-v2
    [*] --> OK

    OK --> WARN : remaining < high
    WARN --> OK : remaining >= high

    WARN --> CRITICAL : remaining < low
    CRITICAL --> WARN : remaining >= low

    CRITICAL --> EXHAUSTED : remaining == 0
    EXHAUSTED --> WARN : replenished >= low
    EXHAUSTED --> OK : replenished >= high

    note right of CRITICAL
      CRITICAL以下では:
      QKD鍵をAPP_DATAに使うのは MUST NOT
      (PQC-onlyへダウングレード)
    end note
ASCII
lua
コードをコピーする
remaining >= high
   [OK] <--------------------+
    |                        |
    | remaining < high       |
    v                        |
   [WARN] -------------------+
    |
    | remaining < low
    v
 [CRITICAL] ---- remaining==0 ----> [EXHAUSTED]
    ^                                 |
    | remaining >= low                | replenished
    +--------------- [WARN/OK] <------+


```md
# Stage166 Diagram 2
## QKD Key Budget State Transitions

```mermaid
stateDiagram-v2
    [*] --> OK

    OK --> WARN : remaining < high
    WARN --> OK : remaining >= high

    WARN --> CRITICAL : remaining < low
    CRITICAL --> WARN : remaining >= low

    CRITICAL --> EXHAUSTED : remaining == 0
    EXHAUSTED --> WARN : replenished >= low
    EXHAUSTED --> OK : replenished >= high
Explanation
QKD keys are treated as finite resources

Below CRITICAL, QKD MUST NOT be used for application data

Automatic downgrade to PQC-only is enforced    