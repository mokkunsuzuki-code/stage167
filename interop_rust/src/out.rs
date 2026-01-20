// MIT License © 2025 Motohiro Suzuki

use serde_json::{json, Value};

pub fn make_out(
    stage: &str,
    ok: bool,
    source: Value,
    checks: Value,
    derived: Value,
    errors: Vec<String>,
) -> Value {
    json!({
        "ok": ok,
        "stage": stage,
        "source": source,
        "checks": checks,
        "derived": derived,
        "errors": errors
    })
}
