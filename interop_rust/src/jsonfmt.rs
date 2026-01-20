// MIT License © 2025 Motohiro Suzuki

use serde_json::{Map, Value};

/// Python json.dumps(sort_keys=True) と同等に、
/// object のキーを再帰的にソートして返す。
pub fn sort_json_value(v: Value) -> Value {
    match v {
        Value::Object(obj) => {
            let mut keys: Vec<String> = obj.keys().cloned().collect();
            keys.sort();

            let mut out = Map::new();
            for k in keys {
                let vv = obj.get(&k).cloned().unwrap_or(Value::Null);
                out.insert(k, sort_json_value(vv));
            }
            Value::Object(out)
        }
        Value::Array(arr) => {
            let out: Vec<Value> = arr.into_iter().map(sort_json_value).collect();
            Value::Array(out)
        }
        _ => v,
    }
}
