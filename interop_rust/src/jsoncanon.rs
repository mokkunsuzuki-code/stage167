// MIT License © 2025 Motohiro Suzuki

use serde_json::{Map, Value};

pub fn sort_keys_recursive(v: &Value) -> Value {
    match v {
        Value::Object(obj) => {
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();

            let mut new_obj = Map::new();
            for k in keys {
                let child = obj.get(k).expect("key exists");
                new_obj.insert(k.clone(), sort_keys_recursive(child));
            }
            Value::Object(new_obj)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_keys_recursive).collect()),
        _ => v.clone(),
    }
}
