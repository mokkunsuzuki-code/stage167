// MIT License © 2025 Motohiro Suzuki

use serde_json::{json, Value};
use std::fs;

pub fn read_root_json(path: &str) -> Result<Value, String> {
    let s = fs::read_to_string(path).map_err(|e| format!("read vectors failed: {e}"))?;
    serde_json::from_str(&s).map_err(|e| format!("parse vectors json failed: {e}"))
}

pub fn pick_case(root: &Value, case_index: usize) -> Result<Value, String> {
    let cases = collect_cases(root);
    if cases.is_empty() {
        return Err("unsupported vectors root shape (could not locate any case objects/arrays)".to_string());
    }
    cases
        .get(case_index)
        .cloned()
        .ok_or_else(|| format!("case-index out of range: {case_index} (found {} cases)", cases.len()))
}

fn collect_cases(root: &Value) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    collect_cases_rec(root, &mut out, 0);
    out
}

fn collect_cases_rec(v: &Value, out: &mut Vec<Value>, depth: usize) {
    if depth > 16 {
        return;
    }
    match v {
        Value::Array(arr) => {
            for item in arr {
                if item.is_object() {
                    out.push(item.clone());
                } else {
                    collect_cases_rec(item, out, depth + 1);
                }
            }
        }
        Value::Object(obj) => {
            for k in ["cases", "tests", "vectors", "items", "data"] {
                if let Some(child) = obj.get(k) {
                    collect_cases_rec(child, out, depth + 1);
                }
            }
            for k in ["positive", "negative", "pos", "neg", "valid", "invalid"] {
                if let Some(child) = obj.get(k) {
                    collect_cases_rec(child, out, depth + 1);
                }
            }
            if looks_like_case_object(obj) {
                out.push(v.clone());
                return;
            }
            for (_k, child) in obj.iter() {
                collect_cases_rec(child, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn looks_like_case_object(obj: &serde_json::Map<String, Value>) -> bool {
    obj.contains_key("handshake")
        || obj.contains_key("case")
        || obj.contains_key("input")
        || obj.contains_key("inputs")
        || obj.contains_key("wire")
        || obj.contains_key("wire_hex")
}

/// Stage162(Python) の source 形に合わせる（case_index も含める）:
/// {
///   "kind": "file",
///   "path": "tests/vectors/stage161_vectors.json",
///   "case_index": 0
/// }
pub fn make_source_like_stage162(vectors_path: &str, case_index: usize) -> Value {
    let p = normalize_path_like_stage162(vectors_path);
    json!({
        "kind": "file",
        "path": p,
        "case_index": case_index
    })
}

fn normalize_path_like_stage162(p: &str) -> String {
    let mut s = p.to_string();
    while s.starts_with("../") {
        s = s.trim_start_matches("../").to_string();
    }
    if s.starts_with("./") {
        s = s.trim_start_matches("./").to_string();
    }
    s
}
