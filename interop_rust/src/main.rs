// MIT License © 2025 Motohiro Suzuki

use clap::Parser;
use serde_json::{json, Value};

use qsp_interop_stage163::{jsoncanon, out, vectors, verify};

#[derive(Parser, Debug)]
#[command(author, version, about)]
struct Args {
    #[arg(long)]
    vectors: String,

    #[arg(long, default_value_t = 0)]
    case_index: usize,
}

fn main() {
    // ★重要：Stage162 と “完全一致” させるため stage は "162" にする
    let stage = "162";

    let args = Args::parse();

    // ★重要：source 形を Python(Stage162) と同じにする（case_index も含める）
    let source = vectors::make_source_like_stage162(&args.vectors, args.case_index);

    let root = match vectors::read_root_json(&args.vectors) {
        Ok(v) => v,
        Err(e) => {
            let outv = out::make_out(stage, false, source, json!([]), json!({}), vec![e]);
            print_python_style_json(&outv);
            return;
        }
    };

    let case: Value = match vectors::pick_case(&root, args.case_index) {
        Ok(v) => v,
        Err(e) => {
            let outv = out::make_out(stage, false, source, json!([]), json!({}), vec![e]);
            print_python_style_json(&outv);
            return;
        }
    };

    let inner = verify::verify_one_case(&case);

    let ok = inner.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
    let checks = inner.get("checks").cloned().unwrap_or_else(|| json!([]));
    let derived = inner.get("derived").cloned().unwrap_or_else(|| json!({}));

    let errors = inner
        .get("errors")
        .and_then(|x| x.as_array())
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|x| x.as_str().map(|s| s.to_string()))
        .collect::<Vec<_>>();

    let outv = out::make_out(stage, ok, source, checks, derived, errors);
    print_python_style_json(&outv);
}

fn print_python_style_json(v: &Value) {
    let canon = jsoncanon::sort_keys_recursive(v);
    let s = serde_json::to_string_pretty(&canon).expect("json pretty");
    println!("{s}");
}
