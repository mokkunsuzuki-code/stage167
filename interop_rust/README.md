# MIT License © 2025 Motohiro Suzuki

# QSP Stage163-1 (Rust skeleton)

This is a **Rust skeleton** for QSP interop harness.

Stage163-1 goal:
- Fix **CLI / JSON I/O shape** identical to Stage162 Python harness
- Ensure `cargo run` works and prints a JSON report
- TLV parse / signature verify / session-key derive are intentionally **TODO** (Stage163-2)

## Run

From `stage162/`:

```bash
cd interop_rust
cargo run -- --vectors ../tests/vectors/stage161_vectors.json --case-index 0
