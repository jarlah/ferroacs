//! Regenerates `src/generated/*.rs` from the vendored BBF protobufs (ADR-0012).
#![allow(clippy::expect_used)]

fn main() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    prost_build::Config::new()
        // BTreeMap for proto maps: deterministic wire bytes (stable goldens, reproducible output).
        .btree_map(["."])
        .out_dir(dir.join("src/generated"))
        .compile_protos(
            &[
                dir.join("proto/usp-record-1-5.proto"),
                dir.join("proto/usp-msg-1-5.proto"),
            ],
            &[dir.join("proto")],
        )
        .expect("protoc failed");
}
