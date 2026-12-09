//! Keeps `crates/protocol/src/generated.rs` in sync with Plonky3.
//! Regenerate with `UPDATE_GENERATED=1 cargo test -p stark-prover --test generated`.

use stark_prover::codegen::{protocol_constants, render_module};

fn render() -> String {
    let mut out = String::from("//! Protocol constants generated from Plonky3 0.8.0 by `stark_prover::codegen`.\n//! Do not edit; regenerate with `UPDATE_GENERATED=1 cargo test -p stark-prover --test generated`.\n#![allow(clippy::all)]\n\n");
    let mut tables: Vec<String> = Vec::new();
    for (_, params) in stark_protocol::config::ALL_CONFIGS {
        let name = stark_prover::codegen::periodic_table_name(&params.air());
        if !tables.contains(&name) {
            out.push_str(&stark_prover::codegen::render_periodic_table(&params.air()));
            out.push('\n');
            tables.push(name);
        }
    }
    for (name, params) in stark_protocol::config::ALL_CONFIGS {
        let c = protocol_constants(params, &params.air());
        out.push_str(&render_module(name, &c));
        out.push('\n');
    }
    out
}

#[test]
fn generated_constants_are_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../protocol/src/generated.rs");
    let fresh = render();
    if std::env::var("UPDATE_GENERATED").is_ok() {
        std::fs::write(path, &fresh).unwrap();
    }
    let current = std::fs::read_to_string(path).unwrap_or_default();
    assert!(current == fresh, "generated.rs is stale; rerun with UPDATE_GENERATED=1");
}
