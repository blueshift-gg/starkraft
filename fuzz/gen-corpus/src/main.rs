//! Generates the base proofs the `verifier_stream` fuzz target mutates.
//!
//! `cargo run --release -p starkraft-fuzz-gen-corpus` (from `fuzz/`) writes
//! `proofs/<name>.bin`, each `config u16 LE | 0u16 | statement [64] | context [32] | wire`.
//! The proofs are seeded (`prove_insecure_seeded`): reproducible test vectors,
//! not zero-knowledge. Each is checked by the native and the upstream verifier.

use std::path::PathBuf;

/// (file, config, preimage/seed byte, context byte, rng seed). The order is
/// the target's base-proof index; keep it in sync with `RAW` in `src/lib.rs`.
const PROOFS: [(&str, u16, u8, u8, u64); 4] =
    [("p34a", 34, 0x42, 0x09, 6), ("p34b", 34, 0x17, 0x00, 2), ("p33a", 33, 0x33, 0x05, 3), ("p33b", 33, 0x5a, 0xff, 4)];

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../proofs");
    std::fs::create_dir_all(&dir).unwrap();
    for (name, id, pre, ctx, seed) in PROOFS {
        let cfg = stark_verifier::config_by_id(id).unwrap();
        let (pre, ctx) = ([pre; 32], [ctx; 32]);
        let t = std::time::Instant::now();
        let (statement, wire) =
            stark_prover::stream::prove_insecure_seeded(cfg, &pre, &ctx, seed, false).unwrap_or_else(|e| panic!("{name}: {e}"));
        stark_prover::decode::verify_upstream(cfg, &wire, &statement, &ctx).expect("upstream verifier");
        let mut out = Vec::with_capacity(100 + wire.len());
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&statement);
        out.extend_from_slice(&ctx);
        out.extend_from_slice(&wire);
        std::fs::write(dir.join(format!("{name}.bin")), &out).unwrap();
        eprintln!("{name}: config {id}, {} wire bytes, {:?}", wire.len(), t.elapsed());
    }
}
