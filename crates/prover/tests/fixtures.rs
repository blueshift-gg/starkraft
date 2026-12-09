//! The pre-generated proofs in `crates/verifier/tests/fixtures`, which the
//! verifier's own fast tests (and mutation testing) run against.
//!
//! Regenerate them (after any change of configuration or wire format) with
//! `cargo test --release -p stark-prover --test fixtures -- --ignored regenerate`.
//! File layout: `config_id` (u16 LE), two zero bytes, the 64-byte statement,
//! the 32-byte context, then the wire proof.

use stark_protocol::config::{KEY_CONFIG, PREIMAGE_CONFIG};
use stark_prover::decode::verify_upstream;
use stark_verifier::config_by_id;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../verifier/tests/fixtures");
/// (file, config, witness byte, context byte). Witnesses are public test values.
const FIXTURES: [(&str, u16, u8, u8); 2] = [("preimage.bin", PREIMAGE_CONFIG, 0x5c, 0x17), ("key.bin", KEY_CONFIG, 0x3d, 0x29)];

#[test]
#[ignore = "regenerates the verifier's proof fixtures"]
fn regenerate() {
    for (file, id, w, c) in FIXTURES {
        let cfg = config_by_id(id).unwrap();
        let ctx = [c; 32];
        let (statement, wire) = stark_prover::stream::prove(cfg, &[w; 32], &ctx).unwrap();
        let mut out = Vec::with_capacity(100 + wire.len());
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&statement);
        out.extend_from_slice(&ctx);
        out.extend_from_slice(&wire);
        std::fs::write(format!("{DIR}/{file}"), out).unwrap();
    }
}

/// Every fixture is a proof the unmodified Plonky3 verifier accepts (so the
/// verifier's tests never run against a proof only it would accept).
#[test]
fn fixtures_verify_upstream() {
    for (file, id, _, _) in FIXTURES {
        let b = std::fs::read(format!("{DIR}/{file}")).unwrap();
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), id);
        let (statement, ctx) = (b[4..68].try_into().unwrap(), b[68..100].try_into().unwrap());
        verify_upstream(config_by_id(id).unwrap(), &b[100..], statement, ctx).unwrap_or_else(|e| panic!("{file}: {e}"));
    }
}
