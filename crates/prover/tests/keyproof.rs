use std::time::Instant;

use stark_protocol::StarkParams;
use stark_prover::security::security_report;

#[test]
#[ignore]
fn key_prove_reference_verify() {
    let params = StarkParams::KEY_B256_Q19_P100;
    let air = params.air();
    let r = security_report(&params);
    eprintln!("security: conjectured {} legacy {}", r.conjectured, r.legacy);
    let seed = [7u8; 32];
    let t = Instant::now();
    let st = stark_prover::prove(&params, &air, &seed, &[1u8; 32], None);
    eprintln!("prove: {:?}", t.elapsed());
    stark_prover::verify_reference(&params, &air, &st.digest, &st.context, &st.proof).unwrap();
    let c = stark_prover::codegen::protocol_constants(&params, &air);
    eprintln!("chunks {} lde 2^{} arities {:?}", c.num_quotient_chunks, c.log_lde_height, c.log_arities);
    // A different key must not verify.
    let mut other = st.digest;
    other[40] ^= 1;
    assert!(stark_prover::verify_reference(&params, &air, &other, &st.context, &st.proof).is_err());
}

/// `KEY_CFG=<id> cargo test --release --test keyproof key_prove_one -- --ignored`
#[test]
#[ignore]
fn key_prove_one() {
    let id: u16 = std::env::var("KEY_CFG").map(|v| v.parse().unwrap()).unwrap_or(33);
    let cfg = stark_verifier::config_by_id(id).unwrap();
    let params = cfg.params;
    let t = Instant::now();
    let st = stark_prover::prove(&params, &params.air(), &[3u8; 32], &[0u8; 32], None);
    let wire = stark_prover::encode::encode_proof(cfg, &st.proof, &st.digest, &st.context).unwrap();
    eprintln!("config {id}: {} bytes in {:?}", wire.len(), t.elapsed());
}

