use sha512_air::Sha512Air;
use stark_protocol::StarkParams;
use stark_prover::{prove, verify_reference};

#[test]
fn prove_and_verify_with_upstream_verifier() {
    let params = StarkParams::PREIMAGE_B1024_Q15_P100;
    let air = Sha512Air::default();
    let preimage: [u8; 32] = core::array::from_fn(|i| (i * 7 + 1) as u8);
    let ctx = [3u8; 32];
    let t = std::time::Instant::now();
    let st = prove(&params, &air, &preimage, &ctx, None);
    eprintln!("prove: {:?}", t.elapsed());
    verify_reference(&params, &air, &st.digest, &ctx, &st.proof).expect("valid proof");
    // Wrong digest and wrong context are rejected.
    let mut bad = st.digest;
    bad[0] ^= 1;
    assert!(verify_reference(&params, &air, &bad, &ctx, &st.proof).is_err());
    assert!(verify_reference(&params, &air, &st.digest, &[4u8; 32], &st.proof).is_err());
}
