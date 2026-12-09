use stark_protocol::config::ALL_CONFIGS;
use stark_protocol::hash::HostSha256;
use stark_prover::encode::encode_proof;
use stark_prover::{prove, verify_reference};
use stark_verifier::{Session, StepResult, config_by_id};

fn proves_and_verifies_natively(id: u16) {
    for (name, params) in ALL_CONFIGS.iter().filter(|(_, p)| p.config_id == id) {
        let air = params.air();
        let preimage: [u8; 32] = core::array::from_fn(|i| (i * 13 + 2) as u8);
        let ctx = [5u8; 32];
        let t = std::time::Instant::now();
        let st = prove(params, &air, &preimage, &ctx, None);
        let pt = t.elapsed();
        verify_reference(params, &air, &st.digest, &ctx, &st.proof).unwrap();
        let cfg = config_by_id(params.config_id).unwrap();
        let wire = encode_proof(cfg, &st.proof, &st.digest, &ctx).expect("encode");
        let mut vs: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
        vs.init(params.config_id, &st.digest, &ctx).unwrap();
        let t = std::time::Instant::now();
        let (n, r) = vs.step::<HostSha256>(&wire).unwrap();
        assert_eq!((n, r), (wire.len(), StepResult::Complete));
        // The context is part of the statement.
        let mut bad = ctx;
        bad[0] ^= 1;
        let mut vb: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
        vb.init(params.config_id, &st.digest, &bad).unwrap();
        assert!(vb.step::<HostSha256>(&wire).is_err());
        eprintln!("{name:<26} width {:>3} proof {:>6} bytes, prove {:>6.1?}, native verify {:>6.1?}", cfg.shape.width, wire.len(), pt, t.elapsed());
    }
}

#[test]
fn preimage_config_proves_and_verifies_natively() {
    proves_and_verifies_natively(34);
}

/// Plonky3's reference prover on the key layout (~3 GB of RAM at blowup 256).
#[test]
fn key_config_proves_and_verifies_natively() {
    proves_and_verifies_natively(33);
}
