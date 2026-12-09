//! `starkraft benchmark`: host proving and verification timings, verifier
//! state sizes and the proof's per-component sizes.

use std::time::Instant;

use stark_protocol::hash::HostSha256;
use stark_solver::bundle::Bundle;
use stark_verifier::Session;

pub fn run(iterations: usize) -> Result<(), String> {
    let cfg = &stark_verifier::CFG_PREIMAGE;
    let params = cfg.params;
    let config = params.config_id;
    let air = params.air();
    let mut prove_ms = Vec::new();
    let mut verify_us = Vec::new();
    let mut last = None;
    for i in 0..iterations.max(1) {
        let preimage: [u8; 32] = core::array::from_fn(|j| (i * 31 + j * 7) as u8);
        let ctx = [0u8; 32];
        let t = Instant::now();
        let st = stark_prover::prove(&params, &air, &preimage, &ctx, None);
        let wire = stark_prover::encode::encode_proof(cfg, &st.proof, &st.digest, &ctx)?;
        prove_ms.push(t.elapsed().as_secs_f64() * 1e3);
        let mut s = Session::default_boxed();
        s.init(config, &st.digest, &ctx).map_err(|e| format!("{e:?}"))?;
        let t = Instant::now();
        s.step::<HostSha256>(&wire).map_err(|e| format!("{e:?}"))?;
        verify_us.push(t.elapsed().as_secs_f64() * 1e6);
        last = Some(Bundle { digest: st.digest, context: ctx, wire });
    }
    let b = last.unwrap();
    let med = |v: &mut Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    println!("config {config}: proof {} bytes", b.wire.len());
    println!("proving (prove + encode), median of {}: {:.1} ms", prove_ms.len(), med(&mut prove_ms));
    println!("host verification, median: {:.0} us", med(&mut verify_us));
    println!("persistent verifier state: {} bytes; item buffer: {} bytes; session account: {} bytes",
        stark_verifier::VerifierState::SIZE, stark_verifier::ItemBuffer::SIZE, starkraft_verifier_interface::state::SESSION_LEN);
    let (sizes, unique) = crate::inspect::component_sizes(&b)?;
    println!("distinct queries: {unique}");
    for (k, (bytes, _)) in sizes {
        println!("  {k:<34} {bytes:>8}");
    }
    Ok(())
}
