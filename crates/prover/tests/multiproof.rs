//! Size of the streaming multiproof vs. independent authentication paths.

use stark_protocol::StarkParams;
use stark_protocol::hash::HostSha256;
use stark_verifier::{Request, Session, config_by_id, next_request};

#[test]
fn multiproof_vs_independent_paths() {
    for params in [StarkParams::PREIMAGE_B1024_Q15_P100] {
        let cfg = config_by_id(params.config_id).unwrap();
        let ctx = [0u8; 32];
        let st = stark_prover::prove(&params, &params.air(), &[3u8; 32], &ctx, None);
        let wire = stark_prover::encode::encode_proof(cfg, &st.proof, &st.digest, &ctx).unwrap();
        let mut s: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
        s.init(params.config_id, &st.digest, &ctx).unwrap();
        let mut pos = 0;
        let mut siblings = 0usize;
        loop {
            let (req, need) = next_request::<HostSha256>(&mut s.state, &s.buf).unwrap();
            if req == Request::Done {
                break;
            }
            if matches!(req, Request::Sibling { .. }) {
                siblings += 1;
            }
            s.step::<HostSha256>(&wire[pos..pos + need]).unwrap();
            pos += need;
        }
        // Independent paths: every sampled query opens a full path in the
        // three input trees and in every FRI layer tree.
        let q = params.num_queries;
        let l = cfg.shape.log_lde_height;
        let indep: usize = 3 * q * l + (0..cfg.num_layers()).map(|r| q * (l - r - 1)).sum::<usize>();
        eprintln!(
            "config {}: {} distinct queries; multiproof siblings {} ({} bytes); independent paths {} ({} bytes); proof {} -> {} bytes",
            params.config_id, s.state.num_unique, siblings, siblings * 32, indep, indep * 32, wire.len(), wire.len() + (indep - siblings) * 32
        );
    }
}
