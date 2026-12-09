//! Randomized robustness tests ("fuzzing" without external tooling):
//! malformed proofs must return errors, never panic, never complete.
//! `FUZZ_ITERS` scales the iteration counts.

use rand::{RngExt, SeedableRng, rngs::SmallRng};
use stark_protocol::StarkParams;
use stark_protocol::hash::HostSha256;
use stark_verifier::{Session, StepResult, config_by_id};

fn iters(default: usize) -> usize {
    std::env::var("FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(default)
}

fn session(id: u16, digest: &[u8; 64], ctx: &[u8; 32]) -> Box<Session> {
    let mut s: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
    s.init(id, digest, ctx).unwrap();
    s
}

/// Feeds `wire` in random chunks; returns whether verification completed.
fn run(id: u16, digest: &[u8; 64], ctx: &[u8; 32], wire: &[u8], rng: &mut SmallRng) -> bool {
    let mut s = session(id, digest, ctx);
    let mut pos = 0;
    let mut done = false;
    while pos < wire.len() {
        let n = rng.random_range(1..=wire.len() - pos);
        match s.step::<HostSha256>(&wire[pos..pos + n]) {
            Ok((c, r)) => {
                assert_eq!(c, n, "step must consume all input on success");
                done = r == StepResult::Complete;
            }
            Err(_) => return false,
        }
        pos += n;
    }
    done
}

const PARAMS: StarkParams = StarkParams::PREIMAGE_B1024_Q15_P100;

#[test]
fn random_bytes_never_verify() {
    let mut rng = SmallRng::seed_from_u64(1);
    // Unknown configuration ids are rejected at initialization.
    for id in [1u16, 7, 22, 999] {
        let mut s: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
        assert!(s.init(id, &[1u8; 64], &[0u8; 32]).is_err());
    }
    // The header may carry the right or a wrong configuration id.
    for header_id in [PARAMS.config_id, 7] {
        for _ in 0..iters(300) {
            let len = rng.random_range(0..4000);
            let mut wire: Vec<u8> = (0..len).map(|_| rng.random()).collect();
            if rng.random_bool(0.5) && wire.len() >= 8 {
                wire[..4].copy_from_slice(b"SRK1");
                wire[4..6].copy_from_slice(&header_id.to_le_bytes());
                wire[6] = 0;
                wire[7] = 0;
            }
            assert!(!run(PARAMS.config_id, &[1u8; 64], &[0u8; 32], &wire, &mut rng));
        }
    }
}

#[test]
fn structured_mutations_never_verify() {
    structured_mutations(PARAMS);
}

/// Flips one bit in every byte of a proof: each must fail.
#[test]
fn every_byte_flip_rejected() {
    every_byte_flip(PARAMS);
}

fn every_byte_flip(params: StarkParams) {
    let ctx = [9u8; 32];
    let st = stark_prover::prove(&params, &params.air(), &[0x42u8; 32], &ctx, None);
    let cfg = config_by_id(params.config_id).unwrap();
    let wire = stark_prover::encode::encode_proof(cfg, &st.proof, &st.digest, &ctx).unwrap();
    let mut s = session(params.config_id, &st.digest, &ctx);
    assert_eq!(s.step::<HostSha256>(&wire).unwrap().1, StepResult::Complete);
    for pos in 0..wire.len() {
        let mut w = wire.clone();
        w[pos] ^= 1 << (pos % 8);
        let mut s = session(params.config_id, &st.digest, &ctx);
        let ok = matches!(s.step::<HostSha256>(&w), Ok((_, StepResult::Complete)));
        assert!(!ok, "flip at byte {pos} accepted");
    }
}

fn structured_mutations(params: StarkParams) {
    let ctx = [3u8; 32];
    let st = stark_prover::prove(&params, &params.air(), &[0x5au8; 32], &ctx, None);
    let cfg = config_by_id(params.config_id).unwrap();
    let wire = stark_prover::encode::encode_proof(cfg, &st.proof, &st.digest, &ctx).unwrap();
    let mut rng = SmallRng::seed_from_u64(2);
    assert!(run(params.config_id, &st.digest, &ctx, &wire, &mut rng));
    for i in 0..iters(400) {
        let mut w = wire.clone();
        match i % 6 {
            // Replace an aligned word with a non-canonical value.
            0 => {
                let pos = rng.random_range(0..w.len() / 4) * 4;
                let v: u32 = rng.random_range(stark_field::P..=u32::MAX);
                w[pos..pos + 4].copy_from_slice(&v.to_le_bytes());
            }
            // Random byte overwrite.
            1 => {
                let pos = rng.random_range(0..w.len());
                w[pos] = w[pos].wrapping_add(rng.random_range(1..=255));
            }
            // Delete a range.
            2 => {
                let a = rng.random_range(0..w.len());
                let b = (a + rng.random_range(1..64)).min(w.len());
                w.drain(a..b);
            }
            // Duplicate a 32-byte item somewhere.
            3 => {
                let a = rng.random_range(0..w.len() - 32) & !3;
                let item: Vec<u8> = w[a..a + 32].to_vec();
                let at = rng.random_range(0..w.len()) & !3;
                w.splice(at..at, item);
            }
            // Swap two aligned 32-byte regions (reordering).
            4 => {
                let a = rng.random_range(0..w.len() / 32) * 32;
                let b = rng.random_range(0..w.len() / 32) * 32;
                if a == b {
                    continue;
                }
                for k in 0..32 {
                    w.swap(a + k, b + k);
                }
            }
            // Truncate or append.
            _ => {
                if rng.random_bool(0.5) {
                    w.truncate(rng.random_range(0..w.len()));
                } else {
                    let n = rng.random_range(1..100);
                    w.extend((0..n).map(|_| rng.random::<u8>()));
                }
            }
        }
        assert!(!run(params.config_id, &st.digest, &ctx, &w, &mut rng), "mutation {i} accepted");
    }
}

#[test]
fn bundle_parsing_is_total() {
    let mut rng = SmallRng::seed_from_u64(3);
    for _ in 0..iters(2000) {
        let len = rng.random_range(0..300);
        let mut b: Vec<u8> = (0..len).map(|_| rng.random()).collect();
        if rng.random_bool(0.5) && b.len() >= 6 {
            b[..4].copy_from_slice(b"SRKB");
            b[4..6].copy_from_slice(&stark_solver::bundle::BUNDLE_VERSION.to_le_bytes());
        }
        if let Ok(bundle) = stark_solver::bundle::Bundle::from_bytes(&b) {
            let _ = bundle.config_id();
        }
    }
}
