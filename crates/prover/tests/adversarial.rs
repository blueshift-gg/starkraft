//! Adversarial and streaming-invariance tests for the native verifier.

use rand::{RngExt, SeedableRng, rngs::SmallRng};
use sha512_air::Sha512Air;
use stark_protocol::StarkParams;
use stark_protocol::hash::HostSha256;
use stark_prover::encode::encode_proof;
use stark_prover::prove;
use stark_verifier::{CFG_PREIMAGE, Request, Session, StepResult, VerifyError, next_request};
use std::sync::OnceLock;

struct Fixture {
    digest: [u8; 64],
    ctx: [u8; 32],
    wire: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let params = StarkParams::PREIMAGE_B1024_Q15_P100;
        let preimage: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x5a);
        let ctx = [7u8; 32];
        let st = prove(&params, &Sha512Air::default(), &preimage, &ctx, None);
        let wire = encode_proof(&CFG_PREIMAGE, &st.proof, &st.digest, &ctx).unwrap();
        Fixture { digest: st.digest, ctx, wire }
    })
}

fn new_state() -> Box<Session> {
    unsafe { Box::new_zeroed().assume_init() }
}

/// Verifies `wire` fed in the given chunk sizes.
fn verify_chunked(digest: &[u8; 64], ctx: &[u8; 32], wire: &[u8], mut chunk: impl FnMut() -> usize) -> Result<StepResult, VerifyError> {
    let mut st = new_state();
    st.init(34, digest, ctx)?;
    let mut pos = 0;
    let mut last = StepResult::NeedMoreData;
    while pos < wire.len() {
        let n = chunk().max(1).min(wire.len() - pos);
        let (c, r) = st.step::<HostSha256>(&wire[pos..pos + n])?;
        assert_eq!(c, n);
        pos += n;
        last = r;
    }
    Ok(last)
}

fn verify(digest: &[u8; 64], ctx: &[u8; 32], wire: &[u8]) -> Result<StepResult, VerifyError> {
    verify_chunked(digest, ctx, wire, || usize::MAX)
}

#[test]
fn valid_proof_complete() {
    let f = fixture();
    assert_eq!(verify(&f.digest, &f.ctx, &f.wire), Ok(StepResult::Complete));
}

#[test]
fn streaming_invariance() {
    let f = fixture();
    for size in [1usize, 32, 128, 512, 1000] {
        assert_eq!(verify_chunked(&f.digest, &f.ctx, &f.wire, || size), Ok(StepResult::Complete), "chunk {size}");
    }
    let mut rng = SmallRng::seed_from_u64(42);
    for _ in 0..20 {
        let max = [3usize, 50, 700, 5000][rng.random_range(0..4)];
        let mut r2 = SmallRng::seed_from_u64(rng.random());
        assert_eq!(verify_chunked(&f.digest, &f.ctx, &f.wire, || r2.random_range(1..=max)), Ok(StepResult::Complete));
    }
}

#[test]
fn wrong_statement_rejected() {
    let f = fixture();
    let mut d = f.digest;
    d[63] ^= 1;
    assert!(verify(&d, &f.ctx, &f.wire).is_err());
    let mut c = f.ctx;
    c[0] ^= 0x80;
    assert!(verify(&f.digest, &c, &f.wire).is_err());
}

#[test]
fn truncation_and_trailing_data() {
    let f = fixture();
    // Every strict prefix is incomplete, never complete.
    for cut in [0usize, 7, 8, 40, 1000, f.wire.len() / 2, f.wire.len() - 1] {
        assert_eq!(verify(&f.digest, &f.ctx, &f.wire[..cut]), Ok(StepResult::NeedMoreData));
    }
    let mut w = f.wire.clone();
    w.push(0);
    assert_eq!(verify(&f.digest, &f.ctx, &w), Err(VerifyError::TrailingData));
}

#[test]
fn every_region_is_bound() {
    // Flip one bit at many positions across the whole proof: no mutation may verify.
    let f = fixture();
    let mut rng = SmallRng::seed_from_u64(7);
    let mut positions: Vec<usize> = (0..64).collect(); // header + roots
    positions.extend((0..400).map(|_| rng.random_range(0..f.wire.len())));
    positions.push(f.wire.len() - 1);
    for pos in positions {
        let mut w = f.wire.clone();
        w[pos] ^= 1 << rng.random_range(0..8);
        let r = verify(&f.digest, &f.ctx, &w);
        assert!(r != Ok(StepResult::Complete), "bit flip at {pos} accepted");
    }
}

#[test]
fn noncanonical_field_element_rejected() {
    let f = fixture();
    // With batch grinding, a modified out-of-domain word first fails the
    // batch proof-of-work check (it changes the transcript). The first word
    // of the first trace leaf is checked after every grinding step.
    let mut st = new_state();
    st.init(34, &f.digest, &f.ctx).unwrap();
    let mut off = 0;
    loop {
        let (req, need) = next_request::<HostSha256>(&mut st.state, &st.buf).unwrap();
        if matches!(req, Request::Leaf { .. }) {
            break;
        }
        st.step::<HostSha256>(&f.wire[off..off + need]).unwrap();
        off += need;
    }
    let mut w = f.wire.clone();
    w[off..off + 4].copy_from_slice(&stark_field::P.to_le_bytes());
    assert_eq!(verify(&f.digest, &f.ctx, &w), Err(VerifyError::NonCanonicalField));
    // An out-of-domain word set to p is rejected as well.
    let mut w = f.wire.clone();
    let ood = 8 + 32 + 64;
    w[ood..ood + 4].copy_from_slice(&stark_field::P.to_le_bytes());
    assert!(verify(&f.digest, &f.ctx, &w).is_err());
}

#[test]
fn unsupported_config_and_header() {
    let f = fixture();
    let mut st = new_state();
    assert_eq!(st.init(999, &f.digest, &f.ctx), Err(VerifyError::UnsupportedConfig));
    assert_eq!(st.init(22, &f.digest, &f.ctx), Err(VerifyError::UnsupportedConfig));
    let mut w = f.wire.clone();
    w[4] = 2; // config id in header
    assert_eq!(verify(&f.digest, &f.ctx, &w), Err(VerifyError::BadHeader));
}

#[test]
fn failed_state_stays_failed() {
    let f = fixture();
    let mut st = new_state();
    st.init(34, &f.digest, &f.ctx).unwrap();
    let mut w = f.wire.clone();
    w[0] ^= 1; // bad magic fails immediately
    assert_eq!(st.step::<HostSha256>(&w[..2000]).unwrap_err(), VerifyError::BadHeader);
    assert_eq!(st.step::<HostSha256>(&f.wire[2000..]).unwrap_err(), VerifyError::AlreadyFailed);
}

#[test]
fn zero_knowledge_proofs_differ() {
    // Same witness, independent randomness: both verify, artifacts differ.
    let params = StarkParams::PREIMAGE_B1024_Q15_P100;
    let pre = [0x11u8; 32];
    let ctx = [0u8; 32];
    let a = prove(&params, &Sha512Air::default(), &pre, &ctx, None);
    let b = prove(&params, &Sha512Air::default(), &pre, &ctx, None);
    let wa = encode_proof(&CFG_PREIMAGE, &a.proof, &a.digest, &ctx).unwrap();
    let wb = encode_proof(&CFG_PREIMAGE, &b.proof, &b.digest, &ctx).unwrap();
    assert_eq!(verify(&a.digest, &ctx, &wa), Ok(StepResult::Complete));
    assert_eq!(verify(&b.digest, &ctx, &wb), Ok(StepResult::Complete));
    assert_ne!(wa, wb);
    assert_ne!(wa[8..40], wb[8..40], "trace commitments must differ");
}
