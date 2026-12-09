//! The streaming prover against the Plonky3 path.

use stark_protocol::hash::HostSha256;
use stark_verifier::{Session, StepResult, config_by_id};

fn verify(id: u16, statement: &[u8; 64], ctx: &[u8; 32], wire: &[u8]) {
    let mut s: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
    s.init(id, statement, ctx).unwrap();
    assert_eq!(s.step::<HostSha256>(wire).unwrap(), (wire.len(), StepResult::Complete));
}

#[test]
fn streamed_proofs_verify() {
    for id in [34u16, 33] {
        let cfg = config_by_id(id).unwrap();
        let ctx = [9u8; 32];
        let t = std::time::Instant::now();
        let (st, wire) = stark_prover::stream::prove(cfg, &[0x42; 32], &ctx).unwrap();
        eprintln!("config {id}: streamed {} bytes in {:?}", wire.len(), t.elapsed());
        verify(id, &st, &ctx, &wire);
        let mut bad = ctx;
        bad[3] ^= 1;
        let mut s: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
        s.init(id, &st, &bad).unwrap();
        assert!(s.step::<HostSha256>(&wire).is_err());
    }
}

/// Run with `RAYON_NUM_THREADS=1` so Plonky3's grinding returns the smallest
/// witness, as the streaming prover does.
#[test]
#[ignore]
fn byte_identical_to_plonky3() {
    for id in [34u16, 33] {
        let cfg = config_by_id(id).unwrap();
        let params = cfg.params;
        let (seed, ctx, pre) = (7u64, [5u8; 32], [0x11u8; 32]);
        let p3 = stark_prover::prove(&params, &params.air(), &pre, &ctx, Some(seed));
        let p3_wire = stark_prover::encode::encode_proof(cfg, &p3.proof, &p3.digest, &ctx).unwrap();
        // When a proof-of-work has no witness, both provers fail on the same
        // seed (identical transcripts) and `prove` moves on to the next one.
        let (st, wire) = (0..)
            .find_map(|k| match stark_prover::stream::prove_insecure_seeded(cfg, &pre, &ctx, stark_prover::retry_seed(seed, k), true) {
                Err(e) if e == "no proof-of-work witness" => None,
                r => Some(r.unwrap()),
            })
            .unwrap();
        assert_eq!(st, p3.digest);
        let first = wire.iter().zip(&p3_wire).position(|(a, b)| a != b);
        assert_eq!(wire.len(), p3_wire.len());
        assert_eq!(first, None, "config {id}: first difference at byte {first:?}");
        eprintln!("config {id}: byte-identical ({} bytes)", wire.len());
    }
}

/// `CFG=<id> cargo test --release --test stream stream_one -- --ignored`
#[test]
#[ignore]
fn stream_one() {
    let id: u16 = std::env::var("CFG").map(|v| v.parse().unwrap()).unwrap_or(33);
    let cfg = config_by_id(id).unwrap();
    let t = std::time::Instant::now();
    let (st, wire) = stark_prover::stream::prove(cfg, &[3u8; 32], &[0u8; 32]).unwrap();
    eprintln!("config {id}: {} bytes in {:?}", wire.len(), t.elapsed());
    verify(id, &st, &[0u8; 32], &wire);
}

/// The buffered and streaming cut points fall exactly on the out-of-domain
/// block: the first ends after the `Roots` item (the `zeta` tables), the
/// second right after the block, deferring its second half.
#[test]
fn ood_cuts_are_item_boundaries() {
    use stark_verifier::state::Phase;
    for id in [34u16, 33] {
        let cfg = config_by_id(id).unwrap();
        let ctx = [1u8; 32];
        let (st, wire) = stark_prover::stream::prove(cfg, &[0x24; 32], &ctx).unwrap();
        let mut s: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
        s.init(id, &st, &ctx).unwrap();
        let (a, b) = (cfg.ood_start_offset(), cfg.ood_end_offset());
        assert_eq!(s.step::<HostSha256>(&wire[..a]).unwrap(), (a, StepResult::NeedMoreData));
        assert_eq!((s.state.phase(), s.state.ood_len, s.buf.len), (Some(Phase::Ood), 0, 0));
        assert_eq!(s.step::<HostSha256>(&wire[a..b]).unwrap(), (b - a, StepResult::NeedMoreData));
        assert_eq!((s.state.phase(), s.buf.len), (Some(Phase::OodPost), 0));
        // The key layout's third buffered cut falls inside the queries, near
        // the middle of the query bytes.
        let q = cfg.query_split_offset();
        assert!(q < wire.len());
        assert_eq!(s.step::<HostSha256>(&wire[b..q]).unwrap(), (q - b, StepResult::NeedMoreData));
        assert_eq!(s.state.phase(), Some(Phase::Queries));
        eprintln!("config {id}: query split at query {} of {}", s.state.query, s.state.num_unique);
        if cfg.params.layout == sha512_air::Layout::KeyProof {
            assert!((s.state.query as usize) > cfg.params.num_queries / 4 && (s.state.query as usize) < cfg.params.num_queries * 3 / 4, "query {}", s.state.query);
        }
        assert_eq!(s.step::<HostSha256>(&wire[q..]).unwrap(), (wire.len() - q, StepResult::Complete));
    }
}
