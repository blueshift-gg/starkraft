//! Agreement between the native (on-chain) verifier and the unmodified
//! upstream Plonky3 verifier: honest proofs round-trip through the wire
//! format, mutated proofs get the same verdict from both, and proofs of
//! invalid witnesses (from a prover that skips the constraint check) are
//! rejected by both.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use sha512_air::check::check_constraints;
use sha512_air::trace::{generate_trace, statement_for};
use stark_protocol::hash::HostSha256;
use stark_prover::decode::{decode_proof, verify_upstream};
use stark_prover::encode::encode_proof;
use stark_prover::{P3Air, Proof, make_config, public_values_p3, verify_reference};
use stark_verifier::{Session, StepResult, VerifierConfig, config_by_id};

type Val = p3_baby_bear::BabyBear;

fn native_accepts(id: u16, statement: &[u8; 64], ctx: &[u8; 32], wire: &[u8]) -> bool {
    let mut s: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
    s.init(id, statement, ctx).unwrap();
    matches!(s.step::<HostSha256>(wire), Ok((n, StepResult::Complete)) if n == wire.len())
}

/// Plonky3 proof of an arbitrary trace for an arbitrary statement (release
/// builds skip Plonky3's constraint check, so the trace may be invalid).
fn prove_trace(cfg: &VerifierConfig, values: Vec<u32>, statement: &[u8; 64], ctx: &[u8; 32], seed: u64) -> Option<Proof> {
    let params = cfg.params;
    let air = params.air();
    let m = RowMajorMatrix::new(values.into_iter().map(Val::from_u32).collect(), air.width());
    let pv = public_values_p3(&air, statement, ctx);
    let p3air = P3Air::new(air);
    // A proof-of-work without a witness below `p` (~2.4% at 29 bits) makes
    // Plonky3 panic: move on to the next seed, as `stark_prover::prove` does.
    for attempt in 0u64..16 {
        let config = make_config(&params, Some(seed.wrapping_add(attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15))));
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p3_uni_stark::prove(&config, &p3air, m.clone(), &pv))) {
            Ok(r) => return r.ok(),
            Err(e) if e.downcast_ref::<String>().is_some_and(|m| m.contains("failed to find witness")) || e.downcast_ref::<&str>().is_some_and(|m| m.contains("failed to find witness")) => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Both verifiers' verdicts on a Plonky3 proof object (the native verifier
/// sees it through the wire encoder, which runs it).
fn verdicts(cfg: &VerifierConfig, proof: &Proof, statement: &[u8; 64], ctx: &[u8; 32]) -> (bool, bool) {
    let upstream = verify_reference(&cfg.params, &cfg.params.air(), statement, ctx, proof).is_ok();
    let native = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| encode_proof(cfg, proof, statement, ctx).is_ok())).unwrap_or(false);
    (native, upstream)
}

fn round_trip(id: u16) {
    {
        let cfg = config_by_id(id).unwrap();
        let p = cfg.params;
        let ctx = [3u8; 32];
        let st = stark_prover::prove(&p, &p.air(), &[0x5a; 32], &ctx, Some(11));
        let wire = encode_proof(cfg, &st.proof, &st.digest, &ctx).unwrap();
        let decoded = decode_proof(cfg, &wire, &st.digest, &ctx).unwrap();
        verify_reference(&p, &p.air(), &st.digest, &ctx, &decoded).unwrap();
        assert_eq!(encode_proof(cfg, &decoded, &st.digest, &ctx).unwrap(), wire, "config {id}");
    }
}

#[test]
fn wire_round_trips_through_upstream_proof_objects() {
    round_trip(34);
}

/// Plonky3's reference prover on the key layout (~3 GB of RAM at blowup 256).
#[test]
fn wire_round_trips_through_upstream_proof_objects_key() {
    round_trip(33);
}

#[test]
fn streamed_proofs_pass_both_verifiers() {
    for id in [34u16, 33] {
        let cfg = config_by_id(id).unwrap();
        let ctx = [8u8; 32];
        let (st, wire) = stark_prover::stream::prove(cfg, &[0x33; 32], &ctx).unwrap();
        assert!(native_accepts(id, &st, &ctx, &wire));
        verify_upstream(cfg, &wire, &st, &ctx).unwrap();
    }
}

/// Random single-bit flips anywhere in the wire proof: the native verifier
/// must reject every one, and nothing it accepts may be rejected upstream.
#[test]
fn wire_bit_flips_agree() {
    let mut rng = StdRng::seed_from_u64(7);
    for (id, flips) in [(34u16, 600), (33u16, 300)] {
        let cfg = config_by_id(id).unwrap();
        let ctx = [1u8; 32];
        let (st, wire) = stark_prover::stream::prove(cfg, &[0x77; 32], &ctx).unwrap();
        for _ in 0..flips {
            let mut w = wire.clone();
            let i = rng.random_range(0..w.len());
            w[i] ^= 1 << rng.random_range(0..8);
            let native = native_accepts(id, &st, &ctx, &w);
            assert!(!native, "config {id}: flip at byte {i} accepted natively");
            assert!(verify_upstream(cfg, &w, &st, &ctx).is_err());
        }
    }
}

/// Field-level mutations of every part of a Plonky3 proof object: both
/// verifiers give the same verdict (all rejections).
#[test]
fn proof_object_mutations_agree() {
    let cfg = config_by_id(34).unwrap();
    let p = cfg.params;
    let ctx = [6u8; 32];
    let st = stark_prover::prove(&p, &p.air(), &[0x21; 32], &ctx, Some(5));
    assert_eq!(verdicts(cfg, &st.proof, &st.digest, &ctx), (true, true));
    // `Proof` is not `Clone`: each mutation starts from a fresh decode.
    let wire = encode_proof(cfg, &st.proof, &st.digest, &ctx).unwrap();
    let one = <p3_field::extension::BinomialExtensionField<Val, 4>>::ONE;
    type M = Box<dyn Fn(&mut Proof)>;
    let mut mutations: Vec<(&str, M)> = vec![
        ("trace root", Box::new(|p: &mut Proof| p.commitments.trace = vec![[1u8; 32]].into())),
        ("quotient root", Box::new(|p: &mut Proof| p.commitments.quotient_chunks = vec![[2u8; 32]].into())),
        ("random root", Box::new(|p: &mut Proof| p.commitments.random = Some(vec![[3u8; 32]].into()))),
        ("random opening", Box::new(move |p: &mut Proof| p.opened_values.random.as_mut().unwrap()[1] += one)),
        ("quotient opening", Box::new(move |p: &mut Proof| p.opened_values.quotient_chunks[3][2] += one)),
        ("random-codeword opening", Box::new(move |p: &mut Proof| p.opening_proof.0[1][0][1][2] += one)),
        ("final poly", Box::new(move |p: &mut Proof| p.opening_proof.1.final_poly[5] += one)),
        ("fri sibling value", Box::new(move |p: &mut Proof| p.opening_proof.1.commit_phase_openings[0].sibling_values[4][3] += one)),
        ("fri salt", Box::new(|p: &mut Proof| p.opening_proof.1.commit_phase_openings[0].opening_proof.0[2][0][1] += Val::ONE)),
        ("batch pow", Box::new(|p: &mut Proof| p.opening_proof.1.batch_pow_witness += Val::ONE)),
        ("commit pow", Box::new(|p: &mut Proof| p.opening_proof.1.commit_pow_witnesses[0] += Val::ONE)),
        ("query pow", Box::new(|p: &mut Proof| p.opening_proof.1.query_pow_witness += Val::ONE)),
        ("fri sibling hash", Box::new(|p: &mut Proof| p.opening_proof.1.commit_phase_openings[0].opening_proof.1.sibling_hashes[3][0] ^= 1)),
    ];
    for col in [0usize, 57, 191] {
        mutations.push(("trace opening (zeta)", Box::new(move |p: &mut Proof| p.opened_values.trace_local[col] += one)));
        mutations.push(("trace opening (zeta_next)", Box::new(move |p: &mut Proof| p.opened_values.trace_next.as_mut().unwrap()[col] += one)));
    }
    for b in 0..3 {
        mutations.push(("input row", Box::new(move |p: &mut Proof| p.opening_proof.1.input_openings[b].opened_values[1][0][2] += Val::ONE)));
        mutations.push(("input salt", Box::new(move |p: &mut Proof| p.opening_proof.1.input_openings[b].opening_proof.0[6][0][3] += Val::ONE)));
        mutations.push(("input sibling hash", Box::new(move |p: &mut Proof| p.opening_proof.1.input_openings[b].opening_proof.1.sibling_hashes[9][31] ^= 0x80)));
    }
    for (name, m) in &mutations {
        let mut proof = decode_proof(cfg, &wire, &st.digest, &ctx).unwrap();
        m(&mut proof);
        assert_eq!(verdicts(cfg, &proof, &st.digest, &ctx), (false, false), "{name}");
    }
}

/// Proofs of corrupted witnesses, made by a prover that skips the constraint
/// check: random single-cell corruptions of a preimage trace, and targeted
/// ones of a key trace (a digest bit at the hand-off, a carry digit and a
/// register limb of the scalar multiplication, and a valid trace for
/// another key). Both verifiers' verdicts equal the AIR checker's: a
/// corruption of a cell no constraint reads is still a valid witness;
/// every other one is rejected by both.
#[test]
fn invalid_witnesses_are_rejected() {
    let mut rng = StdRng::seed_from_u64(99);
    let ctx = [0u8; 32];

    let cfg = config_by_id(34).unwrap();
    let air = cfg.params.air();
    let pre = [0x42u8; 32];
    let honest = generate_trace(&air, &pre);
    let (digest, public) = statement_for(&air, &pre, &ctx);
    let mut rejected = 0;
    for k in 0..24 {
        let mut t = honest.clone();
        let cell = rng.random_range(0..t.values.len());
        t.values[cell] = (t.values[cell] + 1) % 0x7800_0001;
        let valid = check_constraints(&air, &t, &public).is_empty();
        let Some(proof) = prove_trace(cfg, t.values, &digest, &ctx, k) else { continue };
        assert_eq!(verdicts(cfg, &proof, &digest, &ctx), (valid, valid), "preimage cell {cell}");
        rejected += !valid as usize;
    }
    assert!(rejected >= 16, "only {rejected} corruptions broke a constraint");
}

/// The key-layout half of [`invalid_witnesses_are_rejected`] (Plonky3's
/// reference prover on the key layout, ~3 GB of RAM).
#[test]
fn invalid_key_witnesses_are_rejected() {
    let ctx = [0u8; 32];
    let cfg = config_by_id(33).unwrap();
    let air = cfg.params.air();
    let seed = [0x11u8; 32];
    let honest = generate_trace(&air, &seed).values;
    let (statement, _) = statement_for(&air, &seed, &ctx);
    let w = air.width();
    use sha512_air::ec::{self, cols};
    let row_mid = ec::START + 700;
    let targeted = [
        ("digest bit", ec::HANDOFF * w + cols::dbit(1, 17)),
        ("carry digit", row_mid * w + cols::carry_even(5, 3)),
        ("register limb", (air.trace_height() - 1) * w + cols::slot(1, 9)),
    ];
    for (k, (name, cell)) in targeted.into_iter().enumerate() {
        let mut t = honest.clone();
        t[cell] = if t[cell] == 0 { 1 } else { t[cell] - 1 };
        let proof = prove_trace(cfg, t, &statement, &ctx, k as u64).expect("prover runs");
        assert_eq!(verdicts(cfg, &proof, &statement, &ctx), (false, false), "{name}");
    }
    let (other, _) = statement_for(&air, &[0x12u8; 32], &ctx);
    let proof = prove_trace(cfg, honest, &other, &ctx, 9).expect("prover runs");
    assert_eq!(verdicts(cfg, &proof, &other, &ctx), (false, false), "another key's statement");
}
