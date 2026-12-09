//! Transcript-consistent malicious proofs (`stark_prover::stream::faults`).
//!
//! Each proof deviates once and is otherwise recomputed honestly from the
//! deviation on (later commitments, challenges and full-strength grinding),
//! so it can only be rejected by the algebraic check the fault breaks. For
//! every fault both verifiers must reject, and the native verifier must
//! reject at the intended check (phase, error and tree), never at an earlier
//! transcript, proof-of-work or Merkle check of the inputs; upstream Plonky3
//! must report the matching error. The honest variant of the same prover is
//! accepted by both and is byte-identical to the streaming prover's proof,
//! so the faults are the only difference.

use sha512_air::check::check_constraints;
use sha512_air::narrow6::cols;
use sha512_air::trace::{Trace, generate_trace, statement_for};
use stark_prover::encode::{Rejection, encode_proof_diagnosed};
use stark_prover::stream::faults::{Fault, LdeFault, prove_faulty};
use stark_prover::{Proof, verify_reference};
use stark_verifier::state::{Phase, TREE_FRI0, TREE_QUOT, TREE_RAND, TREE_TRACE};
use stark_verifier::{VerifierConfig, VerifyError, config_by_id};

const SEED: u64 = 0x5eed;
const PRE: [u8; 32] = [0x42; 32];
const CTX: [u8; 32] = [7; 32];

/// The check a fault must be caught by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    /// The AIR identity at `zeta` (constraints vs. quotient). Upstream runs
    /// the opening argument first, so its reaching this check also shows
    /// that every opening, Merkle path and proof of work was valid.
    Ood,
    /// FRI's final-polynomial check: the batched opening quotient is not
    /// low-degree (claims inconsistent with the commitments, or a committed
    /// column of too-high degree), or the final polynomial is not the fold.
    FinalPoly,
    /// The first FRI layer's row, completed with the verifier's own value
    /// of the batched input, is not under the layer's root. The native
    /// multiproof authenticates a subtree when its last queried leaf is
    /// climbed, so the fold of that row can first fail the final-polynomial
    /// check of an earlier query; either is the FRI query check.
    FriLayer,
    /// Both the AIR identity and the low-degree test fail (a claim the AIR
    /// reads that is off, or a too-high-degree column the AIR reads opened
    /// at its true values): the native verifier checks the AIR at `zeta`
    /// first, upstream the opening argument.
    OodAndDegree,
    /// The batching proof of work: a proof replayed under another statement
    /// has a different transcript, so its first grinding witness fails (the
    /// transcript-consistent version is the public-value boundary fault).
    BatchPow,
}

impl Check {
    fn rejection(self, cfg: &VerifierConfig) -> (Phase, VerifyError, Option<usize>) {
        match self {
            Check::Ood | Check::OodAndDegree => (Phase::Ood, VerifyError::OodEvaluationMismatch, None),
            Check::FinalPoly => (Phase::Queries, VerifyError::FinalPolyMismatch, Some(TREE_FRI0 + cfg.num_layers())),
            Check::FriLayer => (Phase::Queries, VerifyError::MerkleRootMismatch, Some(TREE_FRI0)),
            Check::BatchPow => (Phase::Ood, VerifyError::PowWitness, None),
        }
    }

    fn upstream(self) -> &'static str {
        match self {
            Check::Ood => "OodEvaluationMismatch",
            Check::FinalPoly | Check::OodAndDegree => "FinalPolyMismatch",
            Check::FriLayer => "CommitPhaseMmcsError",
            Check::BatchPow => "InvalidPowWitness",
        }
    }
}

/// Both verifiers reject `proof` for `(statement, ctx)`, the native one at
/// `check`; upstream reports `check`'s error unless `any_upstream`.
fn assert_caught(cfg: &VerifierConfig, proof: &Proof, statement: &[u8; 64], ctx: &[u8; 32], name: &str, check: Check, any_upstream: bool) {
    let upstream = verify_reference(&cfg.params, &cfg.params.air(), statement, ctx, proof);
    let native = encode_proof_diagnosed(cfg, proof, statement, ctx);
    let id = cfg.params.config_id;
    let (Err(up), Err(nat)) = (&upstream, &native) else {
        panic!("config {id}, {name}: ACCEPTED (native: {}, upstream: {})", native.is_ok(), upstream.is_ok());
    };
    let Some(Rejection { error, phase, tree }) = nat.rejection else {
        panic!("config {id}, {name}: native encoding failed outside the verifier: {}", nat.message);
    };
    let (want_phase, mut want_error, mut want_tree) = check.rejection(cfg);
    if check == Check::FriLayer && error == VerifyError::FinalPolyMismatch {
        (want_error, want_tree) = (error, Some(TREE_FRI0 + cfg.num_layers()));
    }
    assert_eq!((phase, error), (want_phase, want_error), "config {id}, {name}: native rejected at the wrong check ({})", nat.message);
    if let Some(t) = want_tree {
        assert_eq!(tree, t, "config {id}, {name}: native rejected in the wrong tree");
    }
    // Upstream likewise authenticates the FRI layer's batched multiproof
    // after folding the queries.
    let up_ok = up.contains(check.upstream()) || (check == Check::FriLayer && up.contains("FinalPolyMismatch"));
    assert!(any_upstream || up_ok, "config {id}, {name}: upstream rejected with {up}");
    eprintln!("config {id}, {name}: native {error:?} ({phase:?}, tree {tree}); upstream {up}");
}

fn faulty(cfg: &'static VerifierConfig, trace: &Trace, statement: &[u8; 64], fault: Fault) -> Proof {
    // A proof-of-work may have no witness below `p` (~2.4% at 29 bits, ~15%
    // at 30): move on to the next seed, as the prover would start over.
    let mut last = String::new();
    for k in 0..16u64 {
        match prove_faulty(cfg, &trace.values, statement, &CTX, SEED.wrapping_add(k), fault) {
            Ok(p) => return p,
            Err(e) if e.contains("no proof-of-work witness") => last = e,
            Err(e) => panic!("{fault:?}: {e}"),
        }
    }
    panic!("{fault:?}: {last}")
}

/// Proves the honest trace with each fault; each must be caught by its check.
fn run(id: u16, faults: &[(&str, Fault, Check)]) {
    let cfg = config_by_id(id).unwrap();
    let air = cfg.params.air();
    let trace = generate_trace(&air, &PRE);
    let (statement, _) = statement_for(&air, &PRE, &CTX);
    for &(name, fault, check) in faults {
        let t = std::time::Instant::now();
        let proof = faulty(cfg, &trace, &statement, fault);
        assert_caught(cfg, &proof, &statement, &CTX, name, check, false);
        eprintln!("    ({:?})", t.elapsed());
    }
}

/// The fault-free malicious prover is the streaming prover: same proof,
/// accepted by both verifiers. A valid proof presented for another digest
/// or another context is rejected by both: the statement is absorbed into
/// the transcript before `alpha`, so every later challenge moves and the
/// batching proof of work is the first check to fail.
#[test]
fn honest_proof_and_statement_mismatch() {
    for id in [34u16] {
        honest(id);
    }
}

fn honest(id: u16) {
    let cfg = config_by_id(id).unwrap();
    let air = cfg.params.air();
    let trace = generate_trace(&air, &PRE);
    let (statement, _) = statement_for(&air, &PRE, &CTX);
    let proof = faulty(cfg, &trace, &statement, Fault::None);
    verify_reference(&cfg.params, &air, &statement, &CTX, &proof).unwrap();
    let wire = encode_proof_diagnosed(cfg, &proof, &statement, &CTX).map_err(|e| e.message).unwrap();
    let (st, streamed) = stark_prover::stream::prove_insecure_seeded(cfg, &PRE, &CTX, SEED, false).unwrap();
    assert_eq!(st, statement);
    assert!(wire == streamed, "config {id}: the fault-free proof differs from the streaming prover's");

    let (other, _) = statement_for(&air, &[0x43; 32], &CTX);
    assert_caught(cfg, &proof, &other, &CTX, "valid proof, another statement", Check::BatchPow, true);
    let mut ctx = CTX;
    ctx[31] ^= 0x80;
    assert_caught(cfg, &proof, &statement, &ctx, "valid proof, another context", Check::BatchPow, true);
}

/// Invalid witnesses, transcript-consistent: one violated constraint kind
/// each (the AIR checker confirms which rows fail).
#[test]
fn invalid_traces() {
    let cfg = config_by_id(34).unwrap();
    let air = cfg.params.air();
    let honest = generate_trace(&air, &PRE);
    let (statement, public) = statement_for(&air, &PRE, &CTX);
    let n = air.trace_height();
    assert!(check_constraints(&air, &honest, &public).is_empty());
    let rows_failing = |t: &Trace, public: &[u32]| -> Vec<usize> {
        let mut rows: Vec<usize> = check_constraints(&air, t, public).into_iter().map(|(r, _)| r).collect();
        rows.dedup();
        rows
    };
    // (name, row, column, new value, check on the failing rows)
    type RowsOk = fn(&[usize], usize) -> bool;
    let cells: [(&str, usize, usize, u32, RowsOk); 3] = [
        // The initial-state constraint (first row only) on `a`'s low limb.
        ("first row: initial state", 0, cols::st(0, 0), 1, |rows, _| rows.contains(&0)),
        // A middle row's state limb: only transitions (rows 299, 300) break.
        ("transition", 300, cols::st(2, 1), 1, |rows, n| rows.iter().all(|&r| r > 0 && r < n - 1)),
        // A bit of the last row: booleanity there.
        ("last row: booleanity", n - 1, cols::S0 + 3, 2, |rows, n| rows.contains(&(n - 1))),
    ];
    let mut proofs = Vec::new();
    for (name, row, col, v, ok) in cells {
        let mut t = honest.clone();
        let cell = &mut t.row_mut(row)[col];
        *cell = (*cell + v) % 0x7800_0001;
        let rows = rows_failing(&t, &public);
        assert!(!rows.is_empty() && ok(&rows, n), "{name}: failing rows {rows:?}");
        proofs.push((name, t, statement));
    }
    // The public-value boundary: the honest trace of another statement's
    // digest (only the final-row digest constraints fail).
    let (other, other_public) = statement_for(&air, &[0x43; 32], &CTX);
    let rows = rows_failing(&honest, &other_public);
    assert!(rows.len() == 1 && rows[0] < n - 1, "public boundary: failing rows {rows:?}");
    proofs.push(("public-value boundary (another digest)", honest.clone(), other));
    for (name, t, st) in proofs {
        let proof = faulty(cfg, &t, &st, Fault::None);
        assert_caught(cfg, &proof, &st, &CTX, name, Check::Ood, false);
    }
}

#[test]
fn wrong_quotient() {
    run(
        34,
        &[
            ("quotient: one evaluation off", Fault::QuotientPoint, Check::Ood),
            ("quotient: composition with alpha + 1", Fault::QuotientAlpha, Check::Ood),
            ("quotient: chunks 0 and 1 swapped", Fault::QuotientSwap, Check::Ood),
        ],
    );
}

fn ood_faults(cfg: &VerifierConfig) -> Vec<(&'static str, Fault, Check)> {
    let (w, sw) = (cfg.w(), cfg.small_w());
    let (tl, tn, q) = (cfg.ood_trace_local(), cfg.ood_trace_next(), cfg.ood_quot());
    vec![
        ("ood: trace at zeta", Fault::Ood(tl), Check::OodAndDegree),
        ("ood: trace at zeta_next", Fault::Ood(tn + 57), Check::OodAndDegree),
        ("ood: quotient chunk", Fault::Ood(q + sw + 2), Check::OodAndDegree),
        // Claims that satisfy the AIR at zeta but not the commitments.
        ("ood: AIR-consistent trace and quotient claims", Fault::OodAirConsistent(57), Check::FinalPoly),
        ("ood: AIR-consistent claims (column 0)", Fault::OodAirConsistent(0), Check::FinalPoly),
        // Values the AIR never reads: only the opening argument binds them.
        ("ood: trace random codeword at zeta", Fault::Ood(tl + w), Check::FinalPoly),
        ("ood: trace random codeword at zeta_next", Fault::Ood(tn + w + 1), Check::FinalPoly),
        ("ood: quotient random codeword", Fault::Ood(q + 4), Check::FinalPoly),
    ]
}

#[test]
fn wrong_ood_claims() {
    run(34, &ood_faults(config_by_id(34).unwrap()));
}

fn degree_faults(cfg: &VerifierConfig) -> Vec<(&'static str, Fault, Check)> {
    let w = cfg.w();
    let lde = |tree, col, kind| Fault::Lde { tree, col, kind };
    vec![
        // Openings of the low-degree polynomial, commitment to noise.
        ("lde: trace column noise", lde(TREE_TRACE, 5, LdeFault::Noise), Check::FinalPoly),
        // A degree-< 4N column opened consistently.
        ("lde: trace random codeword of degree < 4N", lde(TREE_TRACE, w + 2, LdeFault::HighDegree), Check::FinalPoly),
        // The same on an AIR column: its true values at zeta break the AIR.
        ("lde: trace column of degree < 4N", lde(TREE_TRACE, 5, LdeFault::HighDegree), Check::OodAndDegree),
        ("lde: quotient chunk of degree < 4N", lde(TREE_QUOT, 1, LdeFault::HighDegree), Check::OodAndDegree),
        ("lde: quotient random codeword of degree < 4N", lde(TREE_QUOT, 4, LdeFault::HighDegree), Check::FinalPoly),
        ("lde: quotient chunk noise", lde(TREE_QUOT, cfg.small_w() + 2, LdeFault::Noise), Check::FinalPoly),
    ]
}

#[test]
fn too_high_degree() {
    run(34, &degree_faults(config_by_id(34).unwrap()));
}

fn randomization_faults() -> Vec<(&'static str, Fault, Check)> {
    let lde = |col, kind| Fault::Lde { tree: TREE_RAND, col, kind };
    vec![
        ("randomization polynomial of degree < 4N", lde(0, LdeFault::HighDegree), Check::FinalPoly),
        ("randomization random codeword of degree < 4N", lde(5, LdeFault::HighDegree), Check::FinalPoly),
        ("randomization polynomial noise", lde(2, LdeFault::Noise), Check::FinalPoly),
        ("randomization claim at zeta", Fault::Ood(0), Check::FinalPoly),
        ("randomization random-codeword claim", Fault::Ood(5), Check::FinalPoly),
    ]
}

#[test]
fn randomization_polynomial_abuse() {
    run(34, &randomization_faults());
}

fn fri_faults(cfg: &VerifierConfig) -> Vec<(&'static str, Fault, Check)> {
    let last = cfg.params.final_poly_len() - 1;
    vec![
        ("fri: fold with beta + 1", Fault::FoldBeta, Check::FinalPoly),
        ("fri: layer codeword plus a constant", Fault::FriLayerOffset, Check::FriLayer),
        ("fri: final polynomial constant term", Fault::FinalPoly(0), Check::FinalPoly),
        ("fri: final polynomial leading term", Fault::FinalPoly(last), Check::FinalPoly),
    ]
}

#[test]
fn wrong_fri() {
    run(34, &fri_faults(config_by_id(34).unwrap()));
}

/// Key proofs (config 33) through the same low-memory path.
#[test]
#[ignore = "heavy: key-layout malicious proofs, ~30 CPU-minutes (run with --include-ignored)"]
fn key_proof_faults() {
    let cfg = config_by_id(33).unwrap();
    honest(33);
    let w = cfg.w();
    run(
        33,
        &[
            ("quotient: one evaluation off", Fault::QuotientPoint, Check::Ood),
            ("ood: trace at zeta", Fault::Ood(cfg.ood_trace_local() + 100), Check::OodAndDegree),
            ("ood: AIR-consistent trace and quotient claims", Fault::OodAirConsistent(100), Check::FinalPoly),
            ("lde: trace random codeword of degree < 4N", Fault::Lde { tree: TREE_TRACE, col: w, kind: LdeFault::HighDegree }, Check::FinalPoly),
            ("lde: trace column noise", Fault::Lde { tree: TREE_TRACE, col: 9, kind: LdeFault::Noise }, Check::FinalPoly),
            ("randomization polynomial of degree < 4N", Fault::Lde { tree: TREE_RAND, col: 1, kind: LdeFault::HighDegree }, Check::FinalPoly),
            ("fri: fold with beta + 1", Fault::FoldBeta, Check::FinalPoly),
            ("fri: layer codeword plus a constant", Fault::FriLayerOffset, Check::FriLayer),
            ("fri: final polynomial constant term", Fault::FinalPoly(0), Check::FinalPoly),
        ],
    );
}
