//! Fiat–Shamir binding ("frozen heart"): no proof byte can be chosen after a
//! challenge that depends on it.
//!
//! The native verifier is built with `transcript-trace`, which reports every
//! sampled challenge together with the transcript digest it was drawn from,
//! and every Merkle leaf digest it hashes. An honest proof is verified item by
//! item (snapshotting the session before each item); then every byte is
//! flipped and verification resumed from the snapshot of its item. Each byte
//! must fall in one of these classes, or the test fails naming its offset and
//! wire item:
//!
//! * **absorbed**: the flipped run samples a challenge after the byte, and
//!   every challenge it samples after the byte comes from a transcript state
//!   that differs from the honest one. The byte entered the transcript before
//!   the next challenge, and every later challenge depends on it. (The byte
//!   Plonky3 squeezes and discards before observing a grinding witness is not
//!   a challenge and is not traced.)
//! * **header**: the constant header, rejected by its exact check.
//! * **canonical**: rejected as a non-canonical field element.
//! * **merkle**: no challenge follows the byte (it is read after the last
//!   challenge) and verification fails at a Merkle check against a root
//!   absorbed earlier.
//! * **hashed**: as `merkle`, but an algebraic check (FRI folding, final
//!   polynomial) fails first; this happens when the leaf's climb stops on the
//!   multiproof stack and its root comparison comes at a later query. Then
//!   the flip must have changed the leaf digest the verifier hashed, and
//!   another byte of the same leaf (its salt, which no algebraic check reads)
//!   must have failed at the Merkle root: the climb depends on the digest and
//!   the query indices only, never on the values, so the changed digest
//!   meets the same root check.
//!
//! Also checked: no challenge is sampled after the final polynomial (so every
//! query byte is after the last challenge), the statement is bound, and
//! every field element on the wire is rejected in its non-canonical
//! encoding `v + p`.

use std::cell::RefCell;
use std::time::Instant;

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use stark_field::P;
use stark_protocol::hash::HostSha256;
use stark_protocol::trace::{self, Event};
use stark_protocol::transcript::Challenger;
use stark_verifier::config::{EXT_BYTES, FE};
use stark_verifier::state::{SALT, TREE_FRI0, TREE_QUOT, TREE_RAND, TREE_TRACE};
use stark_verifier::{Request, Session, StepResult, VerifierConfig, VerifyError, config_by_id, next_request};

/// What one traced run saw.
#[derive(Default)]
struct Trace {
    /// `(transcript digest, value)` of every sampled challenge.
    chal: Vec<([u8; 32], u32)>,
    leaves: Vec<[u8; 32]>,
}

thread_local! {
    static REC: RefCell<Option<Trace>> = const { RefCell::new(None) };
}

fn hook(e: &Event<'_>) {
    REC.with_borrow_mut(|r| {
        if let Some(t) = r.as_mut() {
            match *e {
                Event::Challenge { state, value } => t.chal.push((*state, value)),
                Event::Leaf { digest } => t.leaves.push(*digest),
            }
        }
    });
}

/// Runs `f` with this thread's events recorded (other threads, e.g. the
/// prover's workers, record nothing).
fn record<T>(f: impl FnOnce() -> T) -> (T, Trace) {
    trace::set_hook(Some(hook));
    REC.set(Some(Trace::default()));
    let t = f();
    (t, REC.take().unwrap())
}

fn new_session() -> Box<Session> {
    // SAFETY: every field is an integer or a byte array; all-zero is valid.
    unsafe { Box::new_zeroed().assume_init() }
}

type Outcome = Result<StepResult, VerifyError>;

/// One wire item of the honest proof, with the session just before it.
struct Item {
    off: usize,
    len: usize,
    req: Request,
    /// Challenges and leaf digests the honest run traced before this item.
    chal_before: usize,
    leaf_before: usize,
    snap: Box<Session>,
}

struct Honest {
    cfg: &'static VerifierConfig,
    statement: [u8; 64],
    ctx: [u8; 32],
    wire: Vec<u8>,
    items: Vec<Item>,
    trace: Trace,
}

impl Honest {
    fn new(id: u16, seed: u64) -> Self {
        let cfg = config_by_id(id).unwrap();
        let ctx = [0x6bu8; 32];
        let t = Instant::now();
        let (statement, wire) = stark_prover::stream::prove_insecure_seeded(cfg, &[0x3cu8; 32], &ctx, seed, false).unwrap();
        eprintln!("config {id}: proved {} bytes in {:.1?}", wire.len(), t.elapsed());
        let mut s = new_session();
        s.init(id, &statement, &ctx).unwrap();
        let (mut items, mut all, mut off) = (Vec::new(), Trace::default(), 0usize);
        loop {
            let (req, len) = next_request::<HostSha256>(&mut s.state, &s.buf).unwrap();
            if req == Request::Done {
                break;
            }
            let item = Item { off, len, req, chal_before: all.chal.len(), leaf_before: all.leaves.len(), snap: s.clone() };
            let (r, t) = record(|| s.step::<HostSha256>(&wire[off..off + len]));
            assert!(r.is_ok(), "honest proof rejected at {off} ({req:?}): {r:?}");
            all.chal.extend(t.chal);
            all.leaves.extend(t.leaves);
            items.push(item);
            off += len;
        }
        assert_eq!(off, wire.len());
        assert!(s.is_complete());
        Self { cfg, statement, ctx, wire, items, trace: all }
    }

    /// Resumes from the snapshot of `item` on `wire` (a modified copy).
    fn run_from(&self, item: &Item, wire: &[u8]) -> (Outcome, Trace) {
        let mut s = item.snap.clone();
        let (r, t) = record(|| s.step::<HostSha256>(&wire[item.off..]));
        (r.map(|(_, r)| r), t)
    }

    /// Verifies `wire` from scratch against a (possibly modified) statement.
    fn run_statement(&self, statement: &[u8; 64], ctx: &[u8; 32]) -> (Outcome, Trace) {
        let mut s = new_session();
        record(|| {
            s.init(self.cfg.params.config_id, statement, ctx)?;
            s.step::<HostSha256>(&self.wire).map(|(_, r)| r)
        })
    }
}

fn tree_name(t: usize) -> String {
    match t {
        TREE_RAND => "randomization".into(),
        TREE_TRACE => "trace".into(),
        TREE_QUOT => "quotient".into(),
        _ => format!("FRI layer {}", t - TREE_FRI0),
    }
}

/// Human-readable name of byte `rel` of `item`.
fn byte_name(cfg: &VerifierConfig, item: &Item, rel: usize) -> String {
    let (sw, tw) = (cfg.small_w(), cfg.trace_w());
    let row = |what: &str, w: usize, width: usize| {
        let (r, c) = (w / (width + SALT), w % (width + SALT));
        let part = if c < width { format!("value {c}") } else { format!("salt {}", c - width) };
        if what.is_empty() { part } else { format!("{what} {r}, {part}") }
    };
    match item.req {
        Request::Header => ["magic", "magic", "magic", "magic", "config id", "config id", "reserved", "reserved"][rel].into(),
        Request::TraceRoot => "trace root".into(),
        Request::Roots if rel < 32 => "quotient root".into(),
        Request::Roots if rel < 64 => "randomization root".into(),
        Request::Roots => "ood PoW witness".into(),
        Request::Ood if rel >= cfg.ood_bytes() => "batch PoW witness".into(),
        Request::Ood => {
            let v = rel / EXT_BYTES;
            let (seg, i) = if v < cfg.ood_trace_local() {
                ("randomization", v)
            } else if v < cfg.ood_trace_next() {
                ("trace at zeta", v - cfg.ood_trace_local())
            } else if v < cfg.ood_quot() {
                ("trace at zeta_next", v - cfg.ood_trace_next())
            } else {
                ("quotient", v - cfg.ood_quot())
            };
            format!("ood {seg} value {i}")
        }
        Request::FriRoot { layer } if rel < 32 => format!("FRI layer {layer} root"),
        Request::FriRoot { layer } => format!("FRI layer {layer} commit PoW witness"),
        Request::FinalPoly if rel < cfg.params.final_poly_len() * EXT_BYTES => format!("final poly coefficient {}", rel / EXT_BYTES),
        Request::FinalPoly => "query PoW witness".into(),
        Request::Leaf { tree, query, .. } => {
            let w = rel / FE;
            let part = match tree {
                TREE_RAND => row("", w, sw),
                TREE_TRACE => row("", w, tw),
                _ => row("chunk", w, sw),
            };
            format!("query {query} {} leaf: {part}", tree_name(tree))
        }
        Request::Sibling { tree, level, index } => format!("{} Merkle sibling (level {level}, index {index})", tree_name(tree)),
        Request::FriRow { layer, query, .. } => {
            let sib = ((1 << cfg.log_arity(layer)) - 1) * EXT_BYTES;
            let part = if rel < sib { format!("sibling value {}", rel / EXT_BYTES) } else { format!("salt {}", (rel - sib) / FE) };
            format!("query {query} FRI layer {layer} row: {part}")
        }
        Request::Done => unreachable!(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Class {
    Absorbed,
    Header,
    Canonical,
    Merkle,
    Hashed,
}

/// Classifies one modified run of `item` (see the module docs).
fn classify(h: &Honest, item: &Item, (r, t): (Outcome, Trace)) -> Result<Class, String> {
    let honest_after = &h.trace.chal[item.chal_before..];
    if let Some(j) = t.chal.iter().zip(honest_after).position(|(a, b)| a.0 == b.0) {
        return Err(format!("challenge #{} is sampled after the byte from the honest transcript state ({r:?})", item.chal_before + j));
    }
    if r == Ok(StepResult::Complete) {
        return Err("modified proof accepted".into());
    }
    if !t.chal.is_empty() {
        return Ok(Class::Absorbed);
    }
    let leafy = matches!(item.req, Request::Leaf { .. } | Request::FriRow { .. });
    match r {
        Err(VerifyError::BadHeader) if item.req == Request::Header => Ok(Class::Header),
        Err(VerifyError::NonCanonicalField) => Ok(Class::Canonical),
        Err(VerifyError::MerkleRootMismatch | VerifyError::MerkleStackNotEmpty) if honest_after.is_empty() => Ok(Class::Merkle),
        Err(VerifyError::FinalPolyMismatch | VerifyError::FriRowMismatch | VerifyError::ZeroDenominator)
            if honest_after.is_empty() && leafy =>
        {
            match (t.leaves.first(), h.trace.leaves.get(item.leaf_before)) {
                (Some(a), Some(b)) if a != b => Ok(Class::Hashed),
                _ => Err(format!("{r:?} but the leaf digest is unchanged")),
            }
        }
        _ => Err(format!("{r:?} with no challenge sampled after the byte")),
    }
}

/// Flips every byte (`^ 0x01`) and classifies it; panics listing every byte
/// that is neither absorbed nor authenticated.
fn sweep_bytes(h: &Honest) {
    let t = Instant::now();
    let per_item: Vec<(Vec<Class>, Vec<String>)> = h
        .items
        .par_iter()
        .map(|item| {
            let mut wire = h.wire.clone();
            let (mut classes, mut bad) = (Vec::with_capacity(item.len), Vec::new());
            for rel in 0..item.len {
                let o = item.off + rel;
                wire[o] ^= 0x01;
                match classify(h, item, h.run_from(item, &wire)) {
                    Ok(c) => classes.push(c),
                    Err(e) => bad.push(format!("offset {o} ({}): {e}", byte_name(h.cfg, item, rel))),
                }
                wire[o] ^= 0x01;
            }
            // A value caught by the algebra is authenticated only if the
            // same leaf's digest demonstrably meets the root check.
            if classes.contains(&Class::Hashed) && !classes.contains(&Class::Merkle) {
                bad.push(format!("offsets {}..{} ({:?}): no byte of this leaf failed at the Merkle root", item.off, item.off + item.len, item.req));
            }
            (classes, bad)
        })
        .collect();
    let mut counts = std::collections::BTreeMap::<Class, usize>::new();
    let mut bad = Vec::new();
    for (c, b) in per_item {
        for c in c {
            *counts.entry(c).or_default() += 1;
        }
        bad.extend(b);
    }
    eprintln!("config {}: {} bytes swept in {:.1?}: {counts:?}", h.cfg.params.config_id, h.wire.len(), t.elapsed());
    for b in bad.iter().take(50) {
        eprintln!("UNBOUND {b}");
    }
    assert!(bad.is_empty(), "{} unbound byte(s)", bad.len());
}

/// The last challenge is sampled with the final polynomial; every byte after
/// it is a query opening.
fn check_last_challenge(h: &Honest) {
    let q = h.items.iter().position(|i| matches!(i.req, Request::Leaf { .. })).unwrap();
    assert_eq!(h.items[q - 1].req, Request::FinalPoly);
    assert_eq!(h.items[q].chal_before, h.trace.chal.len(), "challenge sampled during the queries");
    assert!(h.items[q..].iter().all(|i| matches!(i.req, Request::Leaf { .. } | Request::Sibling { .. } | Request::FriRow { .. })));
    let leafy = h.items.iter().filter(|i| matches!(i.req, Request::Leaf { .. } | Request::FriRow { .. })).count();
    assert_eq!(h.trace.leaves.len(), leafy, "one traced digest per opened leaf");
}

/// Every statement byte changes every challenge (from `alpha_air` on), or
/// the statement is rejected up front (key statements must be curve points).
fn check_statement(h: &Honest) {
    for i in 0..96 {
        let (mut st, mut ctx) = (h.statement, h.ctx);
        if i < 64 { st[i] ^= 1 } else { ctx[i - 64] ^= 1 }
        let (r, t) = h.run_statement(&st, &ctx);
        if r == Err(VerifyError::BadStatement) {
            continue;
        }
        assert!(r.is_err(), "statement byte {i}: accepted");
        assert!(!t.chal.is_empty() && t.chal.iter().zip(&h.trace.chal).all(|(a, b)| a.0 != b.0), "statement byte {i} not bound");
    }
}

/// Word ranges (relative to the item) holding field elements.
fn field_words(cfg: &VerifierConfig, item: &Item) -> std::ops::Range<usize> {
    let p = &cfg.params;
    match item.req {
        Request::Roots if p.ood_pow_bits > 0 => 64..68,
        Request::FriRoot { .. } if p.commit_pow_bits > 0 => 32..36,
        Request::Ood | Request::FinalPoly | Request::Leaf { .. } | Request::FriRow { .. } => 0..item.len,
        _ => 0..0,
    }
}

fn add_p(wire: &mut [u8], o: usize) {
    let v = u32::from_le_bytes(wire[o..o + 4].try_into().unwrap());
    assert!(v < P);
    wire[o..o + 4].copy_from_slice(&(v + P).to_le_bytes());
}

/// A grinding witness (Montgomery form, as on the wire) after a
/// transcript whose last digest is `prefix` (the discarded byte already
/// squeezed): `sample_bits` reads digest bytes 31, 30, 29, 28.
fn grind(prefix: &[u8; 32], bits: usize) -> Option<u32> {
    let mask = (1u32 << bits) - 1;
    (0..P).into_par_iter().find_first(|m| {
        let d = Sha256::new().chain_update(prefix).chain_update(m.to_le_bytes()).finalize();
        u32::from_le_bytes([d[31], d[30], d[29], d[28]]) & mask == 0
    })
}

/// Every field element on the wire, re-encoded as `v + p` (the same residue),
/// is rejected. Out-of-domain values are absorbed raw before they are
/// decoded, so their re-encoding first changes the transcript (and fails the
/// batch grinding); one of them is re-ground to reach the decoder.
fn check_noncanonical(h: &Honest) {
    let cfg = h.cfg;
    let n_ood = cfg.ood_bytes();
    h.items.par_iter().for_each(|item| {
        let mut wire = h.wire.clone();
        for rel in field_words(cfg, item).step_by(FE) {
            let o = item.off + rel;
            let saved: [u8; 4] = wire[o..o + 4].try_into().unwrap();
            add_p(&mut wire, o);
            let (r, _) = h.run_from(item, &wire);
            let ood_value = item.req == Request::Ood && rel < n_ood && cfg.params.batch_pow_bits > 0;
            let want = if ood_value { VerifyError::PowWitness } else { VerifyError::NonCanonicalField };
            assert_eq!(r, Err(want), "offset {o} ({}) = v + p", byte_name(cfg, item, rel));
            wire[o..o + 4].copy_from_slice(&saved);
        }
    });
    let item = h.items.iter().find(|i| i.req == Request::Ood).unwrap();
    let bits = cfg.params.batch_pow_bits;
    if bits == 0 {
        return;
    }
    // The first value of each segment, until one has a witness.
    for v in [0, cfg.ood_trace_local(), cfg.ood_trace_next(), cfg.ood_quot()] {
        let mut wire = h.wire.clone();
        let ood = item.off..item.off + n_ood;
        add_p(&mut wire, ood.start + v * EXT_BYTES);
        let mut cs = item.snap.state.challenger;
        {
            let mut ch = Challenger::<HostSha256>::new(&mut cs);
            ch.observe(cfg.pcs_seed).unwrap();
            ch.observe_external_and_flush(&[&wire[ood.clone()]]);
            let _ = ch.sample_byte();
        }
        let Some(w) = grind(&cs.prefix, bits) else { continue };
        wire[ood.end..ood.end + 4].copy_from_slice(&w.to_le_bytes());
        let (r, t) = h.run_from(item, &wire);
        assert!(!t.chal.is_empty(), "the re-ground witness passes and alpha_pcs is sampled");
        assert_eq!(r, Err(VerifyError::NonCanonicalField), "re-ground ood value {v} = v + p");
        return;
    }
    panic!("no grinding witness found");
}

fn binding(id: u16, seed: u64) {
    let h = Honest::new(id, seed);
    check_last_challenge(&h);
    check_statement(&h);
    let t = Instant::now();
    check_noncanonical(&h);
    eprintln!("config {id}: non-canonical encodings checked in {:.1?}", t.elapsed());
    sweep_bytes(&h);
}

#[test]
fn every_byte_is_bound_preimage() {
    binding(34, 1);
}

/// A config 33 streaming proof (~0.8 GB) and a sweep over its ~109 KB.
#[test]
fn every_byte_is_bound_key() {
    binding(33, 1);
}
