//! Fast tests of the verifier against pre-generated proofs (one per
//! configuration, accepted by Plonky3's own verifier: see
//! `crates/prover/tests/fixtures.rs`, which also regenerates them).
//!
//! These run in seconds without the prover, which is what makes mutation
//! testing of the verifier tractable (`.cargo/mutants.toml`). Every rejection
//! is checked for its exact error, so that a mutant which disables one check
//! cannot hide behind a later one.

use stark_field::{Ext, Fp, P};
use stark_protocol::config::{KEY_CONFIG, PREIMAGE_CONFIG};
use stark_protocol::hash::HostSha256;
use stark_verifier::state::{Phase, TREE_FRI0, TREE_QUOT, TREE_RAND, TREE_TRACE};
use stark_verifier::{Request, Session, StepResult, VerifyError, config_by_id};

struct Fixture {
    id: u16,
    statement: [u8; 64],
    ctx: [u8; 32],
    wire: &'static [u8],
}

fn parse(b: &'static [u8]) -> Fixture {
    Fixture {
        id: u16::from_le_bytes([b[0], b[1]]),
        statement: b[4..68].try_into().unwrap(),
        ctx: b[68..100].try_into().unwrap(),
        wire: &b[100..],
    }
}

fn preimage() -> Fixture {
    parse(include_bytes!("fixtures/preimage.bin"))
}

fn key() -> Fixture {
    parse(include_bytes!("fixtures/key.bin"))
}

fn fixtures() -> [Fixture; 2] {
    [preimage(), key()]
}

fn session() -> Box<Session> {
    // SAFETY: every field is an integer or byte array; all-zero is valid.
    unsafe { Box::new_zeroed().assume_init() }
}

fn start(f: &Fixture) -> Box<Session> {
    let mut s = session();
    s.init(f.id, &f.statement, &f.ctx).unwrap();
    s
}

/// Verifies `wire` (whole) against `f`'s statement.
fn verify_wire(f: &Fixture, wire: &[u8]) -> Result<StepResult, VerifyError> {
    let mut s = start(f);
    s.step::<HostSha256>(wire).map(|(n, r)| {
        assert_eq!(n, wire.len());
        r
    })
}

/// An item of the wire, as the verifier requests it.
#[derive(Clone, Copy, Debug)]
struct Item {
    req: Request,
    off: usize,
    len: usize,
}

/// Every item of `f`'s wire in order, with the session state just before it.
fn items(f: &Fixture) -> Vec<(Item, Box<Session>)> {
    let mut s = start(f);
    let mut out = Vec::new();
    let mut off = 0;
    loop {
        let (req, len) = s.next_request::<HostSha256>().unwrap();
        if req == Request::Done {
            assert_eq!(off, f.wire.len());
            return out;
        }
        out.push((Item { req, off, len }, s.clone()));
        s.step::<HostSha256>(&f.wire[off..off + len]).unwrap();
        off += len;
    }
}

/// Resumes `s` with `wire[from..]`.
fn resume(mut s: Box<Session>, wire: &[u8], from: usize) -> Result<StepResult, VerifyError> {
    s.step::<HostSha256>(&wire[from..]).map(|(_, r)| r)
}

fn with(wire: &[u8], f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut w = wire.to_vec();
    f(&mut w);
    w
}

fn put_word(w: &mut [u8], at: usize, v: u32) {
    w[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn valid_proofs_verify() {
    for f in fixtures() {
        let mut s = start(&f);
        assert_eq!(s.step::<HostSha256>(f.wire), Ok((f.wire.len(), StepResult::Complete)), "config {}", f.id);
        assert!(s.is_complete());
        assert_eq!(s.state.offset as usize, f.wire.len());
        assert_eq!(s.next_request::<HostSha256>(), Ok((Request::Done, 0)));
        // Nothing may follow a complete proof, not even an empty step's worth.
        assert_eq!(s.step::<HostSha256>(&[]), Ok((0, StepResult::Complete)));
        assert_eq!(s.step::<HostSha256>(&[0]), Err(VerifyError::TrailingData));
        assert_eq!(s.step::<HostSha256>(&[]), Err(VerifyError::AlreadyFailed));
        assert!(!s.is_complete());
    }
}

#[test]
fn chunking_does_not_matter() {
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        // Fixed sizes, odd sizes (misaligned items go through the item buffer),
        // and the buffered program's cut points.
        for size in [1usize, 3, 61, 977, 4096] {
            let mut s = start(&f);
            let mut last = None;
            for c in f.wire.chunks(size) {
                last = Some(s.step::<HostSha256>(c).unwrap());
            }
            assert_eq!(last, Some((f.wire.chunks(size).last().unwrap().len(), StepResult::Complete)), "size {size}");
            assert!(s.is_complete());
        }
        let mut s = start(&f);
        let mut at = 0;
        for &cut in cfg.buffered_cuts() {
            assert_eq!(s.step::<HostSha256>(&f.wire[at..cut]), Ok((cut - at, StepResult::NeedMoreData)));
            at = cut;
        }
        assert_eq!(s.step::<HostSha256>(&f.wire[at..]), Ok((f.wire.len() - at, StepResult::Complete)));
        // Misaligned input: every item is copied through the buffer.
        let mut buf = vec![0u8; f.wire.len() + 1];
        buf[1..].copy_from_slice(f.wire);
        assert_eq!(verify_wire(&f, &buf[1..]), Ok(StepResult::Complete));
    }
}

#[test]
fn truncation_and_trailing_data() {
    for f in fixtures() {
        for cut in [0usize, 4, 8, 40, 100, f.wire.len() / 2, f.wire.len() - 1] {
            assert_eq!(verify_wire(&f, &f.wire[..cut]), Ok(StepResult::NeedMoreData), "cut {cut}");
        }
        let w = with(f.wire, |w| w.push(0));
        assert_eq!(verify_wire(&f, &w), Err(VerifyError::TrailingData));
    }
}

#[test]
fn header_is_checked() {
    for f in fixtures() {
        for (pos, v) in [(0usize, b'X'), (3, b'2'), (4, (f.id as u8) ^ 1), (5, 1), (6, 1), (7, 1)] {
            let w = with(f.wire, |w| w[pos] = v);
            assert_eq!(verify_wire(&f, &w), Err(VerifyError::BadHeader), "byte {pos}");
        }
    }
    // A wire header for the other configuration.
    let (a, b) = (preimage(), key());
    let w = with(a.wire, |w| w[4..6].copy_from_slice(&b.id.to_le_bytes()));
    assert_eq!(verify_wire(&a, &w), Err(VerifyError::BadHeader));
}

#[test]
fn statement_is_bound() {
    for f in fixtures() {
        let mut ctx = f.ctx;
        ctx[31] ^= 1;
        let mut s = session();
        s.init(f.id, &f.statement, &ctx).unwrap();
        assert_eq!(s.step::<HostSha256>(f.wire).map(|r| r.1), Err(VerifyError::PowWitness), "context, config {}", f.id);
        // The wrong configuration for this proof.
        let other = if f.id == PREIMAGE_CONFIG { KEY_CONFIG } else { PREIMAGE_CONFIG };
        let mut s = session();
        if s.init(other, &f.statement, &f.ctx).is_ok() {
            assert_eq!(s.step::<HostSha256>(f.wire).map(|r| r.1), Err(VerifyError::BadHeader));
        }
    }
    // Preimage: any digest bit.
    let f = preimage();
    let mut d = f.statement;
    d[17] ^= 4;
    let mut s = session();
    s.init(f.id, &d, &f.ctx).unwrap();
    assert_eq!(s.step::<HostSha256>(f.wire).map(|r| r.1), Err(VerifyError::PowWitness));
}

#[test]
fn key_statement_must_be_on_curve() {
    let f = key();
    // Off the curve: the statement is rejected before any proof byte.
    let mut d = f.statement;
    d[0] ^= 1;
    let mut s = session();
    assert_eq!(s.init(f.id, &d, &f.ctx), Err(VerifyError::BadStatement));
    // Non-canonical x (x + q has the same residue).
    let q: [u8; 32] = {
        let mut q = [0xffu8; 32];
        q[0] = 0xed;
        q[31] = 0x7f;
        q
    };
    let mut x = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = f.statement[i] as u16 + q[i] as u16 + carry;
        x[i] = v as u8;
        carry = v >> 8;
    }
    if carry == 0 {
        let mut d = f.statement;
        d[..32].copy_from_slice(&x);
        assert_eq!(s.init(f.id, &d, &f.ctx), Err(VerifyError::BadStatement));
    }
    // The negated point (-x, y) is on the curve but is another key.
    let mut neg = [0u8; 32];
    let mut borrow = 0i16;
    for i in 0..32 {
        let v = q[i] as i16 - f.statement[i] as i16 - borrow;
        neg[i] = v.rem_euclid(256) as u8;
        borrow = (v < 0) as i16;
    }
    let mut d = f.statement;
    d[..32].copy_from_slice(&neg);
    s.init(f.id, &d, &f.ctx).unwrap();
    assert_eq!(s.step::<HostSha256>(f.wire).map(|r| r.1), Err(VerifyError::PowWitness));
    // The preimage configuration takes any 64 bytes.
    let mut s = session();
    assert_eq!(s.init(PREIMAGE_CONFIG, &d, &f.ctx), Ok(()));
}

#[test]
fn unsupported_configs_rejected() {
    let f = preimage();
    let mut s = session();
    for id in [0u16, 22, 30, 999, u16::MAX] {
        assert_eq!(s.init(id, &f.statement, &f.ctx), Err(VerifyError::UnsupportedConfig), "config {id}");
    }
    // An uninitialized (zeroed) session never verifies anything.
    let mut s = session();
    assert_eq!(s.step::<HostSha256>(f.wire), Err(VerifyError::BadState));
    assert!(!s.is_complete());
}

/// The exact error each kind of item fails with when one bit flips.
#[test]
fn every_item_is_bound() {
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let all = items(&f);
        let mut seen = [0usize; 8];
        for (k, (it, s)) in all.iter().enumerate() {
            // Every header/commitment item, and a sample of the query items
            // (all of the first and last queries').
            let edge = matches!(it.req, Request::Leaf { query: 0, .. } | Request::Sibling { .. } | Request::FriRow { query: 0, .. })
                || s.state.query + 1 == s.state.num_unique;
            if k > 40 && !edge && k % 7 != 0 {
                continue;
            }
            if matches!(it.req, Request::Sibling { .. }) && k > 200 && k % 5 != 0 {
                continue;
            }
            // A changed leaf or sibling is detected when its climb reaches the
            // root; a climb that stops at a node shared with the next query's
            // path leaves it pending, and the FRI check of this query fails
            // first. The last query's climbs always end at the root.
            let last_query = s.state.phase() == Some(Phase::Queries) && s.state.query + 1 == s.state.num_unique;
            let merkle: &[VerifyError] = if last_query {
                &[VerifyError::MerkleRootMismatch]
            } else {
                &[VerifyError::MerkleRootMismatch, VerifyError::FinalPolyMismatch]
            };
            let (expect, slot): (&[VerifyError], usize) = match it.req {
                Request::Header => (&[VerifyError::BadHeader], 0),
                // Commitments and PoW witnesses: the transcript changes, so a
                // later proof-of-work check fails.
                Request::TraceRoot | Request::Roots | Request::Ood | Request::FriRoot { .. } => (&[VerifyError::PowWitness], 1),
                Request::FinalPoly => (&[VerifyError::PowWitness], 2),
                Request::Leaf { .. } | Request::Sibling { .. } => (merkle, 3 + last_query as usize),
                Request::FriRow { .. } => (merkle, 5 + last_query as usize),
                Request::Done => unreachable!(),
            };
            seen[slot] += 1;
            // Flip a low bit of the item's first word (field words stay
            // canonical unless they were p - 1 or p - 2: skipped).
            let w = with(f.wire, |w| w[it.off] ^= 2);
            let word = u32::from_le_bytes(w[it.off..it.off + 4].try_into().unwrap());
            if word >= P {
                continue;
            }
            let r = resume(s.clone(), &w, it.off).unwrap_err();
            assert!(expect.contains(&r), "config {} item {k} {:?}: {r:?}", f.id, it.req);
            // The last byte of the item as well (salt or PoW witness).
            let last = it.off + it.len - 1;
            let w = with(f.wire, |w| w[last] ^= 0x10);
            let r = resume(s.clone(), &w, it.off);
            assert!(r.is_err(), "config {} item {k} last byte {:?}", f.id, it.req);
        }
        assert!(seen.iter().take(7).all(|&n| n > 0), "config {}: {seen:?}", f.id);
        let _ = cfg;
    }
}

/// Field words `>= p` are rejected as such wherever they appear after the
/// last proof-of-work check (anywhere earlier, they change the transcript).
#[test]
fn noncanonical_words_rejected() {
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let all = items(&f);
        let leaf = |tree: usize| all.iter().find(|(it, _)| matches!(it.req, Request::Leaf { tree: t, .. } if t == tree)).unwrap();
        let fri = all.iter().find(|(it, _)| matches!(it.req, Request::FriRow { .. })).unwrap();
        let sw = cfg.small_w();
        let (tw, salt) = (cfg.trace_w(), stark_verifier::state::SALT);
        let stride = sw + salt;
        // (item, word index within the item): values, then salts, for every
        // matrix of every input tree, and for the FRI row.
        let fri_vals = ((1usize << cfg.log_arity(0)) - 1) * 4;
        let mut cases = vec![
            (leaf(TREE_RAND), 0),
            (leaf(TREE_RAND), sw - 1),
            (leaf(TREE_RAND), sw),
            (leaf(TREE_RAND), sw + salt - 1),
            (leaf(TREE_TRACE), 0),
            (leaf(TREE_TRACE), tw - 1),
            (leaf(TREE_TRACE), tw),
            (leaf(TREE_TRACE), tw + salt - 1),
            (fri, 0),
            (fri, fri_vals - 1),
            (fri, fri_vals),
            (fri, fri_vals + salt - 1),
        ];
        for c in 0..cfg.chunks() {
            cases.push((leaf(TREE_QUOT), c * stride));
            cases.push((leaf(TREE_QUOT), c * stride + sw - 1));
            cases.push((leaf(TREE_QUOT), c * stride + sw));
            cases.push((leaf(TREE_QUOT), c * stride + sw + salt - 1));
        }
        for ((it, s), word) in cases {
            assert!(word * 4 < it.len);
            for v in [P, P + 1, u32::MAX] {
                let w = with(f.wire, |w| put_word(w, it.off + 4 * word, v));
                assert_eq!(resume(s.clone(), &w, it.off), Err(VerifyError::NonCanonicalField), "config {} {:?} word {word} = {v:#x}", f.id, it.req);
            }
        }
        // The largest canonical value is accepted as an encoding (and then
        // fails the Merkle check).
        let ((it, s), word) = (leaf(TREE_TRACE), 0);
        let w = with(f.wire, |w| put_word(w, it.off + 4 * word, P - 1));
        if w != f.wire {
            let r = resume(s.clone(), &w, it.off).unwrap_err();
            assert!(matches!(r, VerifyError::MerkleRootMismatch | VerifyError::FinalPolyMismatch), "{r:?}");
        }
    }
}

/// The proof-of-work witnesses: any other witness fails (with overwhelming
/// probability), and so does a non-canonical one.
#[test]
fn pow_witnesses_checked() {
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let p = &cfg.params;
        let all = items(&f);
        let mut checked = 0;
        for (it, s) in &all {
            let (bits, at) = match it.req {
                Request::Ood => (p.batch_pow_bits, it.off + it.len - 4),
                Request::FriRoot { .. } => (p.commit_pow_bits, it.off + 32),
                Request::FinalPoly => (p.query_pow_bits, it.off + it.len - 4),
                _ => continue,
            };
            assert!(bits > 0);
            let orig = u32::from_le_bytes(f.wire[at..at + 4].try_into().unwrap());
            for v in [orig ^ 1, orig ^ 0x100, 0, P - 1, P, u32::MAX] {
                if v == orig {
                    continue;
                }
                let w = with(f.wire, |w| put_word(w, at, v));
                let expect = if v >= P { VerifyError::NonCanonicalField } else { VerifyError::PowWitness };
                assert_eq!(resume(s.clone(), &w, it.off), Err(expect), "config {} {:?} witness {v:#x}", f.id, it.req);
            }
            checked += 1;
        }
        assert_eq!(checked, 2 + cfg.num_layers());
    }
}

/// Merkle siblings: each one is needed, and none may be supplied twice or
/// skipped (the wire has no lengths, so the item sequence must be exact).
#[test]
fn merkle_paths_are_exact() {
    for f in fixtures() {
        let all = items(&f);
        let sibs: Vec<_> = all.iter().filter(|(it, _)| matches!(it.req, Request::Sibling { .. })).collect();
        assert!(!sibs.is_empty());
        // Drop one sibling (everything after shifts by 32 bytes).
        for (it, s) in sibs.iter().step_by(sibs.len() / 5 + 1) {
            let mut w = f.wire[..it.off].to_vec();
            w.extend_from_slice(&f.wire[it.off + 32..]);
            assert!(resume(s.clone(), &w, it.off).is_err(), "dropped {:?}", it.req);
            // Duplicate it.
            let mut w = f.wire[..it.off + 32].to_vec();
            w.extend_from_slice(&f.wire[it.off..]);
            assert!(resume(s.clone(), &w, it.off).is_err(), "duplicated {:?}", it.req);
            // Swap it with the next 32 bytes.
            let w = with(f.wire, |w| {
                let (a, b) = w[it.off..it.off + 64].split_at_mut(32);
                a.swap_with_slice(b);
            });
            if w != f.wire {
                assert!(resume(s.clone(), &w, it.off).is_err(), "swapped {:?}", it.req);
            }
        }
        // The roots are bound to the trees they commit to.
        let roots = all.iter().find(|(it, _)| it.req == Request::Roots).unwrap();
        let w = with(f.wire, |w| {
            let (a, b) = w[roots.0.off..roots.0.off + 64].split_at_mut(32);
            a.swap_with_slice(b);
        });
        assert!(resume(roots.1.clone(), &w, roots.0.off).is_err());
    }
}

/// Resuming from a snapshot at every item boundary gives the same verdict as
/// one pass, and the state's progress fields are what the wire says.
#[test]
fn resumes_from_any_item_boundary() {
    let f = preimage();
    let cfg = config_by_id(f.id).unwrap();
    let all = items(&f);
    let mut phases = Vec::new();
    for (k, (it, s)) in all.iter().enumerate() {
        assert_eq!(s.state.offset as usize, it.off);
        phases.push(s.state.phase());
        if k % 50 == 0 || k + 1 == all.len() {
            assert_eq!(resume(s.clone(), f.wire, it.off), Ok(StepResult::Complete), "from item {k}");
        }
    }
    for p in [Phase::Header, Phase::TraceRoot, Phase::Roots, Phase::Ood, Phase::FriRoot, Phase::FinalPoly, Phase::Queries] {
        assert!(phases.contains(&Some(p)), "{p:?}");
    }
    // One leaf per input tree and query, and one FRI row per layer and query.
    let n = |pred: &dyn Fn(&Request) -> bool| all.iter().filter(|(it, _)| pred(&it.req)).count();
    let s = &all.last().unwrap().1.state;
    let q = s.num_unique as usize;
    assert!(q >= 1 && q <= cfg.params.num_queries);
    for t in [TREE_RAND, TREE_TRACE, TREE_QUOT] {
        assert_eq!(n(&|r| matches!(r, Request::Leaf { tree, .. } if *tree == t)), q);
    }
    assert_eq!(n(&|r| matches!(r, Request::FriRow { .. })), q * cfg.num_layers());
    for (it, st) in &all {
        match it.req {
            // The requested node is the sibling of the climb's current node.
            Request::Sibling { tree, level, index } => {
                assert!(tree < TREE_FRI0 + cfg.num_layers());
                assert_eq!(level, st.state.climb_level);
                assert_eq!((index >> 1, index & 1), (st.state.climb_index >> 1, 1 - (st.state.climb_index & 1)));
            }
            Request::FriRow { layer, query, index } => {
                assert!(layer < cfg.num_layers());
                assert_eq!(index, st.state.work.query().indices[query]);
            }
            _ => {}
        }
    }
    // Query indices are sorted and distinct.
    let idx = &s.work.query().indices[..q];
    assert!(idx.windows(2).all(|w| w[0] < w[1]), "{idx:?}");
    assert!(idx.iter().all(|&i| (i as usize) < 1 << cfg.shape.log_lde_height));
}

/// The out-of-domain AIR check directly: the claimed values satisfy it, and
/// changing any one of them (or the challenge) does not. Over the wire such a
/// change is caught earlier by the batch proof-of-work; this checks the
/// constraint folding itself.
#[test]
fn ood_check_detects_any_change() {
    fn whole(n: &[Ext]) -> Split<'_> {
        Split { head: n, tail: &[] }
    }
    use stark_verifier::air::{Split, check_air_at_zeta};
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let air = cfg.params.air();
        let all = items(&f);
        let ood = all.iter().find(|(it, _)| it.req == Request::Ood).unwrap();
        // The claimed values from the wire (Montgomery words), and the state
        // just before the block (challenges and `zeta` tables).
        let st = &ood.1.state;
        let tables = &st.work.ood().tables;
        let vals: Vec<Ext> = f.wire[ood.0.off..ood.0.off + cfg.ood_bytes()]
            .chunks_exact(16)
            .map(|c| Ext(core::array::from_fn(|k| Fp::from_monty(u32::from_le_bytes(c[4 * k..4 * k + 4].try_into().unwrap())).unwrap())))
            .collect();
        let (w, sw) = (cfg.w(), cfg.small_w());
        let local = vals[cfg.ood_trace_local()..][..w].to_vec();
        let next = vals[cfg.ood_trace_next()..][..w].to_vec();
        let chunks: Vec<Ext> = (0..cfg.chunks()).flat_map(|c| vals[cfg.ood_quot() + c * sw..][..4].to_vec()).collect();
        let (pv, npv) = air.public_values(&st.digest, &st.context);
        let pv: Vec<Fp> = pv[..npv].iter().map(|&v| Fp::from_u32(v)).collect();
        // The next-row values are read through a two-part view (the verifier
        // keeps the block's tail in the item buffer); split it anywhere.
        let check = |l: &[Ext], n: Split<'_>, q: &[Ext], pv: &[Fp], alpha: Ext| check_air_at_zeta(cfg, &air, l, n, q, pv, st.zeta, alpha, tables);
        for at in [0, 1, w / 3, w - 1, w] {
            let (h, t) = next.split_at(at);
            assert_eq!(check(&local, Split { head: h, tail: t }, &chunks, &pv, st.alpha_air), Ok(()), "split at {at}");
        }
        let bump = |x: &mut Ext, k: usize| x.0[k % 4] += Fp::ONE;
        let mut next_used = 0;
        for c in (0..w).step_by(if f.id == KEY_CONFIG { 3 } else { 1 }) {
            let mut l = local.clone();
            bump(&mut l[c], c);
            assert_eq!(check(&l, whole(&next), &chunks, &pv, st.alpha_air), Err(VerifyError::OodEvaluationMismatch), "local {c}");
            let mut n = next.clone();
            bump(&mut n[c], c);
            next_used += (check(&local, Split { head: &n[..c], tail: &n[c..] }, &chunks, &pv, st.alpha_air) == Err(VerifyError::OodEvaluationMismatch)) as usize;
        }
        // Not every column is read on the next row.
        assert!(next_used > w / 4, "{next_used}");
        for c in 0..chunks.len() {
            let mut q = chunks.clone();
            bump(&mut q[c], c);
            assert_eq!(check(&local, whole(&next), &q, &pv, st.alpha_air), Err(VerifyError::OodEvaluationMismatch), "quotient {c}");
        }
        // The statement's public values are constrained; the context's 16
        // limbs are bound by the transcript only (`Sha512Air::public_values`).
        for i in 0..pv.len() {
            let mut p2 = pv.clone();
            p2[i] += Fp::ONE;
            let expect = if i < pv.len() - 16 { Err(VerifyError::OodEvaluationMismatch) } else { Ok(()) };
            assert_eq!(check(&local, whole(&next), &chunks, &p2, st.alpha_air), expect, "public {i}");
        }
        let mut a = st.alpha_air;
        a.0[1] += Fp::ONE;
        assert_eq!(check(&local, whole(&next), &chunks, &pv, a), Err(VerifyError::OodEvaluationMismatch));
        assert_eq!(check(&local, whole(&next), &chunks, &pv, Ext::ZERO), Err(VerifyError::ZeroDenominator));
        let mut t = *tables;
        t.z_h = Ext::ZERO;
        assert_eq!(check_air_at_zeta(cfg, &air, &local, whole(&next), &chunks, &pv, st.zeta, st.alpha_air, &t), Err(VerifyError::OodPointInDomain));
        // (Neither layout has a last-row constraint, so `is_last` is unused;
        // `zeta_tables_recompute_and_reject_domain_points` checks its value.)
        for field in 0..2 {
            let mut t = *tables;
            let x = match field {
                0 => &mut t.is_first,
                _ => &mut t.quot_weights[1],
            };
            x.0[0] += Fp::ONE;
            assert_eq!(check_air_at_zeta(cfg, &air, &local, whole(&next), &chunks, &pv, st.zeta, st.alpha_air, &t), Err(VerifyError::OodEvaluationMismatch), "table {field}");
        }
    }
}

/// `zeta` tables: recomputing them reproduces the stored ones, and a point
/// of the trace domain is refused.
#[test]
fn zeta_tables_recompute_and_reject_domain_points() {
    use stark_verifier::air::zeta_tables;
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let air = cfg.params.air();
        let all = items(&f);
        let st = &all.iter().find(|(it, _)| it.req == Request::Ood).unwrap().1.state;
        let mut scratch = vec![Ext::ZERO; stark_verifier::state::OOD_HEAD_EXT];
        let mut t = st.work.ood().tables;
        t.z_h = Ext::ZERO;
        t.periodic = [Ext::ZERO; stark_verifier::state::MAX_PERIODIC];
        zeta_tables(cfg, &air, st.zeta, &mut scratch, &mut t).unwrap();
        assert_eq!(t.z_h, st.work.ood().tables.z_h);
        assert_eq!(t.periodic, st.work.ood().tables.periodic);
        assert_eq!(t.quot_weights, st.work.ood().tables.quot_weights);
        let log_n = cfg.shape.log_trace_height;
        assert_eq!(t.z_h, st.zeta.exp_power_of_2(log_n) - Ext::ONE);
        // Plonky3's (unnormalized) selectors: Z_H / (zeta - 1), Z_H / (zeta - w^-1).
        let w_inv = stark_field::INV_TWO_ADIC_GENERATORS[log_n];
        assert_eq!(t.is_first * (st.zeta - Fp::ONE), t.z_h);
        assert_eq!(t.is_last * (st.zeta - w_inv), t.z_h);
        assert_eq!((t.is_first, t.is_last), (st.work.ood().tables.is_first, st.work.ood().tables.is_last));
        let w = Fp::two_adic_generator(log_n);
        for x in [Fp::ONE, w, w.pow(5), Fp::NEG_ONE] {
            assert_eq!(zeta_tables(cfg, &air, Ext::from_base(x), &mut scratch, &mut t), Err(VerifyError::OodPointInDomain));
        }
        // The scratch must hold the periodic evaluation.
        assert_eq!(zeta_tables(cfg, &air, st.zeta, &mut scratch[..8], &mut t), Err(VerifyError::UnsupportedConfig));
    }
}

#[test]
fn chunked_one_byte_at_a_time_key() {
    // The key proof's items are larger than any other: stream it in prime
    // sized pieces across every item boundary.
    let f = key();
    let mut s = start(&f);
    let mut pos = 0;
    let mut k = 0usize;
    while pos < f.wire.len() {
        let n = [1usize, 7, 31, 509, 2039][k % 5].min(f.wire.len() - pos);
        let (c, r) = s.step::<HostSha256>(&f.wire[pos..pos + n]).unwrap();
        assert_eq!(c, n);
        pos += n;
        k += 1;
        assert_eq!(r == StepResult::Complete, pos == f.wire.len());
    }
}

/// The buffered program's cut points are exactly the out-of-domain block's
/// boundaries (`zeta` tables before it, its second half deferred after it).
#[test]
fn ood_offsets_are_the_item_boundaries() {
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let all = items(&f);
        let ood = all.iter().find(|(it, _)| it.req == Request::Ood).unwrap().0;
        assert_eq!((cfg.ood_start_offset(), cfg.ood_end_offset()), (ood.off, ood.off + ood.len));
        assert_eq!(ood.len, cfg.ood_bytes() + 4);
        let mut s = start(&f);
        assert_eq!(s.step::<HostSha256>(&f.wire[..ood.off]), Ok((ood.off, StepResult::NeedMoreData)));
        assert_eq!((s.state.phase(), s.state.ood_len, s.buf.len), (Some(Phase::Ood), 0, 0));
        assert_eq!(s.step::<HostSha256>(&f.wire[ood.off..ood.off + ood.len]), Ok((ood.len, StepResult::NeedMoreData)));
        assert_eq!((s.state.phase(), s.buf.len), (Some(Phase::OodPost), 0));
        let cuts = cfg.buffered_cuts();
        // Cuts are in order and one ends the block; up to there they are
        // item boundaries (a later, query-phase cut may fall inside an item).
        assert!(cuts.contains(&(ood.off + ood.len)), "{cuts:?}");
        assert!(cuts.windows(2).all(|w| w[0] < w[1]) && cuts.iter().all(|&c| c < f.wire.len()), "{cuts:?}");
        for &c in cuts.iter().filter(|&&c| c <= ood.off + ood.len) {
            assert!(all.iter().any(|(it, _)| it.off == c), "cut {c} inside an item");
        }
        // Leaf sizes: one salted row per matrix.
        for (it, _) in &all {
            if let Request::Leaf { tree, .. } = it.req {
                let rows = if tree == TREE_QUOT { cfg.chunks() } else { 1 };
                let w = if tree == TREE_TRACE { cfg.trace_w() } else { cfg.small_w() };
                assert_eq!(it.len, rows * (w + stark_verifier::state::SALT) * 4);
            }
        }
    }
}

/// A persisted state is re-checked on every entry: each cursor one past its
/// bound is refused (`BadState`), not used as an index.
#[test]
fn resumed_state_bounds_are_exact() {
    use stark_verifier::state::{MAX_QUERIES, MAX_TREE_DEPTH, QStep};
    let f = preimage();
    let cfg = config_by_id(f.id).unwrap();
    let all = items(&f);
    let at = |pred: &dyn Fn(&Request) -> bool| all.iter().find(|(it, _)| pred(&it.req)).unwrap();
    let fri_root = at(&|r| matches!(r, Request::FriRoot { .. }));
    let leaf = at(&|r| matches!(r, Request::Leaf { tree: 0, query: 0, .. }));
    let fri_row = at(&|r| matches!(r, Request::FriRow { .. }));
    let sib = at(&|r| matches!(r, Request::Sibling { .. }));
    let layers = cfg.num_layers() as u32;
    type Edit = fn(&mut Session, u32);
    let cases: [(&(Item, Box<Session>), Edit, u32); 12] = [
        (fri_root, |s, l| s.state.tree = l, layers),
        (leaf, |s, _| s.state.query = s.state.num_unique, 0),
        (leaf, |s, _| s.state.tree = TREE_FRI0 as u32, 0),
        (fri_row, |s, l| s.state.tree = TREE_FRI0 as u32 + l, layers),
        (fri_row, |s, _| s.state.tree = TREE_QUOT as u32, 0),
        (sib, |s, _| s.state.climb_level = s.state.trees[s.state.tree as usize].depth + 1, 0),
        (sib, |s, _| s.state.qstep = 3, 0),
        (leaf, |s, _| s.state.challenger.out_len = 33, 0),
        (leaf, |s, _| s.state.num_unique = MAX_QUERIES as u32 + 1, 0),
        (leaf, |s, _| s.state.trees[TREE_FRI0].sp = MAX_TREE_DEPTH as u32 + 1, 0),
        (leaf, |s, _| s.state.trees[TREE_RAND].depth = MAX_TREE_DEPTH as u32 + 1, 0),
        (leaf, |s, _| s.state.phase = 256, 0),
    ];
    for (k, ((it, s), edit, arg)) in cases.into_iter().enumerate() {
        let mut s = s.clone();
        edit(&mut s, arg);
        assert_eq!(resume(s, f.wire, it.off), Err(VerifyError::BadState), "case {k} at {:?}", it.req);
    }
    // ... and the bounds themselves are allowed.
    let mut s = sib.1.clone();
    assert_eq!(s.state.qstep, QStep::Climb as u32);
    s.state.challenger.out_len = 32;
    s.state.num_unique = s.state.num_unique.max(1);
    assert!(s.state.trees.iter().all(|t| t.sp as usize <= MAX_TREE_DEPTH));
    assert_ne!(resume(s, f.wire, sib.0.off), Err(VerifyError::BadState));
    // An uninitialized or foreign state.
    for edit in [|s: &mut Session| s.state.magic[0] ^= 1, |s: &mut Session| s.state.config_id = 7] {
        let mut s = leaf.1.clone();
        edit(&mut s);
        assert_eq!(resume(s, f.wire, leaf.0.off), Err(VerifyError::BadState));
    }
}

/// Every resource bound of a configuration is enforced: violating any single
/// one makes it unsupported.
#[test]
fn unsupported_shapes_are_refused() {
    use stark_verifier::VerifierConfig;
    use stark_verifier::state::{MAX_CHUNKS, MAX_FINAL_POLY, MAX_LAYERS, MAX_LOG_ARITY, MAX_QUERIES, MAX_RAND, MAX_TREE_DEPTH, MAX_WIDTH};
    for f in fixtures() {
        let base = *config_by_id(f.id).unwrap();
        assert!(base.is_supported());
        let la = base.log_arities[0] as usize;
        let edits: Vec<(&str, Box<dyn Fn(&mut VerifierConfig)>)> = vec![
            ("width", Box::new(|c| c.shape.width = MAX_WIDTH + 1)),
            ("chunks", Box::new(|c| c.shape.num_quotient_chunks = MAX_CHUNKS + 1)),
            ("queries", Box::new(|c| c.params.num_queries = MAX_QUERIES + 1)),
            ("no queries", Box::new(|c| c.params.num_queries = 0)),
            ("layers", Box::new(|c| c.shape.num_fri_layers = MAX_LAYERS + 1)),
            ("depth", Box::new(|c| c.shape.log_lde_height = MAX_TREE_DEPTH + 1)),
            ("cap", Box::new(|c| c.params.cap_height = 1)),
            ("final poly", Box::new(|c| c.params.log_final_poly_len = MAX_FINAL_POLY.trailing_zeros() as usize + 1)),
            // (Heights kept consistent, so only the named bound is violated.)
            ("blowup", Box::new(|c| {
                c.shape.log_lde_height -= c.params.log_blowup;
                c.params.log_blowup = 0;
            })),
            ("arities", Box::new(|c| c.log_arities = &[])),
            ("arity 0", Box::new(|c| c.log_arities = &[0])),
            ("arity", Box::new(|c| {
                c.params.log_final_poly_len -= MAX_LOG_ARITY + 1 - c.log_arities[0] as usize;
                c.log_arities = &[MAX_LOG_ARITY as u8 + 1];
            })),
            ("heights", Box::new(|c| c.params.log_final_poly_len -= 1)),
            ("random words", Box::new(|c| c.params.num_random_codewords = 3)),
            ("random words max", Box::new(|c| c.params.num_random_codewords = MAX_RAND + 1)),
        ];
        for (name, edit) in edits {
            let mut c = base;
            edit(&mut c);
            assert!(!c.is_supported(), "config {}: {name}", f.id);
        }
        // Equal-height reshapes that stay within every bound are fine.
        let mut c = base;
        c.params.num_queries = MAX_QUERIES;
        c.shape.width = MAX_WIDTH;
        c.params.num_random_codewords = MAX_RAND;
        assert!(c.is_supported());
        if la < MAX_LOG_ARITY {
            let mut c = base;
            c.log_arities = if la + 1 == 4 { &[4] } else { &[MAX_LOG_ARITY as u8] };
            c.params.log_final_poly_len -= (c.log_arities[0] as usize) - la;
            assert!(c.is_supported(), "config {}: wider arity", f.id);
        }
    }
}

/// The `zeta` tables need scratch for the periodic columns and a supported
/// number of quotient chunks.
#[test]
fn zeta_table_inputs_are_checked() {
    use stark_verifier::air::{KEYED_SCRATCH, zeta_tables};
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let air = cfg.params.air();
        let st = items(&f).into_iter().find(|(it, _)| it.req == Request::Ood).unwrap().1.state;
        let mut t = st.work.ood().tables;
        // Exactly the scratch the layout needs suffices (and the state's
        // work area has it); one element less does not. Narrow layout: the
        // powers of `zeta` over the trace height; key layout: the Lagrange
        // denominators and half as many for the batch inversion.
        let need = cfg.zeta_scratch();
        match air.layout {
            sha512_air::Layout::Narrow6 => assert_eq!(need, 1 << cfg.shape.log_trace_height),
            sha512_air::Layout::KeyProof => assert_eq!(need, KEYED_SCRATCH),
        }
        assert!(need <= stark_verifier::state::OOD_HEAD_EXT);
        let mut scratch = vec![Ext::ZERO; stark_verifier::state::OOD_HEAD_EXT];
        assert_eq!(zeta_tables(cfg, &air, st.zeta, &mut scratch[..need], &mut t), Ok(()));
        assert_eq!(t.periodic, st.work.ood().tables.periodic);
        assert_eq!(zeta_tables(cfg, &air, st.zeta, &mut scratch[..need - 1], &mut t), Err(VerifyError::UnsupportedConfig));
        // The periodic columns are tabulated for one trace height.
        for d in [-1isize, 1] {
            let mut c = *cfg;
            c.shape.log_trace_height = c.shape.log_trace_height.wrapping_add_signed(d);
            assert_eq!(zeta_tables(&c, &air, st.zeta, &mut scratch, &mut t), Err(VerifyError::UnsupportedConfig), "height {d}");
        }
        for chunks in [0usize, stark_verifier::state::MAX_CHUNKS + 1] {
            let mut c = *cfg;
            c.shape.num_quotient_chunks = chunks;
            assert_eq!(zeta_tables(&c, &air, st.zeta, &mut scratch, &mut t), Err(VerifyError::UnsupportedConfig), "{chunks} chunks");
        }
    }
}

#[test]
fn ext_canonicity() {
    use stark_verifier::state::ext_is_canonical;
    assert!(ext_is_canonical(&Ext([Fp::NEG_ONE; 4])));
    for k in 0..4 {
        let mut e = Ext::ZERO;
        // SAFETY: `Fp` is a transparent `u32`; this builds a non-canonical one.
        e.0[k] = unsafe { core::mem::transmute::<u32, Fp>(P) };
        assert!(!ext_is_canonical(&e), "coefficient {k}");
    }
}

/// The buffered program's mid-query cut: the query phase's start plus half
/// of the query bytes, with the Merkle siblings estimated as `q (d - log2 q)`
/// per tree (the estimate is close to the real count).
#[test]
fn query_split_is_half_the_query_bytes() {
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let all = items(&f);
        let start = all.iter().find(|(it, _)| matches!(it.req, Request::Leaf { .. })).unwrap().0.off;
        let first = |pred: &dyn Fn(&Request) -> bool| all.iter().find(|(it, _)| pred(&it.req)).unwrap().0.len;
        let per_query: usize = [TREE_RAND, TREE_TRACE, TREE_QUOT].iter().map(|&t| first(&|r| matches!(r, Request::Leaf { tree, .. } if *tree == t))).sum::<usize>()
            + first(&|r| matches!(r, Request::FriRow { .. }));
        let q = cfg.params.num_queries;
        let log_q = q.ilog2() as usize;
        let depth = cfg.shape.log_lde_height;
        let est = 3 * q * (depth - log_q) + q * (depth - cfg.log_arity(0) - log_q);
        assert_eq!(cfg.num_layers(), 1);
        assert_eq!(cfg.query_split_offset(), start + (q * per_query + 32 * est) / 2, "config {}", f.id);
        let sibs = all.iter().filter(|(it, _)| matches!(it.req, Request::Sibling { .. })).count();
        assert!(est.abs_diff(sibs) * 5 < sibs, "config {}: estimate {est}, actual {sibs}", f.id);
        assert!(cfg.query_split_offset() < f.wire.len());
    }
}

/// Item sizes: the out-of-domain item and the largest other item are what
/// the wire carries, and `max_item_bytes` is the largest item of any shape
/// (the wire format's item sizes, for reshaped configurations where each
/// kind of item is the largest in turn).
#[test]
fn item_size_bounds_are_exact() {
    use stark_verifier::VerifierConfig;
    let pow = |bits: usize| if bits > 0 { 4 } else { 0 };
    let spec = |c: &VerifierConfig| {
        let p = &c.params;
        let (sw, tw, salt) = (c.small_w(), c.trace_w(), stark_verifier::state::SALT);
        let fri = c.log_arities.iter().map(|&a| ((1usize << a) - 1) * 16 + salt * 4);
        [8, 64 + pow(p.ood_pow_bits), 32 + pow(p.commit_pow_bits), p.final_poly_len() * 16 + pow(p.query_pow_bits), (sw + salt) * 4, (tw + salt) * 4, c.chunks() * (sw + salt) * 4]
            .into_iter()
            .chain(fri)
            .max()
            .unwrap()
    };
    let mut max_item = 0;
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let all = items(&f);
        let ood = all.iter().find(|(it, _)| it.req == Request::Ood).unwrap().0;
        assert_eq!(cfg.ood_item_bytes(), ood.len);
        let largest = all.iter().filter(|(it, _)| it.req != Request::Ood).map(|(it, _)| it.len).max().unwrap();
        assert_eq!(cfg.max_item_bytes(), largest, "config {}", f.id);
        max_item = max_item.max(largest);
        assert_eq!(cfg.max_log_arity(), cfg.log_arities.iter().copied().max().unwrap() as usize);
        // Reshapes in which a different item is the largest.
        let mut c = *cfg;
        c.shape.width = 1;
        assert_eq!(c.max_item_bytes(), spec(&c));
        assert_eq!(c.max_item_bytes(), c.params.final_poly_len() * 16 + 4, "final polynomial");
        c.params.log_final_poly_len = 0;
        assert_eq!(c.max_item_bytes(), spec(&c));
        c.shape.num_quotient_chunks = 1;
        assert_eq!(c.max_item_bytes(), spec(&c));
        c.log_arities = &[1];
        assert_eq!(c.max_item_bytes(), spec(&c));
        assert_eq!(c.max_item_bytes(), 64, "roots");
        c.log_arities = &[4, 5];
        assert_eq!(c.max_item_bytes(), 31 * 16 + 16, "widest FRI row");
        assert_eq!(c.max_log_arity(), 5);
        c.params.log_final_poly_len = 7;
        c.shape.num_quotient_chunks = 8;
        assert_eq!(c.max_item_bytes(), spec(&c));
    }
    // The item buffer is exactly the largest item.
    assert_eq!(stark_verifier::state::MAX_ITEM, max_item);
}

#[test]
fn split_view() {
    use stark_verifier::air::Split;
    let v: Vec<Ext> = (0..5u32).map(|i| Ext::from_base(Fp::from_u32(i))).collect();
    for at in 0..=5 {
        let (h, t) = v.split_at(at);
        let s = Split { head: h, tail: t };
        assert_eq!((s.len(), s.is_empty()), (5, false));
        for i in 0..5 {
            assert_eq!(*s.get(i), v[i]);
        }
        let sub = s.sub(1, 3);
        assert_eq!(((0..3).map(|i| *sub.get(i)).collect::<Vec<_>>(), sub.len()), (v[1..4].to_vec(), 3));
    }
    assert!(Split { head: &[], tail: &[] }.is_empty());
    assert!(!Split { head: &[], tail: &v[..1] }.is_empty());
}

/// `wire_sections` tiles the proof, and the verifier enters each section's
/// phase exactly at its start.
#[test]
fn wire_sections_match_the_verifier_phases() {
    for f in fixtures() {
        let cfg = config_by_id(f.id).unwrap();
        let sections = cfg.wire_sections(f.wire.len());
        assert_eq!(sections[0].0, 0);
        assert_eq!(sections[5].1, f.wire.len());
        for w in sections.windows(2) {
            assert!(w[0].0 < w[0].1 && w[0].1 == w[1].0, "{:?}", w);
        }
        let want = [Phase::TraceRoot, Phase::Ood, Phase::FriRoot, Phase::FinalPoly, Phase::Queries];
        for (&(at, _, name), phase) in sections[1..].iter().zip(want) {
            let mut s = start(&f);
            assert_eq!(s.step::<HostSha256>(&f.wire[..at]).unwrap().0, at);
            // The out-of-domain block's post-processing runs before the FRI roots.
            let got = s.state.phase().unwrap();
            assert!(got == phase || (phase == Phase::FriRoot && got == Phase::OodPost), "config {} {name}: {got:?} at {at}", f.id);
        }
    }
}
