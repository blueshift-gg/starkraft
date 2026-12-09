//! Bounded model checking of the verifier's index arithmetic
//! (`scripts/kani.sh`). A child module of `streaming`, for its private
//! helpers.
//!
//! SHA-256 is replaced by [`AnyHash`], which returns an arbitrary digest, so
//! every result holds for any hash output (in particular for any proof).
//!
//! Covered: query-index sampling (in `stark_protocol::transcript`), sorting
//! and de-duplication of the indices, Merkle multiproof climbs, the FRI
//! row/position split and row reconstruction, the partial-item and
//! out-of-domain buffer copies (the block split between the state and the
//! item buffer), and the query cursors of any state that
//! [`check_bounds`] admits (exactly what `step` assumes of a persisted
//! state): every counter, cursor, query index and tree depth/stack pointer
//! arbitrary.
//!
//! Not covered here: slicing whose offsets depend only on the configuration
//! (header, roots, out-of-domain block, final polynomial, leaf rows, FRI
//! folding loops over a configured arity); for the two shipped
//! configurations every test run exercises those offsets, and
//! `VerifierConfig::is_supported` bounds them against the buffers.

use super::*;
use crate::config::{CFG_KEY, CFG_PREIMAGE};
use crate::state::{MAX_ARITY, MAX_ITEM, MAX_LOG_ARITY, Stack, StackEntry};

/// A hash function returning an arbitrary digest on every call.
struct AnyHash;

impl Hash256 for AnyHash {
    fn hashv(_: &[&[u8]]) -> [u8; 32] {
        kani::any()
    }
}

fn any_tree() -> (TreeState, Stack) {
    let tree = TreeState { root: kani::any(), depth: kani::any(), sp: kani::any() };
    (tree, core::array::from_fn(|_| StackEntry { level: kani::any(), index: kani::any(), digest: kani::any() }))
}

/// A zeroed state bound to `cfg` with every structural field arbitrary.
fn resumed(st: &mut VerifierState, cfg: &VerifierConfig) {
    st.magic = STATE_MAGIC;
    st.config_id = cfg.params.config_id as u32;
    st.phase = kani::any();
    st.num_unique = kani::any();
    st.query = kani::any();
    st.qstep = kani::any();
    st.tree = kani::any();
    st.climb_level = kani::any();
    st.challenger.out_len = kani::any();
    st.work.query_mut().indices = kani::any();
    for t in st.trees.iter_mut() {
        t.depth = kani::any();
        t.sp = kani::any();
    }
}

/// Query cursors: in any query-phase state `check_bounds` admits, the
/// current and previous query's leaf in the current tree and the next
/// distinct leaf are computed without panicking.
fn query_cursors(cfg: &VerifierConfig) {
    // SAFETY: every field is an integer or a byte array; all-zero is valid.
    let mut st: VerifierState = unsafe { core::mem::zeroed() };
    resumed(&mut st, cfg);
    st.phase = Phase::Queries as u32;
    kani::assume(check_bounds(&st, cfg).is_ok());
    let (q, tree) = (st.query as usize, st.tree as usize);
    let _ = leaf_of(&st, cfg, tree, q);
    if q > 0 {
        let _ = leaf_of(&st, cfg, tree, q - 1);
    }
    let _ = next_leaf(&st, cfg, tree);
}

#[kani::proof]
#[kani::unwind(21)]
fn query_cursors_key() {
    query_cursors(&CFG_KEY)
}

#[kani::proof]
#[kani::unwind(21)]
fn query_cursors_preimage() {
    query_cursors(&CFG_PREIMAGE)
}

/// FRI index math: for any layer index and log-arity up to
/// `MAX_LOG_ARITY`, the query's row and position split the index exactly,
/// the position addresses a row slot, and a row item fits the item buffer.
#[kani::proof]
fn fri_position_is_exact() {
    let (idx, la): (u32, usize) = (kani::any(), kani::any());
    kani::assume(la <= MAX_LOG_ARITY);
    let (parent, pos) = fri_position(idx, la);
    assert!(pos < 1 << la && pos < MAX_ARITY);
    assert!(((parent as u64) << la) + pos as u64 == idx as u64);
    assert!(fri_row_bytes(la) <= MAX_ITEM);
}

/// Decoding stub: the bounds `Ext::from_monty_bytes` needs (16 bytes),
/// then any outcome (the decoder itself is proven in `stark_field`).
#[allow(dead_code)] // only referenced by `kani::stub`
fn any_read_ext(b: &[u8]) -> Result<Ext, VerifyError> {
    assert!(b.len() >= EXT_BYTES);
    if kani::any() { Ok(Ext::ZERO) } else { Err(VerifyError::NonCanonicalField) }
}

/// Encoding stub: the bounds `Ext::to_monty_bytes` needs (16 bytes).
#[allow(dead_code)] // only referenced by `kani::stub`
fn any_to_monty_bytes(_: &Ext, out: &mut [u8]) {
    assert!(out.len() >= EXT_BYTES);
    out[..EXT_BYTES].copy_from_slice(&kani::any::<[u8; EXT_BYTES]>());
}

/// FRI row items: for any log-arity `1..=MAX_LOG_ARITY`, position in the
/// row and item bytes, rebuilding the row never panics, keeps the query's
/// own value at its position and commits to exactly `2^la` values and the
/// salt. Field decoding/encoding are stubbed by their bounds checks.
#[kani::proof]
#[kani::unwind(33)]
#[kani::stub(read_ext, any_read_ext)]
#[kani::stub(stark_field::Ext::to_monty_bytes, any_to_monty_bytes)]
fn fri_row_is_total() {
    // Each arity separately (concrete loop bounds keep symbolic execution small).
    for la in 1..=MAX_LOG_ARITY {
        let pos: usize = kani::any();
        kani::assume(pos < 1 << la);
        let buf: [u8; FRI_LEAF_MAX] = kani::any();
        let item = &buf[..fri_row_bytes(la)];
        let mut row = [Ext::ZERO; MAX_ARITY];
        let mut bytes = [0u8; FRI_LEAF_MAX];
        if let Ok(len) = fri_row(item, la, pos, Ext::ONE, &mut row, &mut bytes) {
            assert!(row[pos] == Ext::ONE && len == (1 << la) * EXT_BYTES + SALT * FE);
            assert!(bytes[len - SALT * FE..len] == item[item.len() - SALT * FE..]);
        }
    }
}

/// Merkle multiproof climbs: for any tree state `check_bounds` admits
/// (`sp`, `depth <= MAX_TREE_DEPTH`), any cursor at or below the root, any
/// next leaf and any sibling, `climb` never panics or overflows and keeps
/// the stack pointer and the cursor within bounds.
#[kani::proof]
#[kani::unwind(33)]
fn climb_is_total() {
    let (mut tree, mut stack) = any_tree();
    kani::assume(tree.depth as usize <= MAX_TREE_DEPTH && tree.sp as usize <= MAX_TREE_DEPTH);
    let mut cur = Cursor { level: kani::any(), index: kani::any(), digest: kani::any() };
    kani::assume(cur.level <= tree.depth);
    let next: Option<u32> = kani::any();
    let sibling: [u8; 32] = kani::any();
    let with_sibling: bool = kani::any();
    let r = climb::<AnyHash>(&mut tree, &mut stack, &mut cur, next, with_sibling.then_some(&sibling));
    assert!(tree.sp as usize <= MAX_TREE_DEPTH && cur.level <= tree.depth);
    if r == Ok(Climb::NeedSibling) {
        assert!(cur.level < tree.depth);
    }
}

/// Query indices: sorting and de-duplicating any (up to 8) sampled indices
/// writes them strictly increasing, without loss, to the front of the
/// index table. Sorting and de-duplication commute with any order-preserving
/// relabelling of the values, and every order pattern of 8 values occurs
/// among values `< 8`, so those cover all inputs.
#[kani::proof]
#[kani::unwind(9)]
fn sort_dedup_is_exact() {
    let orig: [u32; 8] = kani::any();
    for x in orig {
        kani::assume(x < 8);
    }
    let n: usize = kani::any();
    kani::assume(n <= orig.len());
    let mut idx = orig;
    let mut out = [0u32; MAX_QUERIES];
    let u = sort_dedup(&mut idx[..n], &mut out);
    assert!(u <= n && (n == 0) == (u == 0));
    for i in 1..u {
        assert!(out[i - 1] < out[i]);
    }
    for &x in &orig[..n] {
        assert!((0..orig.len()).any(|i| i < u && out[i] == x));
    }
}

/// The same for the key configuration's 19 queries (the most of any
/// configuration, `MAX_QUERIES`; never panics, sorted and distinct output);
/// every order pattern of 19 values occurs among values `< 32`.
#[kani::proof]
#[kani::unwind(20)]
fn sort_dedup_19_is_sorted() {
    let mut idx: [u32; 19] = kani::any();
    for x in idx {
        kani::assume(x < 32);
    }
    let mut out = [0u32; MAX_QUERIES];
    let u = sort_dedup(&mut idx, &mut out);
    assert!((1..=19).contains(&u));
    for i in 1..u {
        assert!(out[i - 1] < out[i]);
    }
}

/// Partial-item copies: for any buffer fill level `have`, item size `need`
/// and input, `fill` never panics, copies at most what the item still lacks
/// and only into `dst[have..need]`.
#[kani::proof]
#[kani::unwind(10)]
fn fill_is_exact() {
    let mut dst: [u8; 8] = kani::any();
    let before = dst;
    let src: [u8; 8] = kani::any();
    let (have, need, len): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
    kani::assume(len <= src.len());
    match fill(&mut dst, have, need, &src[..len]) {
        Ok(n) => {
            assert!(have <= need && n == (need - have).min(len) && have + n <= dst.len());
            assert!(dst[have..have + n] == src[..n]);
            assert!(dst[..have] == before[..have] && dst[have + n..] == before[have + n..]);
        }
        Err(e) => {
            assert!(e == VerifyError::BadState && dst == before);
            assert!(have > need || have + (need - have).min(len) > dst.len());
        }
    }
}

/// Out-of-domain copies: for any fill level `have`, block size `need`, head
/// size and input, `fill_ood` never panics, copies at most what the block
/// still lacks, byte `i` of the block to `head[i]` below the head size and
/// to `tail[i - head.len()]` above it, and touches nothing else.
#[kani::proof]
#[kani::unwind(10)]
fn fill_ood_is_exact() {
    let mut head_mem: [u8; 4] = kani::any();
    let mut tail: [u8; 4] = kani::any();
    let h: usize = kani::any();
    kani::assume(h <= head_mem.len());
    let (head_before, tail_before) = (head_mem, tail);
    let src: [u8; 8] = kani::any();
    let (have, need, len): (usize, usize, usize) = (kani::any(), kani::any(), kani::any());
    kani::assume(len <= src.len() && need <= 16);
    match fill_ood(&mut head_mem[..h], &mut tail, have, need, &src[..len]) {
        Ok(n) => {
            assert!(have <= need && n == (need - have).min(len));
            for i in 0..n {
                let at = have + i;
                assert!(if at < h { head_mem[at] == src[i] } else { tail[at - h] == src[i] });
            }
            for i in 0..head_mem.len() {
                if i < have || i >= have + n || i >= h {
                    assert!(head_mem[i] == head_before[i]);
                }
            }
            for i in 0..tail.len() {
                if h + i < have || h + i >= have + n {
                    assert!(tail[i] == tail_before[i]);
                }
            }
        }
        Err(e) => assert!(e == VerifyError::BadState && (have > need || need > h + tail.len())),
    }
}
