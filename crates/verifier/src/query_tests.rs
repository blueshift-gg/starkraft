//! Query-phase paths that real proofs reach only with negligible probability
//! (two queries in one FRI leaf, a query point equal to `zeta`, a pending
//! Merkle node at the end), exercised on crafted states. A child module of
//! `streaming`, for its private helpers.

extern crate std;
use std::boxed::Box;

use super::*;
use crate::state::Session;
use stark_protocol::config::PREIMAGE_CONFIG;

fn zeroed() -> Box<Session> {
    // SAFETY: every field is an integer or a byte array; all-zero is valid.
    unsafe { Box::new_zeroed().assume_init() }
}

fn ext(seed: u32) -> Ext {
    Ext(core::array::from_fn(|k| Fp::from_u32(seed.wrapping_mul(2_654_435_761).wrapping_add(k as u32 * 97_531))))
}

/// A state at the FRI layer of query `query` (of `indices`), with a
/// previously authenticated row for that layer.
fn at_fri_layer(indices: &[u32], query: usize) -> (Box<Session>, &'static VerifierConfig) {
    let cfg = config_by_id(PREIMAGE_CONFIG).unwrap();
    let mut s = zeroed();
    let st = &mut s.state;
    st.magic = STATE_MAGIC;
    st.config_id = PREIMAGE_CONFIG as u32;
    st.phase = Phase::Queries as u32;
    st.work.query_mut().indices[..indices.len()].copy_from_slice(indices);
    st.num_unique = indices.len() as u32;
    st.query = query as u32;
    st.tree = TREE_FRI0 as u32;
    st.betas[0] = ext(7);
    st.fri_s_inv = Fp::from_u32(123_456_789).as_u32();
    for (i, v) in st.work.query_mut().fri_prev_row[0].iter_mut().enumerate() {
        *v = ext(100 + i as u32);
    }
    (s, cfg)
}

/// The value `fold_layer` gives for the state's current query.
fn folded(s: &Session, cfg: &VerifierConfig) -> Ext {
    let mut t = Box::new(*s);
    fold_layer(&mut t.state, cfg).unwrap();
    t.state.folded
}

#[test]
fn query_sharing_a_fri_leaf_reuses_the_row() {
    assert_eq!(config_by_id(PREIMAGE_CONFIG).unwrap().num_layers(), 1);
    let la = config_by_id(PREIMAGE_CONFIG).unwrap().log_arity(0) as u32;
    // Queries 1 and 2 lie in leaf 5 of the (only) FRI layer, query 0 elsewhere.
    let base = 5u32 << la;
    let indices = [3u32, base + 1, base + 6, (9 << la) + 2];
    // Query 1 is the first in its leaf: the row comes from the wire.
    let (mut s, cfg) = at_fri_layer(&indices, 1);
    s.state.folded = s.state.work.query().fri_prev_row[0][1];
    assert_eq!(begin_fri_layer(&mut s.state, cfg), Ok(()));
    assert_eq!((s.state.qstep, s.state.tree), (QStep::FriRow as u32, TREE_FRI0 as u32));
    // Query 2 shares query 1's leaf: its value must sit at position 6.
    {
        let (q, pos) = (2, 6);
        let (mut s, cfg) = at_fri_layer(&indices, q);
        let row = s.state.work.query().fri_prev_row[0];
        let f = folded(&s, cfg);
        s.state.work.query_mut().final_poly[0] = f;
        s.state.folded = row[pos];
        assert_eq!(begin_fri_layer(&mut s.state, cfg), Ok(()), "pos {pos}");
        // Folded without a new row, then the final polynomial check passed.
        assert_eq!(s.state.folded, f);
        assert_eq!((s.state.query, s.state.tree, s.state.qstep), (3, TREE_RAND as u32, QStep::Leaf as u32));
        // Any other value (or the right value at another position) is refused.
        for bad in [row[pos] + Ext::ONE, row[pos ^ 1], row[0]] {
            let (mut s, cfg) = at_fri_layer(&indices, q);
            s.state.work.query_mut().final_poly[0] = f;
            s.state.folded = bad;
            assert_eq!(begin_fri_layer(&mut s.state, cfg), Err(VerifyError::FriRowMismatch));
        }
    }
    // The last query of a shared leaf finishes the proof.
    let (mut s, cfg) = at_fri_layer(&indices[..3], 2);
    s.state.work.query_mut().final_poly[0] = folded(&s, cfg);
    s.state.folded = s.state.work.query().fri_prev_row[0][6];
    assert_eq!(begin_fri_layer(&mut s.state, cfg), Ok(()));
    assert_eq!(s.state.phase(), Some(Phase::Done));
    // A query in another leaf than its predecessor needs its own row.
    let (mut s, cfg) = at_fri_layer(&indices, 3);
    assert_eq!(begin_fri_layer(&mut s.state, cfg), Ok(()));
    assert_eq!((s.state.qstep, s.state.tree, s.state.query), (QStep::FriRow as u32, TREE_FRI0 as u32, 3));
}

#[test]
fn final_check_requires_empty_merkle_stacks() {
    let indices = [3u32, 1 << 9];
    for tree in [TREE_RAND, TREE_TRACE, TREE_QUOT, TREE_FRI0] {
        let (mut s, cfg) = at_fri_layer(&indices, 1);
        s.state.tree = (TREE_FRI0 + cfg.num_layers()) as u32;
        s.state.work.query_mut().final_poly[0] = ext(1);
        s.state.folded = ext(1);
        s.state.trees[tree].sp = 1;
        assert_eq!(finish_query(&mut s.state, cfg), Err(VerifyError::MerkleStackNotEmpty), "tree {tree}");
        s.state.trees[tree].sp = 0;
        s.state.query = 1;
        assert_eq!(finish_query(&mut s.state, cfg), Ok(()));
        assert_eq!(s.state.phase(), Some(Phase::Done));
    }
    // Not the last query: the next one starts at the first input tree.
    let (mut s, cfg) = at_fri_layer(&indices, 0);
    s.state.work.query_mut().final_poly[0] = ext(1);
    s.state.folded = ext(1);
    s.state.trees[TREE_QUOT].sp = 1;
    assert_eq!(finish_query(&mut s.state, cfg), Ok(()));
    assert_eq!((s.state.query, s.state.tree, s.state.qstep), (1, TREE_RAND as u32, QStep::Leaf as u32));
    // The final polynomial is evaluated at the query's point.
    s.state.work.query_mut().final_poly[1] = ext(2);
    assert_eq!(finish_query(&mut s.state, cfg), Err(VerifyError::FinalPolyMismatch));
}

/// A query point equal to `zeta` or to `zeta * w` would divide by zero.
#[test]
fn query_point_on_an_opening_point_is_refused() {
    let cfg = config_by_id(PREIMAGE_CONFIG).unwrap();
    let log_h = cfg.shape.log_lde_height;
    let idx = 12_345usize;
    let x = GENERATOR * Fp::two_adic_generator(log_h).pow(reverse_bits_len(idx, log_h) as u64);
    let w = Fp::two_adic_generator(cfg.shape.log_trace_height);
    for zeta in [Ext::from_base(x), Ext::from_base(x * w.inverse()), ext(3)] {
        let (mut s, _) = at_fri_layer(&[idx as u32], 0);
        s.state.zeta = zeta;
        let r = reduce_openings(&mut s.state, cfg);
        if zeta == ext(3) {
            assert_eq!(r, Ok(()));
            // Layer-0 pair point s_0^-1 = (-1)^idx w^-rev(idx).
            let s0 = Fp::two_adic_generator(log_h).pow(reverse_bits_len(idx, log_h) as u64) * if idx & 1 == 1 { Fp::NEG_ONE } else { Fp::ONE };
            assert_eq!(Fp::from_u32(s.state.fri_s_inv) * s0, Fp::ONE);
        } else {
            assert_eq!(r, Err(VerifyError::ZeroDenominator));
        }
    }
}

/// Query indices are sorted and de-duplicated before use.
#[test]
fn insertion_sort_sorts() {
    let mut v = [5u32, 1, 4, 1, 9, 0, 9, 3];
    insertion_sort(&mut v);
    assert_eq!(v, [0, 1, 1, 3, 4, 5, 9, 9]);
    let mut e: [u32; 0] = [];
    insertion_sort(&mut e);
}

/// A climb that needs no wire sibling (adjacent queried leaves) completes
/// without asking for one: it either pops the left sibling a previous query
/// left on the stack, or pushes itself for the next query.
#[test]
fn climbs_between_adjacent_leaves_need_no_wire_sibling() {
    use stark_protocol::hash::{HostSha256, hash_node};
    let (l, r) = ([1u8; 32], [2u8; 32]);
    let start = |index: u32, next: Option<u32>| {
        let (mut s, cfg) = at_fri_layer(&[index, index + 1], 0);
        let st = &mut s.state;
        st.tree = TREE_RAND as u32;
        st.qstep = QStep::Climb as u32;
        st.trees[TREE_RAND].depth = 1;
        st.trees[TREE_RAND].root = hash_node::<HostSha256>(&l, &r);
        st.climb_index = index;
        st.climb_digest = if index == 0 { l } else { r };
        st.climb_has_next = next.is_some() as u32;
        st.climb_next = next.unwrap_or(0);
        (s, cfg)
    };
    // Right child: pops the left sibling and reaches the root.
    let (mut s, cfg) = start(1, None);
    s.state.work.query_mut().stacks[TREE_RAND][0] = crate::state::StackEntry { level: 0, index: 0, digest: l };
    s.state.trees[TREE_RAND].sp = 1;
    let need = s.next_request::<HostSha256>().unwrap();
    assert_eq!(need, (Request::Leaf { tree: TREE_TRACE, query: 0, index: 1 }, cfg.leaf_bytes_trace()));
    assert_eq!(s.state.trees[TREE_RAND].sp, 0);
    // Left child with the next query's leaf as its sibling: pushed.
    let (mut s, _) = start(0, Some(1));
    let need = s.next_request::<HostSha256>().unwrap();
    assert_eq!(need.0, Request::Leaf { tree: TREE_TRACE, query: 0, index: 0 });
    assert_eq!(s.state.trees[TREE_RAND].sp, 1);
    assert_eq!(s.state.work.query().stacks[TREE_RAND][0], crate::state::StackEntry { level: 0, index: 0, digest: l });
    // No next leaf: the sibling comes from the wire.
    let (mut s, _) = start(0, None);
    s.state.climb_next = 1;
    let need = s.next_request::<HostSha256>().unwrap();
    assert_eq!(need, (Request::Sibling { tree: TREE_RAND, level: 0, index: 1 }, 32));
    assert_eq!(s.state.climb_waiting, 1);
}
