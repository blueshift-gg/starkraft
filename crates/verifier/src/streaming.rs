//! The resumable verifier.
//!
//! [`init`] binds a state to a statement and configuration; [`step`] consumes
//! any number of proof bytes and performs all verification work they enable.
//! The wire format (see `SPEC.md`) is a fixed sequence of items whose sizes
//! are determined by the configuration and by values the verifier itself
//! derived; partial items are buffered in the state, so the outcome is
//! independent of how the proof is chunked.

use sha512_air::Sha512Air;
use stark_field::{Ext, ExtW, Fp, GENERATOR, MONTY_R_INV, P, all_canonical, dot_ext_words_checked, reverse_bits_len};
use stark_protocol::hash::Hash256;
use stark_protocol::transcript::{Challenger, ChallengerState};

use crate::air::{Split, check_air_at_zeta, zeta_tables};
use crate::config::{D, EXT_BYTES, FE, HEADER_LEN, MAGIC, VerifierConfig, config_by_id};
use crate::error::VerifyError;
use crate::merkle::{Climb, Cursor, climb};
use crate::state::{
    ItemBuffer, MAX_QUERIES, MAX_TREE_DEPTH, OOD_HEAD_BYTES, Phase, QStep, SALT, STATE_MAGIC, TREE_FRI0, TREE_QUOT, TREE_RAND, TREE_TRACE,
    TreeState, VerifierState,
};

/// Outcome of a [`step`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepResult {
    /// All input was consumed; more proof bytes are required.
    NeedMoreData,
    /// The proof was completely verified.
    Complete,
}

/// Initializes `st` for verifying the statement `digest` (a SHA-512 digest,
/// or the public key `x_P ‖ y_P` for key proofs) bound to `context`, under
/// configuration `config_id`.
pub fn init(st: &mut VerifierState, buf: &mut ItemBuffer, config_id: u16, digest: &[u8; 64], context: &[u8; 32]) -> Result<(), VerifyError> {
    let cfg = config_by_id(config_id).ok_or(VerifyError::UnsupportedConfig)?;
    if !cfg.is_supported() {
        return Err(VerifyError::UnsupportedConfig);
    }
    // The key statement is an affine point `x ‖ y`; it must be canonical and
    // on the curve (the AIR only checks the accumulator against it).
    if cfg.params.layout == sha512_air::Layout::KeyProof {
        let (x, y) = digest.split_at(32);
        if !sha512_air::ec::affine::is_on_curve(x.try_into().unwrap(), y.try_into().unwrap()) {
            return Err(VerifyError::BadStatement);
        }
    }
    st.magic = STATE_MAGIC;
    st.config_id = config_id as u32;
    st.phase = Phase::Header as u32;
    st.offset = 0;
    st.digest = *digest;
    st.context = *context;
    st.challenger = ChallengerState::new();
    st.num_unique = 0;
    st.query = 0;
    st.qstep = 0;
    st.tree = 0;
    st.ood_len = 0;
    buf.len = 0;
    for t in st.trees.iter_mut() {
        *t = TreeState::EMPTY;
    }
    // The work area needs no initialization: every view is written before
    // it is read (stacks only below their stack pointer).
    Ok(())
}

fn cfg_of(st: &VerifierState) -> Result<&'static VerifierConfig, VerifyError> {
    if st.magic != STATE_MAGIC {
        return Err(VerifyError::BadState);
    }
    let cfg = config_by_id(st.config_id as u16).ok_or(VerifyError::BadState)?;
    check_bounds(st, cfg)?;
    Ok(cfg)
}

/// Structural bounds of a persisted state: the cursors and counters used as
/// indices, shifts or loop bounds. Every state written by [`init`] and
/// [`step`] satisfies them; checking them on entry makes resuming from any
/// byte pattern return `BadState` instead of panicking on an index.
fn check_bounds(st: &VerifierState, cfg: &VerifierConfig) -> Result<(), VerifyError> {
    let (tree, layers) = (st.tree as usize, cfg.num_layers());
    let ok = st.challenger.out_len <= 32
        && st.num_unique as usize <= MAX_QUERIES
        && st.trees.iter().all(|t| t.sp as usize <= MAX_TREE_DEPTH && t.depth as usize <= MAX_TREE_DEPTH)
        && match st.phase() {
            Some(Phase::FriRoot) => tree < layers,
            Some(Phase::Queries) => {
                st.query < st.num_unique
                    && tree < TREE_FRI0 + layers
                    && match st.qstep {
                        x if x == QStep::Leaf as u32 => tree < TREE_FRI0,
                        x if x == QStep::FriRow as u32 => tree >= TREE_FRI0,
                        x if x == QStep::Climb as u32 => st.climb_level <= st.trees[tree].depth,
                        _ => false,
                    }
            }
            _ => true,
        };
    if ok { Ok(()) } else { Err(VerifyError::BadState) }
}

/// Public values of the statement bound to `st` (array and length).
fn public_values(st: &VerifierState, air: &Sha512Air) -> ([Fp; sha512_air::MAX_PUBLIC_VALUES], usize) {
    let (pv, n) = air.public_values(&st.digest, &st.context);
    (pv.map(Fp::from_u32), n)
}

#[inline]
fn read_fp(b: &[u8]) -> Result<Fp, VerifyError> {
    Fp::from_monty(u32::from_le_bytes([b[0], b[1], b[2], b[3]])).ok_or(VerifyError::NonCanonicalField)
}

#[inline]
fn read_ext(b: &[u8]) -> Result<Ext, VerifyError> {
    Ext::from_monty_bytes(b).ok_or(VerifyError::NonCanonicalField)
}

/// Checks that every 4-byte word is a canonical field element.
#[inline]
fn check_canonical(b: &[u8]) -> Result<(), VerifyError> {
    for w in b.chunks_exact(FE) {
        if u32::from_le_bytes([w[0], w[1], w[2], w[3]]) >= P {
            return Err(VerifyError::NonCanonicalField);
        }
    }
    Ok(())
}

/// Views a 4-byte-aligned byte slice as little-endian words. Items are
/// always 4-aligned: the wire places every item at a multiple of 4, `Verify`
/// payloads start 8-aligned, and the item buffer is 4-aligned.
#[inline]
fn words_of(b: &[u8]) -> Option<&[u32]> {
    // SAFETY: every bit pattern is a valid u32; `align_to` only yields the
    // correctly aligned middle part.
    let (pre, mid, post) = unsafe { b.align_to::<u32>() };
    if pre.is_empty() && post.is_empty() && cfg!(target_endian = "little") { Some(mid) } else { None }
}

fn ood_ext(buf: &[u8]) -> &[Ext] {
    // SAFETY: `Ext` is four `u32`s (every bit pattern valid, alignment 4);
    // the buffer is 4-byte aligned inside the `repr(C)` state or item buffer
    // (asserted in `state`). Values are canonical where the verifier
    // converted them in place.
    unsafe { core::slice::from_raw_parts(buf.as_ptr() as *const Ext, buf.len() / EXT_BYTES) }
}

/// Mutable form of [`ood_ext`].
fn ood_ext_mut(buf: &mut [u8]) -> &mut [Ext] {
    // SAFETY: as in `ood_ext`; the result borrows `buf` exclusively.
    unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut Ext, buf.len() / EXT_BYTES) }
}

/// Bytes of the out-of-domain values (without the PoW witness) stored in
/// the state's head; the rest are at the start of the item buffer.
fn ood_head_values(cfg: &VerifierConfig) -> usize {
    cfg.ood_bytes().min(OOD_HEAD_BYTES)
}

/// The out-of-domain values as extension elements, split between the head
/// (state) and the tail (item buffer).
fn ood_values<'a>(cfg: &VerifierConfig, head: &'a [u8], tail: &'a [u8]) -> Split<'a> {
    let h = ood_head_values(cfg);
    Split { head: ood_ext(&head[..h]), tail: ood_ext(&tail[..cfg.ood_bytes() - h]) }
}

/// Number of bytes the next item needs, after performing every step that
/// needs no input. Returns 0 when verification is complete.
fn pump<H: Hash256>(st: &mut VerifierState, buf: &ItemBuffer, cfg: &VerifierConfig) -> Result<usize, VerifyError> {
    let p = &cfg.params;
    loop {
        let phase = st.phase().ok_or(VerifyError::BadState)?;
        return Ok(match phase {
            Phase::Header => HEADER_LEN,
            Phase::TraceRoot => 32,
            Phase::Roots => 64 + VerifierConfig::pow_len(p.ood_pow_bits),
            Phase::Ood => cfg.ood_bytes() + VerifierConfig::pow_len(p.batch_pow_bits),
            Phase::FriRoot => 32 + VerifierConfig::pow_len(p.commit_pow_bits),
            Phase::FinalPoly => p.final_poly_len() * EXT_BYTES + VerifierConfig::pow_len(p.query_pow_bits),
            Phase::Done => 0,
            Phase::Failed => return Err(VerifyError::AlreadyFailed),
            Phase::OodPost => {
                process_ood_post(st, buf, cfg)?;
                continue;
            }
            Phase::Queries => {
                match query_pump::<H>(st, cfg)? {
                    Some(n) => n,
                    None => continue,
                }
            }
        });
    }
}

/// Internal progress inside the query phase. `Some(n)`: `n` bytes needed;
/// `None`: state advanced, call again.
fn query_pump<H: Hash256>(st: &mut VerifierState, cfg: &VerifierConfig) -> Result<Option<usize>, VerifyError> {
    let tree = st.tree as usize;
    match st.qstep {
        x if x == QStep::Leaf as u32 => Ok(Some(match tree {
            TREE_RAND => cfg.leaf_bytes_rand(),
            TREE_TRACE => cfg.leaf_bytes_trace(),
            _ => cfg.leaf_bytes_quot(),
        })),
        x if x == QStep::FriRow as u32 => {
            Ok(Some(fri_row_bytes(cfg.log_arity(tree - TREE_FRI0))))
        }
        x if x == QStep::Climb as u32 => {
            if st.climb_waiting != 0 {
                return Ok(Some(32));
            }
            let next = if st.climb_has_next != 0 { Some(st.climb_next) } else { None };
            let mut cur = Cursor { level: st.climb_level, index: st.climb_index, digest: st.climb_digest };
            let stack = &mut st.work.query_mut().stacks[tree];
            let r = crate::prof!(st, crate::profile::NODE_HASH, climb::<H>(&mut st.trees[tree], stack, &mut cur, next, None))?;
            st.climb_level = cur.level;
            st.climb_index = cur.index;
            st.climb_digest = cur.digest;
            match r {
                Climb::NeedSibling => {
                    st.climb_waiting = 1;
                    Ok(Some(32))
                }
                Climb::Done => {
                    after_climb(st, cfg)?;
                    Ok(None)
                }
            }
        }
        _ => Err(VerifyError::BadState),
    }
}

/// Leaf index of the current query in `tree`.
fn leaf_of(st: &VerifierState, cfg: &VerifierConfig, tree: usize, q: usize) -> u32 {
    let idx = st.work.query().indices[q];
    if tree >= TREE_FRI0 { idx >> cfg.fri_shift(tree - TREE_FRI0 + 1) } else { idx }
}

/// The next distinct leaf index after the current query in `tree`.
fn next_leaf(st: &VerifierState, cfg: &VerifierConfig, tree: usize) -> Option<u32> {
    let q = st.query as usize;
    let cur = leaf_of(st, cfg, tree, q);
    (q + 1..st.num_unique as usize).map(|j| leaf_of(st, cfg, tree, j)).find(|&l| l != cur)
}

fn start_climb(st: &mut VerifierState, cfg: &VerifierConfig, leaf_index: u32, digest: [u8; 32]) {
    let tree = st.tree as usize;
    match next_leaf(st, cfg, tree) {
        Some(n) => {
            st.climb_next = n;
            st.climb_has_next = 1;
        }
        None => st.climb_has_next = 0,
    }
    st.climb_waiting = 0;
    st.climb_level = 0;
    st.climb_index = leaf_index;
    st.climb_digest = digest;
    st.qstep = QStep::Climb as u32;
}

/// Called when the climb of the current tree finished.
fn after_climb(st: &mut VerifierState, cfg: &VerifierConfig) -> Result<(), VerifyError> {
    let tree = st.tree as usize;
    match tree {
        TREE_RAND | TREE_TRACE => {
            st.tree += 1;
            st.qstep = QStep::Leaf as u32;
            Ok(())
        }
        TREE_QUOT => {
            crate::prof!(st, crate::profile::PCS, reduce_openings(st, cfg))?;
            st.tree = TREE_FRI0 as u32;
            begin_fri_layer(st, cfg)
        }
        _ => {
            crate::prof!(st, crate::profile::FRI, fold_layer(st, cfg))?;
            st.tree += 1;
            begin_fri_layer(st, cfg)
        }
    }
}

/// `ro = (S_z - X_z) / (zeta - x) + (S_n - alpha^w X_t) / (zeta_next - x)`.
fn reduce_openings(st: &mut VerifierState, cfg: &VerifierConfig) -> Result<(), VerifyError> {
    let log_h = cfg.shape.log_lde_height;
    let idx = st.work.query().indices[st.query as usize] as usize;
    // w^(-rev(idx)) via the inverse generator; x = g * w^(rev(idx)).
    let e = reverse_bits_len(idx, log_h) as u64;
    let w_inv_pow = stark_field::INV_TWO_ADIC_GENERATORS[log_h].pow(e);
    let x = GENERATOR * Fp::two_adic_generator(log_h).pow(e);
    // Layer-0 subgroup start s_0 = (-1)^(idx & 1) * w^(rev(idx)), so
    // s_0^-1 = (-1)^(idx & 1) * w^(-rev(idx)).
    st.fri_s_inv = if idx & 1 == 1 { (-w_inv_pow).as_u32() } else { w_inv_pow.as_u32() };
    let zeta_next = st.zeta.mul_base(Fp::two_adic_generator(cfg.shape.log_trace_height));
    let d1 = st.zeta - x;
    let d2 = zeta_next - x;
    if d1.is_zero() || d2.is_zero() {
        return Err(VerifyError::ZeroDenominator);
    }
    let inv = (d1 * d2).inverse();
    let x_z = st.x_rand + st.x_trace + st.x_quot;
    let ro = (st.sum_zeta - x_z) * d2 * inv + (st.sum_next - st.alpha_shift * st.x_trace) * d1 * inv;
    st.folded = ro;
    Ok(())
}

fn begin_fri_layer(st: &mut VerifierState, cfg: &VerifierConfig) -> Result<(), VerifyError> {
    let tree = st.tree as usize;
    let layer = tree - TREE_FRI0;
    if layer == cfg.num_layers() {
        return finish_query(st, cfg);
    }
    let idx = st.work.query().indices[st.query as usize] >> cfg.fri_shift(layer);
    let (parent, pos) = fri_position(idx, cfg.log_arity(layer));
    if st.query > 0 && leaf_of(st, cfg, tree, st.query as usize - 1) == parent {
        // Same leaf as the previous query: the row is already authenticated.
        if st.work.query().fri_prev_row[layer][pos] != st.folded {
            return Err(VerifyError::FriRowMismatch);
        }
        crate::prof!(st, crate::profile::FRI, fold_layer(st, cfg))?;
        st.tree += 1;
        return begin_fri_layer(st, cfg);
    }
    st.qstep = QStep::FriRow as u32;
    Ok(())
}

/// Folds the current row (arity `2^l`) into one value: `l` binary folds
/// with `beta, beta^2, ...`, each pair `(lo, hi)` at points `(x, -x)` giving
/// `(lo + hi)/2 + (lo - hi) * beta_k / (2 x)`. In bit-reversed order pairs are
/// adjacent and the folded values stay bit-reversed, so this equals Plonky3's
/// Lagrange interpolation of the row at `beta`.
///
/// `fri_s_inv` is the inverse of the query's pair point at the current binary
/// level; from binary level `b` to `b + 1` it becomes
/// `s^-2 * (-1)^(bit b+1 of the index)`, so no inversion or exponentiation
/// happens per layer. The other pairs' points are `S * w_a^rev(m)` with the
/// row's coset start `S = s * w_a^-rev(m0)`.
fn fold_layer(st: &mut VerifierState, cfg: &VerifierConfig) -> Result<(), VerifyError> {
    let layer = st.tree as usize - TREE_FRI0;
    let la = cfg.log_arity(layer);
    let shift = cfg.fri_shift(layer);
    let idx = st.work.query().indices[st.query as usize] >> shift;
    let s_inv = Fp::new_canonical(st.fri_s_inv).ok_or(VerifyError::BadState)?;
    let mut row = st.work.query().fri_prev_row[layer];
    // Coset start inverse for sub-level 0: S^-1 = s^-1 * w_{2^la}^rev(m0).
    let m0 = fri_position(idx, la).1 >> 1;
    let mut start_inv = s_inv * Fp::two_adic_generator(la).pow(reverse_bits_len(m0, la - 1) as u64);
    let mut beta = st.betas[layer];
    let mut width = 1usize << la;
    for k in 0..la {
        let pairs = width / 2;
        let lp = la - k - 1;
        let w_inv = stark_field::INV_TWO_ADIC_GENERATORS[lp + 1];
        for m in 0..pairs {
            let x_inv = start_inv * w_inv.pow(reverse_bits_len(m, lp) as u64);
            let (lo, hi) = (row[2 * m], row[2 * m + 1]);
            row[m] = (lo + hi).halve() + ((lo - hi) * beta).mul_base(x_inv * Fp::HALF);
        }
        start_inv = start_inv.square();
        beta = beta.square();
        width = pairs;
    }
    st.folded = row[0];
    // Advance s^-1 through the la binary levels of this layer.
    let mut s = s_inv;
    for k in 0..la {
        s = s.square();
        if (idx >> (k + 1)) & 1 == 1 {
            s = -s;
        }
    }
    st.fri_s_inv = s.as_u32();
    Ok(())
}

fn finish_query(st: &mut VerifierState, cfg: &VerifierConfig) -> Result<(), VerifyError> {
    let log_h = cfg.shape.log_lde_height;
    let q = st.work.query();
    let domain_index = (q.indices[st.query as usize] >> cfg.fri_shift(cfg.num_layers())) as usize;
    let x = Fp::two_adic_generator(log_h).pow(reverse_bits_len(domain_index, log_h) as u64);
    let n = cfg.params.final_poly_len();
    let mut eval = Ext::ZERO;
    for i in (0..n).rev() {
        eval = eval.mul_base(x) + q.final_poly[i];
    }
    if eval != st.folded {
        return Err(VerifyError::FinalPolyMismatch);
    }
    st.query += 1;
    if st.query == st.num_unique {
        for t in st.trees.iter().take(TREE_FRI0 + cfg.num_layers()) {
            if t.sp != 0 {
                return Err(VerifyError::MerkleStackNotEmpty);
            }
        }
        st.phase = Phase::Done as u32;
    } else {
        st.tree = TREE_RAND as u32;
        st.qstep = QStep::Leaf as u32;
    }
    Ok(())
}

/// Processes one complete item (never the out-of-domain block).
fn process_item<H: Hash256>(st: &mut VerifierState, cfg: &VerifierConfig, item: &[u8]) -> Result<(), VerifyError> {
    let phase = st.phase().ok_or(VerifyError::BadState)?;
    if phase == Phase::Queries {
        return process_query_item::<H>(st, cfg, item);
    }
    crate::prof!(st, crate::profile::FIAT_SHAMIR, process_transcript_item::<H>(st, cfg, item, phase))
}

fn process_transcript_item<H: Hash256>(st: &mut VerifierState, cfg: &VerifierConfig, item: &[u8], phase: Phase) -> Result<(), VerifyError> {
    let p = &cfg.params;
    match phase {
        Phase::Header => {
            let id = u16::from_le_bytes([item[4], item[5]]);
            if item[..4] != MAGIC || id as u32 != st.config_id || item[6] != 0 || item[7] != 0 {
                return Err(VerifyError::BadHeader);
            }
            st.phase = Phase::TraceRoot as u32;
        }
        Phase::TraceRoot => {
            st.trees[TREE_TRACE].root.copy_from_slice(item);
            let (pv, npv) = public_values(st, &cfg.params.air());
            let mut ch = Challenger::<H>::new(&mut st.challenger);
            ch.observe(cfg.stark_seed)?;
            ch.observe(item)?;
            for &v in &pv[..npv] {
                ch.observe_fp(v)?;
            }
            st.alpha_air = ch.sample_ext();
            ch.finish()?;
            st.phase = Phase::Roots as u32;
        }
        Phase::Roots => {
            // Quotient root, then the randomization polynomial's root.
            st.trees[TREE_QUOT].root.copy_from_slice(&item[..32]);
            st.trees[TREE_RAND].root.copy_from_slice(&item[32..64]);
            let mut ch = Challenger::<H>::new(&mut st.challenger);
            ch.observe(&item[..32])?;
            ch.observe(&item[32..64])?;
            if p.ood_pow_bits > 0 && !ch.check_witness(p.ood_pow_bits, read_fp(&item[64..68])?)? {
                return Err(VerifyError::PowWitness);
            }
            st.zeta = ch.sample_ext();
            ch.finish()?;
            if st.zeta.exp_power_of_2(cfg.shape.log_trace_height) == Ext::ONE {
                return Err(VerifyError::OodPointInDomain);
            }
            #[cfg(feature = "cu-profile")]
            let t0 = crate::profile::remaining();
            // The scratch is the head of the out-of-domain block (not yet received).
            let VerifierState { zeta, work, .. } = st;
            let area = work.ood_mut();
            zeta_tables(cfg, &cfg.params.air(), *zeta, ood_ext_mut(&mut area.head), &mut area.tables)?;
            #[cfg(feature = "cu-profile")]
            {
                st.profile[crate::profile::AIR_PERIODIC] += t0.saturating_sub(crate::profile::remaining()) as u32;
            }
            st.phase = Phase::Ood as u32;
        }
        Phase::FriRoot => {
            let layer = st.tree as usize;
            st.trees[TREE_FRI0 + layer].root.copy_from_slice(&item[..32]);
            let mut ch = Challenger::<H>::new(&mut st.challenger);
            if layer == 0 {
                ch.observe(cfg.fri_seed)?;
            }
            ch.observe(&item[..32])?;
            if p.commit_pow_bits > 0 && !ch.check_witness(p.commit_pow_bits, read_fp(&item[32..36])?)? {
                return Err(VerifyError::PowWitness);
            }
            st.betas[layer] = ch.sample_ext();
            ch.finish()?;
            st.tree += 1;
            if st.tree as usize == cfg.num_layers() {
                st.phase = Phase::FinalPoly as u32;
            }
        }
        Phase::FinalPoly => {
            let n = p.final_poly_len();
            for i in 0..n {
                st.work.query_mut().final_poly[i] = read_ext(&item[i * EXT_BYTES..])?;
            }
            let mut ch = Challenger::<H>::new(&mut st.challenger);
            if cfg.num_layers() == 0 {
                // The FRI transcript's domain separator precedes the final polynomial.
                ch.observe(cfg.fri_seed)?;
            }
            // Equivalent to observing and flushing at the next sample; avoids
            // the step buffer limit for long final polynomials.
            ch.observe_external_and_flush(&[&item[..n * EXT_BYTES]]);
            if p.query_pow_bits > 0 && !ch.check_witness(p.query_pow_bits, read_fp(&item[n * EXT_BYTES..])?)? {
                return Err(VerifyError::PowWitness);
            }
            let mut idx = [0u32; MAX_QUERIES];
            for slot in idx.iter_mut().take(p.num_queries) {
                *slot = ch.sample_bits(cfg.shape.log_lde_height);
            }
            ch.finish()?;
            let u = sort_dedup(&mut idx[..p.num_queries], &mut st.work.query_mut().indices);
            st.num_unique = u as u32;
            st.query = 0;
            st.tree = TREE_RAND as u32;
            st.qstep = QStep::Leaf as u32;
            st.phase = Phase::Queries as u32;
        }
        Phase::Queries | Phase::Ood | Phase::OodPost | Phase::Done | Phase::Failed => return Err(VerifyError::BadState),
    }
    Ok(())
}

fn process_query_item<H: Hash256>(st: &mut VerifierState, cfg: &VerifierConfig, item: &[u8]) -> Result<(), VerifyError> {
    let tree = st.tree as usize;
    match st.qstep {
        x if x == QStep::Leaf as u32 => {
            let digest = crate::prof!(st, crate::profile::LEAF_HASH, H::hash(item));
            #[cfg(feature = "transcript-trace")]
            stark_protocol::trace::emit(stark_protocol::trace::Event::Leaf { digest: &digest });
            #[cfg(feature = "cu-profile")]
            let __t0 = crate::profile::remaining();
            let words = words_of(item).ok_or(VerifyError::BadState)?;
            let powers = &st.work.query().powers;
            let r_inv = Fp::from_u32(MONTY_R_INV);
            let sw = cfg.small_w();
            let nc = VerifyError::NonCanonicalField;
            match tree {
                TREE_RAND => {
                    let x = dot_ext_words_checked(&powers[..sw], &words[..sw]).ok_or(nc)?;
                    if !all_canonical(&words[sw..]) {
                        return Err(nc);
                    }
                    st.x_rand = x.mul_base(r_inv);
                }
                TREE_TRACE => {
                    let (o, tw) = (cfg.ood_trace_local(), cfg.trace_w());
                    let x = dot_ext_words_checked(&powers[o..o + tw], &words[..tw]).ok_or(nc)?;
                    if !all_canonical(&words[tw..]) {
                        return Err(nc);
                    }
                    st.x_trace = x.mul_base(r_inv);
                }
                _ => {
                    // One salted row per quotient chunk; exponents `tw + pow_quot + ..`.
                    let stride = sw + SALT;
                    let o = cfg.pow_quot();
                    let mut acc = Ext::ZERO;
                    for c in 0..cfg.chunks() {
                        let row = &words[c * stride..(c + 1) * stride];
                        acc += dot_ext_words_checked(&powers[o + c * sw..o + (c + 1) * sw], &row[..sw]).ok_or(nc)?;
                        if !all_canonical(&row[sw..]) {
                            return Err(nc);
                        }
                    }
                    st.x_quot = st.alpha_shift * acc.mul_base(r_inv);
                }
            }
            #[cfg(feature = "cu-profile")]
            {
                st.profile[crate::profile::PCS] += (__t0 - crate::profile::remaining()) as u32;
                st.profile[crate::profile::CATEGORIES + crate::profile::PCS] += 1;
            }
            let leaf = st.work.query().indices[st.query as usize];
            crate::prof!(st, crate::profile::CLIMB_SETUP, start_climb(st, cfg, leaf, digest));
        }
        x if x == QStep::Climb as u32 => {
            let next = if st.climb_has_next != 0 { Some(st.climb_next) } else { None };
            let mut cur = Cursor { level: st.climb_level, index: st.climb_index, digest: st.climb_digest };
            let sib: &[u8; 32] = item.try_into().map_err(|_| VerifyError::BadState)?;
            let stack = &mut st.work.query_mut().stacks[tree];
            let r = crate::prof!(st, crate::profile::NODE_HASH, climb::<H>(&mut st.trees[tree], stack, &mut cur, next, Some(sib)))?;
            st.climb_level = cur.level;
            st.climb_index = cur.index;
            st.climb_digest = cur.digest;
            match r {
                Climb::Done => {
                    st.climb_waiting = 0;
                    after_climb(st, cfg)?;
                }
                Climb::NeedSibling => st.climb_waiting = 1,
            }
        }
        x if x == QStep::FriRow as u32 => {
            #[cfg(feature = "cu-profile")]
            let __t0 = crate::profile::remaining();
            let layer = tree - TREE_FRI0;
            let la = cfg.log_arity(layer);
            let idx = st.work.query().indices[st.query as usize] >> cfg.fri_shift(layer);
            let (parent, pos) = fri_position(idx, la);
            let mut row = [Ext::ZERO; crate::state::MAX_ARITY];
            let mut bytes = [0u8; FRI_LEAF_MAX];
            let leaf_len = fri_row(item, la, pos, st.folded, &mut row, &mut bytes)?;
            #[cfg(feature = "cu-profile")]
            {
                st.profile[crate::profile::FRI_ROW] += (__t0 - crate::profile::remaining()) as u32;
                st.profile[crate::profile::CATEGORIES + crate::profile::FRI_ROW] += 1;
            }
            let digest = crate::prof!(st, crate::profile::LEAF_HASH, H::hash(&bytes[..leaf_len]));
            #[cfg(feature = "transcript-trace")]
            stark_protocol::trace::emit(stark_protocol::trace::Event::Leaf { digest: &digest });
            st.work.query_mut().fri_prev_row[layer] = row;
            crate::prof!(st, crate::profile::CLIMB_SETUP, start_climb(st, cfg, parent, digest));
        }
        _ => return Err(VerifyError::BadState),
    }
    Ok(())
}

/// The FRI row (leaf index) of a layer with log-arity `la` holding the
/// query at layer index `idx`, and the query's position in that row.
#[inline(always)]
fn fri_position(idx: u32, la: usize) -> (u32, usize) {
    (idx >> la, (idx & ((1 << la) - 1)) as usize)
}

/// Bytes of a FRI row item with log-arity `la`: the row's other `2^la - 1`
/// values, then the salt.
#[inline(always)]
fn fri_row_bytes(la: usize) -> usize {
    ((1 << la) - 1) * EXT_BYTES + SALT * FE
}

/// Largest FRI leaf: a full row and the salt.
const FRI_LEAF_MAX: usize = crate::state::MAX_ARITY * EXT_BYTES + SALT * FE;

/// Rebuilds a FRI row of arity `2^la` into `row` from its item
/// (`fri_row_bytes(la)` bytes) and the query's own value `own` at `pos`, and
/// writes the leaf it is committed as to `bytes`. Returns the leaf length.
#[inline(always)]
fn fri_row(
    item: &[u8],
    la: usize,
    pos: usize,
    own: Ext,
    row: &mut [Ext; crate::state::MAX_ARITY],
    bytes: &mut [u8; FRI_LEAF_MAX],
) -> Result<usize, VerifyError> {
    let arity = 1usize << la;
    let sib_bytes = (arity - 1) * EXT_BYTES;
    check_canonical(&item[sib_bytes..])?;
    let mut j = 0;
    for (i, slot) in row.iter_mut().take(arity).enumerate() {
        *slot = if i == pos {
            own
        } else {
            j += 1;
            read_ext(&item[(j - 1) * EXT_BYTES..])?
        };
        slot.to_monty_bytes(&mut bytes[i * EXT_BYTES..(i + 1) * EXT_BYTES]);
    }
    let leaf_len = arity * EXT_BYTES + SALT * FE;
    bytes[arity * EXT_BYTES..leaf_len].copy_from_slice(&item[sib_bytes..]);
    Ok(leaf_len)
}

/// Allocation- and panic-free sort for the (at most `MAX_QUERIES`) indices.
fn insertion_sort(v: &mut [u32]) {
    for i in 1..v.len() {
        let x = v[i];
        let mut j = i;
        while j > 0 && v[j - 1] > x {
            v[j] = v[j - 1];
            j -= 1;
        }
        v[j] = x;
    }
}

/// Sorts the sampled query indices and writes the distinct ones, in
/// increasing order, to the front of `out`; returns how many there are.
fn sort_dedup(idx: &mut [u32], out: &mut [u32; MAX_QUERIES]) -> usize {
    insertion_sort(idx);
    let mut u = 0usize;
    for i in 0..idx.len() {
        if i == 0 || idx[i] != idx[i - 1] {
            out[u] = idx[i];
            u += 1;
        }
    }
    u
}

/// Copies the next bytes of a partial item: up to `need - have` bytes of
/// `src` go to `dst[have..]`. Returns how many were copied.
fn fill(dst: &mut [u8], have: usize, need: usize, src: &[u8]) -> Result<usize, VerifyError> {
    let n = need.checked_sub(have).ok_or(VerifyError::BadState)?.min(src.len());
    dst.get_mut(have..have + n).ok_or(VerifyError::BadState)?.copy_from_slice(&src[..n]);
    Ok(n)
}

/// Copies the next bytes of the out-of-domain block (`have` of `need`
/// received): its first `head.len()` bytes go to `head` (in the state), the
/// rest to `tail` (the item buffer). Returns how many were copied.
fn fill_ood(head: &mut [u8], tail: &mut [u8], have: usize, need: usize, src: &[u8]) -> Result<usize, VerifyError> {
    if have > need {
        return Err(VerifyError::BadState);
    }
    let h = head.len();
    let mut n = 0;
    if have < h {
        n = fill(head, have, need.min(h), src)?;
    }
    let at = have + n;
    if at >= h && need > h {
        n += fill(tail, at - h, need - h, &src[n..])?;
    }
    Ok(n)
}

/// Runs once the out-of-domain block is complete.
fn process_ood<H: Hash256>(st: &mut VerifierState, buf: &mut ItemBuffer, cfg: &VerifierConfig, air: &Sha512Air) -> Result<(), VerifyError> {
    let p = &cfg.params;
    let n_ood = cfg.ood_bytes();
    // Value bytes in the head; the rest, then the PoW witness, in the tail.
    let n_head = ood_head_values(cfg);
    let n_tail = n_ood - n_head;
    let mut _t = crate::profile::remaining();
    #[allow(unused_mut, unused_variables)]
    let mut lap = |st: &mut VerifierState, cat: usize| {
        let now = crate::profile::remaining();
        #[cfg(feature = "cu-profile")]
        {
            st.profile[cat] += _t.saturating_sub(now) as u32;
            st.profile[crate::profile::CATEGORIES + cat] += 1;
        }
        _t = now;
    };
    // Transcript: PCS domain separator, all claimed evaluations, batching challenge.
    {
        let VerifierState { challenger, work, alpha_pcs, .. } = st;
        let head = &work.ood().head;
        let mut ch = Challenger::<H>::new(challenger);
        ch.observe(cfg.pcs_seed)?;
        ch.observe_external_and_flush(&[&head[..n_head], &buf.data[..n_tail]]);
        if p.batch_pow_bits > 0 {
            // Both parts end on a value boundary, so the witness is in one of them.
            let w = if n_ood < OOD_HEAD_BYTES { &head[n_ood..n_ood + 4] } else { &buf.data[n_tail..n_tail + 4] };
            if !ch.check_witness(p.batch_pow_bits, read_fp(w)?)? {
                return Err(VerifyError::PowWitness);
            }
        }
        *alpha_pcs = ch.sample_ext();
        ch.finish()?;
    }
    lap(st, crate::profile::FIAT_SHAMIR);
    // Convert the claimed values to canonical form in place.
    for part in [&mut st.work.ood_mut().head[..n_head], &mut buf.data[..n_tail]] {
        for w in part.chunks_exact_mut(FE) {
            let v = read_fp(w)?;
            w.copy_from_slice(&v.as_u32().to_le_bytes());
        }
    }
    lap(st, crate::profile::CANONICAL);
    let (pv, npv) = public_values(st, air);
    let VerifierState { work, zeta, alpha_air, trees, .. } = st;
    let area = work.ood();
    let vals = ood_values(cfg, &area.head, &buf.data);
    let sw = cfg.small_w();
    let w = cfg.w();
    let (o_tl, o_tn, o_q) = (cfg.ood_trace_local(), cfg.ood_trace_next(), cfg.ood_quot());
    // Trace at zeta lies in the head (`VerifierConfig::is_supported`); the
    // trace at zeta_next may continue in the tail.
    let local = &vals.head[o_tl..o_tl + w];
    let next = vals.sub(o_tn, w);
    let mut chunks = [Ext::ZERO; crate::state::MAX_CHUNKS * D];
    for c in 0..cfg.chunks() {
        for k in 0..D {
            chunks[c * D + k] = *vals.get(o_q + c * sw + k);
        }
    }
    #[cfg(feature = "cu-profile")]
    let t_fold = crate::profile::remaining();
    check_air_at_zeta(cfg, air, local, next, &chunks[..cfg.chunks() * D], &pv[..npv], *zeta, *alpha_air, &area.tables)?;
    #[cfg(feature = "cu-profile")]
    let t_fold = t_fold.saturating_sub(crate::profile::remaining());
    // Tree depths.
    let log_h = cfg.shape.log_lde_height as u32;
    for t in [TREE_RAND, TREE_TRACE, TREE_QUOT] {
        trees[t].depth = log_h;
    }
    for r in 0..cfg.num_layers() {
        trees[TREE_FRI0 + r].depth = log_h - cfg.fri_shift(r + 1) as u32;
    }
    #[cfg(feature = "cu-profile")]
    {
        st.profile[crate::profile::AIR_FOLD] += t_fold as u32;
        st.profile[crate::profile::AIR_EVAL] += _t.saturating_sub(crate::profile::remaining()) as u32;
    }
    st.phase = Phase::OodPost as u32;
    Ok(())
}

/// Second half of the out-of-domain step: powers of the batching challenge
/// and the evaluation-side sums. Deferred to the next `step` call when the
/// out-of-domain block ends the input, so the two halves can land in
/// different transactions.
fn process_ood_post(st: &mut VerifierState, buf: &ItemBuffer, cfg: &VerifierConfig) -> Result<(), VerifyError> {
    #[cfg(feature = "cu-profile")]
    let t0 = crate::profile::remaining();
    let tw = cfg.trace_w();
    let (o_tl, o_tn) = (cfg.ood_trace_local(), cfg.ood_trace_next());
    let n_head = ood_head_values(cfg) / EXT_BYTES;
    let VerifierState { work, alpha_pcs, sum_zeta, sum_next, alpha_shift, .. } = st;
    // The powers overwrite the values in place (`QueryArea::powers` overlays
    // the head): `a^k` multiplies values `k` and `k + tw` only, so writing
    // it to slot `k` right after its two products overwrites no value that
    // is still needed.
    let head = ood_ext_mut(&mut work.ood_mut().head);
    let tail = ood_ext(&buf.data[..cfg.ood_bytes() - n_head * EXT_BYTES]);
    let a = ExtW::from_ext(alpha_pcs);
    let w = |e: &Ext| ExtW::from_ext(e);
    // `a^i` for the randomization and trace-at-zeta values (exponent = position);
    // trace at zeta_next and the quotient chunks reuse them times `a^tw`.
    let (mut s_z, mut s_n, mut s_q) = (ExtW::ZERO, ExtW::ZERO, ExtW::ZERO);
    let mut cur = ExtW::ONE;
    for k in 0..cfg.num_powers() {
        let pk = cur.to_ext_reduced();
        let pw = w(&pk);
        if k < o_tn {
            s_z = s_z + pw * w(&head[k]);
        }
        if k >= o_tl {
            let j = k + tw;
            let v = w(if j < n_head { &head[j] } else { &tail[j - n_head] });
            if k < o_tn {
                s_n = s_n + pw * v;
            } else {
                s_q = s_q + pw * v;
            }
        }
        head[k] = pk;
        cur = cur * a;
    }
    *alpha_shift = alpha_pcs.pow(tw as u64);
    let (s_z, s_q, s_n) = (s_z.to_ext_reduced(), s_q.to_ext_reduced(), s_n.to_ext_reduced());
    *sum_zeta = s_z + *alpha_shift * s_q;
    *sum_next = *alpha_shift * s_n;
    #[cfg(feature = "cu-profile")]
    {
        st.profile[crate::profile::PCS] += t0.saturating_sub(crate::profile::remaining()) as u32;
    }
    st.tree = 0;
    // With no folding rounds the final polynomial follows directly.
    st.phase = if cfg.num_layers() == 0 { Phase::FinalPoly as u32 } else { Phase::FriRoot as u32 };
    Ok(())
}

/// Consumes `input` and performs every verification step it enables.
///
/// Returns the number of bytes consumed (always `input.len()` on success)
/// and whether verification completed. Errors leave `st` marked failed.
pub fn step<H: Hash256>(
    st: &mut VerifierState,
    buf: &mut ItemBuffer,
    input: &[u8],
) -> Result<(usize, StepResult), VerifyError> {
    let r = crate::prof!(st, crate::profile::STEP_TOTAL, step_inner::<H>(st, buf, input));
    if r.is_err() && st.magic == STATE_MAGIC {
        st.phase = Phase::Failed as u32;
    }
    r
}

fn step_inner<H: Hash256>(
    st: &mut VerifierState,
    buf: &mut ItemBuffer,
    input: &[u8],
) -> Result<(usize, StepResult), VerifyError> {
    let cfg = cfg_of(st)?;
    let air = cfg.params.air();
    let mut pos = 0usize;
    // Deferred second half of the out-of-domain step runs first.
    if st.phase == Phase::OodPost as u32 {
        process_ood_post(st, buf, cfg)?;
    }
    loop {
        let need = pump::<H>(st, buf, cfg)?;
        if need == 0 {
            if pos != input.len() {
                return Err(VerifyError::TrailingData);
            }
            return Ok((pos, StepResult::Complete));
        }
        let avail = input.len() - pos;
        if avail == 0 {
            return Ok((pos, StepResult::NeedMoreData));
        }
        if st.phase == Phase::Ood as u32 {
            // No item is pending (`buf.len == 0`): the item buffer holds the tail.
            let have = st.ood_len as usize;
            let head = &mut st.work.ood_mut().head;
            let n = crate::prof!(st, crate::profile::COPY, fill_ood(head, &mut buf.data, have, need, &input[pos..]))?;
            st.ood_len += n as u32;
            pos += n;
            st.offset = st.offset.wrapping_add(n as u32);
            if st.ood_len as usize == need {
                process_ood::<H>(st, buf, cfg, &air)?;
                if pos == input.len() {
                    // Defer the second half to the next call.
                    return Ok((pos, StepResult::NeedMoreData));
                }
                process_ood_post(st, buf, cfg)?;
            }
            continue;
        }
        let have = buf.len as usize;
        if have == 0 && avail >= need && (input[pos..].as_ptr() as usize) % 4 == 0 {
            process_item::<H>(st, cfg, &input[pos..pos + need])?;
            pos += need;
            st.offset = st.offset.wrapping_add(need as u32);
            continue;
        }
        let n = crate::prof!(st, crate::profile::COPY, fill(&mut buf.data, have, need, &input[pos..]))?;
        buf.len += n as u32;
        pos += n;
        st.offset = st.offset.wrapping_add(n as u32);
        if buf.len as usize == need {
            buf.len = 0;
            process_item::<H>(st, cfg, &buf.data[..need])?;
        }
    }
}

/// Whether `st` reached the end of a fully verified proof.
pub fn is_complete(st: &VerifierState) -> bool {
    st.magic == STATE_MAGIC && st.phase == Phase::Done as u32
}

/// What the verifier expects next (used by the prover-side encoder to emit the
/// canonical stream, and by tooling for diagnostics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Header,
    TraceRoot,
    Roots,
    Ood,
    FriRoot { layer: usize },
    FinalPoly,
    /// Leaf row(s) of an input tree for unique query `query` (leaf `index`).
    Leaf { tree: usize, query: usize, index: u32 },
    /// The Merkle sibling at `(level, index)` of `tree`.
    Sibling { tree: usize, level: u32, index: u32 },
    /// The FRI row of `layer` for unique query `query`: the sibling value and salt.
    FriRow { layer: usize, query: usize, index: u32 },
    Done,
}

/// Performs all input-free progress, then reports the next expected item.
/// `buf` is the state's item buffer (it may hold the out-of-domain tail).
pub fn next_request<H: Hash256>(st: &mut VerifierState, buf: &ItemBuffer) -> Result<(Request, usize), VerifyError> {
    let cfg = cfg_of(st)?;
    let need = pump::<H>(st, buf, cfg)?;
    let phase = st.phase().ok_or(VerifyError::BadState)?;
    let q = st.query as usize;
    let req = match phase {
        Phase::Header => Request::Header,
        Phase::TraceRoot => Request::TraceRoot,
        Phase::Roots => Request::Roots,
        Phase::Ood | Phase::OodPost => Request::Ood,
        Phase::FriRoot => Request::FriRoot { layer: st.tree as usize },
        Phase::FinalPoly => Request::FinalPoly,
        Phase::Done => Request::Done,
        Phase::Failed => return Err(VerifyError::AlreadyFailed),
        Phase::Queries => {
            let tree = st.tree as usize;
            match st.qstep {
                x if x == QStep::Leaf as u32 => Request::Leaf { tree, query: q, index: st.work.query().indices[q] },
                x if x == QStep::FriRow as u32 => {
                    Request::FriRow { layer: tree - TREE_FRI0, query: q, index: st.work.query().indices[q] }
                }
                _ => Request::Sibling { tree, level: st.climb_level, index: st.climb_index ^ 1 },
            }
        }
    };
    Ok((req, need))
}

impl crate::state::Session {
    /// A zeroed, uninitialized session on the heap.
    #[cfg(feature = "alloc")]
    pub fn default_boxed() -> alloc::boxed::Box<Self> {
        // SAFETY: every field is an integer or byte array; all-zero is valid.
        unsafe { alloc::boxed::Box::new_zeroed().assume_init() }
    }

    pub fn init(&mut self, config_id: u16, digest: &[u8; 64], context: &[u8; 32]) -> Result<(), VerifyError> {
        init(&mut self.state, &mut self.buf, config_id, digest, context)
    }

    pub fn step<H: Hash256>(&mut self, input: &[u8]) -> Result<(usize, StepResult), VerifyError> {
        step::<H>(&mut self.state, &mut self.buf, input)
    }

    /// See [`next_request`].
    pub fn next_request<H: Hash256>(&mut self) -> Result<(Request, usize), VerifyError> {
        next_request::<H>(&mut self.state, &self.buf)
    }

    /// See [`is_complete`].
    pub fn is_complete(&self) -> bool {
        is_complete(&self.state)
    }
}

#[cfg(test)]
#[path = "unsafe_tests.rs"]
mod unsafe_tests;

#[cfg(kani)]
#[path = "kani_proofs.rs"]
mod kani_proofs;

#[cfg(test)]
mod tests {
    extern crate std;
    use std::boxed::Box;

    use super::*;
    use crate::state::{MAX_ITEM, MAX_OOD_BYTES};
    use stark_protocol::hash::HostSha256;

    /// Every item the verifier can request fits its buffer, in every phase
    /// and query sub-step of both configurations (request sizes depend on
    /// nothing else; `kani_proofs` covers the cursors that pick them).
    #[test]
    fn requests_fit_buffers() {
        for cfg in [&crate::CFG_KEY, &crate::CFG_PREIMAGE] {
            // SAFETY: every field is an integer or a byte array; all-zero is valid.
            let mut st: Box<VerifierState> = unsafe { Box::new_zeroed().assume_init() };
            // SAFETY: as above.
            let buf: Box<ItemBuffer> = unsafe { Box::new_zeroed().assume_init() };
            st.magic = STATE_MAGIC;
            st.config_id = cfg.params.config_id as u32;
            for phase in [Phase::Header, Phase::TraceRoot, Phase::Roots, Phase::Ood, Phase::FriRoot, Phase::FinalPoly] {
                st.phase = phase as u32;
                let need = pump::<HostSha256>(&mut st, &buf, cfg).unwrap();
                assert!(need <= if phase == Phase::Ood { MAX_OOD_BYTES } else { MAX_ITEM }, "{phase:?}");
            }
            st.phase = Phase::Queries as u32;
            st.num_unique = 1;
            for tree in 0..TREE_FRI0 + cfg.num_layers() {
                st.tree = tree as u32;
                st.qstep = if tree < TREE_FRI0 { QStep::Leaf } else { QStep::FriRow } as u32;
                let need = pump::<HostSha256>(&mut st, &buf, cfg).unwrap();
                assert!(need <= MAX_ITEM, "tree {tree}");
            }
        }
    }

    /// `fill` turns an out-of-range copy into `BadState` instead of a panic.
    #[test]
    fn fill_rejects_out_of_range() {
        let mut dst = [0u8; 4];
        assert_eq!(fill(&mut dst, 3, 2, &[1]), Err(VerifyError::BadState));
        assert_eq!(fill(&mut dst, 2, 8, &[1, 2, 3]), Err(VerifyError::BadState));
        assert_eq!(fill(&mut dst, 2, 8, &[1, 2]), Ok(2));
        assert_eq!(dst, [0, 0, 1, 2]);
    }
}

#[cfg(test)]
#[path = "query_tests.rs"]
mod query_tests;
