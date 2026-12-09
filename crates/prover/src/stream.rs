//! Streaming prover: the same proofs as the Plonky3 path, without ever
//! materializing a low-degree extension.
//!
//! Every committed matrix is kept as its `2N` coefficients ("DFT-ready": the
//! committed row of natural index `i` is `Σ_k C_k ω_K^{ik}`, the evaluation at
//! `g ω_K^i` of `P(x) = Σ_k C_k (x / g)^k`). In bit-reversed row order the LDE
//! splits into `B = blowup` contiguous blocks of `2N` rows, block `b` being the
//! coset `g ω_K^{rev(b)} H_{2N}` in bit-reversed order, so each block is one
//! size-`2N` DFT. Blocks are hashed and dropped; only the block roots are kept
//! (queried blocks are recomputed). The batched FRI input is linear in the
//! committed polynomials, so it comes from two combined extension polynomials
//! evaluated block by block, never from the wide trace.
//!
//! The proof is produced by answering the native verifier's requests (the
//! verifier runs alongside and rejects any inconsistency). All randomness is
//! drawn exactly as Plonky3's hiding PCS draws it, so with the same seeds the
//! wire proof is byte-identical to the Plonky3 path.

use std::collections::HashMap;

use p3_commit::PolynomialSpace;
use p3_dft::{Radix2DitParallel, TwoAdicSubgroupDft};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField, batch_multiplicative_inverse};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{AirLayout, StarkGenericConfig};
use p3_util::{log2_strict_usize, reverse_bits_len};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use stark_field::Ext;
use stark_protocol::hash::{HostSha256, hash_leaf, hash_node};
use stark_protocol::transcript::{Challenger, ChallengerState};
use stark_verifier::config::{EXT_BYTES, HEADER_LEN, MAGIC};
use stark_verifier::state::TREE_FRI0;
use stark_verifier::{Request, Session, VerifierConfig, next_request};

use crate::P3Air;
use crate::sha4;
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
use crate::monty;
use crate::progress::{self as pg, H_PHASE, Phase, Work};
use crate::p3_config::{Challenge, Val};

const SALT: usize = stark_protocol::config::SALT_ELEMS;

type Digest32 = [u8; 32];

/// A committed matrix: `2N` DFT-ready coefficient rows of `width` columns.
struct Poly {
    width: usize,
    coeffs: Vec<Val>,
}

/// Shape shared by every committed matrix.
#[derive(Clone, Copy)]
struct Geometry {
    /// `log2(2N)`: rows per block (coefficients per polynomial).
    log_rows: usize,
    /// `log2(blowup)`: number of blocks.
    log_blocks: usize,
}

impl Geometry {
    fn rows(&self) -> usize {
        1 << self.log_rows
    }
    fn blocks(&self) -> usize {
        1 << self.log_blocks
    }
    fn log_lde(&self) -> usize {
        self.log_rows + self.log_blocks
    }
    /// Natural LDE index of bit-reversed row `r`.
    fn natural(&self, r: usize) -> usize {
        reverse_bits_len(r, self.log_lde())
    }
}

/// Rows `b·2N .. (b+1)·2N` of the bit-reversed LDE of `poly` into `out`
/// (`2N · width` values): the coset `g ω_K^{rev(b)} H_{2N}` in bit-reversed
/// order. The coefficients are scaled by the coset shift's powers, then one
/// decimation-in-frequency transform (natural input, bit-reversed output)
/// runs in place on whole rows, sequentially: blocks are the unit of
/// parallelism.
fn eval_block_into(g: Geometry, poly: &Poly, b: usize, out: &mut [Val]) {
    let (w, h) = (poly.width, g.rows());
    assert_eq!(out.len(), h * w);
    let j = reverse_bits_len(b, g.log_blocks);
    let shift = Val::two_adic_generator(g.log_lde()).exp_u64(j as u64);
    if j == 0 {
        out.copy_from_slice(&poly.coeffs);
    } else {
        let mut s = Val::ONE;
        for (dst, src) in out.chunks_exact_mut(w).zip(poly.coeffs.chunks_exact(w)) {
            for (d, &c) in dst.iter_mut().zip(src) {
                *d = c * s;
            }
            s *= shift;
        }
    }
    dif_rows(out, w, g.log_rows);
    pg::add(Work::Lde, h as u32);
}

/// In-place decimation-in-frequency DFT of size `2^log_h` over rows of
/// `width` values: natural-order input, bit-reversed output
/// (`out[u] = Σ_k in[k] ω^{rev(u)·k}`, `ω` the subgroup generator).
fn dif_rows(v: &mut [Val], width: usize, log_h: usize) {
    debug_assert_eq!(v.len(), width << log_h);
    let tw: Vec<Val> = Val::two_adic_generator(log_h).powers().take((1usize << log_h) / 2).collect();
    dif_rec(v, width, log_h, &tw, 1);
}

/// [`dif_rows`] depth first (sub-transforms run in cache once they fit),
/// with Plonky3's packed butterflies; the sub-transform of size `2^log_h`
/// uses every `stride`-th twiddle.
fn dif_rec(v: &mut [Val], width: usize, log_h: usize, tw: &[Val], stride: usize) {
    use p3_dft::{Butterfly, DifButterfly, TwiddleFreeButterfly};
    if log_h == 0 {
        return;
    }
    let half = 1usize << (log_h - 1);
    let (lo, hi) = v.split_at_mut(half * width);
    for (k, (a, b)) in lo.chunks_exact_mut(width).zip(hi.chunks_exact_mut(width)).enumerate() {
        if k == 0 {
            TwiddleFreeButterfly.apply_to_rows(a, b);
        } else {
            DifButterfly(tw[k * stride]).apply_to_rows(a, b);
        }
    }
    dif_rec(lo, width, log_h - 1, tw, 2 * stride);
    dif_rec(hi, width, log_h - 1, tw, 2 * stride);
}

#[cfg(test)]
pub(crate) fn dif_rows_for_tests(v: &mut [Val], width: usize, log_h: usize) {
    dif_rows(v, width, log_h)
}

/// [`eval_block_into`] into a new matrix.
fn eval_block(g: Geometry, poly: &Poly, b: usize) -> RowMajorMatrix<Val> {
    let mut out = Val::zero_vec(g.rows() * poly.width);
    eval_block_into(g, poly, b, &mut out);
    RowMajorMatrix::new(out, poly.width)
}

/// A buffer of secret-derived values (field elements or their Montgomery
/// words), wiped when dropped.
struct Scratch<T: Word>(Vec<T>);

impl<T: Word> Drop for Scratch<T> {
    fn drop(&mut self) {
        zeroize(&mut self.0, T::CLEAR);
    }
}

/// A committed value: a field element or its Montgomery word.
trait Word: Copy {
    /// The value buffers are wiped with.
    const CLEAR: Self;
    /// The hashed word (`to_unique_u32`).
    fn monty(self) -> u32;
}

impl Word for Val {
    const CLEAR: Self = <Val as PrimeCharacteristicRing>::ZERO;
    #[inline(always)]
    fn monty(self) -> u32 {
        self.to_unique_u32()
    }
}

impl Word for u32 {
    const CLEAR: Self = 0;
    #[inline(always)]
    fn monty(self) -> u32 {
        self
    }
}

/// Several polynomials side by side (one DFT for all of them).
fn concat(polys: &[Poly]) -> Poly {
    let width: usize = polys.iter().map(|p| p.width).sum();
    let rows = polys[0].coeffs.len() / polys[0].width;
    let mut coeffs = Vec::with_capacity(rows * width);
    for k in 0..rows {
        for p in polys {
            coeffs.extend_from_slice(&p.coeffs[k * p.width..(k + 1) * p.width]);
        }
    }
    Poly { width, coeffs }
}

fn push_vals(out: &mut Vec<u8>, vals: &[Val]) {
    for v in vals {
        out.extend_from_slice(&v.to_unique_u32().to_le_bytes());
    }
}

fn push_ext(out: &mut Vec<u8>, x: &Challenge) {
    push_vals(out, x.as_basis_coefficients_slice());
}

fn to_p3(e: &Ext) -> Challenge {
    Challenge::from_basis_coefficients_fn(|i| Val::from_u32(e.0[i].as_u32()))
}

/// Rows per parallel task when hashing many small items (per-item tasks
/// and allocations are slow on WebAssembly threads).
const CHUNK: usize = 512;

/// All levels of a Merkle tree, leaves first.
fn tree_levels(leaves: Vec<Digest32>) -> Vec<Vec<Digest32>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = vec![[0u8; 32]; prev.len() / 2];
        next.par_chunks_mut(CHUNK).zip(prev.par_chunks(2 * CHUNK)).for_each(|(out, inp)| {
            out.copy_from_slice(&next_level(inp));
            pg::add(Work::Node, out.len() as u32);
        });
        levels.push(next);
    }
    levels
}

/// Merkle leaves of `rows` rows: leaf `i` is the SHA-256 of the
/// little-endian bytes of the `n_words` words `words(i, out)` appends.
/// Parallel over chunks of rows; four rows per hash on WebAssembly SIMD.
fn hash_rows(rows: usize, n_words: usize, words: impl Fn(usize, &mut Vec<u32>) + Sync) -> Vec<Digest32> {
    let mut leaves = vec![[0u8; 32]; rows];
    leaves.par_chunks_mut(CHUNK).enumerate().for_each(|(ci, out)| {
        let base = ci * CHUNK;
        let mut buf: Vec<u32> = Vec::with_capacity(4 * n_words);
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        if out.len() % 4 == 0 {
            hash_rows_x4::<crate::pow::simd::V>(base, n_words, &words, &mut buf, out);
            pg::add(Work::Leaf, out.len() as u32);
            return;
        }
        let mut bytes: Vec<u8> = Vec::with_capacity(4 * n_words);
        for (i, d) in out.iter_mut().enumerate() {
            buf.clear();
            words(base + i, &mut buf);
            debug_assert_eq!(buf.len(), n_words);
            bytes.clear();
            for w in &buf {
                bytes.extend_from_slice(&w.to_le_bytes());
            }
            *d = hash_leaf::<HostSha256>(&[&bytes]);
        }
        pg::add(Work::Leaf, out.len() as u32);
    });
    leaves
}

/// [`hash_rows`] for `out.len()` (a multiple of 4) rows from `base`, four
/// rows per multi-buffer hash.
#[cfg_attr(not(all(target_arch = "wasm32", target_feature = "simd128")), allow(dead_code))]
fn hash_rows_x4<L: sha4::Lanes4>(base: usize, n_words: usize, words: &impl Fn(usize, &mut Vec<u32>), buf: &mut Vec<u32>, out: &mut [Digest32]) {
    let mut lanes: Vec<[u32; 4]> = Vec::with_capacity(n_words + 16);
    for (q, o) in out.chunks_exact_mut(4).enumerate() {
        buf.clear();
        for l in 0..4 {
            words(base + 4 * q + l, buf);
        }
        debug_assert_eq!(buf.len(), 4 * n_words);
        lanes.clear();
        lanes.extend((0..n_words).map(|t| core::array::from_fn(|l| buf[l * n_words + t].swap_bytes())));
        sha4::pad(&mut lanes, n_words);
        o.copy_from_slice(&sha4::hash_words::<L>(&lanes));
    }
}

/// [`tree_levels`] on the calling thread (inside a parallel block loop).
fn tree_levels_seq(leaves: Vec<Digest32>) -> Vec<Vec<Digest32>> {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let next = next_level(prev);
        pg::add(Work::Node, next.len() as u32);
        levels.push(next);
    }
    levels
}

/// The Merkle level above `prev` (four nodes at a time on WebAssembly SIMD).
fn next_level(prev: &[Digest32]) -> Vec<Digest32> {
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    return next_level_x4::<crate::pow::simd::V>(prev);
    #[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
    prev.chunks_exact(2).map(|p| hash_node::<HostSha256>(&p[0], &p[1])).collect()
}

/// [`next_level`], four nodes per multi-buffer hash.
#[cfg_attr(not(all(target_arch = "wasm32", target_feature = "simd128")), allow(dead_code))]
fn next_level_x4<L: sha4::Lanes4>(prev: &[Digest32]) -> Vec<Digest32> {
    let mut next = Vec::with_capacity(prev.len() / 2);
    let mut quads = prev.chunks_exact(8);
    for q in &mut quads {
        next.extend(sha4::nodes::<L>(core::array::from_fn(|l| (&q[2 * l], &q[2 * l + 1]))));
    }
    next.extend(quads.remainder().chunks_exact(2).map(|p| hash_node::<HostSha256>(&p[0], &p[1])));
    next
}

/// Merkle salts of one input tree's matrices.
enum SaltStream {
    /// Plonky3's own stream, stored (`stored[m]` = rows × SALT values in row
    /// order). Memory-heavy; for byte-identical comparisons in tests.
    Stored(Vec<Vec<Val>>),
    /// Salts derived per row from a secret key:
    /// `SHA-256(key || tree || matrix || row)` mapped uniformly to field
    /// elements. Random access, no storage.
    Prf { key: [u8; 32], tree: u8 },
}

impl SaltStream {
    fn prf_row(key: &[u8; 32], tree: u8, m: usize, row: usize, out: &mut [Val]) {
        let mut ctr = 0u32;
        let mut filled = 0;
        while filled < SALT {
            let d = Sha256::new()
                .chain_update(key)
                .chain_update([tree, m as u8])
                .chain_update((row as u64).to_le_bytes())
                .chain_update(ctr.to_le_bytes())
                .finalize();
            for c in d.chunks_exact(4) {
                let v = u32::from_le_bytes(c.try_into().unwrap()) & 0x7fff_ffff;
                if v < Val::ORDER_U32 && filled < SALT {
                    out[filled] = Val::from_u32(v);
                    filled += 1;
                }
            }
            ctr += 1;
        }
    }

    /// The salts of matrix `m` at four bit-reversed LDE rows (one
    /// multi-buffer hash for the PRF; a lane whose digest has too few
    /// accepted values is redone by [`Self::prf_row`]).
    fn rows4<L: sha4::Lanes4>(&self, mid: &crate::pow::Midstate, m: usize, rows: [usize; 4], out: &mut [[Val; SALT]; 4]) {
        match self {
            Self::Stored(_) => {
                for (o, r) in out.iter_mut().zip(rows) {
                    self.row(m, r, o);
                }
            }
            Self::Prf { key, tree } => {
                // Words 8..16 of `key || tree || m || le64(row) || le32(0)`
                // (46 bytes) and its padding.
                let tail = rows.map(|r| {
                    let mut b = [0u8; 32];
                    b[0] = *tree;
                    b[1] = m as u8;
                    b[2..10].copy_from_slice(&(r as u64).to_le_bytes());
                    b[14] = 0x80;
                    b[24..].copy_from_slice(&(46u64 * 8).to_be_bytes());
                    core::array::from_fn(|i| u32::from_be_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]))
                });
                let d = sha4::keyed_block::<L>(mid, tail);
                for l in 0..4 {
                    let mut filled = 0;
                    for c in d[l].chunks_exact(4) {
                        let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) & 0x7fff_ffff;
                        if v < Val::ORDER_U32 && filled < SALT {
                            out[l][filled] = Val::from_u32(v);
                            filled += 1;
                        }
                    }
                    if filled < SALT {
                        Self::prf_row(key, *tree, m, rows[l], &mut out[l]);
                    }
                }
            }
        }
    }

    /// The PRF key's midstate (unused for stored salts).
    fn midstate(&self) -> crate::pow::Midstate {
        match self {
            Self::Prf { key, .. } => crate::pow::Midstate::new(key),
            Self::Stored(_) => crate::pow::Midstate::new(&[0; 32]),
        }
    }

    /// The salt of matrix `m` at bit-reversed LDE row `row`.
    fn row(&self, m: usize, row: usize, out: &mut [Val; SALT]) {
        match self {
            Self::Stored(s) => out.copy_from_slice(&s[m][row * SALT..(row + 1) * SALT]),
            Self::Prf { key, tree } => Self::prf_row(key, *tree, m, row, out),
        }
    }

    /// Salt derivations counted for `n` rows of `m` matrices.
    fn count(&self, n: usize, m: usize) {
        if let Self::Prf { .. } = self {
            pg::add(Work::Salt, (n * m) as u32);
        }
    }
}

/// Plonky3's salt streams for `keep.len()` matrices drawn in order (only
/// those flagged `true` are kept).
fn stored_salts(rng: &mut StdRng, g: Geometry, keep: &[bool]) -> Vec<Vec<Val>> {
    let n = g.rows() * g.blocks() * SALT;
    keep.iter()
        .map(|&k| {
            let v: Vec<Val> = (0..n).map(|_| rng.random()).collect();
            if k { v } else { Vec::new() }
        })
        .collect()
}

/// An input tree (trace, quotient chunks or randomization polynomial): the matrices,
/// their salts, and the Merkle levels above the blocks.
struct InputTree {
    polys: Vec<Poly>,
    /// All matrices side by side, for one DFT per block.
    wide: Poly,
    salts: SaltStream,
    /// Levels over the block roots (level 0 = block roots).
    top: Vec<Vec<Digest32>>,
}

/// A recomputed block: its rows (all matrices side by side), salts and
/// subtree levels.
struct Block {
    rows: RowMajorMatrix<Val>,
    salts: Vec<Vec<Val>>,
    levels: Vec<Vec<Digest32>>,
}

impl InputTree {
    /// Leaf bytes of row `u`: each matrix's row followed by its salt.
    fn leaf_bytes(&self, blk: &Block, u: usize, out: &mut Vec<u8>) {
        let row = &blk.rows.values[u * self.wide.width..(u + 1) * self.wide.width];
        let mut off = 0;
        for (m, p) in self.polys.iter().enumerate() {
            push_vals(out, &row[off..off + p.width]);
            push_vals(out, &blk.salts[m][u * SALT..(u + 1) * SALT]);
            off += p.width;
        }
    }

    /// Block `b`, recomputed (for queries).
    fn block(&self, g: Geometry, b: usize) -> Block {
        let blk = self.block_of_rows(g, b, eval_block(g, &self.wide, b));
        pg::block_done(b);
        blk
    }

    /// Block `b` holding the given committed rows.
    fn block_of_rows(&self, g: Geometry, b: usize, rows: RowMajorMatrix<Val>) -> Block {
        let mut salts: Vec<Vec<Val>> = self.polys.iter().map(|_| Vec::with_capacity(g.rows() * SALT)).collect();
        let levels = self.hash_block(g, b, &rows.values, Some(&mut salts));
        Block { rows, salts, levels }
    }

    /// Merkle levels of block `b` over its committed `rows` (all matrices
    /// side by side, bit-reversed order), on the calling thread; the salts
    /// are appended to `keep` when given.
    fn hash_block<T: Word>(&self, g: Geometry, b: usize, rows: &[T], keep: Option<&mut Vec<Vec<Val>>>) -> Vec<Vec<Digest32>> {
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        if g.rows() % 4 == 0 {
            return self.hash_block_x4::<crate::pow::simd::V, T>(g, b, rows, keep);
        }
        self.hash_block_scalar(g, b, rows, keep)
    }

    /// [`Self::hash_block`] with four rows per multi-buffer hash (leaves and
    /// salts); `2N` must be a multiple of 4.
    #[cfg_attr(not(all(target_arch = "wasm32", target_feature = "simd128")), allow(dead_code))]
    fn hash_block_x4<L: sha4::Lanes4, T: Word>(&self, g: Geometry, b: usize, rows: &[T], mut keep: Option<&mut Vec<Vec<Val>>>) -> Vec<Vec<Digest32>> {
        let (w, h, nm) = (self.wide.width, g.rows(), self.polys.len());
        assert_eq!(h % 4, 0);
        let n_words = w + SALT * nm;
        let mid = self.salts.midstate();
        let mut words: Vec<[u32; 4]> = Vec::with_capacity(n_words + 16);
        let mut salts = vec![[[Val::ZERO; SALT]; 4]; nm];
        let mut leaves: Vec<Digest32> = Vec::with_capacity(h);
        for u0 in (0..h).step_by(4) {
            let quad = &rows[u0 * w..(u0 + 4) * w];
            let r = core::array::from_fn(|l| b * h + u0 + l);
            for (m, s) in salts.iter_mut().enumerate() {
                self.salts.rows4::<L>(&mid, m, r, s);
            }
            words.clear();
            let mut off = 0;
            for (p, s) in self.polys.iter().zip(&salts) {
                // The leaf's bytes are little-endian `u32`s: big-endian words byte-swapped.
                words.extend((off..off + p.width).map(|c| core::array::from_fn(|l| quad[l * w + c].monty().swap_bytes())));
                words.extend((0..SALT).map(|k| core::array::from_fn(|l| s[l][k].to_unique_u32().swap_bytes())));
                off += p.width;
            }
            sha4::pad(&mut words, n_words);
            leaves.extend(sha4::hash_words::<L>(&words));
            if let Some(k) = keep.as_deref_mut() {
                for (km, s) in k.iter_mut().zip(&salts) {
                    for sl in s {
                        km.extend_from_slice(sl);
                    }
                }
            }
        }
        zeroize(&mut words, [0; 4]);
        self.salts.count(h, nm);
        pg::add(Work::Leaf, h as u32);
        tree_levels_seq(leaves)
    }

    /// [`Self::hash_block`], one row at a time with `sha2`.
    fn hash_block_scalar<T: Word>(&self, g: Geometry, b: usize, rows: &[T], mut keep: Option<&mut Vec<Vec<Val>>>) -> Vec<Vec<Digest32>> {
        let (w, h) = (self.wide.width, g.rows());
        let mut bytes = Vec::with_capacity(4 * (w + SALT * self.polys.len()));
        let mut salt = [Val::ZERO; SALT];
        let leaves: Vec<Digest32> = rows
            .chunks_exact(w)
            .enumerate()
            .map(|(u, row)| {
                bytes.clear();
                let mut off = 0;
                for (m, p) in self.polys.iter().enumerate() {
                    for x in &row[off..off + p.width] {
                        bytes.extend_from_slice(&x.monty().to_le_bytes());
                    }
                    self.salts.row(m, b * h + u, &mut salt);
                    push_vals(&mut bytes, &salt);
                    if let Some(k) = keep.as_deref_mut() {
                        k[m].extend_from_slice(&salt);
                    }
                    off += p.width;
                }
                hash_leaf::<HostSha256>(&[&bytes])
            })
            .collect();
        zeroize(&mut bytes, 0);
        self.salts.count(h, self.polys.len());
        pg::add(Work::Leaf, h as u32);
        tree_levels_seq(leaves)
    }

    fn commit(polys: Vec<Poly>, salts: SaltStream, g: Geometry) -> Self {
        let wide = concat(&polys);
        let mut t = Self { polys, wide, salts, top: Vec::new() };
        let len = g.rows() * t.wide.width;
        // Blocks are the unit of parallelism: each runs on one thread, in a
        // reused buffer.
        #[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
        let roots: Vec<Digest32> = (0..g.blocks())
            .into_par_iter()
            .map_init(
                || Scratch(Val::zero_vec(len)),
                |buf, b| {
                    eval_block_into(g, &t.wide, b, &mut buf.0);
                    let root = t.hash_block(g, b, &buf.0, None).pop().unwrap()[0];
                    pg::block_done(b);
                    root
                },
            )
            .collect();
        // WebAssembly SIMD: the transform on Montgomery words, four lanes at
        // a time (Plonky3 has no packed BabyBear there), hashed as is.
        #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
        let roots: Vec<Digest32> = {
            let words = Scratch(t.wide.coeffs.iter().map(|v| v.to_unique_u32()).collect());
            let tw = monty::twiddles(g.log_rows);
            let gen_lde = Val::two_adic_generator(g.log_lde());
            (0..g.blocks())
                .into_par_iter()
                .map_init(
                    || Scratch(vec![0u32; len]),
                    |buf, b| {
                        let shift = gen_lde.exp_u64(reverse_bits_len(b, g.log_blocks) as u64);
                        monty::coset_dif::<monty::simd::M4>(&words.0, t.wide.width, g.log_rows, shift, &tw, &mut buf.0);
                        pg::add(Work::Lde, g.rows() as u32);
                        let root = t.hash_block(g, b, &buf.0, None).pop().unwrap()[0];
                        pg::block_done(b);
                        root
                    },
                )
                .collect()
        };
        t.top = tree_levels(roots);
        t
    }

    fn root(&self) -> Digest32 {
        self.top.last().unwrap()[0]
    }
}

/// `P(z)` for every column of `poly` (`P(x) = Σ_k C_k (x/g)^k`).
/// Parallel over chunks of rows (field sums are exact, so the order of
/// the partial sums does not matter).
fn eval_at(poly: &Poly, z: Challenge) -> Vec<Challenge> {
    const ROWS: usize = 256;
    let y = z * Val::GENERATOR.inverse();
    let w = poly.width;
    let y_chunk = y.exp_u64(ROWS as u64);
    let starts: Vec<Challenge> = y_chunk.powers().take(poly.coeffs.len().div_ceil(ROWS * w).max(1)).collect();
    poly.coeffs
        .par_chunks(ROWS * w)
        .zip(starts)
        .map(|(rows, mut pw)| {
            let mut out = vec![Challenge::ZERO; w];
            for row in rows.chunks_exact(w) {
                for (o, c) in out.iter_mut().zip(row) {
                    *o += pw * *c;
                }
                pw *= y;
            }
            out
        })
        .reduce(
            || vec![Challenge::ZERO; w],
            |mut a, b| {
                for (x, y) in a.iter_mut().zip(b) {
                    *x += y;
                }
                a
            },
        )
}

/// Coefficients `c` of the interpolant of `evals` over `H_{2N}` -> DFT-ready `c_k g^k`.
fn dft_ready(dft: &Radix2DitParallel<Val>, evals: RowMajorMatrix<Val>) -> (RowMajorMatrix<Val>, Poly) {
    let coeffs = dft.idft_batch(evals);
    let w = coeffs.width();
    let mut ready = coeffs.values.clone();
    let mut gk = Val::ONE;
    for row in ready.chunks_exact_mut(w) {
        for v in row.iter_mut() {
            *v *= gk;
        }
        gk *= Val::GENERATOR;
    }
    (coeffs, Poly { width: w, coeffs: ready })
}

/// Returned by [`prove_inner`] when some proof-of-work has no witness among
/// the `p < 2^31` field elements (probability `exp(-p / 2^bits)`: about
/// `5.5e-4` at 28 bits, 2.4% at 29, 15% at 30); [`prove`] then starts over
/// with fresh randomness.
const NO_WITNESS: &str = "no proof-of-work witness";

/// Below this many bits the CPU search beats an external grinder's round
/// trip (about 40 ms for WebGPU, while 21 bits take ~15 ms on 16 WebAssembly
/// threads), so it is not asked. Both find the smallest witness.
#[cfg(feature = "external-grinder")]
const EXTERNAL_MIN_BITS: usize = 24;

/// Smallest proof-of-work witness after the transcript state `st` (already
/// squeezed): `SHA-256(prefix || w)` must start with `bits` zero bits in the
/// order `sample_bits` reads them.
fn grind(st: &ChallengerState, bits: usize) -> Result<Val, String> {
    if bits == 0 {
        return Ok(Val::ZERO);
    }
    let mask = (1u32 << bits) - 1;
    let prefix = st.prefix;
    pg::set(pg::H_POW_BITS, bits as u32);
    // An accelerator, if one is registered (WebAssembly only); its answer is
    // checked, and the CPU searches when it has none (see `grinder`).
    #[cfg(feature = "external-grinder")]
    if bits >= EXTERNAL_MIN_BITS
        && let Some(found) = crate::grinder::external(&prefix, bits as u32, |w| Val::from_u32(w).to_unique_u32())
    {
        return found.map(Val::from_u32).ok_or_else(|| NO_WITNESS.into());
    }
    // Rounds of `CHUNK` nonces per thread, split into sub-ranges scanned in
    // order: the first sub-range with a witness gives the smallest one.
    const CHUNK: u64 = 1 << 20;
    const SUB: u64 = 1 << 14;
    let mut start = 0u64;
    loop {
        let threads = rayon::current_num_threads() as u64;
        let end = (start + CHUNK * threads).min(Val::ORDER_U32 as u64);
        let hit = (0..(end - start).div_ceil(SUB)).into_par_iter().find_map_first(|k| {
            let (a, b) = (start + k * SUB, (start + (k + 1) * SUB).min(end));
            pg::add(Work::Grind, (b - a) as u32);
            crate::pow::scan(&prefix, mask, a as u32, b as u32, |i| Val::from_u32(i).to_unique_u32())
        });
        if let Some(i) = hit {
            return Ok(Val::from_u32(i));
        }
        start = end;
        if start >= Val::ORDER_U32 as u64 {
            return Err(NO_WITNESS.into());
        }
    }
}

/// The transcript state just before a witness is absorbed: `pre` is applied
/// to a copy of `st`, then one byte is squeezed (Plonky3's `grind`).
fn squeezed(st: &ChallengerState, pre: impl FnOnce(&mut Challenger<'_, HostSha256>)) -> ChallengerState {
    let mut s = *st;
    {
        let mut ch = Challenger::<HostSha256>::new(&mut s);
        pre(&mut ch);
        let _ = ch.sample_byte();
    }
    s
}

/// One binary FRI fold of a bit-reversed codeword over the subgroup:
/// `(lo + hi)/2 + β (lo − hi) / (2x)` with `x = ω^{rev(2m)}`.
fn fold_binary(cw: &[Challenge], beta: Challenge) -> Vec<Challenge> {
    let n = cw.len();
    let log_n = log2_strict_usize(n);
    let half = n / 2;
    let w_inv = Val::two_adic_generator(log_n).inverse();
    let pows: Vec<Val> = w_inv.powers().take(half).collect();
    let inv2 = Val::TWO.inverse();
    (0..half)
        .into_par_iter()
        .map(|m| {
            let (lo, hi) = (cw[2 * m], cw[2 * m + 1]);
            let x_inv = pows[reverse_bits_len(m, log_n - 1)];
            pg::add(Work::Fold, 1);
            (lo + hi) * inv2 + (lo - hi) * beta * (x_inv * inv2)
        })
        .collect()
}

/// A committed FRI layer: the codeword, its salts and Merkle levels.
struct FriLayer {
    log_arity: usize,
    codeword: Vec<Challenge>,
    salts: Vec<Val>,
    levels: Vec<Vec<Digest32>>,
}

fn commit_fri_layer(codeword: Vec<Challenge>, log_arity: usize, rng: &mut StdRng) -> FriLayer {
    let arity = 1 << log_arity;
    let rows = codeword.len() / arity;
    let salts: Vec<Val> = (0..rows * SALT).map(|_| rng.random()).collect();
    let leaves = hash_rows(rows, arity * 4 + SALT, |m, out: &mut Vec<u32>| {
        for x in &codeword[m * arity..(m + 1) * arity] {
            out.extend(x.as_basis_coefficients_slice().iter().map(|v: &Val| v.to_unique_u32()));
        }
        out.extend(salts[m * SALT..(m + 1) * SALT].iter().map(|v| v.to_unique_u32()));
    });
    FriLayer { log_arity, codeword, salts, levels: tree_levels(leaves) }
}

/// Normalizing constants of the quotient-chunk Lagrange selectors (Plonky3's
/// `get_zp_cis`).
fn zp_cis(domains: &[TwoAdicMultiplicativeCoset<Val>]) -> Vec<Val> {
    let prods: Vec<Val> = domains
        .iter()
        .enumerate()
        .map(|(i, d)| {
            domains
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, o)| o.vanishing_poly_at_point(d.first_point()))
                .product()
        })
        .collect();
    batch_multiplicative_inverse(&prods)
}

/// Prover randomness, laid out like `make_config`'s.
pub struct ProverRngs {
    mmcs: StdRng,
    pcs: StdRng,
}

impl ProverRngs {
    /// `Some(seed)` reproduces `make_config(params, Some(seed))`; `None` draws
    /// from the OS (production).
    pub fn new(seed: Option<u64>) -> Self {
        match seed {
            Some(s) => Self { mmcs: StdRng::seed_from_u64(s), pcs: StdRng::seed_from_u64(s ^ 0x5eed) },
            None => Self { mmcs: StdRng::from_rng(&mut rand::rng()), pcs: StdRng::from_rng(&mut rand::rng()) },
        }
    }
}

/// Overwrites secret-derived values with `zero` before the buffer is freed.
fn zeroize<T: Copy>(v: &mut [T], zero: T) {
    for x in v.iter_mut() {
        // SAFETY: `x` is a valid, aligned, exclusive reference.
        unsafe { core::ptr::write_volatile(x, zero) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Overwrites secret-derived field elements before the buffer is freed.
fn wipe(v: &mut [Val]) {
    zeroize(v, Val::ZERO);
}

/// Proves `preimage` (the SHA-512 input / Ed25519 seed) under `cfg`, bound to
/// `context`, with fresh OS randomness for every mask and salt. Returns the
/// statement and the wire proof, already accepted by both the native
/// verifier and the upstream Plonky3 verifier.
pub fn prove(cfg: &'static VerifierConfig, preimage: &[u8; 32], context: &[u8; 32]) -> Result<([u8; 64], Vec<u8>), String> {
    loop {
        match prove_inner(cfg, preimage, context, None, false) {
            Err(e) if e == NO_WITNESS => continue,
            r => return r,
        }
    }
}

/// Deterministic proving for tests and benchmarks only: a 64-bit seed makes
/// every mask and salt brute-forceable, which voids zero knowledge.
/// `plonky3_salts` reproduces Plonky3's Merkle-salt stream exactly (stored in
/// memory), so the proof matches the Plonky3 path byte for byte.
#[doc(hidden)]
pub fn prove_insecure_seeded(
    cfg: &'static VerifierConfig,
    preimage: &[u8; 32],
    context: &[u8; 32],
    seed: u64,
    plonky3_salts: bool,
) -> Result<([u8; 64], Vec<u8>), String> {
    prove_inner(cfg, preimage, context, Some(seed), plonky3_salts)
}

/// Plonky3's hiding guards, which this prover would otherwise skip: at least
/// as many random codewords as the extension degree, several quotient chunks,
/// and masks taller than the values the openings reveal
/// (`N >= 2 (D · points + queries)` with two trace opening points).
fn check_hiding(cfg: &VerifierConfig, n: usize) -> Result<(), String> {
    let p = &cfg.params;
    let need = 2 * (4 * 2 + p.num_queries);
    if p.num_random_codewords < 4 || cfg.chunks() < 2 || n < need {
        return Err(format!("configuration {} does not meet the hiding budget", p.config_id));
    }
    Ok(())
}

fn prove_inner(
    cfg: &'static VerifierConfig,
    preimage: &[u8; 32],
    context: &[u8; 32],
    rng_seed: Option<u64>,
    plonky3_salts: bool,
) -> Result<([u8; 64], Vec<u8>), String> {
    let params = cfg.params;
    let air = params.air();
    let dft = Radix2DitParallel::<Val>::default();
    // `Instant::now` only when timing: it panics on wasm32-unknown-unknown.
    let t0 = std::env::var_os("STREAM_TIMING").map(|_| std::time::Instant::now());
    let lap = |what: &str| {
        if let Some(t0) = t0 {
            eprintln!("  {:>8.1?}  {what}", t0.elapsed());
        }
    };
    let mut rngs = ProverRngs::new(rng_seed);
    // `make_config` clones the input MMCS into the FRI MMCS, reseeding from it.
    let mut fri_rng = StdRng::from_rng(&mut rngs.mmcs);

    let n = air.trace_height();
    let log_n = log2_strict_usize(n);
    check_hiding(cfg, n)?;
    let r = params.num_random_codewords;
    let w = air.width();
    let g = Geometry { log_rows: log_n + 1, log_blocks: params.log_blowup };
    let num_chunks = cfg.chunks();
    pg::start_run();
    pg::set(pg::H_CONFIG, params.config_id as u32);
    pg::set(pg::H_BLOCKS, g.blocks() as u32);
    pg::set(pg::H_ROWS, n as u32);
    pg::set(pg::H_LAYERS, cfg.num_layers() as u32);
    pg::set(pg::H_QUERIES, params.num_queries as u32);
    pg::phase(Phase::Trace, 0);

    // Salt streams for every input matrix, in Plonky3's commit order: the
    // trace, the quotient chunks, then the randomization polynomial.
    let (trace_salts, quot_salts, rand_salts) = if plonky3_salts {
        let mut s = stored_salts(&mut rngs.mmcs, g, &vec![true; 2 + num_chunks]);
        let rand = s.pop().unwrap();
        let quot: Vec<Vec<Val>> = s.drain(1..).collect();
        (SaltStream::Stored(s), SaltStream::Stored(quot), SaltStream::Stored(vec![rand]))
    } else {
        let mut key = [0u8; 32];
        rngs.mmcs.fill(&mut key);
        (SaltStream::Prf { key, tree: 0 }, SaltStream::Prf { key, tree: 1 }, SaltStream::Prf { key, tree: 2 })
    };

    let (statement, public) = sha512_air::trace::statement_for(&air, preimage, context);
    let mut sess: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
    sess.init(params.config_id, &statement, context).map_err(|e| format!("{e:?}"))?;
    let feed = |sess: &mut Session, item: &[u8]| -> Result<(), String> {
        sess.step::<HostSha256>(item).map(|_| ()).map_err(|e| format!("{e:?}"))
    };
    let mut wire = Vec::new();
    let emit = |sess: &mut Session, wire: &mut Vec<u8>, item: Vec<u8>| -> Result<(), String> {
        feed(sess, &item)?;
        wire.extend_from_slice(&item);
        Ok(())
    };

    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&params.config_id.to_le_bytes());
    header.extend_from_slice(&[0, 0]);
    debug_assert_eq!(header.len(), HEADER_LEN);
    emit(&mut sess, &mut wire, header)?;

    // --- Trace: randomized rows (Plonky3's hiding layout), coefficients, commit.
    let trace = sha512_air::trace::generate_trace(&air, preimage);
    let tm = RowMajorMatrix::new(trace.values.iter().map(|&v| Val::from_u32(v)).collect(), trace.width);
    let mut randomized = tm.with_random_cols(w + 2 * r, &mut rngs.pcs);
    randomized.width = w + r;
    let mut tm = tm;
    wipe(&mut tm.values);
    drop(tm);
    let mut trace_u32 = trace;
    for v in trace_u32.values.iter_mut() {
        unsafe { core::ptr::write_volatile(v, 0) };
    }
    pg::clear_blocks();
    pg::phase(Phase::TraceCommit, g.blocks() as u32);
    let (mut trace_coeffs, trace_poly) = dft_ready(&dft, randomized);
    let trace_tree = InputTree::commit(vec![trace_poly], trace_salts, g);
    emit(&mut sess, &mut wire, trace_tree.root().to_vec())?;
    lap("trace committed");
    let alpha = to_p3(&sess.state.alpha_air);

    // --- Quotient over the quotient domain.
    let trace_domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).unwrap();
    let ext_domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n + 1).unwrap();
    let log_q = cfg.shape.log_num_quotient_chunks;
    let quotient_domain = ext_domain.create_disjoint_domain(1 << (log_n + 1 + log_q));
    let qsize = quotient_domain.size();
    let mut padded = trace_coeffs.values.clone();
    padded.resize(qsize * (w + r), Val::ZERO);
    let mut on_q_full = dft.coset_dft_batch(RowMajorMatrix::new(padded, w + r), quotient_domain.shift()).to_row_major_matrix();
    wipe(&mut trace_coeffs.values);
    let mut on_q = RowMajorMatrix::new(on_q_full.values.chunks_exact(w + r).flat_map(|row| row[..w].iter().copied()).collect(), w);
    wipe(&mut on_q_full.values);
    let p3air = P3Air::new(air.clone());
    let layout = AirLayout {
        preprocessed_width: 0,
        main_width: w,
        num_public_values: public.len(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let config = crate::make_config(&params, Some(0));
    let pv: Vec<Val> = public.iter().map(|&v| Val::from_u32(v)).collect();
    // Total in evaluations: `quotient_values` evaluates packed rows.
    pg::phase(Phase::Constraints, qsize.div_ceil(<<Val as Field>::Packing as p3_field::PackedValue>::WIDTH) as u32);
    let qvals = p3_uni_stark::quotient_values::<crate::Config, _, _>(
        config.pcs(),
        &p3air,
        &pv,
        layout,
        trace_domain,
        quotient_domain,
        &on_q,
        None,
        alpha,
    );
    wipe(&mut on_q.values);
    drop(on_q);
    let quotient_flat = RowMajorMatrix::new_col(qvals).flatten_to_base();
    lap("quotient values");
    let sub_evals = quotient_domain.split_evals(num_chunks, quotient_flat);
    let sub_domains = quotient_domain.split_domains(num_chunks);

    // Plonky3's `get_quotient_ldes`: random codewords, then masks
    // `v_H_i · t_i` balanced on the last chunk.
    let cis = zp_cis(&sub_domains);
    let last = num_chunks - 1;
    let last_inv = cis[last].inverse();
    let mul_coeffs: Vec<Val> = (0..last).map(|i| cis[i] * last_inv).collect();
    let randomized: Vec<RowMajorMatrix<Val>> = sub_evals.into_iter().map(|m| m.with_random_cols(r, &mut rngs.pcs)).collect();
    let (h, cw) = (randomized[0].height(), randomized[0].width());
    let mut rand_vals: Vec<Val> =
        (0..(num_chunks - 1) * h * cw).map(|_| rngs.pcs.random()).chain(std::iter::repeat_n(Val::ZERO, h * cw)).collect();
    for j in 0..last {
        for k in 0..h * cw {
            let t = rand_vals[j * h * cw + k] * mul_coeffs[j];
            rand_vals[last * h * cw + k] -= t;
        }
    }
    assert_eq!(2 * h, g.rows());
    let mut quot_polys = Vec::with_capacity(num_chunks);
    for (i, (domain, evals)) in sub_domains.iter().zip(randomized).enumerate() {
        let shift = Val::GENERATOR / domain.shift();
        let mut c = dft.coset_idft_batch(evals, shift.inverse()).values;
        c.resize(2 * h * cw, Val::ZERO);
        let rv = &rand_vals[i * h * cw..(i + 1) * h * cw];
        let p = shift.exp_u64(h as u64);
        for (row, p_i) in Val::GENERATOR.powers().take(h).enumerate() {
            for j in 0..cw {
                let m = p_i * rv[row * cw + j];
                c[row * cw + j] -= m;
                c[(h + row) * cw + j] += p * m;
            }
        }
        quot_polys.push(Poly { width: cw, coeffs: c });
    }
    pg::clear_blocks();
    pg::phase(Phase::QuotientCommit, 2 * g.blocks() as u32);
    let quot_tree = InputTree::commit(quot_polys, quot_salts, g);
    pg::clear_blocks();
    // The randomization polynomial: random values over the doubled trace
    // domain (drawn after the quotient masks), committed in its own tree.
    let rmat = RowMajorMatrix::<Val>::rand(&mut rngs.pcs, g.rows(), r + 4);
    let (_, r_poly) = dft_ready(&dft, rmat);
    let rand_tree = InputTree::commit(vec![r_poly], rand_salts, g);
    let mut roots = quot_tree.root().to_vec();
    roots.extend_from_slice(&rand_tree.root());
    emit(&mut sess, &mut wire, roots)?;
    lap("quotient committed");
    if params.ood_pow_bits > 0 {
        return Err("out-of-domain grinding is not supported".into());
    }
    let zeta = to_p3(&sess.state.zeta);
    let zeta_next = zeta * Val::two_adic_generator(log_n);

    // --- Out-of-domain openings: randomization, trace at zeta and zeta_next, chunks.
    pg::phase(Phase::OutOfDomain, 0);
    let tp = &trace_tree.polys[0];
    let local = eval_at(tp, zeta);
    let next = eval_at(tp, zeta_next);
    let mut ood_vals: Vec<Challenge> = eval_at(&rand_tree.polys[0], zeta);
    ood_vals.extend(local.iter().copied());
    ood_vals.extend(next.iter().copied());
    for p in &quot_tree.polys {
        ood_vals.extend(eval_at(p, zeta));
    }
    let mut ood = Vec::new();
    for v in &ood_vals {
        push_ext(&mut ood, v);
    }
    if params.batch_pow_bits > 0 {
        pg::phase(Phase::BatchGrind, 0);
        let s = squeezed(&sess.state.challenger, |ch| {
            ch.observe(cfg.pcs_seed).unwrap();
            ch.observe_external_and_flush(&[&ood]);
        });
        push_vals(&mut ood, &[grind(&s, params.batch_pow_bits)?]);
    }
    emit(&mut sess, &mut wire, ood)?;
    lap("ood + batch pow");
    let alpha_pcs = to_p3(&sess.state.alpha_pcs);

    // --- Batched FRI input: ro(x) = (S_z − A(x))/(ζ − x) + (S_n − α^tw B(x))/(ζω − x),
    // with α's exponent of each value its position in the out-of-domain block.
    let tw = cfg.trace_w();
    let (o_tl, o_tn, o_q, p_q) = (cfg.ood_trace_local(), cfg.ood_trace_next(), cfg.ood_quot(), cfg.pow_quot());
    let pows: Vec<Challenge> = alpha_pcs.powers().take(ood_vals.len()).collect();
    let alpha_tw = alpha_pcs.exp_u64(tw as u64);
    debug_assert_eq!(pows[p_q] * alpha_tw, pows[o_q]);
    let s_z: Challenge = (0..o_tn).chain(o_q..ood_vals.len()).map(|i| pows[i] * ood_vals[i]).sum();
    let s_n: Challenge = (0..tw).map(|i| pows[o_tn + i] * ood_vals[o_tn + i]).sum::<Challenge>();
    // Combined DFT-ready coefficients (extension values as 4 base columns each).
    let combine = |polys: &[(&Poly, usize)]| -> Poly {
        let mut out = Val::zero_vec(g.rows() * 4);
        for k in 0..g.rows() {
            let mut acc = Challenge::ZERO;
            for &(p, first_power) in polys {
                for (j, &c) in p.coeffs[k * p.width..(k + 1) * p.width].iter().enumerate() {
                    acc += pows[first_power + j] * c;
                }
            }
            out[4 * k..4 * k + 4].copy_from_slice(acc.as_basis_coefficients_slice());
        }
        Poly { width: 4, coeffs: out }
    };
    let mut all: Vec<(&Poly, usize)> = vec![(&rand_tree.polys[0], 0), (tp, o_tl)];
    let mut off = o_q;
    for p in &quot_tree.polys {
        all.push((p, off));
        off += p.width;
    }
    let a_poly = combine(&all);
    // B uses α^(o_tn + i) = α^tw · α^(o_tl + i); the factor is applied below.
    let b_poly = combine(&[(tp, o_tl)]);
    let log_lde = g.log_lde();
    let wk = Val::two_adic_generator(log_lde);
    pg::clear_blocks();
    pg::phase(Phase::FriInput, g.blocks() as u32);
    let codeword: Vec<Challenge> = (0..g.blocks())
        .into_par_iter()
        .flat_map_iter(|b| {
            let av = Scratch(eval_block(g, &a_poly, b).values);
            let bv = Scratch(eval_block(g, &b_poly, b).values);
            let xs: Vec<Val> = (0..g.rows()).map(|u| Val::GENERATOR * wk.exp_u64(g.natural(b * g.rows() + u) as u64)).collect();
            let mut den: Vec<Challenge> = Vec::with_capacity(2 * g.rows());
            for &x in &xs {
                den.push(zeta - x);
                den.push(zeta_next - x);
            }
            let inv = batch_multiplicative_inverse(&den);
            let out = (0..g.rows())
                .map(|u| {
                    let a = Challenge::from_basis_coefficients_slice(&av.0[4 * u..4 * u + 4]).unwrap();
                    let bt = Challenge::from_basis_coefficients_slice(&bv.0[4 * u..4 * u + 4]).unwrap();
                    (s_z - a) * inv[2 * u] + (s_n - alpha_tw * bt) * inv[2 * u + 1]
                })
                .collect::<Vec<_>>();
            pg::block_done(b);
            out
        })
        .collect();

    // --- FRI commit phase.
    lap("fri input codeword");
    let mut layers: Vec<FriLayer> = Vec::new();
    let mut cw = codeword;
    pg::phase(Phase::FriFold, cfg.num_layers() as u32);
    for layer in 0..cfg.num_layers() {
        pg::set(pg::H_LAYER, layer as u32);
        pg::set(H_PHASE, Phase::FriFold as u32);
        let la = cfg.log_arity(layer);
        let l = commit_fri_layer(cw, la, &mut fri_rng);
        let root = l.levels.last().unwrap()[0];
        let mut item = root.to_vec();
        if params.commit_pow_bits > 0 {
            let s = squeezed(&sess.state.challenger, |ch| {
                if layer == 0 {
                    ch.observe(cfg.fri_seed).unwrap();
                }
                ch.observe(&root).unwrap();
            });
            pg::set(H_PHASE, Phase::FriGrind as u32);
            push_vals(&mut item, &[grind(&s, params.commit_pow_bits)?]);
        }
        emit(&mut sess, &mut wire, item)?;
        let mut beta = to_p3(&sess.state.betas[layer]);
        let mut next = fold_binary(&l.codeword, beta);
        for _ in 1..la {
            beta = beta.square();
            next = fold_binary(&next, beta);
        }
        layers.push(l);
        cw = next;
        pg::step();
    }
    // Final polynomial: coefficients over the (unshifted) subgroup.
    lap("fri layers");
    let lf = cw.len();
    let natural: Vec<Val> = (0..lf).flat_map(|i| cw[reverse_bits_len(i, log2_strict_usize(lf))].as_basis_coefficients_slice().to_vec()).collect();
    let coeffs = dft.idft_batch(RowMajorMatrix::new(natural, 4));
    let flen = params.final_poly_len();
    if coeffs.values[flen * 4..].iter().any(|v| !v.is_zero()) {
        return Err("final codeword exceeds the final polynomial degree".into());
    }
    let mut item = Vec::new();
    push_vals(&mut item, &coeffs.values[..flen * 4]);
    if params.query_pow_bits > 0 {
        pg::phase(Phase::QueryGrind, 0);
        let poly_bytes = item.clone();
        let s = squeezed(&sess.state.challenger, |ch| {
            if cfg.num_layers() == 0 {
                ch.observe(cfg.fri_seed).unwrap();
            }
            ch.observe_external_and_flush(&[&poly_bytes]);
        });
        push_vals(&mut item, &[grind(&s, params.query_pow_bits)?]);
    }
    debug_assert_eq!(item.len(), flen * EXT_BYTES + if params.query_pow_bits > 0 { 4 } else { 0 });
    emit(&mut sess, &mut wire, item)?;

    // --- Queries, answered from recomputed blocks and the FRI layers.
    lap("final poly + query pow");
    pg::clear_blocks();
    pg::phase(Phase::Queries, 0);
    let mut cache: HashMap<(usize, usize), Block> = HashMap::new();
    // Indexed by tree id (`TREE_RAND`, `TREE_TRACE`, `TREE_QUOT`).
    let trees = [&rand_tree, &trace_tree, &quot_tree];
    fn get<'c>(cache: &'c mut HashMap<(usize, usize), Block>, trees: [&InputTree; 3], g: Geometry, tree: usize, b: usize) -> &'c Block {
        cache.entry((tree, b)).or_insert_with(|| trees[tree].block(g, b))
    }
    // The queried blocks of the input trees, recomputed in parallel up front
    // (the indices are known once the final polynomial is absorbed).
    {
        let st = &sess.state;
        let idx = &st.work.query().indices[..(st.num_unique as usize).min(stark_verifier::state::MAX_QUERIES)];
        let mut need: Vec<(usize, usize)> =
            (0..trees.len()).flat_map(|t| idx.iter().map(move |&i| (t, i as usize >> g.log_rows))).filter(|&(_, b)| b < g.blocks()).collect();
        need.sort_unstable();
        need.dedup();
        cache.extend(need.into_par_iter().map(|(t, b)| ((t, b), trees[t].block(g, b))).collect::<Vec<_>>());
    }
    loop {
        let (req, need) = next_request::<HostSha256>(&mut sess.state, &sess.buf).map_err(|e| format!("{e:?}"))?;
        let mut item = Vec::with_capacity(need);
        match req {
            Request::Done => break,
            Request::Leaf { tree, index, .. } => {
                let (b, u) = (index as usize >> g.log_rows, index as usize & (g.rows() - 1));
                let blk = get(&mut cache, trees, g, tree, b);
                trees[tree].leaf_bytes(blk, u, &mut item);
            }
            Request::Sibling { tree, level, index } => {
                let (level, index) = (level as usize, index as usize);
                let d = if tree < TREE_FRI0 {
                    if level < g.log_rows {
                        let b = index >> (g.log_rows - level);
                        get(&mut cache, trees, g, tree, b).levels[level][index & ((1 << (g.log_rows - level)) - 1)]
                    } else {
                        trees[tree].top[level - g.log_rows][index]
                    }
                } else {
                    layers[tree - TREE_FRI0].levels[level][index]
                };
                item.extend_from_slice(&d);
            }
            Request::FriRow { layer, index, .. } => {
                let l = &layers[layer];
                let idx = index as usize >> cfg.fri_shift(layer);
                let (row, pos) = (idx >> l.log_arity, idx & ((1 << l.log_arity) - 1));
                let arity = 1 << l.log_arity;
                for k in 0..arity {
                    if k != pos {
                        push_ext(&mut item, &l.codeword[row * arity + k]);
                    }
                }
                push_vals(&mut item, &l.salts[row * SALT..(row + 1) * SALT]);
            }
            other => return Err(format!("unexpected request {other:?}")),
        }
        if item.len() != need {
            return Err(format!("{req:?}: produced {} bytes, verifier expects {need}", item.len()));
        }
        emit(&mut sess, &mut wire, item)?;
    }
    lap("queries");
    if !sess.is_complete() {
        return Err("verification incomplete".into());
    }
    pg::phase(Phase::UpstreamCheck, 0);
    // Independent check: the unmodified upstream Plonky3 verifier must accept
    // the same proof (decoded from the wire).
    crate::decode::verify_upstream(cfg, &wire, &statement, context).map_err(|e| format!("upstream Plonky3 verifier rejected the proof: {e}"))?;
    lap("upstream check");
    pg::phase(Phase::Done, 0);
    let mut trace_tree = trace_tree;
    for p in trace_tree.polys.iter_mut() {
        wipe(&mut p.coeffs);
    }
    wipe(&mut trace_tree.wide.coeffs);
    for blk in cache.values_mut() {
        wipe(&mut blk.rows.values);
    }
    Ok((statement, wire))
}

#[cfg(feature = "fault-injection")]
#[path = "faults.rs"]
pub mod faults;

#[cfg(test)]
mod tests {
    use super::*;

    /// The volatile wipe overwrites every element (Miri: `scripts/miri.sh`).
    #[test]
    fn wipe_zeroes_every_element() {
        let mut v: Vec<Val> = (1..=37u32).map(Val::from_u32).collect();
        wipe(&mut v);
        assert!(v.iter().all(|x| *x == Val::ZERO));
        wipe(&mut []);
    }

    /// A block is the bit-reversed coset DFT of the DFT-ready coefficients
    /// (Plonky3's `coset_dft_batch`, reordered).
    #[test]
    fn eval_block_is_bit_reversed_coset_dft() {
        let dft = Radix2DitParallel::<Val>::default();
        for (log_rows, log_blocks, width) in [(1, 2, 3), (4, 3, 5), (6, 2, 1), (9, 1, 7)] {
            let g = Geometry { log_rows, log_blocks };
            let coeffs: Vec<Val> = (0..g.rows() * width).map(|i| Val::from_u32((i as u32).wrapping_mul(2654435761) % Val::ORDER_U32)).collect();
            let poly = Poly { width, coeffs };
            for b in 0..g.blocks() {
                let j = reverse_bits_len(b, g.log_blocks);
                let shift = Val::two_adic_generator(g.log_lde()).exp_u64(j as u64);
                let nat = dft.coset_dft_batch(RowMajorMatrix::new(poly.coeffs.clone(), width), shift).to_row_major_matrix();
                let got = eval_block(g, &poly, b);
                for u in 0..g.rows() {
                    let t = reverse_bits_len(u, g.log_rows);
                    assert_eq!(got.values[u * width..(u + 1) * width], nat.values[t * width..(t + 1) * width]);
                }
            }
        }
    }

    /// The multi-buffer block hashing (portable lanes) matches `sha2`'s, for
    /// PRF and stored salts, one and several matrices.
    #[test]
    fn hash_block_x4_matches_scalar() {
        let g = Geometry { log_rows: 4, log_blocks: 2 };
        let poly = |w: usize, k: u32| Poly { width: w, coeffs: (0..g.rows() as u32 * w as u32).map(|i| Val::from_u32(i.wrapping_mul(k) % Val::ORDER_U32)).collect() };
        let mut rng = StdRng::seed_from_u64(5);
        for nm in [1usize, 3] {
            let polys: Vec<Poly> = (0..nm).map(|m| poly(3 + 2 * m, 77 + m as u32)).collect();
            let keep = vec![true; nm];
            for salts in [SaltStream::Prf { key: [7; 32], tree: 1 }, SaltStream::Stored(stored_salts(&mut rng, g, &keep))] {
                let wide = concat(&polys);
                let t = InputTree { polys: polys.iter().map(|p| Poly { width: p.width, coeffs: p.coeffs.clone() }).collect(), wide, salts, top: Vec::new() };
                for b in 0..g.blocks() {
                    let rows = eval_block(g, &t.wide, b);
                    let (mut k1, mut k2) = (vec![Vec::new(); nm], vec![Vec::new(); nm]);
                    let a = t.hash_block_scalar(g, b, &rows.values, Some(&mut k1));
                    let c = t.hash_block_x4::<sha4::P4, Val>(g, b, &rows.values, Some(&mut k2));
                    assert_eq!(a, c);
                    assert_eq!(k1, k2);
                    // Montgomery words hash as their field elements.
                    let words: Vec<u32> = rows.values.iter().map(|v| v.to_unique_u32()).collect();
                    assert_eq!(t.hash_block_x4::<sha4::P4, u32>(g, b, &words, None), a);
                    assert_eq!(t.hash_block_scalar(g, b, &words, None), a);
                    assert_eq!(next_level_x4::<sha4::P4>(&a[0]), a[1]);
                }
            }
        }
    }

    /// Salts of rows whose PRF digest has fewer than `SALT` accepted values
    /// (a second hash): the multi-buffer path redoes them like `prf_row`.
    #[test]
    fn prf_rows4_matches_prf_row() {
        let s = SaltStream::Prf { key: [3; 32], tree: 2 };
        let mid = s.midstate();
        // Rows that need a second hash exist among the first few thousand.
        let mut seen_retry = false;
        for r0 in (0..20000).step_by(4) {
            let mut got = [[Val::ZERO; SALT]; 4];
            s.rows4::<sha4::P4>(&mid, 5, core::array::from_fn(|l| r0 + l), &mut got);
            for l in 0..4 {
                let mut want = [Val::ZERO; SALT];
                s.row(5, r0 + l, &mut want);
                assert_eq!(got[l], want);
                let d = Sha256::new().chain_update([3u8; 32]).chain_update([2u8, 5]).chain_update(((r0 + l) as u64).to_le_bytes()).chain_update(0u32.to_le_bytes()).finalize();
                seen_retry |= d.chunks_exact(4).filter(|c| (u32::from_le_bytes((*c).try_into().unwrap()) & 0x7fff_ffff) < Val::ORDER_U32).count() < SALT;
            }
        }
        assert!(seen_retry);
    }

    /// The chunked Merkle helpers (and their multi-buffer variants) hash
    /// like the plain definitions, including partial chunks.
    #[test]
    fn hash_rows_and_levels_match_definitions() {
        let word = |i: usize, k: usize| (i * 31 + k * 7) as u32 ^ 0x9e37_79b9;
        for (rows, n) in [(1usize, 3usize), (4, 1), (CHUNK + 4, 9), (3 * CHUNK, 36), (2 * CHUNK + 6, 5)] {
            let leaves = hash_rows(rows, n, |i, out| out.extend((0..n).map(|k| word(i, k))));
            for (i, d) in leaves.iter().enumerate() {
                let bytes: Vec<u8> = (0..n).flat_map(|k| word(i, k).to_le_bytes()).collect();
                assert_eq!(*d, hash_leaf::<HostSha256>(&[&bytes]));
            }
            let mut out = vec![[0u8; 32]; rows - rows % 4];
            let mut buf = Vec::new();
            hash_rows_x4::<sha4::P4>(0, n, &|i, o: &mut Vec<u32>| o.extend((0..n).map(|k| word(i, k))), &mut buf, &mut out);
            assert_eq!(out[..], leaves[..out.len()]);
        }
        for n in [1usize, 2, 8, 2 * CHUNK, 8 * CHUNK] {
            let leaves: Vec<Digest32> = (0..n).map(|i| hash_leaf::<HostSha256>(&[&(i as u64).to_le_bytes()])).collect();
            let levels = tree_levels(leaves.clone());
            let mut want = vec![leaves];
            while want.last().unwrap().len() > 1 {
                let next = want.last().unwrap().chunks_exact(2).map(|p| hash_node::<HostSha256>(&p[0], &p[1])).collect();
                want.push(next);
            }
            assert_eq!(levels, want);
        }
    }

    /// The zeroed session the prover drives is a valid, uninitialized one.
    #[test]
    fn zeroed_session() {
        let mut sess: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
        assert!(!sess.is_complete());
        sess.init(34, &[0; 64], &[0; 32]).unwrap();
        assert_eq!(next_request::<HostSha256>(&mut sess.state, &sess.buf), Ok((Request::Header, HEADER_LEN)));
    }

    /// An external grinder's contract (`grinder::monty`, `grinder::pow_ok`)
    /// matches the CPU search: same smallest witness.
    #[cfg(feature = "external-grinder")]
    #[test]
    fn grinder_contract_matches_cpu_grind() {
        use crate::grinder::{P, monty, pow_ok};
        for k in 0..4u8 {
            let mut st = ChallengerState::new();
            st.prefix = core::array::from_fn(|i| (i as u8).wrapping_mul(k + 3) ^ k);
            for bits in [6, 11] {
                let w = grind(&st, bits).unwrap().as_canonical_u32();
                assert_eq!(Some(w), (0..P).find(|&i| pow_ok(&st.prefix, bits as u32, monty(i))));
            }
        }
    }
}
