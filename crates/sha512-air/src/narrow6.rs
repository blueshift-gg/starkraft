//! Six-row narrow layout: six rows per round, 32-bit half-words, 192 columns.
//!
//! Round `t` occupies rows `6t + k`, `k = 0..6`, so the 80 rounds and the
//! final state fit in 481 of 512 rows. The 96 bit columns hold three
//! half-word slots (`S0, S1, S2`, 32 bits each);
//! each word is split over a row pair, low half on the even row and high half
//! on the odd row, and every word-level operation reads the pair as the
//! `(local, next)` window:
//!
//! | rows | `S0` | `S1` | `S2` | window work |
//! |---|---|---|---|---|
//! | `k0, k1` | `a` | `b` | `c` | `Q = Σ0(a) + Maj(a, b, c)` into `k1` |
//! | `k2, k3` | `e` | `f` | `g` | `T = Σ1(e) + Ch(e, f, g)` into `k3` |
//! | `k4, k5` | `W[t-1]` | `W[t-14]` | 0 | schedule `W[t+1]` into the ring |
//!
//! The message ring shifts on `k4 → k5`, so the new word lands in slot 0 as
//! the schedule writes it and the round sums on `k5 → k0` read `W[t]` from
//! slot 1. `Q` and `T` are copied down to `k5`. One packing constraint per
//! slot and limb, on each even row, ties the pair's bits to the limbs (which
//! range-checks them). The final state is on row 480 (`k0` of round 80),
//! where the feed-forward and digest are checked; its carries use the carry
//! columns and the (otherwise free on `k0` rows) `Q`/`T` columns. Later rows
//! are pseudo-rounds with zero inputs. The row-type selectors are zero on the
//! last row, so no window constraint wraps around.

use crate::builder::{BuilderExt, ConstraintBuilder};
use crate::constants::{IV, K};

/// Words are three limbs of 22/21/21 bits (the largest limb sum,
/// `7 * 2^22 + 7 < 2^25`, stays far below `p`).
pub const LIMBS: usize = 3;
pub const LIMB_BITS: [usize; LIMBS] = [22, 21, 21];
pub const LIMB_OFF: [usize; LIMBS] = [0, 22, 43];

/// Splits a word into 22/21/21-bit limbs.
#[inline]
pub const fn limbs3(x: u64) -> [u32; LIMBS] {
    [(x & 0x3f_ffff) as u32, ((x >> 22) & 0x1f_ffff) as u32, ((x >> 43) & 0x1f_ffff) as u32]
}

/// Public inputs: the digest as 24 limbs, then the context as 16 limbs.
pub const NUM_DIGEST_LIMBS: usize = 8 * LIMBS;
pub const NUM_PUBLIC_VALUES: usize = NUM_DIGEST_LIMBS + crate::air::NUM_CONTEXT_LIMBS;

pub const ROWS_PER_ROUND: usize = 6;
pub const HEIGHT: usize = 512;
pub const FINAL_ROW: usize = 80 * ROWS_PER_ROUND;
const HALF: usize = 32;

pub mod cols {
    use super::LIMBS;
    /// Half-word slots.
    pub const S0: usize = 0;
    pub const S1: usize = 32;
    pub const S2: usize = 64;
    /// Carry bits: new `a` (3 per limb) and new `e` (3 per limb) on `k5`;
    /// the schedule (2 per limb) reuses `CA` on `k4`.
    pub const CA: usize = 96;
    pub const CE: usize = CA + 3 * LIMBS;
    pub const WC: usize = CA;
    pub const CARRY_END: usize = CE + 3 * LIMBS;
    pub const ST: usize = CARRY_END;
    pub const R: usize = ST + 8 * LIMBS;
    pub const Q: usize = R + 16 * LIMBS;
    pub const T: usize = Q + LIMBS;
    pub const WIDTH: usize = T + LIMBS;

    pub const fn st(w: usize, k: usize) -> usize {
        ST + LIMBS * w + k
    }
    pub const fn ring(j: usize, k: usize) -> usize {
        R + LIMBS * j + k
    }
    /// Feed-forward carry for word `w`, limb `k` (final row only).
    pub const fn ff(w: usize, k: usize) -> usize {
        let i = LIMBS * w + k;
        if i < CARRY_END - CA { CA + i } else { Q + (i - (CARRY_END - CA)) }
    }
}

pub mod periodic {
    /// Row-type selectors `row % 6 == k` (zero on the last row).
    pub const SEL0: usize = 0;
    /// `k5` of rounds `t < 80`.
    pub const ROUND: usize = 6;
    /// `k4` of rounds `t in 15..79`.
    pub const SCHED: usize = 7;
    /// `k4` of rounds `t in 3..15`.
    pub const PAD: usize = 8;
    pub const PAD_L0: usize = 9;
    pub const PAD_L2: usize = 10;
    pub const FINAL: usize = 11;
    /// Limbs of `K[t]` on `k5`.
    pub const K0: usize = 12;
    pub const COUNT: usize = 15;
}

/// All periodic values of row `row = 6 t + k` (division-free for the verifier).
pub fn periodic_row(t: usize, k: usize, row: usize) -> [u32; periodic::COUNT] {
    use periodic::*;
    let mut v = [0u32; COUNT];
    if row != HEIGHT - 1 {
        v[SEL0 + k] = 1;
    }
    if k == 5 && t < 80 {
        v[ROUND] = 1;
        let kl = limbs3(K[t]);
        v[K0..K0 + LIMBS].copy_from_slice(&kl);
    }
    if k == 4 {
        v[SCHED] = (15..79).contains(&t) as u32;
        v[PAD] = (3..15).contains(&t) as u32;
        v[PAD_L0] = if t == 14 { 0x100 } else { 0 };
        v[PAD_L2] = if t == 3 { 1 << 20 } else { 0 };
    }
    v[FINAL] = (row == FINAL_ROW) as u32;
    v
}

pub fn periodic_value(col: usize, row: usize) -> u32 {
    use periodic::*;
    let (t, k) = (row / ROWS_PER_ROUND, row % ROWS_PER_ROUND);
    let (k4, k5) = (k == 4, k == 5);
    match col {
        c if c < 6 => (k == c && row != HEIGHT - 1) as u32,
        ROUND => (k5 && t < 80) as u32,
        SCHED => (k4 && (15..79).contains(&t)) as u32,
        PAD => (k4 && (3..15).contains(&t)) as u32,
        PAD_L0 => if k4 && t == 14 { 0x100 } else { 0 },
        PAD_L2 => if k4 && t == 3 { 1 << 20 } else { 0 },
        FINAL => (row == FINAL_ROW) as u32,
        c if (K0..K0 + LIMBS).contains(&c) => if k5 && t < 80 { limbs3(K[t])[c - K0] } else { 0 },
        _ => 0,
    }
}

/// Bit `j` (0..64) of the word in `slot`, split over the `(local, next)` pair.
fn bit<B: ConstraintBuilder>(b: &B, slot: usize, j: usize) -> B::Expr {
    if j < HALF { b.local(slot + j) } else { b.next(slot + j - HALF) }
}

fn limb_sum<B: ConstraintBuilder>(b: &B, k: usize, f: impl Fn(usize) -> B::Expr) -> B::Expr {
    let off = LIMB_OFF[k];
    let mut acc = f(off);
    for i in 1..LIMB_BITS[k] {
        acc = acc + b.scale(f(off + i), 1 << i);
    }
    acc
}

fn carry<B: ConstraintBuilder>(b: &B, base: usize, bits: usize, k: usize) -> B::Expr {
    let mut acc = b.local(base + bits * k);
    for i in 1..bits {
        acc = acc + b.scale(b.local(base + bits * k + i), 1 << i);
    }
    acc
}

fn rot3<B: ConstraintBuilder>(b: &B, slot: usize, j: usize, r: [usize; 3]) -> B::Expr {
    b.xor3(bit(b, slot, (j + r[0]) % 64), bit(b, slot, (j + r[1]) % 64), bit(b, slot, (j + r[2]) % 64))
}

fn small_sigma<B: ConstraintBuilder>(b: &B, slot: usize, j: usize, r0: usize, r1: usize, s: usize) -> B::Expr {
    let x = bit(b, slot, (j + r0) % 64);
    let y = bit(b, slot, (j + r1) % 64);
    if j + s < 64 { b.xor3(x, y, bit(b, slot, j + s)) } else { b.xor2(x, y) }
}

/// Differences of the key-derivation layout ([`crate::keyed`]): the trace is
/// taller, so transitions and bit checks are confined to the SHA rows by
/// periodic columns, and the digest (words 0..4 only) goes to private
/// columns instead of public values.
pub struct Keyed<E> {
    /// 1 on SHA transitions (rows `0..511`).
    pub tr: E,
    /// 1 on the SHA rows (`0..512`).
    pub gate: E,
    /// The private digest limbs of words 0..4 on the final row (linear in
    /// that row's cells).
    pub dg: [[E; LIMBS]; 4],
}

pub fn eval<B: ConstraintBuilder>(b: &mut B) {
    eval_impl(b, None)
}

pub fn eval_keyed<B: ConstraintBuilder>(b: &mut B, keyed: Keyed<B::Expr>) {
    eval_impl(b, Some(keyed))
}

fn eval_impl<B: ConstraintBuilder>(b: &mut B, keyed: Option<Keyed<B::Expr>>) {
    use cols::*;
    let iv: [[u32; LIMBS]; 8] = core::array::from_fn(|w| limbs3(IV[w]));
    let sel: [B::Expr; 6] = core::array::from_fn(|k| b.periodic(periodic::SEL0 + k));
    let sum = |ks: &[usize]| ks[1..].iter().fold(sel[ks[0]].clone(), |acc, &k| acc + sel[k].clone());
    let tr = match &keyed {
        Some(k) => k.tr.clone(),
        None => b.is_transition(),
    };

    // 1. Booleanity of bits and carries.
    for i in 0..CARRY_END {
        let mut z = b.is_bool(b.local(i));
        if let Some(k) = &keyed {
            z = k.gate.clone() * z;
        }
        b.assert_zero(z);
    }

    // 2. Packing on each even row: the pair's bits equal the slot's word.
    let even = sum(&[0, 2, 4]);
    let targets: [[Option<usize>; 3]; 3] = [[Some(0), Some(1), Some(2)], [Some(4), Some(5), Some(6)], [None, None, None]];
    for (s, slot) in [S0, S1, S2].into_iter().enumerate() {
        for k in 0..LIMBS {
            let bits = limb_sum(b, k, |j| bit(b, slot, j));
            let mut target = sel[0].clone() * b.local(st(targets[0][s].unwrap(), k))
                + sel[2].clone() * b.local(st(targets[1][s].unwrap(), k));
            match s {
                0 => target = target + sel[4].clone() * b.local(ring(1, k)),
                1 => target = target + sel[4].clone() * b.local(ring(14, k)),
                _ => {}
            }
            let z = even.clone() * bits - target;
            b.assert_zero(z);
        }
    }

    // 3. Q on k0 -> k1 and T on k2 -> k3, written into the odd row.
    for k in 0..LIMBS {
        let s0 = limb_sum(b, k, |j| rot3(b, S0, j, [28, 34, 39]));
        let mj = limb_sum(b, k, |j| {
            let (x, y, z) = (bit(b, S0, j), bit(b, S1, j), bit(b, S2, j));
            let xy = x.clone() * y.clone();
            xy.clone() + z * (x + y - b.scale(xy, 2))
        });
        let z = sel[0].clone() * (b.next(Q + k) - s0 - mj);
        b.assert_zero(z);
        let s1 = limb_sum(b, k, |j| rot3(b, S0, j, [14, 18, 41]));
        let chv = limb_sum(b, k, |j| {
            let (e, f, g) = (bit(b, S0, j), bit(b, S1, j), bit(b, S2, j));
            g.clone() + e * (f - g)
        });
        let z = sel[2].clone() * (b.next(T + k) - s1 - chv);
        b.assert_zero(z);
    }
    // 4. Q and T carried down to k5.
    let q_copy = sum(&[1, 2, 3, 4]);
    let t_copy = sum(&[3, 4]);
    for k in 0..LIMBS {
        let z = q_copy.clone() * (b.next(Q + k) - b.local(Q + k));
        b.assert_zero(z);
        let z = t_copy.clone() * (b.next(T + k) - b.local(T + k));
        b.assert_zero(z);
    }

    // 5. State: copies within a round; shift on k5 -> k0.
    let within = sum(&[0, 1, 2, 3, 4]);
    for k in 0..LIMBS {
        for w in [0usize, 4] {
            let z = within.clone() * (b.next(st(w, k)) - b.local(st(w, k)));
            b.assert_zero(z);
        }
        for (dst, src) in [(1usize, 0usize), (2, 1), (3, 2), (5, 4), (6, 5), (7, 6)] {
            let z = tr.clone()
                * (b.next(st(dst, k)) - b.local(st(dst, k)) - sel[5].clone() * (b.local(st(src, k)) - b.local(st(dst, k))));
            b.assert_zero(z);
        }
    }

    // 6. Round sums on k5 (W[t] is ring slot 1 after the k4 shift).
    let round = b.periodic(periodic::ROUND);
    for k in 0..LIMBS {
        let cin = if k == 0 { b.zero() } else { carry(b, CA, 3, k - 1) };
        let lhs = b.local(st(7, k))
            + b.local(T + k)
            + b.periodic(periodic::K0 + k)
            + b.local(ring(1, k))
            + b.local(Q + k)
            + cin;
        let rhs = b.next(st(0, k)) + b.scale(carry(b, CA, 3, k), 1 << LIMB_BITS[k]);
        let z = round.clone() * (lhs - rhs);
        b.assert_zero(z);
        let cin = if k == 0 { b.zero() } else { carry(b, CE, 3, k - 1) };
        let lhs = b.local(st(3, k))
            + b.local(st(7, k))
            + b.local(T + k)
            + b.periodic(periodic::K0 + k)
            + b.local(ring(1, k))
            + cin;
        let rhs = b.next(st(4, k)) + b.scale(carry(b, CE, 3, k), 1 << LIMB_BITS[k]);
        let z = round.clone() * (lhs - rhs);
        b.assert_zero(z);
    }

    // 7. Message ring: shift on k4 -> k5, copy otherwise.
    let ring_copy = sum(&[0, 1, 2, 3, 5]);
    for k in 0..LIMBS {
        let z = ring_copy.clone() * (b.next(ring(0, k)) - b.local(ring(0, k)));
        b.assert_zero(z);
    }
    for j in 1..16 {
        for k in 0..LIMBS {
            let z = tr.clone()
                * (b.next(ring(j, k)) - b.local(ring(j, k)) - sel[4].clone() * (b.local(ring(j - 1, k)) - b.local(ring(j, k))));
            b.assert_zero(z);
        }
    }

    // 8. Schedule on k4 -> k5: W[t+1] = σ1(W[t-1]) + W[t-6] + σ0(W[t-14]) + W[t-15].
    let sched = b.periodic(periodic::SCHED);
    for k in 0..LIMBS {
        let cin = if k == 0 { b.zero() } else { carry(b, WC, 2, k - 1) };
        let lhs = limb_sum(b, k, |j| small_sigma(b, S0, j, 19, 61, 6))
            + b.local(ring(6, k))
            + limb_sum(b, k, |j| small_sigma(b, S1, j, 1, 8, 7))
            + b.local(ring(15, k))
            + cin;
        let rhs = b.next(ring(0, k)) + b.scale(carry(b, WC, 2, k), 1 << LIMB_BITS[k]);
        let z = sched.clone() * (lhs - rhs);
        b.assert_zero(z);
    }

    // 9. Padding words W[4..16].
    let pad = b.periodic(periodic::PAD);
    for k in 0..LIMBS {
        let mut z = pad.clone() * b.next(ring(0, k));
        if k == 0 {
            z = z - b.periodic(periodic::PAD_L0);
        } else if k == 2 {
            z = z - b.periodic(periodic::PAD_L2);
        }
        b.assert_zero(z);
    }

    // 10. Initial state.
    let first = b.is_first_row();
    for w in 0..8 {
        for k in 0..LIMBS {
            let z = first.clone() * b.add_const(b.local(st(w, k)), crate::neg(iv[w][k]));
            b.assert_zero(z);
        }
    }

    // 11. Feed-forward and digest on the final row.
    let fin = b.periodic(periodic::FINAL);
    if let Some(k) = &keyed {
        // Words 0..4 only; their carries are in CA/CE (bits by step 1).
        for w in 0..4 {
            for kk in 0..LIMBS {
                let cin = if kk == 0 { b.zero() } else { b.local(ff(w, kk - 1)) };
                let lhs = b.add_const(b.local(st(w, kk)) + cin, iv[w][kk]);
                let rhs = k.dg[w][kk].clone() + b.scale(b.local(ff(w, kk)), 1 << LIMB_BITS[kk]);
                let z = fin.clone() * (lhs - rhs);
                b.assert_zero(z);
            }
        }
        return;
    }
    for i in (CARRY_END - CA)..(8 * LIMBS) {
        let c = if i < CARRY_END - CA { CA + i } else { Q + (i - (CARRY_END - CA)) };
        let z = fin.clone() * b.is_bool(b.local(c));
        b.assert_zero(z);
    }
    for w in 0..8 {
        for k in 0..LIMBS {
            let cin = if k == 0 { b.zero() } else { b.local(ff(w, k - 1)) };
            let lhs = b.add_const(b.local(st(w, k)) + cin, iv[w][k]);
            let rhs = b.public(LIMBS * w + k) + b.scale(b.local(ff(w, k)), 1 << LIMB_BITS[k]);
            let z = fin.clone() * (lhs - rhs);
            b.assert_zero(z);
        }
    }
}

#[cfg(any(test, feature = "std"))]
pub mod trace {
    use alloc::vec;

    use super::*;
    use crate::trace::Trace;
    use crate::words::{
        PREIMAGE_LEN, big_sigma0, big_sigma1, ch, maj, message_block, message_schedule, round_states, small_sigma0,
        small_sigma1,
    };

    fn set_half(row: &mut [u32], base: usize, x: u64, hi: bool) {
        let v = if hi { x >> 32 } else { x };
        for i in 0..HALF {
            row[base + i] = ((v >> i) & 1) as u32;
        }
    }

    fn set_limbs(row: &mut [u32], base: usize, x: u64) {
        row[base..base + LIMBS].copy_from_slice(&limbs3(x));
    }

    fn add_carries(ops: &[u64]) -> [u32; LIMBS] {
        let mut out = [0u32; LIMBS];
        let mut cin = 0u64;
        for k in 0..LIMBS {
            let mask = (1u64 << LIMB_BITS[k]) - 1;
            let s: u64 = ops.iter().map(|x| (x >> LIMB_OFF[k]) & mask).sum::<u64>() + cin;
            cin = s >> LIMB_BITS[k];
            out[k] = cin as u32;
        }
        out
    }

    fn set_carry_bits(row: &mut [u32], base: usize, bits: usize, c: [u32; LIMBS]) {
        for k in 0..LIMBS {
            for i in 0..bits {
                row[base + bits * k + i] = (c[k] >> i) & 1;
            }
        }
    }

    fn limb_add(x: u64, y: u64) -> [u32; LIMBS] {
        let (a, b) = (limbs3(x), limbs3(y));
        [a[0] + b[0], a[1] + b[1], a[2] + b[2]]
    }

    pub fn generate(preimage: &[u8; PREIMAGE_LEN]) -> Trace {
        use cols::*;
        let rounds_total = HEIGHT.div_ceil(ROWS_PER_ROUND);
        let mut trace = Trace { width: WIDTH, values: vec![0u32; WIDTH * HEIGHT] };
        let schedule = message_schedule(&message_block(preimage));
        let rounds = round_states(&schedule);
        let mut states = vec![[0u64; 8]; rounds_total];
        states[..=80].copy_from_slice(&rounds);
        for t in 81..rounds_total {
            let [a, b, c, _d, e, f, g, _h] = states[t - 1];
            states[t] = [0, a, b, c, 0, e, f, g];
        }
        let w_at = |i: isize| -> u64 { if (0..80).contains(&i) { schedule[i as usize] } else { 0 } };
        for t in 0..rounds_total {
            let ti = t as isize;
            let [a, b, c, d, e, f, g, h] = states[t];
            let q = limb_add(big_sigma0(a), maj(a, b, c));
            let tt = limb_add(big_sigma1(e), ch(e, f, g));
            for k in 0..ROWS_PER_ROUND {
                let r = ROWS_PER_ROUND * t + k;
                if r >= HEIGHT {
                    break;
                }
                let row = trace.row_mut(r);
                let hi = k % 2 == 1;
                let words = match k / 2 {
                    0 => [a, b, c],
                    1 => [e, f, g],
                    _ => [w_at(ti - 1), w_at(ti - 14), 0],
                };
                for (slot, x) in [S0, S1, S2].into_iter().zip(words) {
                    set_half(row, slot, x, hi);
                }
                for (w, x) in states[t].iter().enumerate() {
                    set_limbs(row, st(w, 0), *x);
                }
                // The ring shifts on k4 -> k5.
                let base = if k == 5 { ti + 1 } else { ti };
                for j in 0..16 {
                    set_limbs(row, ring(j, 0), w_at(base - j as isize));
                }
                if k >= 1 {
                    row[Q..Q + LIMBS].copy_from_slice(&q);
                }
                if k >= 3 {
                    row[T..T + LIMBS].copy_from_slice(&tt);
                }
                if k == 4 && (15..79).contains(&t) {
                    let wc = add_carries(&[small_sigma1(w_at(ti - 1)), w_at(ti - 6), small_sigma0(w_at(ti - 14)), w_at(ti - 15)]);
                    set_carry_bits(row, WC, 2, wc);
                }
                if k == 5 && t < 80 {
                    let (s0, s1, wt) = (big_sigma0(a), big_sigma1(e), schedule[t]);
                    set_carry_bits(row, CA, 3, add_carries(&[h, s1, ch(e, f, g), K[t], wt, s0, maj(a, b, c)]));
                    set_carry_bits(row, CE, 3, add_carries(&[d, h, s1, ch(e, f, g), K[t], wt]));
                }
                if r == FINAL_ROW {
                    for w in 0..8 {
                        let cs = add_carries(&[states[t][w], IV[w]]);
                        for kk in 0..LIMBS {
                            row[ff(w, kk)] = cs[kk];
                        }
                    }
                }
            }
        }
        trace
    }
}
