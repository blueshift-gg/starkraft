//! In-circuit Ed25519 public-key derivation: `A = clamp(h[0..32]) · B`, with
//! `h` the SHA-512 digest computed by the rows above.
//!
//! **Field arithmetic.** Elements of `F_q`, `q = 2^255 - 19`, are 32
//! little-endian 8-bit limbs (value `< 2^256`, not canonical). One
//! multiplication `c ≡ a·b − d (mod 2q)` is checked limb-wise with the folded
//! convolution `u_k = Σ_{i+j=k} a_i b_j + 38 Σ_{i+j=k+32} a_i b_j`
//! (`2^256 ≡ 38 mod 2q`) and a cyclic signed carry chain
//!
//! ```text
//! u_k − d_k − c_k + carry_{k−1} = 256 · carry_k,   carry_{−1} := 38 · carry_31.
//! ```
//!
//! Telescoping gives `a·b − d − c = carry_31 · (2^256 − 38) = 2q · carry_31`.
//! `c` limbs are four base-4 digits each and carries eleven base-4 digits
//! offset by `2^21`; every digit column is range-checked by
//! `x(x−1)(x−2)(x−3) = 0` on every row. Register limbs are below 256 (packed
//! digits or the constant identity), table and public limbs are bytes (the
//! verifier builds public values from bytes), so every operand limb is
//! bounded by the [`PROGRAM`] coefficients; [`LIMB_EQUATION_BOUND`] (checked
//! at compile time, ≈ 0.65 p) bounds every limb equation below `p` (the
//! constraint code itself reaches 0.533 p, see the `analysis::bounds` test), so
//! each holds over the integers. Changing `PROGRAM`, the digit counts or the
//! table width must keep that assertion.
//!
//! **Scalar multiplication.** `a = 8 a'` with `a' = (h >> 3) mod 2^251 + 2^251`
//! (the clamp), computed as a six-lane comb over the constant bases
//! `2^(42 t) · 8B`: 42 iterations of `acc ← 2 acc + T[d_j]` where
//! `d_j = Σ_t a'_{42 t + j} 2^t` and `T` is the 64-entry table in
//! [`comb_table`]. One iteration is 16 multiplications on five registers
//! (extended twisted Edwards coordinates; doubling `dbl-2008-hwcd`, mixed
//! addition `add-2008-hwcd-3` with the table point at `Z = 1/2`), the last two
//! of which compute `2(x_P Z − X)` and `2(y_P Z − Y)`; after the final
//! iteration both must be zero, binding the accumulator to the public key
//! `(x_P, y_P)`. A multiplication may overwrite one of its own operands (the
//! product is written on the next row), so five registers suffice.
//!
//! **Rows.** Multiplication `m` of an iteration occupies rows `2m` (even:
//! carries 0..21) and `2m + 1` (odd: `c` digits and carries 21..32), so an
//! iteration is 32 rows and the constraints are periodic with period 32.

pub mod affine;
pub mod comb_table;

use crate::builder::{BuilderExt, ConstraintBuilder};

/// Limbs per field element.
pub const NL: usize = 32;
/// Registers.
pub const SLOTS: usize = 5;
pub const C_DIGITS: usize = 4;
pub const CARRY_DIGITS: usize = 11;
pub const CARRY_OFF: u32 = 1 << 21;
/// Carries stored on the even row of a multiplication.
pub const EVEN_CARRIES: usize = 21;
pub const MULS: usize = 16;
pub const PERIOD: usize = 2 * MULS;
pub const ITERS: usize = 42;
pub const LANES: usize = 6;
pub const HALF_BITS: usize = 21;
/// First row of the scalar multiplication.
pub const START: usize = 512;
/// Row of the SHA-512 final state (digest hand-off).
pub const HANDOFF: usize = 480;

/// One multiplication `c = a · b − d` of the iteration program. Coefficients
/// apply to the five registers; `b_sel` adds the selected table coordinate.
#[derive(Clone, Copy, Debug)]
pub struct MulSpec {
    pub a: [i8; SLOTS],
    pub a_xp: i8,
    pub a_yp: i8,
    pub b: [i8; SLOTS],
    /// Table coordinate added to `b`: 0 = `(y − x)/2`, 1 = `(y + x)/2`, 2 = `d x y`.
    pub b_sel: Option<u8>,
    pub d: [i8; SLOTS],
    pub write: Option<u8>,
}

const Z: [i8; SLOTS] = [0; SLOTS];

const fn m(a: [i8; SLOTS], b: [i8; SLOTS], w: u8) -> MulSpec {
    MulSpec { a, a_xp: 0, a_yp: 0, b, b_sel: None, d: Z, write: Some(w) }
}

const fn sel(a: [i8; SLOTS], c: u8, w: u8) -> MulSpec {
    MulSpec { a, a_xp: 0, a_yp: 0, b: Z, b_sel: Some(c), d: Z, write: Some(w) }
}

// Doubling inputs: X = s1, Y = s0, Z = s2. After m0..m3:
// s3 = (X+Y)^2, s1 = A = X^2, s0 = B = Y^2, s2 = C = 2 Z^2.
const DE: [i8; SLOTS] = [-1, -1, 0, 1, 0]; // E = (X+Y)^2 - A - B   in [-510, 255]
const DF: [i8; SLOTS] = [1, -1, -1, 0, 0]; // F = B - A - C         in [-510, 255]
const DG: [i8; SLOTS] = [1, -1, 0, 0, 0]; // G = B - A             in [-255, 255]
const DH: [i8; SLOTS] = [-1, -1, 0, 0, 0]; // H = -A - B           in [-510, 0]
// Addition inputs: X = s4, Y = s1, Z = s2, T = s3. After m8..m10:
// s3 = C, s0 = A, s4 = B (and D = Z since the table point has Z = 1/2).
const AE: [i8; SLOTS] = [-1, 0, 0, 0, 1]; // E = B - A   in [-255, 255]
const AH: [i8; SLOTS] = [1, 0, 0, 0, 1]; // H = B + A   in [0, 510]
const AF: [i8; SLOTS] = [0, 0, 1, -1, 0]; // F = Z - C   in [-255, 255]
const AG: [i8; SLOTS] = [0, 0, 1, 1, 0]; // G = Z + C   in [0, 510]

/// The iteration program (largest product of input limbs: `510²`).
pub const PROGRAM: [MulSpec; MULS] = [
    // Doubling (X = s1, Y = s0, Z = s2) -> X = s4, Y = s1, Z = s2, T = s3.
    m([1, 1, 0, 0, 0], [1, 1, 0, 0, 0], 3),
    m([0, 1, 0, 0, 0], [0, 1, 0, 0, 0], 1),
    m([1, 0, 0, 0, 0], [1, 0, 0, 0, 0], 0),
    m([0, 0, 2, 0, 0], [0, 0, 1, 0, 0], 2),
    m(DE, DF, 4),
    m(DE, DH, 3),
    m(DF, DG, 2),
    m(DG, DH, 1),
    // Addition of the table point -> X = s1, Y = s0, Z = s2.
    sel([0, 0, 0, 1, 0], 2, 3),
    sel([0, 1, 0, 0, -1], 0, 0),
    sel([0, 1, 0, 0, 1], 1, 4),
    m(AE, AF, 1),
    m(AG, AH, 0),
    m(AF, AG, 2),
    // Public-key checks: 2 x_P Z - 2 X and 2 y_P Z - 2 Y.
    MulSpec { a: Z, a_xp: 2, a_yp: 0, b: [0, 0, 1, 0, 0], b_sel: None, d: [0, 2, 0, 0, 0], write: None },
    MulSpec { a: Z, a_xp: 0, a_yp: 2, b: [0, 0, 1, 0, 0], b_sel: None, d: [2, 0, 0, 0, 0], write: None },
];

const fn max_abs(coef: &[i8; SLOTS], public: i8, table: bool) -> i64 {
    let mut s = 0i64;
    let mut i = 0;
    while i < SLOTS {
        s += (coef[i] as i64).abs() * 255;
        i += 1;
    }
    s + (public as i64).abs() * 255 + if table { 255 } else { 0 }
}

/// Largest `|Σ a b + 38 Σ a b − d| + |c| + |256 carry| + |38 carry_31|` over
/// [`PROGRAM`]: operand limbs bounded from the coefficients, 32 products per
/// position (31 of them may be folded with 38), carries in `[−2^21, 2^21)`.
pub const LIMB_EQUATION_BOUND: i64 = {
    let mut worst = 0i64;
    let mut m = 0;
    while m < MULS {
        let s = &PROGRAM[m];
        let a = max_abs(&s.a, if s.a_xp.abs() > s.a_yp.abs() { s.a_xp } else { s.a_yp }, false);
        let b = max_abs(&s.b, 0, s.b_sel.is_some());
        let d = max_abs(&s.d, 0, false);
        let u = (1 + 38 * 31) * a * b + d;
        if u > worst {
            worst = u;
        }
        m += 1;
    }
    let carry = 1i64 << 21;
    worst + 255 + 256 * carry + 38 * carry
};
const _: () = assert!(LIMB_EQUATION_BOUND < crate::P as i64, "limb equations could wrap mod p");
const _: () = assert!(CARRY_OFF as i64 == 1 << (2 * CARRY_DIGITS - 1), "carry digits and offset disagree");

/// Accumulator registers at the start of an iteration.
pub const REG_X: usize = 1;
pub const REG_Y: usize = 0;
pub const REG_Z: usize = 2;

/// Column layout. The SHA-512 rows use columns `0..192`; of these, `0..114`
/// hold bits on every SHA row, so they double as digit columns here.
pub mod cols {
    pub const SHA_WIDTH: usize = 192;
    pub const SHA_BITS: usize = 114;
    /// Digit columns: `[0, 114) ∪ [192, 327)`.
    pub const NDIG: usize = 249;
    pub const DIG_HI: usize = SHA_WIDTH;
    pub const SLOT_HI: usize = DIG_HI + (NDIG - SHA_BITS);
    /// Register limbs: `[114, 192) ∪ [327, 409)`.
    pub const CUR: usize = SLOT_HI + (32 * super::SLOTS - (SHA_WIDTH - SHA_BITS));
    pub const PEN: usize = CUR + super::LANES;
    pub const BITS: usize = PEN + super::LANES;
    pub const OH0: usize = BITS + super::LANES;
    pub const OH1: usize = OH0 + 4;
    pub const OH01: usize = OH1 + 4;
    pub const OH2C: usize = OH01 + 16;
    pub const WIDTH: usize = OH2C + 12;

    pub const fn digit(i: usize) -> usize {
        if i < SHA_BITS { i } else { DIG_HI + i - SHA_BITS }
    }
    pub const fn slot(s: usize, i: usize) -> usize {
        let j = 32 * s + i;
        if j < SHA_WIDTH - SHA_BITS { SHA_BITS + j } else { SLOT_HI + j - (SHA_WIDTH - SHA_BITS) }
    }
    /// Even row: digit `j` of carry `k < 21`.
    pub const fn carry_even(k: usize, j: usize) -> usize {
        digit(11 * k + j)
    }
    /// Odd row: digit `j` of limb `k` of `c`.
    pub const fn c_digit(k: usize, j: usize) -> usize {
        digit(4 * k + j)
    }
    /// Odd row: digit `j` of carry `k >= 21`.
    pub const fn carry_odd(k: usize, j: usize) -> usize {
        digit(128 + 11 * (k - 21) + j)
    }

    /// Hand-off row only: bit `j` (0..64) of digest word `w` (0..4), in
    /// columns no constraint reads on that row (digit columns, whose range
    /// check bits pass, then registers, scalar bits and one-hot columns,
    /// whose constraints are confined to the scalar-multiplication rows).
    pub const fn dbit(w: usize, j: usize) -> usize {
        let i = 64 * w + j;
        let n0 = SLOT_HI - DIG_HI; // 135 digit columns
        let n1 = CUR - SLOT_HI; // 82 register columns
        if i < n0 {
            DIG_HI + i
        } else if i < n0 + n1 {
            SLOT_HI + (i - n0)
        } else {
            BITS + (i - n0 - n1)
        }
    }
    const _: () = assert!(dbit(3, 63) < WIDTH, "digest bits do not fit the hand-off row");
}

/// Periodic column indices relative to the scalar-multiplication base.
pub mod periodic {
    use super::SLOTS;
    pub const A: usize = 0;
    pub const A_XP: usize = A + SLOTS;
    pub const A_YP: usize = A_XP + 1;
    pub const B: usize = A_YP + 1;
    pub const D: usize = B + SLOTS;
    /// 1 on the even row of every multiplication.
    pub const MU: usize = D + SLOTS;
    /// 1 on the odd row of a multiplication writing register `s`.
    pub const W: usize = MU + 1;
    /// 1 on the even row of the multiplication using table coordinate `c`.
    pub const GAMMA: usize = W + SLOTS;
    /// 1 on every scalar-multiplication row except the last trace row.
    pub const TAU: usize = GAMMA + 3;
    /// Transitions inside an iteration / between iterations.
    pub const INNER: usize = TAU + 1;
    pub const BOUND: usize = INNER + 1;
    /// Single rows: register initialization, lane swap, lane exhaustion, final checks.
    pub const L_START: usize = BOUND + 1;
    pub const L_SWAP: usize = L_START + 1;
    pub const L_END: usize = L_SWAP + 1;
    pub const L_CHECK: usize = L_END + 1;
    pub const COUNT: usize = L_CHECK + 1;
}

/// Rows of the single-row markers.
pub const ROW_SWAP: usize = START + PERIOD * (ITERS / 2) - 1;
pub const ROW_END: usize = START + PERIOD * ITERS;
pub const ROW_CHECK_X: usize = START + PERIOD * (ITERS - 1) + 2 * 14 + 1;
pub const ROW_CHECK_Y: usize = ROW_CHECK_X + 2;

/// Rows on which a single-row (marker) column is 1, or `None` for a
/// period-32 column masked to the scalar-multiplication rows.
pub fn marker_rows(col: usize) -> Option<&'static [usize]> {
    use periodic::*;
    match col {
        L_START => Some(&[START]),
        L_SWAP => Some(&[ROW_SWAP]),
        L_END => Some(&[ROW_END]),
        L_CHECK => Some(&[ROW_CHECK_X, ROW_CHECK_Y]),
        _ => None,
    }
}

fn field(v: i32) -> u32 {
    if v >= 0 { v as u32 } else { crate::neg((-v) as u32) }
}

/// Value of the period-32 pattern of a masked column at phase `ph`.
pub fn pattern(col: usize, ph: usize) -> u32 {
    use periodic::*;
    let (mi, even) = (ph / 2, ph % 2 == 0);
    let spec = &PROGRAM[mi];
    match col {
        c if (A..A + SLOTS).contains(&c) => if even { field(spec.a[c - A] as i32) } else { 0 },
        A_XP => if even { field(spec.a_xp as i32) } else { 0 },
        A_YP => if even { field(spec.a_yp as i32) } else { 0 },
        c if (B..B + SLOTS).contains(&c) => if even { field(spec.b[c - B] as i32) } else { 0 },
        c if (D..D + SLOTS).contains(&c) => if even { field(spec.d[c - D] as i32) } else { 0 },
        MU => even as u32,
        c if (W..W + SLOTS).contains(&c) => (!even && spec.write == Some((c - W) as u8)) as u32,
        c if (GAMMA..GAMMA + 3).contains(&c) => (even && spec.b_sel == Some((c - GAMMA) as u8)) as u32,
        TAU => 1,
        INNER => (ph != PERIOD - 1) as u32,
        BOUND => (ph == PERIOD - 1) as u32,
        _ => 0,
    }
}

/// Value of periodic column `col` at `row` of a trace of `height` rows.
pub fn periodic_value(col: usize, row: usize, height: usize) -> u32 {
    use periodic::*;
    match col {
        L_START => (row == START) as u32,
        L_SWAP => (row == ROW_SWAP) as u32,
        L_END => (row == ROW_END) as u32,
        L_CHECK => (row == ROW_CHECK_X || row == ROW_CHECK_Y) as u32,
        _ => {
            if row >= START && row + 1 < height {
                pattern(col, row % PERIOD)
            } else {
                0
            }
        }
    }
}

/// `Σ_s coef_s · register_s[i]` for the coefficient columns starting at `base`.
fn lin<B: ConstraintBuilder>(b: &B, pb: usize, base: usize, i: usize) -> B::Expr {
    let mut acc = b.periodic(pb + base) * b.local(cols::slot(0, i));
    for s in 1..SLOTS {
        acc = acc + b.periodic(pb + base + s) * b.local(cols::slot(s, i));
    }
    acc
}

/// Limb `i` of the selected table coordinate:
/// `Σ_{c,w} oh2c_{c,w} Σ_v oh01_v COMB[v + 16 w][c][i]`.
fn table_limb<B: ConstraintBuilder>(b: &B, i: usize) -> B::Expr {
    const U: [usize; 16] = {
        let mut u = [0; 16];
        let mut v = 0;
        while v < 16 {
            u[v] = cols::OH01 + v;
            v += 1;
        }
        u
    };
    const V: [usize; 12] = {
        let mut x = [0; 12];
        let mut j = 0;
        while j < 12 {
            x[j] = cols::OH2C + j;
            j += 1;
        }
        x
    };
    // oh2c index `4 c + w` selects coordinate c of entries `v + 16 w`.
    b.bilinear_local(&U, &V, |v, cw| comb_table::COMB[v + 16 * (cw % 4)][cw / 4][i] as u32)
}

/// The multiplication constraints (even rows):
/// `u_k − d_k = μ (c_k + 256 carry_k − carry_{k−1})`.
#[inline(never)]
fn eval_mul<B: ConstraintBuilder>(b: &mut B, pb: usize, pub_xp: usize, pub_yp: usize) {
    use cols::*;
    let (axp, ayp) = (b.periodic(pb + periodic::A_XP), b.periodic(pb + periodic::A_YP));
    let av: [B::Expr; NL] = core::array::from_fn(|i| {
        lin(b, pb, periodic::A, i) + axp.clone() * b.public(pub_xp + i) + ayp.clone() * b.public(pub_yp + i)
    });
    let bv: [B::Expr; NL] = core::array::from_fn(|i| lin(b, pb, periodic::B, i) + table_limb(b, i));
    let mu = b.periodic(pb + periodic::MU);
    let carry = |b: &B, k: usize| -> B::Expr {
        let x = if k < EVEN_CARRIES {
            pack4(b, false, CARRY_DIGITS, |j| carry_even(k, j))
        } else {
            pack4(b, true, CARRY_DIGITS, |j| carry_odd(k, j))
        };
        x - b.constant(CARRY_OFF)
    };
    // r_k = −d_k − μ (c_k + 256 carry_k − carry_{k−1}), carry_{−1} = 38 carry_31.
    let mut prev = b.scale(carry(b, NL - 1), 38);
    let r = |b: &B, k: usize| {
        let c = pack4(b, true, C_DIGITS, |j| c_digit(k, j));
        let cur = carry(b, k);
        let e = b.zero() - lin(b, pb, periodic::D, k) - mu.clone() * (c + b.scale(cur.clone(), 256) - prev.clone());
        prev = cur;
        e
    };
    b.assert_folded_conv(&av, &bv, r, 38);
}

fn pack4<B: ConstraintBuilder>(b: &B, next: bool, n: usize, col: impl Fn(usize) -> usize) -> B::Expr {
    let mut terms = [(0usize, 0u32); CARRY_DIGITS];
    for (j, t) in terms[..n].iter_mut().enumerate() {
        *t = (col(j), 1 << (2 * j));
    }
    if next { b.lin_next(&terms[..n]) } else { b.lin_local(&terms[..n]) }
}

/// Constraints of the scalar multiplication. `pb` is the index of the first
/// periodic column, `pub_xp`/`pub_yp` the first public limb of `x_P`/`y_P`.
pub fn eval<B: ConstraintBuilder>(b: &mut B, pb: usize, pub_xp: usize, pub_yp: usize) {
    use cols::*;
    let per = |b: &B, i: usize| b.periodic(pb + i);

    // 1. Digits: every digit column is in {0, 1, 2, 3} on every row.
    for i in 0..NDIG {
        // x(x−1)(x−2)(x−3) = y(y + 2) with y = x² − 3x.
        let x = b.local(digit(i));
        let y = b.square(x.clone()) - b.scale(x, 3);
        let z = y.clone() * b.add_const(y, 2);
        b.assert_zero(z);
    }

    // 2. Scalar bits and their one-hot encodings.
    let tau = per(b, periodic::TAU);
    let bit = |b: &B, t: usize| b.local(BITS + t);
    for t in 0..LANES {
        let z = tau.clone() * b.is_bool(bit(b, t));
        b.assert_zero(z);
    }
    let pair = |b: &B, v: usize, t0: usize| -> B::Expr {
        let f0 = if v & 1 == 1 { bit(b, t0) } else { b.one() - bit(b, t0) };
        let f1 = if v & 2 == 2 { bit(b, t0 + 1) } else { b.one() - bit(b, t0 + 1) };
        f0 * f1
    };
    for (base, t0) in [(OH0, 0usize), (OH1, 2)] {
        for v in 0..4 {
            let z = tau.clone() * (b.local(base + v) - pair(b, v, t0));
            b.assert_zero(z);
        }
    }
    for v in 0..16 {
        let z = tau.clone() * (b.local(OH01 + v) - b.local(OH0 + v % 4) * b.local(OH1 + v / 4));
        b.assert_zero(z);
    }
    // The high two bits' one-hot, times the coordinate selector (degree 4
    // with `tau`, which frees these columns on the hand-off row).
    for c in 0..3 {
        for w in 0..4 {
            let z = tau.clone() * (b.local(OH2C + 4 * c + w) - per(b, periodic::GAMMA + c) * pair(b, w, 4));
            b.assert_zero(z);
        }
    }

    // 3. Scalar lanes: copied inside an iteration; at the boundary the top
    // bit is shifted out (`CUR' = 2 CUR − 2^21 b`), and after 21 iterations
    // the exhausted high half is replaced by the low half.
    let inner = per(b, periodic::INNER);
    let bound = per(b, periodic::BOUND);
    let swap = per(b, periodic::L_SWAP);
    let end = per(b, periodic::L_END);
    for t in 0..LANES {
        for col in [CUR + t, PEN + t, BITS + t] {
            let z = inner.clone() * (b.next(col) - b.local(col));
            b.assert_zero(z);
        }
        let shifted = b.scale(b.local(CUR + t), 2) - b.scale(bit(b, t), 1 << HALF_BITS);
        let z = bound.clone() * (b.next(CUR + t) - shifted.clone()) + swap.clone() * (shifted.clone() - b.local(PEN + t));
        b.assert_zero(z);
        let z = swap.clone() * shifted;
        b.assert_zero(z);
        let z = bound.clone() * (b.next(PEN + t) - b.local(PEN + t)) + swap.clone() * b.local(PEN + t);
        b.assert_zero(z);
        let z = end.clone() * b.local(CUR + t);
        b.assert_zero(z);
    }

    // 4. Registers: copied, or overwritten with the product on the odd row
    // of the multiplication that writes them.
    let w: [B::Expr; SLOTS] = core::array::from_fn(|s| per(b, periodic::W + s));
    for i in 0..NL {
        let c = pack4(b, false, C_DIGITS, |j| c_digit(i, j));
        for s in 0..SLOTS {
            let z = tau.clone() * (b.next(slot(s, i)) - b.local(slot(s, i))) - w[s].clone() * (c.clone() - b.local(slot(s, i)));
            b.assert_zero(z);
        }
    }

    // 5. The multiplication on the even row.
    eval_mul(b, pb, pub_xp, pub_yp);

    // 6. Initial accumulator: the identity (X, Y, Z) = (0, 1, 1).
    let start = per(b, periodic::L_START);
    b.assert_gated(start, |g| {
        for i in 0..NL {
            let one = (i == 0) as u32;
            let z = g.local(slot(REG_X, i));
            g.assert_zero(z);
            let z = g.add_const(g.local(slot(REG_Y, i)), crate::neg(one));
            g.assert_zero(z);
            let z = g.add_const(g.local(slot(REG_Z, i)), crate::neg(one));
            g.assert_zero(z);
        }
    });

    // 7. After the last iteration both public-key checks are zero: the digits
    // are in {0..3}, so their (small) sum vanishes only if all of them do.
    let check = per(b, periodic::L_CHECK);
    let mut terms = [(0usize, 1u32); NL * C_DIGITS];
    for (idx, t) in terms.iter_mut().enumerate() {
        t.0 = c_digit(idx / C_DIGITS, idx % C_DIGITS);
    }
    let z = check * b.lin_local(&terms);
    b.assert_zero(z);
}

/// Clamped scalar `a' = a / 8` bits (252 bits, bit 251 set) from the digest.
pub fn scalar_bits(digest: &[u8; 64]) -> [bool; 252] {
    core::array::from_fn(|i| if i == 251 { true } else { let n = i + 3; digest[n / 8] >> (n % 8) & 1 == 1 })
}

/// Initial lane registers: `(hi_t, lo_t)` for lane `t`.
pub fn lanes(bits: &[bool; 252]) -> [(u32, u32); LANES] {
    core::array::from_fn(|t| {
        let half = |off: usize| (0..HALF_BITS).map(|u| (bits[42 * t + off + u] as u32) << u).sum::<u32>();
        (half(HALF_BITS), half(0))
    })
}

/// Index of digest bit `n` (little-endian over bytes `h[0..32]`) as
/// `(word, bit-in-word)` of the big-endian 64-bit SHA-512 output words.
pub const fn digest_bit_pos(n: usize) -> (usize, usize) {
    let byte = n / 8;
    (byte / 8, 8 * (7 - byte % 8) + n % 8)
}

#[cfg(any(test, feature = "std"))]
pub mod trace;
