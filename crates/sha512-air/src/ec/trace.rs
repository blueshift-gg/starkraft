//! Witness generation for the scalar multiplication.

use super::*;
use crate::trace::Trace;

type Limbs = [i64; NL];

/// Witness of one multiplication `c ≡ a·b − d (mod 2q)`, `c < 2q`.
pub struct MulWitness {
    pub c: [u8; NL],
    pub carries: [i64; NL],
}

/// One carry pass over `v`: limbs to `[0, 256)`, returns the top carry.
/// Arithmetic shifts and masks only (floor division by 256).
#[inline(always)]
fn propagate(v: &mut Limbs) -> i64 {
    let mut carry = 0i64;
    for l in v.iter_mut() {
        let t = *l + carry;
        *l = t & 255;
        carry = t >> 8;
    }
    carry
}

/// Computes the witness with a fixed sequence of operations: no branch,
/// loop bound or memory index depends on the (secret-derived) operands.
pub fn mul_witness(a: &Limbs, b: &Limbs, d: &Limbs) -> MulWitness {
    let mut t = [0i64; 2 * NL];
    for i in 0..NL {
        for j in 0..NL {
            t[i + j] += a[i] * b[j];
        }
    }
    let x: Limbs = core::array::from_fn(|k| t[k] + 38 * t[k + NL] - d[k]);
    // value(x) = c + m (2^256 − 38). Four carry passes, each folding the top
    // carry back with 2^256 ≡ 38: the first carry is large, the second and
    // third are in {−1, 0, 1}, and after a non-zero one the low limb cannot
    // over- or underflow again, so the fourth is always zero.
    let mut c = x;
    let mut m = 0i64;
    for _ in 0..4 {
        let top = propagate(&mut c);
        m += top;
        c[0] += 38 * top;
    }
    assert_eq!(propagate(&mut c), 0);
    // c < 2^256; subtract 2q = 2^256 − 38 when c >= 2q, i.e. when c + 38
    // carries out of 256 bits (then c − 2q is c + 38 without that carry).
    let mut s = c;
    s[0] += 38;
    let ge = propagate(&mut s);
    let mask = -ge;
    for k in 0..NL {
        c[k] = (s[k] & mask) | (c[k] & !mask);
    }
    m += ge;
    let mut carries = [0i64; NL];
    let mut prev = 38 * m;
    for k in 0..NL {
        let v = x[k] - c[k] + prev;
        debug_assert_eq!(v & 255, 0);
        carries[k] = v >> 8;
        prev = carries[k];
    }
    // Invariants of the construction (data-independent outcome).
    assert_eq!(carries[NL - 1], m);
    let in_range = carries.iter().fold(true, |ok, &cy| ok & (cy >= -(CARRY_OFF as i64)) & (cy < CARRY_OFF as i64));
    assert!(in_range, "carry out of range");
    MulWitness { c: core::array::from_fn(|k| c[k] as u8), carries }
}

fn limbs(v: &[u8; NL]) -> Limbs {
    core::array::from_fn(|i| v[i] as i64)
}

fn lin(coef: &[i8; SLOTS], regs: &[[u8; NL]; SLOTS]) -> Limbs {
    core::array::from_fn(|i| (0..SLOTS).map(|s| coef[s] as i64 * regs[s][i] as i64).sum())
}

/// Digit of the table index used in iteration `it` (zero past the last).
fn table_index(bits: &[bool; 252], it: usize) -> usize {
    if it >= ITERS {
        return 0;
    }
    let j = ITERS - 1 - it;
    (0..LANES).map(|t| (bits[42 * t + j] as usize) << t).sum()
}

fn operands(spec: &MulSpec, regs: &[[u8; NL]; SLOTS], idx: usize, xp: &[u8; NL], yp: &[u8; NL]) -> (Limbs, Limbs, Limbs) {
    let mut a = lin(&spec.a, regs);
    for i in 0..NL {
        a[i] += spec.a_xp as i64 * xp[i] as i64 + spec.a_yp as i64 * yp[i] as i64;
    }
    let mut b = lin(&spec.b, regs);
    if let Some(c) = spec.b_sel {
        // The index is a digit of the secret scalar: read every entry and
        // select with a mask, so memory access does not depend on it.
        let mut sel = [0i64; NL];
        for (e, entry) in comb_table::COMB.iter().enumerate() {
            let mask = -(((e ^ idx) == 0) as i64);
            for i in 0..NL {
                sel[i] |= entry[c as usize][i] as i64 & mask;
            }
        }
        for i in 0..NL {
            b[i] += core::hint::black_box(sel[i]);
        }
    }
    (a, b, lin(&spec.d, regs))
}

/// `x mod q` in canonical little-endian bytes for `x < 2^256`: two masked
/// conditional subtractions of `q`, no data-dependent branch.
fn canonical(x: &[u8; NL]) -> [u8; NL] {
    let q: [i64; NL] = core::array::from_fn(|i| match i {
        0 => 0xed,
        31 => 0x7f,
        _ => 0xff,
    });
    let mut v: Limbs = limbs(x);
    for _ in 0..2 {
        let mut d: Limbs = core::array::from_fn(|i| v[i] - q[i]);
        // The top carry is −1 (all ones: keep v) exactly when v < q.
        let keep = propagate(&mut d);
        for i in 0..NL {
            v[i] = (v[i] & keep) | (d[i] & !keep);
        }
    }
    core::array::from_fn(|i| v[i] as u8)
}

fn fmul(a: &[u8; NL], b: &[u8; NL]) -> [u8; NL] {
    mul_witness(&limbs(a), &limbs(b), &[0; NL]).c
}

fn finv(a: &[u8; NL]) -> [u8; NL] {
    // a^(q − 2), q − 2 = 2^255 − 21.
    let mut e: [u8; NL] = [0xff; NL];
    e[0] = 0xeb;
    e[31] = 0x7f;
    let mut r = [0u8; NL];
    r[0] = 1;
    for bit in (0..255).rev() {
        r = fmul(&r, &r);
        if e[bit / 8] >> (bit % 8) & 1 == 1 {
            r = fmul(&r, a);
        }
    }
    r
}

/// Runs the comb over all iterations, calling `f(iteration, mul, regs, index)`
/// before each multiplication. Returns the final registers.
fn run(bits: &[bool; 252], iters: usize, xp: &[u8; NL], yp: &[u8; NL], mut f: impl FnMut(usize, usize, &[[u8; NL]; SLOTS], usize, &MulWitness)) -> [[u8; NL]; SLOTS] {
    let mut regs = [[0u8; NL]; SLOTS];
    regs[REG_Y][0] = 1;
    regs[REG_Z][0] = 1;
    for it in 0..iters {
        let idx = table_index(bits, it);
        for (mi, spec) in PROGRAM.iter().enumerate() {
            let (a, b, d) = operands(spec, &regs, idx, xp, yp);
            let w = mul_witness(&a, &b, &d);
            f(it, mi, &regs, idx, &w);
            if let Some(dst) = spec.write {
                regs[dst as usize] = w.c;
            }
        }
    }
    regs
}

/// The affine public key `(x, y)` (canonical little-endian) derived from a
/// SHA-512 digest, computed with the circuit's own arithmetic.
pub fn public_key(digest: &[u8; 64]) -> ([u8; NL], [u8; NL]) {
    let bits = scalar_bits(digest);
    let zero = [0u8; NL];
    let regs = run(&bits, ITERS, &zero, &zero, |_, _, _, _, _| {});
    let zi = finv(&regs[REG_Z]);
    (canonical(&fmul(&regs[REG_X], &zi)), canonical(&fmul(&regs[REG_Y], &zi)))
}

fn set_digits(row: &mut [u32], col: impl Fn(usize) -> usize, v: u32, n: usize) {
    for j in 0..n {
        row[col(j)] = (v >> (2 * j)) & 3;
    }
}

/// Fills the scalar-multiplication rows `START..height` and the lane
/// registers on the hand-off rows `HANDOFF..START`.
pub fn fill(trace: &mut Trace, digest: &[u8; 64], xp: &[u8; NL], yp: &[u8; NL]) {
    use cols::*;
    let height = trace.height();
    let bits = scalar_bits(digest);
    let lane = lanes(&bits);
    for r in HANDOFF..START {
        let row = trace.row_mut(r);
        for t in 0..LANES {
            row[CUR + t] = lane[t].0;
            row[PEN + t] = lane[t].1;
        }
    }
    let iters = (height - START).div_ceil(PERIOD);
    let mut cur: [u32; LANES] = core::array::from_fn(|t| lane[t].0);
    let mut pen: [u32; LANES] = core::array::from_fn(|t| lane[t].1);
    run(&bits, iters, xp, yp, |it, mi, regs, idx, w| {
        if mi == 0 && it > 0 {
            for t in 0..LANES {
                let top = cur[t] >> (HALF_BITS - 1);
                cur[t] = 2 * cur[t] - (top << HALF_BITS);
                if it == ITERS / 2 {
                    debug_assert_eq!(cur[t], 0);
                    cur[t] = pen[t];
                    pen[t] = 0;
                }
            }
        }
        let spec = &PROGRAM[mi];
        let base = START + PERIOD * it + 2 * mi;
        for (r, odd) in [(base, false), (base + 1, true)] {
            if r >= height {
                continue;
            }
            let row = trace.row_mut(r);
            for s in 0..SLOTS {
                for i in 0..NL {
                    row[slot(s, i)] = regs[s][i] as u32;
                }
            }
            for t in 0..LANES {
                row[CUR + t] = cur[t];
                row[PEN + t] = pen[t];
                row[BITS + t] = (idx >> t) as u32 & 1;
            }
            let oh = |v: usize| -> [u32; 4] { core::array::from_fn(|x| (x == v) as u32) };
            let (o0, o1, o2) = (oh(idx & 3), oh((idx >> 2) & 3), oh(idx >> 4));
            for v in 0..4 {
                row[OH0 + v] = o0[v];
                row[OH1 + v] = o1[v];
                row[OH2 + v] = o2[v];
            }
            for v in 0..16 {
                row[OH01 + v] = o0[v % 4] * o1[v / 4];
            }
            for c in 0..3 {
                for x in 0..4 {
                    row[OH2C + 4 * c + x] = if !odd && spec.b_sel == Some(c as u8) { o2[x] } else { 0 };
                }
            }
            let cv = |k: usize| (w.carries[k] + CARRY_OFF as i64) as u32;
            if odd {
                for k in 0..NL {
                    set_digits(row, |j| c_digit(k, j), w.c[k] as u32, C_DIGITS);
                }
                for k in EVEN_CARRIES..NL {
                    set_digits(row, |j| carry_odd(k, j), cv(k), CARRY_DIGITS);
                }
            } else {
                for k in 0..EVEN_CARRIES {
                    set_digits(row, |j| carry_even(k, j), cv(k), CARRY_DIGITS);
                }
            }
        }
    });
}

#[cfg(test)]
mod ct_tests {
    use super::*;

    /// A straightforward branching normalization, as a reference.
    fn reference(x: &Limbs) -> ([i64; NL], i64) {
        let mut cur = *x;
        let mut m = 0i64;
        loop {
            let mut carry = 0i64;
            let mut c = [0i64; NL];
            for k in 0..NL {
                let v = cur[k] + carry;
                c[k] = v.rem_euclid(256);
                carry = v.div_euclid(256);
            }
            if carry == 0 && c[1..].iter().all(|&l| l == 255) && c[0] >= 256 - 38 {
                m += 1;
                cur = [0; NL];
                cur[0] = c[0] - (256 - 38);
                continue;
            }
            if carry != 0 {
                m += carry;
                cur = c;
                cur[0] += 38 * carry;
                continue;
            }
            return (c, m);
        }
    }

    fn check(a: &Limbs, b: &Limbs, d: &Limbs) {
        let w = mul_witness(a, b, d);
        let mut t = [0i64; 2 * NL];
        for i in 0..NL {
            for j in 0..NL {
                t[i + j] += a[i] * b[j];
            }
        }
        let x: Limbs = core::array::from_fn(|k| t[k] + 38 * t[k + NL] - d[k]);
        let (c, m) = reference(&x);
        assert_eq!(w.c.map(|v| v as i64), c);
        assert_eq!(w.carries[NL - 1], m);
    }

    #[test]
    fn constant_time_normalization_matches_reference() {
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = |bound: i64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s % (2 * bound as u64 + 1)) as i64 - bound
        };
        let one: Limbs = core::array::from_fn(|i| (i == 0) as i64);
        let zero = [0i64; NL];
        let two_q: Limbs = core::array::from_fn(|i| if i == 0 { 218 } else { 255 });
        let mut edge = alloc::vec![zero, one, two_q, core::array::from_fn(|i| 255 - (i == 0) as i64 * 38)];
        edge.push(core::array::from_fn(|i| if i == 0 { 217 } else { 255 }));
        edge.push([255; NL]);
        for a in &edge {
            for d in &edge {
                check(a, &one, d);
            }
        }
        for _ in 0..20_000 {
            let a: Limbs = core::array::from_fn(|_| rnd(510));
            let b: Limbs = core::array::from_fn(|_| rnd(510));
            let d: Limbs = core::array::from_fn(|_| rnd(510));
            check(&a, &b, &d);
            let a: Limbs = core::array::from_fn(|_| rnd(255).abs());
            let b: Limbs = core::array::from_fn(|_| rnd(255).abs());
            check(&a, &b, &zero);
        }
    }

    #[test]
    fn canonical_reduces() {
        let q: [u8; NL] = core::array::from_fn(|i| match i { 0 => 0xed, 31 => 0x7f, _ => 0xff });
        assert_eq!(canonical(&q), [0; NL]);
        let mut qm1 = q;
        qm1[0] -= 1;
        assert_eq!(canonical(&qm1), qm1);
        let mut two_q_plus = [0xffu8; NL];
        two_q_plus[0] = 0xff;
        // 2^256 − 1 = 2q + 37 → 37.
        let mut want = [0u8; NL];
        want[0] = 37;
        assert_eq!(canonical(&two_q_plus), want);
    }
}
