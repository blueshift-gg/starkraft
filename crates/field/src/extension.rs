//! Quartic binomial extension `F_p[X] / (X^4 - 11)`, identical to Plonky3's
//! `BinomialExtensionField<BabyBear, 4>`.
//!
//! Coefficients are ordered from the constant term upwards; this is also the
//! serialization order (each coefficient as a base-field element).

use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::base::{Fp, P, reduce_u64};

/// The non-residue `W` with `X^4 = W`.
pub const W: u32 = 11;

/// Extension degree.
pub const D: usize = 4;

/// An element `c0 + c1 X + c2 X^2 + c3 X^3`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
#[repr(transparent)]
pub struct Ext(pub [Fp; D]);

impl Ext {
    pub const ZERO: Self = Self([Fp::ZERO; D]);
    pub const ONE: Self = Self([Fp::ONE, Fp::ZERO, Fp::ZERO, Fp::ZERO]);

    #[inline(always)]
    pub const fn from_base(x: Fp) -> Self {
        Self([x, Fp::ZERO, Fp::ZERO, Fp::ZERO])
    }

    #[inline(always)]
    pub const fn coeffs(&self) -> &[Fp; D] {
        &self.0
    }

    #[inline(always)]
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|c| c.is_zero())
    }

    #[inline(always)]
    pub fn mul_base(self, b: Fp) -> Self {
        Self([self.0[0] * b, self.0[1] * b, self.0[2] * b, self.0[3] * b])
    }

    #[inline(always)]
    pub fn add_base(self, b: Fp) -> Self {
        let mut r = self;
        r.0[0] += b;
        r
    }

    /// Squaring with 10 base multiplications.
    #[inline(always)]
    pub fn square(self) -> Self {
        let a = self.0.map(|x| x.as_u32() as u64);
        let p = P as u64;
        let w = W as u64;
        let a1x2 = 2 * a[1];
        let a2x2 = 2 * a[2];
        let a3w = a[3] * w % p;
        // c0 = a0^2 + W (2 a1 a3 + a2^2), c1 = 2 a0 a1 + 2 W a2 a3,
        // c2 = 2 a0 a2 + a1^2 + W a3^2,   c3 = 2 (a0 a3 + a1 a2).
        let c0 = a[0] * a[0] + (a1x2 * a3w + (a[2] * a[2] % p) * w) % p;
        let c1 = 2 * a[0] % p * a[1] + a2x2 * a3w % p;
        let c2 = 2 * a[0] % p * a[2] + a[1] * a[1] + a3w * a[3];
        let c3 = a[0] * a[3] + a[1] * a[2];
        Self([reduce_u64(c0), reduce_u64(c1), reduce_u64(c2), reduce_u64(2 * (c3 % p))])
    }

    #[inline]
    pub fn double(self) -> Self {
        self + self
    }

    /// Multiplies by the basis monomial `X^k` (`k < 4`).
    #[inline]
    pub fn mul_x_pow(self, k: usize) -> Self {
        let w = Fp::from_u32(W);
        let c = self.0;
        match k {
            0 => self,
            1 => Self([c[3] * w, c[0], c[1], c[2]]),
            2 => Self([c[2] * w, c[3] * w, c[0], c[1]]),
            _ => Self([c[1] * w, c[2] * w, c[3] * w, c[0]]),
        }
    }

    /// Decodes four little-endian Montgomery-form base elements.
    #[inline]
    pub fn from_monty_bytes(b: &[u8]) -> Option<Self> {
        let mut c = [Fp::ZERO; D];
        for (i, ci) in c.iter_mut().enumerate() {
            let v = u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]);
            *ci = Fp::from_monty(v)?;
        }
        Some(Self(c))
    }

    /// Encodes as four little-endian Montgomery-form base elements.
    #[inline]
    pub fn to_monty_bytes(&self, out: &mut [u8]) {
        for i in 0..D {
            out[4 * i..4 * i + 4].copy_from_slice(&self.0[i].to_monty().to_le_bytes());
        }
    }

    #[inline]
    pub fn halve(self) -> Self {
        self.mul_base(Fp::HALF)
    }

    pub fn pow(self, mut e: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while e != 0 {
            if e & 1 == 1 {
                acc *= base;
            }
            base = base.square();
            e >>= 1;
        }
        acc
    }

    /// `self^(2^k)`.
    #[inline]
    pub fn exp_power_of_2(self, k: usize) -> Self {
        let mut x = self;
        for _ in 0..k {
            x = x.square();
        }
        x
    }

    /// Frobenius `x -> x^p`, i.e. `c_i -> c_i * W^{i(p-1)/4}`.
    #[inline]
    fn frobenius(self) -> Self {
        // W^((p-1)/4) is a primitive 4th root of unity z; Frobenius maps
        // X -> z X, so c_i X^i -> c_i z^i X^i.
        let z = FROB_Z;
        let z2 = z * z;
        let z3 = z2 * z;
        Self([self.0[0], self.0[1] * z, self.0[2] * z2, self.0[3] * z3])
    }

    /// Multiplicative inverse (`inverse(0) = 0`), using the norm map:
    /// `x^{-1} = (x^p x^{p^2} x^{p^3}) / N(x)` with `N(x) = x^{1+p+p^2+p^3}`.
    pub fn inverse(self) -> Self {
        if self.is_zero() {
            return Self::ZERO;
        }
        let f1 = self.frobenius();
        let f2 = f1.frobenius();
        let f3 = f2.frobenius();
        let prod = f1 * f2 * f3;
        let norm = self * prod; // lies in the base field
        debug_assert!(norm.0[1].is_zero() && norm.0[2].is_zero() && norm.0[3].is_zero());
        prod.mul_base(norm.0[0].inverse())
    }
}

/// `11^((p-1)/4) mod p`, the image of `X` under Frobenius divided by `X`.
const FROB_Z: Fp = {
    // Computed by a const square-and-multiply.
    let mut base = W as u64;
    let mut e = (P as u64 - 1) / 4;
    let mut acc = 1u64;
    while e != 0 {
        if e & 1 == 1 {
            acc = acc * base % P as u64;
        }
        base = base * base % P as u64;
        e >>= 1;
    }
    match Fp::new_canonical(acc as u32) {
        Some(z) => z,
        None => panic!("unreachable"),
    }
};

impl fmt::Debug for Ext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

impl Add for Ext {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
        ])
    }
}

impl Sub for Ext {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        Self([
            self.0[0] - rhs.0[0],
            self.0[1] - rhs.0[1],
            self.0[2] - rhs.0[2],
            self.0[3] - rhs.0[3],
        ])
    }
}

impl Neg for Ext {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

impl Mul for Ext {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        let a = self.0.map(|x| x.as_u32() as u64);
        let b = rhs.0.map(|x| x.as_u32() as u64);
        // Pre-scale the coefficients that wrap around by W so every output
        // coefficient is a sum of four products (< 4 p^2 < 2^64).
        let w = W as u64;
        let p = P as u64;
        let b1w = b[1] * w % p;
        let b2w = b[2] * w % p;
        let b3w = b[3] * w % p;
        let c0 = a[0] * b[0] + a[1] * b3w + a[2] * b2w + a[3] * b1w;
        let c1 = a[0] * b[1] + a[1] * b[0] + a[2] * b3w + a[3] * b2w;
        let c2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b3w;
        let c3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0];
        Self([reduce_u64(c0), reduce_u64(c1), reduce_u64(c2), reduce_u64(c3)])
    }
}

impl Mul<Fp> for Ext {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Fp) -> Self {
        self.mul_base(rhs)
    }
}

impl Add<Fp> for Ext {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Fp) -> Self {
        self.add_base(rhs)
    }
}

impl Sub<Fp> for Ext {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Fp) -> Self {
        let mut r = self;
        r.0[0] -= rhs;
        r
    }
}

impl AddAssign for Ext {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl SubAssign for Ext {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl MulAssign for Ext {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl From<Fp> for Ext {
    #[inline(always)]
    fn from(x: Fp) -> Self {
        Self::from_base(x)
    }
}

/// Accumulates `sum_i coeff_i * x_i` where the `coeff_i` are extension
/// elements and the `x_i` are base elements, with one modular reduction per
/// output coefficient every `LAZY` terms.
///
/// This is the hot loop of the PCS opening check, where `x_i` are opened
/// trace values and `coeff_i` are powers of the batching challenge.
#[inline]
pub fn dot_ext_base(coeffs: &[Ext], xs: &[Fp]) -> Ext {
    debug_assert_eq!(coeffs.len(), xs.len());
    let mut out = Ext::ZERO;
    // Three products of canonical values fit in a u64 together with a
    // previously reduced partial sum (3 p^2 + p < 2^64).
    for (cs, ys) in coeffs.chunks(3).zip(xs.chunks(3)) {
        let mut acc = [0u64; D];
        for (c, y) in cs.iter().zip(ys) {
            let y = y.as_u32() as u64;
            for k in 0..D {
                acc[k] += c.0[k].as_u32() as u64 * y;
            }
        }
        for k in 0..D {
            out.0[k] = reduce_u64(acc[k] + out.0[k].as_u32() as u64);
        }
    }
    out
}

/// Like [`dot_ext_base`] over raw words, rejecting any word `>= p`.
///
/// Used on opened Merkle rows: the words are Plonky3's Montgomery
/// representations, so the result is `R` times the true dot product (the
/// caller removes the factor once).
///
/// Hot loop of the on-chain verifier: four words per iteration with the four
/// accumulators in registers; `4 p^2 + p < 2^64`, so one reduction per
/// four words suffices.
///
/// Words are only known to be canonical after the loop, and a word up to
/// `2^32 − 1` can overflow the accumulators; the result is then discarded,
/// so the additions wrap explicitly instead of depending on the build's
/// overflow checks (a debug or `overflow-checks = true` build would
/// otherwise panic on a malformed proof).
#[inline]
pub fn dot_ext_words_checked(coeffs: &[Ext], words: &[u32]) -> Option<Ext> {
    let n = words.len().min(coeffs.len());
    let p = P as u64;
    let (mut a0, mut a1, mut a2, mut a3) = (0u64, 0u64, 0u64, 0u64);
    let mut ok = true;
    let quads = n / 4;
    let (wq, wr) = words[..n].split_at(quads * 4);
    let (cq, cr) = coeffs[..n].split_at(quads * 4);
    for (w4, c4) in wq.chunks_exact(4).zip(cq.chunks_exact(4)) {
        for i in 0..4 {
            let y = w4[i];
            ok &= y < P;
            let y = y as u64;
            let c = &c4[i].0;
            a0 = a0.wrapping_add(c[0].as_u32() as u64 * y);
            a1 = a1.wrapping_add(c[1].as_u32() as u64 * y);
            a2 = a2.wrapping_add(c[2].as_u32() as u64 * y);
            a3 = a3.wrapping_add(c[3].as_u32() as u64 * y);
        }
        a0 %= p;
        a1 %= p;
        a2 %= p;
        a3 %= p;
    }
    for (y, c) in wr.iter().zip(cr) {
        ok &= *y < P;
        let y = *y as u64;
        a0 = a0.wrapping_add(c.0[0].as_u32() as u64 * y);
        a1 = a1.wrapping_add(c.0[1].as_u32() as u64 * y);
        a2 = a2.wrapping_add(c.0[2].as_u32() as u64 * y);
        a3 = a3.wrapping_add(c.0[3].as_u32() as u64 * y);
    }
    if !ok {
        return None;
    }
    Some(Ext([Fp::from_u64(a0), Fp::from_u64(a1), Fp::from_u64(a2), Fp::from_u64(a3)]))
}

/// Whether every word is `< p`.
#[inline]
pub fn all_canonical(words: &[u32]) -> bool {
    words.iter().all(|&w| w < P)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_roundtrip() {
        let x = Ext([Fp::from_u32(5), Fp::from_u32(7), Fp::from_u32(11), Fp::from_u32(13)]);
        assert_eq!(x * x.inverse(), Ext::ONE);
        assert_eq!(FROB_Z.pow(4), Fp::ONE);
    }

    /// Non-canonical words are rejected without overflowing (this runs with
    /// overflow checks in the test profile; found by `fuzz/verifier_stream`).
    #[test]
    fn dot_words_rejects_large_words_without_overflow() {
        let c = Ext([Fp::from_u32(P - 1); D]);
        let coeffs = [c; 7];
        for bad in [P, u32::MAX] {
            for n in 1..=7 {
                let mut words = [P - 1; 7];
                words[..n].fill(bad);
                assert_eq!(dot_ext_words_checked(&coeffs, &words), None);
                words = [bad; 7];
                words[n - 1] = 0;
                assert_eq!(dot_ext_words_checked(&coeffs, &words), None);
            }
        }
        let ok = dot_ext_words_checked(&coeffs, &[P - 1; 7]).unwrap();
        assert_eq!(ok, dot_ext_base(&coeffs, &[Fp::from_u32(P - 1); 7]));
    }
}

/// Bounded model checking (`scripts/kani.sh`). For all canonical inputs the
/// lazily reduced products never overflow `u64` and every result is
/// canonical; additive operations and multiplication by `X^k` are exact.
/// Exact agreement of the full product (and of the norm-map inverse) with a
/// schoolbook reference is beyond the SAT solver; `tests/p3_differential.rs`
/// checks those against Plonky3.
#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::base::proofs::any_fp;

    fn any_ext() -> Ext {
        Ext([any_fp(), any_fp(), any_fp(), any_fp()])
    }

    fn canonical(x: &Ext) -> bool {
        x.0.iter().all(|c| c.as_u32() < P)
    }

    #[kani::proof]
    fn add_sub_neg_are_coefficientwise() {
        let (a, b) = (any_ext(), any_ext());
        let (s, d, n) = (a + b, a - b, -a);
        for i in 0..D {
            assert!(s.0[i] == a.0[i] + b.0[i] && d.0[i] == a.0[i] - b.0[i] && n.0[i] == -a.0[i]);
        }
        assert!(a.add_base(b.0[0]).0[0] == a.0[0] + b.0[0] && (a - b.0[0]).0[0] == a.0[0] - b.0[0]);
    }

    #[kani::proof]
    fn mul_is_canonical() {
        let (a, b) = (any_ext(), any_ext());
        assert!(canonical(&(a * b)));
    }

    #[kani::proof]
    fn square_is_canonical() {
        assert!(canonical(&any_ext().square()));
    }

    /// `mul_x_pow(k)` multiplies by `X^k` (`X^4 = W`).
    #[kani::proof]
    fn mul_x_pow_is_exact() {
        let a = any_ext();
        let k: usize = kani::any();
        kani::assume(k < D);
        let mut xk = Ext::ZERO;
        xk.0[k] = Fp::ONE;
        assert!(a.mul_x_pow(k) == a * xk);
    }

    /// Montgomery decoding of a 16-byte value accepts exactly four words `< p`.
    #[kani::proof]
    fn from_monty_bytes_is_exact() {
        let b: [u8; 16] = kani::any();
        let words: [u32; D] = core::array::from_fn(|i| u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]]));
        match Ext::from_monty_bytes(&b) {
            Some(x) => assert!(words.iter().all(|&w| w < P) && canonical(&x)),
            None => assert!(words.iter().any(|&w| w >= P)),
        }
    }

    /// `dot_ext_words_checked` never panics or overflows for any words (also
    /// non-canonical ones) and lengths, and rejects exactly the inputs with
    /// a word `>= p` among the first `min(len)`.
    #[kani::proof]
    #[kani::unwind(7)]
    fn dot_words_checked_is_total() {
        let coeffs = [any_ext(), any_ext(), any_ext(), any_ext(), any_ext()];
        let words: [u32; 5] = kani::any();
        let (nc, nw): (usize, usize) = (kani::any(), kani::any());
        kani::assume(nc <= 5 && nw <= 5);
        let n = nc.min(nw);
        match dot_ext_words_checked(&coeffs[..nc], &words[..nw]) {
            Some(x) => assert!(words[..n].iter().all(|&w| w < P) && canonical(&x)),
            None => assert!(words[..n].iter().any(|&w| w >= P)),
        }
    }

    /// `dot_ext_base` never overflows its lazy accumulators.
    #[kani::proof]
    #[kani::unwind(8)]
    fn dot_base_is_total() {
        let coeffs = [any_ext(), any_ext(), any_ext(), any_ext(), any_ext(), any_ext(), any_ext()];
        let xs = [any_fp(), any_fp(), any_fp(), any_fp(), any_fp(), any_fp(), any_fp()];
        let n: usize = kani::any();
        kani::assume(n <= 7);
        assert!(canonical(&dot_ext_base(&coeffs[..n], &xs[..n])));
    }
}
