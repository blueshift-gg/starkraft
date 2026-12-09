//! BabyBear prime field, `p = 2^31 - 2^27 + 1 = 15 * 2^27 + 1`.
//!
//! Elements are stored in canonical form (`0 <= x < p`). On sBPF every
//! instruction costs one compute unit, so a 64-bit multiply followed by a
//! hardware `urem` is cheaper than a Montgomery reduction. Plonky3 stores
//! BabyBear in Montgomery form (`x * 2^32 mod p`) and feeds that form into
//! every hash; [`Fp::from_monty`] / [`Fp::to_monty`] convert between the two.

use core::fmt;
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// The BabyBear modulus.
pub const P: u32 = 0x7800_0001;
const P64: u64 = P as u64;

/// `2^32 mod p`: multiplying a canonical value by this gives its Montgomery form.
pub const MONTY_R: u32 = ((1u64 << 32) % P64) as u32;
/// `2^-32 mod p`: multiplying a Montgomery value by this gives its canonical form.
pub const MONTY_R_INV: u32 = 0x3840_0000; // checked by `constants_are_consistent`

/// Two-adicity of `p - 1`.
pub const TWO_ADICITY: usize = 27;

/// Multiplicative generator used by Plonky3 for coset shifts.
pub const GENERATOR: Fp = Fp(31);

/// `TWO_ADIC_GENERATORS[k]` generates the subgroup of order `2^k`; identical
/// to Plonky3's `BabyBear::two_adic_generator(k)`.
pub const TWO_ADIC_GENERATORS: [Fp; TWO_ADICITY + 1] = [
    Fp(0x1),
    Fp(0x7800_0000),
    Fp(0x6705_5c21),
    Fp(0x5ee9_9486),
    Fp(0x0bb4_c4e4),
    Fp(0x2d4c_c4da),
    Fp(0x669d_6090),
    Fp(0x17b5_6c64),
    Fp(0x6745_6167),
    Fp(0x6884_42f9),
    Fp(0x145e_952d),
    Fp(0x4fe6_1226),
    Fp(0x4c73_4715),
    Fp(0x11c3_3e2a),
    Fp(0x62c3_d2b1),
    Fp(0x77ca_d399),
    Fp(0x54c1_31f4),
    Fp(0x4cab_d6a6),
    Fp(0x5cf5_713f),
    Fp(0x3e94_30e8),
    Fp(0x0ba0_67a3),
    Fp(0x18ad_c27d),
    Fp(0x21fd_55bc),
    Fp(0x4b85_9b3d),
    Fp(0x3bd5_7996),
    Fp(0x4483_d85a),
    Fp(0x3a26_eef8),
    Fp(0x1a42_7a41),
];

/// `INV_TWO_ADIC_GENERATORS[k] = TWO_ADIC_GENERATORS[k]^-1`.
pub const INV_TWO_ADIC_GENERATORS: [Fp; TWO_ADICITY + 1] = [
    Fp(0x00000001),
    Fp(0x78000000),
    Fp(0x10faa3e0),
    Fp(0x6b615c47),
    Fp(0x21ceed5a),
    Fp(0x4be3ccb9),
    Fp(0x27785fbf),
    Fp(0x6ea8a23f),
    Fp(0x6012c271),
    Fp(0x6ef6e8bf),
    Fp(0x2e2a226e),
    Fp(0x1ac41053),
    Fp(0x4ad80175),
    Fp(0x75d577e1),
    Fp(0x065608e5),
    Fp(0x541ed5b7),
    Fp(0x5bd8e8d1),
    Fp(0x3e31a4f5),
    Fp(0x0a52efd8),
    Fp(0x1b9f9778),
    Fp(0x3ce19214),
    Fp(0x5dd636af),
    Fp(0x38d70dce),
    Fp(0x3ada5283),
    Fp(0x5792f5a4),
    Fp(0x09d87002),
    Fp(0x5954f60f),
    Fp(0x662731d4),
];

/// A BabyBear element in canonical form.
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash, PartialOrd, Ord)]
#[repr(transparent)]
pub struct Fp(u32);

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);
    pub const NEG_ONE: Self = Self(P - 1);

    /// Builds an element from a value that is already reduced.
    ///
    /// Returns `None` for non-canonical inputs (`x >= p`).
    #[inline(always)]
    pub const fn new_canonical(x: u32) -> Option<Self> {
        if x < P { Some(Self(x)) } else { None }
    }

    /// Reduces an arbitrary `u32` modulo `p`.
    #[inline(always)]
    pub const fn from_u32(x: u32) -> Self {
        Self(x % P)
    }

    /// Reduces an arbitrary `u64` modulo `p`.
    #[inline(always)]
    pub const fn from_u64(x: u64) -> Self {
        Self((x % P64) as u32)
    }

    /// The canonical integer representative.
    #[inline(always)]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Decodes Plonky3's Montgomery representation. Rejects `m >= p`.
    #[inline(always)]
    pub const fn from_monty(m: u32) -> Option<Self> {
        if m < P {
            Some(Self(((m as u64 * MONTY_R_INV as u64) % P64) as u32))
        } else {
            None
        }
    }

    /// Plonky3's Montgomery representation (`x * 2^32 mod p`), i.e. the value
    /// that `PrimeField32::to_unique_u32` returns and that is hashed.
    #[inline(always)]
    pub const fn to_monty(self) -> u32 {
        ((self.0 as u64 * MONTY_R as u64) % P64) as u32
    }

    #[inline(always)]
    pub const fn add_const(self, rhs: Self) -> Self {
        let s = self.0 + rhs.0; // < 2^32
        Self(if s >= P { s - P } else { s })
    }

    #[inline(always)]
    pub const fn sub_const(self, rhs: Self) -> Self {
        let (d, borrow) = self.0.overflowing_sub(rhs.0);
        Self(if borrow { d.wrapping_add(P) } else { d })
    }

    #[inline(always)]
    pub const fn mul_const(self, rhs: Self) -> Self {
        Self(((self.0 as u64 * rhs.0 as u64) % P64) as u32)
    }

    #[inline(always)]
    pub fn square(self) -> Self {
        self * self
    }

    #[inline(always)]
    pub fn double(self) -> Self {
        self + self
    }

    #[inline(always)]
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// `self^e` by square-and-multiply.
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

    /// Multiplicative inverse via Fermat; `inverse(0) = 0`.
    pub fn inverse(self) -> Self {
        self.pow(P64 - 2)
    }

    /// Generator of the multiplicative subgroup of order `2^bits`.
    #[inline]
    pub fn two_adic_generator(bits: usize) -> Self {
        TWO_ADIC_GENERATORS[bits]
    }

    /// `1/2`.
    pub const HALF: Self = Self((P + 1) / 2);

    #[inline(always)]
    pub fn halve(self) -> Self {
        self * Self::HALF
    }
}

impl fmt::Debug for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

impl fmt::Display for Fp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl Add for Fp {
    type Output = Self;
    #[inline(always)]
    fn add(self, rhs: Self) -> Self {
        self.add_const(rhs)
    }
}

impl Sub for Fp {
    type Output = Self;
    #[inline(always)]
    fn sub(self, rhs: Self) -> Self {
        self.sub_const(rhs)
    }
}

impl Mul for Fp {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        self.mul_const(rhs)
    }
}

impl Neg for Fp {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        Self::ZERO - self
    }
}

impl AddAssign for Fp {
    #[inline(always)]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl SubAssign for Fp {
    #[inline(always)]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl MulAssign for Fp {
    #[inline(always)]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

/// Reduces a `u64` accumulator. Callers keep accumulators below `2^64`; with
/// canonical inputs that allows summing four `p^2`-sized products.
#[inline(always)]
pub const fn reduce_u64(x: u64) -> Fp {
    Fp((x % P64) as u32)
}

/// Bit-reversal of the low `bits` bits of `x`.
#[inline]
pub const fn reverse_bits_len(x: usize, bits: usize) -> usize {
    if bits == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_consistent() {
        assert_eq!(P, 2013265921);
        assert_eq!((MONTY_R as u64 * MONTY_R_INV as u64) % P64, 1);
        for (k, g) in TWO_ADIC_GENERATORS.iter().enumerate() {
            assert_eq!(g.exp_power_of_2(k), Fp::ONE, "order divides 2^{k}");
            if k > 0 {
                assert_ne!(g.exp_power_of_2(k - 1), Fp::ONE, "order is exactly 2^{k}");
            }
        }
        assert_eq!(Fp::HALF.double(), Fp::ONE);
        for k in 0..=TWO_ADICITY {
            assert_eq!(TWO_ADIC_GENERATORS[k] * INV_TWO_ADIC_GENERATORS[k], Fp::ONE);
        }
    }

    #[test]
    fn monty_roundtrip() {
        for x in [0u32, 1, 2, 12345, P - 1] {
            let f = Fp::new_canonical(x).unwrap();
            assert_eq!(Fp::from_monty(f.to_monty()), Some(f));
        }
        assert_eq!(Fp::from_monty(P), None);
        assert_eq!(Fp::new_canonical(P), None);
    }

    /// `a * a^-1 = 1` for every nonzero element (all `p - 1` of them; the
    /// Kani harnesses cannot unroll Fermat's 30 squarings symbolically).
    /// About two minutes on four cores; runs nightly with the ignored tests.
    #[test]
    #[ignore = "exhaustive (2^31 inversions); run nightly"]
    fn inverse_exhaustive() {
        extern crate std;
        let threads = std::thread::available_parallelism().map_or(4, |n| n.get()) as u32;
        let per = P.div_ceil(threads);
        std::thread::scope(|s| {
            for t in 0..threads {
                s.spawn(move || {
                    for x in (t * per).max(1)..((t + 1) * per).min(P) {
                        let a = Fp(x);
                        assert_eq!(a * a.inverse(), Fp::ONE, "{x}");
                    }
                });
            }
        });
        assert_eq!(Fp::ZERO.inverse(), Fp::ZERO);
    }
}

/// Bounded model checking (`scripts/kani.sh`): the operations keep values
/// canonical, never overflow, and equal the integer reference computed in
/// `u64`/`u128`, for all canonical inputs. Chains of modular
/// multiplications (`pow`, `inverse`) are out of reach
/// of the SAT solver; for them only panic-freedom and canonical output are
/// proven here, and `tests::inverse_exhaustive` checks every inverse.
#[cfg(kani)]
pub(crate) mod proofs {
    use super::*;

    /// An arbitrary canonical element.
    pub(crate) fn any_fp() -> Fp {
        let x: u32 = kani::any();
        kani::assume(x < P);
        Fp(x)
    }

    /// `a * b mod p` over the integers.
    pub(crate) fn reference_mul(a: u32, b: u32) -> u32 {
        (a as u128 * b as u128 % P as u128) as u32
    }

    #[kani::proof]
    fn add_sub_neg_are_exact() {
        let (a, b) = (any_fp(), any_fp());
        let (x, y) = (a.0 as u64, b.0 as u64);
        assert!((a + b).0 as u64 == (x + y) % P64);
        assert!((a - b).0 as u64 == (x + P64 - y) % P64);
        assert!((-a).0 as u64 == (P64 - x) % P64);
        assert!(a.double() == a + a);
    }

    #[kani::proof]
    fn mul_is_exact() {
        let (a, b) = (any_fp(), any_fp());
        assert!((a * b).0 == reference_mul(a.0, b.0));
    }

    #[kani::proof]
    fn halve_is_exact() {
        let a = any_fp();
        assert!(a.halve().double() == a);
    }

    /// `new_canonical` and `from_monty` accept exactly the words `< p`;
    /// conversions and reductions are exact.
    #[kani::proof]
    fn decoding_is_exact() {
        let x: u32 = kani::any();
        assert!(Fp::new_canonical(x).is_some() == (x < P));
        if let Some(f) = Fp::new_canonical(x) {
            assert!(f.0 == x);
        }
        assert!(Fp::from_u32(x).0 == x % P);
        match Fp::from_monty(x) {
            Some(f) => assert!(x < P && f.0 == reference_mul(x, MONTY_R_INV)),
            None => assert!(x >= P),
        }
        let w: u64 = kani::any();
        assert!(reduce_u64(w).0 as u64 == w % P64);
        assert!(Fp::from_u64(w) == reduce_u64(w));
    }

    #[kani::proof]
    fn to_monty_is_exact() {
        let a = any_fp();
        assert!(a.to_monty() == reference_mul(a.0, MONTY_R));
    }

    /// `pow` never panics and stays canonical for every 64-bit exponent;
    /// hence so does `inverse` (`pow(p - 2)`), and `inverse(0) = 0`.
    #[kani::proof]
    #[kani::unwind(65)]
    fn pow_is_total() {
        let a = any_fp();
        let e: u64 = kani::any();
        assert!(a.pow(e).0 < P);
        assert!(Fp::ZERO.inverse() == Fp::ZERO);
    }

    /// Bit reversal never panics and is an involution on `bits` bits.
    #[kani::proof]
    fn reverse_bits_len_is_total() {
        let (x, bits): (usize, usize) = (kani::any(), kani::any());
        kani::assume(bits <= usize::BITS as usize);
        let r = reverse_bits_len(x, bits);
        if bits < usize::BITS as usize {
            let mask = (1usize << bits) - 1;
            assert!(r <= mask);
            assert!(reverse_bits_len(r, bits) == x & mask);
        }
    }
}
