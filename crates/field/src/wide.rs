//! `ExtW`: the quartic extension with `u64` lanes holding canonical values.
//!
//! Storage types ([`crate::Fp`], [`crate::Ext`]) use `u32`; on sBPF every
//! `u32 -> u64` widening of a computed value costs a shift pair. Arithmetic-
//! heavy code (AIR folding) works on `ExtW`, whose lanes stay `u64` and are
//! always reduced (`< p`).

use core::ops::{Add, Mul, Sub};

use crate::base::{Fp, P};
use crate::extension::{Ext, W};

const PP: u64 = P as u64;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ExtW(pub [u64; 4]);

impl ExtW {
    pub const ZERO: Self = Self([0; 4]);
    pub const ONE: Self = Self([1, 0, 0, 0]);

    #[inline(always)]
    pub fn from_ext(e: &Ext) -> Self {
        Self([e.0[0].as_u32() as u64, e.0[1].as_u32() as u64, e.0[2].as_u32() as u64, e.0[3].as_u32() as u64])
    }

    /// Conversion without re-reduction (lanes are always `< p`).
    #[inline(always)]
    pub fn to_ext_reduced(self) -> Ext {
        Ext([
            Fp::new_canonical(self.0[0] as u32).unwrap_or(Fp::ZERO),
            Fp::new_canonical(self.0[1] as u32).unwrap_or(Fp::ZERO),
            Fp::new_canonical(self.0[2] as u32).unwrap_or(Fp::ZERO),
            Fp::new_canonical(self.0[3] as u32).unwrap_or(Fp::ZERO),
        ])
    }

    #[inline(always)]
    pub fn to_ext(self) -> Ext {
        Ext([Fp::from_u64(self.0[0]), Fp::from_u64(self.0[1]), Fp::from_u64(self.0[2]), Fp::from_u64(self.0[3])])
    }

    #[inline(always)]
    pub const fn from_base(x: u64) -> Self {
        Self([x, 0, 0, 0])
    }

    /// `self * c` for a canonical base value `c`.
    #[inline(always)]
    pub fn mul_base(self, c: u64) -> Self {
        Self([self.0[0] * c % PP, self.0[1] * c % PP, self.0[2] * c % PP, self.0[3] * c % PP])
    }

    #[inline(always)]
    pub fn add_base(self, c: u64) -> Self {
        let mut r = self;
        r.0[0] = (r.0[0] + c) % PP;
        r
    }

    #[inline(always)]
    pub fn square(self) -> Self {
        let a = self.0;
        let w = W as u64;
        let a3w = a[3] * w % PP;
        let c0 = a[0] * a[0] + (2 * a[1] * a3w + (a[2] * a[2] % PP) * w) % PP;
        let c1 = 2 * a[0] % PP * a[1] + 2 * a[2] * a3w % PP;
        let c2 = 2 * a[0] % PP * a[2] + a[1] * a[1] + a3w * a[3];
        let c3 = a[0] * a[3] + a[1] * a[2];
        Self([c0 % PP, c1 % PP, c2 % PP, 2 * (c3 % PP) % PP])
    }
}

#[inline(always)]
fn addm(a: u64, b: u64) -> u64 {
    let s = a + b;
    if s >= PP { s - PP } else { s }
}

#[inline(always)]
fn subm(a: u64, b: u64) -> u64 {
    if a >= b { a - b } else { a + PP - b }
}

impl Add for ExtW {
    type Output = Self;
    #[inline(always)]
    fn add(self, r: Self) -> Self {
        Self([addm(self.0[0], r.0[0]), addm(self.0[1], r.0[1]), addm(self.0[2], r.0[2]), addm(self.0[3], r.0[3])])
    }
}

impl Sub for ExtW {
    type Output = Self;
    #[inline(always)]
    fn sub(self, r: Self) -> Self {
        Self([subm(self.0[0], r.0[0]), subm(self.0[1], r.0[1]), subm(self.0[2], r.0[2]), subm(self.0[3], r.0[3])])
    }
}

impl Mul for ExtW {
    type Output = Self;
    #[inline(always)]
    fn mul(self, rhs: Self) -> Self {
        let a = self.0;
        let b = rhs.0;
        let w = W as u64;
        let b1w = b[1] * w % PP;
        let b2w = b[2] * w % PP;
        let b3w = b[3] * w % PP;
        let c0 = a[0] * b[0] + a[1] * b3w + a[2] * b2w + a[3] * b1w;
        let c1 = a[0] * b[1] + a[1] * b[0] + a[2] * b3w + a[3] * b2w;
        let c2 = a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b3w;
        let c3 = a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0];
        Self([c0 % PP, c1 % PP, c2 % PP, c3 % PP])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_ext() {
        let m = P - 1;
        let xs = [
            Ext([Fp::from_u32(5), Fp::from_u32(7), Fp::from_u32(11), Fp::from_u32(13)]),
            Ext([Fp::from_u32(m); 4]),
            Ext([Fp::from_u32(m), Fp::ZERO, Fp::from_u32(m), Fp::from_u32(1)]),
        ];
        for a in xs {
            for b in xs {
                let (wa, wb) = (ExtW::from_ext(&a), ExtW::from_ext(&b));
                assert_eq!((wa * wb).to_ext(), a * b);
                assert_eq!((wa + wb).to_ext(), a + b);
                assert_eq!((wa - wb).to_ext(), a - b);
                assert_eq!(wa.square().to_ext(), a.square());
                assert_eq!(wa.mul_base(m as u64).to_ext(), a.mul_base(Fp::from_u32(m)));
            }
        }
    }
}

/// Bounded model checking (`scripts/kani.sh`): with lanes `< p`, every
/// operation stays below `2^64` before reducing and keeps the lanes `< p`;
/// addition and subtraction agree with [`Ext`].
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_lane() -> u64 {
        let x: u64 = kani::any();
        kani::assume(x < PP);
        x
    }

    fn any_w() -> ExtW {
        ExtW([any_lane(), any_lane(), any_lane(), any_lane()])
    }

    fn reduced(x: &ExtW) -> bool {
        x.0.iter().all(|&c| c < PP)
    }

    #[kani::proof]
    fn add_sub_match_ext() {
        let (a, b) = (any_w(), any_w());
        assert!((a + b).to_ext_reduced() == a.to_ext() + b.to_ext());
        assert!((a - b).to_ext_reduced() == a.to_ext() - b.to_ext());
        assert!(reduced(&a.add_base(any_lane())));
        assert!(a.to_ext_reduced() == a.to_ext() && ExtW::from_ext(&a.to_ext()) == a);
    }

    #[kani::proof]
    fn mul_is_reduced() {
        let (a, b) = (any_w(), any_w());
        assert!(reduced(&(a * b)));
    }

    #[kani::proof]
    fn square_and_mul_base_are_reduced() {
        let a = any_w();
        assert!(reduced(&a.square()));
        assert!(reduced(&a.mul_base(any_lane())));
    }
}
