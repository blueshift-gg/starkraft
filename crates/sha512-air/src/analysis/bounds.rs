//! Interval bounds of the multiplication constraints over the integers.
//!
//! Each of the 32 limb equations of every multiplication is evaluated by
//! the constraint code with interval-valued cells (field constants lifted to
//! `(−p/2, p/2]`). The cell ranges are those the AIR enforces:
//!
//! * digit columns (`c` digits, carry digits) are in `[0, 3]`: the degree-4
//!   range constraint on every row;
//! * register limbs are in `[0, 255]`: they are the identity's limbs at the
//!   start (constraint 6), copied (constraint 4), or overwritten with a `c`
//!   value packed from four range-checked digits (constraint 4);
//! * public coordinates are bytes (the verifier builds them from bytes);
//! * the table term `Σ k(v, cw)·oh01_v·oh2c_cw` is one table byte: `oh01`
//!   and `oh2c` are products of boolean scalar bits and of the one-hot
//!   periodic `GAMMA`, so exactly one product is 1 (constraint 2), and the
//!   table entries are bytes.
//!
//! If every limb equation lies in `(−p, p)`, a limb equation that holds in
//! the field holds over the integers, which [`super::mul_proof`] needs.

use std::string::String;
use std::vec;
use std::vec::Vec;

use core::ops::{Add, Mul, Sub};

use super::{Mutation, key_air, lift};
use crate::P;
use crate::builder::ConstraintBuilder;
use crate::ec::{self, cols};

#[derive(Clone, Copy, Debug)]
pub(crate) struct I {
    pub lo: i128,
    pub hi: i128,
}

impl I {
    fn c(v: i128) -> I {
        I { lo: v, hi: v }
    }
}
impl Add for I {
    type Output = I;
    fn add(self, o: I) -> I {
        I { lo: self.lo + o.lo, hi: self.hi + o.hi }
    }
}
impl Sub for I {
    type Output = I;
    fn sub(self, o: I) -> I {
        I { lo: self.lo - o.hi, hi: self.hi - o.lo }
    }
}
impl Mul for I {
    type Output = I;
    fn mul(self, o: I) -> I {
        let p = [self.lo * o.lo, self.lo * o.hi, self.hi * o.lo, self.hi * o.hi];
        I { lo: *p.iter().min().unwrap(), hi: *p.iter().max().unwrap() }
    }
}

/// The integer range of every key-layout column on scalar-multiplication rows.
fn column_range(col: usize) -> I {
    let digit = (0..cols::NDIG).any(|i| cols::digit(i) == col);
    let slot = (0..ec::SLOTS).any(|s| (0..ec::NL).any(|i| cols::slot(s, i) == col));
    if digit {
        I { lo: 0, hi: 3 }
    } else if slot {
        I { lo: 0, hi: 255 }
    } else if (cols::BITS..cols::WIDTH).contains(&col) {
        I { lo: 0, hi: 1 }
    } else {
        // Lanes: arbitrary field elements (not used by the limb equations).
        I { lo: 0, hi: P as i128 - 1 }
    }
}

pub(crate) struct IntervalBuilder {
    pub periodic: Vec<u32>,
    pub out: Vec<I>,
}

impl ConstraintBuilder for IntervalBuilder {
    type Expr = I;
    fn local(&self, col: usize) -> I {
        column_range(col)
    }
    fn next(&self, col: usize) -> I {
        column_range(col)
    }
    fn periodic(&self, idx: usize) -> I {
        I::c(lift(self.periodic[idx]))
    }
    fn public(&self, _: usize) -> I {
        I { lo: 0, hi: 255 }
    }
    fn constant(&self, v: u32) -> I {
        I::c(lift(v))
    }
    fn is_first_row(&self) -> I {
        I::c(0)
    }
    fn is_last_row(&self) -> I {
        I::c(0)
    }
    fn is_transition(&self) -> I {
        I::c(1)
    }
    fn assert_zero(&mut self, e: I) {
        self.out.push(e);
    }
    fn bilinear_local(&self, _: &[usize], _: &[usize], k: impl Fn(usize, usize) -> u32) -> I {
        // One table byte (see the module documentation); checked to be a byte.
        let max = (0..16).flat_map(|a| (0..12).map(move |b| (a, b))).map(|(a, b)| k(a, b)).max().unwrap();
        assert!(max <= 255);
        I { lo: 0, hi: max as i128 }
    }
}

/// Indices of the 32 limb equations among the constraints of one row.
pub(crate) fn conv_range() -> core::ops::Range<usize> {
    struct Count {
        n: usize,
        conv: Option<usize>,
    }
    impl ConstraintBuilder for Count {
        type Expr = I;
        fn local(&self, _: usize) -> I {
            I::c(0)
        }
        fn next(&self, _: usize) -> I {
            I::c(0)
        }
        fn periodic(&self, _: usize) -> I {
            I::c(0)
        }
        fn public(&self, _: usize) -> I {
            I::c(0)
        }
        fn constant(&self, _: u32) -> I {
            I::c(0)
        }
        fn is_first_row(&self) -> I {
            I::c(0)
        }
        fn is_last_row(&self) -> I {
            I::c(0)
        }
        fn is_transition(&self) -> I {
            I::c(0)
        }
        fn assert_zero(&mut self, _: I) {
            self.n += 1;
        }
        fn assert_folded_conv(&mut self, _: &[I; 32], _: &[I; 32], _: impl FnMut(&Self, usize) -> I, _: u32) {
            assert!(self.conv.replace(self.n).is_none(), "one multiplication per row");
            self.n += 32;
        }
    }
    let mut c = Count { n: 0, conv: None };
    key_air().eval(&mut c);
    let s = c.conv.expect("the key AIR has a multiplication");
    s..s + 32
}

/// Largest `|limb equation|` over all multiplications (of the first
/// iteration, and of the iteration containing the mutated row, if any).
pub(crate) fn worst_limb_equation(mutation: &Mutation) -> i128 {
    let air = key_air();
    let table = air.periodic_columns();
    let range = conv_range();
    let mut worst = 0;
    for row in mul_rows(mutation).into_iter().filter(|r| (r - ec::START) % 2 == 0) {
        let mut b = IntervalBuilder { periodic: mutation.periodic(&table, row), out: vec![] };
        mutation.eval(&air, &mut b);
        for e in &b.out[range.clone()] {
            worst = worst.max(e.lo.abs()).max(e.hi.abs());
        }
    }
    worst
}

/// The rows of the multiplications whose limb equations are bounded: the
/// first iteration (every iteration has the same constraints), and the
/// iteration of a mutated row.
fn mul_rows(mutation: &Mutation) -> Vec<usize> {
    let mut firsts = vec![ec::START];
    if let Some((_, r)) = mutation.zero
        && (ec::START..ec::START + ec::PERIOD * ec::ITERS).contains(&r)
    {
        firsts.push(r - (r - ec::START) % ec::PERIOD);
    }
    firsts.into_iter().flat_map(|f| f..f + ec::PERIOD).collect()
}

/// The ranges assumed for the digit columns (`[0, 3]`) are enforced: on
/// both rows of every multiplication, each digit cell has a univariate
/// constraint with all its roots in `[0, 3]`. (Register limbs, public bytes
/// and the table byte follow from these, the register constraints and the
/// verifier; see the module documentation.)
pub(crate) fn range_certificate(mutation: &Mutation) -> Result<(), String> {
    let rows = mul_rows(mutation);
    let ranges = super::unique::univariate_ranges(crate::Layout::KeyProof, &rows, mutation);
    for &row in &rows {
        for i in 0..cols::NDIG {
            match ranges.get(&(row, cols::digit(i))) {
                Some(&(lo, hi)) if lo >= 0 && hi <= 3 => {}
                r => return Err(std::format!("digit column {} on row {row}: enforced range {r:?}", cols::digit(i))),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limb_equations_hold_over_the_integers() {
        range_certificate(&Mutation::NONE).unwrap();
        let worst = worst_limb_equation(&Mutation::NONE);
        std::println!("largest |limb equation| = {worst} = {:.3} p (compile-time bound {})", worst as f64 / P as f64, ec::LIMB_EQUATION_BOUND);
        assert!(worst < P as i128, "a limb equation can wrap mod p");
        // The hand-written compile-time bound must not be smaller than what
        // the constraint code actually produces.
        assert!(worst <= ec::LIMB_EQUATION_BOUND as i128);
    }
}
