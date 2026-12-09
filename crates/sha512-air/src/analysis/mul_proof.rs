//! The multiplication constraints imply `a·b − d − c ≡ 0 (mod 2q)`.
//!
//! For every multiplication `m` of the iteration program, the 32 limb
//! equations `E_k` are produced by the constraint code at the
//! multiplication's even row as exact integer polynomials in the cells
//! (field constants lifted to `(−p/2, p/2]`). With the operands read from
//! the cells as the specification defines them (independently of
//! `eval_mul`):
//!
//! ```text
//! A = Σ_i 2^{8i} (Σ_s a_s R_s[i] + a_xp x_P[i] + a_yp y_P[i])
//! B = Σ_i 2^{8i} (Σ_s b_s R_s[i] + T[i])          T: the table term
//! D = Σ_i 2^{8i}  Σ_s d_s R_s[i]
//! C = Σ_k 2^{8k}  Σ_j 4^j c_digit(k, j)           (next row)
//! ```
//!
//! the test checks that every coefficient of `Σ_k 2^{8k} E_k − (A·B − D − C)`
//! is divisible by `2q = 2^256 − 38`. Since every `E_k = 0` over the integers
//! ([`super::bounds`]), `A·B − D − C ≡ 0 (mod 2q)`, hence `(mod q)`: the
//! register written by the multiplication is `a·b − d` in `F_q`. This checks
//! the wiring of `eval_mul` (columns, signs, the fold by 38, the cyclic
//! carry, the carry offset) against the specification.
//!
//! The table term enters as one opaque variable per limb (identified by its
//! cells and coefficient table), so the identity is exact for any table
//! value; which entry it selects is the job of the one-hot constraints.

use std::collections::{BTreeMap, HashMap};
use std::vec;
use std::vec::Vec;

use core::ops::{Add, Mul, Sub};

use num_bigint::BigInt;
use num_traits::{One, Zero};

use super::bounds::conv_range;
use super::{Mutation, key_air, lift};
use crate::builder::ConstraintBuilder;
use crate::ec::{self, PROGRAM, cols};

/// Variables: local cell `c` → `c`, next cell → `W + c`, public `i` →
/// `2W + i`, table term `t` → `3W + t`.
type Mono = Vec<u32>;

#[derive(Clone, Debug, Default)]
pub(crate) struct Poly(BTreeMap<Mono, BigInt>);

impl Poly {
    fn c(v: impl Into<BigInt>) -> Poly {
        let v = v.into();
        let mut m = BTreeMap::new();
        if !v.is_zero() {
            m.insert(vec![], v);
        }
        Poly(m)
    }
    fn var(id: u32) -> Poly {
        Poly(BTreeMap::from([(vec![id], BigInt::one())]))
    }
    fn scaled(&self, k: &BigInt) -> Poly {
        if k.is_zero() {
            return Poly::default();
        }
        Poly(self.0.iter().map(|(m, c)| (m.clone(), c * k)).collect())
    }
    fn add_scaled(mut self, o: &Poly, k: &BigInt) -> Poly {
        for (m, c) in &o.0 {
            let e = self.0.entry(m.clone()).or_default();
            *e += c * k;
            if e.is_zero() {
                self.0.remove(m);
            }
        }
        self
    }
}

impl Add for Poly {
    type Output = Poly;
    fn add(self, o: Poly) -> Poly {
        self.add_scaled(&o, &BigInt::one())
    }
}
impl Sub for Poly {
    type Output = Poly;
    fn sub(self, o: Poly) -> Poly {
        self.add_scaled(&o, &-BigInt::one())
    }
}
impl Mul for Poly {
    type Output = Poly;
    fn mul(self, o: Poly) -> Poly {
        let mut out: BTreeMap<Mono, BigInt> = BTreeMap::new();
        for (ma, ca) in &self.0 {
            for (mb, cb) in &o.0 {
                let mut m = ma.clone();
                m.extend_from_slice(mb);
                m.sort_unstable();
                *out.entry(m).or_default() += ca * cb;
            }
        }
        out.retain(|_, c| !c.is_zero());
        Poly(out)
    }
}

/// A table term: its `u` cells, `v` cells and coefficient table.
type TableKey = (Vec<usize>, Vec<usize>, Vec<u32>);

struct PolyBuilder {
    w: u32,
    periodic: Vec<u32>,
    /// Table terms by (cells, coefficients).
    tables: std::cell::RefCell<HashMap<TableKey, u32>>,
    out: Vec<Poly>,
}

impl PolyBuilder {
    fn table_id(&self, u: &[usize], v: &[usize], k: &dyn Fn(usize, usize) -> u32) -> u32 {
        let coeffs: Vec<u32> = (0..v.len()).flat_map(|b| (0..u.len()).map(move |a| (a, b))).map(|(a, b)| k(a, b)).collect();
        let mut t = self.tables.borrow_mut();
        let n = t.len() as u32;
        *t.entry((u.to_vec(), v.to_vec(), coeffs)).or_insert(3 * self.w + n)
    }
}

impl ConstraintBuilder for PolyBuilder {
    type Expr = Poly;
    fn local(&self, col: usize) -> Poly {
        Poly::var(col as u32)
    }
    fn next(&self, col: usize) -> Poly {
        Poly::var(self.w + col as u32)
    }
    fn periodic(&self, idx: usize) -> Poly {
        Poly::c(lift(self.periodic[idx]))
    }
    fn public(&self, idx: usize) -> Poly {
        Poly::var(2 * self.w + idx as u32)
    }
    fn constant(&self, v: u32) -> Poly {
        Poly::c(lift(v))
    }
    fn is_first_row(&self) -> Poly {
        Poly::c(0)
    }
    fn is_last_row(&self) -> Poly {
        Poly::c(0)
    }
    fn is_transition(&self) -> Poly {
        Poly::c(1)
    }
    fn assert_zero(&mut self, e: Poly) {
        self.out.push(e);
    }
    fn scale(&self, e: Poly, c: u32) -> Poly {
        e.scaled(&BigInt::from(lift(c)))
    }
    fn bilinear_local(&self, u: &[usize], v: &[usize], k: impl Fn(usize, usize) -> u32) -> Poly {
        Poly::var(self.table_id(u, v, &k))
    }
}

/// The table term of limb `i` as the constraint code builds it (same cells
/// and coefficient table as `ec::table_limb`).
fn spec_table(b: &PolyBuilder, i: usize) -> Poly {
    let u: Vec<usize> = (0..16).map(|v| cols::OH01 + v).collect();
    let v: Vec<usize> = (0..12).map(|j| cols::OH2C + j).collect();
    let k = |a: usize, cw: usize| ec::comb_table::COMB[a + 16 * (cw % 4)][cw / 4][i] as u32;
    Poly::var(b.table_id(&u, &v, &k))
}

/// Deliberate errors in the specification, to show the check is not vacuous.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tamper {
    None,
    NegateD,
    CFromLocalRow,
    DropTable,
}

/// Checks multiplication `m` at the iteration starting at `base`.
pub(crate) fn check_mul(m: usize, base: usize, tamper: Tamper, mutation: &Mutation) -> Result<(), std::string::String> {
    let air = key_air();
    let table = air.periodic_columns();
    let w = air.width() as u32;
    let row = base + 2 * m;
    let mut b = PolyBuilder { w, periodic: mutation.periodic(&table, row), tables: Default::default(), out: vec![] };
    mutation.eval(&air, &mut b);
    let eqs: Vec<Poly> = b.out[conv_range()].to_vec();

    let two8 = |k: usize| BigInt::one() << (8 * k);
    let spec = &PROGRAM[m];
    let pub_x = crate::keyed::PUB_X as u32;
    let pub_y = crate::keyed::PUB_Y as u32;
    let mut a = Poly::default();
    let mut bb = Poly::default();
    let mut d = Poly::default();
    let mut c = Poly::default();
    for i in 0..ec::NL {
        let mut ai = Poly::c(0);
        let mut bi = Poly::c(0);
        let mut di = Poly::c(0);
        for s in 0..ec::SLOTS {
            let r = Poly::var(cols::slot(s, i) as u32);
            ai = ai + r.scaled(&BigInt::from(spec.a[s]));
            bi = bi + r.scaled(&BigInt::from(spec.b[s]));
            let ds = if tamper == Tamper::NegateD { -spec.d[s] } else { spec.d[s] };
            di = di + r.scaled(&BigInt::from(ds));
        }
        ai = ai + Poly::var(2 * w + pub_x + i as u32).scaled(&BigInt::from(spec.a_xp));
        ai = ai + Poly::var(2 * w + pub_y + i as u32).scaled(&BigInt::from(spec.a_yp));
        // Every coordinate's table term is present; `oh2c` of the unselected
        // coordinates is pinned to 0 by `oh2c = GAMMA · oh2`.
        if tamper != Tamper::DropTable {
            bi = bi + spec_table(&b, i);
        }
        let mut ci = Poly::c(0);
        for j in 0..ec::C_DIGITS {
            let row = if tamper == Tamper::CFromLocalRow { 0 } else { w };
            ci = ci + Poly::var(row + cols::c_digit(i, j) as u32).scaled(&(BigInt::one() << (2 * j)));
        }
        a = a.add_scaled(&ai, &two8(i));
        bb = bb.add_scaled(&bi, &two8(i));
        d = d.add_scaled(&di, &two8(i));
        c = c.add_scaled(&ci, &two8(i));
    }
    let mut s = Poly::default();
    for (k, e) in eqs.iter().enumerate() {
        s = s.add_scaled(e, &two8(k));
    }
    let residue = s - (a * bb - d - c);
    let two_q = (BigInt::one() << 256) - 38;
    match residue.0.iter().find(|&(_, coef)| !BigInt::is_zero(&(coef % &two_q))) {
        None => Ok(()),
        Some((mono, coef)) => Err(std::format!("multiplication {m}: coefficient {coef} of {mono:?} is not divisible by 2q")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rayon::prelude::*;

    #[test]
    fn every_multiplication_is_correct_mod_2q() {
        let firsts = [ec::START, ec::START + ec::PERIOD * (ec::ITERS - 1)];
        let jobs: Vec<(usize, usize)> = firsts.iter().flat_map(|&f| (0..ec::MULS).map(move |m| (m, f))).collect();
        let errs: Vec<_> = jobs.par_iter().filter_map(|&(m, f)| check_mul(m, f, Tamper::None, &Mutation::NONE).err()).collect();
        assert!(errs.is_empty(), "{errs:#?}");
    }

    /// The check is not vacuous: each wiring error in the specification
    /// breaks the identity (only the public-key checks 14 and 15 have a `d`
    /// term; multiplication 9 reads the table).
    #[test]
    fn identity_detects_wrong_wiring() {
        for (m, t) in [(14, Tamper::NegateD), (4, Tamper::CFromLocalRow), (9, Tamper::DropTable)] {
            assert!(check_mul(m, ec::START, t, &Mutation::NONE).is_err(), "{t:?} not detected");
        }
    }
}
