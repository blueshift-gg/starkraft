//! Static analyses of the AIR, run as tests. Every analysis evaluates the
//! constraint code itself (`Sha512Air::eval`) with a purpose-built
//! [`ConstraintBuilder`], so it cannot drift from what the prover and both
//! verifiers enforce.
//!
//! * [`free_cells`]: which trace cells no constraint reads (changing such a
//!   cell alone keeps every constraint satisfied).
//! * [`bounds`]: interval bounds of every scalar-multiplication constraint
//!   over the integers, so a field equation is an integer equation.
//! * [`mul_proof`]: the multiplication constraints imply
//!   `a·b − d − c ≡ 0 (mod 2q)`, as an exact polynomial identity.
//! * [`lanes_smt`]: Z3 proves the lane constraints consume exactly the
//!   clamped scalar's bits.
//! * [`unique`]: every cell outside a reviewed set is uniquely determined by
//!   the witness inputs (and, for the preimage layout, the public digest is
//!   too), row by row.
//! * [`mutations`]: the analyses above are not vacuous: removing any single
//!   constraint, or a selector on one row, is detected by at least one.

mod bounds;
mod free_cells;
mod lanes_smt;
mod mul_proof;
mod mutations;
mod unique;

use std::vec::Vec;

use crate::air::Sha512Air;
use crate::builder::ConstraintBuilder;

/// A test-only weakening of the AIR, applied by every analysis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Mutation {
    /// Constraint `i` (in evaluation order within a row) replaced by `0` on
    /// every row: the constraint polynomial is removed from the AIR.
    pub drop: Option<usize>,
    /// Periodic column `c` set to 0 on row `r`: every constraint gated by it
    /// is switched off on that row.
    pub zero: Option<(usize, usize)>,
}

impl Mutation {
    pub(crate) const NONE: Mutation = Mutation { drop: None, zero: None };

    /// Periodic values of every column at `row`, mutated.
    pub(crate) fn periodic(&self, table: &[Vec<u32>], row: usize) -> Vec<u32> {
        let mut v = periodic_row(table, row);
        if let Some((c, r)) = self.zero
            && r == row
        {
            v[c] = 0;
        }
        v
    }

    /// Evaluates the AIR's constraints on `b`, with the dropped constraint
    /// replaced by `0` (so constraint indices do not shift).
    pub(crate) fn eval<B: ConstraintBuilder>(&self, air: &Sha512Air, b: &mut B) {
        match self.drop {
            None => air.eval(b),
            Some(drop) => air.eval(&mut Masked { inner: b, idx: 0, drop }),
        }
    }
}

/// Forwards everything to `inner` except constraint `drop`, which becomes 0.
/// The block methods (`assert_folded_conv`, `assert_gated`) use their
/// default implementations, so each of their constraints is counted.
struct Masked<'a, B: ConstraintBuilder> {
    inner: &'a mut B,
    idx: usize,
    drop: usize,
}

impl<B: ConstraintBuilder> ConstraintBuilder for Masked<'_, B> {
    type Expr = B::Expr;
    fn local(&self, col: usize) -> B::Expr {
        self.inner.local(col)
    }
    fn next(&self, col: usize) -> B::Expr {
        self.inner.next(col)
    }
    fn periodic(&self, idx: usize) -> B::Expr {
        self.inner.periodic(idx)
    }
    fn public(&self, idx: usize) -> B::Expr {
        self.inner.public(idx)
    }
    fn constant(&self, value: u32) -> B::Expr {
        self.inner.constant(value)
    }
    fn is_first_row(&self) -> B::Expr {
        self.inner.is_first_row()
    }
    fn is_last_row(&self) -> B::Expr {
        self.inner.is_last_row()
    }
    fn is_transition(&self) -> B::Expr {
        self.inner.is_transition()
    }
    fn assert_zero(&mut self, e: B::Expr) {
        let e = if self.idx == self.drop { self.inner.constant(0) } else { e };
        self.inner.assert_zero(e);
        self.idx += 1;
    }
    fn scale(&self, e: B::Expr, c: u32) -> B::Expr {
        self.inner.scale(e, c)
    }
    fn add_const(&self, e: B::Expr, c: u32) -> B::Expr {
        self.inner.add_const(e, c)
    }
    fn square(&self, e: B::Expr) -> B::Expr {
        self.inner.square(e)
    }
    fn bilinear_local(&self, u: &[usize], v: &[usize], k: impl Fn(usize, usize) -> u32) -> B::Expr {
        self.inner.bilinear_local(u, v, k)
    }
    fn lin_local(&self, terms: &[(usize, u32)]) -> B::Expr {
        self.inner.lin_local(terms)
    }
    fn lin_next(&self, terms: &[(usize, u32)]) -> B::Expr {
        self.inner.lin_next(terms)
    }
}

/// Periodic values of every column at `row`.
pub(crate) fn periodic_row(table: &[Vec<u32>], row: usize) -> Vec<u32> {
    table.iter().map(|c| c[row % c.len()]).collect()
}

/// A field constant as a signed integer in `(−p/2, p/2]`.
pub(crate) fn lift(v: u32) -> i128 {
    let v = (v % crate::P) as i128;
    if v > (crate::P / 2) as i128 { v - crate::P as i128 } else { v }
}

pub(crate) fn key_air() -> Sha512Air {
    Sha512Air::new(crate::Layout::KeyProof)
}
