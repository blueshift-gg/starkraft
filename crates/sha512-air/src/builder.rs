//! A minimal constraint-builder abstraction.
//!
//! The AIR is written once against [`ConstraintBuilder`]. The prover bridges it
//! to Plonky3's `AirBuilder` (symbolic degree analysis, quotient computation,
//! reference verification); the native/on-chain verifier implements it over the
//! quartic extension to fold the constraints at the out-of-domain point.
//!
//! Every implementation must see the constraints in the same order, because
//! the verifier folds them as `acc = acc * alpha + c` exactly like Plonky3's
//! `VerifierConstraintFolder`.

use core::ops::{Add, Mul, Sub};

pub trait ConstraintBuilder {
    type Expr: Clone + Add<Output = Self::Expr> + Sub<Output = Self::Expr> + Mul<Output = Self::Expr>;

    /// Value of main-trace column `col` in the current row.
    fn local(&self, col: usize) -> Self::Expr;
    /// Value of main-trace column `col` in the next row.
    fn next(&self, col: usize) -> Self::Expr;
    /// Value of periodic column `idx` in the current row.
    fn periodic(&self, idx: usize) -> Self::Expr;
    /// Public input `idx`.
    fn public(&self, idx: usize) -> Self::Expr;
    /// A base-field constant given by its canonical representative.
    fn constant(&self, value: u32) -> Self::Expr;
    fn is_first_row(&self) -> Self::Expr;
    fn is_last_row(&self) -> Self::Expr;
    fn is_transition(&self) -> Self::Expr;
    /// Records the constraint `e = 0`.
    fn assert_zero(&mut self, e: Self::Expr);

    /// `e * c` for a small canonical constant `c`. Implementations may
    /// override this with a cheaper scalar multiplication.
    fn scale(&self, e: Self::Expr, c: u32) -> Self::Expr {
        e * self.constant(c)
    }

    /// `e + c` for a canonical constant `c`.
    fn add_const(&self, e: Self::Expr, c: u32) -> Self::Expr {
        e + self.constant(c)
    }

    /// `e * e`. Implementations may override this with a cheaper squaring.
    fn square(&self, e: Self::Expr) -> Self::Expr {
        e.clone() * e
    }

    /// Asserts, for `k = 0..32` in order,
    /// `Σ_{i+j=k} a_i b_j + fold · Σ_{i+j=k+32} a_i b_j + r_k = 0`.
    /// The verifier overrides this with an `O(n)` evaluation of the
    /// α-weighted sum of the 32 constraints.
    fn assert_folded_conv(
        &mut self,
        a: &[Self::Expr; 32],
        b: &[Self::Expr; 32],
        mut r: impl FnMut(&Self, usize) -> Self::Expr,
        fold: u32,
    ) where
        Self: Sized,
    {
        for k in 0..32 {
            let mut u = a[0].clone() * b[k].clone();
            for i in 1..=k {
                u = u + a[i].clone() * b[k - i].clone();
            }
            if k < 31 {
                let mut hi = a[k + 1].clone() * b[31].clone();
                for i in (k + 2)..32 {
                    hi = hi + a[i].clone() * b[32 + k - i].clone();
                }
                u = u + self.scale(hi, fold);
            }
            let rk = r(self, k);
            self.assert_zero(u + rk);
        }
    }

    /// Asserts `sel · e = 0` for every `e` asserted by `f` (through the
    /// [`Gated`] wrapper). The verifier factors `sel` out of the block.
    fn assert_gated(&mut self, sel: Self::Expr, f: impl FnOnce(&mut Gated<'_, Self>))
    where
        Self: Sized,
    {
        let mut g = Gated { inner: self, sel: Some(sel) };
        f(&mut g);
    }

    /// `Σ_{a,b} k(a, b) · local(u[a]) · local(v[b])` with `k < 2^8`,
    /// `u.len() <= 16`. The verifier overrides this with lazy reduction.
    fn bilinear_local(&self, u: &[usize], v: &[usize], k: impl Fn(usize, usize) -> u32) -> Self::Expr {
        let mut acc = self.constant(0);
        for (bi, &vc) in v.iter().enumerate() {
            let mut inner = self.constant(0);
            for (ai, &uc) in u.iter().enumerate() {
                let c = k(ai, bi);
                if c != 0 {
                    inner = inner + self.scale(self.local(uc), c);
                }
            }
            acc = acc + self.local(vc) * inner;
        }
        acc
    }

    /// `Σ k · local(col)` over `(col, k)` with `k < 2^22` and at most 512
    /// terms. Implementations may override this with lazy reduction.
    fn lin_local(&self, terms: &[(usize, u32)]) -> Self::Expr {
        let mut acc = self.scale(self.local(terms[0].0), terms[0].1);
        for &(c, k) in &terms[1..] {
            acc = acc + self.scale(self.local(c), k);
        }
        acc
    }

    /// Like [`Self::lin_local`] on the next row.
    fn lin_next(&self, terms: &[(usize, u32)]) -> Self::Expr {
        let mut acc = self.scale(self.next(terms[0].0), terms[0].1);
        for &(c, k) in &terms[1..] {
            acc = acc + self.scale(self.next(c), k);
        }
        acc
    }
}

/// A builder whose constraints are all multiplied by `sel` (or passed through
/// when `sel` is `None`, for builders that apply the selector themselves).
pub struct Gated<'a, B: ConstraintBuilder> {
    pub inner: &'a mut B,
    pub sel: Option<B::Expr>,
}

impl<B: ConstraintBuilder> ConstraintBuilder for Gated<'_, B> {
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
        match &self.sel {
            Some(s) => self.inner.assert_zero(s.clone() * e),
            None => self.inner.assert_zero(e),
        }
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
}

/// Extension methods implemented generically on top of [`ConstraintBuilder`].
pub trait BuilderExt: ConstraintBuilder {
    fn zero(&self) -> Self::Expr {
        self.constant(0)
    }

    fn one(&self) -> Self::Expr {
        self.constant(1)
    }

    /// `x * (x - 1)`, as `x^2 - x`.
    fn is_bool(&self, x: Self::Expr) -> Self::Expr {
        self.square(x.clone()) - x
    }

    /// `x XOR y = x + y - 2xy` on bits.
    fn xor2(&self, x: Self::Expr, y: Self::Expr) -> Self::Expr {
        let xy = x.clone() * y.clone();
        x + y - self.scale(xy, 2)
    }

    /// `x XOR y XOR z` on bits: `(x ^ y) ^ z` with two multiplications. As a
    /// polynomial this equals `x + y + z - 2(xy + xz + yz) + 4xyz` (degree 3).
    fn xor3(&self, x: Self::Expr, y: Self::Expr, z: Self::Expr) -> Self::Expr {
        let t = self.xor2(x, y);
        self.xor2(t, z)
    }
}

impl<B: ConstraintBuilder + ?Sized> BuilderExt for B {}
