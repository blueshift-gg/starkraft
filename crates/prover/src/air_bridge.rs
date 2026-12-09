//! Bridges [`sha512_air::ConstraintBuilder`] to Plonky3's `AirBuilder`.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use sha512_air::{ConstraintBuilder, Sha512Air};

use crate::p3_config::Val;

/// Plonky3 view of the SHA-512 AIR.
#[derive(Clone)]
pub struct P3Air {
    pub air: Sha512Air,
    periodic: Vec<Vec<Val>>,
}

impl P3Air {
    pub fn new(air: Sha512Air) -> Self {
        let periodic = air
            .periodic_columns()
            .iter()
            .map(|c| c.iter().map(|&v| Val::from_u32(v)).collect())
            .collect();
        Self { air, periodic }
    }
}

impl BaseAir<Val> for P3Air {
    fn width(&self) -> usize {
        self.air.width()
    }

    fn num_public_values(&self) -> usize {
        self.air.num_public_values()
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

struct Bridge<'a, AB: AirBuilder<F = Val>> {
    inner: &'a mut AB,
    local: Vec<AB::Var>,
    next: Vec<AB::Var>,
}

impl<AB: AirBuilder<F = Val>> ConstraintBuilder for Bridge<'_, AB> {
    type Expr = AB::Expr;

    fn local(&self, col: usize) -> AB::Expr {
        self.local[col].into()
    }
    fn next(&self, col: usize) -> AB::Expr {
        self.next[col].into()
    }
    fn periodic(&self, idx: usize) -> AB::Expr {
        self.inner.periodic_values()[idx].into()
    }
    fn public(&self, idx: usize) -> AB::Expr {
        self.inner.public_values()[idx].into()
    }
    fn constant(&self, value: u32) -> AB::Expr {
        AB::Expr::from(Val::from_u32(value))
    }
    fn is_first_row(&self) -> AB::Expr {
        self.inner.is_first_row()
    }
    fn is_last_row(&self) -> AB::Expr {
        self.inner.is_last_row()
    }
    fn is_transition(&self) -> AB::Expr {
        self.inner.is_transition()
    }
    fn assert_zero(&mut self, e: AB::Expr) {
        self.inner.assert_zero(e);
    }
    fn scale(&self, e: AB::Expr, c: u32) -> AB::Expr {
        e * Val::from_u32(c)
    }
    fn add_const(&self, e: AB::Expr, c: u32) -> AB::Expr {
        e + Val::from_u32(c)
    }
}

impl<AB: AirBuilder<F = Val>> Air<AB> for P3Air {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        // One evaluation (a packed builder covers several rows).
        crate::progress::add(crate::progress::Work::Constraint, 1);
        let mut bridge = Bridge { inner: builder, local, next };
        self.air.eval(&mut bridge);
    }
}
