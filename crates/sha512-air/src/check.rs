//! Row-by-row constraint checker over the base field (testing aid).

use alloc::vec::Vec;
use core::ops::{Add, Mul, Sub};

use crate::air::Sha512Air;
use crate::builder::ConstraintBuilder;
use crate::trace::Trace;
use crate::P;

/// A canonical BabyBear value with plain modular arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct M(pub u32);

impl Add for M {
    type Output = M;
    fn add(self, o: M) -> M {
        M(((self.0 as u64 + o.0 as u64) % P as u64) as u32)
    }
}
impl Sub for M {
    type Output = M;
    fn sub(self, o: M) -> M {
        M(((self.0 as u64 + P as u64 - o.0 as u64) % P as u64) as u32)
    }
}
impl Mul for M {
    type Output = M;
    fn mul(self, o: M) -> M {
        M(((self.0 as u64 * o.0 as u64) % P as u64) as u32)
    }
}

struct RowBuilder<'a> {
    local: &'a [u32],
    next: &'a [u32],
    periodic: Vec<u32>,
    public: &'a [u32],
    row: usize,
    height: usize,
    index: usize,
    failures: Vec<(usize, usize)>,
}

impl ConstraintBuilder for RowBuilder<'_> {
    type Expr = M;
    fn local(&self, col: usize) -> M {
        M(self.local[col])
    }
    fn next(&self, col: usize) -> M {
        M(self.next[col])
    }
    fn periodic(&self, idx: usize) -> M {
        M(self.periodic[idx])
    }
    fn public(&self, idx: usize) -> M {
        M(self.public[idx])
    }
    fn constant(&self, value: u32) -> M {
        M(value % P)
    }
    fn is_first_row(&self) -> M {
        M((self.row == 0) as u32)
    }
    fn is_last_row(&self) -> M {
        M((self.row == self.height - 1) as u32)
    }
    fn is_transition(&self) -> M {
        M((self.row != self.height - 1) as u32)
    }
    fn assert_zero(&mut self, e: M) {
        if e.0 != 0 {
            self.failures.push((self.row, self.index));
        }
        self.index += 1;
    }
}

/// Returns every violated `(row, constraint_index)` pair.
pub fn check_constraints(air: &Sha512Air, trace: &Trace, public: &[u32]) -> Vec<(usize, usize)> {
    let table = air.periodic_columns();
    let mut failures = Vec::new();
    let n = trace.height();
    for row in 0..n {
        let mut b = RowBuilder {
            local: trace.row(row),
            next: trace.row((row + 1) % n),
            periodic: table.iter().map(|c| c[row % c.len()]).collect(),
            public,
            row,
            height: n,
            index: 0,
            failures: Vec::new(),
        };
        air.eval(&mut b);
        failures.extend(b.failures);
    }
    failures
}

/// Total number of constraints.
pub fn constraint_count(air: &Sha512Air) -> usize {
    struct Counter(usize);
    impl ConstraintBuilder for Counter {
        type Expr = M;
        fn local(&self, _: usize) -> M {
            M(0)
        }
        fn next(&self, _: usize) -> M {
            M(0)
        }
        fn periodic(&self, _: usize) -> M {
            M(0)
        }
        fn public(&self, _: usize) -> M {
            M(0)
        }
        fn constant(&self, v: u32) -> M {
            M(v % P)
        }
        fn is_first_row(&self) -> M {
            M(0)
        }
        fn is_last_row(&self) -> M {
            M(0)
        }
        fn is_transition(&self) -> M {
            M(0)
        }
        fn assert_zero(&mut self, _: M) {
            self.0 += 1;
        }
    }
    let mut c = Counter(0);
    air.eval(&mut c);
    c.0
}
