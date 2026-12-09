//! Free-cell inventory: the trace cells that no constraint reads.
//!
//! Every constraint is evaluated at every row of an honest trace together
//! with its gradient (sparse, over the window's `2·W` cells). A cell is
//! *read* if some constraint of the window where it is `local`, or of the
//! previous window where it is `next`, has a nonzero partial derivative in
//! it. Cells with a zero gradient everywhere are re-checked exactly: the cell
//! is changed to a random value and both windows are re-evaluated. A cell
//! that passes is *free*: its value is unconstrained, so it cannot influence
//! anything the statement depends on. The free set is compared with a
//! reviewed snapshot (`free_cells_*.txt`), so a change to the AIR that frees
//! a cell (for instance a dropped constraint) fails the test until reviewed.

use std::collections::BTreeMap;
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use core::ops::{Add, Mul, Sub};

use super::Mutation;
use crate::P;
use crate::air::Sha512Air;
use crate::builder::ConstraintBuilder;
use crate::check::M;
use crate::trace::{Trace, generate_trace, statement_for};

use rayon::prelude::*;

const PP: u64 = P as u64;

/// A value with its sparse gradient (cell id → coefficient, sorted, nonzero).
#[derive(Clone, Debug)]
struct G {
    v: u64,
    g: Vec<(u32, u32)>,
}

fn merge(a: &[(u32, u32)], ka: u64, b: &[(u32, u32)], kb: u64) -> Vec<(u32, u32)> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    let push = |out: &mut Vec<(u32, u32)>, id: u32, c: u64| {
        if c != 0 {
            out.push((id, c as u32));
        }
    };
    while i < a.len() || j < b.len() {
        if j == b.len() || (i < a.len() && a[i].0 < b[j].0) {
            push(&mut out, a[i].0, a[i].1 as u64 * ka % PP);
            i += 1;
        } else if i == a.len() || b[j].0 < a[i].0 {
            push(&mut out, b[j].0, b[j].1 as u64 * kb % PP);
            j += 1;
        } else {
            push(&mut out, a[i].0, (a[i].1 as u64 * ka + b[j].1 as u64 * kb) % PP);
            i += 1;
            j += 1;
        }
    }
    out
}

impl Add for G {
    type Output = G;
    fn add(self, o: G) -> G {
        G { v: (self.v + o.v) % PP, g: merge(&self.g, 1, &o.g, 1) }
    }
}
impl Sub for G {
    type Output = G;
    fn sub(self, o: G) -> G {
        G { v: (self.v + PP - o.v) % PP, g: merge(&self.g, 1, &o.g, PP - 1) }
    }
}
impl Mul for G {
    type Output = G;
    fn mul(self, o: G) -> G {
        G { v: self.v * o.v % PP, g: merge(&self.g, o.v, &o.g, self.v) }
    }
}

/// No constraint index.
const NONE: u16 = u16::MAX;

struct GradBuilder<'a> {
    local: &'a [u32],
    next: &'a [u32],
    periodic: Vec<u32>,
    public: &'a [u32],
    row: usize,
    height: usize,
    /// Index of the next constraint.
    idx: u16,
    /// Per window cell (local `c`, next `W + c`): up to two distinct indices
    /// of constraints with a nonzero derivative in it.
    read: Vec<[u16; 2]>,
}

/// Adds `i` to a set of at most two distinct indices (a third is dropped:
/// two already make the cell robust to any single removal).
fn add_reader(s: &mut [u16; 2], i: u16) {
    if s[0] == NONE {
        s[0] = i;
    } else if s[0] != i && s[1] == NONE {
        s[1] = i;
    }
}

impl ConstraintBuilder for GradBuilder<'_> {
    type Expr = G;
    fn local(&self, col: usize) -> G {
        G { v: self.local[col] as u64, g: vec![(col as u32, 1)] }
    }
    fn next(&self, col: usize) -> G {
        G { v: self.next[col] as u64, g: vec![((self.local.len() + col) as u32, 1)] }
    }
    fn periodic(&self, idx: usize) -> G {
        G { v: self.periodic[idx] as u64, g: Vec::new() }
    }
    fn public(&self, idx: usize) -> G {
        G { v: self.public[idx] as u64, g: Vec::new() }
    }
    fn constant(&self, value: u32) -> G {
        G { v: (value % P) as u64, g: Vec::new() }
    }
    fn is_first_row(&self) -> G {
        self.constant((self.row == 0) as u32)
    }
    fn is_last_row(&self) -> G {
        self.constant((self.row == self.height - 1) as u32)
    }
    fn is_transition(&self) -> G {
        self.constant((self.row != self.height - 1) as u32)
    }
    fn assert_zero(&mut self, e: G) {
        assert_eq!(e.v, 0, "honest trace violates a constraint at row {}", self.row);
        for (id, _) in e.g {
            add_reader(&mut self.read[id as usize], self.idx);
        }
        self.idx += 1;
    }
}

/// Whether every constraint of window `row` holds over rows `(local, next)`.
#[allow(clippy::too_many_arguments)]
fn window_ok(air: &Sha512Air, local: &[u32], next: &[u32], n: usize, table: &[Vec<u32>], public: &[u32], row: usize, m: &Mutation) -> bool {
    struct B<'a> {
        local: &'a [u32],
        next: &'a [u32],
        periodic: Vec<u32>,
        public: &'a [u32],
        row: usize,
        height: usize,
        ok: bool,
    }
    impl ConstraintBuilder for B<'_> {
        type Expr = M;
        fn local(&self, c: usize) -> M {
            M(self.local[c])
        }
        fn next(&self, c: usize) -> M {
            M(self.next[c])
        }
        fn periodic(&self, i: usize) -> M {
            M(self.periodic[i])
        }
        fn public(&self, i: usize) -> M {
            M(self.public[i])
        }
        fn constant(&self, v: u32) -> M {
            M(v % P)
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
            self.ok &= e.0 == 0;
        }
    }
    let mut b = B { local, next, periodic: m.periodic(table, row), public, row, height: n, ok: true };
    m.eval(air, &mut b);
    b.ok
}

/// Which constraints read which cells of an honest trace.
pub(crate) struct Readers {
    air: Sha512Air,
    trace: Trace,
    public: Vec<u32>,
    table: Vec<Vec<u32>>,
    /// Per cell: up to two distinct indices of constraints reading it.
    idx: Vec<[u16; 2]>,
    /// Per cell: read by the window where it is `local` / `next`.
    by_local: Vec<bool>,
    by_next: Vec<bool>,
    /// The free cells.
    pub free: Vec<(usize, usize)>,
}

impl Readers {
    fn grad_window(&self, row: usize, m: &Mutation) -> Vec<[u16; 2]> {
        let (n, w) = (self.trace.height(), self.trace.width);
        let mut b = GradBuilder {
            local: self.trace.row(row),
            next: self.trace.row((row + 1) % n),
            periodic: m.periodic(&self.table, row),
            public: &self.public,
            row,
            height: n,
            idx: 0,
            read: vec![[NONE; 2]; 2 * w],
        };
        m.eval(&self.air, &mut b);
        b.read
    }

    /// The cells of `cells` that are free under `m`: changing one alone (to
    /// two random values) keeps both windows that contain it satisfied.
    fn exact(&self, cells: Vec<(usize, usize)>, m: &Mutation) -> Vec<(usize, usize)> {
        let t = &self.trace;
        let (n, w) = (t.height(), t.width);
        cells
            .into_par_iter()
            .filter(|&(row, c)| {
                let prev = (row + n - 1) % n;
                let mut x = 0x9e37_79b9u64 ^ ((row * w + c) as u64).wrapping_mul(0x2545_f491_4f6c_dd1d);
                (0..2).all(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    let mut cur = t.row(row).to_vec();
                    cur[c] = (x % PP) as u32;
                    window_ok(&self.air, &cur, t.row((row + 1) % n), n, &self.table, &self.public, row, m)
                        && window_ok(&self.air, t.row(prev), &cur, n, &self.table, &self.public, prev, m)
                })
            })
            .collect()
    }

    /// Whether the honest trace satisfies the constraints mutated by `m`
    /// (always, for a removal; a selector that multiplexes two constraints
    /// changes them instead of weakening them).
    pub(crate) fn honest_ok(&self, m: &Mutation) -> bool {
        let t = &self.trace;
        let n = t.height();
        match m.zero {
            None => true,
            Some((_, r)) => window_ok(&self.air, t.row(r), t.row((r + 1) % n), n, &self.table, &self.public, r, m),
        }
    }

    /// The cells that become free under `m` (not free without it).
    pub(crate) fn new_free(&self, m: &Mutation) -> Vec<(usize, usize)> {
        let (n, w) = (self.trace.height(), self.trace.width);
        let mut cand = Vec::new();
        if let Some(i) = m.drop {
            let i = i as u16;
            cand.extend((0..n * w).filter(|&id| self.idx[id] == [i, NONE]).map(|id| (id / w, id % w)));
        }
        if let Some((_, r0)) = m.zero {
            let read = self.grad_window(r0, m);
            for c in 0..w {
                if read[c][0] == NONE && !self.by_next[r0 * w + c] && self.by_local[r0 * w + c] {
                    cand.push((r0, c));
                }
                let r1 = (r0 + 1) % n;
                if read[w + c][0] == NONE && !self.by_local[r1 * w + c] && self.by_next[r1 * w + c] {
                    cand.push((r1, c));
                }
            }
        }
        self.exact(cand, m)
    }
}

/// Which constraints read which cells of the honest trace of `air` for `seed`.
pub(crate) fn readers(air: &Sha512Air, seed: &[u8; 32]) -> Readers {
    let trace = generate_trace(air, seed);
    let (_, public) = statement_for(air, seed, &[0u8; 32]);
    let table = air.periodic_columns();
    let (n, w) = (trace.height(), trace.width);
    let mut r =
        Readers { air: air.clone(), trace, public, table, idx: vec![[NONE; 2]; n * w], by_local: vec![false; n * w], by_next: vec![false; n * w], free: Vec::new() };
    let per_row: Vec<Vec<[u16; 2]>> = (0..n).into_par_iter().map(|row| r.grad_window(row, &Mutation::NONE)).collect();
    for (row, rd) in per_row.iter().enumerate() {
        for c in 0..w {
            let (a, b) = (row * w + c, ((row + 1) % n) * w + c);
            for &i in rd[c].iter().filter(|&&i| i != NONE) {
                add_reader(&mut r.idx[a], i);
                r.by_local[a] = true;
            }
            for &i in rd[w + c].iter().filter(|&&i| i != NONE) {
                add_reader(&mut r.idx[b], i);
                r.by_next[b] = true;
            }
        }
    }
    // Exact re-check of every zero-gradient cell.
    let cand: Vec<(usize, usize)> = (0..n * w).filter(|&id| r.idx[id][0] == NONE).map(|id| (id / w, id % w)).collect();
    r.free = r.exact(cand, &Mutation::NONE);
    r
}

/// The free cells of an honest trace of `air`, as `(row, col)`.
pub(crate) fn free_cells(air: &Sha512Air, seed: &[u8; 32]) -> Vec<(usize, usize)> {
    readers(air, seed).free
}

/// Compact text form: one line per column, listing row ranges.
pub(crate) fn render(free: &[(usize, usize)]) -> String {
    let mut by_col: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &(r, c) in free {
        by_col.entry(c).or_default().push(r);
    }
    let mut out = String::new();
    for (c, rows) in by_col {
        let mut ranges = Vec::new();
        let mut i = 0;
        while i < rows.len() {
            let mut j = i;
            while j + 1 < rows.len() && rows[j + 1] == rows[j] + 1 {
                j += 1;
            }
            ranges.push(if i == j { format!("{}", rows[i]) } else { format!("{}-{}", rows[i], rows[j]) });
            i = j + 1;
        }
        out += &format!("col {c}: rows {}\n", ranges.join(","));
    }
    out
}

use crate::ec::{self, cols};

/// The reviewed free-cell classes. Anything else is a candidate missing
/// constraint.
pub(crate) fn allowed(layout: crate::Layout, row: usize, col: usize) -> Option<&'static str> {
    use crate::narrow6::cols::{Q, WIDTH};
    let sha_rows = row < crate::narrow6::HEIGHT;
    if sha_rows && (Q..WIDTH).contains(&col) {
        // `Q`/`T` hold the schedule and compression temporaries only on
        // the rows of each six-row round that use them.
        return Some("SHA temporaries Q/T on rows that do not use them");
    }
    if layout == crate::Layout::KeyProof {
        if sha_rows && col >= cols::SLOT_HI && row != ec::HANDOFF {
            // Scalar-multiplication columns above the SHA width, unused
            // in the SHA rows (the lanes are carried from the hand-off).
            if !((cols::CUR..cols::BITS).contains(&col) && row > ec::HANDOFF) {
                return Some("scalar-multiplication columns in the SHA rows");
            }
        }
        if row == ec::HANDOFF && (cols::dbit(3, 63) + 1..cols::OH2C).contains(&col) {
            // Past the last digest bit on the hand-off row (`OH2C` is
            // pinned to 0 there by its own constraint).
            return Some("columns past the digest bits on the hand-off row");
        }
        if row == keyed_last() && (cols::OH0..cols::OH2C).contains(&col) {
            // One-hot columns are gated by `TAU`, which is 0 on the last
            // trace row (no multiplication reads them there).
            return Some("one-hots on the last row");
        }
    }
    None
}

fn keyed_last() -> usize {
    crate::keyed::HEIGHT - 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(layout: crate::Layout) {
        let air = Sha512Air::new(layout);
        for seed in [[0x42u8; 32], [0x9d; 32]] {
            let free = free_cells(&air, &seed);
            let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
            let mut unexpected = Vec::new();
            for &(r, c) in &free {
                match allowed(layout, r, c) {
                    Some(k) => *classes.entry(k).or_default() += 1,
                    None => unexpected.push((r, c)),
                }
            }
            std::println!("{layout:?}: {} free cells {classes:?}", free.len());
            assert!(unexpected.is_empty(), "{layout:?}: free cells outside the reviewed classes:\n{}", render(&unexpected));
        }
    }

    #[test]
    fn free_cells_preimage() {
        check(crate::Layout::Narrow6);
    }

    #[test]
    fn free_cells_key() {
        check(crate::Layout::KeyProof);
    }
}
