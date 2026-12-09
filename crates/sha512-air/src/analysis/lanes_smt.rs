//! Z3: the lane constraints consume exactly the clamped scalar's bits.
//!
//! For one lane `t`, the constraint code is evaluated over every row from
//! the digest hand-off to the end of the scalar multiplication with symbolic
//! cells. Constraints that involve only lane `t`'s columns (`CUR`, `PEN`,
//! `BITS`) and the digest-bit columns of the hand-off row are kept; the rest
//! of the AIR is dropped (its other cells are left unconstrained, which only
//! weakens the hypotheses). Univariate range checks (`v² − v`,
//! `v(v−1)(v−2)(v−3)`) restrict `v` to their roots (all found, so no other
//! exists in `F_p`); every other kept constraint is linear over `F_p`. Copy
//! constraints are applied by substitution and the remaining unchecked
//! variables (the lane registers) are eliminated by Gaussian elimination
//! over `F_p` — an exact projection onto the range-checked variables. Each
//! remaining equation `e ≡ 0 (mod p)` is given to Z3 as `e = p·k` with `k`
//! over the integers `e` can reach (as exact 64-bit bit-vector arithmetic).
//!
//! Two copies of the lane cells share the digest bits; Z3 shows that they
//! cannot differ in the bit consumed by any of the 42 iterations. With the
//! honest trace as one solution, every accepted trace consumes the honest
//! (clamped-scalar) bits, in the honest order.

use std::collections::{BTreeMap, BTreeSet};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use core::ops::{Add, Mul, Sub};

use super::{Mutation, key_air, lift};
use crate::P;
use crate::builder::ConstraintBuilder;
use crate::ec::{self, cols};

/// A polynomial with `i128` coefficients over global cell ids, or `Dirty`
/// if it involves a cell outside the analyzed set.
#[derive(Clone, Debug)]
enum E {
    Clean(BTreeMap<Vec<u32>, i128>),
    Dirty,
}

impl E {
    fn c(v: i128) -> E {
        let mut m = BTreeMap::new();
        if v != 0 {
            m.insert(vec![], v);
        }
        E::Clean(m)
    }
    fn is_zero(&self) -> bool {
        matches!(self, E::Clean(m) if m.is_empty())
    }
}

fn add(a: &BTreeMap<Vec<u32>, i128>, b: &BTreeMap<Vec<u32>, i128>, k: i128) -> BTreeMap<Vec<u32>, i128> {
    let mut out = a.clone();
    for (m, c) in b {
        let e = out.entry(m.clone()).or_default();
        *e += k * c;
        if *e == 0 {
            out.remove(m);
        }
    }
    out
}

impl Add for E {
    type Output = E;
    fn add(self, o: E) -> E {
        match (self, o) {
            (E::Clean(a), E::Clean(b)) => E::Clean(add(&a, &b, 1)),
            _ => E::Dirty,
        }
    }
}
impl Sub for E {
    type Output = E;
    fn sub(self, o: E) -> E {
        match (self, o) {
            (E::Clean(a), E::Clean(b)) => E::Clean(add(&a, &b, -1)),
            _ => E::Dirty,
        }
    }
}
impl Mul for E {
    type Output = E;
    fn mul(self, o: E) -> E {
        // A zero factor annihilates anything, including unknown cells.
        if self.is_zero() || o.is_zero() {
            return E::c(0);
        }
        match (self, o) {
            (E::Clean(a), E::Clean(b)) => {
                let mut out: BTreeMap<Vec<u32>, i128> = BTreeMap::new();
                for (ma, ca) in &a {
                    for (mb, cb) in &b {
                        let mut m = ma.clone();
                        m.extend_from_slice(mb);
                        m.sort_unstable();
                        *out.entry(m).or_default() += ca * cb;
                    }
                }
                out.retain(|_, c| *c != 0);
                E::Clean(out)
            }
            _ => E::Dirty,
        }
    }
}

struct LaneBuilder<'a> {
    row: usize,
    w: usize,
    periodic: Vec<u32>,
    keep: &'a dyn Fn(usize, usize) -> bool,
    out: Vec<BTreeMap<Vec<u32>, i128>>,
    /// Index of the next constraint, and the indices of those kept.
    idx: usize,
    used: Vec<usize>,
}

impl LaneBuilder<'_> {
    fn cell(&self, row: usize, col: usize) -> E {
        if (self.keep)(row, col) {
            E::Clean(BTreeMap::from([(vec![(row * self.w + col) as u32], 1)]))
        } else {
            E::Dirty
        }
    }
}

impl ConstraintBuilder for LaneBuilder<'_> {
    type Expr = E;
    fn local(&self, col: usize) -> E {
        self.cell(self.row, col)
    }
    fn next(&self, col: usize) -> E {
        self.cell(self.row + 1, col)
    }
    fn periodic(&self, idx: usize) -> E {
        E::c(lift(self.periodic[idx]))
    }
    fn public(&self, _: usize) -> E {
        E::Dirty
    }
    fn constant(&self, v: u32) -> E {
        E::c(lift(v))
    }
    fn is_first_row(&self) -> E {
        E::c(0)
    }
    fn is_last_row(&self) -> E {
        E::c(0)
    }
    fn is_transition(&self) -> E {
        E::c(1)
    }
    fn assert_zero(&mut self, e: E) {
        if let E::Clean(m) = e
            && !m.is_empty()
        {
            self.out.push(m);
            self.used.push(self.idx);
        }
        self.idx += 1;
    }
}

/// Indices of the constraints that enter lane `t`'s query (unmutated); a
/// removal of any other constraint leaves the query unchanged.
pub(crate) fn lane_constraints(t: usize) -> BTreeSet<usize> {
    let air = key_air();
    let table = air.periodic_columns();
    let w = air.width();
    let lane = [cols::CUR + t, cols::PEN + t, cols::BITS + t];
    let dbits: BTreeSet<usize> = (0..4).flat_map(|wd| (0..64).map(move |j| cols::dbit(wd, j))).collect();
    let keep = |row: usize, col: usize| lane.contains(&col) || (row == ec::HANDOFF && dbits.contains(&col));
    let mut used = BTreeSet::new();
    for row in ec::HANDOFF..=ec::ROW_END {
        let mut b = LaneBuilder { row, w, periodic: super::periodic_row(&table, row), keep: &keep, out: vec![], idx: 0, used: vec![] };
        air.eval(&mut b);
        used.extend(b.used);
    }
    used
}

/// SMT-LIB for "two lane-`t` solutions with the same digest bits differ in
/// a consumed bit"; `unsat` proves the lemma. An error if the constraints
/// (with `mutation`) do not have the expected shape (a missing range check,
/// a contradiction).
pub(crate) fn lane_query(t: usize, mutation: &Mutation) -> Result<String, String> {
    let air = key_air();
    let table = air.periodic_columns();
    let w = air.width();
    let lane = [cols::CUR + t, cols::PEN + t, cols::BITS + t];
    let dbits: BTreeSet<usize> = (0..4).flat_map(|wd| (0..64).map(move |j| cols::dbit(wd, j))).collect();
    let keep = |row: usize, col: usize| lane.contains(&col) || (row == ec::HANDOFF && dbits.contains(&col));
    let (first, last) = (ec::HANDOFF, ec::ROW_END);
    let mut cons = Vec::new();
    for row in first..=last {
        let mut b = LaneBuilder { row, w, periodic: mutation.periodic(&table, row), keep: &keep, out: vec![], idx: 0, used: vec![] };
        mutation.eval(&air, &mut b);
        cons.extend(b.out);
    }
    // Copy constraints `x − y = 0` (over cells in [0, p) this is exact
    // equality) are applied by substitution, keeping the query small.
    let mut parent: BTreeMap<u32, u32> = BTreeMap::new();
    fn find(parent: &mut BTreeMap<u32, u32>, x: u32) -> u32 {
        let p = *parent.get(&x).unwrap_or(&x);
        if p == x {
            return x;
        }
        let r = find(parent, p);
        parent.insert(x, r);
        r
    }
    let is_copy = |c: &BTreeMap<Vec<u32>, i128>| {
        c.len() == 2 && c.keys().all(|m| m.len() == 1) && {
            let ks: Vec<i128> = c.values().copied().collect();
            ks[0] == -ks[1]
        }
    };
    for c in cons.iter().filter(|c| is_copy(c)) {
        let ids: Vec<u32> = c.keys().map(|m| m[0]).collect();
        let (a, b) = (find(&mut parent, ids[0]), find(&mut parent, ids[1]));
        if a != b {
            // Keep the smaller id (so a shared digest bit stays the root).
            parent.insert(a.max(b), a.min(b));
        }
    }
    let cons: Vec<BTreeMap<Vec<u32>, i128>> = cons
        .iter()
        .filter(|c| !is_copy(c))
        .map(|c| {
            let mut out: BTreeMap<Vec<u32>, i128> = BTreeMap::new();
            for (m, k) in c {
                let mut m: Vec<u32> = m.iter().map(|&v| find(&mut parent, v)).collect();
                m.sort_unstable();
                *out.entry(m).or_default() += k;
            }
            out.retain(|_, k| *k != 0);
            out
        })
        .filter(|c| !c.is_empty())
        .collect();
    // Shared cells: the hand-off row's digest bits.
    let shared = |id: u32| {
        let (row, col) = (id as usize / w, id as usize % w);
        row == ec::HANDOFF && dbits.contains(&col)
    };
    let p = P as i128;
    let modp = |x: i128| x.rem_euclid(p);

    // Univariate range checks: a univariate polynomial of degree d with d
    // distinct roots among 0..16 has no other root in F_p, so the variable
    // is one of them. Everything else must be linear.
    let mut roots_of: BTreeMap<u32, Vec<i128>> = BTreeMap::new();
    // Linear equations over F_p: variable → coefficient, plus a constant.
    let mut eqs: Vec<(BTreeMap<u32, i128>, i128)> = Vec::new();
    for c in &cons {
        let vars_of: BTreeSet<u32> = c.keys().flat_map(|m| m.iter().copied()).collect();
        let degree = c.keys().map(|m| m.len()).max().unwrap();
        if degree > 1 && vars_of.len() == 1 {
            let v = *vars_of.iter().next().unwrap();
            let roots: Vec<i128> = (0..16i128).filter(|&x| modp(c.iter().map(|(m, k)| k * x.pow(m.len() as u32)).sum()) == 0).collect();
            if roots.len() != degree {
                return Err(format!("univariate lane constraint {c:?}: roots not all found"));
            }
            let e = roots_of.entry(v).or_insert(roots.clone());
            e.retain(|r| roots.contains(r));
        } else {
            if degree > 1 {
                return Err(format!("nonlinear lane constraint {c:?}"));
            }
            let mut lin = BTreeMap::new();
            let mut k0 = 0;
            for (m, &k) in c {
                if m.is_empty() { k0 = modp(k) } else { lin.insert(m[0], modp(k)); }
            }
            eqs.push((lin, k0));
        }
    }

    // Exact projection onto the range-checked variables: eliminate every
    // other variable by Gaussian elimination over F_p.
    let inv = |a: i128| {
        // a^(p−2) mod p
        let (mut r, mut b, mut e) = (1i128, a, p - 2);
        while e > 0 {
            if e & 1 == 1 { r = r * b % p; }
            b = b * b % p;
            e >>= 1;
        }
        r
    };
    let unbounded: Vec<u32> = eqs.iter().flat_map(|(l, _)| l.keys().copied()).filter(|v| !roots_of.contains_key(v)).collect::<BTreeSet<_>>().into_iter().collect();
    for v in unbounded {
        let Some(i) = eqs.iter().position(|(l, _)| l.contains_key(&v)) else { continue };
        let (piv, pk) = eqs.swap_remove(i);
        // v = −(Σ_{u≠v} c_u u + k) / c_v
        let f = modp(-inv(piv[&v]));
        for (l, k) in eqs.iter_mut() {
            let Some(cv) = l.remove(&v) else { continue };
            for (&u, &cu) in &piv {
                if u != v {
                    let e = l.entry(u).or_insert(0);
                    *e = modp(*e + cv * f % p * cu);
                    if *e == 0 { l.remove(&u); }
                }
            }
            *k = modp(*k + cv * f % p * pk);
        }
    }
    if eqs.iter().any(|(l, k)| l.is_empty() && *k != 0) {
        return Err("the lane constraints are contradictory".into());
    }
    // Scaling an equation by a nonzero field element preserves it; use the
    // scaling (by an inverse coefficient) with the smallest lifted
    // coefficients, so the integer encoding below stays small.
    let lift_p = |x: i128| if x > p / 2 { x - p } else { x };
    let eqs: Vec<_> = eqs
        .into_iter()
        .filter(|(l, _)| !l.is_empty())
        .map(|(l, k)| {
            l.values()
                .map(|&c| {
                    let f = inv(c);
                    let l2: BTreeMap<u32, i128> = l.iter().map(|(&v, &x)| (v, x * f % p)).collect();
                    (l2, k * f % p)
                })
                .min_by_key(|(l2, k2)| l2.values().map(|&x| lift_p(x).abs()).sum::<i128>() + lift_p(*k2).abs())
                .unwrap()
        })
        .collect();

    // The query: two copies of the range-checked variables sharing the
    // digest bits; each remaining equation `e ≡ 0 (mod p)` as `e = p·k`.
    let name = |id: u32, copy: char| if shared(id) { format!("d{id}") } else { format!("{copy}{id}") };
    // 64-bit bit-vectors: every quantity below is far smaller than 2^63
    // (range-checked values and small multiples of p), so two's-complement
    // arithmetic is exact and Z3 bit-blasts the query to SAT.
    let bv = |x: i128| if x >= 0 { format!("(_ bv{x} 64)") } else { format!("(bvneg (_ bv{} 64))", -x) };
    let mut s = String::from("(set-logic QF_BV)\n");
    for (&v, roots) in &roots_of {
        for copy in ['a', 'b'] {
            if copy == 'b' && shared(v) {
                continue;
            }
            let n = name(v, copy);
            let alts: Vec<String> = roots.iter().map(|&r| format!("(= {n} {})", bv(r))).collect();
            s += &format!("(declare-const {n} (_ BitVec 64))\n(assert (or {}))\n", alts.join(" "));
        }
    }
    let mut kn = 0;
    for (l, k) in &eqs {
        let (mut lo, mut hi) = (lift_p(*k), lift_p(*k));
        for (v, &c) in l {
            let r = &roots_of[v];
            let (a, b) = (lift_p(c) * r[0], lift_p(c) * r[r.len() - 1]);
            lo += a.min(b);
            hi += a.max(b);
        }
        assert!(lo.abs() < 1 << 60 && hi.abs() < 1 << 60);
        let (klo, khi) = (lo.div_euclid(p) + (lo.rem_euclid(p) != 0) as i128, hi.div_euclid(p));
        for copy in ['a', 'b'] {
            let mut terms: Vec<String> = l.iter().map(|(&v, &c)| format!("(bvmul {} {})", bv(lift_p(c)), name(v, copy))).collect();
            terms.push(bv(lift_p(*k)));
            let lhs = format!("(bvadd {})", terms.join(" "));
            if klo == 0 && khi == 0 {
                s += &format!("(assert (= {lhs} {}))\n", bv(0));
            } else {
                s += &format!(
                    "(declare-const k{kn} (_ BitVec 64))\n(assert (and (bvsle {} k{kn}) (bvsle k{kn} {})))\n(assert (= {lhs} (bvmul {} k{kn})))\n",
                    bv(klo),
                    bv(khi),
                    bv(p)
                );
                kn += 1;
            }
        }
    }
    // The bit consumed by iteration j (constant within the iteration).
    let consumed: Vec<u32> = (0..ec::ITERS).map(|j| find(&mut parent, ((ec::START + ec::PERIOD * j) * w + cols::BITS + t) as u32)).collect();
    if let Some(v) = consumed.iter().find(|v| !roots_of.contains_key(v)) {
        return Err(format!("consumed bit {v} is not range-checked"));
    }
    let diff: Vec<String> = consumed.iter().map(|&v| format!("(not (= {} {}))", name(v, 'a'), name(v, 'b'))).collect();
    // Every variable is bounded: solve as pseudo-Boolean constraints by SAT.
    s += &format!("(assert (or {}))\n(check-sat)\n", diff.join(" "));
    Ok(s)
}

/// At most this many Z3 processes run at once (each can take gigabytes):
/// `STARKRAFT_Z3_JOBS`, default 4.
fn max_z3() -> usize {
    static N: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *N.get_or_init(|| std::env::var("STARKRAFT_Z3_JOBS").ok().and_then(|v| v.parse().ok()).unwrap_or(4).max(1))
}

static Z3_RUNNING: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
static Z3_FREED: std::sync::Condvar = std::sync::Condvar::new();

/// Runs Z3 on `query`; `None` if Z3 is not installed.
pub(crate) fn z3(query: &str) -> Option<String> {
    z3_with(query, &["-T:600", "memory_max_size=8192"])
}

/// Runs Z3 on `query` with extra command-line options (resource limits).
pub(crate) fn z3_with(query: &str, opts: &[&str]) -> Option<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            *Z3_RUNNING.lock().unwrap_or_else(|e| e.into_inner()) -= 1;
            Z3_FREED.notify_one();
        }
    }
    let _slot = {
        let mut n = Z3_RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= max_z3() {
            n = Z3_FREED.wait(n).unwrap_or_else(|e| e.into_inner());
        }
        *n += 1;
        Slot
    };
    let mut child = Command::new("z3").arg("-in").args(opts).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    child.stdin.take().unwrap().write_all(query.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    Some(String::from_utf8_lossy(&out.stdout).trim().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lanes_consume_exactly_the_scalar_bits() {
        use rayon::prelude::*;
        let required = std::env::var("STARKRAFT_REQUIRE_Z3").is_ok();
        let results: Vec<Option<String>> = (0..ec::LANES).into_par_iter().map(|t| z3(&lane_query(t, &Mutation::NONE).unwrap())).collect();
        for (t, r) in results.into_iter().enumerate() {
            match r {
                Some(r) => assert_eq!(r, "unsat", "lane {t}: consumed bits not determined by the digest bits"),
                None if required => panic!("z3 not found"),
                None => return std::println!("z3 not installed; skipping"),
            }
        }
    }

    /// The query is not vacuous: without the end-of-lanes constraint
    /// (`CUR = 0` once the lane is consumed) the consumed bits are no longer
    /// determined by the digest.
    #[test]
    fn lane_query_detects_missing_constraint() {
        // Simulates a missing constraint: the lanes are no longer required
        // to be exhausted at the end.
        let m = Mutation { drop: None, zero: Some((crate::keyed::periodic::EC + ec::periodic::L_END, ec::ROW_END)) };
        if let Some(r) = z3(&lane_query(0, &m).unwrap()) {
            assert_eq!(r, "sat");
        }
    }
}


