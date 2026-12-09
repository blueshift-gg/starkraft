//! Row-level uniqueness: every cell outside a reviewed set is a function of
//! the witness inputs.
//!
//! The argument is an induction over *determined* cells. Initially only the
//! witness inputs are determined: the four message words of the preimage
//! (their limbs where they enter the message ring) and, for the key layout,
//! the `c` digits of each multiplication, i.e. the choice of the
//! representative of `a·b − d (mod 2q)` in `[0, 2^256)` (at most two exist;
//! [`super::mul_proof`] shows every choice has the same value mod `q`).
//! Public values are given (key layout) or, for the preimage layout, are
//! unknowns themselves, so that the digest has to be determined too.
//!
//! One step takes a *scope* (a range of rows, optionally restricted to some
//! columns) and evaluates the constraint code of every window touching it
//! with an abstract builder: a determined cell is an opaque known value, an
//! undetermined cell of the scope an unknown, any other cell makes its
//! constraint unusable (dropping constraints only weakens the hypotheses).
//! Of two accepting traces that agree on the determined cells, the
//! differences `Δ` of the unknowns then satisfy:
//!
//! * `Σ c_j Δ_j ≡ 0 (mod p)` for every constraint that is affine in the
//!   unknowns with constant coefficients (the known part cancels);
//! * `Δ_j ∈ [−m_j, m_j]` for an unknown with a univariate range constraint
//!   (`v² − v`, `v(v−1)(v−2)(v−3)`; all roots found, so there is no other).
//!
//! This difference system is solved exactly by sound rules: a single-term
//! equation forces `Δ = 0`; copies of range-checked unknowns are merged;
//! unbounded unknowns are eliminated by Gaussian elimination over `F_p` (an
//! exact projection) and recovered by back-substitution; an equation over
//! range-checked unknowns whose largest scaled term dominates the rest (and
//! that cannot wrap mod `p`) forces that term's `Δ` to 0 (the bit and digit
//! decompositions, carry chains); what remains goes to Z3 (QF_BV, per
//! connected component, under a resource limit: an inconclusive query
//! forces nothing), which reports which `Δ` are forced to 0. A value rule
//! also applies: a constraint without known part whose only root in the box
//! of its range-checked unknowns is a corner fixes all of them (the final
//! public-key check, a sum of digits that must vanish). Every unknown
//! forced to `Δ = 0` becomes determined; the scope is re-evaluated until
//! nothing changes (newly known cells make more constraints affine; Z3 only
//! once the other rules are stuck).
//!
//! Scopes, in dependency order (each is unique given the cells determined
//! before it, so the decomposition is sound):
//!
//! * SHA-512 rows: 19 rows starting at every round (a scheduled word is
//!   written on `k5` and range-checked by its bits 11 rows later; a new
//!   state word's carries are on `k5`, its bits on `k0`/`k1`);
//! * key layout, the lanes: their columns over rows 480..1856 in one scope
//!   (a consumed bit is only fixed by the lane's exhaustion 21 iterations
//!   later);
//! * key layout, the scalar multiplication: 4 rows starting at every
//!   multiplication.
//!
//! The engine runs on the constraint code (`Sha512Air::eval`) for all rows,
//! so the per-row statements "the next row is determined by the previous
//! one" are what it proves for each row type; see the report printed by the
//! tests. Undetermined cells must fall in reviewed classes ([`allowed`]):
//! cells no constraint relates to the inputs (unused carries and
//! temporaries, ring slots before the first message word, rows after the
//! digest or after the last iteration, registers before their first write).
//! Every other cell, in particular the digest (preimage layout), the
//! hand-off, the lanes, every register and the final checks, is a function
//! of the witness inputs.

use std::collections::{BTreeMap, HashMap};
use std::format;
use std::string::String;
use std::sync::Mutex;
use std::vec;
use std::vec::Vec;

use core::ops::{Add, Mul, Sub};

use super::Mutation;
use crate::P;
use crate::air::{Layout, Sha512Air};
use crate::builder::ConstraintBuilder;
use crate::ec::{self, cols};
use crate::narrow6;

const PP: u64 = P as u64;

fn pow(mut b: u64, mut e: u64) -> u64 {
    let mut r = 1;
    b %= PP;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % PP;
        }
        b = b * b % PP;
        e >>= 1;
    }
    r
}

fn inv(a: u64) -> u64 {
    pow(a, PP - 2)
}

fn lift(x: u64) -> i64 {
    if x > PP / 2 { x as i64 - PP as i64 } else { x as i64 }
}

/// A sparse linear form: (variable, nonzero canonical coefficient), sorted.
type Lin = Vec<(u32, u64)>;

fn merge(a: &[(u32, u64)], b: &[(u32, u64)], kb: u64) -> Lin {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        if j == b.len() || (i < a.len() && a[i].0 < b[j].0) {
            out.push(a[i]);
            i += 1;
        } else if i == a.len() || b[j].0 < a[i].0 {
            let c = b[j].1 * kb % PP;
            if c != 0 {
                out.push((b[j].0, c));
            }
            j += 1;
        } else {
            let c = (a[i].1 + b[j].1 * kb) % PP;
            if c != 0 {
                out.push((a[i].0, c));
            }
            i += 1;
            j += 1;
        }
    }
    out
}

/// An abstract constraint value.
#[derive(Clone, Debug)]
pub(crate) enum X {
    /// `Σ coef · unknown + c`, plus an opaque function of determined cells
    /// if `known`.
    Aff { lin: Lin, known: bool, c: u64 },
    /// A univariate polynomial (low degree first, degree ≥ 2) in one unknown.
    Uni { v: u32, p: Vec<u64> },
    /// Anything else (or a cell outside the scope).
    Dirty,
}

impl X {
    fn k(c: u64) -> X {
        X::Aff { lin: Vec::new(), known: false, c: c % PP }
    }
    fn known() -> X {
        X::Aff { lin: Vec::new(), known: true, c: 0 }
    }
    fn var(id: u32) -> X {
        X::Aff { lin: vec![(id, 1)], known: false, c: 0 }
    }
    fn is_zero(&self) -> bool {
        matches!(self, X::Aff { lin, known: false, c: 0 } if lin.is_empty())
    }
    fn konst(&self) -> Option<u64> {
        match self {
            X::Aff { lin, known: false, c } if lin.is_empty() => Some(*c),
            _ => None,
        }
    }
    /// As a univariate polynomial (no variable for a constant).
    fn uni(&self) -> Option<(Option<u32>, Vec<u64>)> {
        match self {
            X::Aff { lin, known: false, c } if lin.len() <= 1 => match lin.first() {
                None => Some((None, vec![*c])),
                Some(&(v, a)) => Some((Some(v), vec![*c, a])),
            },
            X::Uni { v, p } => Some((Some(*v), p.clone())),
            _ => None,
        }
    }
    fn from_uni(v: Option<u32>, mut p: Vec<u64>) -> X {
        while p.last() == Some(&0) {
            p.pop();
        }
        match (p.len(), v) {
            (0, _) => X::k(0),
            (1, _) => X::k(p[0]),
            (2, Some(v)) => X::Aff { lin: vec![(v, p[1])], known: false, c: p[0] },
            (_, Some(v)) => X::Uni { v, p },
            (_, None) => unreachable!(),
        }
    }
    fn scaled(self, k: u64) -> X {
        if k == 0 {
            return X::k(0);
        }
        match self {
            X::Aff { lin, known, c } => X::Aff { lin: lin.into_iter().map(|(v, a)| (v, a * k % PP)).collect(), known, c: c * k % PP },
            X::Uni { v, p } => X::Uni { v, p: p.into_iter().map(|a| a * k % PP).collect() },
            X::Dirty => X::Dirty,
        }
    }
}

fn poly_add(a: &[u64], b: &[u64], kb: u64) -> Vec<u64> {
    (0..a.len().max(b.len())).map(|i| (a.get(i).copied().unwrap_or(0) + kb * b.get(i).copied().unwrap_or(0)) % PP).collect()
}

fn poly_mul(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] = (out[i + j] + x * y) % PP;
        }
    }
    out
}

fn combine(a: X, b: X, kb: u64) -> X {
    match (a, b) {
        (X::Dirty, _) | (_, X::Dirty) => X::Dirty,
        (X::Aff { lin: la, known: ka, c: ca }, X::Aff { lin: lb, known: kb2, c: cb }) => {
            X::Aff { lin: merge(&la, &lb, kb), known: ka || kb2, c: (ca + kb * cb) % PP }
        }
        (a, b) => match (a.uni(), b.uni()) {
            (Some((va, pa)), Some((vb, pb))) if va.is_none() || vb.is_none() || va == vb => {
                X::from_uni(va.or(vb), poly_add(&pa, &pb, kb))
            }
            _ => X::Dirty,
        },
    }
}

impl Add for X {
    type Output = X;
    fn add(self, o: X) -> X {
        combine(self, o, 1)
    }
}
impl Sub for X {
    type Output = X;
    fn sub(self, o: X) -> X {
        combine(self, o, PP - 1)
    }
}
impl Mul for X {
    type Output = X;
    fn mul(self, o: X) -> X {
        // A zero factor annihilates anything, including unusable cells.
        if self.is_zero() || o.is_zero() {
            return X::k(0);
        }
        if let Some(k) = self.konst() {
            return o.scaled(k);
        }
        if let Some(k) = o.konst() {
            return self.scaled(k);
        }
        if let (X::Aff { lin: la, .. }, X::Aff { lin: lb, .. }) = (&self, &o)
            && la.is_empty()
            && lb.is_empty()
        {
            return X::known();
        }
        // Coefficients that depend on known cells are not used.
        match (self.uni(), o.uni()) {
            (Some((va, pa)), Some((vb, pb))) if va == vb => X::from_uni(va, poly_mul(&pa, &pb)),
            _ => X::Dirty,
        }
    }
}

/// How a cell was determined (for the report).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Rule {
    Undetermined = 0,
    /// A witness input.
    Input,
    /// Linear algebra: unit equations, copies, elimination.
    Linear,
    /// A dominant term of a range-checked decomposition.
    Range,
    /// The only root of a constraint in its box is a corner.
    Extremal,
    /// Z3.
    Smt,
}

/// The scope of one step.
struct Scope {
    lo: usize,
    hi: usize,
    /// Restrict the unknowns to these columns (all if `None`).
    cols: Option<Vec<usize>>,
}

struct Ctx<'a> {
    n: usize,
    w: usize,
    det: &'a [Rule],
    scope: &'a Scope,
    in_cols: Vec<bool>,
    pub_vars: bool,
}

impl Ctx<'_> {
    fn cell(&self, row: usize, col: usize) -> X {
        let id = row * self.w + col;
        if self.det[id] != Rule::Undetermined {
            X::known()
        } else if (self.scope.lo..=self.scope.hi).contains(&row) && self.in_cols[col] {
            X::var(id as u32)
        } else {
            X::Dirty
        }
    }
}

struct DB<'a> {
    ctx: &'a Ctx<'a>,
    row: usize,
    periodic: Vec<u32>,
    out: Vec<X>,
    /// Keep every constraint (to find where each one is nonzero).
    raw: bool,
}

impl ConstraintBuilder for DB<'_> {
    type Expr = X;
    fn local(&self, col: usize) -> X {
        self.ctx.cell(self.row, col)
    }
    fn next(&self, col: usize) -> X {
        self.ctx.cell((self.row + 1) % self.ctx.n, col)
    }
    fn periodic(&self, idx: usize) -> X {
        X::k(self.periodic[idx] as u64)
    }
    fn public(&self, idx: usize) -> X {
        let id = self.ctx.n * self.ctx.w + idx;
        if self.ctx.det[id] != Rule::Undetermined || !self.ctx.pub_vars { X::known() } else { X::var(id as u32) }
    }
    fn constant(&self, v: u32) -> X {
        X::k(v as u64)
    }
    fn is_first_row(&self) -> X {
        X::k((self.row == 0) as u64)
    }
    fn is_last_row(&self) -> X {
        X::k((self.row == self.ctx.n - 1) as u64)
    }
    fn is_transition(&self) -> X {
        X::k((self.row != self.ctx.n - 1) as u64)
    }
    fn assert_zero(&mut self, e: X) {
        if self.raw || (!matches!(e, X::Dirty) && !e.is_zero()) {
            self.out.push(e);
        }
    }
}

/// A constraint usable by the solver: `Σ lin + known? + c = 0`.
struct Eq {
    lin: Lin,
    known: bool,
    c: u64,
}

/// Value range `[lo, hi]` of a range-checked unknown.
type Ranges = HashMap<u32, (i64, i64)>;

/// Results of Z3 queries on canonical residual systems (shared by all runs).
pub(crate) struct Z3Cache {
    map: Mutex<HashMap<String, Option<Vec<bool>>>>,
}

impl Z3Cache {
    pub(crate) fn new() -> Self {
        Z3Cache { map: Mutex::new(HashMap::new()) }
    }
}

/// The difference system and its solution.
struct Solver<'a> {
    eqs: Vec<Lin>,
    occ: HashMap<u32, Vec<usize>>,
    parent: HashMap<u32, u32>,
    /// Bound on `|Δ|` of range-checked unknowns (by representative).
    m: HashMap<u32, u64>,
    zero: HashMap<u32, Rule>,
    defs: Vec<(u32, Lin)>,
    /// Equations already checked for dominance, by fingerprint.
    checked: HashMap<usize, (usize, u64, u64)>,
    z3: Option<&'a Z3Cache>,
    z3_missing: bool,
}

impl Solver<'_> {
    fn find(&mut self, x: u32) -> u32 {
        let p = *self.parent.get(&x).unwrap_or(&x);
        if p == x {
            return x;
        }
        let r = self.find(p);
        self.parent.insert(x, r);
        r
    }

    fn normalize(&mut self, i: usize) -> Lin {
        let l = core::mem::take(&mut self.eqs[i]);
        let mut out: BTreeMap<u32, u64> = BTreeMap::new();
        for (v, c) in l {
            let r = self.find(v);
            if self.zero.contains_key(&r) {
                continue;
            }
            let e = out.entry(r).or_insert(0);
            *e = (*e + c) % PP;
        }
        let l: Lin = out.into_iter().filter(|&(_, c)| c != 0).collect();
        self.eqs[i] = l.clone();
        l
    }

    fn add_eq(&mut self, l: Lin) -> usize {
        let i = self.eqs.len();
        for &(v, _) in &l {
            self.occ.entry(v).or_default().push(i);
        }
        self.eqs.push(l);
        i
    }

    fn set_zero(&mut self, v: u32, rule: Rule, queue: &mut Vec<usize>) {
        if self.zero.insert(v, rule).is_none()
            && let Some(o) = self.occ.get(&v)
        {
            queue.extend(o.iter().copied());
        }
    }

    /// Unit equations, copies of range-checked unknowns and dominance, to a
    /// fixpoint.
    fn cheap(&mut self, mut queue: Vec<usize>) {
        while let Some(i) = queue.pop() {
            let l = self.normalize(i);
            if l.is_empty() {
                continue;
            }
            if l.len() == 1 {
                self.set_zero(l[0].0, Rule::Linear, &mut queue);
                continue;
            }
            if !l.iter().all(|(v, _)| self.m.contains_key(v)) {
                continue;
            }
            if l.len() == 2 && (l[0].1 + l[1].1) % PP == 0 {
                let (a, b) = (l[0].0, l[1].0);
                self.parent.insert(b, a);
                let mb = self.m[&b];
                let ma = self.m.get_mut(&a).unwrap();
                *ma = (*ma).min(mb);
                let ob = self.occ.remove(&b).unwrap_or_default();
                queue.extend(ob.iter().copied());
                self.occ.entry(a).or_default().extend(ob);
                continue;
            }
            let fp = (l.len(), l.iter().map(|&(v, _)| v as u64).sum::<u64>(), l.iter().map(|&(v, _)| self.m[&v]).sum::<u64>());
            if self.checked.get(&i) == Some(&fp) {
                continue;
            }
            self.checked.insert(i, fp);
            for v in dominated(&l, &self.m) {
                self.set_zero(v, Rule::Range, &mut queue);
            }
        }
    }

    /// Eliminates every unbounded unknown (fewest initial occurrences first).
    fn eliminate(&mut self) {
        let mut order: Vec<(usize, u32)> =
            self.occ.iter().filter(|(v, _)| !self.m.contains_key(v) && !self.zero.contains_key(v)).map(|(&v, o)| (o.len(), v)).collect();
        order.sort_unstable();
        for (_, v) in order {
            let Some(occ) = self.occ.remove(&v) else { continue };
            let mut rows: Vec<(usize, Lin)> = Vec::new();
            for i in occ {
                if rows.iter().any(|(j, _)| *j == i) {
                    continue;
                }
                let l = self.normalize(i);
                if l.iter().any(|&(u, _)| u == v) {
                    rows.push((i, l));
                }
            }
            let Some(pi) = rows.iter().enumerate().min_by_key(|(_, (_, l))| l.len()).map(|(k, _)| k) else { continue };
            let (pid, piv) = rows[pi].clone();
            self.eqs[pid] = Vec::new();
            let cv = piv.iter().find(|&&(u, _)| u == v).unwrap().1;
            let f = inv(cv);
            for (k, (i, l)) in rows.into_iter().enumerate() {
                if k == pi {
                    continue;
                }
                let c = l.iter().find(|&&(u, _)| u == v).unwrap().1;
                let r = merge(&l, &piv, (PP - c * f % PP) % PP);
                for &(u, _) in &r {
                    if !l.iter().any(|&(x, _)| x == u) {
                        self.occ.entry(u).or_default().push(i);
                    }
                }
                self.eqs[i] = r;
            }
            self.defs.push((v, piv));
        }
    }

    /// Asks Z3 which unknowns of the residual system are forced to `Δ = 0`.
    fn smt(&mut self) {
        let mut sys: Vec<Lin> = Vec::new();
        for i in 0..self.eqs.len() {
            let l = self.normalize(i);
            if !l.is_empty() {
                sys.push(l);
            }
        }
        // Connected components (unknowns linked by an equation).
        let mut comp: HashMap<u32, u32> = HashMap::new();
        fn root(comp: &mut HashMap<u32, u32>, x: u32) -> u32 {
            let p = *comp.get(&x).unwrap_or(&x);
            if p == x {
                return x;
            }
            let r = root(comp, p);
            comp.insert(x, r);
            r
        }
        for l in &sys {
            let a = root(&mut comp, l[0].0);
            for &(v, _) in &l[1..] {
                let b = root(&mut comp, v);
                if a != b {
                    comp.insert(b, a);
                }
            }
        }
        let mut groups: BTreeMap<u32, Vec<Lin>> = BTreeMap::new();
        for l in sys {
            let r = root(&mut comp, l[0].0);
            groups.entry(r).or_default().push(l);
        }
        let mut q = Vec::new();
        for sys in groups.into_values() {
            let mut occ: HashMap<u32, usize> = HashMap::new();
            for l in &sys {
                for &(v, _) in l {
                    *occ.entry(v).or_default() += 1;
                }
            }
            // Not forced: `Δv = 1` extends to a solution if each equation of
            // `v` has another unknown that occurs nowhere else and can absorb
            // the change within its range (everything else 0).
            let mut free: Vec<u32> = Vec::new();
            let vars: Vec<u32> = occ.keys().copied().collect();
            for v in vars {
                if self.m[&v] == 0 {
                    continue;
                }
                let ok = sys.iter().filter(|l| l.iter().any(|&(u, _)| u == v)).all(|l| {
                    let cv = l.iter().find(|&&(u, _)| u == v).unwrap().1;
                    l.iter().any(|&(u, cu)| u != v && occ[&u] == 1 && lift((PP - cv) % PP * inv(cu) % PP).unsigned_abs() <= self.m[&u])
                });
                if ok {
                    free.push(v);
                }
            }
            // Canonical renaming by first appearance.
            let mut ids: Vec<u32> = Vec::new();
            let mut idx: HashMap<u32, usize> = HashMap::new();
            let mut key = String::new();
            for l in &sys {
                for &(v, c) in l {
                    let k = *idx.entry(v).or_insert_with(|| {
                        ids.push(v);
                        ids.len() - 1
                    });
                    key += &format!("{k}:{}:{} ", lift(c), self.m[&v]);
                }
                key += "\n";
            }
            let cand: Vec<usize> = ids.iter().enumerate().filter(|(_, v)| !free.contains(v)).map(|(k, _)| k).collect();
            if cand.is_empty() {
                continue;
            }
            key += &format!("{cand:?}");
            let cached = self.z3.unwrap().map.lock().unwrap().get(&key).cloned();
            let forced = match cached {
                Some(f) => f,
                None => {
                    let f = forced_by_z3(&sys, &idx, ids.len(), cand, |v| self.m[&v]);
                    self.z3.unwrap().map.lock().unwrap().insert(key, f.clone());
                    f
                }
            };
            let Some(forced) = forced else {
                self.z3_missing = true;
                continue;
            };
            for (k, &v) in ids.iter().enumerate() {
                if forced[k] {
                    self.set_zero(v, Rule::Smt, &mut q);
                }
            }
        }
        self.cheap(q);
    }

    fn back_substitute(&mut self) {
        loop {
            let mut changed = false;
            for k in (0..self.defs.len()).rev() {
                let v = self.defs[k].0;
                if self.zero.contains_key(&v) {
                    continue;
                }
                let deps: Vec<u32> = self.defs[k].1.iter().map(|&(u, _)| u).filter(|&u| u != v).collect();
                let mut rule = Rule::Linear;
                let mut ok = true;
                for u in deps {
                    let r = self.find(u);
                    match self.zero.get(&r) {
                        Some(&ru) => rule = rule.max(ru),
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    self.zero.insert(v, rule);
                    changed = true;
                }
            }
            if !changed {
                return;
            }
        }
    }
}

/// The unknowns of `l` forced to `Δ = 0` by a dominant term, trying every
/// scaling by an inverse coefficient.
fn dominated(l: &[(u32, u64)], m: &HashMap<u32, u64>) -> Vec<u32> {
    let mut best: Vec<u32> = Vec::new();
    // Scalings: 1 and the inverses of the smallest coefficients (a
    // decomposition's unit term) and of the first and last ones.
    let mut by_size: Vec<u64> = l.iter().map(|&(_, c)| c).collect();
    by_size.sort_unstable_by_key(|&c| lift(c).unsigned_abs());
    by_size.truncate(2);
    by_size.extend([l[0].1, l[l.len() - 1].1]);
    let scalings = core::iter::once(1).chain(by_size.into_iter().map(inv));
    for f in scalings {
        let mut t: Vec<(u128, u128, u32)> = l.iter().map(|&(v, c)| (lift(c * f % PP).unsigned_abs() as u128, m[&v] as u128, v)).collect();
        let total: u128 = t.iter().map(|&(c, mv, _)| c * mv).sum();
        if total >= PP as u128 {
            continue;
        }
        t.sort_unstable();
        let mut prefix = vec![0u128; t.len() + 1];
        for (i, &(c, mv, _)) in t.iter().enumerate() {
            prefix[i + 1] = prefix[i] + c * mv;
        }
        let mut forced = Vec::new();
        for j in (0..t.len()).rev() {
            if t[j].0 > prefix[j] {
                forced.push(t[j].2);
            } else {
                break;
            }
        }
        if forced.len() > best.len() {
            best = forced;
        }
        if best.len() == l.len() {
            break;
        }
    }
    best
}

fn bv(x: i128) -> String {
    if x >= 0 { format!("(_ bv{x} 64)") } else { format!("(bvneg (_ bv{} 64))", -x) }
}

/// Resource limit of one query (the unmutated AIR passes with 1% of it).
const Z3_RLIMIT: &str = "rlimit=5000000";

/// For each canonical unknown, whether Z3 proves `Δ = 0`; `None` without Z3.
fn forced_by_z3(sys: &[Lin], idx: &HashMap<u32, usize>, nvars: usize, mut cand: Vec<usize>, m: impl Fn(u32) -> u64) -> Option<Vec<bool>> {
    let p = PP as i128;
    let mut base = String::from("(set-logic QF_BV)\n");
    let mut bounds = vec![0u64; nvars];
    for (&v, &k) in idx {
        bounds[k] = m(v);
    }
    for (k, &mk) in bounds.iter().enumerate() {
        base += &format!("(declare-const x{k} (_ BitVec 64))\n(assert (and (bvsle {} x{k}) (bvsle x{k} {})))\n", bv(-(mk as i128)), bv(mk as i128));
    }
    for (e, l) in sys.iter().enumerate() {
        let span: i128 = l.iter().map(|&(v, c)| lift(c).unsigned_abs() as i128 * m(v) as i128).sum();
        assert!(span < 1 << 60, "residual equation too wide for 64-bit vectors");
        let terms: Vec<String> = l.iter().map(|&(v, c)| format!("(bvmul {} x{})", bv(lift(c) as i128), idx[&v])).collect();
        let lhs = format!("(bvadd {} {})", terms.join(" "), bv(0));
        let kmax = span / p;
        if kmax == 0 {
            base += &format!("(assert (= {lhs} {}))\n", bv(0));
        } else {
            base += &format!(
                "(declare-const k{e} (_ BitVec 64))\n(assert (and (bvsle {} k{e}) (bvsle k{e} {})))\n(assert (= {lhs} (bvmul {} k{e})))\n",
                bv(-kmax),
                bv(kmax),
                bv(p)
            );
        }
    }
    loop {
        let ne: Vec<String> = cand.iter().map(|k| format!("(not (= x{k} {}))", bv(0))).collect();
        let names: Vec<String> = cand.iter().map(|k| format!("x{k}")).collect();
        let q = format!("{base}(assert (or {}))\n(check-sat)\n(get-value ({}))\n", ne.join(" "), names.join(" "));
        // A deterministic resource limit: an inconclusive query forces
        // nothing (sound; the unknowns stay undetermined).
        let out = super::lanes_smt::z3_with(&q, &[Z3_RLIMIT, "memory_max_size=2048", "-T:120"])?;
        if !out.starts_with("sat") && !out.starts_with("unsat") {
            return Some(vec![false; nvars]);
        }
        if out.starts_with("unsat") {
            let mut f = vec![false; nvars];
            for k in cand {
                f[k] = true;
            }
            return Some(f);
        }
        assert!(out.starts_with("sat"), "z3: {out}");
        // `((x3 #x0000000000000001) ...)`: drop the unknowns that are nonzero.
        let nonzero: Vec<usize> = out
            .split('(')
            .filter_map(|s| {
                let mut it = s.split_whitespace();
                let name = it.next()?.strip_prefix('x')?.parse::<usize>().ok()?;
                let val = it.next()?.trim_end_matches(')');
                (val.trim_start_matches("#x").chars().any(|ch| ch != '0')).then_some(name)
            })
            .collect();
        assert!(!nonzero.is_empty(), "z3 model without a nonzero unknown: {out}");
        cand.retain(|k| !nonzero.contains(k));
        if cand.is_empty() {
            return Some(vec![false; nvars]);
        }
    }
}

/// The value rule: if the only root of `e` in the box of its unknowns is a
/// corner, every unknown is fixed (to the corner's coordinate).
fn extremal(e: &Eq, ranges: &Ranges) -> bool {
    if e.known || e.lin.is_empty() || !e.lin.iter().all(|(v, _)| ranges.contains_key(v)) {
        return false;
    }
    let (mut lo, mut hi) = (lift(e.c) as i128, lift(e.c) as i128);
    for &(v, c) in &e.lin {
        let (a, b) = ranges[&v];
        let (x, y) = (lift(c) as i128 * a as i128, lift(c) as i128 * b as i128);
        lo += x.min(y);
        hi += x.max(y);
    }
    let p = PP as i128;
    if hi - lo >= p {
        return false;
    }
    let first = lo + (-lo).rem_euclid(p);
    // Exactly one multiple of p in [lo, hi], at an end of the range.
    first <= hi && first + p > hi && (first == lo || first == hi)
}

/// Solves one scope's system; returns the newly determined unknowns.
fn solve(eqs: &[Eq], ranges: &Ranges, z3: Option<&Z3Cache>, z3_missing: &mut bool) -> HashMap<u32, Rule> {
    let mut s = Solver {
        eqs: Vec::new(),
        occ: HashMap::new(),
        parent: HashMap::new(),
        m: ranges.iter().map(|(&v, &(lo, hi))| (v, (hi - lo) as u64)).collect(),
        zero: HashMap::new(),
        defs: Vec::new(),
        checked: HashMap::new(),
        z3,
        z3_missing: false,
    };
    let mut all: Vec<u32> = Vec::new();
    for e in eqs {
        all.extend(e.lin.iter().map(|&(v, _)| v));
        if extremal(e, ranges) {
            for &(v, _) in &e.lin {
                s.zero.insert(v, Rule::Extremal);
            }
        }
    }
    for e in eqs {
        s.add_eq(e.lin.clone());
    }
    s.cheap((0..s.eqs.len()).collect());
    s.eliminate();
    s.cheap((0..s.eqs.len()).collect());
    if s.z3.is_some() {
        s.smt();
    }
    s.back_substitute();
    *z3_missing |= s.z3_missing;
    all.sort_unstable();
    all.dedup();
    let mut out = HashMap::new();
    for v in all {
        let r = s.find(v);
        if let Some(&rule) = s.zero.get(&r).or_else(|| s.zero.get(&v)) {
            out.insert(v, rule);
        }
    }
    out
}

/// Witness inputs of `layout` (cell ids).
fn inputs(layout: Layout, w: usize) -> Vec<usize> {
    use narrow6::cols::ring;
    // W[0] in the ring on row 0; W[1..4] shifted in on k5 of rounds 0..3.
    let mut v: Vec<usize> = [0, 5, 11, 17].iter().flat_map(|&r| (0..narrow6::LIMBS).map(move |k| r * w + ring(0, k))).collect();
    if layout == Layout::KeyProof {
        // The representative of each product (not the final checks').
        for it in 0..crate::keyed::HEIGHT.saturating_sub(ec::START).div_ceil(ec::PERIOD) {
            for m in 0..ec::MULS {
                let row = ec::START + ec::PERIOD * it + 2 * m + 1;
                if row >= crate::keyed::HEIGHT || row == ec::ROW_CHECK_X || row == ec::ROW_CHECK_Y {
                    continue;
                }
                v.extend((0..ec::NL).flat_map(|k| (0..ec::C_DIGITS).map(move |j| row * w + cols::c_digit(k, j))));
            }
        }
    }
    v
}

fn scopes(layout: Layout) -> Vec<Scope> {
    let sha = |end: usize| (0..end).step_by(narrow6::ROWS_PER_ROUND).map(move |r| Scope { lo: r, hi: (r + 18).min(end - 1), cols: None });
    match layout {
        Layout::Narrow6 => sha(narrow6::HEIGHT).collect(),
        Layout::KeyProof => {
            let mut s: Vec<Scope> = sha(crate::keyed::SHA_ROWS).collect();
            // The lanes are only determined by their exhaustion at the end
            // of each half: one scope over all their rows.
            let lanes: Vec<usize> = (0..ec::LANES).flat_map(|t| [cols::CUR + t, cols::PEN + t, cols::BITS + t]).collect();
            s.push(Scope { lo: ec::HANDOFF, hi: ec::ROW_END, cols: Some(lanes) });
            let n = crate::keyed::HEIGHT;
            s.extend((ec::START..n).step_by(2).map(|r| Scope { lo: r, hi: (r + 3).min(n - 1), cols: None }));
            s
        }
    }
}

/// Verifier-side ranges of the public values that are unknowns (preimage
/// layout): the verifier builds the digest limbs from bytes.
fn public_ranges(layout: Layout, n: usize, w: usize) -> Ranges {
    let mut r = Ranges::new();
    if layout == Layout::Narrow6 {
        for i in 0..narrow6::NUM_DIGEST_LIMBS {
            r.insert((n * w + i) as u32, (0, (1i64 << narrow6::LIMB_BITS[i % narrow6::LIMBS]) - 1));
        }
        for i in narrow6::NUM_DIGEST_LIMBS..narrow6::NUM_PUBLIC_VALUES {
            r.insert((n * w + i) as u32, (0, 0xffff));
        }
    }
    r
}

pub(crate) struct Outcome {
    pub n: usize,
    pub w: usize,
    /// How each cell (row-major), then each public value, was determined.
    pub det: Vec<Rule>,
    /// Index of the scope that determined each cell (`u16::MAX`: never).
    pub when: Vec<u16>,
    /// First undetermined cell `(row, col)` outside the reviewed classes
    /// (`row == n`: public value `col`).
    pub violation: Option<(usize, usize)>,
    pub z3_missing: bool,
}

/// Per constraint index, the first row on which it is not identically zero
/// (all cells unknown).
fn first_active(layout: Layout) -> Vec<usize> {
    let air = Sha512Air::new(layout);
    let table = air.periodic_columns();
    let (n, w) = (air.trace_height(), air.width());
    let det = vec![Rule::Undetermined; n * w + air.num_public_values()];
    let scope = Scope { lo: 0, hi: n - 1, cols: None };
    let ctx = Ctx { n, w, det: &det, scope: &scope, in_cols: vec![true; w], pub_vars: true };
    let mut first = vec![usize::MAX; crate::check::constraint_count(&air)];
    for row in 0..n {
        let mut b = DB { ctx: &ctx, row, periodic: super::periodic_row(&table, row), out: Vec::new(), raw: true };
        air.eval(&mut b);
        for (i, e) in b.out.iter().enumerate() {
            if !e.is_zero() && first[i] == usize::MAX {
                first[i] = row;
            }
        }
    }
    first
}

/// The SHA-512 rows' reviewed classes of undetermined cells.
fn sha_class(layout: Layout, row: usize, col: usize) -> Option<&'static str> {
    use narrow6::cols::*;
    use narrow6::{FINAL_ROW, LIMBS};
    let (t, k) = (row / narrow6::ROWS_PER_ROUND, row % narrow6::ROWS_PER_ROUND);
    if row > FINAL_ROW {
        return Some("SHA: pseudo-rounds after the digest row");
    }
    let keyed = layout == Layout::KeyProof;
    if (CA..CARRY_END).contains(&col) {
        let used = (k == 5 && t < 80)
            || (k == 4 && (15..79).contains(&t) && col < WC + 2 * LIMBS)
            || (row == FINAL_ROW && (!keyed || col < CA + 4 * LIMBS));
        if !used {
            return Some("SHA: carry bits on rows that do not use them");
        }
    }
    if (Q..WIDTH).contains(&col) && (row != FINAL_ROW || keyed) {
        let used = if col < T { k >= 1 } else { k >= 3 };
        if !used {
            return Some("SHA: temporaries Q/T on rows that do not use them");
        }
    }
    if (R..Q).contains(&col) {
        let j = (col - R) / LIMBS;
        let word = t as isize + (k == 5) as isize - j as isize;
        if !(0..80).contains(&word) {
            return Some("SHA: message-ring slots holding no message word");
        }
    }
    if k >= 4 && col < S2 {
        let word = if col < S1 { t as isize - 1 } else { t as isize - 14 };
        if word < 0 {
            return Some("SHA: schedule-input bits of no message word");
        }
    }
    None
}

/// The reviewed classes of undetermined cells. Anything else is a
/// candidate missing constraint.
pub(crate) fn allowed(layout: Layout, row: usize, col: usize) -> Option<&'static str> {
    if layout == Layout::Narrow6 {
        return sha_class(layout, row, col);
    }
    if row < ec::START {
        if col < cols::SHA_WIDTH {
            return sha_class(layout, row, col);
        }
        if row == ec::HANDOFF {
            return (col > cols::dbit(3, 63)).then_some("key: columns past the digest bits on the hand-off row");
        }
        let lane = (cols::CUR..cols::BITS).contains(&col) && row > ec::HANDOFF;
        return (!lane).then_some("key: scalar-multiplication columns in the SHA rows");
    }
    if row >= ec::ROW_END {
        return Some("key: rows after the last iteration's checks");
    }
    let ph = (row - ec::START) % ec::PERIOD;
    if ph % 2 == 0 && (ec::EVEN_CARRIES * ec::CARRY_DIGITS..cols::NDIG).any(|i| cols::digit(i) == col) {
        return Some("key: digit columns unused on even rows");
    }
    for s in 0..ec::SLOTS {
        if (0..ec::NL).any(|i| cols::slot(s, i) == col) {
            let first = ec::PROGRAM.iter().position(|m| m.write == Some(s as u8)).unwrap();
            let initialized = [ec::REG_X, ec::REG_Y, ec::REG_Z].contains(&s);
            if !initialized && row <= ec::START + 2 * first + 1 {
                return Some("key: registers before their first write");
            }
        }
    }
    None
}

fn public_allowed(layout: Layout, idx: usize) -> bool {
    match layout {
        Layout::Narrow6 => idx >= narrow6::NUM_DIGEST_LIMBS,
        Layout::KeyProof => true,
    }
}

/// Runs the induction on `layout` with `mutation` applied. With `base` (the
/// unmutated outcome), the scopes the mutation cannot affect are taken from
/// it, and the run stops at the first violation.
pub(crate) fn run(layout: Layout, mutation: &Mutation, z3: &Z3Cache, base: Option<&Outcome>) -> Outcome {
    let air = Sha512Air::new(layout);
    let table = air.periodic_columns();
    let (n, w) = (air.trace_height(), air.width());
    let npub = air.num_public_values();
    let scopes = scopes(layout);
    let mut det = vec![Rule::Undetermined; n * w + npub];
    let mut when = vec![u16::MAX; n * w + npub];
    for id in inputs(layout, w) {
        det[id] = Rule::Input;
        when[id] = 0;
    }
    // The first scope whose windows the mutation changes.
    let mut start = 0;
    if let Some(base) = base {
        let row = match (mutation.drop, mutation.zero) {
            (Some(i), _) => {
                static FIRST: std::sync::OnceLock<[Vec<usize>; 2]> = std::sync::OnceLock::new();
                let f = FIRST.get_or_init(|| [first_active(Layout::Narrow6), first_active(Layout::KeyProof)]);
                f[(layout == Layout::KeyProof) as usize][i]
            }
            (None, Some((_, r))) => r,
            (None, None) => usize::MAX,
        };
        start = scopes.iter().position(|s| s.hi >= row).unwrap_or(scopes.len());
        for id in 0..det.len() {
            if (base.when[id] as usize) <= start {
                det[id] = base.det[id];
                when[id] = base.when[id];
            }
        }
    }
    // Rows no later scope touches: checked as soon as they are final.
    let mut final_below: Vec<usize> = vec![n; scopes.len()];
    for i in (0..scopes.len().saturating_sub(1)).rev() {
        final_below[i] = final_below[i + 1].min(scopes[i + 1].lo.saturating_sub(1));
    }
    let mut checked_rows = 0;
    let mut violation = None;
    let pub_ranges = public_ranges(layout, n, w);
    let mut z3_missing = false;
    for (si, scope) in scopes.iter().enumerate().skip(start) {
        let mut in_cols = vec![scope.cols.is_none(); w];
        for &c in scope.cols.iter().flatten() {
            in_cols[c] = true;
        }
        // Z3 only once the cheap rules are stuck.
        let mut use_z3 = false;
        loop {
            let ctx = Ctx { n, w, det: &det, scope, in_cols: in_cols.clone(), pub_vars: layout == Layout::Narrow6 };
            let mut eqs = Vec::new();
            let mut ranges = pub_ranges.clone();
            for row in scope.lo.saturating_sub(1)..=scope.hi.min(n - 1) {
                let mut b = DB { ctx: &ctx, row, periodic: mutation.periodic(&table, row), out: Vec::new(), raw: false };
                mutation.eval(&air, &mut b);
                for e in b.out {
                    match e {
                        X::Aff { lin, known, c } if !lin.is_empty() => eqs.push(Eq { lin, known, c }),
                        X::Uni { v, p } => {
                            if let Some((lo, hi)) = roots_range(&p) {
                                let r = ranges.entry(v).or_insert((lo, hi));
                                *r = (r.0.max(lo), r.1.min(hi));
                            }
                        }
                        _ => {}
                    }
                }
            }
            let new = solve(&eqs, &ranges, use_z3.then_some(z3), &mut z3_missing);
            let mut progress = false;
            for (v, rule) in new {
                if det[v as usize] == Rule::Undetermined {
                    det[v as usize] = rule;
                    when[v as usize] = (si + 1) as u16;
                    progress = true;
                }
            }
            if progress {
                use_z3 = false;
            } else if use_z3 {
                break;
            } else {
                use_z3 = true;
            }
        }
        let upto = final_below[si];
        if base.is_some() && upto > checked_rows {
            violation = first_violation(layout, &det, w, checked_rows..upto);
            checked_rows = upto;
            if violation.is_some() {
                break;
            }
        }
    }
    if violation.is_none() {
        violation = first_violation(layout, &det, w, 0..n);
    }
    if violation.is_none() {
        violation = (0..npub).find(|&i| det[n * w + i] == Rule::Undetermined && !public_allowed(layout, i)).map(|i| (n, i));
    }
    Outcome { n, w, det, when, violation, z3_missing }
}

fn first_violation(layout: Layout, det: &[Rule], w: usize, rows: core::ops::Range<usize>) -> Option<(usize, usize)> {
    rows.flat_map(|r| (0..w).map(move |c| (r, c))).find(|&(r, c)| det[r * w + c] == Rule::Undetermined && allowed(layout, r, c).is_none())
}

/// The value ranges `(row, col) → [lo, hi]` that univariate constraints of
/// `layout` (with `mutation`) enforce on the cells of `rows`, every cell
/// unknown.
pub(crate) fn univariate_ranges(layout: Layout, rows: &[usize], mutation: &Mutation) -> HashMap<(usize, usize), (i64, i64)> {
    let air = Sha512Air::new(layout);
    let table = air.periodic_columns();
    let (n, w) = (air.trace_height(), air.width());
    let det = vec![Rule::Undetermined; n * w + air.num_public_values()];
    let mut out: HashMap<(usize, usize), (i64, i64)> = HashMap::new();
    for &row in rows {
        // The window of `row` (its local univariate constraints).
        let scope = Scope { lo: row, hi: row, cols: None };
        let ctx = Ctx { n, w, det: &det, scope: &scope, in_cols: vec![true; w], pub_vars: false };
        let mut b = DB { ctx: &ctx, row, periodic: mutation.periodic(&table, row), out: Vec::new(), raw: false };
        mutation.eval(&air, &mut b);
        for e in b.out {
            if let X::Uni { v, p } = e
                && let Some((lo, hi)) = roots_range(&p)
            {
                let r = out.entry((v as usize / w, v as usize % w)).or_insert((lo, hi));
                *r = (r.0.max(lo), r.1.min(hi));
            }
        }
    }
    out
}

/// `[min, max]` of the roots of `p` if all of them are in `0..16`.
fn roots_range(p: &[u64]) -> Option<(i64, i64)> {
    let roots: Vec<i64> = (0..16u64).filter(|&x| p.iter().rev().fold(0, |acc, &a| (acc * x + a) % PP) == 0).map(|x| x as i64).collect();
    (roots.len() == p.len() - 1).then(|| (roots[0], roots[roots.len() - 1]))
}

/// Row types for the report.
fn row_type(layout: Layout, row: usize) -> String {
    let n = Sha512Air::new(layout).trace_height();
    if row < narrow6::HEIGHT {
        let (t, k) = (row / narrow6::ROWS_PER_ROUND, row % narrow6::ROWS_PER_ROUND);
        let class = match t {
            _ if row == 0 => "row 0 (IV boundary)",
            _ if row == narrow6::FINAL_ROW => "row 480 (feed-forward, digest / hand-off)",
            _ if row > narrow6::FINAL_ROW => "rows 481-511 (pseudo-rounds, hand-off copies)",
            0..3 => "rounds 0-2 (message input)",
            3..15 => "rounds 3-14 (padding)",
            15..79 => "rounds 15-78 (schedule)",
            _ => "round 79",
        };
        return if row == 0 || row >= narrow6::FINAL_ROW { class.into() } else { format!("{class}, k{k}") };
    }
    if row == n - 1 {
        return "last row".into();
    }
    if row >= ec::ROW_END {
        return "after the last iteration".into();
    }
    if row == ec::START {
        return "row 512 (identity boundary)".into();
    }
    if row == ec::ROW_CHECK_X || row == ec::ROW_CHECK_Y {
        return "public-key check rows".into();
    }
    if row == ec::ROW_SWAP {
        return "lane swap row".into();
    }
    let ph = (row - ec::START) % ec::PERIOD;
    if ph == ec::PERIOD - 1 {
        return "iteration boundary (lane shift)".into();
    }
    let m = ph / 2;
    let kind = if m < 8 {
        "doubling"
    } else if m < 11 {
        "table selection"
    } else if m < 14 {
        "addition"
    } else {
        "key check"
    };
    format!("mul {m:2} ({kind}), {} row", if ph % 2 == 0 { "even" } else { "odd" })
}

/// A per-row-type summary of `o`.
pub(crate) fn report(layout: Layout, o: &Outcome) -> String {
    let mut order: Vec<String> = Vec::new();
    let mut by: HashMap<String, [usize; 7]> = HashMap::new();
    for row in 0..o.n {
        let k = row_type(layout, row);
        if !by.contains_key(&k) {
            order.push(k.clone());
        }
        let e = by.entry(k).or_default();
        e[6] += 1;
        for c in 0..o.w {
            e[o.det[row * o.w + c] as usize] += 1;
        }
    }
    let mut out = format!(
        "{layout:?} | {:<46} | {:>5} | {:>7} | {:>7} | {:>7} | {:>5} | {:>5} | {:>7}\n",
        "row type", "rows", "input", "linear", "range", "extr.", "smt", "undet."
    );
    for k in order {
        let e = by[&k];
        out += &format!("  | {k:<46} | {:5} | {:7} | {:7} | {:7} | {:5} | {:5} | {:7}\n", e[6], e[1], e[2], e[3], e[4], e[5], e[0]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(layout: Layout) {
        let required = std::env::var("STARKRAFT_REQUIRE_Z3").is_ok();
        let z3 = Z3Cache::new();
        let t = std::time::Instant::now();
        let o = run(layout, &Mutation::NONE, &z3, None);
        if o.z3_missing {
            assert!(!required, "z3 not found");
            return std::println!("z3 not installed; skipping");
        }
        std::println!("{}{layout:?}: {:?}", report(layout, &o), t.elapsed());
        let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
        let mut unexpected = Vec::new();
        for i in 0..o.n * o.w {
            if o.det[i] == Rule::Undetermined {
                match allowed(layout, i / o.w, i % o.w) {
                    Some(k) => *classes.entry(k).or_default() += 1,
                    None => unexpected.push((i / o.w, i % o.w)),
                }
            }
        }
        std::println!("{layout:?}: undetermined {classes:#?}");
        assert!(
            unexpected.is_empty(),
            "{layout:?}: undetermined cells outside the reviewed classes:\n{}",
            super::super::free_cells::render(&unexpected)
        );
        assert_eq!(o.violation, None);
    }

    #[test]
    fn rows_are_unique_preimage() {
        check(Layout::Narrow6);
    }

    #[test]
    fn rows_are_unique_key() {
        check(Layout::KeyProof);
    }
}
