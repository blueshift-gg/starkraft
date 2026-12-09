//! The analyses are not vacuous: every single-constraint removal, and every
//! row-type selector switched off on one row, is detected by at least one
//! of them.
//!
//! A removal replaces constraint `i` (in evaluation order within a row) by
//! `0` on every row, i.e. deletes one of the AIR's constraint polynomials;
//! a selector weakening sets a 0/1 periodic column to 0 on one
//! representative row, switching off everything it gates there. Each
//! mutation is given to every analysis:
//!
//! * free cells: a cell outside the reviewed classes becomes free;
//! * bounds: an assumed digit range is no longer enforced, or a limb
//!   equation can wrap;
//! * multiplication identity: a multiplication is no longer `≡ a·b − d`;
//! * lanes (Z3): the query cannot be built (a range check is missing) or Z3
//!   finds two solutions consuming different bits;
//! * uniqueness: a cell outside the reviewed classes (or a digest limb) is
//!   no longer determined by the witness inputs.
//!
//! Periodic columns holding values (round constants, padding words,
//! multiplication coefficients) are not mutated: changing a value changes
//! the function computed, not how constrained it is, and is covered by the
//! functional tests (traces against `sha2`/`curve25519-dalek`).

use std::collections::BTreeMap;
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

use rayon::prelude::*;

use super::free_cells::{self, Readers};
use super::unique::{self, Outcome, Z3Cache};
use super::{Mutation, bounds, lanes_smt, mul_proof};
use crate::P;
use crate::air::{Layout, Sha512Air};
use crate::ec;

/// Constraint families: names and constraint indices, in evaluation order.
pub(crate) fn families(layout: Layout) -> Vec<(&'static str, Vec<usize>)> {
    let mut fams: Vec<(&'static str, Vec<usize>)> = Vec::new();
    let mut next = 0;
    let mut add = |name: &'static str, n: usize| {
        let idx = next..next + n;
        next += n;
        match fams.iter_mut().find(|(k, _)| *k == name) {
            Some((_, v)) => v.extend(idx),
            None => fams.push((name, idx.collect())),
        }
    };
    let keyed = layout == Layout::KeyProof;
    // `narrow6::eval_impl`.
    add("SHA: booleanity of slot bits", 96);
    add("SHA: booleanity of carry bits", 18);
    add("SHA: packing, bits = state/ring limb (even rows)", 9);
    for _ in 0..3 {
        add("SHA: Q = Σ0(a) + Maj(a, b, c) (k0 → k1)", 1);
        add("SHA: T = Σ1(e) + Ch(e, f, g) (k2 → k3)", 1);
    }
    for _ in 0..3 {
        add("SHA: Q/T copied down to k5", 2);
    }
    for _ in 0..3 {
        add("SHA: state a, e copied within a round", 2);
        add("SHA: state shift b←a, c←b, … on k5 → k0", 6);
    }
    for _ in 0..3 {
        add("SHA: round sum, new a (k5 → k0)", 1);
        add("SHA: round sum, new e (k5 → k0)", 1);
    }
    add("SHA: message ring slot 0 copy", 3);
    add("SHA: message ring shift (k4 → k5)", 45);
    add("SHA: message schedule (k4 → k5)", 3);
    add("SHA: padding words W[4..16]", 3);
    add("SHA: IV (first-row boundary)", 24);
    if !keyed {
        add("SHA: booleanity of feed-forward carries in Q/T", 6);
        add("SHA: feed-forward = public digest (row 480)", 24);
    } else {
        add("key: feed-forward into private digest limbs (row 480)", 12);
        // `keyed::eval`.
        for _ in 0..4 {
            add("key hand-off: digest-bit booleanity", 64);
            add("key hand-off: digest limbs = packed digest bits", 3);
        }
        add("key hand-off: lanes = clamped-scalar chunks", 2 * ec::LANES);
        add("key hand-off: lanes copied to row 512", 2 * ec::LANES);
        // `ec::eval`.
        add("EC: digit range {0..3} (every row)", ec::cols::NDIG);
        add("EC: scalar-bit booleanity", ec::LANES);
        add("EC: one-hots OH0/OH1/OH2 from bit pairs", 12);
        add("EC: OH01 = OH0 · OH1", 16);
        add("EC: OH2C = GAMMA · OH2", 12);
        for _ in 0..ec::LANES {
            add("EC lanes: CUR/PEN/BITS copied within an iteration", 3);
            add("EC lanes: CUR shift at the boundary / swap", 1);
            add("EC lanes: high half exhausted at the swap", 1);
            add("EC lanes: PEN copied / cleared at the swap", 1);
            add("EC lanes: exhausted at the end", 1);
        }
        add("EC registers: copied or written with the product", ec::NL * ec::SLOTS);
        add("EC multiplication limb equations", ec::NL);
        add("EC initial accumulator = identity (row 512)", 3 * ec::NL);
        add("EC public-key check (c = 0 on the check rows)", 1);
    }
    assert_eq!(next, crate::check::constraint_count(&Sha512Air::new(layout)), "{layout:?}: families do not cover the constraints");
    fams
}

/// Constraints that no analysis needs, because others imply them.
///
/// Key layout: booleanity of the top bit of the round-sum carries (bit 2 of
/// each 3-bit carry of the new `a` and `e`, except `a`'s limb 0, whose bits
/// double as schedule carries). The key layout's digit check
/// `x(x−1)(x−2)(x−3)` covers columns `0..114` on every row, so these bits
/// stay in `[0, 3]`; in `x + 2^22 (c_0 + 2 c_1 + 4 c_2) = s` (an integer
/// equation, `< 2^26`) with `x < 2^22` and `c_0, c_1` bits, `c_2` is then
/// still `⌊s / 2^24⌋`. Mechanically: with each removed, the uniqueness
/// analysis still determines every cell outside the reviewed classes, so
/// the accepted traces, per witness, are unchanged
/// (`redundant_constraints_are_implied`, and the sweeps).
pub(crate) fn redundant(layout: Layout) -> Vec<usize> {
    use crate::narrow6::cols::{CA, CE};
    match layout {
        Layout::Narrow6 => Vec::new(),
        // Booleanity constraint `i` is on column `i`.
        Layout::KeyProof => [CA + 5, CA + 8, CE + 2, CE + 5, CE + 8].into(),
    }
}

/// Selector weakenings: `(name, periodic column, row)`.
pub(crate) fn selectors(layout: Layout) -> Vec<(String, usize, usize)> {
    use crate::narrow6::periodic as np;
    let r = |t: usize, k: usize| crate::narrow6::ROWS_PER_ROUND * t + k;
    let mut v: Vec<(String, usize, usize)> = (0..6).map(|k| (format!("SHA SEL{k} (round 20)"), np::SEL0 + k, r(20, k))).collect();
    v.extend([
        ("SHA ROUND (round 20)".into(), np::ROUND, r(20, 5)),
        ("SHA SCHED (round 20)".into(), np::SCHED, r(20, 4)),
        ("SHA PAD (round 5)".into(), np::PAD, r(5, 4)),
        ("SHA FINAL (row 480)".into(), np::FINAL, crate::narrow6::FINAL_ROW),
    ]);
    if layout == Layout::KeyProof {
        use crate::keyed::periodic as kp;
        use ec::periodic as ep;
        let it = ec::START + 5 * ec::PERIOD;
        v.extend([
            ("key SHA_ALL (row 120)".into(), kp::SHA_ALL, 120),
            ("key SHA_TR (row 120)".into(), kp::SHA_TR, 120),
            ("key HCOPY (row 490)".into(), kp::HCOPY, 490),
            ("key HANDOFF (row 480)".into(), kp::HANDOFF, ec::HANDOFF),
            ("EC MU (mul 3, iteration 5)".into(), kp::EC + ep::MU, it + 6),
            ("EC TAU (iteration 5)".into(), kp::EC + ep::TAU, it + 7),
            ("EC INNER (iteration 5)".into(), kp::EC + ep::INNER, it + 7),
            ("EC BOUND (iteration 5)".into(), kp::EC + ep::BOUND, it + ec::PERIOD - 1),
            ("EC L_START".into(), kp::EC + ep::L_START, ec::START),
            ("EC L_SWAP".into(), kp::EC + ep::L_SWAP, ec::ROW_SWAP),
            ("EC L_END".into(), kp::EC + ep::L_END, ec::ROW_END),
            ("EC L_CHECK (x)".into(), kp::EC + ep::L_CHECK, ec::ROW_CHECK_X),
            ("EC L_CHECK (y)".into(), kp::EC + ep::L_CHECK, ec::ROW_CHECK_Y),
        ]);
        for s in 0..ec::SLOTS {
            let m = ec::PROGRAM.iter().position(|p| p.write == Some(s as u8)).unwrap();
            v.push((format!("EC W{s} (mul {m}, iteration 5)"), kp::EC + ep::W + s, it + 2 * m + 1));
        }
        for c in 0..3 {
            let m = ec::PROGRAM.iter().position(|p| p.b_sel == Some(c as u8)).unwrap();
            v.push((format!("EC GAMMA{c} (mul {m}, iteration 5)"), kp::EC + ep::GAMMA + c, it + 2 * m));
        }
    }
    for (name, col, row) in &v {
        assert_eq!(Sha512Air::new(layout).periodic_value(*col, *row), 1, "{name}: not a selector on that row");
    }
    v
}

/// Which analyses detect a mutation (`None`: not applicable or not run).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Detected {
    pub free: bool,
    pub bounds: Option<bool>,
    pub mul: Option<bool>,
    pub lanes: Option<bool>,
    pub unique: bool,
}

impl Detected {
    fn any(&self) -> bool {
        self.free || self.unique || self.bounds == Some(true) || self.mul == Some(true) || self.lanes == Some(true)
    }
}

/// The unmutated results every mutation is compared with.
pub(crate) struct Baseline {
    layout: Layout,
    readers: Readers,
    unique: Outcome,
    z3: Z3Cache,
    lanes: Vec<String>,
    /// Per lane, the constraints its query is built from.
    lane_constraints: Vec<std::collections::BTreeSet<usize>>,
}

pub(crate) fn baseline(layout: Layout) -> Baseline {
    let z3 = Z3Cache::new();
    let readers = free_cells::readers(&Sha512Air::new(layout), &[0x42; 32]);
    let unique = unique::run(layout, &Mutation::NONE, &z3, None);
    assert!(unique.violation.is_none(), "{layout:?}: the unmutated AIR fails the uniqueness analysis");
    let lanes = match layout {
        Layout::KeyProof => (0..ec::LANES).map(|t| lanes_smt::lane_query(t, &Mutation::NONE).unwrap()).collect(),
        Layout::Narrow6 => Vec::new(),
    };
    let lane_constraints = match layout {
        Layout::KeyProof => (0..ec::LANES).map(lanes_smt::lane_constraints).collect(),
        Layout::Narrow6 => Vec::new(),
    };
    Baseline { layout, readers, unique, z3, lanes, lane_constraints }
}

impl Baseline {
    pub(crate) fn z3_missing(&self) -> bool {
        self.unique.z3_missing
    }

    fn lanes(&self, m: &Mutation) -> Option<bool> {
        let mut any = false;
        for t in 0..ec::LANES {
            // Only a removal of a constraint of the query, or a weakening
            // on its rows, changes it.
            let affects = match (m.drop, m.zero) {
                (Some(i), _) => self.lane_constraints[t].contains(&i),
                (None, Some((_, r))) => (ec::HANDOFF..=ec::ROW_END).contains(&r),
                (None, None) => false,
            };
            if !affects {
                continue;
            }
            match lanes_smt::lane_query(t, m) {
                Err(_) => return Some(true),
                Ok(q) if q == self.lanes[t] => {}
                Ok(q) => any |= lanes_smt::z3(&q)? == "sat",
            }
        }
        Some(any)
    }

    /// Runs every analysis on `m`; the lane query only if `lanes` or nothing
    /// else detects it.
    pub(crate) fn detect(&self, m: &Mutation, lanes: bool) -> Detected {
        let layout = self.layout;
        let mut d = Detected {
            free: self.readers.new_free(m).iter().any(|&(r, c)| free_cells::allowed(layout, r, c).is_none()),
            unique: unique::run(layout, m, &self.z3, Some(&self.unique)).violation.is_some(),
            ..Detected::default()
        };
        if layout == Layout::KeyProof {
            d.bounds = Some(bounds::range_certificate(m).is_err() || bounds::worst_limb_equation(m) >= P as i128);
            // Only the limb equations enter the identity: other removals and
            // weakenings off the multiplication rows leave it unchanged.
            let conv = bounds::conv_range();
            let mul_rows = |r: usize| (ec::START..ec::START + ec::PERIOD * ec::ITERS).contains(&r) && (r - ec::START) % 2 == 0;
            let mut jobs: Vec<(usize, usize)> = Vec::new();
            if m.drop.is_some_and(|i| conv.contains(&i)) {
                jobs.extend((0..ec::MULS).map(|k| (k, ec::START)));
            }
            if let Some((_, r)) = m.zero
                && mul_rows(r)
            {
                let ph = (r - ec::START) % ec::PERIOD;
                jobs.push((ph / 2, r - ph));
            }
            d.mul = Some(jobs.iter().any(|&(k, base)| mul_proof::check_mul(k, base, mul_proof::Tamper::None, m).is_err()));
            if lanes || !d.any() {
                d.lanes = self.lanes(m);
            }
        }
        d
    }
}

/// Runs the mutations of `layout` (with `sample`, only the first, middle
/// and last constraint of each family); returns the report and the
/// undetected mutations.
pub(crate) fn sweep(layout: Layout, lanes: bool, sample: bool) -> Option<(String, Vec<(usize, String)>)> {
    let base = baseline(layout);
    if base.z3_missing() {
        return None;
    }
    let mut muts: Vec<(String, String, Mutation)> = Vec::new();
    for (fam, mut idx) in families(layout) {
        if sample && idx.len() > 3 {
            idx = vec![idx[0], idx[idx.len() / 2], idx[idx.len() - 1]];
        }
        for i in idx {
            muts.push((fam.into(), format!("constraint {i} ({fam})"), Mutation { drop: Some(i), zero: None }));
        }
    }
    let mut muxes = Vec::new();
    for (name, col, row) in selectors(layout) {
        let m = Mutation { drop: None, zero: Some((col, row)) };
        if base.readers.honest_ok(&m) {
            muts.push((format!("selector {name}"), format!("selector {name} off"), m));
        } else {
            muxes.push(name);
        }
    }
    let results: Vec<Detected> = muts.par_iter().map(|(_, _, m)| base.detect(m, lanes)).collect();
    // Per family: mutations, and how many each analysis detects.
    let mut order: Vec<&str> = Vec::new();
    let mut by: BTreeMap<&str, [usize; 7]> = BTreeMap::new();
    let mut missed = Vec::new();
    for ((fam, name, m), d) in muts.iter().zip(&results) {
        if !by.contains_key(fam.as_str()) {
            order.push(fam);
        }
        let e = by.entry(fam).or_default();
        e[0] += 1;
        for (k, x) in [Some(d.free), d.bounds, d.mul, d.lanes, Some(d.unique)].into_iter().enumerate() {
            if x == Some(true) {
                e[k + 1] += 1;
            }
            if x.is_none() && k < 4 {
                e[k + 1] = usize::MAX;
            }
        }
        if d.any() {
            e[6] += 1;
        } else {
            missed.push((m.drop.unwrap_or(usize::MAX), name.clone()));
        }
    }
    let cell = |x: usize, n: usize| if x == usize::MAX { "-".into() } else if x == n { "all".into() } else { format!("{x}") };
    let mut out = format!("{layout:?} | {:<56} | {:>4} | free | bounds | mul | lanes | unique | detected\n", "mutation family", "n");
    for fam in order {
        let e = by[fam];
        out += &format!(
            "  | {fam:<56} | {:4} | {:>4} | {:>6} | {:>3} | {:>5} | {:>6} | {:>8}\n",
            e[0],
            cell(e[1], e[0]),
            cell(e[2], e[0]),
            cell(e[3], e[0]),
            cell(e[4], e[0]),
            cell(e[5], e[0]),
            cell(e[6], e[0])
        );
    }
    out += &format!("  multiplexing selectors (zeroing one changes a constraint, the honest trace fails it): {}\n", muxes.join(", "));
    Some((out, missed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(layout: Layout, lanes: bool, sample: bool) {
        let t = std::time::Instant::now();
        let Some((report, missed)) = sweep(layout, lanes, sample) else {
            assert!(std::env::var("STARKRAFT_REQUIRE_Z3").is_err(), "z3 not found");
            return std::println!("z3 not installed; skipping");
        };
        std::println!("{report}{layout:?}: {:?}", t.elapsed());
        let redundant = redundant(layout);
        let unexpected: Vec<&(usize, String)> = missed.iter().filter(|(i, _)| !redundant.contains(i)).collect();
        assert!(unexpected.is_empty(), "{layout:?}: mutations no analysis detects:\n{unexpected:#?}");
        if !sample {
            assert_eq!(missed.len(), redundant.len(), "{layout:?}: a redundant constraint is now detected; update `redundant`");
        }
    }

    /// The reason the redundant constraints are implied: on every row whose
    /// round sum uses them, the remaining constraints still bound the bit to
    /// `[0, 3]` (the digit check). That nothing else changes is the
    /// uniqueness analysis with the constraint removed (the sweeps).
    #[test]
    fn redundant_constraints_are_implied() {
        let layout = Layout::KeyProof;
        let rows: Vec<usize> = (0..80).map(|t| 6 * t + 5).collect();
        for i in redundant(layout) {
            let m = Mutation { drop: Some(i), zero: None };
            let ranges = unique::univariate_ranges(layout, &rows, &m);
            for &r in &rows {
                assert_eq!(ranges.get(&(r, i)), Some(&(0, 3)), "column {i}, row {r}");
            }
        }
    }

    #[test]
    fn every_removal_is_detected_preimage() {
        check(Layout::Narrow6, false, false);
    }

    /// Three constraints of every family and every selector.
    #[test]
    fn removals_are_detected_key_sample() {
        check(Layout::KeyProof, false, true);
    }

    /// Every constraint, and the lane query (Z3) on every mutation that
    /// changes it, not only on those nothing else detects.
    #[test]
    #[ignore = "nightly: ~1,200 mutations, one Z3 query per lane-relevant one"]
    fn every_removal_is_detected_key() {
        check(Layout::KeyProof, true, false);
    }
}
