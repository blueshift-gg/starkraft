//! Independent proven-soundness calculation for configurations 33 and 34.
//!
//! The round structure and every term were written from the published
//! theorems before reading `crates/prover/src/security.rs` or Plonky3's
//! `p3-security` 0.8.0, and are then compared with them term by term
//! (`agrees_with_production`).
//!
//! **Finding.** The production analysis uses the line bound of [DKT26]
//! (Dao, Kominers, Thaler, "Reed–Solomon Codes Beyond Johnson", ePrint
//! 2026/2056, Theorem 5.12, Appendix B.1–B.2; a 2026 preprint) and
//! `p3-security`'s own extension of that line bound to powers batching
//! (degree-`M` curves, "derived here" in `p3_security::proximity`). With the
//! same round structure, the same bound and production's multiplicity `m`
//! this file reproduces production's terms (config 33: 100.78 bits at
//! `m = 3`; config 34: 101.95 at `m = 5`; queries binding in both). With the
//! best bound *stated for curves* in a paper this file could read,
//! [BCHKS25] Theorem 4.2, every round is also at least 100 bits (at
//! `m = 3`; config 33: 100.47, batching binding; config 34: 100.67, queries
//! binding), so the 100-bit level does not depend on [DKT26]; with
//! [BCIKS20] Theorem 6.2 the batching round gives only ~78.
//! `bchks25_levels_reach_100` asserts and pins those numbers.
//!
//! The protocol is Plonky3 0.8.0's uni-STARK with `HidingFriPcs` (SPEC.md §2):
//!
//! 1. commit the (randomized) trace; sample `alpha` (constraint folding);
//! 2. commit the quotient chunks and the randomization polynomial `R`;
//!    sample `zeta` (out of domain);
//! 3. send the openings (trace at `zeta`, `zeta·w`; chunks and `R` at
//!    `zeta`); grind `batch_pow_bits`; sample the batching challenge;
//! 4. per FRI layer: grind `commit_pow_bits`, sample the folding challenge,
//!    commit the folded codeword (here: one fold, then the final polynomial
//!    in the clear);
//! 5. grind `query_pow_bits`; sample `num_queries` query positions.
//!
//! Round-by-round soundness (the per-round error of the "doomed state"
//! analysis of [ethSTARK §5], [Haböck22 §5]) in the list-decoding regime, with
//! proximity parameter `gamma = 1 - sqrt(rho) - eta`, `eta = sqrt(rho)/(2m)`,
//! `m >= 3` (one `m` for all rounds):
//!
//! | round | error |
//! |---|---|
//! | ALI (`alpha`) | `L · (C - 1) / |F|` |
//! | DEEP (`zeta`) | `L · deg(P) / |F|` |
//! | batching | `M · a(n, k, gamma) / |F| · 2^-batch_pow`, `M = N - 1` |
//! | fold `j` | `(l_j - 1) · a(n_{j+1}, k_{j+1}, gamma) / |F| · 2^-commit_pow` |
//! | queries | `(1 - gamma)^s · 2^-query_pow` |
//!
//! where `a(n, k, gamma)` is the exceptional-set bound of the correlated
//! agreement theorem for curves up to the Johnson bound, [BCHKS25, Theorem
//! 4.2] (the curve version of Theorem 1.5):
//!
//! ```text
//!   a = (2 (m+1/2)^5 + 3 (m+1/2) gamma rho) / (3 rho^{3/2}) · n + (m+1/2)/sqrt(rho),
//!   rho = k/n (k the degree bound, dimension k+1), m = max(ceil(sqrt(rho)/(2 eta)), 3)
//! ```
//!
//! (for a degree-`M` curve the bad set has size at most `M · a`), and `L` is
//! the Guruswami–Sudan list size `L < D_Y = (m+1/2)/sqrt(rho)` ([BCHKS25,
//! Lemma 3.1, eq. (8)] with the condition of §3.2, `m >= sqrt(rho)/(2 eta)`).
//!
//! The same table is computed with two other exceptional-set bounds:
//! [BCIKS20] Theorem 6.2, `(m+1/2)^7 / (3 rho^{3/2}) · n^2` per unit of curve
//! degree, and [DKT26] Theorem 5.12, `C = 8 n (m+1/2)^3 / (3 rho^-)` per
//! unit of curve degree with `rho^- = (deg_bound - 1)/n` (the form the
//! production analysis uses, taken from `p3-security`'s documentation and
//! checked for consistency with it, not against the paper).
//!
//! References:
//! * [BCIKS20] Ben-Sasson, Carmon, Ishai, Kopparty, Saraf. "Proximity Gaps for
//!   Reed–Solomon Codes", FOCS 2020 / J. ACM 2023, ECCC TR20-083. Theorem 5.1
//!   (eq. 5.3), Theorem 6.2 (curves, eq. 6.1), Theorem 7.2 (FRI soundness,
//!   commit error summed over `(l^(j) - 1) · (n^(j+1))^2`, query error
//!   `(1 - delta)^t`), Claim 7.1 (folding as a curve of degree `l - 1`).
//! * [BCHKS25] Ben-Sasson, Carmon, Haböck, Kopparty, Saraf. "On Proximity
//!   Gaps for Reed–Solomon Codes", ECCC TR25-169 / ePrint 2025/2055.
//!   Theorem 1.5 (eq. 1), Lemma 3.1, §3.2 (choice of `m`), Theorem 4.2
//!   (curves: factor `M`).
//! * [ethSTARK] Ben-Sasson. "ethSTARK Documentation", ePrint 2021/582, §5
//!   (ALI/DEEP/FRI round-by-round structure, list size `L^+`).
//! * [Haböck22] Haböck. "A summary on the FRI low degree test", ePrint
//!   2022/1216 (batched FRI, DEEP sampling in the list-decoding regime).
//! * [DKT26] Dao, Kominers, Thaler. "Reed–Solomon Codes Beyond Johnson:
//!   Efficient Decoding and Smaller Cryptographic Proofs", ePrint 2026/2056
//!   (preprint), Theorem 5.12, Appendix B.1–B.2.

use p3_air::symbolic::{AirLayout, get_all_symbolic_constraints, get_max_constraint_degree};
use p3_air::BaseAir;
use stark_protocol::StarkParams;
use stark_protocol::config::{ALL_CONFIGS, SALT_ELEMS, ShapeConstants};
use stark_prover::P3Air;
use stark_prover::p3_config::Val;

/// BabyBear modulus.
const P: f64 = 2_013_265_921.0;
/// Extension degree of the challenge field (`F_p[X]/(X^4 - 11)`).
const EXT_DEGREE: f64 = 4.0;
/// Field elements per extension element when an extension value is committed
/// as base-field columns (quotient chunks, `R`).
const EXT_COLS: usize = 4;
/// Collision resistance of SHA-256 (Merkle binding), bits.
const HASH_BITS: f64 = 128.0;
/// The smallest multiplicity parameter of the Guruswami–Sudan decoder:
/// [BCIKS20, Theorem 5.1] and [BCHKS25, Lemma 3.1] require `m >= 3`. `m`
/// is a parameter of the analysis only (the protocol does not depend on it):
/// it fixes the proximity parameter `gamma` used by every round, so one `m`
/// is chosen per analysis. Under [BCHKS25] the smallest `m` gives the
/// smallest `a` and list size; production picks the `m` that maximizes its
/// own (DKT26) total.
const M_GS: f64 = 3.0;

/// Everything the bound depends on, read from the configuration, the
/// generated shape and the AIR itself.
#[derive(Clone, Debug)]
struct Inputs {
    /// `log2 |F|` of the challenge field.
    log_field: f64,
    /// Guruswami–Sudan multiplicity `m >= 3` (see [`M_GS`]).
    m: f64,
    /// `h`: trace height; the constraints hold on `H`, `|H| = h`.
    h: f64,
    /// `N_T = 2h`: degree bound of every committed polynomial (zero-knowledge
    /// randomization doubles the trace domain, SPEC.md §2).
    n_t: f64,
    /// LDE domain size `n = N_T · blowup`.
    n: f64,
    /// FRI folding arities, in order.
    arities: Vec<usize>,
    /// Number of quotient chunks and the size of each chunk domain.
    num_chunks: f64,
    chunk_size: f64,
    /// `C`: number of constraints folded with powers of `alpha`.
    num_constraints: f64,
    /// `d`: maximum constraint degree, counting selectors and periodic
    /// columns as degree-1 variables (Plonky3's symbolic degree).
    constraint_degree: f64,
    /// `N`: number of (column, opening point) pairs in the batched FRI
    /// polynomial.
    batched: f64,
    num_queries: f64,
    batch_pow: f64,
    commit_pow: f64,
    query_pow: f64,
    ood_pow: f64,
}

/// Per-round soundness, in bits (`-log2` of the error).
#[derive(Clone, Debug)]
struct Terms {
    ali: f64,
    deep: f64,
    batching: f64,
    folds: Vec<f64>,
    queries: f64,
    merkle: f64,
}

impl Terms {
    /// Round-by-round soundness is the largest per-round error, i.e. the
    /// smallest number of bits.
    fn total(&self) -> f64 {
        let mut t = self.ali.min(self.deep).min(self.batching).min(self.queries).min(self.merkle);
        for f in &self.folds {
            t = t.min(*f);
        }
        t
    }

    fn fri_commit(&self) -> f64 {
        self.folds.iter().copied().fold(f64::INFINITY, f64::min)
    }

    /// The low-degree test alone: folding rounds and queries.
    fn low_degree_test(&self) -> f64 {
        self.fri_commit().min(self.queries)
    }
}

fn shape_of(p: &StarkParams) -> ShapeConstants {
    use stark_protocol::generated::{cfg_key_b256_q19_p100 as k, cfg_preimage_b1024_q15_p100 as pre};
    match p.config_id {
        33 => k::SHAPE,
        34 => pre::SHAPE,
        id => panic!("unknown config {id}"),
    }
}

fn inputs(p: &StarkParams, log_field: f64, m: f64) -> Inputs {
    let shape = shape_of(p);
    let air = P3Air::new(p.air());
    let layout = AirLayout {
        preprocessed_width: 0,
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let (base, ext) = get_all_symbolic_constraints::<Val, Val, P3Air>(&air, layout);
    let num_constraints = (base.len() + ext.len()) as f64;
    let h = 1usize << shape.log_trace_height;
    let constraint_degree = get_max_constraint_degree::<Val, P3Air>(&air, layout, h) as f64;

    assert_eq!(shape.degree_bits, shape.log_trace_height + 1, "zero-knowledge trace domain is 2h");
    assert_eq!(shape.log_lde_height, shape.degree_bits + p.log_blowup, "single LDE height");
    // FRI schedule: fold by up to 2^max_log_arity until the final polynomial.
    let mut arities = Vec::new();
    let mut log_deg = shape.degree_bits;
    while log_deg > p.log_final_poly_len {
        let la = p.max_log_arity.min(log_deg - p.log_final_poly_len);
        arities.push(1usize << la);
        log_deg -= la;
    }
    assert_eq!(arities.len(), shape.num_fri_layers);

    // Quotient domain `2^(degree_bits + log_num_quotient_chunks)`, split
    // into `num_quotient_chunks` chunk domains (crates/verifier/src/air.rs,
    // `quotient_weights`: "chunk domain size equals the trace height").
    let quotient_domain = 1usize << (shape.degree_bits + shape.log_num_quotient_chunks);
    let chunk_size = quotient_domain / shape.num_quotient_chunks;

    // Batched columns: every committed matrix carries `num_random_codewords`
    // extra columns (hiding PCS). Trace (width + r) opened at zeta and
    // zeta·w; each quotient chunk (one extension element = 4 columns, + r)
    // at zeta; `R` (4 columns + r) at zeta.
    let r = p.num_random_codewords;
    let batched = 2 * (shape.width + r) + shape.num_quotient_chunks * (EXT_COLS + r) + (EXT_COLS + r);
    let _ = SALT_ELEMS; // salts are hashed, not opened as columns

    assert!(m >= M_GS);
    Inputs {
        log_field,
        m,
        h: h as f64,
        n_t: (1usize << shape.degree_bits) as f64,
        n: (1usize << shape.log_lde_height) as f64,
        arities,
        num_chunks: shape.num_quotient_chunks as f64,
        chunk_size: chunk_size as f64,
        num_constraints,
        constraint_degree,
        batched: batched as f64,
        num_queries: p.num_queries as f64,
        batch_pow: p.batch_pow_bits as f64,
        commit_pow: p.commit_pow_bits as f64,
        query_pow: p.query_pow_bits as f64,
        ood_pow: p.ood_pow_bits as f64,
    }
}

/// `log2 |F|` for `F = F_{p^4}`: 123.63.
fn log_field_exact() -> f64 {
    EXT_DEGREE * P.log2()
}

/// `rho = k / n` with `k = deg_bound - 1` the maximum degree ([BCHKS25]
/// Theorem 1.5: "RS[F_q, D, k] ... dimension k+1 ... rho = k/n").
fn rho_of(deg_bound: f64, n: f64) -> f64 {
    (deg_bound - 1.0) / n
}

/// The proximity parameter of the whole analysis: `gamma = 1 - sqrt(rho) -
/// eta` with `eta = sqrt(rho)/(2m)`, i.e. `1 - sqrt(rho)(1 + 1/(2m))`
/// ([BCIKS20] eq. (5.1), `delta_0(rho, m)`; [BCHKS25] §3.2: `m = ceil(sqrt(rho)/(2 eta))`).
fn gamma_of(rho: f64, m: f64) -> f64 {
    1.0 - rho.sqrt() * (1.0 + 1.0 / (2.0 * m))
}

/// [BCHKS25] Theorem 1.5 eq. (1) / Theorem 4.2: the number of exceptional
/// `z` on a line is at most
/// `a = (2(m+1/2)^5 + 3(m+1/2) gamma rho) / (3 rho^{3/2}) · n + (m+1/2)/sqrt(rho)`
/// with `m = max(ceil(sqrt(rho)/(2 eta)), 3)`, `eta = 1 - sqrt(rho) - gamma`.
/// Returns `log2 a`.
fn log2_a_bchks25(n: f64, deg_bound: f64, gamma: f64) -> f64 {
    let rho = rho_of(deg_bound, n);
    let eta = 1.0 - rho.sqrt() - gamma;
    assert!(eta > 0.0, "gamma beyond the Johnson radius");
    let m = (rho.sqrt() / (2.0 * eta)).ceil().max(M_GS);
    let mh = m + 0.5;
    let a = (2.0 * mh.powi(5) + 3.0 * mh * gamma * rho) / (3.0 * rho.powf(1.5)) * n + mh / rho.sqrt();
    a.log2()
}

/// [BCIKS20] Theorem 5.1 eq. (5.3) / Theorem 6.2 eq. (6.1): exceptional set
/// `(1 + 1/(2m))^7 m^7 / (3 rho^{3/2}) · n^2 = (m+1/2)^7 / (3 rho^{3/2}) · n^2`
/// per unit of curve degree, valid for `delta <= delta_0(rho, m)`. Returns `log2`.
fn log2_a_bciks20(n: f64, deg_bound: f64, m: f64) -> f64 {
    let rho = rho_of(deg_bound, n);
    let mh = m + 0.5;
    (mh.powi(7) / (3.0 * rho.powf(1.5)) * n * n).log2()
}

/// Guruswami–Sudan list size bound: fewer than `D_Y = (m+1/2)/sqrt(rho)`
/// codewords within `gamma` ([BCHKS25] Lemma 3.1 eq. (8): `Q` has `Y`-degree
/// `< D_Y`, and every `gamma`-close codeword is a `Y`-root by §3.2). The same
/// bound holds for the interleaved code (all committed columns jointly): a
/// random combination maps more than `D_Y` distinct interleaved list
/// elements to more than `D_Y` distinct close RS codewords with positive
/// probability. This is `L^+` of [ethSTARK].
fn log2_list_size(rho: f64, m: f64) -> f64 {
    ((m + 0.5) / rho.sqrt()).log2()
}

/// [DKT26] Theorem 5.12 / Appendix B.1–B.2 (as stated in `p3-security`):
/// exceptional line count `C = 8 n (m+1/2)^3 / (3 rho^-)`, `rho^- =
/// (deg_bound - 1)/n`, per unit of curve degree. Returns `log2 C`.
fn log2_a_dkt26(n: f64, deg_bound: f64, m: f64) -> f64 {
    let rho_minus = rho_of(deg_bound, n);
    let mh = m + 0.5;
    (8.0 * n * mh.powi(3) / (3.0 * rho_minus)).log2()
}

/// Which correlated-agreement theorem bounds the exceptional sets.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Gap {
    Bchks25,
    Bciks20,
    Dkt26,
}

fn terms(i: &Inputs, gap: Gap) -> Terms {
    let lf = i.log_field;
    let rho = rho_of(i.n_t, i.n);
    let gamma = gamma_of(rho, i.m);
    let log_l = log2_list_size(rho, i.m);

    // ALI: for each of the < L list elements of the committed trace that
    // violates the AIR, some constraint is non-zero at some x0 in H, and the
    // alpha-folded value at x0 is a non-zero polynomial of degree C - 1 in
    // alpha (Horner folding with powers of alpha); it vanishes for at most
    // C - 1 values of alpha. Union bound over the list ([ethSTARK] §5,
    // "ALI" term `L^+ · C / |F|`).
    let ali = lf - log_l - (i.num_constraints - 1.0).log2();

    // DEEP: for each joint list element (trace w, chunks q_j) of the
    // interleaved committed word (< L of them), the verifier's identity
    // `C_alpha(w)(zeta) = Z_H(zeta) · sum_j zp_j(zeta) q_j(zeta)` is a
    // polynomial identity in zeta of degree at most
    //   max(d (N_T - 1),  |H| + (num_chunks - 1)·chunk_size + (N_T - 1)),
    // non-zero after a good ALI round; it holds for at most that many zeta
    // (Schwartz–Zippel). zp_j = prod_{i != j} Z_{chunk domain i} / const has
    // degree (num_chunks - 1)·chunk_size; committed chunks have degree < N_T
    // (one LDE height, rate rho). zeta in H is rejected by the verifier
    // (`OodPointInDomain`); zeta in the LDE coset changes one evaluation of the
    // DEEP quotient only (a 1/n proximity shift), so no exclusion term
    // ([ethSTARK] divides by |F| - |D| - |H| instead).
    let deg_p = (i.constraint_degree * (i.n_t - 1.0)).max(i.h + (i.num_chunks - 1.0) * i.chunk_size + i.n_t - 1.0);
    let deep = lf - log_l - deg_p.log2() + i.ood_pow;

    // Batching: the FRI input is sum_k beta^k (f_k - v_k)/(X - z_k) over the
    // N (column, point) pairs, a curve of degree M = N - 1 in beta. If the
    // DEEP quotients are not jointly gamma-close (a good DEEP round), at most
    // M · a(n) values of beta make the combination gamma-close
    // ([BCHKS25] Thm 4.2; [BCIKS20] Thm 6.2 eq. (6.1) with factor l = M).
    let log_m = (i.batched - 1.0).log2();
    let log_a0 = match gap {
        Gap::Bchks25 => log2_a_bchks25(i.n, i.n_t, gamma),
        Gap::Bciks20 => log2_a_bciks20(i.n, i.n_t, i.m),
        Gap::Dkt26 => log2_a_dkt26(i.n, i.n_t, i.m),
    };
    let batching = lf - log_m - log_a0 + i.batch_pow;

    // Folding (commit phase): folding by l is the curve sum_{j<l} z^j u_j of
    // degree l - 1 over the next domain D^(j+1) ([BCIKS20] Claim 7.1); if f^(j)
    // is gamma-far, its components are not jointly gamma-close, and at most
    // (l - 1) · a(n^(j+1)) challenges make the fold gamma-close ([BCIKS20]
    // Thm 7.2: sum_j (l^(j) - 1) · (n^(j+1))^2 term; improved a from
    // [BCHKS25] Thm 4.2). The folded code has degree bound N_T / l.
    let mut folds = Vec::new();
    let mut n = i.n;
    let mut deg = i.n_t;
    for &l in &i.arities {
        n /= l as f64;
        deg /= l as f64;
        let log_a = match gap {
            Gap::Bchks25 => log2_a_bchks25(n, deg, gamma),
            Gap::Bciks20 => log2_a_bciks20(n, deg, i.m),
            Gap::Dkt26 => log2_a_dkt26(n, deg, i.m),
        };
        folds.push(lf - (l as f64 - 1.0).log2() - log_a + i.commit_pow);
    }

    // Queries: the last folded word is gamma-far from the final polynomial;
    // each uniform query passes with probability at most 1 - gamma =
    // sqrt(rho)(1 + 1/(2m)) ([BCIKS20] Thm 7.2: eps_Q <= 1 - delta, t
    // repetitions (1 - delta)^t).
    let queries = -i.num_queries * (1.0 - gamma).log2() + i.query_pow;

    Terms { ali, deep, batching, folds, queries, merkle: HASH_BITS }
}

fn report(name: &str, p: &StarkParams, i: &Inputs, t: &Terms) {
    eprintln!(
        "{name} (config {}): C = {}, d = {}, N = {}, arities {:?}, log2|F| = {:.3}, m = {}",
        p.config_id, i.num_constraints, i.constraint_degree, i.batched, i.arities, i.log_field, i.m
    );
    eprintln!(
        "  ALI {:.2} | DEEP {:.2} | batching {:.2} | folds {:?} | queries {:.2} | merkle {:.0} | total {:.2}",
        t.ali,
        t.deep,
        t.batching,
        t.folds.iter().map(|f| format!("{f:.2}")).collect::<Vec<_>>(),
        t.queries,
        t.merkle,
        t.total()
    );
}

#[test]
fn inputs_match_documented_shape() {
    // SECURITY.md §2 / §10: config 33 has 1,157 constraints of degree 4 and
    // 1,006 batched columns.
    let i = inputs(&StarkParams::KEY_B256_Q19_P100, 123.0, M_GS);
    assert_eq!(i.num_constraints, 1157.0);
    assert_eq!(i.constraint_degree, 4.0);
    assert_eq!(i.batched, 1006.0);
    assert_eq!(i.arities, vec![32]);
    let i = inputs(&StarkParams::PREIMAGE_B1024_Q15_P100, 123.0, M_GS);
    assert_eq!(i.arities, vec![8]);
}

#[test]
fn independent_proven_levels() {
    for gap in [Gap::Dkt26, Gap::Bchks25, Gap::Bciks20] {
        eprintln!("== {gap:?} ==");
        for (name, p) in ALL_CONFIGS {
            for lf in [123.0, log_field_exact()] {
                let i = inputs(p, lf, M_GS);
                let t = terms(&i, gap);
                report(name, p, &i, &t);
            }
        }
    }
}

/// Production's list-decoding terms, by label, from
/// `stark_prover::security::proven_breakdown` (Plonky3's report).
fn production_terms(p: &StarkParams) -> (usize, Vec<(String, f64)>) {
    let s: String = stark_prover::security::proven_breakdown(p).split_whitespace().collect();
    let i = s.find("ListDecoding").expect("list-decoding report");
    let m = &s[i + "ListDecoding{m:".len()..];
    let m: usize = m[..m.find(',').unwrap()].parse().unwrap();
    let mut out = Vec::new();
    for part in s[i..].split("label:\"").skip(1) {
        let name = part[..part.find('"').unwrap()].to_string();
        let b = &part[part.find("ErrorBits(").unwrap() + 10..];
        let b: f64 = b[..b.find([')', ',']).unwrap()].parse().unwrap();
        out.push((name, b));
    }
    (m, out)
}

fn term(terms: &[(String, f64)], label: &str) -> f64 {
    terms.iter().find(|(n, _)| n == label).unwrap_or_else(|| panic!("no term {label}")).1
}

/// Same round structure, same line bound (DKT26), same `log2 |F| = 123`:
/// every term agrees with production, and both give >= 100 bits.
#[test]
fn agrees_with_production() {
    for (name, p) in ALL_CONFIGS {
        // Production picks its own multiplicity; compare at the same one.
        let (m, prod) = production_terms(p);
        let i = inputs(p, 123.0, m as f64);
        let mine = terms(&i, Gap::Dkt26);
        report(name, p, &i, &mine);
        eprintln!("  production (m = {m}): {prod:?}");

        // ALI: production uses L·C, this file L·(C - 1); list sizes use
        // rho = 2^-log_blowup vs (N_T - 1)/n. Differences ~1e-3 bits.
        assert!((mine.ali - term(&prod, "air-composition")).abs() < 0.01, "{name}: ALI");

        // Batching: identical structure (M = N - 1 times the line count at
        // the full LDE size, plus batch grinding).
        assert!((mine.batching - term(&prod, "batch-combination")).abs() < 0.01, "{name}: batching");

        // DEEP: production bounds deg P by max(d (k + 1) + k - 1, (c + 1) k + 1)
        // with k = N_T (its chunk split counts every chunk domain as size
        // N_T); this file uses the verifier's actual chunk domains of size h
        // (`quotient_weights`), deg P <= h + (c - 1) h + N_T - 1. Production is
        // the more conservative by log2(((c + 1) N_T + 1) / (10h - 1)) ~ 0.85 bits.
        let deep_prod = term(&prod, "deep-ali");
        let prod_factor = (i.num_chunks + 1.0) * i.n_t + 1.0;
        let my_factor = (i.constraint_degree * (i.n_t - 1.0)).max(i.h + (i.num_chunks - 1.0) * i.chunk_size + i.n_t - 1.0);
        assert!(mine.deep >= deep_prod - 0.01, "{name}: DEEP below production");
        assert!((mine.deep - deep_prod - (prod_factor / my_factor).log2()).abs() < 0.01, "{name}: DEEP difference unexplained");
        assert!(mine.deep - deep_prod < 1.0, "{name}: DEEP");

        // Low-degree test: production evaluates the fold's line count at the
        // first LDE size n (this file: the folded domain n / l, as in
        // [BCIKS20] Thm 7.2, i.e. less conservative) and also takes a
        // `(2m+1)(n+1) l / sqrt(rho)` term; the query round binds in both.
        let ldt_prod = term(&prod, "low-degree-test");
        assert!(mine.fri_commit() >= ldt_prod - 0.01, "{name}: fold below production");
        assert!((mine.low_degree_test() - ldt_prod).abs() < 0.02, "{name}: low-degree test");

        // Total: the minimum over rounds; production reports it rounded down.
        let prod_total = prod.iter().map(|t| t.1).fold(f64::INFINITY, f64::min);
        assert!((mine.total() - prod_total).abs() < 0.02, "{name}: total {} vs {prod_total}", mine.total());
        assert_eq!(mine.total().floor() as usize, stark_prover::security::security_report(p).proven_ldr, "{name}");
        assert!(mine.total() >= 100.0, "{name}: independent total below 100");
        assert!(prod_total >= 100.0, "{name}: production total below 100");
    }
}

/// With the bound stated for curves in [BCHKS25] (Theorem 4.2), every round
/// of both configurations is at least 100 bits (at `m = 3`, the best `m` for
/// that bound, and `log2 |F|` rounded down to 123): the 100-bit level does not
/// depend on [DKT26] or on its powers-batching extension. With [BCIKS20]
/// (Theorem 6.2, `n^2`) the batching round drops to ~78 bits. Per-round
/// values are pinned so a change of parameters or analysis is noticed.
#[test]
fn bchks25_levels_reach_100() {
    // (config, batching, fold, queries, BCIKS20 total)
    let expect = [(33u16, 100.57, 100.58, 100.78, 77.96), (34, 100.69, 100.72, 100.67, 78.08)];
    for (name, p) in ALL_CONFIGS {
        let i = inputs(p, 123.0, M_GS);
        let b25 = terms(&i, Gap::Bchks25);
        let b20 = terms(&i, Gap::Bciks20);
        report(name, p, &i, &b25);
        let (_, batching, fold, queries, e20) = *expect.iter().find(|e| e.0 == p.config_id).unwrap();
        assert!((b25.batching - batching).abs() < 0.01, "{name}: BCHKS25 batching {}", b25.batching);
        assert!((b25.fri_commit() - fold).abs() < 0.01, "{name}: BCHKS25 fold {}", b25.fri_commit());
        assert!((b25.queries - queries).abs() < 0.01, "{name}: queries {}", b25.queries);
        assert!((b20.total() - e20).abs() < 0.01, "{name}: BCIKS20 total {}", b20.total());
        for (round, bits) in [("ALI", b25.ali), ("DEEP", b25.deep), ("batching", b25.batching), ("fold", b25.fri_commit()), ("queries", b25.queries), ("Merkle", b25.merkle)] {
            assert!(bits >= 100.0, "{name}: BCHKS25 {round} round {bits} < 100");
        }
        // A larger multiplicity widens the decoding radius (fewer queries
        // needed) but grows the BCHKS25 exceptional set as (m + 1/2)^5:
        // m = 3 is the best choice for both configurations.
        for m in [4.0, 5.0, 6.0] {
            assert!(terms(&inputs(p, 123.0, m), Gap::Bchks25).total() < b25.total(), "{name}: m = {m}");
        }
    }
}
