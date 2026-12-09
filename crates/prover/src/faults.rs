//! A fault-injecting malicious prover (tests only, feature `fault-injection`).
//!
//! It follows the streaming prover step for step but deviates once, at the
//! chosen [`Fault`], and then continues honestly *from its own wrong data*:
//! every later commitment, Fiat–Shamir challenge and proof-of-work witness
//! (at the configuration's full grinding bits) is recomputed. The proofs are
//! therefore transcript-consistent, and a verifier can only reject them at
//! the algebraic check the fault breaks, never at an earlier transcript,
//! proof-of-work or input-Merkle check.
//!
//! The native verifier cannot run alongside (it stops at the fault), so the
//! challenges come from a mirror of its transcript, and the output is a
//! Plonky3 proof object for tests to hand to both verifiers. With
//! [`Fault::None`] the proof encodes to exactly the wire proof of
//! [`super::prove_insecure_seeded`] (PRF salts) for the same seed.

use p3_air::{Air, BaseAir, RowWindow};
use p3_commit::PeriodicColumns;
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_matrix::dense::RowMajorMatrixView;
use p3_matrix::stack::VerticalPair;
use p3_merkle_tree::{MerkleCap, PrunedMerklePaths};
use p3_uni_stark::{Commitments, OpenedValues, VerifierConstraintFolder, recompose_quotient_from_chunks};
use stark_field::Fp;
use stark_protocol::transcript::TranscriptError;
use stark_verifier::state::{TREE_QUOT, TREE_RAND, TREE_TRACE};

use super::*;
use crate::encode::{pruned_positions, unique_sorted};
use crate::p3_config::{ChallengeMmcs, Proof, ValMmcs};

/// The single deviation of a malicious proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// None: an honest proof of the given trace and statement.
    None,
    /// The quotient's evaluation at one point of the quotient domain plus one.
    QuotientPoint,
    /// The quotient of the constraints folded with `alpha + 1` (a different composition).
    QuotientAlpha,
    /// Quotient chunks 0 and 1 swapped before they are masked and committed.
    QuotientSwap,
    /// Claimed out-of-domain value `index` (opening order: randomization
    /// polynomial, trace at `zeta`, trace at `zeta_next`, quotient chunks,
    /// each followed by its random-codeword values) plus one.
    Ood(usize),
    /// The trace's claimed value at `zeta` in column `col` plus one, with
    /// quotient chunk 0's claim re-solved so that the AIR check at `zeta`
    /// passes: claims consistent with the AIR but not with the commitments.
    OodAirConsistent(usize),
    /// Column `col` (of the tree's leaf row, matrices side by side) of input
    /// tree `tree` (`TREE_RAND`, `TREE_TRACE` or `TREE_QUOT`) is committed with
    /// an LDE that is not that of a polynomial of degree `< 2N`.
    Lde { tree: usize, col: usize, kind: LdeFault },
    /// The first FRI layer folded with `beta + 1`.
    FoldBeta,
    /// The first FRI layer's committed codeword plus a constant (still low
    /// degree and folded consistently, but not the batched input).
    FriLayerOffset,
    /// Final-polynomial coefficient `i` plus one.
    FinalPoly(usize),
}

/// How a committed column's LDE is corrupted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LdeFault {
    /// Adds `y^(2N) H(y)` (`y = x / g`, `H` random of degree `< 2N`): the
    /// column is a polynomial of degree `< 4N`, and every claimed value is
    /// its true value, so only the low-degree test can notice.
    HighDegree,
    /// Adds pseudo-random noise to every committed evaluation; the claimed
    /// values stay those of the low-degree polynomial.
    Noise,
}

fn tx<T>(r: Result<T, TranscriptError>) -> Result<T, String> {
    r.map_err(|e| format!("transcript: {e:?}"))
}

fn fp_of(v: Val) -> Fp {
    Fp::from_monty(v.to_unique_u32()).expect("canonical")
}

/// The corruption of one committed column.
struct Perturbation {
    tree: usize,
    col: usize,
    kind: LdeFault,
    /// `H` for [`LdeFault::HighDegree`] (one column, DFT-ready).
    high: Poly,
    noise_key: [u8; 32],
}

impl Perturbation {
    /// Values added to the column in bit-reversed LDE block `b`.
    fn block(&self, g: Geometry, b: usize) -> Vec<Val> {
        match self.kind {
            LdeFault::HighDegree => {
                // On block `b`, y = s ω^t with s = ω_K^rev(b), so y^(2N) = s^(2N).
                let j = reverse_bits_len(b, g.log_blocks);
                let s = Val::two_adic_generator(g.log_lde()).exp_u64(j as u64);
                let f = s.exp_u64(g.rows() as u64);
                eval_block(g, &self.high, b).values.into_iter().map(|v| v * f).collect()
            }
            LdeFault::Noise => (0..g.rows())
                .into_par_iter()
                .map(|u| {
                    let d = Sha256::new().chain_update(self.noise_key).chain_update(((b * g.rows() + u) as u64).to_le_bytes()).finalize();
                    Val::from_u32(u32::from_le_bytes([d[0], d[1], d[2], d[3]]) % Val::ORDER_U32)
                })
                .collect(),
        }
    }

    /// The change of the column's true value at `z`.
    fn at(&self, g: Geometry, z: Challenge) -> Challenge {
        match self.kind {
            LdeFault::HighDegree => eval_at(&self.high, z)[0] * (z * Val::GENERATOR.inverse()).exp_u64(g.rows() as u64),
            LdeFault::Noise => Challenge::ZERO,
        }
    }
}

/// Block `b` of `tree` as committed (with the perturbation, if it targets the tree).
fn block_of(tree: &InputTree, id: usize, pert: Option<&Perturbation>, g: Geometry, b: usize) -> Block {
    let mut rows = eval_block(g, &tree.wide, b);
    if let Some(p) = pert.filter(|p| p.tree == id) {
        let w = tree.wide.width;
        for (u, d) in p.block(g, b).into_iter().enumerate() {
            rows.values[u * w + p.col] += d;
        }
    }
    tree.block_of_rows(g, b, rows)
}

fn commit_tree(id: usize, polys: Vec<Poly>, salts: SaltStream, pert: Option<&Perturbation>, g: Geometry) -> InputTree {
    let wide = concat(&polys);
    let mut t = InputTree { polys, wide, salts, top: Vec::new() };
    let roots: Vec<Digest32> =
        (0..g.blocks()).into_par_iter().map(|b| *block_of(&t, id, pert, g, b).levels.last().unwrap().first().unwrap()).collect();
    t.top = tree_levels(roots);
    t
}

/// `quotient(zeta)` the AIR check requires of the claimed trace values:
/// the folded constraints over `Z_H(zeta)`, as upstream's verifier computes them.
#[allow(clippy::too_many_arguments)]
fn required_quotient(
    air: &P3Air,
    local: &[Challenge],
    next: &[Challenge],
    public: &[Val],
    log_n: usize,
    zeta: Challenge,
    alpha: Challenge,
) -> Challenge {
    let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).unwrap();
    let sels = domain.selectors_at_point(zeta);
    let declared = air.periodic_columns();
    let periodic = domain.evaluate_periodic_columns_at(PeriodicColumns::new(&declared, 1 << log_n).unwrap(), zeta);
    let mut folder = VerifierConstraintFolder::<crate::Config> {
        main: VerticalPair::new(RowMajorMatrixView::new_row(local), RowMajorMatrixView::new_row(next)),
        preprocessed: VerticalPair::new(RowMajorMatrixView::new(&[], 0), RowMajorMatrixView::new(&[], 0)),
        preprocessed_window: RowWindow::from_two_rows(&[], &[]),
        periodic_values: &periodic,
        public_values: public,
        is_first_row: sels.is_first_row,
        is_last_row: sels.is_last_row,
        is_transition: sels.is_transition,
        alpha,
        accumulator: Challenge::ZERO,
    };
    air.eval(&mut folder);
    folder.accumulator * sels.inv_vanishing
}

fn cap(root: Digest32) -> MerkleCap<Val, Digest32> {
    MerkleCap::new(vec![root])
}

/// Proves `trace` (row-major values, possibly violating the AIR) for
/// `(statement, context)` with every mask and salt derived from `seed`,
/// injecting `fault`. Fails only if a proof-of-work has no witness.
pub fn prove_faulty(
    cfg: &'static VerifierConfig,
    trace: &[u32],
    statement: &[u8; 64],
    context: &[u8; 32],
    seed: u64,
    fault: Fault,
) -> Result<Proof, String> {
    let params = cfg.params;
    let air = params.air();
    let dft = Radix2DitParallel::<Val>::default();
    let mut rngs = ProverRngs::new(Some(seed));
    let mut fri_rng = StdRng::from_rng(&mut rngs.mmcs);

    let n = air.trace_height();
    let log_n = log2_strict_usize(n);
    check_hiding(cfg, n)?;
    let r = params.num_random_codewords;
    let w = air.width();
    assert_eq!(trace.len(), n * w, "trace shape");
    let g = Geometry { log_rows: log_n + 1, log_blocks: params.log_blowup };
    let num_chunks = cfg.chunks();
    let mut key = [0u8; 32];
    rngs.mmcs.fill(&mut key);
    let salts = |tree: u8| SaltStream::Prf { key, tree };

    let pert = match fault {
        Fault::Lde { tree, col, kind } => {
            // Drawn from its own stream so the honest randomness is unchanged.
            let mut rng = StdRng::seed_from_u64(seed ^ 0xbad_dec0de);
            let high = Poly { width: 1, coeffs: (0..g.rows()).map(|_| rng.random()).collect() };
            let mut noise_key = [0u8; 32];
            rng.fill(&mut noise_key);
            Some(Perturbation { tree, col, kind, high, noise_key })
        }
        _ => None,
    };
    let pert = pert.as_ref();

    let (pv_arr, npv) = air.public_values(statement, context);
    let public = &pv_arr[..npv];
    let pv: Vec<Val> = public.iter().map(|&v| Val::from_u32(v)).collect();
    // The transcript, exactly as the native verifier replays it.
    let mut tr = ChallengerState::new();

    // --- Trace.
    let tm = RowMajorMatrix::new(trace.iter().map(|&v| Val::from_u32(v)).collect(), w);
    let mut randomized = tm.with_random_cols(w + 2 * r, &mut rngs.pcs);
    randomized.width = w + r;
    let (trace_coeffs, trace_poly) = dft_ready(&dft, randomized);
    let trace_tree = commit_tree(TREE_TRACE, vec![trace_poly], salts(0), pert, g);
    let alpha = {
        let mut ch = Challenger::<HostSha256>::new(&mut tr);
        tx(ch.observe(cfg.stark_seed))?;
        tx(ch.observe(&trace_tree.root()))?;
        for &v in public {
            tx(ch.observe_fp(Fp::from_u32(v)))?;
        }
        let a = ch.sample_ext();
        tx(ch.finish())?;
        to_p3(&a)
    };

    // --- Quotient.
    let trace_domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).unwrap();
    let ext_domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n + 1).unwrap();
    let log_q = cfg.shape.log_num_quotient_chunks;
    let quotient_domain = ext_domain.create_disjoint_domain(1 << (log_n + 1 + log_q));
    let qsize = quotient_domain.size();
    let mut padded = trace_coeffs.values.clone();
    padded.resize(qsize * (w + r), Val::ZERO);
    let on_q_full = dft.coset_dft_batch(RowMajorMatrix::new(padded, w + r), quotient_domain.shift()).to_row_major_matrix();
    let on_q = RowMajorMatrix::new(on_q_full.values.chunks_exact(w + r).flat_map(|row| row[..w].iter().copied()).collect(), w);
    drop(on_q_full);
    let p3air = P3Air::new(air.clone());
    let layout = AirLayout {
        preprocessed_width: 0,
        main_width: w,
        num_public_values: public.len(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let config = crate::make_config(&params, Some(0));
    let alpha_q = if fault == Fault::QuotientAlpha { alpha + Challenge::ONE } else { alpha };
    let mut qvals = p3_uni_stark::quotient_values::<crate::Config, _, _>(
        config.pcs(),
        &p3air,
        &pv,
        layout,
        trace_domain,
        quotient_domain,
        &on_q,
        None,
        alpha_q,
    );
    drop(on_q);
    if fault == Fault::QuotientPoint {
        qvals[qsize / 3] += Challenge::ONE;
    }
    let quotient_flat = RowMajorMatrix::new_col(qvals).flatten_to_base();
    let mut sub_evals = quotient_domain.split_evals(num_chunks, quotient_flat);
    if fault == Fault::QuotientSwap {
        sub_evals.swap(0, 1);
    }
    let sub_domains = quotient_domain.split_domains(num_chunks);
    let cis = zp_cis(&sub_domains);
    let last = num_chunks - 1;
    let last_inv = cis[last].inverse();
    let mul_coeffs: Vec<Val> = (0..last).map(|i| cis[i] * last_inv).collect();
    let randomized: Vec<RowMajorMatrix<Val>> = sub_evals.into_iter().map(|m| m.with_random_cols(r, &mut rngs.pcs)).collect();
    let (h, cw) = (randomized[0].height(), randomized[0].width());
    let mut rand_vals: Vec<Val> =
        (0..(num_chunks - 1) * h * cw).map(|_| rngs.pcs.random()).chain(std::iter::repeat_n(Val::ZERO, h * cw)).collect();
    for j in 0..last {
        for k in 0..h * cw {
            let t = rand_vals[j * h * cw + k] * mul_coeffs[j];
            rand_vals[last * h * cw + k] -= t;
        }
    }
    let mut quot_polys = Vec::with_capacity(num_chunks);
    for (i, (domain, evals)) in sub_domains.iter().zip(randomized).enumerate() {
        let shift = Val::GENERATOR / domain.shift();
        let mut c = dft.coset_idft_batch(evals, shift.inverse()).values;
        c.resize(2 * h * cw, Val::ZERO);
        let rv = &rand_vals[i * h * cw..(i + 1) * h * cw];
        let p = shift.exp_u64(h as u64);
        for (row, p_i) in Val::GENERATOR.powers().take(h).enumerate() {
            for j in 0..cw {
                let m = p_i * rv[row * cw + j];
                c[row * cw + j] -= m;
                c[(h + row) * cw + j] += p * m;
            }
        }
        quot_polys.push(Poly { width: cw, coeffs: c });
    }
    let quot_tree = commit_tree(TREE_QUOT, quot_polys, salts(1), pert, g);
    let rmat = RowMajorMatrix::<Val>::rand(&mut rngs.pcs, g.rows(), r + 4);
    let (_, r_poly) = dft_ready(&dft, rmat);
    let rand_tree = commit_tree(TREE_RAND, vec![r_poly], salts(2), pert, g);
    let zeta = {
        let mut ch = Challenger::<HostSha256>::new(&mut tr);
        tx(ch.observe(&quot_tree.root()))?;
        tx(ch.observe(&rand_tree.root()))?;
        let z = ch.sample_ext();
        tx(ch.finish())?;
        to_p3(&z)
    };
    if params.ood_pow_bits > 0 {
        return Err("out-of-domain grinding is not supported".into());
    }
    let zeta_next = zeta * Val::two_adic_generator(log_n);

    // --- Out-of-domain claims.
    let (o_tl, o_tn, o_q, p_q) = (cfg.ood_trace_local(), cfg.ood_trace_next(), cfg.ood_quot(), cfg.pow_quot());
    let tp = &trace_tree.polys[0];
    let mut ood_vals: Vec<Challenge> = eval_at(&rand_tree.polys[0], zeta);
    ood_vals.extend(eval_at(tp, zeta));
    ood_vals.extend(eval_at(tp, zeta_next));
    for p in &quot_tree.polys {
        ood_vals.extend(eval_at(p, zeta));
    }
    // Opening position of each committed column's value at zeta.
    let position = |tree: usize, col: usize| match tree {
        TREE_RAND => col,
        TREE_TRACE => o_tl + col,
        _ => o_q + col,
    };
    if let Some(p) = pert {
        ood_vals[position(p.tree, p.col)] += p.at(g, zeta);
        if p.tree == TREE_TRACE {
            ood_vals[o_tn + p.col] += p.at(g, zeta_next);
        }
    }
    match fault {
        Fault::Ood(i) => ood_vals[i] += Challenge::ONE,
        Fault::OodAirConsistent(col) => {
            ood_vals[o_tl + col] += Challenge::ONE;
            let sw = cfg.small_w();
            let chunks = |v: &[Challenge]| -> Vec<Vec<Challenge>> {
                (0..num_chunks).map(|c| v[o_q + c * sw..o_q + c * sw + 4].to_vec()).collect()
            };
            let need = required_quotient(&p3air, &ood_vals[o_tl..o_tl + w], &ood_vals[o_tn..o_tn + w], &pv, log_n, zeta, alpha);
            let q0 = recompose_quotient_from_chunks::<crate::Config>(&sub_domains, &chunks(&ood_vals), zeta);
            // The recomposition is affine in chunk 0's first coordinate.
            ood_vals[o_q] += Challenge::ONE;
            let weight = recompose_quotient_from_chunks::<crate::Config>(&sub_domains, &chunks(&ood_vals), zeta) - q0;
            ood_vals[o_q] += (need - q0) * weight.inverse() - Challenge::ONE;
            let q = recompose_quotient_from_chunks::<crate::Config>(&sub_domains, &chunks(&ood_vals), zeta);
            assert_eq!(q, need, "re-solved quotient claim");
        }
        _ => {}
    }
    let mut ood = Vec::new();
    for v in &ood_vals {
        push_ext(&mut ood, v);
    }
    let batch_pow = {
        let s = squeezed(&tr, |ch| {
            ch.observe(cfg.pcs_seed).unwrap();
            ch.observe_external_and_flush(&[&ood]);
        });
        grind(&s, params.batch_pow_bits)?
    };
    let alpha_pcs = {
        let mut ch = Challenger::<HostSha256>::new(&mut tr);
        tx(ch.observe(cfg.pcs_seed))?;
        ch.observe_external_and_flush(&[&ood]);
        assert!(tx(ch.check_witness(params.batch_pow_bits, fp_of(batch_pow)))?);
        let a = ch.sample_ext();
        tx(ch.finish())?;
        to_p3(&a)
    };

    // --- Batched FRI input over the committed values (see `super::prove`).
    let tw = cfg.trace_w();
    let pows: Vec<Challenge> = alpha_pcs.powers().take(ood_vals.len()).collect();
    let alpha_tw = alpha_pcs.exp_u64(tw as u64);
    debug_assert_eq!(pows[p_q] * alpha_tw, pows[o_q]);
    let s_z: Challenge = (0..o_tn).chain(o_q..ood_vals.len()).map(|i| pows[i] * ood_vals[i]).sum();
    let s_n: Challenge = (0..tw).map(|i| pows[o_tn + i] * ood_vals[o_tn + i]).sum::<Challenge>();
    let combine = |polys: &[(&Poly, usize)]| -> Poly {
        let mut out = Val::zero_vec(g.rows() * 4);
        for k in 0..g.rows() {
            let mut acc = Challenge::ZERO;
            for &(p, first_power) in polys {
                for (j, &c) in p.coeffs[k * p.width..(k + 1) * p.width].iter().enumerate() {
                    acc += pows[first_power + j] * c;
                }
            }
            out[4 * k..4 * k + 4].copy_from_slice(acc.as_basis_coefficients_slice());
        }
        Poly { width: 4, coeffs: out }
    };
    let mut all: Vec<(&Poly, usize)> = vec![(&rand_tree.polys[0], 0), (tp, o_tl)];
    let mut off = o_q;
    for p in &quot_tree.polys {
        all.push((p, off));
        off += p.width;
    }
    let a_poly = combine(&all);
    let b_poly = combine(&[(tp, o_tl)]);
    let wk = Val::two_adic_generator(g.log_lde());
    let codeword: Vec<Challenge> = (0..g.blocks())
        .into_par_iter()
        .flat_map_iter(|b| {
            let av = eval_block(g, &a_poly, b);
            let bv = eval_block(g, &b_poly, b);
            let xs: Vec<Val> = (0..g.rows()).map(|u| Val::GENERATOR * wk.exp_u64(g.natural(b * g.rows() + u) as u64)).collect();
            let mut den: Vec<Challenge> = Vec::with_capacity(2 * g.rows());
            for &x in &xs {
                den.push(zeta - x);
                den.push(zeta_next - x);
            }
            let inv = batch_multiplicative_inverse(&den);
            let delta = pert.map(|p| (p.block(g, b), pows[position(p.tree, p.col)], p.tree == TREE_TRACE));
            (0..g.rows())
                .map(|u| {
                    let mut a = Challenge::from_basis_coefficients_slice(&av.values[4 * u..4 * u + 4]).unwrap();
                    let mut bt = Challenge::from_basis_coefficients_slice(&bv.values[4 * u..4 * u + 4]).unwrap();
                    if let Some((d, pw, is_trace)) = &delta {
                        a += *pw * d[u];
                        if *is_trace {
                            bt += *pw * d[u];
                        }
                    }
                    (s_z - a) * inv[2 * u] + (s_n - alpha_tw * bt) * inv[2 * u + 1]
                })
                .collect::<Vec<_>>()
        })
        .collect();

    // --- FRI commit phase.
    let mut layers: Vec<FriLayer> = Vec::new();
    let mut commit_pows = Vec::new();
    let mut cw = codeword;
    for layer in 0..cfg.num_layers() {
        let la = cfg.log_arity(layer);
        if fault == Fault::FriLayerOffset && layer == 0 {
            let c = Challenge::from_u32(7);
            cw.par_iter_mut().for_each(|v| *v += c);
        }
        let l = commit_fri_layer(cw, la, &mut fri_rng);
        let root = l.levels.last().unwrap()[0];
        let s = squeezed(&tr, |ch| {
            if layer == 0 {
                ch.observe(cfg.fri_seed).unwrap();
            }
            ch.observe(&root).unwrap();
        });
        let pow = grind(&s, params.commit_pow_bits)?;
        let mut beta = {
            let mut ch = Challenger::<HostSha256>::new(&mut tr);
            if layer == 0 {
                tx(ch.observe(cfg.fri_seed))?;
            }
            tx(ch.observe(&root))?;
            assert!(tx(ch.check_witness(params.commit_pow_bits, fp_of(pow)))?);
            let b = ch.sample_ext();
            tx(ch.finish())?;
            to_p3(&b)
        };
        commit_pows.push(pow);
        if fault == Fault::FoldBeta && layer == 0 {
            beta += Challenge::ONE;
        }
        let mut next = fold_binary(&l.codeword, beta);
        for _ in 1..la {
            beta = beta.square();
            next = fold_binary(&next, beta);
        }
        layers.push(l);
        cw = next;
    }
    // Final polynomial: the low coefficients of the final codeword's
    // interpolant (all of them for an honest proof).
    let lf = cw.len();
    let natural: Vec<Val> = (0..lf).flat_map(|i| cw[reverse_bits_len(i, log2_strict_usize(lf))].as_basis_coefficients_slice().to_vec()).collect();
    let mut coeffs = dft.idft_batch(RowMajorMatrix::new(natural, 4)).values;
    let flen = params.final_poly_len();
    if fault == Fault::None && coeffs[flen * 4..].iter().any(|v| !v.is_zero()) {
        return Err("final codeword exceeds the final polynomial degree".into());
    }
    coeffs.truncate(flen * 4);
    if let Fault::FinalPoly(i) = fault {
        coeffs[4 * i] += Val::ONE;
    }
    let mut poly_bytes = Vec::new();
    push_vals(&mut poly_bytes, &coeffs);
    let s = squeezed(&tr, |ch| {
        if cfg.num_layers() == 0 {
            ch.observe(cfg.fri_seed).unwrap();
        }
        ch.observe_external_and_flush(&[&poly_bytes]);
    });
    let query_pow = grind(&s, params.query_pow_bits)?;
    let sampled: Vec<u32> = {
        let mut ch = Challenger::<HostSha256>::new(&mut tr);
        if cfg.num_layers() == 0 {
            tx(ch.observe(cfg.fri_seed))?;
        }
        ch.observe_external_and_flush(&[&poly_bytes]);
        assert!(tx(ch.check_witness(params.query_pow_bits, fp_of(query_pow)))?);
        let s = (0..params.num_queries).map(|_| ch.sample_bits(cfg.shape.log_lde_height)).collect();
        tx(ch.finish())?;
        s
    };

    // --- Assemble Plonky3's proof object (queries in sampling order,
    // Merkle siblings in Plonky3's pruned multiproof order).
    let depth = cfg.shape.log_lde_height as u32;
    let unique = unique_sorted(sampled.iter().copied());
    let trees = [(&rand_tree, TREE_RAND), (&trace_tree, TREE_TRACE), (&quot_tree, TREE_QUOT)];
    let input_openings: Vec<BatchMultiOpening<Val, ValMmcs>> = trees
        .iter()
        .map(|&(t, id)| {
            let mut cache: HashMap<usize, Block> = HashMap::new();
            fn get(cache: &mut HashMap<usize, Block>, make: impl FnOnce() -> Block, b: usize) -> &Block {
                cache.entry(b).or_insert_with(make)
            }
            let make = |b: usize| move || block_of(t, id, pert, g, b);
            let mut opened = Vec::new();
            let mut salts_q = Vec::new();
            for &i in &sampled {
                let (b, u) = (i as usize >> g.log_rows, i as usize & (g.rows() - 1));
                let bk = get(&mut cache, make(b), b);
                let row = &bk.rows.values[u * t.wide.width..(u + 1) * t.wide.width];
                let mut off = 0;
                let (mut rows, mut ss) = (Vec::new(), Vec::new());
                for (m, p) in t.polys.iter().enumerate() {
                    rows.push(row[off..off + p.width].to_vec());
                    ss.push(bk.salts[m][u * SALT..(u + 1) * SALT].to_vec());
                    off += p.width;
                }
                opened.push(rows);
                salts_q.push(ss);
            }
            let sibling_hashes = pruned_positions(&unique, depth)
                .into_iter()
                .map(|(level, index)| {
                    let (level, index) = (level as usize, index as usize);
                    if level < g.log_rows {
                        let b = index >> (g.log_rows - level);
                        get(&mut cache, make(b), b).levels[level][index & ((1 << (g.log_rows - level)) - 1)]
                    } else {
                        t.top[level - g.log_rows][index]
                    }
                })
                .collect();
            BatchMultiOpening { opened_values: opened, opening_proof: (salts_q, PrunedMerklePaths { sibling_hashes }) }
        })
        .collect();
    let commit_phase_openings: Vec<CommitPhaseMultiStep<Challenge, ChallengeMmcs>> = layers
        .iter()
        .enumerate()
        .map(|(layer, l)| {
            let arity = 1usize << l.log_arity;
            let (mut sibling_values, mut salts_q) = (Vec::new(), Vec::new());
            for &i in &sampled {
                let idx = i as usize >> cfg.fri_shift(layer);
                let (row, pos) = (idx >> l.log_arity, idx & (arity - 1));
                sibling_values.push((0..arity).filter(|&k| k != pos).map(|k| l.codeword[row * arity + k]).collect());
                salts_q.push(vec![l.salts[row * SALT..(row + 1) * SALT].to_vec()]);
            }
            let shift = cfg.fri_shift(layer + 1);
            let leaves = unique_sorted(sampled.iter().map(|&i| i >> shift));
            let sibling_hashes =
                pruned_positions(&leaves, depth - shift as u32).into_iter().map(|(lv, ix)| l.levels[lv as usize][ix as usize]).collect();
            CommitPhaseMultiStep { sibling_values, opening_proof: (salts_q, PrunedMerklePaths { sibling_hashes }) }
        })
        .collect();

    let (sw, r_) = (cfg.small_w(), r);
    let split = |at: usize, len: usize| (ood_vals[at..at + len].to_vec(), ood_vals[at + len..at + len + r_].to_vec());
    let (random, rand_r) = split(0, 4);
    let (trace_local, local_r) = split(o_tl, w);
    let (trace_next, next_r) = split(o_tn, w);
    let (chunks, chunks_r): (Vec<_>, Vec<_>) = (0..num_chunks).map(|c| split(o_q + c * sw, 4)).unzip();
    let opened_values = OpenedValues { trace_local, trace_next: Some(trace_next), preprocessed: None, quotient_chunks: chunks, random: Some(random) };
    let rand_openings = vec![vec![vec![rand_r]], vec![vec![local_r, next_r]], chunks_r.into_iter().map(|c| vec![c]).collect()];
    let final_poly = coeffs.chunks_exact(4).map(|c| Challenge::from_basis_coefficients_slice(c).unwrap()).collect();
    let fri = FriProof {
        batch_pow_witness: batch_pow,
        commit_phase_commits: layers.iter().map(|l| cap(l.levels.last().unwrap()[0])).collect(),
        commit_pow_witnesses: commit_pows,
        input_openings,
        commit_phase_openings,
        final_poly,
        query_pow_witness: query_pow,
    };
    Ok(Proof {
        commitments: Commitments {
            trace: cap(trace_tree.root()),
            quotient_chunks: cap(quot_tree.root()),
            random: Some(cap(rand_tree.root())),
        },
        opened_values,
        opening_proof: (rand_openings, fri),
        degree_bits: cfg.shape.degree_bits,
        ood_pow_witness: Val::ZERO,
    })
}
