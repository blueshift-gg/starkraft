//! Regression checks for quotient weights and the OOD acceptance equation.
//! Evaluations and openings are synthetic and fixed in advance.
extern crate std;
use std::vec;
use std::vec::Vec;

use super::{Folder, Split, check_air_at_zeta, quotient_weights, zeta_tables};
use crate::config::{CFG_KEY, CFG_PREIMAGE, D, VerifierConfig};
use crate::error::VerifyError;
use crate::state::{MAX_CHUNKS, MAX_PERIODIC, ZetaTables};
use stark_field::{Ext, ExtW, Fp, GENERATOR};

/// Hand-chosen evaluation points, canonical coordinates outside the trace domain.
const ZETAS: [[u32; 4]; 3] = [
    [5, 0, 0, 0],
    [3, 1, 4, 1],
    [123_456_789, 987_654_321, 1_000_000_007, 42],
];
fn cfgs() -> [&'static VerifierConfig; 2] {
    [&CFG_KEY, &CFG_PREIMAGE]
}

fn ext(c: [u32; 4]) -> Ext {
    Ext(c.map(|x| Fp::new_canonical(x).expect("canonical")))
}

fn trace_height(cfg: &VerifierConfig) -> usize {
    1 << cfg.shape.log_trace_height
}

/// Deterministic synthetic openings.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fp(&mut self) -> Fp {
        loop {
            if let Some(f) = Fp::new_canonical((self.next() & 0x7fff_ffff) as u32) {
                return f;
            }
        }
    }
    fn ext(&mut self) -> Ext {
        Ext([self.fp(), self.fp(), self.fp(), self.fp()])
    }
}

/// Chunk-domain shifts `s_j = g * w_Q^j`, `w_Q` of order `c * h`.
fn shifts(cfg: &VerifierConfig) -> Vec<Fp> {
    let (c, h) = (cfg.chunks(), trace_height(cfg));
    let log_q = (c * h).trailing_zeros() as usize;
    assert_eq!(1usize << log_q, c * h);
    let w_q = Fp::two_adic_generator(log_q);
    let mut s = Vec::with_capacity(c);
    let mut acc = GENERATOR;
    for _ in 0..c {
        s.push(acc);
        acc *= w_q;
    }
    s
}

/// The weights from their definition, every power by full exponentiation.
fn weights_by_definition(cfg: &VerifierConfig, z: Ext) -> Vec<Ext> {
    let (c, h) = (cfg.chunks(), trace_height(cfg) as u64);
    let s = shifts(cfg);
    let z_j: Vec<Ext> = (0..c)
        .map(|j| z.mul_base(s[j].inverse()).pow(h) - Ext::ONE)
        .collect();
    (0..c)
        .map(|i| {
            let mut num = Ext::ONE;
            let mut den = Fp::ONE;
            for j in (0..c).filter(|&j| j != i) {
                num *= z_j[j];
                den *= (s[i] * s[j].inverse()).pow(h) - Fp::ONE;
            }
            num.mul_base(den.inverse())
        })
        .collect()
}

/// The verifier's weights, called exactly as `zeta_tables` calls them.
fn verifier_weights(cfg: &VerifierConfig, z: Ext) -> [Ext; MAX_CHUNKS] {
    let mut out = [Ext::ZERO; MAX_CHUNKS];
    quotient_weights(cfg, z.exp_power_of_2(cfg.shape.log_trace_height), &mut out).expect("weights");
    out
}

fn blank_tables() -> ZetaTables {
    ZetaTables {
        z_h: Ext::ZERO,
        is_first: Ext::ZERO,
        is_last: Ext::ZERO,
        periodic: [Ext::ZERO; MAX_PERIODIC],
        quot_weights: [Ext::ZERO; MAX_CHUNKS],
    }
}

#[test]
fn weights_match_coset_definition() {
    for cfg in cfgs() {
        for zc in ZETAS {
            let z = ext(zc);
            let actual = verifier_weights(cfg, z);
            let expected = weights_by_definition(cfg, z);
            for i in 0..cfg.chunks() {
                assert_eq!(
                    actual[i], expected[i],
                    "config {} zeta {:?} chunk {i}",
                    cfg.params.config_id, zc
                );
            }
        }
    }
}

/// The folded constraint value at `zeta`, using the verifier's `Folder` and AIR.
/// This setup mirrors `check_air_at_zeta` for the fixed synthetic openings.
#[allow(clippy::too_many_arguments)]
fn folded_at(
    cfg: &VerifierConfig,
    air: &sha512_air::Sha512Air,
    local: &[Ext],
    next: &[Ext],
    public: &[Fp],
    zeta: Ext,
    alpha: Ext,
    tables: &ZetaTables,
) -> Ext {
    let omega_inv = stark_field::INV_TWO_ADIC_GENERATORS[cfg.shape.log_trace_height];
    let mut folder = Folder {
        local,
        next: Split {
            head: next,
            tail: &[],
        },
        periodic: &tables.periodic[..air.num_periodic_columns()],
        public,
        is_first: ExtW::from_ext(&tables.is_first),
        is_last: ExtW::from_ext(&tables.is_last),
        is_transition: ExtW::from_ext(&(zeta - omega_inv)),
        alpha: ExtW::from_ext(&alpha),
        alpha_inv: None,
        acc: ExtW::ZERO,
        count: 0,
    };
    air.eval(&mut folder);
    folder.acc.to_ext()
}

/// The real `check_air_at_zeta` (including its inline recombination loop
/// and final comparison) on synthetic openings at the hand-chosen points.
/// Trace values at `zeta` and `zeta_next` and public values come from the
/// fixed-seed generator; they satisfy no AIR. One chunk coordinate is then
/// solved so that `folded == Z_H(zeta) * sum_i zp_i(zeta) q_i(zeta)` holds,
/// and the check must accept. Adding 1 to another chunk coordinate changes
/// the difference by `zp_3(zeta) X^2 != 0`, an independently established
/// non-zero, and the check must reject. So must changing `alpha`.
/// This is one equation at one point: no commitment, transcript, low-degree
/// test or proof is involved.
#[test]
fn check_air_at_zeta_accepts_the_identity_and_rejects_perturbations() {
    const ALPHA: [u32; 4] = [7, 11, 13, 17];
    for cfg in cfgs() {
        let air = cfg.params.air();
        let (w, c) = (cfg.w(), cfg.chunks());
        let mut rng = Rng(0x5331_2026_1211 ^ cfg.params.config_id as u64);
        let local: Vec<Ext> = (0..w).map(|_| rng.ext()).collect();
        let next: Vec<Ext> = (0..w).map(|_| rng.ext()).collect();
        let public: Vec<Fp> = (0..air.num_public_values()).map(|_| rng.fp()).collect();
        let mut scratch = vec![Ext::ZERO; cfg.zeta_scratch()];
        let mut tables = blank_tables();
        let alpha = ext(ALPHA);
        for zc in ZETAS {
            let z = ext(zc);
            zeta_tables(cfg, &air, z, &mut scratch, &mut tables).expect("tables");
            let wts = tables.quot_weights;
            assert!(!wts[0].is_zero() && !wts[3].is_zero());
            let target = folded_at(cfg, &air, &local, &next, &public, z, alpha, &tables)
                * tables.z_h.inverse();
            let mut chunks: Vec<Ext> = (0..c * D).map(|_| rng.ext()).collect();
            let mut rest = Ext::ZERO;
            for i in 0..c {
                for k in 0..D {
                    if (i, k) != (0, 0) {
                        rest += wts[i] * chunks[i * D + k].mul_x_pow(k);
                    }
                }
            }
            chunks[0] = (target - rest) * wts[0].inverse();
            let nx = Split {
                head: &next,
                tail: &[],
            };
            assert_eq!(
                check_air_at_zeta(cfg, &air, &local, nx, &chunks, &public, z, alpha, &tables),
                Ok(()),
                "config {} zeta {:?}",
                cfg.params.config_id,
                zc
            );
            let mut bad = chunks.clone();
            bad[3 * D + 2] += Ext::ONE;
            assert_eq!(
                check_air_at_zeta(cfg, &air, &local, nx, &bad, &public, z, alpha, &tables),
                Err(VerifyError::OodEvaluationMismatch)
            );
            assert_eq!(
                check_air_at_zeta(
                    cfg,
                    &air,
                    &local,
                    nx,
                    &chunks,
                    &public,
                    z,
                    alpha + Ext::ONE,
                    &tables
                ),
                Err(VerifyError::OodEvaluationMismatch)
            );
        }
    }
}
