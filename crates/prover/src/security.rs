//! Soundness estimates from Plonky3's own analysis (`p3-uni-stark::security`).

use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_air::BaseAir;
use p3_security::fri::FriRegime;
use p3_security::grinding::GrindingSites;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::proven_security_report;
use p3_uni_stark::{AirLayout, ConjecturedSecurity, LegacySecurity, OpeningShape, ProvenSecurity, StarkSecurityParams};
use stark_protocol::StarkParams;

use crate::P3Air;
use crate::p3_config::{Challenge, Val};

/// Security levels in bits.
#[derive(Clone, Copy, Debug)]
pub struct SecurityReport {
    /// Random-words conjecture ([2025/2010] §1.5).
    pub conjectured: usize,
    /// The classic "queries x log_blowup + grinding" conjecture.
    pub legacy: usize,
    /// Proven, unique-decoding regime.
    pub proven_udr: usize,
    /// Proven, list-decoding regime.
    pub proven_ldr: usize,
}

/// Every proven term (both regimes), for analysis.
pub fn proven_breakdown(params: &StarkParams) -> String {
    let (sp, degree_bits) = security_params(params);
    // `ProvenSecurity::compute_from_proof`'s inputs, keeping every term.
    let regime = FriRegime {
        log_blowup: sp.fri_log_blowup,
        num_queries: sp.fri_num_queries,
        log_final_poly_len: sp.fri_log_final_poly_len,
        max_log_arity: sp.fri_max_log_arity,
        commit_pow_bits: sp.fri_commit_proof_of_work_bits,
        query_pow_bits: sp.fri_query_proof_of_work_bits,
    };
    let air = StarkAirParams {
        num_constraints: sp.num_constraints,
        max_constraint_degree: sp.air_max_constraint_degree,
        num_quotient_chunks: sp.num_quotient_chunks,
        max_combo: sp.max_combo,
    };
    let shape = InstanceShape {
        log_trace_length: degree_bits,
        modulus_bits: sp.num_modulus_bits,
        collision_resistance: sp.collision_resistance,
        num_batched_functions: sp.num_batched_functions,
    };
    let r = proven_security_report(&regime, &air, &shape, &[], &sp.grinding);
    let check = ProvenSecurity::compute_from_proof(degree_bits, &sp);
    assert_eq!(r.ldr.as_ref().map_or(0, |l| l.security_bits() as usize), check.list_decoding_bits);
    let mut out = format!("{r:#?}");
    out.truncate(20000);
    out
}

pub fn security_report(params: &StarkParams) -> SecurityReport {
    let (sp, degree_bits) = security_params(params);
    let proven = ProvenSecurity::compute_from_proof(degree_bits, &sp);
    SecurityReport {
        conjectured: ConjecturedSecurity::compute_from_params(&sp, degree_bits).security_bits,
        legacy: LegacySecurity::compute_from_params(&sp, degree_bits).security_bits,
        proven_udr: proven.unique_decoding_bits,
        proven_ldr: proven.list_decoding_bits,
    }
}

fn security_params(params: &StarkParams) -> (StarkSecurityParams, usize) {
    let air = P3Air::new(params.air());
    let fri = FriRegime {
        log_blowup: params.log_blowup,
        num_queries: params.num_queries,
        log_final_poly_len: params.log_final_poly_len,
        max_log_arity: params.max_log_arity,
        commit_pow_bits: params.commit_pow_bits,
        query_pow_bits: params.query_pow_bits,
    };
    let layout = AirLayout {
        preprocessed_width: 0,
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let log_n = params.air().trace_height().trailing_zeros() as usize;
    let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_n).unwrap();
    let grinding = GrindingSites { out_of_domain: params.ood_pow_bits, batch_combination: params.batch_pow_bits, lookup_challenge: 0 };
    let sp = StarkSecurityParams::from_air::<Val, Challenge, P3Air>(
        fri,
        &air,
        layout,
        domain,
        123, // log2 |EF| = 4 log2(p) ≈ 123.63, rounded down
        128, // SHA-256 classical collision resistance
        2,   // local and next-row openings
        OpeningShape::hiding(params.num_random_codewords),
        grinding,
    );
    let degree_bits = log_n + 1; // the zero-knowledge trace domain is doubled
    (sp, degree_bits)
}
