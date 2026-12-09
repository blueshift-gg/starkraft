//! Derives the constant parts of the Fiat–Shamir transcript and the proof
//! shape from Plonky3's own APIs and renders them as Rust source for the
//! `no_std` verifier (see `crates/protocol/src/generated.rs`).
//!
//! For a fixed AIR and parameter set, Plonky3's domain separators (protocol id,
//! interaction-pattern hash and instance label) are constants; the verifier
//! replays them as byte strings instead of re-implementing pattern hashing.

use std::fmt::Write;

use p3_air::BaseAir;
use p3_challenger::CanObserve;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriParameters, FriShape, PcsShape, fold_schedule};
use p3_uni_stark::{AirLayout, StarkShape, get_log_num_quotient_chunks_for_domain};
use sha512_air::Sha512Air;
use stark_protocol::StarkParams;

use crate::P3Air;
use crate::p3_config::{Challenge, Val};

#[derive(Default)]
struct Recorder(Vec<Val>);

impl CanObserve<Val> for Recorder {
    fn observe(&mut self, value: Val) {
        self.0.push(value);
    }
}

fn monty_bytes(v: &[Val]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_unique_u32().to_le_bytes()).collect()
}

/// Everything about the proof shape the verifier needs as constants.
#[derive(Clone, Debug)]
pub struct ProtocolConstants {
    pub params: StarkParams,
    pub width: usize,
    pub num_periodic: usize,
    pub log_trace_height: usize,
    pub degree_bits: usize,
    pub log_num_quotient_chunks: usize,
    pub num_quotient_chunks: usize,
    pub log_arities: Vec<usize>,
    pub log_lde_height: usize,
    pub stark_seed: Vec<u8>,
    pub pcs_seed: Vec<u8>,
    pub fri_seed: Vec<u8>,
}

pub fn protocol_constants(params: &StarkParams, air: &Sha512Air) -> ProtocolConstants {
    let p3air = P3Air::new(air.clone());
    let is_zk = 1usize;
    let log_trace_height = air.trace_height().trailing_zeros() as usize;
    let degree_bits = log_trace_height + is_zk;
    let layout = AirLayout {
        preprocessed_width: 0,
        main_width: p3air.width(),
        num_public_values: p3air.num_public_values(),
        num_periodic_columns: p3air.num_periodic_columns(),
        ..Default::default()
    };
    let domain = TwoAdicMultiplicativeCoset::new(Val::ONE, log_trace_height).unwrap();
    let log_num_quotient_chunks =
        get_log_num_quotient_chunks_for_domain::<Val, P3Air>(&p3air, layout, domain, is_zk);
    let num_quotient_chunks = 1 << (log_num_quotient_chunks + is_zk);

    let shape = StarkShape::new::<Val, P3Air>(
        &p3air,
        0,
        degree_bits,
        log_trace_height,
        num_quotient_chunks,
        // The hiding PCS commits a randomization polynomial in its own tree.
        true,
        params.ood_pow_bits,
    );
    let mut rec = Recorder::default();
    shape.domain_separator::<Val, Challenge>().seed(&mut rec);
    let stark_seed = monty_bytes(&rec.0);

    // Claimed evaluation counts per (round, matrix, point), including the
    // hiding PCS's random-codeword values, in Plonky3's opening order:
    // randomization polynomial, trace (zeta and zeta_next), quotient chunks.
    let r = params.num_random_codewords;
    let d = 4usize;
    let counts = vec![
        vec![vec![d + r]],
        vec![vec![p3air.width() + r, p3air.width() + r]],
        vec![vec![d + r]; num_quotient_chunks],
    ];
    let pcs_shape = PcsShape { claimed_evaluation_counts: counts, batch_pow_bits: params.batch_pow_bits };
    let mut rec = Recorder::default();
    pcs_shape.domain_separator::<Val, Challenge>().seed(&mut rec);
    let pcs_seed = monty_bytes(&rec.0);

    let fri_params = FriParameters {
        log_blowup: params.log_blowup,
        log_final_poly_len: params.log_final_poly_len,
        max_log_arity: params.max_log_arity,
        num_queries: params.num_queries,
        batch_proof_of_work_bits: params.batch_pow_bits,
        commit_proof_of_work_bits: params.commit_pow_bits,
        query_proof_of_work_bits: params.query_pow_bits,
        mmcs: (),
    };
    // All input matrices share the LDE height of the randomized trace domain.
    let log_lde_height = degree_bits + params.log_blowup;
    let log_arities = fold_schedule(&[log_lde_height], params.log_blowup + params.log_final_poly_len, params.max_log_arity);
    let fri_shape = FriShape::with_schedule(&fri_params, log_arities.clone(), log_lde_height);
    let mut rec = Recorder::default();
    fri_shape.domain_separator::<Val, Challenge>().seed(&mut rec);
    let fri_seed = monty_bytes(&rec.0);

    ProtocolConstants {
        params: *params,
        width: p3air.width(),
        num_periodic: p3air.num_periodic_columns(),
        log_trace_height,
        degree_bits,
        log_num_quotient_chunks,
        num_quotient_chunks,
        log_arities,
        log_lde_height,
        stark_seed,
        pcs_seed,
        fri_seed,
    }
}

/// Monomial coefficients of every periodic column over the trace subgroup
/// (row `i` at `w^i`), so the verifier evaluates them by a dot product with
/// powers of `zeta` instead of interpolating.
pub fn periodic_coefficients(air: &Sha512Air) -> Vec<Vec<u32>> {
    use p3_field::{Field, TwoAdicField};
    if air.layout == sha512_air::Layout::KeyProof {
        // Evaluated from the AIR's own description (see `stark_verifier::air`).
        return Vec::new();
    }
    let n = air.trace_height();
    let log_n = n.trailing_zeros() as usize;
    let w_inv = Val::two_adic_generator(log_n).inverse();
    let n_inv = Val::from_usize(n).inverse();
    (0..air.num_periodic_columns())
        .map(|c| {
            let vals: Vec<Val> = (0..n).map(|i| Val::from_u32(air.periodic_value(c, i))).collect();
            (0..n)
                .map(|j| {
                    // c_j = (1/n) sum_i v_i w^(-ij)
                    let wj = w_inv.exp_u64(j as u64);
                    let mut acc = Val::ZERO;
                    let mut x = Val::ONE;
                    for v in &vals {
                        acc += *v * x;
                        x *= wj;
                    }
                    (acc * n_inv).as_canonical_u32()
                })
                .collect()
        })
        .collect()
}

/// Name of the shared periodic-coefficient table for an AIR variant.
pub fn periodic_table_name(air: &Sha512Air) -> String {
    format!("PERIODIC_{:?}", air.layout).to_uppercase()
}

/// Renders a shared periodic-coefficient table.
pub fn render_periodic_table(air: &Sha512Air) -> String {
    let coeffs = periodic_coefficients(air);
    let mut s = String::new();
    let flat: Vec<u32> = coeffs.into_iter().flatten().collect();
    writeln!(s, "/// Column-major monomial coefficients ({} per column).", air.trace_height()).unwrap();
    writeln!(s, "pub static {}: [u32; {}] = [", periodic_table_name(air), flat.len()).unwrap();
    for chunk in flat.chunks(8) {
        let line: Vec<String> = chunk.iter().map(|v| format!("0x{v:08x}")).collect();
        writeln!(s, "    {},", line.join(", ")).unwrap();
    }
    writeln!(s, "];").unwrap();
    s
}

fn bytes_literal(out: &mut String, name: &str, bytes: &[u8]) {
    writeln!(out, "pub const {name}: [u8; {}] = [", bytes.len()).unwrap();
    for chunk in bytes.chunks(16) {
        let line: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
        writeln!(out, "    {},", line.join(", ")).unwrap();
    }
    writeln!(out, "];").unwrap();
}

/// Renders one configuration module.
pub fn render_module(name: &str, c: &ProtocolConstants) -> String {
    let p = &c.params;
    let mut s = String::new();
    writeln!(s, "/// Generated by `stark_prover::codegen` for config_id {}. Do not edit.", p.config_id).unwrap();
    writeln!(s, "pub mod {name} {{").unwrap();
    let mut body = String::new();
    writeln!(body, "use crate::config::{{StarkParams, ShapeConstants}};").unwrap();
    writeln!(body, "pub const PARAMS: StarkParams = StarkParams {{ config_id: {}, log_blowup: {}, num_queries: {}, log_final_poly_len: {}, max_log_arity: {}, batch_pow_bits: {}, commit_pow_bits: {}, query_pow_bits: {}, ood_pow_bits: {}, num_random_codewords: {}, cap_height: {}, layout: sha512_air::Layout::{:?} }};",
        p.config_id, p.log_blowup, p.num_queries, p.log_final_poly_len, p.max_log_arity, p.batch_pow_bits, p.commit_pow_bits, p.query_pow_bits, p.ood_pow_bits, p.num_random_codewords, p.cap_height, p.layout).unwrap();
    writeln!(body, "pub const SHAPE: ShapeConstants = ShapeConstants {{ width: {}, num_periodic: {}, log_trace_height: {}, degree_bits: {}, log_num_quotient_chunks: {}, num_quotient_chunks: {}, num_fri_layers: {}, log_lde_height: {} }};",
        c.width, c.num_periodic, c.log_trace_height, c.degree_bits, c.log_num_quotient_chunks, c.num_quotient_chunks, c.log_arities.len(), c.log_lde_height).unwrap();
    let arities: Vec<String> = c.log_arities.iter().map(|a| a.to_string()).collect();
    writeln!(body, "pub const LOG_ARITIES: [u8; {}] = [{}];", c.log_arities.len(), arities.join(", ")).unwrap();
    writeln!(body, "pub const PERIODIC: &[u32] = &super::{};", periodic_table_name(&p.air())).unwrap();
    bytes_literal(&mut body, "STARK_SEED", &c.stark_seed);
    bytes_literal(&mut body, "PCS_SEED", &c.pcs_seed);
    bytes_literal(&mut body, "FRI_SEED", &c.fri_seed);
    for line in body.lines() {
        if line.is_empty() {
            writeln!(s).unwrap();
        } else {
            writeln!(s, "    {line}").unwrap();
        }
    }
    writeln!(s, "}}").unwrap();
    s
}
