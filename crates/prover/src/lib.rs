//! Host-side prover for the SHA-512 preimage and Ed25519 key statements.
//!
//! [`stream::prove`] writes the canonical streaming wire format consumed by
//! the native and on-chain verifiers without materializing a low-degree
//! extension. [`prove`] runs Plonky3's `uni-stark` (hiding FRI PCS, SHA-256
//! commitments) on the same AIR and configuration, and [`encode`] re-encodes
//! its proof objects into the wire format; from the same seeds, the
//! streaming prover reproduces them byte for byte.

pub mod air_bridge;
pub mod codegen;
pub mod decode;
pub mod encode;
#[cfg(feature = "external-grinder")]
pub mod grinder;
pub mod p3_config;
pub mod pow;
mod monty;
mod sha4;
pub mod progress;
pub mod security;
pub mod stream;

use p3_baby_bear::BabyBear;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use sha512_air::trace::{generate_trace, statement_for};
use sha512_air::Sha512Air;
use stark_protocol::StarkParams;

pub use air_bridge::P3Air;
pub use p3_config::{Config, Proof, make_config};

/// A proof together with its public statement.
pub struct ProvenStatement {
    pub digest: [u8; 64],
    pub context: [u8; 32],
    pub public_values: Vec<BabyBear>,
    pub proof: Proof,
}

pub fn public_values_p3(air: &Sha512Air, digest: &[u8; 64], context: &[u8; 32]) -> Vec<BabyBear> {
    let (pv, n) = air.public_values(digest, context);
    pv[..n].iter().map(|&v| BabyBear::from_u32(v)).collect()
}

/// Proves knowledge of `preimage` (the SHA-512 input / Ed25519 seed) for its
/// statement under `air`'s layout, bound to `context`. `rng_seed` must be
/// `None` outside tests.
pub fn prove(
    params: &StarkParams,
    air: &Sha512Air,
    preimage: &[u8; 32],
    context: &[u8; 32],
    rng_seed: Option<u64>,
) -> ProvenStatement {
    let trace = generate_trace(air, preimage);
    let matrix = RowMajorMatrix::new(trace.values.iter().map(|&v| BabyBear::from_u32(v)).collect(), trace.width);
    let (digest, _) = statement_for(air, preimage, context);
    let public_values = public_values_p3(air, &digest, context);
    let p3air = P3Air::new(air.clone());
    // A `b`-bit proof-of-work has no witness among the `p < 2^31` field
    // elements with probability `exp(-p / 2^b)` (~2.4% at 29 bits, ~15% at
    // 30), and Plonky3's challenger then panics ("failed to find witness").
    // Start over with fresh randomness, as the streaming prover does; a
    // seeded run moves on to the next seed of a fixed sequence (the first is
    // `rng_seed` itself), so it stays deterministic.
    for attempt in 0u64.. {
        let seed = rng_seed.map(|s| retry_seed(s, attempt));
        let config = make_config(params, seed);
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p3_uni_stark::prove(&config, &p3air, matrix.clone(), &public_values)));
        match run {
            Ok(proof) => return ProvenStatement { digest, context: *context, public_values, proof: proof.expect("proving failed") },
            Err(e) if panic_message(&*e).is_some_and(|m| m.contains("failed to find witness")) => continue,
            Err(e) => std::panic::resume_unwind(e),
        }
    }
    unreachable!()
}

/// The seed of the `attempt`-th seeded run of [`prove`] (the first is
/// `seed` itself). Tests only.
#[doc(hidden)]
pub fn retry_seed(seed: u64, attempt: u64) -> u64 {
    seed.wrapping_add(attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

fn panic_message(e: &(dyn std::any::Any + Send)) -> Option<&str> {
    e.downcast_ref::<&str>().copied().or_else(|| e.downcast_ref::<String>().map(String::as_str))
}

/// Verifies with the unmodified upstream Plonky3 verifier.
pub fn verify_reference(
    params: &StarkParams,
    air: &Sha512Air,
    digest: &[u8; 64],
    context: &[u8; 32],
    proof: &Proof,
) -> Result<(), String> {
    // Same statement gate as the native verifier: a key statement must be a
    // canonical, on-curve affine point (the AIR proves the point only mod q).
    if air.layout == sha512_air::Layout::KeyProof {
        let (x, y) = digest.split_at(32);
        if !sha512_air::ec::affine::is_on_curve(x.try_into().unwrap(), y.try_into().unwrap()) {
            return Err("statement is not a canonical on-curve point".into());
        }
    }
    let config = make_config(params, Some(0));
    let p3air = P3Air::new(air.clone());
    let pv = public_values_p3(air, digest, context);
    p3_uni_stark::verify(&config, &p3air, proof, &pv).map_err(|e| format!("{e:?}"))
}
