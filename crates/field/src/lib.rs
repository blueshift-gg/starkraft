//! Field arithmetic shared by the prover-side tooling, the native verifier and
//! the Solana program.
//!
//! * [`Fp`]: BabyBear, canonical representation.
//! * [`Ext`]: the quartic extension `F_p[X]/(X^4 - 11)` used for all
//!   challenges and out-of-domain evaluations.
#![no_std]

pub mod base;
pub mod extension;
pub mod wide;

pub use base::{
    Fp, GENERATOR, INV_TWO_ADIC_GENERATORS, MONTY_R, MONTY_R_INV, P, TWO_ADICITY, reduce_u64, reverse_bits_len,
};
pub use extension::{D, Ext, W, all_canonical, dot_ext_base, dot_ext_words_checked};
pub use wide::ExtW;
