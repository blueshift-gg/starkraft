//! Protocol definitions shared by the prover, the native verifier and the
//! Solana program.
#![no_std]

pub mod config;
pub mod generated;
pub mod hash;
pub mod transcript;
#[cfg(feature = "transcript-trace")]
pub mod trace;

pub use config::StarkParams;
