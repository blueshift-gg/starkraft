//! Specialized, streaming, `no_std` verifier for the SHA-512 preimage STARK.
//!
//! It re-implements, for one fixed AIR and parameter set, exactly the checks
//! of Plonky3 0.8.0's `uni-stark` verifier with `HidingFriPcs`, a SHA-256
//! hiding MMCS and a SHA-256 challenger, over a canonical wire format that
//! can be streamed in arbitrary chunks (see `SPEC.md`).
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod air;
pub mod config;
pub mod error;
pub mod merkle;
pub mod profile;
pub mod state;
pub mod streaming;

pub use config::{CFG_KEY, CFG_PREIMAGE, VerifierConfig, config_by_id};
pub use error::VerifyError;
pub use state::{ItemBuffer, Session, VerifierState};
pub use streaming::{Request, StepResult, init, is_complete, next_request, step};
