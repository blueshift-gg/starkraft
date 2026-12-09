//! The solver: an untrusted party that takes a finished proof bundle (no
//! private data) and streams it into the on-chain verifier.

pub mod bundle;
pub mod scheduler;
pub mod submit;
