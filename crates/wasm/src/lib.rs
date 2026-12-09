//! WebAssembly bindings for browsers and Node: the streaming prover
//! (`stark_prover::stream::prove`, the same proofs and wire format as the
//! CLI) and the native streaming verifier (`stark_verifier::Session`, the code
//! the on-chain program runs).
//!
//! Secrets (seeds, preimages) are taken by value, so the copy wasm-bindgen
//! makes in wasm memory is owned here and wiped on drop; nothing secret is
//! logged or returned. JavaScript callers should `.fill(0)` their own copies.
//! Proving draws fresh randomness from `crypto.getRandomValues` (getrandom's
//! `wasm_js` backend).

pub mod api;
pub mod devnet;

#[cfg(target_family = "wasm")]
mod bindings;
