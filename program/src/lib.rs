//! Solana program verifying SHA-512 preimage STARK proofs streamed across
//! transactions. See `instruction.rs` for the interface and `state.rs` for the
//! session/receipt layout.
#![cfg_attr(target_os = "solana", no_std)]

pub mod processor;

pub use starkraft_verifier_interface::{instruction, state};

#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
mod entry {
    use pinocchio::{AccountView, Address, ProgramResult, entrypoint, nostd_panic_handler};

    entrypoint!(process_instruction);
    nostd_panic_handler!();

    fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
        crate::processor::process(program_id, accounts, data)
    }
}
