//! Interface of the verifier program: session account layout (also the
//! verification receipt) and instruction encoding. Shared by the program,
//! the solver and consumers of receipts.
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod instruction;
pub mod state;
