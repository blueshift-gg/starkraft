//! Specialized SHA-512 AIR proving knowledge of a 32-byte preimage.
//!
//! The constraints are expressed against [`builder::ConstraintBuilder`] so the
//! same code drives Plonky3 (prover and reference verifier) and the
//! specialized native/on-chain verifier.
#![no_std]

extern crate alloc;

pub mod air;
pub mod builder;
pub mod constants;
pub mod ec;
pub mod keyed;
pub mod narrow6;
pub mod words;

#[cfg(any(test, feature = "std"))]
pub mod check;
#[cfg(any(test, feature = "std"))]
pub mod trace;

pub use air::{Layout, MAX_PUBLIC_VALUES, Sha512Air};
pub use builder::ConstraintBuilder;

/// The BabyBear modulus (duplicated here to keep this crate dependency-free).
pub const P: u32 = 0x7800_0001;

/// `-x mod p` for a canonical `x`.
#[inline]
pub const fn neg(x: u32) -> u32 {
    if x == 0 { 0 } else { P - x }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod analysis;
