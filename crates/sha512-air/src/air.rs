//! The SHA-512 AIR: layout selection, public values and dispatch.
//!
//! All fixed data (round constants, padding words, row selectors) lives in
//! periodic columns, which the verifier evaluates itself. There is no
//! preprocessed commitment.

use crate::builder::ConstraintBuilder;

/// Number of context limbs in the public values (16 little-endian 16-bit
/// limbs of the 32-byte application context, bound by the transcript but not
/// constrained by the AIR).
pub const NUM_CONTEXT_LIMBS: usize = 16;

/// Trace layout of the SHA-512 AIR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Six rows per round over 32-bit half-words, 192 columns (see [`crate::narrow6`]).
    Narrow6,
    /// Ed25519 key derivation: SHA-512 of the seed, then the clamped scalar
    /// times the base point, 2048 rows (see [`crate::keyed`]).
    KeyProof,
}

/// Maximum number of periodic columns over all layouts.
pub const MAX_PERIODIC: usize = crate::keyed::periodic::COUNT;

/// Maximum number of public values over all layouts.
pub const MAX_PUBLIC_VALUES: usize = crate::keyed::NUM_PUBLIC_VALUES;

/// The SHA-512 preimage AIR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha512Air {
    pub layout: Layout,
}

impl Default for Sha512Air {
    fn default() -> Self {
        Self::new(Layout::Narrow6)
    }
}

impl Sha512Air {
    pub const fn new(layout: Layout) -> Self {
        Self { layout }
    }

    pub const fn width(&self) -> usize {
        match self.layout {
            Layout::Narrow6 => crate::narrow6::cols::WIDTH,
            Layout::KeyProof => crate::keyed::WIDTH,
        }
    }

    /// Number of trace rows (a power of two).
    pub const fn trace_height(&self) -> usize {
        match self.layout {
            Layout::Narrow6 => crate::narrow6::HEIGHT,
            Layout::KeyProof => crate::keyed::HEIGHT,
        }
    }

    pub const fn num_periodic_columns(&self) -> usize {
        match self.layout {
            Layout::Narrow6 => crate::narrow6::periodic::COUNT,
            Layout::KeyProof => crate::keyed::periodic::COUNT,
        }
    }

    pub const fn num_public_values(&self) -> usize {
        match self.layout {
            Layout::Narrow6 => crate::narrow6::NUM_PUBLIC_VALUES,
            Layout::KeyProof => crate::keyed::NUM_PUBLIC_VALUES,
        }
    }

    /// Public values for `(statement, context)`: the statement (the digest
    /// for [`Layout::Narrow6`], `x_P ‖ y_P` for [`Layout::KeyProof`]) as limbs
    /// of this layout, then the context as 16 little-endian 16-bit limbs
    /// (bound by the transcript, not constrained). Returns the array and its
    /// length.
    pub fn public_values(&self, digest: &[u8; 64], context: &[u8; 32]) -> ([u32; MAX_PUBLIC_VALUES], usize) {
        let mut out = [0u32; MAX_PUBLIC_VALUES];
        let digest_limbs = match self.layout {
            Layout::KeyProof => {
                crate::keyed::public_values(digest, context, &mut out);
                return (out, self.num_public_values());
            }
            Layout::Narrow6 => {
                use crate::narrow6::{LIMBS, NUM_DIGEST_LIMBS, limbs3};
                for w in 0..8 {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&digest[8 * w..8 * w + 8]);
                    out[LIMBS * w..LIMBS * w + LIMBS].copy_from_slice(&limbs3(u64::from_be_bytes(b)));
                }
                NUM_DIGEST_LIMBS
            }
        };
        for i in 0..NUM_CONTEXT_LIMBS {
            out[digest_limbs + i] = u16::from_le_bytes([context[2 * i], context[2 * i + 1]]) as u32;
        }
        (out, self.num_public_values())
    }

    /// Value of periodic column `col` at row `row` (canonical).
    pub fn periodic_value(&self, col: usize, row: usize) -> u32 {
        match self.layout {
            Layout::Narrow6 => crate::narrow6::periodic_value(col, row),
            Layout::KeyProof => crate::keyed::periodic_value(col, row),
        }
    }

    /// Evaluates all constraints in their canonical order.
    pub fn eval<B: ConstraintBuilder>(&self, b: &mut B) {
        match self.layout {
            Layout::Narrow6 => crate::narrow6::eval(b),
            Layout::KeyProof => crate::keyed::eval(b),
        }
    }

    /// Periodic columns as canonical field values, each of length
    /// [`Self::trace_height`]; used by the prover and tests.
    #[cfg(any(test, feature = "std"))]
    pub fn periodic_columns(&self) -> alloc::vec::Vec<alloc::vec::Vec<u32>> {
        let n = self.trace_height();
        (0..self.num_periodic_columns()).map(|c| (0..n).map(|r| self.periodic_value(c, r)).collect()).collect()
    }
}
