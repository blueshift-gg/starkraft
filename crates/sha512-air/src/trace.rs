//! Witness (trace) generation.

use alloc::vec::Vec;

use crate::air::{Layout, Sha512Air};
use crate::words::{PREIMAGE_LEN, sha512_32};

/// A row-major trace of canonical field values.
#[derive(Clone, Debug)]
pub struct Trace {
    pub width: usize,
    pub values: Vec<u32>,
}

impl Trace {
    pub fn row(&self, r: usize) -> &[u32] {
        &self.values[r * self.width..(r + 1) * self.width]
    }

    pub fn row_mut(&mut self, r: usize) -> &mut [u32] {
        &mut self.values[r * self.width..(r + 1) * self.width]
    }

    pub fn height(&self) -> usize {
        self.values.len() / self.width
    }
}

/// Generates the trace for `preimage`.
pub fn generate_trace(air: &Sha512Air, preimage: &[u8; PREIMAGE_LEN]) -> Trace {
    match air.layout {
        Layout::Narrow6 => crate::narrow6::trace::generate(preimage),
        Layout::KeyProof => crate::keyed::trace::generate(preimage),
    }
}

/// Digest and public values for a preimage under `air`'s layout.
pub fn statement_for(air: &Sha512Air, preimage: &[u8; PREIMAGE_LEN], context: &[u8; 32]) -> ([u8; 64], Vec<u32>) {
    let digest = match air.layout {
        Layout::Narrow6 => sha512_32(preimage),
        Layout::KeyProof => crate::keyed::trace::statement(preimage),
    };
    let (pv, n) = air.public_values(&digest, context);
    (digest, pv[..n].to_vec())
}
