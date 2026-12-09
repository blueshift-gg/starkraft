//! Key-derivation layout: proves knowledge of a 32-byte Ed25519 seed whose
//! public key is the public `(x, y)`.
//!
//! Rows `0..512` are the six-row SHA-512 layout of [`crate::narrow6`] over the
//! seed, with the digest kept private: the final row (480) writes digest
//! words 0..4 into private limbs, decomposes them into bits and loads the
//! clamped scalar into the comb lanes, which are carried down to row 512.
//! Rows `512..2048` are the scalar multiplication of [`crate::ec`].
//!
//! Public values: `x_P` and `y_P` as 32 bytes each (canonical, little-endian),
//! then the 32-byte context as 16 little-endian 16-bit limbs.

use crate::builder::{BuilderExt, ConstraintBuilder};
use crate::ec;
use crate::narrow6::{self, LIMB_BITS, LIMB_OFF, LIMBS};

pub const HEIGHT: usize = 2048;
pub const WIDTH: usize = ec::cols::WIDTH;
pub const SHA_ROWS: usize = narrow6::HEIGHT;

pub const PUB_X: usize = 0;
pub const PUB_Y: usize = 32;
pub const PUB_CONTEXT: usize = 64;
pub const NUM_PUBLIC_VALUES: usize = PUB_CONTEXT + crate::air::NUM_CONTEXT_LIMBS;

pub mod periodic {
    /// The SHA-512 columns (zero below row 512).
    pub const SHA: usize = 0;
    /// 1 on rows `0..512`.
    pub const SHA_ALL: usize = crate::narrow6::periodic::COUNT;
    /// 1 on rows `0..511`.
    pub const SHA_TR: usize = SHA_ALL + 1;
    /// 1 on rows `480..512`: lane registers carried down to the comb.
    pub const HCOPY: usize = SHA_TR + 1;
    /// 1 on row 480.
    pub const HANDOFF: usize = HCOPY + 1;
    /// First scalar-multiplication column.
    pub const EC: usize = HANDOFF + 1;
    pub const COUNT: usize = EC + crate::ec::periodic::COUNT;
}

pub fn periodic_value(col: usize, row: usize) -> u32 {
    use periodic::*;
    match col {
        c if c < SHA_ALL => if row < SHA_ROWS { narrow6::periodic_value(c, row) } else { 0 },
        SHA_ALL => (row < SHA_ROWS) as u32,
        SHA_TR => (row + 1 < SHA_ROWS) as u32,
        HCOPY => (ec::HANDOFF..SHA_ROWS).contains(&row) as u32,
        HANDOFF => (row == ec::HANDOFF) as u32,
        c => ec::periodic_value(c - EC, row, HEIGHT),
    }
}

/// Digest bit `j` (0..64) of word `w` on the hand-off row.
fn digest_bit<B: ConstraintBuilder>(b: &B, w: usize, j: usize) -> B::Expr {
    b.local(ec::cols::dbit(w, j))
}

/// Bit `i` of the clamped scalar `a' = a / 8`.
fn scalar_bit<B: ConstraintBuilder>(b: &B, i: usize) -> B::Expr {
    if i == 251 {
        b.one()
    } else {
        let (w, j) = ec::digest_bit_pos(i + 3);
        digest_bit(b, w, j)
    }
}

pub fn eval<B: ConstraintBuilder>(b: &mut B) {
    use ec::cols::*;
    let keyed = narrow6::Keyed { tr: b.periodic(periodic::SHA_TR), gate: b.periodic(periodic::SHA_ALL), dg: DG };
    narrow6::eval_keyed(b, keyed);

    // Hand-off: digest limbs are the packed digest bits; the lanes are the
    // clamped scalar's 21-bit chunks.
    let h = b.periodic(periodic::HANDOFF);
    b.assert_gated(h, |b| {
        for w in 0..4 {
            for j in 0..64 {
                let z = b.is_bool(digest_bit(b, w, j));
                b.assert_zero(z);
            }
            for k in 0..LIMBS {
                let mut acc = b.zero();
                for j in 0..LIMB_BITS[k] {
                    acc = acc + b.scale(digest_bit(b, w, LIMB_OFF[k] + j), 1 << j);
                }
                let z = b.local(DG + LIMBS * w + k) - acc;
                b.assert_zero(z);
            }
        }
        for t in 0..ec::LANES {
            for (col, off) in [(CUR + t, ec::HALF_BITS), (PEN + t, 0)] {
                let mut acc = b.zero();
                for u in 0..ec::HALF_BITS {
                    acc = acc + b.scale(scalar_bit(b, 42 * t + off + u), 1 << u);
                }
                let z = b.local(col) - acc;
                b.assert_zero(z);
            }
        }
    });
    let copy = b.periodic(periodic::HCOPY);
    for col in CUR..CUR + 2 * ec::LANES {
        let z = copy.clone() * (b.next(col) - b.local(col));
        b.assert_zero(z);
    }

    ec::eval(b, periodic::EC, PUB_X, PUB_Y);
}

/// Public values for the statement `x_P ‖ y_P` and `context`.
pub fn public_values(statement: &[u8; 64], context: &[u8; 32], out: &mut [u32]) {
    for i in 0..64 {
        out[i] = statement[i] as u32;
    }
    for i in 0..crate::air::NUM_CONTEXT_LIMBS {
        out[PUB_CONTEXT + i] = u16::from_le_bytes([context[2 * i], context[2 * i + 1]]) as u32;
    }
}

#[cfg(any(test, feature = "std"))]
pub mod trace {
    use alloc::vec;

    use super::*;
    use crate::trace::Trace;
    use crate::words::{PREIMAGE_LEN, sha512_32};

    /// The public statement `x_P ‖ y_P` for a seed.
    pub fn statement(seed: &[u8; PREIMAGE_LEN]) -> [u8; 64] {
        let (x, y) = ec::trace::public_key(&sha512_32(seed));
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&x);
        out[32..].copy_from_slice(&y);
        out
    }

    pub fn generate(seed: &[u8; PREIMAGE_LEN]) -> Trace {
        let sha = narrow6::trace::generate(seed);
        let mut t = Trace { width: WIDTH, values: vec![0u32; WIDTH * HEIGHT] };
        for r in 0..SHA_ROWS {
            t.row_mut(r)[..sha.width].copy_from_slice(sha.row(r));
        }
        let digest = sha512_32(seed);
        let row = t.row_mut(ec::HANDOFF);
        for w in 0..4 {
            let word = u64::from_be_bytes(digest[8 * w..8 * w + 8].try_into().unwrap());
            row[ec::cols::DG + LIMBS * w..ec::cols::DG + LIMBS * (w + 1)].copy_from_slice(&narrow6::limbs3(word));
            for j in 0..64 {
                row[ec::cols::dbit(w, j)] = (word >> j) as u32 & 1;
            }
        }
        let (x, y) = ec::trace::public_key(&digest);
        ec::trace::fill(&mut t, &digest, &x, &y);
        t
    }
}
