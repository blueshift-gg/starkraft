//! Plain SHA-512 word functions (FIPS 180-4, section 4.1.3) and the padded
//! single-block message for a 32-byte preimage.

#[cfg(any(test, feature = "std"))]
use crate::constants::{IV, K};

#[inline]
pub const fn ch(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (!x & z)
}

#[inline]
pub const fn maj(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
pub const fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

#[inline]
pub const fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

#[inline]
pub const fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

#[inline]
pub const fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

/// Length of the private preimage in bytes.
pub const PREIMAGE_LEN: usize = 32;

/// The fixed message words `W[4..16]` produced by SHA-512 padding of a
/// 32-byte message: `0x80`, 79 zero bytes, then the 128-bit length 256.
pub const PADDING_WORDS: [u64; 12] = [
    0x8000_0000_0000_0000,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0x0000_0000_0000_0100,
];

/// The first 16 message words for a 32-byte preimage.
#[cfg(any(test, feature = "std"))]
pub fn message_block(preimage: &[u8; PREIMAGE_LEN]) -> [u64; 16] {
    let mut w = [0u64; 16];
    for (j, chunk) in preimage.chunks_exact(8).enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        w[j] = u64::from_be_bytes(b);
    }
    w[4..].copy_from_slice(&PADDING_WORDS);
    w
}

/// Full message schedule `W[0..80]`.
#[cfg(any(test, feature = "std"))]
pub fn message_schedule(block: &[u64; 16]) -> [u64; 80] {
    let mut w = [0u64; 80];
    w[..16].copy_from_slice(block);
    for t in 16..80 {
        w[t] = small_sigma1(w[t - 2])
            .wrapping_add(w[t - 7])
            .wrapping_add(small_sigma0(w[t - 15]))
            .wrapping_add(w[t - 16]);
    }
    w
}

/// Working states `[a, b, c, d, e, f, g, h]` at the start of every round
/// `0..=80` (index 80 is the state after the last round, before feed-forward).
#[cfg(any(test, feature = "std"))]
pub fn round_states(schedule: &[u64; 80]) -> [[u64; 8]; 81] {
    let mut states = [[0u64; 8]; 81];
    states[0] = IV;
    for t in 0..80 {
        let [a, b, c, d, e, f, g, h] = states[t];
        let t1 = h
            .wrapping_add(big_sigma1(e))
            .wrapping_add(ch(e, f, g))
            .wrapping_add(K[t])
            .wrapping_add(schedule[t]);
        let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
        states[t + 1] = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
    }
    states
}

/// SHA-512 of a 32-byte preimage computed through the same round structure as
/// the AIR (used as the reference in tests and to derive public values).
#[cfg(any(test, feature = "std"))]
pub fn sha512_32(preimage: &[u8; PREIMAGE_LEN]) -> [u8; 64] {
    let schedule = message_schedule(&message_block(preimage));
    let states = round_states(&schedule);
    let mut out = [0u8; 64];
    for i in 0..8 {
        let h = states[80][i].wrapping_add(IV[i]);
        out[8 * i..8 * i + 8].copy_from_slice(&h.to_be_bytes());
    }
    out
}
