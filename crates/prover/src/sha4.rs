//! Four SHA-256 computations side by side (multi-buffer), for the Merkle
//! leaves, nodes and salts of input-tree blocks on WebAssembly SIMD, where
//! there are no SHA instructions (native targets keep `sha2`).
//!
//! The rounds are [`crate::pow`]'s, generic over [`Lanes`]: one lane per
//! message. [`P4`] is a portable four-lane type, used by the tests as the
//! reference for the SIMD one.

// Used by the prover on WebAssembly SIMD only; the tests run everywhere.
#![cfg_attr(not(all(target_arch = "wasm32", target_feature = "simd128")), allow(dead_code))]

use crate::pow::{IV, Lanes, Midstate, round};

/// Four independent `u32` lanes that load from and store to arrays.
pub trait Lanes4: Lanes {
    fn from4(x: [u32; 4]) -> Self;
    fn to4(self) -> [u32; 4];
}

/// Four lanes in plain integers.
#[derive(Clone, Copy)]
pub struct P4([u32; 4]);

impl P4 {
    #[inline(always)]
    fn zip(self, o: Self, f: impl Fn(u32, u32) -> u32) -> Self {
        P4(core::array::from_fn(|i| f(self.0[i], o.0[i])))
    }
}

impl Lanes for P4 {
    #[inline(always)]
    fn splat(x: u32) -> Self {
        P4([x; 4])
    }
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        self.zip(o, u32::wrapping_add)
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        self.zip(o, |a, b| a ^ b)
    }
    #[inline(always)]
    fn and(self, o: Self) -> Self {
        self.zip(o, |a, b| a & b)
    }
    #[inline(always)]
    fn andnot(self, o: Self) -> Self {
        self.zip(o, |a, b| !a & b)
    }
    #[inline(always)]
    fn or(self, o: Self) -> Self {
        self.zip(o, |a, b| a | b)
    }
    #[inline(always)]
    fn rotr(self, n: u32) -> Self {
        P4(self.0.map(|a| a.rotate_right(n)))
    }
    #[inline(always)]
    fn shr(self, n: u32) -> Self {
        P4(self.0.map(|a| a >> n))
    }
}

impl Lanes4 for P4 {
    #[inline(always)]
    fn from4(x: [u32; 4]) -> Self {
        P4(x)
    }
    #[inline(always)]
    fn to4(self) -> [u32; 4] {
        self.0
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
impl Lanes4 for crate::pow::simd::V {
    #[inline(always)]
    fn from4(x: [u32; 4]) -> Self {
        Self(core::arch::wasm32::u32x4(x[0], x[1], x[2], x[3]))
    }
    #[inline(always)]
    fn to4(self) -> [u32; 4] {
        use core::arch::wasm32::u32x4_extract_lane as e;
        [e::<0>(self.0), e::<1>(self.0), e::<2>(self.0), e::<3>(self.0)]
    }
}

/// Rounds `from..64` of a compression whose message words `0..from` are
/// `w[0..from]` and whose state after round `from - 1` is `s`; returns the
/// working state after round 63 (not yet added to the chaining value).
#[inline(always)]
fn rounds<L: Lanes>(mut s: [L; 8], mut w: [L; 16], from: usize) -> [L; 8] {
    for t in from..64 {
        let wt = if t < 16 {
            w[t]
        } else {
            let (x2, x15) = (w[(t - 2) & 15], w[(t - 15) & 15]);
            let s1 = x2.rotr(17).xor(x2.rotr(19)).xor(x2.shr(10));
            let s0 = x15.rotr(7).xor(x15.rotr(18)).xor(x15.shr(3));
            let v = s1.add(w[(t - 7) & 15]).add(s0).add(w[t & 15]);
            w[t & 15] = v;
            v
        };
        round(&mut s, t, wt);
    }
    s
}

#[inline(always)]
fn compress<L: Lanes>(state: &mut [L; 8], w: [L; 16]) {
    let s = rounds(*state, w, 0);
    for (c, v) in state.iter_mut().zip(s) {
        *c = c.add(v);
    }
}

fn digests<L: Lanes4>(state: [L; 8]) -> [[u8; 32]; 4] {
    let w = state.map(L::to4);
    core::array::from_fn(|l| {
        let mut d = [0u8; 32];
        for (i, wi) in w.iter().enumerate() {
            d[4 * i..4 * i + 4].copy_from_slice(&wi[l].to_be_bytes());
        }
        d
    })
}

/// Appends the SHA-256 padding of a message of `n_words` 32-bit words to a
/// lane-interleaved word buffer that holds exactly that message.
pub fn pad(words: &mut Vec<[u32; 4]>, n_words: usize) {
    debug_assert_eq!(words.len(), n_words);
    words.push([0x8000_0000; 4]);
    while words.len() % 16 != 14 {
        words.push([0; 4]);
    }
    let bits = n_words as u64 * 32;
    words.push([(bits >> 32) as u32; 4]);
    words.push([bits as u32; 4]);
}

/// SHA-256 of four equal-length messages given as padded big-endian words,
/// lane-interleaved: word `t` of message `l` is `words[t][l]`.
pub fn hash_words<L: Lanes4>(words: &[[u32; 4]]) -> [[u8; 32]; 4] {
    debug_assert_eq!(words.len() % 16, 0);
    let mut st = IV.map(L::splat);
    for blk in words.chunks_exact(16) {
        compress(&mut st, core::array::from_fn(|t| L::from4(blk[t])));
    }
    digests(st)
}

/// Merkle nodes `SHA-256(l || r)` of four pairs.
pub fn nodes<L: Lanes4>(pairs: [(&[u8; 32], &[u8; 32]); 4]) -> [[u8; 32]; 4] {
    let word = |t: usize| {
        L::from4(core::array::from_fn(|l| {
            let d = if t < 8 { pairs[l].0 } else { pairs[l].1 };
            let i = 4 * (t & 7);
            u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]])
        }))
    };
    let mut st = IV.map(L::splat);
    compress(&mut st, core::array::from_fn(word));
    // The padding block of a 64-byte message.
    let mut pad = [L::splat(0); 16];
    pad[0] = L::splat(0x8000_0000);
    pad[15] = L::splat(512);
    compress(&mut st, pad);
    digests(st)
}

/// `SHA-256(key || tail_l)` for four one-block messages whose first 32 bytes
/// are `key` (`mid = Midstate::new(key)`) and whose words `8..16` (the rest
/// of the message and its padding) are `tail[l]`.
pub fn keyed_block<L: Lanes4>(mid: &Midstate, tail: [[u32; 8]; 4]) -> [[u8; 32]; 4] {
    let mut w = [L::splat(0); 16];
    for (t, wt) in w.iter_mut().enumerate() {
        *wt = if t < 8 { L::splat(mid.w[t]) } else { L::from4(core::array::from_fn(|l| tail[l][t - 8])) };
    }
    let s = rounds(mid.state.map(L::splat), w, 8);
    let mut st = IV.map(L::splat);
    for (c, v) in st.iter_mut().zip(s) {
        *c = c.add(v);
    }
    digests(st)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    fn msg(seed: u32, n_words: usize) -> Vec<u32> {
        (0..n_words as u32).map(|i| (i ^ seed).wrapping_mul(0x9e37_79b9).rotate_left(seed % 31)).collect()
    }

    #[test]
    fn hash_words_matches_sha256() {
        for n in [0usize, 1, 13, 14, 15, 16, 17, 30, 31, 32, 100, 196, 503] {
            let ms: Vec<Vec<u32>> = (0..4).map(|l| msg(l * 7 + n as u32, n)).collect();
            let mut words: Vec<[u32; 4]> = (0..n).map(|t| core::array::from_fn(|l| ms[l][t])).collect();
            pad(&mut words, n);
            let got = hash_words::<P4>(&words);
            for l in 0..4 {
                let bytes: Vec<u8> = ms[l].iter().flat_map(|w| w.to_be_bytes()).collect();
                assert_eq!(got[l], <[u8; 32]>::from(Sha256::digest(&bytes)), "n={n} lane {l}");
            }
        }
    }

    #[test]
    fn nodes_match_sha256() {
        let d: Vec<[u8; 32]> = (0..8u8).map(|i| Sha256::digest([i]).into()).collect();
        let got = nodes::<P4>(core::array::from_fn(|l| (&d[2 * l], &d[2 * l + 1])));
        for l in 0..4 {
            assert_eq!(got[l], <[u8; 32]>::from(Sha256::new().chain_update(d[2 * l]).chain_update(d[2 * l + 1]).finalize()));
        }
    }

    #[test]
    fn keyed_block_matches_sha256() {
        let key: [u8; 32] = Sha256::digest(b"k").into();
        let mid = Midstate::new(&key);
        // 23-byte tails (as the salt PRF's), padded.
        let tails: [[u8; 23]; 4] = core::array::from_fn(|l| core::array::from_fn(|i| (l * 31 + i * 7) as u8));
        let words = tails.map(|t| {
            let mut b = [0u8; 32];
            b[..23].copy_from_slice(&t);
            b[23] = 0x80;
            b[24..].copy_from_slice(&((32u64 + 23) * 8).to_be_bytes());
            core::array::from_fn(|i| u32::from_be_bytes(b[4 * i..4 * i + 4].try_into().unwrap()))
        });
        let got = keyed_block::<P4>(&mid, words);
        for l in 0..4 {
            assert_eq!(got[l], <[u8; 32]>::from(Sha256::new().chain_update(key).chain_update(tails[l]).finalize()));
        }
    }
}
