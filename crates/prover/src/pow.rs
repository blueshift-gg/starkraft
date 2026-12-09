//! Proof-of-work search: the smallest index `i` whose
//! `SHA-256(prefix || le32(nonce(i)))` has `bits` trailing zero bits in the order
//! the transcript's `sample_bits` reads them (the low bits of the big-endian
//! last digest word).
//!
//! The message is one 36-byte block, so the search specializes SHA-256:
//!
//! - the first 8 rounds only read the prefix words: they are computed once
//!   (a midstate) and shared by every nonce;
//! - the tested word is `IV[7] + h` after round 63, and `h` after round 63
//!   is `e` after round 60: rounds 61–63 are skipped.
//!
//! The rounds are generic over [`Lanes`], so the same code runs one nonce per
//! `u32` (cross-checked against `sha2` in the tests) or four per WebAssembly
//! SIMD vector. Native targets keep `sha2`, which uses the CPU's SHA
//! instructions.

pub(crate) const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub(crate) const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

/// Message length in bits (32-byte prefix + 4-byte nonce).
const BIT_LEN: u32 = 36 * 8;

/// `n` independent 32-bit lanes.
pub trait Lanes: Copy {
    fn splat(x: u32) -> Self;
    fn add(self, o: Self) -> Self;
    fn xor(self, o: Self) -> Self;
    fn and(self, o: Self) -> Self;
    /// `!self & o`.
    fn andnot(self, o: Self) -> Self;
    fn or(self, o: Self) -> Self;
    fn rotr(self, n: u32) -> Self;
    fn shr(self, n: u32) -> Self;
}

impl Lanes for u32 {
    #[inline(always)]
    fn splat(x: u32) -> Self {
        x
    }
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        self.wrapping_add(o)
    }
    #[inline(always)]
    fn xor(self, o: Self) -> Self {
        self ^ o
    }
    #[inline(always)]
    fn and(self, o: Self) -> Self {
        self & o
    }
    #[inline(always)]
    fn andnot(self, o: Self) -> Self {
        !self & o
    }
    #[inline(always)]
    fn or(self, o: Self) -> Self {
        self | o
    }
    #[inline(always)]
    fn rotr(self, n: u32) -> Self {
        self.rotate_right(n)
    }
    #[inline(always)]
    fn shr(self, n: u32) -> Self {
        self >> n
    }
}

/// The shared part of every nonce's compression: the state after rounds
/// 0–7 and the prefix words `W0..W7`.
#[derive(Clone, Copy)]
pub struct Midstate {
    pub(crate) state: [u32; 8],
    pub(crate) w: [u32; 8],
}

impl Midstate {
    pub fn new(prefix: &[u8; 32]) -> Self {
        let w: [u32; 8] = core::array::from_fn(|i| u32::from_be_bytes(prefix[4 * i..4 * i + 4].try_into().unwrap()));
        let mut s = IV;
        for (t, &wt) in w.iter().enumerate() {
            round(&mut s, t, wt);
        }
        Self { state: s, w }
    }
}

#[inline(always)]
pub(crate) fn round<L: Lanes>(s: &mut [L; 8], t: usize, wt: L) {
    let [a, b, c, d, e, f, g, h] = *s;
    let s1 = e.rotr(6).xor(e.rotr(11)).xor(e.rotr(25));
    let ch = e.and(f).xor(e.andnot(g));
    let t1 = h.add(s1).add(ch).add(L::splat(K[t])).add(wt);
    let s0 = a.rotr(2).xor(a.rotr(13)).xor(a.rotr(22));
    let maj = a.and(b).or(c.and(a.or(b)));
    *s = [t1.add(s0).add(maj), a, b, c, d.add(t1), e, f, g];
}

/// The tested digest word (big-endian `d[28..32]`) of `prefix || nonce`,
/// lane-wise; `w8` is the nonce's message word (`le32(i)` read big-endian).
#[inline(always)]
pub fn last_word<L: Lanes>(m: &Midstate, w8: L) -> L {
    let mut w = [L::splat(0); 16];
    for i in 0..8 {
        w[i] = L::splat(m.w[i]);
    }
    w[8] = w8;
    w[9] = L::splat(0x8000_0000);
    w[15] = L::splat(BIT_LEN);
    let mut s = m.state.map(L::splat);
    for t in 8..61 {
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
    // `h` after round 63 is `e` after round 60.
    s[4].add(L::splat(IV[7]))
}

/// Smallest `i` in `start..end` whose nonce's digest has no bit of `mask`
/// set in the tested word, one nonce at a time.
pub fn scan_scalar(m: &Midstate, mask: u32, start: u32, end: u32, nonce: impl Fn(u32) -> u32) -> Option<u32> {
    (start..end).find(|&i| last_word(m, nonce(i).swap_bytes()) & mask == 0)
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
pub(crate) mod simd {
    use core::arch::wasm32::*;

    use super::{Lanes, Midstate, last_word};

    #[derive(Clone, Copy)]
    pub struct V(pub(crate) v128);

    impl Lanes for V {
        #[inline(always)]
        fn splat(x: u32) -> Self {
            V(u32x4_splat(x))
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            V(i32x4_add(self.0, o.0))
        }
        #[inline(always)]
        fn xor(self, o: Self) -> Self {
            V(v128_xor(self.0, o.0))
        }
        #[inline(always)]
        fn and(self, o: Self) -> Self {
            V(v128_and(self.0, o.0))
        }
        #[inline(always)]
        fn andnot(self, o: Self) -> Self {
            // `v128_andnot(a, b)` is `a & !b`.
            V(v128_andnot(o.0, self.0))
        }
        #[inline(always)]
        fn or(self, o: Self) -> Self {
            V(v128_or(self.0, o.0))
        }
        #[inline(always)]
        fn rotr(self, n: u32) -> Self {
            V(v128_or(u32x4_shr(self.0, n), i32x4_shl(self.0, 32 - n)))
        }
        #[inline(always)]
        fn shr(self, n: u32) -> Self {
            V(u32x4_shr(self.0, n))
        }
    }

    /// [`super::scan_scalar`], four nonces per step.
    pub fn scan(m: &Midstate, mask: u32, start: u32, end: u32, nonce: impl Fn(u32) -> u32) -> Option<u32> {
        let mut i = start;
        while i < end {
            let n = [i, i.wrapping_add(1), i.wrapping_add(2), i.wrapping_add(3)];
            let e = n.map(|k| nonce(k).swap_bytes());
            let w8 = u32x4(e[0], e[1], e[2], e[3]);
            let t = last_word(m, V(w8)).and(V::splat(mask));
            let hit = u32x4_eq(t.0, u32x4_splat(0));
            if v128_any_true(hit) {
                let bits = i32x4_bitmask(hit);
                // The smallest hit lane inside the range.
                for (k, &nk) in n.iter().enumerate() {
                    if bits & (1 << k) != 0 && nk < end {
                        return Some(nk);
                    }
                }
            }
            i = match i.checked_add(4) {
                Some(v) => v,
                None => break,
            };
        }
        None
    }
}

/// Smallest `i` in `start..end` with `SHA-256(prefix || le32(nonce(i)))`
/// passing `mask` (`nonce` maps an index to the hashed witness word): four
/// lanes per step on WebAssembly SIMD, `sha2` elsewhere.
pub fn scan(prefix: &[u8; 32], mask: u32, start: u32, end: u32, nonce: impl Fn(u32) -> u32) -> Option<u32> {
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    {
        simd::scan(&Midstate::new(prefix), mask, start, end, nonce)
    }
    #[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
    {
        use sha2::{Digest, Sha256};
        (start..end).find(|&i| {
            let d = Sha256::new().chain_update(prefix).chain_update(nonce(i).to_le_bytes()).finalize();
            u32::from_le_bytes([d[31], d[30], d[29], d[28]]) & mask == 0
        })
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    fn reference(prefix: &[u8; 32], i: u32) -> u32 {
        let d = Sha256::new().chain_update(prefix).chain_update(i.to_le_bytes()).finalize();
        u32::from_le_bytes([d[31], d[30], d[29], d[28]])
    }

    fn prefixes() -> Vec<[u8; 32]> {
        let mut v = vec![[0u8; 32], [0xff; 32]];
        let mut x = [0u8; 32];
        for k in 0..6u8 {
            x = Sha256::digest([&x[..], &[k]].concat()).into();
            v.push(x);
        }
        v
    }

    /// The specialized compression gives the tested word of real SHA-256.
    #[test]
    fn last_word_matches_sha256() {
        for p in prefixes() {
            let m = Midstate::new(&p);
            for i in (0..2000u32).chain([0x7800_0000, 0x7fff_ffff, u32::MAX, 0x0102_0304]) {
                assert_eq!(last_word(&m, i.swap_bytes()), reference(&p, i));
            }
        }
    }

    /// The scalar scan and `scan` find the same smallest witnesses as a
    /// direct search, including ranges that end mid-step, for the identity
    /// encoding and the prover's (BabyBear's internal form).
    #[test]
    fn scans_find_the_smallest_witness() {
        use p3_field::{PrimeCharacteristicRing, PrimeField32};
        let encodings: [fn(u32) -> u32; 2] = [|i| i, |i| crate::p3_config::Val::from_u32(i).to_unique_u32()];
        for nonce in encodings {
            for p in prefixes() {
                let m = Midstate::new(&p);
                for bits in [1u32, 4, 8, 11] {
                    let mask = (1 << bits) - 1;
                    for (s, e) in [(0u32, 5000u32), (7, 13), (1001, 1003), (3, 3)] {
                        let want = (s..e).find(|&i| reference(&p, nonce(i)) & mask == 0);
                        assert_eq!(scan_scalar(&m, mask, s, e, nonce), want);
                        assert_eq!(scan(&p, mask, s, e, nonce), want);
                    }
                }
            }
        }
    }
}
