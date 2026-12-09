//! BabyBear arithmetic on raw Montgomery words (`Val::to_unique_u32`, the
//! form Plonky3 stores and hashes), several lanes at a time, for the
//! input-tree block transforms on WebAssembly SIMD (Plonky3 has no packed
//! BabyBear there; native targets use its packed fields instead).
//!
//! Every operation returns the canonical representative in `[0, p)`, as
//! Plonky3's scalar arithmetic does, so results are bit-identical. The
//! algorithms are generic over [`Lanes32`]; `u32` (one lane) and the
//! portable [`P4`] cross-check them against `Val` in the tests.

// Used by the prover on WebAssembly SIMD only; the tests run everywhere.
#![cfg_attr(not(all(target_arch = "wasm32", target_feature = "simd128")), allow(dead_code))]

use p3_field::{PrimeCharacteristicRing, PrimeField32, TwoAdicField};

use crate::p3_config::Val;

/// The BabyBear prime.
pub const P: u32 = 0x7800_0001;
/// `p^-1 mod 2^32` (Plonky3's `MONTY_MU`).
const MU: u32 = 0x8800_0001;

/// `N` independent `u32` lanes.
pub trait Lanes32: Copy {
    const N: usize;
    /// Lanes from `x[..N]`.
    fn load(x: &[u32]) -> Self;
    /// Lanes into `x[..N]`.
    fn store(self, x: &mut [u32]);
    fn splat(x: u32) -> Self;
    fn add(self, o: Self) -> Self;
    fn sub(self, o: Self) -> Self;
    /// Unsigned minimum.
    fn min(self, o: Self) -> Self;
    /// Low 32 bits of the products.
    fn mul_lo(self, o: Self) -> Self;
    /// High 32 bits of the products.
    fn mul_hi(self, o: Self) -> Self;
}

impl Lanes32 for u32 {
    const N: usize = 1;
    #[inline(always)]
    fn load(x: &[u32]) -> Self {
        x[0]
    }
    #[inline(always)]
    fn store(self, x: &mut [u32]) {
        x[0] = self;
    }
    #[inline(always)]
    fn splat(x: u32) -> Self {
        x
    }
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        self.wrapping_add(o)
    }
    #[inline(always)]
    fn sub(self, o: Self) -> Self {
        self.wrapping_sub(o)
    }
    #[inline(always)]
    fn min(self, o: Self) -> Self {
        Ord::min(self, o)
    }
    #[inline(always)]
    fn mul_lo(self, o: Self) -> Self {
        self.wrapping_mul(o)
    }
    #[inline(always)]
    fn mul_hi(self, o: Self) -> Self {
        ((self as u64 * o as u64) >> 32) as u32
    }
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

impl Lanes32 for P4 {
    const N: usize = 4;
    #[inline(always)]
    fn load(x: &[u32]) -> Self {
        P4([x[0], x[1], x[2], x[3]])
    }
    #[inline(always)]
    fn store(self, x: &mut [u32]) {
        x[..4].copy_from_slice(&self.0);
    }
    #[inline(always)]
    fn splat(x: u32) -> Self {
        P4([x; 4])
    }
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        self.zip(o, <u32 as Lanes32>::add)
    }
    #[inline(always)]
    fn sub(self, o: Self) -> Self {
        self.zip(o, <u32 as Lanes32>::sub)
    }
    #[inline(always)]
    fn min(self, o: Self) -> Self {
        self.zip(o, <u32 as Lanes32>::min)
    }
    #[inline(always)]
    fn mul_lo(self, o: Self) -> Self {
        self.zip(o, <u32 as Lanes32>::mul_lo)
    }
    #[inline(always)]
    fn mul_hi(self, o: Self) -> Self {
        self.zip(o, <u32 as Lanes32>::mul_hi)
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
pub mod simd {
    use core::arch::wasm32::*;

    use super::Lanes32;

    /// Four lanes of a WebAssembly SIMD vector.
    #[derive(Clone, Copy)]
    pub struct M4(v128);

    impl Lanes32 for M4 {
        const N: usize = 4;
        #[inline(always)]
        fn load(x: &[u32]) -> Self {
            let x = &x[..4];
            // SAFETY: `x` is 4 readable `u32`s (16 bytes, checked above);
            // `v128_load` allows unaligned addresses.
            M4(unsafe { v128_load(x.as_ptr() as *const v128) })
        }
        #[inline(always)]
        fn store(self, x: &mut [u32]) {
            let x = &mut x[..4];
            // SAFETY: `x` is 4 writable, exclusively borrowed `u32`s (16
            // bytes, checked above); `v128_store` allows unaligned addresses.
            unsafe { v128_store(x.as_mut_ptr() as *mut v128, self.0) }
        }
        #[inline(always)]
        fn splat(x: u32) -> Self {
            M4(u32x4_splat(x))
        }
        #[inline(always)]
        fn add(self, o: Self) -> Self {
            M4(i32x4_add(self.0, o.0))
        }
        #[inline(always)]
        fn sub(self, o: Self) -> Self {
            M4(i32x4_sub(self.0, o.0))
        }
        #[inline(always)]
        fn min(self, o: Self) -> Self {
            M4(u32x4_min(self.0, o.0))
        }
        #[inline(always)]
        fn mul_lo(self, o: Self) -> Self {
            M4(i32x4_mul(self.0, o.0))
        }
        #[inline(always)]
        fn mul_hi(self, o: Self) -> Self {
            let lo = u64x2_extmul_low_u32x4(self.0, o.0);
            let hi = u64x2_extmul_high_u32x4(self.0, o.0);
            M4(i32x4_shuffle::<1, 3, 5, 7>(lo, hi))
        }
    }
}

/// `a + b` (canonical inputs and output).
#[inline(always)]
pub fn add<L: Lanes32>(a: L, b: L) -> L {
    // `a + b < 2p < 2^32`; if it is below `p`, `a + b - p` wraps above it.
    let s = a.add(b);
    s.min(s.sub(L::splat(P)))
}

/// `a - b` (canonical inputs and output).
#[inline(always)]
pub fn sub<L: Lanes32>(a: L, b: L) -> L {
    // If `a < b`, `a - b` wraps above `2^32 - p` and `a - b + p` is below `p`.
    let d = a.sub(b);
    d.min(d.add(L::splat(P)))
}

/// Montgomery product `a b / 2^32 mod p` (Plonky3's `monty_reduce(a · b)`).
#[inline(always)]
pub fn mul<L: Lanes32>(a: L, b: L) -> L {
    // With `q = (ab mod 2^32) μ mod 2^32`, `ab - qp` is a multiple of 2^32:
    // the result is `hi(ab) - hi(qp)`, plus `p` when negative (both high
    // halves are below `p`, so the same unsigned-minimum trick applies).
    let q = a.mul_lo(b).mul_lo(L::splat(MU));
    let r = a.mul_hi(b).sub(q.mul_hi(L::splat(P)));
    r.min(r.add(L::splat(P)))
}

/// `(a, b) <- (a + b, (a - b) t)` on two rows (`t` a Montgomery word; with
/// `t = None`, a twiddle of one).
#[inline(always)]
fn butterfly_rows<L: Lanes32>(a: &mut [u32], b: &mut [u32], t: Option<u32>) {
    debug_assert_eq!(a.len(), b.len());
    let n = a.len() - a.len() % L::N;
    let (a4, a1) = a.split_at_mut(n);
    let (b4, b1) = b.split_at_mut(n);
    for (x, y) in a4.chunks_exact_mut(L::N).zip(b4.chunks_exact_mut(L::N)) {
        let (u, v) = (L::load(x), L::load(y));
        add(u, v).store(x);
        match t {
            None => sub(u, v).store(y),
            Some(t) => mul(sub(u, v), L::splat(t)).store(y),
        }
    }
    for (x, y) in a1.iter_mut().zip(b1.iter_mut()) {
        let (u, v) = (*x, *y);
        *x = add(u, v);
        *y = match t {
            None => sub(u, v),
            Some(t) => mul(sub(u, v), t),
        };
    }
}

/// `dst <- src · s` (Montgomery words).
#[inline(always)]
fn scale_row<L: Lanes32>(dst: &mut [u32], src: &[u32], s: u32) {
    let n = dst.len() - dst.len() % L::N;
    let (d4, d1) = dst.split_at_mut(n);
    let (s4, s1) = src.split_at(n);
    let sv = L::splat(s);
    for (d, x) in d4.chunks_exact_mut(L::N).zip(s4.chunks_exact(L::N)) {
        mul(L::load(x), sv).store(d);
    }
    for (d, &x) in d1.iter_mut().zip(s1) {
        *d = mul(x, s);
    }
}

/// In-place decimation-in-frequency DFT over `2^log_h` rows of `width`
/// Montgomery words: natural input, bit-reversed output (the transform of
/// `stream::dif_rows`). `tw[k]` is `ω^k` of the size-`2^log_h0` subgroup
/// (`k < 2^(log_h0 - 1)`), and this sub-transform of size `2^log_h` uses
/// every `2^(log_h0 - log_h)`-th one. Depth first, so sub-transforms run in
/// cache once they fit.
pub fn dif<L: Lanes32>(v: &mut [u32], width: usize, log_h: usize, tw: &[u32], stride: usize) {
    if log_h == 0 {
        return;
    }
    let half = 1usize << (log_h - 1);
    let (lo, hi) = v.split_at_mut(half * width);
    for (k, (a, b)) in lo.chunks_exact_mut(width).zip(hi.chunks_exact_mut(width)).enumerate() {
        butterfly_rows::<L>(a, b, (k != 0).then(|| tw[k * stride]));
    }
    dif::<L>(lo, width, log_h - 1, tw, 2 * stride);
    dif::<L>(hi, width, log_h - 1, tw, 2 * stride);
}

/// The twiddles of [`dif`] for size `2^log_h`, as Montgomery words.
pub fn twiddles(log_h: usize) -> Vec<u32> {
    Val::two_adic_generator(log_h).powers().take((1usize << log_h) / 2).map(|x| x.to_unique_u32()).collect()
}

/// `out[k] = coeffs[k] · shift^k` row by row, then [`dif`]: the coset
/// evaluations of `stream::eval_block_into`, as Montgomery words.
pub fn coset_dif<L: Lanes32>(coeffs: &[u32], width: usize, log_h: usize, shift: Val, tw: &[u32], out: &mut [u32]) {
    assert_eq!(out.len(), coeffs.len());
    assert_eq!(out.len(), width << log_h);
    if shift == Val::ONE {
        out.copy_from_slice(coeffs);
    } else {
        let mut s = Val::ONE;
        for (d, c) in out.chunks_exact_mut(width).zip(coeffs.chunks_exact(width)) {
            scale_row::<L>(d, c, s.to_unique_u32());
            s *= shift;
        }
    }
    dif::<L>(out, width, log_h, tw, 1);
}

#[cfg(test)]
mod tests {
    use p3_field::Field;

    use super::*;

    fn vals(n: usize, k: u32) -> Vec<Val> {
        // Includes 0, 1, p - 1 and other edge values.
        let edge = [0u32, 1, 2, P - 1, P - 2, P / 2, P / 2 + 1];
        (0..n).map(|i| Val::from_u32(if i < edge.len() { edge[i] } else { (i as u32).wrapping_mul(k).wrapping_add(k >> 3) % P })).collect()
    }

    fn check<L: Lanes32>() {
        let a = vals(4000, 2654435761);
        let b = vals(4000, 40503);
        let mono = |v: &[Val]| -> Vec<u32> { v.iter().map(|x| x.to_unique_u32()).collect() };
        let (am, bm) = (mono(&a), mono(&b));
        let pairs = || a.iter().zip(&b).chain(a.iter().flat_map(|x| b[..8].iter().map(move |y| (x, y))));
        let words = |f: fn(L, L) -> L| -> Vec<u32> {
            let mut out = Vec::new();
            for (x, y) in pairs() {
                let mut o = [0u32; 4];
                f(L::splat(x.to_unique_u32()), L::splat(y.to_unique_u32())).store(&mut o);
                out.push(o[0]);
            }
            out
        };
        assert_eq!(words(add::<L>), pairs().map(|(x, y)| (*x + *y).to_unique_u32()).collect::<Vec<_>>());
        assert_eq!(words(sub::<L>), pairs().map(|(x, y)| (*x - *y).to_unique_u32()).collect::<Vec<_>>());
        assert_eq!(words(mul::<L>), pairs().map(|(x, y)| (*x * *y).to_unique_u32()).collect::<Vec<_>>());
        // Lane-wise loads and stores.
        let mut prod = vec![0u32; am.len()];
        for ((p, x), y) in prod.chunks_exact_mut(L::N).zip(am.chunks_exact(L::N)).zip(bm.chunks_exact(L::N)) {
            mul(L::load(x), L::load(y)).store(p);
        }
        assert_eq!(prod, a.iter().zip(&b).map(|(x, y)| (*x * *y).to_unique_u32()).collect::<Vec<_>>());
    }

    #[test]
    fn arithmetic_matches_val() {
        check::<u32>();
        check::<P4>();
    }

    /// The coset transform on Montgomery words equals the `Val` one.
    #[test]
    fn coset_dif_matches_val() {
        for (log_h, width) in [(0usize, 3usize), (1, 4), (3, 5), (5, 8), (7, 13), (10, 2)] {
            let c = vals(width << log_h, 77 + width as u32);
            let words: Vec<u32> = c.iter().map(|x| x.to_unique_u32()).collect();
            let tw = twiddles(log_h);
            for shift in [Val::ONE, Val::GENERATOR, Val::two_adic_generator(log_h + 3)] {
                let mut want = Val::zero_vec(c.len());
                let mut s = Val::ONE;
                for (d, x) in want.chunks_exact_mut(width).zip(c.chunks_exact(width)) {
                    for (o, &v) in d.iter_mut().zip(x) {
                        *o = v * s;
                    }
                    s *= shift;
                }
                crate::stream::dif_rows_for_tests(&mut want, width, log_h);
                let want: Vec<u32> = want.iter().map(|x| x.to_unique_u32()).collect();
                let mut got = vec![0u32; c.len()];
                coset_dif::<u32>(&words, width, log_h, shift, &tw, &mut got);
                assert_eq!(got, want);
                let mut got = vec![0u32; c.len()];
                coset_dif::<P4>(&words, width, log_h, shift, &tw, &mut got);
                assert_eq!(got, want);
            }
        }
    }
}
