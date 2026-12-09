//! A byte-exact replica of Plonky3's
//! `SerializingChallenger32<BabyBear, HashChallenger<u8, Sha256, 32>>`.
//!
//! Upstream semantics:
//! * observing bytes appends them to an input buffer and clears the output
//!   buffer;
//! * sampling when the output buffer is empty hashes the whole input buffer,
//!   replaces the input buffer by the 32-byte digest and makes the digest the
//!   output buffer; bytes are then popped from the *end*;
//! * a base-field sample takes four popped bytes as a little-endian `u32`,
//!   masks it to 31 bits and rejects values `>= p` (unbiased);
//! * `sample_bits(n)` takes four popped bytes and masks to `n` bits;
//! * field elements are observed as the little-endian bytes of their
//!   Montgomery representation.
//!
//! Between protocol steps the input buffer is always just the last digest, so
//! the persistent state is `digest || output buffer || cursor` (65 bytes) and
//! does not depend on how the proof is chunked.

use stark_field::{Ext, Fp, P};

use crate::hash::Hash256;

/// Maximum number of bytes observed within one step before sampling. Larger
/// observations go through [`Challenger::observe_external_and_flush`].
pub const PENDING_CAP: usize = 1024;

/// Persistent challenger continuation state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct ChallengerState {
    /// The input buffer after the last flush (a digest), if any.
    pub prefix: [u8; 32],
    /// The output buffer; bytes `0..out_len` are still available.
    pub output: [u8; 32],
    pub has_prefix: u8,
    pub out_len: u8,
}

impl ChallengerState {
    pub const fn new() -> Self {
        Self { prefix: [0; 32], output: [0; 32], has_prefix: 0, out_len: 0 }
    }
}

impl Default for ChallengerState {
    fn default() -> Self {
        Self::new()
    }
}

/// A transcript step: observations are buffered locally and the state is
/// updated only through samples, so a step never leaves partial input behind.
pub struct Challenger<'a, H: Hash256> {
    state: &'a mut ChallengerState,
    pending: [u8; PENDING_CAP],
    pending_len: usize,
    _h: core::marker::PhantomData<H>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranscriptError {
    /// More than [`PENDING_CAP`] bytes observed in one step.
    Overflow,
    /// A step ended with observations that were never sampled.
    Unsampled,
}

impl<'a, H: Hash256> Challenger<'a, H> {
    pub fn new(state: &'a mut ChallengerState) -> Self {
        Self { state, pending: [0; PENDING_CAP], pending_len: 0, _h: core::marker::PhantomData }
    }

    pub fn observe(&mut self, bytes: &[u8]) -> Result<(), TranscriptError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let end = self.pending_len + bytes.len();
        if end > PENDING_CAP {
            return Err(TranscriptError::Overflow);
        }
        self.pending[self.pending_len..end].copy_from_slice(bytes);
        self.pending_len = end;
        self.state.out_len = 0;
        Ok(())
    }

    pub fn observe_fp(&mut self, x: Fp) -> Result<(), TranscriptError> {
        self.observe(&x.to_monty().to_le_bytes())
    }

    pub fn observe_ext(&mut self, x: &Ext) -> Result<(), TranscriptError> {
        for c in x.0 {
            self.observe_fp(c)?;
        }
        Ok(())
    }

    /// Observes `external` (after everything already pending) and flushes
    /// immediately. Used for large observations that live outside the step
    /// buffer (the out-of-domain openings), which are always followed by a
    /// sample.
    pub fn observe_external_and_flush(&mut self, external: &[&[u8]]) {
        let mut parts: [&[u8]; 8] = [&[]; 8];
        let mut n = 0;
        if self.state.has_prefix != 0 {
            parts[n] = &self.state.prefix;
            n += 1;
        }
        parts[n] = &self.pending[..self.pending_len];
        n += 1;
        for e in external {
            parts[n] = e;
            n += 1;
        }
        let digest = H::hashv(&parts[..n]);
        self.set_digest(digest);
    }

    fn set_digest(&mut self, digest: [u8; 32]) {
        self.state.prefix = digest;
        self.state.has_prefix = 1;
        self.state.output = digest;
        self.state.out_len = 32;
        self.pending_len = 0;
    }

    fn flush(&mut self) {
        let digest = if self.state.has_prefix != 0 {
            H::hashv(&[&self.state.prefix, &self.pending[..self.pending_len]])
        } else {
            H::hashv(&[&self.pending[..self.pending_len]])
        };
        self.set_digest(digest);
    }

    pub fn sample_byte(&mut self) -> u8 {
        if self.state.out_len == 0 {
            self.flush();
        }
        self.state.out_len -= 1;
        self.state.output[self.state.out_len as usize]
    }

    fn sample_u32(&mut self) -> u32 {
        let b = [self.sample_byte(), self.sample_byte(), self.sample_byte(), self.sample_byte()];
        u32::from_le_bytes(b)
    }

    /// Unbiased base-field sample (rejection sampling on 31 bits).
    pub fn sample_fp(&mut self) -> Fp {
        loop {
            let v = self.sample_u32() & 0x7fff_ffff;
            if v < P {
                #[cfg(feature = "transcript-trace")]
                crate::trace::emit(crate::trace::Event::Challenge { state: &self.state.prefix, value: v });
                return Fp::new_canonical(v).expect("checked");
            }
        }
    }

    pub fn sample_ext(&mut self) -> Ext {
        Ext([self.sample_fp(), self.sample_fp(), self.sample_fp(), self.sample_fp()])
    }

    pub fn sample_bits(&mut self, bits: usize) -> u32 {
        debug_assert!(bits < 31);
        let v = self.sample_u32() & ((1u32 << bits) - 1);
        #[cfg(feature = "transcript-trace")]
        crate::trace::emit(crate::trace::Event::Challenge { state: &self.state.prefix, value: v });
        v
    }

    /// Plonky3's `GrindingChallenger::check_witness` for
    /// `SerializingChallenger32`: squeeze one byte, observe the witness, and
    /// require `bits` zero bits.
    pub fn check_witness(&mut self, bits: usize, witness: Fp) -> Result<bool, TranscriptError> {
        if bits == 0 {
            return Ok(true);
        }
        let _ = self.sample_byte();
        self.observe_fp(witness)?;
        Ok(self.sample_bits(bits) == 0)
    }

    /// Ends the step; observations must have been consumed by a sample.
    pub fn finish(self) -> Result<(), TranscriptError> {
        if self.pending_len != 0 { Err(TranscriptError::Unsampled) } else { Ok(()) }
    }
}

/// Bounded model checking (`scripts/kani.sh`), with SHA-256 replaced by an
/// arbitrary (nondeterministic) digest so the result holds for every hash
/// output.
#[cfg(kani)]
mod proofs {
    use super::*;

    struct AnyHash;

    impl Hash256 for AnyHash {
        fn hashv(_: &[&[u8]]) -> [u8; 32] {
            kani::any()
        }
    }

    /// Query-index derivation: for any persisted challenger state that the
    /// verifier's `check_bounds` admits (`out_len <= 32`), with or without a
    /// pending observation, `sample_bits(b)` never panics and returns a value
    /// `< 2^b` for every `b <= 30` (the verifier uses `log_lde_height <= 26`),
    /// and the state stays admissible.
    #[kani::proof]
    fn sample_bits_in_range() {
        let mut s =
            ChallengerState { prefix: kani::any(), output: kani::any(), has_prefix: kani::any(), out_len: kani::any() };
        kani::assume(s.out_len <= 32);
        let bits: usize = kani::any();
        kani::assume(bits <= 30);
        let data: [u8; 4] = kani::any();
        let mut ch = Challenger::<AnyHash>::new(&mut s);
        if kani::any() {
            assert!(ch.observe(&data).is_ok());
        }
        let x = ch.sample_bits(bits);
        assert!((x as u64) < 1u64 << bits);
        let _ = ch.finish();
        assert!(s.out_len <= 32);
    }
}

#[cfg(all(test, not(target_os = "solana")))]
mod tests {
    use super::*;
    use crate::hash::{HostSha256, hash_leaf};

    type Ch<'a> = Challenger<'a, HostSha256>;

    #[test]
    fn step_buffer_holds_exactly_pending_cap_bytes() {
        let mut s = ChallengerState::new();
        let mut ch = Ch::new(&mut s);
        assert_eq!(ch.observe(&[7u8; PENDING_CAP]), Ok(()));
        assert_eq!(ch.observe(&[]), Ok(()));
        assert_eq!(ch.observe(&[7u8]), Err(TranscriptError::Overflow));
        let mut s = ChallengerState::new();
        let mut ch = Ch::new(&mut s);
        assert_eq!(ch.observe(&[7u8; PENDING_CAP - 1]), Ok(()));
        assert_eq!(ch.observe(&[7u8; 2]), Err(TranscriptError::Overflow));
        assert_eq!(ch.observe(&[7u8]), Ok(()));
    }

    #[test]
    fn unsampled_observations_fail_the_step() {
        let mut s = ChallengerState::new();
        let mut ch = Ch::new(&mut s);
        ch.observe(b"x").unwrap();
        assert_eq!(ch.finish(), Err(TranscriptError::Unsampled));
        let mut ch = Ch::new(&mut s);
        ch.observe(b"x").unwrap();
        let _ = ch.sample_byte();
        assert_eq!(ch.finish(), Ok(()));
        // An empty step is fine.
        assert_eq!(Ch::new(&mut s).finish(), Ok(()));
    }

    /// Extension elements are observed as their four Montgomery words.
    #[test]
    fn observe_ext_is_four_monty_words() {
        let e = Ext([Fp::from_u32(1), Fp::from_u32(2), Fp::from_u32(P - 1), Fp::from_u32(12345)]);
        let mut bytes = [0u8; 16];
        e.to_monty_bytes(&mut bytes);
        let (mut a, mut b) = (ChallengerState::new(), ChallengerState::new());
        let mut ca = Ch::new(&mut a);
        ca.observe_ext(&e).unwrap();
        let x = ca.sample_ext();
        let mut cb = Ch::new(&mut b);
        cb.observe(&bytes).unwrap();
        assert_eq!(x, cb.sample_ext());
        assert_eq!(a, b);
    }

    /// Rejection sampling: a 31-bit value of `p` or above is skipped.
    #[test]
    fn sample_fp_rejects_p_and_above() {
        let cases = [(P, false), (P + 1, false), (0x7fff_ffff, false), (P - 1, true), (0, true), (P | 0x8000_0000, false), ((P - 1) | 0x8000_0000, true)];
        for (v, ok) in cases {
            let mut s = ChallengerState::new();
            s.has_prefix = 1;
            // Bytes are popped from the end, as a little-endian word.
            s.output[28..].copy_from_slice(&v.to_be_bytes());
            s.output[24..28].copy_from_slice(&5u32.to_be_bytes());
            s.out_len = 32;
            let got = Ch::new(&mut s).sample_fp();
            assert_eq!(got.as_u32(), if ok { v & 0x7fff_ffff } else { 5 }, "{v:#x}");
        }
    }

    #[test]
    fn leaf_hash_is_plain_sha256_of_the_row() {
        let row = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(hash_leaf::<HostSha256>(&[&row[..3], &row[3..]]), HostSha256::hash(&row));
        assert_ne!(hash_leaf::<HostSha256>(&[&row]), hash_leaf::<HostSha256>(&[&row[1..]]));
    }
}
