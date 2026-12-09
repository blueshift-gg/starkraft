//! Pluggable proof-of-work search (the `external-grinder` feature), for
//! accelerators the prover cannot drive itself: the WebAssembly build
//! registers a WebGPU grinder here. Native builds enable the feature only for
//! this crate's tests.
//!
//! The streaming prover's proof-of-work asks for the smallest `w` in
//! `[0, p)` with `SHA-256(prefix ‖ le32(u(w)))` ending in `bits` zero bits
//! (the order `sample_bits` reads them, see [`pow_ok`]), where `u(w)` is the
//! field element's `to_unique_u32`: for BabyBear its Montgomery form
//! `w · 2^32 mod p` ([`monty`]), not `w`. A registered [`Grinder`] is asked
//! first, and its answer is untrusted:
//!
//! - a witness is re-checked on the CPU (in range, and passing the test); a
//!   wrong one is discarded and the CPU searches instead. Whether it is the
//!   *smallest* witness is not re-checked (that is the whole search): it only
//!   decides whether the proof matches the CPU path byte for byte, not its
//!   soundness, since the verifier checks the witness it is given. A grinder
//!   must scan in order and return the smallest hit of the first range that
//!   has one.
//! - "no witness in `[0, p)`" is believed: the prover then starts over with
//!   fresh randomness, exactly as when the CPU finds none (probability
//!   `exp(-p / 2^bits)`, 15% at 30 bits), which is safe whatever the answer
//!   was. Only liveness is at stake, so after [`MAX_NONES`] such answers in a
//!   row (an honest grinder: `0.15^8 < 3·10⁻⁷` at 30 bits) the grinder is no
//!   longer asked.
//! - [`Answer::Unavailable`] (device lost, timeout, ...) falls back to the
//!   CPU for that search.

use std::sync::RwLock;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use sha2::{Digest, Sha256};

/// BabyBear's order: witnesses are canonical field elements below it.
pub const P: u32 = 0x7800_0001;

/// Consecutive "no witness" answers after which the grinder is ignored.
pub const MAX_NONES: u32 = 8;

/// A grinder's (untrusted) answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The smallest witness.
    Witness(u32),
    /// No witness in `[0, p)`.
    NoWitness,
    /// The grinder could not search; the CPU does.
    Unavailable,
}

/// `grinder(prefix, bits)`: the smallest witness `w` (the field element, not
/// its Montgomery form) for the transcript prefix (public Fiat–Shamir state,
/// but not to be logged) and `1..=31` bits.
pub type Grinder = fn(&[u8; 32], u32) -> Answer;

static HOOK: RwLock<Option<Grinder>> = RwLock::new(None);
static NONES: AtomicU32 = AtomicU32::new(0);

/// Registers (or with `None` removes) the process-wide grinder.
pub fn set_grinder(g: Option<Grinder>) {
    *HOOK.write().unwrap_or_else(|e| e.into_inner()) = g;
    NONES.store(0, Relaxed);
}

/// BabyBear's Montgomery form `w · 2^32 mod p` of `w < p`: the word Plonky3
/// hashes for a witness (`to_unique_u32`).
pub fn monty(w: u32) -> u32 {
    ((u64::from(w) << 32) % u64::from(P)) as u32
}

/// Whether the hashed word `u` (a witness's `to_unique_u32`) passes a
/// `bits`-bit proof of work after `prefix`: the last four digest bytes, read
/// as Plonky3's `sample_bits` does, have `bits` low zero bits.
pub fn pow_ok(prefix: &[u8; 32], bits: u32, u: u32) -> bool {
    let d = Sha256::new().chain_update(prefix).chain_update(u.to_le_bytes()).finalize();
    u32::from_le_bytes([d[31], d[30], d[29], d[28]]) & mask(bits) == 0
}

fn mask(bits: u32) -> u32 {
    if bits >= 32 { u32::MAX } else { (1u32 << bits) - 1 }
}

/// The registered grinder's checked answer: `Some(Some(w))` a valid witness,
/// `Some(None)` no witness (restart), `None` search on the CPU. `unique`
/// maps a witness to the word hashed (`Val::from_u32(w).to_unique_u32()`).
pub(crate) fn external(prefix: &[u8; 32], bits: u32, unique: impl Fn(u32) -> u32) -> Option<Option<u32>> {
    let g = (*HOOK.read().unwrap_or_else(|e| e.into_inner()))?;
    decide(g, prefix, bits, &NONES, unique)
}

fn decide(g: Grinder, prefix: &[u8; 32], bits: u32, nones: &AtomicU32, unique: impl Fn(u32) -> u32) -> Option<Option<u32>> {
    if nones.load(Relaxed) >= MAX_NONES {
        return None;
    }
    match g(prefix, bits) {
        Answer::Witness(w) if w < P && pow_ok(prefix, bits, unique(w)) => {
            nones.store(0, Relaxed);
            Some(Some(w))
        }
        Answer::NoWitness => {
            nones.fetch_add(1, Relaxed);
            Some(None)
        }
        Answer::Witness(_) | Answer::Unavailable => None,
    }
}

#[cfg(test)]
mod tests {
    use p3_field::{PrimeCharacteristicRing, PrimeField32};

    use super::*;
    use crate::p3_config::Val;

    const PREFIX: [u8; 32] = [7; 32];

    fn ok(prefix: &[u8; 32], bits: u32, w: u32) -> bool {
        pow_ok(prefix, bits, monty(w))
    }

    /// The smallest 8-bit witness after `PREFIX`, by brute force.
    fn smallest() -> u32 {
        (0..P).find(|&w| ok(&PREFIX, 8, w)).unwrap()
    }

    fn honest(prefix: &[u8; 32], bits: u32) -> Answer {
        (0..P).find(|&w| ok(prefix, bits, w)).map_or(Answer::NoWitness, Answer::Witness)
    }

    fn run(g: Grinder, bits: u32, n: &AtomicU32) -> Option<Option<u32>> {
        decide(g, &PREFIX, bits, n, monty)
    }

    #[test]
    fn monty_is_the_hashed_word() {
        for w in [0, 1, 2, 12345, 1 << 27, P - 1] {
            assert_eq!(monty(w), Val::from_u32(w).to_unique_u32());
            assert_eq!(Val::from_u32(w).as_canonical_u32(), w);
        }
        assert_ne!(monty(1), 1);
    }

    #[test]
    fn honest_witness_is_taken() {
        let n = AtomicU32::new(3);
        assert_eq!(run(honest, 8, &n), Some(Some(smallest())));
        assert_eq!(n.load(Relaxed), 0);
    }

    #[test]
    fn wrong_or_out_of_range_witness_falls_back() {
        let n = AtomicU32::new(0);
        let w = smallest();
        assert!(w > 0 && !ok(&PREFIX, 8, w - 1));
        // A failing value (the one just below the smallest witness).
        fn below(p: &[u8; 32], b: u32) -> Answer {
            match honest(p, b) {
                Answer::Witness(w) => Answer::Witness(w - 1),
                a => a,
            }
        }
        assert_eq!(run(below, 8, &n), None);
        // The right search over the wrong encoding (hashing `w` itself).
        fn plain(p: &[u8; 32], b: u32) -> Answer {
            (0..P).find(|&w| pow_ok(p, b, w)).map_or(Answer::NoWitness, Answer::Witness)
        }
        let Answer::Witness(v) = plain(&PREFIX, 8) else { unreachable!() };
        if !ok(&PREFIX, 8, v) {
            assert_eq!(run(plain, 8, &n), None);
        }
        // Not a canonical field element: refused even when its hash passes
        // (every value passes 0 bits).
        fn huge(_: &[u8; 32], _: u32) -> Answer {
            Answer::Witness(u32::MAX)
        }
        assert_eq!(run(huge, 0, &n), None);
        fn at_p(_: &[u8; 32], _: u32) -> Answer {
            Answer::Witness(P)
        }
        assert_eq!(run(at_p, 0, &n), None);
        fn off(_: &[u8; 32], _: u32) -> Answer {
            Answer::Unavailable
        }
        assert_eq!(run(off, 8, &n), None);
        assert_eq!(n.load(Relaxed), 0);
    }

    #[test]
    fn no_witness_is_believed_until_the_cap() {
        fn none(_: &[u8; 32], _: u32) -> Answer {
            Answer::NoWitness
        }
        let n = AtomicU32::new(0);
        for _ in 0..MAX_NONES {
            assert_eq!(run(none, 8, &n), Some(None));
        }
        assert_eq!(run(none, 8, &n), None);
        assert_eq!(run(honest, 8, &n), None);
    }

    #[test]
    fn pow_ok_matches_the_definition() {
        let u = monty(smallest());
        let d = Sha256::digest([&PREFIX[..], &u.to_le_bytes()].concat());
        assert_eq!(d[31], 0);
        assert!(pow_ok(&PREFIX, 0, 12345));
        assert_eq!(pow_ok(&PREFIX, 32, u), d[28..].iter().all(|&b| b == 0));
    }
}
