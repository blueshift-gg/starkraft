//! Structure-aware fuzzing of the streaming verifier.
//!
//! A base proof (or raw bytes) is mutated, then fed to a fresh session twice:
//! in the fuzzer-chosen chunks (optionally from a misaligned buffer) and in
//! one call. Properties:
//! * no panic (malformed input must only produce errors);
//! * the verdict, including the error, does not depend on the chunking;
//! * an unmodified base proof is accepted under every chunking;
//! * anything else that is accepted must also be accepted by the unmodified
//!   upstream Plonky3 verifier (`verify_upstream`); otherwise the native
//!   verifier is unsound and the target aborts with `SOUNDNESS`.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use stark_field::P;
use starkraft_fuzz::{BaseProof, Verdict, base_proofs, run};

#[derive(Arbitrary, Debug)]
enum Source {
    /// One of the base proofs.
    Base(u8),
    /// Raw wire bytes under a base proof's statement, after a valid header
    /// when `header` is set.
    Raw { base: u8, header: bool, bytes: Vec<u8> },
}

/// A wire position: by item of the base proof (uniform over items, see
/// `BaseProof::item_pos`) or absolute (modulo the current length).
#[derive(Arbitrary, Debug, Clone, Copy)]
enum Loc {
    Item { item: u16, off: u16 },
    Abs(u32),
}

#[derive(Arbitrary, Debug)]
enum Mutation {
    Flip { at: Loc, bit: u8 },
    Set { at: Loc, val: u8 },
    /// Overwrite the aligned word at `at` with a boundary field value.
    Word { at: Loc, kind: u8, any: u32 },
    Insert { at: Loc, bytes: Vec<u8> },
    Delete { at: Loc, len: u16 },
    /// Overwrite `[dst, dst + len)` with bytes of another base proof.
    Splice { from: u8, src: Loc, dst: Loc, len: u16 },
    /// Copy a range of the wire onto another position.
    Copy { src: Loc, dst: Loc, len: u16 },
    /// Exchange two items of the base layout (when of equal length).
    SwapItems { a: u16, b: u16 },
    Truncate { at: Loc },
    /// Append bytes after the proof.
    Append { bytes: Vec<u8> },
    Statement { pos: u8, bit: u8 },
    Context { pos: u8, bit: u8 },
}

#[derive(Arbitrary, Debug)]
struct Input {
    source: Source,
    mutations: Vec<Mutation>,
    cuts: Vec<Loc>,
    misalign: u8,
}

/// Resolves `l` against `base` into `0..=len` (`len` = current wire length).
fn resolve(l: Loc, base: &BaseProof, len: usize) -> usize {
    match l {
        Loc::Item { item, off } => base.item_pos(item, off).min(len),
        Loc::Abs(p) => p as usize % (len + 1),
    }
}

fn mutate(wire: &mut Vec<u8>, base: &BaseProof, statement: &mut [u8; 64], context: &mut [u8; 32], m: &Mutation) {
    let len = wire.len();
    let at = |l: Loc| resolve(l, base, len);
    match *m {
        Mutation::Flip { at: l, bit } => {
            if let Some(b) = wire.get_mut(at(l)) {
                *b ^= 1 << (bit % 8);
            }
        }
        Mutation::Set { at: l, val } => {
            if let Some(b) = wire.get_mut(at(l)) {
                *b = val;
            }
        }
        Mutation::Word { at: l, kind, any } => {
            let i = at(l) & !3;
            if i + 4 <= len {
                let v = match kind % 8 {
                    0 => 0,
                    1 => 1,
                    2 => P - 1,
                    3 => P,
                    4 => P + 1,
                    5 => 0x7fff_ffff,
                    6 => u32::MAX,
                    _ => any,
                };
                wire[i..i + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        Mutation::Insert { at: l, ref bytes } => {
            let i = at(l);
            wire.splice(i..i, bytes.iter().copied().take(256));
        }
        Mutation::Delete { at: l, len: n } => {
            let i = at(l);
            wire.drain(i..(i + n as usize).min(len));
        }
        Mutation::Splice { from, src, dst, len: n } => {
            let other = &base_proofs()[from as usize % base_proofs().len()];
            let s = resolve(src, other, other.wire.len());
            let d = at(dst);
            let n = (n as usize).min(other.wire.len() - s).min(len - d);
            wire[d..d + n].copy_from_slice(&other.wire[s..s + n]);
        }
        Mutation::Copy { src, dst, len: n } => {
            let (s, d) = (at(src), at(dst));
            let n = (n as usize).min(len - s).min(len - d);
            wire.copy_within(s..s + n, d);
        }
        Mutation::SwapItems { a, b } => {
            let n = base.items.len();
            let ((sa, la), (sb, lb)) = (base.items[a as usize % n], base.items[b as usize % n]);
            if la == lb && sa.max(sb) + la <= len && sa != sb {
                let (lo, hi) = (sa.min(sb), sa.max(sb));
                if lo + la <= hi {
                    let (x, y) = wire.split_at_mut(hi);
                    x[lo..lo + la].swap_with_slice(&mut y[..la]);
                }
            }
        }
        Mutation::Truncate { at: l } => wire.truncate(at(l)),
        Mutation::Append { ref bytes } => wire.extend(bytes.iter().take(256)),
        Mutation::Statement { pos, bit } => statement[pos as usize % 64] ^= 1 << (bit % 8),
        Mutation::Context { pos, bit } => context[pos as usize % 32] ^= 1 << (bit % 8),
    }
}

fuzz_target!(|input: Input| {
    let bases = base_proofs();
    let (base, mut wire) = match &input.source {
        Source::Base(i) => {
            let b = &bases[*i as usize % bases.len()];
            (b, b.wire.to_vec())
        }
        Source::Raw { base, header, bytes } => {
            let b = &bases[*base as usize % bases.len()];
            let mut w = Vec::new();
            if *header {
                w.extend_from_slice(&b.wire[..8]);
            }
            w.extend_from_slice(bytes);
            (b, w)
        }
    };
    let (mut statement, mut context) = (base.statement, base.context);
    for m in input.mutations.iter().take(8) {
        mutate(&mut wire, base, &mut statement, &mut context, m);
    }
    let mut cuts: Vec<usize> =
        input.cuts.iter().take(64).map(|&c| resolve(c, base, wire.len())).filter(|&c| c > 0 && c < wire.len()).collect();
    cuts.sort_unstable();
    cuts.dedup();
    let misalign = (input.misalign % 8) as usize;

    let chunked = run(base.config, &statement, &context, &wire, &cuts, misalign);
    let whole = run(base.config, &statement, &context, &wire, &[], 0);
    assert_eq!(chunked, whole, "verdict depends on chunking (cuts {cuts:?}, misalign {misalign})");

    let unmodified = wire == base.wire && statement == base.statement && context == base.context;
    if unmodified {
        assert_eq!(whole, Verdict::Accepted, "a valid proof was rejected");
    } else if whole == Verdict::Accepted {
        let cfg = stark_verifier::config_by_id(base.config).unwrap();
        match stark_prover::decode::verify_upstream(cfg, &wire, &statement, &context) {
            Ok(()) => eprintln!("note: a modified proof is accepted by both verifiers (malleability)"),
            Err(e) => panic!("SOUNDNESS: native verifier accepts a proof the upstream verifier rejects: {e}"),
        }
    }
});
