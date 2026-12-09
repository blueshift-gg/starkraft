//! Persisted verifier state: the zero-copy casts and the resume paths.
//!
//! The session account is program-owned, so its bytes are never attacker
//! controlled; still, resuming from any byte pattern must not panic or hit
//! undefined behaviour (errors are fine), and the casts must reject every
//! buffer of the wrong size or alignment.
//!
//! * `Raw`: arbitrary bytes (optionally with a valid magic/config/phase) as
//!   the state and item buffer, at an arbitrary alignment.
//! * `Reached`: a real state after a prefix of a valid proof, with a few
//!   bytes of the state or item buffer overwritten.
//!
//! Then `step` (with the rest of the proof or arbitrary bytes) and
//! `next_request`, twice.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use stark_protocol::hash::HostSha256;
use stark_verifier::state::STATE_MAGIC;
use stark_verifier::{ItemBuffer, VerifierState, next_request, step};
use starkraft_fuzz::base_proofs;

#[derive(Arbitrary, Debug)]
enum Start {
    Raw { bytes: Vec<u8>, valid_header: bool, config: bool, phase: u8 },
    /// Stopped inside item `item` (`partial` bytes of it consumed).
    Reached { base: u8, item: u16, partial: u16 },
}

#[derive(Arbitrary, Debug)]
struct Input {
    start: Start,
    /// `(offset, value)` writes into `state ‖ buffer`.
    pokes: Vec<(u32, u32)>,
    /// Feed the rest of the base proof instead of `input`.
    rest: bool,
    input: Vec<u8>,
    misalign: u8,
    len_delta: i8,
}

const S: usize = VerifierState::SIZE;
const B: usize = ItemBuffer::SIZE;

fuzz_target!(|inp: Input| {
    // 8-aligned backing store, viewed at an offset.
    let mut mem = vec![0u64; (S + B + 64) / 8];
    // SAFETY: `mem` is a live, exclusively owned allocation of this many bytes.
    let bytes = unsafe { core::slice::from_raw_parts_mut(mem.as_mut_ptr() as *mut u8, mem.len() * 8) };
    let mis = (inp.misalign % 8) as usize;

    // The casts accept exactly the right size at 4-byte alignment.
    let len = (S as isize + inp.len_delta as isize) as usize;
    let ok = VerifierState::from_bytes_mut(&mut bytes[mis..mis + len]).is_some();
    assert_eq!(ok, len == S && mis % 4 == 0);
    let blen = (B as isize + inp.len_delta as isize) as usize;
    let ok = ItemBuffer::from_bytes_mut(&mut bytes[mis..mis + blen]).is_some();
    assert_eq!(ok, blen == B && mis % 4 == 0);

    let base = match &inp.start {
        Start::Reached { base, .. } => &base_proofs()[*base as usize % base_proofs().len()],
        Start::Raw { .. } => &base_proofs()[0],
    };
    let mut consumed = 0usize;
    let region = &mut bytes[mis & !3..(mis & !3) + S + B];
    match &inp.start {
        Start::Raw { bytes: raw, valid_header, config, phase } => {
            for (d, s) in region.iter_mut().zip(raw.iter().cycle()) {
                *d = *s;
            }
            let (s, _) = region.split_at_mut(S);
            let st = VerifierState::from_bytes_mut(s).unwrap();
            if *valid_header {
                st.magic = STATE_MAGIC;
                st.config_id = if *config { 33 } else { 34 };
                st.phase = (*phase % 10) as u32;
            }
        }
        Start::Reached { item, partial, .. } => {
            let (s, b) = region.split_at_mut(S);
            let st = VerifierState::from_bytes_mut(s).unwrap();
            let buf = ItemBuffer::from_bytes_mut(b).unwrap();
            stark_verifier::init(st, buf, base.config, &base.statement, &base.context).unwrap();
            let (start, len) = base.items[*item as usize % base.items.len()];
            consumed = start + *partial as usize % (len + 1);
            let _ = step::<HostSha256>(st, buf, &base.wire[..consumed]).unwrap();
        }
    }
    for &(off, val) in inp.pokes.iter().take(8) {
        let o = off as usize % (S + B - 3);
        region[o..o + 4].copy_from_slice(&val.to_le_bytes());
    }
    let (s, b) = region.split_at_mut(S);
    let st = VerifierState::from_bytes_mut(s).unwrap();
    let buf = ItemBuffer::from_bytes_mut(b).unwrap();
    let input: &[u8] = if inp.rest { &base.wire[consumed..] } else { &inp.input };
    for _ in 0..2 {
        let _ = step::<HostSha256>(st, buf, input);
        let _ = next_request::<HostSha256>(st, buf);
        let _ = stark_verifier::is_complete(st);
    }
});
