//! Targeted tests of the `unsafe` code of the verifier (byte casts, slice
//! reinterpretations, zeroed allocation), small enough for Miri
//! (`scripts/miri.sh`). A child module of `streaming`, for its private helpers.

extern crate std;
use std::boxed::Box;
use std::vec;
use std::vec::Vec;

use super::*;
use crate::state::{MAX_ITEM, MAX_OOD_BYTES, MAX_TREES, OOD_HEAD_BYTES, OodArea, QueryArea, Session, Work};
use stark_protocol::hash::HostSha256;

/// A zeroed session, as `Session::default_boxed` builds it.
fn zeroed() -> Box<Session> {
    // SAFETY: every field is an integer or a byte array; all-zero is valid.
    unsafe { Box::new_zeroed().assume_init() }
}

/// Sums every byte of `t`. Under Miri this is undefined behaviour (and
/// reported) if `T` has padding, which a typed copy leaves uninitialized.
fn bytes_of<T: Copy>(t: &T) -> u64 {
    // SAFETY: reads `size_of::<T>()` bytes of a live value; sound exactly when
    // `T` has no padding, which is what the callers check.
    let b = unsafe { core::slice::from_raw_parts(t as *const T as *const u8, core::mem::size_of::<T>()) };
    b.iter().map(|&x| x as u64).sum()
}

#[test]
fn words_of_requires_alignment_and_whole_words() {
    let backing: Vec<u32> = (0..9u32).map(|i| 0x0403_0201u32.wrapping_mul(i + 1)).collect();
    // SAFETY: views the live `Vec<u32>` allocation as bytes.
    let bytes = unsafe { core::slice::from_raw_parts(backing.as_ptr() as *const u8, backing.len() * 4) };
    assert_eq!(words_of(bytes), Some(&backing[..]));
    assert_eq!(words_of(&bytes[4..20]), Some(&backing[1..5]));
    assert_eq!(words_of(&bytes[..0]), Some(&[][..]));
    for start in 1..4 {
        assert_eq!(words_of(&bytes[start..start + 16]), None, "misaligned by {start}");
    }
    for len in [1, 2, 3, 5, 7] {
        assert_eq!(words_of(&bytes[..len]), None, "length {len}");
    }
}

#[test]
fn ood_block_is_ext_aligned() {
    assert_eq!(core::mem::offset_of!(VerifierState, work) % core::mem::align_of::<Ext>(), 0);
    assert_eq!(core::mem::offset_of!(ItemBuffer, data) % core::mem::align_of::<Ext>(), 0);
    assert_eq!(core::mem::align_of::<VerifierState>() % core::mem::align_of::<Ext>(), 0);
    assert_eq!(core::mem::align_of::<ItemBuffer>() % core::mem::align_of::<Ext>(), 0);
    assert_eq!(core::mem::size_of::<Ext>(), EXT_BYTES);
}

/// Both views of the work area lie inside it, start at its start (the
/// powers overlay the out-of-domain head) and need no more alignment.
#[test]
fn work_views_fit() {
    let mut s = zeroed();
    let base = &s.state.work as *const Work as usize;
    let end = base + core::mem::size_of::<Work>();
    assert_eq!(s.state.work.ood() as *const OodArea as usize, base);
    assert_eq!(s.state.work.query() as *const QueryArea as usize, base);
    assert!(base + core::mem::size_of::<OodArea>() <= end && base + core::mem::size_of::<QueryArea>() <= end);
    assert!(core::mem::size_of::<OodArea>().max(core::mem::size_of::<QueryArea>()) + 4 > core::mem::size_of::<Work>());
    // Writes through one view are seen by the other (Miri checks the casts).
    s.state.work.query_mut().powers[1] = Ext::ONE;
    assert_eq!(&s.state.work.ood().head[EXT_BYTES..EXT_BYTES + 4], &1u32.to_le_bytes());
    s.state.work.ood_mut().head[0] = 7;
    assert_eq!(s.state.work.query().powers[0].0[0].as_u32(), 7);
    let q = s.state.work.query_mut();
    q.stacks[MAX_TREES - 1][MAX_TREE_DEPTH - 1].index = 3;
    q.indices[MAX_QUERIES - 1] = 5;
    assert_eq!(bytes_of(&s.state.work), 7 + 1 + 3 + 5);
}

/// The out-of-domain block is copied to the head, then the tail, from any
/// split of the input; out-of-range fill levels are `BadState`.
#[test]
fn fill_ood_splits_at_the_head() {
    let (mut head, mut tail) = ([0u8; 8], [0u8; 8]);
    let src: Vec<u8> = (1..=12).collect();
    let mut have = 0;
    for part in [&src[..3], &src[3..10], &src[10..]] {
        have += fill_ood(&mut head, &mut tail, have, 12, part).unwrap();
    }
    assert_eq!(have, 12);
    assert_eq!((&head[..], &tail[..4]), (&src[..8], &src[8..]));
    assert_eq!(tail[4..], [0; 4]);
    // A block that fits the head leaves the tail alone.
    let mut tail2 = [9u8; 8];
    assert_eq!(fill_ood(&mut head, &mut tail2, 0, 6, &src), Ok(6));
    assert_eq!(tail2, [9; 8]);
    assert_eq!(fill_ood(&mut head, &mut tail, 13, 12, &src), Err(VerifyError::BadState));
    assert_eq!(fill_ood(&mut head, &mut tail, 0, 17, &[0; 17]), Err(VerifyError::BadState));
    assert_eq!(fill_ood(&mut head, &mut tail, 12, 12, &src), Ok(0));
}

#[test]
fn ood_ext_reads_canonical_words() {
    let mut s = zeroed();
    let n = 16 * EXT_BYTES;
    for (i, w) in s.state.work.ood_mut().head[..n].chunks_exact_mut(FE).enumerate() {
        w.copy_from_slice(&(i as u32 * 7919 % P).to_le_bytes());
    }
    let vals = ood_ext(&s.state.work.ood().head[..n]);
    assert_eq!(vals.len(), 16);
    for (i, v) in vals.iter().enumerate() {
        for (k, c) in v.0.iter().enumerate() {
            assert_eq!(c.as_u32(), (4 * i + k) as u32 * 7919 % P);
        }
    }
    // The largest views `process_ood`/`process_ood_post` take.
    assert_eq!(ood_ext_mut(&mut s.state.work.ood_mut().head).len(), OOD_HEAD_BYTES / EXT_BYTES);
    assert_eq!(ood_ext(&s.buf.data).len(), MAX_ITEM / EXT_BYTES);
    assert_eq!(MAX_OOD_BYTES, OOD_HEAD_BYTES + MAX_ITEM);
    for cfg in [&crate::CFG_KEY, &crate::CFG_PREIMAGE] {
        let vals = ood_values(cfg, &s.state.work.ood().head, &s.buf.data);
        assert_eq!(vals.len(), cfg.ood_ext_count());
        assert_eq!(*vals.get(3), Ext(core::array::from_fn(|k| Fp::from_u32((12 + k) as u32 * 7919 % P))));
        let next = vals.sub(cfg.ood_trace_next(), cfg.w());
        assert_eq!(next.len(), cfg.w());
    }
}

#[test]
fn state_types_have_no_padding() {
    let s = zeroed();
    // Typed copies drop padding; reading every byte afterwards would be
    // undefined behaviour under Miri if there were any.
    let st: VerifierState = s.state;
    let buf: ItemBuffer = s.buf;
    assert_eq!(bytes_of(&st), 0);
    assert_eq!(bytes_of(&buf), 0);
    assert_eq!(bytes_of(&TreeState::EMPTY), 0);
    assert_eq!(bytes_of(&ChallengerState::new()), 0);
    let mut boxed: Box<Session> = zeroed();
    *boxed = *s;
    assert_eq!(bytes_of(&*boxed), 0);
}

#[test]
fn zeroed_session_is_valid_and_uninitialized() {
    let s = zeroed();
    assert_eq!(s.state.magic, [0; 8]);
    assert!(!s.is_complete());
    assert_eq!(bytes_of(&*s), 0);
    let mut s = s;
    assert_eq!(s.step::<HostSha256>(&[0; 8]), Err(VerifyError::BadState));
}

/// The casts accept exactly the right size at 4-byte alignment, and the
/// verifier runs on (and leaves fully initialized) the viewed bytes.
#[test]
fn from_bytes_mut_checks_size_and_alignment() {
    let (ss, bs) = (VerifierState::SIZE, ItemBuffer::SIZE);
    let mut mem = vec![0u32; (ss + bs) / 4 + 2];
    // SAFETY: views the live `Vec<u32>` allocation as bytes.
    let bytes = unsafe { core::slice::from_raw_parts_mut(mem.as_mut_ptr() as *mut u8, mem.len() * 4) };
    for off in 1..4 {
        assert!(VerifierState::from_bytes_mut(&mut bytes[off..off + ss]).is_none());
        assert!(ItemBuffer::from_bytes_mut(&mut bytes[off..off + bs]).is_none());
    }
    for len in [0, 4, ss - 4, ss - 1, ss + 1, ss + 4] {
        assert!(VerifierState::from_bytes_mut(&mut bytes[4..4 + len]).is_none());
    }
    for len in [0, bs - 4, bs - 1, bs + 4] {
        assert!(ItemBuffer::from_bytes_mut(&mut bytes[4..4 + len]).is_none());
    }
    let (s, rest) = bytes[4..].split_at_mut(ss);
    let st = VerifierState::from_bytes_mut(s).unwrap();
    let buf = ItemBuffer::from_bytes_mut(&mut rest[..bs]).unwrap();
    init(st, buf, 34, &[1; 64], &[2; 32]).unwrap();
    // The header on the direct (zero-copy) path, then the trace root split
    // across calls from a misaligned source (item-buffer path).
    let mut src = vec![0u8; 1];
    src.extend_from_slice(&MAGIC);
    src.extend_from_slice(&34u16.to_le_bytes());
    src.extend_from_slice(&[0, 0]);
    src.extend_from_slice(&[0x5a; 32]);
    let header: Vec<u8> = src[1..9].to_vec();
    assert_eq!(step::<HostSha256>(st, buf, &header), Ok((8, StepResult::NeedMoreData)));
    assert_eq!(step::<HostSha256>(st, buf, &src[9..20]), Ok((11, StepResult::NeedMoreData)));
    assert_eq!(buf.len, 11);
    assert_eq!(step::<HostSha256>(st, buf, &src[20..]), Ok((21, StepResult::NeedMoreData)));
    assert_eq!((st.phase(), st.offset, buf.len), (Some(Phase::Roots), 40, 0));
    assert_eq!(next_request::<HostSha256>(st, buf), Ok((Request::Roots, 64)));
    // Every byte of the account image is initialized.
    let sum: u64 = bytes.iter().map(|&b| b as u64).sum();
    assert!(sum > 0);
}

/// Out-of-range cursors in a resumed state are rejected, not used as indices.
#[test]
fn corrupt_state_is_bad_state() {
    let mut s = zeroed();
    s.init(34, &[1; 64], &[2; 32]).unwrap();
    let fresh = *s;
    let corrupt: [fn(&mut Session); 10] = [
        |s| s.state.challenger.out_len = 33,
        |s| s.state.num_unique = MAX_QUERIES as u32 + 1,
        |s| s.state.trees[1].sp = MAX_TREE_DEPTH as u32 + 1,
        |s| s.state.trees[MAX_TREES - 1].depth = 40,
        |s| {
            s.state.phase = Phase::FriRoot as u32;
            s.state.tree = 5;
        },
        |s| {
            s.state.phase = Phase::Queries as u32;
            s.state.num_unique = 3;
            s.state.query = 3;
        },
        |s| {
            s.state.phase = Phase::Queries as u32;
            s.state.num_unique = 3;
            s.state.qstep = QStep::FriRow as u32;
            s.state.tree = TREE_QUOT as u32;
        },
        |s| {
            s.state.phase = Phase::Queries as u32;
            s.state.num_unique = 3;
            s.state.qstep = QStep::Climb as u32;
            s.state.climb_level = 1;
        },
        |s| {
            s.state.phase = Phase::Ood as u32;
            s.state.ood_len = MAX_OOD_BYTES as u32;
        },
        |s| s.buf.len = u32::MAX,
    ];
    for (i, f) in corrupt.iter().enumerate() {
        *s = fresh;
        f(&mut s);
        assert_eq!(s.step::<HostSha256>(&[0u8; 8]), Err(VerifyError::BadState), "case {i}");
        assert_eq!(s.state.phase(), Some(Phase::Failed));
    }
    // The offset wraps instead of overflowing.
    *s = fresh;
    s.state.offset = u32::MAX - 3;
    assert_eq!(s.step::<HostSha256>(&MAGIC), Ok((4, StepResult::NeedMoreData)));
    assert_eq!(s.state.offset, 0);
}
