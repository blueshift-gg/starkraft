//! The zero-copy session views (`regions`, `split`) against the byte-level
//! reader (`header`): size and alignment checks, and no padding. Small
//! enough for Miri (`scripts/miri.sh`).

use stark_verifier::{ItemBuffer, VerifierState};
use starkraft_verifier_interface::state::{
    BUF_OFFSET, HEADER_LEN, MAX_CHUNKS, MAX_PROOF_BUFFER, SESSION_LEN, SESSION_MAGIC, SessionHeader, STATE_OFFSET, header, regions, split, valid_len,
};

/// An 8-aligned zeroed buffer of `len + 8` bytes, viewed as bytes.
fn aligned(len: usize) -> Vec<u64> {
    vec![0u64; len / 8 + 2]
}

fn bytes(mem: &mut [u64]) -> &mut [u8] {
    // SAFETY: views the live, exclusively borrowed `u64` allocation as bytes.
    unsafe { core::slice::from_raw_parts_mut(mem.as_mut_ptr() as *mut u8, mem.len() * 8) }
}

#[test]
fn layout_constants() {
    assert_eq!(HEADER_LEN, core::mem::size_of::<SessionHeader>());
    assert_eq!(core::mem::align_of::<SessionHeader>(), 8);
    assert_eq!(STATE_OFFSET % core::mem::align_of::<VerifierState>(), 0);
    assert_eq!(BUF_OFFSET % core::mem::align_of::<ItemBuffer>(), 0);
    assert_eq!(SESSION_LEN, HEADER_LEN + VerifierState::SIZE + ItemBuffer::SIZE);
    // The largest buffered session: a full proof buffer and a full chunk table.
    let max = SESSION_LEN + MAX_PROOF_BUFFER + 32 * MAX_CHUNKS;
    assert!(valid_len(SESSION_LEN) && valid_len(max));
    assert!(!valid_len(SESSION_LEN - 1) && !valid_len(max + 1));
}

#[test]
fn regions_check_size_and_alignment() {
    let mut mem = aligned(SESSION_LEN + 64);
    let b = bytes(&mut mem);
    for off in 1..8 {
        assert!(regions(&mut b[off..off + SESSION_LEN]).is_none(), "misaligned by {off}");
        assert!(split(&mut b[off..off + SESSION_LEN]).is_none());
    }
    assert!(regions(&mut b[..SESSION_LEN - 1]).is_none());
    assert!(regions(&mut b[..0]).is_none());
    assert!(header(&b[..SESSION_LEN - 1]).is_none());
    let r = regions(&mut b[..SESSION_LEN + 64]).unwrap();
    assert_eq!(r.proof.len(), 64);
    let r = regions(&mut b[..SESSION_LEN]).unwrap();
    assert!(r.proof.is_empty());
}

/// Writes through the typed views, reads back through the byte reader (and
/// every byte: the header has no padding).
#[test]
fn typed_writes_match_byte_reader() {
    let mut mem = aligned(SESSION_LEN + 16);
    let b = bytes(&mut mem);
    {
        let r = regions(&mut b[..SESSION_LEN + 16]).unwrap();
        *r.header = SessionHeader {
            magic: SESSION_MAGIC,
            authority: [3; 32],
            expiration_slot: 0x0102_0304_0506_0708,
            status: 1,
            config_id: 33,
            receipt: [4; 32],
            buf_len: 16,
            chunk_len: 0,
            chain: [5; 32],
        };
        r.state.offset = 77;
        r.buf.len = 9;
        r.proof.copy_from_slice(&[6; 16]);
    }
    let h = header(&b[..SESSION_LEN + 16]).unwrap();
    assert_eq!(h.magic, SESSION_MAGIC);
    assert_eq!(h.authority, [3; 32]);
    assert_eq!(h.expiration_slot, 0x0102_0304_0506_0708);
    assert_eq!((h.status, h.config_id, h.buf_len), (1, 33, 16));
    assert_eq!((h.receipt, h.chain), ([4; 32], [5; 32]));
    assert_eq!(b[STATE_OFFSET + core::mem::offset_of!(VerifierState, offset)], 77);
    assert_eq!(b[BUF_OFFSET], 9);
    assert_eq!(&b[SESSION_LEN..SESSION_LEN + 16], &[6; 16]);
    let sum: u64 = b.iter().map(|&x| x as u64).sum();
    assert!(sum > 0);
    let (h2, st, _) = split(&mut b[..SESSION_LEN + 16]).unwrap();
    assert_eq!((h2.config_id, st.offset), (33, 77));
}
