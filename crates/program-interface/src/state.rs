//! Session account layout:
//!
//! ```text
//! [ SessionHeader (128 bytes) | VerifierState | ItemBuffer | proof buffer | chunk table ]
//! ```
//!
//! A session created with extra space after `SESSION_LEN` is a *buffered*
//! session (`InitializeBuffered`): a proof buffer of `proof_len` bytes and a
//! table of one 32-byte `chunk_hash` per `chunk_len`-byte chunk. `Write`
//! fills chunk `i` (any order) if it matches entry `i`, then zeroes the
//! entry; `VerifyBuffered` verifies once every entry is zero. Otherwise the
//! proof is streamed with `Verify`.
//!
//! The account is owned by this program; only this program can write it, so
//! its contents are trusted continuation state. The header is the
//! verification receipt once `status == VERIFIED`.

use stark_verifier::{ItemBuffer, VerifierState};

pub const SESSION_MAGIC: [u8; 8] = *b"SRKSESS1";

/// Longest session lifetime accepted by `Initialize` (about 9 days at 400 ms
/// slots), so rent cannot be locked indefinitely.
pub const MAX_TTL_SLOTS: u64 = 2_000_000;

pub const STATUS_VERIFYING: u32 = 0;
pub const STATUS_VERIFIED: u32 = 1;
pub const STATUS_CONSUMED: u32 = 2;

/// The status a session moves to from `status`: verifying → verified
/// (`Finalize`, the last `VerifyBuffered`) → consumed (`Consume`). Every
/// status change of an initialized session goes through this; there is no
/// other (`Close` zeroes the account).
pub const fn next_status(status: u32) -> Option<u32> {
    match status {
        STATUS_VERIFYING => Some(STATUS_VERIFIED),
        STATUS_VERIFIED => Some(STATUS_CONSUMED),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct SessionHeader {
    pub magic: [u8; 8],
    /// Refund address of the session's rent and the only party that may
    /// `Consume`. It signs nothing while the proof is submitted.
    pub authority: [u8; 32],
    /// After this slot the session can no longer be advanced and anyone may
    /// close it (refunding the authority).
    pub expiration_slot: u64,
    pub status: u32,
    pub config_id: u32,
    /// `SHA-256("starkraft/receipt/v2" || config_id || digest || context)`.
    pub receipt: [u8; 32],
    /// Length of the proof buffer (buffered sessions; zero when streaming).
    pub buf_len: u32,
    /// Chunk length of the buffered proof (the last chunk may be shorter;
    /// zero when streaming).
    pub chunk_len: u32,
    /// Streaming sessions: hash-chain commitment to the remaining proof
    /// chunks: the next chunk `c` is accepted only with the following link
    /// `n` such that `chain_link(n, c) == chain`; then `chain = n`. Zero once
    /// every committed chunk has been accepted. Set by `Initialize`. Zero for
    /// buffered sessions (their commitment is the chunk table).
    pub chain: [u8; 32],
}

pub const HEADER_LEN: usize = core::mem::size_of::<SessionHeader>();
pub const STATE_OFFSET: usize = HEADER_LEN;
pub const BUF_OFFSET: usize = STATE_OFFSET + VerifierState::SIZE;
pub const SESSION_LEN: usize = BUF_OFFSET + ItemBuffer::SIZE;

const _: () = assert!(HEADER_LEN == 128 && HEADER_LEN % 8 == 0);

/// Largest proof buffer accepted (bytes).
pub const MAX_PROOF_BUFFER: usize = 256 * 1024;

/// Most chunks a buffered session may have (the table travels in the
/// `InitializeBuffered` transaction).
pub const MAX_CHUNKS: usize = 96;

/// Smallest chunk length of a buffered session.
pub const MIN_CHUNK_LEN: usize = 256;

/// Number of chunks of a buffered proof of `proof_len` bytes cut every
/// `chunk_len` bytes, when the layout is acceptable (non-empty proof of at
/// most [`MAX_PROOF_BUFFER`] bytes, `chunk_len >= MIN_CHUNK_LEN`, at most
/// [`MAX_CHUNKS`] chunks).
pub const fn buffered_chunks(proof_len: usize, chunk_len: usize) -> Option<usize> {
    if proof_len == 0 || proof_len > MAX_PROOF_BUFFER || chunk_len < MIN_CHUNK_LEN {
        return None;
    }
    let n = proof_len.div_ceil(chunk_len);
    if n > MAX_CHUNKS { None } else { Some(n) }
}

/// Account size of a buffered session.
pub const fn buffered_len(proof_len: usize, chunk_len: usize) -> Option<usize> {
    match buffered_chunks(proof_len, chunk_len) {
        Some(n) => Some(SESSION_LEN + proof_len + 32 * n),
        None => None,
    }
}

/// Byte range of chunk `index` in the proof buffer.
pub const fn chunk_range(proof_len: usize, chunk_len: usize, index: usize) -> Option<(usize, usize)> {
    match buffered_chunks(proof_len, chunk_len) {
        Some(n) if index < n => {
            let start = index * chunk_len;
            let end = if start + chunk_len < proof_len { start + chunk_len } else { proof_len };
            Some((start, end))
        }
        _ => None,
    }
}

/// Splits the region after `SESSION_LEN` of a buffered session into its
/// proof buffer and chunk table, as recorded in the header; `None` unless the
/// region has exactly the size the header implies.
pub fn buffered_parts<'a>(tail: &'a mut [u8], h: &SessionHeader) -> Option<(&'a mut [u8], &'a mut [u8])> {
    let (proof_len, chunk_len) = (h.buf_len as usize, h.chunk_len as usize);
    let n = buffered_chunks(proof_len, chunk_len)?;
    if tail.len() != proof_len + 32 * n {
        return None;
    }
    Some(tail.split_at_mut(proof_len))
}
const _: () = assert!(VerifierState::SIZE % 4 == 0);

/// Typed regions of a session account.
pub struct Regions<'a> {
    pub header: &'a mut SessionHeader,
    pub state: &'a mut VerifierState,
    pub buf: &'a mut ItemBuffer,
    /// Proof buffer and chunk table (empty for streaming sessions; see
    /// [`buffered_parts`]).
    pub proof: &'a mut [u8],
}

/// Whether `len` is a valid session account size.
pub const fn valid_len(len: usize) -> bool {
    len >= SESSION_LEN && len - SESSION_LEN <= MAX_PROOF_BUFFER + 32 * MAX_CHUNKS
}

/// Splits the account data into its typed regions.
pub fn regions(data: &mut [u8]) -> Option<Regions<'_>> {
    if !valid_len(data.len()) || (data.as_ptr() as usize) % 8 != 0 {
        return None;
    }
    let (h, rest) = data.split_at_mut(HEADER_LEN);
    let (s, rest) = rest.split_at_mut(VerifierState::SIZE);
    let (b, proof) = rest.split_at_mut(ItemBuffer::SIZE);
    // SAFETY: lengths and alignment checked; all fields are plain integers/bytes.
    let header = unsafe { &mut *(h.as_mut_ptr() as *mut SessionHeader) };
    Some(Regions { header, state: VerifierState::from_bytes_mut(s)?, buf: ItemBuffer::from_bytes_mut(b)?, proof })
}

/// Splits the account data into header, state and item buffer.
pub fn split(data: &mut [u8]) -> Option<(&mut SessionHeader, &mut VerifierState, &mut ItemBuffer)> {
    let r = regions(data)?;
    Some((r.header, r.state, r.buf))
}

/// Read-only view of the header (for consumers of receipts).
pub fn header(data: &[u8]) -> Option<SessionHeader> {
    if !valid_len(data.len()) {
        return None;
    }
    decode_header(data)
}

/// Decodes a header from the first [`HEADER_LEN`] bytes of `data` (`None` if
/// shorter); [`header`] additionally checks the account size.
pub fn decode_header(data: &[u8]) -> Option<SessionHeader> {
    if data.len() < HEADER_LEN {
        return None;
    }
    let mut h = SessionHeader {
        magic: [0; 8],
        authority: [0; 32],
        expiration_slot: 0,
        status: 0,
        config_id: 0,
        receipt: [0; 32],
        buf_len: 0,
        chunk_len: 0,
        chain: [0; 32],
    };
    h.magic.copy_from_slice(&data[0..8]);
    h.authority.copy_from_slice(&data[8..40]);
    h.expiration_slot = u64::from_le_bytes(data[40..48].try_into().ok()?);
    h.status = u32::from_le_bytes(data[48..52].try_into().ok()?);
    h.config_id = u32::from_le_bytes(data[52..56].try_into().ok()?);
    h.receipt.copy_from_slice(&data[56..88]);
    h.buf_len = u32::from_le_bytes(data[88..92].try_into().ok()?);
    h.chunk_len = u32::from_le_bytes(data[92..96].try_into().ok()?);
    h.chain.copy_from_slice(&data[96..128]);
    Some(h)
}

/// The proof bytes `start..end` a `VerifyBuffered` call verifies: from the
/// state's offset `start` up to the first cut after it, or to the end of a
/// buffer of `len` bytes. `None` when nothing is left.
pub fn buffered_window(start: usize, cuts: &[usize], len: usize) -> Option<(usize, usize)> {
    let end = cuts.iter().copied().find(|&c| c > start).unwrap_or(len).min(len);
    if start >= end { None } else { Some((start, end)) }
}

/// The receipt hash binding the verified statement.
pub fn receipt_hash<H: stark_protocol::hash::Hash256>(config_id: u16, digest: &[u8; 64], context: &[u8; 32]) -> [u8; 32] {
    H::hashv(&[b"starkraft/receipt/v2", &config_id.to_le_bytes(), digest, context])
}

/// One link of the proof-chunk hash chain: `SHA-256(domain || next || chunk)`.
pub fn chain_link<H: stark_protocol::hash::Hash256>(next: &[u8; 32], chunk: &[u8]) -> [u8; 32] {
    H::hashv(&[b"starkraft/chunk/v1", next, chunk])
}

/// Commitment to one chunk of a buffered proof: `SHA-256(domain || chunk)`
/// (the table position binds the offset). Never zero in practice; a zero
/// entry means "written".
pub fn chunk_hash<H: stark_protocol::hash::Hash256>(chunk: &[u8]) -> [u8; 32] {
    H::hashv(&[b"starkraft/chunk/v2", chunk])
}

#[cfg(feature = "alloc")]
/// The chunk table of a buffered proof cut every `chunk_len` bytes.
pub fn chunk_hashes<H: stark_protocol::hash::Hash256>(proof: &[u8], chunk_len: usize) -> alloc::vec::Vec<[u8; 32]> {
    proof.chunks(chunk_len).map(chunk_hash::<H>).collect()
}

#[cfg(feature = "alloc")]
/// The chain over `proof` split at `bounds` (chunk `i` is
/// `proof[bounds[i]..bounds[i + 1]]`, `bounds` starts at 0 and ends at the
/// length): `links[i]` commits to chunks `i..`, `links[n] = 0`.
pub fn chain_links<H: stark_protocol::hash::Hash256>(proof: &[u8], bounds: &[usize]) -> alloc::vec::Vec<[u8; 32]> {
    let n = bounds.len() - 1;
    let mut links = alloc::vec![[0u8; 32]; n + 1];
    for i in (0..n).rev() {
        links[i] = chain_link::<H>(&links[i + 1], &proof[bounds[i]..bounds[i + 1]]);
    }
    links
}

/// Bounded model checking (`scripts/kani.sh`).
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The session status only moves verifying → verified → consumed.
    #[kani::proof]
    fn status_only_moves_forward() {
        let s: u32 = kani::any();
        match next_status(s) {
            Some(t) => {
                assert!((s == STATUS_VERIFYING && t == STATUS_VERIFIED) || (s == STATUS_VERIFIED && t == STATUS_CONSUMED))
            }
            None => assert!(s != STATUS_VERIFYING && s != STATUS_VERIFIED),
        }
        assert!(next_status(STATUS_CONSUMED).is_none(), "consumed is terminal");
    }

    /// Header decoding never panics and reads exactly the documented
    /// offsets, for every byte string up to `HEADER_LEN + 8` bytes; the
    /// account-size check is total.
    #[kani::proof]
    fn header_decode_is_total() {
        let buf: [u8; HEADER_LEN + 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= buf.len());
        let data = &buf[..len];
        assert!(header(data).is_none(), "shorter than a session");
        match decode_header(data) {
            Some(h) => {
                assert!(len >= HEADER_LEN);
                assert!(h.magic[..] == data[0..8] && h.authority[..] == data[8..40]);
                assert!(h.expiration_slot.to_le_bytes()[..] == data[40..48]);
                assert!(h.status.to_le_bytes()[..] == data[48..52]);
                assert!(h.config_id.to_le_bytes()[..] == data[52..56]);
                assert!(h.receipt[..] == data[56..88]);
                assert!(h.buf_len.to_le_bytes()[..] == data[88..92]);
                assert!(h.chunk_len.to_le_bytes()[..] == data[92..96]);
                assert!(h.chain[..] == data[96..128]);
            }
            None => assert!(len < HEADER_LEN),
        }
        let any_len: usize = kani::any();
        assert_eq!(valid_len(any_len), any_len >= SESSION_LEN && any_len - SESSION_LEN <= MAX_PROOF_BUFFER + 32 * MAX_CHUNKS);
    }

    /// Chunk ranges tile the proof buffer exactly, in bounds, for every
    /// proof length and index and the boundary chunk lengths (below the
    /// minimum, the minimum, the solver's v1 size, a power of two, the
    /// largest buffer and beyond). Division by a symbolic 64-bit chunk
    /// length does not finish in the solver; `helpers.rs` sweeps the rest.
    #[kani::proof]
    fn chunk_ranges_in_bounds() {
        let (proof_len, index): (usize, usize) = (kani::any(), kani::any());
        let chunk_len = match kani::any::<u8>() % 7 {
            0 => MIN_CHUNK_LEN - 1,
            1 => MIN_CHUNK_LEN,
            2 => 3872,
            3 => 4096,
            4 => MAX_PROOF_BUFFER.div_ceil(MAX_CHUNKS),
            5 => MAX_PROOF_BUFFER,
            _ => MAX_PROOF_BUFFER + 1,
        };
        match chunk_range(proof_len, chunk_len, index) {
            Some((s, e)) => {
                let n = buffered_chunks(proof_len, chunk_len).unwrap();
                assert!(index < n && s == index * chunk_len && s < e && e <= proof_len);
                assert!(e - s == chunk_len || (index + 1 == n && e == proof_len));
            }
            None => assert!(buffered_chunks(proof_len, chunk_len).map_or(true, |n| index >= n)),
        }
    }

    /// `VerifyBuffered`'s window is a non-empty in-bounds range starting at
    /// the state's offset whenever the offset is inside the buffer, for any
    /// offset, buffer length and (up to three) cuts.
    #[kani::proof]
    #[kani::unwind(4)]
    fn buffered_window_in_bounds() {
        let cuts: [usize; 3] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= cuts.len());
        let (start, len): (usize, usize) = (kani::any(), kani::any());
        match buffered_window(start, &cuts[..n], len) {
            Some((s, e)) => assert!(s == start && s < e && e <= len),
            None => assert!(start >= len),
        }
    }
}
