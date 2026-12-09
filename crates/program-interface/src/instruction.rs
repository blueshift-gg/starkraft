//! Instruction encoding (first byte is the discriminator; integers LE).
//!
//! | tag | instruction | data                                                     | accounts                          |
//! |-----|-------------|----------------------------------------------------------|-----------------------------------|
//! | 0   | Initialize  | config_id u16, expiration_slot u64, digest [64], ctx [32], chain [32] | session (w, s), authority |
//! | 2   | Verify      | 3 zero bytes, offset u32, next link [32], proof bytes (payload 8-aligned) | session (w) |
//! | 3   | Finalize    | —                                                        | session (w)                       |
//! | 4   | Consume     | expected context [32]                                    | session (w), authority (s)        |
//! | 5   | Close       | —                                                        | session (w), recipient = authority (w) |
//! | 7   | InitializeBuffered | config_id u16, expiration_slot u64, digest [64], ctx [32], chunk_len u32, proof_len u32, chunk hashes [n][32] | session (w, s), authority |
//! | 1   | Write       | 3 zero bytes, index u32, proof bytes                     | session (w)                       |
//! | 6   | VerifyBuffered | —                                                     | session (w)                       |
//!
//! `Write` and `Verify` need no signature: `Initialize` commits to the proof
//! chunks with a hash chain (see `state::chain_link`) and
//! `InitializeBuffered` with a table of chunk hashes (`state::chunk_hash`),
//! so only the committed bytes are accepted, from anyone. The authority is
//! the rent refund address and the only party that may `Consume`; it never
//! needs to sign while the proof is submitted. `Close` is allowed after
//! expiry or once the session is consumed.
//!
//! Buffered sessions (created by `InitializeBuffered`, account larger than
//! `SESSION_LEN`) receive the proof with `Write`, chunk `i` at
//! `i * chunk_len`, in any order and each exactly once, and verify and
//! finalize it with `VerifyBuffered`, which is resumable: each call verifies
//! up to the configuration's next cut (one for preimage proofs, config 34, so
//! they take two calls; three for key proofs, config 33, so they take four
//! calls); `Verify` is rejected for them.
//! Streaming sessions use `Initialize`/`Verify`/`Finalize`;
//! `Write`/`VerifyBuffered` are rejected for them.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instruction {
    Initialize = 0,
    Write = 1,
    Verify = 2,
    Finalize = 3,
    Consume = 4,
    Close = 5,
    VerifyBuffered = 6,
    InitializeBuffered = 7,
}

impl Instruction {
    pub fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            0 => Self::Initialize,
            1 => Self::Write,
            2 => Self::Verify,
            3 => Self::Finalize,
            4 => Self::Consume,
            5 => Self::Close,
            6 => Self::VerifyBuffered,
            7 => Self::InitializeBuffered,
            _ => return None,
        })
    }
}

/// config_id u16, expiration_slot u64, digest [64], context [32], chain [32].
pub const INITIALIZE_LEN: usize = 2 + 8 + 64 + 32 + 32;

/// `Verify` data after the tag: 3 zero bytes, offset u32, next link.
pub const CHUNK_PREFIX: usize = 3 + 4 + 32;

/// `Write` data after the tag: 3 zero bytes, chunk index u32.
pub const WRITE_PREFIX: usize = 3 + 4;

/// `InitializeBuffered` data after the tag, before the chunk hashes:
/// config_id u16, expiration_slot u64, digest [64], context [32],
/// chunk_len u32, proof_len u32.
pub const INITIALIZE_BUFFERED_PREFIX: usize = 2 + 8 + 64 + 32 + 4 + 4;

/// `Initialize` data after the tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitializeArgs<'a> {
    pub config_id: u16,
    pub expiration_slot: u64,
    pub digest: &'a [u8; 64],
    pub context: &'a [u8; 32],
    pub chain: &'a [u8; 32],
}

/// Parses `Initialize` data after the tag; `None` unless it has exactly
/// [`INITIALIZE_LEN`] bytes.
pub fn parse_initialize(data: &[u8]) -> Option<InitializeArgs<'_>> {
    if data.len() != INITIALIZE_LEN {
        return None;
    }
    Some(InitializeArgs {
        config_id: u16::from_le_bytes([data[0], data[1]]),
        expiration_slot: u64::from_le_bytes(data[2..10].try_into().ok()?),
        digest: data[10..74].try_into().ok()?,
        context: data[74..106].try_into().ok()?,
        chain: data[106..138].try_into().ok()?,
    })
}

/// `InitializeBuffered` data after the tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitializeBufferedArgs<'a> {
    pub config_id: u16,
    pub expiration_slot: u64,
    pub digest: &'a [u8; 64],
    pub context: &'a [u8; 32],
    pub chunk_len: u32,
    pub proof_len: u32,
    /// `chunk_hash` of each chunk, 32 bytes each (length a multiple of 32).
    pub hashes: &'a [u8],
}

/// Parses `InitializeBuffered` data after the tag; `None` if shorter than
/// [`INITIALIZE_BUFFERED_PREFIX`] or if the hashes are not whole 32-byte
/// entries. The number of hashes is checked against the chunk count by the
/// program (`state::buffered_chunks`).
pub fn parse_initialize_buffered(data: &[u8]) -> Option<InitializeBufferedArgs<'_>> {
    if data.len() < INITIALIZE_BUFFERED_PREFIX || (data.len() - INITIALIZE_BUFFERED_PREFIX) % 32 != 0 {
        return None;
    }
    Some(InitializeBufferedArgs {
        config_id: u16::from_le_bytes([data[0], data[1]]),
        expiration_slot: u64::from_le_bytes(data[2..10].try_into().ok()?),
        digest: data[10..74].try_into().ok()?,
        context: data[74..106].try_into().ok()?,
        chunk_len: u32::from_le_bytes(data[106..110].try_into().ok()?),
        proof_len: u32::from_le_bytes(data[110..114].try_into().ok()?),
        hashes: &data[INITIALIZE_BUFFERED_PREFIX..],
    })
}

/// Parses `Write` data after the tag: `[0, 0, 0][index u32][bytes]`.
pub fn parse_write(data: &[u8]) -> Option<(u32, &[u8])> {
    if data.len() < WRITE_PREFIX || data[..3] != [0, 0, 0] {
        return None;
    }
    Some((u32::from_le_bytes([data[3], data[4], data[5], data[6]]), &data[WRITE_PREFIX..]))
}

/// Parses `Verify` data after the tag:
/// `[0, 0, 0][offset u32][next [32]][bytes]`.
pub fn parse_chunk(data: &[u8]) -> Option<(u32, &[u8; 32], &[u8])> {
    if data.len() < CHUNK_PREFIX || data[..3] != [0, 0, 0] {
        return None;
    }
    let offset = u32::from_le_bytes([data[3], data[4], data[5], data[6]]);
    let next: &[u8; 32] = data[7..39].try_into().ok()?;
    Some((offset, next, &data[CHUNK_PREFIX..]))
}

#[cfg(feature = "alloc")]
/// `Initialize` instruction data (with the tag).
pub fn initialize_data(config_id: u16, expiration_slot: u64, digest: &[u8; 64], context: &[u8; 32], chain: &[u8; 32]) -> alloc::vec::Vec<u8> {
    let mut d = alloc::vec![Instruction::Initialize as u8];
    d.extend_from_slice(&config_id.to_le_bytes());
    d.extend_from_slice(&expiration_slot.to_le_bytes());
    d.extend_from_slice(digest);
    d.extend_from_slice(context);
    d.extend_from_slice(chain);
    d
}

#[cfg(feature = "alloc")]
/// `InitializeBuffered` instruction data (with the tag); `hashes[i]` is
/// `state::chunk_hash` of chunk `i`.
pub fn initialize_buffered_data(
    config_id: u16,
    expiration_slot: u64,
    digest: &[u8; 64],
    context: &[u8; 32],
    chunk_len: u32,
    proof_len: u32,
    hashes: &[[u8; 32]],
) -> alloc::vec::Vec<u8> {
    let mut d = alloc::vec![Instruction::InitializeBuffered as u8];
    d.extend_from_slice(&config_id.to_le_bytes());
    d.extend_from_slice(&expiration_slot.to_le_bytes());
    d.extend_from_slice(digest);
    d.extend_from_slice(context);
    d.extend_from_slice(&chunk_len.to_le_bytes());
    d.extend_from_slice(&proof_len.to_le_bytes());
    for h in hashes {
        d.extend_from_slice(h);
    }
    d
}

#[cfg(feature = "alloc")]
/// `Write` instruction data (with the tag): chunk `index` of a buffered
/// session.
pub fn write_data(index: u32, bytes: &[u8]) -> alloc::vec::Vec<u8> {
    let mut d = alloc::vec![Instruction::Write as u8, 0, 0, 0];
    d.extend_from_slice(&index.to_le_bytes());
    d.extend_from_slice(bytes);
    d
}

#[cfg(feature = "alloc")]
/// `Verify` instruction data (with the tag).
pub fn chunk_data(offset: u32, next: &[u8; 32], bytes: &[u8]) -> alloc::vec::Vec<u8> {
    let mut d = alloc::vec![Instruction::Verify as u8, 0, 0, 0];
    d.extend_from_slice(&offset.to_le_bytes());
    d.extend_from_slice(next);
    d.extend_from_slice(bytes);
    d
}

/// Bounded model checking (`scripts/kani.sh`): instruction-data parsing never
/// panics and decodes exactly the documented layout, for every byte string
/// up to a little beyond the parsed prefix.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// A symbolic byte string of any length `<= N`.
    fn any_prefix<const N: usize>(buf: &[u8; N]) -> &[u8] {
        let len: usize = kani::any();
        kani::assume(len <= N);
        &buf[..len]
    }

    #[kani::proof]
    fn tags_roundtrip() {
        let t: u8 = kani::any();
        match Instruction::from_tag(t) {
            Some(ix) => assert_eq!(ix as u8, t),
            None => assert!(t > Instruction::InitializeBuffered as u8),
        }
    }

    #[kani::proof]
    fn parse_chunk_is_total() {
        let buf: [u8; CHUNK_PREFIX + 8] = kani::any();
        let data = any_prefix(&buf);
        match parse_chunk(data) {
            Some((offset, next, bytes)) => {
                assert!(data.len() >= CHUNK_PREFIX && data[..3] == [0, 0, 0]);
                assert_eq!(offset.to_le_bytes(), [data[3], data[4], data[5], data[6]]);
                assert!(next[..] == data[7..39]);
                assert_eq!(bytes.len(), data.len() - CHUNK_PREFIX);
            }
            None => assert!(data.len() < CHUNK_PREFIX || data[..3] != [0, 0, 0]),
        }
    }

    #[kani::proof]
    fn parse_write_is_total() {
        let buf: [u8; WRITE_PREFIX + 8] = kani::any();
        let data = any_prefix(&buf);
        match parse_write(data) {
            Some((index, bytes)) => {
                assert!(data.len() >= WRITE_PREFIX && data[..3] == [0, 0, 0]);
                assert_eq!(index.to_le_bytes(), [data[3], data[4], data[5], data[6]]);
                assert_eq!(bytes.len(), data.len() - WRITE_PREFIX);
            }
            None => assert!(data.len() < WRITE_PREFIX || data[..3] != [0, 0, 0]),
        }
    }

    #[kani::proof]
    fn parse_initialize_buffered_is_total() {
        let buf: [u8; INITIALIZE_BUFFERED_PREFIX + 40] = kani::any();
        let data = any_prefix(&buf);
        match parse_initialize_buffered(data) {
            Some(a) => {
                assert!(data.len() >= INITIALIZE_BUFFERED_PREFIX);
                assert!(a.digest[..] == data[10..74] && a.context[..] == data[74..106]);
                assert!(a.chunk_len.to_le_bytes()[..] == data[106..110]);
                assert!(a.proof_len.to_le_bytes()[..] == data[110..114]);
                assert_eq!(a.hashes.len() % 32, 0);
                assert_eq!(a.hashes.len(), data.len() - INITIALIZE_BUFFERED_PREFIX);
            }
            None => assert!(data.len() < INITIALIZE_BUFFERED_PREFIX || (data.len() - INITIALIZE_BUFFERED_PREFIX) % 32 != 0),
        }
    }

    #[kani::proof]
    fn parse_initialize_is_total() {
        let buf: [u8; INITIALIZE_LEN + 4] = kani::any();
        let data = any_prefix(&buf);
        match parse_initialize(data) {
            Some(a) => {
                assert_eq!(data.len(), INITIALIZE_LEN);
                assert_eq!(a.config_id.to_le_bytes(), [data[0], data[1]]);
                assert!(a.expiration_slot.to_le_bytes()[..] == data[2..10]);
                assert!(a.digest[..] == data[10..74]);
                assert!(a.context[..] == data[74..106]);
                assert!(a.chain[..] == data[106..138]);
            }
            None => assert_ne!(data.len(), INITIALIZE_LEN),
        }
    }
}
