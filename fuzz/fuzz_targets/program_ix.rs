//! Instruction data and account parsing of the verifier program and the
//! registry: arbitrary instruction data over arbitrary (but well-formed, as
//! the loader guarantees) accounts must never panic.
//!
//! Both processors run natively against fake runtime accounts. Natively,
//! sysvars (`Clock`, `Rent`) return `UnsupportedSysvar`, so the paths stop
//! there; everything before them (tag and data parsing, account, owner,
//! signer, layout, status and chain checks) is covered, including
//! `InitializeBuffered`'s layout and chunk-table checks (before its clock
//! read). `Write`'s table checks come after the clock; the layout helpers they
//! rely on are exercised directly. The verification itself is covered by
//! `verifier_stream`.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use pinocchio::Address;
use stark_protocol::hash::HostSha256;
use starkraft_fuzz::accounts::FakeAccount;
use starkraft_fuzz::state::{
    SESSION_LEN, SESSION_MAGIC, SessionHeader, buffered_chunks, buffered_len, buffered_parts, chunk_range, decode_header, header, regions, split,
    valid_len,
};
use starkraft_fuzz::{instruction::Instruction, processor};

const VERIFIER: [u8; 32] = *starkraft_registry::STARK_PROGRAM_ID.as_array();
const REGISTRY: [u8; 32] = [7; 32];
const SYSTEM: [u8; 32] = [0; 32];

#[derive(Arbitrary, Debug)]
enum Data {
    Empty,
    Short(Vec<u8>),
    /// A session account of `SESSION_LEN + extra` bytes, or (`layout`) the
    /// exact size of the buffered layout given by `buf_len`/`chunk_len`.
    Session {
        extra: u16,
        layout: bool,
        chunk_len: u32,
        /// Chunk-table entries left nonzero (bit `i` for entry `i`).
        pending: u64,
        magic: bool,
        authority: u8,
        expiration: u64,
        status: u8,
        config: u8,
        buf_len: u32,
        chain_zero: bool,
        statement: [u8; 64],
        /// Store the registry migration context for `alg`/`pq_hash` of the
        /// instruction (so registration gets past the context check).
        good_context: bool,
        state_pokes: Vec<(u16, u8)>,
    },
}

#[derive(Arbitrary, Debug)]
struct Acc {
    address: u8,
    owner: u8,
    signer: bool,
    writable: bool,
    lamports: u64,
    data: Data,
}

#[derive(Arbitrary, Debug)]
struct Input {
    registry: bool,
    accounts: Vec<Acc>,
    data: Vec<u8>,
    /// Build well-formed instruction data for this tag instead of `data`.
    shaped: Option<u8>,
    misalign: u8,
}

fn address(i: u8) -> [u8; 32] {
    match i % 6 {
        0 => VERIFIER,
        1 => REGISTRY,
        2 => SYSTEM,
        n => [n; 32],
    }
}

fn build(acc: &Acc, ix: &[u8]) -> FakeAccount {
    let data = match &acc.data {
        Data::Empty => Vec::new(),
        Data::Short(b) => b.iter().copied().take(SESSION_LEN + 64).collect(),
        Data::Session {
            extra,
            layout,
            chunk_len,
            pending,
            magic,
            authority,
            expiration,
            status,
            config,
            buf_len,
            chain_zero,
            statement,
            good_context,
            state_pokes,
        } => {
            // Small buffered layouts (the fuzzer reaches them by `layout`).
            let (blen, clen) = ((*buf_len as usize % 8192) + 1, 256 + (*chunk_len as usize % 1024));
            let size = match buffered_len(blen, clen) {
                Some(n) if *layout => n,
                _ => SESSION_LEN + (*extra as usize % 1024),
            };
            let mut d = vec![0u8; size];
            if *layout && size > SESSION_LEN {
                let n = buffered_chunks(blen, clen).unwrap();
                for i in 0..n.min(64) {
                    if pending >> i & 1 == 1 {
                        let at = SESSION_LEN + blen + 32 * i;
                        d[at..at + 32].fill(0x5a);
                    }
                }
            }
            if *magic {
                d[..8].copy_from_slice(&SESSION_MAGIC);
            }
            d[8..40].copy_from_slice(&address(*authority));
            d[40..48].copy_from_slice(&expiration.to_le_bytes());
            d[48..52].copy_from_slice(&((*status % 4) as u32).to_le_bytes());
            d[52..56].copy_from_slice(&(30 + (*config % 4) as u32).to_le_bytes());
            if *layout && size > SESSION_LEN {
                d[88..92].copy_from_slice(&(blen as u32).to_le_bytes());
                d[92..96].copy_from_slice(&(clen as u32).to_le_bytes());
            } else {
                d[88..92].copy_from_slice(&buf_len.to_le_bytes());
                d[92..96].copy_from_slice(&chunk_len.to_le_bytes());
            }
            if !*chain_zero {
                d[96..128].copy_from_slice(&[0xab; 32]);
            }
            let so = starkraft_fuzz::state::STATE_OFFSET;
            let off = |f: usize| so + f;
            let dig = off(core::mem::offset_of!(stark_verifier::VerifierState, digest));
            d[dig..dig + 64].copy_from_slice(statement);
            if *good_context && ix.len() >= 35 {
                let (x, y) = statement.split_at(32);
                let pk = sha512_compress(x, y);
                let alg = u16::from_le_bytes([ix[1], ix[2]]);
                let ctx = starkraft_registry::migration_context::<HostSha256>(&REGISTRY, &pk, alg, ix[3..35].try_into().unwrap());
                let c = off(core::mem::offset_of!(stark_verifier::VerifierState, context));
                d[c..c + 32].copy_from_slice(&ctx);
            }
            for &(o, v) in state_pokes.iter().take(8) {
                let o = o as usize % d.len();
                d[o] = v;
            }
            d
        }
    };
    FakeAccount::new(address(acc.address), address(acc.owner), acc.lamports, acc.signer, acc.writable, &data)
}

fn sha512_compress(x: &[u8], y: &[u8]) -> [u8; 32] {
    let mut enc: [u8; 32] = y.try_into().unwrap();
    enc[31] |= (x[0] & 1) << 7;
    enc
}

/// Well-formed data for `tag` built from the fuzzer's bytes.
fn shaped(registry: bool, tag: u8, raw: &[u8]) -> Vec<u8> {
    let mut d = raw.to_vec();
    if registry {
        d.resize(35, 0);
        d[0] = 0;
        return d;
    }
    let tag = tag % 8;
    let len = match tag {
        0 => 1 + starkraft_fuzz::instruction::INITIALIZE_LEN,
        1 => (1 + starkraft_fuzz::instruction::WRITE_PREFIX).max(d.len()),
        2 => (1 + starkraft_fuzz::instruction::CHUNK_PREFIX).max(d.len()),
        4 => 33,
        // Whole table entries.
        7 => {
            let p = 1 + starkraft_fuzz::instruction::INITIALIZE_BUFFERED_PREFIX;
            p + d.len().saturating_sub(p) / 32 * 32
        }
        _ => 1,
    };
    d.resize(len, 0);
    d[0] = tag;
    if tag == 1 || tag == 2 {
        d[1..4].fill(0);
    }
    d
}

fuzz_target!(|inp: Input| {
    // Pure parsers.
    for t in 0..=255u8 {
        let _ = Instruction::from_tag(t);
    }
    let _ = starkraft_registry::Entry::from_bytes(&inp.data).map(|e| assert_eq!(e.to_bytes().as_slice(), &inp.data[..]));
    if inp.data.len() >= 2 {
        let _ = starkraft_registry::PqAlg::from_id(u16::from_le_bytes([inp.data[0], inp.data[1]])).map(|a| (a.name(), a.public_key_len()));
    }
    // Session layout views at every alignment.
    {
        let mut mem = vec![0u64; (SESSION_LEN + 1024) / 8 + 1];
        // SAFETY: `mem` is a live, exclusively owned allocation of this many bytes.
        let bytes = unsafe { core::slice::from_raw_parts_mut(mem.as_mut_ptr() as *mut u8, mem.len() * 8) };
        let mis = (inp.misalign % 8) as usize;
        let len = (SESSION_LEN - 8 + inp.data.len() % 1024).min(bytes.len() - mis);
        for (d, s) in bytes[mis..mis + len].iter_mut().zip(inp.data.iter().cycle()) {
            *d = *s;
        }
        let r = regions(&mut bytes[mis..mis + len]).is_some();
        assert_eq!(r, valid_len(len) && mis == 0);
        let _ = split(&mut bytes[mis..mis + len]);
        assert_eq!(header(&bytes[mis..mis + len]).is_some(), valid_len(len));
    }
    // Buffered layout helpers: in bounds, and consistent with each other.
    if inp.data.len() >= 8 {
        let proof_len = u32::from_le_bytes(inp.data[..4].try_into().unwrap()) as usize % (300 * 1024);
        let chunk_len = u32::from_le_bytes(inp.data[4..8].try_into().unwrap()) as usize % 8192;
        match buffered_chunks(proof_len, chunk_len) {
            Some(n) => {
                assert!(valid_len(buffered_len(proof_len, chunk_len).unwrap()));
                let (s, e) = chunk_range(proof_len, chunk_len, n - 1).unwrap();
                assert!(s < e && e == proof_len);
                assert!(chunk_range(proof_len, chunk_len, n).is_none());
                let mut h: SessionHeader = decode_header(&[0u8; 128]).unwrap();
                h.buf_len = proof_len as u32;
                h.chunk_len = chunk_len as u32;
                let mut tail = vec![0u8; proof_len + 32 * n];
                let (p, t) = buffered_parts(&mut tail, &h).unwrap();
                assert_eq!((p.len(), t.len()), (proof_len, 32 * n));
                let mut longer = vec![0u8; proof_len + 32 * n + 1];
                assert!(buffered_parts(&mut longer, &h).is_none());
            }
            None => assert!(buffered_len(proof_len, chunk_len).is_none()),
        }
    }

    let data = match inp.shaped {
        Some(t) => shaped(inp.registry, t, &inp.data),
        None => inp.data.clone(),
    };
    let mut fakes: Vec<FakeAccount> = inp.accounts.iter().take(6).map(|a| build(a, &data)).collect();
    let mut views: Vec<_> = fakes.iter_mut().map(|f| f.view()).collect();
    if inp.registry {
        let _ = starkraft_registry::processor::process(&Address::new_from_array(REGISTRY), &mut views, &data);
    } else {
        let _ = processor::process(&Address::new_from_array(VERIFIER), &mut views, &data);
    }
    drop(views);
    let _ = fakes.iter().map(|f| f.data().len()).sum::<usize>();
});
