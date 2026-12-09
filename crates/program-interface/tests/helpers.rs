//! The program's pure helpers (instruction parsing, header decoding, status
//! transitions, buffered windows, receipt and chain hashes) against their
//! documented encodings. The program uses exactly these, so host tests here
//! cover the on-chain decision logic without an sBPF build.

use stark_protocol::hash::{Hash256, HostSha256};
use starkraft_verifier_interface::instruction::{CHUNK_PREFIX, INITIALIZE_LEN, Instruction, parse_chunk, parse_initialize};
use starkraft_verifier_interface::state::{
    HEADER_LEN, STATUS_CONSUMED, STATUS_VERIFIED, STATUS_VERIFYING, buffered_window, chain_link, decode_header, next_status, receipt_hash,
};

#[test]
fn instruction_tags() {
    let all = [
        Instruction::Initialize,
        Instruction::Write,
        Instruction::Verify,
        Instruction::Finalize,
        Instruction::Consume,
        Instruction::Close,
        Instruction::VerifyBuffered,
        Instruction::InitializeBuffered,
    ];
    for (t, i) in all.into_iter().enumerate() {
        assert_eq!(Instruction::from_tag(t as u8), Some(i));
        assert_eq!(i as u8, t as u8);
    }
    for t in 8..=255u8 {
        assert_eq!(Instruction::from_tag(t), None);
    }
}

#[test]
fn initialize_layout() {
    assert_eq!(INITIALIZE_LEN, 138);
    let d: Vec<u8> = (0..INITIALIZE_LEN as u32).map(|i| (i * 7 + 1) as u8).collect();
    let a = parse_initialize(&d).unwrap();
    assert_eq!(a.config_id, u16::from_le_bytes([d[0], d[1]]));
    assert_eq!(a.expiration_slot, u64::from_le_bytes(d[2..10].try_into().unwrap()));
    assert_eq!(&a.digest[..], &d[10..74]);
    assert_eq!(&a.context[..], &d[74..106]);
    assert_eq!(&a.chain[..], &d[106..138]);
    assert_eq!(parse_initialize(&d[..INITIALIZE_LEN - 1]), None);
    let mut long = d.clone();
    long.push(0);
    assert_eq!(parse_initialize(&long), None);
    assert_eq!(parse_initialize(&[]), None);
    // The helper used by clients produces what the program parses.
    let data = starkraft_verifier_interface::instruction::initialize_data(a.config_id, a.expiration_slot, a.digest, a.context, a.chain);
    assert_eq!((data[0], &data[1..]), (Instruction::Initialize as u8, &d[..]));
}

#[test]
fn chunk_layout() {
    assert_eq!(CHUNK_PREFIX, 39);
    let next = [9u8; 32];
    let d = starkraft_verifier_interface::instruction::chunk_data(0x0403_0201, &next, &[5, 6, 7]);
    assert_eq!(d[0], Instruction::Verify as u8);
    assert_eq!(parse_chunk(&d[1..]), Some((0x0403_0201, &next, &[5u8, 6, 7][..])));
    let d = starkraft_verifier_interface::instruction::chunk_data(7, &next, &[]);
    // An empty payload parses; one byte short of the prefix does not.
    assert_eq!(parse_chunk(&d[1..]), Some((7, &next, &[][..])));
    assert_eq!(parse_chunk(&d[1..CHUNK_PREFIX]), None);
    // The three reserved bytes must be zero.
    for i in 1..4 {
        let mut bad = d.clone();
        bad[i] = 1;
        assert_eq!(parse_chunk(&bad[1..]), None, "reserved byte {i}");
    }
}

#[test]
fn write_layout() {
    use starkraft_verifier_interface::instruction::{WRITE_PREFIX, parse_write, write_data};
    assert_eq!(WRITE_PREFIX, 7);
    let d = write_data(0x0403_0201, &[5, 6, 7]);
    assert_eq!(d[0], Instruction::Write as u8);
    // The payload starts 8-aligned in the instruction data.
    assert_eq!(d.len(), 8 + 3);
    assert_eq!(parse_write(&d[1..]), Some((0x0403_0201, &[5u8, 6, 7][..])));
    assert_eq!(parse_write(&d[1..WRITE_PREFIX]), None);
    for i in 1..4 {
        let mut bad = d.clone();
        bad[i] = 1;
        assert_eq!(parse_write(&bad[1..]), None, "reserved byte {i}");
    }
}

#[test]
fn initialize_buffered_layout() {
    use starkraft_verifier_interface::instruction::{INITIALIZE_BUFFERED_PREFIX, initialize_buffered_data, parse_initialize_buffered};
    let hashes = [[1u8; 32], [2u8; 32]];
    let d = initialize_buffered_data(33, 0x0102_0304_0506_0708, &[7; 64], &[8; 32], 3864, 5000, &hashes);
    assert_eq!(d[0], Instruction::InitializeBuffered as u8);
    assert_eq!(d.len(), 1 + INITIALIZE_BUFFERED_PREFIX + 64);
    let a = parse_initialize_buffered(&d[1..]).unwrap();
    assert_eq!((a.config_id, a.expiration_slot, a.chunk_len, a.proof_len), (33, 0x0102_0304_0506_0708, 3864, 5000));
    assert_eq!((a.digest, a.context), (&[7; 64], &[8; 32]));
    assert_eq!(a.hashes, hashes.as_flattened());
    // Hashes must be whole entries.
    assert!(parse_initialize_buffered(&d[1..d.len() - 1]).is_none());
    assert!(parse_initialize_buffered(&d[1..INITIALIZE_BUFFERED_PREFIX]).is_none());
    assert_eq!(parse_initialize_buffered(&d[1..=INITIALIZE_BUFFERED_PREFIX]).unwrap().hashes, &[] as &[u8]);
}

/// Chunk ranges tile the proof exactly for every chunk length from below the
/// minimum to beyond the v1 size and boundary proof lengths (the Kani
/// harness covers every proof length for the boundary chunk lengths).
#[test]
fn chunk_ranges_tile_the_proof() {
    use starkraft_verifier_interface::state::{MAX_CHUNKS, MAX_PROOF_BUFFER, MIN_CHUNK_LEN, buffered_chunks, chunk_range};
    for chunk in (MIN_CHUNK_LEN - 2..=4200).chain([8192, MAX_PROOF_BUFFER.div_ceil(MAX_CHUNKS), MAX_PROOF_BUFFER, MAX_PROOF_BUFFER + 1]) {
        for len in [0, 1, chunk - 1, chunk, chunk + 1, 3 * chunk, 110_000, MAX_CHUNKS * chunk, MAX_CHUNKS * chunk + 1, MAX_PROOF_BUFFER, MAX_PROOF_BUFFER + 1] {
            let Some(n) = buffered_chunks(len, chunk) else {
                assert!(len == 0 || len > MAX_PROOF_BUFFER || chunk < MIN_CHUNK_LEN || len.div_ceil(chunk) > MAX_CHUNKS);
                assert_eq!(chunk_range(len, chunk, 0), None);
                continue;
            };
            let mut at = 0;
            for i in 0..n {
                let (s, e) = chunk_range(len, chunk, i).unwrap();
                assert!(s == at && s < e && e <= len && (e - s == chunk || i + 1 == n), "{len} {chunk} {i}");
                at = e;
            }
            assert_eq!(at, len);
            assert_eq!(chunk_range(len, chunk, n), None);
        }
    }
}

#[test]
fn buffered_layouts() {
    use starkraft_verifier_interface::state::{MAX_CHUNKS, MAX_PROOF_BUFFER, MIN_CHUNK_LEN, SESSION_LEN, buffered_chunks, buffered_len, chunk_range, valid_len};
    assert_eq!(buffered_chunks(110_000, 3864), Some(29));
    assert_eq!(buffered_len(110_000, 3864), Some(SESSION_LEN + 110_000 + 29 * 32));
    assert_eq!(chunk_range(110_000, 3864, 0), Some((0, 3864)));
    assert_eq!(chunk_range(110_000, 3864, 28), Some((28 * 3864, 110_000)));
    assert_eq!(chunk_range(110_000, 3864, 29), None);
    assert_eq!(chunk_range(3864 * 2, 3864, 1), Some((3864, 3864 * 2)));
    assert_eq!(buffered_chunks(0, 3864), None);
    assert_eq!(buffered_chunks(1000, MIN_CHUNK_LEN - 1), None);
    assert_eq!(buffered_chunks(MAX_PROOF_BUFFER + 1, 4096), None);
    assert_eq!(buffered_chunks(MIN_CHUNK_LEN * MAX_CHUNKS, MIN_CHUNK_LEN), Some(MAX_CHUNKS));
    assert_eq!(buffered_chunks(MIN_CHUNK_LEN * MAX_CHUNKS + 1, MIN_CHUNK_LEN), None);
    // Every acceptable layout is a valid session size.
    assert!(valid_len(buffered_len(MAX_PROOF_BUFFER, MAX_PROOF_BUFFER.div_ceil(MAX_CHUNKS)).unwrap()));
}

#[test]
fn header_decoding() {
    let mut b = [0u8; HEADER_LEN];
    for (i, x) in b.iter_mut().enumerate() {
        *x = i as u8;
    }
    let h = decode_header(&b).unwrap();
    assert_eq!(&h.magic[..], &b[0..8]);
    assert_eq!(&h.authority[..], &b[8..40]);
    assert_eq!(h.expiration_slot, u64::from_le_bytes(b[40..48].try_into().unwrap()));
    assert_eq!(h.status, u32::from_le_bytes(b[48..52].try_into().unwrap()));
    assert_eq!(h.config_id, u32::from_le_bytes(b[52..56].try_into().unwrap()));
    assert_eq!(&h.receipt[..], &b[56..88]);
    assert_eq!(h.buf_len, u32::from_le_bytes(b[88..92].try_into().unwrap()));
    assert_eq!(h.chunk_len, u32::from_le_bytes(b[92..96].try_into().unwrap()));
    assert_eq!(&h.chain[..], &b[96..128]);
    assert!(decode_header(&b[..HEADER_LEN - 1]).is_none());
    assert!(decode_header(&[]).is_none());
}

#[test]
fn status_transitions() {
    assert_eq!(next_status(STATUS_VERIFYING), Some(STATUS_VERIFIED));
    assert_eq!(next_status(STATUS_VERIFIED), Some(STATUS_CONSUMED));
    for s in [STATUS_CONSUMED, 3, 7, u32::MAX] {
        assert_eq!(next_status(s), None, "{s}");
    }
}

#[test]
fn buffered_windows() {
    let cuts = [100usize, 250];
    assert_eq!(buffered_window(0, &cuts, 400), Some((0, 100)));
    assert_eq!(buffered_window(99, &cuts, 400), Some((99, 100)));
    // A cut equal to the start is behind it.
    assert_eq!(buffered_window(100, &cuts, 400), Some((100, 250)));
    assert_eq!(buffered_window(250, &cuts, 400), Some((250, 400)));
    assert_eq!(buffered_window(399, &cuts, 400), Some((399, 400)));
    assert_eq!(buffered_window(400, &cuts, 400), None);
    assert_eq!(buffered_window(401, &cuts, 400), None);
    // A cut past the end of a shorter proof is clipped to it.
    assert_eq!(buffered_window(150, &cuts, 200), Some((150, 200)));
    assert_eq!(buffered_window(0, &[], 10), Some((0, 10)));
    assert_eq!(buffered_window(0, &[], 0), None);
}

#[test]
fn receipt_and_chain_hashes() {
    let (d, c) = ([1u8; 64], [2u8; 32]);
    let id = stark_protocol::config::KEY_CONFIG;
    let expect = HostSha256::hashv(&[b"starkraft/receipt/v2", &id.to_le_bytes(), &d, &c]);
    assert_eq!(receipt_hash::<HostSha256>(id, &d, &c), expect);
    assert_ne!(receipt_hash::<HostSha256>(id + 1, &d, &c), expect);
    let next = [3u8; 32];
    assert_eq!(chain_link::<HostSha256>(&next, b"abc"), HostSha256::hashv(&[b"starkraft/chunk/v1", &next, b"abc"]));
    // The chain over a split proof: each link commits to the rest.
    let proof: Vec<u8> = (0..10).collect();
    let links = starkraft_verifier_interface::state::chain_links::<HostSha256>(&proof, &[0, 4, 10]);
    assert_eq!(links.len(), 3);
    assert_eq!(links[2], [0; 32]);
    assert_eq!(links[1], chain_link::<HostSha256>(&[0; 32], &proof[4..]));
    assert_eq!(links[0], chain_link::<HostSha256>(&links[1], &proof[..4]));
}

/// A buffered session holds the largest proof (a key proof).
#[test]
fn proof_buffer_holds_a_key_proof() {
    use starkraft_verifier_interface::state::{MAX_PROOF_BUFFER, SESSION_LEN, valid_len};
    // The verifier's fixture: 100 header bytes, then the wire proof.
    let wire = include_bytes!("../../verifier/tests/fixtures/key.bin").len() - 100;
    assert!(wire <= MAX_PROOF_BUFFER && valid_len(SESSION_LEN + wire));
}
