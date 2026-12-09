//! The browser's devnet transactions are the CLI's: each one is rebuilt here
//! from the solver's instruction builders the way `starkraft submit`,
//! `register`, `consume` and `close` assemble them, and compared byte for
//! byte; sizes, signatures, account decoding and resumption are checked too.

use solana_hash::Hash;
use solana_instruction::AccountMeta;
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use stark_protocol::hash::HostSha256;
use stark_solver::bundle::Bundle;
use stark_solver::scheduler::{Tx, TxFormat, WRITE_CU_LIMIT, build_tx, set_compute_unit_limit, write_ix};
use stark_solver::submit;
use starkraft_verifier_interface::state::{SESSION_LEN, SESSION_MAGIC, STATE_OFFSET, buffered_len, chunk_hash};
use starkraft_wasm::devnet::{self, Devnet};

const KEY: &[u8] = include_bytes!("../../verifier/tests/fixtures/key.bin");
const PAYER_SEED: [u8; 32] = [7; 32];
const SESSION_SEED: [u8; 32] = [8; 32];

fn bundle() -> Bundle {
    Bundle { digest: KEY[4..68].try_into().unwrap(), context: KEY[68..100].try_into().unwrap(), wire: KEY[100..].to_vec() }
}

fn ids() -> (Pubkey, Pubkey) {
    (devnet::parse_pubkey(devnet::DEVNET_VERIFIER, "v").unwrap(), devnet::parse_pubkey(devnet::DEVNET_REGISTRY, "r").unwrap())
}

fn setup() -> (Devnet, Bundle, Keypair, Keypair) {
    let (v, r) = ids();
    let b = bundle();
    let mut d = Devnet::new(v, r, &PAYER_SEED, &SESSION_SEED);
    d.load(&b.to_bytes()).unwrap();
    (d, b, Keypair::new_from_array(PAYER_SEED), Keypair::new_from_array(SESSION_SEED))
}

fn bh(n: u8) -> Hash {
    Hash::new_from_array([n; 32])
}

fn v1(bytes: &[u8]) -> VersionedTransaction {
    wincode::deserialize(bytes).unwrap()
}

#[test]
fn creation_writes_and_verification_match_starkraft_submit() {
    let (d, b, payer, session) = setup();
    let (v, _) = ids();
    let plan = submit::buffered_plan(&v, &b, TxFormat::V1).unwrap();
    let n = plan.hashes.len();
    assert_eq!(d.plan_len().unwrap(), n);
    assert!(n > 2);
    assert_eq!(d.payer(), payer.pubkey());
    assert_eq!(d.session(), session.pubkey());

    // `create_session_with` (buffered): create the account, commit the table.
    let space = buffered_len(b.wire.len(), plan.chunk_len).unwrap();
    assert_eq!(d.space().unwrap(), space);
    assert!(d.funded_space() >= space);
    let ixs = [
        set_compute_unit_limit(submit::CREATE_CU_LIMIT),
        submit::create_account_ix(&payer.pubkey(), &session.pubkey(), 900_000_000, space as u64, &v),
        submit::initialize_buffered_ix(&v, &session.pubkey(), &payer.pubkey(), 33, 1234, &b.digest, &b.context, plan.chunk_len, b.wire.len(), &plan.hashes),
    ];
    let want = devnet::serialize(&build_tx(&ixs, &payer, &[&session], bh(1), TxFormat::V1));
    let got = d.create_tx(900_000_000, 1234, bh(1)).unwrap();
    assert_eq!(got.bytes, want);
    assert!(got.bytes.len() <= TxFormat::V1.max_size());
    let tx = v1(&got.bytes);
    assert_eq!(tx.signatures.len(), 2);
    assert_eq!(tx.signatures[0].to_string(), got.signature);
    assert!(tx.verify_and_hash_message().is_ok());

    // `stream_buffered`: one `Write` per chunk, tiling the proof.
    let mut covered = 0;
    for i in 0..n {
        let (o, l) = d.chunk(i).unwrap();
        assert_eq!(o, covered);
        let ixs = [set_compute_unit_limit(WRITE_CU_LIMIT), write_ix(&v, &session.pubkey(), i as u32, &b.wire[o..o + l])];
        let want = devnet::serialize(&build_tx(&ixs, &payer, &[], bh(2), TxFormat::V1));
        let got = d.write_tx(i, bh(2)).unwrap();
        assert_eq!(got.bytes, want, "chunk {i}");
        assert!(got.bytes.len() <= TxFormat::V1.max_size());
        assert!(v1(&got.bytes).verify_and_hash_message().is_ok());
        assert_eq!(chunk_hash::<HostSha256>(&b.wire[o..o + l]), plan.hashes[i]);
        covered += l;
    }
    assert_eq!(covered, b.wire.len());
    assert!(d.write_tx(n, bh(2)).is_err());
    assert_eq!(d.chunk(n), None);

    // `VerifyBuffered` calls sent together: distinct signatures, same instruction.
    let calls = Devnet::verify_calls();
    assert_eq!(calls, 4);
    let sigs: std::collections::HashSet<String> = (0..calls).map(|k| d.verify_tx(k, bh(3)).signature).collect();
    assert_eq!(sigs.len(), calls);
    for k in 0..calls {
        let want = devnet::serialize(&build_tx(&submit::verify_buffered_ixs(&v, &session.pubkey(), k), &payer, &[], bh(3), TxFormat::V1));
        assert_eq!(d.verify_tx(k, bh(3)).bytes, want);
    }
    assert_eq!(Devnet::signatures(n), 2 + n as u64 + calls as u64 + 4);

    // The display ranges: sections tile the proof; one window per call.
    let sections = d.sections().unwrap();
    assert_eq!((sections[0].0, sections.last().unwrap().1), (0, b.wire.len()));
    assert!(sections.windows(2).all(|w| w[0].1 == w[1].0));
    let windows = d.verify_windows().unwrap();
    assert_eq!(windows.len(), calls);
    assert_eq!((windows[0].0, windows[calls - 1].1), (0, b.wire.len()));
    assert!(windows.windows(2).all(|w| w[0].1 == w[1].0 && w[0].0 < w[0].1));
}

#[test]
fn consume_close_and_transfer_match_the_cli() {
    let (d, b, payer, session) = setup();
    let (v, _) = ids();
    let s = session.pubkey();
    let p = payer.pubkey();
    let cli = |ixs: Vec<solana_instruction::Instruction>| devnet::serialize(&build_tx(&ixs, &payer, &[], bh(3), TxFormat::V1));

    let mut consume = vec![4u8];
    consume.extend_from_slice(&b.context);
    let ix = submit::consume_ix(&v, &s, &p, &b.context);
    assert_eq!(ix.data, consume);
    assert_eq!(ix.accounts, vec![AccountMeta::new(s, false), AccountMeta::new_readonly(p, true)]);
    assert_eq!(d.consume_tx(bh(3)).unwrap().bytes, cli(vec![set_compute_unit_limit(20_000), ix]));

    let ix = submit::close_ix(&v, &s, &p);
    assert_eq!(ix.data, [5]);
    assert_eq!(ix.accounts, vec![AccountMeta::new(s, false), AccountMeta::new(p, false)]);
    assert_eq!(d.close_tx(bh(3)).bytes, cli(vec![set_compute_unit_limit(20_000), ix]));

    let to = Pubkey::new_from_array([5; 32]);
    let t = d.transfer_tx(&to, 1_000, bh(3));
    let Tx::Legacy(want) = build_tx(&[devnet::transfer_ix(&p, &to, 1_000)], &payer, &[], bh(3), TxFormat::Legacy) else { unreachable!() };
    assert_eq!(t.bytes, bincode::serialize(&want).unwrap());
    let tx: solana_transaction::Transaction = bincode::deserialize(&t.bytes).unwrap();
    assert!(tx.verify().is_ok());
    assert_eq!(tx.signatures.len(), 1);
}

/// The finishing transaction is the four separate ones' instructions, in
/// order, in one transaction signed by the payer alone.
#[test]
fn finish_combines_register_consume_close_and_the_refund() {
    let (v, r) = ids();
    let b = bundle();
    let pk = submit::statement_key(&b.digest);
    let (h, ctx) = devnet::migration(&r, &pk, 4, &[0xa5u8; 897]).unwrap();
    let to = Pubkey::new_from_array([5; 32]);
    // Bound to another context: refused before anything is sent.
    let (d, _, _, _) = setup();
    assert!(d.finish_tx(4, &h, &to, 1, bh(5)).is_err());

    let bound = Bundle { context: ctx, ..b };
    let mut d = Devnet::new(v, r, &PAYER_SEED, &SESSION_SEED);
    d.load(&bound.to_bytes()).unwrap();
    let payer = Keypair::new_from_array(PAYER_SEED);
    let (s, p) = (Keypair::new_from_array(SESSION_SEED).pubkey(), payer.pubkey());
    let ixs = [
        set_compute_unit_limit(devnet::FINISH_CU_LIMIT),
        submit::register_ix(&r, &s, &p, &pk, 4, &h),
        submit::consume_ix(&v, &s, &p, &ctx),
        submit::close_ix(&v, &s, &p),
        devnet::transfer_ix(&p, &to, 123_456),
    ];
    let want = devnet::serialize(&build_tx(&ixs, &payer, &[], bh(5), TxFormat::V1));
    let got = d.finish_tx(4, &h, &to, 123_456, bh(5)).unwrap();
    assert_eq!(got.bytes, want);
    let t = v1(&got.bytes);
    assert_eq!(t.signatures.len(), 1);
    assert_eq!(t.signatures[0].to_string(), got.signature);
    assert!(t.verify_and_hash_message().is_ok());
    assert!(got.bytes.len() < 1_000);
}

#[test]
fn register_binds_the_context_and_matches_the_registry_layout() {
    let (v, r) = ids();
    let b = bundle();
    let old = submit::statement_key(&b.digest);
    let pq = vec![0xa5u8; 897];
    let (h, ctx) = devnet::migration(&r, &old, 4, &pq).unwrap();
    assert_eq!(h, starkraft_registry::pq_key_hash::<HostSha256>(starkraft_registry::PqAlg::Falcon512, &pq));
    assert_eq!(ctx, starkraft_registry::migration_context::<HostSha256>(&r.to_bytes(), &old, 4, &h));
    assert!(devnet::migration(&r, &old, 4, &pq[..896]).is_err());
    assert!(devnet::migration(&r, &old, 99, &pq).is_err());

    // The fixture is bound to another context: refused before anything is sent.
    let mut d = Devnet::new(v, r, &PAYER_SEED, &SESSION_SEED);
    assert!(d.register_tx(4, &h, bh(4)).is_err());
    d.load(&b.to_bytes()).unwrap();
    assert!(d.register_tx(4, &h, bh(4)).is_err());
    assert!(d.load(&b.to_bytes()).is_err(), "one proof per session key");

    // Same proof, bound to the migration (the program would reject the
    // proof itself, but the transaction layout is what is checked here).
    let bound = Bundle { context: ctx, ..b.clone() };
    let mut d = Devnet::new(v, r, &PAYER_SEED, &SESSION_SEED);
    d.load(&bound.to_bytes()).unwrap();
    let payer = Keypair::new_from_array(PAYER_SEED);
    let s = Keypair::new_from_array(SESSION_SEED).pubkey();
    let entry = Pubkey::find_program_address(&[b"pq-migration", &old], &r).0;
    assert_eq!(d.entry().unwrap(), entry);
    let ix = submit::register_ix(&r, &s, &payer.pubkey(), &old, 4, &h);
    let mut data = vec![0u8, 4, 0];
    data.extend_from_slice(&h);
    assert_eq!(ix.data, data);
    assert_eq!(
        ix.accounts,
        vec![
            AccountMeta::new(entry, false),
            AccountMeta::new_readonly(s, false),
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new_readonly(submit::SYSTEM_PROGRAM_ID, false),
        ]
    );
    let want = devnet::serialize(&build_tx(&[set_compute_unit_limit(100_000), ix], &payer, &[], bh(4), TxFormat::V1));
    assert_eq!(d.register_tx(4, &h, bh(4)).unwrap().bytes, want);
}

/// A buffered session account as the program lays it out, with the chunks
/// in `written` written (their table entries zero).
fn session_account(d: &Devnet, b: &Bundle, status: u32, offset: u32, written: &[usize]) -> Vec<u8> {
    use stark_verifier::VerifierState;
    let (v, _) = ids();
    let plan = submit::buffered_plan(&v, b, TxFormat::V1).unwrap();
    let mut a = vec![0u8; buffered_len(b.wire.len(), plan.chunk_len).unwrap()];
    a[..8].copy_from_slice(&SESSION_MAGIC);
    a[8..40].copy_from_slice(d.payer().as_ref());
    a[40..48].copy_from_slice(&5_000u64.to_le_bytes());
    a[48..52].copy_from_slice(&status.to_le_bytes());
    a[52..56].copy_from_slice(&33u32.to_le_bytes());
    a[88..92].copy_from_slice(&(b.wire.len() as u32).to_le_bytes());
    a[92..96].copy_from_slice(&(plan.chunk_len as u32).to_le_bytes());
    let at = |f: usize| STATE_OFFSET + f;
    a[at(core::mem::offset_of!(VerifierState, offset))..][..4].copy_from_slice(&offset.to_le_bytes());
    a[at(core::mem::offset_of!(VerifierState, digest))..][..64].copy_from_slice(&b.digest);
    a[at(core::mem::offset_of!(VerifierState, context))..][..32].copy_from_slice(&b.context);
    let table = SESSION_LEN + b.wire.len();
    for (i, h) in plan.hashes.iter().enumerate() {
        if !written.contains(&i) {
            a[table + 32 * i..table + 32 * i + 32].copy_from_slice(h);
        }
    }
    a
}

#[test]
fn progress_lists_the_chunks_still_to_write() {
    let (d, b, _, _) = setup();
    let (v, _) = ids();
    let n = d.plan_len().unwrap();
    let all: Vec<u32> = (0..n as u32).collect();
    let acc = session_account(&d, &b, 0, 0, &[]);
    let p = d.progress(&v, &acc, 77).unwrap();
    assert_eq!((p.status, &p.pending, p.verified_bytes, p.expiration_slot, p.authority, p.lamports), (0, &all, 0, 5_000, d.payer(), 77));
    // Out of order: whatever landed is skipped.
    let acc = session_account(&d, &b, 0, 0, &[n - 1, 1, 3]);
    let want: Vec<u32> = all.iter().copied().filter(|i| ![n as u32 - 1, 1, 3].contains(i)).collect();
    assert_eq!(d.progress(&v, &acc, 0).unwrap().pending, want);
    // Another owner, size, statement or chunk table: refused.
    assert!(d.progress(&Pubkey::new_from_array([3; 32]), &acc, 0).is_err());
    assert!(d.progress(&v, &acc[..acc.len() - 1], 0).is_err());
    assert!(d.progress(&v, &acc[..SESSION_LEN], 0).is_err(), "a streaming session");
    let mut other = acc.clone();
    other[92..96].copy_from_slice(&1024u32.to_le_bytes());
    assert!(d.progress(&v, &other, 0).is_err());
    let mut other = acc.clone();
    other[STATE_OFFSET + core::mem::offset_of!(stark_verifier::VerifierState, context)] ^= 1;
    assert!(d.progress(&v, &other, 0).is_err());
    // All written, verification under way.
    let every: Vec<usize> = (0..n).collect();
    let acc = session_account(&d, &b, 0, 4_000, &every);
    let p = d.progress(&v, &acc, 0).unwrap();
    assert_eq!((p.pending.len(), p.verified_bytes), (0, 4_000));
    // Verified: nothing left.
    let acc = session_account(&d, &b, 1, b.wire.len() as u32, &every);
    assert_eq!(
        d.progress(&v, &acc, 0).unwrap(),
        devnet::Progress { status: 1, pending: vec![], verified_bytes: b.wire.len(), expiration_slot: 5_000, authority: d.payer(), lamports: 0 }
    );
}

#[test]
fn rejects_non_key_bundles() {
    let (v, r) = ids();
    let pre = include_bytes!("../../verifier/tests/fixtures/preimage.bin");
    let b = Bundle { digest: pre[4..68].try_into().unwrap(), context: pre[68..100].try_into().unwrap(), wire: pre[100..].to_vec() };
    let mut d = Devnet::new(v, r, &PAYER_SEED, &SESSION_SEED);
    assert!(d.load(&b.to_bytes()).is_err());
    assert!(d.load(b"junk").is_err());
    assert!(d.plan_len().is_err() && d.write_tx(1, bh(1)).is_err() && d.create_tx(1, 1, bh(1)).is_err() && d.space().is_err());
    // Without a proof the payer can still be swept.
    let to = Pubkey::new_from_array([5; 32]);
    assert_eq!(d.transfer_tx(&to, 9, bh(1)).bytes.len(), 1 + 64 + 3 + 1 + 3 * 32 + 32 + 1 + 1 + 1 + 2 + 1 + 12);
}

/// A saved temporary payer restores to the same payer and session keys.
#[test]
fn saved_seeds_restore_the_same_keys() {
    use starkraft_wasm::devnet::{DEVNET_REGISTRY, DEVNET_VERIFIER, Devnet};
    let v = DEVNET_VERIFIER.parse().unwrap();
    let r = DEVNET_REGISTRY.parse().unwrap();
    let a = Devnet::new(v, r, &[7u8; 32], &[9u8; 32]);
    let seeds = a.seeds();
    let (p, s): ([u8; 32], [u8; 32]) = (seeds[..32].try_into().unwrap(), seeds[32..].try_into().unwrap());
    let b = Devnet::new(v, r, &p, &s);
    assert_eq!((a.payer(), a.session()), (b.payer(), b.session()));
    assert_eq!(&seeds[..32], &[7u8; 32]);
}
