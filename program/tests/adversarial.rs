//! Account- and instruction-level attacks against the sBPF program.
//! Requires `cargo-build-sbf --manifest-path program/Cargo.toml`.

use std::sync::OnceLock;

use mollusk_svm::Mollusk;
use mollusk_svm::result::ProgramResult;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use starkraft_verifier_interface::state::{SESSION_LEN, STATUS_CONSUMED, STATUS_VERIFIED, header};
use stark_protocol::StarkParams;

const PARAMS: StarkParams = StarkParams::PREIMAGE_B1024_Q15_P100;
const CONFIG: u16 = PARAMS.config_id;

struct Proof {
    digest: [u8; 64],
    ctx: [u8; 32],
    wire: Vec<u8>,
    plan: Vec<(usize, usize)>,
    links: Vec<[u8; 32]>,
}

fn proof() -> &'static Proof {
    static P: OnceLock<Proof> = OnceLock::new();
    P.get_or_init(|| {
        let ctx = [0x42u8; 32];
        let cfg = stark_verifier::config_by_id(CONFIG).unwrap();
        let (digest, wire) = starkraft_test_proofs::stream(cfg, &[7u8; 32], &ctx);
        let plan = stark_solver::scheduler::plan(cfg, wire.len(), 980);
        let links = stark_solver::scheduler::chain_for(&wire, &plan);
        Proof { digest, ctx, wire, plan, links }
    })
}

struct Env {
    m: Mollusk,
    program_id: Pubkey,
    session: Pubkey,
    authority: Pubkey,
    accounts: Vec<(Pubkey, Account)>,
}

impl Env {
    fn new() -> Self {
        let program_id = Pubkey::new_unique();
        unsafe { std::env::set_var("SBF_OUT_DIR", concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy")) };
        let mut m = Mollusk::new(&program_id, "starkraft_verifier");
        m.compute_budget.compute_unit_limit = 1_400_000;
        m.warp_to_slot(100);
        let session = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let accounts = vec![
            (session, Account { lamports: 1 << 30, data: vec![0; SESSION_LEN], owner: program_id, executable: false, rent_epoch: 0 }),
            (authority, Account { lamports: 1 << 30, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }),
        ];
        Self { m, program_id, session, authority, accounts }
    }

    fn metas(&self) -> Vec<AccountMeta> {
        vec![AccountMeta::new(self.session, true), AccountMeta::new(self.authority, true)]
    }

    fn run(&mut self, data: Vec<u8>, metas: Vec<AccountMeta>) -> ProgramResult {
        let ix = Instruction { program_id: self.program_id, accounts: metas, data };
        let r = self.m.process_instruction(&ix, &self.accounts);
        if matches!(r.program_result, ProgramResult::Success) {
            self.accounts = r.resulting_accounts;
        }
        r.program_result
    }

    fn init_data(&self, expiration: u64, digest: &[u8; 64], ctx: &[u8; 32]) -> Vec<u8> {
        starkraft_verifier_interface::instruction::initialize_data(CONFIG, expiration, digest, ctx, &proof().links[0])
    }

    fn init(&mut self) -> ProgramResult {
        let p = proof();
        let d = self.init_data(10_000, &p.digest, &p.ctx);
        let m = self.metas();
        self.run(d, m)
    }

    /// Streams a chunk with its committed next link. No signer.
    fn verify_chunk(&mut self, off: usize, bytes: &[u8]) -> ProgramResult {
        let p = proof();
        let next = p.plan.iter().position(|&(o, _)| o == off).map_or([0; 32], |i| p.links[i + 1]);
        let d = starkraft_verifier_interface::instruction::chunk_data(off as u32, &next, bytes);
        self.run(d, vec![AccountMeta::new(self.session, false)])
    }

    fn stream_all(&mut self) {
        let p = proof();
        for &(off, len) in &p.plan {
            assert!(self.verify_chunk(off, &p.wire[off..off + len]).is_ok(), "chunk at {off}");
        }
    }

    fn finalize(&mut self) -> ProgramResult {
        self.run(vec![3u8], vec![AccountMeta::new(self.session, false)])
    }
}

#[test]
fn happy_path_and_replay_protection() {
    let mut e = Env::new();
    assert!(e.init().is_ok());
    e.stream_all();
    assert!(e.finalize().is_ok());
    assert_eq!(header(&e.accounts[0].1.data).unwrap().status, STATUS_VERIFIED);
    // Finalize twice is rejected; consume once, not twice.
    assert!(!e.finalize().is_ok());
    let mut d = vec![4u8];
    d.extend_from_slice(&proof().ctx);
    let m = e.metas();
    assert!(e.run(d.clone(), m.clone()).is_ok());
    assert_eq!(header(&e.accounts[0].1.data).unwrap().status, STATUS_CONSUMED);
    assert!(!e.run(d, m).is_ok(), "receipt consumed twice");
}

#[test]
fn premature_finalization_rejected() {
    let mut e = Env::new();
    assert!(!e.finalize().is_ok(), "finalize before init");
    assert!(e.init().is_ok());
    assert!(!e.finalize().is_ok(), "finalize with no proof");
    let p = proof();
    for &(off, len) in &p.plan[..p.plan.len() - 1] {
        assert!(e.verify_chunk(off, &p.wire[off..off + len]).is_ok());
    }
    assert!(!e.finalize().is_ok(), "finalize one chunk short");
}

#[test]
fn offsets_are_canonical() {
    let mut e = Env::new();
    assert!(e.init().is_ok());
    let p = proof();
    let (o0, l0) = p.plan[0];
    let (o1, l1) = p.plan[1];
    assert!(!e.verify_chunk(o1, &p.wire[o1..o1 + l1]).is_ok(), "skipping ahead");
    assert!(e.verify_chunk(o0, &p.wire[o0..o0 + l0]).is_ok());
    assert!(!e.verify_chunk(o0, &p.wire[o0..o0 + l0]).is_ok(), "replaying a chunk");
}

#[test]
fn ownership_signers_and_aliases() {
    let mut e = Env::new();
    // Session not owned by the program.
    let saved = e.accounts[0].1.owner;
    e.accounts[0].1.owner = Pubkey::new_unique();
    assert!(!e.init().is_ok());
    e.accounts[0].1.owner = saved;
    // Too small, or larger (a buffered-session size: `Initialize` streams only).
    e.accounts[0].1.data.pop();
    assert!(!e.init().is_ok());
    e.accounts[0].1.data.extend_from_slice(&[0, 0]);
    assert!(!e.init().is_ok());
    e.accounts[0].1.data.pop();
    let p = proof();
    let d = e.init_data(10_000, &p.digest, &p.ctx);
    // A zero chain head (no commitment) is rejected.
    let mut zero = d.clone();
    let n = zero.len();
    zero[n - 32..].fill(0);
    assert!(!e.run(zero, e.metas()).is_ok());
    // Session aliased as authority.
    let alias = vec![AccountMeta::new(e.session, true), AccountMeta::new(e.session, true)];
    assert!(!e.run(d.clone(), alias).is_ok());
    assert!(e.init().is_ok());
    assert!(!e.init().is_ok(), "double initialize");
    // Anyone may stream, but only the committed bytes and links.
    let intruder = Pubkey::new_unique();
    e.accounts.push((intruder, Account { lamports: 1 << 20, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }));
    let (o0, l0) = p.plan[0];
    let ixm = vec![AccountMeta::new(e.session, false), AccountMeta::new(intruder, true)];
    let mut bad = p.wire[o0..o0 + l0].to_vec();
    bad[9] ^= 1;
    let v = starkraft_verifier_interface::instruction::chunk_data(o0 as u32, &p.links[1], &bad);
    assert!(!e.run(v, ixm.clone()).is_ok(), "modified chunk");
    let v = starkraft_verifier_interface::instruction::chunk_data(o0 as u32, &[3u8; 32], &p.wire[o0..o0 + l0]);
    assert!(!e.run(v, ixm.clone()).is_ok(), "forged next link");
    let v = starkraft_verifier_interface::instruction::chunk_data(o0 as u32, &p.links[1], &p.wire[o0..o0 + l0]);
    assert!(e.run(v, ixm).is_ok(), "the committed chunk, from anyone");
}

#[test]
fn expiration_enforced() {
    let mut e = Env::new();
    let p = proof();
    let d = e.init_data(50, &p.digest, &p.ctx);
    let m = e.metas();
    assert!(!e.run(d, m).is_ok(), "expiration in the past");
    let d = e.init_data(200, &p.digest, &p.ctx);
    let m = e.metas();
    assert!(e.run(d, m).is_ok());
    e.m.warp_to_slot(201);
    let (o0, l0) = p.plan[0];
    assert!(!e.verify_chunk(o0, &p.wire[o0..o0 + l0]).is_ok(), "streaming after expiry");
    // After expiry anyone may close, refunding the authority.
    let lamports = e.accounts[0].1.lamports;
    let before = e.accounts[1].1.lamports;
    let r = e.run(vec![5u8], vec![AccountMeta::new(e.session, false), AccountMeta::new(e.authority, false)]);
    assert!(r.is_ok());
    assert_eq!(e.accounts[1].1.lamports, before + lamports);
    assert_eq!(e.accounts[0].1.lamports, 0);
}

#[test]
fn close_only_after_expiry_or_consumption() {
    let mut e = Env::new();
    assert!(e.init().is_ok());
    let close = |e: &Env, signer: bool| vec![AccountMeta::new(e.session, false), AccountMeta::new(e.authority, signer)];
    // No signature can end a live session early (a forged authority signature
    // must not be able to wipe a submission in progress).
    assert!(!e.run(vec![5u8], close(&e, false)).is_ok());
    assert!(!e.run(vec![5u8], close(&e, true)).is_ok(), "authority close before expiry");
    e.stream_all();
    assert!(e.finalize().is_ok());
    assert!(!e.run(vec![5u8], close(&e, true)).is_ok(), "close of an unconsumed receipt");
    let other = Pubkey::new_unique();
    e.accounts.push((other, Account { lamports: 1, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }));
    let mut d = vec![4u8];
    d.extend_from_slice(&proof().ctx);
    let m = e.metas();
    assert!(e.run(d, m).is_ok());
    let r = e.run(vec![5u8], vec![AccountMeta::new(e.session, false), AccountMeta::new(other, false)]);
    assert!(!r.is_ok(), "refund to non-authority");
    assert!(e.run(vec![5u8], close(&e, false)).is_ok(), "consumed: anyone may close, refunding the authority");
}

#[test]
fn cross_session_and_wrong_statement() {
    // A session initialized for another digest rejects this proof.
    let mut e = Env::new();
    let p = proof();
    let mut other = p.digest;
    other[0] ^= 1;
    let d = e.init_data(10_000, &other, &p.ctx);
    let m = e.metas();
    assert!(e.run(d, m).is_ok());
    let mut failed = false;
    for &(off, len) in &p.plan {
        if !e.verify_chunk(off, &p.wire[off..off + len]).is_ok() {
            failed = true;
            break;
        }
    }
    assert!(failed, "proof accepted for a different digest");
    assert!(!e.finalize().is_ok());
    // A stream cannot be continued in another session: each session only
    // accepts its own next canonical offset.
    let mut a = Env::new();
    assert!(a.init().is_ok());
    let (o0, l0) = p.plan[0];
    assert!(a.verify_chunk(o0, &p.wire[o0..o0 + l0]).is_ok());
    let mut b = Env::new();
    let d = b.init_data(10_000, &other, &p.ctx);
    let m = b.metas();
    assert!(b.run(d, m).is_ok());
    // b cannot continue a's stream at a's offset.
    let (o1, l1) = p.plan[1];
    assert!(!b.verify_chunk(o1, &p.wire[o1..o1 + l1]).is_ok());
}

#[test]
fn malformed_instructions_rejected() {
    let mut e = Env::new();
    for data in [vec![], vec![9u8], vec![0u8; 10], vec![2u8, 1, 0, 0, 0, 0, 0, 0], vec![3u8, 1], vec![4u8; 5], vec![1u8]] {
        let m = e.metas();
        assert!(!e.run(data, m).is_ok());
    }
}

/// Random instructions and random state transitions: every failure must be
/// a clean error (a panic would surface as `ProgramFailedToComplete`).
#[test]
fn fuzz_instructions() {
    use rand::{RngExt, SeedableRng, rngs::SmallRng};
    use solana_instruction_error::InstructionError;
    let iters: usize = std::env::var("FUZZ_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    let mut rng = SmallRng::seed_from_u64(9);
    let mut e = Env::new();
    let p = proof();
    for i in 0..iters {
        if i % 50 == 0 {
            e = Env::new();
            if rng.random_bool(0.7) {
                assert!(e.init().is_ok());
            }
        }
        let tag: u8 = rng.random_range(0..8);
        let mut data = vec![tag];
        match rng.random_range(0..3) {
            0 => data.extend((0..rng.random_range(0..200)).map(|_| rng.random::<u8>())),
            1 => {
                data.extend_from_slice(&[0, 0, 0]);
                let off = rng.random_range(0..p.wire.len() as u32 + 8);
                data.extend_from_slice(&off.to_le_bytes());
                let a = rng.random_range(0..p.wire.len());
                let b = (a + rng.random_range(0..900)).min(p.wire.len());
                data.extend_from_slice(&p.wire[a..b]);
            }
            _ => {}
        }
        let metas = match rng.random_range(0..4) {
            0 => e.metas(),
            1 => vec![AccountMeta::new(e.session, false)],
            2 => vec![],
            _ => vec![AccountMeta::new(e.authority, true), AccountMeta::new(e.session, false)],
        };
        let ix = Instruction { program_id: e.program_id, accounts: metas, data };
        let r = e.m.process_instruction(&ix, &e.accounts);
        assert_ne!(r.raw_result, Err(InstructionError::ProgramFailedToComplete), "program aborted on input {i}");
        if matches!(r.program_result, ProgramResult::Success) {
            e.accounts = r.resulting_accounts;
        }
    }
}

#[test]
fn finalize_requires_exhausted_chain() {
    use solana_instruction_error::InstructionError;
    use starkraft_verifier_interface::state::chain_link;
    use stark_protocol::hash::Sha256Impl;

    // Build a streaming chain with one extra committed trailing chunk after the
    // valid proof: every valid proof chunk verifies and reaches Phase::Done,
    // leaving h.chain non-zero. Finalize must reject with NOT_COMPLETE (4).
    let p = proof();
    let extra = [0xabu8; 16];
    let mut links = vec![[0u8; 32]; p.plan.len() + 2];
    links[p.plan.len()] = chain_link::<Sha256Impl>(&[0u8; 32], &extra);
    for (i, &(off, len)) in p.plan.iter().enumerate().rev() {
        links[i] = chain_link::<Sha256Impl>(&links[i + 1], &p.wire[off..off + len]);
    }

    let mut e = Env::new();
    let init = starkraft_verifier_interface::instruction::initialize_data(CONFIG, 10_000, &p.digest, &p.ctx, &links[0]);
    let m = e.metas();
    assert!(e.run(init, m).is_ok());
    for (i, &(off, len)) in p.plan.iter().enumerate() {
        let d = starkraft_verifier_interface::instruction::chunk_data(off as u32, &links[i + 1], &p.wire[off..off + len]);
        assert!(e.run(d, vec![AccountMeta::new(e.session, false)]).is_ok(), "chunk {i}");
    }
    assert_ne!(header(&e.accounts[0].1.data).unwrap().chain, [0u8; 32]);
    let ix = Instruction { program_id: e.program_id, accounts: vec![AccountMeta::new(e.session, false)], data: vec![3u8] };
    let r = e.m.process_instruction(&ix, &e.accounts);
    assert_eq!(r.raw_result, Err(InstructionError::Custom(4)), "unexhausted chain must not finalize");
    assert_ne!(header(&e.accounts[0].1.data).unwrap().status, STATUS_VERIFIED);
}
