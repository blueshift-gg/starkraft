//! Buffered mode: write the proof's chunks in any order, then verify.

use mollusk_svm::Mollusk;
use mollusk_svm::result::ProgramResult;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use starkraft_verifier_interface::instruction::{initialize_buffered_data, write_data};
use starkraft_verifier_interface::state::{SESSION_LEN, STATUS_VERIFIED, buffered_len, chunk_hashes, header};
use stark_protocol::hash::Sha256Impl;
use stark_protocol::StarkParams;

struct Env {
    m: Mollusk,
    pid: Pubkey,
    session: Pubkey,
    auth: Pubkey,
    accounts: Vec<(Pubkey, Account)>,
}

impl Env {
    fn new(space: usize) -> Self {
        let pid = Pubkey::new_unique();
        unsafe { std::env::set_var("SBF_OUT_DIR", concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy")) };
        let mut m = Mollusk::new(&pid, "starkraft_verifier");
        m.compute_budget.compute_unit_limit = std::env::var("CU_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(1_400_000);
        let (session, auth) = (Pubkey::new_unique(), Pubkey::new_unique());
        let accounts = vec![
            (session, Account { lamports: 1 << 40, data: vec![0; space], owner: pid, executable: false, rent_epoch: 0 }),
            (auth, Account { lamports: 1 << 40, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }),
        ];
        Self { m, pid, session, auth, accounts }
    }
    fn run(&mut self, data: Vec<u8>, signer: bool) -> (ProgramResult, u64) {
        let metas = vec![AccountMeta::new(self.session, true), AccountMeta::new(self.auth, signer)];
        let r = self.m.process_instruction(&Instruction { program_id: self.pid, accounts: metas, data }, &self.accounts);
        if matches!(r.program_result, ProgramResult::Success) {
            self.accounts = r.resulting_accounts;
        }
        (r.program_result, r.compute_units_consumed)
    }
    /// Writes need no signature: the chunk table admits only committed bytes.
    fn write(&mut self, index: usize, bytes: &[u8]) -> (ProgramResult, u64) {
        self.run(write_data(index as u32, bytes), false)
    }
}

fn ok(r: &ProgramResult) -> bool {
    matches!(r, ProgramResult::Success)
}

#[test]
fn buffered_verification() {
    run(&[StarkParams::PREIMAGE_B1024_Q15_P100]);
}

#[test]
fn buffered_verification_key() {
    run(&[StarkParams::KEY_B256_Q19_P100, StarkParams::KEY_B256_Q19_P100, StarkParams::KEY_B256_Q19_P100, StarkParams::KEY_B256_Q19_P100]);
}

fn run(configs: &[StarkParams]) {
    for (i, &params) in configs.iter().enumerate() {
        let cfg = stark_verifier::config_by_id(params.config_id).unwrap();
        let ctx = [4u8; 32];
        // The streaming prover (as the CLI): Plonky3's reference prover needs
        // ~3 GB on the key layout. One key per run, so that repeated runs
        // cover different proofs.
        let (digest, wire) = starkraft_test_proofs::stream(cfg, &[0x31 + i as u8; 32], &ctx);
        // Legacy-sized chunks (980 B) exceed `MAX_CHUNKS` for key proofs.
        for chunk in [1500usize, 3864] {
            let hashes = chunk_hashes::<Sha256Impl>(&wire, chunk);
            let n = hashes.len();
            let space = buffered_len(wire.len(), chunk).unwrap();
            let init = |h: &[[u8; 32]]| initialize_buffered_data(params.config_id, 1_000_000u64, &digest, &ctx, chunk as u32, wire.len() as u32, h);
            // The account must have exactly the layout's size, every entry
            // must be present and nonzero, and the session must sign.
            assert!(!ok(&Env::new(space + 1).run(init(&hashes), false).0));
            assert!(!ok(&Env::new(space).run(init(&hashes[1..]), false).0));
            let mut zero = hashes.clone();
            zero[n / 2] = [0; 32];
            assert!(!ok(&Env::new(space).run(init(&zero), false).0));
            // A streaming `Initialize` is rejected on a buffered account.
            let links = stark_solver::scheduler::chain_for(&wire, &stark_solver::scheduler::partition(wire.len(), chunk));
            let streaming = starkraft_verifier_interface::instruction::initialize_data(params.config_id, 1_000_000u64, &digest, &ctx, &links[0]);
            assert!(!ok(&Env::new(space).run(streaming, false).0));

            let mut e = Env::new(space);
            assert!(ok(&e.run(init(&hashes), false).0));
            assert!(!ok(&e.run(init(&hashes), false).0), "initialized twice");
            // Verifying before every chunk is written fails.
            assert!(!ok(&e.run(vec![6u8], false).0));
            // Streaming Verify is rejected for buffered sessions.
            let v = starkraft_verifier_interface::instruction::chunk_data(0, &links[1], &wire[..chunk]);
            assert!(!ok(&e.run(v, false).0));
            let range = |i: usize| i * chunk..((i + 1) * chunk).min(wire.len());
            // Bytes, lengths or indices off the committed table are rejected.
            let mut bad = wire[range(0)].to_vec();
            bad[5] ^= 1;
            assert!(!ok(&e.write(0, &bad).0));
            assert!(!ok(&e.write(1, &wire[range(0)]).0));
            assert!(!ok(&e.write(0, &wire[range(0)][..chunk - 4]).0));
            assert!(!ok(&e.write(n, &wire[range(n - 1)]).0));
            // Any order: last, then odd, then even (each once).
            let order: Vec<usize> = std::iter::once(n - 1).chain((0..n - 1).filter(|i| i % 2 == 1)).chain((0..n - 1).filter(|i| i % 2 == 0)).collect();
            let (mut writes, mut write_cu, mut max_write) = (0, 0u64, 0u64);
            for (k, &i) in order.iter().enumerate() {
                if k == n - 1 {
                    assert!(!ok(&e.run(vec![6u8], false).0), "one chunk missing");
                }
                let (r, cu) = e.write(i, &wire[range(i)]);
                assert!(ok(&r), "{r:?}");
                assert!(!ok(&e.write(i, &wire[range(i)]).0), "written twice");
                writes += 1;
                write_cu += cu;
                max_write = max_write.max(cu);
            }
            assert_eq!(&e.accounts[0].1.data[SESSION_LEN..SESSION_LEN + wire.len()], &wire[..]);
            // A tampered buffer fails verification (and the failing
            // instruction leaves the state untouched).
            let saved = e.accounts.clone();
            let pos = SESSION_LEN + wire.len() / 2;
            e.accounts[0].1.data[pos] ^= 1;
            let failed = (0..=cfg.buffered_cuts().len()).any(|_| !ok(&e.run(vec![6u8], false).0));
            assert!(failed);
            e.accounts = saved;
            let cuts = cfg.buffered_cuts().len();
            let mut verify_cu = 0;
            for _ in 0..=cuts {
                assert_ne!(header(&e.accounts[0].1.data).unwrap().status, STATUS_VERIFIED);
                let (r, cu) = e.run(vec![6u8], false);
                assert!(ok(&r), "{:?}", r);
                verify_cu = verify_cu.max(cu);
            }
            assert_eq!(header(&e.accounts[0].1.data).unwrap().status, STATUS_VERIFIED);
            assert!(!ok(&e.run(vec![6u8], false).0), "verified twice");
            println!(
                "config {:>2} proof {:>6} B, chunk {chunk:>4}: {writes:>2} writes ({write_cu} CU total, max {max_write}), VerifyBuffered x{} max {verify_cu} CU, txs {}",
                params.config_id, wire.len(), cuts + 1, writes + cuts + 1
            );
        }
    }
}
