//! Key proof -> verified session -> registry entry, plus the rejection cases.

use mollusk_svm::Mollusk;
use mollusk_svm::program::{create_program_account_loader_v3, keyed_account_for_system_program};
use mollusk_svm::result::ProgramResult;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use starkraft_registry::{ENTRY_LEN, ENTRY_SEED, Entry, migration_context, processor::err};
use starkraft_verifier_interface::state::{STATUS_VERIFIED, header};
use stark_protocol::hash::HostSha256;

const STARK: Pubkey = Pubkey::new_from_array(*starkraft_registry::STARK_PROGRAM_ID.as_array());

struct Env {
    m: Mollusk,
    registry: Pubkey,
    accounts: Vec<(Pubkey, Account)>,
}

impl Env {
    fn run(&mut self, ix: Instruction) -> ProgramResult {
        let r = self.m.process_instruction(&ix, &self.accounts);
        if matches!(r.program_result, ProgramResult::Success) {
            for (k, a) in r.resulting_accounts {
                if let Some(slot) = self.accounts.iter_mut().find(|(kk, _)| *kk == k) {
                    slot.1 = a;
                }
            }
        }
        r.program_result
    }
    fn account(&self, k: &Pubkey) -> &Account {
        &self.accounts.iter().find(|(kk, _)| kk == k).unwrap().1
    }
}

fn fails_with(r: &ProgramResult, code: u32) -> bool {
    format!("{r:?}").contains(&format!("Custom({code})"))
}

fn ok(r: &ProgramResult) -> bool {
    matches!(r, ProgramResult::Success)
}

/// Proves `seed` bound to `ctx`, writes it into a buffered session owned by
/// `auth` and verifies it. Returns the session address.
fn verified_session(e: &mut Env, seed: &[u8; 32], ctx: &[u8; 32], auth: Pubkey) -> (Pubkey, [u8; 64]) {
    let cfg = stark_verifier::config_by_id(33).unwrap();
    let (statement, wire) = starkraft_test_proofs::stream(cfg, seed, ctx);
    let session = Pubkey::new_unique();
    let chunk = 3840;
    let size = starkraft_verifier_interface::state::buffered_len(wire.len(), chunk).unwrap();
    e.accounts.push((session, Account { lamports: 1 << 40, data: vec![0; size], owner: STARK, executable: false, rent_epoch: 0 }));
    let hashes = starkraft_verifier_interface::state::chunk_hashes::<stark_protocol::hash::HostSha256>(&wire, chunk);
    let metas = vec![AccountMeta::new(session, true), AccountMeta::new_readonly(auth, false)];
    let d = starkraft_verifier_interface::instruction::initialize_buffered_data(33, 1_000_000u64, &statement, ctx, chunk as u32, wire.len() as u32, &hashes);
    assert!(ok(&e.run(Instruction { program_id: STARK, accounts: metas.clone(), data: d })));
    for (i, piece) in wire.chunks(chunk).enumerate() {
        let d = starkraft_verifier_interface::instruction::write_data(i as u32, piece);
        assert!(ok(&e.run(Instruction { program_id: STARK, accounts: vec![AccountMeta::new(session, false)], data: d })));
    }
    for _ in 0..=cfg.buffered_cuts().len() {
        assert!(ok(&e.run(Instruction { program_id: STARK, accounts: vec![AccountMeta::new(session, false)], data: vec![6] })));
    }
    assert_eq!(header(&e.account(&session).data).unwrap().status, STATUS_VERIFIED);
    (session, statement)
}

fn old_pubkey(statement: &[u8; 64]) -> [u8; 32] {
    sha512_air::ec::affine::compress(statement[..32].try_into().unwrap(), statement[32..].try_into().unwrap())
}

const ALG: u16 = starkraft_registry::PqAlg::Falcon512 as u16;

fn register_ix(e: &Env, entry: Pubkey, session: Pubkey, auth: Pubkey, pq_hash: [u8; 32]) -> Instruction {
    let mut data = vec![starkraft_registry::instruction::REGISTER];
    data.extend_from_slice(&ALG.to_le_bytes());
    data.extend_from_slice(&pq_hash);
    Instruction {
        program_id: e.registry,
        accounts: vec![
            AccountMeta::new(entry, false),
            AccountMeta::new_readonly(session, false),
            AccountMeta::new(auth, true),
            AccountMeta::new_readonly(solana_pubkey::Pubkey::default(), false),
        ],
        data,
    }
}

#[test]
fn register_from_key_proof() {
    // Fixed, so the migration contexts (and their cached proofs) repeat.
    let registry = Pubkey::new_from_array([0x62; 32]);
    unsafe { std::env::set_var("SBF_OUT_DIR", concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy")) };
    let mut m = Mollusk::new(&registry, "starkraft_registry");
    m.add_program(&STARK, "starkraft_verifier");
    m.compute_budget.compute_unit_limit = 1_400_000;
    let auth = Pubkey::new_unique();
    let (sys, sys_acc) = keyed_account_for_system_program();
    let mut e = Env {
        m,
        registry,
        accounts: vec![
            (auth, Account { lamports: 1 << 40, ..Default::default() }),
            (STARK, create_program_account_loader_v3(&STARK)),
            (sys, sys_acc),
        ],
    };

    let seed = [0x5au8; 32];
    let pq_hash = [7u8; 32];
    let pk = old_pubkey(&sha512_air::keyed::trace::statement(&seed));
    let ctx = migration_context::<HostSha256>(&registry.to_bytes(), &pk, ALG, &pq_hash);
    let (entry, _) = Pubkey::find_program_address(&[ENTRY_SEED, &pk], &registry);
    // Lamports sent to the PDA in advance must not block registration.
    e.accounts.push((entry, Account { lamports: 2_000_000, ..Default::default() }));

    // A proof bound to another PQC key cannot register this one.
    let other_ctx = migration_context::<HostSha256>(&registry.to_bytes(), &pk, ALG, &[8u8; 32]);
    let (s_other, _) = verified_session(&mut e, &seed, &other_ctx, auth);
    let r = e.run(register_ix(&e, entry, s_other, auth, pq_hash));
    assert!(fails_with(&r, err::CONTEXT_MISMATCH), "{r:?}");

    // An unknown algorithm id is rejected.
    let (s_alg, _) = verified_session(&mut e, &seed, &ctx, auth);
    let mut bad = register_ix(&e, entry, s_alg, auth, pq_hash);
    bad.data[1] = 99;
    let r = e.run(bad);
    assert!(fails_with(&r, err::UNKNOWN_ALGORITHM), "{r:?}");

    // The right proof registers; the payer need not be the session's
    // authority (registration is permissionless).
    let (session, statement) = verified_session(&mut e, &seed, &ctx, auth);
    assert_eq!(old_pubkey(&statement), pk);
    let stranger = Pubkey::new_unique();
    e.accounts.push((stranger, Account { lamports: 1 << 40, ..Default::default() }));
    let r = e.run(register_ix(&e, entry, session, stranger, pq_hash));
    assert!(ok(&r), "{r:?}");
    let ent = Entry::from_bytes(&e.account(&entry).data).unwrap();
    assert_eq!((ent.old_pubkey, ent.pq_key_hash, ent.config_id, ent.alg), (pk, pq_hash, 33, ALG));
    assert_eq!(e.account(&entry).owner, registry);
    assert_eq!(e.account(&entry).data.len(), ENTRY_LEN);
    assert_eq!(header(&e.account(&session).data).unwrap().status, STATUS_VERIFIED);

    // Neither the same session nor a fresh proof can register again.
    assert!(!ok(&e.run(register_ix(&e, entry, session, auth, pq_hash))));
    let (again, _) = verified_session(&mut e, &seed, &ctx, auth);
    let r = e.run(register_ix(&e, entry, again, auth, pq_hash));
    assert!(fails_with(&r, err::ALREADY_REGISTERED), "{r:?}");

    // A session not owned by the verifier is rejected.
    let fake = Pubkey::new_unique();
    let mut acc = e.account(&again).clone();
    acc.owner = Pubkey::new_unique();
    e.accounts.push((fake, acc));
    let r = e.run(register_ix(&e, entry, fake, auth, pq_hash));
    assert!(fails_with(&r, err::WRONG_VERIFIER), "{r:?}");
}
