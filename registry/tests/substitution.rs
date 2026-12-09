//! Account-substitution matrix for the registry's `Register`. Requires both
//! programs built with `cargo-build-sbf` (the registry with
//! `STARKRAFT_VERIFIER_ID` set to the built verifier's id).
//!
//! Table-driven like `program/tests/substitution.rs`: every account slot x
//! substitution kind is expected to fail with a specific error (leaving every
//! account unchanged), allowed by design, or not applicable.
//!
//! Proving a key proof (config 33) takes more memory and time than a
//! preimage proof, so the key-proof session is initialized by the verifier program
//! (real `Initialize`: on-curve statement, context, layout) and then marked
//! verified / consumed by writing exactly the header fields the verifier's
//! `Finalize` / `VerifyBuffered` / `Consume` write (`status`, `receipt`).
//! `marking_matches_the_verifier` checks that this marking reproduces, field
//! for field, what the verifier writes for a real (config 34) proof; the
//! real config-33 path is covered by `register.rs`.

use std::sync::OnceLock;

use mollusk_svm::Mollusk;
use mollusk_svm::program::{create_program_account_loader_v3, keyed_account_for_system_program};
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_pubkey::Pubkey;
use stark_protocol::hash::HostSha256;
use starkraft_registry::{ENTRY_LEN, ENTRY_SEED, Entry, migration_context, processor::err};
use starkraft_verifier_interface::instruction::{initialize_buffered_data, initialize_data, write_data};
use stark_verifier::state::VerifierState;
use starkraft_verifier_interface::state::{MAX_CHUNKS, MAX_PROOF_BUFFER, SESSION_LEN, STATE_OFFSET, STATUS_CONSUMED, STATUS_VERIFIED, SessionHeader, header, receipt_hash};

const STARK: Pubkey = Pubkey::new_from_array(*starkraft_registry::STARK_PROGRAM_ID.as_array());
const REG: Pubkey = Pubkey::new_from_array([0x61; 32]);
/// A second deployment of the registry.
const REG2: Pubkey = Pubkey::new_from_array([0x67; 32]);
const SESSION: Pubkey = Pubkey::new_from_array([0x62; 32]);
const PAYER: Pubkey = Pubkey::new_from_array([0x63; 32]);
const AUTH: Pubkey = Pubkey::new_from_array([0x64; 32]);
const OTHER: Pubkey = Pubkey::new_from_array([0x65; 32]);
/// A verified preimage-proof (config 34) session.
const PREIMAGE: Pubkey = Pubkey::new_from_array([0x66; 32]);
const ALG: u16 = starkraft_registry::PqAlg::Falcon512 as u16;
const PQ_HASH: [u8; 32] = [7u8; 32];
const NOW: u64 = 100;
const EXP: u64 = 10_000;
const LAMPORTS: u64 = 1 << 40;

fn mollusk(slot: u64) -> Mollusk {
    unsafe { std::env::set_var("SBF_OUT_DIR", concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy")) };
    let mut m = Mollusk::new(&REG, "starkraft_registry");
    m.add_program(&STARK, "starkraft_verifier");
    m.add_program(&REG2, "starkraft_registry");
    m.compute_budget.compute_unit_limit = 1_400_000;
    m.warp_to_slot(slot);
    m
}

fn system_acc(lamports: u64) -> Account {
    Account { lamports, ..Default::default() }
}

fn stark_acc(data: Vec<u8>) -> Account {
    Account { lamports: LAMPORTS, data, owner: STARK, executable: false, rent_epoch: 0 }
}

/// Session data of a buffered proof at each stage.
struct Sessions {
    fresh: Vec<u8>,
    written: Vec<u8>,
    verified: Vec<u8>,
    consumed: Vec<u8>,
}

struct Fx {
    old_pubkey: [u8; 32],
    entry: Pubkey,
    key: Sessions,
    /// A real config-34 proof's session stages.
    preimage: Sessions,
    preimage_digest: [u8; 64],
    ctx: [u8; 32],
}

/// Writes `wire` into a buffered session through the verifier and records its stages.
fn sessions(m: &Mollusk, config: u16, digest: &[u8; 64], ctx: &[u8; 32], wire: &[u8]) -> Sessions {
    let cfg = stark_verifier::config_by_id(config).unwrap();
    let chunk = 3840;
    let size = starkraft_verifier_interface::state::buffered_len(wire.len(), chunk).unwrap();
    let mut a = vec![(SESSION, stark_acc(vec![0; size])), (AUTH, system_acc(LAMPORTS))];
    let fresh = a[0].1.data.clone();
    let hashes = starkraft_verifier_interface::state::chunk_hashes::<HostSha256>(wire, chunk);
    let init = vec![AccountMeta::new(SESSION, true), AccountMeta::new_readonly(AUTH, false)];
    run_ok(m, &mut a, initialize_buffered_data(config, EXP, digest, ctx, chunk as u32, wire.len() as u32, &hashes), init);
    for (i, piece) in wire.chunks(chunk).enumerate() {
        run_ok(m, &mut a, write_data(i as u32, piece), vec![AccountMeta::new(SESSION, false)]);
    }
    let written = a[0].1.data.clone();
    for _ in 0..=cfg.buffered_cuts().len() {
        run_ok(m, &mut a, vec![6u8], vec![AccountMeta::new(SESSION, false)]);
    }
    let verified = a[0].1.data.clone();
    assert_eq!(header(&verified).unwrap().status, STATUS_VERIFIED);
    run_ok(m, &mut a, consume_data(ctx), vec![AccountMeta::new(SESSION, false), AccountMeta::new_readonly(AUTH, true)]);
    let consumed = a[0].1.data.clone();
    assert_eq!(header(&consumed).unwrap().status, STATUS_CONSUMED);
    Sessions { fresh, written, verified, consumed }
}

fn run_ok(m: &Mollusk, a: &mut Vec<(Pubkey, Account)>, data: Vec<u8>, metas: Vec<AccountMeta>) {
    let r = m.process_instruction(&Instruction { program_id: STARK, accounts: metas, data }, a);
    assert_eq!(r.raw_result, Ok(()), "setup instruction failed");
    *a = r.resulting_accounts;
}

fn consume_data(ctx: &[u8; 32]) -> Vec<u8> {
    let mut d = vec![4u8];
    d.extend_from_slice(ctx);
    d
}

const STATUS_AT: usize = core::mem::offset_of!(SessionHeader, status);
const RECEIPT_AT: usize = core::mem::offset_of!(SessionHeader, receipt);

/// Writes what a completed verification writes into the header: the
/// receipt and the status (program/src/processor.rs, `finalize` /
/// `verify_buffered`).
fn mark(data: &[u8], status: u32, config: u16, digest: &[u8; 64], ctx: &[u8; 32]) -> Vec<u8> {
    let mut d = data.to_vec();
    d[RECEIPT_AT..RECEIPT_AT + 32].copy_from_slice(&receipt_hash::<HostSha256>(config, digest, ctx));
    d[STATUS_AT..STATUS_AT + 4].copy_from_slice(&status.to_le_bytes());
    d
}

/// A key-proof session: initialized by the verifier, then marked (see the module docs).
fn key_sessions(m: &Mollusk, digest: &[u8; 64], ctx: &[u8; 32]) -> Sessions {
    let mut a = vec![(SESSION, stark_acc(vec![0; SESSION_LEN])), (AUTH, system_acc(LAMPORTS))];
    let fresh = a[0].1.data.clone();
    let init = vec![AccountMeta::new(SESSION, true), AccountMeta::new_readonly(AUTH, false)];
    run_ok(m, &mut a, initialize_data(33, EXP, digest, ctx, &[0x77; 32]), init);
    let written = a[0].1.data.clone();
    let verified = mark(&written, STATUS_VERIFIED, 33, digest, ctx);
    // The real Consume on the marked session.
    a[0].1.data = verified.clone();
    run_ok(m, &mut a, consume_data(ctx), vec![AccountMeta::new(SESSION, false), AccountMeta::new_readonly(AUTH, true)]);
    let consumed = a[0].1.data.clone();
    assert_eq!(header(&consumed).unwrap().status, STATUS_CONSUMED);
    Sessions { fresh, written, verified, consumed }
}

fn fx() -> &'static Fx {
    static F: OnceLock<Fx> = OnceLock::new();
    F.get_or_init(|| {
        let m = mollusk(NOW);
        let seed = [0x5au8; 32];
        let statement = sha512_air::keyed::trace::statement(&seed);
        let old_pubkey = sha512_air::ec::affine::compress(statement[..32].try_into().unwrap(), statement[32..].try_into().unwrap());
        let ctx = migration_context::<HostSha256>(&REG.to_bytes(), &old_pubkey, ALG, &PQ_HASH);
        let key = key_sessions(&m, &statement, &ctx);
        // A real preimage proof carrying the same context.
        let (pd, pw) = stark_prover::stream::prove(stark_verifier::config_by_id(34).unwrap(), &[3u8; 32], &ctx).unwrap();
        let preimage = sessions(&m, 34, &pd, &ctx, &pw);
        let (entry, _) = Pubkey::find_program_address(&[ENTRY_SEED, &old_pubkey], &REG);
        Fx { old_pubkey, entry, key, preimage, preimage_digest: pd, ctx }
    })
}

/// Marking a written session reproduces the verifier's own header and
/// statement for a real proof; only the chain/progress fields differ, which
/// the registry does not read.
#[test]
fn marking_matches_the_verifier() {
    let fx = fx();
    let p = &fx.preimage;
    let real = &p.verified;
    let marked = mark(&p.written, STATUS_VERIFIED, 34, &fx.preimage_digest, &fx.ctx);
    let (hm, hr) = (header(&marked).unwrap(), header(real).unwrap());
    assert_eq!(
        (hm.magic, hm.authority, hm.expiration_slot, hm.status, hm.config_id, hm.receipt, hm.buf_len),
        (hr.magic, hr.authority, hr.expiration_slot, hr.status, hr.config_id, hr.receipt, hr.buf_len)
    );
    let st = |d: &[u8]| {
        let at = |off: usize, len: usize| d[STATE_OFFSET + off..STATE_OFFSET + off + len].to_vec();
        (at(core::mem::offset_of!(VerifierState, digest), 64), at(core::mem::offset_of!(VerifierState, context), 32))
    };
    assert_eq!(st(&marked), st(real));
    // The real verifier, given the marked session, consumes it like a real one.
    assert_eq!(header(&fx.key.consumed).unwrap().receipt, header(&fx.key.verified).unwrap().receipt);
}

fn register_data(alg: u16, pq_hash: &[u8; 32]) -> Vec<u8> {
    let mut d = vec![starkraft_registry::instruction::REGISTER];
    d.extend_from_slice(&alg.to_le_bytes());
    d.extend_from_slice(pq_hash);
    d
}

#[derive(Clone)]
struct Case {
    accounts: Vec<(Pubkey, Account)>,
    metas: Vec<AccountMeta>,
    data: Vec<u8>,
    expired: bool,
    program: Pubkey,
}

fn base(fx: &Fx) -> Case {
    let (sys, sys_acc) = keyed_account_for_system_program();
    let accounts = vec![
        (fx.entry, system_acc(0)),
        (SESSION, stark_acc(fx.key.verified.clone())),
        (PAYER, system_acc(LAMPORTS)),
        (sys, sys_acc),
        (OTHER, system_acc(0)),
        (PREIMAGE, stark_acc(fx.preimage.verified.clone())),
        (STARK, create_program_account_loader_v3(&STARK)),
    ];
    let metas = vec![
        AccountMeta::new(fx.entry, false),
        AccountMeta::new_readonly(SESSION, false),
        AccountMeta::new(PAYER, true),
        AccountMeta::new_readonly(sys, false),
    ];
    Case { accounts, metas, data: register_data(ALG, &PQ_HASH), expired: false, program: REG }
}

fn run(now: &Mollusk, later: &Mollusk, case: &Case) -> mollusk_svm::result::InstructionResult {
    let m = if case.expired { later } else { now };
    m.process_instruction(&Instruction { program_id: case.program, accounts: case.metas.clone(), data: case.data.clone() }, &case.accounts)
}

fn acc_mut<'a>(accounts: &'a mut [(Pubkey, Account)], k: &Pubkey) -> &'a mut Account {
    &mut accounts.iter_mut().find(|(kk, _)| kk == k).unwrap().1
}

/// The entry account after a successful registration.
fn registered_entry(fx: &Fx) -> Account {
    static E: OnceLock<Account> = OnceLock::new();
    E.get_or_init(|| {
        let m = mollusk(NOW);
        let case = base(fx);
        let r = run(&m, &m, &case);
        assert_eq!(r.raw_result, Ok(()));
        r.resulting_accounts.into_iter().find(|(k, _)| *k == fx.entry).unwrap().1
    })
    .clone()
}

// ------------------------------------------------------------ the matrix

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Entry,
    Session,
    Payer,
    System,
}

const SLOTS: [Role; 4] = [Role::Entry, Role::Session, Role::Payer, Role::System];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Missing,
    WrongOwner,
    TooSmall,
    TooLarge,
    ZeroLen,
    NotSigner,
    NotWritable,
    /// Replaced by the account in slot `n`.
    Duplicate(usize),
    /// Another key (entry: not the PDA; session: a verified preimage proof; payer: a stranger; system: a random account).
    WrongKey,
    Uninitialized,
    /// Initialized, not verified.
    Verifying,
    Consumed,
    Expired,
    Closed,
    /// Session owned by another program that could hold the same bytes (the registry itself).
    WrongVerifier,
    /// A sysvar (Clock) in the system program's slot.
    WrongSysvar,
    /// The verifier program in the system program's slot.
    WrongProgram,
    /// The entry already registered.
    Registered,
    /// A payer without lamports.
    Unfunded,
}

const KINDS: [Kind; 22] = [
    Kind::Missing,
    Kind::WrongOwner,
    Kind::TooSmall,
    Kind::TooLarge,
    Kind::ZeroLen,
    Kind::NotSigner,
    Kind::NotWritable,
    Kind::Duplicate(0),
    Kind::Duplicate(1),
    Kind::Duplicate(2),
    Kind::Duplicate(3),
    Kind::WrongKey,
    Kind::Uninitialized,
    Kind::Verifying,
    Kind::Consumed,
    Kind::Expired,
    Kind::Closed,
    Kind::WrongVerifier,
    Kind::WrongSysvar,
    Kind::WrongProgram,
    Kind::Registered,
    Kind::Unfunded,
];

#[derive(Debug)]
enum Expect {
    Fail(InstructionError),
    /// Succeeds by design (reason).
    Allowed(&'static str),
    /// Not applicable (reason).
    Na(&'static str),
}

fn c(code: u32) -> Expect {
    Expect::Fail(InstructionError::Custom(code))
}

/// The applicability rules and expected errors.
fn expect(role: Role, kind: Kind) -> Expect {
    use Expect::{Allowed, Fail, Na};
    use InstructionError as E;
    use Kind::*;
    if kind == Duplicate(SLOTS.iter().position(|&r| r == role).unwrap()) {
        return Na("the account itself");
    }
    if kind == Missing {
        #[allow(deprecated)] // what the runtime still reports for `ProgramError::NotEnoughAccountKeys`
        return Fail(E::NotEnoughAccountKeys);
    }
    match role {
        Role::Entry => match kind {
            // Anything but an empty system account at the PDA is "registered".
            WrongOwner | TooLarge | Registered => c(err::ALREADY_REGISTERED),
            TooSmall | ZeroLen => Na("the entry must be empty"),
            NotSigner => Na("the PDA signs through the program"),
            // The rent transfer to a read-only account (system CPI).
            NotWritable => Fail(E::PrivilegeEscalation),
            Duplicate(_) | WrongKey => c(err::WRONG_ENTRY_ADDRESS),
            _ => Na("not an entry substitution"),
        },
        Role::Session => match kind {
            WrongOwner | WrongVerifier => c(err::WRONG_VERIFIER),
            TooSmall | TooLarge | ZeroLen => Fail(E::InvalidAccountData),
            NotSigner | NotWritable => Na("read-only, no signature"),
            // System-owned entry / payer, native-loader-owned system program.
            Duplicate(_) => c(err::WRONG_VERIFIER),
            WrongKey => c(err::NOT_A_KEY_PROOF),
            Uninitialized | Verifying | Closed => c(err::NOT_VERIFIED),
            Consumed => Allowed("a consumed session is still a verified statement; the entry PDA makes registration single-use"),
            Expired => Allowed("the registry does not check expiry: a verified session registers until it is closed"),
            _ => Na("not a session substitution"),
        },
        Role::Payer => match kind {
            NotSigner => Fail(E::MissingRequiredSignature),
            // The system program debits a read-only payer.
            NotWritable => Fail(E::PrivilegeEscalation),
            // System `Transfer` from an account owned by another program.
            WrongOwner => Fail(E::ExternalAccountLamportSpend),
            // System `Transfer` from an account carrying data (the session too).
            TooLarge | Duplicate(1) => Fail(E::InvalidArgument),
            // `SystemError::ResultWithNegativeLamports` (Custom(1), the same
            // number as the registry's WRONG_VERIFIER): the empty PDA as
            // payer (a top-level PDA signature is impossible anyway) and an
            // unfunded payer.
            Duplicate(0) | Unfunded => Fail(E::Custom(1)),
            // The system program as the debited account (executable).
            Duplicate(3) => Fail(E::InvalidArgument),
            TooSmall | ZeroLen => Na("the payer is a plain system account"),
            WrongKey => Na("any fee payer may register"),
            _ => Na("not a payer substitution"),
        },
        Role::System => match kind {
            Duplicate(_) | WrongKey | WrongSysvar | WrongProgram => c(err::WRONG_SYSTEM_PROGRAM),
            WrongOwner | TooSmall | TooLarge | ZeroLen => Na("checked by address"),
            NotSigner | NotWritable => Na("program account"),
            _ => Na("not a program substitution"),
        },
    }
}

fn substitute(fx: &Fx, slot: usize, kind: Kind, mut case: Case) -> Case {
    let key = case.metas[slot].pubkey;
    match kind {
        Kind::Missing => {
            case.metas.remove(slot);
        }
        Kind::WrongOwner => acc_mut(&mut case.accounts, &key).owner = Pubkey::new_unique(),
        Kind::WrongVerifier => acc_mut(&mut case.accounts, &key).owner = REG,
        Kind::TooSmall => acc_mut(&mut case.accounts, &key).data.truncate(SESSION_LEN - 1),
        Kind::TooLarge => {
            let len = if SLOTS[slot] == Role::Session { SESSION_LEN + MAX_PROOF_BUFFER + 32 * MAX_CHUNKS + 1 } else { ENTRY_LEN };
            acc_mut(&mut case.accounts, &key).data.resize(len, 0)
        }
        Kind::ZeroLen => acc_mut(&mut case.accounts, &key).data.clear(),
        Kind::NotSigner => case.metas[slot].is_signer = false,
        Kind::NotWritable => case.metas[slot].is_writable = false,
        Kind::Duplicate(n) => case.metas[slot].pubkey = case.metas[n].pubkey,
        Kind::WrongKey => {
            case.metas[slot].pubkey = match SLOTS[slot] {
                Role::Session => PREIMAGE,
                _ => OTHER,
            }
        }
        Kind::Uninitialized => acc_mut(&mut case.accounts, &key).data = fx.key.fresh.clone(),
        Kind::Verifying => acc_mut(&mut case.accounts, &key).data = fx.key.written.clone(),
        Kind::Consumed => acc_mut(&mut case.accounts, &key).data = fx.key.consumed.clone(),
        Kind::Closed => {
            let a = acc_mut(&mut case.accounts, &key);
            a.data.fill(0);
            a.lamports = 0;
        }
        Kind::Expired => case.expired = true,
        Kind::WrongSysvar => {
            let (k, a) = mollusk(NOW).sysvars.keyed_account_for_clock_sysvar();
            case.accounts.push((k, a));
            case.metas[slot].pubkey = k;
        }
        Kind::WrongProgram => case.metas[slot].pubkey = STARK,
        Kind::Registered => *acc_mut(&mut case.accounts, &key) = registered_entry(fx),
        Kind::Unfunded => acc_mut(&mut case.accounts, &key).lamports = 0,
    }
    case
}

#[test]
fn register_substitution_matrix() {
    let fx = fx();
    let (now, later) = (mollusk(NOW), mollusk(EXP + 1));
    let r = run(&now, &later, &base(fx));
    assert_eq!(r.raw_result, Ok(()), "base case");
    assert!(r.program_result.is_ok(), "base case");
    let (mut failed, mut allowed, mut na) = (0, 0, 0);
    for (slot, &role) in SLOTS.iter().enumerate() {
        for kind in KINDS {
            let what = format!("Register / {role:?} / {kind:?}");
            match expect(role, kind) {
                Expect::Na(why) => {
                    println!("n/a {what}: {why}");
                    na += 1;
                }
                Expect::Allowed(why) => {
                    let case = substitute(fx, slot, kind, base(fx));
                    let r = run(&now, &later, &case);
                    assert_eq!(r.raw_result, Ok(()), "{what}: expected to succeed ({why})");
                    assert!(r.program_result.is_ok(), "{what}");
                    allowed += 1;
                }
                Expect::Fail(want) => {
                    let case = substitute(fx, slot, kind, base(fx));
                    let r = run(&now, &later, &case);
                    assert_eq!(r.raw_result, Err(want), "{what}");
                    assert!(!r.program_result.is_ok(), "{what}");
                    assert_eq!(r.resulting_accounts, case.accounts, "{what}: accounts changed on failure");
                    failed += 1;
                }
            }
        }
    }
    println!(
        "registry matrix: 1 instruction, {} slots, {} kinds = {} cells: {failed} rejected, {allowed} allowed by design, {na} not applicable",
        SLOTS.len(),
        KINDS.len(),
        SLOTS.len() * KINDS.len()
    );
    assert_eq!(failed + allowed + na, SLOTS.len() * KINDS.len());
}

#[test]
fn register_transitions() {
    let fx = fx();
    let m = mollusk(NOW);
    let reject = |case: &Case, want: InstructionError, what: &str| {
        let r = run(&m, &m, case);
        assert_eq!(r.raw_result, Err(want), "{what}");
        assert_eq!(r.resulting_accounts, case.accounts, "{what}: accounts changed on failure");
    };
    // Instruction data bound into the context, and malformed data.
    for (alg, hash, what) in [(ALG, [8u8; 32], "other pq key"), (starkraft_registry::PqAlg::MlDsa44 as u16, PQ_HASH, "other alg")] {
        let mut case = base(fx);
        case.data = register_data(alg, &hash);
        reject(&case, InstructionError::Custom(err::CONTEXT_MISMATCH), what);
    }
    let mut case = base(fx);
    case.data = register_data(99, &PQ_HASH);
    reject(&case, InstructionError::Custom(err::UNKNOWN_ALGORITHM), "unknown alg");
    for len in [0usize, 1, 34] {
        let mut case = base(fx);
        case.data.truncate(1 + len);
        if len == 34 {
            case.data.push(0);
        }
        reject(&case, InstructionError::InvalidInstructionData, "data length");
    }
    let mut case = base(fx);
    case.data[0] = 1;
    reject(&case, InstructionError::InvalidInstructionData, "unknown tag");
    // The proof names the registry: another deployment cannot use it (its
    // entry PDA differs too, but the context is checked first).
    let mut case = base(fx);
    case.program = REG2;
    let (e2, _) = Pubkey::find_program_address(&[ENTRY_SEED, &fx.old_pubkey], &REG2);
    case.accounts.push((e2, system_acc(0)));
    case.metas[0].pubkey = e2;
    reject(&case, InstructionError::Custom(err::CONTEXT_MISMATCH), "other registry");

    // Register once; then neither the same, a consumed nor an expired session registers again.
    let mut case = base(fx);
    let r = run(&m, &m, &case);
    assert_eq!(r.raw_result, Ok(()));
    case.accounts = r.resulting_accounts;
    let entry = &case.accounts[0].1;
    assert_eq!((entry.owner, entry.data.len()), (REG, ENTRY_LEN));
    let e = Entry::from_bytes(&entry.data).unwrap();
    assert_eq!((e.old_pubkey, e.pq_key_hash, e.config_id, e.alg), (fx.old_pubkey, PQ_HASH, 33, ALG));
    reject(&case, InstructionError::Custom(err::ALREADY_REGISTERED), "register twice");
    acc_mut(&mut case.accounts, &SESSION).data = fx.key.consumed.clone();
    reject(&case, InstructionError::Custom(err::ALREADY_REGISTERED), "register twice (consumed)");
    let later = mollusk(EXP + 1);
    let r = later.process_instruction(&Instruction { program_id: REG, accounts: case.metas.clone(), data: case.data.clone() }, &case.accounts);
    assert_eq!(r.raw_result, Err(InstructionError::Custom(err::ALREADY_REGISTERED)), "register twice (expired)");

    // A PDA pre-funded to the rent minimum needs no transfer: the payer is
    // then neither debited nor required to be writable (by design: it pays nothing).
    let rent = solana_rent::Rent::default().minimum_balance(ENTRY_LEN);
    for funded in [rent, rent + 1, rent - 1] {
        let mut case = base(fx);
        case.accounts[0].1.lamports = funded;
        case.metas[2].is_writable = false;
        let r = run(&m, &m, &case);
        if funded >= rent {
            assert_eq!(r.raw_result, Ok(()), "pre-funded {funded}");
            assert_eq!(r.resulting_accounts[2].1.lamports, LAMPORTS);
            assert_eq!(r.resulting_accounts[0].1.lamports, funded);
        } else {
            assert_eq!(r.raw_result, Err(InstructionError::PrivilegeEscalation), "pre-funded {funded}");
            case.metas[2].is_writable = true;
            let r = run(&m, &m, &case);
            assert_eq!(r.raw_result, Ok(()), "shortfall {funded}");
            assert_eq!(r.resulting_accounts[2].1.lamports, LAMPORTS - 1);
        }
    }

    // A closed session cannot register, even revived with lamports.
    let mut case = base(fx);
    acc_mut(&mut case.accounts, &SESSION).data.fill(0);
    reject(&case, InstructionError::Custom(err::NOT_VERIFIED), "revived closed session");
}
