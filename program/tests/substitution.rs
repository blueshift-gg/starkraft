//! Account-substitution matrix and session state transitions for the sBPF
//! verifier. Requires `cargo-build-sbf --manifest-path program/Cargo.toml`.
//!
//! The matrix is table-driven: every instruction x account slot x
//! substitution kind is either expected to fail with a specific error (and
//! leave every account unchanged), explicitly allowed by design, or not
//! applicable (with the reason). Each instruction's unmodified base case is
//! checked to succeed first, so a failure is attributable to the substitution.
//! Session states are produced by real instructions over a streamed proof
//! (streaming and buffered), except the `WrongKey` session (another
//! authority), whose header is patched.

use std::sync::OnceLock;

use mollusk_svm::Mollusk;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_pubkey::Pubkey;
use stark_protocol::StarkParams;
use stark_protocol::hash::HostSha256;
use starkraft_verifier_interface::instruction::{chunk_data, initialize_buffered_data, initialize_data, write_data};
use starkraft_verifier_interface::state::{
    MAX_CHUNKS, MAX_PROOF_BUFFER, MIN_CHUNK_LEN, SESSION_LEN, STATUS_CONSUMED, STATUS_VERIFIED, STATUS_VERIFYING, buffered_len, chunk_hashes, header,
};

/// `processor::err` (the program crate is a cdylib only).
mod err {
    pub const BAD_SESSION: u32 = 1;
    pub const EXPIRED: u32 = 2;
    pub const WRONG_OFFSET: u32 = 3;
    pub const NOT_COMPLETE: u32 = 4;
    pub const WRONG_STATUS: u32 = 5;
    pub const CONTEXT_MISMATCH: u32 = 6;
    pub const NOT_AUTHORITY: u32 = 7;
    pub const WRONG_MODE: u32 = 8;
    pub const CHAIN_MISMATCH: u32 = 10;
    pub const ALREADY_WRITTEN: u32 = 11;
}

const PARAMS: StarkParams = StarkParams::PREIMAGE_B1024_Q15_P100;
const CONFIG: u16 = PARAMS.config_id;
const PID: Pubkey = Pubkey::new_from_array([0x51; 32]);
const SESSION: Pubkey = Pubkey::new_from_array([0x52; 32]);
const AUTH: Pubkey = Pubkey::new_from_array([0x53; 32]);
/// A stranger (system account, may sign).
const OTHER: Pubkey = Pubkey::new_from_array([0x54; 32]);
/// Another session, whose authority is `OTHER`.
const FOREIGN: Pubkey = Pubkey::new_from_array([0x55; 32]);
const NOW: u64 = 100;
const EXP: u64 = 10_000;
const LAMPORTS: u64 = 1 << 30;

// ---------------------------------------------------------------- fixtures

/// Session account data at each stage of its life.
#[derive(Clone)]
struct States {
    fresh: Vec<u8>,
    init: Vec<u8>,
    /// Every chunk accepted (streamed / written), not yet verified.
    ready: Vec<u8>,
    verified: Vec<u8>,
    consumed: Vec<u8>,
}

struct Fx {
    ctx: [u8; 32],
    digest: [u8; 64],
    wire: Vec<u8>,
    /// Streaming plan and chain.
    plan: Vec<(usize, usize)>,
    links: Vec<[u8; 32]>,
    /// Buffered chunk length and chunk table.
    bchunk: usize,
    bhashes: Vec<[u8; 32]>,
    s: States,
    b: States,
}

fn mollusk(slot: u64) -> Mollusk {
    unsafe { std::env::set_var("SBF_OUT_DIR", concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy")) };
    let mut m = Mollusk::new(&PID, "starkraft_verifier");
    m.compute_budget.compute_unit_limit = 1_400_000;
    m.warp_to_slot(slot);
    m
}

fn session_acc(data: Vec<u8>) -> Account {
    Account { lamports: LAMPORTS, data, owner: PID, executable: false, rent_epoch: 0 }
}

fn system_acc() -> Account {
    Account { lamports: LAMPORTS, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }
}

fn ix(data: Vec<u8>, metas: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: PID, accounts: metas, data }
}

/// Runs an instruction that must succeed and applies its result.
fn apply(m: &Mollusk, accounts: &mut Vec<(Pubkey, Account)>, data: Vec<u8>, metas: Vec<AccountMeta>) {
    let r = m.process_instruction(&ix(data, metas), accounts);
    assert_eq!(r.raw_result, Ok(()), "setup instruction failed");
    assert!(r.program_result.is_ok());
    *accounts = r.resulting_accounts;
}

/// Runs an instruction that must fail with `want` and leave every account as it was.
fn reject(m: &Mollusk, accounts: &[(Pubkey, Account)], data: Vec<u8>, metas: Vec<AccountMeta>, want: InstructionError, what: &str) {
    let r = m.process_instruction(&ix(data, metas), accounts);
    assert_eq!(r.raw_result, Err(want), "{what}");
    assert_eq!(r.resulting_accounts, accounts, "{what}: accounts changed on failure");
}

fn data_of<'a>(accounts: &'a [(Pubkey, Account)], k: &Pubkey) -> &'a [u8] {
    &accounts.iter().find(|(kk, _)| kk == k).unwrap().1.data
}

fn acc_mut<'a>(accounts: &'a mut [(Pubkey, Account)], k: &Pubkey) -> &'a mut Account {
    &mut accounts.iter_mut().find(|(kk, _)| kk == k).unwrap().1
}

/// `Initialize` (streaming) or `InitializeBuffered` (buffered) with the fixture's commitment.
fn init_ix(fx: &Fx, buffered: bool) -> (Vec<u8>, Vec<AccountMeta>) {
    let d = if buffered {
        initialize_buffered_data(CONFIG, EXP, &fx.digest, &fx.ctx, fx.bchunk as u32, fx.wire.len() as u32, &fx.bhashes)
    } else {
        initialize_data(CONFIG, EXP, &fx.digest, &fx.ctx, &fx.links[0])
    };
    (d, vec![AccountMeta::new(SESSION, true), AccountMeta::new_readonly(AUTH, false)])
}

/// Byte range of buffered chunk `i`.
fn bpiece(fx: &Fx, i: usize) -> &[u8] {
    &fx.wire[i * fx.bchunk..((i + 1) * fx.bchunk).min(fx.wire.len())]
}

/// Chunk `i` of the plan (streaming `Verify` or buffered `Write`).
fn chunk_ix(fx: &Fx, buffered: bool, i: usize) -> (Vec<u8>, Vec<AccountMeta>) {
    if buffered {
        return (write_data(i as u32, bpiece(fx, i)), vec![AccountMeta::new(SESSION, false)]);
    }
    let (off, len) = fx.plan[i];
    (chunk_data(off as u32, &fx.links[i + 1], &fx.wire[off..off + len]), vec![AccountMeta::new(SESSION, false)])
}

/// Account size of the fixture's buffered session.
fn blen(fx: &Fx) -> usize {
    buffered_len(fx.wire.len(), fx.bchunk).unwrap()
}

fn consume_ix(ctx: &[u8; 32]) -> (Vec<u8>, Vec<AccountMeta>) {
    let mut d = vec![4u8];
    d.extend_from_slice(ctx);
    (d, vec![AccountMeta::new(SESSION, false), AccountMeta::new_readonly(AUTH, true)])
}

fn close_ix() -> (Vec<u8>, Vec<AccountMeta>) {
    (vec![5u8], vec![AccountMeta::new(SESSION, false), AccountMeta::new(AUTH, false)])
}

fn fx() -> &'static Fx {
    static F: OnceLock<Fx> = OnceLock::new();
    F.get_or_init(|| {
        let ctx = [0x42u8; 32];
        let cfg = stark_verifier::config_by_id(CONFIG).unwrap();
        let (digest, wire) = stark_prover::stream::prove(cfg, &[7u8; 32], &ctx).unwrap();
        let plan = stark_solver::scheduler::plan(cfg, wire.len(), 980);
        let links = stark_solver::scheduler::chain_for(&wire, &plan);
        let bchunk = 3840;
        let bhashes = chunk_hashes::<HostSha256>(&wire, bchunk);
        let mut f = Fx { ctx, digest, wire, plan, links, bchunk, bhashes, s: empty_states(), b: empty_states() };
        let m = mollusk(NOW);
        for buffered in [false, true] {
            let len = if buffered { blen(&f) } else { SESSION_LEN };
            let mut a = vec![(SESSION, session_acc(vec![0; len])), (AUTH, system_acc())];
            let mut st = States { fresh: a[0].1.data.clone(), ..empty_states() };
            let (d, ms) = init_ix(&f, buffered);
            apply(&m, &mut a, d, ms);
            st.init = a[0].1.data.clone();
            let n = if buffered { f.bhashes.len() } else { f.plan.len() };
            // Buffered chunks are written last to first (any order works).
            for k in 0..n {
                let i = if buffered { n - 1 - k } else { k };
                let (d, ms) = chunk_ix(&f, buffered, i);
                apply(&m, &mut a, d, ms);
            }
            st.ready = a[0].1.data.clone();
            if buffered {
                for _ in 0..=cfg.buffered_cuts().len() {
                    apply(&m, &mut a, vec![6u8], vec![AccountMeta::new(SESSION, false)]);
                }
            } else {
                apply(&m, &mut a, vec![3u8], vec![AccountMeta::new(SESSION, false)]);
            }
            st.verified = a[0].1.data.clone();
            assert_eq!(header(&st.verified).unwrap().status, STATUS_VERIFIED);
            let (d, ms) = consume_ix(&f.ctx);
            apply(&m, &mut a, d, ms);
            st.consumed = a[0].1.data.clone();
            assert_eq!(header(&st.consumed).unwrap().status, STATUS_CONSUMED);
            if buffered {
                f.b = st;
            } else {
                f.s = st;
            }
        }
        f
    })
}

fn empty_states() -> States {
    States { fresh: vec![], init: vec![], ready: vec![], verified: vec![], consumed: vec![] }
}

// ------------------------------------------------------------ the matrix

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ix {
    Initialize,
    InitializeBuffered,
    Write,
    Verify,
    Finalize,
    Consume,
    Close,
    VerifyBuffered,
}

const IXS: [Ix; 8] = [Ix::Initialize, Ix::InitializeBuffered, Ix::Write, Ix::Verify, Ix::Finalize, Ix::Consume, Ix::Close, Ix::VerifyBuffered];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    Session,
    /// `Initialize`'s refund address / `Consume`'s signer.
    Authority,
    /// `Close`'s refund recipient.
    Recipient,
}

impl Ix {
    fn slots(self) -> &'static [Role] {
        match self {
            Ix::Initialize | Ix::InitializeBuffered | Ix::Consume => &[Role::Session, Role::Authority],
            Ix::Close => &[Role::Session, Role::Recipient],
            _ => &[Role::Session],
        }
    }
    /// Whether the instruction operates on buffered sessions.
    fn buffered(self) -> bool {
        matches!(self, Ix::InitializeBuffered | Ix::Write | Ix::VerifyBuffered)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// The account is left out of the instruction.
    Missing,
    WrongOwner,
    /// One byte shorter than a streaming session.
    TooSmall,
    /// One byte beyond the largest buffered session.
    TooLarge,
    ZeroLen,
    NotSigner,
    NotWritable,
    /// Replaced by the instruction's other account.
    Duplicate,
    /// Another key (a stranger; for the session slot, a session of another authority).
    WrongKey,
    /// Zeroed, program-owned, correct size.
    Uninitialized,
    /// Initialized, verification not complete.
    Verifying,
    Verified,
    Consumed,
    /// Clock past the session's expiration slot.
    Expired,
    /// Closed (zeroed, no lamports).
    Closed,
    /// A session of the other mode (streaming vs buffered) at the same stage.
    WrongMode,
    /// A sysvar or system-program account in place of the expected one.
    WrongSysvar,
}

const KINDS: [Kind; 17] = [
    Kind::Missing,
    Kind::WrongOwner,
    Kind::TooSmall,
    Kind::TooLarge,
    Kind::ZeroLen,
    Kind::NotSigner,
    Kind::NotWritable,
    Kind::Duplicate,
    Kind::WrongKey,
    Kind::Uninitialized,
    Kind::Verifying,
    Kind::Verified,
    Kind::Consumed,
    Kind::Expired,
    Kind::Closed,
    Kind::WrongMode,
    Kind::WrongSysvar,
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
fn expect(ix: Ix, role: Role, kind: Kind) -> Expect {
    use Expect::{Allowed, Fail, Na};
    use InstructionError as E;
    use Ix::*;
    use Kind::*;
    if kind == WrongSysvar {
        return Na("no sysvar or program accounts: the clock is read with a syscall, no CPI");
    }
    if kind == Missing {
        #[allow(deprecated)] // what the runtime still reports for `ProgramError::NotEnoughAccountKeys`
        return Fail(E::NotEnoughAccountKeys);
    }
    match role {
        Role::Session => match kind {
            WrongOwner => Fail(E::IncorrectProgramId),
            TooSmall | TooLarge | ZeroLen | NotWritable => Fail(E::InvalidAccountData),
            NotSigner if matches!(ix, Initialize | InitializeBuffered) => Fail(E::MissingRequiredSignature),
            NotSigner => Na("the session does not sign"),
            Duplicate => match ix {
                Initialize | InitializeBuffered => Fail(E::InvalidArgument),
                // The authority (a system account) in the session slot.
                Consume | Close => Fail(E::IncorrectProgramId),
                _ => Na("single-account instruction"),
            },
            WrongKey => match ix {
                Consume | Close => c(err::NOT_AUTHORITY),
                _ => Na("permissionless: another session is just another session"),
            },
            Uninitialized => match ix {
                Initialize | InitializeBuffered => Na("the base case"),
                Write | Verify | Close => c(err::BAD_SESSION),
                _ => c(err::WRONG_STATUS),
            },
            Verifying => match ix {
                Initialize | InitializeBuffered => Fail(E::AccountAlreadyInitialized),
                Write | Verify => Na("the base case"),
                Finalize | VerifyBuffered => c(err::NOT_COMPLETE),
                Consume | Close => c(err::WRONG_STATUS),
            },
            Verified => match ix {
                Initialize | InitializeBuffered => Fail(E::AccountAlreadyInitialized),
                Consume => Na("the base case"),
                _ => c(err::WRONG_STATUS),
            },
            Consumed => match ix {
                Initialize | InitializeBuffered => Fail(E::AccountAlreadyInitialized),
                Close => Na("the base case"),
                _ => c(err::WRONG_STATUS),
            },
            Expired => match ix {
                Consume => Allowed("Consume does not check expiry: a verified receipt stays consumable until closed"),
                Close => Na("expiry is what allows Close (see close_permissions)"),
                _ => c(err::EXPIRED),
            },
            Closed => match ix {
                Initialize | InitializeBuffered => Na("a closed account is a fresh one (see close_then_reuse)"),
                Write | Verify | Close => c(err::BAD_SESSION),
                _ => c(err::WRONG_STATUS),
            },
            WrongMode => match ix {
                // A fresh account of the other mode's size.
                Initialize | InitializeBuffered | Write | Verify | VerifyBuffered => c(err::WRONG_MODE),
                // Finalize does not check the mode; a buffered proof completes only inside VerifyBuffered.
                Finalize => c(err::NOT_COMPLETE),
                Consume | Close => Na("receipts are mode-independent"),
            },
            Missing | WrongSysvar => unreachable!(),
        },
        Role::Authority | Role::Recipient => match (ix, kind) {
            (_, WrongOwner | TooSmall | TooLarge | ZeroLen) => Na("only the address is used"),
            (Consume, NotSigner) => Fail(E::MissingRequiredSignature),
            (_, NotSigner) => Na("no signature required"),
            (Close, NotWritable) => Fail(E::ReadonlyLamportChange),
            (_, NotWritable) => Na("not written"),
            (Initialize | InitializeBuffered | Close, Duplicate) => Fail(E::InvalidArgument),
            (Consume, Duplicate) => c(err::NOT_AUTHORITY),
            (Initialize | InitializeBuffered, WrongKey) => Na("any address may be the refund address"),
            (_, WrongKey) => c(err::NOT_AUTHORITY),
            _ => Na("session-only substitution"),
        },
    }
}

#[derive(Clone)]
struct Case {
    accounts: Vec<(Pubkey, Account)>,
    metas: Vec<AccountMeta>,
    data: Vec<u8>,
    expired: bool,
}

fn states(fx: &Fx, buffered: bool) -> &States {
    if buffered { &fx.b } else { &fx.s }
}

fn base(fx: &Fx, ix: Ix) -> Case {
    let st = states(fx, ix.buffered());
    let (session, (data, metas)) = match ix {
        Ix::Initialize => (&st.fresh, init_ix(fx, false)),
        Ix::InitializeBuffered => (&st.fresh, init_ix(fx, true)),
        Ix::Write => (&st.init, chunk_ix(fx, true, 0)),
        Ix::Verify => (&st.init, chunk_ix(fx, false, 0)),
        Ix::Finalize => (&st.ready, (vec![3u8], vec![AccountMeta::new(SESSION, false)])),
        Ix::VerifyBuffered => (&st.ready, (vec![6u8], vec![AccountMeta::new(SESSION, false)])),
        Ix::Consume => (&st.verified, consume_ix(&fx.ctx)),
        Ix::Close => (&st.consumed, close_ix()),
    };
    let mut foreign = session_acc(session.clone());
    if !foreign.data.iter().all(|&b| b == 0) {
        foreign.data[8..40].copy_from_slice(&OTHER.to_bytes());
    }
    let accounts = vec![(SESSION, session_acc(session.clone())), (AUTH, system_acc()), (OTHER, system_acc()), (FOREIGN, foreign)];
    Case { accounts, metas, data, expired: false }
}

/// The session data of `kind`'s state for `ix`.
fn state_for(fx: &Fx, ix: Ix, kind: Kind) -> Vec<u8> {
    let buffered = if kind == Kind::WrongMode { !ix.buffered() } else { ix.buffered() };
    let st = states(fx, buffered);
    match kind {
        Kind::Uninitialized => st.fresh.clone(),
        Kind::Verifying => st.init.clone(),
        Kind::Verified => st.verified.clone(),
        Kind::Consumed => st.consumed.clone(),
        // The other mode at the base case's stage.
        Kind::WrongMode => match ix {
            Ix::Initialize | Ix::InitializeBuffered => st.fresh.clone(),
            Ix::Write | Ix::Verify => st.init.clone(),
            _ => st.ready.clone(),
        },
        _ => unreachable!(),
    }
}

fn substitute(fx: &Fx, ix: Ix, slot: usize, kind: Kind, mut case: Case) -> Case {
    let key = case.metas[slot].pubkey;
    match kind {
        Kind::Missing => {
            case.metas.remove(slot);
        }
        Kind::WrongOwner => acc_mut(&mut case.accounts, &key).owner = Pubkey::new_unique(),
        Kind::TooSmall => acc_mut(&mut case.accounts, &key).data.truncate(SESSION_LEN - 1),
        Kind::TooLarge => acc_mut(&mut case.accounts, &key).data.resize(SESSION_LEN + MAX_PROOF_BUFFER + 32 * MAX_CHUNKS + 1, 0),
        Kind::ZeroLen => acc_mut(&mut case.accounts, &key).data.clear(),
        Kind::NotSigner => case.metas[slot].is_signer = false,
        Kind::NotWritable => case.metas[slot].is_writable = false,
        Kind::Duplicate => case.metas[slot].pubkey = case.metas[1 - slot].pubkey,
        Kind::WrongKey => case.metas[slot].pubkey = if ix.slots()[slot] == Role::Session { FOREIGN } else { OTHER },
        Kind::Uninitialized | Kind::Verifying | Kind::Verified | Kind::Consumed | Kind::WrongMode => {
            acc_mut(&mut case.accounts, &key).data = state_for(fx, ix, kind)
        }
        Kind::Closed => {
            let a = acc_mut(&mut case.accounts, &key);
            a.data.fill(0);
            a.lamports = 0;
        }
        Kind::Expired => case.expired = true,
        Kind::WrongSysvar => unreachable!(),
    }
    case
}

#[test]
fn account_substitution_matrix() {
    let fx = fx();
    let (now, later) = (mollusk(NOW), mollusk(EXP + 1));
    let run = |case: &Case| {
        let m = if case.expired { &later } else { &now };
        m.process_instruction(&ix(case.data.clone(), case.metas.clone()), &case.accounts)
    };
    // Every base case succeeds.
    for ix in IXS {
        let r = run(&base(fx, ix));
        assert_eq!(r.raw_result, Ok(()), "{ix:?} base case");
        assert!(r.program_result.is_ok(), "{ix:?} base case");
    }
    let (mut failed, mut allowed, mut na) = (0, 0, 0);
    for ix in IXS {
        for (slot, &role) in ix.slots().iter().enumerate() {
            for kind in KINDS {
                let what = format!("{ix:?} / {role:?} / {kind:?}");
                match expect(ix, role, kind) {
                    Expect::Na(why) => {
                        println!("n/a {what}: {why}");
                        na += 1;
                    }
                    Expect::Allowed(why) => {
                        let case = substitute(fx, ix, slot, kind, base(fx, ix));
                        let r = run(&case);
                        assert_eq!(r.raw_result, Ok(()), "{what}: expected to succeed ({why})");
                        allowed += 1;
                    }
                    Expect::Fail(want) => {
                        let case = substitute(fx, ix, slot, kind, base(fx, ix));
                        let r = run(&case);
                        assert_eq!(r.raw_result, Err(want), "{what}");
                        assert!(!r.program_result.is_ok(), "{what}");
                        assert_eq!(r.resulting_accounts, case.accounts, "{what}: accounts changed on failure");
                        failed += 1;
                    }
                }
            }
        }
    }
    let slots: usize = IXS.iter().map(|i| i.slots().len()).sum();
    println!(
        "verifier matrix: {} instructions, {slots} slots, {} kinds = {} cells: {failed} rejected, {allowed} allowed by design, {na} not applicable",
        IXS.len(),
        KINDS.len(),
        slots * KINDS.len()
    );
    assert_eq!(failed + allowed + na, slots * KINDS.len());
}

// ------------------------------------------------- state transitions

fn session_with(st: &[u8]) -> Vec<(Pubkey, Account)> {
    vec![(SESSION, session_acc(st.to_vec())), (AUTH, system_acc()), (OTHER, system_acc())]
}

#[test]
fn reinitialize_existing_session() {
    let fx = fx();
    let m = mollusk(NOW);
    for (name, st, buffered) in [
        ("initialized", &fx.s.init, false),
        ("streamed", &fx.s.ready, false),
        ("verified", &fx.s.verified, false),
        ("consumed", &fx.s.consumed, false),
        ("buffered initialized", &fx.b.init, true),
        ("buffered written", &fx.b.ready, true),
        ("buffered verified", &fx.b.verified, true),
    ] {
        let a = session_with(st);
        // Same parameters, or another authority taking over the refund.
        let (d, ms) = init_ix(fx, buffered);
        reject(&m, &a, d.clone(), ms, InstructionError::AccountAlreadyInitialized, name);
        let ms = vec![AccountMeta::new(SESSION, true), AccountMeta::new_readonly(OTHER, false)];
        reject(&m, &a, d, ms, InstructionError::AccountAlreadyInitialized, name);
    }
}

#[test]
fn consume_twice_and_by_non_authority() {
    let fx = fx();
    let m = mollusk(NOW);
    let mut a = session_with(&fx.s.verified);
    let (d, _) = consume_ix(&fx.ctx);
    // A stranger signing, the authority not signing, the wrong context.
    let stranger = vec![AccountMeta::new(SESSION, false), AccountMeta::new_readonly(OTHER, true)];
    reject(&m, &a, d.clone(), stranger, InstructionError::Custom(err::NOT_AUTHORITY), "stranger");
    let unsigned = vec![AccountMeta::new(SESSION, false), AccountMeta::new_readonly(AUTH, false)];
    reject(&m, &a, d.clone(), unsigned, InstructionError::MissingRequiredSignature, "unsigned");
    let mut wrong = d.clone();
    wrong[1] ^= 1;
    reject(&m, &a, wrong, consume_ix(&fx.ctx).1, InstructionError::Custom(err::CONTEXT_MISMATCH), "context");
    // Once, not twice.
    apply(&m, &mut a, d.clone(), consume_ix(&fx.ctx).1);
    assert_eq!(header(data_of(&a, &SESSION)).unwrap().status, STATUS_CONSUMED);
    reject(&m, &a, d, consume_ix(&fx.ctx).1, InstructionError::Custom(err::WRONG_STATUS), "consume twice");
}

#[test]
fn close_permissions() {
    let fx = fx();
    let (now, later) = (mollusk(NOW), mollusk(EXP + 1));
    let to = |r: Pubkey| vec![AccountMeta::new(SESSION, false), AccountMeta::new(r, false)];
    // A stranger signing along does not help: closing never depends on a signature.
    let signed = vec![AccountMeta::new(SESSION, false), AccountMeta::new(AUTH, false), AccountMeta::new_readonly(OTHER, true)];
    for (name, st) in [("initialized", &fx.s.init), ("streamed", &fx.s.ready), ("verified", &fx.s.verified)] {
        let a = session_with(st);
        // Before expiry: nobody, not even with the authority signing.
        reject(&now, &a, vec![5], to(AUTH), InstructionError::Custom(err::WRONG_STATUS), name);
        let auth_signed = vec![AccountMeta::new(SESSION, false), AccountMeta::new(AUTH, true)];
        reject(&now, &a, vec![5], auth_signed, InstructionError::Custom(err::WRONG_STATUS), name);
        reject(&now, &a, vec![5], to(OTHER), InstructionError::Custom(err::NOT_AUTHORITY), name);
        // After expiry: anyone, but only to the authority.
        reject(&later, &a, vec![5], to(OTHER), InstructionError::Custom(err::NOT_AUTHORITY), name);
        let r = later.process_instruction(&ix(vec![5], signed.clone()), &a);
        assert_eq!(r.raw_result, Ok(()), "{name}: close after expiry");
        let s = &r.resulting_accounts[0].1;
        assert_eq!((s.lamports, s.data.iter().all(|&b| b == 0)), (0, true));
        assert_eq!(r.resulting_accounts[1].1.lamports, 2 * LAMPORTS);
        assert_eq!(r.resulting_accounts[2].1.lamports, LAMPORTS);
    }
    // Consumed: anyone, before expiry, only to the authority.
    let a = session_with(&fx.s.consumed);
    reject(&now, &a, vec![5], to(OTHER), InstructionError::Custom(err::NOT_AUTHORITY), "consumed");
    let r = now.process_instruction(&ix(vec![5], to(AUTH)), &a);
    assert_eq!(r.raw_result, Ok(()));
    // Trailing data is rejected.
    reject(&now, &a, vec![5, 0], to(AUTH), InstructionError::InvalidInstructionData, "close data");
}

#[test]
fn close_then_reuse() {
    let fx = fx();
    let m = mollusk(NOW);
    let mut a = session_with(&fx.s.consumed);
    apply(&m, &mut a, vec![5], close_ix().1);
    assert_eq!(a[0].1.lamports, 0);
    // Revived in the same transaction (lamports sent back): still zeroed, so no
    // instruction other than a fresh Initialize accepts it.
    a[0].1.lamports = LAMPORTS;
    let one = vec![AccountMeta::new(SESSION, false)];
    let (d, ms) = consume_ix(&fx.ctx);
    reject(&m, &a, d.clone(), ms.clone(), InstructionError::Custom(err::WRONG_STATUS), "consume closed");
    reject(&m, &a, vec![3], one.clone(), InstructionError::Custom(err::WRONG_STATUS), "finalize closed");
    reject(&m, &a, vec![6], one.clone(), InstructionError::Custom(err::WRONG_STATUS), "verify-buffered closed");
    reject(&m, &a, vec![5], close_ix().1, InstructionError::Custom(err::BAD_SESSION), "close closed");
    let (v, vm) = chunk_ix(fx, false, 0);
    reject(&m, &a, v, vm, InstructionError::Custom(err::BAD_SESSION), "verify closed");
    // Re-created at the same address (the session key signs again): a new,
    // unverified session; the old receipt does not come back.
    let (d0, m0) = init_ix(fx, false);
    apply(&m, &mut a, d0, m0);
    let h = header(data_of(&a, &SESSION)).unwrap();
    assert_eq!((h.status, h.receipt), (STATUS_VERIFYING, [0; 32]));
    reject(&m, &a, vec![3], one, InstructionError::Custom(err::NOT_COMPLETE), "finalize re-created");
    reject(&m, &a, d, ms, InstructionError::Custom(err::WRONG_STATUS), "consume re-created");
    // The proof must be streamed again from the start.
    let (v, vm) = chunk_ix(fx, false, 1);
    reject(&m, &a, v, vm, InstructionError::Custom(err::WRONG_OFFSET), "resume after re-creation");
}

#[test]
fn buffered_initialize_bounds() {
    let fx = fx();
    let m = mollusk(NOW);
    let n = fx.bhashes.len();
    let (len, chunk) = (fx.wire.len() as u32, fx.bchunk as u32);
    let metas = || vec![AccountMeta::new(SESSION, true), AccountMeta::new_readonly(AUTH, false)];
    let init = |chunk: u32, len: u32, h: &[[u8; 32]]| initialize_buffered_data(CONFIG, EXP, &fx.digest, &fx.ctx, chunk, len, h);
    let fresh = |size: usize| session_with(&vec![0u8; size]);
    let bad = InstructionError::InvalidInstructionData;
    // The base case.
    let r = m.process_instruction(&ix(init(chunk, len, &fx.bhashes), metas()), &fresh(blen(fx)));
    assert_eq!(r.raw_result, Ok(()));
    // An account of any other size than the layout's.
    for size in [blen(fx) - 1, blen(fx) + 1, blen(fx) - 32, blen(fx) + 32, SESSION_LEN + fx.wire.len()] {
        reject(&m, &fresh(size), init(chunk, len, &fx.bhashes), metas(), InstructionError::Custom(err::WRONG_MODE), &format!("account of {size} bytes"));
    }
    // A streaming-size account.
    reject(&m, &fresh(SESSION_LEN), init(chunk, len, &fx.bhashes), metas(), InstructionError::Custom(err::WRONG_MODE), "streaming-size account");
    // Table entries: missing, extra, zero (anywhere), partial.
    let a = fresh(blen(fx));
    reject(&m, &a, init(chunk, len, &fx.bhashes[..n - 1]), metas(), bad.clone(), "one entry missing");
    let mut extra = fx.bhashes.clone();
    extra.push([9; 32]);
    reject(&m, &a, init(chunk, len, &extra), metas(), bad.clone(), "one entry extra");
    for z in [0, n / 2, n - 1] {
        let mut zero = fx.bhashes.clone();
        zero[z] = [0; 32];
        reject(&m, &a, init(chunk, len, &zero), metas(), bad.clone(), &format!("zero entry {z}"));
    }
    let mut d = init(chunk, len, &fx.bhashes);
    d.pop();
    reject(&m, &a, d, metas(), bad.clone(), "partial entry");
    // Layouts the program refuses (whatever the account size).
    reject(&m, &a, init(MIN_CHUNK_LEN as u32 - 4, len, &fx.bhashes), metas(), bad.clone(), "chunk below the minimum");
    reject(&m, &a, init(0, len, &fx.bhashes), metas(), bad.clone(), "zero chunk length");
    reject(&m, &a, init(chunk, 0, &[]), metas(), bad.clone(), "empty proof");
    reject(&m, &a, init(chunk, (MAX_PROOF_BUFFER + 1) as u32, &fx.bhashes), metas(), bad.clone(), "proof above the maximum");
    let small = MIN_CHUNK_LEN as u32;
    let many = vec![[1u8; 32]; MAX_CHUNKS + 1];
    reject(&m, &a, init(small, small * (MAX_CHUNKS as u32 + 1), &many), metas(), bad.clone(), "too many chunks");
    // Another proof length with the same chunk count: the account size disagrees.
    reject(&m, &a, init(chunk, len - 4, &fx.bhashes), metas(), InstructionError::Custom(err::WRONG_MODE), "other proof length");
    // A streaming `Initialize` on the buffered account.
    let (d, ms) = init_ix(fx, false);
    reject(&m, &a, d, ms, InstructionError::Custom(err::WRONG_MODE), "streaming Initialize on a buffered account");
    // Trailing data on VerifyBuffered.
    let a = session_with(&fx.b.ready);
    reject(&m, &a, vec![6, 0], vec![AccountMeta::new(SESSION, false)], bad, "verify-buffered data");
}

#[test]
fn buffered_write_bounds() {
    let fx = fx();
    let m = mollusk(NOW);
    let one = || vec![AccountMeta::new(SESSION, false)];
    let n = fx.bhashes.len();
    let a = session_with(&fx.b.init);
    let off = InstructionError::Custom(err::WRONG_OFFSET);
    let mismatch = InstructionError::Custom(err::CHAIN_MISMATCH);
    // Indices past the table.
    for i in [n as u32, n as u32 + 1, u32::MAX] {
        reject(&m, &a, write_data(i, bpiece(fx, n - 1)), one(), off.clone(), &format!("index {i}"));
        reject(&m, &a, write_data(i, bpiece(fx, 0)), one(), off.clone(), &format!("index {i}, full chunk"));
    }
    for i in [0, n / 2, n - 1] {
        let p = bpiece(fx, i);
        // Wrong lengths: empty, short, long (by one byte and by one word), merged.
        reject(&m, &a, write_data(i as u32, &[]), one(), off.clone(), &format!("empty {i}"));
        reject(&m, &a, write_data(i as u32, &p[..p.len() - 1]), one(), off.clone(), &format!("short {i}"));
        reject(&m, &a, write_data(i as u32, &[p, &[0]].concat()), one(), off.clone(), &format!("long {i}"));
        reject(&m, &a, write_data(i as u32, &[p, &[0; 4]].concat()), one(), off.clone(), &format!("long word {i}"));
        if i + 1 < n {
            reject(&m, &a, write_data(i as u32, &[p, bpiece(fx, i + 1)].concat()), one(), off.clone(), &format!("merged {i}"));
        }
        // Right length, wrong bytes: modified anywhere, or another chunk's bytes.
        for pos in [0, p.len() / 2, p.len() - 1] {
            let mut bad = p.to_vec();
            bad[pos] ^= 1;
            reject(&m, &a, write_data(i as u32, &bad), one(), mismatch.clone(), &format!("modified {i} at {pos}"));
        }
        for j in [0, 1, n - 2] {
            if j != i && bpiece(fx, j).len() == p.len() {
                reject(&m, &a, write_data(i as u32, bpiece(fx, j)), one(), mismatch.clone(), &format!("chunk {j} at {i}"));
            }
        }
        // Reserved bytes.
        let mut d = write_data(i as u32, p);
        d[2] = 1;
        reject(&m, &a, d, one(), InstructionError::InvalidInstructionData, "reserved byte");
    }
    // After verification: no writes, no verification.
    for st in [&fx.b.verified, &fx.b.consumed] {
        let a = session_with(st);
        let (d, ms) = chunk_ix(fx, true, 0);
        reject(&m, &a, d, ms, InstructionError::Custom(err::WRONG_STATUS), "write after verification");
        reject(&m, &a, write_data(n as u32, &[]), one(), InstructionError::Custom(err::WRONG_STATUS), "write after verification");
        reject(&m, &a, vec![6], one(), InstructionError::Custom(err::WRONG_STATUS), "verify-buffered after verification");
        reject(&m, &a, vec![3], one(), InstructionError::Custom(err::WRONG_STATUS), "finalize after verification");
    }
    // Every chunk written: no rewrites, even of the same bytes.
    let a = session_with(&fx.b.ready);
    for i in 0..n {
        let (d, ms) = chunk_ix(fx, true, i);
        reject(&m, &a, d, ms, InstructionError::Custom(err::ALREADY_WRITTEN), &format!("rewrite {i}"));
    }
    for st in [&fx.s.verified, &fx.s.consumed] {
        let a = session_with(st);
        let (d, ms) = chunk_ix(fx, false, 0);
        reject(&m, &a, d, ms, InstructionError::Custom(err::WRONG_STATUS), "verify after verification");
        reject(&m, &a, vec![3], one(), InstructionError::Custom(err::WRONG_STATUS), "finalize after verification");
    }
    let a = session_with(&fx.s.ready);
    reject(&m, &a, vec![3, 0], one(), InstructionError::InvalidInstructionData, "finalize data");
}

/// Buffered chunks are accepted in any order, each exactly once; the
/// session verifies only once every chunk is written, and a tampered buffer
/// cannot be produced through `Write`.
#[test]
fn buffered_any_order_and_replay() {
    let fx = fx();
    let m = mollusk(NOW);
    let n = fx.bhashes.len();
    assert!(n >= 3);
    let cuts = stark_verifier::config_by_id(CONFIG).unwrap().buffered_cuts().len();
    // In order, reversed, odd-then-even, and a fixed pseudo-random permutation.
    let mut shuffled: Vec<usize> = (0..n).collect();
    let mut x = 0x9e37_79b9u32;
    for i in (1..n).rev() {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        shuffled.swap(i, x as usize % (i + 1));
    }
    let orders: Vec<Vec<usize>> = vec![
        (0..n).collect(),
        (0..n).rev().collect(),
        (0..n).filter(|i| i % 2 == 1).chain((0..n).filter(|i| i % 2 == 0)).collect(),
        shuffled,
    ];
    for order in orders {
        let mut a = session_with(&fx.b.fresh);
        let (d, ms) = init_ix(fx, true);
        apply(&m, &mut a, d, ms);
        for (k, &i) in order.iter().enumerate() {
            // Verification refuses an incomplete buffer.
            reject(&m, &a, vec![6], vec![AccountMeta::new(SESSION, false)], InstructionError::Custom(err::NOT_COMPLETE), &format!("verify at step {k}"));
            // Chunks written before are rejected; so is this chunk at a pending index.
            for &j in &order[..k] {
                let (d, ms) = chunk_ix(fx, true, j);
                reject(&m, &a, d, ms, InstructionError::Custom(err::ALREADY_WRITTEN), &format!("replayed {j} at step {k}"));
            }
            if let Some(&j) = order[k + 1..].iter().find(|&&j| bpiece(fx, j).len() == bpiece(fx, i).len()) {
                let d = write_data(j as u32, bpiece(fx, i));
                reject(&m, &a, d, vec![AccountMeta::new(SESSION, false)], InstructionError::Custom(err::CHAIN_MISMATCH), &format!("chunk {i} at {j}"));
            }
            let (d, ms) = chunk_ix(fx, true, i);
            apply(&m, &mut a, d.clone(), ms.clone());
            reject(&m, &a, d, ms, InstructionError::Custom(err::ALREADY_WRITTEN), &format!("replayed {i}"));
        }
        // The buffer holds exactly the proof, the table is cleared.
        let data = data_of(&a, &SESSION);
        assert_eq!(&data[SESSION_LEN..SESSION_LEN + fx.wire.len()], &fx.wire[..]);
        assert!(data[SESSION_LEN + fx.wire.len()..].iter().all(|&b| b == 0));
        assert_eq!(data, &fx.b.ready[..], "the written state does not depend on the order");
        for _ in 0..=cuts {
            apply(&m, &mut a, vec![6u8], vec![AccountMeta::new(SESSION, false)]);
        }
        assert_eq!(header(data_of(&a, &SESSION)).unwrap().status, STATUS_VERIFIED);
    }
}

/// At every position of the streaming chain, every other committed chunk is
/// rejected, at its own offset (out of order / replayed) and at the expected
/// offset (wrong link); so are merged, split and modified chunks.
#[test]
fn chunk_chain_order_and_replay() {
    let fx = fx();
    let m = mollusk(NOW);
    {
        let buffered = false;
        let (plan, links) = (&fx.plan, &fx.links);
        let mut a = session_with(&fx.s.fresh);
        let (d, ms) = init_ix(fx, buffered);
        apply(&m, &mut a, d, ms);
        let n = plan.len();
        assert!(n >= 3);
        let mk = |off: usize, next: &[u8; 32], bytes: &[u8]| (chunk_data(off as u32, next, bytes), vec![AccountMeta::new(SESSION, false)]);
        let piece = |i: usize| &fx.wire[plan[i].0..plan[i].0 + plan[i].1];
        for k in 0..n {
            let at = plan[k].0;
            // Every other chunk: a sample around k plus the ends (all of them for short chains).
            let others: Vec<usize> = if n <= 16 { (0..n).collect() } else { [0, 1, k.saturating_sub(1), k + 1, k + 2, n - 2, n - 1].into_iter().filter(|&j| j < n).collect() };
            for j in others.into_iter().filter(|&j| j != k) {
                if plan[j].0 != at {
                    let (d, ms) = mk(plan[j].0, &links[j + 1], piece(j));
                    reject(&m, &a, d, ms, InstructionError::Custom(err::WRONG_OFFSET), &format!("chunk {j} at position {k}"));
                }
                let (d, ms) = mk(at, &links[j + 1], piece(j));
                reject(&m, &a, d, ms, InstructionError::Custom(err::CHAIN_MISMATCH), &format!("chunk {j} at offset of {k}"));
                // The right bytes with another link.
                let (d, ms) = mk(at, &links[j + 1], piece(k));
                reject(&m, &a, d, ms, InstructionError::Custom(err::CHAIN_MISMATCH), &format!("chunk {k} with link {j}"));
            }
            // Merged with the next chunk, split, modified, or one byte longer.
            if k + 1 < n {
                let merged = [piece(k), piece(k + 1)].concat();
                let (d, ms) = mk(at, &links[k + 2], &merged);
                reject(&m, &a, d, ms, InstructionError::Custom(err::CHAIN_MISMATCH), &format!("merged {k}"));
            }
            let half = piece(k).len() / 2;
            let (d, ms) = mk(at, &links[k + 1], &piece(k)[..half]);
            reject(&m, &a, d, ms, InstructionError::Custom(err::CHAIN_MISMATCH), &format!("split {k}"));
            let mut bad = piece(k).to_vec();
            bad[half] ^= 1;
            let (d, ms) = mk(at, &links[k + 1], &bad);
            reject(&m, &a, d, ms, InstructionError::Custom(err::CHAIN_MISMATCH), &format!("modified {k}"));
            // The committed chunk is accepted, exactly once.
            let (d, ms) = mk(at, &links[k + 1], piece(k));
            apply(&m, &mut a, d.clone(), ms.clone());
            reject(&m, &a, d, ms, InstructionError::Custom(err::WRONG_OFFSET), &format!("replayed {k}"));
        }
        // The chain is exhausted: nothing more is accepted at the end.
        let end = plan[n - 1].0 + plan[n - 1].1;
        let h = header(data_of(&a, &SESSION)).unwrap();
        assert_eq!(h.chain, [0; 32]);
        let (d, ms) = mk(end, &[0; 32], piece(n - 1));
        reject(&m, &a, d, ms, InstructionError::Custom(err::CHAIN_MISMATCH), "past the end of the chain");
        // And the session completes normally.
        apply(&m, &mut a, vec![3u8], vec![AccountMeta::new(SESSION, false)]);
        assert_eq!(header(data_of(&a, &SESSION)).unwrap().status, STATUS_VERIFIED);
    }
}
