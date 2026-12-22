use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::{AccountView, Address, ProgramResult};
use stark_protocol::hash::Sha256Impl;
use stark_verifier::{StepResult, VerifyError, init, is_complete, step};

use crate::instruction::{InitializeArgs, InitializeBufferedArgs, Instruction, parse_initialize, parse_initialize_buffered, parse_write};
use crate::state::{
    SESSION_LEN, SESSION_MAGIC, STATUS_CONSUMED, STATUS_VERIFIED, STATUS_VERIFYING, SessionHeader, buffered_chunks, buffered_len, buffered_parts,
    buffered_window, chain_link, chunk_hash, chunk_range, next_status, receipt_hash, regions, split, valid_len,
};

/// Parses `Verify` data after the tag: `[0, 0, 0][offset u32][next [32]][bytes]`.
fn parse_chunk(data: &[u8]) -> Result<(u32, &[u8; 32], &[u8]), ProgramError> {
    crate::instruction::parse_chunk(data).ok_or(ProgramError::InvalidInstructionData)
}

/// Moves the session to its next status (see `state::next_status`).
fn advance_status(status: &mut u32) -> Result<(), ProgramError> {
    *status = next_status(*status).ok_or(custom(err::WRONG_STATUS))?;
    Ok(())
}

/// Custom error codes (`ProgramError::Custom`).
pub mod err {
    pub const BAD_SESSION: u32 = 1;
    pub const EXPIRED: u32 = 2;
    pub const WRONG_OFFSET: u32 = 3;
    pub const NOT_COMPLETE: u32 = 4;
    pub const WRONG_STATUS: u32 = 5;
    pub const CONTEXT_MISMATCH: u32 = 6;
    pub const NOT_AUTHORITY: u32 = 7;
    /// Streaming instruction on a buffered session or vice versa.
    pub const WRONG_MODE: u32 = 8;
    /// Reserved; not emitted.
    pub const BUFFER_OVERFLOW: u32 = 9;
    /// A chunk that does not match the session's commitment (hash chain or
    /// chunk table).
    pub const CHAIN_MISMATCH: u32 = 10;
    /// A buffered chunk written before.
    pub const ALREADY_WRITTEN: u32 = 11;
    /// Verification failures are reported as `0x100 + VerifyError discriminant`.
    pub const VERIFY_BASE: u32 = 0x100;
}

fn verify_err(e: VerifyError) -> ProgramError {
    ProgramError::Custom(err::VERIFY_BASE + e as u32)
}

fn custom(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

fn session_checks(program_id: &Address, session: &AccountView) -> Result<(), ProgramError> {
    if !session.owned_by(program_id) {
        return Err(ProgramError::IncorrectProgramId);
    }
    if !session.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    if !valid_len(session.data_len()) {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match Instruction::from_tag(tag).ok_or(ProgramError::InvalidInstructionData)? {
        Instruction::Initialize => initialize(program_id, accounts, rest),
        Instruction::InitializeBuffered => initialize_buffered(program_id, accounts, rest),
        Instruction::Write => write(program_id, accounts, rest),
        Instruction::VerifyBuffered => verify_buffered(program_id, accounts, rest),
        Instruction::Verify => verify(program_id, accounts, rest),
        Instruction::Finalize => finalize(program_id, accounts, rest),
        Instruction::Consume => consume(program_id, accounts, rest),
        Instruction::Close => close(program_id, accounts, rest),
    }
}

fn initialize(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    // The authority is only the refund address (and the party allowed to
    // `Consume`); it does not sign.
    let [session, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let InitializeArgs { config_id, expiration_slot, digest, context, chain } =
        parse_initialize(data).ok_or(ProgramError::InvalidInstructionData)?;
    // The session account signs (as it does for its `CreateAccount`), so a
    // client that creates and initializes in separate transactions cannot be
    // front-run by someone installing themselves as the refund address.
    if !session.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if session.address() == authority.address() {
        return Err(ProgramError::InvalidArgument);
    }
    session_checks(program_id, session)?;
    // Streaming only: buffered sessions start with `InitializeBuffered`.
    if session.data_len() != SESSION_LEN {
        return Err(custom(err::WRONG_MODE));
    }
    if chain == &[0; 32] {
        return Err(ProgramError::InvalidInstructionData);
    }
    check_expiration(expiration_slot)?;
    let authority_key = *authority.address().as_array();
    let mut acc = session.try_borrow_mut()?;
    let (h, st, buf) = split(&mut acc).ok_or(custom(err::BAD_SESSION))?;
    start_session(h, st, buf, &authority_key, config_id, expiration_slot, digest, context)?;
    h.chain = *chain;
    Ok(())
}

/// The new session's expiration: in the future, at most `MAX_TTL_SLOTS` ahead.
fn check_expiration(expiration_slot: u64) -> ProgramResult {
    let now = Clock::get()?.slot;
    if expiration_slot <= now || expiration_slot - now > crate::state::MAX_TTL_SLOTS {
        return Err(custom(err::EXPIRED));
    }
    Ok(())
}

/// Initializes a freshly created (zeroed) session's header and verifier state.
#[allow(clippy::too_many_arguments)]
fn start_session(
    h: &mut SessionHeader,
    st: &mut stark_verifier::VerifierState,
    buf: &mut stark_verifier::ItemBuffer,
    authority: &[u8; 32],
    config_id: u16,
    expiration_slot: u64,
    digest: &[u8; 64],
    context: &[u8; 32],
) -> ProgramResult {
    // Only a freshly created (zeroed) account can be initialized.
    if h.magic != [0; 8] {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    init(st, buf, config_id, digest, context).map_err(verify_err)?;
    h.magic = SESSION_MAGIC;
    h.authority = *authority;
    h.expiration_slot = expiration_slot;
    h.status = STATUS_VERIFYING;
    h.config_id = config_id as u32;
    h.receipt = [0; 32];
    h.buf_len = 0;
    h.chunk_len = 0;
    h.chain = [0; 32];
    Ok(())
}

/// Starts a buffered session: binds the statement and the proof's chunk
/// table (one nonzero `chunk_hash` per chunk), which `Write` fills in any
/// order. The account must have exactly the layout's size.
fn initialize_buffered(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [session, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let InitializeBufferedArgs { config_id, expiration_slot, digest, context, chunk_len, proof_len, hashes } =
        parse_initialize_buffered(data).ok_or(ProgramError::InvalidInstructionData)?;
    // As for `Initialize`: the session signs, so nobody can front-run the
    // refund address or the commitment.
    if !session.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if session.address() == authority.address() {
        return Err(ProgramError::InvalidArgument);
    }
    session_checks(program_id, session)?;
    let (proof_len, chunk_len) = (proof_len as usize, chunk_len as usize);
    let n = buffered_chunks(proof_len, chunk_len).ok_or(ProgramError::InvalidInstructionData)?;
    if hashes.len() != 32 * n || hashes.chunks_exact(32).any(|e| e == [0; 32]) {
        return Err(ProgramError::InvalidInstructionData);
    }
    if buffered_len(proof_len, chunk_len) != Some(session.data_len()) {
        return Err(custom(err::WRONG_MODE));
    }
    check_expiration(expiration_slot)?;
    let authority_key = *authority.address().as_array();
    let mut acc = session.try_borrow_mut()?;
    let r = regions(&mut acc).ok_or(custom(err::BAD_SESSION))?;
    start_session(r.header, r.state, r.buf, &authority_key, config_id, expiration_slot, digest, context)?;
    r.header.buf_len = proof_len as u32;
    r.header.chunk_len = chunk_len as u32;
    let (_, table) = buffered_parts(r.proof, r.header).ok_or(custom(err::BAD_SESSION))?;
    table.copy_from_slice(hashes);
    Ok(())
}

fn verify(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [session, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    // With the tag, the payload starts at byte 40 of the (8-aligned)
    // instruction data. Permissionless: the chain admits only committed bytes.
    let (offset, next, payload) = parse_chunk(data)?;
    session_checks(program_id, session)?;
    let slot = Clock::get()?.slot;
    if session.data_len() != SESSION_LEN {
        return Err(custom(err::WRONG_MODE));
    }
    let mut acc = session.try_borrow_mut()?;
    let (h, st, buf) = split(&mut acc).ok_or(custom(err::BAD_SESSION))?;
    if h.magic != SESSION_MAGIC {
        return Err(custom(err::BAD_SESSION));
    }
    if h.status != STATUS_VERIFYING {
        return Err(custom(err::WRONG_STATUS));
    }
    if slot > h.expiration_slot {
        return Err(custom(err::EXPIRED));
    }
    // Canonical offsets: chunks must be submitted exactly once, in order.
    if offset != st.offset {
        return Err(custom(err::WRONG_OFFSET));
    }
    if chain_link::<Sha256Impl>(next, payload) != h.chain {
        return Err(custom(err::CHAIN_MISMATCH));
    }
    step::<Sha256Impl>(st, buf, payload).map_err(verify_err)?;
    h.chain = *next;
    Ok(())
}

/// Writes chunk `index` of a buffered session: any order, each chunk once,
/// only the committed bytes (permissionless).
fn write(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [session, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (index, bytes) = parse_write(data).ok_or(ProgramError::InvalidInstructionData)?;
    session_checks(program_id, session)?;
    let slot = Clock::get()?.slot;
    let mut acc = session.try_borrow_mut()?;
    let r = regions(&mut acc).ok_or(custom(err::BAD_SESSION))?;
    let h = r.header;
    if h.magic != SESSION_MAGIC {
        return Err(custom(err::BAD_SESSION));
    }
    if h.status != STATUS_VERIFYING {
        return Err(custom(err::WRONG_STATUS));
    }
    if slot > h.expiration_slot {
        return Err(custom(err::EXPIRED));
    }
    if r.proof.is_empty() {
        return Err(custom(err::WRONG_MODE));
    }
    let (proof, table) = buffered_parts(r.proof, h).ok_or(custom(err::BAD_SESSION))?;
    let (start, end) = chunk_range(proof.len(), h.chunk_len as usize, index as usize).ok_or(custom(err::WRONG_OFFSET))?;
    if bytes.len() != end - start {
        return Err(custom(err::WRONG_OFFSET));
    }
    let entry = &mut table[32 * index as usize..32 * index as usize + 32];
    if entry == [0; 32] {
        return Err(custom(err::ALREADY_WRITTEN));
    }
    if chunk_hash::<Sha256Impl>(bytes) != *entry {
        return Err(custom(err::CHAIN_MISMATCH));
    }
    proof[start..end].copy_from_slice(bytes);
    entry.fill(0);
    Ok(())
}

/// Verifies a fully written buffered proof up to the configuration's next cut
/// per call, and finalizes it on the last. Permissionless: the outcome
/// depends only on the committed bytes.
fn verify_buffered(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [session, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    session_checks(program_id, session)?;
    let slot = Clock::get()?.slot;
    let mut acc = session.try_borrow_mut()?;
    let r = regions(&mut acc).ok_or(custom(err::BAD_SESSION))?;
    let (h, st, buf, proof) = (r.header, r.state, r.buf, r.proof);
    if h.magic != SESSION_MAGIC || h.status != STATUS_VERIFYING {
        return Err(custom(err::WRONG_STATUS));
    }
    if slot > h.expiration_slot {
        return Err(custom(err::EXPIRED));
    }
    if proof.is_empty() {
        return Err(custom(err::WRONG_MODE));
    }
    let (proof, table) = buffered_parts(proof, h).ok_or(custom(err::BAD_SESSION))?;
    // Every chunk written.
    if table.iter().any(|&b| b != 0) {
        return Err(custom(err::NOT_COMPLETE));
    }
    // Resumable: each call verifies up to the next cut of the configuration
    // (see `VerifierConfig::buffered_cuts`); the last call completes.
    let cfg = stark_verifier::config_by_id(st.config_id as u16).ok_or(custom(err::BAD_SESSION))?;
    verify_buffered_window(h, st, buf, proof, cfg.buffered_cuts())
}

fn verify_buffered_window(
    h: &mut SessionHeader,
    st: &mut stark_verifier::VerifierState,
    buf: &mut stark_verifier::ItemBuffer,
    proof: &[u8],
    cuts: &[usize],
) -> ProgramResult {
    let (start, end) =
        buffered_window(st.offset as usize, cuts, proof.len()).ok_or(custom(err::NOT_COMPLETE))?;
    let (_, r) = step::<Sha256Impl>(st, buf, &proof[start..end]).map_err(verify_err)?;
    if end < proof.len() {
        if r == StepResult::Complete {
            return Err(verify_err(VerifyError::TrailingData));
        }
        return Ok(());
    }
    if r != StepResult::Complete || !is_complete(st) {
        return Err(custom(err::NOT_COMPLETE));
    }
    h.receipt = receipt_hash::<Sha256Impl>(st.config_id as u16, &st.digest, &st.context);
    advance_status(&mut h.status)
}

fn finalize(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [session, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    session_checks(program_id, session)?;
    let mut acc = session.try_borrow_mut()?;
    let r = regions(&mut acc).ok_or(custom(err::BAD_SESSION))?;
    let (h, st) = (r.header, r.state);
    if h.magic != SESSION_MAGIC || h.status != STATUS_VERIFYING {
        return Err(custom(err::WRONG_STATUS));
    }
    if Clock::get()?.slot > h.expiration_slot {
        return Err(custom(err::EXPIRED));
    }
    if !r.proof.is_empty() {
        return Err(custom(err::WRONG_MODE));
    }
    if h.chain != [0; 32] || !is_complete(st) {
        return Err(custom(err::NOT_COMPLETE));
    }
    h.receipt = receipt_hash::<Sha256Impl>(st.config_id as u16, &st.digest, &st.context);
    advance_status(&mut h.status)
}

fn consume(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [session, authority, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 32 {
        return Err(ProgramError::InvalidInstructionData);
    }
    session_checks(program_id, session)?;
    if !authority.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    let authority_key = *authority.address().as_array();
    let mut acc = session.try_borrow_mut()?;
    let (h, st, _) = split(&mut acc).ok_or(custom(err::BAD_SESSION))?;
    if h.magic != SESSION_MAGIC || h.status != STATUS_VERIFIED {
        return Err(custom(err::WRONG_STATUS));
    }
    if h.authority != authority_key {
        return Err(custom(err::NOT_AUTHORITY));
    }
    if st.context[..] != data[..] {
        return Err(custom(err::CONTEXT_MISMATCH));
    }
    advance_status(&mut h.status)
}

fn close(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    if !data.is_empty() {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (session, rest) = accounts.split_first_mut().ok_or(ProgramError::NotEnoughAccountKeys)?;
    let (recipient, _) = rest.split_first_mut().ok_or(ProgramError::NotEnoughAccountKeys)?;
    session_checks(program_id, session)?;
    if session.address() == recipient.address() {
        return Err(ProgramError::InvalidArgument);
    }
    let (authority, expiration, status) = {
        let acc = session.try_borrow()?;
        let h = crate::state::header(&acc).ok_or(custom(err::BAD_SESSION))?;
        if h.magic != SESSION_MAGIC {
            return Err(custom(err::BAD_SESSION));
        }
        (h.authority, h.expiration_slot, h.status)
    };
    // Refunds always go to the authority.
    if recipient.address().as_array() != &authority {
        return Err(custom(err::NOT_AUTHORITY));
    }
    // No signature can end a live session early: closing is possible only
    // after expiry or once the receipt has been consumed.
    if status != STATUS_CONSUMED && Clock::get()?.slot <= expiration {
        return Err(custom(err::WRONG_STATUS));
    }
    let lamports = session.lamports();
    let new = recipient.lamports().checked_add(lamports).ok_or(ProgramError::ArithmeticOverflow)?;
    {
        let mut acc = session.try_borrow_mut()?;
        acc.fill(0);
    }
    session.set_lamports(0);
    recipient.set_lamports(new);
    Ok(())
}

#[test]
fn buffered_completion_before_buffer_end_rejects_trailing_data() {
    let cfg = &stark_verifier::CFG_PREIMAGE;
    let context = [4; 32];
    let (digest, mut proof) = starkraft_test_proofs::stream(cfg, &[0x31; 32], &context);
    // End a window exactly at the proof boundary. Otherwise step itself
    // sees the extra byte and rejects it before the program's check.
    let mut cuts = cfg.buffered_cuts().to_vec();
    cuts.push(proof.len());
    proof.push(0);

    let mut account = vec![0; SESSION_LEN];
    let (h, st, buf) = split(&mut account).unwrap();
    start_session(
        h,
        st,
        buf,
        &[0; 32],
        cfg.params.config_id,
        1_000_000,
        &digest,
        &context,
    )
    .unwrap();
    for _ in cfg.buffered_cuts() {
        verify_buffered_window(h, st, buf, &proof, &cuts).unwrap();
    }
    assert_eq!(
        verify_buffered_window(h, st, buf, &proof, &cuts),
        Err(verify_err(VerifyError::TrailingData))
    );
    assert!(is_complete(st));
    assert_eq!(h.status, STATUS_VERIFYING);
    assert_eq!(h.receipt, [0; 32]);
}
