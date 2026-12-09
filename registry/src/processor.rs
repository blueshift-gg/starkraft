use pinocchio::cpi::{Seed, Signer};
use pinocchio::error::ProgramError;
use pinocchio::sysvars::Sysvar;
use pinocchio::sysvars::clock::Clock;
use pinocchio::sysvars::rent::Rent;
use pinocchio::{AccountView, Address, ProgramResult};
use starkraft_verifier_interface::state::{SESSION_MAGIC, STATE_OFFSET, STATUS_CONSUMED, STATUS_VERIFIED, header};
use stark_verifier::VerifierState;
use stark_protocol::hash::Sha256Impl;

use crate::{ENTRY_LEN, ENTRY_MAGIC, ENTRY_SEED, Entry, KEY_CONFIGS, PqAlg, STARK_PROGRAM_ID, migration_context};

/// Custom error codes.
pub mod err {
    pub const WRONG_VERIFIER: u32 = 1;
    pub const NOT_VERIFIED: u32 = 2;
    pub const NOT_A_KEY_PROOF: u32 = 3;
    pub const CONTEXT_MISMATCH: u32 = 4;
    pub const WRONG_ENTRY_ADDRESS: u32 = 5;
    pub const ALREADY_REGISTERED: u32 = 6;
    pub const UNKNOWN_ALGORITHM: u32 = 7;
    pub const WRONG_SYSTEM_PROGRAM: u32 = 8;
}

fn custom(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

pub fn process(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match tag {
        crate::instruction::REGISTER => register(program_id, accounts, rest),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

fn register(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [entry, session, payer, system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 34 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let alg = u16::from_le_bytes([data[0], data[1]]);
    let pq_key_hash: [u8; 32] = data[2..34].try_into().unwrap();
    if PqAlg::from_id(alg).is_none() {
        return Err(custom(err::UNKNOWN_ALGORITHM));
    }
    if !session.owned_by(&STARK_PROGRAM_ID) {
        return Err(custom(err::WRONG_VERIFIER));
    }
    if system.address() != &pinocchio_system::ID {
        return Err(custom(err::WRONG_SYSTEM_PROGRAM));
    }
    if !payer.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }

    // The verified statement: the affine public key and the context. A
    // consumed session is still a verified statement (the entry PDA is what
    // makes registration single-use).
    let (config_id, receipt, statement, context) = {
        let acc = session.try_borrow()?;
        let h = header(&acc).ok_or(ProgramError::InvalidAccountData)?;
        if h.magic != SESSION_MAGIC || (h.status != STATUS_VERIFIED && h.status != STATUS_CONSUMED) {
            return Err(custom(err::NOT_VERIFIED));
        }
        let at = |off: usize, n: usize| &acc[STATE_OFFSET + off..STATE_OFFSET + off + n];
        let statement: [u8; 64] = at(core::mem::offset_of!(VerifierState, digest), 64).try_into().unwrap();
        let context: [u8; 32] = at(core::mem::offset_of!(VerifierState, context), 32).try_into().unwrap();
        (h.config_id, h.receipt, statement, context)
    };
    if !KEY_CONFIGS.contains(&config_id) {
        return Err(custom(err::NOT_A_KEY_PROOF));
    }
    let (x, y) = statement.split_at(32);
    let old_pubkey = sha512_air::ec::affine::compress(x.try_into().unwrap(), y.try_into().unwrap());
    if context != migration_context::<Sha256Impl>(program_id.as_array(), &old_pubkey, alg, &pq_key_hash) {
        return Err(custom(err::CONTEXT_MISMATCH));
    }

    let (pda, bump) = Address::find_program_address(&[ENTRY_SEED, &old_pubkey], program_id);
    if entry.address() != &pda {
        return Err(custom(err::WRONG_ENTRY_ADDRESS));
    }
    // Only this program can assign the PDA, so "registered" is exactly
    // "owned by us". Lamports sent to the PDA beforehand do not block it.
    if entry.owned_by(program_id) || entry.data_len() != 0 || !entry.owned_by(&pinocchio_system::ID) {
        return Err(custom(err::ALREADY_REGISTERED));
    }
    let rent = Rent::get()?.try_minimum_balance(ENTRY_LEN)?;
    let have = entry.lamports();
    if have < rent {
        pinocchio_system::instructions::Transfer { from: payer, to: entry, lamports: rent - have }.invoke()?;
    }
    let bump_seed = [bump];
    let seeds = [Seed::from(ENTRY_SEED), Seed::from(&old_pubkey), Seed::from(&bump_seed)];
    let signer = [Signer::from(&seeds)];
    pinocchio_system::instructions::Allocate { account: entry, space: ENTRY_LEN as u64 }.invoke_signed(&signer)?;
    pinocchio_system::instructions::Assign { account: entry, owner: program_id }.invoke_signed(&signer)?;
    let e = Entry {
        magic: ENTRY_MAGIC,
        old_pubkey,
        pq_key_hash,
        receipt,
        slot: Clock::get()?.slot,
        config_id,
        bump,
        _pad: 0,
        alg,
    };
    entry.try_borrow_mut()?.copy_from_slice(&e.to_bytes());
    log_registered(&old_pubkey, &context, alg, &pq_key_hash, session.address().as_array());
    Ok(())
}

/// One human-readable log line naming what the verified proof established:
/// `proven: key <A> context <hex> | <alg> key hash <hex> | session <S>`.
fn log_registered(old_pubkey: &[u8; 32], context: &[u8; 32], alg: u16, pq_key_hash: &[u8; 32], session: &[u8; 32]) {
    let mut buf = [0u8; 320];
    let mut n = 0;
    let mut put = |s: &[u8]| {
        buf[n..n + s.len()].copy_from_slice(s);
        n += s.len();
    };
    let mut b58 = [0u8; 44];
    put(b"starkraft proven: key ");
    put(base58(old_pubkey, &mut b58));
    put(b" context ");
    put(&hex(context));
    put(b" | ");
    put(PqAlg::from_id(alg).map_or("pq".as_bytes(), |a| a.name().as_bytes()));
    put(b" key hash ");
    put(&hex(pq_key_hash));
    put(b" | session ");
    put(base58(session, &mut b58));
    log(&buf[..n]);
}

fn hex(b: &[u8; 32]) -> [u8; 64] {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 64];
    for (i, x) in b.iter().enumerate() {
        out[2 * i] = D[(x >> 4) as usize];
        out[2 * i + 1] = D[(x & 15) as usize];
    }
    out
}

/// Base58 (Bitcoin alphabet) of 32 bytes into `out`; returns the encoding.
fn base58<'a>(b: &[u8; 32], out: &'a mut [u8; 44]) -> &'a [u8] {
    const A: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    // Little-endian base-58 digits of the big-endian number.
    let mut digits = [0u8; 44];
    let mut len = 0;
    for &x in b {
        let mut carry = x as u32;
        for d in digits[..len].iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits[len] = (carry % 58) as u8;
            len += 1;
            carry /= 58;
        }
    }
    let zeros = b.iter().take_while(|&&x| x == 0).count();
    let total = zeros + len;
    for o in out[..zeros].iter_mut() {
        *o = b'1';
    }
    for i in 0..len {
        out[zeros + i] = A[digits[len - 1 - i] as usize];
    }
    &out[..total]
}

#[cfg(target_os = "solana")]
fn log(msg: &[u8]) {
    // SAFETY: `msg` is a valid byte slice for the duration of the call.
    unsafe { solana_define_syscall::definitions::sol_log_(msg.as_ptr(), msg.len() as u64) }
}

#[cfg(not(target_os = "solana"))]
fn log(_msg: &[u8]) {}

#[cfg(test)]
mod tests {
    #[test]
    fn base58_and_hex() {
        let mut out = [0u8; 44];
        assert_eq!(super::base58(&[0u8; 32], &mut out), b"11111111111111111111111111111111");
        let k = [
            0x06, 0xa7, 0xd5, 0x17, 0x18, 0x7b, 0xd1, 0x66, 0x35, 0xda, 0xd4, 0x04, 0x55, 0xfd, 0xc2, 0xc0, 0xc1, 0x24, 0xc6, 0x8f, 0x21, 0x56, 0x75,
            0xa5, 0xdb, 0xba, 0xcb, 0x5f, 0x08, 0x00, 0x00, 0x00,
        ];
        assert_eq!(super::base58(&k, &mut out), b"Sysvar1nstructions1111111111111111111111111");
        assert_eq!(&super::hex(&[0xab; 32])[..4], b"abab");
    }
}
