//! Post-quantum migration registry.
//!
//! `Register` records, once per Ed25519 public key, the hash of the post-quantum
//! key it migrates to. The only authority is a key proof: a session of the
//! STARK verifier program that verified a key-derivation proof (config 33)
//! for that public key, whose 32-byte context is
//!
//! ```text
//! SHA-256("starkraft/pq-migration/v2" || registry program id || old pubkey || alg (u16 LE) || pq key hash)
//! ```
//!
//! with `pq key hash = SHA-256("starkraft/pq-key/v1" || alg (u16 LE) || raw public key)`
//! (see [`PqAlg`]), so the proof cannot be redirected to another PQC key or
//! scheme, another key, or another registry, and the entry PDA exists at most
//! once per key. The PDA is created by transfer + allocate + assign, so
//! lamports sent to it in advance cannot block a registration. Registration
//! is permissionless (any fee payer, no session authority): what it records is
//! fixed by the proof. No Ed25519 signature by the old key or by the session's
//! authority is involved, so neither can be forged to block or redirect it.
//!
//! Entry PDA: seeds `["pq-migration", old_pubkey]`; layout [`Entry`].
#![cfg_attr(target_os = "solana", no_std)]

pub mod processor;

use stark_protocol::hash::Hash256;

pub const ENTRY_SEED: &[u8] = b"pq-migration";
pub const ENTRY_MAGIC: [u8; 8] = *b"SRKPQMG1";
pub const CONTEXT_DOMAIN: &[u8] = b"starkraft/pq-migration/v2";
pub const PQ_KEY_DOMAIN: &[u8] = b"starkraft/pq-key/v1";

/// The STARK verifier program whose sessions are trusted. Set at build time
/// with `STARKRAFT_VERIFIER_ID=<base58>` (`scripts/deploy.sh` does this); the
/// fallback is the local development id.
pub const STARK_PROGRAM_ID: pinocchio::Address = pinocchio::Address::from_str_const(match option_env!("STARKRAFT_VERIFIER_ID") {
    Some(id) => id,
    None => "J6Si8RGHtmUxd9no6T2L7ETXnBLgK8pqT7MXshmh1Ynn",
});

/// Post-quantum signature schemes a key can migrate to (id, public-key length).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum PqAlg {
    MlDsa44 = 1,
    MlDsa65 = 2,
    MlDsa87 = 3,
    Falcon512 = 4,
    Falcon1024 = 5,
    SlhDsaSha2_128s = 6,
    SlhDsaSha2_128f = 7,
}

impl PqAlg {
    pub const ALL: [PqAlg; 7] =
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87, Self::Falcon512, Self::Falcon1024, Self::SlhDsaSha2_128s, Self::SlhDsaSha2_128f];

    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| *a as u16 == id)
    }

    /// Raw public-key length in bytes (FIPS 204 / Falcon / FIPS 205).
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
            Self::Falcon512 => 897,
            Self::Falcon1024 => 1793,
            Self::SlhDsaSha2_128s | Self::SlhDsaSha2_128f => 32,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ml-dsa-44",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
            Self::Falcon512 => "falcon-512",
            Self::Falcon1024 => "falcon-1024",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            Self::SlhDsaSha2_128f => "slh-dsa-sha2-128f",
        }
    }
}

/// `SHA-256("starkraft/pq-key/v1" || alg || raw public key)`.
pub fn pq_key_hash<H: Hash256>(alg: PqAlg, raw_public_key: &[u8]) -> [u8; 32] {
    H::hashv(&[PQ_KEY_DOMAIN, &(alg as u16).to_le_bytes(), raw_public_key])
}

/// Key-proof configurations accepted.
pub const KEY_CONFIGS: core::ops::RangeInclusive<u32> = 33..=33;

/// A registry entry (account data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Entry {
    pub magic: [u8; 8],
    /// Compressed Ed25519 public key being migrated.
    pub old_pubkey: [u8; 32],
    /// [`pq_key_hash`] of the post-quantum public key.
    pub pq_key_hash: [u8; 32],
    /// The registering session's receipt (`config_id`, statement, context).
    pub receipt: [u8; 32],
    pub slot: u64,
    pub config_id: u32,
    pub bump: u8,
    pub _pad: u8,
    /// [`PqAlg`] id.
    pub alg: u16,
}

pub const ENTRY_LEN: usize = core::mem::size_of::<Entry>();
const _: () = assert!(ENTRY_LEN == 120);

impl Entry {
    pub fn to_bytes(&self) -> [u8; ENTRY_LEN] {
        let mut out = [0u8; ENTRY_LEN];
        out[..8].copy_from_slice(&self.magic);
        out[8..40].copy_from_slice(&self.old_pubkey);
        out[40..72].copy_from_slice(&self.pq_key_hash);
        out[72..104].copy_from_slice(&self.receipt);
        out[104..112].copy_from_slice(&self.slot.to_le_bytes());
        out[112..116].copy_from_slice(&self.config_id.to_le_bytes());
        out[116] = self.bump;
        out[118..120].copy_from_slice(&self.alg.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != ENTRY_LEN || b[..8] != ENTRY_MAGIC {
            return None;
        }
        Some(Self {
            magic: ENTRY_MAGIC,
            old_pubkey: b[8..40].try_into().ok()?,
            pq_key_hash: b[40..72].try_into().ok()?,
            receipt: b[72..104].try_into().ok()?,
            slot: u64::from_le_bytes(b[104..112].try_into().ok()?),
            config_id: u32::from_le_bytes(b[112..116].try_into().ok()?),
            bump: b[116],
            _pad: 0,
            alg: u16::from_le_bytes([b[118], b[119]]),
        })
    }
}

/// The context a key proof must carry to register `old_pubkey -> (alg, pq_key_hash)`
/// in the registry `registry_id`.
pub fn migration_context<H: Hash256>(registry_id: &[u8; 32], old_pubkey: &[u8; 32], alg: u16, pq_key_hash: &[u8; 32]) -> [u8; 32] {
    H::hashv(&[CONTEXT_DOMAIN, registry_id, old_pubkey, &alg.to_le_bytes(), pq_key_hash])
}

/// Instruction tags.
pub mod instruction {
    /// `[tag, alg (u16 LE), pq_key_hash (32)]`; accounts: entry PDA (w),
    /// session, payer (s, w; pays for the entry), system program.
    pub const REGISTER: u8 = 0;
}

#[cfg(all(target_os = "solana", not(feature = "no-entrypoint")))]
mod entry {
    use pinocchio::{AccountView, Address, ProgramResult, entrypoint, nostd_panic_handler};

    entrypoint!(process_instruction);
    nostd_panic_handler!();

    fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
        crate::processor::process(program_id, accounts, data)
    }
}
