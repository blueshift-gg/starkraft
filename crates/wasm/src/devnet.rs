//! Devnet submission from a browser: the transactions `starkraft submit`,
//! `register`, `consume` and `close` send, built and signed here with the
//! solver's own builders and chunk plan (`stark_solver`, without its RPC
//! client), so a page sends byte for byte what the CLI would.
//!
//! A [`Devnet`] holds a temporary fee payer generated from fresh randomness
//! (the caller passes the seed; the bindings draw it from
//! `crypto.getRandomValues`). It pays for everything, is the session's
//! authority (so it can `Consume` and `Close`, recovering the session's rent)
//! and is swept back to the funder at the end. Its secret never leaves this
//! struct and is wiped when it is dropped (`ed25519-dalek` zeroizes signing
//! keys). The RPC itself (blockhashes, sending, confirmation, resumption)
//! is the caller's: this module only builds transactions and decodes
//! accounts.

use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use stark_protocol::hash::HostSha256;
use stark_solver::bundle::Bundle;
use stark_solver::scheduler::{Tx, TxFormat, build_tx};
use stark_solver::submit;
use starkraft_registry::PqAlg;
use starkraft_verifier_interface::state::{STATUS_CONSUMED, STATUS_VERIFIED};

/// Genesis hash of Solana devnet: every send is refused on any other cluster.
pub const DEVNET_GENESIS_HASH: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
/// The verifier program deployed on devnet (`STARKRAFT_DEVNET_VERIFIER` at
/// build time selects another deployment, e.g. a staging pair).
pub const DEVNET_VERIFIER: &str = match option_env!("STARKRAFT_DEVNET_VERIFIER") {
    Some(id) => id,
    None => "CRo58HKbghnHac1v1wdTLkC5sEYgw6mzcTF1bGfbTkc5",
};
/// The migration registry deployed on devnet (trusts [`DEVNET_VERIFIER`];
/// `STARKRAFT_DEVNET_REGISTRY` overrides it with the verifier).
pub const DEVNET_REGISTRY: &str = match option_env!("STARKRAFT_DEVNET_REGISTRY") {
    Some(id) => id,
    None => "89fZb7X3Aeh6Wrafw21iPsUCxvrfcTz5yK3Qu4gwSZe8",
};
/// Session lifetime: long enough to write and verify (~30 slots) with
/// retries and a phone that sleeps a while, short enough that a session
/// abandoned half-way (its ~0.9 SOL rent) can be closed, refunding the
/// temporary payer, while the page is still open (~10 minutes).
pub const TTL_SLOTS: u64 = 1_500;
/// Compute limit of [`Devnet::finish_tx`] (`Register` ~38k CU, the rest a
/// few hundred).
pub const FINISH_CU_LIMIT: u32 = 120_000;
/// The CLI's default format: v1 transactions (4 KiB).
pub const FORMAT: TxFormat = TxFormat::V1;
/// Base fee per signature (lamports); no priority fee is set.
pub const LAMPORTS_PER_SIGNATURE: u64 = 5_000;

/// A signed transaction: wire bytes and its first signature (base58, the id).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    pub bytes: Vec<u8>,
    pub signature: String,
}

pub fn serialize(tx: &Tx) -> Vec<u8> {
    match tx {
        Tx::Legacy(t) => bincode::serialize(t).expect("serializable"),
        Tx::V1(t) => wincode::serialize(t).expect("serializable"),
    }
}

fn built(tx: Tx) -> Built {
    let signature = match &tx {
        Tx::Legacy(t) => t.signatures[0].to_string(),
        Tx::V1(t) => t.signatures[0].to_string(),
    };
    Built { bytes: serialize(&tx), signature }
}

pub fn parse_pubkey(s: &str, what: &str) -> Result<Pubkey, String> {
    s.parse().map_err(|_| format!("{what}: not a base58 public key"))
}

pub fn parse_blockhash(s: &str) -> Result<Hash, String> {
    s.parse().map_err(|_| "blockhash: not a base58 hash".to_string())
}

/// System program `Transfer`.
pub fn transfer_ix(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: submit::SYSTEM_PROGRAM_ID,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data,
    }
}

/// An unsigned legacy transaction moving `lamports` from `from` (fee payer,
/// a wallet) to `to`, for a wallet to sign and send: one all-zero signature
/// slot followed by the message.
pub fn funding_tx(from: &Pubkey, to: &Pubkey, lamports: u64, blockhash: Hash) -> Vec<u8> {
    let msg = solana_message::Message::new_with_blockhash(&[transfer_ix(from, to, lamports)], Some(from), &blockhash);
    bincode::serialize(&solana_transaction::Transaction::new_unsigned(msg)).expect("serializable")
}

/// The registry binding of a post-quantum key: `(pq_key_hash, context)`
/// where the context is what a key proof of `old_pubkey` must carry to be
/// registered as migrating to `raw_pq_key` (`starkraft_registry`).
pub fn migration(registry: &Pubkey, old_pubkey: &[u8; 32], alg: u16, raw_pq_key: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let a = PqAlg::from_id(alg).ok_or("unknown post-quantum algorithm id")?;
    if raw_pq_key.len() != a.public_key_len() {
        return Err(format!("{} public keys are {} bytes, got {}", a.name(), a.public_key_len(), raw_pq_key.len()));
    }
    let h = starkraft_registry::pq_key_hash::<HostSha256>(a, raw_pq_key);
    Ok((h, starkraft_registry::migration_context::<HostSha256>(&registry.to_bytes(), old_pubkey, alg, &h)))
}

/// Where a session stands, decoded from its account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// 0 verifying, 1 verified, 2 consumed.
    pub status: u32,
    /// Chunks not written yet (any order); empty once all are written or
    /// the session is verified.
    pub pending: Vec<u32>,
    /// Proof bytes verified so far (`VerifyBuffered` progress).
    pub verified_bytes: usize,
    pub expiration_slot: u64,
    pub authority: Pubkey,
    pub lamports: u64,
}

/// The proof being submitted and its committed chunk table.
struct Plan {
    bundle: Bundle,
    table: submit::BufferedPlan,
}

/// Upper bound on a key proof's (config 33) length, observed at 108–111 KB:
/// the payer is funded for a session this large before proving. A longer
/// proof is refused at [`Devnet::load`] (the run then refunds).
pub const FUNDED_PROOF_LEN: usize = 120_000;

pub struct Devnet {
    verifier: Pubkey,
    registry: Pubkey,
    payer: Keypair,
    session: Keypair,
    plan: Option<Plan>,
}

const NO_PROOF: &str = "no proof loaded";

impl Devnet {
    /// A temporary payer and session key for the given programs; the proof
    /// comes later ([`Self::load`]), so the payer can be funded first.
    /// `payer_seed` and `session_seed` must be fresh random bytes; the caller
    /// wipes its copies.
    pub fn new(verifier: Pubkey, registry: Pubkey, payer_seed: &[u8; 32], session_seed: &[u8; 32]) -> Self {
        Self { verifier, registry, payer: Keypair::new_from_array(*payer_seed), session: Keypair::new_from_array(*session_seed), plan: None }
    }

    /// Plans the submission of `bundle` (a key-proof bundle file). Only once:
    /// a session key commits to one proof.
    pub fn load(&mut self, bundle: &[u8]) -> Result<(), String> {
        if self.plan.is_some() {
            return Err("a proof is already loaded".into());
        }
        let bundle = Bundle::from_bytes(bundle)?;
        if bundle.config_id()? != stark_protocol::config::KEY_CONFIG {
            return Err("the registry needs a key proof (config 33)".into());
        }
        if bundle.wire.len() > FUNDED_PROOF_LEN {
            return Err(format!("the proof is {} bytes, more than the {FUNDED_PROOF_LEN} the payer was funded for", bundle.wire.len()));
        }
        let table = submit::buffered_plan(&self.verifier, &bundle, FORMAT)?;
        self.plan = Some(Plan { bundle, table });
        Ok(())
    }

    fn plan(&self) -> Result<&Plan, String> {
        self.plan.as_ref().ok_or_else(|| NO_PROOF.to_string())
    }

    pub fn payer(&self) -> Pubkey {
        self.payer.pubkey()
    }
    /// The payer's and the session key's seeds (`payer ‖ session`), for the
    /// page to keep until the payer is refunded; wipe the copy.
    pub fn seeds(&self) -> zeroize::Zeroizing<[u8; 64]> {
        let mut out = zeroize::Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(self.payer.secret_bytes());
        out[32..].copy_from_slice(self.session.secret_bytes());
        out
    }
    pub fn session(&self) -> Pubkey {
        self.session.pubkey()
    }
    pub fn verifier(&self) -> Pubkey {
        self.verifier
    }
    pub fn registry(&self) -> Pubkey {
        self.registry
    }
    /// The Ed25519 public key the proof is about.
    pub fn old_pubkey(&self) -> Result<[u8; 32], String> {
        Ok(submit::statement_key(&self.plan()?.bundle.digest))
    }
    pub fn context(&self) -> Result<[u8; 32], String> {
        Ok(self.plan()?.bundle.context)
    }
    /// The registry entry PDA of [`Self::old_pubkey`].
    pub fn entry(&self) -> Result<Pubkey, String> {
        Ok(submit::entry_address(&self.registry, &self.old_pubkey()?))
    }
    /// Committed chunks: one `Write` transaction each, sent together in any
    /// order.
    pub fn plan_len(&self) -> Result<usize, String> {
        Ok(self.plan()?.table.hashes.len())
    }
    pub fn chunk(&self, i: usize) -> Option<(usize, usize)> {
        let p = self.plan.as_ref()?;
        p.table.chunk(p.bundle.wire.len(), i)
    }
    /// The loaded proof's wire sections `(start, end, name)`.
    pub fn sections(&self) -> Result<Vec<(usize, usize, &'static str)>, String> {
        let len = self.plan()?.bundle.wire.len();
        Ok(key_config().wire_sections(len).to_vec())
    }
    /// The byte ranges the `VerifyBuffered` calls verify, in the order the
    /// program runs them (each call verifies the next range).
    pub fn verify_windows(&self) -> Result<Vec<(usize, usize)>, String> {
        let len = self.plan()?.bundle.wire.len();
        let mut bounds = vec![0];
        bounds.extend(key_config().buffered_cuts().iter().copied().filter(|&c| c > 0 && c < len));
        bounds.push(len);
        Ok(bounds.windows(2).map(|w| (w[0], w[1])).collect())
    }
    pub fn proof_len(&self) -> Result<usize, String> {
        Ok(self.plan()?.bundle.wire.len())
    }
    /// `VerifyBuffered` transactions a key proof takes (one per cut, plus one).
    pub fn verify_calls() -> usize {
        key_config().buffered_cuts().len() + 1
    }
    /// Account size of the loaded proof's buffered session.
    pub fn space(&self) -> Result<usize, String> {
        let p = self.plan()?;
        submit::session_space(&p.bundle, Some(&p.table))
    }
    /// Account size to fund before proving: a session for a
    /// [`FUNDED_PROOF_LEN`]-byte proof.
    pub fn funded_space(&self) -> usize {
        let chunk = write_chunk(&self.verifier);
        starkraft_verifier_interface::state::buffered_len(FUNDED_PROOF_LEN, chunk).expect("a key proof fits a buffered session")
    }
    /// Signatures over a whole run of `plan_len` chunks if nothing is retried:
    /// creation (payer and session), one per chunk, the `VerifyBuffered`
    /// calls and the finishing transaction (register, consume, close and the
    /// refund), plus three for the fallback of sending those separately.
    pub fn signatures(plan_len: usize) -> u64 {
        2 + plan_len as u64 + Self::verify_calls() as u64 + 4
    }

    fn sign(&self, ixs: &[Instruction], extra: &[&Keypair], blockhash: Hash, fmt: TxFormat) -> Built {
        built(build_tx(ixs, &self.payer, extra, blockhash, fmt))
    }

    /// Creates the buffered session (`lamports` of rent, expiring at
    /// `expiration_slot`, the temporary payer as authority) and commits to
    /// the proof's chunk table: `starkraft submit --buffered`'s first
    /// transaction.
    pub fn create_tx(&self, lamports: u64, expiration_slot: u64, blockhash: Hash) -> Result<Built, String> {
        let (p, plan) = (self.payer(), self.plan()?);
        let ixs = submit::create_buffered_session_ixs(&self.verifier, &p, &self.session(), &p, &plan.bundle, lamports, expiration_slot, &plan.table)?;
        Ok(self.sign(&ixs, &[&self.session], blockhash, FORMAT))
    }

    /// `Write` of chunk `i` (`0..plan_len()`); the writes are independent.
    pub fn write_tx(&self, i: usize, blockhash: Hash) -> Result<Built, String> {
        let plan = self.plan()?;
        let ixs = submit::write_ixs(&self.verifier, &self.session(), &plan.bundle, &plan.table, i)?;
        Ok(self.sign(&ixs, &[], blockhash, FORMAT))
    }

    /// The `k`-th `VerifyBuffered` (`0..verify_calls()`). The calls are
    /// interchangeable (each verifies up to the next cut); `k` keeps the
    /// signatures of calls sent together distinct.
    pub fn verify_tx(&self, k: usize, blockhash: Hash) -> Built {
        self.sign(&submit::verify_buffered_ixs(&self.verifier, &self.session(), k), &[], blockhash, FORMAT)
    }

    /// `Register` the proven key as migrating to `(alg, pq_key_hash)`; the
    /// temporary payer pays the entry's rent. Checks the binding first.
    pub fn register_tx(&self, alg: u16, pq_key_hash: &[u8; 32], blockhash: Hash) -> Result<Built, String> {
        let pk = self.old_pubkey()?;
        let want = starkraft_registry::migration_context::<HostSha256>(&self.registry.to_bytes(), &pk, alg, pq_key_hash);
        if want != self.plan()?.bundle.context {
            return Err("the proof's context does not bind this PQC key, algorithm and registry".into());
        }
        Ok(self.sign(&submit::register_ixs(&self.registry, &self.session(), &self.payer(), &pk, alg, pq_key_hash), &[], blockhash, FORMAT))
    }

    /// The end of a run in one transaction (all or nothing): `Register`,
    /// `Consume`, `Close` (the session's rent returns to the payer) and a
    /// transfer of `lamports` from the payer to `refund_to`. `lamports` must
    /// be everything the payer holds once the others ran, so it ends empty
    /// (a remainder below the rent-exempt minimum fails the transaction).
    pub fn finish_tx(&self, alg: u16, pq_key_hash: &[u8; 32], refund_to: &Pubkey, lamports: u64, blockhash: Hash) -> Result<Built, String> {
        let pk = self.old_pubkey()?;
        let want = starkraft_registry::migration_context::<HostSha256>(&self.registry.to_bytes(), &pk, alg, pq_key_hash);
        if want != self.plan()?.bundle.context {
            return Err("the proof's context does not bind this PQC key, algorithm and registry".into());
        }
        let (p, s) = (self.payer(), self.session());
        let ixs = [
            stark_solver::scheduler::set_compute_unit_limit(FINISH_CU_LIMIT),
            submit::register_ix(&self.registry, &s, &p, &pk, alg, pq_key_hash),
            submit::consume_ix(&self.verifier, &s, &p, &self.context()?),
            submit::close_ix(&self.verifier, &s, &p),
            transfer_ix(&p, refund_to, lamports),
        ];
        Ok(self.sign(&ixs, &[], blockhash, FORMAT))
    }

    /// `Consume` the verified session (the temporary payer is its authority).
    pub fn consume_tx(&self, blockhash: Hash) -> Result<Built, String> {
        Ok(self.sign(&submit::consume_ixs(&self.verifier, &self.session(), &self.payer(), &self.context()?), &[], blockhash, FORMAT))
    }

    /// `Close` the session (consumed or expired): its rent goes back to the
    /// temporary payer.
    pub fn close_tx(&self, blockhash: Hash) -> Built {
        self.sign(&submit::close_ixs(&self.verifier, &self.session(), &self.payer()), &[], blockhash, FORMAT)
    }

    /// Sends `lamports` from the temporary payer to `to` (legacy format; one
    /// signature, so the fee is [`LAMPORTS_PER_SIGNATURE`]).
    pub fn transfer_tx(&self, to: &Pubkey, lamports: u64, blockhash: Hash) -> Built {
        self.sign(&[transfer_ix(&self.payer(), to, lamports)], &[], blockhash, TxFormat::Legacy)
    }

    /// Decodes the session account (`owner`, `data`, `lamports` from
    /// `getAccountInfo`): the chunks still to write and the verification
    /// progress, as `starkraft resume` sees them (rejects a session for
    /// another bundle or chunk table).
    pub fn progress(&self, owner: &Pubkey, data: &[u8], lamports: u64) -> Result<Progress, String> {
        let plan = self.plan()?;
        let v = submit::parse_session(&self.verifier, &self.session(), owner, data, lamports)?;
        if !v.buffered {
            return Err("the session streams; this submission is buffered".into());
        }
        let b = &plan.bundle;
        if v.statement != b.digest || v.context != b.context || v.header.config_id != b.config_id()? as u32 {
            return Err("the session is for a different statement, context or configuration than this proof".into());
        }
        if v.header.chunk_len as usize != plan.table.chunk_len || v.header.buf_len as usize != b.wire.len() {
            return Err("the session committed to a different chunk table".into());
        }
        let done = v.header.status == STATUS_VERIFIED || v.header.status == STATUS_CONSUMED;
        Ok(Progress {
            status: v.header.status,
            pending: if done { Vec::new() } else { v.pending },
            verified_bytes: if done { b.wire.len() } else { v.offset as usize },
            expiration_slot: v.header.expiration_slot,
            authority: Pubkey::new_from_array(v.header.authority),
            lamports,
        })
    }
}

fn key_config() -> &'static stark_verifier::VerifierConfig {
    stark_verifier::config_by_id(stark_protocol::config::KEY_CONFIG).expect("the key configuration is supported")
}

/// The `Write` chunk length for `verifier` (measured; the same for every
/// proof).
pub fn write_chunk(verifier: &Pubkey) -> usize {
    // Sizes do not depend on the key values.
    stark_solver::scheduler::max_write_chunk(verifier, &Pubkey::new_from_array([2; 32]), FORMAT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfer_matches_the_system_program_layout() {
        let (a, b) = (Pubkey::new_from_array([1; 32]), Pubkey::new_from_array([2; 32]));
        let ix = transfer_ix(&a, &b, 0x0102_0304_0506_0708);
        assert_eq!(ix.data, [2, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(ix.accounts, vec![AccountMeta::new(a, true), AccountMeta::new(b, false)]);
    }

    #[test]
    fn funding_tx_is_an_unsigned_legacy_transfer() {
        let (a, b) = (Pubkey::new_from_array([1; 32]), Pubkey::new_from_array([2; 32]));
        let raw = funding_tx(&a, &b, 42, Hash::new_from_array([9; 32]));
        let tx: solana_transaction::Transaction = bincode::deserialize(&raw).unwrap();
        assert_eq!(tx.signatures.len(), 1);
        assert_eq!(tx.signatures[0], Default::default());
        assert_eq!(tx.message.account_keys[0], a);
        assert_eq!(tx.message.header.num_required_signatures, 1);
        assert_eq!(tx.message.recent_blockhash, Hash::new_from_array([9; 32]));
    }
}
