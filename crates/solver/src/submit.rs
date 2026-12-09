//! RPC submission with resumption.
//!
//! A streaming session commits at `Initialize` to a hash chain over a
//! deterministic chunk plan (see [`committed_plan`]); a buffered session
//! commits at `InitializeBuffered` to a table of chunk hashes (see
//! [`buffered_plan`]). Every later instruction is permissionless and accepts
//! only the committed chunks (streaming: in order; buffered: any order). The
//! client therefore never needs the session authority again, resumes from
//! the on-chain progress, and simply continues when someone else (a helper
//! or a griefer) applied a chunk first.

use std::path::Path;
use std::time::Duration;
#[cfg(feature = "rpc")]
use std::time::Instant;

#[cfg(feature = "rpc")]
use solana_commitment_config::CommitmentConfig;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
#[cfg(feature = "rpc")]
use solana_rpc_client::rpc_client::RpcClient;
use solana_signer::Signer;
use stark_verifier::VerifierState;
use starkraft_verifier_interface::state::{SESSION_LEN, SESSION_MAGIC, STATE_OFFSET, SessionHeader, buffered_len, chunk_range, header};
#[cfg(feature = "rpc")]
use starkraft_verifier_interface::state::{STATUS_CONSUMED, STATUS_VERIFIED};

use crate::bundle::Bundle;
use crate::scheduler::{TxFormat, WRITE_CU_LIMIT, max_verify_chunk, max_write_chunk, serialized_len, set_compute_unit_limit, write_ix};

/// Fixed stand-in keys for measuring transaction sizes (sizes do not depend
/// on key values; no randomness needed, so planning is deterministic and runs
/// where no OS random source is wired up).
pub(crate) fn dummy_keypair(tag: u8) -> Keypair {
    Keypair::new_from_array([tag; 32])
}

pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");

pub fn create_account_ix(payer: &Pubkey, new: &Pubkey, lamports: u64, space: u64, owner: &Pubkey) -> Instruction {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&space.to_le_bytes());
    data.extend_from_slice(owner.as_ref());
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![AccountMeta::new(*payer, true), AccountMeta::new(*new, true)],
        data,
    }
}

/// `Initialize`; the session signs (as for its creation), `authority` is the
/// refund address (no signature) and `chain` the head of the proof's chain.
#[allow(clippy::too_many_arguments)]
pub fn initialize_ix(program_id: &Pubkey, session: &Pubkey, authority: &Pubkey, config_id: u16, expiration_slot: u64, digest: &[u8; 64], context: &[u8; 32], chain: &[u8; 32]) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*session, true), AccountMeta::new_readonly(*authority, false)],
        data: starkraft_verifier_interface::instruction::initialize_data(config_id, expiration_slot, digest, context, chain),
    }
}

/// `InitializeBuffered`; the session signs, `authority` is the refund
/// address and `hashes` the chunk table of the proof cut every `chunk_len`
/// bytes.
#[allow(clippy::too_many_arguments)]
pub fn initialize_buffered_ix(
    program_id: &Pubkey,
    session: &Pubkey,
    authority: &Pubkey,
    config_id: u16,
    expiration_slot: u64,
    digest: &[u8; 64],
    context: &[u8; 32],
    chunk_len: usize,
    proof_len: usize,
    hashes: &[[u8; 32]],
) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*session, true), AccountMeta::new_readonly(*authority, false)],
        data: starkraft_verifier_interface::instruction::initialize_buffered_data(
            config_id,
            expiration_slot,
            digest,
            context,
            chunk_len as u32,
            proof_len as u32,
            hashes,
        ),
    }
}

pub fn finalize_ix(program_id: &Pubkey, session: &Pubkey) -> Instruction {
    Instruction { program_id: *program_id, accounts: vec![AccountMeta::new(*session, false)], data: vec![3u8] }
}

pub fn verify_buffered_ix(program_id: &Pubkey, session: &Pubkey) -> Instruction {
    Instruction { program_id: *program_id, accounts: vec![AccountMeta::new(*session, false)], data: vec![6u8] }
}

/// `Close`: refunds the session's rent to its authority (allowed after expiry
/// or once consumed; no signature).
pub fn close_ix(program_id: &Pubkey, session: &Pubkey, authority: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*session, false), AccountMeta::new(*authority, false)],
        data: vec![5u8],
    }
}

/// `Consume`: the authority (signer) marks a verified session consumed for
/// the context it expects.
pub fn consume_ix(program_id: &Pubkey, session: &Pubkey, authority: &Pubkey, expected_context: &[u8; 32]) -> Instruction {
    let mut data = vec![4u8];
    data.extend_from_slice(expected_context);
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*session, false), AccountMeta::new_readonly(*authority, true)],
        data,
    }
}

/// Statistics of a submission.
#[derive(Clone, Debug, Default)]
pub struct SubmitReport {
    pub session: Pubkey,
    pub chunk_size: usize,
    pub verify_txs: usize,
    pub skipped_chunks: usize,
    pub total_tx_bytes: usize,
    pub max_tx_bytes: usize,
    pub total_cu: u64,
    pub max_cu: u64,
    pub elapsed: Duration,
}

/// Names and hints for the programs' custom error codes.
pub fn error_name(code: u32, registry: bool) -> String {
    if registry {
        let s = match code {
            1 => "WRONG_VERIFIER: the session is not owned by the verifier program this registry trusts",
            2 => "NOT_VERIFIED: the session has not been verified",
            3 => "NOT_A_KEY_PROOF: the session is not a key proof (config 33)",
            4 => "CONTEXT_MISMATCH: the proof was bound to another PQC key, algorithm or registry",
            5 => "WRONG_ENTRY_ADDRESS: entry PDA mismatch",
            6 => "ALREADY_REGISTERED: this public key already has a registry entry",
            7 => "UNKNOWN_ALGORITHM: unknown PQC algorithm id",
            8 => "WRONG_SYSTEM_PROGRAM",
            _ => "unknown registry error",
        };
        return s.into();
    }
    let s = match code {
        1 => "BAD_SESSION: not a session account of this program",
        2 => "EXPIRED: the session expired (or the requested lifetime is too long); close it and start again",
        3 => "WRONG_OFFSET: this chunk was already applied (someone else may have submitted it); resume",
        4 => "NOT_COMPLETE: the proof is not complete yet",
        5 => "WRONG_STATUS: the session is not in the state this instruction needs",
        6 => "CONTEXT_MISMATCH: the expected context differs from the session's",
        7 => "NOT_AUTHORITY: only the session's authority may do this",
        8 => "WRONG_MODE: streaming instruction on a buffered session or vice versa",
        9 => "BUFFER_OVERFLOW: the proof does not fit the session's buffer",
        10 => "CHAIN_MISMATCH: the chunk is not the one the session committed to (different bundle or transaction format)",
        11 => "ALREADY_WRITTEN: this chunk of the buffered session was written before",
        c if c >= 0x100 => return format!("PROOF_REJECTED: verifier error {} (the proof is invalid for this statement)", c - 0x100),
        _ => "unknown verifier error",
    };
    s.into()
}

/// Appends the decoded name of a `custom program error: 0x..` in `msg`.
pub fn decode_error(msg: &str, registry: bool) -> String {
    if msg.contains("\n  -> ") {
        return msg.to_string();
    }
    let key = "custom program error: 0x";
    if let Some(i) = msg.find(key) {
        let hex: String = msg[i + key.len()..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if let Ok(code) = u32::from_str_radix(&hex, 16) {
            return format!("{msg}\n  -> {}", error_name(code, registry));
        }
    }
    msg.to_string()
}

#[cfg(feature = "rpc")]
fn send(rpc: &RpcClient, ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair], fmt: TxFormat) -> Result<(usize, u64), String> {
    let bh = rpc.get_latest_blockhash().map_err(|e| e.to_string())?;
    let tx = crate::scheduler::build_tx(ixs, payer, extra, bh, fmt);
    let len = serialized_len(&tx);
    let sig = send_tx(rpc, &tx)?;
    Ok((len, cu_of(rpc, &sig)))
}

#[cfg(feature = "rpc")]
fn send_tx(rpc: &RpcClient, tx: &crate::scheduler::Tx) -> Result<solana_signature::Signature, String> {
    let c = CommitmentConfig::confirmed();
    match tx {
        crate::scheduler::Tx::Legacy(t) => rpc.send_and_confirm_transaction_with_spinner_and_commitment(t, c),
        crate::scheduler::Tx::V1(t) => rpc.send_and_confirm_transaction_with_spinner_and_commitment(t, c),
    }
    .map_err(|e| e.to_string())
}

#[cfg(feature = "rpc")]
fn cu_of(rpc: &RpcClient, sig: &solana_signature::Signature) -> u64 {
    use solana_rpc_client_api::config::RpcTransactionConfig;
    let cfg = RpcTransactionConfig { commitment: Some(CommitmentConfig::confirmed()), max_supported_transaction_version: Some(1), ..Default::default() };
    rpc.get_transaction_with_config(sig, cfg)
        .ok()
        .and_then(|t| t.transaction.meta)
        .and_then(|m| Option::<u64>::from(m.compute_units_consumed))
        .unwrap_or(0)
}

/// A session as read from chain (owner and magic checked).
#[derive(Clone, Debug)]
pub struct SessionView {
    pub header: SessionHeader,
    /// Verifier offset (bytes consumed by `Verify`/`VerifyBuffered`).
    pub offset: u32,
    pub statement: [u8; 64],
    pub context: [u8; 32],
    pub buffered: bool,
    /// Buffered sessions: indices of the chunks not written yet.
    pub pending: Vec<u32>,
    pub lamports: u64,
}

impl SessionView {
    /// Bytes accepted so far: along the chain (streaming), or written in
    /// any order (buffered).
    pub fn accepted(&self) -> usize {
        if !self.buffered {
            return self.offset as usize;
        }
        let (len, chunk) = (self.header.buf_len as usize, self.header.chunk_len as usize);
        let missing: usize = self.pending.iter().filter_map(|&i| chunk_range(len, chunk, i as usize)).map(|(s, e)| e - s).sum();
        len - missing
    }
}

/// Reads and validates a session account.
#[cfg(feature = "rpc")]
pub fn read_session(rpc: &RpcClient, program_id: &Pubkey, session: &Pubkey) -> Result<SessionView, String> {
    let acc = rpc.get_account(session).map_err(|e| format!("session {session}: {e}"))?;
    parse_session(program_id, session, &acc.owner, &acc.data, acc.lamports)
}

/// Validates a session account's owner, length and magic and decodes it.
pub fn parse_session(program_id: &Pubkey, session: &Pubkey, owner: &Pubkey, data: &[u8], lamports: u64) -> Result<SessionView, String> {
    if owner != program_id {
        return Err(format!("session {session} is owned by {owner}, not the verifier program {program_id}"));
    }
    if data.len() < SESSION_LEN {
        return Err("not a session account".into());
    }
    let h = header(data).ok_or("not a session account")?;
    if h.magic != SESSION_MAGIC {
        return Err("not an initialized session account".into());
    }
    let at = |off: usize, n: usize| &data[STATE_OFFSET + off..STATE_OFFSET + off + n];
    let buffered = data.len() > SESSION_LEN;
    let mut pending = Vec::new();
    if buffered {
        let (len, chunk) = (h.buf_len as usize, h.chunk_len as usize);
        if buffered_len(len, chunk) != Some(data.len()) {
            return Err("buffered session with an inconsistent layout".into());
        }
        let table = &data[SESSION_LEN + len..];
        pending = table.chunks_exact(32).enumerate().filter(|(_, e)| e.iter().any(|&b| b != 0)).map(|(i, _)| i as u32).collect();
    }
    Ok(SessionView {
        header: h,
        offset: u32::from_le_bytes(at(core::mem::offset_of!(VerifierState, offset), 4).try_into().unwrap()),
        statement: at(core::mem::offset_of!(VerifierState, digest), 64).try_into().unwrap(),
        context: at(core::mem::offset_of!(VerifierState, context), 32).try_into().unwrap(),
        buffered,
        pending,
        lamports,
    })
}

/// What a submission needs to resume: written next to the bundle before the
/// session is created, so the address is never lost.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionFile {
    pub session: Pubkey,
    pub program_id: Pubkey,
    pub buffered: bool,
    pub tx_format: TxFormat,
    pub chain_head: [u8; 32],
}

impl SessionFile {
    pub fn to_text(&self) -> String {
        format!(
            "session={}\nprogram_id={}\nbuffered={}\ntx_format={}\nchain_head={}\n",
            self.session,
            self.program_id,
            self.buffered,
            self.tx_format.name(),
            hex_encode(&self.chain_head)
        )
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let get = |k: &str| -> Result<&str, String> {
            s.lines().find_map(|l| l.strip_prefix(&format!("{k}="))).ok_or_else(|| format!("session file: missing {k}"))
        };
        let head = hex_decode(get("chain_head")?).ok_or("session file: bad chain_head")?;
        Ok(Self {
            session: get("session")?.parse().map_err(|e| format!("session file: {e:?}"))?,
            program_id: get("program_id")?.parse().map_err(|e| format!("session file: {e:?}"))?,
            buffered: get("buffered")? == "true",
            tx_format: TxFormat::parse(get("tx_format")?)?,
            chain_head: head.try_into().map_err(|_| "session file: bad chain_head")?,
        })
    }

    pub fn write(&self, path: &Path) -> Result<(), String> {
        std::fs::write(path, self.to_text()).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn read(path: &Path) -> Result<Self, String> {
        Self::parse(&std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?)
    }
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

/// The committed streaming plan: chunk `(offset, len)` pairs and the hash
/// chain over them. Chunk 0 rides in the session-creation transaction; the
/// rest fill a transaction each (cut at the out-of-domain block), leaving
/// room for `Finalize` in the last one. Depends only on the proof and the
/// transaction format.
pub fn committed_plan(program_id: &Pubkey, bundle: &Bundle, fmt: TxFormat) -> Result<(Vec<(usize, usize)>, Vec<[u8; 32]>), String> {
    let cfg = stark_verifier::config_by_id(bundle.config_id()?).ok_or("unsupported config")?;
    let len = bundle.wire.len();
    let (payer, session) = (dummy_keypair(1), dummy_keypair(2));
    let create = |c0: usize| {
        let ixs = [
            set_compute_unit_limit(CREATE_CU_LIMIT),
            create_account_ix(&payer.pubkey(), &session.pubkey(), 0, 0, program_id),
            initialize_ix(program_id, &session.pubkey(), &payer.pubkey(), 0, 0, &bundle.digest, &bundle.context, &[0; 32]),
            crate::scheduler::chunk_ix(program_id, &session.pubkey(), 0, &[0; 32], &bundle.wire[..c0]),
        ];
        serialized_len(&crate::scheduler::build_tx(&ixs, &payer, &[&session], Default::default(), fmt))
    };
    let cap = cfg.ood_end_offset().min(len);
    let (mut lo, mut hi) = (0usize, cap);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if create(mid) <= fmt.max_size() { lo = mid } else { hi = mid - 1 }
    }
    let c0 = if lo == len { len } else { lo & !3 };
    let chunk = (max_verify_chunk(program_id, &session.pubkey(), fmt) - 16) & !3;
    let mut chunks = vec![(0, c0)];
    if c0 < len {
        chunks.extend(crate::scheduler::plan_from(cfg, c0, len, chunk));
    }
    let links = crate::scheduler::chain_for(&bundle.wire, &chunks);
    Ok((chunks, links))
}

/// A buffered submission plan: the proof cut every `chunk_len` bytes and the
/// chunk table committed by `InitializeBuffered`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BufferedPlan {
    pub chunk_len: usize,
    pub hashes: Vec<[u8; 32]>,
}

impl BufferedPlan {
    /// `(offset, len)` of chunk `i`.
    pub fn chunk(&self, proof_len: usize, i: usize) -> Option<(usize, usize)> {
        chunk_range(proof_len, self.chunk_len, i).map(|(s, e)| (s, e - s))
    }
}

/// The buffered plan for `bundle`: the largest chunk whose `Write`
/// transaction fits, provided the creation transaction (which carries the
/// whole table) fits too. Depends only on the proof and the transaction
/// format.
pub fn buffered_plan(program_id: &Pubkey, bundle: &Bundle, fmt: TxFormat) -> Result<BufferedPlan, String> {
    let len = bundle.wire.len();
    let (payer, session) = (dummy_keypair(1), dummy_keypair(2));
    let chunk_len = max_write_chunk(program_id, &session.pubkey(), fmt);
    let hashes = starkraft_verifier_interface::state::chunk_hashes::<stark_protocol::hash::HostSha256>(&bundle.wire, chunk_len);
    if buffered_len(len, chunk_len).is_none() {
        return Err(format!("a {len}-byte proof does not fit a buffered session with {chunk_len}-byte chunks"));
    }
    let ixs = [
        set_compute_unit_limit(CREATE_CU_LIMIT),
        create_account_ix(&payer.pubkey(), &session.pubkey(), 0, 0, program_id),
        initialize_buffered_ix(program_id, &session.pubkey(), &payer.pubkey(), 0, 0, &bundle.digest, &bundle.context, chunk_len, len, &hashes),
    ];
    if serialized_len(&crate::scheduler::build_tx(&ixs, &payer, &[&session], Default::default(), fmt)) > fmt.max_size() {
        return Err(format!("the chunk table of {} entries does not fit the creation transaction ({} format)", hashes.len(), fmt.name()));
    }
    Ok(BufferedPlan { chunk_len, hashes })
}

/// The instructions writing chunk `i` of a buffered session.
pub fn write_ixs(program_id: &Pubkey, session: &Pubkey, bundle: &Bundle, plan: &BufferedPlan, i: usize) -> Result<Vec<Instruction>, String> {
    let (o, l) = plan.chunk(bundle.wire.len(), i).ok_or_else(|| format!("no chunk {i}"))?;
    Ok(vec![set_compute_unit_limit(WRITE_CU_LIMIT), write_ix(program_id, session, i as u32, &bundle.wire[o..o + l])])
}

/// The `k`-th `VerifyBuffered` transaction's instructions. Each call
/// verifies up to the next cut, so the calls of one session are
/// interchangeable; `k` only varies the compute limit so that calls sent
/// together with one blockhash have distinct signatures.
pub fn verify_buffered_ixs(program_id: &Pubkey, session: &Pubkey, k: usize) -> Vec<Instruction> {
    vec![set_compute_unit_limit(1_400_000 - k as u32), verify_buffered_ix(program_id, session)]
}

/// The buffered session-creation instructions: create the account
/// (`lamports` of rent) and `InitializeBuffered` (committing to the chunk
/// table, refunds to `authority`, expiring at `expiration`).
#[allow(clippy::too_many_arguments)]
pub fn create_buffered_session_ixs(
    program_id: &Pubkey,
    payer: &Pubkey,
    session: &Pubkey,
    authority: &Pubkey,
    bundle: &Bundle,
    lamports: u64,
    expiration: u64,
    plan: &BufferedPlan,
) -> Result<Vec<Instruction>, String> {
    let len = bundle.wire.len();
    let space = buffered_len(len, plan.chunk_len).ok_or("proof too large for a buffered session")?;
    Ok(vec![
        set_compute_unit_limit(CREATE_CU_LIMIT),
        create_account_ix(payer, session, lamports, space as u64, program_id),
        initialize_buffered_ix(program_id, session, authority, bundle.config_id()?, expiration, &bundle.digest, &bundle.context, plan.chunk_len, len, &plan.hashes),
    ])
}

/// Compute-unit limit of the session-creation transaction: `Initialize` and
/// the first chunk, which for key proofs reaches the `Roots` item and the
/// `zeta` tables (~400k CU in all).
pub const CREATE_CU_LIMIT: u32 = 600_000;

/// Upper bound on the session lifetime accepted by the program.
pub use starkraft_verifier_interface::state::MAX_TTL_SLOTS;

/// Rent (lamports) and space of a session for `bundle` (`plan` for a
/// buffered one).
#[cfg(feature = "rpc")]
pub fn session_cost(rpc: &RpcClient, bundle: &Bundle, plan: Option<&BufferedPlan>) -> Result<(usize, u64), String> {
    let space = session_space(bundle, plan)?;
    Ok((space, rpc.get_minimum_balance_for_rent_exemption(space).map_err(|e| e.to_string())?))
}

/// Account space of a session for `bundle` (`plan` for a buffered one).
pub fn session_space(bundle: &Bundle, plan: Option<&BufferedPlan>) -> Result<usize, String> {
    match plan {
        None => Ok(SESSION_LEN),
        Some(p) => buffered_len(bundle.wire.len(), p.chunk_len).ok_or_else(|| "proof too large for a buffered session".into()),
    }
}

/// The session-creation instructions: create the account (`lamports` of rent,
/// `space` bytes), `Initialize` (committing to `links[0]`, refunds to
/// `authority`, expiring at `expiration`) and the first committed chunk.
#[allow(clippy::too_many_arguments)]
pub fn create_session_ixs(
    program_id: &Pubkey,
    payer: &Pubkey,
    session: &Pubkey,
    authority: &Pubkey,
    bundle: &Bundle,
    lamports: u64,
    space: usize,
    expiration: u64,
    chunks: &[(usize, usize)],
    links: &[[u8; 32]],
) -> Result<Vec<Instruction>, String> {
    let (o, l) = chunks[0];
    Ok(vec![
        set_compute_unit_limit(CREATE_CU_LIMIT),
        create_account_ix(payer, session, lamports, space as u64, program_id),
        initialize_ix(program_id, session, authority, bundle.config_id()?, expiration, &bundle.digest, &bundle.context, &links[0]),
        crate::scheduler::chunk_ix(program_id, session, o as u32, &links[1], &bundle.wire[o..o + l]),
    ])
}

/// The instructions carrying committed chunk `i` of a streaming session
/// (`i >= 1`; chunk 0 rides in the creation transaction), the last one with
/// `Finalize`.
pub fn chunk_ixs(program_id: &Pubkey, session: &Pubkey, bundle: &Bundle, chunks: &[(usize, usize)], links: &[[u8; 32]], i: usize) -> Vec<Instruction> {
    let (o, l) = chunks[i];
    let mut ixs = vec![
        set_compute_unit_limit(1_400_000),
        crate::scheduler::chunk_ix(program_id, session, o as u32, &links[i + 1], &bundle.wire[o..o + l]),
    ];
    if i + 1 == chunks.len() {
        ixs.push(finalize_ix(program_id, session));
    }
    ixs
}

/// `Finalize` alone (every chunk applied but the session not finalized).
pub fn finalize_ixs(program_id: &Pubkey, session: &Pubkey) -> Vec<Instruction> {
    vec![set_compute_unit_limit(20_000), finalize_ix(program_id, session)]
}

/// `Consume` with its compute limit.
pub fn consume_ixs(program_id: &Pubkey, session: &Pubkey, authority: &Pubkey, expected_context: &[u8; 32]) -> Vec<Instruction> {
    vec![set_compute_unit_limit(20_000), consume_ix(program_id, session, authority, expected_context)]
}

/// `Close` with its compute limit.
pub fn close_ixs(program_id: &Pubkey, session: &Pubkey, authority: &Pubkey) -> Vec<Instruction> {
    vec![set_compute_unit_limit(20_000), close_ix(program_id, session, authority)]
}

/// The registry's `Register` instruction (entry PDA derived from `old_pubkey`).
pub fn register_ix(registry: &Pubkey, session: &Pubkey, payer: &Pubkey, old_pubkey: &[u8; 32], alg: u16, pq_key_hash: &[u8; 32]) -> Instruction {
    let mut data = vec![starkraft_registry::instruction::REGISTER];
    data.extend_from_slice(&alg.to_le_bytes());
    data.extend_from_slice(pq_key_hash);
    Instruction {
        program_id: *registry,
        accounts: vec![
            AccountMeta::new(entry_address(registry, old_pubkey), false),
            AccountMeta::new_readonly(*session, false),
            AccountMeta::new(*payer, true),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data,
    }
}

/// `Register` with its compute limit.
pub fn register_ixs(registry: &Pubkey, session: &Pubkey, payer: &Pubkey, old_pubkey: &[u8; 32], alg: u16, pq_key_hash: &[u8; 32]) -> Vec<Instruction> {
    vec![set_compute_unit_limit(100_000), register_ix(registry, session, payer, old_pubkey, alg, pq_key_hash)]
}

/// The compressed public key of a key-proof statement `x ‖ y`.
pub fn statement_key(statement: &[u8; 64]) -> [u8; 32] {
    sha512_air::ec::affine::compress(statement[..32].try_into().unwrap(), statement[32..].try_into().unwrap())
}

/// Creates the session, commits to the proof's hash chain and sends the first
/// chunk, in one transaction. `sidecar`, if given, is written before sending
/// so the session address survives a lost confirmation. The payer becomes
/// the refund address; it never needs to sign again.
#[cfg(feature = "rpc")]
#[allow(clippy::too_many_arguments)]
pub fn create_session_with(
    rpc: &RpcClient,
    program_id: &Pubkey,
    payer: &Keypair,
    bundle: &Bundle,
    ttl_slots: u64,
    buffered: bool,
    fmt: TxFormat,
    sidecar: Option<&Path>,
) -> Result<Pubkey, String> {
    if ttl_slots == 0 || ttl_slots > MAX_TTL_SLOTS {
        return Err(format!("ttl must be 1..={MAX_TTL_SLOTS} slots"));
    }
    let session = Keypair::new();
    let slot = rpc.get_slot().map_err(|e| e.to_string())?;
    let expiration = slot.checked_add(ttl_slots).ok_or("ttl overflow")?;
    let ixs = if buffered {
        let plan = buffered_plan(program_id, bundle, fmt)?;
        let (_, lamports) = session_cost(rpc, bundle, Some(&plan))?;
        if let Some(path) = sidecar {
            SessionFile { session: session.pubkey(), program_id: *program_id, buffered, tx_format: fmt, chain_head: [0; 32] }.write(path)?;
        }
        create_buffered_session_ixs(program_id, &payer.pubkey(), &session.pubkey(), &payer.pubkey(), bundle, lamports, expiration, &plan)?
    } else {
        let (space, lamports) = session_cost(rpc, bundle, None)?;
        let (chunks, links) = committed_plan(program_id, bundle, fmt)?;
        if let Some(path) = sidecar {
            SessionFile { session: session.pubkey(), program_id: *program_id, buffered, tx_format: fmt, chain_head: links[0] }.write(path)?;
        }
        create_session_ixs(program_id, &payer.pubkey(), &session.pubkey(), &payer.pubkey(), bundle, lamports, space, expiration, &chunks, &links)?
    };
    send(rpc, &ixs, payer, &[&session], fmt).map_err(|e| decode_error(&e, false))?;
    Ok(session.pubkey())
}

#[cfg(feature = "rpc")]
fn record(report: &mut SubmitReport, bytes: usize, cu: u64) {
    report.verify_txs += 1;
    report.total_tx_bytes += bytes;
    report.max_tx_bytes = report.max_tx_bytes.max(bytes);
    report.total_cu += cu;
    report.max_cu = report.max_cu.max(cu);
}

/// Index of the committed chunk starting at `accepted` bytes.
pub fn resume_index(chunks: &[(usize, usize)], accepted: usize, len: usize) -> Result<usize, String> {
    if accepted == len {
        return Ok(chunks.len());
    }
    chunks
        .iter()
        .position(|&(o, _)| o == accepted)
        .ok_or_else(|| "the session's progress is not on this bundle's chunk plan (different bundle, mode or transaction format)".to_string())
}

/// Checks that `session` is for `bundle` and returns where to continue.
pub fn resume_point(view: &SessionView, bundle: &Bundle, chunks: &[(usize, usize)], links: &[[u8; 32]]) -> Result<usize, String> {
    if view.statement != bundle.digest || view.context != bundle.context || view.header.config_id != bundle.config_id()? as u32 {
        return Err("the session is for a different statement, context or configuration than this bundle".into());
    }
    let i = resume_index(chunks, view.accepted(), bundle.wire.len())?;
    if view.header.chain != links[i] {
        return Err("the session committed to a different chunk plan (different bundle or transaction format; check the session file)".into());
    }
    Ok(i)
}

#[cfg(feature = "rpc")]
const MAX_ATTEMPTS: usize = 4;

/// Sends the committed streaming chunks from the session's current
/// progress, the last one with `Finalize`. If a send fails, re-reads the
/// session: when someone else applied the chunk the loop continues from
/// there, otherwise it retries a few times before failing.
#[cfg(feature = "rpc")]
#[allow(clippy::too_many_arguments)]
fn send_chunks(
    rpc: &RpcClient,
    program_id: &Pubkey,
    payer: &Keypair,
    session: &Pubkey,
    bundle: &Bundle,
    fmt: TxFormat,
    stop_after: Option<usize>,
    report: &mut SubmitReport,
) -> Result<bool, String> {
    let (chunks, links) = committed_plan(program_id, bundle, fmt)?;
    report.chunk_size = chunks.get(1).map_or(chunks[0].1, |c| c.1);
    let view = read_session(rpc, program_id, session)?;
    if view.buffered {
        return Err("the session is buffered but streaming submission was requested".into());
    }
    if view.header.status != 0 {
        return Ok(true);
    }
    if rpc.get_slot().map_err(|e| e.to_string())? > view.header.expiration_slot {
        return Err("the session has expired; close it (refunds the authority) and submit again".into());
    }
    let mut i = resume_point(&view, bundle, &chunks, &links)?;
    report.skipped_chunks = i;
    let mut attempts = 0;
    while i < chunks.len() {
        if stop_after.is_some_and(|n| report.verify_txs >= n) {
            return Ok(false);
        }
        let o = chunks[i].0;
        let ixs = chunk_ixs(program_id, session, bundle, &chunks, &links, i);
        match send(rpc, &ixs, payer, &[], fmt) {
            Ok((bytes, cu)) => {
                record(report, bytes, cu);
                i += 1;
                attempts = 0;
            }
            Err(e) => {
                let view = read_session(rpc, program_id, session)?;
                let now = resume_index(&chunks, view.accepted(), bundle.wire.len())?;
                if now > i {
                    i = now; // applied by someone else (or landed despite the error)
                    continue;
                }
                attempts += 1;
                if attempts >= MAX_ATTEMPTS {
                    return Err(format!("chunk at {o}: {}", decode_error(&e, false)));
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    Ok(true)
}

/// Streams the proof into `session` from its on-chain progress, along the
/// committed chain; the last `Verify` carries `Finalize`. Safe to call
/// repeatedly after interruptions, by anyone.
#[cfg(feature = "rpc")]
pub fn stream(rpc: &RpcClient, program_id: &Pubkey, payer: &Keypair, session: &Pubkey, bundle: &Bundle, fmt: TxFormat, stop_after: Option<usize>) -> Result<SubmitReport, String> {
    let start = Instant::now();
    let mut report = SubmitReport { session: *session, ..Default::default() };
    if !send_chunks(rpc, program_id, payer, session, bundle, fmt, stop_after, &mut report)? {
        report.elapsed = start.elapsed();
        return Ok(report);
    }
    if read_session(rpc, program_id, session)?.header.status == 0 {
        // Every chunk applied but not finalized (e.g. resumed at the end).
        let (bytes, cu) = send(rpc, &finalize_ixs(program_id, session), payer, &[], fmt).map_err(|e| decode_error(&e, false))?;
        record(&mut report, bytes, cu);
    }
    let status = read_session(rpc, program_id, session)?.header.status;
    if status != STATUS_VERIFIED && status != STATUS_CONSUMED {
        return Err("session not verified after finalize".into());
    }
    report.elapsed = start.elapsed();
    Ok(report)
}

/// Buffered mode: write the chunks the session still lacks with `Write`
/// (any order; skipped when someone else wrote them), then `VerifyBuffered`
/// until verified. Safe to call repeatedly, by anyone.
#[cfg(feature = "rpc")]
pub fn stream_buffered(rpc: &RpcClient, program_id: &Pubkey, payer: &Keypair, session: &Pubkey, bundle: &Bundle, fmt: TxFormat) -> Result<SubmitReport, String> {
    let start = Instant::now();
    let mut report = SubmitReport { session: *session, ..Default::default() };
    let plan = buffered_plan(program_id, bundle, fmt)?;
    report.chunk_size = plan.chunk_len;
    let view = read_session(rpc, program_id, session)?;
    if !view.buffered {
        return Err("the session streams but buffered submission was requested".into());
    }
    if view.statement != bundle.digest || view.context != bundle.context || view.header.config_id != bundle.config_id()? as u32 {
        return Err("the session is for a different statement, context or configuration than this bundle".into());
    }
    if view.header.chunk_len as usize != plan.chunk_len || view.header.buf_len as usize != bundle.wire.len() {
        return Err("the session committed to a different chunk plan (different bundle or transaction format)".into());
    }
    report.skipped_chunks = plan.hashes.len() - view.pending.len();
    for &i in &view.pending {
        let ixs = write_ixs(program_id, session, bundle, &plan, i as usize)?;
        let mut attempts = 0;
        loop {
            match send(rpc, &ixs, payer, &[], fmt) {
                Ok((bytes, cu)) => {
                    record(&mut report, bytes, cu);
                    break;
                }
                Err(e) => {
                    if !read_session(rpc, program_id, session)?.pending.contains(&i) {
                        break; // written by someone else (or landed despite the error)
                    }
                    attempts += 1;
                    if attempts >= MAX_ATTEMPTS {
                        return Err(format!("chunk {i}: {}", decode_error(&e, false)));
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }
    let cfg = stark_verifier::config_by_id(bundle.config_id()?).ok_or("unsupported config")?;
    for k in 0..=cfg.buffered_cuts().len() + MAX_ATTEMPTS {
        let status = read_session(rpc, program_id, session)?.header.status;
        if status == STATUS_VERIFIED || status == STATUS_CONSUMED {
            break;
        }
        match send(rpc, &verify_buffered_ixs(program_id, session, k), payer, &[], fmt) {
            Ok((bytes, cu)) => record(&mut report, bytes, cu),
            Err(e) => {
                // Someone else may have advanced verification; re-check.
                let status = read_session(rpc, program_id, session)?.header.status;
                if status == STATUS_VERIFIED || status == STATUS_CONSUMED {
                    break;
                }
                eprintln!("VerifyBuffered failed, retrying: {}", decode_error(&e, false));
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    let status = read_session(rpc, program_id, session)?.header.status;
    if status != STATUS_VERIFIED && status != STATUS_CONSUMED {
        return Err("session not verified".into());
    }
    report.elapsed = start.elapsed();
    Ok(report)
}

/// Closes a session (after expiry or consumption), refunding its authority.
#[cfg(feature = "rpc")]
pub fn close(rpc: &RpcClient, program_id: &Pubkey, payer: &Keypair, session: &Pubkey) -> Result<u64, String> {
    let view = read_session(rpc, program_id, session)?;
    let slot = rpc.get_slot().map_err(|e| e.to_string())?;
    if view.header.status != STATUS_CONSUMED && slot <= view.header.expiration_slot {
        return Err(format!(
            "the session is still live: it can be closed after slot {} (~{:.1} h) or once consumed",
            view.header.expiration_slot,
            (view.header.expiration_slot - slot) as f64 * 0.4 / 3600.0
        ));
    }
    let authority = Pubkey::new_from_array(view.header.authority);
    send(rpc, &close_ixs(program_id, session, &authority), payer, &[], TxFormat::V1)
        .map_err(|e| decode_error(&e, false))?;
    Ok(view.lamports)
}

/// Consumes a verified session whose authority is `payer`, expecting
/// `expected_context` (the receipt's single use; afterwards `close` refunds
/// the rent at once instead of after expiry).
#[cfg(feature = "rpc")]
pub fn consume(rpc: &RpcClient, program_id: &Pubkey, payer: &Keypair, session: &Pubkey, expected_context: &[u8; 32]) -> Result<(), String> {
    let view = read_session(rpc, program_id, session)?;
    if view.header.authority != payer.pubkey().to_bytes() {
        return Err(format!("only the session authority {} can consume it", Pubkey::new_from_array(view.header.authority)));
    }
    if view.header.status != STATUS_VERIFIED {
        return Err("the session is not verified (or already consumed)".into());
    }
    send(rpc, &consume_ixs(program_id, session, &payer.pubkey(), expected_context), payer, &[], TxFormat::V1)
        .map_err(|e| decode_error(&e, false))?;
    Ok(())
}

/// The registry entry address of a public key.
pub fn entry_address(registry: &Pubkey, pubkey: &[u8; 32]) -> Pubkey {
    Pubkey::find_program_address(&[starkraft_registry::ENTRY_SEED, pubkey], registry).0
}

/// Reads a registry entry, if the key is registered.
#[cfg(feature = "rpc")]
pub fn lookup(rpc: &RpcClient, registry: &Pubkey, pubkey: &[u8; 32]) -> Result<Option<starkraft_registry::Entry>, String> {
    let addr = entry_address(registry, pubkey);
    match rpc.get_account(&addr) {
        Ok(acc) if acc.owner == *registry => Ok(starkraft_registry::Entry::from_bytes(&acc.data)),
        _ => Ok(None),
    }
}

/// Records `old pubkey -> (alg, pq_key_hash)` in the migration registry from a
/// verified key-proof session. Permissionless: any payer can register any
/// verified session. Checks everything the program checks before paying.
/// Returns the entry address and the CU used.
#[cfg(feature = "rpc")]
#[allow(clippy::too_many_arguments)]
pub fn register(
    rpc: &RpcClient,
    registry: &Pubkey,
    verifier: &Pubkey,
    payer: &Keypair,
    session: &Pubkey,
    alg: u16,
    pq_key_hash: &[u8; 32],
) -> Result<(Pubkey, u64), String> {
    let view = read_session(rpc, verifier, session)?;
    if view.header.status != STATUS_VERIFIED && view.header.status != STATUS_CONSUMED {
        return Err("the session is not verified yet".into());
    }
    if view.header.config_id != stark_protocol::config::KEY_CONFIG as u32 {
        return Err("the session is not a key proof".into());
    }
    let pk = statement_key(&view.statement);
    let want = starkraft_registry::migration_context::<stark_protocol::hash::HostSha256>(&registry.to_bytes(), &pk, alg, pq_key_hash);
    if view.context != want {
        return Err("the proof's context does not bind this PQC key, algorithm and registry".into());
    }
    if lookup(rpc, registry, &pk)?.is_some() {
        return Err("this public key is already registered".into());
    }
    let entry = entry_address(registry, &pk);
    let (_, cu) = send(rpc, &register_ixs(registry, session, &payer.pubkey(), &pk, alg, pq_key_hash), payer, &[], TxFormat::V1).map_err(|e| decode_error(&e, true))?;
    Ok((entry, cu))
}
