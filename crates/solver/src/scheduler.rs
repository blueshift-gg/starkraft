//! Transaction partitioning.
//!
//! The maximum `Verify` payload is found by serializing real, signed
//! transactions (compute-budget instruction + `Verify`) and checking them
//! against the packet limit, rather than assuming a fixed size.

use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_signer::Signer;
use solana_transaction::Transaction;

/// Maximum serialized transaction size accepted by the network.
pub const PACKET_DATA_SIZE: usize = 1232;

pub const COMPUTE_BUDGET_ID: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");

pub fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

/// A `Verify` instruction: the chunk at `offset` with the next link of the
/// session's hash chain. No signer is needed.
pub fn chunk_ix(program_id: &Pubkey, session: &Pubkey, offset: u32, next: &[u8; 32], chunk: &[u8]) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*session, false)],
        data: starkraft_verifier_interface::instruction::chunk_data(offset, next, chunk),
    }
}

/// A `Write` instruction: chunk `index` of a buffered session (checked
/// against the session's chunk table). No signer is needed.
pub fn write_ix(program_id: &Pubkey, session: &Pubkey, index: u32, chunk: &[u8]) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*session, false)],
        data: starkraft_verifier_interface::instruction::write_data(index, chunk),
    }
}

/// Compute-unit limit of a `Write` transaction (one SHA-256 over the chunk
/// and a copy; ~6k CU for 3.9 KB).
pub const WRITE_CU_LIMIT: u32 = 30_000;

/// Largest `Write` payload whose signed transaction fits, measured (a
/// multiple of 4).
pub fn max_write_chunk(program_id: &Pubkey, session: &Pubkey, fmt: TxFormat) -> usize {
    let payer = crate::submit::dummy_keypair(1);
    let max = fmt.max_size();
    let (mut lo, mut hi) = (1usize, max);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let ixs = [set_compute_unit_limit(WRITE_CU_LIMIT), write_ix(program_id, session, 0, &vec![0u8; mid])];
        if serialized_len(&build_tx(&ixs, &payer, &[], Hash::default(), fmt)) <= max { lo = mid } else { hi = mid - 1 }
    }
    lo & !3
}

/// The hash chain over `proof` cut into `chunks` (`(offset, len)`, in order,
/// covering the proof): `links[i]` commits to chunks `i..`.
pub fn chain_for(proof: &[u8], chunks: &[(usize, usize)]) -> Vec<[u8; 32]> {
    let mut bounds: Vec<usize> = chunks.iter().map(|&(o, _)| o).collect();
    bounds.push(proof.len());
    starkraft_verifier_interface::state::chain_links::<stark_protocol::hash::HostSha256>(proof, &bounds)
}

/// A signed transaction in the chosen wire format.
pub enum Tx {
    Legacy(Transaction),
    V1(solana_transaction::versioned::VersionedTransaction),
}

/// Transaction wire format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxFormat {
    /// v1 transactions: up to 4,096 bytes, limits in the message config.
    V1,
    /// Legacy transactions: 1,232-byte packets.
    Legacy,
}

impl TxFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "v1" => Ok(Self::V1),
            "legacy" => Ok(Self::Legacy),
            _ => Err(format!("unknown transaction format {s:?} (v1 or legacy)")),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::Legacy => "legacy",
        }
    }
    /// Maximum serialized transaction size.
    pub fn max_size(self) -> usize {
        match self {
            Self::V1 => solana_message::v1::MAX_TRANSACTION_SIZE,
            Self::Legacy => PACKET_DATA_SIZE,
        }
    }
}

/// Builds and signs `ixs` (a leading `set_compute_unit_limit`, if any, becomes
/// the v1 config's compute limit).
pub fn build_tx(ixs: &[Instruction], payer: &Keypair, extra: &[&Keypair], blockhash: Hash, fmt: TxFormat) -> Tx {
    let mut signers: Vec<&Keypair> = vec![payer];
    signers.extend_from_slice(extra);
    if fmt == TxFormat::V1 {
        use solana_message::v1::{Message as V1Message, TransactionConfig};
        // v1 messages default to a small loaded-accounts cap; the program
        // (~300 KB) and a buffered session (~120 KB) need more.
        let mut config = TransactionConfig::empty().with_loaded_accounts_data_size_limit(2 << 20);
        let mut rest = Vec::with_capacity(ixs.len());
        let mut limit = None;
        for ix in ixs {
            if ix.program_id == COMPUTE_BUDGET_ID && ix.data.first() == Some(&2) && ix.data.len() == 5 {
                limit = Some(u32::from_le_bytes(ix.data[1..5].try_into().unwrap()));
            } else {
                rest.push(ix.clone());
            }
        }
        // Without an explicit limit, use the legacy format's default (200k per
        // instruction).
        config = config.with_compute_unit_limit(limit.unwrap_or((200_000 * rest.len() as u32).min(1_400_000)));
        let msg = V1Message::try_compile_with_config(&payer.pubkey(), &rest, blockhash, config).expect("compilable");
        let tx = solana_transaction::versioned::VersionedTransaction::try_new(solana_message::VersionedMessage::V1(msg), &signers)
            .expect("signable");
        Tx::V1(tx)
    } else {
        let msg = Message::new_with_blockhash(ixs, Some(&payer.pubkey()), &blockhash);
        let mut tx = Transaction::new_unsigned(msg);
        tx.sign(&signers, blockhash);
        Tx::Legacy(tx)
    }
}

/// The transaction carrying one `Verify` chunk.
#[allow(clippy::too_many_arguments)]
pub fn verify_tx(
    program_id: &Pubkey,
    session: &Pubkey,
    payer: &Keypair,
    offset: u32,
    next: &[u8; 32],
    chunk: &[u8],
    cu_limit: u32,
    blockhash: Hash,
    fmt: TxFormat,
) -> Tx {
    let ixs = [set_compute_unit_limit(cu_limit), chunk_ix(program_id, session, offset, next, chunk)];
    build_tx(&ixs, payer, &[], blockhash, fmt)
}

pub fn serialized_len(tx: &Tx) -> usize {
    match tx {
        Tx::Legacy(t) => bincode::serialized_size(t).expect("serializable") as usize,
        Tx::V1(t) => wincode::serialize(t).expect("serializable").len(),
    }
}

/// Largest `Verify` payload that fits one packet, measured.
pub fn max_verify_chunk(program_id: &Pubkey, session: &Pubkey, fmt: TxFormat) -> usize {
    let payer = crate::submit::dummy_keypair(1);
    let max = fmt.max_size();
    let (mut lo, mut hi) = (1usize, max);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        let tx = verify_tx(program_id, session, &payer, 0, &[0; 32], &vec![0u8; mid], 1_400_000, Hash::default(), fmt);
        if serialized_len(&tx) <= max { lo = mid } else { hi = mid - 1 }
    }
    // Chunks are multiples of 4 so every proof item stays word-aligned.
    lo & !3
}

/// `(offset, len)` of every chunk, in submission order.
pub fn partition(proof_len: usize, chunk: usize) -> Vec<(usize, usize)> {
    (0..proof_len).step_by(chunk).map(|o| (o, chunk.min(proof_len - o))).collect()
}

/// Like [`partition`], but every offset in `cuts` (multiples of 4) starts a
/// new chunk. Used to end a transaction exactly at the out-of-domain block so
/// its heavy processing is split over two transactions.
pub fn partition_with_cuts(proof_len: usize, chunk: usize, cuts: &[usize]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut bounds: Vec<usize> = cuts.iter().copied().filter(|&c| c > 0 && c < proof_len).collect();
    bounds.push(proof_len);
    for end in bounds {
        for (o, l) in partition(end - start, chunk) {
            out.push((start + o, l));
        }
        start = end;
    }
    out
}

/// The submission plan for the bytes `start..proof_len` (resuming from the
/// on-chain offset): `chunk`-sized pieces, cut at the end of the
/// out-of-domain block.
pub fn plan_from(cfg: &stark_verifier::VerifierConfig, start: usize, proof_len: usize, chunk: usize) -> Vec<(usize, usize)> {
    let cut = cfg.ood_end_offset();
    let cuts: Vec<usize> = if cut > start { vec![cut - start] } else { vec![] };
    partition_with_cuts(proof_len - start, chunk, &cuts).into_iter().map(|(o, l)| (start + o, l)).collect()
}

/// The canonical submission plan for a proof under `cfg`.
pub fn plan(cfg: &stark_verifier::VerifierConfig, proof_len: usize, chunk: usize) -> Vec<(usize, usize)> {
    partition_with_cuts(proof_len, chunk, &[cfg.ood_end_offset()])
}
