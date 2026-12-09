//! End-to-end sBPF execution of the verifier through Mollusk.
//! Requires `cargo build-sbf --manifest-path program/Cargo.toml` first.

use mollusk_svm::Mollusk;
use mollusk_svm::result::ProgramResult;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use starkraft_verifier_interface::state::{SESSION_LEN, STATUS_CONSUMED, STATUS_VERIFIED, header};
use stark_protocol::StarkParams;
use stark_prover::encode::encode_proof;
use stark_verifier::CFG_PREIMAGE;

const CHUNK: usize = 980;

fn mollusk(program_id: &Pubkey) -> Mollusk {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy");
    unsafe { std::env::set_var("SBF_OUT_DIR", dir) };
    let mut m = Mollusk::new(program_id, "starkraft_verifier");
    m.compute_budget.compute_unit_limit = 1_400_000;
    m
}

fn ix(program_id: &Pubkey, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
    Instruction { program_id: *program_id, accounts, data }
}

#[test]
fn verify_real_proof_on_sbpf() {
    let program_id = Pubkey::new_unique();
    let session = Pubkey::new_unique();
    let authority = Pubkey::new_unique();
    let m = mollusk(&program_id);

    let params = StarkParams::PREIMAGE_B1024_Q15_P100;
    let preimage: [u8; 32] = core::array::from_fn(|i| (i * 3 + 1) as u8);
    let ctx = [9u8; 32];
    let st = stark_prover::prove(&params, &params.air(), &preimage, &ctx, None);
    let wire = encode_proof(&CFG_PREIMAGE, &st.proof, &st.digest, &ctx).unwrap();

    let rent = solana_rent::Rent::default().minimum_balance(SESSION_LEN);
    let mut accounts = vec![
        (session, Account { lamports: rent, data: vec![0; SESSION_LEN], owner: program_id, executable: false, rent_epoch: 0 }),
        (authority, Account { lamports: 10_000_000_000, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }),
    ];
    let metas = vec![AccountMeta::new(session, true), AccountMeta::new(authority, true)];

    let chunks = stark_solver::scheduler::plan(&CFG_PREIMAGE, wire.len(), CHUNK);
    let links = stark_solver::scheduler::chain_for(&wire, &chunks);

    // Initialize (commits to the chunk chain).
    let data = starkraft_verifier_interface::instruction::initialize_data(params.config_id, 1_000_000, &st.digest, &ctx, &links[0]);
    let r = m.process_instruction(&ix(&program_id, data, metas.clone()), &accounts);
    assert!(matches!(r.program_result, ProgramResult::Success), "{:?}", r.program_result);
    eprintln!("initialize CU: {}", r.compute_units_consumed);
    accounts = r.resulting_accounts;

    // Stream the proof.
    let mut total = 0u64;
    let mut max = 0u64;
    let mut n = 0usize;
    let mut per_chunk = Vec::new();
    for (i, &(off, len)) in chunks.iter().enumerate() {
        let chunk = &wire[off..off + len];
        let data = starkraft_verifier_interface::instruction::chunk_data(off as u32, &links[i + 1], chunk);
        let r = m.process_instruction(&ix(&program_id, data, metas.clone()), &accounts);
        assert!(matches!(r.program_result, ProgramResult::Success), "chunk {i}: {:?}", r.program_result);
        total += r.compute_units_consumed;
        max = max.max(r.compute_units_consumed);
        per_chunk.push(r.compute_units_consumed);
        n += 1;
        accounts = r.resulting_accounts;
    }
    eprintln!("proof bytes {} chunks {} total verify CU {} max CU {}", wire.len(), n, total, max);
    let top: Vec<_> = { let mut v: Vec<(usize, u64)> = per_chunk.iter().copied().enumerate().collect(); v.sort_by_key(|x| std::cmp::Reverse(x.1)); v.into_iter().take(5).collect() };
    eprintln!("heaviest chunks: {top:?}");

    // Finalize, consume.
    let r = m.process_instruction(&ix(&program_id, vec![3u8], vec![AccountMeta::new(session, false)]), &accounts);
    assert!(matches!(r.program_result, ProgramResult::Success), "{:?}", r.program_result);
    eprintln!("finalize CU: {}", r.compute_units_consumed);
    accounts = r.resulting_accounts;
    assert_eq!(header(&accounts[0].1.data).unwrap().status, STATUS_VERIFIED);
    let mut data = vec![4u8];
    data.extend_from_slice(&ctx);
    let r = m.process_instruction(&ix(&program_id, data, metas.clone()), &accounts);
    assert!(matches!(r.program_result, ProgramResult::Success), "{:?}", r.program_result);
    assert_eq!(header(&r.resulting_accounts[0].1.data).unwrap().status, STATUS_CONSUMED);
}
