//! sBPF benchmark with per-category compute units.
//!
//! ```sh
//! cargo-build-sbf --manifest-path program/Cargo.toml --features cu-profile --sbf-out-dir target/deploy-profile
//! cargo test --release -p starkraft-verifier --features cu-profile --test bench -- --nocapture
//! ```
#![cfg(feature = "cu-profile")]

use mollusk_svm::Mollusk;
use mollusk_svm::result::ProgramResult;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use starkraft_verifier_interface::state::{SESSION_LEN, STATE_OFFSET};
use stark_verifier::VerifierState;
use stark_verifier::profile::{CATEGORIES, NAMES};

/// `sol_remaining_compute_units` cost (syscall base cost).
const SYSCALL_COST: u64 = 100;

fn run(config: u16, chunk: usize) {
    let program_id = Pubkey::new_unique();
    let session = Pubkey::new_unique();
    let authority = Pubkey::new_unique();
    unsafe { std::env::set_var("SBF_OUT_DIR", concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy-profile")) };
    let mut m = Mollusk::new(&program_id, "starkraft_verifier");
    m.compute_budget.compute_unit_limit = std::env::var("CU_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(1_400_000);

    let cfg = stark_verifier::config_by_id(config).unwrap();
    let params = cfg.params;
    let preimage: [u8; 32] = core::array::from_fn(|i| (i * 5 + 3) as u8);
    let ctx = [0u8; 32];
    let t = std::time::Instant::now();
    let (digest, wire) = stark_prover::stream::prove(cfg, &preimage, &ctx).unwrap();
    let prove_time = t.elapsed();

    let mut accounts = vec![
        (session, Account { lamports: 1 << 40, data: vec![0; SESSION_LEN], owner: program_id, executable: false, rent_epoch: 0 }),
        (authority, Account { lamports: 1 << 40, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }),
    ];
    let metas = vec![AccountMeta::new(session, true), AccountMeta::new(authority, true)];
    let chunks = stark_solver::scheduler::plan(cfg, wire.len(), chunk);
    let links = stark_solver::scheduler::chain_for(&wire, &chunks);
    let data = starkraft_verifier_interface::instruction::initialize_data(config, 1_000_000u64, &digest, &ctx, &links[0]);
    let r = m.process_instruction(&Instruction { program_id, accounts: metas.clone(), data }, &accounts);
    assert!(matches!(r.program_result, ProgramResult::Success));
    let init_cu = r.compute_units_consumed;
    accounts = r.resulting_accounts;
    let (mut total, mut max, mut n) = (0u64, 0u64, 0usize);
    for (i, &(off, len)) in chunks.iter().enumerate() {
        let c = &wire[off..off + len];
        let data = starkraft_verifier_interface::instruction::chunk_data(off as u32, &links[i + 1], c);
        let r = m.process_instruction(&Instruction { program_id, accounts: metas.clone(), data }, &accounts);
        assert!(matches!(r.program_result, ProgramResult::Success), "chunk {i}: {:?}", r.program_result);
        total += r.compute_units_consumed;
        max = max.max(r.compute_units_consumed);
        n += 1;
        accounts = r.resulting_accounts;
    }
    let r = m.process_instruction(&Instruction { program_id, accounts: vec![AccountMeta::new(session, false)], data: vec![3] }, &accounts);
    assert!(matches!(r.program_result, ProgramResult::Success));
    let fin_cu = r.compute_units_consumed;

    let d = &r.resulting_accounts[0].1.data;
    let off = STATE_OFFSET + core::mem::offset_of!(VerifierState, profile);
    let prof: Vec<u64> = (0..2 * CATEGORIES).map(|i| u32::from_le_bytes(d[off + 4 * i..off + 4 * i + 4].try_into().unwrap()) as u64).collect();
    let adj = |c: usize| prof[c].saturating_sub(prof[CATEGORIES + c] * SYSCALL_COST);
    let inner: u64 = (1..CATEGORIES).map(|c| prof[c]).sum();
    let inner_marks: u64 = (1..CATEGORIES).map(|c| prof[CATEGORIES + c]).sum();
    // Each region issues two syscalls: one is charged inside its own delta,
    // the other inside the enclosing step region.
    let parsing = prof[0].saturating_sub(inner).saturating_sub((prof[CATEGORIES] + inner_marks) * SYSCALL_COST);
    let step_adj = prof[0].saturating_sub((prof[CATEGORIES] + 2 * inner_marks) * SYSCALL_COST);
    let overhead = total.saturating_sub(prof[0]);
    println!("config {config}: proof {} bytes, {} Verify ixs ({chunk}-byte chunks), proving {:.1?}", wire.len(), n, prove_time);
    println!("initialize CU {init_cu}, finalize CU {fin_cu}");
    println!("verify CU total {total} (profiled build), max per ix {max}");
    println!("estimated unprofiled verify CU: {}", total - 2 * (prof[CATEGORIES] + inner_marks) * SYSCALL_COST);
    println!("breakdown (syscall overhead removed):");
    println!("  {:<34} {:>9}", "instruction/account overhead", overhead);
    println!("  {:<34} {:>9}", "remaining control flow", parsing);
    for c in 1..CATEGORIES {
        println!("  {:<34} {:>9}   ({} regions)", NAMES[c], adj(c), prof[CATEGORIES + c]);
    }
    println!("  {:<34} {:>9}", "verifier total (step)", step_adj);
}

#[test]
fn bench_config() {
    run(stark_verifier::CFG_PREIMAGE.params.config_id, 980);
}

#[test]
fn bench_key_config() {
    run(stark_verifier::CFG_KEY.params.config_id, 980);
}
