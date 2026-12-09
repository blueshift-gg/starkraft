//! Non-profiled sBPF measurements for BENCHMARKS.md.
//!
//! ```sh
//! cargo-build-sbf --manifest-path program/Cargo.toml
//! cargo test --release -p starkraft-verifier --test report -- --ignored --nocapture --test-threads 1
//! ```

use mollusk_svm::Mollusk;
use mollusk_svm::result::ProgramResult;
use solana_account::Account;
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;
use starkraft_verifier_interface::state::SESSION_LEN;
use stark_protocol::config::ALL_CONFIGS;
use stark_protocol::hash::HostSha256;

fn chunk() -> usize {
    std::env::var("CHUNK").ok().and_then(|s| s.parse().ok()).unwrap_or(980)
}

// A measurement (median-of-3 proving per configuration), not a check: run
// it by hand as above.
#[test]
#[ignore]
fn report() {
    println!("| config | layout | width | blowup | queries | grind | proof bytes | txs | tx bytes | total CU | max CU/ix | max CU/tx | prove ms | host verify us |");
    println!("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for (name, params) in ALL_CONFIGS {
        let program_id = Pubkey::new_unique();
        unsafe { std::env::set_var("SBF_OUT_DIR", concat!(env!("CARGO_MANIFEST_DIR"), "/../target/deploy")) };
        let mut m = Mollusk::new(&program_id, "starkraft_verifier");
        m.compute_budget.compute_unit_limit = 1_400_000;
        let cfg = stark_verifier::config_by_id(params.config_id).unwrap();
        let preimage: [u8; 32] = core::array::from_fn(|i| (i * 17 + 5) as u8);
        let ctx = [0x11u8; 32];
        // Median-of-3 proving time.
        let mut times = vec![];
        let mut st = None;
        for _ in 0..3 {
            let t = std::time::Instant::now();
            let s = stark_prover::stream::prove(cfg, &preimage, &ctx).unwrap();
            times.push(t.elapsed().as_secs_f64() * 1e3);
            st = Some(s);
        }
        times.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let (digest, wire) = st.unwrap();
        let mut host = stark_verifier::Session::default_boxed();
        host.init(params.config_id, &digest, &ctx).unwrap();
        let t = std::time::Instant::now();
        host.step::<HostSha256>(&wire).unwrap();
        let host_us = t.elapsed().as_secs_f64() * 1e6;

        let session = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let mut accounts = vec![
            (session, Account { lamports: 1 << 40, data: vec![0; SESSION_LEN], owner: program_id, executable: false, rent_epoch: 0 }),
            (authority, Account { lamports: 1 << 40, data: vec![], owner: Pubkey::default(), executable: false, rent_epoch: 0 }),
        ];
        let metas = vec![AccountMeta::new(session, true), AccountMeta::new(authority, true)];
        let plan = stark_solver::scheduler::plan(cfg, wire.len(), chunk());
        let links = stark_solver::scheduler::chain_for(&wire, &plan);
        let data = starkraft_verifier_interface::instruction::initialize_data(params.config_id, 1_000_000u64, &digest, &ctx, &links[0]);
        let r = m.process_instruction(&Instruction { program_id, accounts: metas.clone(), data }, &accounts);
        assert!(matches!(r.program_result, ProgramResult::Success));
        accounts = r.resulting_accounts;
        let payer = solana_keypair_dummy();
        let (mut total, mut max, mut tx_bytes) = (0u64, 0u64, 0usize);
        for (i, &(off, len)) in plan.iter().enumerate() {
            let chunk = &wire[off..off + len];
            let data = starkraft_verifier_interface::instruction::chunk_data(off as u32, &links[i + 1], chunk);
            let r = m.process_instruction(&Instruction { program_id, accounts: metas.clone(), data }, &accounts);
            assert!(matches!(r.program_result, ProgramResult::Success), "{name} chunk at {off}");
            total += r.compute_units_consumed;
            max = max.max(r.compute_units_consumed);
            accounts = r.resulting_accounts;
            tx_bytes += stark_solver::scheduler::serialized_len(&stark_solver::scheduler::verify_tx(
                &program_id,
                &session,
                &payer,
                off as u32,
                &links[i + 1],
                chunk,
                1_400_000,
                Default::default(),
                stark_solver::scheduler::TxFormat::Legacy,
            ));
        }
        let r = m.process_instruction(&Instruction { program_id, accounts: vec![AccountMeta::new(session, false)], data: vec![3] }, &accounts);
        assert!(matches!(r.program_result, ProgramResult::Success));
        // SetComputeUnitLimit costs 150 CU per transaction.
        println!(
            "| {} {name} | {:?} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {:.1} | {:.0} |",
            params.config_id, params.layout, cfg.shape.width, 1 << params.log_blowup, params.num_queries, params.query_pow_bits,
            wire.len(), plan.len(), tx_bytes, total, max, max + 150, times[1], host_us
        );
    }
    println!();
    println!("VerifierState {} bytes, ItemBuffer {} bytes, session account {} bytes", stark_verifier::VerifierState::SIZE, stark_verifier::ItemBuffer::SIZE, SESSION_LEN);
}

fn solana_keypair_dummy() -> solana_keypair::Keypair {
    solana_keypair::Keypair::new()
}
