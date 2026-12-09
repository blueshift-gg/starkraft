use sha512_air::Sha512Air;
use stark_protocol::StarkParams;
use stark_prover::prove;

#[test]
fn print_shape() {
    let params = StarkParams::PREIMAGE_B1024_Q15_P100;
    let air = Sha512Air::default();
    let st = prove(&params, &air, &[9u8; 32], &[0u8; 32], Some(1));
    let p = &st.proof;
    let ov = &p.opened_values;
    eprintln!("degree_bits {}", p.degree_bits);
    eprintln!("trace_local {} trace_next {:?}", ov.trace_local.len(), ov.trace_next.as_ref().map(|v| v.len()));
    eprintln!("quotient chunks {} x {:?}", ov.quotient_chunks.len(), ov.quotient_chunks.iter().map(|c| c.len()).collect::<Vec<_>>());
    eprintln!("random {:?}", ov.random.as_ref().map(|v| v.len()));
    let (rand_vals, fri) = &p.opening_proof;
    eprintln!("hiding random-codeword openings: {:?}", rand_vals.iter().map(|r| r.iter().map(|m| m.iter().map(|pt| pt.len()).collect::<Vec<_>>()).collect::<Vec<_>>()).collect::<Vec<_>>());
    eprintln!("fri layers {} final_poly {}", fri.commit_phase_commits.len(), fri.final_poly.len());
    for (i, b) in fri.input_openings.iter().enumerate() {
        let (salts, pruned) = &b.opening_proof;
        eprintln!("input batch {i}: queries {} mats {:?} salts {:?} siblings {}", b.opened_values.len(),
            b.opened_values[0].iter().map(|r| r.len()).collect::<Vec<_>>(),
            salts[0].iter().map(|s| s.len()).collect::<Vec<_>>(), pruned.sibling_hashes.len());
    }
    for (i, s) in fri.commit_phase_openings.iter().enumerate() {
        let (salts, pruned) = &s.opening_proof;
        eprintln!("fri layer {i}: sibling vals {}x{} salts {:?} siblings {}", s.sibling_values.len(), s.sibling_values[0].len(), salts[0].iter().map(|s| s.len()).collect::<Vec<_>>(), pruned.sibling_hashes.len());
    }
}
