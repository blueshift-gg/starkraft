use stark_protocol::StarkParams;
use stark_protocol::config::ALL_CONFIGS;
use stark_prover::security::security_report;

#[test]
fn configured_security_levels() {
    for (name, p) in ALL_CONFIGS {
        let r = security_report(p);
        eprintln!(
            "| {} {name} | {} | {} | {} | {} | {} |",
            p.config_id, r.conjectured, r.legacy, r.proven_udr, r.proven_ldr, p.query_pow_bits
        );
        assert!(r.proven_ldr >= 100, "{name} below the documented proven target");
    }
}

#[test]
fn query_count_saturation_table() {
    let base = StarkParams::PREIMAGE_B1024_Q15_P100;
    for lb in 2..=6 {
        for qpow in [0usize, 16, 20] {
            let q = (1..=120).find(|&q| security_report(&StarkParams { log_blowup: lb, num_queries: q, query_pow_bits: qpow, ..base }).conjectured >= 100);
            let cap = security_report(&StarkParams { log_blowup: lb, num_queries: 120, query_pow_bits: qpow, ..base }).conjectured;
            eprintln!("blowup 2^{lb} pow {qpow:>2}: conjectured cap {cap}, min queries for >= 100: {q:?}");
        }
    }
}
