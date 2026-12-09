//! `starkraft inspect`: proof structure and per-component sizes, measured by
//! replaying the verifier's request sequence.

use std::collections::BTreeMap;
use std::path::Path;

use stark_protocol::hash::HostSha256;
use stark_solver::bundle::Bundle;
use stark_verifier::state::{TREE_FRI0, TREE_QUOT, TREE_RAND, TREE_TRACE};
use stark_verifier::{Request, Session, config_by_id, next_request};

pub fn component_sizes(b: &Bundle) -> Result<(BTreeMap<&'static str, (usize, usize)>, u32), String> {
    let mut s = Session::default_boxed();
    s.init(b.config_id()?, &b.digest, &b.context).map_err(|e| format!("{e:?}"))?;
    let mut sizes: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    let mut pos = 0usize;
    loop {
        let (req, need) = next_request::<HostSha256>(&mut s.state, &s.buf).map_err(|e| format!("{e:?}"))?;
        let name = match req {
            Request::Done => break,
            Request::Header => "header",
            Request::TraceRoot | Request::Roots | Request::FriRoot { .. } => "commitments",
            Request::Ood => "out-of-domain openings",
            Request::FinalPoly => "final polynomial",
            Request::Leaf { tree: TREE_TRACE, .. } => "query leaves: trace",
            Request::Leaf { tree: TREE_QUOT, .. } => "query leaves: quotient",
            Request::Leaf { tree: TREE_RAND, .. } => "query leaves: randomization polynomial",
            Request::Leaf { .. } => "query leaves: ?",
            Request::Sibling { tree, .. } if tree < TREE_FRI0 => "merkle siblings: input trees",
            Request::Sibling { .. } => "merkle siblings: FRI trees",
            Request::FriRow { .. } => "FRI rows (sibling value + salt)",
        };
        if pos + need > b.wire.len() {
            return Err("proof truncated".into());
        }
        s.step::<HostSha256>(&b.wire[pos..pos + need]).map_err(|e| format!("invalid proof: {e:?}"))?;
        pos += need;
        let e = sizes.entry(name).or_default();
        e.0 += need;
        e.1 += 1;
    }
    if pos != b.wire.len() {
        return Err("trailing bytes".into());
    }
    Ok((sizes, s.state.num_unique))
}

pub fn run(path: &Path) -> Result<(), String> {
    let b = Bundle::from_bytes(&std::fs::read(path).map_err(|e| e.to_string())?)?;
    let id = b.config_id()?;
    let cfg = config_by_id(id).ok_or("unsupported config")?;
    let p = &cfg.params;
    let sh = &cfg.shape;
    println!("protocol:           SRK1 wire v1 over Plonky3 0.8.0 uni-stark + hiding FRI (SHA-256)");
    println!("config id:          {id}");
    println!(
        "security config:    log_blowup={} queries={} ext_degree=4 fri_arity={} final_poly_len={} pow(batch/commit/query/ood)={}/{}/{}/{} random_codewords={}",
        p.log_blowup, p.num_queries, 1 << p.max_log_arity, p.final_poly_len(), p.batch_pow_bits, p.commit_pow_bits, p.query_pow_bits, p.ood_pow_bits, p.num_random_codewords
    );
    println!("trace:              {} rows x {} columns (ZK domain {} rows, LDE {} rows)", 1 << sh.log_trace_height, sh.width, 1 << sh.degree_bits, 1 << sh.log_lde_height);
    println!("quotient chunks:    {}", sh.num_quotient_chunks);
    println!("commitments:        {} (trace, quotient, randomization polynomial, {} FRI layers)", 3 + sh.num_fri_layers, sh.num_fri_layers);
    println!("FRI layers:         {}", sh.num_fri_layers);
    let (sizes, unique) = component_sizes(&b)?;
    println!("queries:            {} sampled, {} distinct", p.num_queries, unique);
    println!("proof size:         {} bytes", b.wire.len());
    println!("components:");
    for (k, (bytes, items)) in &sizes {
        println!("  {k:<34} {bytes:>8} bytes  ({items} items)");
    }
    Ok(())
}
