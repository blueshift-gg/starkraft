//! Proven-security sweep: proven <cfg> [k=v ...] with k in q, b, cp, bp, qp, op, a, f.
fn main() {
    let mut args = std::env::args().skip(1);
    let id: u16 = args.next().unwrap().parse().unwrap();
    let mut p = *stark_protocol::config::ALL_CONFIGS.iter().find(|(_, c)| c.config_id == id).unwrap().1;
    for kv in args {
        let (k, v) = kv.split_once('=').unwrap();
        let v: usize = v.parse().unwrap();
        match k {
            "q" => p.num_queries = v,
            "b" => p.log_blowup = v,
            "cp" => p.commit_pow_bits = v,
            "bp" => p.batch_pow_bits = v,
            "qp" => p.query_pow_bits = v,
            "op" => p.ood_pow_bits = v,
            "a" => p.max_log_arity = v,
            "f" => p.log_final_poly_len = v,
            _ => panic!("{k}"),
        }
    }
    let r = stark_prover::security::security_report(&p);
    let s = stark_prover::security::proven_breakdown(&p);
    let s: String = s.split_whitespace().collect();
    let mut terms = String::new();
    if let Some(i) = s.find("ListDecoding") {
        for part in s[i..].split("label:\"").skip(1) {
            let name = &part[..part.find('"').unwrap()];
            let b = &part[part.find("ErrorBits(").unwrap() + 10..];
            let b: f64 = b[..b.find(|c: char| c == ')' || c == ',').unwrap()].parse().unwrap_or_else(|_| panic!("{}", &b[..40]));
            terms += &format!(" {name}={b:.1}");
        }
        let m = &s[i + "ListDecoding{m:".len()..];
        terms = format!("m={}{terms}", &m[..m.find(',').unwrap()]);
    }
    println!("proven={} conj={} | {terms}", r.proven_ldr.max(r.proven_udr), r.conjectured);
}
