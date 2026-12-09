//! Deterministic test vectors for the hash encodings and the transcript.
//! Regenerate with `UPDATE_VECTORS=1 cargo test --release -p stark-prover --test vectors`.

use std::fmt::Write;

use sha512_air::Sha512Air;
use stark_field::{Ext, Fp};
use stark_protocol::StarkParams;
use stark_protocol::hash::{Hash256, HostSha256, hash_node};
use stark_protocol::transcript::{Challenger, ChallengerState};
use stark_prover::encode::encode_proof;
use stark_prover::prove;
use stark_verifier::{CFG_KEY, CFG_PREIMAGE, Session, StepResult, VerifierConfig};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ext(e: &Ext) -> String {
    format!("[{}, {}, {}, {}]", e.0[0], e.0[1], e.0[2], e.0[3])
}

fn render() -> String {
    let mut s = String::new();
    // Hash encodings.
    writeln!(s, "sha256(\"\") = {}", hex(&HostSha256::hash(b""))).unwrap();
    writeln!(s, "sha256(\"abc\") = {}", hex(&HostSha256::hash(b"abc"))).unwrap();
    let leaf: Vec<u8> = [1u32, 2, 3, 0x7800_0000].iter().flat_map(|&x| Fp::from_u32(x).to_monty().to_le_bytes()).collect();
    writeln!(s, "leaf(monty[1,2,3,p-1]) bytes = {}", hex(&leaf)).unwrap();
    writeln!(s, "leaf digest = {}", hex(&HostSha256::hash(&leaf))).unwrap();
    writeln!(s, "node(0^32, 1^32) = {}", hex(&hash_node::<HostSha256>(&[0; 32], &[1; 32]))).unwrap();
    // Challenger: empty-input sampling and rejection behaviour.
    let mut cs = ChallengerState::new();
    let mut ch = Challenger::<HostSha256>::new(&mut cs);
    ch.observe(b"starkraft").unwrap();
    writeln!(s, "challenger(\"starkraft\").sample_ext = {}", ext(&ch.sample_ext())).unwrap();
    writeln!(s, "  then sample_bits(11) x4 = {:?}", (0..4).map(|_| ch.sample_bits(11)).collect::<Vec<_>>()).unwrap();
    // Full transcript of a deterministic proof.
    let params = StarkParams::PREIMAGE_B1024_Q15_P100;
    let pre: [u8; 32] = core::array::from_fn(|i| i as u8);
    let ctx = [0u8; 32];
    let pr = prove(&params, &Sha512Air::default(), &pre, &ctx, Some(2024));
    let wire = encode_proof(&CFG_PREIMAGE, &pr.proof, &pr.digest, &ctx).unwrap();
    render_transcript(&mut s, &CFG_PREIMAGE, "proof(preimage=00..1f, ctx=0, seed=2024)", &pr.digest, &ctx, &wire);
    s
}

/// Wire hash, statement and every challenge of a verified proof.
fn render_transcript(s: &mut String, cfg: &VerifierConfig, label: &str, statement: &[u8; 64], ctx: &[u8; 32], wire: &[u8]) {
    let mut st: Box<Session> = unsafe { Box::new_zeroed().assume_init() };
    st.init(cfg.params.config_id, statement, ctx).unwrap();
    assert_eq!(st.step::<HostSha256>(wire).unwrap(), (wire.len(), StepResult::Complete));
    writeln!(s, "{label}: wire_len = {}, sha256(wire) = {}", wire.len(), hex(&HostSha256::hash(wire))).unwrap();
    writeln!(s, "  digest = {}", hex(statement)).unwrap();
    writeln!(s, "  alpha_air = {}", ext(&st.state.alpha_air)).unwrap();
    writeln!(s, "  zeta = {}", ext(&st.state.zeta)).unwrap();
    writeln!(s, "  alpha_pcs = {}", ext(&st.state.alpha_pcs)).unwrap();
    for r in 0..cfg.num_layers() {
        writeln!(s, "  beta[{r}] = {}", ext(&st.state.betas[r])).unwrap();
    }
    writeln!(s, "  unique query indices = {:?}", &st.state.work.query().indices[..st.state.num_unique as usize]).unwrap();
}

/// Config 33 (key proofs). The proof comes from the streaming prover (lower
/// memory than Plonky3's own prover) with Plonky3's salt stream: byte
/// for byte Plonky3's proof (`stream.rs`, `byte_identical_to_plonky3`), and
/// its grinding returns the smallest witness on any number of threads.
fn render_key() -> String {
    let mut s = String::new();
    let ctx = [0u8; 32];
    let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
    let (statement, wire) = stark_prover::stream::prove_insecure_seeded(&CFG_KEY, &seed, &ctx, 2024, true).unwrap();
    render_transcript(&mut s, &CFG_KEY, "key proof(fixed test seed, ctx=0, rng seed=2024)", &statement, &ctx, &wire);
    s
}

/// Compares `fresh` with `tests/vectors/<name>`, rewriting it first with
/// `UPDATE_VECTORS=1`.
fn check_file(name: &str, fresh: &str) {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    if std::env::var("UPDATE_VECTORS").is_ok() {
        std::fs::write(&path, fresh).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), fresh, "{name} is stale or missing (UPDATE_VECTORS=1 regenerates it)");
}

#[test]
fn test_vectors_are_current() {
    // Plonky3 searches proof-of-work witnesses in parallel (`find_any`), so
    // the witness, and everything sampled after it, is deterministic only
    // with a single worker: prove on a one-thread pool.
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap();
    check_file("transcript_cfg34.txt", &pool.install(render));
}

/// A config 33 streaming proof (~0.8 GB).
#[test]
fn key_test_vectors_are_current() {
    check_file("transcript_cfg33.txt", &render_key());
}
