//! Proofs for tests that need a valid proof but don't test the prover: the
//! program and registry tests. Proving dominates their run time (grinding),
//! so each proof is kept on disk, keyed by what it proves, and reused.
//!
//! A cached proof is used only after the host verifier accepts it again, so a
//! change to the circuit, the configuration or the wire format re-proves
//! instead of feeding a stale proof to the test. The prover's own tests never
//! use this cache.
//!
//! The directory is `$STARKRAFT_PROOF_CACHE`, or `target/proof-cache`;
//! `STARKRAFT_PROOF_CACHE=off` always proves. Entries are named by a hash of
//! the inputs, never by the secret itself.

use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use stark_protocol::hash::HostSha256;
use stark_verifier::{Session, StepResult, VerifierConfig};

/// `stark_prover::stream::prove` (what the CLI runs), through the cache.
pub fn stream(cfg: &'static VerifierConfig, secret: &[u8; 32], context: &[u8; 32]) -> ([u8; 64], Vec<u8>) {
    cached(b"stream", cfg, secret, context, || stark_prover::stream::prove(cfg, secret, context).unwrap())
}

/// Plonky3's reference prover, encoded to the wire format, through the cache.
pub fn reference(cfg: &'static VerifierConfig, secret: &[u8; 32], context: &[u8; 32]) -> ([u8; 64], Vec<u8>) {
    cached(b"reference", cfg, secret, context, || {
        let params = cfg.params;
        let st = stark_prover::prove(&params, &params.air(), secret, context, None);
        let wire = stark_prover::encode::encode_proof(cfg, &st.proof, &st.digest, context).unwrap();
        (st.digest, wire)
    })
}

fn cached(
    prover: &[u8],
    cfg: &'static VerifierConfig,
    secret: &[u8; 32],
    context: &[u8; 32],
    prove: impl FnOnce() -> ([u8; 64], Vec<u8>),
) -> ([u8; 64], Vec<u8>) {
    let Some(dir) = dir() else { return prove() };
    let mut h = Sha256::new();
    for part in [b"starkraft/test-proof/v1".as_slice(), prover, &cfg.params.config_id.to_le_bytes(), secret, context] {
        h.update((part.len() as u32).to_le_bytes());
        h.update(part);
    }
    let path = dir.join(format!("{}.bin", hex::encode(h.finalize())));
    if let Ok(bytes) = fs::read(&path)
        && bytes.len() > 64
    {
        let statement: [u8; 64] = bytes[..64].try_into().unwrap();
        if verifies(cfg, &statement, context, &bytes[64..]) {
            return (statement, bytes[64..].to_vec());
        }
    }
    let (statement, wire) = prove();
    // Tests run in parallel: write a private file, then rename it into place.
    let _ = fs::create_dir_all(&dir);
    let tmp = path.with_extension(format!("{}.tmp", std::process::id()));
    if fs::write(&tmp, [statement.as_slice(), &wire].concat()).is_ok() {
        let _ = fs::rename(&tmp, &path);
    }
    (statement, wire)
}

fn dir() -> Option<PathBuf> {
    match std::env::var("STARKRAFT_PROOF_CACHE") {
        Ok(v) if v == "off" => None,
        Ok(v) if !v.is_empty() => Some(PathBuf::from(v)),
        _ => Some(PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/proof-cache"))),
    }
}

fn verifies(cfg: &VerifierConfig, statement: &[u8; 64], context: &[u8; 32], wire: &[u8]) -> bool {
    let mut s = Session::default_boxed();
    s.init(cfg.params.config_id, statement, context).is_ok()
        && matches!(s.step::<HostSha256>(wire), Ok((n, StepResult::Complete)) if n == wire.len())
}
