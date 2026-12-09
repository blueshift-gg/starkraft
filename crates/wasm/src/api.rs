//! The operations behind the JavaScript API, in plain Rust (host-testable).

use num_bigint::BigUint;
use stark_protocol::hash::HostSha256;
use stark_verifier::{CFG_KEY, CFG_PREIMAGE, Session, StepResult, VerifierConfig, config_by_id};
use zeroize::Zeroizing;

/// Configuration of key proofs (statement: the affine public key `x ‖ y`).
pub const KEY_CONFIG: u16 = CFG_KEY.params.config_id;
/// Configuration of preimage proofs (statement: the SHA-512 digest).
pub const PREIMAGE_CONFIG: u16 = CFG_PREIMAGE.params.config_id;

/// Proof bundle file of the CLI (`stark_solver::bundle`):
/// `"SRKB" | version u16 LE | statement [64] | context [32] | wire proof`.
pub const BUNDLE_MAGIC: [u8; 4] = *b"SRKB";
pub const BUNDLE_VERSION: u16 = 3;
const BUNDLE_HEADER: usize = 4 + 2 + 64 + 32;

/// A proof and its public statement. Holds no secret.
pub struct Proven {
    pub config_id: u16,
    pub statement: [u8; 64],
    pub context: [u8; 32],
    pub wire: Vec<u8>,
}

impl Proven {
    /// The compressed Ed25519 public key of a key proof's statement.
    pub fn public_key(&self) -> [u8; 32] {
        let (x, y) = self.statement.split_at(32);
        sha512_air::ec::affine::compress(x.try_into().unwrap(), y.try_into().unwrap())
    }

    /// The bundle file `starkraft prove`/`prove-key` writes.
    pub fn bundle(&self) -> Vec<u8> {
        encode_bundle(&self.statement, &self.context, &self.wire)
    }
}

fn array<const N: usize>(b: &[u8], what: &str) -> Result<[u8; N], String> {
    b.try_into().map_err(|_| format!("{what}: expected {N} bytes, got {}", b.len()))
}

/// Proves `secret` under `cfg` (the streaming prover, fresh OS randomness):
/// the same call as the CLI. The private copy of the secret is wiped.
fn prove(cfg: &'static VerifierConfig, secret: &[u8], context: &[u8], what: &str) -> Result<Proven, String> {
    let context = array::<32>(context, "context")?;
    if secret.len() != 32 {
        // The length only, never the bytes.
        return Err(format!("{what}: expected 32 bytes, got {}", secret.len()));
    }
    let mut s = Zeroizing::new([0u8; 32]);
    s.copy_from_slice(secret);
    let (statement, wire) = stark_prover::stream::prove(cfg, &s, &context)?;
    Ok(Proven { config_id: cfg.params.config_id, statement, context, wire })
}

/// The compressed Ed25519 public key of `seed` (no proof; for showing the
/// key before proving). The private copy of the seed is wiped.
pub fn public_key_from_seed(seed: &[u8]) -> Result<[u8; 32], String> {
    if seed.len() != 32 {
        return Err(format!("seed: expected 32 bytes, got {}", seed.len()));
    }
    let mut s = Zeroizing::new([0u8; 32]);
    s.copy_from_slice(seed);
    let (statement, _) = sha512_air::trace::statement_for(&CFG_KEY.params.air(), &s, &[0; 32]);
    statement_public_key(&statement)
}

/// Key proof (config 33): knowledge of the 32-byte Ed25519 seed of the
/// public key in the statement.
pub fn prove_key(seed: &[u8], context: &[u8]) -> Result<Proven, String> {
    prove(&CFG_KEY, seed, context, "seed")
}

/// Preimage proof (config 34): knowledge of a 32-byte preimage of the
/// SHA-512 digest in the statement. Never use it with an Ed25519 seed: the
/// digest contains the signing key.
pub fn prove_preimage(preimage: &[u8], context: &[u8]) -> Result<Proven, String> {
    prove(&CFG_PREIMAGE, preimage, context, "preimage")
}

/// Verifies `wire` with the native streaming verifier (the code the on-chain
/// program runs), exactly as `starkraft verify` does.
pub fn verify(config_id: u16, statement: &[u8], context: &[u8], wire: &[u8]) -> Result<(), String> {
    let statement = array::<64>(statement, "statement")?;
    let context = array::<32>(context, "context")?;
    let mut s = Session::default_boxed();
    s.init(config_id, &statement, &context).map_err(|e| format!("{e:?}"))?;
    match s.step::<HostSha256>(wire).map_err(|e| format!("{e:?}"))? {
        (_, StepResult::Complete) => Ok(()),
        _ => Err("Incomplete".into()),
    }
}

/// Verifies `wire` with the unmodified upstream Plonky3 verifier (decoded
/// from the wire), as the prover does after proving.
pub fn verify_upstream(config_id: u16, statement: &[u8], context: &[u8], wire: &[u8]) -> Result<(), String> {
    let statement = array::<64>(statement, "statement")?;
    let context = array::<32>(context, "context")?;
    let cfg = config_by_id(config_id).ok_or("UnsupportedConfig")?;
    stark_prover::decode::verify_upstream(cfg, wire, &statement, &context)
}

pub fn encode_bundle(statement: &[u8; 64], context: &[u8; 32], wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BUNDLE_HEADER + wire.len());
    out.extend_from_slice(&BUNDLE_MAGIC);
    out.extend_from_slice(&BUNDLE_VERSION.to_le_bytes());
    out.extend_from_slice(statement);
    out.extend_from_slice(context);
    out.extend_from_slice(wire);
    out
}

/// Splits a bundle file; the configuration comes from the wire header.
pub fn decode_bundle(b: &[u8]) -> Result<Proven, String> {
    if b.len() < BUNDLE_HEADER || b[..4] != BUNDLE_MAGIC {
        return Err("not a proof bundle".into());
    }
    if u16::from_le_bytes([b[4], b[5]]) != BUNDLE_VERSION {
        return Err("unsupported bundle version".into());
    }
    let wire = &b[BUNDLE_HEADER..];
    if wire.len() < 8 || wire[..4] != stark_verifier::config::MAGIC {
        return Err("bad wire header".into());
    }
    Ok(Proven {
        config_id: u16::from_le_bytes([wire[4], wire[5]]),
        statement: b[6..70].try_into().unwrap(),
        context: b[70..102].try_into().unwrap(),
        wire: wire.to_vec(),
    })
}

/// The key-proof statement `x ‖ y` (canonical little-endian affine
/// coordinates) of a compressed Ed25519 public key. Rejects bytes that are
/// not the canonical encoding of a curve point.
pub fn key_statement(public_key: &[u8]) -> Result<[u8; 64], String> {
    let pk = array::<32>(public_key, "public key")?;
    let q = (BigUint::from(1u8) << 255u32) - 19u32;
    let sign = pk[31] >> 7;
    let mut yb = pk;
    yb[31] &= 0x7f;
    let y = BigUint::from_bytes_le(&yb);
    if y >= q {
        return Err("non-canonical point encoding".into());
    }
    // d = −121665 / 121666; x² = (y² − 1) / (d y² + 1).
    let inv = |a: &BigUint| a.modpow(&(&q - 2u32), &q);
    let d = (&q - BigUint::from(121_665u32)) * inv(&BigUint::from(121_666u32)) % &q;
    let y2 = &y * &y % &q;
    let u = (&y2 + &q - 1u32) % &q;
    let v = (&d * &y2 + 1u32) % &q;
    let x2 = &u * inv(&v) % &q;
    // q ≡ 5 (mod 8): x = x2^((q+3)/8), times sqrt(−1) if that squares to −x2.
    let mut x = x2.modpow(&((&q + 3u32) >> 3u32), &q);
    if &x * &x % &q != x2 {
        let sqrt_m1 = BigUint::from(2u8).modpow(&((&q - 1u32) >> 2u32), &q);
        x = x * sqrt_m1 % &q;
        if &x * &x % &q != x2 {
            return Err("not the encoding of an edwards25519 point".into());
        }
    }
    if x == BigUint::ZERO && sign == 1 {
        return Err("non-canonical point encoding".into());
    }
    if (x.bit(0) as u8) != sign {
        x = &q - x;
    }
    let mut out = [0u8; 64];
    let xb = x.to_bytes_le();
    out[..xb.len()].copy_from_slice(&xb);
    out[32..].copy_from_slice(&yb);
    let (xs, ys) = out.split_at(32);
    if !sha512_air::ec::affine::is_affine_of(&pk, xs.try_into().unwrap(), ys.try_into().unwrap()) {
        return Err("not the encoding of an edwards25519 point".into());
    }
    Ok(out)
}

/// The compressed public key of a key-proof statement (rejects statements
/// that are not canonical on-curve points).
pub fn statement_public_key(statement: &[u8]) -> Result<[u8; 32], String> {
    let st = array::<64>(statement, "statement")?;
    let (x, y) = st.split_at(32);
    let (x, y): (&[u8; 32], &[u8; 32]) = (x.try_into().unwrap(), y.try_into().unwrap());
    if !sha512_air::ec::affine::is_on_curve(x, y) {
        return Err("statement is not a canonical edwards25519 point".into());
    }
    Ok(sha512_air::ec::affine::compress(x, y))
}
