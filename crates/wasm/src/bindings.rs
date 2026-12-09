//! `wasm-bindgen` exports (camelCase JavaScript API). Results are plain
//! objects, so they can be posted between workers.

use js_sys::{Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::api::{self, Proven};

#[cfg(feature = "threads")]
pub use wasm_bindgen_rayon::init_thread_pool;

fn err(e: String) -> JsError {
    JsError::new(&e)
}

fn set(o: &Object, k: &str, v: &JsValue) {
    Reflect::set(o, &JsValue::from_str(k), v).expect("setting a property of a plain object");
}

fn bytes(b: &[u8]) -> JsValue {
    Uint8Array::from(b).into()
}

/// `{ configId, statement, context, proof, bundle }`.
fn proven(p: &Proven) -> Object {
    let o = Object::new();
    set(&o, "configId", &JsValue::from(p.config_id));
    set(&o, "statement", &bytes(&p.statement));
    set(&o, "context", &bytes(&p.context));
    set(&o, "proof", &bytes(&p.wire));
    set(&o, "bundle", &bytes(&p.bundle()));
    o
}

/// Configuration id of key proofs (33).
#[wasm_bindgen(js_name = keyConfigId)]
pub fn key_config_id() -> u16 {
    api::KEY_CONFIG
}

/// Configuration id of preimage proofs (34).
#[wasm_bindgen(js_name = preimageConfigId)]
pub fn preimage_config_id() -> u16 {
    api::PREIMAGE_CONFIG
}

/// Whether this build proves on a thread pool (`initThreadPool`).
#[wasm_bindgen(js_name = threadsEnabled)]
pub fn threads_enabled() -> bool {
    cfg!(feature = "threads")
}

/// Key proof (config 33) of a 32-byte Ed25519 seed, bound to a 32-byte
/// context. Returns `{ configId, statement, context, proof, bundle,
/// publicKey }`. The seed is copied into wasm memory, wiped after use, and
/// never returned; `.fill(0)` your own copy.
#[wasm_bindgen(js_name = proveKey)]
pub fn prove_key(seed: Vec<u8>, context: &[u8]) -> Result<Object, JsError> {
    let seed = Zeroizing::new(seed);
    let p = api::prove_key(&seed, context).map_err(err)?;
    let o = proven(&p);
    set(&o, "publicKey", &bytes(&p.public_key()));
    Ok(o)
}

/// Preimage proof (config 34) of a 32-byte preimage, bound to a 32-byte
/// context. Returns `{ configId, statement, context, proof, bundle, digest }`
/// (`digest` = `statement`, the SHA-512 of the preimage). NEVER pass an
/// Ed25519 seed: the digest contains the signing key (use `proveKey`).
#[wasm_bindgen(js_name = provePreimage)]
pub fn prove_preimage(preimage: Vec<u8>, context: &[u8]) -> Result<Object, JsError> {
    let preimage = Zeroizing::new(preimage);
    let p = api::prove_preimage(&preimage, context).map_err(err)?;
    let o = proven(&p);
    set(&o, "digest", &bytes(&p.statement));
    Ok(o)
}

/// The compressed public key of a 32-byte Ed25519 seed (no proof). The seed
/// is wiped after use.
#[wasm_bindgen(js_name = publicKeyFromSeed)]
pub fn public_key_from_seed(seed: Vec<u8>) -> Result<Uint8Array, JsError> {
    let seed = Zeroizing::new(seed);
    Ok(Uint8Array::from(&api::public_key_from_seed(&seed).map_err(err)?[..]))
}

/// Whether `proof` (wire format) is valid for the statement and context
/// under `configId`, according to the native streaming verifier (the code
/// the on-chain program runs). Throws only for malformed arguments
/// (statement not 64 bytes, context not 32).
#[wasm_bindgen]
pub fn verify(config_id: u16, statement: &[u8], context: &[u8], proof: &[u8]) -> Result<bool, JsError> {
    check_lengths(statement, context)?;
    Ok(api::verify(config_id, statement, context, proof).is_ok())
}

/// Like `verify`, but returns the verifier's error name (`MerkleRootMismatch`,
/// `UnsupportedConfig`, ...) for an invalid proof, `undefined` for a valid one.
#[wasm_bindgen(js_name = verifyError)]
pub fn verify_error(config_id: u16, statement: &[u8], context: &[u8], proof: &[u8]) -> Result<Option<String>, JsError> {
    check_lengths(statement, context)?;
    Ok(api::verify(config_id, statement, context, proof).err())
}

/// Whether the unmodified upstream Plonky3 verifier accepts `proof` (decoded
/// from the wire format). An independent second check; `verify` is the one
/// that matches the chain.
#[wasm_bindgen(js_name = verifyUpstream)]
pub fn verify_upstream(config_id: u16, statement: &[u8], context: &[u8], proof: &[u8]) -> Result<bool, JsError> {
    check_lengths(statement, context)?;
    Ok(api::verify_upstream(config_id, statement, context, proof).is_ok())
}

fn check_lengths(statement: &[u8], context: &[u8]) -> Result<(), JsError> {
    if statement.len() != 64 || context.len() != 32 {
        return Err(JsError::new("statement must be 64 bytes and context 32 bytes"));
    }
    Ok(())
}

/// The key-proof statement (`x ‖ y`, 64 bytes) of a 32-byte Ed25519 public
/// key. Throws for bytes that are not a canonical curve point.
#[wasm_bindgen(js_name = keyStatement)]
pub fn key_statement(public_key: &[u8]) -> Result<Uint8Array, JsError> {
    Ok(Uint8Array::from(&api::key_statement(public_key).map_err(err)?[..]))
}

/// The 32-byte public key of a key-proof statement.
#[wasm_bindgen(js_name = statementPublicKey)]
pub fn statement_public_key(statement: &[u8]) -> Result<Uint8Array, JsError> {
    Ok(Uint8Array::from(&api::statement_public_key(statement).map_err(err)?[..]))
}

/// Splits a proof bundle file (as written by `starkraft prove`/`prove-key`)
/// into `{ configId, statement, context, proof, bundle }`.
#[wasm_bindgen(js_name = decodeBundle)]
pub fn decode_bundle(bundle: &[u8]) -> Result<Object, JsError> {
    Ok(proven(&api::decode_bundle(bundle).map_err(err)?))
}

/// The proof bundle file (readable by `starkraft verify`/`submit`).
#[wasm_bindgen(js_name = encodeBundle)]
pub fn encode_bundle(statement: &[u8], context: &[u8], proof: &[u8]) -> Result<Uint8Array, JsError> {
    check_lengths(statement, context)?;
    let b = api::encode_bundle(statement.try_into().unwrap(), context.try_into().unwrap(), proof);
    Ok(Uint8Array::from(&b[..]))
}

/// Live proving progress (`stark_prover::progress`): `{ memory, offset,
/// bytes, slots, blocksOffset }`. In the threaded build `memory` is shared,
/// so another agent (the page) can read the counters while a worker proves.
/// The counters describe the work done, never its values.
#[wasm_bindgen(js_name = progressBuffer)]
pub fn progress_buffer() -> Object {
    use stark_prover::progress as pg;
    let o = Object::new();
    set(&o, "memory", &wasm_bindgen::memory());
    set(&o, "offset", &JsValue::from(pg::buffer() as usize as u32));
    set(&o, "bytes", &JsValue::from(pg::BYTES as u32));
    set(&o, "slots", &JsValue::from(pg::SLOTS as u32));
    set(&o, "blocksOffset", &JsValue::from(pg::BLOCKS_OFFSET as u32));
    o
}

thread_local! {
    /// The JavaScript grinder of this thread (`setGrinder`).
    static GRINDER: core::cell::RefCell<Option<js_sys::Function>> = const { core::cell::RefCell::new(None) };
}

/// Registers a proof-of-work accelerator for proofs started on the calling
/// thread (the worker that calls `proveKey`/`provePreimage`), or removes it
/// with `undefined`. `grind(prefix, bits)` gets the 32-byte transcript prefix
/// (a `Uint8Array`; public, but do not log it) and the bit count, and must
/// synchronously return the smallest `w` in `[0, p)` (`p = 2^31 - 2^27 + 1`)
/// with `SHA-256(prefix ‖ le32(w · 2^32 mod p))` (the Montgomery form Plonky3
/// hashes) ending in `bits` zero bits, `-1` if there is none, or anything
/// else (or throw) to let the CPU search. Its answer is untrusted: a witness
/// is re-checked and a wrong one replaced by the CPU's
/// (`stark_prover::grinder`). `sdk/wasm/gpu-grind.mjs` provides a WebGPU one.
#[wasm_bindgen(js_name = setGrinder)]
pub fn set_grinder(grind: Option<js_sys::Function>) {
    let on = grind.is_some();
    GRINDER.with(|g| *g.borrow_mut() = grind);
    stark_prover::grinder::set_grinder(on.then_some(js_grind as stark_prover::grinder::Grinder));
}

fn js_grind(prefix: &[u8; 32], bits: u32) -> stark_prover::grinder::Answer {
    use stark_prover::grinder::Answer;
    let Some(f) = GRINDER.with(|g| g.borrow().clone()) else {
        // Another thread: only the registering one has the function.
        return Answer::Unavailable;
    };
    match f.call2(&JsValue::UNDEFINED, &bytes(prefix), &JsValue::from(bits)).ok().and_then(|v| v.as_f64()) {
        Some(-1.0) => Answer::NoWitness,
        Some(w) if (0.0..4294967296.0).contains(&w) && w.fract() == 0.0 => Answer::Witness(w as u32),
        _ => Answer::Unavailable,
    }
}

// ---------------------------------------------------------------------------
// Devnet submission (`crate::devnet`): transaction building and signing only;
// the page does the JSON-RPC.

use crate::devnet::{self, Built, Devnet, parse_blockhash, parse_pubkey};

/// `{ tx: Uint8Array, signature: string }` (base58 id).
fn built(b: Built) -> Object {
    let o = Object::new();
    set(&o, "tx", &bytes(&b.bytes));
    set(&o, "signature", &JsValue::from_str(&b.signature));
    o
}

fn fresh_seed() -> Result<Zeroizing<[u8; 32]>, JsError> {
    let mut s = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut s[..]).map_err(|e| JsError::new(&format!("no random source: {e}")))?;
    Ok(s)
}

fn lamports(v: f64, what: &str) -> Result<u64, JsError> {
    if !(0.0..9.007_199_254_740_992e15).contains(&v) || v.fract() != 0.0 {
        return Err(JsError::new(&format!("{what}: expected a whole number of lamports")));
    }
    Ok(v as u64)
}

/// The cluster constants: `{ genesisHash, verifier, registry, ttlSlots,
/// lamportsPerSignature, falcon512 }` (devnet; `falcon512` is the registry's
/// algorithm id 4).
#[wasm_bindgen(js_name = devnetInfo)]
pub fn devnet_info() -> Object {
    let o = Object::new();
    set(&o, "genesisHash", &JsValue::from_str(devnet::DEVNET_GENESIS_HASH));
    set(&o, "verifier", &JsValue::from_str(devnet::DEVNET_VERIFIER));
    set(&o, "registry", &JsValue::from_str(devnet::DEVNET_REGISTRY));
    set(&o, "ttlSlots", &JsValue::from(devnet::TTL_SLOTS as f64));
    set(&o, "lamportsPerSignature", &JsValue::from(devnet::LAMPORTS_PER_SIGNATURE as f64));
    set(&o, "falcon512", &JsValue::from(starkraft_registry::PqAlg::Falcon512 as u16));
    o
}

/// The registry binding of a post-quantum key: `{ pqKeyHash, context }`, the
/// 32-byte context a key proof of `oldPubkey` (32 bytes) must carry to be
/// registered in `registry` (base58) as migrating to `pqKey` (raw public key
/// of algorithm `alg`).
#[wasm_bindgen(js_name = migrationContext)]
pub fn migration_context(registry: &str, old_pubkey: &[u8], alg: u16, pq_key: &[u8]) -> Result<Object, JsError> {
    let r = parse_pubkey(registry, "registry").map_err(err)?;
    let old: [u8; 32] = old_pubkey.try_into().map_err(|_| JsError::new("old public key: expected 32 bytes"))?;
    let (h, ctx) = devnet::migration(&r, &old, alg, pq_key).map_err(err)?;
    let o = Object::new();
    set(&o, "pqKeyHash", &bytes(&h));
    set(&o, "context", &bytes(&ctx));
    Ok(o)
}

/// An unsigned legacy transfer of `lamports` from `from` (a wallet; fee payer)
/// to `to`, for the wallet to sign and send.
#[wasm_bindgen(js_name = fundingTransaction)]
pub fn funding_transaction(from: &str, to: &str, lamports_: f64, blockhash: &str) -> Result<Uint8Array, JsError> {
    let tx = devnet::funding_tx(
        &parse_pubkey(from, "from").map_err(err)?,
        &parse_pubkey(to, "to").map_err(err)?,
        lamports(lamports_, "lamports")?,
        parse_blockhash(blockhash).map_err(err)?,
    );
    Ok(Uint8Array::from(&tx[..]))
}

/// A devnet submission of one key-proof bundle with a temporary fee payer
/// (generated here from `crypto.getRandomValues`; its secret never leaves
/// wasm memory and is wiped by `free()`). The payer is the session's
/// authority: it consumes and closes the session, then `refundTx` sweeps it.
/// Create it first (to fund the payer), then `load` the proof.
#[wasm_bindgen]
pub struct DevnetSession {
    inner: Devnet,
}

#[wasm_bindgen]
impl DevnetSession {
    /// A fresh temporary payer and session key for the verifier and registry
    /// programs (base58; the devnet deployment by default).
    #[wasm_bindgen(constructor)]
    pub fn new(verifier: Option<String>, registry: Option<String>) -> Result<DevnetSession, JsError> {
        let v = parse_pubkey(verifier.as_deref().unwrap_or(devnet::DEVNET_VERIFIER), "verifier").map_err(err)?;
        let r = parse_pubkey(registry.as_deref().unwrap_or(devnet::DEVNET_REGISTRY), "registry").map_err(err)?;
        let (p, s) = (fresh_seed()?, fresh_seed()?);
        Ok(Self { inner: Devnet::new(v, r, &p, &s) })
    }

    /// The session of a saved temporary payer: `seeds` is `exportSeeds()`'s
    /// output (payer ‖ session seed, 64 bytes), copied in and wiped here.
    pub fn restore(seeds: Vec<u8>, verifier: Option<String>, registry: Option<String>) -> Result<DevnetSession, JsError> {
        let seeds = Zeroizing::new(seeds);
        if seeds.len() != 64 {
            return Err(JsError::new("saved devnet keys: expected 64 bytes"));
        }
        let v = parse_pubkey(verifier.as_deref().unwrap_or(devnet::DEVNET_VERIFIER), "verifier").map_err(err)?;
        let r = parse_pubkey(registry.as_deref().unwrap_or(devnet::DEVNET_REGISTRY), "registry").map_err(err)?;
        let mut p = Zeroizing::new([0u8; 32]);
        let mut s = Zeroizing::new([0u8; 32]);
        p.copy_from_slice(&seeds[..32]);
        s.copy_from_slice(&seeds[32..]);
        Ok(Self { inner: Devnet::new(v, r, &p, &s) })
    }

    /// The temporary payer's and session key's seeds (64 bytes), so the page
    /// can keep them (browser storage) until the payer is refunded. Devnet
    /// only; the caller wipes its copy once stored.
    #[wasm_bindgen(js_name = exportSeeds)]
    pub fn export_seeds(&self) -> Uint8Array {
        Uint8Array::from(&self.inner.seeds()[..])
    }

    /// Plans the submission of a key-proof `bundle` (once).
    pub fn load(&mut self, bundle: &[u8]) -> Result<(), JsError> {
        self.inner.load(bundle).map_err(err)
    }

    /// Temporary fee payer and session authority (base58).
    pub fn payer(&self) -> String {
        self.inner.payer().to_string()
    }
    /// The session account (base58).
    pub fn session(&self) -> String {
        self.inner.session().to_string()
    }
    /// The registry entry of the proven key (base58).
    pub fn entry(&self) -> Result<String, JsError> {
        Ok(self.inner.entry().map_err(err)?.to_string())
    }
    pub fn verifier(&self) -> String {
        self.inner.verifier().to_string()
    }
    pub fn registry(&self) -> String {
        self.inner.registry().to_string()
    }
    /// The proven Ed25519 public key (32 bytes).
    #[wasm_bindgen(js_name = oldPubkey)]
    pub fn old_pubkey(&self) -> Result<Uint8Array, JsError> {
        Ok(Uint8Array::from(&self.inner.old_pubkey().map_err(err)?[..]))
    }
    pub fn context(&self) -> Result<Uint8Array, JsError> {
        Ok(Uint8Array::from(&self.inner.context().map_err(err)?[..]))
    }
    /// Committed chunks (one `Write` each, any order).
    #[wasm_bindgen(js_name = planLen)]
    pub fn plan_len(&self) -> Result<usize, JsError> {
        self.inner.plan_len().map_err(err)
    }
    /// `[offset, length]` of chunk `i`.
    pub fn chunk(&self, i: usize) -> Option<Vec<u32>> {
        self.inner.chunk(i).map(|(o, l)| vec![o as u32, l as u32])
    }
    /// The proof's wire sections: `[{ start, end, name }]`.
    pub fn sections(&self) -> Result<js_sys::Array, JsError> {
        let out = js_sys::Array::new();
        for (start, end, name) in self.inner.sections().map_err(err)? {
            let o = Object::new();
            set(&o, "start", &JsValue::from(start as u32));
            set(&o, "end", &JsValue::from(end as u32));
            set(&o, "name", &JsValue::from_str(name));
            out.push(&o);
        }
        Ok(out)
    }
    /// The byte ranges `[start, end]` the `VerifyBuffered` calls verify, in
    /// the order the program runs them.
    #[wasm_bindgen(js_name = verifyWindows)]
    pub fn verify_windows(&self) -> Result<js_sys::Array, JsError> {
        let out = js_sys::Array::new();
        for (a, b) in self.inner.verify_windows().map_err(err)? {
            out.push(&js_sys::Array::of2(&JsValue::from(a as u32), &JsValue::from(b as u32)));
        }
        Ok(out)
    }
    #[wasm_bindgen(js_name = proofLen)]
    pub fn proof_len(&self) -> Result<usize, JsError> {
        self.inner.proof_len().map_err(err)
    }
    /// Session account size in bytes of the loaded proof.
    pub fn space(&self) -> Result<usize, JsError> {
        self.inner.space().map_err(err)
    }
    /// Session account size the payer is funded for before proving.
    #[wasm_bindgen(js_name = fundedSpace)]
    pub fn funded_space(&self) -> usize {
        self.inner.funded_space()
    }
    /// `VerifyBuffered` transactions a key proof takes.
    #[wasm_bindgen(js_name = verifyCalls)]
    pub fn verify_calls(&self) -> usize {
        Devnet::verify_calls()
    }
    /// Signatures of a run of `planLen` chunks without retries (fee estimate).
    pub fn signatures(&self, plan_len: usize) -> f64 {
        Devnet::signatures(plan_len) as f64
    }

    /// Session creation + `InitializeBuffered` with the chunk table (signed
    /// by the payer and the session key).
    #[wasm_bindgen(js_name = createTx)]
    pub fn create_tx(&self, rent_lamports: f64, expiration_slot: f64, blockhash: &str) -> Result<Object, JsError> {
        let bh = parse_blockhash(blockhash).map_err(err)?;
        Ok(built(self.inner.create_tx(lamports(rent_lamports, "rent")?, lamports(expiration_slot, "expiration slot")?, bh).map_err(err)?))
    }
    /// `Write` of chunk `i` (`0..planLen()`, any order).
    #[wasm_bindgen(js_name = writeTx)]
    pub fn write_tx(&self, i: usize, blockhash: &str) -> Result<Object, JsError> {
        Ok(built(self.inner.write_tx(i, parse_blockhash(blockhash).map_err(err)?).map_err(err)?))
    }
    /// The `k`-th `VerifyBuffered` (`0..verifyCalls()`; interchangeable).
    #[wasm_bindgen(js_name = verifyTx)]
    pub fn verify_tx(&self, k: usize, blockhash: &str) -> Result<Object, JsError> {
        Ok(built(self.inner.verify_tx(k, parse_blockhash(blockhash).map_err(err)?)))
    }
    /// `Register` (alg id, 32-byte PQ key hash); refuses a hash the proof
    /// is not bound to.
    #[wasm_bindgen(js_name = registerTx)]
    pub fn register_tx(&self, alg: u16, pq_key_hash: &[u8], blockhash: &str) -> Result<Object, JsError> {
        let h: [u8; 32] = pq_key_hash.try_into().map_err(|_| JsError::new("pq key hash: expected 32 bytes"))?;
        Ok(built(self.inner.register_tx(alg, &h, parse_blockhash(blockhash).map_err(err)?).map_err(err)?))
    }
    /// `Register` + `Consume` + `Close` + a transfer of `lamports` (all the
    /// payer holds afterwards) to `refundTo`, in one transaction.
    #[wasm_bindgen(js_name = finishTx)]
    pub fn finish_tx(&self, alg: u16, pq_key_hash: &[u8], refund_to: &str, lamports_: f64, blockhash: &str) -> Result<Object, JsError> {
        let h: [u8; 32] = pq_key_hash.try_into().map_err(|_| JsError::new("pq key hash: expected 32 bytes"))?;
        let to = parse_pubkey(refund_to, "refund address").map_err(err)?;
        Ok(built(self.inner.finish_tx(alg, &h, &to, lamports(lamports_, "lamports")?, parse_blockhash(blockhash).map_err(err)?).map_err(err)?))
    }
    #[wasm_bindgen(js_name = consumeTx)]
    pub fn consume_tx(&self, blockhash: &str) -> Result<Object, JsError> {
        Ok(built(self.inner.consume_tx(parse_blockhash(blockhash).map_err(err)?).map_err(err)?))
    }
    #[wasm_bindgen(js_name = closeTx)]
    pub fn close_tx(&self, blockhash: &str) -> Result<Object, JsError> {
        Ok(built(self.inner.close_tx(parse_blockhash(blockhash).map_err(err)?)))
    }
    /// Transfer of `lamports` from the temporary payer to `to` (legacy, one
    /// signature).
    #[wasm_bindgen(js_name = refundTx)]
    pub fn refund_tx(&self, to: &str, lamports_: f64, blockhash: &str) -> Result<Object, JsError> {
        let to = parse_pubkey(to, "refund address").map_err(err)?;
        Ok(built(self.inner.transfer_tx(&to, lamports(lamports_, "lamports")?, parse_blockhash(blockhash).map_err(err)?)))
    }

    /// Decodes the session account (`owner` base58, raw `data`, `lamports`)
    /// and where to continue: `{ status, pending, verifiedBytes,
    /// expirationSlot, authority, lamports }` (status 0 verifying, 1
    /// verified, 2 consumed; `pending` the chunk indices not written yet).
    /// Throws for an account that is not this submission's session.
    pub fn progress(&self, owner: &str, data: &[u8], lamports_: f64) -> Result<Object, JsError> {
        let owner = parse_pubkey(owner, "owner").map_err(err)?;
        let p = self.inner.progress(&owner, data, lamports(lamports_, "lamports")?).map_err(err)?;
        let o = Object::new();
        set(&o, "status", &JsValue::from(p.status));
        set(&o, "pending", &js_sys::Array::from_iter(p.pending.iter().map(|&i| JsValue::from(i))));
        set(&o, "verifiedBytes", &JsValue::from(p.verified_bytes as u32));
        set(&o, "expirationSlot", &JsValue::from(p.expiration_slot as f64));
        set(&o, "authority", &JsValue::from_str(&p.authority.to_string()));
        set(&o, "lamports", &JsValue::from(p.lamports as f64));
        Ok(o)
    }
}

/// The name and hint of a verifier (`registry` false) or registry custom
/// program error code, as the CLI prints them.
#[wasm_bindgen(js_name = programErrorName)]
pub fn program_error_name(code: u32, registry: bool) -> String {
    stark_solver::submit::error_name(code, registry)
}
