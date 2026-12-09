//! Writes the cross-language test vectors of the TypeScript SDK
//! (`sdk/ts/test/vectors.json`) using the Rust implementations of every
//! encoding the SDK reproduces.
//!
//! ```sh
//! cargo run -p starkraft-registry --example ts_vectors [-- <output path>]
//! ```

use solana_pubkey::Pubkey;
use stark_protocol::hash::{Hash256, HostSha256};
use stark_verifier::{VerifierState, VerifyError};
use starkraft_registry::{ENTRY_LEN, ENTRY_MAGIC, ENTRY_SEED, Entry, PqAlg, migration_context, pq_key_hash};
use starkraft_verifier_interface::instruction::Instruction;
use starkraft_verifier_interface::state::{
    HEADER_LEN, MAX_CHUNKS, MAX_PROOF_BUFFER, MIN_CHUNK_LEN, SESSION_LEN, SESSION_MAGIC, STATE_OFFSET, STATUS_CONSUMED, STATUS_VERIFIED,
    buffered_len, receipt_hash, regions,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

/// Deterministic test bytes.
fn bytes<const N: usize>(label: &str) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0u32;
    while (i as usize) * 32 < N {
        let h = HostSha256::hashv(&[b"starkraft/ts-vectors", label.as_bytes(), &i.to_le_bytes()]);
        let at = i as usize * 32;
        let n = (N - at).min(32);
        out[at..at + n].copy_from_slice(&h[..n]);
        i += 1;
    }
    out
}

fn vbytes(label: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut i = 0u32;
    while out.len() < n {
        let h = HostSha256::hashv(&[b"starkraft/ts-vectors", label.as_bytes(), &i.to_le_bytes()]);
        out.extend_from_slice(&h[..(n - out.len()).min(32)]);
        i += 1;
    }
    out
}

fn obj(fields: &[(&str, String)]) -> String {
    let body: Vec<String> = fields.iter().map(|(k, v)| format!("\"{k}\": {v}")).collect();
    format!("{{{}}}", body.join(", "))
}

fn arr(items: &[String], indent: &str) -> String {
    if items.is_empty() {
        return "[]".into();
    }
    format!("[\n{indent}  {}\n{indent}]", items.join(&format!(",\n{indent}  ")))
}

fn statement_of(seed: &[u8; 32]) -> [u8; 64] {
    sha512_air::keyed::trace::statement(seed)
}

fn compress(st: &[u8; 64]) -> [u8; 32] {
    sha512_air::ec::affine::compress(st[..32].try_into().unwrap(), st[32..].try_into().unwrap())
}

/// A session account in the state the program leaves it after `Initialize`
/// (or `InitializeBuffered` with a `buffered = (proof_len, chunk_len)`
/// layout, every chunk written: the table is zero) and a successful
/// `Finalize`/`VerifyBuffered` (receipt written, status verified),
/// optionally consumed. Built with the program's own layout code and
/// `stark_verifier::init`.
fn session_account(
    config_id: u16,
    statement: &[u8; 64],
    context: &[u8; 32],
    authority: &[u8; 32],
    expiration_slot: u64,
    status: u32,
    buffered: Option<(usize, usize)>,
) -> Vec<u8> {
    let len = buffered.map_or(SESSION_LEN, |(p, c)| buffered_len(p, c).expect("buffered layout"));
    let mut words = vec![0u64; len.div_ceil(8)];
    // SAFETY: plain bytes of an 8-aligned allocation.
    let data = unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr() as *mut u8, len) };
    {
        let r = regions(data).expect("session layout");
        let (h, st, buf) = (r.header, r.state, r.buf);
        stark_verifier::init(st, buf, config_id, statement, context).expect("init");
        h.magic = SESSION_MAGIC;
        h.authority = *authority;
        h.expiration_slot = expiration_slot;
        h.config_id = config_id as u32;
        let (proof_len, chunk_len) = buffered.unwrap_or((0, 0));
        h.buf_len = proof_len as u32;
        h.chunk_len = chunk_len as u32;
        // The proof bytes themselves do not matter to a receipt reader.
        r.proof[..proof_len].fill(0xb5);
        h.chain = [0; 32];
        h.receipt = receipt_hash::<HostSha256>(st.config_id as u16, &st.digest, &st.context);
        h.status = status;
    }
    data.to_vec()
}

fn main() {
    let out_path = std::env::args().nth(1).unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/../sdk/ts/test/vectors.json").into());

    // ---- layout constants ----
    let constants = obj(&[
        ("headerLen", HEADER_LEN.to_string()),
        ("stateOffset", STATE_OFFSET.to_string()),
        ("sessionLen", SESSION_LEN.to_string()),
        ("maxProofBuffer", MAX_PROOF_BUFFER.to_string()),
        ("maxChunks", MAX_CHUNKS.to_string()),
        ("minChunkLen", MIN_CHUNK_LEN.to_string()),
        ("stateConfigIdOffset", core::mem::offset_of!(VerifierState, config_id).to_string()),
        ("stateOffsetOffset", core::mem::offset_of!(VerifierState, offset).to_string()),
        ("stateDigestOffset", core::mem::offset_of!(VerifierState, digest).to_string()),
        ("stateContextOffset", core::mem::offset_of!(VerifierState, context).to_string()),
        ("entryLen", ENTRY_LEN.to_string()),
        ("statusVerified", STATUS_VERIFIED.to_string()),
        ("statusConsumed", STATUS_CONSUMED.to_string()),
    ]);

    // ---- keys: seed -> statement (x_P || y_P) -> compressed key / address ----
    let mut seeds: Vec<[u8; 32]> = vec![[0x5a; 32], [0u8; 32], [0xff; 32], core::array::from_fn(|i| i as u8)];
    for i in 0..4 {
        seeds.push(bytes(&format!("seed/{i}")));
    }
    let mut keys = Vec::new();
    for seed in &seeds {
        let st = statement_of(seed);
        let pk = compress(&st);
        assert!(sha512_air::ec::affine::is_affine_of(&pk, st[..32].try_into().unwrap(), st[32..].try_into().unwrap()));
        keys.push(obj(&[
            ("seed", q(&hex(seed))),
            ("statement", q(&hex(&st))),
            ("publicKey", q(&hex(&pk))),
            ("address", q(&Pubkey::new_from_array(pk).to_string())),
        ]));
    }

    // ---- receipts ----
    let mut receipts = Vec::new();
    let mut add_receipt = |config_id: u16, st: &[u8; 64], ctx: &[u8; 32]| {
        receipts.push(obj(&[
            ("configId", config_id.to_string()),
            ("statement", q(&hex(st))),
            ("context", q(&hex(ctx))),
            ("receipt", q(&hex(&receipt_hash::<HostSha256>(config_id, st, ctx)))),
        ]));
    };
    add_receipt(33, &statement_of(&seeds[0]), &[0; 32]);
    add_receipt(33, &statement_of(&seeds[1]), &bytes("ctx/1"));
    add_receipt(34, &bytes("digest/0"), &[0; 32]);
    add_receipt(34, &bytes("digest/1"), &bytes("ctx/2"));
    add_receipt(0x1234, &[0xab; 64], &[0xcd; 32]);
    add_receipt(0xffff, &[0; 64], &[0xff; 32]);

    // ---- PQC key hashes and migration contexts ----
    let registry = Pubkey::new_from_array(bytes("registry"));
    let mut pq = Vec::new();
    for (i, alg) in PqAlg::ALL.iter().enumerate() {
        let raw = vbytes(&format!("pq/{}", alg.name()), alg.public_key_len());
        let h = pq_key_hash::<HostSha256>(*alg, &raw);
        let old = compress(&statement_of(&seeds[i % seeds.len()]));
        let ctx = migration_context::<HostSha256>(&registry.to_bytes(), &old, *alg as u16, &h);
        pq.push(obj(&[
            ("alg", (*alg as u16).to_string()),
            ("name", q(alg.name())),
            ("publicKeyLen", alg.public_key_len().to_string()),
            ("rawPublicKey", q(&hex(&raw))),
            ("pqKeyHash", q(&hex(&h))),
            ("registry", q(&registry.to_string())),
            ("oldPubkey", q(&Pubkey::new_from_array(old).to_string())),
            ("migrationContext", q(&hex(&ctx))),
        ]));
    }

    // ---- session accounts ----
    let program_id = Pubkey::new_from_array(bytes("verifier"));
    let authority = Pubkey::new_from_array(bytes("authority"));
    let mut sessions = Vec::new();
    {
        // Key proof bound to a migration context (verified), then the same
        // consumed, then a preimage proof in a buffered session.
        let alg = PqAlg::Falcon512;
        let raw = vbytes("pq/falcon-512", alg.public_key_len());
        let h = pq_key_hash::<HostSha256>(alg, &raw);
        let st = statement_of(&seeds[0]);
        let ctx = migration_context::<HostSha256>(&registry.to_bytes(), &compress(&st), alg as u16, &h);
        // (name, config, statement, context, status, buffered (proof length, chunk length))
        type Case<'a> = (&'a str, u16, [u8; 64], [u8; 32], u32, Option<(usize, usize)>);
        let cases: [Case; 3] = [
            ("key-verified", 33, st, ctx, STATUS_VERIFIED, None),
            ("key-consumed", 33, st, ctx, STATUS_CONSUMED, None),
            ("preimage-buffered-verified", 34, bytes("digest/0"), bytes("ctx/3"), STATUS_VERIFIED, Some((600, 256))),
        ];
        for (name, cfg, st, ctx, status, buffered) in cases {
            let slot = 123_456_789u64;
            let data = session_account(cfg, &st, &ctx, &authority.to_bytes(), slot, status, buffered);
            let hdr = starkraft_verifier_interface::state::header(&data).unwrap();
            sessions.push(obj(&[
                ("name", q(name)),
                ("programId", q(&program_id.to_string())),
                ("authority", q(&authority.to_string())),
                ("configId", cfg.to_string()),
                ("status", status.to_string()),
                ("expirationSlot", q(&slot.to_string())),
                ("bufLen", hdr.buf_len.to_string()),
                ("chunkLen", hdr.chunk_len.to_string()),
                ("statement", q(&hex(&st))),
                ("context", q(&hex(&ctx))),
                ("receipt", q(&hex(&hdr.receipt))),
                ("dataLen", data.len().to_string()),
                ("data", q(&hex(&data))),
            ]));
        }
    }

    // ---- registry entries ----
    let mut entries = Vec::new();
    for (i, alg) in [PqAlg::Falcon512, PqAlg::MlDsa87].iter().enumerate() {
        let st = statement_of(&seeds[i]);
        let old = compress(&st);
        let raw = vbytes(&format!("pq/{}", alg.name()), alg.public_key_len());
        let h = pq_key_hash::<HostSha256>(*alg, &raw);
        let ctx = migration_context::<HostSha256>(&registry.to_bytes(), &old, *alg as u16, &h);
        let (pda, bump) = Pubkey::find_program_address(&[ENTRY_SEED, &old], &registry);
        let e = Entry {
            magic: ENTRY_MAGIC,
            old_pubkey: old,
            pq_key_hash: h,
            receipt: receipt_hash::<HostSha256>(33, &st, &ctx),
            slot: 987_654_321_012 + i as u64,
            config_id: 33,
            bump,
            _pad: 0,
            alg: *alg as u16,
        };
        let data = e.to_bytes();
        assert_eq!(Entry::from_bytes(&data), Some(e));
        entries.push(obj(&[
            ("registry", q(&registry.to_string())),
            ("oldPubkey", q(&Pubkey::new_from_array(old).to_string())),
            ("statement", q(&hex(&st))),
            ("entryAddress", q(&pda.to_string())),
            ("bump", bump.to_string()),
            ("alg", (*alg as u16).to_string()),
            ("rawPublicKey", q(&hex(&raw))),
            ("pqKeyHash", q(&hex(&h))),
            ("migrationContext", q(&hex(&ctx))),
            ("receipt", q(&hex(&e.receipt))),
            ("slot", q(&e.slot.to_string())),
            ("configId", e.config_id.to_string()),
            ("data", q(&hex(&data))),
        ]));
    }

    // ---- instruction data ----
    let consume_ctx: [u8; 32] = bytes("ctx/consume");
    let mut consume = vec![Instruction::Consume as u8];
    consume.extend_from_slice(&consume_ctx);
    let close = vec![Instruction::Close as u8];
    let reg_hash: [u8; 32] = bytes("pq/register");
    let mut register = vec![starkraft_registry::instruction::REGISTER];
    register.extend_from_slice(&(PqAlg::SlhDsaSha2_128f as u16).to_le_bytes());
    register.extend_from_slice(&reg_hash);
    let instructions = obj(&[
        ("consume", obj(&[("context", q(&hex(&consume_ctx))), ("data", q(&hex(&consume)))])),
        ("close", obj(&[("data", q(&hex(&close)))])),
        (
            "register",
            obj(&[("alg", (PqAlg::SlhDsaSha2_128f as u16).to_string()), ("pqKeyHash", q(&hex(&reg_hash))), ("data", q(&hex(&register)))]),
        ),
    ]);

    // ---- error codes ----
    use VerifyError::*;
    let verify_errors: Vec<String> = [
        UnsupportedConfig,
        BadHeader,
        NonCanonicalField,
        OodPointInDomain,
        ZeroDenominator,
        OodEvaluationMismatch,
        MerkleRootMismatch,
        MerkleStackNotEmpty,
        FriRowMismatch,
        FinalPolyMismatch,
        PowWitness,
        Transcript,
        TrailingData,
        Incomplete,
        AlreadyFailed,
        BadState,
        BadStatement,
    ]
    .iter()
    .map(|e| obj(&[("code", (0x100 + *e as u32).to_string()), ("name", q(&format!("{e:?}")))]))
    .collect();
    use starkraft_registry::processor::err as r;
    let registry_errors: Vec<String> = [
        (r::WRONG_VERIFIER, "WRONG_VERIFIER"),
        (r::NOT_VERIFIED, "NOT_VERIFIED"),
        (r::NOT_A_KEY_PROOF, "NOT_A_KEY_PROOF"),
        (r::CONTEXT_MISMATCH, "CONTEXT_MISMATCH"),
        (r::WRONG_ENTRY_ADDRESS, "WRONG_ENTRY_ADDRESS"),
        (r::ALREADY_REGISTERED, "ALREADY_REGISTERED"),
        (r::UNKNOWN_ALGORITHM, "UNKNOWN_ALGORITHM"),
        (r::WRONG_SYSTEM_PROGRAM, "WRONG_SYSTEM_PROGRAM"),
    ]
    .iter()
    .map(|(c, n)| obj(&[("code", c.to_string()), ("name", q(n))]))
    .collect();

    let json = format!(
        "{{\n  \"_generator\": \"cargo run -p starkraft-registry --example ts_vectors\",\n  \"constants\": {constants},\n  \"keys\": {},\n  \"receipts\": {},\n  \"pqKeys\": {},\n  \"sessions\": {},\n  \"entries\": {},\n  \"instructions\": {instructions},\n  \"verifyErrors\": {},\n  \"registryErrors\": {}\n}}\n",
        arr(&keys, "  "),
        arr(&receipts, "  "),
        arr(&pq, "  "),
        arr(&sessions, "  "),
        arr(&entries, "  "),
        arr(&verify_errors, "  "),
        arr(&registry_errors, "  "),
    );
    std::fs::create_dir_all(std::path::Path::new(&out_path).parent().unwrap()).unwrap();
    std::fs::write(&out_path, json).unwrap();
    eprintln!("wrote {out_path}");
}
