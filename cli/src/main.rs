//! `starkraft`: zero-knowledge SHA-512 preimage and Ed25519 key proofs,
//! verified on Solana; post-quantum migration registry.

mod bench;
mod inspect;

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_signer::Signer;
use stark_protocol::hash::HostSha256;
use stark_solver::bundle::Bundle;
use stark_solver::scheduler::TxFormat;
use stark_solver::submit::{SessionFile, decode_error};
use starkraft_registry::PqAlg;

#[derive(Parser)]
#[command(name = "starkraft", version, about = "Zero-knowledge SHA-512 preimage and Ed25519 key proofs verified on Solana")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

/// Cluster and accounts shared by the on-chain commands.
#[derive(clap::Args, Clone)]
struct Net {
    /// RPC URL or one of localnet, devnet, testnet, mainnet [env: STARKRAFT_RPC].
    #[arg(long)]
    rpc: Option<String>,
    /// Fee payer keypair (default: ~/.config/solana/id.json).
    #[arg(long)]
    keypair: Option<PathBuf>,
    /// Verifier program id [env: STARKRAFT_PROGRAM_ID]; on localnet the
    /// default is ./target/deploy/starkraft_verifier-keypair.json.
    #[arg(long)]
    program_id: Option<String>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Prove knowledge of a 32-byte preimage of a public SHA-512 digest.
    /// NEVER use this with an Ed25519 / Solana seed: the digest it publishes
    /// contains the signing key. Use `prove-key` for keys.
    Prove {
        /// File containing exactly 32 raw bytes.
        #[arg(long)]
        preimage_file: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Optional 32-byte application context (hex) bound into the statement.
        #[arg(long)]
        context: Option<String>,
    },
    /// Prove knowledge of the seed of a Solana (Ed25519) keypair without
    /// revealing the seed or the signing key. The statement is the public key.
    /// Run it on a machine you trust: it reads the secret key.
    ProveKey {
        /// Solana keypair file (the usual 64-byte JSON array).
        #[arg(long)]
        keypair: PathBuf,
        #[arg(long)]
        output: PathBuf,
        /// Optional 32-byte application context (hex) bound into the statement.
        #[arg(long, conflicts_with = "migrate_to")]
        context: Option<String>,
        /// Bind the proof to registering a migration to this post-quantum
        /// public key (file of raw key bytes, see --pq-alg).
        #[arg(long, requires = "pq_alg")]
        migrate_to: Option<PathBuf>,
        /// Algorithm of the post-quantum key: ml-dsa-44, ml-dsa-65, ml-dsa-87,
        /// falcon-512, falcon-1024, slh-dsa-sha2-128s, slh-dsa-sha2-128f.
        #[arg(long)]
        pq_alg: Option<String>,
        /// Migration registry program id [env: STARKRAFT_REGISTRY_ID] (needed
        /// with --migrate-to; the proof is bound to it).
        #[arg(long)]
        registry: Option<String>,
    },
    /// Verify a proof bundle locally against an expected digest (preimage
    /// proofs) or public key (key proofs).
    Verify {
        #[arg(long, required_unless_present = "pubkey")]
        digest: Option<String>,
        /// Expected Ed25519 public key (base58) of a key proof.
        #[arg(long, conflicts_with = "digest")]
        pubkey: Option<String>,
        #[arg(long)]
        proof: PathBuf,
        #[arg(long)]
        context: Option<String>,
    },
    /// Describe a proof bundle.
    Inspect {
        #[arg(long)]
        proof: PathBuf,
    },
    /// Create a verification session and submit the proof. Writes
    /// `<proof>.session` (needed to resume) before anything is sent.
    Submit {
        #[arg(long)]
        proof: PathBuf,
        #[command(flatten)]
        net: Net,
        /// Buffer the proof in the session account (verification at the end).
        #[arg(long)]
        buffered: bool,
        /// Session lifetime in slots (max 2,000,000). An unregistered or
        /// unconsumed session can be closed by anyone after it expires.
        #[arg(long, default_value_t = 216_000)]
        ttl_slots: u64,
        /// Transaction format: v1 (4 KiB, default) or legacy (1,232 bytes).
        #[arg(long, default_value = "v1")]
        tx_format: String,
        /// Stop after this many transactions (testing interruptions).
        #[arg(long, hide = true)]
        stop_after: Option<usize>,
    },
    /// Continue submitting into an existing session (reads `<proof>.session`).
    Resume {
        #[arg(long)]
        proof: PathBuf,
        #[command(flatten)]
        net: Net,
        /// Session address (default: from `<proof>.session`).
        #[arg(long)]
        session: Option<String>,
    },
    /// Show a session: status, progress, expiry, statement.
    Status {
        #[arg(long)]
        session: String,
        #[command(flatten)]
        net: Net,
    },
    /// Close a session after it expired or was consumed (refunds the authority).
    Close {
        #[arg(long)]
        session: String,
        #[command(flatten)]
        net: Net,
    },
    /// Consume a verified session you are the authority of (single use of its
    /// receipt; afterwards `close` refunds the rent without waiting for expiry).
    Consume {
        #[arg(long)]
        session: String,
        /// The context the receipt must bind (hex, 32 bytes).
        #[arg(long)]
        context: String,
        #[command(flatten)]
        net: Net,
    },
    /// Record a verified key proof's migration in the registry (permissionless).
    Register {
        #[arg(long)]
        session: String,
        /// The post-quantum public key file the proof was bound to.
        #[arg(long)]
        pq_key: PathBuf,
        #[arg(long)]
        pq_alg: String,
        #[arg(long)]
        registry: Option<String>,
        #[command(flatten)]
        net: Net,
    },
    /// Look up a public key's registry entry.
    Lookup {
        /// Ed25519 public key (base58).
        #[arg(long)]
        pubkey: String,
        #[arg(long)]
        registry: Option<String>,
        #[command(flatten)]
        net: Net,
    },
    /// Reproducible benchmark: proving, host verification, proof composition.
    Benchmark {
        #[arg(long, default_value_t = 3)]
        iterations: usize,
    },
}

fn parse_hex<const N: usize>(s: &str) -> Result<[u8; N], String> {
    let v = hex::decode(s.trim()).map_err(|e| e.to_string())?;
    v.try_into().map_err(|_| format!("expected {N} bytes"))
}

fn rpc_url(net: &Net) -> String {
    let s = net.rpc.clone().or_else(|| std::env::var("STARKRAFT_RPC").ok()).unwrap_or_else(|| "localnet".into());
    match s.as_str() {
        "localhost" | "local" | "localnet" => "http://127.0.0.1:8899".into(),
        "devnet" => "https://api.devnet.solana.com".into(),
        "testnet" => "https://api.testnet.solana.com".into(),
        "mainnet" | "mainnet-beta" => "https://api.mainnet-beta.solana.com".into(),
        other => other.into(),
    }
}

fn is_localnet(url: &str) -> bool {
    url.contains("127.0.0.1") || url.contains("localhost")
}

fn rpc(net: &Net) -> RpcClient {
    RpcClient::new_with_commitment(rpc_url(net), solana_commitment_config::CommitmentConfig::confirmed())
}

fn load_payer(path: Option<PathBuf>) -> Result<Keypair, String> {
    let path = path.unwrap_or_else(|| {
        let home = std::env::var("HOME").unwrap_or_default();
        PathBuf::from(home).join(".config/solana/id.json")
    });
    solana_keypair::read_keypair_file(&path).map_err(|e| format!("{}: {e}", path.display()))
}

/// An id from the flag, the environment, or (localnet only) the local deploy keypair.
fn resolve_id(flag: Option<String>, env: &str, local_keypair: &str, url: Option<&str>) -> Result<Pubkey, String> {
    if let Some(s) = flag.or_else(|| std::env::var(env).ok()) {
        return s.parse().map_err(|e| format!("{e:?}"));
    }
    if url.is_none_or(is_localnet) {
        let path = Path::new("target/deploy").join(local_keypair);
        if let Ok(kp) = solana_keypair::read_keypair_file(&path) {
            return Ok(kp.pubkey());
        }
    }
    Err(format!("no program id: pass it explicitly or set {env}"))
}

fn program_id(net: &Net) -> Result<Pubkey, String> {
    resolve_id(net.program_id.clone(), "STARKRAFT_PROGRAM_ID", "starkraft_verifier-keypair.json", Some(&rpc_url(net)))
}

fn registry_id(flag: Option<String>, url: Option<&str>) -> Result<Pubkey, String> {
    resolve_id(flag, "STARKRAFT_REGISTRY_ID", "starkraft_registry-keypair.json", url)
}

fn pq_alg(name: &str) -> Result<PqAlg, String> {
    PqAlg::ALL
        .iter()
        .copied()
        .find(|a| a.name() == name)
        .ok_or_else(|| format!("unknown --pq-alg {name:?}; one of: {}", PqAlg::ALL.map(|a| a.name()).join(", ")))
}

/// Reads a raw post-quantum public key and checks its length for `alg`.
fn pq_key_hash(path: &Path, alg: PqAlg) -> Result<[u8; 32], String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() != alg.public_key_len() {
        return Err(format!(
            "{}: {} bytes, but a raw {} public key has {} (pass the raw key, not PEM/base64)",
            path.display(),
            bytes.len(),
            alg.name(),
            alg.public_key_len()
        ));
    }
    Ok(starkraft_registry::pq_key_hash::<HostSha256>(alg, &bytes))
}

fn sidecar_path(proof: &Path) -> PathBuf {
    let mut s = proof.as_os_str().to_owned();
    s.push(".session");
    PathBuf::from(s)
}

fn sol(lamports: u64) -> String {
    format!("{:.6} SOL", lamports as f64 / 1e9)
}

fn read_bundle(path: &Path) -> Result<Bundle, String> {
    Bundle::from_bytes(&std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?)
}

fn key_of(statement: &[u8; 64]) -> Pubkey {
    let (x, y) = statement.split_at(32);
    Pubkey::new_from_array(sha512_air::ec::affine::compress(x.try_into().unwrap(), y.try_into().unwrap()))
}

fn run() -> Result<(), String> {
    match Cli::parse().cmd {
        Cmd::Prove { preimage_file, output, context } => {
            let mut bytes = zeroize::Zeroizing::new(std::fs::read(&preimage_file).map_err(|e| e.to_string())?);
            if bytes.len() != 32 {
                return Err("the preimage file must contain exactly 32 raw bytes".into());
            }
            let mut preimage = zeroize::Zeroizing::new([0u8; 32]);
            preimage.copy_from_slice(&bytes);
            zeroize::Zeroize::zeroize(&mut *bytes);
            let ctx = match context { Some(c) => parse_hex::<32>(&c)?, None => [0u8; 32] };
            let cfg = &stark_verifier::CFG_PREIMAGE;
            let t = std::time::Instant::now();
            let (digest, wire) = stark_prover::stream::prove(cfg, &preimage, &ctx)?;
            let prove_time = t.elapsed();
            let bundle = Bundle { digest, context: ctx, wire };
            std::fs::write(&output, bundle.to_bytes()).map_err(|e| e.to_string())?;
            println!("digest:  {}", hex::encode(digest));
            println!("context: {}", hex::encode(ctx));
            println!("proof:   {} ({} bytes, proved in {:.1?})", output.display(), bundle.wire.len(), prove_time);
        }
        Cmd::ProveKey { keypair, output, context, migrate_to, pq_alg: alg_name, registry } => {
            let kp = solana_keypair::read_keypair_file(&keypair).map_err(|e| format!("{}: {e}", keypair.display()))?;
            let pubkey = kp.pubkey();
            let mut seed = zeroize::Zeroizing::new(*kp.secret_bytes());
            drop(kp);
            let ctx = match (context, migrate_to) {
                (Some(c), _) => parse_hex::<32>(&c)?,
                (None, Some(pq)) => {
                    let alg = pq_alg(alg_name.as_deref().unwrap_or_default())?;
                    let h = pq_key_hash(&pq, alg)?;
                    let reg = registry_id(registry, None).map_err(|e| format!("{e} (the proof is bound to the registry id)"))?;
                    println!("migration: {pubkey} -> {} key {}", alg.name(), hex::encode(h));
                    println!("registry:  {reg}");
                    starkraft_registry::migration_context::<HostSha256>(&reg.to_bytes(), &pubkey.to_bytes(), alg as u16, &h)
                }
                (None, None) => {
                    eprintln!("note: no context bound; anyone holding this proof can reuse it for any purpose that accepts an unbound key proof");
                    [0u8; 32]
                }
            };
            let cfg = &stark_verifier::CFG_KEY;
            let t = std::time::Instant::now();
            let proved = stark_prover::stream::prove(cfg, &seed, &ctx);
            zeroize::Zeroize::zeroize(&mut *seed);
            let (digest, wire) = proved?;
            let prove_time = t.elapsed();
            if key_of(&digest) != pubkey {
                return Err("derived public key does not match the keypair file".into());
            }
            let bundle = Bundle { digest, context: ctx, wire };
            std::fs::write(&output, bundle.to_bytes()).map_err(|e| e.to_string())?;
            println!("pubkey:  {pubkey}");
            println!("context: {}", hex::encode(ctx));
            println!("proof:   {} (config {}, {} bytes, proved in {:.1?})", output.display(), cfg.params.config_id, bundle.wire.len(), prove_time);
        }
        Cmd::Verify { digest, pubkey, proof, context } => {
            let b = read_bundle(&proof)?;
            let ctx = match context { Some(c) => parse_hex::<32>(&c)?, None => b.context };
            let digest = match (digest, pubkey) {
                (Some(d), _) => parse_hex::<64>(&d)?,
                (None, Some(p)) => {
                    let want: Pubkey = p.parse().map_err(|e| format!("{e:?}"))?;
                    if key_of(&b.digest) != want {
                        return Err("bundle statement does not match the expected public key".into());
                    }
                    b.digest
                }
                (None, None) => unreachable!(),
            };
            if b.digest != digest {
                return Err("bundle statement does not match the expected digest".into());
            }
            let mut s = stark_verifier::Session::default_boxed();
            s.init(b.config_id()?, &digest, &ctx).map_err(|e| format!("{e:?}"))?;
            let t = std::time::Instant::now();
            let (_, r) = s.step::<HostSha256>(&b.wire).map_err(|e| format!("REJECTED: {e:?}"))?;
            if r != stark_verifier::StepResult::Complete {
                return Err("REJECTED: proof incomplete".into());
            }
            println!("VALID ({:.1?})", t.elapsed());
        }
        Cmd::Inspect { proof } => inspect::run(&proof)?,
        Cmd::Submit { proof, net, buffered, ttl_slots, tx_format, stop_after } => {
            let b = read_bundle(&proof)?;
            let fmt = TxFormat::parse(&tx_format)?;
            let rpc = rpc(&net);
            let payer = load_payer(net.keypair.clone())?;
            let pid = program_id(&net)?;
            let bplan = if buffered { Some(stark_solver::submit::buffered_plan(&pid, &b, fmt)?) } else { None };
            let (space, rent) = stark_solver::submit::session_cost(&rpc, &b, bplan.as_ref())?;
            let txs = match &bplan {
                // Creation, one `Write` per chunk, one `VerifyBuffered` per cut and the last.
                Some(p) => 1 + p.hashes.len() + stark_verifier::config_by_id(b.config_id()?).map_or(0, |c| c.buffered_cuts().len() + 1),
                None => stark_solver::submit::committed_plan(&pid, &b, fmt)?.0.len(),
            };
            let side = sidecar_path(&proof);
            println!("verifier program: {pid}");
            println!(
                "session: {space} bytes, rent {} (refunded to {} by `starkraft close` after expiry or consumption)",
                sol(rent),
                payer.pubkey()
            );
            println!(
                "plan:    {} transactions ({}), lifetime {ttl_slots} slots (~{:.1} h)",
                txs,
                fmt.name(),
                ttl_slots as f64 * 0.4 / 3600.0
            );
            let session = stark_solver::submit::create_session_with(&rpc, &pid, &payer, &b, ttl_slots, buffered, fmt, Some(&side))?;
            println!("session: {session} (saved to {})", side.display());
            let r = if buffered {
                stark_solver::submit::stream_buffered(&rpc, &pid, &payer, &session, &b, fmt)?
            } else {
                stark_solver::submit::stream(&rpc, &pid, &payer, &session, &b, fmt, stop_after)?
            };
            print_report(&r);
        }
        Cmd::Resume { proof, net, session } => {
            let b = read_bundle(&proof)?;
            let rpc = rpc(&net);
            let payer = load_payer(net.keypair.clone())?;
            let side = SessionFile::read(&sidecar_path(&proof)).ok();
            let session: Pubkey = match (session, &side) {
                (Some(s), _) => s.parse().map_err(|e| format!("{e:?}"))?,
                (None, Some(f)) => f.session,
                (None, None) => return Err(format!("no --session and no {}", sidecar_path(&proof).display())),
            };
            let pid = match (&net.program_id, &side) {
                (None, Some(f)) if std::env::var("STARKRAFT_PROGRAM_ID").is_err() => f.program_id,
                _ => program_id(&net)?,
            };
            let fmt = side.as_ref().filter(|f| f.session == session).map_or(TxFormat::V1, |f| f.tx_format);
            let buffered = stark_solver::submit::read_session(&rpc, &pid, &session)?.buffered;
            let r = if buffered {
                stark_solver::submit::stream_buffered(&rpc, &pid, &payer, &session, &b, fmt)?
            } else {
                stark_solver::submit::stream(&rpc, &pid, &payer, &session, &b, fmt, None)?
            };
            print_report(&r);
        }
        Cmd::Status { session, net } => {
            let rpc = rpc(&net);
            let pid = program_id(&net)?;
            let session: Pubkey = session.parse().map_err(|e| format!("{e:?}"))?;
            let v = stark_solver::submit::read_session(&rpc, &pid, &session)?;
            let slot = rpc.get_slot().map_err(|e| e.to_string())?;
            let status = match v.header.status {
                0 => "verifying",
                1 => "VERIFIED",
                2 => "consumed",
                _ => "unknown",
            };
            println!("session:    {session}");
            println!("status:     {status}");
            println!("config:     {}", v.header.config_id);
            println!("mode:       {}", if v.buffered { "buffered" } else { "streaming" });
            println!("progress:   {} bytes accepted", v.accepted());
            if v.buffered && !v.pending.is_empty() {
                println!("pending:    {} chunks not written yet", v.pending.len());
            }
            if v.header.expiration_slot >= slot {
                println!("expires:    slot {} (~{:.1} h left)", v.header.expiration_slot, (v.header.expiration_slot - slot) as f64 * 0.4 / 3600.0);
            } else {
                println!("expires:    EXPIRED at slot {} (anyone may close it)", v.header.expiration_slot);
            }
            println!("authority:  {} (refund address)", Pubkey::new_from_array(v.header.authority));
            println!("rent:       {}", sol(v.lamports));
            if v.header.config_id == stark_protocol::config::KEY_CONFIG as u32 {
                println!("pubkey:     {}", key_of(&v.statement));
            } else {
                println!("digest:     {}", hex::encode(v.statement));
            }
            println!("context:    {}", hex::encode(v.context));
            if v.header.status != 0 {
                println!("receipt:    {}", hex::encode(v.header.receipt));
            }
        }
        Cmd::Close { session, net } => {
            let rpc = rpc(&net);
            let payer = load_payer(net.keypair.clone())?;
            let pid = program_id(&net)?;
            let session: Pubkey = session.parse().map_err(|e| format!("{e:?}"))?;
            let refunded = stark_solver::submit::close(&rpc, &pid, &payer, &session)?;
            println!("closed {session}: refunded {} to the authority", sol(refunded));
        }
        Cmd::Consume { session, context, net } => {
            let rpc = rpc(&net);
            let payer = load_payer(net.keypair.clone())?;
            let pid = program_id(&net)?;
            let session: Pubkey = session.parse().map_err(|e| format!("{e:?}"))?;
            let ctx: [u8; 32] = hex::decode(context.trim_start_matches("0x"))
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or("--context: expected 32 bytes of hex")?;
            stark_solver::submit::consume(&rpc, &pid, &payer, &session, &ctx)?;
            println!("consumed {session}");
        }
        Cmd::Register { session, pq_key, pq_alg: alg_name, registry, net } => {
            let rpc = rpc(&net);
            let payer = load_payer(net.keypair.clone())?;
            let pid = program_id(&net)?;
            let reg = registry_id(registry, Some(&rpc_url(&net)))?;
            let alg = pq_alg(&alg_name)?;
            let session: Pubkey = session.parse().map_err(|e| format!("{e:?}"))?;
            let (entry, cu) = stark_solver::submit::register(&rpc, &reg, &pid, &payer, &session, alg as u16, &pq_key_hash(&pq_key, alg)?)?;
            println!("registered: entry {entry} ({cu} CU)");
            println!("the session can be closed (`starkraft close`) after it expires to refund its rent");
        }
        Cmd::Lookup { pubkey, registry, net } => {
            let rpc = rpc(&net);
            let reg = registry_id(registry, Some(&rpc_url(&net)))?;
            let pk: Pubkey = pubkey.parse().map_err(|e| format!("{e:?}"))?;
            match stark_solver::submit::lookup(&rpc, &reg, &pk.to_bytes())? {
                None => println!("{pk}: not registered (entry {})", stark_solver::submit::entry_address(&reg, &pk.to_bytes())),
                Some(e) => {
                    let alg = PqAlg::from_id(e.alg).map_or("unknown", |a| a.name());
                    println!("{pk}: registered at slot {}", e.slot);
                    println!("  pq key:   {alg} {}", hex::encode(e.pq_key_hash));
                    println!("  config:   {}", e.config_id);
                    println!("  receipt:  {}", hex::encode(e.receipt));
                }
            }
        }
        Cmd::Benchmark { iterations } => bench::run(iterations)?,
    }
    Ok(())
}

fn print_report(r: &stark_solver::submit::SubmitReport) {
    println!("session:            {}", r.session);
    println!("chunk size:         {} bytes", r.chunk_size);
    println!("transactions sent:  {} (skipped {} chunks already applied)", r.verify_txs, r.skipped_chunks);
    println!("tx bytes total/max: {} / {}", r.total_tx_bytes, r.max_tx_bytes);
    println!("CU total/max:       {} / {}", r.total_cu, r.max_cu);
    println!("elapsed:            {:.1?}", r.elapsed);
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {}", decode_error(&e, false));
        std::process::exit(1);
    }
}
