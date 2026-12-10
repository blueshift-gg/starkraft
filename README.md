# starkraft

Zero-knowledge STARK proofs, verified on Solana, that you hold the secret
behind a public value — without revealing it:

* **Key proofs** (config 33): knowledge of the 32-byte seed of
  an Ed25519 / Solana keypair whose public key is the public statement. The
  seed, its SHA-512 digest and the signing scalar stay private. The proof is
  hash-based (SHA-256 Merkle trees, FRI), so it does not rely on discrete
  logarithms: it stays meaningful when Ed25519 signatures no longer are.
* **Preimage proofs** (config 34): knowledge of a 32-byte preimage of a public
  SHA-512 digest.

On top of key proofs, a **post-quantum migration registry** lets anyone record,
once per Ed25519 key, the post-quantum key it migrates to — authorized only by
a key proof, never by an Ed25519 signature.

> **Status.** Experimental and not externally audited. The circuit,
> verifier, prover and programs have had five internal review passes
> ([SECURITY.md](SECURITY.md) §10). Soundness is **100 bits proven**
> (list-decoding regime, no proximity-gap conjecture, under both Plonky3's
> analysis and the published BCHKS25 curve bound; 107 bits conjectured).
> Read SECURITY.md before relying on it.

## How it works

1. `prove-key` runs SHA-512 over the seed, clamps the digest per RFC 8032 and
   computes `A = a·B` inside a STARK (Plonky3, BabyBear, hiding FRI), checking
   `A` against the public key. ~5–15 s and ~0.8 GB.
2. The proof (~105 KB) is submitted to the **verifier program** in ~29 v1
   transactions, each under ~820k CU. The first transaction creates a session
   account and commits to the proof's chunks (streaming: a hash chain;
   buffered: a table of chunk hashes); every later transaction is permissionless and accepts only the
   committed bytes, so nobody — including someone able to forge Ed25519
   signatures — can corrupt or stall it.
3. The session ends **VERIFIED** with a receipt binding the statement (the
   public key), a 32-byte context and the configuration.
4. For migrations, `register` records `old key → (PQC algorithm, PQC key hash)`
   in the **registry** (one entry per key, final).

## Requirements

* Rust (stable) and the Solana tool suite (Agave ≥ 4.4: `solana`,
  `solana-keygen`, `cargo-build-sbf`, `solana-test-validator`).
* A cluster that accepts v1 (4 KiB) transactions, or `--tx-format legacy`
  (1,232-byte transactions, ~4× more of them).
* ~1 GB of RAM for proving.

```sh
cargo build --release -p starkraft-cli        # ./target/release/starkraft
cargo test --release                          # host tests
./scripts/e2e-localnet.sh                     # full flow on a local validator
```

### Checks

| what | where | runs |
|---|---|---|
| host tests (field, protocol, verifier, solver, interface, CLI), clippy | `cargo test --release` | every PR |
| circuit analysis (Z3), prover suites (differential against Plonky3, malicious prover) | `cargo test --release -p sha512-air -p stark-prover` | PRs that touch the proof system (`crates/{field,sha512-air,protocol,prover,verifier}`, `Cargo.lock`); every push to `master` |
| programs (Mollusk), localnet e2e incl. the TypeScript SDK | `scripts/e2e-localnet.sh` | every PR |
| TypeScript SDK (vectors generated from Rust) | `sdk/ts`: `pnpm test` | every PR |
| WASM verifier on the fixtures (Node) | `sdk/wasm`: `pnpm test`; `cargo test -p starkraft-wasm` | every PR |
| a WASM preimage proof (Node) | `STARKRAFT_WASM_PROVE=preimage pnpm test` | PRs that touch the proof system or the WASM code; every push to `master` |
| WASM key and preimage proofs checked by the CLI, threaded build | `STARKRAFT_WASM_PROVE=all STARKRAFT_CLI=... pnpm test` | nightly |
| advisories, licenses, sources | `cargo deny check` (`deny.toml`) | every PR |
| reproducible (Docker) build of the verifier | `scripts/verifiable-build.sh` | every PR |
| key-layout malicious-prover faults (~30 CPU-minutes) | `cargo test --release -- --include-ignored` | nightly |
| fuzzing (verifier stream, persisted state, instructions) | `fuzz/` (`cargo +nightly fuzz run ...`) | nightly, 30 min each |
| Miri over every `unsafe` block | `scripts/miri.sh` | nightly |
| Kani proofs (field arithmetic, verifier index/buffer arithmetic from any admitted state, instruction/header parsing, status transitions) | `scripts/kani.sh` | nightly |
| mutation testing: field, protocol, verifier, program interface | `cargo mutants` (`.cargo/mutants.toml`) | nightly |
| mutation testing: both programs (sBPF build per mutant; a large machine) | `scripts/mutants-programs.py` | on demand |

The program and registry tests take their proofs from `crates/test-proofs`,
which keeps each proof in `target/proof-cache` (or `$STARKRAFT_PROOF_CACHE`)
and reuses it only after the host verifier accepts it again; the prover's own
tests always prove. CI runs the prover suites and the end-to-end job on the
runner named by the `LARGE_RUNNER` repository variable (e.g. a 16-core larger
runner), else on a standard one.

The circuit analysis (`crates/sha512-air/src/analysis`, SECURITY.md §2.0)
needs `z3` on `PATH`; it skips its Z3 proof without it unless
`STARKRAFT_REQUIRE_Z3=1` (as in CI).

Mutation testing ([cargo-mutants](https://mutants.rs), 27.1) checks that every
check and computation of the verifier is exercised by a test, in particular
that no check can be removed without some test seeing an invalid proof
accepted:

```sh
cargo install cargo-mutants --locked --version 27.1.0
cargo mutants -p stark-field -p stark-protocol -p stark-verifier -p starkraft-verifier-interface --jobs 4
# The programs: one cargo-build-sbf per mutant, in private copies of the tree
# (each mutant also proves; meant for a many-core machine).
scripts/mutants-programs.py --jobs 8      # needs cargo-build-sbf
```

Host mutants run the field, protocol, verifier and program-interface crates'
own tests only (seconds per mutant): the verifier's run against pre-generated
proofs of both configurations (`crates/verifier/tests/fixtures`, regenerated with
`cargo test --release -p stark-prover --test fixtures -- --ignored regenerate`
after any configuration or wire-format change), plus targeted invalid
variants and crafted states. A surviving ("missed") mutant is either a gap
to close with a test or an equivalent mutant, listed with its reason in
`.cargo/mutants.toml` (the exclusions are by line: update them when the code
moves).

## Deploy

```sh
scripts/deploy.sh devnet            # or localnet | testnet | mainnet | <RPC URL>
source deploy/devnet/ids.env        # STARKRAFT_RPC, STARKRAFT_PROGRAM_ID, STARKRAFT_REGISTRY_ID
```

The script generates (or reuses) the program keypairs in `deploy/<cluster>/`
(gitignored — keep them), builds the verifier, builds the registry **with the
verifier's address compiled in** (`STARKRAFT_VERIFIER_ID`), deploys both and
prints the binaries' SHA-256. The registry trusts exactly one verifier, so the
two are always deployed as a pair.

**Make both programs immutable before anyone relies on the registry**
(`scripts/deploy.sh <cluster> --final`, or a multisig + timelock). Whoever
holds an upgrade authority can forge verified sessions (verifier) or entries
(registry), and registrations are final.

Deploying costs the usual program rent (verifier ~0.3 MB, registry ~20 KB).

### Verifiable builds

`scripts/verifiable-build.sh [VERIFIER_ID] [COMMIT]` rebuilds both programs
from a commit in Docker (`scripts/verifiable-build.Dockerfile`:
`cargo-build-sbf` 4.5.0, platform-tools v1.57, pinned base image; no
published `solana-verifiable-build` image matches that toolchain) and prints
their hashes. `deploy.sh` uses it for mainnet (or with
`STARKRAFT_VERIFIABLE=1`), so a deployed binary can be traced to a commit.
A native `cargo-build-sbf` build need not produce the same bytes.

To check that a deployed program matches a commit, with
[`solana-verify`](https://github.com/solana-foundation/solana-verifiable-build):

```sh
solana-verify get-program-hash -u <RPC> <PROGRAM_ID>         # on-chain hash
scripts/verifiable-build.sh <VERIFIER_ID> <COMMIT>           # same hash, from source
# or let solana-verify clone and build (the image tag must exist locally:
# docker build --platform linux/amd64 -t starkraft-verifiable-build:4.5.0 -f scripts/verifiable-build.Dockerfile scripts)
solana-verify verify-from-repo -u <RPC> https://github.com/blueshift-gg/starkraft \
  --commit-hash <COMMIT> --program-id <VERIFIER_ID> --library-name starkraft_verifier \
  --base-image starkraft-verifiable-build:4.5.0
solana-verify verify-from-repo -u <RPC> https://github.com/blueshift-gg/starkraft \
  --commit-hash <COMMIT> --program-id <REGISTRY_ID> --library-name starkraft_registry \
  --base-image starkraft-verifiable-build:4.5.0 \
  -- --config 'env.STARKRAFT_VERIFIER_ID="<VERIFIER_ID>"'
```

The hash `solana-verify` reports is the SHA-256 of the binary **with trailing
zero bytes removed** (the program account is zero-padded); the script prints
it next to the plain file SHA-256. **The registry's hash depends on the
verifier address compiled into it**: build it with the verifier it trusts
(`STARKRAFT_VERIFIER_ID`), or the hashes differ.
`verify-from-repo` asks whether to upload the build parameters on chain;
only the program's upgrade authority can make that record authoritative, and
remote (`--remote`) verification needs the image in a public registry.

## Use

All on-chain commands take `--rpc` (`localnet`, `devnet`, `testnet`,
`mainnet` or a URL; env `STARKRAFT_RPC`), `--keypair` (fee payer, default
`~/.config/solana/id.json`) and `--program-id` (env `STARKRAFT_PROGRAM_ID`).

### Prove and submit a key proof

```sh
starkraft prove-key --keypair id.json --output key.bin [--context <hex>]
starkraft verify --pubkey <base58> --proof key.bin            # local check
starkraft submit --proof key.bin                              # creates a session, ~29 txs
starkraft status --session <SESSION>
```

`prove-key` reads the keypair's seed (run it on a machine you trust), checks
that the derived key matches the file, wipes its copies of the seed and prints
only the public key. The bundle contains only public data.

`submit` prints the rent and transaction count, writes `key.bin.session`
**before** sending anything (the session address is never lost), and resumes
by itself when a transaction fails or someone else submits a chunk first.
`starkraft resume --proof key.bin` continues an interrupted submission.

### Migrate to a post-quantum key

```sh
starkraft prove-key --keypair old.json --migrate-to falcon.pub --pq-alg falcon-512 \
                    --registry $STARKRAFT_REGISTRY_ID --output mig.bin
starkraft submit --proof mig.bin
starkraft register --session <SESSION> --pq-key falcon.pub --pq-alg falcon-512
starkraft lookup --pubkey <old base58>
```

`--migrate-to` takes the **raw** public key (`ml-dsa-44/65/87`,
`falcon-512/1024`, `slh-dsa-sha2-128s/f`; lengths are checked). The proof's
context is
`SHA-256("starkraft/pq-migration/v2" ‖ registry ‖ old key ‖ alg ‖ SHA-256("starkraft/pq-key/v1" ‖ alg ‖ key))`,
so a proof cannot be redirected to another PQC key, algorithm, key or
registry. `register` is permissionless and checks everything before paying.

The registry **records intent; it does not move funds**. SOL and token
accounts stay under Ed25519 authority until a runtime rule or wallet program
enforces the registry. The proof shows knowledge of the old seed, not control
of the PQC key — double-check the key file. Hardware wallets that cannot
export the seed cannot produce the proof.

### Preimage proofs

```sh
starkraft prove --preimage-file secret.bin --output proof.bin   # secret.bin: 32 raw bytes
starkraft verify --digest <hex> --proof proof.bin
```

Never use `prove` with an Ed25519 seed: the SHA-512 digest it publishes
contains the signing key. Use `prove-key`.

### Sessions and costs

| | streaming (default) | `--buffered` |
|---|---|---|
| session account | ~19 KB, rent ~0.13 SOL | ~19 KB + proof + 32 B per chunk, rent ~0.90 SOL |
| transactions (key proof) | ~29, in order | ~32: create, ~28 `Write`s in any order, four `VerifyBuffered` |
| fees | ~29 signatures | ~32 signatures |

A streaming session verifies each chunk as it lands, so its transactions
must land one after another. A buffered session commits to the hash of
every chunk when it is created (`InitializeBuffered`, v1 transactions only:
the table rides in the creation transaction); the `Write`s can then be sent
all at once and land in any order, each exactly once, and the
`VerifyBuffered` calls (each verifies up to the next cut) follow once every
chunk is in.

Rent is refunded to the session's authority (the payer that created it) by
`starkraft close --session <SESSION>`, which works once the session has
expired or been consumed. Sessions live `--ttl-slots` slots (default 216,000,
about one day; max 2,000,000). **Register a verified migration session before
it expires**: after expiry anyone may close it.

## Configurations

| config | statement | proof | transactions (v1, streaming) | proving | proven / conjectured security |
|---:|---|---:|---:|---:|---:|
| 33 | Ed25519 key | ~105 KB | ~29 | ~5–15 s, 0.8 GB | **100** / 107 bits |
| 34 | SHA-512 digest | ~58 KB | ~16 | ~7–15 s, 0.15 GB | **101** / 109 bits |

Config 33: blowup 256, 19 queries, one arity-32 FRI fold; grinding 28 bits
before batching, 18 before the fold, 29 before the queries. Config 34:
blowup 1024, 15 queries, one arity-8 fold; 30, 21 and 29 bits. Both reach
100 proven bits under Plonky3's analysis and under the BCHKS25 curve bound;
about 100 proven bits is the most the quartic extension field allows
(SECURITY.md §2). Proving time is mostly grinding. Streaming transactions
stay under ~820k of the 1.4M CU limit; buffered verification calls take up
to ~820k (key) and ~750k (preimage). See [BENCHMARKS.md](BENCHMARKS.md).

## Error codes

Verifier program (`Custom(n)`):

| n | name | meaning / what to do |
|---:|---|---|
| 1 | BAD_SESSION | not a session of this program |
| 2 | EXPIRED | session expired, or lifetime above the maximum — close it and resubmit |
| 3 | WRONG_OFFSET | chunk already applied (maybe by someone else) — `resume`; buffered: chunk index or length off the session's layout |
| 4 | NOT_COMPLETE | proof not complete yet |
| 5 | WRONG_STATUS | wrong state for this instruction (e.g. closing a live session) |
| 6 | CONTEXT_MISMATCH | `Consume` with another context |
| 7 | NOT_AUTHORITY | only the session authority may `Consume` |
| 8 | WRONG_MODE | streaming vs buffered instruction mismatch |
| 9 | BUFFER_OVERFLOW | reserved (never emitted) |
| 10 | CHAIN_MISMATCH | not the committed chunk (different bundle or transaction format) |
| 11 | ALREADY_WRITTEN | buffered chunk written before (maybe by someone else) — `resume` |
| 0x100+k | proof rejected | verifier error `k` (invalid proof for this statement) |

Registry: 1 WRONG_VERIFIER (session not from the trusted verifier),
2 NOT_VERIFIED, 3 NOT_A_KEY_PROOF, 4 CONTEXT_MISMATCH (proof bound to another
PQC key, algorithm or registry), 5 WRONG_ENTRY_ADDRESS, 6 ALREADY_REGISTERED,
7 UNKNOWN_ALGORITHM, 8 WRONG_SYSTEM_PROGRAM. The CLI prints these names.

## Integrating

* **Receipts.** A verified session account (owner = verifier program, magic
  `SRKSESS1`, `status ≥ 1`) carries `receipt = SHA-256("starkraft/receipt/v2" ‖
  config_id ‖ statement ‖ context)`. Check the owner, recompute the receipt
  from the statement and context you expect, and call `Consume` (tag 4) by CPI
  if the receipt must be single-use (requires the session authority's
  signature). Layout and instructions: [SPEC.md](SPEC.md) §10,
  `crates/program-interface`.
* **Registry entries.** PDA `["pq-migration", old pubkey]` owned by the
  registry, 120 bytes: magic `SRKPQMG1`, old pubkey, PQC key hash, receipt,
  slot, config, bump, algorithm (`registry/src/lib.rs`). "Registered" means
  owned by the registry with the magic set.

### TypeScript SDK

[`sdk/ts`](sdk/ts) (`@blueshift-gg/starkraft`, built on `@solana/kit`)
implements the above for clients: receipt hashes, statement ↔ address
conversion, session decoding and `verifySession`, `Consume`/`Close`/`Register`
instruction builders, registry PDA/entry/lookup and PQC key hash/migration
context, and error-code names. Its tests replay Rust-generated vectors
(`cargo run -p starkraft-registry --example ts_vectors`).

### In the browser

[`sdk/wasm`](sdk/wasm) compiles the streaming prover and the native streaming
verifier (the on-chain code) to WebAssembly for browsers and Node
(`crates/wasm`, wasm-bindgen): `proveKey`, `provePreimage`, `verify`,
`keyStatement`, bundles. Proofs and bundle files are the CLI's, in both
directions. It also builds and signs the CLI's devnet transactions with a
temporary fee payer (`crates/wasm/src/devnet.rs`); it has no wallet
integration and sends nothing itself.

```sh
sdk/wasm/build.sh                     # pkg/node, pkg/web, pkg/web-threads (wasm-pack 0.15.0)
```

The threaded build (wasm-bindgen-rayon; nightly Rust) needs a cross-origin
isolated page. Proving takes ~16 s with 16 threads in Chrome, 1.5–5 minutes
single-threaded, and up to ~1 GB of memory; see the
[package README](sdk/wasm/README.md) for secrets handling and measurements.
A browser demo built on it runs at https://starkraft.blueshift.gg.

## Layout

```
crates/field                 BabyBear + quartic extension (sBPF-tuned)
crates/sha512-air            SHA-512 AIR, key-proof layout (keyed.rs, ec/), witness generation,
                             circuit analysis (analysis/: free cells, bounds, identities, Z3)
crates/protocol              configurations, generated constants, SHA-256, transcript
crates/verifier              streaming verifier (native and on-chain)
crates/prover                streaming prover (stream.rs), Plonky3 reference path, wire <-> Plonky3 proof
                             (encode.rs, decode.rs), security analysis
crates/solver                bundles, chunk plans, submission, resume, registry client
crates/program-interface     session layout and instruction encoding
program                      verifier program (starkraft_verifier)
registry                     post-quantum migration registry (starkraft_registry)
cli                          `starkraft` command
sdk/ts                       TypeScript SDK for integrators (receipts, Consume, registry)
crates/wasm                  WebAssembly bindings: prover and native verifier for browsers and Node
crates/test-proofs           cached proofs for the program and registry tests
sdk/wasm                     WASM packages (build.sh), WebGPU grinder, Node and browser tests
fuzz                         cargo-fuzz targets, base proofs
scripts                      deploy.sh, verifiable-build.sh (+ Dockerfile), e2e-localnet.sh, regen-constants.sh,
                             miri.sh, kani.sh, mutants-programs.py
idl                          JSON descriptions of both programs' instructions
.github/workflows            CI (every PR) and nightly (heavy tests, circuit-analysis matrix, fuzzing, Miri, Kani)
```

Specification: [SPEC.md](SPEC.md). Security: [SECURITY.md](SECURITY.md).
Benchmarks: [BENCHMARKS.md](BENCHMARKS.md).

## License

[MIT](LICENSE).
