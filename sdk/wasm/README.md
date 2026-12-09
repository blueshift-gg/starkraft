# starkraft in WebAssembly

The streaming prover (`stark_prover::stream::prove`) and the native streaming
verifier (`stark_verifier::Session`, the code the on-chain program runs),
compiled from [`crates/wasm`](../../crates/wasm) for browsers and Node. The
proofs, wire format and bundle files are the CLI's: a proof made here passes
`starkraft verify` and `starkraft submit`, and the CLI's proofs verify here.

No wallet integration and no RPC client: besides proving and verifying, the
package only builds and signs devnet transactions ([below](#devnet-transactions))
for the caller to send. A browser demo built on it runs at
https://starkraft.blueshift.gg.

## Build

```sh
rustup target add wasm32-unknown-unknown                       # stable toolchain (rust-toolchain.toml)
cargo install --locked wasm-pack --version 0.15.0              # fetches wasm-bindgen 0.2.130 (Cargo.lock)
rustup toolchain install nightly-2026-11-29 -c rust-src        # threaded build only
sdk/wasm/build.sh                 # pkg/node, pkg/web, pkg/web-threads
sdk/wasm/build.sh node            # just the Node package
```

| package | target | threads | `.wasm` |
|---|---|---|---:|
| `pkg/node` | Node (CommonJS) | no | ~2.0 MB |
| `pkg/web` | browsers (ES module, `--target web`) | no | ~2.0 MB |
| `pkg/web-threads` | browsers | rayon pool (`initThreadPool`) | ~2.1 MB |

All builds enable WASM SIMD (`+simd128`) and allow the full 4 GiB of wasm
memory. The threaded build uses
[wasm-bindgen-rayon](https://github.com/RReverser/wasm-bindgen-rayon): nightly
Rust, `-C target-feature=+atomics,+bulk-memory` and
`-Z build-std=panic_abort,std` (the `threads` cargo feature; see `build.sh`).

## Test

```sh
cd sdk/wasm
pnpm test                                     # verifier fixtures, invalid variants, bundles, key statements
STARKRAFT_WASM_PROVE=preimage pnpm test       # + a preimage proof (1.5–2.5 min on a fast core)
STARKRAFT_WASM_PROVE=all STARKRAFT_CLI=../../target/release/starkraft pnpm test
                                              # + a key proof; both checked by the native CLI too
cargo test --release -p starkraft-wasm        # the same operations on the host, bundles vs the CLI's
```

The WebGPU grinder is checked in a browser: `pnpm serve` (`test/serve.mjs`:
serves `sdk/wasm/` on http://127.0.0.1:8080 with COOP/COEP), then open
`/test/gpu-grind.html` (GPU vs a `crypto.subtle` reference for
several prefixes at 8–16 bits, range edges, the blocking worker path; the
verdict is in `#result`).

## API

```js
import init, * as starkraft from './pkg/web/starkraft_wasm.js';   // Node: require('./pkg/node/starkraft_wasm.js')
await init();

const seed = crypto.getRandomValues(new Uint8Array(32));
const context = new Uint8Array(32);                 // bound into the statement; all zero = unbound
const r = starkraft.proveKey(seed, context);        // { configId: 33, statement, context, proof, bundle, publicKey }
seed.fill(0);
starkraft.verify(r.configId, r.statement, r.context, r.proof);   // true
```

| function | returns |
|---|---|
| `proveKey(seed, context)` | `{ configId, statement, context, proof, bundle, publicKey }`: key proof (config 33) of a 32-byte Ed25519 seed |
| `provePreimage(preimage, context)` | `{ configId, statement, context, proof, bundle, digest }`: preimage proof (config 34); **never pass an Ed25519 seed** (the digest contains the signing key) |
| `verify(configId, statement, context, proof)` | `boolean`, by the native streaming verifier (the on-chain code) |
| `verifyError(...)` | same arguments; `undefined` if valid, else the verifier's error name (`MerkleRootMismatch`, `TrailingData`, `UnsupportedConfig`, ...) |
| `verifyUpstream(...)` | `boolean`, by the unmodified upstream Plonky3 verifier (an independent second check; the prover already runs it) |
| `keyStatement(publicKey)` | the 64-byte key statement `x ‖ y` of a 32-byte public key |
| `statementPublicKey(statement)` | the 32-byte public key of a key statement |
| `publicKeyFromSeed(seed)` | the public key of a seed, without proving |
| `encodeBundle(statement, context, proof)`, `decodeBundle(bytes)` | the CLI's bundle file (`SRKB`, version 3) |
| `keyConfigId()`, `preimageConfigId()` | `33`, `34` |
| `threadsEnabled()`, `initThreadPool(n)` | threaded build only: start `n` workers before proving |
| `setGrinder(fn)` | registers a proof-of-work accelerator for proofs started on the calling thread (`undefined` removes it); see [GPU grinding](#gpu-grinding) |

`proof` is the canonical wire proof (SPEC.md); `bundle` is the file
`starkraft prove`/`prove-key` writes (`starkraft verify --digest <statement hex> --proof proof.bin`).
Functions throw an `Error` on malformed arguments (wrong lengths); `verify`
returns `false` for any invalid proof.

### Secrets

* Seeds and preimages are copied into wasm memory, used, and wiped there
  (the prover wipes its secret-derived trace buffers as on the host). They are
  never logged or returned; error messages give lengths only.
* **JavaScript copies are yours to wipe**: `seed.fill(0)` after proving.
  Strings cannot be wiped; keep secrets in `Uint8Array`s.
* Proving draws fresh randomness from `crypto.getRandomValues` (getrandom's
  `wasm_js` backend); there is no seeded mode in this package.
* Prove key proofs of real keys only on a machine and page you trust. Do not
  build pages that ask users to paste wallet seeds.

### Threads

`pkg/web-threads` needs `SharedArrayBuffer`, i.e. a cross-origin isolated
page:

```
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Embedder-Policy: require-corp
```

Call `await initThreadPool(navigator.hardwareConcurrency)` once after `init()`,
and prove in a Web Worker (the calling thread blocks while the pool works;
browsers do not allow blocking the main thread). Check `crossOriginIsolated`
and fall back to `pkg/web` without it. Node uses the single-threaded package.

### GPU grinding

Proof-of-work grinding dominates CPU proving time. `gpu-grind.mjs` moves it
to the GPU with WebGPU: a GPU worker (`gpu-grind-worker.mjs`) owns the
`GPUDevice` and runs a WGSL SHA-256 kernel over nonce ranges of 2^26, in
order, keeping the smallest hit of the first range that has one (so proofs
are the ones the CPU search would produce). In the proving worker:

```js
import { startGpuGrinder } from './gpu-grind.mjs';
const gpu = await startGpuGrinder();   // null without WebGPU, cross-origin isolation, or a fast enough GPU
if (gpu) starkraft.setGrinder(gpu.grind);
```

`gpu.grind` is synchronous: it hands the request to the GPU worker through a
`SharedArrayBuffer` and blocks in `Atomics.wait`, so it needs a cross-origin
isolated page and must run in a worker. The prover does not trust it: every
witness is re-checked on the CPU, and a wrong answer, an error or a timeout
falls back to the CPU search. A "no witness among the 2^31 nonces" answer is
believed (the prover restarts with fresh randomness, which is safe either
way); after 8 in a row it stops asking. Proofs of work under 24 bits stay on
the CPU, which finds them faster than a GPU round trip. Native builds have no
hook (`stark-prover`'s `external-grinder` feature is enabled by this crate only).

### Memory and time

Plan for up to ~1 GB of memory for a key proof (0.42 GB measured in wasm32;
the 64-bit native prover peaks near 0.8 GB) and 0.2 GB for a preimage proof
(wasm memory never shrinks: reuse the worker or terminate it after proving).
Proving time is mostly proof-of-work grinding (SHA-256), roughly linear in the
number of threads:

| measured on a 16-core Apple M-series laptop | key proof (~109 KB) | preimage proof (~58 KB) |
|---|---:|---:|
| `pkg/node`, Node 26, single-threaded | 278–284 s (peak RSS 0.42 GB) | 85–143 s (0.17 GB) |
| `pkg/web-threads`, headless Chrome, 16 threads | 15.8 s | 16.0 s |
| `pkg/web-threads` + WebGPU grinding (`gpu-grind.mjs`, ~2–2.5 G SHA-256/s) | 7.8–11.1 s | 9.4–9.8 s |
| native CLI, all cores (README) | ~5–15 s | ~7–15 s |

Grinding time varies from proof to proof (two runs each, one run for the
browser). Verification takes a few milliseconds (1–6 ms for both configurations, either build).

## Devnet transactions

`crates/wasm/src/devnet.rs` exposes, as `DevnetSession`, the transactions
`starkraft submit --buffered`, `register`, `consume` and `close` send, built
with `stark-solver`'s own builders and chunk plan so they match the CLI's byte
for byte. A session holds a temporary fee payer generated in wasm from
`crypto.getRandomValues`; it pays for everything, is the verification
session's authority, and its key stays in wasm memory (wiped on drop) unless
the caller exports it with `exportSeeds()` to resume after a reload. `devnetInfo()` returns the devnet deployment's ids and genesis hash,
`migrationContext(...)` the registry binding of a PQC key, and
`fundingTransaction(...)` an unsigned transfer for a wallet to sign. The RPC
(blockhashes, sending, confirmation, resumption) is the caller's.
