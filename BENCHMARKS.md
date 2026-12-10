# Benchmarks

All on-chain numbers are measured by executing the real sBPF program
(`target/deploy/starkraft_verifier.so`) in Mollusk 0.17.1 (Agave 4.x runtime),
built with `cargo-build-sbf` 4.5.0 / platform-tools v1.57, and on a local
validator (Agave 4.4.1). Host timings are on the development machine (Apple
silicon, release build). Proof sizes vary by about ±1 KB between proofs
(distinct query positions share different numbers of Merkle siblings).

Configurations (`SPEC.md` §2.1): config 33 (key proofs, 463 columns × 2048
rows; blowup 256, 19 queries, arity 32, grinding 28-bit batch / 18-bit
folding / 29-bit query) and config 34 (preimage proofs, 192 columns × 512
rows; blowup 1024, 15 queries, arity 8, 30 / 21 / 29 bits), both with one
FRI folding layer: ≥ 100 bits of proven soundness each, under Plonky3's
analysis and under the BCHKS25 curve bound (SECURITY.md §2).

Reproduce:

```sh
cargo-build-sbf --manifest-path program/Cargo.toml
CHUNK=3840 cargo test --release -p starkraft-verifier --test report -- --ignored --nocapture --test-threads 1   # §1 streaming
cargo test --release -p starkraft-verifier --test buffered -- --nocapture                            # §1 buffered
cargo-build-sbf --manifest-path program/Cargo.toml --features cu-profile --sbf-out-dir target/deploy-profile
cargo test --release -p starkraft-verifier --features cu-profile --test bench -- --nocapture --test-threads 1   # §3
starkraft inspect --proof <bundle>                                                                   # §4
cargo test --release -p stark-prover --test multiproof -- --nocapture                                # §5
cargo test --release -p stark-prover --test security -- --nocapture                                  # SECURITY.md §2
./scripts/e2e-localnet.sh                                                                            # local validator
```

## 1. Results

| | config 33 (key) | config 34 (preimage) |
|---|---:|---:|
| proof | 103.7–106.0 KB | 57.1–58.8 KB |
| prove (streaming prover, incl. the upstream Plonky3 check) | ~5–14 s, 0.7–0.85 GB peak | ~7–14 s, ~0.14 GB |
| host verification (native verifier) | ~0.9 ms | ~0.65 ms |
| transactions, streaming, v1 (incl. session creation) | ~29 | ~16 |
| transactions, buffered, v1 | ~32 (four `VerifyBuffered`) | ~18 (two) |
| transactions, streaming, legacy 1,232 B | ~109 | ~62 |
| total verification CU | ~2.57M | ~1.29M |
| max CU per transaction, streaming | ~792k | ~256k |
| max CU per transaction, buffered | ~797k | ~757k |
| session rent, streaming / buffered (refundable) | 0.125 / ~0.87 SOL | 0.125 / ~0.53 SOL |
| `Initialize` / `Finalize` | ~6.5k / ~0.4k CU | ~0.8k / ~0.4k CU |
| registry `Register` | ~5.7k CU | — |

Proving time is dominated by grinding (`2^28 + 2^29` SHA-256 evaluations
for config 33, `2^30 + 2^29` for config 34, plus `2^18` / `2^21` before the
fold) and varies with the witnesses found and with restarts when a search
has no witness below `p` (~2.4 % of key proofs, ~17 % of preimage proofs);
the ranges above were measured on a machine under heavy concurrent load.

* **Streaming** (`starkraft submit`, `program/tests/report.rs`): v1
  transactions carry 3,840 proof bytes, legacy ones 980 (the largest payload
  whose signed transaction with a compute-budget instruction fits in 1,232
  bytes). The heaviest transaction is the one that completes the
  out-of-domain block (constraint folding at ζ); the ζ-only part of the AIR
  check (selectors, periodic columns, quotient weights) runs one step
  earlier, when ζ is sampled.
* **Buffered** (`starkraft submit --buffered`, `program/tests/buffered.rs`):
  `InitializeBuffered` commits to a table of chunk hashes; the chunks are
  written with `Write` in any order (~2.4k CU per 3,872-byte write, so all
  of them can be sent at once) and
  verified by resumable `VerifyBuffered` calls, cut at the out-of-domain
  block and, for key proofs, once more halfway through the queries
  (`VerifierConfig::buffered_cuts`, `query_split_offset`); the last call
  also finalizes.
* **Interruption:** the local-validator run (`scripts/e2e-localnet.sh`)
  stops a submission after 3 transactions, resumes it, and verifies the
  session; resuming skips chunks already applied.

## 2. Sizes common to every configuration

| metric | value |
|---|---|
| Persistent verifier state (`VerifierState`) | 15,652 bytes |
| Temporary item buffer | 2,056 bytes |
| Session account (header + state + buffer) | 17,836 bytes (buffered sessions: + proof length + 32 bytes per chunk; rent `(bytes + 128) × 6,960` lamports, 0.1250 SOL, refunded on `Close`) |
| Peak heap usage | 0 (no allocation in the verifier or program) |

The fixed-size bounds (`MAX_WIDTH` 463, `MAX_QUERIES` 19, tree depth 20,
one FRI layer of arity up to 32, ...) are the maxima over the supported
configurations, computed at compile time (`state::max_over_configs!`).
The state's 596 fixed bytes (statement, transcript, challenges, cursors,
tree roots) are followed by a 15,056-byte work area with two
phase-dependent views (`SPEC.md` §9):

| storage | live in phases | bytes |
|---|---|---:|
| out-of-domain head (scratch of the ζ tables at `Roots`) | `Roots`, `Ood` | 14,048 |
| ζ tables (selectors, 52 periodic values, quotient weights) | `Roots` … `Ood` | 1,008 |
| out-of-domain tail (in the item buffer) | `Ood` … `OodPost` | up to 2,052 |
| batching powers (in place over the head) | `OodPost` … `Done` | 8,624 |
| final polynomial, query indices, last FRI row, Merkle stacks | `FinalPoly` … `Done` | 5,836 |
| partial item (item buffer) | all but `Ood` | up to 2,052 |

The out-of-domain block (16,100 bytes for key proofs: claimed values and
the batch PoW witness), which must be held whole for the transcript and the
constraint check, plus the ζ tables bound the size. Overlapping the views
costs ~13k CU per key proof (~9k for one more field inversion in the ζ-table
batch inversion, whose scratch is halved to fit; ~4k for the split
out-of-domain views) and ~4k per preimage proof: ~4k on the heaviest
transaction and ~9k on the one computing the ζ tables. For key proofs that
is the session-creation transaction (`Initialize` and the first chunk, just
over 400k CU), whose limit is 600k (`CREATE_CU_LIMIT`).

What was evaluated and not built:

* **Recomputing the batching powers per query** instead of storing them:
  the work area is bound by the out-of-domain block, not by the powers
  (they reuse its storage), so this would save nothing and cost ~600
  extension multiplications per query.
* **Storing the final polynomial's values at the query points** instead of
  its 128 coefficients (−1.7 KB of `QueryArea`): the query-phase view is
  already 1.2 KB smaller than the out-of-domain view, so no saving.
* **Computing the ζ tables in the constraint-folding transaction** (−1,008
  bytes): that transaction would grow from ~792k to ~1.2M CU.
* **Moving the item buffer into the work area** (−2 KB): items are processed
  while the state is mutably borrowed, so this needs a copy of up to 2 KB
  on the 4 KB sBPF stack frame or a restructuring of every step function;
  instead the item buffer holds the out-of-domain tail, which gains the
  same 2 KB.

## 3. Where the compute goes

Per-category CU from the `cu-profile` build, streaming at 980 bytes (each
region's two `sol_remaining_compute_units` syscalls are subtracted, so the
categories sum to slightly less than the unprofiled total).

| category | config 33 | config 34 |
|---|---:|---:|
| instruction/account overhead | 108,123 | 60,196 |
| Fiat–Shamir (incl. hashing the out-of-domain block, grinding checks) | 418,532 | 277,614 |
| Merkle leaf hashing | 35,378 | 16,920 |
| Merkle internal-node hashing | 260,788 | 219,833 |
| AIR at ζ: selectors, periodic columns, quotient weights | 383,625 | 249,117 |
| AIR at ζ: constraint folding | 740,794 | 215,432 |
| PCS opening checks (row dot products, OOD sums, batching powers) | 490,895 | 242,755 |
| FRI folding + final polynomial | 158,312 | 30,442 |
| FRI row decoding | 97,831 | 19,635 |
| field decoding / canonical checks, lookahead, input copying | 50,893 | 26,474 |

For key proofs the constraint folding (1,157 constraints, the Ed25519
scalar multiplication's 32 limb equations through an `O(n)` folded
convolution) dominates; the periodic columns are evaluated from the AIR's
own description rather than from 2048-coefficient tables. For preimage
proofs the periodic columns (15 × 512 monomial coefficients) and the
constraint folding cost about the same.

## 4. Proof composition

`starkraft inspect` on a key proof (104,440 bytes) and a preimage proof
(57,124 bytes):

| component | config 33 | config 34 |
|---|---:|---:|
| header + commitments (4 roots + grinding witnesses) | 140 | 140 |
| out-of-domain openings (+ batch PoW witness) | 16,100 | 7,428 |
| final polynomial (128 coefficients + PoW witness) | 2,052 | 2,052 |
| query leaves: trace | 35,796 | 12,000 |
| query leaves: quotient chunks | 7,296 | 5,760 |
| query leaves: randomization polynomial | 912 | 720 |
| Merkle siblings: trace, quotient and randomization trees | 26,592 | 21,408 |
| Merkle siblings: FRI tree | 5,824 | 5,696 |
| FRI rows (sibling values + salt) | 9,728 | 1,920 |

At 463 columns the trace dominates key proofs: each column costs ~108 bytes
(19 queries × 4 B of leaves + 2 opening points × 16 B), ~50 KB in total.
Two choices keep it narrow: the scalar multiplication runs in five
registers (a multiplication may overwrite one of its operands), and the
digest limbs the SHA rows end with are read as packings of the hand-off
row's digest bits rather than stored, which frees that row for the bits.
Every field element is canonical Montgomery form on the wire, so leaves are
hashed directly from instruction data.

What was evaluated and not built:

* **Halving the key trace's width** (~250 columns over 4096 rows) would save
  ~27 KB but needs a new scalar-multiplication layout and a fresh soundness
  review; a key proof under 64 KB is out of reach without it at 100 proven
  bits.
* **31-bit packing of field elements** would save ~2.4 KB (field elements
  are ~76 KB of a key proof); not done.
* **One salt per quotient leaf** instead of one per chunk (~1.8 KB) would
  diverge from Plonky3's hiding MMCS; not done.
* **Other blowups.** Higher blowups need fewer queries but cannot reach 100
  proven bits under the BCHKS25 bound with ≤ 30 bits of batch grinding
  (key layout above 2^8, preimage layout above 2^10); lower ones need more
  queries and give larger proofs (preimage at blowup 512: 17 queries,
  ~62 KB). See SECURITY.md §2.

## 5. Merkle commitments

Streaming multiproofs (implemented) versus independent authentication
paths, same preimage proof (`multiproof.rs`): 903 siblings (28.9 KB)
instead of 1,185 (37.9 KB), a 58.9 KB proof instead of 67.9 KB.

The multiproof is optimal (exactly Plonky3's pruned sibling set), so caps or
deduplication cannot remove further siblings. Arity-4 Merkle trees would cut
node hashes by ~35 % but send 3 siblings per level instead of 2 per two
levels (+50 % sibling bytes); since bandwidth drives the transaction count,
binary trees are kept. The randomization polynomial has its own tree, as in
upstream Plonky3 (sharing the quotient tree would save one authentication
path per query, ~8 KB for key proofs, at the cost of patching Plonky3).

## 6. Inversions

The verifier performs one extension inversion per distinct query (the two
DEEP denominators share one inversion) and two for the AIR selectors; FRI
folding uses no inversion (`s^{-1}` tracked by squaring, inverse generator
table). Solver-supplied inverses would save ~27k CU at 19 × 16 bytes on the
wire; not worth it.

## 7. Base fields

BabyBear is used throughout. KoalaBear has the same size and an identical
cost model (its smaller extension non-residue is irrelevant on sBPF where
multiplications cost 1 CU); it offers no measurable gain. Mersenne31 needs
Circle STARKs (no reviewed hiding construction in Plonky3 0.8.0). On sBPF
every instruction costs 1 CU, so `(a·b) mod p` with native `mod64` (2
instructions) beats Montgomery reduction; the verifier computes in canonical
form.

## 8. Parallel verification

Not implemented. After the final polynomial, all challenges and query
indices are fixed; query batches could be verified in separate accounts that
copy the immutable context. Total CU and transaction count would not
decrease, only latency.
