# Security

**This implementation is experimental and has not been externally audited
(internal review: §10). Do not use it to protect value.**

## 1. Trust model

* The **prover** knows the preimage (config 34) or the keypair seed
  (config 33) and is adversarial towards soundness.
* The **solver** (anyone who submits a proof bundle) is untrusted; it never
  needs the preimage or the seed. It can only choose bytes to submit; every
  byte is either verified or rejected.
* The **verifier** (native library or Solana program) trusts only: the
  configuration compiled into it, the SHA-256 syscall, the Solana runtime
  (account ownership, signatures, atomic rollback), and its own program-owned
  session account.
* Nothing derived off-chain is trusted: challenges, query positions,
  inverses, Merkle paths and the continuation state are all computed or
  checked by the verifier. No caller-supplied continuation state exists.

The verifier enforces: public-statement binding (digest or public key, and
context, via the transcript and AIR), statement validity (for key proofs,
`x_P` and `y_P` canonical and on the curve, checked at `Initialize`),
canonical serialization (every field word `< p`, fixed item sizes, no
length fields, no trailing data), a fixed set of configurations (33 and 34;
`config_id` checked in session and wire header), Plonky3's challenge
derivation order, commitment ordering, complete AIR evaluation, complete PCS
and FRI checks for every distinct query, exact Merkle depth and positions,
session isolation (program-owned accounts, authority signatures, canonical
offsets, expiration), single-use receipts (`Consume`), and bounded resources
(fixed-size state, ≤ 2,800-byte stack frames, no heap, bounded work per
instruction).

## 2. Soundness

Soundness is that of Plonky3's uni-STARK with `HidingFriPcs` for the AIRs in
`crates/sha512-air`, under the parameters of `SPEC.md` §2.1.
Levels below are computed with Plonky3 0.8.0's own analysis
(`p3_uni_stark::security`, see `crates/prover/src/security.rs` and the test
`security.rs`), which accounts for the extension-field size, the
number of constraints, the quotient degree, the number of batched columns,
the DEEP/OOD terms and grinding, with 128-bit SHA-256 collision resistance.
The extension field has `p^4 ≈ 2^123.63` elements; the analysis is run
with 123 bits (rounded down), so every field-limited term is understated by
~0.6 bits.

| config | **proven LDR** | proven UDR | conjectured¹ | legacy² |
|---|---:|---:|---:|---:|
| 33: key proof (2048 × 499, 1,205 constraints, degree 4) | **100** | 47 | 107 | 107 |
| 34: preimage (512 × 192, six-row narrow layout) | **101** | 43 | 109 | 109 |

Both: one FRI folding layer, final polynomial of length 128, 29-bit query
grinding, four random codewords (hiding). Config 33: blowup 256, 19
queries, arity 32, 28-bit grinding before the PCS batching challenge,
18-bit grinding before the folding challenge. Config 34: blowup 1024, 15
queries, arity 8, 30-bit and 21-bit.

¹ Random-words conjecture (ePrint 2025/2010 §1.5) as implemented by Plonky3.
² The classic "queries × log2(blowup) + grinding" conjecture.

**Documented target: 100 bits of proven soundness, under either of two
proximity-gap theorems.** The proven level is the list-decoding regime
(Johnson bound) of Plonky3's analysis: round-by-round soundness against any
prover, without a proximity-gap conjecture, in the random-oracle model.
Every term (bits; Plonky3 picks the multiplicity `m = 3` for config 33 and
`m = 5` for config 34):

| term | config 33 | config 34 |
|---|---:|---:|
| AIR composition (constraint folding over the list) | 107.0 | 107.4 |
| DEEP-ALI (out-of-domain point) | 102.0 | 102.4 |
| FRI (commit phase and queries with 29-bit grinding) | 100.8 | 101.9 |
| PCS batching (28- / 30-bit grinding) | 106.1 | 105.4 |
| Merkle commitments (SHA-256 collisions) | 128 | 128 |

`crates/prover/tests/security.rs` asserts ≥ 100 proven bits for every
configuration, and `cargo run --release -p stark-prover --example proven 33`
prints the breakdown.

**Which theorem the 100 bits rest on.** Plonky3's batching and folding terms
use its exceptional-set bound for lines up to the Johnson radius from
Dao–Kominers–Thaler, ePrint 2026/2056 (Theorem 5.12, Appendix B; a 2026
preprint), extended in `p3-security` to powers batching (curves of degree
`N − 1`) by its own argument. An independent re-derivation
(`crates/prover/tests/security_independent.rs`: same round structure,
written from the papers, then compared term by term) reproduces every
production term with that bound (config 33: 100.78 bits; config 34: 101.95
at `m = 5`; queries binding in both; DEEP is ~0.85 bits more conservative
in production). The parameters are chosen so that the same 100 bits also
hold with the best bound stated for curves in an earlier, published paper,
BCHKS25 (ePrint 2025/2055, Theorem 4.2:
`(2(m+½)^5 + 3(m+½)γρ)/(3ρ^{3/2})·n + (m+½)/√ρ` exceptional points per
unit of curve degree),
at `m = 3` (bits, `log2 |EF|` rounded down to 123):

| round (BCHKS25, `m = 3`) | config 33 | config 34 |
|---|---:|---:|
| ALI (constraint folding) | 106.96 | 108.10 |
| DEEP (out-of-domain point) | 102.87 | 103.87 |
| PCS batching | **100.47** | 100.69 |
| FRI fold | 100.58 | 100.72 |
| queries | 100.78 | **100.67** |
| Merkle (SHA-256 collisions) | 128 | 128 |

`bchks25_levels_reach_100` asserts every round ≥ 100 and pins these
values. With BCIKS20 (Theorem 6.2, `n²`) the batching round gives ~78
bits. The 100-bit level therefore does not depend on the 2026 preprint or
on its curve extension; it does depend on BCHKS25 Theorem 4.2 (not
independently reviewed here).

**Out-of-domain quotient recomposition.** For a fixed committed trace and
folding challenge, let `h` be the trace height and `c = 8` the number of
quotient chunks. The verifier combines the chunks with the vanishing-polynomial
weights of their disjoint cosets. With chunk polynomials of degree at most `2h`,
this map reaches every polynomial of degree at most `(c+1)h`. Consequently, for
any set of at most `(c+1)h + 1` points outside the trace domain, chunks can be
chosen to satisfy the out-of-domain identity at every point in that set. If the
folded constraint numerator is nonzero at `v >= 1` trace-domain points, its
difference from `Z_H` times the recomposed quotient is a nonzero polynomial of
degree at most `(c+2)h`. The identity then holds at no more than `(c+1)h + v`
points outside the trace domain. An identically zero difference has no such root
bound. These are algebraic per-codeword counts. The lower count is 18,433 for config 33 and 4,609 for
config 34. This observation does not establish a whole-protocol security level
or a quantum security claim.

* **The extension field and the blowup set the ceiling.** With the quartic
  extension of BabyBear (|F| ≈ 2^123.6), the batching term under BCHKS25
  grows as `M · n / ρ^{3/2}` (`M = N − 1` for `N` batched columns: 1,077
  for config 33, 463 for 34): at blowup 2048 it stays
  below 100 bits even with 30 bits of grinding. The key layout reaches 100
  only at blowup ≤ 256 (28-bit batch grinding), the preimage layout at
  ≤ 1024 (30 bits). Lower blowups need more queries (1 − γ = √ρ·(1 +
  1/(2m)) per query): among the candidates that reach 100 bits with ≤ 30
  bits of grinding the chosen ones give the smallest proofs (for the
  preimage layout, blowup 512 with 17 queries measured ~62 KB against
  ~58 KB). Higher levels need a larger extension (degree 5 or 8), which is
  not implemented.
* **The cost of proven security** is the query count: 19 / 15 queries,
  where a configuration targeting only conjectured soundness would need
  about 7, and key proofs of ~109 KB instead of ~54 KB.
* Grinding costs the prover `2^bits` SHA-256 evaluations and the verifier
  one hash. Witnesses are field elements (< 2^31), so a `b`-bit search
  fails with probability `exp(−p/2^b)`: ~5.5·10^-4 at 28 bits, ~2.4 % at 29,
  ~15 % at 30 (no grinding site uses more than 30 bits); the streaming
  prover (and the Plonky3 reference path, `stark_prover::prove`) then starts
  over with fresh randomness (a fresh transcript), which leaks nothing.
* Arity folding is covered by the same checks as everything else (both
  verifiers on every test proof, mutation and fuzz tests);
  `every_byte_flip_rejected` flips one bit in every byte of a preimage proof
  and checks each is rejected.
* The key AIR has its own mutation tests (`crates/sha512-air/src/tests.rs`:
  random and structured mutations of a valid trace and a different key's
  coordinates are rejected), and every key proof in the test suite is
  checked by both verifiers.

### 2.0 Machine-checked circuit analysis

The circuit is the part a STARK cannot protect: a missing constraint makes a
forged witness acceptable to the prover, both verifiers and every test. Five
analyses in `crates/sha512-air/src/analysis` evaluate the constraint code
itself (`Sha512Air::eval`, the code the prover and both verifiers run) with
purpose-built constraint builders, and run with `cargo test -p sha512-air`:

* **Free-cell inventory** (`free_cells`): for honest key and preimage
  traces, every cell is checked for whether any constraint reads it (sparse
  gradients at the witness, then an exact re-check by changing the cell).
  Every free cell must fall in a reviewed class: SHA temporaries on rows of
  a round that do not use them, scalar-multiplication columns in the SHA
  rows, columns past the digest bits on the hand-off row, and one-hots on
  the last trace row (gated off). No cell of the scalar multiplication
  proper is free; a new free cell elsewhere fails the test.
* **Integer bounds** (`bounds`): interval arithmetic over every limb
  equation of the 16 multiplications, with the ranges the AIR enforces
  (digits `[0, 3]`, register limbs `[0, 255]`, public bytes, one table
  byte): the largest is `0.533 p`, so each limb equation holds over the
  integers. The digit ranges it assumes are certified: on both rows of every
  multiplication, each digit cell has a univariate constraint with all its
  roots in `[0, 3]`.
* **Multiplication relation** (`mul_proof`): for each multiplication, the
  32 limb equations, as exact integer polynomials from the constraint code,
  satisfy `Σ_k 2^{8k} E_k ≡ A·B − D − C (mod 2q)` coefficient by coefficient,
  with `A, B, D, C` defined from the cells by the specification. Hence every
  multiplication computes `c ≡ a·b − d (mod q)`. Deliberate wiring errors
  (negated `d`, `c` from the wrong row, missing table term) are detected.
* **Scalar bits** (`lanes_smt`, Z3): over every row from the digest hand-off
  to the end of the scalar multiplication, the lane constraints (copies
  substituted, lane registers eliminated exactly by Gaussian elimination
  over `F_p`) admit no two solutions with the same digest bits that
  consume different bits in any of the 42 iterations, for each of the six
  lanes. With the end-of-lane constraint removed, Z3 finds such a pair.
* **Row-level uniqueness** (`unique`, both configurations): every cell
  outside a reviewed set is a function of the witness inputs, proven row by
  row over the whole trace. The inputs are the four message words where
  they enter the message ring and, in key proofs, the `c` digits of each
  multiplication: the choice between the (at most two) representatives of
  `a·b − d (mod 2q)` below `2^256`, which `mul_proof` shows have the same
  value mod `q`. In preimage proofs the digest limbs are unknowns too (with
  the byte ranges the verifier builds them from), so they must come out
  determined: the digest is bound to the preimage. For each window, the
  constraints that are affine in the undetermined cells with constant
  coefficients, plus univariate range checks, give a linear system in the
  differences `Δ` of two accepting traces that agree on the determined
  cells; it is solved exactly (unit equations, copies, Gaussian elimination
  over `F_p` of unbounded cells, dominant terms of range-checked
  decompositions, Z3 for what remains; a sum of digits that must vanish
  fixes them all), and every cell forced to `Δ = 0` becomes determined.
  Scopes follow the dependencies: 19 rows per SHA round (a scheduled word
  is range-checked 11 rows after it is written), the lanes over all their
  rows (a bit is fixed by the lane's exhaustion 21 iterations later), 4
  rows per multiplication. The SHA rounds (message input, padding,
  schedule, round sums), the feed-forward and digest, the hand-off, the
  lanes, the one-hots, every register, carry and the final checks are
  determined; the undetermined cells are unused carries and temporaries,
  ring slots before the first message word, rows after the digest or the
  last iteration, registers before their first write and the context limbs.
* **Mutation self-test** (`mutations`): the analyses catch a weakened
  circuit. Each of the 273 (preimage) and 1,205 (key) constraints is
  removed in turn, and each row-type selector that gates (rather than
  multiplexes) constraints is switched off on one representative row; at
  least one analysis must detect every mutation. All are detected except
  five key-layout constraints, which are redundant: the booleanity of the
  top bit of the round-sum carries is implied there by the digit check on
  every row (`x + 2^22 (c_0 + 2c_1 + 4c_2)` with `c_2 ∈ [0, 3]` still has
  one solution), and with each removed the uniqueness analysis still
  determines every cell. CI runs every preimage mutation and three
  constraints of each key family; the nightly workflow runs every key
  mutation with the lane query on each.

| mutation family (preimage and key) | free | bounds | mul | lanes | unique |
|---|:-:|:-:|:-:|:-:|:-:|
| SHA bit / carry booleanity, packing | (✓) | | | | ✓ |
| SHA `Q`, `T`, round sums, schedule, padding, IV, feed-forward | | | | | ✓ |
| SHA copies and shifts (state, message ring, `Q/T`) | (✓) | | | | ✓ |
| key hand-off: digest bits and limbs | | | | (✓) | ✓ |
| key hand-off: lanes, copied to row 512 | (✓) | | | ✓ | ✓ |
| EC digit range | (✓) | ✓ | | | ✓ |
| EC scalar bits, lanes | (✓) | | | ✓ | ✓ |
| EC one-hots | (✓) | | | | ✓ |
| EC registers, initial identity, public-key check | (✓) | | | | ✓ |
| EC multiplication limb equations | | | ✓ | | |
| selectors (SHA rows, hand-off, iteration, markers) | (✓) | | | (✓) | ✓ |

(✓): some of the family (✓ under `unique` excludes the five redundant
constraints). The tests print the table per family.

The comb-table entries and the point formulas are checked against RFC 8032
and curve25519-dalek on many seeds; that the AIR computes SHA-512 (rather
than another function) by the trace tests against `sha2`.

### 2.1 Specific soundness arguments

* **Integer arithmetic in a 31-bit field**: every limb equation's integer
  range is below `2^25 ≪ p`, carries are bit-decomposed with explicit
  widths, outputs are range-checked by bit decompositions, so field
  equalities are integer equalities (`SPEC.md` §3).
* **Key proofs: field arithmetic over `F_q`** (`SPEC.md` §3.3). Every
  digit column is in `{0, 1, 2, 3}` (degree-4 check on every row), so
  limbs (`< 256`) and carries (`[−2^21, 2^21)`) are range-checked by
  construction. Input limbs are at most 510 in absolute value, so every
  limb equation is below `0.533 p` in absolute value (`analysis::bounds`)
  and holds over the integers; telescoping the cyclic carry chain gives
  `a·b − d − c = 2q·carry_31`, i.e. `c ≡ a·b − d (mod 2q)`. Registers are
  non-canonical (`< 2^256`), which congruences mod `2q` (hence mod `q`)
  tolerate; only the public coordinates must be canonical, and `Initialize`
  enforces that.
* **Key proofs: scalar.** The lanes are linear packings of boolean
  digest bits (bit 251 a constant), and each lane half is consumed by
  `CUR' = 2CUR − 2^21·b` with `CUR = 0` required after 21 steps; `2^21` is
  invertible and all values are `< p`, so the consumed bits are exactly the
  clamped scalar's bits. One-hot columns are products of these bits, so
  each addition uses exactly one of the 64 constant table entries.
* **Key proofs: curve arithmetic.** Doubling (`dbl-2008-hwcd`) and mixed
  addition (`add-2008-hwcd-3`) are complete on edwards25519 (`a = −1`,
  `d` non-square), so `Z ≠ 0` throughout and the final checks
  `2(x_P Z − X) ≡ 0`, `2(y_P Z − Y) ≡ 0` (all digits of `c` zero) mean
  that the accumulator is the public point. The accumulator starts at the
  identity, and the result is `Σ_j 2^(41−j) T[d_j] = a·B`.
* **Key proofs: SHA-512 hand-off.** The 256 digest bits on row 480 are
  constrained to equal the feed-forward output of words 0..4 of the same
  SHA-512 rows that compute the hash of the private seed (padding, IV and
  constants fixed as in the preimage layout). Words 4..7 are not
  constrained, which does not weaken the relation (the public key depends only on `h[0..32]`).
* **Padding, IV, round constants, feed-forward, digest** are fixed by
  constraints and periodic columns evaluated by the verifier, not by the
  honest prover. Mutation tests flip every class of cell and check that a
  constraint fails (`crates/sha512-air/src/tests.rs`).
* **Verifier equivalence**: the custom verifier replays the transcript of
  unmodified Plonky3 0.8.0 byte for byte (constant seeds extracted from
  Plonky3's own APIs), and its AIR folding uses the same constraint code as
  the prover. The wire format converts both ways to Plonky3 proof objects
  (`encode.rs`, `decode.rs`), so the upstream verifier checks the same
  proofs: every proof the prover returns has passed both verifiers, and
  `tests/differential.rs` checks that both give the same verdict on wire bit
  flips, field-level mutations of every part of a proof object, and proofs
  of corrupted witnesses produced by Plonky3's prover with its constraint
  check skipped (each verdict also equals the AIR checker's). Mutation,
  truncation, reordering, duplication, non-canonical and random-stream
  tests check that no modified proof verifies.

## 3. Zero knowledge

Mandatory and provided by Plonky3's hiding configuration:

* `HidingFriPcs` with 4 random codewords appended to every committed matrix
  (so the batched FRI polynomial and all its openings are masked), the
  randomized (doubled) trace domain, a random polynomial in its own salted
  tree, and
  quotient chunk randomization (`get_quotient_ldes` masks chunks with
  correlated randomness so their sum is unchanged).
* `MerkleTreeHidingMmcs` salts every leaf with 4 random field elements
  (124 bits), so unopened leaves reveal nothing through their hashes.
* Prover randomness comes from the OS for every proof; fixed seeds are used
  only in tests and benchmarks (`rng_seed: Some(_)`).
* Nothing private reaches Solana: the bundle contains the statement and the
  proof only; the program stores the statement and verifier state only; no
  logs are emitted. The CLI reads the preimage from a file and never prints
  it.
* Key proofs: the witness is the seed; the digest `h = SHA-512(seed)`, the
  clamped scalar `a`, the lanes, the comb's intermediate points and the
  nonce prefix `h[32..64]` live only in the (masked) trace. The statement
  is the public key alone. `starkraft prove-key` reads the seed from the
  keypair file, zeroes its copy after proving and prints only the public
  key.

The opened out-of-domain values and query rows are masked evaluations; the
zero-knowledge argument is Plonky3's for this configuration (hiding budget
checks are enforced by Plonky3 at proving time). The test
`zero_knowledge_proofs_differ` proves the same witness twice and checks both
proofs verify and differ (including the trace commitment); this is a
functional check, not a proof of zero knowledge.

### 3.1 Streaming prover randomness

The streaming prover (`stark_prover::stream`, used by the CLI) draws the trace
masks, random codewords, quotient masks and randomization polynomial exactly
as Plonky3's hiding PCS does, from OS-seeded `StdRng`s. Merkle leaf salts of
the input trees are derived per row as
`SHA-256(key ‖ tree ‖ matrix ‖ row ‖ ctr)` (31-bit words, rejection-sampled to
`[0, p)`) with a fresh 256-bit key from the same RNG, so they are uniform and
secret under the usual PRF assumption on SHA-256 with a secret key prefix,
which is what hiding needs. FRI-layer salts come from the RNG directly. With
Plonky3's own salt stream the prover reproduces the Plonky3 path byte for
byte, which tests check for both layouts.

## 4. Statements, receipts and replay

* Proving knowledge of a SHA-512 preimage is **not** an authorization. A
  valid proof can be copied and resubmitted by anyone.
* Bind applications through the 32-byte `context`: e.g.
  `context = SHA256(program_id ‖ action ‖ recipient ‖ nonce ‖ expiration)`.
  The context enters the transcript, so the proof is valid only for it.
* The 32-byte context is a public value bound only through
  Fiat–Shamir (no AIR constraint reads it); producing a proof for another
  context requires proving again, i.e. the witness.
* A session in status `verified` is the receipt: consumers must check the
  account owner (this program), the magic, the status, `config_id` (34 for
  preimage proofs, 33 for key proofs) and
  the statement (`digest` and `context` in the verifier state, or the
  `receipt` hash). For key proofs `digest` is `x_P ‖ y_P`; compare it with
  the expected key's affine coordinates (or compress it, `y_P` with the
  parity of `x_P` as bit 255, and compare with the 32-byte address).
* A key proof shows that *someone* knew the seed when the proof was made;
  it is not a signature and does not by itself authorize anything. Bind it
  to a destination or action through the context (as above), exactly as
  for preimage proofs; without a context, a proof observed once can be
  resubmitted forever.
* `Consume` marks a receipt used once (requires the session authority and
  the expected context). Applications must still enforce their own replay
  rules (e.g. a nonce inside the context) and should accept only receipts
  they consume atomically.
* Sessions expire; after expiration nobody can stream into them and anyone
  can close them (lamports always go to the authority).

## 5. Key proofs versus revealing the digest

Preimage proofs (config 34) must not be used to prove ownership of an
Ed25519 / Solana key by taking the seed as the preimage: the statement would publish
`h = SHA-512(seed)`, whose first half (clamped) is the signing scalar and
whose second half is the nonce prefix, so anyone could sign for the key.
Key proofs (config 33) never expose `h`: the digest is a private part of the witness,
and the AIR derives the public key from it in-circuit.

Keys whose secret scalar was not derived from a 32-byte seed (RFC 8032)
cannot be proven.

## 6. Quantum security

These properties must be distinguished:

| property | classical | quantum |
|---|---|---|
| SHA-512 preimage resistance over a 256-bit secret | 256 bits | ~128 bits (Grover) |
| Secret entropy | as chosen by the user (32 random bytes: 256 bits) | Grover halves it |
| SHA-256 collision resistance (Merkle binding) | 128 bits | ~85 bits (BHT) |
| Fiat–Shamir with SHA-256 | random-oracle model | QROM analyses of FRI-based SNARKs give weaker bounds than the classical numbers above |
| STARK proximity (FRI) soundness | table in §2 | query-phase soundness is information-theoretic but the Fiat–Shamir compilation is not |
| Knowledge soundness of the whole protocol | 100 bits proven round-by-round (§2), random-oracle model | not established |

The proof system uses no elliptic curves, pairings or trusted setup, and its
primitives are hash-based, but **no claim of post-quantum security is made**
for the complete construction; a proper QROM analysis of the Fiat–Shamir
transform at these parameters is outside this work.

Key proofs are relevant here: a quantum adversary running Shor's algorithm
on an Ed25519 public key recovers the scalar `a` and can then sign, but
not the seed. A key proof states knowledge of a seed whose SHA-512 hashes
(after clamping) to `a`; its soundness rests on the STARK (SHA-256 Merkle
commitments, FRI, Fiat–Shamir) and not on the hardness of discrete
logarithms, and zero knowledge keeps the seed, digest and scalar private.
Knowing `a` does not help to produce one: that would need a seed with
`clamp(SHA-512(seed)[0..32]) = a`, a preimage search over 251 constrained
bits. A key proof is therefore a candidate way to show ownership of an
existing Solana address that does not depend on discrete log, subject to
the caveats in the table above (no QROM analysis; 100-bit proven classical
round-by-round soundness).

## 7. Known limitations

* Not externally audited; the AIR and the verifier replica need independent
  review.
* 100 bits of proven soundness (§2), capped by the quartic extension field;
  128 bits would need a larger extension.
* The streaming prover and the on-chain verifier are this project's own
  code. They are checked against unmodified Plonky3 0.8.0 (byte-identical
  proofs; every returned proof also verified upstream; differential tests),
  not formally verified. The differential test proves key traces with
  Plonky3's reference prover, which needs ~24 GB of RAM.
* The verifier pins Plonky3 0.8.0 semantics; regenerating constants is
  mandatory after any upstream change (a test fails if they drift).
* One SHA-512 block only (exactly 32-byte preimages and seeds).
* Key proofs: the circuit computes with non-canonical field elements
  (`< 2^256`, congruences mod `2q`); only the public coordinates are
  canonical, enforced by `Initialize`/`init` rather than by the AIR. The
  comb table and curve constants are generated (`ec/comb_table.rs`); the
  derived keys are checked against curve25519-dalek for edge and random
  seeds (`statement_is_the_ed25519_public_key`), but the AIR has not been
  independently reviewed.
* Zeroization is best effort: the seed is held in `Zeroizing` buffers and
  the trace buffers are wiped, but copies made by the allocator may remain.
* The session authority can abandon a session; rent is refundable only by
  closing.
* Compute: streaming transactions stay below ~820k of the 1.4M CU limit
  (key proofs: the `zeta`-only part of the AIR check runs when `zeta` is
  sampled, the constraint folding when the out-of-domain block completes).
  Buffered key proofs take four `VerifyBuffered` calls of up to ~820k CU,
  preimage proofs two of up to ~750k CU.

## 8. Migration registry

The registry (`registry/`) accepts `Register(alg, pq_key_hash)` only when the
session account is owned by the verifier program whose id was compiled into
the registry (`STARKRAFT_VERIFIER_ID`, set by `scripts/deploy.sh`), carries
the session magic, is `VERIFIED` or `CONSUMED` with a key configuration
(33), and its context equals
`SHA-256("starkraft/pq-migration/v2" ‖ registry id ‖ compress(x, y) ‖ alg ‖ pq_key_hash)`
with `pq_key_hash = SHA-256("starkraft/pq-key/v1" ‖ alg ‖ raw public key)`.
It then creates the PDA `["pq-migration", old pubkey]` (transfer of any rent
shortfall, then `Allocate` + `Assign` with the PDA signer), which exists at
most once. Consequences:

* **No redirection.** The PQC key hash and algorithm, the old key and the
  registry are all in the proof's context; a copied proof can only register
  the same mapping.
* **No censorship by pre-funding.** Lamports sent to the PDA beforehand do not
  block creation; "registered" means owned by the registry with the magic set.
* **Permissionless.** Any fee payer can register any verified session; the
  session is not consumed.
* **No signature by the old key.** Registration rests on knowledge of the
  seed, which stays hard for a quantum adversary who can compute the Ed25519
  scalar from the public key; it never reveals the seed or the scalar, so it
  is safe to register before or after Ed25519 is broken.
* **First registration is final.** Whoever holds the seed first decides; a
  leaked seed lets a thief pre-empt the owner. The proof shows knowledge of
  the old seed, not control of the PQC key: a wrong key file binds the
  mapping to a key the owner cannot use.
* **Upgrade authorities are trusted.** The verifier's upgrade authority could
  deploy code that marks arbitrary sessions verified; the registry's could
  rewrite entries. Make both programs immutable (`deploy.sh --final`) or put
  them under a multisig with a timelock before anyone relies on entries, and
  publish the deployed binaries' hashes.
* **No enforcement.** Assets under Ed25519 authority are not protected by an
  entry: once Ed25519 is broken, an attacker can still sign. The entry is
  evidence for a later runtime rule (e.g. a feature-gated cutover that
  disables Ed25519 for registered keys and honours the PQC key) or for wallet
  programs that check it.
* **Wallets that cannot export the seed** (hardware wallets) cannot produce
  the proof.
* **Session lifetime.** A verified session must be registered before it
  expires; after expiry anyone may close it (refunding its authority).

## 9. Grief resistance of submission

Proof submission takes several transactions, so a session must not depend on
a signature that an adversary able to forge Ed25519 (e.g. with a quantum
computer) could produce. `Initialize` commits to the proof with a hash chain
over its chunks, `InitializeBuffered` with a table of chunk hashes (SPEC
§10); afterwards `Write`, `Verify`, `VerifyBuffered` and `Finalize` are
permissionless and accept only the committed bytes (streaming: in order), so
a forger can at most submit the honest chunks. `Close` is possible
only after expiry or after consumption, and always refunds the authority, so
it cannot be used to wipe a live session. The session authority signs
nothing during submission; it is the refund address and the party that may
`Consume` (integrations that need grief-free consumption, like the migration
registry, do not use `Consume`: registration is permissionless and
idempotent per key). What remains Ed25519-dependent is fee payment, which any
key can provide; and a verified session should be registered before it
expires, after which anyone may close it.

## 10. Review

Five internal review passes covered the code base (circuit, verifier and
Fiat–Shamir, prover and zero knowledge, on-chain programs and client, proven
security), each with its own differential or adversarial tests. They are not
a substitute for an external audit.

* **Circuit:** an independent big-integer recomputation of all 64 comb-table
  entries and of the comb against RFC 8032; a single-cell mutation sweep over
  boundary rows and a full iteration (the only free cells are never read);
  targeted forgery attempts (uninitialized registers, lane bits, markers).
  Every limb equation's integer bound is a compile-time assertion
  (`ec::LIMB_EQUATION_BOUND`, ≈ 0.65 p; the constraint code reaches 0.533 p).
* **Verifier:** differential tests against Plonky3 itself for the key
  layout's periodic columns (56 columns, 22 points each), FRI folding over
  several arity schedules, and the folding fast paths (`assert_folded_conv`,
  `assert_gated`, `bilinear_local`) against the default constraint semantics
  on random and edge inputs; all exact. Transcript order, canonical decoding,
  Merkle multiproofs, DEEP openings, query handling and resumability checked
  against Plonky3 0.8.
* **Prover:** every Plonky3 hiding mask reproduced (byte-identical proofs for
  both layouts with Plonky3's salt stream); hiding budget checked for
  every config (also enforced in code); PRF salts; 2,034 seeds through the
  key witness generator and constraint checker without a failure.
* **Programs and client:** account validation, status machine, hash chain,
  `Close`, registry CPI and PDA handling, resume and transaction handling.
* **Proven-security pass:** the parameter mapping into Plonky3's analysis
  (batched-column count 1,078 = 2·(499+4) + 8·(4+4) + (4+4), hiding shape,
  degree bits, grinding sites), the `zeta`-table split of the AIR check
  (computed from the sampled `zeta`, never stale across transactions,
  selectors and quotient weights equal to Plonky3's), the buffered cut
  points and the constant-time witness arithmetic (carry bounds, no
  secret-dependent branch or index left in the key witness path).

None of the passes found a way to produce an accepted proof without a valid
witness.
