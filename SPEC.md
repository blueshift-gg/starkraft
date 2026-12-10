# Specification

This document specifies the statements, the proof system, the AIR, the
canonical wire format, the transcript, the streaming verifier and the Solana
program.

**Status: experimental, unaudited.**

## 1. Statement

Two statements, selected by the configuration (§2.1). Both have a 64-byte
public statement field (called `digest` in the session, the bundle and the
`Initialize` instruction) and a 32-byte context.

**Preimage proofs (config 34, layout `Narrow6`):**

```
Public:   digest     [u8; 64]   SHA-512 digest
          context    [u8; 32]   application context (bound, not interpreted)
Private:  preimage   [u8; 32]
Prove:    SHA512(preimage) = digest
```

Public values passed to the AIR, in order: 24 digest limbs (three 22/21/21-bit
little-endian limbs per big-endian 64-bit word), then 16 context limbs
(16-bit little-endian).

**Key proofs (config 33, layout `KeyProof`):**

```
Public:   x_P ‖ y_P  [u8; 64]   affine coordinates of the Ed25519 public key,
                                 each canonical (< q) little-endian, q = 2^255 − 19
          context    [u8; 32]
Private:  seed       [u8; 32]
Prove:    h = SHA512(seed)
          a = clamp(h[0..32])            (RFC 8032: clear bits 0..2 and 255, set bit 254)
          a · B = (x_P, y_P)             (B the edwards25519 base point)
```

This is the RFC 8032 key derivation, so for a Solana keypair (64 bytes:
`seed ‖ pubkey`) the statement is the keypair's public key. The compressed
key (the 32-byte Solana address) is `y_P` with the parity of `x_P` as bit
255 (`ec::affine::compress`); the statement carries the affine form because
the AIR checks both coordinates. `h[32..64]` (the signing nonce prefix) is
neither constrained nor exposed. Public values: the 64 statement bytes, one
field element per byte (`x_P` bytes 0..32, then `y_P`), then the 16 context
limbs. `init` (§9) rejects a statement whose coordinates are not both `< q`
or that is not on the curve (`VerifyError::BadStatement`), so each key has
exactly one accepted encoding.

The context limbs are not constrained by the AIR; they enter the Fiat–Shamir
transcript, so a proof is bound to exactly one context (`SECURITY.md` §4 for
intended use).

## 2. Proof system

The proof system is unmodified Plonky3 0.8.0 (crates.io, `=0.8.0` pins, no
patches). Its uni-STARK with `HidingFriPcs` commits three input trees: the
trace, the quotient chunks, and the zero-knowledge randomization polynomial
`R` (a fresh uniformly random polynomial of degree < 2n with 4 random
codewords, `get_opt_randomization_poly_commitment`), whose root is observed
right after the quotient root. The opening argument opens three rounds:
`R` at ζ, the trace at ζ and ζω, the quotient chunks at ζ.

Production proofs come from the streaming prover (`crates/prover/src/
stream.rs`) and are checked by the streaming verifier (`crates/verifier`),
both written for this project. Plonky3 is the reference for both:

* With Plonky3's salt stream and a fixed seed, the streaming prover's output
  is byte-identical to `p3_uni_stark::prove` re-encoded (`byte_identical_to_
  plonky3`, both configurations).
* Every proof the streaming prover returns has passed the native verifier
  and, decoded back into a Plonky3 proof object (`crates/prover/src/
  decode.rs`), `p3_uni_stark::verify`.
* `crates/prover/tests/differential.rs`: proof objects round-trip through the
  wire format; mutated proofs (wire bit flips, field-level mutations of every
  part of a proof object) get the same verdict from both verifiers; proofs of
  corrupted witnesses (Plonky3's prover with the constraint check skipped)
  get the AIR checker's verdict from both.

| component | choice |
|---|---|
| base field | BabyBear, `p = 2^31 − 2^27 + 1` |
| extension | `F_p[X]/(X^4 − 11)` (Plonky3 `BinomialExtensionField<BabyBear, 4>`) |
| PCS | `HidingFriPcs` with 4 random codewords |
| MMCS | `MerkleTreeHidingMmcs<_, u8, SerializingHasher<Sha256>, CompressionFunctionFromHasher<Sha256, 2, 32>, _, 2, 32, 4>` (binary tree, 4 salt elements per leaf, cap height 0) |
| FRI MMCS | `ExtensionMmcs` over the same hiding MMCS |
| challenger | `SerializingChallenger32<BabyBear, HashChallenger<u8, Sha256, 32>>` |
| randomness | `StdRng` seeded from the OS for every proof (`rand::rng()`); fixed seeds only in tests |

The specialized verifier (`crates/verifier`) re-implements, for the fixed
configuration, exactly the checks of Plonky3's `uni_stark::verify` with this
configuration; proofs are re-encoded into a canonical streaming wire format
(§6) by `crates/prover/src/encode.rs`. Every proof produced by the test suite
is verified by both verifiers.

### 2.1 Configuration

The configuration fixes the AIR layout and every FRI/STARK parameter; it is
bound into the session (`config_id`) and into the transcript (through the
domain separators, §5). Its constants are generated from Plonky3 by
`stark_prover::codegen` into `crates/protocol/src/generated.rs`
(`scripts/regen-constants.sh`; a test fails if the file is stale). There are
two supported configurations (`crates/protocol/src/config.rs`), both with
100 bits of proven soundness under Plonky3's analysis and under the
BCHKS25 curve bound (SECURITY.md §2):

| id | `StarkParams` | layout (trace) | blowup | queries | grinding (query / batch / commit per layer / OOD) | FRI arities | final poly | random codewords |
|---:|---|---|---:|---:|---|---:|---:|---:|
| 33 | `KEY_B256_Q19_P100` | KeyProof (2048 × 463) | 256 | 19 | 29 / 28 / 18 / 0 bits | 32 | 128 | 4 |
| 34 | `PREIMAGE_B1024_Q15_P100` | Narrow6 (512 × 192) | 1024 | 15 | 29 / 30 / 21 / 0 bits | 8 | 128 | 4 |

Config 33: the LDE has 2^20 rows (2048-row trace, doubled for zero
knowledge, times the blowup); FRI folds once by 2^5 down to 128
coefficients (`max_log_arity` 5). Config 34: 2^20 rows, one fold by 2^3
(`max_log_arity` 3). Other ids are rejected.

See `SECURITY.md` for soundness and `BENCHMARKS.md` for costs. The id is
kept in the wire header, the session and `config_by_id`, so a proof for any
other id is rejected; the shape parameters also enter the transcript seeds
(§5), so a proof made for one configuration does not verify under another.

## 3. AIR

§3.1–3.2 describe the preimage layout (`Narrow6`), §3.3 the key-proof
layout (`KeyProof`), which reuses it for its first 512 rows.

`crates/sha512-air/src/narrow6.rs` (192 columns, 273 constraints, maximum
degree 4, 512 rows). Every fixed value (round constants, padding words,
row-type selectors) is a periodic column evaluated by the verifier itself;
there is no preprocessed commitment. Bits are constrained by `b(b − 1) = 0`;
every limb derived from bits is a linear packing, so it is range-checked for
free. Rotations and shifts are pure wiring (index permutations of bit
columns). XOR is `x + y − 2xy`, three-way XOR is `(x ⊕ y) ⊕ z`,
`Ch = g + e(f − g)`, `Maj = ab + c(a + b − 2ab)`.

Under zero knowledge Plonky3 commits `2^(⌈log2(d)⌉ + 1)` quotient chunks for
maximum constraint degree `d ∈ {3, 4}` (8 chunks either way), so degree-4
constraints are free.

Words are three little-endian limbs of 22, 21, 21 bits. Modular additions
are limb-wise: for limbs `j`,
`Σ operand_limb[j] + carry_in = out_limb[j] + 2^w · carry_out`, with carries
bit-decomposed (width chosen for the maximum operand count), `carry_in = 0`
for the lowest limb, and the final carry discarded (mod `2^64`). The largest
integer in any limb equation is below `2^25 ≪ p`, so every equation holds
over the integers.

### 3.1 Rows and columns

Round `t` occupies rows `6t + k`, `k = 0..6`, so the 80 rounds and the final
state fit in 481 of the 512 rows. Bits are held as 32-bit half-words: three
slots of 32 bit columns (96 columns), each word's low half on an even row
and high half on the following odd row, so every word-level operation reads
a `(local, next)` pair:

| rows | slot 0 | slot 1 | slot 2 | constraint in the pair window |
|---|---|---|---|---|
| `k0, k1` | `a` | `b` | `c` | `Q = Σ0(a) + Maj(a,b,c)` written on `k1` |
| `k2, k3` | `e` | `f` | `g` | `T = Σ1(e) + Ch(e,f,g)` written on `k3` |
| `k4, k5` | `W[t−1]` | `W[t−14]` | 0 | `W[t+1]` written into ring slot 0 of `k5` |

Every row also carries the state limbs `a..h` (24 columns), the 16-word
message ring (48), `Q` and `T` limbs (6) and 18 carry bits.

* Packing: on each even row, for each slot and limb, the pair's bits (limb 1
  straddles the halves) equal the slot's word limb (`a, b, c`; `e, f, g`;
  ring slots 1 and 14; zero), selected by row type.
* The message ring shifts on `k4 → k5` (so the schedule writes the new
  word directly); the round sums on `k5 → k0` read `W[t]` from slot 1 and
  write the new `a, e`; `Q` and `T` are copied down to `k5`; the state
  shifts on `k5 → k0`.
* Carries: new `a` and `e` (3 bits per limb) on `k5`; the schedule's (2 bits
  per limb) reuse the same columns on `k4`. The final state is on row 480
  (`k0` of round 80); its 24 feed-forward carries use the 18 carry columns
  and the `Q`/`T` columns (unconstrained on `k0` rows otherwise), with
  booleanity enforced on that row.
* The row-type selectors are periodic tables (period 6 does not divide 512;
  they are evaluated from 512 monomial coefficients like every periodic
  column) and are zero on the last row, so no window wraps around. Rows
  after 480 are pseudo-rounds with zero inputs (the last one partial).

Periodic columns (15): six row-type selectors, the round selector (`k5` of
rounds 0–79), the schedule selector (`k4` of rounds 15–78), the padding
selector (`k4` of rounds 3–14) and the two padding-limb values, the
final-row selector, and the three limbs of `K[t]` on `k5`.

### 3.2 Constraint groups

1. Booleanity of every bit and carry column.
2. Packing of the three slots on even rows (above).
3. `Q` on `k0 → k1`, `T` on `k2 → k3`.
4. `Q` copied on `k1..k4 → next`, `T` on `k3, k4 → next`.
5. State: `a, e` copied within a round; on `k5 → k0` the shift
   `b ← a, c ← b, d ← c, f ← e, g ← f, h ← g` (copies otherwise).
6. Round sums on `k5` (rounds 0–79):
   `a' = h + T + K + W + Q`, `e' = d + h + T + K + W`.
7. Message ring: copies, shifted on `k4 → k5`.
8. Schedule on `k4 → k5` (rounds 15–78):
   `W[t+1] = σ1(W[t−1]) + W[t−6] + σ0(W[t−14]) + W[t−15]`.
9. Padding (rounds 3–14): `W[4..16]` are the fixed padding words
   (`0x8000…0000`, zeros, `0x100`); every padding value is enforced.
10. First row: the state limbs equal the IV.
11. Final row 480: feed-forward `state + IV = public digest` limb-wise with
    carries.

The message words `W[0..4]` are otherwise free (private); the SHA-512 IV,
round constants, padding and output are fixed by the constraints above.
Nothing beyond the digest is exposed: the preimage is not bound to any other
relation. A relation between the preimage and an external public key or
commitment requires additional constraints; proving SHA-512 preimage
knowledge does not establish one; the key-proof layout (§3.3) is such a
relation.

### 3.3 Key-proof layout (config 33)

`crates/sha512-air/src/keyed.rs` and `crates/sha512-air/src/ec/`: 2048
rows, 463 columns, 1,157 constraints, maximum degree 4 (8 quotient
chunks), no preprocessed commitment.

| rows | content |
|---|---|
| `0..512` | the `Narrow6` SHA-512 rows of §3.1 over the seed, with a private digest |
| `480` | hand-off: digest words 0..4 → bits → clamped scalar → six comb lanes |
| `480..512` | lane registers copied down |
| `512..1856` | 42 comb iterations of 32 rows (16 multiplications of 2 rows) |
| `1856..2048` | padding: the iteration constraints keep applying, no marker reads the result |

**SHA rows.** `narrow6::eval_keyed`: the same constraints as §3.2, except
that transitions and the bit checks are gated by periodic columns that are
1 on rows `0..511` / `0..512` (instead of `is_transition`), and the
feed-forward on row 480 compares digest words 0..4 (three 22/21/21-bit
limbs per word, carries boolean by group 1) with the packed digest bits of
that row instead of with public values. Words 4..7
(the nonce prefix) have no output constraint.

**Hand-off (row 480).** Gated by a single-row periodic column:

* 256 digest bits `dbit(w, j)` (columns `[192, 327)`, then `[327, 409)`,
  then `BITS..`), each boolean; the SHA feed-forward reads their packings.
* The clamped scalar is `a = 8a'` with `a' = (h >> 3) mod 2^251 + 2^251`
  (bits `a'_i = h_{i+3}` for `i < 251`, `a'_251 = 1` as a constant;
  `h` little-endian over bytes `h[0..32]`). Lane `t ∈ 0..6` holds bits
  `42t .. 42t+42` of `a'` as two 21-bit halves: `CUR_t` = bits
  `42t+21 .. 42t+42`, `PEN_t` = bits `42t .. 42t+21`, each a linear
  combination of digest bits.
* `CUR`, `PEN` are copied on rows `480..512` (periodic `HCOPY`).

**Field arithmetic.** Elements of `F_q` are 32 little-endian 8-bit limbs
(value `< 2^256`, not necessarily canonical). A multiplication checks
`c ≡ a·b − d (mod 2q)` with the folded convolution
`u_k = Σ_{i+j=k} a_i b_j + 38 Σ_{i+j=k+32} a_i b_j` (`2^256 ≡ 38 mod 2q`)
and a cyclic signed carry chain:

```
u_k − d_k − c_k + carry_{k−1} = 256 · carry_k     (k = 0..31),   carry_{−1} := 38 · carry_31
```

Telescoping gives `a·b − d − c = carry_31 · (2^256 − 38) = 2q · carry_31`.
`c` limbs are four base-4 digits (`< 256`); carries are eleven base-4
digits offset by `2^21` (`carry_k ∈ [−2^21, 2^21)`). Every digit column is
range-checked on every row by `x(x−1)(x−2)(x−3) = 0` (written
`y(y+2)` with `y = x² − 3x`). Bounds: input limbs are register
combinations such as `E = (X+Y)² − A − B ∈ [−510, 255]` limb-wise, so the
largest product of input limbs is `510²`; `|u_k − d_k| < 3.25·10^8`,
honest carries satisfy `|carry| < 1.5·10^6`, and every limb equation stays
below `1.08·10^9 ≈ 0.533 p` (computed from the constraint code by interval
arithmetic, `analysis::bounds`; `p = 2013265921`) in absolute value, so
each holds over the integers.

**Columns.**

| columns | content (comb rows) |
|---|---|
| `[0, 114) ∪ [192, 327)` | 249 base-4 digit columns (`[0, 114)` are SHA bit columns on SHA rows, so they double as digits) |
| `[114, 192) ∪ [327, 409)` | five registers × 32 limbs |
| `409..415` `CUR`, `415..421` `PEN` | lane halves (scalar bits not yet consumed) |
| `421..427` `BITS` | current bit of each lane |
| `427..431` `OH0`, `431..435` `OH1` | one-hot encodings of lane bit pairs `(0,1)`, `(2,3)` |
| `435..451` `OH01` | `OH0 ⊗ OH1` (16) |
| `451..463` `OH2C` | `γ_c` times the one-hot encoding `w` of lane bits `(4,5)`, `c ∈ 0..3`, `w ∈ 0..4` (12) |

Multiplication `m` of an iteration uses rows `2m` (even) and `2m + 1`
(odd). The even row holds carries 0..20 (`11k + j`, digit columns 0..231);
the odd row holds the 32 `c` limbs (`4k + j`, digit columns 0..128) and
carries 21..31 (`128 + 11(k − 21) + j`). The multiplication constraint
sits on the even row (gated by `μ`), reading `c` and the high carries from
the next row.

**Iteration program** (`ec::PROGRAM`, 16 multiplications on five
registers; a multiplication may overwrite one of its operands, since the
product is written on the next row). `a`, `b` and `d` are linear combinations of the registers with
small integer coefficients given by period-32 periodic columns, plus `2x_P`
/ `2y_P` (public bytes) in `a` and the selected table coordinate in `b`:

* m0–m7: doubling, `dbl-2008-hwcd` on `(X, Y, Z) = (s1, s0, s2)`, with
  `C = (2Z)·Z`; result `(X, Y, Z, T) = (s4, s1, s2, s3)`.
* m8–m13: mixed addition `add-2008-hwcd-3` of the table entry
  `T[d_j] = ((y−x)/2, (y+x)/2, d·x·y)`, i.e. the point with `Z = 1/2`, so
  `D = Z1` and no multiplication is spent on it; result
  `(X, Y, Z) = (s1, s0, s2)`.
* m14, m15: `c = 2(x_P Z − X)` and `c = 2(y_P Z − Y)` (`a = 2x_P`, `b = Z`,
  `d = 2X`; same for `y`); no register is written.

The edwards25519 formulas are complete (`a = −1`, `d` non-square), so `Z`
never vanishes mod `q` for any inputs.

**Comb.** `a' = Σ_t 2^(42t) lane_t`, so `a·B = Σ_j 2^(41−j) T[d_j]` with
`d_j = Σ_t a'_{42t + 41 − j} 2^t` (bit `41 − j` of every lane) and
`T[d] = Σ_t d_t 2^(42t) · 8B` (`ec::comb_table::COMB`, 64 entries,
canonical). Iteration `j` computes `acc ← 2·acc + T[d_j]` from
`acc = (0, 1, 1)` (identity, enforced on row 512).

**Constraint groups** (all comb-row constraints gated by `τ`, which is 1 on
rows `[512, 2047)`, unless stated):

1. Digits: `x(x−1)(x−2)(x−3) = 0` for the 249 digit columns, every row.
2. Bits: `BITS_t` boolean; `OH0_v = Π` of the matching literals of
   lanes 0, 1 (likewise `OH1`); `OH01_{v} = OH0_{v mod 4} ·
   OH1_{⌊v/4⌋}`; `OH2C_{c,w} = γ_c ·` (the literals of lanes 4, 5 matching
   `w`), degree 4 with `τ` (`γ_c` is the periodic column that is 1 on the
   even row of the multiplication using coordinate `c`).
3. Lanes: `CUR`, `PEN`, `BITS` copied inside an iteration (`INNER`). At an
   iteration boundary (`BOUND`, phase 31) `CUR' = 2·CUR − 2^21·BITS`
   (shift out the top bit) and `PEN' = PEN`. On the last row of the 21st
   iteration (`L_SWAP`, row 1183) the shifted high half must be 0,
   `CUR' = PEN` and `PEN' = 0`. On row 1856 (`L_END`) `CUR = 0`.
4. Registers: `τ·(s' − s) = W_s·(c − s)` for every register `s` and limb:
   copied, except on the odd row of the multiplication that writes `s`
   (`W_s`), where the next row takes `c` (packed from its digits).
5. Multiplication (even rows): the 32 limb equations above,
   `u_k − d_k = μ·(c_k + 256·carry_k − carry_{k−1})`, with
   `b_k = Σ_s B_s·s_k + table_k` and
   `table_k = Σ_{c,w} OH2C_{c,w} Σ_v OH01_v · COMB[v + 16w][c][k]`.
6. Start (row 512): `X = 0`, `Y = 1`, `Z = 1`.
7. Final checks (rows 1853 and 1855, the odd rows of m14 and m15 in the
   last iteration, `L_CHECK`): the sum of the 128 `c` digits is 0. Digits
   are in `{0..3}` and the sum is below `p`, so every digit is 0, `c = 0`,
   hence `2(x_P Z − X) ≡ 0 (mod 2q)` and `x_P = X/Z`, `y_P = Y/Z` mod `q`.

**Why the bits are pinned.** After 21 boundaries
`CUR_21 = 2^21·(CUR_0 − Σ_i BITS_i 2^(20−i))` must be 0; `2^21` is
invertible and both sides are below `p`, so the 21 consumed bits are the
binary digits of `CUR_0` (likewise of `PEN` in the last 21 iterations,
checked by `L_END`). Each half is a packing of 21 boolean digest bits, so
the lanes hold exactly `a'`. The one-hot columns are products of boolean
bits, so exactly one table entry is selected per addition.

**Periodic columns** (56): the 15 `Narrow6` columns (§3.1) and four
SHA-side columns (SHA rows, SHA transitions, `HCOPY`, hand-off), all zero
from row 512; 33 period-32 columns (`A` ×6, `A_XP`, `A_YP`, `B` ×6, `D` ×6,
`μ`, `W` ×6, `γ` ×3, `τ`, `INNER`, `BOUND`) masked to rows `[512, 2047)`;
four single-row markers (`L_START` 512, `L_SWAP` 1183, `L_END` 1856,
`L_CHECK` 1853 and 1855). The verifier evaluates them without a table of
coefficients (§8).

## 4. Field element encoding

On the wire and in every hash, a BabyBear element is the 4-byte
little-endian encoding of its **Montgomery representation** `x · 2^32 mod p`
(Plonky3's `to_unique_u32`, which is what Plonky3 hashes into Merkle leaves
and the transcript). This is a canonical, bijective encoding; the verifier
rejects any word `≥ p`. Using it on the wire lets the verifier hash opened
rows directly from instruction data; the dot products (§8) are linear, so
the Montgomery factor is removed once per row. Extension elements are their
four coefficients `c0 + c1 X + c2 X^2 + c3 X^3` in order. Digests are raw
32-byte SHA-256 outputs.

## 5. Transcript

The verifier contains a byte-exact replica of
`SerializingChallenger32<BabyBear, HashChallenger<u8, Sha256, 32>>`
(`crates/protocol/src/transcript.rs`): observations append to an input
buffer and clear the output buffer; a sample with an empty output buffer
replaces the input buffer by `SHA256(input)` and outputs that digest, popping
bytes from the end; a base-field sample masks four popped bytes (LE) to 31
bits and rejects values `≥ p` (unbiased); `sample_bits(n)` masks four popped
bytes to `n` bits; grinding is `squeeze(1 byte); observe(witness);
sample_bits(bits) == 0`.

Plonky3's domain separators (protocol id, interaction-pattern hash, instance
label: shape parameters) are constants for a fixed configuration; they are
extracted from Plonky3's own `StarkShape`, `PcsShape`, `FriShape` APIs as the
byte strings `STARK_SEED`, `PCS_SEED`, `FRI_SEED`.

Sequence (each line ends with a sample, so between steps the continuation
state is only `last digest || output buffer || cursor`, 66 bytes):

```
observe STARK_SEED, trace_root, public values           → sample α_air  (ext)
observe quotient_root, random_root [, ood PoW check]     → sample ζ      (ext)
observe PCS_SEED, all claimed openings [, batch PoW]     → sample α_pcs  (ext)
observe FRI_SEED (first layer only), layer root [, PoW]  → sample β_r    (ext)  × layers
observe final polynomial [, query PoW check]             → sample query indices (num_queries × sample_bits(log_lde))
```

This binds protocol version, AIR identity and every shape parameter (through
the seeds), the public statement (digest and context via the public
values), every commitment, every out-of-domain evaluation, every FRI
commitment, the final polynomial and the grinding witness, in Plonky3's
order. The configuration id is bound by the session and the wire header.

## 6. Wire format (`SRK1`)

All items are multiples of 4 bytes; field elements as in §4.

| item | bytes |
|---|---|
| header | `"SRK1"`, config id (u16 LE), 0u16 |
| trace root | 32 |
| quotient root, randomization-polynomial root | 32 + 32 (+4 ood PoW witness if enabled) |
| out-of-domain openings | `(D+R) + 2(W+R) + C(D+R)` extension values in Plonky3's opening order: randomization polynomial (4 + 4 codeword values), trace at ζ (W + 4), trace at ζ·ω (W + 4), each quotient chunk (4 + 4) (+4 batch PoW witness); value `i` takes batching power `α^i` |
| FRI layer roots | 32 each (+4 commit PoW witness) |
| final polynomial | 16 per coefficient (+4 query PoW witness) |
| queries | for each **distinct** query index in increasing order: randomization leaf (row ‖ salt), Merkle siblings; trace leaf (row ‖ salt), siblings; quotient leaf (each chunk's row ‖ salt), siblings; then per FRI layer of arity `2^l`, unless the previous query shares the leaf: the `2^l − 1` sibling values (16 each) ‖ salt (16), siblings |

`W` = trace width (192 for config 34, 463 for config 33), `R` = 4
random codewords, `D` = 4, `C` = 8 quotient chunks.
Merkle siblings appear exactly where the verifier's multiproof needs them
(§7). There are no length prefixes: every size follows from the
configuration and from values the verifier derived itself. Trailing bytes are
rejected. Duplicate query indices are verified once (their checks are
identical).

A proof *bundle* file (`starkraft prove`) is
`"SRKB" | version u16 (3) | digest [64] | context [32] | wire`; for a key
proof (`starkraft prove-key`) the `digest` field holds the statement
`x_P ‖ y_P`.

## 7. Merkle commitments and streaming multiproofs

Leaf: `SHA256(row_0 ‖ salt_0 ‖ row_1 ‖ salt_1 ‖ …)` over the Montgomery bytes
of every matrix's row followed by its 4 salt elements (Plonky3
`MerkleTreeHidingMmcs` with `SerializingHasher`). Node: `SHA256(left ‖ right)`.
Row `i` of a committed LDE is the evaluation at `g · ω^{rev(i)}`. These are
Plonky3's encodings; no extra leaf/node domain-separation byte is added:
the trees have a fixed depth and no leaf is 64 bytes long, the length of a
node's input (`no_leaf_has_node_length`).

Streaming multiproof (`crates/verifier/src/merkle.rs`): queries are processed
in increasing leaf order. From a leaf, climb: at a right child, pop the left
sibling if the previous leaf pushed it, else read it from the wire; at a left
child, if the next distinct queried leaf lies under the right sibling, push
the node and stop, else read the right sibling from the wire. The last leaf
climbs to the root, which must equal the commitment, with an empty stack.
This consumes exactly the siblings not computable from queried leaves
(Plonky3's pruned set), stores at most one node per level, and enforces exact
depth and leaf positions. Duplicate FRI leaves (two queries in one group) are
checked for consistency against the stored row instead of being re-opened.

## 8. Verification steps (mapping to Plonky3)

1. Header and configuration.
2. Transcript (§5), including `ζ^n ≠ 1`.
3. **AIR at ζ** (`crates/verifier/src/air.rs`), in two parts. When ζ is
   sampled (`zeta_tables`, stored in `VerifierState::zeta_tables`):
   `Z_H(ζ)`, selectors `is_first = Z_H(ζ)/(ζ−1)`, `is_last = Z_H(ζ)/(ζ−ω^{−1})`,
   periodic columns (as `Σ_j c_j ζ^j` with generated monomial coefficients
   for config 34; config 33 below), and the quotient weights `zp_i(ζ)`. When
   the out-of-domain block completes (`check_air_at_zeta`):
   `is_transition = ζ − ω^{−1}`;
   constraints folded as `acc ← acc·α + c` in AIR order; quotient
   `Σ_i zp_i(ζ) Q_i(ζ)` over the chunk domains `g·ω_Q^i·H`; check
   `folded = quotient · Z_H(ζ)`.
4. **PCS openings**: value `i` of the out-of-domain block takes `α^i`
   (`α = α_pcs`, Plonky3's per-height "ladder" in opening order); the
   verifier stores `α^i` for the randomization and trace-at-ζ values and
   reuses them times `α^{W+R}` for the trace at ζω and the quotient chunks.
   For each query point `x = g·ω^{rev(idx)}`:
   `ro = (S_ζ − X_ζ)/(ζ − x) + (S_ζω − α^{W+R} X_trace)/(ζω − x)` where `S` are
   the opened-value sums and `X` the row dot products over the three input
   leaves (canonicality checked in the same loop).
5. **FRI**: a layer of arity `2^l` reconstructs the row (the queried value
   at position `index mod 2^l`, the `2^l − 1` wire siblings in order) and
   folds it with `l` binary folds `(lo+hi)/2 + (lo−hi)·β_k/(2x)`,
   `β_k = β^{2^k}`, over bit-reversed adjacent pairs `(x, −x)`; this equals
   Plonky3's Lagrange interpolation of the row at `β`. The query's pair
   point inverse is tracked across binary levels by `s_{b+1} =
   s_b^2·(−1)^{bit}`; the other pairs use `S·ω_{2^l}^{rev(m)}`. The final
   value equals the final polynomial at the query point; every layer row
   (`2^l` extension values + salt) is authenticated (§7).
6. All Merkle multiproofs end at their roots with empty stacks.

**Key-proof AIR at ζ.** A monomial table for 56 periodic columns of a
2048-row trace would cost ~115k coefficients; instead `air::keyed_periodic`
evaluates them from Lagrange values, with
`L_i(ζ) = (ζ^n − 1)/n · 1/(ζ ω^{−i} − 1)`:

* SHA-side columns (non-zero only on rows `0..512`): `Σ_i v_i L_i(ζ)` over
  the non-zero values, generated row by row by `narrow6::periodic_row`.
* Period-32 columns masked to `[512, n − 1)`: the period-32 interpolant
  (Lagrange basis over the 32-element subgroup at `ζ^{n/32}`) minus its
  values on the excluded rows (the 512 SHA rows and row `n − 1`),
  `basis_j = L^{(32)}_j(ζ) − Σ_{i excluded, i ≡ j} L_i(ζ)`, then
  `Σ_j pattern(col, j) · basis_j`.
* Markers: sums of single-row `L_i(ζ)`.

The 550 denominators (512 SHA rows, 6 marker rows including `n − 1`, 32
subgroup points) are inverted with two batch inversions (halving the
prefix-product scratch); the scratch is the state's not-yet-filled
out-of-domain buffer. The folder also overrides
three builder hooks with algebraically identical, cheaper evaluations
(the folded value equals evaluating every constraint in AIR order):

* `assert_folded_conv`: the 32 folded-convolution constraints of one
  multiplication fold, with `β = α^{−1}`, `x_i = a_i β^i`, `y_j = b_j β^j`,
  to `acc·α^32 + Σ_k α^(31−k) r_k + α^31·[(X·Y − H) + 38·α^32·H]` where
  `X = Σ x`, `Y = Σ y` and `H = Σ_{i+j≥32} x_i y_j` (one suffix sum): `O(n)`
  instead of `O(n²)` products.
* `assert_gated`: a block of constraints sharing a selector is folded once
  and multiplied by the selector once (`acc·α^k + sel·block`).
* `bilinear_local`: the table selection `Σ_{c,w} OH2C Σ_v OH01·COMB` is
  accumulated in 64-bit lanes and reduced once per `OH2C` column.

## 9. Streaming verifier

`init(config, digest, context)` (for key proofs it first checks that
`digest = x ‖ y` has both coordinates `< q` and satisfies
`−x² + y² = 1 + d·x²·y²`, `ec::affine::is_on_curve`; otherwise
`BadStatement`) then `step(input)` any number of times
(`crates/verifier/src/streaming.rs`). `step` consumes all its input, performs
every check the input enables and returns `NeedMoreData` or `Complete`; a
proof is accepted only when `phase = Done`. Partial items are buffered in an
`ItemBuffer`; the out-of-domain block is accumulated in place, its first
`OOD_HEAD_BYTES` in the state and the rest in the item buffer (idle while
the block streams in). The
outcome is independent of chunking (tested with 1-byte, fixed and random
chunks). Errors mark the state failed; later calls return `AlreadyFailed`.

The state (`VerifierState`, `repr(C)`, integers and byte arrays only) holds:
statement, transcript continuation (66 bytes), challenges, FRI and Merkle
cursors, tree roots, depths and stack pointers, and a work area with two
phase-dependent views whose lifetimes do not overlap:

| view | phases | contents |
|---|---|---|
| `OodArea` | `Roots` (scratch), `Ood` | head of the out-of-domain block (scratch of the ζ tables before it arrives); the ζ tables |
| `QueryArea` | `OodPost` … `Done` | powers of `α_pcs` (written in place over the claimed values once they are summed), final polynomial, sorted query indices, last FRI row, Merkle stacks |

It is never supplied by a caller: on-chain it lives in a
program-owned account. Still, `step` and `next_request` first check the
cursors used as indices (phase, tree, query, stack pointers, depths,
transcript output length, partial-item lengths) and return `BadState` for
any out-of-range value, so resuming from arbitrary bytes cannot panic
(`fuzz/`, target `verifier_state`); both views consist of integers only, so
every bit pattern is a valid value of either. The fixed bounds (`MAX_WIDTH`,
`MAX_QUERIES`, tree depth, arity, ...) are the maxima over the supported
configurations, computed at compile time. Sizes: `VerifierState` 15,652 bytes,
`ItemBuffer` 2,056 bytes (one layout for both configurations).

The AIR check is split from the transcript: the `zeta`-only values are
computed when ζ is sampled (end of the `Roots` item), so the out-of-domain
step only folds constraints. The out-of-domain step is itself split (`Ood`:
transcript + constraint folding; `OodPost`: powers and sums). If an input
ends exactly at the out-of-domain block, the second half runs at the start of the next `step`; the solver cuts a
transaction there so the halves land in different transactions.

## 10. Solana program

Pinocchio, no CPI, no allocation, no logging, no Borsh/Serde.
`crates/program-interface` defines the layout:

```
session account (program-owned, SESSION_LEN bytes [+ proof buffer + chunk table]):
  SessionHeader { magic "SRKSESS1", authority [32], expiration_slot u64,
                  status u32 (0 verifying, 1 verified, 2 consumed),
                  config_id u32, receipt [32], buf_len u32 (proof length,
                  buffered), chunk_len u32 (buffered), chain [32] (streaming) }
                                                                        (128 bytes)
  VerifierState  magic "SRKSTAT3", statement, transcript, challenges,
                 cursors, tree roots/depths/stack pointers     (596 bytes)
                 work area: OodArea | QueryArea (§9)        (16,272 bytes)
  ItemBuffer     len u32, data (largest item, 2,052 bytes;
                 the out-of-domain tail while it streams in)  (2,056 bytes)
  proof buffer   buf_len bytes                              (buffered only)
  chunk table    ⌈buf_len / chunk_len⌉ × 32 bytes            (buffered only)
```

`SESSION_LEN` = 17,836 bytes (rent `(17,836 + 128) × 6,960` lamports ≈
0.1250 SOL, refunded on `Close`). The state magic changes with the layout,
so a state of another layout is rejected (`BadState`).

| tag | instruction | data | accounts |
|---:|---|---|---|
| 0 | Initialize | config u16, expiration_slot u64, digest [64] (statement), context [32], chain head [32] | session (w, s), authority |
| 2 | Verify | 3 zero bytes, offset u32, next link [32], proof bytes | session (w) |
| 3 | Finalize | — | session (w) |
| 4 | Consume | expected context [32] | session (w), authority (s) |
| 5 | Close | — | session (w), recipient = authority (w) |
| 7 | InitializeBuffered | config u16, expiration_slot u64, digest [64] (statement), context [32], chunk_len u32, proof_len u32, chunk hashes [n][32] | session (w, s), authority |
| 1 | Write | 3 zero bytes, chunk index u32, proof bytes | session (w) |
| 6 | VerifyBuffered | — | session (w) |

**Proof commitment.** A streaming session commits to a hash chain:
`Initialize` stores the head of a chain over the proof's chunks, `link_i =
SHA-256("starkraft/chunk/v1" ‖ link_{i+1} ‖ chunk_i)` with `link_n = 0`; the
head must be nonzero. A `Verify` carries `(chunk_i, link_{i+1})` and is
accepted only if it hashes to the stored link, which it then replaces. A
buffered session commits to a chunk table: `InitializeBuffered` stores
`h_i = SHA-256("starkraft/chunk/v2" ‖ chunk_i)` for every chunk (chunk `i` =
proof bytes `[i·chunk_len, min((i+1)·chunk_len, proof_len))`; every entry
nonzero), and a `Write` of chunk `i` is accepted only if its bytes hash to
`h_i`, which it then zeroes. So `Write`, `Verify`, `VerifyBuffered` and
`Finalize` need no signature: anyone may submit, and only the committed
bytes are accepted (streaming: in order; buffered: in any order, each chunk
once). The chunk boundaries are part of the commitment (the solver plans
them deterministically and resumes along the same chain or table). The
authority is only the refund address and the party allowed to `Consume`; it
signs nothing during submission, so a forged authority signature (e.g. by a
quantum adversary) cannot corrupt, stall or end a submission.

**Buffered sessions.** `InitializeBuffered` requires a fresh account of
exactly `SESSION_LEN + proof_len + 32·n` bytes, `n = ⌈proof_len /
chunk_len⌉`, with `0 < proof_len ≤ MAX_PROOF_BUFFER` (256 KiB), `chunk_len ≥
MIN_CHUNK_LEN` (256) and `n ≤ MAX_CHUNKS` (96), and exactly `n` nonzero
hashes; it records `proof_len` and `chunk_len` in the header (`buf_len`,
`chunk_len`; `chain` stays zero). `Write { index, bytes }` (not expired,
status verifying) requires `index < n`, `bytes` of exactly chunk `index`'s
length (`WRONG_OFFSET` otherwise), a nonzero entry (`ALREADY_WRITTEN`
otherwise) and `SHA-256("starkraft/chunk/v2" ‖ bytes) = h_index`
(`CHAIN_MISMATCH` otherwise); it copies the bytes to their offset and
zeroes the entry. Writes commute: the resulting account does not depend on
their order. Once every entry is zero, the permissionless `VerifyBuffered`
runs the verifier over the buffer (the verifier state region holds the
continuation) and, when the proof completes, finalizes (receipt, status verified) in the same
instruction. It is resumable: each call verifies from the state's offset up
to the next cut of the configuration (`VerifierConfig::buffered_cuts`) or
the end of the proof. Config 34 cuts at the end of the out-of-domain block
(two calls, up to ~750k CU). Config 33
cuts at the start and at the end of the out-of-domain block
(`ood_start_offset`, `ood_end_offset`) and about halfway through the query
bytes (`query_split_offset`, not an item boundary: the item buffer carries
the partial item over): four calls (up to and including the `zeta` tables;
the out-of-domain block and constraint folding; `OodPost`, the final
polynomial and the first half of the queries; the rest), up to ~820k CU.
`Verify` is rejected for buffered sessions and `Write`/`VerifyBuffered` for streaming
ones. `VerifyBuffered` requires every table entry to be zero
(`NOT_COMPLETE` otherwise). Its calls are interchangeable (each verifies up
to the next cut from wherever the state is), so they may be sent together.

* **Initialize** (streaming): the session must be a zeroed, program-owned
  account of exactly `SESSION_LEN` bytes (`WRONG_MODE` otherwise; created by
  the client in the same transaction with
  `SystemProgram::CreateAccount`), not aliased with the authority; the
  expiration must be in the future and at most `MAX_TTL_SLOTS` (2,000,000)
  ahead; binds statement, configuration and the proof's chain head. The
  session account signs (as for its creation); the authority does not (it is
  the refund address). For
  key proofs the statement must be a canonical on-curve affine point
  (§9), else the instruction fails.
* **InitializeBuffered**: as `Initialize` (session signs, not aliased,
  zeroed, expiration rules, statement checks), for an account of exactly the
  buffered layout's size (`WRONG_MODE` otherwise); binds the statement, the
  configuration and the chunk table (above).
* **Verify**: permissionless; not expired, status verifying, `offset`
  equal to the session's canonical offset (chunks applied exactly once, in
  order), chunk and next link matching the chain; runs `step`. Payloads start
  8-byte aligned (byte 40 of the instruction data).
* **Finalize**: permissionless; not expired; requires a completed
  verification; writes
  `receipt = SHA256("starkraft/receipt/v2" ‖ config_id ‖ digest ‖ context)`
  and status verified.
* **Consume**: authority signature, status verified, context equal to the
  expected one; marks consumed (single use).
* **Close**: refunds all lamports to the authority and zeroes the data;
  allowed (to anyone) only after expiration or once the session is consumed.
  No signature can end a live session.
* `Write`/`VerifyBuffered` implement buffered sessions (above).

Error 9 (`BUFFER_OVERFLOW`) is reserved and never emitted.
Every failure is an error (`Custom(0x100 + VerifyError)` for proof failures);
Solana's transaction atomicity guarantees a failing chunk does not advance
the state.

## 11. Solver

`crates/solver`: holds only the public bundle. It sends v1 transactions
(≤ 4,096 bytes; compute-unit and loaded-accounts limits in the message
config) by default, or legacy 1,232-byte ones with `--tx-format legacy`.
`Verify` chunks are 16 bytes below the largest payload whose signed
transaction fits, rounded down to a multiple of 4 (3,840 bytes with v1, 980
legacy). The session-creation transaction
(`CreateAccount` + `Initialize`) also carries the first proof chunk; the
stream is cut at the out-of-domain boundary and planned from the on-chain
offset, so `resume` continues wherever the session stands; the last `Verify`
carries `Finalize`. In buffered mode (v1 only) the chunk length is the
largest `Write` payload whose signed transaction fits (a multiple of 4), the
creation transaction (`CreateAccount` + `InitializeBuffered`) carries the
whole chunk table and no proof bytes, the `Write`s follow in any order
(resuming sends only the chunks whose table entry is still nonzero), then
`VerifyBuffered` transactions (one per cut plus one; their compute limits
differ by one unit so that calls sent together with one blockhash have
distinct signatures) until the session is verified.

## 12. Migration registry

`registry/` (`starkraft_registry`), one instruction:

| tag | instruction | data | accounts |
|---:|---|---|---|
| 0 | Register | alg u16, pq_key_hash [32] | entry PDA (w), session, payer (w, s), system program |

* `alg`: 1 ML-DSA-44, 2 ML-DSA-65, 3 ML-DSA-87, 4 Falcon-512, 5 Falcon-1024,
  6 SLH-DSA-SHA2-128s, 7 SLH-DSA-SHA2-128f;
  `pq_key_hash = SHA-256("starkraft/pq-key/v1" ‖ alg ‖ raw public key)`.
* The session must be owned by the verifier id compiled into the registry
  (`STARKRAFT_VERIFIER_ID`), carry `SRKSESS1`, be `VERIFIED` or `CONSUMED`,
  use the key configuration (33), and have context
  `SHA-256("starkraft/pq-migration/v2" ‖ registry id ‖ compress(x, y) ‖ alg ‖ pq_key_hash)`.
* Entry PDA `["pq-migration", compress(x, y)]`: created by transferring the rent
  shortfall from the payer, then `Allocate(120)` and `Assign(registry)` with the
  PDA signer (pre-funded PDAs do not block it); rejected if already owned by
  the registry.
* Entry layout (120 bytes): magic `SRKPQMG1` [8], old pubkey [32],
  pq_key_hash [32], receipt [32], slot u64, config_id u32, bump u8, pad u8,
  alg u16.
