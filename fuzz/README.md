# Fuzzing

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer) targets for
the verifier and the two programs. This directory is a separate Cargo
workspace (its own `Cargo.lock` and `target/`); it needs a nightly toolchain.

```sh
cargo install cargo-fuzz                     # 0.13 or later
cargo +nightly fuzz list                     # from the repository root
cargo +nightly fuzz run -O verifier_stream -- -max_len=8192
cargo +nightly fuzz run -O verifier_state
cargo +nightly fuzz run -O program_ix
# Parallel, time-boxed, keep going after a crash:
cargo +nightly fuzz run -O verifier_stream -- -fork=8 -ignore_crashes=1 -max_len=8192 -max_total_time=1200
```

With `-O`, the fuzz crate's release profile applies, which mirrors the
on-chain build (overflow checks on everywhere except `stark-field`). Without
`-O`, cargo-fuzz forces debug assertions and overflow checks into every crate
(as a downstream crate with `overflow-checks = true` would build the
verifier). Run `verifier_stream` both ways: wire-reachable code must not
depend on the build's overflow checks. `verifier_state` is meant for `-O` only: it puts
non-canonical field elements in the state, and the field arithmetic is
allowed to wrap on those. AddressSanitizer is on by default (`-s none` is
~2x faster for long runs).

Crashes land in `fuzz/artifacts/<target>/`; reproduce one with
`cargo +nightly fuzz run -O <target> fuzz/artifacts/<target>/crash-...` and
print the decoded input with `cargo +nightly fuzz fmt -O <target> <file>`.
Coverage: `cargo +nightly fuzz coverage <target>` then `llvm-cov report`
(see the cargo-fuzz book).

## Targets

| target | input | properties |
|---|---|---|
| `verifier_stream` | a base proof (or raw bytes after an optional valid header), up to 8 mutations (bit flips, byte sets, boundary field values `0, 1, p−1, p, p+1, 2^31−1, 2^32−1`, insertions, deletions, splices from another proof, internal copies, truncation, appended bytes, statement and context bit flips), up to 64 chunk cut points, a source misalignment | no panic; the verdict **and the error** are identical when the same bytes are fed in the given chunks (from a misaligned buffer) or in one call; an unmodified proof is accepted; any other accepted input must also pass the unmodified upstream Plonky3 verifier (`stark_prover::decode::verify_upstream`), otherwise the target panics with `SOUNDNESS` |
| `verifier_state` | arbitrary bytes as a persisted `VerifierState` + `ItemBuffer` (optionally with a valid magic/config/phase), or a real state after a prefix of a valid proof with up to 8 overwritten words; arbitrary sizes/alignments | `from_bytes_mut` accepts exactly the right size at 4-byte alignment; `step` (on the rest of the proof or on arbitrary bytes) and `next_request` never panic and have no UB (errors are fine) |
| `program_ix` | arbitrary instruction data (or well-formed data for a fuzzer-chosen tag), up to 6 fake accounts (address/owner from a small set so the programs' ids, duplicates and the system program occur; signer/writable flags; empty, short or session-sized data with fuzzer-chosen header fields, statement, optionally the correct migration context, and pokes) | the verifier program's and the registry's processors, the session-layout views (`regions`, `split`, `header`) at every alignment, `Entry` and `PqAlg` parsing never panic |

`program_ix` runs both processors natively on fake runtime accounts
(`src/lib.rs`, `accounts::FakeAccount`; the verifier program is a `cdylib`, so
its `processor.rs` is compiled into this crate with `#[path]`). Natively,
`Clock::get`/`Rent::get` return `UnsupportedSysvar`, so instructions stop at
their first sysvar read; everything before it (data parsing, account, owner,
signer, layout, status, chain checks; `Consume`; `Close` of a consumed
session; the registry up to the PDA derivation) is covered. Verification
itself is covered by `verifier_stream`; end-to-end program behaviour by the
Mollusk tests in `program/tests` and `registry/tests`.

## Base proofs

`proofs/*.bin` are the proofs `verifier_stream` mutates (two per
configuration: `p34*` preimage, `p33*` key), each
`config u16 LE | 0u16 | statement [64] | context [32] | wire`. They are
deterministic (seeded, so **not** zero-knowledge) and were checked by both the
native and the upstream verifier when generated. Regenerate them (~2 minutes)
after a wire-format or configuration change:

```sh
cd fuzz && cargo run --release -p starkraft-fuzz-gen-corpus
```

## Corpora

Corpora are not checked in. `fuzz run` keeps its corpus in
`fuzz/corpus/<target>/`; replay one without fuzzing with `-- -runs=0`.

## Miri

`scripts/miri.sh` (repository root) runs the targeted `unsafe` tests,
including this crate's `src/lib.rs` tests (both processors on fake accounts),
under Miri.
