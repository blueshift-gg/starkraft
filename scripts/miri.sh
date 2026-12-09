#!/usr/bin/env bash
# Runs the tests that exercise `unsafe` code under Miri.
#
#   scripts/miri.sh           # targeted tests (~2-3 minutes)
#   MIRI_FULL=1 scripts/miri.sh   # also the field's Plonky3 differential tests (~15 min)
#
# Full proof verification is far too slow under Miri; the targeted tests
# cover every `unsafe` block that runs off-chain:
#   stark-verifier  streaming::unsafe_tests (byte casts, `words_of`, `ood_ext`,
#                   zeroed sessions, no padding, corrupt-state bounds)
#   program-interface  tests/layout.rs (session header cast, regions)
#   stark-prover    stream::tests (volatile wipe, zeroed session)
#   fuzz            lib tests (the verifier program's and the registry's
#                   processors on fake pinocchio accounts)
# The two Solana syscalls (`sol_sha256`, `sol_remaining_compute_units`) only
# exist on target_os = "solana" and cannot run under Miri.
#
# Plonky3's BabyBear uses NEON intrinsics on aarch64 that Miri does not
# implement; the Plonky3 differential tests (MIRI_FULL) are interpreted for
# x86_64 (scalar fallback) instead, which Miri supports on any host.
set -euo pipefail
cd "$(dirname "$0")/.."

TOOLCHAIN="${MIRI_TOOLCHAIN:-nightly}"
MIRI="cargo +$TOOLCHAIN miri"
X86=(--target x86_64-unknown-linux-gnu)
export MIRIFLAGS="${MIRIFLAGS:-}"

$MIRI setup
if [[ "${MIRI_FULL:-0}" != 0 ]]; then
    $MIRI setup "${X86[@]}"
fi

run() {
    echo "==> miri test $*"
    $MIRI test "$@"
}

run -p stark-field --lib
run -p stark-verifier --lib
run -p starkraft-verifier-interface
run -p stark-prover --lib
(cd fuzz && run --lib)

if [[ "${MIRI_FULL:-0}" != 0 ]]; then
    run -p stark-field "${X86[@]}"
fi
echo "miri: all passed"
