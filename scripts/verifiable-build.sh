#!/usr/bin/env bash
# Reproducible build of the verifier and registry programs from a commit.
#
#   scripts/verifiable-build.sh [VERIFIER_ID] [COMMIT]
#
# Builds the committed tree at COMMIT (default HEAD; uncommitted changes are
# ignored) inside the pinned image of scripts/verifiable-build.Dockerfile
# (cargo-build-sbf 4.5.0, platform-tools v1.57; built on first use), the same
# way `solana-verify build` / `verify-from-repo --base-image` do: source at
# /build, `cargo build-sbf -- --locked`. The registry is built with
# VERIFIER_ID (or env STARKRAFT_VERIFIER_ID) compiled in; without one only the
# verifier is built. Writes target/verifiable/*.so and prints, per binary,
# the file's SHA-256 and the solana-verify executable hash (SHA-256 with the
# trailing zero bytes stripped, which is what `solana-verify
# get-program-hash` reports for the deployed program).
#
# Env: STARKRAFT_BUILD_IMAGE (default starkraft-verifiable-build:4.5.0),
# CARGO_BUILD_JOBS (passed through).
set -euo pipefail
VERIFIER_ID="${1:-${STARKRAFT_VERIFIER_ID:-}}"
COMMIT="${2:-HEAD}"
IMAGE="${STARKRAFT_BUILD_IMAGE:-starkraft-verifiable-build:4.5.0}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
REV=$(git rev-parse --verify "$COMMIT^{commit}")
if [ "$COMMIT" = HEAD ] && [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "note: uncommitted changes are not part of the build (building $REV)" >&2
fi
if [ -n "$VERIFIER_ID" ] && ! [[ "$VERIFIER_ID" =~ ^[1-9A-HJ-NP-Za-km-z]{32,44}$ ]]; then
  echo "not a base58 address: $VERIFIER_ID" >&2; exit 1
fi
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  if [ "$IMAGE" = starkraft-verifiable-build:4.5.0 ]; then
    docker build --platform linux/amd64 -t "$IMAGE" -f scripts/verifiable-build.Dockerfile scripts
  else
    docker pull --platform linux/amd64 "$IMAGE"
  fi
fi
OUT="$ROOT/target/verifiable"
mkdir -p "$OUT"
rm -f "$OUT/starkraft_verifier.so" "$OUT/starkraft_registry.so"
echo "commit:   $REV"
echo "image:    $IMAGE"
echo "verifier id compiled into the registry: ${VERIFIER_ID:-(none: registry not built)}"

# The source arrives on stdin (git archive), so the build sees exactly the
# commit's tracked files, like a fresh clone. RUSTUP_TOOLCHAIN pins the
# image's toolchain (rust-toolchain.toml asks for the host toolchain, which
# the image does not have); solana-verify does the same.
git archive --format=tar "$REV" | docker run --rm -i --platform linux/amd64 \
  -v "$OUT:/out" -e VERIFIER_ID="$VERIFIER_ID" -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  ${CARGO_BUILD_JOBS:+-e CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS"} \
  "$IMAGE" bash -c '
set -euo pipefail
tar -x -C /build
export RUSTUP_TOOLCHAIN=$(cd / && rustup show active-toolchain | cut -d" " -f1)
cd /build/program
cargo build-sbf -- --locked
cp /build/target/deploy/starkraft_verifier.so /out/
if [ -n "$VERIFIER_ID" ]; then
  cd /build/registry
  cargo build-sbf -- --locked --config "env.STARKRAFT_VERIFIER_ID=\"$VERIFIER_ID\""
  cp /build/target/deploy/starkraft_registry.so /out/
fi
cargo build-sbf --version | head -1
cd /out
for f in *.so; do
  echo "$f"
  echo "  sha256 (file):            $(sha256sum "$f" | cut -d" " -f1)"
  echo "  solana-verify hash:       $(perl -0777 -pe "s/\x00+\z//" "$f" | sha256sum | cut -d" " -f1)"
  chown "$HOST_UID:$HOST_GID" "$f"
done
'
echo "binaries in target/verifiable/"
