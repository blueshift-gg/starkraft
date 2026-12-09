#!/usr/bin/env bash
# Builds and deploys the starkraft verifier and migration registry.
#
#   scripts/deploy.sh <localnet|devnet|testnet|mainnet|RPC_URL> [--final]
#
# Program keypairs live in deploy/<cluster>/ (gitignored; generated on first
# use; they only claim the program addresses, keep them anyway). The registry
# is built with the verifier's address compiled in (STARKRAFT_VERIFIER_ID), so
# the two are always deployed as a pair. --final removes both upgrade
# authorities (recommended before anyone relies on the registry: an upgrade
# authority could otherwise forge verified sessions or entries).
# mainnet (or STARKRAFT_VERIFIABLE=1) deploys the reproducible Docker build of
# the committed tree (scripts/verifiable-build.sh) and requires a clean
# worktree; other clusters use the local cargo-build-sbf.
# Writes deploy/<cluster>/ids.env for the CLI:  source deploy/<cluster>/ids.env
# STARKRAFT_PAYER=<keypair file> pays and becomes the upgrade authority
# (default: the Solana CLI config's keypair).
set -euo pipefail
CLUSTER="${1:?usage: scripts/deploy.sh <localnet|devnet|testnet|mainnet|RPC_URL> [--final]}"
FINAL="${2:-}"
PAYER=(${STARKRAFT_PAYER:+-k "$STARKRAFT_PAYER"})
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
case "$CLUSTER" in
  localnet|localhost) URL=http://127.0.0.1:8899; NAME=localnet ;;
  devnet) URL=https://api.devnet.solana.com; NAME=devnet ;;
  testnet) URL=https://api.testnet.solana.com; NAME=testnet ;;
  mainnet|mainnet-beta) URL=https://api.mainnet-beta.solana.com; NAME=mainnet ;;
  *) URL="$CLUSTER"; NAME=custom ;;
esac
KEYS="${STARKRAFT_KEYS:-deploy/$NAME}"
mkdir -p "$KEYS"
for p in starkraft_verifier starkraft_registry; do
  [ -f "$KEYS/$p-keypair.json" ] || solana-keygen new --no-bip39-passphrase -s -o "$KEYS/$p-keypair.json" >/dev/null
done
VERIFIER=$(solana address -k "$KEYS/starkraft_verifier-keypair.json")
REGISTRY=$(solana address -k "$KEYS/starkraft_registry-keypair.json")
echo "cluster:  $URL"
echo "verifier: $VERIFIER"
echo "registry: $REGISTRY"

VERIFIABLE="${STARKRAFT_VERIFIABLE:-0}"
[ "$NAME" = mainnet ] && VERIFIABLE=1
if [ "$VERIFIABLE" = 1 ]; then
  if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    echo "commit your changes first: the verifiable build uses the committed tree" >&2
    exit 1
  fi
  scripts/verifiable-build.sh "$VERIFIER"
  SO=target/verifiable
else
  cargo-build-sbf --manifest-path program/Cargo.toml
  STARKRAFT_VERIFIER_ID="$VERIFIER" cargo-build-sbf --manifest-path registry/Cargo.toml
  SO=target/deploy
fi

solana program deploy -u "$URL" ${PAYER[@]+"${PAYER[@]}"} --program-id "$KEYS/starkraft_verifier-keypair.json" "$SO/starkraft_verifier.so"
solana program deploy -u "$URL" ${PAYER[@]+"${PAYER[@]}"} --program-id "$KEYS/starkraft_registry-keypair.json" "$SO/starkraft_registry.so"

if [ "$FINAL" = "--final" ]; then
  solana program set-upgrade-authority -u "$URL" ${PAYER[@]+"${PAYER[@]}"} "$VERIFIER" --final
  solana program set-upgrade-authority -u "$URL" ${PAYER[@]+"${PAYER[@]}"} "$REGISTRY" --final
  echo "both programs are now immutable"
fi

cat > "$KEYS/ids.env" <<IDS
export STARKRAFT_RPC=$URL
export STARKRAFT_PROGRAM_ID=$VERIFIER
export STARKRAFT_REGISTRY_ID=$REGISTRY
IDS
echo "wrote $KEYS/ids.env  (source it before using the starkraft CLI)"
if [ "$VERIFIABLE" = 1 ]; then echo "built from commit $(git rev-parse HEAD)"; fi
sha256sum "$SO/starkraft_verifier.so" "$SO/starkraft_registry.so" 2>/dev/null || shasum -a 256 "$SO/starkraft_verifier.so" "$SO/starkraft_registry.so"
