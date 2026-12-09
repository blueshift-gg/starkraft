#!/usr/bin/env bash
# End-to-end: build the program, start a local validator with it, prove,
# submit with a simulated interruption, resume, and check the receipt.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${WORK:-$(mktemp -d)}"
cd "$ROOT"
cargo-build-sbf --manifest-path program/Cargo.toml
PID=$(solana address -k target/deploy/starkraft_verifier-keypair.json)
# The registry trusts exactly this verifier (as in scripts/deploy.sh).
STARKRAFT_VERIFIER_ID="$PID" cargo-build-sbf --manifest-path registry/Cargo.toml
cargo build --release -p starkraft-cli
RID=$(solana address -k target/deploy/starkraft_registry-keypair.json)
solana-test-validator --ledger "$WORK/ledger" --reset --quiet --bpf-program "$PID" target/deploy/starkraft_verifier.so --bpf-program "$RID" target/deploy/starkraft_registry.so > "$WORK/validator.log" 2>&1 &
VAL=$!
trap 'kill $VAL 2>/dev/null || true' EXIT
until solana -u localhost cluster-version >/dev/null 2>&1; do sleep 1; done
solana-keygen new --no-bip39-passphrase -s -o "$WORK/payer.json" --force >/dev/null
solana -u localhost airdrop 100 "$(solana address -k "$WORK/payer.json")" >/dev/null
head -c 32 /dev/urandom > "$WORK/secret.bin"
./target/release/starkraft prove --preimage-file "$WORK/secret.bin" --output "$WORK/proof.bin" | tee "$WORK/prove.txt"
DIGEST=$(awk '/^digest:/ {print $2}' "$WORK/prove.txt")
./target/release/starkraft verify --digest "$DIGEST" --proof "$WORK/proof.bin"
./target/release/starkraft submit --proof "$WORK/proof.bin" --rpc localhost --keypair "$WORK/payer.json" --stop-after 3 | tee "$WORK/submit.txt"
SESSION=$(awk '/saved to/ {print $2; exit}' "$WORK/submit.txt")
./target/release/starkraft resume --proof "$WORK/proof.bin" --rpc localhost --keypair "$WORK/payer.json"
solana -u localhost account "$SESSION" --output json | python3 -c '
import json, sys, base64
d = base64.b64decode(json.load(sys.stdin)["account"]["data"][0])
assert d[:8] == b"SRKSESS1" and int.from_bytes(d[48:52], "little") == 1, "session not verified"
print("receipt:", d[56:88].hex())'
echo "E2E OK"

# Key proof: a throwaway Solana keypair, streamed with an interruption, then
# buffered (resumable VerifyBuffered).
solana-keygen new --no-bip39-passphrase -s -o "$WORK/owner.json" --force >/dev/null
OWNER=$(solana address -k "$WORK/owner.json")
./target/release/starkraft prove-key --keypair "$WORK/owner.json" --output "$WORK/key.bin"
rm -f "$WORK/owner.json"
./target/release/starkraft verify --pubkey "$OWNER" --proof "$WORK/key.bin"
./target/release/starkraft submit --proof "$WORK/key.bin" --rpc localhost --keypair "$WORK/payer.json" --stop-after 3 | tee "$WORK/ksubmit.txt"
SESSION=$(awk '/saved to/ {print $2; exit}' "$WORK/ksubmit.txt")
./target/release/starkraft resume --session "$SESSION" --proof "$WORK/key.bin" --rpc localhost --keypair "$WORK/payer.json"
./target/release/starkraft submit --proof "$WORK/key.bin" --rpc localhost --keypair "$WORK/payer.json" --buffered
echo "E2E KEY OK"

# Post-quantum migration: a key proof bound to a (stand-in) PQC public key,
# verified, then recorded in the registry. No signature by the old key.
solana-keygen new --no-bip39-passphrase -s -o "$WORK/old.json" --force >/dev/null
OLD=$(solana address -k "$WORK/old.json")
head -c 1312 /dev/urandom > "$WORK/pq.pub"
./target/release/starkraft prove-key --keypair "$WORK/old.json" --migrate-to "$WORK/pq.pub" --pq-alg ml-dsa-44 --output "$WORK/mig.bin"
rm -f "$WORK/old.json"
./target/release/starkraft submit --proof "$WORK/mig.bin" --rpc localhost --keypair "$WORK/payer.json" --buffered | tee "$WORK/msubmit.txt"
MSESSION=$(awk '/saved to/ {print $2; exit}' "$WORK/msubmit.txt")
head -c 1312 /dev/urandom > "$WORK/other.pub"
if ./target/release/starkraft register --session "$MSESSION" --pq-key "$WORK/other.pub" --pq-alg ml-dsa-44 --rpc localhost --keypair "$WORK/payer.json" 2>/dev/null; then
  echo "registered under the wrong PQC key"; exit 1
fi
./target/release/starkraft register --session "$MSESSION" --pq-key "$WORK/pq.pub" --pq-alg ml-dsa-44 --rpc localhost --keypair "$WORK/payer.json"
./target/release/starkraft status --session "$MSESSION" --rpc localhost
# Not `grep -q`: it exits at the first match, and with pipefail the CLI's next
# write to the closed pipe fails the script.
./target/release/starkraft lookup --pubkey "$OLD" --rpc localhost | grep "registered at slot" >/dev/null
echo "E2E MIGRATION OK"

# The TypeScript SDK reads the same session and registry entry.
if command -v pnpm >/dev/null && command -v node >/dev/null; then
  (cd sdk/ts && pnpm install --frozen-lockfile --silent && pnpm build >/dev/null)
  node sdk/ts/scripts/e2e-check.mjs http://127.0.0.1:8899 "$PID" "$RID" "$MSESSION" "$OLD" "$WORK/pq.pub" ml-dsa-44
  echo "E2E SDK OK"
else
  echo "E2E SDK skipped (node/pnpm not installed)"
fi

# Legacy (1,232-byte) transactions.
./target/release/starkraft submit --proof "$WORK/key.bin" --rpc localhost --keypair "$WORK/payer.json" --tx-format legacy | tail -3
echo "E2E LEGACY OK"
