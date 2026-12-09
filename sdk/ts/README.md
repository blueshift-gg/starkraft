# @blueshift-gg/starkraft (TypeScript SDK)

TypeScript helpers for applications that **consume** starkraft proofs on
Solana: check a verification receipt, single-use it with `Consume`, and read
the post-quantum migration registry. It does not prove or submit proofs: use
the `starkraft` CLI, or [`sdk/wasm`](../wasm) to prove in a browser.

ESM, strict TypeScript, built on [`@solana/kit`](https://github.com/anza-xyz/kit)
(web3.js v2). Runtime dependencies: `@solana/kit`, `@noble/hashes`,
`@noble/curves`.

**Status: experimental, unaudited. Not published yet** (`private: true`).

## Install

From this repository:

```sh
cd sdk/ts
pnpm install
pnpm build        # emits dist/*.js + dist/*.d.ts
pnpm test         # cross-language vectors + unit tests
pnpm typecheck
```

Then depend on it with `"@blueshift-gg/starkraft": "file:../path/to/sdk/ts"`
(or `pnpm link`).

## Verify a receipt

A verified session account carries
`receipt = SHA-256("starkraft/receipt/v2" ‖ config_id (u16 LE) ‖ statement (64) ‖ context (32))`.
`verifySession` checks the owner, the magic, the size, the configuration, the
status (verified; consumed only with `allowConsumed`) and that the receipt
binds exactly the statement and context you expect.

```ts
import { address, createSolanaRpc, fetchEncodedAccount } from '@solana/kit';
import { fetchAndVerifySession, verifyKeySession, verifySession, PREIMAGE_CONFIG_ID, StarkraftError } from '@blueshift-gg/starkraft';

const rpc = createSolanaRpc('https://api.devnet.solana.com');
const VERIFIER = address('<verifier program id>');
const session = address('<session account>');

// Key proof (config 33): "someone knows the seed of this Solana key", bound to my context.
const account = await fetchEncodedAccount(rpc, session);
if (!account.exists) throw new Error('no such session');
try {
  verifyKeySession(account, { programId: VERIFIER, publicKey: address('<the key>'), expectedContext: myContext });
} catch (e) {
  if (e instanceof StarkraftError) console.error(e.code); // WRONG_OWNER, NOT_VERIFIED, CONSUMED, RECEIPT_MISMATCH, ...
  throw e;
}

// Preimage proof (config 34): statement = SHA-512 digest.
await fetchAndVerifySession(rpc, session, {
  programId: VERIFIER,
  configId: PREIMAGE_CONFIG_ID,
  expectedStatement: digest64,   // Uint8Array or hex
  expectedContext: myContext,    // 32 bytes
  // allowConsumed: true,        // accept a receipt that was already consumed
  // currentSlot: slot,          // reject sessions past expiry (anyone may then close them)
});
```

Key-proof statements are the affine point `x_P ‖ y_P` (canonical
little-endian), not the 32-byte address:

```ts
import { keyStatementToAddress, publicKeyToKeyStatement } from '@blueshift-gg/starkraft';
const statement = publicKeyToKeyStatement(address('<key>')); // 64 bytes
keyStatementToAddress(statement);                            // back to the address
```

`decodeSession(data)` / `decodeSessionHeader(data)` expose every header field
(authority, expiration slot, status, config, receipt, buffer length, chain
head) plus the statement, context and verifier offset.

## Consume a receipt (single use)

`Consume` (tag 4) marks a verified session consumed. Only the session's
authority may sign it, and the context must match.

```ts
import { getConsumeInstruction, getCloseInstruction } from '@blueshift-gg/starkraft';

const consumeIx = getConsumeInstruction({
  programAddress: VERIFIER,
  session,
  authority: authoritySigner,   // TransactionSigner (or Address, e.g. a PDA signing via CPI)
  expectedContext: myContext,
});
// Add to a transaction message with @solana/kit as usual.

// Afterwards (or after expiry) anyone may refund the rent to the authority:
const closeIx = getCloseInstruction({ programAddress: VERIFIER, session, authority: authorityAddress });
```

Accounts: `Consume` = session (writable), authority (signer); `Close` =
session (writable), authority (writable, the refund recipient).

## Check a registry entry

The registry records, once per Ed25519 key, the hash of the post-quantum key
it migrates to, at PDA `["pq-migration", old pubkey]`.

```ts
import { lookupMigration, verifyMigrationEntry, getPqAlg } from '@blueshift-gg/starkraft';

const REGISTRY = address('<registry program id>');
const { address: entryAddress, entry } = await lookupMigration(rpc, { registry: REGISTRY, oldPubkey: address('<old key>') });
if (entry === null) {
  console.log('not registered', entryAddress);
} else {
  console.log(getPqAlg(entry.alg).name, entry.slot);
  // Throws ENTRY_MISMATCH unless the entry migrates this key to exactly this
  // raw PQC public key (algorithm, key hash, and the key proof's receipt).
  verifyMigrationEntry(entry, { registry: REGISTRY, oldPubkey: address('<old key>'), alg: 'falcon-512', pqPublicKey: rawFalconKey });
}
```

`pqKeyHash(alg, rawKey)` and `migrationContext({ registry, oldPubkey, alg, pqKeyHash })`
compute the values a migration proof must be bound to;
`findMigrationEntryAddress` derives the PDA; `getRegisterInstruction` builds
the permissionless `Register` instruction.

| id | algorithm | raw public key |
|---:|---|---:|
| 1 | `ml-dsa-44` | 1312 |
| 2 | `ml-dsa-65` | 1952 |
| 3 | `ml-dsa-87` | 2592 |
| 4 | `falcon-512` | 897 |
| 5 | `falcon-1024` | 1793 |
| 6 | `slh-dsa-sha2-128s` | 32 |
| 7 | `slh-dsa-sha2-128f` | 32 |

## Program errors

```ts
import { getCustomErrorCode, describeVerifierError, describeRegistryError } from '@blueshift-gg/starkraft';

try { await sendAndConfirm(tx); } catch (e) {
  const c = getCustomErrorCode(e);   // { code, index } from a kit error's cause chain
  if (c) console.error(describeVerifierError(c.code)); // { name: 'NOT_AUTHORITY', message, ... }
}
```

`VerifierError` / `RegistryError` hold the codes (README "Error codes");
verifier codes `0x100 + k` are proof rejections (`VERIFY_ERROR_NAMES[k]`).

## API

| module | exports |
|---|---|
| receipts | `receiptHash` |
| key statements | `publicKeyToKeyStatement`, `keyStatementToPublicKey`, `keyStatementToAddress`, `isValidKeyStatement` |
| sessions | `decodeSessionHeader`, `decodeSession`, `isValidSessionLength`, `verifySession`, `verifyKeySession`, `fetchSession`, `fetchAndVerifySession`, `SessionStatus` |
| instructions | `getConsumeInstruction`, `getCloseInstruction`, `getRegisterInstruction` (+ `get*InstructionData`) |
| registry | `PqAlg`, `PQ_ALGORITHMS`, `getPqAlg`, `pqKeyHash`, `migrationContext`, `findMigrationEntryAddress`, `decodeMigrationEntry`, `lookupMigration`, `verifyMigrationEntry`, `entryMatchesPqKey` |
| errors | `StarkraftError` (`.code`), `VerifierError`, `RegistryError`, `VERIFY_ERROR_NAMES`, `describeVerifierError`, `describeRegistryError`, `getCustomErrorCode` |
| constants | config ids, magics, domains, layout sizes and offsets, instruction tags |

## Test vectors

`test/vectors.json` is generated by the Rust implementation (receipts,
statement ↔ address pairs from real seeds, PQC key hashes and migration
contexts for every algorithm, session accounts, registry entries, instruction
data, error codes); the tests reproduce it byte for byte. Regenerate after
changing any encoding, from the repository root:

```sh
cargo run -p starkraft-registry --example ts_vectors   # or: pnpm vectors
```

The session accounts are built with the program's own layout code
(`state::split`, `stark_verifier::init`, `state::receipt_hash`) in the state
`Finalize`/`VerifyBuffered` leave them, not by running a proof through the
program.
