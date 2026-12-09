// Checks a real migration on a running cluster with the SDK (used by
// scripts/e2e-localnet.sh): the key-proof session verifies against the
// migration context, the registry entry matches the PQC key, and a different
// PQC key is rejected.
//
// node scripts/e2e-check.mjs <rpc> <verifier> <registry> <session> <old pubkey> <pq key file> <alg>
import { readFileSync } from 'node:fs';
import { address, createSolanaRpc } from '@solana/kit';
import {
  KEY_CONFIG_ID,
  entryMatchesPqKey,
  fetchAndVerifySession,
  getPqAlg,
  lookupMigration,
  migrationContext,
  pqKeyHash,
  publicKeyToKeyStatement,
  verifyMigrationEntry,
} from '../dist/index.js';

const [rpcUrl, verifier, registryId, sessionId, oldId, pqFile, algName] = process.argv.slice(2);
const rpc = createSolanaRpc(rpcUrl);
const [programId, registry, session, oldPubkey] = [verifier, registryId, sessionId, oldId].map((a) => address(a));
const pq = new Uint8Array(readFileSync(pqFile));
const alg = getPqAlg(algName).id;

const context = migrationContext({ registry, oldPubkey, alg, pqKeyHash: pqKeyHash(alg, pq) });
await fetchAndVerifySession(rpc, session, {
  programId,
  expectedStatement: publicKeyToKeyStatement(oldPubkey),
  expectedContext: context,
  configId: KEY_CONFIG_ID,
  allowConsumed: true,
});

const { entry } = await lookupMigration(rpc, { registry, oldPubkey });
if (entry === null) throw new Error('the key is not registered');
verifyMigrationEntry(entry, { registry, oldPubkey, alg, pqPublicKey: pq });
const other = pq.slice();
other[0] ^= 1;
if (entryMatchesPqKey(entry, { registry, oldPubkey, alg, pqPublicKey: other })) throw new Error('entry matched another PQC key');
console.log('SDK OK');
