/**
 * Post-quantum migration registry (`registry/src/lib.rs`, SPEC.md §12).
 *
 * ```text
 * pq_key_hash       = SHA-256("starkraft/pq-key/v1" ‖ alg (u16 LE) ‖ raw public key)
 * migration context = SHA-256("starkraft/pq-migration/v2" ‖ registry id ‖ old pubkey ‖ alg (u16 LE) ‖ pq_key_hash)
 * entry PDA         = ["pq-migration", old pubkey] under the registry
 * entry (120 bytes) = 0 magic "SRKPQMG1" [8] | 8 old pubkey [32] | 40 pq_key_hash [32] | 72 receipt [32]
 *                   | 104 slot u64 | 112 config_id u32 | 116 bump u8 | 117 pad u8 | 118 alg u16
 * ```
 */

import { sha256 } from '@noble/hashes/sha2.js';
import {
  type Address,
  fetchEncodedAccount,
  getAddressDecoder,
  getAddressEncoder,
  getProgramDerivedAddress,
  type GetAccountInfoApi,
  type ProgramDerivedAddressBump,
  type Rpc,
} from '@solana/kit';

import { type BytesLike, bytesEqual, concatBytes, readU16le, readU32le, readU64le, toBytes, u16le } from './bytes.js';
import { ENTRY_LEN, ENTRY_MAGIC, ENTRY_SEED, KEY_CONFIG_ID, MIGRATION_CONTEXT_DOMAIN, PQ_KEY_DOMAIN } from './constants.js';
import { StarkraftError } from './errors.js';
import { receiptHash } from './receipt.js';
import { publicKeyToKeyStatement } from './statement.js';

/** Post-quantum signature schemes a key can migrate to (`PqAlg`). */
export const PqAlg = {
  MlDsa44: 1,
  MlDsa65: 2,
  MlDsa87: 3,
  Falcon512: 4,
  Falcon1024: 5,
  SlhDsaSha2_128s: 6,
  SlhDsaSha2_128f: 7,
} as const;
export type PqAlg = (typeof PqAlg)[keyof typeof PqAlg];

export interface PqAlgInfo {
  id: PqAlg;
  /** CLI name (`--pq-alg`). */
  name: string;
  /** Raw public-key length in bytes (FIPS 204 / Falcon / FIPS 205). */
  publicKeyLength: number;
}

export const PQ_ALGORITHMS: readonly PqAlgInfo[] = [
  { id: PqAlg.MlDsa44, name: 'ml-dsa-44', publicKeyLength: 1312 },
  { id: PqAlg.MlDsa65, name: 'ml-dsa-65', publicKeyLength: 1952 },
  { id: PqAlg.MlDsa87, name: 'ml-dsa-87', publicKeyLength: 2592 },
  { id: PqAlg.Falcon512, name: 'falcon-512', publicKeyLength: 897 },
  { id: PqAlg.Falcon1024, name: 'falcon-1024', publicKeyLength: 1793 },
  { id: PqAlg.SlhDsaSha2_128s, name: 'slh-dsa-sha2-128s', publicKeyLength: 32 },
  { id: PqAlg.SlhDsaSha2_128f, name: 'slh-dsa-sha2-128f', publicKeyLength: 32 },
];

/** Algorithm info by id or CLI name; throws `INVALID_INPUT` if unknown. */
export function getPqAlg(idOrName: number | string): PqAlgInfo {
  const a = PQ_ALGORITHMS.find((x) => x.id === idOrName || x.name === idOrName);
  if (!a) throw new StarkraftError('INVALID_INPUT', `unknown PQC algorithm ${JSON.stringify(idOrName)}`);
  return a;
}

const toKeyBytes = (k: Address | Uint8Array, what: string): Uint8Array =>
  typeof k === 'string' ? new Uint8Array(getAddressEncoder().encode(k)) : toBytes(k, 32, what);

/**
 * `SHA-256("starkraft/pq-key/v1" ‖ alg (u16 LE) ‖ raw public key)`. The raw
 * key length is checked against the algorithm (as the CLI does).
 */
export function pqKeyHash(alg: number | string, rawPublicKey: Uint8Array): Uint8Array {
  const a = getPqAlg(alg);
  if (rawPublicKey.length !== a.publicKeyLength) {
    throw new StarkraftError(
      'INVALID_INPUT',
      `a raw ${a.name} public key has ${a.publicKeyLength} bytes, got ${rawPublicKey.length} (pass the raw key, not PEM/base64)`,
    );
  }
  return sha256(concatBytes(PQ_KEY_DOMAIN, u16le(a.id), rawPublicKey));
}

/**
 * The context a key proof must carry to register `oldPubkey -> (alg, pqKeyHash)`
 * in `registry`: `SHA-256("starkraft/pq-migration/v2" ‖ registry ‖ old pubkey ‖ alg (u16 LE) ‖ pq_key_hash)`.
 */
export function migrationContext(input: {
  registry: Address | Uint8Array;
  oldPubkey: Address | Uint8Array;
  alg: number;
  pqKeyHash: BytesLike;
}): Uint8Array {
  return sha256(
    concatBytes(
      MIGRATION_CONTEXT_DOMAIN,
      toKeyBytes(input.registry, 'registry'),
      toKeyBytes(input.oldPubkey, 'oldPubkey'),
      u16le(input.alg),
      toBytes(input.pqKeyHash, 32, 'pqKeyHash'),
    ),
  );
}

/** The entry PDA `["pq-migration", old pubkey]` of the registry, and its bump. */
export async function findMigrationEntryAddress(
  registry: Address,
  oldPubkey: Address | Uint8Array,
): Promise<readonly [Address, ProgramDerivedAddressBump]> {
  return getProgramDerivedAddress({ programAddress: registry, seeds: [ENTRY_SEED, toKeyBytes(oldPubkey, 'oldPubkey')] });
}

export interface MigrationEntry {
  /** Compressed Ed25519 key being migrated. */
  oldPubkey: Address;
  /** {@link pqKeyHash} of the post-quantum key. */
  pqKeyHash: Uint8Array;
  /** The registering session's receipt. */
  receipt: Uint8Array;
  /** Slot of registration. */
  slot: bigint;
  configId: number;
  bump: number;
  /** {@link PqAlg} id. */
  alg: number;
}

/** Decodes a registry entry (`Entry::from_bytes`): exactly 120 bytes with magic `SRKPQMG1`. */
export function decodeMigrationEntry(data: Uint8Array): MigrationEntry {
  if (data.length !== ENTRY_LEN) {
    throw new StarkraftError('INVALID_LENGTH', `a registry entry has ${ENTRY_LEN} bytes, got ${data.length}`);
  }
  if (!bytesEqual(data.subarray(0, 8), ENTRY_MAGIC)) throw new StarkraftError('BAD_MAGIC', 'not a registry entry');
  return {
    oldPubkey: getAddressDecoder().decode(data.subarray(8, 40)),
    pqKeyHash: data.slice(40, 72),
    receipt: data.slice(72, 104),
    slot: readU64le(data, 104),
    configId: readU32le(data, 112),
    bump: data[116]!,
    alg: readU16le(data, 118),
  };
}

export interface MigrationLookup {
  /** The entry PDA (whether or not registered). */
  address: Address;
  /** The entry, or `null` if the key is not registered. */
  entry: MigrationEntry | null;
}

/**
 * Reads the registry entry of `oldPubkey`. "Registered" means the PDA is
 * owned by the registry and holds a valid entry (as `stark_solver::submit::lookup`).
 */
export async function lookupMigration(
  rpc: Rpc<GetAccountInfoApi>,
  input: { registry: Address; oldPubkey: Address | Uint8Array },
): Promise<MigrationLookup> {
  const [address] = await findMigrationEntryAddress(input.registry, input.oldPubkey);
  const acc = await fetchEncodedAccount(rpc, address);
  if (!acc.exists || acc.programAddress !== input.registry) return { address, entry: null };
  let entry: MigrationEntry;
  try {
    entry = decodeMigrationEntry(acc.data);
  } catch {
    return { address, entry: null };
  }
  const want = getAddressDecoder().decode(toKeyBytes(input.oldPubkey, 'oldPubkey'));
  if (entry.oldPubkey !== want) throw new StarkraftError('ENTRY_MISMATCH', `entry ${address} records ${entry.oldPubkey}, not ${want}`);
  return { address, entry };
}

/**
 * Checks that a registry entry migrates `oldPubkey` to exactly this
 * post-quantum key: same algorithm, `pqKeyHash(alg, rawPublicKey)`, a key
 * proof (config 33), and the receipt of the key proof bound to the migration
 * context of `registry`. Throws `ENTRY_MISMATCH` (or `INVALID_INPUT`).
 */
export function verifyMigrationEntry(
  entry: MigrationEntry,
  expected: { registry: Address; oldPubkey: Address | Uint8Array; alg: number | string; pqPublicKey: Uint8Array },
): void {
  const alg = getPqAlg(expected.alg).id;
  const oldKey = toKeyBytes(expected.oldPubkey, 'oldPubkey');
  if (entry.oldPubkey !== getAddressDecoder().decode(oldKey)) {
    throw new StarkraftError('ENTRY_MISMATCH', 'the entry is for another public key');
  }
  if (entry.alg !== alg) throw new StarkraftError('ENTRY_MISMATCH', `the entry's algorithm is ${entry.alg}, expected ${alg}`);
  const hash = pqKeyHash(alg, expected.pqPublicKey);
  if (!bytesEqual(entry.pqKeyHash, hash)) throw new StarkraftError('ENTRY_MISMATCH', 'the entry records another post-quantum key');
  if (entry.configId !== KEY_CONFIG_ID) throw new StarkraftError('ENTRY_MISMATCH', `the entry's config is ${entry.configId}, not a key proof`);
  const ctx = migrationContext({ registry: expected.registry, oldPubkey: oldKey, alg, pqKeyHash: hash });
  if (!bytesEqual(entry.receipt, receiptHash(KEY_CONFIG_ID, publicKeyToKeyStatement(oldKey), ctx))) {
    throw new StarkraftError('ENTRY_MISMATCH', 'the entry\'s receipt is not the key proof of this migration in this registry');
  }
}

/** Boolean form of {@link verifyMigrationEntry}. */
export function entryMatchesPqKey(entry: MigrationEntry, expected: Parameters<typeof verifyMigrationEntry>[1]): boolean {
  try {
    verifyMigrationEntry(entry, expected);
    return true;
  } catch (e) {
    if (e instanceof StarkraftError) return false;
    throw e;
  }
}
