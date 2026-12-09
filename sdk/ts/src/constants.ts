/**
 * Layout constants of the verifier program (`crates/program-interface`) and
 * the migration registry (`registry/src/lib.rs`). All integers little-endian.
 */

const utf8 = (s: string) => new TextEncoder().encode(s);

/** Configuration of Ed25519 key proofs (statement `x_P ‖ y_P`). */
export const KEY_CONFIG_ID = 33;
/** Configuration of SHA-512 preimage proofs (statement = 64-byte digest). */
export const PREIMAGE_CONFIG_ID = 34;

/** First 8 bytes of an initialized session account. */
export const SESSION_MAGIC: Uint8Array = utf8('SRKSESS1');
/** `SessionHeader` size; the verifier state follows it. */
export const SESSION_HEADER_LEN = 128;
/** Size of a streaming session account; buffered sessions are larger. */
export const SESSION_LEN = 19_052;
/** Largest proof buffer a buffered session may carry. */
export const MAX_PROOF_BUFFER = 256 * 1024;
/** Most chunks (32-byte chunk-table entries) a buffered session may have. */
export const MAX_CHUNKS = 96;
/** Smallest chunk length of a buffered session. */
export const MIN_CHUNK_LEN = 256;

/** Offsets of `VerifierState` fields, relative to `SESSION_HEADER_LEN`. */
export const STATE_CONFIG_ID_OFFSET = 8;
export const STATE_PROOF_OFFSET_OFFSET = 16;
export const STATE_STATEMENT_OFFSET = 20;
export const STATE_CONTEXT_OFFSET = 84;

/** Session `status` values. */
export const SessionStatus = {
  Verifying: 0,
  Verified: 1,
  Consumed: 2,
} as const;
export type SessionStatus = (typeof SessionStatus)[keyof typeof SessionStatus];

/** Domain of the receipt hash. */
export const RECEIPT_DOMAIN: Uint8Array = utf8('starkraft/receipt/v2');

/** Verifier program instruction tags (first data byte). */
export const VerifierInstruction = {
  Initialize: 0,
  Write: 1,
  Verify: 2,
  Finalize: 3,
  Consume: 4,
  Close: 5,
  VerifyBuffered: 6,
  InitializeBuffered: 7,
} as const;

/** Registry program instruction tags. */
export const RegistryInstruction = {
  Register: 0,
} as const;

/** First 8 bytes of a registry entry. */
export const ENTRY_MAGIC: Uint8Array = utf8('SRKPQMG1');
/** Registry entry account size. */
export const ENTRY_LEN = 120;
/** PDA seed prefix of registry entries: `["pq-migration", old pubkey]`. */
export const ENTRY_SEED = 'pq-migration';
/** Domain of the migration context. */
export const MIGRATION_CONTEXT_DOMAIN: Uint8Array = utf8('starkraft/pq-migration/v2');
/** Domain of the post-quantum key hash. */
export const PQ_KEY_DOMAIN: Uint8Array = utf8('starkraft/pq-key/v1');

/** The system program. */
export const SYSTEM_PROGRAM_ADDRESS = '11111111111111111111111111111111';
