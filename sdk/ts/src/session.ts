/**
 * Session accounts of the verifier program (SPEC.md §10,
 * `crates/program-interface/src/state.rs`):
 *
 * ```text
 * [ SessionHeader (128) | VerifierState | ItemBuffer | proof buffer | chunk table ]
 *                                                     (buffered sessions only)
 *
 * SessionHeader:  0 magic "SRKSESS1" [8]    8 authority [32]   40 expiration_slot u64
 *                48 status u32             52 config_id u32   56 receipt [32]
 *                88 buf_len u32            92 chunk_len u32   96 chain [32]
 * ```
 *
 * A buffered session's proof buffer holds `buf_len` bytes, followed by one
 * 32-byte chunk hash per `chunk_len`-byte chunk (zeroed once written).
 *
 * The header is the verification receipt once `status == VERIFIED`.
 */

import { type Account, type Address, fetchEncodedAccount, getAddressDecoder, type GetAccountInfoApi, type Rpc } from '@solana/kit';

import { type BytesLike, bytesEqual, readU32le, readU64le, toBytes } from './bytes.js';
import {
  MAX_CHUNKS,
  MAX_PROOF_BUFFER,
  SESSION_HEADER_LEN,
  SESSION_LEN,
  SESSION_MAGIC,
  SessionStatus,
  STATE_CONTEXT_OFFSET,
  STATE_PROOF_OFFSET_OFFSET,
  STATE_STATEMENT_OFFSET,
  KEY_CONFIG_ID,
} from './constants.js';
import { StarkraftError } from './errors.js';
import { receiptHash } from './receipt.js';
import { publicKeyToKeyStatement } from './statement.js';

export interface SessionHeader {
  magic: Uint8Array;
  /** Refund address of the rent and the only party that may `Consume`. */
  authority: Address;
  /** After this slot the session cannot advance and anyone may close it. */
  expirationSlot: bigint;
  /** {@link SessionStatus}: 0 verifying, 1 verified, 2 consumed. */
  status: number;
  configId: number;
  /** `receiptHash(configId, statement, context)` once verified; zero before. */
  receipt: Uint8Array;
  /** Proof length (buffered sessions; zero when streaming). */
  bufLen: number;
  /** Chunk length of a buffered proof (zero when streaming). */
  chunkLen: number;
  /** Streaming: head of the remaining proof-chunk hash chain (zero once all accepted; always zero when buffered). */
  chain: Uint8Array;
}

export interface Session {
  header: SessionHeader;
  /** The 64-byte statement (key proofs: `x_P ‖ y_P`; preimage proofs: SHA-512 digest). */
  statement: Uint8Array;
  /** The 32-byte context the proof is bound to. */
  context: Uint8Array;
  /** Proof bytes consumed by the verifier so far. */
  proofOffset: number;
  /** Whether this is a buffered session (account larger than `SESSION_LEN`). */
  buffered: boolean;
}

/** Whether `len` is a valid session account size (`state::valid_len`). */
export function isValidSessionLength(len: number): boolean {
  return len >= SESSION_LEN && len - SESSION_LEN <= MAX_PROOF_BUFFER + 32 * MAX_CHUNKS;
}

/** Decodes the 128-byte header (does not check the magic or the size). */
export function decodeSessionHeader(data: Uint8Array): SessionHeader {
  if (data.length < SESSION_HEADER_LEN) {
    throw new StarkraftError('INVALID_LENGTH', `session header needs ${SESSION_HEADER_LEN} bytes, got ${data.length}`);
  }
  return {
    magic: data.slice(0, 8),
    authority: getAddressDecoder().decode(data.subarray(8, 40)),
    expirationSlot: readU64le(data, 40),
    status: readU32le(data, 48),
    configId: readU32le(data, 52),
    receipt: data.slice(56, 88),
    bufLen: readU32le(data, 88),
    chunkLen: readU32le(data, 92),
    chain: data.slice(96, 128),
  };
}

/**
 * Decodes a session account's data: header, statement and context (from the
 * verifier state). Checks the size, not the magic or the status.
 */
export function decodeSession(data: Uint8Array): Session {
  if (!isValidSessionLength(data.length)) {
    throw new StarkraftError('INVALID_LENGTH', `${data.length} bytes is not a session account size`);
  }
  const s = SESSION_HEADER_LEN;
  return {
    header: decodeSessionHeader(data),
    statement: data.slice(s + STATE_STATEMENT_OFFSET, s + STATE_STATEMENT_OFFSET + 64),
    context: data.slice(s + STATE_CONTEXT_OFFSET, s + STATE_CONTEXT_OFFSET + 32),
    proofOffset: readU32le(data, s + STATE_PROOF_OFFSET_OFFSET),
    buffered: data.length > SESSION_LEN,
  };
}

/** The parts of an account `verifySession` needs (a `@solana/kit` `EncodedAccount` fits). */
export interface SessionAccount {
  /** The account owner. */
  programAddress: Address;
  data: Uint8Array;
}

export interface VerifySessionOptions {
  /** The verifier program id (the session must be owned by it). */
  programId: Address;
  /** The 64-byte statement you expect (key proofs: see `publicKeyToKeyStatement`). */
  expectedStatement: BytesLike;
  /** The 32-byte context you expect. */
  expectedContext: BytesLike;
  /** The configuration you expect: 33 (`KEY_CONFIG_ID`) or 34 (`PREIMAGE_CONFIG_ID`). */
  configId: number;
  /** Accept a consumed receipt (status 2) as well. Default `false`. */
  allowConsumed?: boolean;
  /**
   * If given, reject a session past its expiration slot. Verified receipts
   * stay valid after expiry, but anyone may then close (zero) the account.
   */
  currentSlot?: bigint;
}

/**
 * Checks that `account` is a verified session of `programId` whose receipt
 * binds exactly (`configId`, `expectedStatement`, `expectedContext`).
 * Returns the decoded session; throws a {@link StarkraftError} otherwise
 * (`WRONG_OWNER`, `INVALID_LENGTH`, `BAD_MAGIC`, `CONFIG_MISMATCH`,
 * `NOT_VERIFIED`, `CONSUMED`, `RECEIPT_MISMATCH`, `EXPIRED`).
 */
export function verifySession(account: SessionAccount, opts: VerifySessionOptions): Session {
  const statement = toBytes(opts.expectedStatement, 64, 'expectedStatement');
  const context = toBytes(opts.expectedContext, 32, 'expectedContext');
  if (account.programAddress !== opts.programId) {
    throw new StarkraftError('WRONG_OWNER', `session is owned by ${account.programAddress}, not the verifier ${opts.programId}`);
  }
  const s = decodeSession(account.data);
  const h = s.header;
  if (!bytesEqual(h.magic, SESSION_MAGIC)) {
    throw new StarkraftError('BAD_MAGIC', 'not an initialized session account');
  }
  if (h.configId !== opts.configId) {
    throw new StarkraftError('CONFIG_MISMATCH', `session has config ${h.configId}, expected ${opts.configId}`);
  }
  if (h.status === SessionStatus.Consumed) {
    if (!opts.allowConsumed) throw new StarkraftError('CONSUMED', 'the receipt was already consumed');
  } else if (h.status !== SessionStatus.Verified) {
    throw new StarkraftError('NOT_VERIFIED', `session status ${h.status} (${h.status === 0 ? 'verifying' : 'unknown'})`);
  }
  if (!bytesEqual(h.receipt, receiptHash(opts.configId, statement, context))) {
    throw new StarkraftError('RECEIPT_MISMATCH', 'the receipt does not bind the expected statement and context');
  }
  // Implied by the receipt; checked too so a mismatch is reported clearly.
  if (!bytesEqual(s.statement, statement) || !bytesEqual(s.context, context)) {
    throw new StarkraftError('RECEIPT_MISMATCH', 'the session state does not hold the expected statement and context');
  }
  if (opts.currentSlot !== undefined && opts.currentSlot > h.expirationSlot) {
    throw new StarkraftError('EXPIRED', `session expired at slot ${h.expirationSlot}`);
  }
  return s;
}

/**
 * {@link verifySession} for a key proof (config 33) of `publicKey`: the
 * expected statement is the decompressed key.
 */
export function verifyKeySession(
  account: SessionAccount,
  opts: Omit<VerifySessionOptions, 'expectedStatement' | 'configId'> & { publicKey: Address | Uint8Array },
): Session {
  const { publicKey, ...rest } = opts;
  return verifySession(account, { ...rest, configId: KEY_CONFIG_ID, expectedStatement: publicKeyToKeyStatement(publicKey) });
}

async function fetchAccount(rpc: Rpc<GetAccountInfoApi>, address: Address): Promise<Account<Uint8Array>> {
  const acc = await fetchEncodedAccount(rpc, address);
  if (!acc.exists) throw new StarkraftError('ACCOUNT_NOT_FOUND', `account ${address} does not exist`);
  return acc;
}

/** Fetches and decodes a session of `programId` (owner and magic checked, any status). */
export async function fetchSession(rpc: Rpc<GetAccountInfoApi>, address: Address, programId: Address): Promise<Session> {
  const acc = await fetchAccount(rpc, address);
  if (acc.programAddress !== programId) {
    throw new StarkraftError('WRONG_OWNER', `session is owned by ${acc.programAddress}, not the verifier ${programId}`);
  }
  const s = decodeSession(acc.data);
  if (!bytesEqual(s.header.magic, SESSION_MAGIC)) throw new StarkraftError('BAD_MAGIC', 'not an initialized session account');
  return s;
}

/** Fetches a session and runs {@link verifySession} on it. */
export async function fetchAndVerifySession(rpc: Rpc<GetAccountInfoApi>, address: Address, opts: VerifySessionOptions): Promise<Session> {
  return verifySession(await fetchAccount(rpc, address), opts);
}
