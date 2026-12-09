/**
 * SDK errors, and the custom error codes of the verifier and registry
 * programs (`ProgramError::Custom(n)`; `program/src/processor.rs`,
 * `registry/src/processor.rs`, README "Error codes").
 */

import { isSolanaError, SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM } from '@solana/kit';

/** Why an SDK call rejected its input or an account. */
export type StarkraftErrorCode =
  /** Malformed argument (wrong length, bad hex, unknown algorithm, ...). */
  | 'INVALID_INPUT'
  /** The account does not exist. */
  | 'ACCOUNT_NOT_FOUND'
  /** The account is not owned by the expected program. */
  | 'WRONG_OWNER'
  /** The account size is not a valid session / entry size. */
  | 'INVALID_LENGTH'
  /** The account does not start with the expected magic. */
  | 'BAD_MAGIC'
  /** The session is not verified (still verifying, or unknown status). */
  | 'NOT_VERIFIED'
  /** The session is verified but its receipt was already consumed. */
  | 'CONSUMED'
  /** The session's configuration is not the expected one. */
  | 'CONFIG_MISMATCH'
  /** The receipt does not bind the expected statement and context. */
  | 'RECEIPT_MISMATCH'
  /** The session is past its expiration slot (anyone may close it). */
  | 'EXPIRED'
  /** The statement is not a canonical on-curve Ed25519 point / key. */
  | 'INVALID_KEY'
  /** A registry entry does not match the expected key or PQC key. */
  | 'ENTRY_MISMATCH';

export class StarkraftError extends Error {
  readonly code: StarkraftErrorCode;
  constructor(code: StarkraftErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'StarkraftError';
    this.code = code;
  }
}

/** Verifier program custom errors (`program/src/processor.rs`, `err`). */
export const VerifierError = {
  BAD_SESSION: 1,
  EXPIRED: 2,
  WRONG_OFFSET: 3,
  NOT_COMPLETE: 4,
  WRONG_STATUS: 5,
  CONTEXT_MISMATCH: 6,
  NOT_AUTHORITY: 7,
  WRONG_MODE: 8,
  BUFFER_OVERFLOW: 9,
  CHAIN_MISMATCH: 10,
  ALREADY_WRITTEN: 11,
} as const;
export type VerifierErrorName = keyof typeof VerifierError;

/** Proof failures are reported as `VERIFY_ERROR_BASE + VerifyError discriminant`. */
export const VERIFY_ERROR_BASE = 0x100;

/** `stark_verifier::VerifyError`, in discriminant order (stable). */
export const VERIFY_ERROR_NAMES = [
  'UnsupportedConfig',
  'BadHeader',
  'NonCanonicalField',
  'OodPointInDomain',
  'ZeroDenominator',
  'OodEvaluationMismatch',
  'MerkleRootMismatch',
  'MerkleStackNotEmpty',
  'FriRowMismatch',
  'FinalPolyMismatch',
  'PowWitness',
  'Transcript',
  'TrailingData',
  'Incomplete',
  'AlreadyFailed',
  'BadState',
  'BadStatement',
] as const;

/** Registry program custom errors (`registry/src/processor.rs`, `err`). */
export const RegistryError = {
  WRONG_VERIFIER: 1,
  NOT_VERIFIED: 2,
  NOT_A_KEY_PROOF: 3,
  CONTEXT_MISMATCH: 4,
  WRONG_ENTRY_ADDRESS: 5,
  ALREADY_REGISTERED: 6,
  UNKNOWN_ALGORITHM: 7,
  WRONG_SYSTEM_PROGRAM: 8,
} as const;
export type RegistryErrorName = keyof typeof RegistryError;

const VERIFIER_HINTS: Record<number, string> = {
  1: 'not a session account of this program',
  2: 'the session expired (or the requested lifetime is too long); close it and start again',
  3: 'this chunk was already applied (someone else may have submitted it), or a buffered chunk index or length is off the session\'s layout; resume',
  4: 'the proof is not complete yet',
  5: 'the session is not in the state this instruction needs',
  6: 'the expected context differs from the session\'s',
  7: 'only the session\'s authority may do this',
  8: 'streaming instruction on a buffered session or vice versa',
  9: 'the proof does not fit the session\'s buffer',
  10: 'the chunk is not the one the session committed to (different bundle or transaction format)',
  11: 'this chunk of the buffered session was already written (someone else may have submitted it); resume',
};

const REGISTRY_HINTS: Record<number, string> = {
  1: 'the session is not owned by the verifier program this registry trusts',
  2: 'the session has not been verified',
  3: 'the session is not a key proof (config 33)',
  4: 'the proof was bound to another PQC key, algorithm or registry',
  5: 'entry PDA mismatch',
  6: 'this public key already has a registry entry',
  7: 'unknown PQC algorithm id',
  8: 'wrong system program account',
};

export interface ProgramErrorInfo {
  code: number;
  /** e.g. `WRONG_STATUS`, `PROOF_REJECTED`, `UNKNOWN`. */
  name: string;
  message: string;
  /** For `PROOF_REJECTED`: the `VerifyError` name (e.g. `MerkleRootMismatch`). */
  verifyError?: string;
}

/** Names a custom error code of the verifier program. */
export function describeVerifierError(code: number): ProgramErrorInfo {
  if (code >= VERIFY_ERROR_BASE) {
    const k = code - VERIFY_ERROR_BASE;
    const v = VERIFY_ERROR_NAMES[k];
    const info: ProgramErrorInfo = {
      code,
      name: 'PROOF_REJECTED',
      message: `verifier error ${k}${v ? ` (${v})` : ''}: the proof is invalid for this statement`,
    };
    if (v) info.verifyError = v;
    return info;
  }
  const name = (Object.keys(VerifierError) as VerifierErrorName[]).find((n) => VerifierError[n] === code);
  return name
    ? { code, name, message: VERIFIER_HINTS[code] ?? name }
    : { code, name: 'UNKNOWN', message: `unknown verifier error ${code}` };
}

/** Names a custom error code of the registry program. */
export function describeRegistryError(code: number): ProgramErrorInfo {
  const name = (Object.keys(RegistryError) as RegistryErrorName[]).find((n) => RegistryError[n] === code);
  return name
    ? { code, name, message: REGISTRY_HINTS[code] ?? name }
    : { code, name: 'UNKNOWN', message: `unknown registry error ${code}` };
}

/**
 * The `Custom(n)` code carried by a `@solana/kit` error (e.g. a failed
 * `sendTransaction` preflight or simulation), searching the `cause` chain.
 * Returns the code and the failing instruction's index, or `undefined`.
 * Which program failed is up to the caller (see the index).
 */
export function getCustomErrorCode(error: unknown): { code: number; index: number } | undefined {
  let e: unknown = error;
  for (let depth = 0; e != null && depth < 16; depth++) {
    if (isSolanaError(e, SOLANA_ERROR__INSTRUCTION_ERROR__CUSTOM)) {
      return { code: e.context.code, index: e.context.index };
    }
    e = (e as { cause?: unknown }).cause;
  }
  return undefined;
}
