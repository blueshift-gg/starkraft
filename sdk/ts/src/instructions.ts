/**
 * Instruction builders (`@solana/kit` `Instruction`s) for the receipt side of
 * the verifier program and for the registry (SPEC.md §10, §12;
 * `program/src/processor.rs`, `registry/src/processor.rs`).
 */

import {
  type AccountMeta,
  AccountRole,
  type AccountSignerMeta,
  type Address,
  type Instruction,
  type TransactionSigner,
} from '@solana/kit';

import { type BytesLike, concatBytes, toBytes, u16le } from './bytes.js';
import { RegistryInstruction, SYSTEM_PROGRAM_ADDRESS, VerifierInstruction } from './constants.js';
import { StarkraftError } from './errors.js';

type AddressOrSigner = Address | TransactionSigner;

function signerMeta(who: AddressOrSigner, role: AccountRole.READONLY_SIGNER | AccountRole.WRITABLE_SIGNER): AccountMeta | AccountSignerMeta {
  return typeof who === 'string' ? { address: who, role } : { address: who.address, role, signer: who };
}

/** `Consume` data: `[4, expected context (32)]`. */
export function getConsumeInstructionData(expectedContext: BytesLike): Uint8Array {
  return concatBytes(new Uint8Array([VerifierInstruction.Consume]), toBytes(expectedContext, 32, 'expectedContext'));
}

/** `Close` data: `[5]`. */
export function getCloseInstructionData(): Uint8Array {
  return new Uint8Array([VerifierInstruction.Close]);
}

/**
 * `Consume` (tag 4): marks a verified session consumed so its receipt is
 * single-use. Accounts: session (writable), authority (signer). Fails with
 * `WRONG_STATUS` unless verified, `NOT_AUTHORITY` if the signer is not the
 * session's authority, `CONTEXT_MISMATCH` if the context differs.
 *
 * Pass a `TransactionSigner` as `authority` to attach it to the instruction
 * (or an `Address` when the authority signs by other means, e.g. a PDA in a CPI).
 */
export function getConsumeInstruction(input: {
  programAddress: Address;
  session: Address;
  authority: AddressOrSigner;
  expectedContext: BytesLike;
}): Instruction {
  return {
    programAddress: input.programAddress,
    accounts: [{ address: input.session, role: AccountRole.WRITABLE }, signerMeta(input.authority, AccountRole.READONLY_SIGNER)],
    data: getConsumeInstructionData(input.expectedContext),
  };
}

/**
 * `Close` (tag 5): zeroes the session and refunds all its lamports to its
 * authority. Anyone may send it, but only after expiry or once consumed.
 * Accounts: session (writable), recipient = the session's authority (writable).
 */
export function getCloseInstruction(input: { programAddress: Address; session: Address; authority: Address }): Instruction {
  return {
    programAddress: input.programAddress,
    accounts: [
      { address: input.session, role: AccountRole.WRITABLE },
      { address: input.authority, role: AccountRole.WRITABLE },
    ],
    data: getCloseInstructionData(),
  };
}

/** Registry `Register` data: `[0, alg (u16 LE), pq_key_hash (32)]`. */
export function getRegisterInstructionData(alg: number, pqKeyHash: BytesLike): Uint8Array {
  if (!Number.isInteger(alg) || alg < 0 || alg > 0xffff) throw new StarkraftError('INVALID_INPUT', `invalid algorithm id ${alg}`);
  return concatBytes(new Uint8Array([RegistryInstruction.Register]), u16le(alg), toBytes(pqKeyHash, 32, 'pqKeyHash'));
}

/**
 * Registry `Register` (tag 0). Accounts: entry PDA (writable), session
 * (readonly), payer (writable signer), system program. Permissionless: what
 * it records is fixed by the session's proof (its context must be the
 * `migrationContext` of this registry, key, algorithm and PQC key hash).
 * Derive `entry` with `findMigrationEntryAddress`.
 */
export function getRegisterInstruction(input: {
  registryAddress: Address;
  entry: Address;
  session: Address;
  payer: AddressOrSigner;
  alg: number;
  pqKeyHash: BytesLike;
}): Instruction {
  return {
    programAddress: input.registryAddress,
    accounts: [
      { address: input.entry, role: AccountRole.WRITABLE },
      { address: input.session, role: AccountRole.READONLY },
      signerMeta(input.payer, AccountRole.WRITABLE_SIGNER),
      { address: SYSTEM_PROGRAM_ADDRESS as Address, role: AccountRole.READONLY },
    ],
    data: getRegisterInstructionData(input.alg, input.pqKeyHash),
  };
}
