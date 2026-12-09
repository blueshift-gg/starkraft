/**
 * Key-proof statements (config 33): the affine coordinates `x_P ‖ y_P` of an
 * Ed25519 public key, each canonical (< q) little-endian, q = 2^255 − 19
 * (SPEC.md §1). The Solana address is the compressed point: `y_P` with the
 * parity of `x_P` as bit 255 (`sha512_air::ec::affine::compress`).
 */

import { ed25519 } from '@noble/curves/ed25519.js';
import { type Address, getAddressDecoder, getAddressEncoder } from '@solana/kit';

import { type BytesLike, bytesEqual, concatBytes, toBytes } from './bytes.js';
import { StarkraftError } from './errors.js';

const Q = (1n << 255n) - 19n;
/** Edwards curve constant d = −121665 / 121666 mod q. */
const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;

function leToBigint(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
  return v;
}

function bigintToLe32(v: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

const mod = (a: bigint) => ((a % Q) + Q) % Q;

/**
 * Whether a 64-byte statement is a canonical affine point of edwards25519
 * (both coordinates `< q`, `−x² + y² = 1 + d·x²·y²`). This is the check the
 * verifier's `Initialize` applies to key-proof statements
 * (`sha512_air::ec::affine::is_on_curve`), so every statement of a verified
 * key-proof session passes it.
 */
export function isValidKeyStatement(statement: BytesLike): boolean {
  const st = toBytes(statement, 64, 'statement');
  const x = leToBigint(st.subarray(0, 32));
  const y = leToBigint(st.subarray(32, 64));
  if (x >= Q || y >= Q) return false;
  const x2 = mod(x * x);
  const y2 = mod(y * y);
  return mod(y2 - x2) === mod(1n + D * mod(x2 * y2));
}

/**
 * The compressed Ed25519 public key (32 bytes, the Solana address bytes) of
 * a key-proof statement. Throws `INVALID_KEY` if the statement is not a
 * canonical on-curve point.
 */
export function keyStatementToPublicKey(statement: BytesLike): Uint8Array {
  const st = toBytes(statement, 64, 'statement');
  if (!isValidKeyStatement(st)) {
    throw new StarkraftError('INVALID_KEY', 'statement is not a canonical edwards25519 point');
  }
  const enc = st.slice(32, 64);
  enc[31]! |= (st[0]! & 1) << 7;
  return enc;
}

/** The Solana address of a key-proof statement (see {@link keyStatementToPublicKey}). */
export function keyStatementToAddress(statement: BytesLike): Address {
  return getAddressDecoder().decode(keyStatementToPublicKey(statement));
}

/**
 * The key-proof statement `x_P ‖ y_P` of a public key (an address or its 32
 * bytes): decompresses the point and encodes both coordinates canonical
 * little-endian. Throws `INVALID_KEY` for bytes that are not the canonical
 * encoding of a curve point (such a key has no accepted statement).
 */
export function publicKeyToKeyStatement(publicKey: Address | Uint8Array): Uint8Array {
  const pk = typeof publicKey === 'string' ? new Uint8Array(getAddressEncoder().encode(publicKey)) : toBytes(publicKey, 32, 'public key');
  let x: bigint;
  let y: bigint;
  try {
    ({ x, y } = ed25519.Point.fromBytes(pk, false).toAffine());
  } catch {
    throw new StarkraftError('INVALID_KEY', 'not the encoding of an edwards25519 point');
  }
  const statement = concatBytes(bigintToLe32(x), bigintToLe32(y));
  // Reject non-canonical encodings (y ≥ q, or "−0"): compress(decompress(pk)) must be pk.
  if (!bytesEqual(keyStatementToPublicKey(statement), pk)) {
    throw new StarkraftError('INVALID_KEY', 'non-canonical point encoding');
  }
  return statement;
}
