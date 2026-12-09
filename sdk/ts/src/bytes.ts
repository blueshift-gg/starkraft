/** Byte helpers (internal and exported for convenience). */

import { StarkraftError } from './errors.js';

/** Bytes as `Uint8Array` or a hex string (with or without `0x`). */
export type BytesLike = Uint8Array | string;

export function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) {
    throw new StarkraftError('INVALID_INPUT', `invalid hex string: ${hex.length > 20 ? hex.slice(0, 20) + '…' : hex}`);
  }
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function bytesToHex(bytes: ArrayLike<number>): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i]!.toString(16).padStart(2, '0');
  return s;
}

/** Converts `BytesLike` to bytes and checks the length. */
export function toBytes(value: BytesLike, length: number, what: string): Uint8Array {
  const b = typeof value === 'string' ? hexToBytes(value) : value;
  if (!(b instanceof Uint8Array)) {
    throw new StarkraftError('INVALID_INPUT', `${what} must be a Uint8Array or a hex string`);
  }
  if (b.length !== length) {
    throw new StarkraftError('INVALID_INPUT', `${what} must be ${length} bytes, got ${b.length}`);
  }
  return b;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** Equality of two byte arrays (not constant time: all inputs here are public). */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function u16le(v: number): Uint8Array {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new StarkraftError('INVALID_INPUT', `not a u16: ${v}`);
  return new Uint8Array([v & 0xff, v >>> 8]);
}

export function readU16le(b: Uint8Array, at: number): number {
  return new DataView(b.buffer, b.byteOffset, b.byteLength).getUint16(at, true);
}

export function readU32le(b: Uint8Array, at: number): number {
  return new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(at, true);
}

export function readU64le(b: Uint8Array, at: number): bigint {
  return new DataView(b.buffer, b.byteOffset, b.byteLength).getBigUint64(at, true);
}
