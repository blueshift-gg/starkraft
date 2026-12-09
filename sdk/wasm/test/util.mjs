import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

/** The single-threaded Node build (`sdk/wasm/build.sh node`). */
export const wasm = require('../pkg/node/starkraft_wasm.js');

/** A verifier fixture: config u16 LE, two zero bytes, statement, context, wire. */
export function fixture(name) {
  const b = new Uint8Array(readFileSync(new URL(`../../../crates/verifier/tests/fixtures/${name}.bin`, import.meta.url)));
  return {
    name,
    configId: b[0] | (b[1] << 8),
    statement: b.slice(4, 68),
    context: b.slice(68, 100),
    proof: b.slice(100),
  };
}

export const hex = (b) => Buffer.from(b).toString('hex');

/** Whether `needle` occurs in `haystack`. */
export function contains(haystack, needle) {
  return Buffer.from(haystack.buffer, haystack.byteOffset, haystack.byteLength).indexOf(Buffer.from(needle)) >= 0;
}
