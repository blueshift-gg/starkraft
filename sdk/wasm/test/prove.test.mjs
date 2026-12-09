// Proving in WASM (single-threaded Node build), then verifying with the WASM
// verifier and, when STARKRAFT_CLI points to a `starkraft` binary, with the
// native CLI (`starkraft verify`).
//
// Slow (grinding dominates): a preimage proof takes 1.5–2.5 min on a fast core,
// a key proof longer. Opt in with STARKRAFT_WASM_PROVE=preimage, key or all.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { wasm, hex, contains } from './util.mjs';

const which = process.env.STARKRAFT_WASM_PROVE ?? '';
const cli = process.env.STARKRAFT_CLI;

function nativeVerify(r) {
  const dir = mkdtempSync(join(tmpdir(), 'starkraft-wasm-'));
  try {
    const path = join(dir, 'proof.bin');
    writeFileSync(path, r.bundle);
    const out = execFileSync(cli, ['verify', '--digest', hex(r.statement), '--proof', path], { encoding: 'utf8' });
    assert.match(out, /^VALID/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function check(r, secret, configId) {
  assert.equal(r.configId, configId);
  assert.equal(r.context.length, 32);
  assert.equal(wasm.verify(configId, r.statement, r.context, r.proof), true);
  assert.equal(wasm.verifyUpstream(configId, r.statement, r.context, r.proof), true);
  const d = wasm.decodeBundle(r.bundle);
  assert.deepEqual(d.proof, r.proof);
  assert.deepEqual(d.statement, r.statement);
  // Only public data comes back.
  for (const v of Object.values(r)) {
    if (v instanceof Uint8Array) assert.ok(!contains(v, secret), 'the secret appears in the output');
  }
  // Bound to the context.
  const ctx = r.context.slice();
  ctx[31] ^= 0x80;
  assert.equal(wasm.verify(configId, r.statement, ctx, r.proof), false);
  if (cli) nativeVerify(r);
}

test('preimage proof', { skip: !['preimage', 'all'].includes(which) && 'STARKRAFT_WASM_PROVE unset' }, () => {
  const preimage = crypto.getRandomValues(new Uint8Array(32));
  const context = crypto.getRandomValues(new Uint8Array(32));
  const t = performance.now();
  const r = wasm.provePreimage(preimage, context);
  console.log(`# preimage proof: ${r.proof.length} bytes in ${((performance.now() - t) / 1000).toFixed(1)} s`);
  assert.deepEqual(r.context, context);
  assert.deepEqual(r.digest, r.statement);
  check(r, preimage, wasm.preimageConfigId());
  preimage.fill(0);
});

test('key proof', { skip: !['key', 'all'].includes(which) && 'STARKRAFT_WASM_PROVE unset' }, () => {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const pk = wasm.publicKeyFromSeed(seed);
  const t = performance.now();
  const r = wasm.proveKey(seed, new Uint8Array(32));
  console.log(`# key proof: ${r.proof.length} bytes in ${((performance.now() - t) / 1000).toFixed(1)} s`);
  assert.deepEqual(r.publicKey, pk);
  assert.deepEqual(wasm.keyStatement(pk), r.statement);
  check(r, seed, wasm.keyConfigId());
  seed.fill(0);
});
