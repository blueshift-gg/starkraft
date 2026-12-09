// The WASM verifier against the native prover's proofs: the fixtures in
// crates/verifier/tests/fixtures (written by `stark_prover::stream::prove`;
// layout: config u16 LE, two zero bytes, statement [64], context [32], wire).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { wasm, fixture } from './util.mjs';

const fixtures = [fixture('key'), fixture('preimage')];

test('config ids', () => {
  assert.equal(wasm.keyConfigId(), 33);
  assert.equal(wasm.preimageConfigId(), 34);
  assert.equal(wasm.threadsEnabled(), false);
});

for (const f of fixtures) {
  test(`${f.name}: the native prover's proof verifies`, () => {
    assert.equal(wasm.verify(f.configId, f.statement, f.context, f.proof), true);
    assert.equal(wasm.verifyError(f.configId, f.statement, f.context, f.proof), undefined);
    assert.equal(wasm.verifyUpstream(f.configId, f.statement, f.context, f.proof), true);
  });

  test(`${f.name}: invalid variants are rejected`, () => {
    const flipped = f.proof.slice();
    flipped[flipped.length >> 1] ^= 1;
    assert.equal(wasm.verify(f.configId, f.statement, f.context, flipped), false);
    assert.equal(wasm.verifyUpstream(f.configId, f.statement, f.context, flipped), false);
    assert.equal(wasm.verify(f.configId, f.statement, f.context, f.proof.subarray(0, f.proof.length - 1)), false);
    assert.equal(wasm.verifyError(f.configId, f.statement, f.context, f.proof.subarray(0, 1000)), 'Incomplete');
    const trailing = new Uint8Array(f.proof.length + 1);
    trailing.set(f.proof);
    assert.equal(wasm.verifyError(f.configId, f.statement, f.context, trailing), 'TrailingData');
    const ctx = f.context.slice();
    ctx[0] ^= 1;
    assert.equal(wasm.verify(f.configId, f.statement, ctx, f.proof), false);
    const other = f.configId === 33 ? 34 : 33;
    assert.equal(wasm.verify(other, f.statement, f.context, f.proof), false);
    assert.equal(wasm.verifyError(1, f.statement, f.context, f.proof), 'UnsupportedConfig');
    assert.equal(wasm.verify(f.configId, f.statement, f.context, new Uint8Array()), false);
  });

  test(`${f.name}: bundle round trip`, () => {
    const b = wasm.encodeBundle(f.statement, f.context, f.proof);
    assert.deepEqual(Buffer.from(b.subarray(0, 6)), Buffer.from([0x53, 0x52, 0x4b, 0x42, 3, 0]));
    const d = wasm.decodeBundle(b);
    assert.equal(d.configId, f.configId);
    assert.deepEqual(d.statement, f.statement);
    assert.deepEqual(d.context, f.context);
    assert.deepEqual(d.proof, f.proof);
    assert.deepEqual(d.bundle, b);
  });
}

test('malformed arguments throw', () => {
  const f = fixtures[0];
  assert.throws(() => wasm.verify(f.configId, f.statement.subarray(1), f.context, f.proof), /64 bytes/);
  assert.throws(() => wasm.verify(f.configId, f.statement, f.context.subarray(1), f.proof), /32 bytes/);
  assert.throws(() => wasm.decodeBundle(new Uint8Array(200)), /not a proof bundle/);
  assert.throws(() => wasm.provePreimage(new Uint8Array(31), new Uint8Array(32)), /preimage: expected 32 bytes, got 31/);
  assert.throws(() => wasm.proveKey(new Uint8Array(32), new Uint8Array(33)), /context: expected 32 bytes/);
});

test('key statement <-> public key', () => {
  const f = fixtures[0];
  const pk = wasm.statementPublicKey(f.statement);
  assert.equal(pk.length, 32);
  assert.deepEqual(wasm.keyStatement(pk), f.statement);
  // The fixture's witness is the public test seed [0x3d; 32].
  assert.deepEqual(wasm.publicKeyFromSeed(new Uint8Array(32).fill(0x3d)), pk);
  // Vectors shared with the TypeScript SDK (generated from Rust).
  const v = JSON.parse(readFileSync(new URL('../../ts/test/vectors.json', import.meta.url), 'utf8'));
  assert.ok(v.keys.length > 0);
  for (const k of v.keys) {
    const [seed, st, key] = [k.seed, k.statement, k.publicKey].map((h) => new Uint8Array(Buffer.from(h, 'hex')));
    assert.deepEqual(wasm.publicKeyFromSeed(seed), key);
    assert.deepEqual(wasm.keyStatement(key), st);
    assert.deepEqual(wasm.statementPublicKey(st), key);
  }
  // Not a point / non-canonical encodings.
  const bad = new Uint8Array(32).fill(0xff);
  bad[31] = 0x7f; // y = 2^255 - 1 >= q
  assert.throws(() => wasm.keyStatement(bad), /non-canonical/);
  assert.throws(() => wasm.statementPublicKey(new Uint8Array(64).fill(0xff)), /not a canonical/);
});
