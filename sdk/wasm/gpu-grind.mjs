// Proof-of-work grinding on the GPU (WebGPU) for the WebAssembly prover.
//
// The prover's proof of work asks for the smallest w in [0, p), p = 2^31 -
// 2^27 + 1, such that SHA-256(prefix ‖ le32(mont(w))) (prefix: 32 bytes of
// public Fiat–Shamir state; mont(w) = w · 2^32 mod p, the Montgomery form
// Plonky3 hashes for a BabyBear element) ends in `bits` zero bits, read as
// Plonky3's `sample_bits` reads them (the last digest word, big-endian,
// masked). The message is 36 bytes, one SHA-256 block; the first 8 rounds
// depend on the prefix only and are done here on the CPU.
//
// Proving is synchronous inside a worker and WebGPU is asynchronous, so the
// GPU lives in its own worker (gpu-grind-worker.mjs). In the proving worker:
//
//   import { startGpuGrinder } from '.../gpu-grind.mjs';
//   const gpu = await startGpuGrinder();          // null without WebGPU or
//   if (gpu) wasm.setGrinder(gpu.grind);          // cross-origin isolation
//
// `gpu.grind` posts the request through a SharedArrayBuffer and blocks in
// Atomics.wait until the GPU worker answers. The prover re-checks every
// witness and searches on the CPU whenever this returns nothing usable
// (stark_prover::grinder), so the GPU is never trusted.

export const P = 0x78000001;

const K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const IV = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

const WG = 256; // invocations per workgroup (default)
const PER = 64; // nonces per invocation (default)
const BATCH = 1 << 26; // nonces per dispatch (default); ranges are scanned in order

/** The WGSL kernel: rounds 8..60 of the single-block compression (the last
 * digest word is `IV[7] + e` after round 60), atomicMin over the hits.
 * Schedule words 16..22 and round 8's `t1` without the nonce depend on the
 * prefix only and come precomputed. */
function kernel(WG, PER) {
  const r = (x, n) => `((${x} >> ${n}u) | (${x} << ${32 - n}u))`;
  let rounds = '';
  for (let i = 8; i <= 60; i++) {
    const w = (j) => `w${j & 15}`;
    if (i >= 16 && i <= 22) {
      rounds += `    ${w(i)} = prm[${19 + i - 16}];\n`;
    } else if (i >= 16) {
      const a = w(i - 15), b = w(i - 2);
      rounds += `    ${w(i)} = (${r(b, 17)} ^ ${r(b, 19)} ^ (${b} >> 10u)) + ${w(i - 7)} + (${r(a, 7)} ^ ${r(a, 18)} ^ (${a} >> 3u)) + ${w(i)};\n`;
    }
    if (i === 8) rounds += '    t1 = prm[26] + w8;\n';
    else rounds += `    t1 = h + (${r('e', 6)} ^ ${r('e', 11)} ^ ${r('e', 25)}) + ((e & f) ^ (~e & g)) + 0x${K[i].toString(16)}u + ${w(i)};\n`;
    rounds += `    t2 = (${r('a', 2)} ^ ${r('a', 13)} ^ ${r('a', 22)}) + ((a & b) ^ (a & c) ^ (b & c));\n`;
    rounds += '    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;\n';
  }
  return `
// prm: [0..8) state after round 7, [8..16) message words 0..7 (the prefix),
// 16 first nonce, 17 nonces in this dispatch, 18 mask, [19..26) schedule
// words 16..22, 26 round 8's t1 without w8.
@group(0) @binding(0) var<storage, read> prm: array<u32, 32>;
@group(0) @binding(1) var<storage, read_write> best: atomic<u32>;

const P = 0x${P.toString(16)}u;

// x · 2^32 mod p for x < p (32 modular doublings).
fn mont(x: u32) -> u32 {
  var v = x;
  for (var i = 0u; i < 32u; i++) {
    v = v << 1u;
    if (v >= P) { v = v - P; }
  }
  return v;
}

@compute @workgroup_size(${WG})
fn main(@builtin(global_invocation_id) gid: vec3<u32>, @builtin(num_workgroups) nwg: vec3<u32>) {
  let stride = nwg.x * ${WG}u;
  let base = prm[16];
  let count = prm[17];
  let mask = prm[18];
  if (gid.x >= count) { return; }
  // The hashed word mont(n), stepped by mont(stride) (mont is linear mod p).
  var m = mont(base + gid.x);
  let step = mont(stride);
  for (var k = 0u; k < ${PER}u; k++) {
    let off = k * stride + gid.x;
    if (off >= count) { return; }
    let n = base + off;
    var w0 = prm[8]; var w1 = prm[9]; var w2 = prm[10]; var w3 = prm[11];
    var w4 = prm[12]; var w5 = prm[13]; var w6 = prm[14]; var w7 = prm[15];
    var w8 = (m << 24u) | ((m & 0xff00u) << 8u) | ((m >> 8u) & 0xff00u) | (m >> 24u);
    var w9 = 0x80000000u; var w10 = 0u; var w11 = 0u; var w12 = 0u; var w13 = 0u; var w14 = 0u;
    var w15 = 288u;
    var a = prm[0]; var b = prm[1]; var c = prm[2]; var d = prm[3];
    var e = prm[4]; var f = prm[5]; var g = prm[6]; var h = prm[7];
    var t1 = 0u; var t2 = 0u;
${rounds}
    if (((e + 0x${IV[7].toString(16)}u) & mask) == 0u) { atomicMin(&best, n); }
    m = m + step;
    if (m >= P) { m = m - P; }
  }
}
`;
}

const rotr = (x, n) => (x >>> n) | (x << (32 - n));

/** Parameters for a prefix: the state after the 8 prefix-only rounds and
 * the 8 prefix words (big-endian). */
function prefixParams(prefix, bits) {
  if (!(prefix instanceof Uint8Array) || prefix.length !== 32) throw new Error('prefix must be 32 bytes');
  if (!(bits >= 1 && bits <= 31)) throw new Error('bits must be in 1..=31');
  const m = new Uint32Array(32);
  const dv = new DataView(prefix.buffer, prefix.byteOffset, 32);
  let [a, b, c, d, e, f, g, h] = IV;
  for (let i = 0; i < 8; i++) {
    const w = dv.getUint32(4 * i, false);
    m[8 + i] = w;
    const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w) | 0;
    const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  m.set([a, b, c, d, e, f, g, h].map((x) => x >>> 0), 0);
  // Round 8's t1 without the nonce word.
  m[26] = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[8]) >>> 0;
  // Schedule words 16..22 involve only the prefix and the constant padding
  // (words 9..15); word 23 is the first to involve the nonce (word 8).
  const W = [...m.subarray(8, 16), 0, 0x80000000, 0, 0, 0, 0, 0, 288];
  const s0 = (x) => rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3), s1 = (x) => rotr(x, 17) ^ rotr(x, 19) ^ (x >>> 10);
  for (let i = 16; i <= 22; i++) W[i] = (s1(W[i - 2]) + W[i - 7] + s0(W[i - 15]) + W[i - 16]) >>> 0;
  m.set(W.slice(16, 23), 19);
  m[18] = 2 ** bits - 1;
  return m;
}

/** A GPU searcher on `device`: `search(prefix, bits, onScanned?, end = p,
 * onDispatch?)` resolves to the smallest witness in [0, end), or -1 if
 * there is none. `onScanned(n)` reports the nonces hashed (up to the hit);
 * `onDispatch({ phase: 'launch' | 'done', slot, base, count, hit })` reports
 * each dispatch (`hit` = -1 without one). `batch` (a multiple of 2^14 is
 * best) is the nonces per dispatch. `shape` is `{ batch, wg, per }`. */
export async function createGpuSearch(device, { batch = BATCH, wg = WG, per = PER } = {}) {
  if (!(batch >= 1 && batch <= 2 ** 30)) throw new Error('batch out of range');
  const module = device.createShaderModule({ code: kernel(wg, per) });
  const info = await module.getCompilationInfo?.();
  const errs = info?.messages?.filter((m) => m.type === 'error') ?? [];
  if (errs.length) throw new Error(`WGSL: ${errs.map((m) => m.message).join('; ')}`);
  const pipeline = await device.createComputePipelineAsync({ layout: 'auto', compute: { module, entryPoint: 'main' } });
  // Two slots, so the next range is queued while a result is read back.
  const slots = [0, 1].map(() => {
    const prm = device.createBuffer({ size: 128, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
    const best = device.createBuffer({ size: 4, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST });
    const stage = device.createBuffer({ size: 4, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
    const group = device.createBindGroup({ layout: pipeline.getBindGroupLayout(0), entries: [{ binding: 0, resource: { buffer: prm } }, { binding: 1, resource: { buffer: best } }] });
    return { prm, best, stage, group };
  });
  const NONE = new Uint32Array([0xffffffff]);

  function launch(s, params, base, count) {
    params[16] = base;
    params[17] = count;
    device.queue.writeBuffer(s.prm, 0, params);
    device.queue.writeBuffer(s.best, 0, NONE);
    const enc = device.createCommandEncoder();
    const pass = enc.beginComputePass();
    pass.setPipeline(pipeline);
    pass.setBindGroup(0, s.group);
    pass.dispatchWorkgroups(Math.ceil(count / (wg * per)));
    pass.end();
    enc.copyBufferToBuffer(s.best, 0, s.stage, 0, 4);
    device.queue.submit([enc.finish()]);
    return s.stage.mapAsync(GPUMapMode.READ).then(() => {
      const v = new Uint32Array(s.stage.getMappedRange())[0];
      s.stage.unmap();
      return v;
    });
  }

  async function search(prefix, bits, onScanned, end = P, onDispatch) {
    end = Math.min(end, P);
    const params = prefixParams(prefix, bits);
    const queue = [];
    let next = 0, slot = 0;
    const more = () => {
      if (next >= end) return;
      const count = Math.min(batch, end - next);
      onDispatch?.({ phase: 'launch', slot, base: next, count, hit: -1 });
      queue.push({ slot, base: next, count, result: launch(slots[slot], params, next, count) });
      slot ^= 1;
      next += count;
    };
    more();
    more();
    try {
      while (queue.length) {
        const { slot: s, base, count, result } = queue.shift();
        const v = await result;
        onDispatch?.({ phase: 'done', slot: s, base, count, hit: v === 0xffffffff ? -1 : v });
        if (v === 0xffffffff) {
          onScanned?.(count);
          more();
          continue;
        }
        if (v < base || v >= base + count) throw new Error('GPU returned a nonce outside its range');
        onScanned?.(v - base + 1);
        return v;
      }
      return -1;
    } finally {
      // Let queued ranges finish before the buffers are reused.
      await Promise.allSettled(queue.map((q) => q.result));
      params.fill(0);
    }
  }

  return { search, shape: { batch, wg, per } };
}

/** Live GPU telemetry in a SharedArrayBuffer, for visualizations: Int32
 * header words `TELEMETRY.*`, then `TELEMETRY.CELLS` bytes mapping [0, p)
 * in equal cells (0 = not scanned this search, 1/2 = scanned by queue slot
 * A/B, 3 = in flight, 4 = holds the witness). Describes work only: never
 * the prefix. */
export const TELEMETRY = { SEQ: 0, BITS: 1, STATE: 2, HIT: 3, IN_FLIGHT: 4, DISPATCHES: 5, WG: 6, PER: 7, BATCH: 8, HEADER: 64, CELLS: 1024 };
TELEMETRY.BYTES = TELEMETRY.HEADER + TELEMETRY.CELLS;
/** Telemetry search states. */
export const GPU_STATE = { IDLE: 0, SEARCHING: 1, FOUND: 2, NONE: 3 };

/** Opens a high-performance adapter and device: `{ device, adapter }` (a
 * short description) or null. */
export async function openGpu() {
  if (!globalThis.navigator?.gpu) return null;
  const adapter = await navigator.gpu.requestAdapter({ powerPreference: 'high-performance' });
  if (!adapter) return null;
  const device = await adapter.requestDevice();
  const i = adapter.info ?? {};
  const name = [i.vendor, i.architecture, i.description].filter(Boolean).join(' ') || 'WebGPU';
  return { device, adapter: name };
}

// --- The proving worker's side.

const STATE = 0, BITS = 1, STATUS = 2, RESULT = 3; // Int32 words; prefix at byte 32
const IDLE = 0, REQUEST = 1, DONE = 2;
const HIT = 1, NO_HIT = 2, FAILED = 3;
export const CONTROL = { STATE, BITS, STATUS, RESULT, IDLE, REQUEST, DONE, HIT, NO_HIT, FAILED, PREFIX: 32, BYTES: 64 };

/**
 * Starts the GPU worker and returns `{ grind, adapter, rate, close }`, or
 * null when WebGPU, SharedArrayBuffer or Atomics.wait is unavailable or the
 * GPU is slower than `minRate` hashes/s. `grind(prefix, bits)` blocks the
 * calling worker (never call it on a page's main thread) and returns the
 * witness, -1 for none, or undefined (the prover then searches on the CPU).
 * `counter` (a one-element Uint32Array over shared memory) is incremented
 * by the nonces hashed, as they are hashed; `telemetry` (a SharedArrayBuffer
 * of `TELEMETRY.BYTES`) receives the dispatches (see `TELEMETRY`). A search taking longer than
 * `timeoutMs` (default: 4× a full scan at the calibrated rate, at least
 * 10 s) disables the GPU for good.
 */
export async function startGpuGrinder({ counter = null, telemetry = null, minRate = 2e8, timeoutMs, workerUrl = new URL('./gpu-grind-worker.mjs', import.meta.url) } = {}) {
  if (!globalThis.crossOriginIsolated || typeof SharedArrayBuffer !== 'function' || !globalThis.navigator?.gpu) return null;
  if (typeof WorkerGlobalScope === 'undefined') return null; // Atomics.wait would throw on a page
  const sab = new SharedArrayBuffer(CONTROL.BYTES);
  const ctl = new Int32Array(sab), prefixBytes = new Uint8Array(sab, CONTROL.PREFIX, 32);
  const worker = new Worker(workerUrl, { type: 'module' });
  const hello = await new Promise((resolve) => {
    const t = setTimeout(() => resolve({ ok: false, error: 'GPU worker did not start' }), 20000);
    worker.onmessage = ({ data }) => { clearTimeout(t); resolve(data); };
    worker.onerror = (e) => { clearTimeout(t); resolve({ ok: false, error: e.message }); };
    worker.postMessage({ sab, counter, telemetry });
  });
  worker.onmessage = worker.onerror = null;
  if (!hello.ok || !(hello.rate >= minRate)) {
    worker.terminate();
    return null;
  }
  timeoutMs ??= Math.max(10000, (4000 * P) / hello.rate);
  let dead = false;
  function grind(prefix, bits) {
    if (dead || Atomics.load(ctl, STATE) !== IDLE) return undefined;
    prefixBytes.set(prefix);
    Atomics.store(ctl, BITS, bits);
    Atomics.store(ctl, STATE, REQUEST);
    Atomics.notify(ctl, STATE);
    const t0 = performance.now();
    while (Atomics.load(ctl, STATE) === REQUEST) {
      if (performance.now() - t0 > timeoutMs) {
        // Give up on the GPU for good; the CPU takes over.
        dead = true;
        worker.terminate();
        return undefined;
      }
      Atomics.wait(ctl, STATE, REQUEST, 500);
    }
    const status = Atomics.load(ctl, STATUS), w = Atomics.load(ctl, RESULT) >>> 0;
    prefixBytes.fill(0);
    Atomics.store(ctl, STATE, IDLE);
    if (status === HIT) return w;
    if (status === NO_HIT) return -1;
    return undefined;
  }
  return {
    grind,
    adapter: hello.adapter,
    rate: hello.rate,
    close() { dead = true; worker.terminate(); },
  };
}
