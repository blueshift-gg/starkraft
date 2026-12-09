// The GPU worker of gpu-grind.mjs: owns the GPUDevice and serves proof-of-
// work requests posted through a SharedArrayBuffer (see startGpuGrinder).
// The prefix it receives is public transcript state; it is never logged.

import { CONTROL as C, GPU_STATE, TELEMETRY as T, createGpuSearch, openGpu, P } from './gpu-grind.mjs';

self.onmessage = async ({ data: { sab, counter, telemetry } }) => {
  self.onmessage = null;
  let gpu, search, shape, rate;
  try {
    gpu = await openGpu();
    if (!gpu) throw new Error('no WebGPU adapter');
    ({ search, shape } = await createGpuSearch(gpu.device));
    // Warm up, then time 2^27 nonces of a 31-bit search (a hit ends it
    // early; only the nonces up to it are counted).
    await search(new Uint8Array(32), 8);
    let n = 0;
    const t = performance.now();
    await search(new Uint8Array(32).fill(0xa5), 31, (k) => { n += k; }, 2 ** 27);
    rate = n / Math.max(1e-3, (performance.now() - t) / 1000);
  } catch (e) {
    self.postMessage({ ok: false, error: String(e?.message ?? e) });
    return;
  }
  let lost = false;
  gpu.device.lost.then(() => { lost = true; });
  self.postMessage({ ok: true, adapter: gpu.adapter, rate });

  const ctl = new Int32Array(sab), prefix = new Uint8Array(sab, C.PREFIX, 32);
  // Telemetry for the page: which ranges of [0, p) each dispatch covered.
  const th = telemetry && new Int32Array(telemetry, 0, T.HEADER / 4);
  const cells = telemetry && new Uint8Array(telemetry, T.HEADER, T.CELLS);
  const cellOf = (n) => Math.min(T.CELLS - 1, Math.floor((n * T.CELLS) / P));
  if (th) {
    Atomics.store(th, T.WG, shape.wg);
    Atomics.store(th, T.PER, shape.per);
    Atomics.store(th, T.BATCH, shape.batch);
  }
  const onDispatch = th && (({ phase, slot, base, count, hit }) => {
    const a = cellOf(base), b = cellOf(base + count - 1);
    if (phase === 'launch') {
      Atomics.or(th, T.IN_FLIGHT, 1 << slot);
      for (let c = a; c <= b; c++) Atomics.store(cells, c, 3);
      return;
    }
    Atomics.and(th, T.IN_FLIGHT, ~(1 << slot));
    Atomics.add(th, T.DISPATCHES, 1);
    // Only the nonces up to a hit were searched.
    const last = hit >= 0 ? cellOf(hit) : b;
    for (let c = a; c <= b; c++) Atomics.store(cells, c, c <= last ? 1 + slot : 0);
    if (hit >= 0) {
      Atomics.store(cells, last, 4);
      Atomics.store(th, T.HIT, hit);
    }
  });
  for (;;) {
    const state = Atomics.load(ctl, C.STATE);
    if (state !== C.REQUEST) {
      const w = Atomics.waitAsync(ctl, C.STATE, state);
      if (w.async) await w.value;
      continue;
    }
    let status = C.FAILED, result = 0;
    if (!lost) {
      try {
        const p = prefix.slice();
        const bits = Atomics.load(ctl, C.BITS);
        if (th) {
          cells.fill(0);
          Atomics.store(th, T.BITS, bits);
          Atomics.store(th, T.HIT, -1);
          Atomics.store(th, T.STATE, GPU_STATE.SEARCHING);
          Atomics.add(th, T.SEQ, 1);
        }
        const w = await search(p, bits, counter ? (k) => Atomics.add(counter, 0, k) : undefined, P, onDispatch);
        if (th) Atomics.store(th, T.STATE, w >= 0 ? GPU_STATE.FOUND : GPU_STATE.NONE);
        p.fill(0);
        if (w >= 0) {
          status = C.HIT;
          result = w;
        } else {
          status = C.NO_HIT;
        }
      } catch {
        status = C.FAILED;
      }
    }
    Atomics.store(ctl, C.RESULT, result | 0);
    Atomics.store(ctl, C.STATUS, status);
    Atomics.store(ctl, C.STATE, C.DONE);
    Atomics.notify(ctl, C.STATE);
  }
};
