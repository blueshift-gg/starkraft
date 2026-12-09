// Worker half of gpu-grind.html: the blocking `grind` the prover calls.
import { startGpuGrinder } from '../gpu-grind.mjs';

const prefixes = [new Uint8Array(32), new Uint8Array(32).fill(0xff)];
for (let i = 0; prefixes.length < 6; i++) prefixes.push(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`prefix ${i}`))));
const g = await startGpuGrinder({ minRate: 0 });
if (!g) {
  self.postMessage({ error: 'startGpuGrinder returned null' });
} else {
  const results = [];
  for (const [i, p] of prefixes.entries()) for (const bits of [8, 16]) results.push({ i, bits, w: g.grind(p, bits) });
  self.postMessage({ adapter: g.adapter, rate: g.rate, results });
  g.close();
}
