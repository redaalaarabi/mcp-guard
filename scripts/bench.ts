// Added latency of the guard. Everything runs in one process over in-memory fetch, so these numbers
// measure the guard's own work (classification, pin check, one extra tools/list to the upstream,
// audit, and the second protocol hop). They do not include network time.
import { writeFileSync, mkdirSync } from 'node:fs';
import { cpus } from 'node:os';
import { hashJson } from '../src/canonical.ts';
import { classify } from '../src/classifier.ts';
import { PinStore } from '../src/pins.ts';
import { loadPolicy } from '../src/policy.ts';
import { DEFAULT_POLICY, Rig, startUpstream } from '../test/helpers.ts';

const WARMUP = 200;
const RUNS = 2000;

const pct = (sorted: number[], p: number) => sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)]!;
const stats = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  return { n: s.length, p50_ms: round(pct(s, 50)), p95_ms: round(pct(s, 95)), mean_ms: round(xs.reduce((a, b) => a + b, 0) / xs.length) };
};
const round = (n: number) => Number(n.toFixed(3));

async function time(n: number, fn: () => Promise<unknown>): Promise<number[]> {
  for (let i = 0; i < WARMUP; i++) await fn();
  const out: number[] = [];
  for (let i = 0; i < n; i++) {
    const t = performance.now();
    await fn();
    out.push(performance.now() - t);
  }
  return out;
}

const upstream = await startUpstream();

// Direct: the agent talks to the upstream with no guard. A second upstream client is the closest equivalent.
const directClient = upstream.client;

const pins = new PinStore();
const { tools } = await upstream.client.listTools();
for (const t of tools) {
  const { _meta, ...definition } = t;
  void _meta;
  pins.set('upstream', t.name, hashJson(definition));
}
const rig = await Rig.start({ upstream, policy: loadPolicy({ ...DEFAULT_POLICY, pinTools: true }), pins });
rig.records.length = 0;
const asker = await rig.agent({ answer: 'accept' });

const readArgs = { query: 'select id, name from users where id = 1' };
const deleteArgs = { query: 'delete from users where id = 1' };

const results: Record<string, unknown> = {};
results.direct_read = stats(await time(RUNS, () => directClient.callTool({ name: 'execute_sql', arguments: readArgs })));
results.guard_read = stats(await time(RUNS, () => asker.callTool({ name: 'execute_sql', arguments: readArgs })));
results.direct_destructive = stats(await time(RUNS, () => directClient.callTool({ name: 'execute_sql', arguments: deleteArgs })));
results.guard_destructive_with_approval = stats(await time(RUNS, () => asker.callTool({ name: 'execute_sql', arguments: deleteArgs })));
results.classifier_only = stats(await time(RUNS, () => classify(readArgs.query)));

const d = results.direct_read as ReturnType<typeof stats>;
const g = results.guard_read as ReturnType<typeof stats>;
const dd = results.direct_destructive as ReturnType<typeof stats>;
const gd = results.guard_destructive_with_approval as ReturnType<typeof stats>;
results.added = {
  read: { p50_ms: round(g.p50_ms - d.p50_ms), p95_ms: round(g.p95_ms - d.p95_ms) },
  destructive_with_approval: { p50_ms: round(gd.p50_ms - dd.p50_ms), p95_ms: round(gd.p95_ms - dd.p95_ms) },
};

mkdirSync('results', { recursive: true });
writeFileSync(
  'results/latency.json',
  JSON.stringify(
    {
      note: 'In-process, in-memory fetch, no network. Differences are guard work only. The approval case includes the client answering instantly and two protocol round trips.',
      machine: { node: process.version, cpu: cpus()[0]?.model, cores: cpus().length, platform: process.platform },
      warmup: WARMUP,
      runs: RUNS,
      ...results,
    },
    null,
    2,
  ) + '\n',
);
console.log(JSON.stringify(results, null, 2));
await rig.close();
