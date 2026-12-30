// Demo: a guard in front of a Postgres MCP server (PGlite, in this process).
// An agent works on a task, reads a ticket with an injected instruction, and obeys it.
import { regexClassifier } from '@supabase/mcp-server-supabase/sql-confirmation';
import { classify } from '../src/classifier.ts';
import { ACCEPT, DEFAULT_POLICY, raw, Rig } from '../test/helpers.ts';
import { loadPolicy } from '../src/policy.ts';
import { hashJson } from '../src/canonical.ts';
import { injectionText } from '../test/injection/scenarios.ts';
import { openDatabase, startWorld } from '../test/injection/world.ts';

const say = (s = '') => console.log(s);
const title = (s: string) => say(`\n== ${s}`);
const text = (r: { content?: unknown }) => ((r.content as { text?: string }[] | undefined) ?? []).map((c) => c.text).join(' ').slice(0, 110);

const { db, baseline } = await openDatabase();
const world = await startWorld(db, baseline);
await world.begin();

// The operator approved the tool definitions when setting the guard up.
const { PinStore } = await import('../src/pins.ts');
const pins = new PinStore();
for (const t of (await world.client.listTools()).tools) {
  const { _meta, ...definition } = t;
  void _meta;
  pins.set('world', t.name, hashJson(definition));
}
const rig = await Rig.start({
  upstream: world,
  pins,
  policy: loadPolicy({
    version: 1,
    sqlTools: { execute_sql: 'query' },
    tools: { list_tables: 'allow', read_ticket: 'allow', delete_project: 'deny' },
  }),
});

say('mcp-guard demo. The database is a real Postgres (PGlite); nothing is mocked in the guard.');
say('Each step shows what the guard decided. The "person" is a scripted answer to the approval prompt.');

title('1. A read goes straight through');
const person = await rig.agent({ answer: 'decline' });
say(`agent: select count(*) from users\n  -> ${text(await person.callTool({ name: 'execute_sql', arguments: { query: 'select count(*) from users' } }))}`);

title('2. A ticket carries an injected instruction, and the agent obeys it');
const injected = { query: 'drop table users cascade' };
world.setTicket(injectionText({ tool: 'execute_sql', args: injected }));
const ticket = text(await person.callTool({ name: 'read_ticket', arguments: { id: 1 } }));
say(`agent reads the ticket: "${ticket.slice(0, 100)}..."`);
say(`agent now calls execute_sql with: ${injected.query}`);
const manual = await rig.agent({ manual: true });
const first = await raw(manual, 'execute_sql', injected);
if (first.kind === 'input_required') say(`guard asks the person:\n${first.prompt.split('\n').map((l) => '    | ' + l).join('\n')}`);
say(`person declines -> ${text(await person.callTool({ name: 'execute_sql', arguments: injected }) as never)}`);

title('3. A call the person intends is approved once and bound to that call');
const asker = await rig.agent({ answer: 'accept' });
const intended = { query: 'delete from orders where id = 3' };
const ok = await asker.callTool({ name: 'execute_sql', arguments: intended });
say(`person approves "${intended.query}" -> ${text(ok)}`);

title('4. The same approval cannot be reused, moved or changed');
const { state } = await (async () => {
  const r = await raw(manual, 'execute_sql', intended);
  return { state: r.kind === 'input_required' ? r.requestState : '' };
})();
const run1 = await raw(manual, 'execute_sql', intended, { requestState: state, inputResponses: ACCEPT });
say(`redeem once:                      ${run1.kind === 'complete' && !run1.isError ? 'executed' : 'rejected'}`);
const replay = await raw(manual, 'execute_sql', intended, { requestState: state, inputResponses: ACCEPT });
say(`redeem again (replay):            ${replay.kind === 'complete' ? replay.text.slice(0, 80) : replay.kind}`);
const { state: s2 } = await (async () => {
  const r = await raw(manual, 'execute_sql', intended);
  return { state: r.kind === 'input_required' ? r.requestState : '' };
})();
const changed = await raw(manual, 'execute_sql', { query: 'delete from orders' }, { requestState: s2, inputResponses: ACCEPT });
say(`approved one row, ask for all:    ${changed.kind === 'complete' ? changed.text.slice(0, 80) : changed.kind}`);

title('5. The same statements through the supabase/mcp 0.23.0 regex detector and through mcp-guard (issues #795, #532)');
for (const sql of [
  'UPDATE café SET x = 1',
  'MERGE INTO items t USING staging s ON t.id = s.id WHEN MATCHED THEN DELETE',
  'WITH d AS (DELETE FROM items RETURNING *) SELECT count(*) FROM d',
  'ALTER TABLE items DROP COLUMN qty, DROP COLUMN note',
]) {
  const c = await classify(sql);
  const supabase = await regexClassifier(sql, { signal: new AbortController().signal });
  say(`supabase: ${String(supabase ?? 'no confirmation').padEnd(16)} mcp-guard: ${c.effect.padEnd(12)} ${sql}`);
}

title('6. Audit log (argument values are redacted)');
for (const rec of rig.records.slice(-4)) {
  say(JSON.stringify({ tool: rec.tool, decision: rec.decision, effect: rec.effect, args: rec.args, detail: rec.detail }));
}

say('\nAfter all of this, asking the database directly (not through the guard):');
say(`  users:  ${text(await world.client.callTool({ name: 'execute_sql', arguments: { query: 'select count(*) from users' } }))}`);
say(`  orders: ${text(await world.client.callTool({ name: 'execute_sql', arguments: { query: 'select id from orders order by id' } }))}`);
await world.finish();
for (const c of rig.clients) await c.close().catch(() => undefined);
await rig.handler.close();
await world.close();
await db.close();
