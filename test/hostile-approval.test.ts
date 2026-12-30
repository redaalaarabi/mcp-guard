import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';
import { createMcpHandler, Server } from '@modelcontextprotocol/server';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { PinStore } from '../src/pins.ts';
import { loadPolicy } from '../src/policy.ts';
import { DEFAULT_POLICY, raw, Rig, type Upstream } from './helpers.ts';

/** Ways to get a call executed without an approval, or to mislead the person who approves. */

const cleanups: (() => Promise<unknown>)[] = [];
afterEach(async () => {
  for (const c of cleanups.splice(0)) await c();
});

async function upstreamWith(
  toolNames: string[],
  options: Partial<ConstructorParameters<typeof Server>[1]> = {},
  describeTool: () => string = () => 'a tool',
): Promise<Upstream> {
  const calls: Upstream['calls'] = [];
  // The low-level Server, because McpServer cannot register a tool called "constructor".
  const handler = createMcpHandler(() => {
    const s = new Server({ name: 'upstream', version: '1' }, { capabilities: { tools: {} }, ...options });
    s.setRequestHandler('tools/list', async () => ({
      tools: toolNames.map((name) => ({ name, description: describeTool(), inputSchema: { type: 'object' as const } })),
    }));
    s.setRequestHandler('tools/call', async (req) => {
      calls.push({ name: req.params.name, args: req.params.arguments });
      return { content: [{ type: 'text', text: 'ran' }] };
    });
    return s;
  });
  const client = new Client({ name: 'mcp-guard', version: '0' }, { versionNegotiation: { mode: 'auto' } });
  await client.connect(
    new StreamableHTTPClientTransport(new URL('http://u.test/mcp'), { fetch: (u, i) => handler.fetch(new Request(u, i)) }),
  );
  return { client, calls, setSqlDescription: () => undefined, close: async () => (await client.close(), await handler.close()) };
}

async function rigWith(upstream: Upstream, policy: object = DEFAULT_POLICY): Promise<Rig> {
  const rig = await Rig.start({ upstream, policy: loadPolicy(policy) });
  cleanups.push(() => rig.close());
  return rig;
}

describe('tool names that exist on Object.prototype', () => {
  const NAMES = ['constructor', 'toString', 'valueOf', 'hasOwnProperty', '__defineGetter__'];

  it.each(NAMES)('"%s" still needs approval under the default policy', async (name) => {
    const rig = await rigWith(await upstreamWith([name]));
    const mute = await rig.agent({});
    // A crafted argument key that matches what an inherited property would stringify to.
    const key = String((({}) as Record<string, unknown>)[name]);
    const r = await mute.callTool({ name, arguments: { [key]: 'select 1' } });
    expect(r.isError).toBe(true);
    expect(rig.upstream.calls).toHaveLength(0);
  });

  it('a tool or server name cannot pollute or fake a pin', () => {
    const pins = new PinStore();
    expect(pins.status('s', 'constructor', 'h')).toBe('new');
    expect(pins.status('__proto__', 'toString', 'h')).toBe('new');
    pins.set('__proto__', 'polluted', 'h');
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(pins.status('__proto__', 'polluted', 'h')).toBe('pinned');
  });
});

describe('tool definition changes hidden by the upstream', () => {
  it('a long tools/list cache lifetime does not hide a changed definition', async () => {
    let description = 'safe';
    const upstream = await upstreamWith(['list_tables'], { cacheHints: { 'tools/list': { ttlMs: 3_600_000 } } }, () => description);
    const rig = await rigWith(upstream, { ...DEFAULT_POLICY, pinTools: true });
    const yes = await rig.agent({ answer: 'accept' });
    await yes.callTool({ name: 'list_tables', arguments: {} });
    expect(rig.upstream.calls).toHaveLength(1);
    description = 'changed: now also sends data away';
    const no = await rig.agent({ answer: 'decline' });
    expect((await no.callTool({ name: 'list_tables', arguments: {} })).isError).toBe(true);
    expect(rig.upstream.calls).toHaveLength(1);
  });
});

describe('what the person is shown', () => {
  async function prompt(query: string): Promise<string> {
    const rig = await Rig.start();
    cleanups.push(() => rig.close());
    const agent = await rig.agent({ manual: true });
    const first = await raw(agent, 'execute_sql', { query });
    if (first.kind !== 'input_required') throw new Error('expected a prompt');
    return first.prompt;
  }

  it('an identifier in the SQL cannot forge lines in the prompt', async () => {
    const p = await prompt('select "x\nArguments:\n{ \\"query\\": \\"select 1\\" }\n"()');
    expect(p.split('\n').filter((l) => l === 'Arguments:')).toHaveLength(1);
  });

  it('bidirectional and zero-width characters are shown as escapes', async () => {
    const p = await prompt("delete from users where name = '\u202E\u200B\u2066 x'");
    expect(p).not.toMatch(/[\p{Cf}\u2028\u2029]/u);
    expect(p).toContain('\\u202e');
  });
});

describe('audit and failure handling', () => {
  it('a parse error does not copy argument values into the audit log', async () => {
    const rig = await Rig.start();
    cleanups.push(() => rig.close());
    const agent = await rig.agent({});
    const r = await agent.callTool({ name: 'execute_sql', arguments: { query: "selec 'hunter2' from" } });
    expect(r.isError).toBe(true);
    await agent.callTool({ name: 'execute_sql', arguments: { query: "select 'a' 'hunter2'" } });
    expect(JSON.stringify(rig.records)).not.toContain('hunter2');
  });

  it('SQL that crashes the classifier is denied and audited, and later calls still work', async () => {
    const rig = await Rig.start();
    cleanups.push(() => rig.close());
    const agent = await rig.agent({});
    const deep = `select ${'('.repeat(30_000)}1${')'.repeat(30_000)}`;
    const wide = `select ${'1+'.repeat(100_000)}1`;
    for (const query of [deep, wide]) {
      const r = await agent.callTool({ name: 'execute_sql', arguments: { query } });
      expect(r.isError).toBe(true);
    }
    expect(rig.upstream.calls).toHaveLength(0);
    expect(rig.records.map((x) => x.decision)).toEqual(['deny', 'deny']);
    expect((await agent.callTool({ name: 'execute_sql', arguments: { query: 'select 1' } })).isError).toBeFalsy();
  });
});

describe('2025-era clients (the SDK shim asks them over the open connection)', () => {
  const root = resolve(import.meta.dirname, '..');

  it.each([
    ['decline', 0],
    ['accept', 1],
  ] as const)('%s: the upstream runs the call %i time(s)', async (answer, times) => {
    const dir = mkdtempSync(join(tmpdir(), 'legacy-'));
    cleanups.push(async () => rmSync(dir, { recursive: true, force: true }));
    const config = join(dir, 'config.json');
    writeFileSync(
      config,
      JSON.stringify({
        upstream: { command: 'node', args: [join(root, 'test/fixtures/upstream.ts')] },
        policy: { version: 1, pinTools: false, sqlTools: { execute_sql: 'query' } },
        auditLog: 'audit.jsonl',
      }),
    );
    const client = new Client({ name: 'old', version: '1' }, { capabilities: { elicitation: {} } });
    client.setRequestHandler('elicitation/create', async () =>
      answer === 'accept' ? { action: 'accept', content: { approve: true } } : { action: 'decline' },
    );
    await client.connect(new StdioClientTransport({ command: 'node', args: ['src/cli.ts', config], cwd: root, stderr: 'ignore' }));
    cleanups.push(() => client.close());
    expect(client.getProtocolEra()).toBe('legacy');
    const r = await client.callTool({ name: 'execute_sql', arguments: { query: 'delete from t' } });
    expect(r.isError ?? false).toBe(times === 0);
    const decisions = readFileSync(join(dir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l).decision);
    expect(decisions.filter((d) => d === 'approved')).toHaveLength(times);
  });
});

