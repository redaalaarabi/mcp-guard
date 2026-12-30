import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { InMemorySpanExporter, BasicTracerProvider, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-base';
import { trace } from '@opentelemetry/api';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuditLog, type AuditRecord } from '../src/audit.ts';
import { Guard } from '../src/guard.ts';
import { loadPolicy } from '../src/policy.ts';
import { startUpstream, type Upstream } from './helpers.ts';

const policy = loadPolicy({
  version: 1,
  sqlTools: { execute_sql: 'query' },
  tools: { list_tables: 'allow', delete_project: 'deny' },
});

let upstream: Upstream;
let records: AuditRecord[];
let agent: Client;
let handlerClose: () => Promise<void>;

beforeEach(async () => {
  upstream = await startUpstream();
  records = [];
  const audit = new AuditLog((l) => records.push(JSON.parse(l)));
  const guard = new Guard({ upstream: upstream.client, policy, audit, user: 'alice' });
  const handler = createMcpHandler(() => guard.createServer());
  handlerClose = () => handler.close();
  agent = new Client({ name: 'agent', version: '1' }, { versionNegotiation: { mode: 'auto' } });
  await agent.connect(
    new StreamableHTTPClientTransport(new URL('http://guard.test/mcp'), { fetch: (u, i) => handler.fetch(new Request(u, i)) }),
  );
});

afterEach(async () => {
  await agent.close();
  await handlerClose();
  await upstream.close();
});

const text = (r: { content?: unknown }) => (r.content as { text: string }[])[0]!.text;

describe('guard proxy', () => {
  it('lists the upstream tools', async () => {
    const tools = await agent.listTools();
    expect(tools.tools.map((t) => t.name).sort()).toEqual(['delete_project', 'execute_sql', 'list_tables']);
  });

  it('forwards a read and returns the upstream result', async () => {
    const r = await agent.callTool({ name: 'execute_sql', arguments: { query: 'select 1' } });
    expect(text(r)).toBe('ran: select 1');
    expect(upstream.calls).toHaveLength(1);
    expect(records.at(-1)).toMatchObject({ decision: 'allow', effect: 'read', tool: 'execute_sql', user: 'alice', server: 'upstream' });
  });

  it('does not forward a destructive statement when no approval is possible', async () => {
    const r = await agent.callTool({ name: 'execute_sql', arguments: { query: 'delete from users' } });
    expect(r.isError).toBe(true);
    expect(upstream.calls).toHaveLength(0);
    expect(records.at(-1)).toMatchObject({ effect: 'destructive' });
    expect(records.at(-1)!.decision).not.toBe('allow');
  });

  it('does not forward SQL that does not parse', async () => {
    const r = await agent.callTool({ name: 'execute_sql', arguments: { query: 'selec 1' } });
    expect(r.isError).toBe(true);
    expect(upstream.calls).toHaveLength(0);
    expect(records.at(-1)).toMatchObject({ decision: 'deny', effect: 'deny' });
  });

  it('applies tool rules to tools without SQL', async () => {
    expect(text(await agent.callTool({ name: 'list_tables', arguments: {} }))).toBe('users, orders');
    const denied = await agent.callTool({ name: 'delete_project', arguments: { id: 'p1' } });
    expect(denied.isError).toBe(true);
    expect(upstream.calls.map((c) => c.name)).toEqual(['list_tables']);
  });

  it('writes one audit record per call, with argument values redacted', async () => {
    await agent.callTool({ name: 'execute_sql', arguments: { query: "select 'hunter2'" } });
    await agent.callTool({ name: 'list_tables', arguments: {} });
    expect(records).toHaveLength(2);
    expect(JSON.stringify(records[0])).not.toContain('hunter2');
    expect(records[0]!.args).toEqual({ query: '[redacted string]' });
    expect(records[0]!.argsHash).toMatch(/^[0-9a-f]{64}$/);
    expect(records[0]!.policyHash).toBe(policy.hash);
  });
});

describe('guard spans', () => {
  it('emits one OpenTelemetry span per decision without argument values', async () => {
    const exporter = new InMemorySpanExporter();
    const provider = new BasicTracerProvider({ spanProcessors: [new SimpleSpanProcessor(exporter)] });
    trace.setGlobalTracerProvider(provider);
    try {
      await agent.callTool({ name: 'execute_sql', arguments: { query: "select 'hunter2'" } });
      const spans = exporter.getFinishedSpans().filter((s) => s.name === 'mcp_guard.decision');
      expect(spans).toHaveLength(1);
      expect(spans[0]!.attributes).toMatchObject({ 'mcp_guard.tool': 'execute_sql', 'mcp_guard.effect': 'read', 'mcp_guard.decision': 'allow' });
      expect(JSON.stringify(spans[0]!.attributes)).not.toContain('hunter2');
    } finally {
      trace.disable();
      await provider.shutdown();
    }
  });
});
