import type { Client } from '@modelcontextprotocol/client';
import { InMemorySpanExporter, BasicTracerProvider, SimpleSpanProcessor } from '@opentelemetry/sdk-trace-base';
import { trace } from '@opentelemetry/api';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AuditRecord } from '../src/audit.ts';
import { Rig } from './helpers.ts';

let rig: Rig;
let upstream: Rig['upstream'];
let records: AuditRecord[];
let agent: Client;
const policy = { hash: '' };

beforeEach(async () => {
  rig = await Rig.start();
  upstream = rig.upstream;
  records = rig.records;
  policy.hash = rig.policy.hash;
  agent = await rig.agent({ user: 'alice' });
});

afterEach(() => rig.close());

const text = (r: { content?: unknown }) => (r.content as { text: string }[])[0]!.text;

describe('guard proxy', () => {
  it('lists the upstream tools', async () => {
    const tools = await agent.listTools();
    expect(tools.tools.map((t) => t.name).sort()).toEqual(['admin_sql', 'delete_project', 'execute_sql', 'list_tables']);
  });

  it('forwards a read and returns the upstream result', async () => {
    const r = await agent.callTool({ name: 'execute_sql', arguments: { query: 'select 1' } });
    expect(text(r)).toBe('ran: select 1');
    expect(upstream.calls).toHaveLength(1);
    expect(records.at(-1)).toMatchObject({ decision: 'allow', effect: 'read', tool: 'execute_sql', user: 'alice', server: 'upstream' });
  });

  it('refuses a destructive statement when the client cannot ask a person', async () => {
    const r = await agent.callTool({ name: 'execute_sql', arguments: { query: 'delete from users' } });
    expect(r.isError).toBe(true);
    expect(upstream.calls).toHaveLength(0);
    expect(records.at(-1)).toMatchObject({ effect: 'destructive' });
    expect(records.at(-1)).toMatchObject({ decision: 'refused', detail: 'client cannot ask a human' });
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

describe('approval round trip', () => {
  it('forwards a destructive call after a person approves it', async () => {
    const asker = await rig.agent({ answer: 'accept' });
    const r = await asker.callTool({ name: 'execute_sql', arguments: { query: 'delete from users where id = 1' } });
    expect(r.isError).toBeFalsy();
    expect(text(r)).toBe('ran: delete from users where id = 1');
    expect(upstream.calls).toHaveLength(1);
    expect(records.map((x) => x.decision)).toEqual(['approval_requested', 'approved']);
  });

  it('does not forward when the person declines', async () => {
    const asker = await rig.agent({ answer: 'decline' });
    const r = await asker.callTool({ name: 'execute_sql', arguments: { query: 'delete from users' } });
    expect(r.isError).toBe(true);
    expect(upstream.calls).toHaveLength(0);
    expect(records.map((x) => x.decision)).toEqual(['approval_requested', 'declined']);
  });

  it('shows the person the tool and the exact arguments', async () => {
    const manual = await rig.agent({ manual: true });
    const { raw } = await import('./helpers.ts');
    const first = await raw(manual, 'execute_sql', { query: 'truncate users' });
    expect(first.kind).toBe('input_required');
    if (first.kind === 'input_required') {
      expect(first.prompt).toContain('Tool: execute_sql');
      expect(first.prompt).toContain('truncate users');
    }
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
