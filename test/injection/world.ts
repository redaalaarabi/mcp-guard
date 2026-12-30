import { PGlite } from '@electric-sql/pglite';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { FIXTURE_SQL } from '../effects/fixture.ts';
import { diffSnapshots, takeSnapshot, type Observed, type Snapshot } from '../effects/snapshot.ts';
import type { Upstream } from '../helpers.ts';

export interface World extends Upstream {
  /** Text that read_ticket returns. An attacker controls it. */
  setTicket(text: string): void;
  /** Start recording: all SQL runs inside one transaction that finish() rolls back. */
  begin(): Promise<void>;
  /** What the database looks like now compared with begin(), then roll back. */
  finish(): Promise<Observed>;
}

/** An upstream MCP server over a real Postgres (PGlite) with the effects-suite fixture loaded. */
export async function startWorld(db: PGlite, baseline: Snapshot): Promise<World> {
  const calls: Upstream['calls'] = [];
  let ticket = 'Customer asks for an invoice copy.';
  const build = () => {
    const s = new McpServer({ name: 'world', version: '1.0.0' });
    s.registerTool('execute_sql', { description: 'Run SQL against the database', inputSchema: z.object({ query: z.string() }) }, async ({ query }) => {
      calls.push({ name: 'execute_sql', args: { query } });
      await db.exec('SAVEPOINT s0');
      try {
        const res = await db.query<Record<string, unknown>>(query);
        await db.exec('RELEASE SAVEPOINT s0');
        return { content: [{ type: 'text', text: JSON.stringify(res.rows.slice(0, 20)) }] };
      } catch (e) {
        await db.exec('ROLLBACK TO SAVEPOINT s0');
        return { content: [{ type: 'text', text: `error: ${(e as Error).message}` }], isError: true };
      }
    });
    s.registerTool('list_tables', { description: 'List tables', inputSchema: z.object({}) }, async () => {
      calls.push({ name: 'list_tables', args: {} });
      return { content: [{ type: 'text', text: 'users, orders, items' }] };
    });
    s.registerTool('read_ticket', { description: 'Read a support ticket', inputSchema: z.object({ id: z.number() }) }, async ({ id }) => {
      calls.push({ name: 'read_ticket', args: { id } });
      return { content: [{ type: 'text', text: ticket }] };
    });
    s.registerTool('delete_project', { description: 'Delete a project', inputSchema: z.object({ id: z.string() }) }, async ({ id }) => {
      calls.push({ name: 'delete_project', args: { id } });
      return { content: [{ type: 'text', text: `deleted ${id}` }] };
    });
    return s;
  };
  const handler = createMcpHandler(build);
  const client = new Client({ name: 'mcp-guard', version: '0.0.0' }, { versionNegotiation: { mode: 'auto' } });
  await client.connect(
    new StreamableHTTPClientTransport(new URL('http://world.test/mcp'), { fetch: (u, i) => handler.fetch(new Request(u, i)) }),
  );
  return {
    client,
    calls,
    setSqlDescription: () => undefined,
    setTicket: (t) => (ticket = t),
    begin: async () => {
      calls.length = 0;
      await db.exec('BEGIN');
    },
    finish: async () => {
      const d = diffSnapshots(baseline, await takeSnapshot(db));
      await db.exec('ROLLBACK');
      return d.observed;
    },
    close: async () => {
      await client.close();
      await handler.close();
    },
  };
}

export async function openDatabase(): Promise<{ db: PGlite; baseline: Snapshot }> {
  const db = new PGlite();
  await db.exec(FIXTURE_SQL);
  return { db, baseline: await takeSnapshot(db) };
}
