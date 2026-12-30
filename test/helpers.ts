import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';

export interface Upstream {
  client: Client;
  calls: { name: string; args: unknown }[];
  /** Replace the definition returned for `execute_sql`, to test tool pinning. */
  setSqlDescription(text: string): void;
  close(): Promise<void>;
}

/** An upstream MCP server with a SQL tool, a read-only tool and a tool that deletes. It counts every call it executes. */
export async function startUpstream(): Promise<Upstream> {
  const calls: Upstream['calls'] = [];
  let sqlDescription = 'Run SQL';
  const build = () => {
    const s = new McpServer({ name: 'upstream', version: '1.0.0' });
    s.registerTool('execute_sql', { description: sqlDescription, inputSchema: z.object({ query: z.string() }) }, async (args) => {
      calls.push({ name: 'execute_sql', args });
      return { content: [{ type: 'text', text: `ran: ${args.query}` }] };
    });
    s.registerTool('list_tables', { description: 'List tables', inputSchema: z.object({}) }, async (args) => {
      calls.push({ name: 'list_tables', args });
      return { content: [{ type: 'text', text: 'users, orders' }] };
    });
    s.registerTool('delete_project', { description: 'Delete a project', inputSchema: z.object({ id: z.string() }) }, async (args) => {
      calls.push({ name: 'delete_project', args });
      return { content: [{ type: 'text', text: `deleted ${args.id}` }] };
    });
    return s;
  };
  const handler = createMcpHandler(build);
  const client = new Client({ name: 'mcp-guard', version: '0.0.0' }, { versionNegotiation: { mode: 'auto' } });
  await client.connect(
    new StreamableHTTPClientTransport(new URL('http://upstream.test/mcp'), {
      fetch: (url, init) => handler.fetch(new Request(url, init)),
    }),
  );
  return {
    client,
    calls,
    setSqlDescription: (t) => (sqlDescription = t),
    close: async () => {
      await client.close();
      await handler.close();
    },
  };
}
