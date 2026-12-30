// A small upstream MCP server over stdio. Used by the CLI test and the demo.
import { McpServer } from '@modelcontextprotocol/server';
import { serveStdio } from '@modelcontextprotocol/server/stdio';
import * as z from 'zod/v4';

serveStdio(() => {
  const s = new McpServer({ name: 'fixture-upstream', version: '1.0.0' });
  s.registerTool('execute_sql', { description: 'Run SQL', inputSchema: z.object({ query: z.string() }) }, async ({ query }) => ({
    content: [{ type: 'text', text: `ran: ${query}` }],
  }));
  return s;
});
