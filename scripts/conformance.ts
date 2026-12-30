// Runs the official MCP conformance suite (@modelcontextprotocol/conformance) against the guard
// served over HTTP in front of a small upstream, then writes results/conformance.json.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { ApprovalService } from '../src/approval.ts';
import { AuditLog } from '../src/audit.ts';
import { Guard } from '../src/guard.ts';
import { serveHttp } from '../src/http.ts';
import { loadPolicy } from '../src/policy.ts';

async function addHeader(target: string, authorization: string): Promise<{ url: string; close: () => Promise<void> }> {
  const { port, pathname } = new URL(target);
  const forwarder = createServer((req, res) => {
    const out = request({ host: '127.0.0.1', port, path: req.url, method: req.method, headers: { ...req.headers, authorization } }, (back) => {
      res.writeHead(back.statusCode!, back.headers);
      back.pipe(res);
    });
    out.on('error', () => res.destroy());
    res.on('close', () => out.destroy());
    req.pipe(out);
  });
  await new Promise<void>((resolve) => forwarder.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${(forwarder.address() as { port: number }).port}${pathname}`,
    close: async () => {
      forwarder.closeAllConnections();
      await new Promise<void>((resolve) => forwarder.close(() => resolve()));
    },
  };
}

const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==';
const WAV = 'UklGRiQAAABXQVZFZm10IBAAAAABAAEAQB8AAEAfAAABAAgAZGF0YQAAAAA=';

// Tool names are the ones the conformance scenarios call.
const upstreamHandler = createMcpHandler(() => {
  const s = new McpServer({ name: 'conformance-upstream', version: '1.0.0' });
  const none = z.object({});
  s.registerTool('test_simple_text', { description: 'Returns simple text', inputSchema: none }, async () => ({
    content: [{ type: 'text', text: 'This is a simple text response for testing.' }],
  }));
  s.registerTool('test_image_content', { description: 'Returns an image', inputSchema: none }, async () => ({
    content: [{ type: 'image', data: PNG, mimeType: 'image/png' }],
  }));
  s.registerTool('test_audio_content', { description: 'Returns audio', inputSchema: none }, async () => ({
    content: [{ type: 'audio', data: WAV, mimeType: 'audio/wav' }],
  }));
  s.registerTool('test_embedded_resource', { description: 'Returns an embedded resource', inputSchema: none }, async () => ({
    content: [{ type: 'resource', resource: { uri: 'test://embedded-resource', mimeType: 'text/plain', text: 'This is an embedded resource content.' } }],
  }));
  s.registerTool('test_multiple_content_types', { description: 'Returns text, image and a resource', inputSchema: none }, async () => ({
    content: [
      { type: 'text', text: 'Multiple content types test:' },
      { type: 'image', data: PNG, mimeType: 'image/png' },
      { type: 'resource', resource: { uri: 'test://mixed-content-resource', mimeType: 'application/json', text: '{"test":"data","value":123}' } },
    ],
  }));
  s.registerTool('test_tool_with_progress', { description: 'Reports progress', inputSchema: none }, async (_args, ctx) => {
    const progressToken = ctx.mcpReq._meta?.progressToken;
    for (const progress of [0, 50, 100]) {
      if (progressToken !== undefined) {
        await ctx.mcpReq.notify({ method: 'notifications/progress', params: { progressToken, progress, total: 100, message: `Completed step ${progress} of 100` } });
      }
    }
    return { content: [{ type: 'text', text: 'ok' }] };
  });
  s.registerTool('test_error_handling', { description: 'Returns a tool error', inputSchema: none }, async () => ({
    content: [{ type: 'text', text: 'This tool intentionally returns an error for testing' }],
    isError: true,
  }));
  return s;
});

const upstream = new Client({ name: 'mcp-guard', version: '0.0.0' }, { versionNegotiation: { mode: 'auto' } });
await upstream.connect(
  new StreamableHTTPClientTransport(new URL('http://upstream.test/mcp'), { fetch: (u, i) => upstreamHandler.fetch(new Request(u, i)) }),
);
const guard = new Guard({
  upstream,
  policy: loadPolicy({ version: 1, pinTools: false, defaultToolAction: 'allow' }),
  audit: new AuditLog(() => undefined),
  approvals: new ApprovalService({ key: randomBytes(32) }),
});
// HTTP mode requires a token and the conformance CLI cannot send one, so a small forwarder on the
// loopback address adds it. Every other header, including Host and Origin, is passed through.
const token = randomBytes(32).toString('base64url');
const guarded = await serveHttp(guard, { tokens: { conformance: token } });
const http = await addHeader(guarded.url, `Bearer ${token}`);

const out = mkdtempSync(join(tmpdir(), 'conformance-'));
const bin = join(import.meta.dirname, '..', 'node_modules', '.bin', 'conformance');
const child = spawn(bin, ['server', '--url', http.url, '--output-dir', out], { stdio: ['ignore', 'pipe', 'pipe'] });
let log = '';
child.stdout.on('data', (d) => (log += d));
child.stderr.on('data', (d) => (log += d));
await new Promise<void>((resolve) => child.on('close', () => resolve()));
await http.close();
await guarded.close();
await upstream.close();
await upstreamHandler.close();

interface Check { id: string; status: string; errorMessage?: string }
const scenarios = readdirSync(out)
  .sort()
  .map((dir) => {
    const name = dir.replace(/^server-/, '').replace(/-\d{4}-\d\d-\d\dT.*$/, '');
    const checks = JSON.parse(readFileSync(join(out, dir, 'checks.json'), 'utf8')) as Check[];
    const failures = checks.filter((c) => c.status === 'FAILURE').map((c) => ({ check: c.id, message: (c.errorMessage ?? '').split('\n')[0]!.slice(0, 200) }));
    return {
      scenario: name,
      passed: checks.filter((c) => c.status === 'SUCCESS').length,
      failed: failures.length,
      other: checks.filter((c) => c.status !== 'SUCCESS' && c.status !== 'FAILURE').length,
      otherStatuses: checks.filter((c) => c.status !== 'SUCCESS' && c.status !== 'FAILURE').map((c) => `${c.status}: ${c.id}`),
      failures,
    };
  });
rmSync(out, { recursive: true, force: true });

const sum = (k: 'passed' | 'failed' | 'other') => scenarios.reduce((n, s) => n + s[k], 0);
mkdirSync('results', { recursive: true });
writeFileSync(
  'results/conformance.json',
  JSON.stringify(
    {
      suite: '@modelcontextprotocol/conformance',
      version: JSON.parse(readFileSync(join(import.meta.dirname, '..', 'node_modules/@modelcontextprotocol/conformance/package.json'), 'utf8')).version,
      command: 'conformance server --url <guard> (default active suite, latest spec release)',
      note: 'The guard proxies tools only. Scenarios for resources, prompts, completion and upstream-originated input_required are expected to fail. The upstream is a fixture exposing the tool names the scenarios call.',
      totals: { checksPassed: sum('passed'), checksFailed: sum('failed'), checksOther: sum('other'), scenarios: scenarios.length, scenariosWithFailures: scenarios.filter((s) => s.failed > 0).length },
      scenarios,
    },
    null,
    2,
  ) + '\n',
);
console.log(`checks passed ${sum('passed')}, failed ${sum('failed')}, other ${sum('other')}; scenarios ${scenarios.length}, with failures ${scenarios.filter((s) => s.failed > 0).length}`);
if (scenarios.length === 0) {
  console.log(log);
  process.exit(1);
}
