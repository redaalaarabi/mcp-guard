// Runs the official MCP conformance suite (@modelcontextprotocol/conformance) against the guard
// served over HTTP in front of a small upstream, then writes results/conformance.json.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import {
  completable,
  createMcpHandler,
  inputRequired,
  McpServer,
  ResourceTemplate,
  type CallToolResult,
  type InputRequest,
  type InputRequiredResult,
  type ServerContext,
} from '@modelcontextprotocol/server';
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
  registerInputRequiredTools(s);
  registerResourcesAndPrompts(s);
  return s;
});

type Ctx = ServerContext;
const done = (text: string) => ({ content: [{ type: 'text' as const, text }] });
const form = (message: string, field: string, type: 'string' | 'boolean') =>
  inputRequired.elicit({ message, requestedSchema: { type: 'object', properties: { [field]: type === 'string' ? { type } : { type } }, required: [field] } });
const sample = (text: string) => inputRequired.createMessage({ messages: [{ role: 'user', content: { type: 'text', text } }], maxTokens: 100 });
const answered = (ctx: Ctx, key: string) => ctx.mcpReq.inputResponses?.[key] !== undefined;

/** The multi round-trip tools the input-required-result scenarios and server-stateless call. */
function registerInputRequiredTools(s: McpServer): void {
  const tool = (name: string, handler: (ctx: Ctx) => CallToolResult | InputRequiredResult) =>
    s.registerTool(name, { description: name, inputSchema: z.object({}) }, async (_args, ctx) => handler(ctx));
  const ask = (ctx: Ctx, key: string, request: InputRequest) =>
    answered(ctx, key) ? done(`got ${key}`) : inputRequired({ inputRequests: { [key]: request } });

  // The SDK answers -32021 when the client did not declare the capability an input request needs.
  tool('test_missing_capability', (ctx) => ask(ctx, 'sample', sample('hello')));
  tool('test_input_required_result_elicitation', (ctx) => ask(ctx, 'user_name', form('What is your name?', 'name', 'string')));
  tool('test_input_required_result_sampling', (ctx) => ask(ctx, 'sample_request', sample('What is the capital of France?')));
  tool('test_input_required_result_list_roots', (ctx) => ask(ctx, 'roots_request', inputRequired.listRoots()));
  tool('test_input_required_result_request_state', (ctx) =>
    ctx.mcpReq.requestState() === 'request-state' && answered(ctx, 'confirm')
      ? done('state-ok: requestState validated')
      : inputRequired({ inputRequests: { confirm: form('Please confirm', 'ok', 'boolean') }, requestState: 'request-state' }),
  );
  tool('test_input_required_result_multiple_inputs', (ctx) =>
    answered(ctx, 'user_name') && answered(ctx, 'greeting') && answered(ctx, 'client_roots')
      ? done('all inputs received')
      : inputRequired({
          inputRequests: { user_name: form('What is your name?', 'name', 'string'), greeting: sample('Write a greeting'), client_roots: inputRequired.listRoots() },
          requestState: 'multiple',
        }),
  );
  tool('test_input_required_result_multi_round', (ctx) => {
    const round = ctx.mcpReq.requestState();
    if (round === 'round-2' && answered(ctx, 'step2')) return done('both rounds completed');
    if (round === 'round-1' && answered(ctx, 'step1')) {
      return inputRequired({ inputRequests: { step2: form('Step 2: what is your favorite color?', 'color', 'string') }, requestState: 'round-2' });
    }
    return inputRequired({ inputRequests: { step1: form('Step 1: what is your name?', 'name', 'string') }, requestState: 'round-1' });
  });
  tool('test_input_required_result_tampered_state', (ctx) =>
    ctx.mcpReq.requestState() === 'tamper-test' && answered(ctx, 'confirm')
      ? done('integrity-ok')
      : inputRequired({ inputRequests: { confirm: form('Please confirm', 'ok', 'boolean') }, requestState: 'tamper-test' }),
  );
  tool('test_input_required_result_capabilities', (ctx) => {
    if (Object.keys(ctx.mcpReq.inputResponses ?? {}).length > 0) return done('capabilities-ok');
    const declared = (ctx.mcpReq.envelope as Record<string, Record<string, unknown> | undefined>)['io.modelcontextprotocol/clientCapabilities'] ?? {};
    const inputRequests = {
      ...(declared.elicitation ? { elicit_input: form('Elicitation input', 'value', 'string') } : {}),
      ...(declared.sampling ? { sample_input: sample('Sample request') } : {}),
    };
    return Object.keys(inputRequests).length ? inputRequired({ inputRequests }) : done('No supported capabilities declared');
  });
}

function registerResourcesAndPrompts(s: McpServer): void {
  const user = (content: object) => ({ role: 'user' as const, content: content as never });
  const said = (text: string) => user({ type: 'text', text });

  s.registerResource('static-text', 'test://static-text', { mimeType: 'text/plain' }, async (uri) => ({
    contents: [{ uri: uri.href, mimeType: 'text/plain', text: 'This is the content of the static text resource.' }],
  }));
  s.registerResource('static-binary', 'test://static-binary', { mimeType: 'image/png' }, async (uri) => ({
    contents: [{ uri: uri.href, mimeType: 'image/png', blob: PNG }],
  }));
  s.registerResource('template', new ResourceTemplate('test://template/{id}/data', { list: undefined }), { mimeType: 'application/json' }, async (uri, { id }) => ({
    contents: [{ uri: uri.href, mimeType: 'application/json', text: JSON.stringify({ id, templateTest: true, data: `Data for ID: ${String(id)}` }) }],
  }));

  s.registerPrompt('test_simple_prompt', { description: 'A prompt' }, async () => ({ messages: [said('This is a simple prompt for testing.')] }));
  s.registerPrompt(
    'test_prompt_with_arguments',
    { description: 'A prompt with arguments', argsSchema: z.object({ arg1: completable(z.string(), () => []), arg2: z.string() }) },
    async ({ arg1, arg2 }) => ({ messages: [said(`Prompt with arguments: arg1='${arg1}', arg2='${arg2}'`)] }),
  );
  s.registerPrompt('test_prompt_with_embedded_resource', { description: 'A prompt with a resource', argsSchema: z.object({ resourceUri: z.string() }) }, async ({ resourceUri }) => ({
    messages: [user({ type: 'resource', resource: { uri: resourceUri, mimeType: 'text/plain', text: 'Embedded resource content for testing.' } }), said('Please process the embedded resource above.')],
  }));
  s.registerPrompt('test_prompt_with_image', { description: 'A prompt with an image' }, async () => ({
    messages: [user({ type: 'image', data: PNG, mimeType: 'image/png' }), said('Please analyze the image above.')],
  }));
  s.registerPrompt('test_input_required_result_prompt', { description: 'A prompt that asks first' }, async (ctx: Ctx) =>
    answered(ctx, 'user_context')
      ? { messages: [said('Prompt with context')] }
      : inputRequired({ inputRequests: { user_context: form('What context should the prompt use?', 'context', 'string') } }),
  );
}

const upstream = new Client({ name: 'mcp-guard', version: '0.0.0' }, { versionNegotiation: { mode: 'auto' } });
await upstream.connect(
  new StreamableHTTPClientTransport(new URL('http://upstream.test/mcp'), { fetch: (u, i) => upstreamHandler.fetch(new Request(u, i)) }),
);
const guard = new Guard({
  upstream,
  // Not the default: relaying is switched on, because the scenarios exercise it.
  policy: loadPolicy({ version: 1, pinTools: false, defaultToolAction: 'allow', relay: { resources: true, prompts: true, completion: true, inputRequired: true } }),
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
      note: 'Run with pinTools off, defaultToolAction allow and every relay setting on. None of these are the defaults. The upstream is a fixture that offers the tools, resources and prompts the scenarios call.',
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
