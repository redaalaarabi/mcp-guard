import { randomBytes } from 'node:crypto';
import { request } from 'node:http';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ApprovalService } from '../src/approval.ts';
import { AuditLog, type AuditRecord } from '../src/audit.ts';
import { Guard } from '../src/guard.ts';
import { serveHttp } from '../src/http.ts';
import { loadPolicy } from '../src/policy.ts';
import { ACCEPT, DEFAULT_POLICY, raw, startUpstream, type Upstream } from './helpers.ts';

const TOKENS = { alice: randomBytes(32).toString('base64url'), bob: randomBytes(32).toString('base64url') };

let upstream: Upstream;
let records: AuditRecord[];
let guard: Guard;
let http: Awaited<ReturnType<typeof serveHttp>>;
const clients: Client[] = [];

beforeEach(async () => {
  upstream = await startUpstream();
  records = [];
  guard = new Guard({
    upstream: upstream.client,
    policy: loadPolicy(DEFAULT_POLICY),
    audit: new AuditLog((l) => records.push(JSON.parse(l))),
    approvals: new ApprovalService({ key: randomBytes(32) }),
    // What a config file sets. An authenticated caller must not be recorded under this name.
    user: 'local',
  });
  http = await serveHttp(guard, { tokens: TOKENS });
});

afterEach(async () => {
  for (const c of clients.splice(0)) await c.close().catch(() => undefined);
  await http.close();
  await upstream.close();
});

async function connect(token: string | undefined): Promise<Client> {
  const client = new Client(
    { name: 'agent', version: '1' },
    { versionNegotiation: { mode: 'auto' }, capabilities: { elicitation: { form: {} } }, inputRequired: { autoFulfill: false } },
  );
  clients.push(client);
  await client.connect(
    new StreamableHTTPClientTransport(new URL(http.url), {
      requestInit: token === undefined ? {} : { headers: { authorization: `Bearer ${token}` } },
    }),
  );
  return client;
}

/** A raw POST, so that the Host header can be set. */
function post(headers: Record<string, string>): Promise<{ status: number; challenge: string }> {
  return new Promise((done, fail) => {
    const req = request(http.url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers } }, (res) => {
      res.resume();
      res.on('end', () => done({ status: res.statusCode!, challenge: String(res.headers['www-authenticate'] ?? '') }));
    });
    req.on('error', fail);
    req.end(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_tables', arguments: {} } }));
  });
}

describe('HTTP mode requires authentication', () => {
  it.each([
    ['no token', {}],
    ['a wrong token', { authorization: `Bearer ${'x'.repeat(43)}` }],
    ['another scheme', { authorization: `Basic ${TOKENS.alice}` }],
    ['a token with something appended', { authorization: `Bearer ${TOKENS.alice}x` }],
  ])('answers 401 to %s and calls nothing', async (_name, headers) => {
    const r = await post(headers as Record<string, string>);
    expect(r.status).toBe(401);
    expect(r.challenge).toMatch(/^Bearer /);
    expect(upstream.calls).toHaveLength(0);
    expect(records).toHaveLength(0);
  });

  it('a client without a token cannot connect', async () => {
    await expect(connect(undefined)).rejects.toThrow();
  });

  it('serves an authenticated caller under their own name', async () => {
    const alice = await connect(TOKENS.alice);
    await alice.callTool({ name: 'list_tables', arguments: {} });
    expect(records.at(-1)).toMatchObject({ user: 'alice', decision: 'allow' });
  });

  it("one user's approval cannot be used by another", async () => {
    const alice = await connect(TOKENS.alice);
    const bob = await connect(TOKENS.bob);
    const args = { query: 'delete from users' };
    const asked = await raw(alice, 'execute_sql', args);
    if (asked.kind !== 'input_required') throw new Error('expected an approval request');
    const extra = { requestState: asked.requestState, inputResponses: ACCEPT };
    expect(await raw(bob, 'execute_sql', args, extra)).toMatchObject({ isError: true, text: expect.stringContaining('different user') });
    expect(upstream.calls).toHaveLength(0);
    expect(await raw(alice, 'execute_sql', args, extra)).toMatchObject({ isError: false });
  });

  it('still rejects a foreign Host header from an authenticated caller (DNS rebinding)', async () => {
    expect((await post({ authorization: `Bearer ${TOKENS.alice}`, host: 'evil.example' })).status).toBe(403);
  });

  it('listens on the loopback address only', () => {
    expect(http.server.address()).toMatchObject({ address: '127.0.0.1' });
  });

  it.each([
    ['no users', {}],
    ['a short token', { alice: 'secret' }],
    ['two users with one token', { alice: 'y'.repeat(32), bob: 'y'.repeat(32) }],
  ])('refuses to start with %s', async (_name, tokens) => {
    await expect(serveHttp(guard, { tokens: tokens as Record<string, string> })).rejects.toThrow();
  });
});
