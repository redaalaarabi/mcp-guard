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
export async function startUpstream(name = 'upstream'): Promise<Upstream> {
  const calls: Upstream['calls'] = [];
  let sqlDescription = 'Run SQL';
  const build = () => {
    const s = new McpServer({ name, version: '1.0.0' });
    s.registerTool('execute_sql', { description: sqlDescription, inputSchema: z.object({ query: z.string() }) }, async (args) => {
      calls.push({ name: 'execute_sql', args });
      return { content: [{ type: 'text', text: `ran: ${args.query}` }] };
    });
    s.registerTool('list_tables', { description: 'List tables', inputSchema: z.object({}) }, async (args) => {
      calls.push({ name: 'list_tables', args });
      return { content: [{ type: 'text', text: 'users, orders' }] };
    });
    // Same argument shape as execute_sql, so an approval for one has the same argument hash as a call to the other.
    s.registerTool('admin_sql', { description: 'Run SQL as admin', inputSchema: z.object({ query: z.string() }) }, async (args) => {
      calls.push({ name: 'admin_sql', args });
      return { content: [{ type: 'text', text: `admin ran: ${args.query}` }] };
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

// ---------------------------------------------------------------------------
// A guard in front of the upstream, served in-process, plus agents that talk to it.
// ---------------------------------------------------------------------------
import { randomBytes } from 'node:crypto';
import { ApprovalService, MemoryNonceStore, type NonceStore } from '../src/approval.ts';
import { AuditLog, type AuditRecord } from '../src/audit.ts';
import { Guard } from '../src/guard.ts';
import type { PinStore } from '../src/pins.ts';
import { loadPolicy, type LoadedPolicy } from '../src/policy.ts';

export const DEFAULT_POLICY = {
  version: 1,
  pinTools: false,
  sqlTools: { execute_sql: 'query', admin_sql: 'query' },
  tools: { list_tables: 'allow', delete_project: 'deny' },
};

export interface RigOptions {
  policy?: LoadedPolicy;
  key?: Buffer;
  nonceStore?: NonceStore;
  now?: () => number;
  upstream?: Upstream;
  pins?: PinStore;
}

export class Rig {
  readonly records: AuditRecord[] = [];
  readonly clients: Client[] = [];
  readonly approvals: ApprovalService;
  readonly guard: Guard;
  readonly handler: ReturnType<typeof createMcpHandler>;

  readonly upstream: Upstream;
  readonly policy: LoadedPolicy;
  readonly key: Buffer;
  readonly nonceStore: NonceStore;

  private constructor(upstream: Upstream, o: RigOptions, policy: LoadedPolicy, key: Buffer, nonceStore: NonceStore) {
    this.upstream = upstream;
    this.policy = policy;
    this.key = key;
    this.nonceStore = nonceStore;
    this.approvals = new ApprovalService({ key, nonceStore, now: o.now });
    this.guard = new Guard({
      upstream: upstream.client,
      policy,
      audit: new AuditLog((l) => this.records.push(JSON.parse(l))),
      approvals: this.approvals,
      pins: o.pins,
    });
    this.handler = createMcpHandler(() => this.guard.createServer());
  }

  static async start(o: RigOptions = {}): Promise<Rig> {
    const upstream = o.upstream ?? (await startUpstream());
    return new Rig(
      upstream,
      o,
      o.policy ?? loadPolicy(DEFAULT_POLICY),
      o.key ?? randomBytes(32),
      o.nonceStore ?? new MemoryNonceStore(),
    );
  }

  /**
   * Connect an agent as `user`.
   * answer: how the person behind the client responds to an approval prompt; undefined means the client cannot ask.
   * manual: do not complete approval round trips automatically; the test drives them with `raw`.
   */
  async agent(opts: { user?: string; answer?: 'accept' | 'decline'; manual?: boolean } = {}): Promise<Client> {
    const client = new Client(
      { name: 'agent', version: '1' },
      {
        versionNegotiation: { mode: 'auto' },
        capabilities: opts.answer || opts.manual ? { elicitation: { form: {} } } : {},
        inputRequired: { autoFulfill: !opts.manual },
      },
    );
    if (opts.answer) {
      client.setRequestHandler('elicitation/create', async () =>
        opts.answer === 'accept' ? { action: 'accept', content: { approve: true } } : { action: 'decline' },
      );
    }
    const user = opts.user ?? 'alice';
    await client.connect(
      new StreamableHTTPClientTransport(new URL('http://guard.test/mcp'), {
        fetch: (u, i) => this.handler.fetch(new Request(u, i), { authInfo: { token: 't', clientId: user, scopes: [] } }),
      }),
    );
    this.clients.push(client);
    return client;
  }

  async close(): Promise<void> {
    for (const c of this.clients) await c.close().catch(() => undefined);
    await this.handler.close();
    await this.upstream.close();
  }
}

export type Raw =
  | { kind: 'input_required'; requestState: string; prompt: string }
  | { kind: 'complete'; isError: boolean; text: string; code?: number };

/** Send a tools/call with explicit approval fields, the way a hostile or buggy client could. */
export async function raw(
  client: Client,
  name: string,
  args: Record<string, unknown>,
  extra: { requestState?: string; inputResponses?: Record<string, unknown> } = {},
): Promise<Raw> {
  let r: { resultType?: string; requestState?: string; inputRequests?: Record<string, { params?: { message?: string } }>; isError?: boolean; content?: { text: string }[] };
  try {
    r = (await client.request({ method: 'tools/call', params: { name, arguments: args, ...extra } } as never, { allowInputRequired: true } as never)) as typeof r;
  } catch (e) {
    // A requestState that fails verification comes back as a JSON-RPC "invalid params" error.
    const error = e as { code?: number; message: string };
    if (error.code !== -32602) throw e;
    return { kind: 'complete', isError: true, text: error.message, code: error.code };
  }
  if (r.resultType === 'input_required') {
    return { kind: 'input_required', requestState: r.requestState ?? '', prompt: r.inputRequests?.approval?.params?.message ?? '' };
  }
  return { kind: 'complete', isError: r.isError === true, text: r.content?.[0]?.text ?? '' };
}

export const ACCEPT = { approval: { action: 'accept', content: { approve: true } } };
export const DECLINE = { approval: { action: 'decline' } };
