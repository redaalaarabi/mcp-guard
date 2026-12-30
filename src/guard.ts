import type { Client } from '@modelcontextprotocol/client';
import { Server } from '@modelcontextprotocol/server';
import { SpanStatusCode, trace } from '@opentelemetry/api';
import { AuditLog } from './audit.ts';
import { hashJson } from './canonical.ts';
import { decide, type LoadedPolicy } from './policy.ts';

export interface GuardOptions {
  /** A connected client for the upstream MCP server. */
  upstream: Client;
  policy: LoadedPolicy;
  audit: AuditLog;
  /** Who is calling. A fixed name, since stdio has no user. Default: "local". */
  user?: string;
}

const tracer = trace.getTracer('mcp-guard');

type ToolResult = { content: { type: 'text'; text: string }[]; isError: true };
const blocked = (text: string): ToolResult => ({ content: [{ type: 'text', text }], isError: true });

/**
 * Pipeline per tools/call: effect classification -> policy -> approval -> forward -> audit.
 * Shared state lives here; `createServer()` returns a fresh protocol server per connection or request.
 */
export class Guard {
  private readonly o: GuardOptions;

  constructor(options: GuardOptions) {
    this.o = options;
  }

  private get serverName(): string {
    return this.o.upstream.getServerVersion()?.name ?? 'upstream';
  }

  createServer(): Server {
    const server = new Server({ name: 'mcp-guard', version: '0.0.0' }, { capabilities: { tools: {} } });
    server.setRequestHandler('tools/list', async () => {
      const list = await this.o.upstream.listTools();
      return list;
    });
    server.setRequestHandler('tools/call', async (request) => {
      const { name } = request.params;
      const args = request.params.arguments ?? {};
      return tracer.startActiveSpan('mcp_guard.decision', async (span) => {
        const decision = await decide(this.o.policy, name, args);
        const base = {
          user: this.o.user ?? 'local',
          server: this.serverName,
          tool: name,
          effect: decision.effect,
          reasons: decision.reasons,
          policyHash: this.o.policy.hash,
          argsHash: hashJson(args),
          args,
          statements: decision.statements?.map((s) => ({ effect: s.effect, reasons: s.reasons })),
        };
        let outcome: string = decision.action;
        try {
          if (decision.action === 'deny') {
            return blocked(`mcp-guard denied this call: ${decision.reasons.join('; ')}`);
          }
          if (decision.action === 'approve') {
            outcome = 'refused';
            return blocked(`mcp-guard needs approval for this call (${decision.reasons.join('; ')}), and approvals are not available.`);
          }
          return (await this.o.upstream.callTool({ name, arguments: args })) as never;
        } catch (e) {
          outcome = 'error';
          span.setStatus({ code: SpanStatusCode.ERROR });
          throw e;
        } finally {
          this.o.audit.record({ ...base, decision: outcome });
          span.setAttributes({
            'mcp_guard.tool': name,
            'mcp_guard.decision': outcome,
            ...(decision.effect ? { 'mcp_guard.effect': decision.effect } : {}),
          });
          span.end();
        }
      });
    });
    return server;
  }
}
