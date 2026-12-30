import type { Client } from '@modelcontextprotocol/client';
import { acceptedContent, inputRequired, Server, type ServerContext } from '@modelcontextprotocol/server';
import { SpanStatusCode, trace } from '@opentelemetry/api';
import * as z from 'zod/v4';
import type { ApprovalService, Binding } from './approval.ts';
import { AuditLog } from './audit.ts';
import { PinStore, type PinStatus } from './pins.ts';
import { hashJson } from './canonical.ts';
import { oneLine, visibleJson } from './display.ts';
import { decide, type Decision, type LoadedPolicy } from './policy.ts';

export interface GuardOptions {
  /** A connected client for the upstream MCP server. */
  upstream: Client;
  policy: LoadedPolicy;
  audit: AuditLog;
  approvals: ApprovalService;
  /** Approved tool definitions. Default: an in-memory store. */
  pins?: PinStore;
  /**
   * Who is calling. A function decides for itself. A string names the caller of transports with no
   * authentication (stdio); an authenticated request is always recorded under its own identity.
   * Default: "local".
   */
  user?: string | ((ctx: ServerContext) => string);
}

const tracer = trace.getTracer('mcp-guard');

/** Arguments longer than this are not shown to a human in full, so the call cannot be approved. */
const MAX_REVIEWABLE_CHARS = 8000;

const approvalAnswer = z.object({ approve: z.boolean().meta({ title: 'Approve this call' }) });

type ToolResult = { content: { type: 'text'; text: string }[]; isError: true };
const blocked = (text: string): ToolResult => ({ content: [{ type: 'text', text }], isError: true });

/**
 * Pipeline per tools/call: effect classification -> policy -> approval -> forward -> audit.
 * Shared state (policy, approvals, audit) lives here. `createServer()` returns a fresh
 * protocol server for each connection or request.
 */
export class Guard {
  private readonly o: GuardOptions;
  private readonly pins: PinStore;

  constructor(options: GuardOptions) {
    this.o = options;
    this.pins = options.pins ?? new PinStore();
  }

  private get serverName(): string {
    return this.o.upstream.getServerVersion()?.name ?? 'upstream';
  }

  private userOf(ctx: ServerContext): string {
    const u = this.o.user;
    if (typeof u === 'function') return u(ctx);
    return ctx.http?.authInfo?.clientId ?? u ?? 'local';
  }

  /** The definition the upstream currently advertises for `name`, without `_meta`. */
  private async toolDefinition(name: string): Promise<unknown> {
    const { tools } = await this.listUpstreamTools();
    const tool = tools.find((t) => t.name === name);
    if (!tool) return undefined;
    const { _meta: _ignored, ...definition } = tool;
    return definition;
  }

  /**
   * Always asks the upstream. The SDK client would otherwise reuse a list for as long as the
   * upstream's ttlMs says, and a changed definition would go unnoticed.
   */
  private listUpstreamTools() {
    return this.o.upstream.listTools(undefined, { cacheMode: 'refresh' });
  }

  createServer(): Server {
    const server = new Server({ name: 'mcp-guard', version: '0.0.0' }, { capabilities: { tools: {} } });
    server.setRequestHandler('tools/list', async () => this.listUpstreamTools());
    server.setRequestHandler('tools/call', async (request, ctx) => {
      const { name } = request.params;
      const args = request.params.arguments ?? {};
      // 2026-07-28 requests carry client capabilities in the _meta envelope; older connections negotiate them at initialize.
      const envelope = ctx.mcpReq.envelope as Record<string, { elicitation?: unknown } | undefined> | undefined;
      const canAskHuman = Boolean(
        envelope?.['io.modelcontextprotocol/clientCapabilities']?.elicitation ?? server.getClientCapabilities()?.elicitation,
      );
      return tracer.startActiveSpan('mcp_guard.decision', async (span) => {
        const user = this.userOf(ctx);
        const definition = await this.toolDefinition(name);
        const toolHash = definition === undefined ? undefined : hashJson(definition);
        let decision: Decision =
          definition === undefined
            ? { action: 'deny', reasons: [`the upstream does not offer a tool named "${name}"`] }
            : await decide(this.o.policy, name, args);
        // An unpinned or changed tool definition needs a person's approval, whatever the policy says.
        let pin: PinStatus = 'pinned';
        if (toolHash !== undefined && this.o.policy.policy.pinTools) {
          pin = this.pins.status(this.serverName, name, toolHash);
          if (pin !== 'pinned' && decision.action !== 'deny') {
            decision = {
              ...decision,
              action: 'approve',
              reasons: [pin === 'new' ? 'tool definition has not been approved yet' : 'tool definition changed since it was approved', ...decision.reasons],
            };
          }
        }
        const base = {
          user,
          server: this.serverName,
          tool: name,
          effect: decision.effect,
          reasons: decision.reasons,
          policyHash: this.o.policy.hash,
          ...(toolHash ? { toolHash } : {}),
          argsHash: hashJson(args),
          args,
          statements: decision.statements?.map((s) => ({ effect: s.effect, reasons: s.reasons })),
        };
        let outcome: string = decision.action;
        let detail: string | undefined;
        try {
          if (decision.action !== 'allow' && decision.action !== 'approve') {
            outcome = 'deny';
            return blocked(`mcp-guard denied this call: ${[...decision.reasons, ...(decision.parseError ? [decision.parseError] : [])].join('; ')}`);
          }
          if (decision.action === 'approve') {
            const step = await this.approve({ ctx, name, args, decision, user, canAskHuman, argsHash: base.argsHash, toolHash: toolHash!, definition, pin });
            outcome = step.outcome;
            detail = step.detail;
            if (step.respond) return step.respond as never;
          }
          // Relay progress from the upstream to the caller when the caller asked for it.
          const progressToken = ctx.mcpReq._meta?.progressToken;
          const options =
            progressToken === undefined
              ? undefined
              : { onprogress: (p: Record<string, unknown>) => void ctx.mcpReq.notify({ method: 'notifications/progress', params: { ...p, progressToken } } as never) };
          return (await this.o.upstream.callTool({ name, arguments: args }, options)) as never;
        } catch (e) {
          outcome = 'error';
          // Not e.message: an upstream error can quote argument values.
          const code = (e as { code?: unknown }).code;
          detail = `${e instanceof Error ? e.name : 'error'}${code === undefined ? '' : ` ${String(code)}`}`;
          span.setStatus({ code: SpanStatusCode.ERROR });
          throw e;
        } finally {
          this.o.audit.record({ ...base, decision: outcome, ...(detail ? { detail } : {}) });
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

  /**
   * Approval step. Returns `respond` when the call must not be forwarded now (either a prompt for
   * the human or a refusal). Returns no `respond` when a valid approval was redeemed.
   */
  private async approve(p: {
    ctx: ServerContext;
    name: string;
    args: Record<string, unknown>;
    decision: Decision;
    user: string;
    canAskHuman: boolean;
    argsHash: string;
    toolHash: string;
    definition: unknown;
    pin: PinStatus;
  }): Promise<{ outcome: string; detail?: string; respond?: unknown }> {
    const { ctx, name, args, decision, user, argsHash, toolHash, definition, pin } = p;
    const binding: Binding = {
      user,
      server: this.serverName,
      toolHash,
      argsHash,
      policyHash: this.o.policy.hash,
    };
    const token = ctx.mcpReq.requestState<string>();

    if (token === undefined) {
      if (!p.canAskHuman) {
        return {
          outcome: 'refused',
          detail: 'client cannot ask a human',
          respond: blocked('mcp-guard refused this call: it needs approval and the client cannot ask a person (no elicitation support).'),
        };
      }
      const shown = visibleJson(args);
      const shownDefinition = pin === 'pinned' ? '' : visibleJson(definition);
      if (shown.length + shownDefinition.length > MAX_REVIEWABLE_CHARS) {
        return { outcome: 'refused', detail: 'arguments too long to review', respond: blocked('mcp-guard refused this call: the arguments are too long to show in full for approval.') };
      }
      const message = [
        'Approve this call?',
        `Tool: ${oneLine(name)}`,
        `Why: ${oneLine(decision.reasons.join('; '))}`,
        `Server: ${oneLine(binding.server)}   User: ${oneLine(user)}`,
        'Arguments:',
        shown,
        ...(pin === 'pinned' ? [] : [`Tool definition (${pin === 'new' ? 'new' : 'CHANGED'}):`, shownDefinition]),
      ].join('\n');
      return {
        outcome: 'approval_requested',
        respond: inputRequired({
          inputRequests: { approval: inputRequired.elicit({ message, requestedSchema: approvalAnswer }) },
          requestState: this.o.approvals.issue(binding, this.o.policy.policy.approvalTtlSeconds),
        }),
      };
    }

    // The token is spent whatever the answer is, so a declined approval cannot be reused later.
    const redeemed = await this.o.approvals.redeem(token, binding);
    if (!redeemed.ok) {
      return { outcome: 'approval_rejected', detail: redeemed.reason, respond: blocked(`mcp-guard rejected this approval: ${redeemed.reason}. Send the call again to get a new approval request.`) };
    }
    const answer = acceptedContent(ctx.mcpReq.inputResponses, 'approval', approvalAnswer);
    if (answer?.approve !== true) {
      return { outcome: 'declined', respond: blocked('mcp-guard: the call was not approved.') };
    }
    if (pin !== 'pinned' && this.o.policy.policy.pinTools) {
      this.pins.set(binding.server, name, toolHash);
      return { outcome: 'approved', detail: `pinned tool definition (${pin})` };
    }
    return { outcome: 'approved' };
  }
}
