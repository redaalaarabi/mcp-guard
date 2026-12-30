import type { Client } from '@modelcontextprotocol/client';
import {
  acceptedContent,
  inputRequired,
  ProtocolError,
  ProtocolErrorCode,
  Server,
  type ServerCapabilities,
  type ServerContext,
} from '@modelcontextprotocol/server';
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

const CAPABILITIES_KEY = 'io.modelcontextprotocol/clientCapabilities';

type ToolResult = { content: { type: 'text'; text: string }[]; isError: true };
const blocked = (text: string): ToolResult => ({ content: [{ type: 'text', text }], isError: true });

/** requestState that fails verification is a protocol error: the specification says it MUST be rejected. */
class StateRejected extends ProtocolError {
  readonly reason: string;

  constructor(reason: string) {
    super(ProtocolErrorCode.InvalidParams, `mcp-guard rejected this approval: ${reason}. Send the call again to get a new approval request.`);
    this.reason = reason;
  }
}

/** What a later round of a request adds when the guard passes it to the upstream. */
interface Resume {
  inputResponses?: Record<string, unknown>;
  requestState?: string;
}

const resumption = (ctx: ServerContext, upstreamState: string | undefined): Resume => ({
  ...(ctx.mcpReq.inputResponses ? { inputResponses: ctx.mcpReq.inputResponses } : {}),
  ...(upstreamState === undefined ? {} : { requestState: upstreamState }),
});

interface InputRequired {
  resultType?: string;
  inputRequests?: Record<string, { method: string; params?: Record<string, unknown> }>;
  requestState?: string;
}

/** Not e.message: an upstream error can quote argument values. */
const describeError = (e: unknown): string => {
  const code = (e as { code?: unknown }).code;
  return `${e instanceof Error ? e.name : 'error'}${code === undefined ? '' : ` ${String(code)}`}`;
};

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
    const { relay } = this.o.policy.policy;
    const upstream = this.o.upstream.getServerCapabilities() ?? {};
    const capabilities: ServerCapabilities = {
      tools: {},
      ...(relay.resources && upstream.resources ? { resources: {} } : {}),
      ...(relay.prompts && upstream.prompts ? { prompts: {} } : {}),
      ...(relay.completion && upstream.completions ? { completions: {} } : {}),
    };
    const server = new Server({ name: 'mcp-guard', version: '0.0.0' }, { capabilities });
    server.setRequestHandler('tools/list', async () => this.listUpstreamTools());
    server.setRequestHandler('tools/call', async (request, ctx) => this.callTool(server, ctx, request.params.name, request.params.arguments ?? {}));
    if (capabilities.resources) this.relayResources(server);
    if (capabilities.prompts) this.relayPrompts(server);
    if (capabilities.completions) {
      server.setRequestHandler('completion/complete', async (request, ctx) => {
        const { ref, argument, context } = request.params;
        const params = { ref, argument, ...(context ? { context } : {}) };
        return this.relayed(server, ctx, 'completion/complete', params, () => this.o.upstream.complete(params));
      });
    }
    return server;
  }

  private relayResources(server: Server): void {
    const fresh = { cacheMode: 'refresh' } as const;
    server.setRequestHandler('resources/list', async () => this.o.upstream.listResources(undefined, fresh));
    server.setRequestHandler('resources/templates/list', async () => this.o.upstream.listResourceTemplates(undefined, fresh));
    server.setRequestHandler('resources/read', async (request, ctx) => {
      const params = { uri: request.params.uri };
      return this.relayed(server, ctx, 'resources/read', params, (resume, options, meta) =>
        this.o.upstream.readResource({ ...params, ...resume, ...meta }, { ...options, cacheMode: 'bypass' }),
      );
    });
  }

  private relayPrompts(server: Server): void {
    server.setRequestHandler('prompts/list', async () => this.o.upstream.listPrompts(undefined, { cacheMode: 'refresh' }));
    server.setRequestHandler('prompts/get', async (request, ctx) => {
      const { name, arguments: args } = request.params;
      const params = { name, ...(args ? { arguments: args } : {}) };
      return this.relayed(server, ctx, 'prompts/get', params, (resume, options, meta) =>
        this.o.upstream.getPrompt({ ...params, ...resume, ...meta }, options),
      );
    });
  }

  /**
   * How to forward a request so that the upstream may ask for input. The upstream is told what
   * this agent can answer, and nothing when relaying is off.
   */
  private askable(server: Server, ctx: ServerContext) {
    if (!this.o.policy.policy.relay.inputRequired) return { options: {}, meta: {} };
    // 2026-07-28 requests carry client capabilities in the _meta envelope; older connections negotiate them at initialize.
    const declared = (this.agentCapabilities(server, ctx) ?? {}) as Record<string, unknown>;
    const answerable = Object.fromEntries(['elicitation', 'sampling', 'roots'].flatMap((k) => (declared[k] ? [[k, declared[k]]] : [])));
    return { options: { allowInputRequired: true as const }, meta: { _meta: { [CAPABILITIES_KEY]: answerable } } };
  }

  private agentCapabilities(server: Server, ctx: ServerContext): { elicitation?: unknown } | undefined {
    const envelope = ctx.mcpReq.envelope as Record<string, { elicitation?: unknown } | undefined> | undefined;
    return envelope?.[CAPABILITIES_KEY] ?? server.getClientCapabilities();
  }

  /** Pass the upstream's request for input to the agent, with a token that lets this call continue once. */
  private askForUpstream(result: InputRequired, binding: Binding) {
    const from = `[Question from the upstream server "${oneLine(binding.server)}", not from mcp-guard]`;
    const requests = Object.entries(result.inputRequests ?? {}).map(([key, request]) =>
      request.method === 'elicitation/create'
        ? [key, { ...request, params: { ...request.params, message: `${from}\n${String(request.params?.message ?? '').split('\n').map(oneLine).join('\n')}` } }]
        : [key, request],
    );
    return inputRequired({
      ...(requests.length ? { inputRequests: Object.fromEntries(requests) } : {}),
      requestState: this.o.approvals.issueContinuation(binding, this.o.policy.policy.approvalTtlSeconds, result.requestState),
    });
  }

  /** resources, prompts and completion: no classification and no approval, but audited. */
  private async relayed(
    server: Server,
    ctx: ServerContext,
    method: string,
    params: Record<string, unknown>,
    forward: (resume: Resume, options: object, meta: object) => Promise<unknown>,
  ): Promise<never> {
    const binding: Binding = {
      user: this.userOf(ctx),
      server: this.serverName,
      toolHash: hashJson(method),
      argsHash: hashJson(params),
      policyHash: this.o.policy.hash,
    };
    let outcome = 'relayed';
    let detail: string | undefined;
    try {
      let resume: Resume = {};
      const token = ctx.mcpReq.requestState<string>();
      if (token !== undefined) {
        const redeemed = await this.o.approvals.redeem(token, binding);
        if (!redeemed.ok) throw new StateRejected(redeemed.reason);
        if (redeemed.kind !== 'continue') throw new StateRejected('this token is not for this request');
        resume = resumption(ctx, redeemed.upstreamState);
      }
      const { options, meta } = method === 'completion/complete' ? { options: {}, meta: {} } : this.askable(server, ctx);
      const result = (await forward(resume, options, meta)) as InputRequired;
      return (result.resultType === 'input_required' ? this.askForUpstream(result, binding) : result) as never;
    } catch (e) {
      outcome = e instanceof StateRejected ? 'approval_rejected' : 'error';
      detail = e instanceof StateRejected ? e.reason : describeError(e);
      throw e;
    } finally {
      this.o.audit.record({
        user: binding.user,
        server: binding.server,
        tool: method,
        decision: outcome,
        reasons: ['relayed: allowed by the relay setting'],
        policyHash: binding.policyHash,
        argsHash: binding.argsHash,
        args: params,
        ...(detail ? { detail } : {}),
      });
    }
  }

  private async callTool(server: Server, ctx: ServerContext, name: string, args: Record<string, unknown>): Promise<never> {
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
      const binding: Binding = {
        user,
        server: this.serverName,
        toolHash: toolHash ?? '',
        argsHash: hashJson(args),
        policyHash: this.o.policy.hash,
      };
      const base = {
        user,
        server: binding.server,
        tool: name,
        effect: decision.effect,
        reasons: decision.reasons,
        policyHash: binding.policyHash,
        ...(toolHash ? { toolHash } : {}),
        argsHash: binding.argsHash,
        args,
        statements: decision.statements?.map((s) => ({ effect: s.effect, reasons: s.reasons })),
      };
      let outcome: string = decision.action;
      let detail: string | undefined;
      try {
        if (decision.action !== 'allow' && decision.action !== 'approve') {
          outcome = 'deny';
          return blocked(`mcp-guard denied this call: ${[...decision.reasons, ...(decision.parseError ? [decision.parseError] : [])].join('; ')}`) as never;
        }
        let resume: Resume = {};
        const token = ctx.mcpReq.requestState<string>();
        if (token !== undefined) {
          // Any state the client sends is verified and spent, whatever the policy says about the call.
          const redeemed = await this.o.approvals.redeem(token, binding);
          if (!redeemed.ok) throw new StateRejected(redeemed.reason);
          if (redeemed.kind === 'continue') {
            // Issued only after this exact call was let through, so it is not asked about again.
            outcome = 'continued';
            resume = resumption(ctx, redeemed.upstreamState);
          } else {
            const answer = acceptedContent(ctx.mcpReq.inputResponses, 'approval', approvalAnswer);
            if (answer?.approve !== true) {
              outcome = 'declined';
              return blocked('mcp-guard: the call was not approved.') as never;
            }
            outcome = 'approved';
            if (pin !== 'pinned') {
              this.pins.set(binding.server, name, binding.toolHash);
              detail = `pinned tool definition (${pin})`;
            }
          }
        } else if (decision.action === 'approve') {
          const step = this.ask({ name, args, decision, definition, pin, binding, canAskHuman: Boolean(this.agentCapabilities(server, ctx)?.elicitation) });
          outcome = step.outcome;
          detail = step.detail;
          return step.respond as never;
        }
        // Relay progress from the upstream to the caller when the caller asked for it.
        const progressToken = ctx.mcpReq._meta?.progressToken;
        const progress =
          progressToken === undefined
            ? {}
            : { onprogress: (p: Record<string, unknown>) => void ctx.mcpReq.notify({ method: 'notifications/progress', params: { ...p, progressToken } } as never) };
        const { options, meta } = this.askable(server, ctx);
        const result = (await this.o.upstream.callTool({ name, arguments: args, ...resume, ...meta } as never, { ...progress, ...options })) as InputRequired;
        return (result.resultType === 'input_required' ? this.askForUpstream(result, binding) : result) as never;
      } catch (e) {
        outcome = e instanceof StateRejected ? 'approval_rejected' : 'error';
        detail = e instanceof StateRejected ? e.reason : describeError(e);
        if (!(e instanceof StateRejected)) span.setStatus({ code: SpanStatusCode.ERROR });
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
  }

  /** The approval prompt for a person, or a refusal if they cannot be shown the whole call. */
  private ask(p: {
    name: string;
    args: Record<string, unknown>;
    decision: Decision;
    definition: unknown;
    pin: PinStatus;
    binding: Binding;
    canAskHuman: boolean;
  }): { outcome: string; detail?: string; respond: unknown } {
    const { name, args, decision, definition, pin, binding } = p;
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
      `Server: ${oneLine(binding.server)}   User: ${oneLine(binding.user)}`,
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
}
